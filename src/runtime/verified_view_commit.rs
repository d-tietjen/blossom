//! Bridge from verified view decisions to portable, durable Blossom finality.

use super::*;
use crate::state::build_verified_epoch;
use crate::verified_view::{ViewQuorum, ViewVotePhase};

impl NodeRuntime {
    pub(crate) fn verified_view_context(&self) -> Result<(EpochTarget, BTreeSet<PubKey>)> {
        let state = self.inner.state.read().expect("state lock poisoned");
        let parent = self.verified_view_parent(&state, None)?;
        Ok((
            view_target(parent),
            parent.body.verifiers.keys().copied().collect(),
        ))
    }

    pub(crate) fn verified_view_blocks(
        &self,
        target: &EpochTarget,
    ) -> Result<BTreeMap<HashType, Block>> {
        let mut state = self.inner.state.write().expect("state lock poisoned");
        let parent = self.verified_view_parent(&state, Some(target))?;
        let committee: BTreeSet<_> = parent.body.verifiers.keys().copied().collect();
        let quorum = state.get_mut_quorum(&target.last_epoch, target.nonce, 0);
        quorum.verify();
        let mut blocks = quorum.canonical_verified_blocks();
        blocks.retain(|_, block| {
            committee.contains(&block.body.validator)
                && block.body.nonce == target.nonce
                && block.body.last_epoch == target.last_epoch
        });
        Ok(blocks)
    }

    pub(crate) fn verified_view_candidate(
        &self,
        target: &EpochTarget,
        blocks: BTreeMap<HashType, Block>,
    ) -> Result<Epoch> {
        let state = self.inner.state.read().expect("state lock poisoned");
        let parent = self.verified_view_parent(&state, Some(target))?;
        self.build_view_candidate(parent, blocks)
    }

    pub(crate) fn reserve_verified_view_commit(
        &self,
        decision: &ViewQuorum,
        blocks: &BTreeMap<HashType, Block>,
    ) -> Result<Commit> {
        let target = &decision.vote.epoch;
        let state = self.inner.state.read().expect("state lock poisoned");
        let parent = self.verified_view_parent(&state, Some(target))?;
        let committee = parent.body.verifiers.keys().copied().collect();
        decision.verify(ViewVotePhase::Commit, target, &committee)?;
        let epoch = self.build_view_candidate(parent, blocks.clone())?;
        if decision.vote.candidate != epoch.hash {
            return Err(BlossomError::InvalidBlockHash);
        }
        let self_node = &state.self_node;
        if !committee.contains(&self_node.public_key()) {
            return Err(BlossomError::UnknownSender);
        }
        let signer = self
            .inner
            .signer
            .as_ref()
            .ok_or(BlossomError::MissingSecretKey)?;
        let log = self.inner.verified_vote_log.as_ref().ok_or_else(|| {
            BlossomError::InvalidConfiguration("verified views require a durable vote log".into())
        })?;
        let mut log = log.lock().map_err(verified_vote::lock_error)?;
        if let Some(commit) = log.vote_for(target, 0) {
            if commit.body.epoch_hash != Some(epoch.hash) {
                return Err(BlossomError::FailedConsensus);
            }
            return Ok(commit);
        }
        let body = CommitBody {
            consensus: true,
            signature_tree_insert: None,
            epoch_hash: Some(epoch.hash),
            epoch_signature: Some(signer.sign(epoch.hash.as_ref())),
        };
        let header = self.signed_header_for_body(self_node, target, 0, MSGKey::Commit, &body)?;
        log.reserve(Commit { header, body })?
            .ok_or(BlossomError::FailedConsensus)
    }

    pub(crate) fn verified_view_certificate(
        &self,
        mut epoch: Epoch,
        shares: BTreeMap<PubKey, Signature>,
    ) -> Result<Epoch> {
        let target = EpochTarget {
            group_id: epoch.body.group_id,
            last_epoch: epoch.body.last_epoch,
            nonce: epoch.body.nonce,
        };
        let state = self.inner.state.read().expect("state lock poisoned");
        let parent = self.verified_view_parent(&state, Some(&target))?;
        epoch.signatures = shares
            .into_iter()
            .map(|(validator, signature)| {
                let index = parent
                    .body
                    .verifiers
                    .get_index_from_key(&validator)
                    .ok_or(BlossomError::UnknownSender)?;
                Ok((index, signature))
            })
            .collect::<Result<_>>()?;
        validate_certified_extension(parent, &epoch, self.inner.consensus_node_removal_policy)?;
        Ok(epoch)
    }

    pub(crate) fn install_verified_view_epoch(&self, epoch: Epoch) -> Result<bool> {
        self.verified_view_context()?;
        if self.inner.verified_epoch_log.is_none() {
            return Err(BlossomError::InvalidConfiguration(
                "verified views require a durable epoch log".into(),
            ));
        }
        let anchor_nonce = epoch
            .body
            .previous_nonce
            .ok_or(BlossomError::InvalidEpochNonce)?;
        let hash = epoch.hash;
        let suffix = CertifiedEpochSuffix {
            version: CERTIFIED_EPOCH_SUFFIX_VERSION,
            group_id: epoch.body.group_id,
            anchor_hash: epoch.body.last_epoch,
            anchor_nonce,
            epochs: vec![epoch],
        };
        match self.catch_up_certified_suffix(suffix) {
            Err(BlossomError::InvalidEpochNonce) if self.contains_epoch_hash(&hash) => Ok(false),
            result => result,
        }
    }

    fn verified_view_parent<'a>(
        &self,
        state: &'a LocalState,
        target: Option<&EpochTarget>,
    ) -> Result<&'a Epoch> {
        self.ensure_consensus_mode("use verified views")?;
        let parent = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        let count = parent.body.verifiers.len();
        let capacity = parent
            .body
            .effective_consensus_parameters()
            .quorum_size
            .get();
        if self.inner.trust_mode != TrustMode::Verified || count == 0 || count > capacity {
            return Err(BlossomError::InvalidConfiguration(
                "verified views require a verified single-round validator committee".into(),
            ));
        }
        if target.is_some_and(|target| *target != view_target(parent)) {
            return Err(BlossomError::InvalidEpochNonce);
        }
        Ok(parent)
    }

    fn build_view_candidate(
        &self,
        parent: &Epoch,
        blocks: BTreeMap<HashType, Block>,
    ) -> Result<Epoch> {
        if blocks.len() > parent.body.verifiers.len() {
            return Err(BlossomError::FailedConsensus);
        }
        let expected_nonce = parent.body.nonce.new_next();
        let mut writers = BTreeSet::new();
        for (hash, block) in &blocks {
            if block.body.last_epoch != parent.hash {
                return Err(BlossomError::InvalidBlockLastEpoch);
            }
            if block.body.nonce != expected_nonce {
                return Err(BlossomError::InvalidBlockNonce {
                    expected: expected_nonce,
                    actual: block.body.nonce,
                });
            }
            if !parent.body.verifiers.contains_key(&block.body.validator) {
                return Err(BlossomError::UnknownSender);
            }
            if !writers.insert(block.body.validator) {
                return Err(BlossomError::DuplicateBlock);
            }
            block.verify_integrity_with_hash(*hash)?;
        }
        let mut candidate =
            build_verified_epoch(parent, blocks, self.inner.consensus_node_removal_policy);
        candidate.set_hash();
        Ok(candidate)
    }
}

fn view_target(parent: &Epoch) -> EpochTarget {
    EpochTarget {
        group_id: parent.body.group_id,
        last_epoch: parent.hash,
        nonce: parent.body.nonce.new_next(),
    }
}
