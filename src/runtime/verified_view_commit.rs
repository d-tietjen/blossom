//! Bridge from verified view decisions to portable, durable Blossom finality.

#[cfg(feature = "post-quantum")]
use rayon::prelude::*;

use super::*;
use crate::state::build_verified_epoch;
use crate::telemetry::EpochTraceStage;
use crate::verified_view::{ViewQuorum, ViewVote, view_quorum_size};
use verified_view_log::VerifiedViewLog;

/// The exact immutable body built from validated blocks for one certified parent.
#[derive(Clone)]
pub(super) struct ValidatedViewCandidate {
    target: EpochTarget,
    removal_policy: ConsensusNodeRemovalPolicy,
    epoch: Arc<Epoch>,
}

impl ValidatedViewCandidate {
    pub(super) fn hash(&self) -> HashType {
        self.epoch.hash
    }

    pub(super) fn blocks(&self) -> &BTreeMap<HashType, Block> {
        &self.epoch.body.blocks
    }

    pub(super) fn check_vote(&self, vote: &ViewVote) -> Result<()> {
        if self.target != vote.epoch {
            return Err(BlossomError::InvalidEpochNonce);
        }
        if self.hash() != vote.candidate {
            return Err(BlossomError::InvalidBlockHash);
        }
        Ok(())
    }

    fn check_parent(&self, parent: &Epoch, policy: ConsensusNodeRemovalPolicy) -> Result<()> {
        if self.target != view_target(parent)
            || self.epoch.body.previous_nonce != Some(parent.body.nonce)
            || self.removal_policy != policy
        {
            return Err(BlossomError::InvalidEpochNonce);
        }
        Ok(())
    }
}

/// A verified commit quorum and its candidate retained by the signing state.
pub(super) struct DurableViewDecision {
    proof: ViewQuorum,
    candidate: ValidatedViewCandidate,
}

impl DurableViewDecision {
    pub(super) fn proof(&self) -> &ViewQuorum {
        &self.proof
    }

    pub(super) fn blocks(&self) -> &BTreeMap<HashType, Block> {
        self.candidate.blocks()
    }
}

/// The exact validated body with portable signatures verified against its parent.
pub(super) struct CertifiedViewEpoch {
    epoch: Epoch,
    removal_policy: ConsensusNodeRemovalPolicy,
}

impl CertifiedViewEpoch {
    pub(super) fn epoch(&self) -> &Epoch {
        &self.epoch
    }

    pub(super) fn check_parent(
        &self,
        parent: &Epoch,
        policy: ConsensusNodeRemovalPolicy,
    ) -> Result<()> {
        if self.epoch.body.group_id != parent.body.group_id
            || self.epoch.body.last_epoch != parent.hash
            || self.epoch.body.previous_nonce != Some(parent.body.nonce)
            || self.epoch.body.nonce != parent.body.nonce.new_next()
            || self.removal_policy != policy
        {
            return Err(BlossomError::InvalidEpochNonce);
        }
        Ok(())
    }
}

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
        let round = u8::from(
            committee.len()
                > parent
                    .body
                    .effective_consensus_parameters()
                    .quorum_size
                    .get(),
        );
        state.seed_prefill_dispatches_into_quorum(&target.last_epoch, target.nonce, round);
        let quorum = state.get_mut_quorum(&target.last_epoch, target.nonce, round);
        quorum.verify();
        let mut blocks = quorum.canonical_verified_blocks();
        blocks.retain(|_, block| {
            committee.contains(&block.body.validator)
                && block.body.nonce == target.nonce
                && block.body.last_epoch == target.last_epoch
                && self.check_view_writer_limits(block).is_ok()
        });
        Ok(blocks)
    }

    pub(super) fn verified_view_candidate(
        &self,
        target: &EpochTarget,
        blocks: BTreeMap<HashType, Block>,
    ) -> Result<ValidatedViewCandidate> {
        let state = self.inner.state.read().expect("state lock poisoned");
        let parent = self.verified_view_parent(&state, Some(target))?;
        if blocks.len() < view_quorum_size(parent.body.verifiers.len()) {
            return Err(BlossomError::FailedConsensus);
        }
        Ok(ValidatedViewCandidate {
            target: target.clone(),
            removal_policy: self.inner.consensus_node_removal_policy,
            epoch: Arc::new(self.build_view_candidate(parent, blocks)?),
        })
    }

    pub(super) fn check_view_candidate_anchor(
        &self,
        candidate: &ValidatedViewCandidate,
    ) -> Result<()> {
        let state = self.inner.state.read().expect("state lock poisoned");
        let parent = self.verified_view_parent(&state, Some(&candidate.target))?;
        candidate.check_parent(parent, self.inner.consensus_node_removal_policy)
    }

    pub(super) fn seal_verified_view_decision(
        &self,
        log: &mut VerifiedViewLog,
        proof: ViewQuorum,
        candidate: ValidatedViewCandidate,
    ) -> Result<DurableViewDecision> {
        candidate.check_vote(&proof.vote)?;
        if let Some(sealed) = log.local_decision()? {
            if sealed.proof.vote.candidate != proof.vote.candidate {
                return Err(BlossomError::FailedConsensus);
            }
            return self
                .restore_verified_view_decision(log)?
                .ok_or(BlossomError::FailedConsensus);
        }
        self.check_view_candidate_anchor(&candidate)?;
        let signer = self
            .inner
            .signer
            .as_ref()
            .ok_or(BlossomError::MissingSecretKey)?;
        log.seal_view_decision(&proof, candidate.blocks(), signer)?;
        Ok(DurableViewDecision { proof, candidate })
    }

    pub(super) fn restore_verified_view_decision(
        &self,
        log: &VerifiedViewLog,
    ) -> Result<Option<DurableViewDecision>> {
        let Some(sealed) = log.local_decision()? else {
            return Ok(None);
        };
        let proof = &sealed.proof;
        let candidate = self.verified_view_candidate(&proof.vote.epoch, sealed.blocks.clone())?;
        candidate.check_vote(&proof.vote)?;
        Ok(Some(DurableViewDecision {
            proof: proof.clone(),
            candidate,
        }))
    }

    pub(super) fn reserve_verified_view_commit(
        &self,
        decision: &DurableViewDecision,
    ) -> Result<Commit> {
        let target = &decision.candidate.target;
        self.ensure_epoch_signing_permitted(target)?;
        let state = self.inner.state.read().expect("state lock poisoned");
        let parent = self.verified_view_parent(&state, Some(target))?;
        decision
            .candidate
            .check_parent(parent, self.inner.consensus_node_removal_policy)?;
        let hash = decision.candidate.hash();
        let self_node = &state.self_node;
        if !parent.body.verifiers.contains_key(&self_node.public_key()) {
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
            if commit.body.epoch_hash != Some(hash) {
                return Err(BlossomError::FailedConsensus);
            }
            return Ok(commit);
        }
        let body = CommitBody {
            consensus: true,
            signature_tree_insert: None,
            epoch_hash: Some(hash),
            epoch_signature: Some(signer.sign(hash.as_ref())),
        };
        let header = self.signed_header_for_body(self_node, target, 0, MSGKey::Commit, &body)?;
        log.reserve(Commit { header, body })?
            .ok_or(BlossomError::FailedConsensus)
    }

    pub(super) fn verified_view_certificate(
        &self,
        decision: &DurableViewDecision,
        shares: &BTreeMap<PubKey, Signature>,
    ) -> Result<CertifiedViewEpoch> {
        let candidate = &decision.candidate;
        let state = self.inner.state.read().expect("state lock poisoned");
        let parent = self.verified_view_parent(&state, Some(&candidate.target))?;
        candidate.check_parent(parent, self.inner.consensus_node_removal_policy)?;
        let mut epoch = (*candidate.epoch).clone();
        epoch.signatures = shares
            .iter()
            .map(|(validator, signature)| {
                let index = parent
                    .body
                    .verifiers
                    .get_index_from_key(validator)
                    .ok_or(BlossomError::UnknownSender)?;
                Ok((index, signature.owned_signature()))
            })
            .collect::<Result<_>>()?;
        epoch.verify_certificate(parent)?;
        Ok(CertifiedViewEpoch {
            epoch,
            removal_policy: candidate.removal_policy,
        })
    }

    pub(super) fn install_verified_view_epoch(
        &self,
        certified: CertifiedViewEpoch,
        source: &'static str,
        view: Option<u64>,
    ) -> Result<bool> {
        if self.inner.bounded_verified_history.is_some()
            && self
                .epoch_by_nonce(certified.epoch.body.nonce)?
                .is_some_and(|stored| stored.hash == certified.epoch.hash)
        {
            return Ok(false);
        }
        let mut state = self.inner.state.write().expect("state lock poisoned");
        let parent = self.verified_view_parent(&state, None)?;
        let log = self.inner.verified_epoch_log.as_ref().ok_or_else(|| {
            BlossomError::InvalidConfiguration("verified views require a durable epoch log".into())
        })?;
        let policy = self.inner.consensus_node_removal_policy;
        if let Err(error) = certified.check_parent(parent, policy) {
            if state
                .epochchain
                .epochchain
                .iter()
                .any(|epoch| epoch.hash == certified.epoch.hash)
            {
                return Ok(false);
            }
            return Err(error);
        }
        let signers = if self.inner.telemetry.epoch_trace_enabled() {
            certified
                .epoch
                .signatures
                .keys()
                .filter_map(|index| parent.body.verifiers.get_key_from_index(*index).copied())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        verified_epochs::checked_record_length(
            &certified.epoch,
            self.inner.verified_epoch_size_limits.archive,
            0,
        )?;
        self.prepare_bounded_epoch_ingress(&mut state, 1)?;
        if self.inner.background_verified_storage.is_none() {
            log.lock()
                .map_err(|_| BlossomError::Io("verified epoch log lock poisoned".into()))?
                .append_certified_view(&state.epochchain.epochchain, &certified, policy)?;
        }
        state.epochchain.epochchain.push(certified.epoch);
        if let Some(epoch) = state.epochchain.epochchain.last() {
            self.trace_certificate_installed(epoch, source, view);
            if !signers.is_empty() {
                let target = EpochTarget {
                    group_id: epoch.body.group_id,
                    last_epoch: epoch.body.last_epoch,
                    nonce: epoch.body.nonce,
                };
                for voter in signers {
                    self.inner.telemetry.trace_epoch(
                        &target,
                        EpochTraceStage::QuorumVoteUsed,
                        |event| {
                            event.candidate = Some(epoch.hash);
                            event.view = view;
                            event.peer = Some(voter);
                            event.message = Some("certificate_installed");
                        },
                    );
                }
            }
        }
        drop(state);
        self.finish_certified_epoch_install()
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
        let two_quorums =
            self.inner.confirmed_only_signer.is_some() && count == capacity.saturating_mul(2);
        if self.inner.trust_mode != TrustMode::Verified
            || count == 0
            || (count > capacity && !two_quorums)
        {
            return Err(BlossomError::InvalidConfiguration(
                "verified views require a single quorum or two complete confirmed-only quorums"
                    .into(),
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
        for block in blocks.values() {
            self.check_view_writer_limits(block)?;
        }
        verify_candidate_blocks(parent, &blocks)?;
        let mut candidate =
            build_verified_epoch(parent, blocks, self.inner.consensus_node_removal_policy);
        // Borsh encodes each signature's validator index as a u64. Reserve
        // every committee share so a prepared candidate is always archivable.
        let signature_bytes = (std::mem::size_of::<u64>() + crate::crypto::SIGNATURE_LENGTH)
            .checked_mul(parent.body.verifiers.len())
            .ok_or_else(|| BlossomError::WireProtocol("epoch certificate size overflow".into()))?;
        verified_epochs::checked_record_length(
            &candidate,
            self.inner.verified_epoch_size_limits.archive,
            signature_bytes,
        )?;
        candidate.set_hash();
        Ok(candidate)
    }

    pub(super) fn check_scheduled_view_writer_limits(&self, block: &Block) -> Result<()> {
        if self.inner.verified_view_writer_limits_before.is_some() && self.uses_verified_views() {
            self.check_view_writer_limits(block)?;
        }
        Ok(())
    }

    fn check_view_writer_limits(&self, block: &Block) -> Result<()> {
        let (payload_limit, block_limit) = match self.inner.verified_view_writer_limits_before {
            Some((activation, payload, encoded)) if block.body.nonce < activation => {
                (Some(payload), Some(encoded))
            }
            _ => (
                self.inner.verified_view_writer_payload_limit,
                self.inner.verified_view_writer_block_byte_limit,
            ),
        };
        if let Some(limit) = payload_limit
            && !block_within_payload_limit(block, limit)
        {
            return Err(BlossomError::WireProtocol(format!(
                "verified view block exceeds the {limit}-byte writer payload limit"
            )));
        }
        if let Some(limit) = block_limit
            && !block_within_encoded_limit(block, limit)?
        {
            return Err(BlossomError::WireProtocol(format!(
                "verified view block exceeds the {limit}-byte writer block limit"
            )));
        }
        if let Some(validate) = self.inner.verified_view_writer_validation
            && let Some((activation, _, _)) = self.inner.verified_view_writer_limits_before
            && block.body.nonce >= activation
        {
            validate(block)?;
        }
        Ok(())
    }
}

fn block_within_payload_limit(block: &Block, limit: usize) -> bool {
    block
        .body
        .txs
        .iter()
        .try_fold(limit, |remaining, tx| {
            let payload_len = tx.payload_len();
            #[cfg(feature = "filtered-transactions")]
            let payload_len = payload_len.max(usize::try_from(tx.committed_payload_len()).ok()?);
            remaining.checked_sub(payload_len)
        })
        .is_some()
}

fn block_within_encoded_limit(block: &Block, limit: usize) -> Result<bool> {
    let remaining = limit.checked_sub(crate::wire::encoded_len(block)?);
    // Borsh uses the same fixed-size representation tag and payload length
    // prefix for full and tombstone transactions. Only the payload bytes differ.
    #[cfg(feature = "filtered-transactions")]
    let remaining = remaining.and_then(|remaining| {
        block.body.txs.iter().try_fold(remaining, |remaining, tx| {
            let committed = usize::try_from(tx.committed_payload_len()).ok()?;
            remaining.checked_sub(committed.saturating_sub(tx.payload_len()))
        })
    });
    Ok(remaining.is_some())
}

fn verify_candidate_blocks(parent: &Epoch, blocks: &BTreeMap<HashType, Block>) -> Result<()> {
    let expected_nonce = parent.body.nonce.new_next();
    let mut writers = BTreeSet::new();
    let mut checks = blocks.iter().map(|(hash, block)| {
        let context = if block.body.last_epoch != parent.hash {
            Err(BlossomError::InvalidBlockLastEpoch)
        } else if block.body.nonce != expected_nonce {
            Err(BlossomError::InvalidBlockNonce {
                expected: expected_nonce,
                actual: block.body.nonce,
            })
        } else if !parent.body.verifiers.contains_key(&block.body.validator) {
            Err(BlossomError::UnknownSender)
        } else if !writers.insert(block.body.validator) {
            Err(BlossomError::DuplicateBlock)
        } else {
            Ok(())
        };
        (hash, block, context)
    });
    let verify = |(hash, block, context): (&HashType, &Block, Result<()>)| {
        context?;
        block.verify_integrity_with_hash(*hash)
    };

    #[cfg(feature = "post-quantum")]
    if has_parallel_block_work(blocks)
        && let Some(pool) = crate::crypto::ml_dsa_verification_pool()
    {
        // Collect structural results in block order so an earlier integrity
        // failure still takes precedence over a later structural failure.
        let ordered = checks.collect::<Vec<_>>();
        return pool
            .install(|| {
                ordered
                    .into_par_iter()
                    .find_map_first(|input| verify(input).err())
            })
            .map_or(Ok(()), Err);
    }

    checks.try_for_each(verify)
}

#[cfg(feature = "post-quantum")]
const PARALLEL_VIEW_BLOCK_PAYLOAD_BYTES: usize = 256 * 1024;

#[cfg(feature = "post-quantum")]
fn has_parallel_block_work(blocks: &BTreeMap<HashType, Block>) -> bool {
    blocks
        .values()
        .filter(|block| {
            block
                .body
                .txs
                .iter()
                .map(crate::Transaction::payload_len)
                .fold(0, usize::saturating_add)
                >= PARALLEL_VIEW_BLOCK_PAYLOAD_BYTES
        })
        .take(2)
        .count()
        == 2
}

fn view_target(parent: &Epoch) -> EpochTarget {
    EpochTarget {
        group_id: parent.body.group_id,
        last_epoch: parent.hash,
        nonce: parent.body.nonce.new_next(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verified_view::ViewVotePhase;
    use crate::verified_view::envelope::{ViewEnvelope, view_proposer};
    use std::time::Duration;

    fn config(directory: &Path, identity: NodeIdentity) -> RuntimeConfig {
        RuntimeConfig::new(identity)
            .with_verified_vote_log_path(directory.join("vote.borsh"))
            .with_verified_epoch_log_path(directory.join("epochs"))
            .with_verified_view_log(directory.join("view.borsh"), Duration::from_secs(60))
    }

    #[test]
    fn background_archive_keeps_live_publication_independent_of_persistence() {
        let directory = tempfile::tempdir().unwrap();
        let epochs = directory.path().join("epochs");
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let window = NonZeroU64::new(4).unwrap();
        assert!(matches!(
            NodeRuntime::try_new(
                RuntimeConfig::new(identity.clone())
                    .with_verified_epoch_log_path(&epochs)
                    .with_background_verified_storage(window)
            ),
            Err(BlossomError::InvalidConfiguration(_))
        ));
        assert!(!epochs.exists());
        let runtime = NodeRuntime::try_new(
            RuntimeConfig::new(identity)
                .with_verified_epoch_log_path(&epochs)
                .with_confirmed_only_signing(
                    directory.path().join("activation"),
                    Duration::from_secs(60),
                    true,
                )
                .with_background_verified_storage(window),
        )
        .unwrap();
        let signer = runtime.inner.signer.as_ref().unwrap();
        let (target, committee) = runtime.verified_view_context().unwrap();
        let blocks_for = |target: &EpochTarget| {
            let mut block = Block::empty_with_nonce(target.nonce);
            block.body.last_epoch = target.last_epoch;
            block
                .body
                .txs
                .push(crate::Transaction::new(b"archive payload"));
            block.sign_with(signer);
            BTreeMap::from([(block.hash, block)])
        };
        let candidate = runtime
            .verified_view_candidate(&target, blocks_for(&target))
            .unwrap();
        let hash = candidate.hash();
        let vote = ViewVote {
            epoch: target.clone(),
            view: 0,
            candidate: hash,
        };
        let proof = ViewQuorum {
            signatures: BTreeMap::from([(
                signer.public_key(),
                vote.sign(ViewVotePhase::Commit, signer),
            )]),
            vote,
        };
        let mut journal = VerifiedViewLog::in_memory(
            &target,
            &committee,
            signer,
            crate::wire::DEFAULT_MAX_FRAME_SIZE,
        )
        .unwrap();
        let decision = runtime
            .seal_verified_view_decision(&mut journal, proof, candidate)
            .unwrap();
        let certified = runtime
            .verified_view_certificate(
                &decision,
                &BTreeMap::from([(signer.public_key(), signer.sign(hash.as_ref()))]),
            )
            .unwrap();
        let first = certified.epoch();
        let second_target = view_target(first);
        let mut second = build_verified_epoch(
            first,
            blocks_for(&second_target),
            runtime.inner.consensus_node_removal_policy,
        );
        second.set_hash();
        second
            .signatures
            .insert(0, signer.sign(second.hash.as_ref()));
        let expected_first = borsh::to_vec(&(1u16, first)).unwrap();
        let expected_second = borsh::to_vec(&(1u16, &second)).unwrap();
        let suffix = CertifiedEpochSuffix {
            version: CERTIFIED_EPOCH_SUFFIX_VERSION,
            group_id: target.group_id,
            anchor_hash: hash,
            anchor_nonce: target.nonce,
            epochs: vec![second],
        };
        let live = runtime.subscribe_epoch_commits();
        let archived = runtime.subscribe_verified_epoch_archive().unwrap();
        let archive_lock = runtime
            .inner
            .verified_epoch_log
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let (installed, completed) = std::sync::mpsc::channel();
        let worker_runtime = runtime.clone();
        let installer = std::thread::spawn(move || {
            let result = worker_runtime
                .install_verified_view_epoch(certified, "test", None)
                .and_then(|first| {
                    worker_runtime
                        .catch_up_certified_suffix(suffix)
                        .map(|second| (first, second))
                });
            installed.send(result).unwrap();
        });
        let installed_without_archive = completed.recv_timeout(Duration::from_secs(5));
        drop(archive_lock);
        installer.join().unwrap();
        assert_eq!(installed_without_archive.unwrap().unwrap(), (true, true));
        assert_eq!(*live.borrow(), second_target.nonce);
        assert_eq!(*archived.borrow(), Nonce::default());
        assert_eq!(
            runtime.verified_epoch_archive_nonce(),
            Some(Nonce::default())
        );

        let first_path = epochs.join(format!("{:020}.epoch", target.nonce.value()));
        let second_path = epochs.join(format!("{:020}.epoch", second_target.nonce.value()));
        assert!(!first_path.exists());
        assert!(!second_path.exists());
        fs::create_dir(&first_path).unwrap();
        assert!(runtime.flush_verified_epoch_archive().is_err());
        assert_eq!(*live.borrow(), second_target.nonce);
        assert_eq!(*archived.borrow(), Nonce::default());
        assert!(!second_path.exists());
        fs::remove_dir(&first_path).unwrap();

        assert!(runtime.flush_verified_epoch_archive().unwrap());
        assert_eq!(*archived.borrow(), target.nonce);
        assert_eq!(fs::read(first_path).unwrap(), expected_first);
        assert!(!second_path.exists());
        assert!(runtime.flush_verified_epoch_archive().unwrap());
        assert_eq!(*archived.borrow(), second_target.nonce);
        assert_eq!(fs::read(second_path).unwrap(), expected_second);
        assert!(!runtime.flush_verified_epoch_archive().unwrap());
    }

    #[test]
    fn verified_view_enforces_writer_limits_on_proposals_and_decisions() {
        assert_verified_view_writer_limit(b"efghi", &[], "writer payload limit");
        assert_verified_view_writer_limit(b"efgh", b"ab", "writer block limit");
    }

    fn assert_verified_view_writer_limit(
        extra_writer_payload: &[u8],
        extra_writer_state: &[u8],
        error: &str,
    ) {
        const PAYLOAD_LIMIT: usize = 8;
        let directory = tempfile::tempdir().unwrap();
        let writers: Vec<_> = (8000..8006)
            .map(|port| NodeIdentity::generate("tcp", "127.0.0.1", port))
            .collect();
        let parent = genesis_epoch(writers.iter().cloned());
        let committee = writers.iter().map(NodeIdentity::public_key).collect();
        let target = view_target(&parent);
        let proposer = view_proposer(&target, 0, &committee).unwrap();
        let identity = writers
            .iter()
            .find(|writer| writer.public_key() == proposer)
            .unwrap()
            .clone();
        let blocks: BTreeMap<_, _> = writers
            .iter()
            .enumerate()
            .map(|(index, writer)| {
                let mut block = Block::empty_with_nonce(target.nonce);
                block.body.last_epoch = target.last_epoch;
                block.body.txs = vec![
                    crate::Transaction::new(b"abcd"),
                    crate::Transaction::new(if index < 2 {
                        extra_writer_payload
                    } else {
                        b"efgh"
                    }),
                ];
                if index < 2 {
                    block.set_application_state(extra_writer_state).unwrap();
                }
                block.sign_with(&writer.signer().unwrap());
                (block.hash, block)
            })
            .collect();
        let legal_block = blocks
            .values()
            .find(|block| block.body.validator == writers[2].public_key())
            .unwrap();
        // Leave room for the payload-only case to exceed its own limit without
        // exceeding the block limit. The metadata-only case adds two bytes.
        let block_limit = crate::wire::encoded_len(legal_block).unwrap() + 1;
        let mut config = config(directory.path(), identity)
            .with_verified_view_writer_payload_limit(PAYLOAD_LIMIT)
            .with_verified_view_writer_block_byte_limit(block_limit);
        config.genesis = Some(parent.clone());
        let runtime = NodeRuntime::try_new(config).unwrap();
        {
            let mut state = runtime.inner.state.write().unwrap();
            let quorum = state.get_mut_quorum(&target.last_epoch, target.nonce, 0);
            for (hash, block) in &blocks {
                assert!(quorum.record_verified_block(*hash, block.clone()));
            }
        }
        let proposal = runtime
            .tick_verified_views()
            .unwrap()
            .into_iter()
            .find_map(|request| match request {
                WireRequest::VerifiedViews(messages) => {
                    messages.into_iter().find_map(|message| match message {
                        ViewEnvelope::Proposal(proposal) => Some(proposal),
                        _ => None,
                    })
                }
                _ => None,
            })
            .expect("four admissible writers form a proposal");
        assert_eq!(proposal.blocks.len(), 4);
        assert!(proposal.blocks.values().all(|block| {
            !writers[..2]
                .iter()
                .any(|writer| writer.public_key() == block.body.validator)
        }));

        let mut inadmissible = build_verified_epoch(
            &parent,
            blocks.clone(),
            runtime.inner.consensus_node_removal_policy,
        );
        inadmissible.set_hash();
        let vote = ViewVote {
            epoch: target,
            view: 0,
            candidate: inadmissible.hash,
        };
        let proof = ViewQuorum {
            signatures: writers
                .iter()
                .map(|writer| {
                    (
                        writer.public_key(),
                        vote.sign(ViewVotePhase::Commit, &writer.signer().unwrap()),
                    )
                })
                .collect(),
            vote,
        };
        assert!(matches!(
            runtime.receive_verified_views(vec![ViewEnvelope::Decision { proof, blocks }]),
            Err(BlossomError::WireProtocol(message)) if message.contains(error)
        ));
        assert_eq!(runtime.epochchain().epochchain.len(), 1);
    }

    #[test]
    #[cfg(feature = "filtered-transactions")]
    fn verified_view_writer_limits_charge_filtered_full_and_tombstone_equally() {
        let target = crate::Keypair::generate().public;
        let other = crate::Keypair::generate().public;
        let data = b"filtered payload";
        let mut block = Block::default();
        block.body.txs.push(
            crate::Transaction::filtered_full(
                HashType::default(),
                1,
                vec![target],
                data.as_slice(),
                crate::block::FilteredDeliveryPolicy::Gossip,
            )
            .unwrap(),
        );
        let tombstone = block.materialize_for(&other);
        let full_size = crate::wire::encoded_len(&block).unwrap();
        assert_eq!(
            crate::wire::encoded_len(&tombstone).unwrap() + data.len(),
            full_size
        );
        for block in [&block, &tombstone] {
            assert!(block_within_payload_limit(block, data.len()));
            assert!(!block_within_payload_limit(block, data.len() - 1));
            assert!(block_within_encoded_limit(block, full_size).unwrap());
            assert!(!block_within_encoded_limit(block, full_size - 1).unwrap());
        }
    }

    #[test]
    #[cfg(feature = "post-quantum")]
    fn large_verified_view_blocks_report_integrity_and_context_errors_in_block_order() {
        let keys = [crate::Keypair::generate(), crate::Keypair::generate()];
        let parent = genesis_epoch(
            keys.iter()
                .map(|key| NodeIdentity::new(key.public, None, "tcp", "127.0.0.1", 8080, false)),
        );
        let blocks = keys.iter().map(|key| {
            let mut block = Block::empty_with_nonce(parent.body.nonce.new_next());
            block.body.last_epoch = parent.hash;
            block.body.txs.push(crate::Transaction::new(
                vec![0; PARALLEL_VIEW_BLOCK_PAYLOAD_BYTES],
            ));
            block.sign_with(&key.signer());
            (block.hash, block)
        });
        let mut blocks = blocks.collect::<BTreeMap<_, _>>();
        assert!(has_parallel_block_work(&blocks));
        verify_candidate_blocks(&parent, &blocks).unwrap();

        let mut ordered = blocks.iter_mut();
        let (hash, first) = ordered.next().unwrap();
        first.signature = Signature::default();
        let first_error = first.verify_integrity_with_hash(*hash).unwrap_err();
        let (_, second) = ordered.next().unwrap();
        second.body.nonce = second.body.nonce.new_next();
        assert_eq!(verify_candidate_blocks(&parent, &blocks), Err(first_error));
    }

    #[test]
    fn verified_view_reuses_the_exact_durable_decision_and_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let runtime = NodeRuntime::try_new(config(directory.path(), identity.clone())).unwrap();
        let signer = runtime.inner.signer.as_ref().unwrap();
        let (target, committee) = runtime.verified_view_context().unwrap();
        let parent = runtime.epochchain().epochchain.pop().unwrap();
        let mut block = Block::empty_with_nonce(target.nonce);
        block.body.last_epoch = target.last_epoch;
        block
            .body
            .txs
            .push(crate::Transaction::new(b"verified view"));
        block.sign_with(signer);
        let blocks = BTreeMap::from([(block.hash, block)]);
        let candidate = runtime
            .verified_view_candidate(&target, blocks.clone())
            .unwrap();

        let mut invalid_blocks = blocks.clone();
        invalid_blocks.values_mut().next().unwrap().signature = Signature::default();
        assert!(
            runtime
                .verified_view_candidate(&target, invalid_blocks)
                .is_err()
        );

        let mut reference =
            build_verified_epoch(&parent, blocks, runtime.inner.consensus_node_removal_policy);
        reference.set_hash();
        assert_eq!(candidate.hash(), reference.hash);
        let vote = ViewVote {
            epoch: target.clone(),
            view: 0,
            candidate: reference.hash,
        };
        let mut journal = VerifiedViewLog::open(
            directory.path().join("view.borsh"),
            &target,
            &committee,
            signer,
            crate::wire::DEFAULT_MAX_FRAME_SIZE,
        )
        .unwrap();
        let invalid_proof = ViewQuorum {
            vote: vote.clone(),
            signatures: BTreeMap::from([(signer.public_key(), Signature::default())]),
        };
        assert!(
            runtime
                .seal_verified_view_decision(&mut journal, invalid_proof, candidate.clone())
                .is_err()
        );
        assert!(journal.local_decision().unwrap().is_none());

        let proof = ViewQuorum {
            signatures: BTreeMap::from([(
                signer.public_key(),
                vote.sign(ViewVotePhase::Commit, signer),
            )]),
            vote,
        };
        let decision = runtime
            .seal_verified_view_decision(&mut journal, proof.clone(), candidate)
            .unwrap();
        let first = runtime.reserve_verified_view_commit(&decision).unwrap();
        drop(journal);
        drop(runtime);

        let runtime = NodeRuntime::try_new(config(directory.path(), identity.clone())).unwrap();
        let signer = runtime.inner.signer.as_ref().unwrap();
        let journal = VerifiedViewLog::open(
            directory.path().join("view.borsh"),
            &target,
            &committee,
            signer,
            crate::wire::DEFAULT_MAX_FRAME_SIZE,
        )
        .unwrap();
        let decision = runtime
            .restore_verified_view_decision(&journal)
            .unwrap()
            .unwrap();
        assert_eq!(decision.proof(), &proof);
        let replay = runtime.reserve_verified_view_commit(&decision).unwrap();
        assert_eq!(
            borsh::to_vec(&first).unwrap(),
            borsh::to_vec(&replay).unwrap()
        );
        let signature = replay.body.epoch_signature.unwrap();
        let shares = BTreeMap::from([(replay.header.sender, signature.owned_signature())]);
        let invalid_shares = BTreeMap::from([(replay.header.sender, Signature::default())]);
        assert!(
            runtime
                .verified_view_certificate(&decision, &invalid_shares)
                .is_err()
        );
        let certified = runtime
            .verified_view_certificate(&decision, &shares)
            .unwrap();
        let duplicate = runtime
            .verified_view_certificate(&decision, &shares)
            .unwrap();
        let index = parent
            .body
            .verifiers
            .get_index_from_key(&replay.header.sender)
            .unwrap();
        reference.signatures.insert(index, signature);
        validate_certified_extension(
            &parent,
            &reference,
            runtime.inner.consensus_node_removal_policy,
        )
        .unwrap();
        let expected = borsh::to_vec(&reference).unwrap();
        assert_eq!(borsh::to_vec(certified.epoch()).unwrap(), expected);
        assert!(
            runtime
                .install_verified_view_epoch(certified, "test", None)
                .unwrap()
        );
        assert!(
            !runtime
                .install_verified_view_epoch(duplicate, "test", None)
                .unwrap()
        );
        assert!(matches!(
            runtime.reserve_verified_view_commit(&decision),
            Err(BlossomError::InvalidEpochNonce)
        ));
        drop(journal);
        drop(runtime);

        let runtime = NodeRuntime::try_new(config(directory.path(), identity)).unwrap();
        let stored = runtime.epochchain().epochchain.pop().unwrap();
        assert_eq!(borsh::to_vec(&stored).unwrap(), expected);
    }

    #[test]
    fn verified_view_writer_limits_change_at_the_configured_nonce() {
        let directory = tempfile::tempdir().unwrap();
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        fn validate_writer(block: &Block) -> Result<()> {
            if block.body.txs[0].payload_len() == 32 {
                return Err(BlossomError::WireProtocol("invalid writer payload".into()));
            }
            Ok(())
        }
        let runtime = NodeRuntime::try_new(
            config(directory.path(), identity)
                .with_verified_view_writer_payload_limit(128)
                .with_verified_view_writer_block_byte_limit(32 * 1024)
                .with_verified_view_writer_limits_before(Nonce::new(2), 32, 32 * 1024)
                .with_verified_view_writer_validation(validate_writer),
        )
        .unwrap();
        let block = |target: &EpochTarget, length| {
            let mut block = Block::empty_with_nonce(target.nonce);
            block.body.last_epoch = target.last_epoch;
            block
                .body
                .txs
                .push(crate::Transaction::new(vec![0x57; length]));
            block
        };
        let before = runtime.next_epoch_target().unwrap();
        assert_eq!(before.nonce, Nonce::new(1));
        assert!(runtime.submit_local_block(block(&before, 64)).is_err());
        runtime.submit_local_block(block(&before, 32)).unwrap();
        runtime.try_produce_dispatch(0).unwrap().unwrap();
        runtime.tick_verified_views().unwrap();

        let activation = runtime.next_epoch_target().unwrap();
        assert_eq!(activation.nonce, Nonce::new(2));
        assert!(matches!(
            runtime.submit_local_block(block(&activation, 32)),
            Err(BlossomError::WireProtocol(message)) if message == "invalid writer payload"
        ));
        runtime.submit_local_block(block(&activation, 64)).unwrap();
        runtime.try_produce_dispatch(0).unwrap().unwrap();
        runtime.tick_verified_views().unwrap();
        assert_eq!(
            *runtime.subscribe_epoch_commits().borrow(),
            activation.nonce
        );
    }

    #[test]
    fn verified_view_tick_builds_and_installs_a_local_candidate() {
        use crate::telemetry::{EpochTraceEvent, EpochTraceSink, EpochTraceStage};

        #[derive(Default)]
        struct Trace(Mutex<Vec<EpochTraceEvent>>);

        impl EpochTraceSink for Trace {
            fn record(&self, event: EpochTraceEvent) {
                self.0.lock().unwrap().push(event);
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let trace = Arc::new(Trace::default());
        let mut config = config(directory.path(), identity);
        config.telemetry = config.telemetry.with_epoch_trace_sink(trace.clone());
        let runtime = NodeRuntime::try_new(config).unwrap();
        let target = runtime.next_epoch_target().unwrap();
        let mut block = Block::empty_with_nonce(target.nonce);
        block.body.last_epoch = target.last_epoch;
        block
            .body
            .txs
            .push(crate::Transaction::new(b"local proposal"));
        runtime.submit_local_block(block).unwrap();
        assert!(runtime.try_produce_dispatch(0).unwrap().is_some());

        assert!(!runtime.tick_verified_views().unwrap().is_empty());
        let epochs = runtime.epochchain().epochchain;
        let [parent, committed] = epochs.as_slice() else {
            panic!("expected one committed epoch")
        };
        assert_eq!(committed.body.nonce, target.nonce);
        assert_eq!(committed.body.blocks.len(), 1);
        validate_certified_extension(
            parent,
            committed,
            runtime.inner.consensus_node_removal_policy,
        )
        .unwrap();
        assert_eq!(*runtime.subscribe_epoch_commits().borrow(), target.nonce);

        let observed = trace.0.lock().unwrap();
        let milestones = [
            EpochTraceStage::WriterAccepted,
            EpochTraceStage::CandidateValidation,
            EpochTraceStage::PrepareQuorum,
            EpochTraceStage::CommitQuorum,
            EpochTraceStage::PortableQuorum,
            EpochTraceStage::CertificateInstalled,
        ];
        let epochs = observed
            .iter()
            .filter(|event| milestones.contains(&event.stage))
            .collect::<Vec<_>>();
        assert_eq!(
            epochs.iter().map(|event| event.stage).collect::<Vec<_>>(),
            milestones
        );
        assert!(epochs.iter().all(|event| event.target == target));
        assert!(epochs.windows(2).all(|pair| pair[0].at <= pair[1].at));
        assert!(
            epochs[1]
                .started_at
                .is_some_and(|started| started <= epochs[1].at)
        );
        assert_eq!(epochs[0].message, Some("local_dispatch"));
        assert_eq!(epochs[5].candidate, Some(committed.hash));
        assert_eq!(epochs[5].message, Some("verified_view_tick"));
        let selected_block = observed
            .iter()
            .find(|event| event.stage == EpochTraceStage::CandidateBlockUsed)
            .unwrap();
        let (block_hash, block) = committed.body.blocks.first_key_value().unwrap();
        assert_eq!(selected_block.message_digest, Some(*block_hash));
        assert_eq!(selected_block.peer, Some(block.body.validator));
        assert_eq!(selected_block.candidate, Some(committed.hash));
        let used_votes = observed
            .iter()
            .filter(|event| event.stage == EpochTraceStage::QuorumVoteUsed)
            .collect::<Vec<_>>();
        assert_eq!(
            used_votes
                .iter()
                .map(|event| event.message.unwrap())
                .collect::<Vec<_>>(),
            ["prepare_quorum", "commit_quorum", "certificate_installed"]
        );
        assert!(
            used_votes
                .iter()
                .all(|event| event.peer == Some(block.body.validator)
                    && event.candidate == Some(committed.hash))
        );
    }
}
