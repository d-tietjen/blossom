//! Authenticated network messages for verified single-round view changes.
//!
//! Envelope verification checks votes, proposal authority, and quorum proofs.
//! The runtime must verify each block's integrity and epoch context, require
//! unique eligible writers, and recompute the candidate hash from the blocks.

use std::collections::{BTreeMap, BTreeSet};

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use super::{ViewChangeCertificate, ViewChangeReport, ViewQuorum, ViewVote, ViewVotePhase};
use crate::block::Block;
use crate::blossom::Commit;
use crate::crypto::{PubKey, SecretSigner, Signature};
use crate::error::{BlossomError, Result};
use crate::hash::HashType;
use crate::messages::MSGKey;
use crate::runtime::EpochTarget;

/// Authenticated traffic for one attempt at committing an epoch.
#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone)]
pub enum ViewEnvelope {
    /// A validator reports its highest prepared certificate for a new view.
    ViewChange {
        /// Epoch under recovery.
        epoch: EpochTarget,
        /// New view requested by the reporter.
        view: u64,
        /// Validator that signed the report.
        reporter: PubKey,
        /// Signed report and any earlier prepared certificate.
        report: ViewChangeReport,
        /// Exact candidate data when the report carries a prepared certificate.
        prepared_blocks: Option<BTreeMap<HashType, Block>>,
    },
    /// The selected proposer supplies the exact candidate and its evidence.
    Proposal(ViewProposal),
    /// A validator acknowledges validated candidate data.
    Prepare {
        /// Exact candidate in the current view.
        vote: ViewVote,
        /// Validator that signed the vote.
        voter: PubKey,
        /// Prepare-phase signature over the vote.
        signature: Signature,
    },
    /// A validator acknowledges preparation of the candidate by a quorum.
    Commit {
        /// Exact candidate in the current view.
        vote: ViewVote,
        /// Validator that signed the vote.
        voter: PubKey,
        /// Commit-phase signature over the vote.
        signature: Signature,
    },
    /// A same-view commit quorum and the data needed to reconstruct its candidate.
    Decision {
        /// Commit votes over the same epoch, view, and candidate hash.
        proof: ViewQuorum,
        /// Blocks to validate against the proof. An empty map refers to a
        /// matching candidate already validated by the receiver.
        blocks: BTreeMap<HashType, Block>,
    },
    /// A portable epoch share produced after the runtime verifies a decision.
    Portable {
        /// Exact epoch of the portable share.
        epoch: EpochTarget,
        /// Existing Blossom final commit with an epoch hash signature.
        commit: Commit,
    },
}

impl ViewEnvelope {
    /// Epoch named by the statement or proof.
    pub fn epoch(&self) -> &EpochTarget {
        match self {
            Self::ViewChange { epoch, .. } | Self::Portable { epoch, .. } => epoch,
            Self::Proposal(proposal) => &proposal.vote.epoch,
            Self::Prepare { vote, .. } | Self::Commit { vote, .. } => &vote.epoch,
            Self::Decision { proof, .. } => &proof.vote.epoch,
        }
    }

    /// View named by the statement or proof.
    /// Portable epoch shares have no view number and return zero.
    pub fn view(&self) -> u64 {
        match self {
            Self::ViewChange { view, .. } => *view,
            Self::Proposal(proposal) => proposal.vote.view,
            Self::Prepare { vote, .. } | Self::Commit { vote, .. } => vote.view,
            Self::Decision { proof, .. } => proof.vote.view,
            Self::Portable { .. } => 0,
        }
    }

    /// Verifies the authenticated statement against the prior validator set.
    /// Blocks still require runtime validation. A portable share requires a
    /// matching valid decision before the runtime can count it.
    pub fn verify(&self, epoch: &EpochTarget, committee: &BTreeSet<PubKey>) -> Result<()> {
        if self.epoch() != epoch {
            return Err(BlossomError::InvalidEpochNonce);
        }
        match self {
            Self::ViewChange {
                view,
                reporter,
                report,
                prepared_blocks,
                ..
            } => {
                if prepared_blocks.is_some() != report.prepared.is_some() {
                    return Err(BlossomError::WireProtocol(
                        "view-change report and prepared blocks must be supplied together".into(),
                    ));
                }
                report.verify(epoch, *view, reporter, committee)
            }
            Self::Proposal(proposal) => proposal.verify(committee),
            Self::Prepare {
                vote,
                voter,
                signature,
            }
            | Self::Commit {
                vote,
                voter,
                signature,
            } => {
                if !committee.contains(voter) {
                    return Err(BlossomError::UnknownSender);
                }
                let phase = if matches!(self, Self::Prepare { .. }) {
                    ViewVotePhase::Prepare
                } else {
                    ViewVotePhase::Commit
                };
                vote.verify(phase, voter, signature)
            }
            Self::Decision { proof, .. } => proof.verify(ViewVotePhase::Commit, epoch, committee),
            Self::Portable { commit, .. } => verify_portable_share(commit, epoch, committee),
        }
    }
}

fn verify_portable_share(
    commit: &Commit,
    epoch: &EpochTarget,
    committee: &BTreeSet<PubKey>,
) -> Result<()> {
    let header = &commit.header;
    if header.last_epoch != epoch.last_epoch || header.nonce != epoch.nonce {
        return Err(BlossomError::InvalidEpochNonce);
    }
    if !committee.contains(&header.sender) {
        return Err(BlossomError::UnknownSender);
    }
    let body = &commit.body;
    let (Some(hash), Some(signature)) = (body.epoch_hash, &body.epoch_signature) else {
        return Err(BlossomError::FailedConsensus);
    };
    if header.round != 0 || !body.consensus || body.signature_tree_insert.is_some() {
        return Err(BlossomError::FailedConsensus);
    }
    header.verify_signature(MSGKey::Commit, body)?;
    signature.verify(hash.as_ref(), &header.sender)
}

/// A proposal from the deterministically selected validator for a view.
#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone)]
pub struct ViewProposal {
    /// Exact epoch, view, and candidate hash selected by the proposer.
    pub vote: ViewVote,
    /// Candidate data validated by the runtime against the signed candidate hash.
    pub blocks: BTreeMap<HashType, Block>,
    /// Required signed quorum reports for every view after the initial view.
    pub view_change: Option<ViewChangeCertificate>,
    /// Validator that signed the proposal.
    pub proposer: PubKey,
    /// Signature binding the statement to the supplied view-change certificate.
    pub signature: Signature,
}

impl ViewProposal {
    /// Signs the candidate statement and the exact view-change evidence.
    pub fn sign(
        vote: ViewVote,
        blocks: BTreeMap<HashType, Block>,
        view_change: Option<ViewChangeCertificate>,
        signer: &SecretSigner,
    ) -> Result<Self> {
        let signature = signer.sign(&proposal_signing_bytes(&vote, view_change.as_ref())?);
        Ok(Self {
            vote,
            blocks,
            view_change,
            proposer: signer.public_key(),
            signature,
        })
    }

    fn verify(&self, committee: &BTreeSet<PubKey>) -> Result<()> {
        if self.proposer != view_proposer(&self.vote.epoch, self.vote.view, committee)? {
            return Err(BlossomError::UnknownSender);
        }
        self.signature.verify(
            &proposal_signing_bytes(&self.vote, self.view_change.as_ref())?,
            &self.proposer,
        )?;
        if let Some(certificate) = &self.view_change
            && certificate
                .required_candidate(&self.vote.epoch, self.vote.view, committee)?
                .is_some_and(|candidate| candidate != self.vote.candidate)
        {
            return Err(BlossomError::FailedConsensus);
        }
        Ok(())
    }
}

/// Rotates across the sorted prior validator set by epoch nonce and view.
pub fn view_proposer(
    epoch: &EpochTarget,
    view: u64,
    committee: &BTreeSet<PubKey>,
) -> Result<PubKey> {
    if committee.is_empty() {
        return Err(BlossomError::FailedConsensus);
    }
    let index = (u128::from(epoch.nonce.value()) + u128::from(view)) % committee.len() as u128;
    committee
        .iter()
        .nth(index as usize)
        .copied()
        .ok_or(BlossomError::FailedConsensus)
}

fn proposal_signing_bytes(
    vote: &ViewVote,
    change: Option<&ViewChangeCertificate>,
) -> Result<Vec<u8>> {
    match (vote.view, change) {
        (0, Some(_)) => {
            return Err(BlossomError::WireProtocol(
                "initial view proposal includes a view-change certificate".into(),
            ));
        }
        (1.., None) => {
            return Err(BlossomError::WireProtocol(
                "recovery view proposal requires a view-change certificate".into(),
            ));
        }
        (1.., Some(certificate)) if certificate.reports.is_empty() => {
            return Err(BlossomError::FailedConsensus);
        }
        _ => {}
    }
    let mut bytes = b"blossom/verified-view/proposal/v1".to_vec();
    BorshSerialize::serialize(&(vote, change), &mut bytes)
        .map_err(|error| BlossomError::WireProtocol(format!("encode view proposal: {error}")))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blossom::{CommitBody, Header};
    use crate::{ConsensusGroupId, Keypair, Nonce, SecKey};

    #[test]
    fn recovery_proposal_preserves_the_prepared_candidate() {
        let signers: Vec<_> = (1..=4)
            .map(|seed| Keypair::from_secret(SecKey([seed; 32])).signer())
            .collect();
        let committee = signers.iter().map(SecretSigner::public_key).collect();
        let epoch = EpochTarget {
            group_id: ConsensusGroupId::default(),
            last_epoch: HashType::hash(b"committed epoch"),
            nonce: Nonce::new(1),
        };
        let candidate = HashType::hash(b"prepared candidate");
        let prepared_vote = ViewVote {
            epoch: epoch.clone(),
            view: 0,
            candidate,
        };
        let prepared = ViewQuorum {
            signatures: signers[..3]
                .iter()
                .map(|signer| {
                    (
                        signer.public_key(),
                        prepared_vote.sign(ViewVotePhase::Prepare, signer),
                    )
                })
                .collect(),
            vote: prepared_vote,
        };
        let mut block = Block::empty_with_nonce(epoch.nonce);
        block.body.last_epoch = epoch.last_epoch;
        block.sign_with(&signers[0]);
        let block_hash = block.hash;
        let change = ViewEnvelope::ViewChange {
            epoch: epoch.clone(),
            view: 1,
            reporter: signers[0].public_key(),
            report: ViewChangeReport::sign(&epoch, 1, Some(prepared.clone()), &signers[0]),
            prepared_blocks: Some(BTreeMap::from([(block_hash, block)])),
        };
        let wire = borsh::to_vec(&change).unwrap();
        let mut received = borsh::from_slice::<ViewEnvelope>(&wire).unwrap();
        received.verify(&epoch, &committee).unwrap();
        let ViewEnvelope::ViewChange {
            prepared_blocks, ..
        } = &mut received
        else {
            panic!("expected a view-change report");
        };
        prepared_blocks.take().unwrap()[&block_hash]
            .verify_integrity()
            .unwrap();
        assert!(matches!(
            received.verify(&epoch, &committee),
            Err(BlossomError::WireProtocol(_))
        ));

        let view_change = ViewChangeCertificate {
            epoch: epoch.clone(),
            view: 1,
            reports: signers[..3]
                .iter()
                .map(|signer| {
                    (
                        signer.public_key(),
                        ViewChangeReport::sign(&epoch, 1, Some(prepared.clone()), signer),
                    )
                })
                .collect(),
        };
        let proposer_key = view_proposer(&epoch, 1, &committee).unwrap();
        let proposer = signers
            .iter()
            .find(|signer| signer.public_key() == proposer_key)
            .unwrap();
        let vote = ViewVote {
            epoch: epoch.clone(),
            view: 1,
            candidate,
        };
        let proposal = ViewProposal::sign(
            vote.clone(),
            BTreeMap::new(),
            Some(view_change.clone()),
            proposer,
        )
        .unwrap();
        let envelope = ViewEnvelope::Proposal(proposal);
        let encoded = borsh::to_vec(&envelope).unwrap();
        let from_binary = borsh::from_slice::<ViewEnvelope>(&encoded).unwrap();
        let from_json =
            serde_json::from_str::<ViewEnvelope>(&serde_json::to_string(&envelope).unwrap())
                .unwrap();
        for received in [from_binary, from_json] {
            received.verify(&epoch, &committee).unwrap();
        }

        let mut changed_vote = vote;
        changed_vote.candidate = HashType::hash(b"different candidate");
        let changed =
            ViewProposal::sign(changed_vote, BTreeMap::new(), Some(view_change), proposer).unwrap();
        assert_eq!(
            ViewEnvelope::Proposal(changed).verify(&epoch, &committee),
            Err(BlossomError::FailedConsensus)
        );
    }

    #[test]
    fn portable_epoch_share_verifies_both_signatures() {
        let signer = Keypair::from_secret(SecKey([42; 32])).signer();
        let committee = BTreeSet::from([signer.public_key()]);
        let epoch = EpochTarget {
            group_id: ConsensusGroupId::default(),
            last_epoch: HashType::hash(b"committed epoch"),
            nonce: Nonce::new(1),
        };
        let hash = HashType::hash(b"decided candidate");
        let sign_share = |signed_hash: HashType| {
            let body = CommitBody {
                consensus: true,
                signature_tree_insert: None,
                epoch_hash: Some(hash),
                epoch_signature: Some(signer.sign(signed_hash.as_ref())),
            };
            let mut header = Header {
                sender: signer.public_key(),
                last_epoch: epoch.last_epoch,
                nonce: epoch.nonce,
                round: 0,
                signature: Signature::default(),
            };
            header.signature = signer.sign(header.signature_hash(MSGKey::Commit, &body).as_ref());
            ViewEnvelope::Portable {
                epoch: epoch.clone(),
                commit: Commit { header, body },
            }
        };
        let wire = borsh::to_vec(&sign_share(hash)).unwrap();
        borsh::from_slice::<ViewEnvelope>(&wire)
            .unwrap()
            .verify(&epoch, &committee)
            .unwrap();
        assert_eq!(
            sign_share(HashType::hash(b"different epoch")).verify(&epoch, &committee),
            Err(BlossomError::SignatureError)
        );
    }
}
