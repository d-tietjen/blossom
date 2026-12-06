//! Vote and view-change statements for verified single-round consensus.

pub mod envelope;

use std::collections::{BTreeMap, BTreeSet};

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::algorithm::supermajority_count;
use crate::crypto::{PubKey, SecretSigner, Signature, verify_batch};
use crate::error::{BlossomError, Result};
use crate::hash::HashType;
use crate::runtime::EpochTarget;

/// The authenticated statement a validator signs in a recovery view.
#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ViewVote {
    /// Group, parent hash and epoch nonce.
    pub epoch: EpochTarget,
    /// Consensus attempt within the epoch. View zero is the initial attempt.
    pub view: u64,
    /// Hash of the exact candidate epoch, independent of the view number.
    pub candidate: HashType,
}

/// Protocol stage associated with a vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewVotePhase {
    /// Acknowledges the selected candidate and validated block bytes.
    Prepare,
    /// Acknowledges the candidate after validating a prepare certificate.
    Commit,
}

impl ViewVote {
    fn signing_bytes(&self, phase: ViewVotePhase) -> Vec<u8> {
        let domain: &[u8] = match phase {
            ViewVotePhase::Prepare => b"blossom/verified-view/prepare/v1",
            ViewVotePhase::Commit => b"blossom/verified-view/commit/v1",
        };
        let mut bytes = domain.to_vec();
        bytes.extend_from_slice(self.epoch.group_id.as_ref());
        bytes.extend_from_slice(self.epoch.last_epoch.as_ref());
        bytes.extend_from_slice(&self.epoch.nonce.to_le_bytes());
        bytes.extend_from_slice(&self.view.to_le_bytes());
        bytes.extend_from_slice(self.candidate.as_ref());
        bytes
    }

    /// Signs this exact epoch, view, candidate and phase.
    pub fn sign(&self, phase: ViewVotePhase, signer: &SecretSigner) -> Signature {
        signer.sign(&self.signing_bytes(phase))
    }

    /// Checks one validator's signature over this statement.
    pub fn verify(
        &self,
        phase: ViewVotePhase,
        signer: &PubKey,
        signature: &Signature,
    ) -> Result<()> {
        signature.verify(&self.signing_bytes(phase), signer)
    }
}

/// One-phase quorum certificate. Every signature covers the same exact vote.
#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ViewQuorum {
    /// Statement shared by all the votes.
    pub vote: ViewVote,
    /// Distinct signatures keyed by the epoch's validator identities.
    pub signatures: BTreeMap<PubKey, Signature>,
}

impl ViewQuorum {
    /// Verifies an at-least-two-thirds quorum in the specified phase and epoch.
    pub fn verify(
        &self,
        phase: ViewVotePhase,
        epoch: &EpochTarget,
        committee: &BTreeSet<PubKey>,
    ) -> Result<()> {
        if &self.vote.epoch != epoch {
            return Err(BlossomError::InvalidEpochNonce);
        }
        require_quorum(committee.len(), self.signatures.len())?;
        if self.signatures.keys().any(|key| !committee.contains(key)) {
            return Err(BlossomError::UnknownSender);
        }
        let message = self.vote.signing_bytes(phase);
        let messages = vec![message.as_slice(); self.signatures.len()];
        let (keys, signatures): (Vec<_>, Vec<_>) = self
            .signatures
            .iter()
            .map(|(key, signature)| (*key, signature.owned_signature()))
            .unzip();
        verify_batch(&messages, &signatures, &keys)
    }
}

/// Signed report for entering a higher view. The local voter must durably
/// stop voting in lower views before releasing this report.
#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ViewChangeReport {
    /// Highest locally prepared certificate, if there is one.
    pub prepared: Option<ViewQuorum>,
    /// Signature binding the new view to the reported lock.
    pub signature: Signature,
}

impl ViewChangeReport {
    /// Signs the report for the given epoch and new view.
    pub fn sign(
        epoch: &EpochTarget,
        view: u64,
        prepared: Option<ViewQuorum>,
        signer: &SecretSigner,
    ) -> Self {
        let signature = signer.sign(&change_signing_bytes(epoch, view, prepared.as_ref()));
        Self {
            prepared,
            signature,
        }
    }

    /// Validates the report and any prepare certificate it carries.
    pub fn verify(
        &self,
        epoch: &EpochTarget,
        view: u64,
        signer: &PubKey,
        committee: &BTreeSet<PubKey>,
    ) -> Result<()> {
        if !committee.contains(signer) {
            return Err(BlossomError::UnknownSender);
        }
        if view == 0
            || self
                .prepared
                .as_ref()
                .is_some_and(|proof| proof.vote.view >= view)
        {
            return Err(BlossomError::WireProtocol(
                "view-change report must carry an earlier prepared view".into(),
            ));
        }
        self.signature.verify(
            &change_signing_bytes(epoch, view, self.prepared.as_ref()),
            signer,
        )?;
        if let Some(prepared) = &self.prepared {
            prepared.verify(ViewVotePhase::Prepare, epoch, committee)?;
        }
        Ok(())
    }
}

/// A quorum of signed reports authorizing entry to a higher view.
#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ViewChangeCertificate {
    /// Target epoch shared by the reports.
    pub epoch: EpochTarget,
    /// New view authorized by the reports.
    pub view: u64,
    /// Distinct signed reports from the previous epoch's validator set.
    pub reports: BTreeMap<PubKey, ViewChangeReport>,
}

impl ViewChangeCertificate {
    /// Verifies the reports and returns the candidate the new proposer must
    /// preserve. The proposer may select a fresh candidate only if this
    /// returns `None`.
    pub fn required_candidate(
        &self,
        epoch: &EpochTarget,
        view: u64,
        committee: &BTreeSet<PubKey>,
    ) -> Result<Option<HashType>> {
        if &self.epoch != epoch {
            return Err(BlossomError::InvalidEpochNonce);
        }
        if self.view != view {
            return Err(BlossomError::WireProtocol(
                "view-change certificate targets a different view".into(),
            ));
        }
        require_quorum(committee.len(), self.reports.len())?;
        let mut candidates_by_view = BTreeMap::new();
        for (key, report) in &self.reports {
            report.verify(epoch, view, key, committee)?;
            if let Some(prepared) = &report.prepared {
                let vote = &prepared.vote;
                if candidates_by_view
                    .insert(vote.view, vote.candidate)
                    .is_some_and(|existing| existing != vote.candidate)
                {
                    return Err(BlossomError::FailedConsensus);
                }
            }
        }
        Ok(candidates_by_view
            .last_key_value()
            .map(|(_, candidate)| *candidate))
    }
}

/// The at-least-two-thirds threshold under fewer than one-third Byzantine
/// validators. A six-validator committee requires four.
pub fn view_quorum_size(committee_size: usize) -> usize {
    supermajority_count(committee_size)
}

fn require_quorum(committee_size: usize, count: usize) -> Result<()> {
    if committee_size == 0 || count < view_quorum_size(committee_size) || count > committee_size {
        return Err(BlossomError::FailedConsensus);
    }
    Ok(())
}

fn change_signing_bytes(epoch: &EpochTarget, view: u64, prepared: Option<&ViewQuorum>) -> Vec<u8> {
    let mut bytes = b"blossom/verified-view/change/v1".to_vec();
    bytes.extend_from_slice(epoch.group_id.as_ref());
    bytes.extend_from_slice(epoch.last_epoch.as_ref());
    bytes.extend_from_slice(&epoch.nonce.to_le_bytes());
    bytes.extend_from_slice(&view.to_le_bytes());
    if let Some(prepared) = prepared {
        bytes.push(1);
        bytes.extend_from_slice(&prepared.vote.view.to_le_bytes());
        bytes.extend_from_slice(prepared.vote.candidate.as_ref());
    } else {
        bytes.push(0);
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConsensusGroupId, Keypair, Nonce};

    #[test]
    fn highest_prepared_candidate_survives_view_change() {
        let signers = (0..6)
            .map(|_| SecretSigner::new(&Keypair::generate().secret))
            .collect::<Vec<_>>();
        let committee = signers.iter().map(SecretSigner::public_key).collect();
        let epoch = EpochTarget {
            group_id: ConsensusGroupId::default(),
            last_epoch: HashType::hash(b"parent"),
            nonce: Nonce::new(1),
        };
        let prepared = |view, candidate| {
            let vote = ViewVote {
                epoch: epoch.clone(),
                view,
                candidate: HashType::hash(candidate),
            };
            let signatures = signers[..4]
                .iter()
                .map(|signer| {
                    (
                        signer.public_key(),
                        vote.sign(ViewVotePhase::Prepare, signer),
                    )
                })
                .collect();
            ViewQuorum { vote, signatures }
        };
        let older = prepared(1, b"first");
        let latest = prepared(2, b"second");
        latest
            .verify(ViewVotePhase::Prepare, &epoch, &committee)
            .unwrap();
        let mut short = latest.clone();
        assert!(short.signatures.pop_first().is_some());
        assert!(
            short
                .verify(ViewVotePhase::Prepare, &epoch, &committee)
                .is_err()
        );
        assert!(
            latest
                .verify(ViewVotePhase::Commit, &epoch, &committee)
                .is_err()
        );
        let mut commit = ViewQuorum {
            vote: latest.vote.clone(),
            signatures: signers[..4]
                .iter()
                .map(|signer| {
                    (
                        signer.public_key(),
                        latest.vote.sign(ViewVotePhase::Commit, signer),
                    )
                })
                .collect(),
        };
        commit
            .verify(ViewVotePhase::Commit, &epoch, &committee)
            .unwrap();
        assert!(commit.signatures.pop_first().is_some());
        assert!(
            commit
                .verify(ViewVotePhase::Commit, &epoch, &committee)
                .is_err()
        );
        let latest_hash = latest.vote.candidate;
        let reports = signers[..4]
            .iter()
            .zip([Some(older), None, Some(latest), None])
            .map(|(signer, proof)| {
                (
                    signer.public_key(),
                    ViewChangeReport::sign(&epoch, 3, proof, signer),
                )
            })
            .collect();
        let mut certificate = ViewChangeCertificate {
            epoch: epoch.clone(),
            view: 3,
            reports,
        };
        assert_eq!(
            certificate
                .required_candidate(&epoch, 3, &committee)
                .unwrap(),
            Some(latest_hash)
        );
        assert!(
            certificate
                .required_candidate(&epoch, 4, &committee)
                .is_err()
        );
        assert!(certificate.reports.pop_first().is_some());
        assert!(
            certificate
                .required_candidate(&epoch, 3, &committee)
                .is_err()
        );
    }
}
