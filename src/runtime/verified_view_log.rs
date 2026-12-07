//! Durable local signing state for a verified consensus view.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use borsh::{BorshDeserialize, BorshSerialize};

use super::{EpochTarget, snapshot};
use crate::block::Block;
use crate::crypto::{PubKey, SecretSigner, Signature};
use crate::error::{BlossomError, Result};
use crate::hash::HashType;
use crate::verified_view::envelope::{ViewEnvelope, ViewProposal};
use crate::verified_view::{ViewChangeReport, ViewQuorum, ViewVote, ViewVotePhase};

const VERSION: u16 = 2;
const FILE_DOMAIN: &[u8] = b"blossom/verified-view/signing-state/v2";

#[derive(BorshDeserialize, BorshSerialize, Clone, Debug, PartialEq, Eq)]
pub(super) struct SealedViewVote {
    pub(super) vote: ViewVote,
    pub(super) signature: Signature,
}

#[derive(BorshDeserialize, BorshSerialize, Clone)]
pub(super) struct SealedViewDecision {
    pub(super) proof: ViewQuorum,
    pub(super) blocks: BTreeMap<HashType, Block>,
}

#[derive(BorshDeserialize, BorshSerialize, Clone)]
struct ViewFile {
    version: u16,
    epoch: EpochTarget,
    committee: BTreeSet<PubKey>,
    view: u64,
    report: Option<ViewChangeReport>,
    prepare: Option<SealedViewVote>,
    prepare_proposal: Option<ViewProposal>,
    commit: Option<SealedViewVote>,
    prepared: Option<ViewQuorum>,
    prepared_proposal: Option<ViewProposal>,
    decision: Option<SealedViewDecision>,
}

impl ViewFile {
    fn new(epoch: &EpochTarget, committee: &BTreeSet<PubKey>) -> Self {
        Self {
            version: VERSION,
            epoch: epoch.clone(),
            committee: committee.clone(),
            view: 0,
            report: None,
            prepare: None,
            prepare_proposal: None,
            commit: None,
            prepared: None,
            prepared_proposal: None,
            decision: None,
        }
    }

    fn verify(&self, voter: &PubKey, max_candidate_bytes: usize) -> Result<()> {
        if self.version != VERSION || !self.committee.contains(voter) {
            return Err(log_error("record belongs to a different version or voter"));
        }
        match &self.report {
            Some(report) => report.verify(&self.epoch, self.view, voter, &self.committee)?,
            None if self.view == 0 => {}
            None => return Err(log_error("higher view is missing its sealed report")),
        }
        if let Some(prepared) = &self.prepared {
            prepared.verify(ViewVotePhase::Prepare, &self.epoch, &self.committee)?;
            if prepared.vote.view > self.view {
                return Err(log_error("prepared proof is ahead of the local view"));
            }
            if prepared.vote.view < self.view
                && self
                    .report
                    .as_ref()
                    .and_then(|report| report.prepared.as_ref())
                    != Some(prepared)
            {
                return Err(log_error(
                    "earlier prepared proof differs from the sealed report",
                ));
            }
        } else if self
            .report
            .as_ref()
            .is_some_and(|report| report.prepared.is_some())
        {
            return Err(log_error(
                "sealed report references a missing prepared proof",
            ));
        }
        let prepared_here = self
            .prepared
            .as_ref()
            .filter(|proof| proof.vote.view == self.view);
        for (phase, message) in [
            (ViewVotePhase::Prepare, &self.prepare),
            (ViewVotePhase::Commit, &self.commit),
        ] {
            let Some(message) = message else { continue };
            if message.vote.epoch != self.epoch || message.vote.view != self.view {
                return Err(log_error(
                    "sealed vote belongs to a different epoch or view",
                ));
            }
            if prepared_here.is_some_and(|proof| proof.vote != message.vote)
                || (phase == ViewVotePhase::Commit && prepared_here.is_none())
            {
                return Err(log_error("sealed vote conflicts with the prepared proof"));
            }
            message.vote.verify(phase, voter, &message.signature)?;
        }
        for (vote, proposal) in [
            (
                self.prepare.as_ref().map(|prepare| &prepare.vote),
                self.prepare_proposal.as_ref(),
            ),
            (
                self.prepared.as_ref().map(|proof| &proof.vote),
                self.prepared_proposal.as_ref(),
            ),
        ] {
            if vote != proposal.map(|proposal| &proposal.vote) {
                return Err(log_error(
                    "candidate proposal does not match its sealed vote",
                ));
            }
            if let Some(proposal) = proposal {
                verify_proposal(proposal, &self.epoch, &self.committee, max_candidate_bytes)?;
            }
        }
        if let Some(decision) = &self.decision {
            check_candidate_size(decision, max_candidate_bytes)?;
            decision
                .proof
                .verify(ViewVotePhase::Commit, &self.epoch, &self.committee)?;
        }
        Ok(())
    }
}

pub(super) struct VerifiedViewLog {
    durable: Option<DurableViewFile>,
    voter: PubKey,
    state: ViewFile,
    failed: bool,
    max_candidate_bytes: usize,
}

struct DurableViewFile {
    path: PathBuf,
    _exclusive: File,
}

impl DurableViewFile {
    fn lock(path: PathBuf, initialize: bool) -> Result<Option<(Self, bool)>> {
        let path = std::path::absolute(path).map_err(log_error)?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| log_error("path must end in a valid filename"))?;
        let parent = path
            .parent()
            .ok_or_else(|| log_error("missing parent directory"))?;
        let marker = parent.join(format!(".{name}.lock"));
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        let (exclusive, created_marker) = match options.open(&marker) {
            Ok(file) => (file, false),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                if !initialize && !path.try_exists().map_err(log_error)? {
                    return Ok(None);
                }
                create_parents(parent)?;
                match options.clone().create_new(true).open(&marker) {
                    Ok(file) => (file, true),
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                        (options.open(&marker).map_err(log_error)?, false)
                    }
                    Err(error) => return Err(log_error(error)),
                }
            }
            Err(error) => return Err(log_error(error)),
        };
        exclusive.try_lock().map_err(log_error)?;
        Ok(Some((
            Self {
                path,
                _exclusive: exclusive,
            },
            created_marker,
        )))
    }
}

impl VerifiedViewLog {
    pub(super) fn in_memory(
        epoch: &EpochTarget,
        committee: &BTreeSet<PubKey>,
        signer: &SecretSigner,
        max_candidate_bytes: usize,
    ) -> Result<Self> {
        let voter = signer.public_key();
        if !committee.contains(&voter) {
            return Err(BlossomError::UnknownSender);
        }
        Ok(Self {
            durable: None,
            voter,
            state: ViewFile::new(epoch, committee),
            failed: false,
            max_candidate_bytes,
        })
    }

    /// `epoch` and `committee` must come from the local durable certified head.
    pub(super) fn open(
        path: PathBuf,
        epoch: &EpochTarget,
        committee: &BTreeSet<PubKey>,
        signer: &SecretSigner,
        max_candidate_bytes: usize,
    ) -> Result<Self> {
        let voter = signer.public_key();
        if !committee.contains(&voter) {
            return Err(BlossomError::UnknownSender);
        }
        let (durable, created_marker) = DurableViewFile::lock(path, true)?
            .ok_or_else(|| log_error("could not initialize signing journal"))?;
        let state = if let Some(state) = read_state(&durable.path, &voter, max_candidate_bytes)? {
            state.verify(&voter, max_candidate_bytes)?;
            state
        } else {
            if !created_marker {
                return Err(log_error(
                    "signing journal is missing while its lock marker exists",
                ));
            }
            let state = ViewFile::new(epoch, committee);
            write_state(&durable.path, &state, signer, max_candidate_bytes)?;
            state
        };
        let mut log = Self {
            durable: Some(durable),
            voter,
            state,
            failed: false,
            max_candidate_bytes,
        };
        log.advance_epoch(epoch, committee, signer)?;
        Ok(log)
    }

    pub(super) fn restore_for_target(
        path: PathBuf,
        target: &EpochTarget,
        committee: &BTreeSet<PubKey>,
        voter: PubKey,
        max_candidate_bytes: usize,
    ) -> Result<Option<Self>> {
        let Some((durable, _)) = DurableViewFile::lock(path, false)? else {
            return Ok(None);
        };
        let state = read_state(&durable.path, &voter, max_candidate_bytes)?
            .ok_or_else(|| log_error("signing journal is missing while its lock marker exists"))?;
        if state.epoch != *target || state.committee != *committee {
            return Ok(None);
        }
        state.verify(&voter, max_candidate_bytes)?;
        Ok(Some(Self {
            durable: Some(durable),
            voter,
            state,
            failed: false,
            max_candidate_bytes,
        }))
    }

    pub(super) fn has_candidate_for_target(&self, target: &EpochTarget) -> Result<bool> {
        self.check_available()?;
        Ok(self.state.epoch == *target
            && (self.state.prepare_proposal.is_some()
                || self.state.prepared_proposal.is_some()
                || self.state.decision.is_some()))
    }

    /// Advance only to a target derived from a newer, already durable certified head.
    pub(super) fn advance_epoch(
        &mut self,
        epoch: &EpochTarget,
        committee: &BTreeSet<PubKey>,
        signer: &SecretSigner,
    ) -> Result<()> {
        self.check_signer(signer)?;
        if epoch.group_id != self.state.epoch.group_id || epoch.nonce < self.state.epoch.nonce {
            return Err(log_error(
                "certified head precedes the locally sealed epoch",
            ));
        }
        if epoch.nonce == self.state.epoch.nonce {
            if epoch != &self.state.epoch || committee != &self.state.committee {
                return Err(log_error(
                    "certified head differs from the locally sealed epoch",
                ));
            }
            return Ok(());
        }
        if !committee.contains(&self.voter) {
            return Err(BlossomError::UnknownSender);
        }
        self.replace(ViewFile::new(epoch, committee), signer)
    }

    pub(super) fn current_view(&self) -> Result<u64> {
        self.check_available()?;
        Ok(self.state.view)
    }

    pub(super) fn local_report(&self) -> Result<Option<&ViewChangeReport>> {
        self.check_available()?;
        Ok(self.state.report.as_ref())
    }

    pub(super) fn local_prepare(&self) -> Result<Option<&SealedViewVote>> {
        self.check_available()?;
        Ok(self.state.prepare.as_ref())
    }

    pub(super) fn local_commit(&self) -> Result<Option<&SealedViewVote>> {
        self.check_available()?;
        Ok(self.state.commit.as_ref())
    }

    pub(super) fn local_prepare_proposal(&self) -> Result<Option<&ViewProposal>> {
        self.check_available()?;
        Ok(self.state.prepare_proposal.as_ref())
    }

    pub(super) fn highest_prepared_proposal(&self) -> Result<Option<&ViewProposal>> {
        self.check_available()?;
        Ok(self.state.prepared_proposal.as_ref())
    }

    pub(super) fn local_decision(&self) -> Result<Option<&SealedViewDecision>> {
        self.check_available()?;
        Ok(self.state.decision.as_ref())
    }

    pub(super) fn enter_view(
        &mut self,
        view: u64,
        signer: &SecretSigner,
    ) -> Result<ViewChangeReport> {
        self.check_signer(signer)?;
        if view == 0 || view < self.state.view {
            return Err(log_error(
                "view-change request targets an older or initial view",
            ));
        }
        if view == self.state.view {
            return self
                .state
                .report
                .clone()
                .ok_or_else(|| log_error("missing local view report"));
        }
        let report =
            ViewChangeReport::sign(&self.state.epoch, view, self.state.prepared.clone(), signer);
        let mut next = self.state.clone();
        next.view = view;
        next.report = Some(report.clone());
        next.prepare = None;
        next.prepare_proposal = None;
        next.commit = None;
        self.replace(next, signer)?;
        Ok(report)
    }

    /// The caller has validated the blocks and derived the proposal's candidate hash.
    pub(super) fn seal_proposal_prepare(
        &mut self,
        proposal: &ViewProposal,
        signer: &SecretSigner,
    ) -> Result<SealedViewVote> {
        self.check_signer(signer)?;
        let vote = &proposal.vote;
        self.check_current_vote(vote)?;
        if let Some(existing) = &self.state.prepare {
            if &existing.vote != vote {
                return Err(log_error(
                    "a different prepare is already sealed for this view",
                ));
            }
            return Ok(existing.clone());
        }
        if self
            .state
            .prepared
            .as_ref()
            .is_some_and(|proof| proof.vote.view == self.state.view && &proof.vote != vote)
        {
            return Err(log_error(
                "prepare conflicts with the current prepared proof",
            ));
        }
        if self
            .state
            .decision
            .as_ref()
            .is_some_and(|decision| decision.proof.vote.candidate != vote.candidate)
        {
            return Err(log_error("prepare conflicts with the sealed decision"));
        }
        verify_proposal(
            proposal,
            &self.state.epoch,
            &self.state.committee,
            self.max_candidate_bytes,
        )?;
        let message = SealedViewVote {
            vote: vote.clone(),
            signature: vote.sign(ViewVotePhase::Prepare, signer),
        };
        let mut next = self.state.clone();
        next.prepare = Some(message.clone());
        next.prepare_proposal = Some(proposal.clone());
        self.replace(next, signer)?;
        Ok(message)
    }

    pub(super) fn seal_commit(
        &mut self,
        prepared: &ViewQuorum,
        signer: &SecretSigner,
    ) -> Result<SealedViewVote> {
        self.check_signer(signer)?;
        let vote = &prepared.vote;
        self.check_current_vote(vote)?;
        if let Some(existing) = &self.state.commit {
            if &existing.vote != vote {
                return Err(log_error(
                    "a different commit is already sealed for this view",
                ));
            }
            return Ok(existing.clone());
        }
        if self
            .state
            .prepare
            .as_ref()
            .is_some_and(|local| &local.vote != vote)
            || self
                .state
                .prepared
                .as_ref()
                .is_some_and(|proof| proof.vote.view == self.state.view && &proof.vote != vote)
            || self
                .state
                .decision
                .as_ref()
                .is_some_and(|decision| decision.proof.vote.candidate != vote.candidate)
        {
            return Err(log_error(
                "prepare certificate conflicts with an existing local lock",
            ));
        }
        prepared.verify(
            ViewVotePhase::Prepare,
            &self.state.epoch,
            &self.state.committee,
        )?;
        let proposal = self
            .state
            .prepare_proposal
            .as_ref()
            .filter(|proposal| &proposal.vote == vote)
            .ok_or_else(|| {
                log_error("prepare certificate is missing its sealed candidate proposal")
            })?;
        if self
            .state
            .prepared
            .as_ref()
            .is_none_or(|proof| &proof.vote != vote)
        {
            // The prepare QC must survive a crash before the commit signer runs.
            let mut next = self.state.clone();
            next.prepared = Some(prepared.clone());
            next.prepared_proposal = Some(proposal.clone());
            self.replace(next, signer)?;
        }
        let message = SealedViewVote {
            vote: vote.clone(),
            signature: vote.sign(ViewVotePhase::Commit, signer),
        };
        let mut next = self.state.clone();
        next.commit = Some(message.clone());
        self.replace(next, signer)?;
        Ok(message)
    }

    /// Persists candidate data before the caller reserves the portable finality signature.
    /// The caller must validate the blocks against the certified candidate hash first.
    pub(super) fn seal_view_decision(
        &mut self,
        decided: &ViewQuorum,
        blocks: &BTreeMap<HashType, Block>,
        signer: &SecretSigner,
    ) -> Result<&SealedViewDecision> {
        self.check_signer(signer)?;
        decided.verify(
            ViewVotePhase::Commit,
            &self.state.epoch,
            &self.state.committee,
        )?;
        if let Some(existing) = &self.state.decision {
            if existing.proof.vote.candidate != decided.vote.candidate {
                return Err(log_error(
                    "a different candidate is already decided for this epoch",
                ));
            }
        } else {
            check_candidate_size(&(decided, blocks), self.max_candidate_bytes)?;
            let mut next = self.state.clone();
            next.decision = Some(SealedViewDecision {
                proof: decided.clone(),
                blocks: blocks.clone(),
            });
            self.replace(next, signer)?;
        }
        self.state
            .decision
            .as_ref()
            .ok_or_else(|| log_error("missing sealed decision"))
    }

    fn check_current_vote(&self, vote: &ViewVote) -> Result<()> {
        if vote.epoch != self.state.epoch || vote.view != self.state.view {
            return Err(log_error("vote does not match the active epoch and view"));
        }
        Ok(())
    }

    fn check_available(&self) -> Result<()> {
        if self.failed {
            return Err(log_error("reopen the signing log after a storage failure"));
        }
        Ok(())
    }

    fn check_signer(&self, signer: &SecretSigner) -> Result<()> {
        self.check_available()?;
        if signer.public_key() != self.voter {
            return Err(BlossomError::KeyMismatch);
        }
        Ok(())
    }

    fn replace(&mut self, next: ViewFile, signer: &SecretSigner) -> Result<()> {
        if let Some(durable) = &self.durable
            && let Err(error) = write_state(&durable.path, &next, signer, self.max_candidate_bytes)
        {
            self.failed = true;
            return Err(error);
        }
        self.state = next;
        Ok(())
    }
}

fn create_parents(directory: &Path) -> Result<()> {
    let mut parents = Vec::new();
    for parent in directory.ancestors().skip(1) {
        parents.push(parent);
        if parent.try_exists().map_err(log_error)? {
            break;
        }
    }
    fs::create_dir_all(directory).map_err(log_error)?;
    for parent in parents.into_iter().rev() {
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(log_error)?;
    }
    Ok(())
}

fn read_state(path: &Path, voter: &PubKey, max_candidate_bytes: usize) -> Result<Option<ViewFile>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err(log_error("signing record is not a regular file")),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(log_error(error)),
    }
    let mut bytes = Vec::new();
    let file = File::open(path).map_err(log_error)?;
    // Active proposal, highest prepared proposal, decided candidate, and signing metadata.
    let limit = max_candidate_bytes * 4;
    (&file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(log_error)?;
    if bytes.len() > limit {
        return Err(log_error("signing record exceeds size limit"));
    }
    let mut payload = bytes.as_slice();
    let seal = Signature::deserialize(&mut payload).map_err(log_error)?;
    seal.verify(
        HashType::hash_slices([FILE_DOMAIN, payload]).as_ref(),
        voter,
    )?;
    let state = ViewFile::try_from_slice(payload).map_err(log_error)?;
    // A previous atomic write may have renamed the file before its directory
    // sync failed. Finish syncing before exposing the recovered signing state.
    file.sync_all().map_err(log_error)?;
    let parent = path
        .parent()
        .ok_or_else(|| log_error("missing parent directory"))?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(log_error)?;
    Ok(Some(state))
}

fn write_state(
    path: &Path,
    state: &ViewFile,
    signer: &SecretSigner,
    max_candidate_bytes: usize,
) -> Result<()> {
    let mut payload = Vec::new();
    state
        .serialize(&mut BoundedWriter {
            writer: &mut payload,
            remaining: (max_candidate_bytes * 4).saturating_sub(crate::crypto::SIGNATURE_LENGTH),
        })
        .map_err(log_error)?;
    let seal = signer.sign(HashType::hash_slices([FILE_DOMAIN, payload.as_slice()]).as_ref());
    snapshot::write_runtime_file_atomic(path, |writer| {
        seal.serialize(writer).map_err(log_error)?;
        writer.write_all(&payload).map_err(log_error)
    })
}

fn verify_proposal(
    proposal: &ViewProposal,
    epoch: &EpochTarget,
    committee: &BTreeSet<PubKey>,
    max_candidate_bytes: usize,
) -> Result<()> {
    check_candidate_size(proposal, max_candidate_bytes)?;
    ViewEnvelope::Proposal(proposal.clone()).verify(epoch, committee)
}

fn check_candidate_size(candidate: &impl BorshSerialize, max_candidate_bytes: usize) -> Result<()> {
    candidate
        .serialize(&mut BoundedWriter {
            writer: io::sink(),
            remaining: max_candidate_bytes,
        })
        .map_err(log_error)
}

struct BoundedWriter<W> {
    writer: W,
    remaining: usize,
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let remaining = self.remaining.checked_sub(bytes.len()).ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidData, "signing record exceeds size limit")
        })?;
        self.writer.write_all(bytes)?;
        self.remaining = remaining;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

fn log_error(error: impl std::fmt::Display) -> BlossomError {
    BlossomError::Io(format!("verified view log: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verified_view::ViewChangeCertificate;
    use crate::verified_view::envelope::view_proposer;
    use crate::{ConsensusGroupId, Keypair, Nonce, Transaction};

    struct Fixture {
        signers: Vec<SecretSigner>,
        committee: BTreeSet<PubKey>,
        epoch: EpochTarget,
    }

    impl Fixture {
        fn new() -> Self {
            let signers = (0..4)
                .map(|_| SecretSigner::new(&Keypair::generate().secret))
                .collect::<Vec<_>>();
            let committee = signers.iter().map(SecretSigner::public_key).collect();
            let epoch = EpochTarget {
                group_id: ConsensusGroupId::default(),
                last_epoch: HashType::hash(b"parent"),
                nonce: Nonce::new(1),
            };
            Self {
                signers,
                committee,
                epoch,
            }
        }

        fn signer(&self) -> &SecretSigner {
            &self.signers[0]
        }

        fn open(&self, path: &Path) -> VerifiedViewLog {
            VerifiedViewLog::open(
                path.to_path_buf(),
                &self.epoch,
                &self.committee,
                self.signer(),
                crate::wire::DEFAULT_MAX_FRAME_SIZE,
            )
            .unwrap()
        }

        fn vote(&self, view: u64, candidate: &[u8]) -> ViewVote {
            ViewVote {
                epoch: self.epoch.clone(),
                view,
                candidate: HashType::hash(candidate),
            }
        }

        fn qc(&self, phase: ViewVotePhase, vote: &ViewVote) -> ViewQuorum {
            let signatures = self.signers[..3]
                .iter()
                .map(|signer| (signer.public_key(), vote.sign(phase, signer)))
                .collect();
            ViewQuorum {
                vote: vote.clone(),
                signatures,
            }
        }

        fn proposal(&self, vote: &ViewVote, change: Option<ViewChangeCertificate>) -> ViewProposal {
            let proposer = view_proposer(&self.epoch, vote.view, &self.committee).unwrap();
            let signer = self
                .signers
                .iter()
                .find(|signer| signer.public_key() == proposer)
                .unwrap();
            let mut block = Block::empty_with_nonce(vote.epoch.nonce);
            block.body.last_epoch = self.epoch.last_epoch;
            block
                .body
                .txs
                .push(Transaction::new(vote.candidate.as_ref()));
            block.sign_with(signer);
            ViewProposal::sign(
                vote.clone(),
                BTreeMap::from([(block.hash, block)]),
                change,
                signer,
            )
            .unwrap()
        }

        fn change(
            &self,
            view: u64,
            reports: BTreeMap<PubKey, ViewChangeReport>,
        ) -> ViewChangeCertificate {
            ViewChangeCertificate {
                epoch: self.epoch.clone(),
                view,
                reports,
            }
        }
    }

    #[test]
    fn memory_view_replays_signed_phases_and_fences_conflicts() {
        let fixture = Fixture::new();
        let signer = fixture.signer();
        let mut log = VerifiedViewLog::in_memory(
            &fixture.epoch,
            &fixture.committee,
            signer,
            crate::wire::DEFAULT_MAX_FRAME_SIZE,
        )
        .unwrap();
        let vote = fixture.vote(0, b"candidate");
        let proposal = fixture.proposal(&vote, None);
        let prepare = log.seal_proposal_prepare(&proposal, signer).unwrap();
        assert_eq!(
            log.seal_proposal_prepare(&proposal, signer).unwrap(),
            prepare
        );
        let conflicting = fixture.proposal(&fixture.vote(0, b"other candidate"), None);
        assert!(log.seal_proposal_prepare(&conflicting, signer).is_err());
        let qc = fixture.qc(ViewVotePhase::Prepare, &vote);
        let commit = log.seal_commit(&qc, signer).unwrap();
        assert_eq!(log.seal_commit(&qc, signer).unwrap(), commit);
        assert_eq!(log.enter_view(1, signer).unwrap().prepared, Some(qc));
        assert!(log.seal_proposal_prepare(&proposal, signer).is_err());
        assert!(log.local_commit().unwrap().is_none());
    }

    #[test]
    fn replays_exact_messages_and_freezes_older_views() {
        let fixture = Fixture::new();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("epoch.view");
        let mut log = fixture.open(&path);
        let signer = fixture.signer();
        let vote = fixture.vote(0, b"a");
        let proposal = fixture.proposal(&vote, None);
        let proposal_bytes = borsh::to_vec(&proposal).unwrap();
        let qc = fixture.qc(ViewVotePhase::Prepare, &vote);
        assert!(log.seal_commit(&qc, signer).is_err());
        let prepare = log.seal_proposal_prepare(&proposal, signer).unwrap();
        let mut insufficient = qc.clone();
        insufficient.signatures.pop_first();
        assert!(log.seal_commit(&insufficient, signer).is_err());
        assert!(
            log.seal_view_decision(&qc, &proposal.blocks, signer)
                .is_err()
        );
        let commit = log.seal_commit(&qc, signer).unwrap();
        let decided = fixture.qc(ViewVotePhase::Commit, &vote);
        assert!(
            VerifiedViewLog::open(
                path.clone(),
                &fixture.epoch,
                &fixture.committee,
                signer,
                crate::wire::DEFAULT_MAX_FRAME_SIZE
            )
            .is_err()
        );
        drop(log);

        let mut reopened = fixture.open(&path);
        assert_eq!(reopened.local_prepare().unwrap(), Some(&prepare));
        assert_eq!(reopened.local_commit().unwrap(), Some(&commit));
        assert_eq!(
            borsh::to_vec(reopened.local_prepare_proposal().unwrap().unwrap()).unwrap(),
            proposal_bytes
        );
        assert_eq!(
            reopened.seal_proposal_prepare(&proposal, signer).unwrap(),
            prepare
        );
        assert_eq!(reopened.seal_commit(&qc, signer).unwrap(), commit);
        assert!(
            reopened
                .seal_proposal_prepare(&fixture.proposal(&fixture.vote(0, b"b"), None), signer)
                .is_err()
        );
        let report = reopened.enter_view(1, signer).unwrap();
        assert_eq!(report.prepared, Some(qc.clone()));
        assert!(reopened.seal_proposal_prepare(&proposal, signer).is_err());
        assert!(reopened.seal_commit(&qc, signer).is_err());
        let decision = reopened
            .seal_view_decision(&decided, &proposal.blocks, signer)
            .unwrap();
        assert_eq!(decision.proof, decided);
        let decision_bytes = borsh::to_vec(decision).unwrap();
        drop(reopened);

        let mut reopened = fixture.open(&path);
        assert_eq!(reopened.current_view().unwrap(), 1);
        assert_eq!(reopened.local_report().unwrap(), Some(&report));
        assert_eq!(reopened.enter_view(1, signer).unwrap(), report);
        assert!(reopened.local_prepare().unwrap().is_none());
        assert!(reopened.local_prepare_proposal().unwrap().is_none());
        assert!(reopened.local_commit().unwrap().is_none());
        assert_eq!(
            borsh::to_vec(reopened.highest_prepared_proposal().unwrap().unwrap()).unwrap(),
            proposal_bytes
        );
        assert_eq!(
            borsh::to_vec(reopened.local_decision().unwrap().unwrap()).unwrap(),
            decision_bytes
        );
        let mut reports: BTreeMap<_, _> = fixture.signers[1..3]
            .iter()
            .map(|peer| {
                (
                    peer.public_key(),
                    ViewChangeReport::sign(&fixture.epoch, 1, None, peer),
                )
            })
            .collect();
        reports.insert(signer.public_key(), report);
        let certificate = fixture.change(1, reports);
        let fresh = fixture.proposal(&fixture.vote(1, b"a"), Some(certificate.clone()));
        let mut missing_certificate = fresh.clone();
        missing_certificate.view_change = None;
        assert!(
            reopened
                .seal_proposal_prepare(&missing_certificate, signer)
                .is_err()
        );
        assert!(
            reopened
                .seal_proposal_prepare(
                    &fixture.proposal(&fixture.vote(1, b"b"), Some(certificate)),
                    signer
                )
                .is_err()
        );
        reopened.seal_proposal_prepare(&fresh, signer).unwrap();
    }

    #[test]
    fn carries_the_lock_across_a_crash_between_qc_and_commit_and_updates_it_only_on_qc() {
        let fixture = Fixture::new();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("epoch.view");
        let mut log = fixture.open(&path);
        let signer = fixture.signer();
        let first = fixture.qc(ViewVotePhase::Prepare, &fixture.vote(0, b"a"));
        let first_proposal = fixture.proposal(&first.vote, None);
        log.seal_proposal_prepare(&first_proposal, signer).unwrap();
        let mut interrupted = log.state.clone();
        interrupted.prepared = Some(first.clone());
        interrupted.prepared_proposal = Some(first_proposal.clone());
        log.replace(interrupted, signer).unwrap();
        drop(log);

        let mut reopened = fixture.open(&path);
        assert!(reopened.local_commit().unwrap().is_none());
        assert_eq!(
            reopened.enter_view(1, signer).unwrap().prepared,
            Some(first.clone())
        );
        let reports = fixture.signers[1..]
            .iter()
            .map(|peer| {
                (
                    peer.public_key(),
                    ViewChangeReport::sign(&fixture.epoch, 1, None, peer),
                )
            })
            .collect();
        let certificate = fixture.change(1, reports);
        let next = fixture.vote(1, b"b");
        let next_proposal = fixture.proposal(&next, Some(certificate));
        reopened
            .seal_proposal_prepare(&next_proposal, signer)
            .unwrap();
        assert_eq!(reopened.state.prepared, Some(first));
        assert_eq!(
            borsh::to_vec(reopened.highest_prepared_proposal().unwrap().unwrap()).unwrap(),
            borsh::to_vec(&first_proposal).unwrap()
        );
        let qc = fixture.qc(ViewVotePhase::Prepare, &next);
        reopened.seal_commit(&qc, signer).unwrap();
        assert_eq!(reopened.enter_view(2, signer).unwrap().prepared, Some(qc));
        assert!(reopened.local_prepare_proposal().unwrap().is_none());
        assert_eq!(
            borsh::to_vec(reopened.highest_prepared_proposal().unwrap().unwrap()).unwrap(),
            borsh::to_vec(&next_proposal).unwrap()
        );
    }

    #[test]
    fn lifetime_marker_blocks_initialization_after_journal_loss() {
        let fixture = Fixture::new();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("epoch.view");
        let marker = temp.path().join(".epoch.view.lock");
        let signer = fixture.signer();
        let restore = || {
            VerifiedViewLog::restore_for_target(
                path.clone(),
                &fixture.epoch,
                &fixture.committee,
                signer.public_key(),
                crate::wire::DEFAULT_MAX_FRAME_SIZE,
            )
        };
        assert!(restore().unwrap().is_none());
        assert!(!path.exists());
        assert!(!marker.exists());

        let mut log = fixture.open(&path);
        let vote = fixture.vote(0, b"retained candidate");
        let prepare = log
            .seal_proposal_prepare(&fixture.proposal(&vote, None), signer)
            .unwrap();
        drop(log);
        let original = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(marker.exists());

        let open = || {
            VerifiedViewLog::open(
                path.clone(),
                &fixture.epoch,
                &fixture.committee,
                signer,
                crate::wire::DEFAULT_MAX_FRAME_SIZE,
            )
        };
        for result in [restore().map(|_| ()), open().map(|_| ())] {
            assert!(matches!(
                result,
                Err(BlossomError::Io(message)) if message.contains("signing journal is missing")
            ));
        }
        assert!(!path.exists());
        assert!(marker.exists());

        fs::write(&path, original).unwrap();
        assert_eq!(
            restore().unwrap().unwrap().local_prepare().unwrap(),
            Some(&prepare)
        );
    }

    #[test]
    fn failed_write_blocks_messages_until_reopen() {
        let fixture = Fixture::new();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("epoch.view");
        let backup = temp.path().join("backup");
        let signer = fixture.signer();
        let mut log = fixture.open(&path);
        let vote = fixture.vote(0, b"a");
        let proposal = fixture.proposal(&vote, None);
        let prepare = log.seal_proposal_prepare(&proposal, signer).unwrap();
        fs::rename(&path, &backup).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(log.enter_view(1, signer).is_err());
        fs::remove_dir(&path).unwrap();
        fs::rename(&backup, &path).unwrap();
        assert!(log.current_view().is_err());
        assert!(log.local_report().is_err());
        assert!(log.local_prepare().is_err());
        assert!(log.local_commit().is_err());
        assert!(log.local_prepare_proposal().is_err());
        assert!(log.highest_prepared_proposal().is_err());
        assert!(log.local_decision().is_err());
        assert!(log.seal_proposal_prepare(&proposal, signer).is_err());
        drop(log);
        let mut reopened = fixture.open(&path);
        assert_eq!(reopened.local_prepare().unwrap(), Some(&prepare));
        assert!(reopened.enter_view(1, signer).is_ok());
    }

    #[test]
    fn rejects_stale_conflicting_and_corrupt_restart_inputs() {
        let fixture = Fixture::new();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("epoch.view");
        let signer = fixture.signer();
        let mut log = fixture.open(&path);
        let exact = EpochTarget {
            nonce: fixture.epoch.nonce.new_next(),
            last_epoch: HashType::hash(b"newly certified"),
            ..fixture.epoch.clone()
        };
        log.advance_epoch(
            &exact,
            &fixture.committee,
            signer,
            crate::wire::DEFAULT_MAX_FRAME_SIZE,
        )
        .unwrap();
        let mut mixed = log.state.clone();
        mixed.prepared = Some(fixture.qc(ViewVotePhase::Prepare, &fixture.vote(0, b"wrong epoch")));
        drop(log);
        let open = |target| {
            VerifiedViewLog::open(
                path.clone(),
                target,
                &fixture.committee,
                signer,
                crate::wire::DEFAULT_MAX_FRAME_SIZE,
            )
        };
        assert!(open(&fixture.epoch).is_err());
        let different = EpochTarget {
            last_epoch: HashType::hash(b"other chain"),
            ..exact.clone()
        };
        assert!(open(&different).is_err());
        let mut bytes = fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(open(&exact).is_err());
        write_state(&path, &mixed, signer, crate::wire::DEFAULT_MAX_FRAME_SIZE).unwrap();
        assert!(open(&exact).is_err());
    }

    #[test]
    fn verified_view_candidate_limit_supports_a_larger_durable_recovery() {
        let fixture = Fixture::new();
        let signer = fixture.signer();
        let vote = fixture.vote(0, b"large candidate");
        let mut proposal = fixture.proposal(&vote, None);
        let (_, mut writer_block) = proposal.blocks.pop_first().unwrap();
        writer_block.body.txs = vec![Transaction::new(vec![0x27; 33 * 1024 * 1024])];
        writer_block.sign_with(signer);
        proposal.blocks.insert(writer_block.hash, writer_block);

        let default = crate::wire::DEFAULT_MAX_FRAME_SIZE;
        let mut legacy =
            VerifiedViewLog::in_memory(&fixture.epoch, &fixture.committee, signer, default)
                .unwrap();
        assert!(legacy.seal_proposal_prepare(&proposal, signer).is_err());
        let mut memory =
            VerifiedViewLog::in_memory(&fixture.epoch, &fixture.committee, signer, 2 * default)
                .unwrap();
        assert_eq!(
            memory
                .seal_proposal_prepare(&proposal, signer)
                .unwrap()
                .vote,
            vote
        );

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("view.borsh");
        let open = |limit| {
            VerifiedViewLog::open(
                path.clone(),
                &fixture.epoch,
                &fixture.committee,
                signer,
                limit,
            )
        };
        let mut journal = open(2 * default).unwrap();
        journal.seal_proposal_prepare(&proposal, signer).unwrap();
        let prepared = fixture.qc(ViewVotePhase::Prepare, &vote);
        journal.seal_commit(&prepared, signer).unwrap();
        drop(journal);
        assert!(open(default).is_err());
        let restored = open(2 * default).unwrap();
        assert_eq!(restored.local_commit().unwrap().unwrap().vote, vote);
    }

    #[test]
    fn bounded_encoding_rejects_writes_before_exceeding_the_limit() {
        let mut encoded = Vec::new();
        let mut writer = BoundedWriter {
            writer: &mut encoded,
            remaining: 3,
        };
        writer.write_all(b"ab").unwrap();
        assert!(writer.write_all(b"cd").is_err());
        writer.write_all(b"c").unwrap();
        assert!(writer.write_all(b"d").is_err());
        assert_eq!(encoded, b"abc");
    }
}
