//! Roster-wide verified consensus with authenticated view changes.

use std::collections::btree_map::Entry;
use std::time::{Duration, Instant};

use super::*;
use crate::telemetry::EpochTraceStage;
use crate::verified_view::envelope::{ViewEnvelope, ViewProposal, view_proposer};
use crate::verified_view::{
    ViewChangeCertificate, ViewChangeReport, ViewQuorum, ViewVote, view_quorum_size,
};
use crate::wire::{
    FRAME_PREFIX_BYTES, configured_max_frame_size, encoded_len, wire_request_framed_len,
};
use verified_view_commit::{DurableViewDecision, ValidatedViewCandidate};
use verified_view_log::VerifiedViewLog;

type PortableQuorum = (EpochTarget, HashType);

impl NodeRuntime {
    pub(crate) fn uses_verified_views(&self) -> bool {
        self.inner.verified_views.is_some()
    }

    pub(crate) fn verified_view_services(&self, target: &EpochTarget) -> Result<Vec<Service>> {
        let (current, committee) = self.verified_view_context()?;
        if &current != target {
            return Err(BlossomError::InvalidEpochNonce);
        }
        let self_key = self.self_node().public_key();
        let address_book = self
            .inner
            .address_book
            .read()
            .expect("address book lock poisoned");
        Ok(committee
            .into_iter()
            .filter(|key| *key != self_key)
            .filter_map(|key| {
                address_book
                    .service_for(ServiceKind::Consensus, &key)
                    .cloned()
            })
            .collect())
    }

    pub(crate) fn has_verified_view_work_for_target(&self, target: &EpochTarget) -> Result<bool> {
        let Some(service) = &self.inner.verified_views else {
            return Ok(false);
        };
        if !self.can_sign_epoch_target(target)? {
            return Ok(false);
        }
        service
            .lock()
            .map_err(view_lock_error)?
            .has_work_for_target(self, target)
    }

    #[cfg(test)]
    pub(crate) fn tick_verified_views(&self) -> Result<Vec<WireRequest>> {
        self.tick_verified_views_for_target(&self.next_epoch_target()?)
    }

    pub(crate) fn tick_verified_views_for_target(
        &self,
        target: &EpochTarget,
    ) -> Result<Vec<WireRequest>> {
        let round = self.current_consensus_round()?;
        let span = self.start_telemetry_span(self.target_telemetry_meta(
            "verification",
            "verified_view_tick",
            target,
            Some(round),
            None,
            Some("VerifiedViews"),
        ));
        let result = self.verified_view_requests(target);
        self.finish_telemetry_span(span, &result);
        result
    }

    fn verified_view_requests(&self, target: &EpochTarget) -> Result<Vec<WireRequest>> {
        let state = self
            .inner
            .verified_views
            .as_ref()
            .ok_or_else(view_disabled)?;
        let outgoing = state
            .lock()
            .map_err(view_lock_error)?
            .consensus(self)?
            .tick(self, target)?;
        split_view_requests(outgoing, view_payload_limit())
    }

    pub(crate) fn subscribe_verified_portable_quorum(
        &self,
    ) -> Result<watch::Receiver<Option<PortableQuorum>>> {
        let service = self
            .inner
            .verified_views
            .as_ref()
            .ok_or_else(view_disabled)?;
        Ok(service
            .lock()
            .map_err(view_lock_error)?
            .portable_quorum
            .subscribe())
    }

    pub(crate) fn try_finish_verified_portable(
        &self,
        target: &EpochTarget,
        candidate: HashType,
    ) -> Result<bool> {
        let service = self
            .inner
            .verified_views
            .as_ref()
            .ok_or_else(view_disabled)?;
        let service = service.lock().map_err(view_lock_error)?;
        if !self.can_sign_epoch_target(target)? {
            return Ok(false);
        }
        let Some(consensus) = service
            .consensus
            .as_ref()
            .filter(|state| &state.target == target)
        else {
            return Ok(false);
        };
        let Some(decision) = consensus
            .portable_decision_with_quorum()
            .filter(|decision| decision.proof().vote.candidate == candidate)
        else {
            return Ok(false);
        };
        match consensus.install_portable_certificate(self, decision, "verified_view_retry") {
            Err(BlossomError::InvalidEpochNonce) if self.next_epoch_target()? != *target => {
                Ok(false)
            }
            result => result,
        }
    }

    pub(crate) fn receive_verified_views(&self, envelopes: Vec<ViewEnvelope>) -> Result<bool> {
        if envelopes.is_empty() || envelopes.len() > 6 {
            return Err(BlossomError::WireProtocol(
                "invalid number of verified view messages".into(),
            ));
        }
        let state = self
            .inner
            .verified_views
            .as_ref()
            .ok_or_else(view_disabled)?;
        let mut state = state.lock().map_err(view_lock_error)?;
        let portable_quorum = state.portable_quorum.clone();
        let state = state.consensus(self)?;
        let mut advanced = false;
        for envelope in envelopes {
            let portable = matches!(&envelope, ViewEnvelope::Portable { .. });
            advanced |= state.receive(self, envelope)?;
            if portable && let Some(decision) = state.portable_decision_with_quorum() {
                let vote = &decision.proof().vote;
                portable_quorum.send_if_modified(|ready| {
                    if ready.as_ref().is_some_and(|(epoch, candidate)| {
                        epoch == &vote.epoch && *candidate == vote.candidate
                    }) {
                        return false;
                    }
                    *ready = Some((vote.epoch.clone(), vote.candidate));
                    true
                });
            }
        }
        Ok(advanced)
    }
}

pub(super) struct VerifiedViewService {
    path: Option<PathBuf>,
    timeout: Duration,
    proposal_grace: Duration,
    consensus: Option<VerifiedViewConsensus>,
    scanned_target: Option<EpochTarget>,
    portable_quorum: watch::Sender<Option<PortableQuorum>>,
}

impl VerifiedViewService {
    pub(super) fn new(path: Option<PathBuf>, timeout: Duration, proposal_grace: Duration) -> Self {
        Self {
            path,
            timeout,
            proposal_grace,
            consensus: None,
            scanned_target: None,
            portable_quorum: watch::channel(None).0,
        }
    }

    fn has_work_for_target(&mut self, runtime: &NodeRuntime, target: &EpochTarget) -> Result<bool> {
        if let Some(consensus) = &self.consensus {
            return consensus.log.has_candidate_for_target(target);
        }
        let Some(path) = &self.path else {
            return Ok(false);
        };
        if self.scanned_target.as_ref() == Some(target) {
            return Ok(false);
        }
        let (current, committee) = runtime.verified_view_context()?;
        if &current != target {
            return Ok(false);
        }
        let voter = runtime.self_node().public_key();
        let log = VerifiedViewLog::restore_for_target(
            path.clone(),
            target,
            &committee,
            voter,
            runtime.inner.verified_epoch_size_limits.candidate,
        )?;
        self.scanned_target = Some(current.clone());
        let Some(log) = log else {
            return Ok(false);
        };
        let has_work = log.has_candidate_for_target(target)?;
        self.consensus = Some(VerifiedViewConsensus::new(
            current,
            committee,
            log,
            self.timeout,
            self.proposal_grace,
        ));
        Ok(has_work)
    }

    fn consensus(&mut self, runtime: &NodeRuntime) -> Result<&mut VerifiedViewConsensus> {
        if self.consensus.is_none() {
            // A validator with a rolled-back epoch store can serve and catch up
            // without signing until its durable head reaches the signing log.
            let (target, committee) = runtime.verified_view_context()?;
            let signer = runtime
                .inner
                .signer
                .as_ref()
                .ok_or(BlossomError::MissingSecretKey)?;
            let limit = runtime.inner.verified_epoch_size_limits.candidate;
            let log = match &self.path {
                Some(path) => {
                    VerifiedViewLog::open(path.clone(), &target, &committee, signer, limit)?
                }
                None => VerifiedViewLog::in_memory(&target, &committee, signer, limit)?,
            };
            self.consensus = Some(VerifiedViewConsensus::new(
                target,
                committee,
                log,
                self.timeout,
                self.proposal_grace,
            ));
        }
        self.consensus.as_mut().ok_or(BlossomError::FailedConsensus)
    }
}

fn view_disabled() -> BlossomError {
    BlossomError::WireProtocol("verified views are not enabled for this group".into())
}

fn view_lock_error<T>(_: std::sync::PoisonError<T>) -> BlossomError {
    BlossomError::Io("verified view lock poisoned".into())
}

fn phase_deadline(timeout: Duration, view: u64) -> Instant {
    Instant::now() + timeout.saturating_mul(1 << view.min(6))
}

type Blocks = BTreeMap<HashType, Block>;
type Votes = BTreeMap<PubKey, (HashType, Signature)>;

struct ReportWithBlocks {
    report: ViewChangeReport,
    blocks: Option<Blocks>,
}

struct ValidatedViewProposal {
    proposal: ViewProposal,
    candidate: ValidatedViewCandidate,
}

pub(super) struct VerifiedViewConsensus {
    target: EpochTarget,
    committee: BTreeSet<PubKey>,
    log: VerifiedViewLog,
    timeout: Duration,
    deadline: Instant,
    proposal_grace: Duration,
    partial_writers_since: Option<Instant>,
    proposal: Option<ValidatedViewProposal>,
    reports: BTreeMap<u64, BTreeMap<PubKey, ReportWithBlocks>>,
    ahead_report_views: BTreeMap<PubKey, u64>,
    prepares: Votes,
    commits: Votes,
    portable: BTreeMap<PubKey, Signature>,
    decided: Option<DurableViewDecision>,
}

impl VerifiedViewConsensus {
    pub(super) fn new(
        target: EpochTarget,
        committee: BTreeSet<PubKey>,
        log: VerifiedViewLog,
        timeout: Duration,
        proposal_grace: Duration,
    ) -> Self {
        Self {
            target,
            committee,
            log,
            timeout,
            deadline: Instant::now() + timeout,
            proposal_grace,
            partial_writers_since: None,
            proposal: None,
            reports: BTreeMap::new(),
            ahead_report_views: BTreeMap::new(),
            prepares: BTreeMap::new(),
            commits: BTreeMap::new(),
            portable: BTreeMap::new(),
            decided: None,
        }
    }

    pub(super) fn receive(
        &mut self,
        runtime: &NodeRuntime,
        envelope: ViewEnvelope,
    ) -> Result<bool> {
        self.sync(runtime)?;
        runtime.ensure_epoch_signing_permitted(&self.target)?;
        let current = self.log.current_view()?;
        if envelope.epoch() != &self.target {
            return Err(BlossomError::InvalidEpochNonce);
        }
        if let ViewEnvelope::ViewChange { view, reporter, .. } = &envelope
            && *view > current.saturating_add(1)
        {
            if self.decided.is_some()
                || self
                    .ahead_report_views
                    .get(reporter)
                    .is_some_and(|previous| previous >= view)
            {
                return Ok(false);
            }
            envelope.verify(&self.target, &self.committee)?;
            // Use authenticated reports only to catch the local timer up.
            // Retain one view number per signer, without retaining prepared
            // blocks or counting these hints toward a proposal certificate.
            let reports = 1 + self
                .ahead_report_views
                .values()
                .filter(|known| *known == view)
                .count();
            if reports > byzantine_fault_bound(self.committee.len()) {
                self.enter(runtime, *view, "peer_reports")?;
                return Ok(true);
            }
            self.ahead_report_views.insert(*reporter, *view);
            return Ok(false);
        }
        match &envelope {
            ViewEnvelope::Decision { .. } | ViewEnvelope::Portable { .. } => {}
            ViewEnvelope::Proposal(_) | ViewEnvelope::ViewChange { .. }
                if (current..=current.saturating_add(1)).contains(&envelope.view()) => {}
            _ if envelope.view() == current => {}
            _ => return Ok(false),
        }
        envelope.verify(&self.target, &self.committee)?;
        let advanced = match envelope {
            ViewEnvelope::ViewChange {
                view,
                reporter,
                report,
                prepared_blocks,
                ..
            } => {
                if let (Some(prepared), Some(blocks)) = (&report.prepared, &prepared_blocks) {
                    self.candidate(
                        runtime,
                        &prepared.vote,
                        blocks.clone(),
                        "view_change_receive",
                    )?;
                }
                let reports = self.reports.entry(view).or_default();
                let fresh = if let Entry::Vacant(entry) = reports.entry(reporter) {
                    entry.insert(ReportWithBlocks {
                        report,
                        blocks: prepared_blocks,
                    });
                    true
                } else {
                    false
                };
                let faults = byzantine_fault_bound(self.committee.len());
                if reports.len() > faults && view > current && self.decided.is_none() {
                    self.enter(runtime, view, "peer_reports")?;
                    true
                } else {
                    fresh
                }
            }
            ViewEnvelope::Proposal(proposal) => {
                let fresh = self.decided.is_none()
                    && self
                        .proposal
                        .as_ref()
                        .is_none_or(|accepted| accepted.proposal.vote != proposal.vote);
                self.accept_proposal(runtime, proposal)?;
                fresh
            }
            ViewEnvelope::Prepare {
                vote,
                voter,
                signature,
            } => {
                if let Entry::Vacant(entry) = self.prepares.entry(voter) {
                    entry.insert((vote.candidate, signature));
                    trace_view_vote(runtime, &vote, voter, "view_prepare");
                    true
                } else {
                    false
                }
            }
            ViewEnvelope::Commit {
                vote,
                voter,
                signature,
            } => {
                if let Entry::Vacant(entry) = self.commits.entry(voter) {
                    entry.insert((vote.candidate, signature));
                    trace_view_vote(runtime, &vote, voter, "view_commit");
                    true
                } else {
                    false
                }
            }
            ViewEnvelope::Decision { proof, blocks } => {
                let fresh = self.decided.is_none();
                self.record_decision(runtime, proof, blocks)?;
                fresh
            }
            ViewEnvelope::Portable { commit, .. } => {
                let Some(decision) = &self.decided else {
                    return Err(BlossomError::WireProtocol(
                        "verified view portable share requires a durable decision".into(),
                    ));
                };
                if commit.body.epoch_hash != Some(decision.proof().vote.candidate) {
                    return Err(BlossomError::FailedConsensus);
                }
                let signature = commit
                    .body
                    .epoch_signature
                    .ok_or(BlossomError::FailedConsensus)?;
                let previous = self.portable.len();
                if let Entry::Vacant(entry) = self.portable.entry(commit.header.sender) {
                    entry.insert(signature);
                    trace_view_vote(
                        runtime,
                        &decision.proof().vote,
                        commit.header.sender,
                        "view_portable",
                    );
                }
                self.trace_portable_quorum(runtime, previous, "verified_view_receive");
                self.portable.len() > previous
            }
        };
        Ok(advanced)
    }

    pub(super) fn tick(
        &mut self,
        runtime: &NodeRuntime,
        target: &EpochTarget,
    ) -> Result<Vec<ViewEnvelope>> {
        self.sync(runtime)?;
        let mut outgoing = Vec::new();
        if target != &self.target || !runtime.epoch_signing_permitted(&self.target) {
            return Ok(outgoing);
        }
        if self.decided.is_some() {
            self.drive_portable(runtime, &mut outgoing)?;
            return Ok(outgoing);
        }
        let mut view = self.log.current_view()?;
        if Instant::now() >= self.deadline {
            view = view.checked_add(1).ok_or(BlossomError::FailedConsensus)?;
            self.enter(runtime, view, "phase_deadline")?;
        }
        let signer = runtime
            .inner
            .signer
            .as_ref()
            .ok_or(BlossomError::MissingSecretKey)?;
        let voter = signer.public_key();
        if self.proposal.is_none()
            && let Some(report) = self.log.local_report()?.cloned()
        {
            let blocks = self
                .log
                .highest_prepared_proposal()?
                .filter(|proposal| {
                    report
                        .prepared
                        .as_ref()
                        .is_some_and(|proof| proof.vote == proposal.vote)
                })
                .map(|proposal| proposal.blocks.clone());
            if report.prepared.is_some() != blocks.is_some() {
                return Err(BlossomError::FailedConsensus);
            }
            self.reports
                .entry(view)
                .or_default()
                .entry(voter)
                .or_insert(ReportWithBlocks {
                    report: report.clone(),
                    blocks: blocks.clone(),
                });
            outgoing.push(ViewEnvelope::ViewChange {
                epoch: self.target.clone(),
                view,
                reporter: voter,
                report,
                prepared_blocks: blocks,
            });
        }
        if view_proposer(&self.target, view, &self.committee)? == voter {
            if self.proposal.is_none()
                && let Some(proposal) = self.propose(runtime, view, signer)?
            {
                self.accept_validated_proposal(runtime, proposal)?;
            }
            if let Some(proposal) = &self.proposal {
                outgoing.clear();
                outgoing.push(ViewEnvelope::Proposal(proposal.proposal.clone()));
            }
        }
        if let Some(prepared) = self.log.local_prepare()?.cloned() {
            if let Entry::Vacant(entry) = self.prepares.entry(voter) {
                entry.insert((
                    prepared.vote.candidate,
                    prepared.signature.owned_signature(),
                ));
                trace_view_vote(runtime, &prepared.vote, voter, "view_prepare_local");
            }
            outgoing.push(ViewEnvelope::Prepare {
                vote: prepared.vote,
                voter,
                signature: prepared.signature,
            });
        }
        if let Some(proposal) = &self.proposal {
            let needed = view_quorum_size(self.committee.len());
            let vote = &proposal.proposal.vote;
            if self.log.local_commit()?.is_none()
                && let Some(prepare) = quorum(vote, &self.prepares, needed)
            {
                self.trace_quorum(
                    runtime,
                    EpochTraceStage::PrepareQuorum,
                    &prepare.vote,
                    prepare.signatures.len(),
                    "verified_view_tick",
                );
                self.log.seal_commit(&prepare, signer)?;
                trace_quorum_members(runtime, &prepare, "prepare_quorum");
                runtime.check_view_candidate_anchor(&proposal.candidate)?;
                self.deadline = phase_deadline(self.timeout, view);
            }
            if let Some(committed) = self.log.local_commit()?.cloned() {
                if let Entry::Vacant(entry) = self.commits.entry(voter) {
                    entry.insert((
                        committed.vote.candidate,
                        committed.signature.owned_signature(),
                    ));
                    trace_view_vote(runtime, &committed.vote, voter, "view_commit_local");
                }
                outgoing.push(ViewEnvelope::Commit {
                    vote: committed.vote,
                    voter,
                    signature: committed.signature,
                });
            }
            if let Some(proof) = quorum(vote, &self.commits, needed) {
                let candidate = proposal.candidate.clone();
                check_decision_transport(&proof, candidate.blocks())?;
                self.seal_decision(runtime, proof, candidate, "verified_view_tick")?;
                outgoing.clear();
                self.drive_portable(runtime, &mut outgoing)?;
            }
        }
        Ok(outgoing)
    }

    fn sync(&mut self, runtime: &NodeRuntime) -> Result<()> {
        let (target, committee) = runtime.verified_view_context()?;
        if target != self.target {
            let signer = runtime
                .inner
                .signer
                .as_ref()
                .ok_or(BlossomError::MissingSecretKey)?;
            self.log.advance_epoch(&target, &committee, signer)?;
            self.target = target;
            self.committee = committee;
            self.clear_votes();
            self.reports.clear();
            self.ahead_report_views.clear();
            self.portable.clear();
            self.decided = None;
            self.deadline = Instant::now() + self.timeout;
        }
        if self.proposal.is_none()
            && let Some(proposal) = self.log.local_prepare_proposal()?.cloned()
        {
            check_candidate_transport(
                &proposal.vote,
                &proposal.blocks,
                &self.committee,
                runtime.inner.verified_epoch_size_limits.candidate,
            )?;
            let candidate = self.candidate(
                runtime,
                &proposal.vote,
                proposal.blocks.clone(),
                "proposal_restore",
            )?;
            // Monotonic deadlines do not survive restart. Restore one budget
            // for the retained phase when restoring its candidate.
            self.deadline = phase_deadline(self.timeout, proposal.vote.view);
            self.proposal = Some(ValidatedViewProposal {
                proposal,
                candidate,
            });
        }
        if self.decided.is_none()
            && let Some(decision) = self.log.local_decision()?
        {
            check_decision_transport(&decision.proof, &decision.blocks)?;
            self.decided = runtime.restore_verified_view_decision(&self.log)?;
        }
        Ok(())
    }

    fn enter(&mut self, runtime: &NodeRuntime, view: u64, reason: &'static str) -> Result<()> {
        let signer = runtime
            .inner
            .signer
            .as_ref()
            .ok_or(BlossomError::MissingSecretKey)?;
        if let Some(proposal) = self.log.highest_prepared_proposal()? {
            check_candidate_transport(
                &proposal.vote,
                &proposal.blocks,
                &self.committee,
                runtime.inner.verified_epoch_size_limits.candidate,
            )?;
        }
        self.log.enter_view(view, signer)?;
        self.clear_votes();
        self.reports
            .retain(|reported_view, _| *reported_view >= view);
        self.ahead_report_views
            .retain(|_, reported_view| *reported_view > view);
        self.deadline = phase_deadline(self.timeout, view);
        runtime
            .inner
            .telemetry
            .trace_epoch(&self.target, EpochTraceStage::ViewChange, |event| {
                event.view = Some(view);
                event.outcome = Some(reason);
            });
        Ok(())
    }

    fn clear_votes(&mut self) {
        self.proposal = None;
        self.partial_writers_since = None;
        self.prepares.clear();
        self.commits.clear();
    }

    fn propose(
        &mut self,
        runtime: &NodeRuntime,
        view: u64,
        signer: &SecretSigner,
    ) -> Result<Option<ValidatedViewProposal>> {
        let reports = self.reports.get(&view);
        let (proof, required) = if view == 0 {
            (None, None)
        } else {
            let Some(reports) = reports else {
                return Ok(None);
            };
            if reports.len() < view_quorum_size(self.committee.len()) {
                return Ok(None);
            }
            let certificate = ViewChangeCertificate {
                epoch: self.target.clone(),
                view,
                reports: reports
                    .iter()
                    .map(|(voter, report)| (*voter, report.report.clone()))
                    .collect(),
            };
            let required = certificate.required_candidate(&self.target, view, &self.committee)?;
            (Some(certificate), required)
        };
        let blocks = if let Some(candidate) = required {
            reports
                .into_iter()
                .flat_map(|reports| reports.values())
                .find_map(|report| {
                    report
                        .report
                        .prepared
                        .as_ref()
                        .filter(|proof| proof.vote.candidate == candidate)?;
                    report.blocks.clone()
                })
                .ok_or(BlossomError::FailedConsensus)?
        } else {
            runtime.verified_view_blocks(&self.target)?
        };
        if !self.proposal_writers_ready(blocks.len(), required.is_some(), Instant::now()) {
            runtime.inner.telemetry.trace_epoch(
                &self.target,
                EpochTraceStage::CandidateWait,
                |event| {
                    event.started_at = self.partial_writers_since;
                    event.view = Some(view);
                    event.received = Some(blocks.len());
                    let needed = view_quorum_size(self.committee.len());
                    event.required = Some(needed);
                    event.outcome = Some(if blocks.len() < needed {
                        "writer_quorum"
                    } else {
                        "writer_grace"
                    });
                },
            );
            return Ok(None);
        }
        let candidate = self.validate_candidate(runtime, blocks, view, "proposal_build")?;
        if required.is_some_and(|hash| hash != candidate.hash()) {
            return Err(BlossomError::InvalidBlockHash);
        }
        self.trace_candidate_members(runtime, &candidate, view, "proposal_build");
        let vote = ViewVote {
            epoch: self.target.clone(),
            view,
            candidate: candidate.hash(),
        };
        check_candidate_transport(
            &vote,
            candidate.blocks(),
            &self.committee,
            runtime.inner.verified_epoch_size_limits.candidate,
        )?;
        let proposal = ViewProposal::sign(vote, candidate.blocks().clone(), proof, signer)?;
        Ok(Some(ValidatedViewProposal {
            proposal,
            candidate,
        }))
    }

    fn proposal_writers_ready(&mut self, writers: usize, prepared: bool, now: Instant) -> bool {
        if writers < view_quorum_size(self.committee.len()) {
            return false;
        }
        if prepared || writers >= self.committee.len() || self.proposal_grace.is_zero() {
            return true;
        }
        let started = *self.partial_writers_since.get_or_insert(now);
        // If a quorum arrived too late to finish the wait in this view,
        // propose it now instead of forcing an otherwise avoidable view change.
        self.deadline.saturating_duration_since(started) <= self.proposal_grace
            || now.saturating_duration_since(started) >= self.proposal_grace
    }

    fn accept_proposal(&mut self, runtime: &NodeRuntime, proposal: ViewProposal) -> Result<()> {
        if self.decided.is_some() {
            return Ok(());
        }
        if let Some(accepted) = &self.proposal
            && accepted.proposal.vote.view == proposal.vote.view
        {
            return if accepted.proposal.vote == proposal.vote {
                Ok(())
            } else {
                Err(BlossomError::FailedConsensus)
            };
        }
        check_candidate_transport(
            &proposal.vote,
            &proposal.blocks,
            &self.committee,
            runtime.inner.verified_epoch_size_limits.candidate,
        )?;
        let candidate = self.candidate(
            runtime,
            &proposal.vote,
            proposal.blocks.clone(),
            "proposal_receive",
        )?;
        self.accept_validated_proposal(
            runtime,
            ValidatedViewProposal {
                proposal,
                candidate,
            },
        )
    }

    fn accept_validated_proposal(
        &mut self,
        runtime: &NodeRuntime,
        proposal: ValidatedViewProposal,
    ) -> Result<()> {
        runtime.check_view_candidate_anchor(&proposal.candidate)?;
        if proposal.proposal.vote.view > self.log.current_view()? {
            self.enter(runtime, proposal.proposal.vote.view, "newer_proposal")?;
        }
        let signer = runtime
            .inner
            .signer
            .as_ref()
            .ok_or(BlossomError::MissingSecretKey)?;
        let first_prepare = self.log.local_prepare()?.is_none();
        self.log.seal_proposal_prepare(&proposal.proposal, signer)?;
        if first_prepare {
            runtime.check_view_candidate_anchor(&proposal.candidate)?;
            self.deadline = phase_deadline(self.timeout, proposal.proposal.vote.view);
        }
        self.proposal = Some(proposal);
        Ok(())
    }

    fn record_decision(
        &mut self,
        runtime: &NodeRuntime,
        proof: ViewQuorum,
        blocks: Blocks,
    ) -> Result<()> {
        if let Some(decided) = &self.decided {
            if decided.proof().vote.epoch != proof.vote.epoch
                || runtime.next_epoch_target()? != proof.vote.epoch
            {
                return Err(BlossomError::InvalidEpochNonce);
            }
            return if decided.proof().vote.candidate == proof.vote.candidate {
                Ok(())
            } else {
                Err(BlossomError::FailedConsensus)
            };
        }
        let candidate = if blocks.is_empty() {
            let candidate = self
                .proposal
                .as_ref()
                .map(|proposal| &proposal.candidate)
                .filter(|candidate| candidate.hash() == proof.vote.candidate)
                .ok_or_else(|| {
                    BlossomError::WireProtocol(
                        "verified view decision requires candidate blocks".into(),
                    )
                })?;
            check_decision_transport(&proof, candidate.blocks())?;
            candidate.clone()
        } else {
            check_decision_transport(&proof, &blocks)?;
            self.candidate(runtime, &proof.vote, blocks, "decision_receive")?
        };
        self.seal_decision(runtime, proof, candidate, "verified_view_receive")
    }

    fn seal_decision(
        &mut self,
        runtime: &NodeRuntime,
        proof: ViewQuorum,
        candidate: ValidatedViewCandidate,
        source: &'static str,
    ) -> Result<()> {
        self.trace_quorum(
            runtime,
            EpochTraceStage::CommitQuorum,
            &proof.vote,
            proof.signatures.len(),
            source,
        );
        let decision = runtime.seal_verified_view_decision(&mut self.log, proof, candidate)?;
        trace_quorum_members(runtime, decision.proof(), "commit_quorum");
        self.decided = Some(decision);
        Ok(())
    }

    fn drive_portable(
        &mut self,
        runtime: &NodeRuntime,
        outgoing: &mut Vec<ViewEnvelope>,
    ) -> Result<()> {
        let decision = self.decided.as_ref().ok_or(BlossomError::FailedConsensus)?;
        let commit = runtime.reserve_verified_view_commit(decision)?;
        let signature = commit
            .body
            .epoch_signature
            .as_ref()
            .map(Signature::owned_signature)
            .ok_or(BlossomError::FailedConsensus)?;
        let previous = self.portable.len();
        if let Entry::Vacant(entry) = self.portable.entry(commit.header.sender) {
            entry.insert(signature);
            trace_view_vote(
                runtime,
                &decision.proof().vote,
                commit.header.sender,
                "view_portable_local",
            );
        }
        self.trace_portable_quorum(runtime, previous, "verified_view_tick");
        outgoing.push(ViewEnvelope::Decision {
            proof: decision.proof().clone(),
            blocks: decision.blocks().clone(),
        });
        outgoing.push(ViewEnvelope::Portable {
            epoch: self.target.clone(),
            commit,
        });
        if let Some(decision) = self.portable_decision_with_quorum() {
            self.install_portable_certificate(runtime, decision, "verified_view_tick")?;
        }
        Ok(())
    }

    fn portable_decision_with_quorum(&self) -> Option<&DurableViewDecision> {
        self.decided
            .as_ref()
            .filter(|_| self.portable.len() >= view_quorum_size(self.committee.len()))
    }

    fn install_portable_certificate(
        &self,
        runtime: &NodeRuntime,
        decision: &DurableViewDecision,
        source: &'static str,
    ) -> Result<bool> {
        let certified = runtime.verified_view_certificate(decision, &self.portable)?;
        runtime.install_verified_view_epoch(certified, source, Some(decision.proof().vote.view))
    }

    fn candidate(
        &self,
        runtime: &NodeRuntime,
        vote: &ViewVote,
        blocks: Blocks,
        source: &'static str,
    ) -> Result<ValidatedViewCandidate> {
        let candidate = self.validate_candidate(runtime, blocks, vote.view, source)?;
        candidate.check_vote(vote)?;
        self.trace_candidate_members(runtime, &candidate, vote.view, source);
        Ok(candidate)
    }

    fn validate_candidate(
        &self,
        runtime: &NodeRuntime,
        blocks: Blocks,
        view: u64,
        source: &'static str,
    ) -> Result<ValidatedViewCandidate> {
        let started = runtime.inner.telemetry.epoch_trace_start();
        let count = blocks.len();
        let result = runtime.verified_view_candidate(&self.target, blocks);
        runtime.inner.telemetry.trace_epoch(
            &self.target,
            EpochTraceStage::CandidateValidation,
            |event| {
                event.started_at = started;
                event.view = Some(view);
                event.candidate = result.as_ref().ok().map(ValidatedViewCandidate::hash);
                event.received = Some(count);
                event.outcome = Some(if result.is_ok() {
                    "validated"
                } else {
                    "rejected"
                });
                event.message = Some(source);
            },
        );
        result
    }

    fn trace_candidate_members(
        &self,
        runtime: &NodeRuntime,
        candidate: &ValidatedViewCandidate,
        view: u64,
        source: &'static str,
    ) {
        let telemetry = &runtime.inner.telemetry;
        if telemetry.epoch_trace_enabled() {
            for (hash, block) in candidate.blocks() {
                telemetry.trace_epoch(&self.target, EpochTraceStage::CandidateBlockUsed, |event| {
                    event.view = Some(view);
                    event.candidate = Some(candidate.hash());
                    event.peer = Some(block.body.validator);
                    event.message_digest = Some(*hash);
                    event.message = Some(source);
                });
            }
        }
    }

    fn trace_portable_quorum(&self, runtime: &NodeRuntime, previous: usize, source: &'static str) {
        if previous < view_quorum_size(self.committee.len())
            && let Some(decision) = self.portable_decision_with_quorum()
        {
            self.trace_quorum(
                runtime,
                EpochTraceStage::PortableQuorum,
                &decision.proof().vote,
                self.portable.len(),
                source,
            );
        }
    }

    fn trace_quorum(
        &self,
        runtime: &NodeRuntime,
        stage: EpochTraceStage,
        vote: &ViewVote,
        received: usize,
        source: &'static str,
    ) {
        runtime
            .inner
            .telemetry
            .trace_epoch(&vote.epoch, stage, |event| {
                event.view = Some(vote.view);
                event.candidate = Some(vote.candidate);
                event.received = Some(received);
                event.required = Some(view_quorum_size(self.committee.len()));
                event.message = Some(source);
            });
    }
}

fn trace_quorum_members(runtime: &NodeRuntime, proof: &ViewQuorum, phase: &'static str) {
    let telemetry = &runtime.inner.telemetry;
    if telemetry.epoch_trace_enabled() {
        for voter in proof.signatures.keys() {
            telemetry.trace_epoch(
                &proof.vote.epoch,
                EpochTraceStage::QuorumVoteUsed,
                |event| {
                    event.view = Some(proof.vote.view);
                    event.candidate = Some(proof.vote.candidate);
                    event.peer = Some(*voter);
                    event.message = Some(phase);
                },
            );
        }
    }
}

fn trace_view_vote(runtime: &NodeRuntime, vote: &ViewVote, voter: PubKey, message: &'static str) {
    runtime
        .inner
        .telemetry
        .trace_epoch(&vote.epoch, EpochTraceStage::ViewVoteAccepted, |event| {
            event.view = Some(vote.view);
            event.candidate = Some(vote.candidate);
            event.peer = Some(voter);
            event.message = Some(message);
        });
}

// VerifiedViews uses a Borsh vector, so each envelope adds exactly its Borsh
// length. Get the fixed request overhead (including the PQ marker) from the
// wire encoder's size calculation for an empty vector.
fn view_payload_base() -> Result<usize> {
    Ok(wire_request_framed_len(&WireRequest::VerifiedViews(Vec::new()))? - FRAME_PREFIX_BYTES)
}

fn view_payload_limit() -> usize {
    configured_max_frame_size().min(u32::MAX as usize)
}

fn view_length_overflow() -> BlossomError {
    BlossomError::WireProtocol("verified view wire length overflow".into())
}

fn check_view_frame(envelope: &ViewEnvelope, extra_bytes: usize, limit: usize) -> Result<()> {
    let envelope_len = encoded_len(envelope)?;
    let payload = view_payload_base()?
        .checked_add(envelope_len)
        .and_then(|size| size.checked_add(extra_bytes))
        .ok_or_else(view_length_overflow)?;
    if payload > limit {
        return Err(BlossomError::InvalidFrameSize(payload));
    }
    Ok(())
}

fn split_view_requests(messages: Vec<ViewEnvelope>, limit: usize) -> Result<Vec<WireRequest>> {
    let base = view_payload_base()?;
    let mut payload = base;
    let mut requests = Vec::new();
    let mut batch = Vec::new();
    for message in messages {
        let size = encoded_len(&message)?;
        let single = base.checked_add(size).ok_or_else(view_length_overflow)?;
        if single > limit {
            return Err(BlossomError::InvalidFrameSize(single));
        }
        if size > limit - payload {
            requests.push(WireRequest::VerifiedViews(std::mem::take(&mut batch)));
            payload = base;
        }
        batch.push(message);
        payload += size;
    }
    if !batch.is_empty() {
        requests.push(WireRequest::VerifiedViews(batch));
    }
    Ok(requests)
}

fn block_wire_growth(blocks: &Blocks) -> Result<usize> {
    Ok(encoded_len(blocks)? - encoded_len(&Blocks::new())?)
}

fn check_candidate_transport(
    vote: &ViewVote,
    blocks: &Blocks,
    committee: &BTreeSet<PubKey>,
    max_candidate_bytes: usize,
) -> Result<()> {
    let limit = view_payload_limit().min(max_candidate_bytes);
    let reporter = *committee.first().ok_or(BlossomError::FailedConsensus)?;
    let block_bytes = block_wire_growth(blocks)?;
    let signature = Signature::default();
    let proof = ViewQuorum {
        vote: vote.clone(),
        signatures: committee
            .iter()
            .map(|voter| (*voter, signature.owned_signature()))
            .collect(),
    };
    check_view_frame(
        &ViewEnvelope::Decision {
            proof: proof.clone(),
            blocks: Blocks::new(),
        },
        block_bytes,
        limit,
    )?;
    let next_view = vote.view.saturating_add(1);
    let report = ViewChangeReport {
        prepared: Some(proof),
        signature: signature.owned_signature(),
    };
    check_view_frame(
        &ViewEnvelope::ViewChange {
            epoch: vote.epoch.clone(),
            view: next_view,
            reporter,
            report: report.clone(),
            prepared_blocks: Some(Blocks::new()),
        },
        block_bytes,
        limit,
    )?;

    // A prepared candidate must still fit a future proposal even if every
    // reporter supplies a full prepare certificate. Size identical reports
    // arithmetically to avoid allocating a quadratic number of signatures.
    let extra_reports = encoded_len(&(reporter, &report))?
        .checked_mul(committee.len() - 1)
        .ok_or_else(view_length_overflow)?;
    let extra = block_bytes
        .checked_add(extra_reports)
        .ok_or_else(view_length_overflow)?;
    check_view_frame(
        &ViewEnvelope::Proposal(ViewProposal {
            vote: vote.clone(),
            blocks: Blocks::new(),
            view_change: Some(ViewChangeCertificate {
                epoch: vote.epoch.clone(),
                view: next_view,
                reports: BTreeMap::from([(reporter, report)]),
            }),
            proposer: reporter,
            signature,
        }),
        extra,
        limit,
    )
}

fn check_decision_transport(proof: &ViewQuorum, blocks: &Blocks) -> Result<()> {
    check_view_frame(
        &ViewEnvelope::Decision {
            proof: proof.clone(),
            blocks: Blocks::new(),
        },
        block_wire_growth(blocks)?,
        view_payload_limit(),
    )?;
    check_view_frame(
        &ViewEnvelope::Portable {
            epoch: proof.vote.epoch.clone(),
            commit: Commit {
                header: Header::default(),
                body: CommitBody {
                    consensus: true,
                    signature_tree_insert: None,
                    epoch_hash: Some(proof.vote.candidate),
                    epoch_signature: Some(Signature::default()),
                },
            },
        },
        0,
        view_payload_limit(),
    )
}

fn quorum(vote: &ViewVote, votes: &Votes, needed: usize) -> Option<ViewQuorum> {
    let signatures: BTreeMap<_, _> = votes
        .iter()
        .filter(|(_, (hash, _))| *hash == vote.candidate)
        .map(|(voter, (_, signature))| (*voter, signature.owned_signature()))
        .take(needed)
        .collect();
    (signatures.len() == needed).then(|| ViewQuorum {
        vote: vote.clone(),
        signatures,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::{ConsensusDriverConfig, TcpNode};
    use crate::verified_view::ViewVotePhase;
    use crate::wire::EncodedFrame;

    #[tokio::test]
    async fn request_driven_restart_resumes_a_sealed_prepare() {
        let directory = tempfile::tempdir().unwrap();
        let view_path = directory.path().join("view.borsh");
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let signer = identity.signer().unwrap();
        let config = || {
            RuntimeConfig::new(identity.clone())
                .with_verified_vote_log_path(directory.path().join("vote.borsh"))
                .with_verified_epoch_log_path(directory.path().join("epochs"))
                .with_verified_view_log(&view_path, Duration::from_secs(60))
        };
        let runtime = NodeRuntime::try_new(config()).unwrap();
        let target = runtime.next_epoch_target().unwrap();
        assert!(!runtime.has_verified_view_work_for_target(&target).unwrap());
        assert!(!view_path.exists());
        assert!(!directory.path().join(".view.borsh.lock").exists());

        let mut block = Block::empty_with_nonce(target.nonce);
        block.body.last_epoch = target.last_epoch;
        block
            .body
            .txs
            .push(crate::Transaction::new(b"retained work"));
        block.sign_with(&signer);
        let blocks = Blocks::from([(block.hash, block)]);
        let candidate = runtime
            .verified_view_candidate(&target, blocks.clone())
            .unwrap();
        let hash = candidate.hash();
        let vote = ViewVote {
            epoch: target.clone(),
            view: 0,
            candidate: hash,
        };
        let proposal = ViewProposal::sign(vote, blocks, None, &signer).unwrap();
        runtime
            .receive_verified_views(vec![ViewEnvelope::Proposal(proposal)])
            .unwrap();
        drop(runtime);

        let runtime = NodeRuntime::try_new(config()).unwrap();
        assert_eq!(runtime.status().unwrap().pending_blocks, 0);
        assert!(!runtime.has_peer_consensus_work_for_target(&target).unwrap());
        let next = EpochTarget {
            nonce: target.nonce.new_next(),
            ..target.clone()
        };
        assert!(!runtime.has_verified_view_work_for_target(&next).unwrap());
        let mut committed = runtime.subscribe_epoch_commits();
        let driver = TcpNode::new(runtime.clone()).run_consensus_driver(ConsensusDriverConfig {
            require_local_pending_block: true,
            drive_dispatch: false,
            ..ConsensusDriverConfig::default()
        });
        tokio::select! {
            result = tokio::time::timeout(
                Duration::from_secs(5),
                committed.wait_for(|nonce| *nonce == target.nonce),
            ) => {
                result.expect("the retained candidate should commit").unwrap();
            }
            result = driver => panic!("consensus driver exited: {result:?}"),
        }
        assert_eq!(runtime.status().unwrap().last_epoch, hash);
        assert!(!runtime.has_verified_view_work_for_target(&target).unwrap());
    }

    #[test]
    fn compact_verified_view_decision_requires_a_matching_validated_candidate() {
        let directory = tempfile::tempdir().unwrap();
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let signer = identity.signer().unwrap();
        let runtime = NodeRuntime::try_new(
            RuntimeConfig::new(identity)
                .with_verified_vote_log_path(directory.path().join("vote.borsh"))
                .with_verified_epoch_log_path(directory.path().join("epochs"))
                .with_verified_view_log(
                    directory.path().join("view.borsh"),
                    Duration::from_secs(5),
                ),
        )
        .unwrap();
        let target = runtime.next_epoch_target().unwrap();
        let mut block = Block::empty_with_nonce(target.nonce);
        block.body.last_epoch = target.last_epoch;
        block
            .body
            .txs
            .push(crate::Transaction::new(b"decision reference"));
        block.sign_with(&signer);
        let blocks = BTreeMap::from([(block.hash, block)]);
        let candidate = runtime
            .verified_view_candidate(&target, blocks.clone())
            .unwrap();
        let vote = ViewVote {
            epoch: target,
            view: 0,
            candidate: candidate.hash(),
        };
        let proof_for = |vote: ViewVote| ViewQuorum {
            signatures: BTreeMap::from([(
                signer.public_key(),
                vote.sign(ViewVotePhase::Commit, &signer),
            )]),
            vote,
        };
        let proof = proof_for(vote.clone());
        let expect_missing = |proof| {
            assert!(matches!(
                runtime.receive_verified_views(vec![ViewEnvelope::Decision {
                    proof,
                    blocks: Blocks::new(),
                }]),
                Err(BlossomError::WireProtocol(message)) if message == "verified view decision requires candidate blocks"
            ));
        };
        expect_missing(proof.clone());
        let proposal = ViewProposal::sign(vote.clone(), blocks.clone(), None, &signer).unwrap();
        runtime
            .receive_verified_views(vec![ViewEnvelope::Proposal(proposal)])
            .unwrap();
        expect_missing(proof_for(ViewVote {
            candidate: HashType::hash(b"different candidate"),
            ..vote
        }));

        let mut corrupted = blocks;
        corrupted.values_mut().next().unwrap().signature = Signature::default();
        assert!(
            runtime
                .receive_verified_views(vec![ViewEnvelope::Decision {
                    proof: proof.clone(),
                    blocks: corrupted,
                }])
                .is_err()
        );

        let compact = ViewEnvelope::Decision {
            proof: proof.clone(),
            blocks: Blocks::new(),
        };
        runtime
            .receive_verified_views(vec![compact.clone()])
            .unwrap();
        runtime.receive_verified_views(vec![compact]).unwrap();
        let mut unauthenticated = proof;
        unauthenticated.signatures.clear();
        assert!(
            runtime
                .receive_verified_views(vec![ViewEnvelope::Decision {
                    proof: unauthenticated,
                    blocks: Blocks::new(),
                }])
                .is_err()
        );

        runtime.tick_verified_views().unwrap();
        assert_eq!(
            runtime.epochchain().epochchain.last().unwrap().hash,
            candidate.hash()
        );
    }

    #[test]
    fn six_validator_view_join_still_requires_two_reports() {
        let writers: Vec<_> = (8000..8006)
            .map(|port| NodeIdentity::generate("tcp", "127.0.0.1", port))
            .collect();
        let mut config = RuntimeConfig::new(writers[0].clone());
        config.genesis = Some(genesis_epoch(writers.iter().cloned()));
        let runtime = NodeRuntime::try_new(config).unwrap();
        let (target, committee) = runtime.verified_view_context().unwrap();
        let signer = writers[0].signer().unwrap();
        let log = VerifiedViewLog::in_memory(
            &target,
            &committee,
            &signer,
            crate::wire::DEFAULT_MAX_FRAME_SIZE,
        )
        .unwrap();
        let mut consensus = VerifiedViewConsensus::new(
            target.clone(),
            committee,
            log,
            Duration::from_secs(2),
            Duration::ZERO,
        );

        for (writer, expected_view) in writers[1..3].iter().zip([0, 1]) {
            let reporter = writer.signer().unwrap();
            consensus
                .receive(
                    &runtime,
                    ViewEnvelope::ViewChange {
                        epoch: target.clone(),
                        view: 1,
                        reporter: reporter.public_key(),
                        report: ViewChangeReport::sign(&target, 1, None, &reporter),
                        prepared_blocks: None,
                    },
                )
                .unwrap();
            assert_eq!(consensus.log.current_view().unwrap(), expected_view);
        }
    }

    #[test]
    fn far_view_join_counts_distinct_authenticated_reports_for_one_view() {
        let writers: Vec<_> = (8000..8012)
            .map(|port| NodeIdentity::generate("tcp", "127.0.0.1", port))
            .collect();
        let directory = tempfile::tempdir().unwrap();
        let mut config = RuntimeConfig::new(writers[0].clone())
            .with_verified_epoch_log_path(directory.path().join("epochs"))
            .with_confirmed_only_signing(
                directory.path().join("activation"),
                Duration::from_secs(2),
                true,
            );
        config.genesis = Some(genesis_epoch(writers.iter().cloned()));
        let runtime = NodeRuntime::try_new(config).unwrap();
        let (target, committee) = runtime.verified_view_context().unwrap();
        let signer = writers[0].signer().unwrap();
        let log = VerifiedViewLog::in_memory(
            &target,
            &committee,
            &signer,
            crate::wire::DEFAULT_MAX_FRAME_SIZE,
        )
        .unwrap();
        let mut consensus = VerifiedViewConsensus::new(
            target.clone(),
            committee,
            log,
            Duration::from_secs(2),
            Duration::ZERO,
        );
        let envelope = |writer: &NodeIdentity, view, signed_target: &EpochTarget| {
            let reporter = writer.signer().unwrap();
            ViewEnvelope::ViewChange {
                epoch: target.clone(),
                view,
                reporter: reporter.public_key(),
                report: ViewChangeReport::sign(signed_target, view, None, &reporter),
                prepared_blocks: None,
            }
        };
        let skipped_view = 9;
        let mut wrong_target = target.clone();
        wrong_target.last_epoch = HashType::hash(b"different parent");
        assert!(
            consensus
                .receive(&runtime, envelope(&writers[4], skipped_view, &wrong_target))
                .is_err()
        );
        let outsider = NodeIdentity::generate("tcp", "127.0.0.1", 8020);
        assert!(
            consensus
                .receive(&runtime, envelope(&outsider, skipped_view, &target))
                .is_err()
        );
        for view in 2..=skipped_view {
            assert!(
                !consensus
                    .receive(&runtime, envelope(&writers[1], view, &target))
                    .unwrap()
            );
        }
        assert_eq!(consensus.ahead_report_views.len(), 1);
        for writer in &writers[2..4] {
            assert!(
                !consensus
                    .receive(&runtime, envelope(writer, skipped_view, &target))
                    .unwrap()
            );
        }
        assert!(
            !consensus
                .receive(&runtime, envelope(&writers[5], skipped_view + 1, &target))
                .unwrap()
        );
        assert_eq!(consensus.log.current_view().unwrap(), 0);
        assert!(
            consensus
                .receive(&runtime, envelope(&writers[4], skipped_view, &target))
                .unwrap()
        );
        assert_eq!(consensus.log.current_view().unwrap(), skipped_view);
        assert_eq!(consensus.ahead_report_views.len(), 1);
        assert!(consensus.reports.get(&skipped_view).is_none());
        assert!(
            consensus
                .propose(&runtime, skipped_view, &signer)
                .unwrap()
                .is_none()
        );
        for writer in &writers[1..=4] {
            assert!(
                consensus
                    .receive(&runtime, envelope(writer, skipped_view, &target))
                    .unwrap()
            );
        }
        assert_eq!(consensus.reports[&skipped_view].len(), 4);
        assert!(
            consensus
                .propose(&runtime, skipped_view, &signer)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn eight_of_twelve_far_view_join_uses_real_prefill_and_final_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let identities: Vec<_> = (8600..8612)
            .map(|port| NodeIdentity::generate("tcp", "127.0.0.1", port))
            .collect();
        let genesis = genesis_epoch(identities.iter().cloned());
        let configure = |identity: NodeIdentity, index: usize| {
            let path = directory.path().join(format!("validator-{index}"));
            std::fs::create_dir(&path).unwrap();
            let mut config = RuntimeConfig::new(identity)
                .with_verified_epoch_log_path(path.join("epochs"))
                .with_confirmed_only_signing(path.join("activation"), Duration::from_secs(2), true)
                .with_background_verified_storage(std::num::NonZeroU64::new(8).unwrap());
            config.genesis = Some(genesis.clone());
            config
        };
        let first = NodeRuntime::try_new(configure(identities[0].clone(), 0)).unwrap();
        let (target, committee) = first.verified_view_context().unwrap();
        assert_eq!(view_quorum_size(committee.len()), 8);
        let proposer = view_proposer(&target, 113, &committee).unwrap();
        let mut active = identities[..8].to_vec();
        if !active
            .iter()
            .any(|identity| identity.public_key() == proposer)
        {
            active[7] = identities
                .iter()
                .find(|identity| identity.public_key() == proposer)
                .unwrap()
                .clone();
        }
        let runtimes: Vec<_> = active
            .iter()
            .enumerate()
            .map(|(index, identity)| {
                if index == 0 {
                    first.clone()
                } else {
                    NodeRuntime::try_new(configure(identity.clone(), index)).unwrap()
                }
            })
            .collect();

        // Each live writer submits one actual signed block, and the normal
        // prefill producer seals the matching signed round-zero dispatch.
        for (index, (runtime, identity)) in runtimes.iter().zip(&active).enumerate() {
            let mut block = Block::empty_with_nonce(target.nonce);
            block.body.last_epoch = target.last_epoch;
            block.body.txs.push(crate::Transaction::new(
                format!("eight-live-writers-{index}").into_bytes(),
            ));
            block.sign_with(&identity.signer().unwrap());
            runtime.submit_block(block).unwrap();
        }
        let mut prefills = Vec::new();
        for runtime in &runtimes {
            prefills.push(
                runtime
                    .try_broadcast_prefill_dispatch()
                    .await
                    .unwrap()
                    .unwrap()
                    .dispatch,
            );
        }
        for (sender, dispatch) in prefills.iter().enumerate() {
            for (recipient, runtime) in runtimes.iter().enumerate() {
                if sender != recipient
                    && runtime
                        .is_prefill_recipient_for_sender(&dispatch.header.sender)
                        .unwrap()
                {
                    runtime.receive_prefill_dispatch(dispatch.clone()).unwrap();
                }
            }
        }
        for runtime in &runtimes {
            runtime
                .inner
                .prefill_dispatch_retry
                .write()
                .unwrap()
                .as_mut()
                .unwrap()
                .started_at = Instant::now() - Duration::from_millis(251);
            assert!(runtime.try_activate_prefill_round().unwrap());
            assert_eq!(runtime.current_consensus_round().unwrap(), 1);
        }
        let dispatches: Vec<_> = runtimes
            .iter()
            .map(|runtime| runtime.dispatch_local_block(1).unwrap())
            .collect();
        for (sender, dispatch) in dispatches.iter().enumerate() {
            for (recipient, runtime) in runtimes.iter().enumerate() {
                if sender == recipient {
                    continue;
                }
                let peers = {
                    let mut state = runtime.inner.state.write().unwrap();
                    state
                        .get_mut_consensus(&target.last_epoch, target.nonce)
                        .peers(1)
                };
                if peers.contains(&dispatch.header.sender) {
                    runtime
                        .receive_message(Msg::Dispatch(dispatch.clone()))
                        .unwrap();
                }
            }
        }
        for runtime in &runtimes {
            assert_eq!(runtime.verified_view_blocks(&target).unwrap().len(), 8);
        }

        let mut views: Vec<_> = runtimes
            .iter()
            .zip(&active)
            .enumerate()
            .map(|(index, (runtime, identity))| {
                let log = VerifiedViewLog::in_memory(
                    &target,
                    &committee,
                    &identity.signer().unwrap(),
                    crate::wire::DEFAULT_MAX_FRAME_SIZE,
                )
                .unwrap();
                let mut view = VerifiedViewConsensus::new(
                    target.clone(),
                    committee.clone(),
                    log,
                    Duration::from_secs(2),
                    Duration::ZERO,
                );
                view.enter(
                    runtime,
                    if index == 7 { 104 } else { 113 },
                    "phase_deadline",
                )
                .unwrap();
                view
            })
            .collect();
        let high_reports: Vec<_> = (0..7)
            .map(|index| views[index].tick(&runtimes[index], &target).unwrap())
            .collect();
        for (sender, messages) in high_reports.iter().enumerate() {
            for message in messages {
                for (recipient, view) in views.iter_mut().enumerate() {
                    if recipient != sender {
                        view.receive(&runtimes[recipient], message.clone()).unwrap();
                    }
                }
            }
        }
        assert_eq!(views[7].log.current_view().unwrap(), 113);
        let laggard_report = views[7].tick(&runtimes[7], &target).unwrap();
        for message in laggard_report {
            for (recipient, view) in views.iter_mut().enumerate().take(7) {
                view.receive(&runtimes[recipient], message.clone()).unwrap();
            }
        }
        // Hints are deliberately not certificate evidence. The seven peers
        // retransmit their same-view reports so the laggard can collect q=8.
        for sender in 0..7 {
            for message in views[sender].tick(&runtimes[sender], &target).unwrap() {
                views[7].receive(&runtimes[7], message).unwrap();
            }
        }
        assert!(views.iter().all(|view| view.reports[&113].len() == 8));

        let mut certified = false;
        for _ in 0..8 {
            let outgoing: Vec<_> = views
                .iter_mut()
                .zip(&runtimes)
                .map(|(view, runtime)| view.tick(runtime, &target).unwrap())
                .collect();
            for (sender, messages) in outgoing.iter().enumerate() {
                for message in messages {
                    for (recipient, view) in views.iter_mut().enumerate() {
                        if recipient != sender
                            && runtimes[recipient].next_epoch_target().unwrap() == target
                        {
                            view.receive(&runtimes[recipient], message.clone()).unwrap();
                        }
                    }
                }
            }
            certified = runtimes.iter().all(|runtime| {
                runtime.epochchain().epochchain.last().unwrap().body.nonce == target.nonce
            });
            if certified {
                break;
            }
        }
        assert!(
            certified,
            "all eight portable shares must install the same final epoch"
        );
        let hashes: BTreeSet<_> = runtimes
            .iter()
            .map(|runtime| runtime.epochchain().epochchain.last().unwrap().hash)
            .collect();
        assert_eq!(hashes.len(), 1);
    }

    #[test]
    fn proposal_grace_waits_only_for_a_fresh_partial_writer_quorum() {
        let keys: Vec<_> = (0..6).map(|_| crate::Keypair::generate()).collect();
        let committee = keys.iter().map(|key| key.public).collect();
        let target = EpochTarget {
            group_id: ConsensusGroupId::default(),
            last_epoch: HashType::default(),
            nonce: Nonce::new(1),
        };
        let log = VerifiedViewLog::in_memory(
            &target,
            &committee,
            &keys[0].signer(),
            crate::wire::DEFAULT_MAX_FRAME_SIZE,
        )
        .unwrap();
        let grace = Duration::from_millis(400);
        let mut consensus =
            VerifiedViewConsensus::new(target, committee, log, Duration::from_secs(2), grace);
        let deadline = consensus.deadline;
        let now = Instant::now();
        assert!(!consensus.proposal_writers_ready(3, false, now));
        assert!(consensus.partial_writers_since.is_none());

        let first_quorum = now + Duration::from_millis(50);
        assert!(!consensus.proposal_writers_ready(4, false, first_quorum));
        let before_grace = first_quorum + grace - Duration::from_millis(1);
        assert!(!consensus.proposal_writers_ready(5, false, before_grace));
        assert_eq!(consensus.partial_writers_since, Some(first_quorum));
        assert!(consensus.proposal_writers_ready(6, false, before_grace));
        assert!(consensus.proposal_writers_ready(4, true, before_grace));
        assert!(consensus.proposal_writers_ready(4, false, first_quorum + grace));
        assert_eq!(consensus.deadline, deadline);

        consensus.clear_votes();
        let late_quorum = deadline - grace / 2;
        assert!(consensus.proposal_writers_ready(4, false, late_quorum));

        consensus.clear_votes();
        let next_view = first_quorum + grace + Duration::from_secs(2);
        consensus.deadline = next_view + Duration::from_secs(2);
        assert!(!consensus.proposal_writers_ready(4, false, next_view));
        assert_eq!(consensus.partial_writers_since, Some(next_view));
        consensus.proposal_grace = Duration::ZERO;
        assert!(consensus.proposal_writers_ready(4, false, next_view));
    }

    #[test]
    fn only_first_durable_view_phase_progress_refreshes_deadline() {
        let directory = tempfile::tempdir().unwrap();
        let writers: Vec<_> = (8000..8004)
            .map(|port| NodeIdentity::generate("tcp", "127.0.0.1", port))
            .collect();
        let mut config = RuntimeConfig::new(writers[0].clone())
            .with_verified_vote_log_path(directory.path().join("vote.borsh"))
            .with_verified_epoch_log_path(directory.path().join("epochs"));
        config.genesis = Some(genesis_epoch(writers.iter().cloned()));
        let runtime = NodeRuntime::try_new(config).unwrap();
        let (target, committee) = runtime.verified_view_context().unwrap();
        let signer = writers[0].signer().unwrap();
        let open_log = || {
            VerifiedViewLog::open(
                directory.path().join("view.borsh"),
                &target,
                &committee,
                &signer,
                crate::wire::DEFAULT_MAX_FRAME_SIZE,
            )
            .unwrap()
        };
        let timeout = Duration::from_secs(5);
        let mut consensus = VerifiedViewConsensus::new(
            target.clone(),
            committee.clone(),
            open_log(),
            timeout,
            Duration::ZERO,
        );
        let blocks = writers
            .iter()
            .map(|writer| {
                let mut block = Block::empty_with_nonce(target.nonce);
                block.body.last_epoch = target.last_epoch;
                block
                    .body
                    .txs
                    .push(crate::Transaction::new(b"phase progress"));
                block.sign_with(&writer.signer().unwrap());
                (block.hash, block)
            })
            .collect::<Blocks>();
        let candidate = runtime
            .verified_view_candidate(&target, blocks.clone())
            .unwrap();
        let vote = ViewVote {
            epoch: target.clone(),
            view: 0,
            candidate: candidate.hash(),
        };
        let proposer = view_proposer(&target, 0, &committee).unwrap();
        let proposer_signer = writers
            .iter()
            .find(|writer| writer.public_key() == proposer)
            .unwrap()
            .signer()
            .unwrap();
        let proposal = ViewProposal::sign(vote.clone(), blocks, None, &proposer_signer).unwrap();
        let stalled = Instant::now() - Duration::from_secs(1);
        consensus.deadline = stalled;
        let proposal_started = Instant::now();
        consensus
            .receive(&runtime, ViewEnvelope::Proposal(proposal.clone()))
            .unwrap();
        assert!(consensus.log.local_prepare().unwrap().is_some());
        assert!(consensus.deadline >= proposal_started + timeout);

        let unchanged = Instant::now() + Duration::from_secs(600);
        consensus.deadline = unchanged;
        consensus
            .receive(&runtime, ViewEnvelope::Proposal(proposal))
            .unwrap();
        assert_eq!(consensus.deadline, unchanged);
        for writer in &writers[1..] {
            let writer_signer = writer.signer().unwrap();
            consensus
                .receive(
                    &runtime,
                    ViewEnvelope::Prepare {
                        vote: vote.clone(),
                        voter: writer.public_key(),
                        signature: vote.sign(ViewVotePhase::Prepare, &writer_signer),
                    },
                )
                .unwrap();
            assert_eq!(consensus.deadline, unchanged);
        }
        let commit_started = Instant::now();
        consensus.tick(&runtime, &vote.epoch).unwrap();
        assert!(consensus.log.local_commit().unwrap().is_some());
        assert!(consensus.deadline >= commit_started + timeout);
        assert!(consensus.deadline < unchanged);
        consensus.deadline = unchanged;
        consensus.tick(&runtime, &vote.epoch).unwrap();
        assert_eq!(consensus.deadline, unchanged);

        drop(consensus);
        let log = open_log();
        let mut recovered =
            VerifiedViewConsensus::new(target, committee, log, timeout, Duration::ZERO);
        recovered.deadline = stalled;
        let recovery_started = Instant::now();
        recovered.sync(&runtime).unwrap();
        assert!(recovered.log.local_commit().unwrap().is_some());
        assert!(recovered.deadline >= recovery_started + timeout);
        recovered.deadline = stalled;
        recovered.sync(&runtime).unwrap();
        assert_eq!(recovered.deadline, stalled);
        let change_started = Instant::now();
        recovered.tick(&runtime, &vote.epoch).unwrap();
        assert_eq!(recovered.log.current_view().unwrap(), 1);
        assert!(recovered.deadline >= change_started + timeout * 2);
        let skipped_view = 9;
        for (writer, expected_view) in writers[1..3].iter().zip([1, skipped_view]) {
            let reporter = writer.signer().unwrap();
            recovered
                .receive(
                    &runtime,
                    ViewEnvelope::ViewChange {
                        epoch: vote.epoch.clone(),
                        view: skipped_view,
                        reporter: reporter.public_key(),
                        report: ViewChangeReport::sign(&vote.epoch, skipped_view, None, &reporter),
                        prepared_blocks: None,
                    },
                )
                .unwrap();
            assert_eq!(recovered.log.current_view().unwrap(), expected_view);
        }
        assert_eq!(
            recovered
                .log
                .highest_prepared_proposal()
                .unwrap()
                .unwrap()
                .vote,
            vote
        );
        assert_eq!(
            recovered
                .log
                .local_report()
                .unwrap()
                .unwrap()
                .prepared
                .as_ref()
                .unwrap()
                .vote,
            vote
        );
    }

    #[test]
    fn split_verified_view_frames_preserves_wire_size_and_order() {
        let vote = ViewVote {
            epoch: EpochTarget {
                group_id: ConsensusGroupId::default(),
                last_epoch: HashType::default(),
                nonce: Nonce::new(1),
            },
            view: 0,
            candidate: HashType::default(),
        };
        let voter = PubKey::default();
        let prepare = ViewEnvelope::Prepare {
            vote: vote.clone(),
            voter,
            signature: Signature::default(),
        };
        let commit = ViewEnvelope::Commit {
            vote,
            voter,
            signature: Signature::default(),
        };
        let single =
            EncodedFrame::encode_wire_request(&WireRequest::VerifiedViews(vec![prepare.clone()]))
                .unwrap()
                .payload_len();
        let requests = split_view_requests(vec![prepare.clone(), commit], single).unwrap();
        assert_eq!(requests.len(), 2);
        assert!(
            matches!(&requests[0], WireRequest::VerifiedViews(messages) if matches!(messages.as_slice(), [ViewEnvelope::Prepare { .. }]))
        );
        assert!(
            matches!(&requests[1], WireRequest::VerifiedViews(messages) if matches!(messages.as_slice(), [ViewEnvelope::Commit { .. }]))
        );
        for request in requests {
            assert_eq!(
                EncodedFrame::encode_wire_request(&request)
                    .unwrap()
                    .payload_len(),
                single
            );
        }
        assert!(
            matches!(split_view_requests(vec![prepare], single - 1), Err(BlossomError::InvalidFrameSize(size)) if size == single)
        );
    }
}
