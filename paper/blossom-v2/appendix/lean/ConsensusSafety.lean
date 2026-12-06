import QuorumStructure

/-!
# Safety of Blossom's verified-view consensus model

One invocation models a fixed epoch target and its previous epoch's committee.
Statements and reports represent authenticated signatures in that context.
The Byzantine set is fixed before the history and can behave arbitrarily within
the fault budget. The uniform quorum rule can be the pinned verified-view
threshold or the ordinary threshold used by the four-of-six candidate.

The safety theorem covers all natural-number view indices and arbitrary message
ordering. Its premises describe the authorized vote and report history. Checking
the Rust runtime and filesystem against these premises is a separate obligation.
-/

namespace BlossomConsensusSafety

open BlossomQuorumAudit

inductive ThresholdRule where
  | ordinary
  | verifiedView

def ThresholdRule.count (rule : ThresholdRule) (n : Nat) : Nat :=
  match rule with
  | .ordinary => ordinaryThreshold n
  | .verifiedView => verifiedViewThreshold n

structure EpochConfig (Validator : Type u) where
  committee : Committee Validator
  positive : 0 < committee.members.length
  byzantine : Validator → Bool
  withinBudget : committee.members.countP byzantine ≤ strictFaultBudget committee.members.length
  threshold : ThresholdRule

def EpochConfig.enough (config : EpochConfig Validator) (voters : Validator → Bool) : Prop :=
  config.threshold.count config.committee.members.length ≤ config.committee.members.countP voters

private theorem quorum_overlap (config : EpochConfig Validator) {left right : Validator → Bool}
    (leftQuorum : config.enough left) (rightQuorum : config.enough right) :
    ∃ voter ∈ config.committee.members,
      left voter = true ∧ right voter = true ∧ config.byzantine voter = false := by
  rcases config with ⟨committee, positive, byzantine, withinBudget, threshold⟩
  cases threshold
  · exact ordinary_threshold_honest_intersection committee left right byzantine positive
      withinBudget leftQuorum rightQuorum
  · exact verified_view_honest_intersection committee left right byzantine positive
      withinBudget leftQuorum rightQuorum

inductive Phase where
  | prepare
  | commit

structure Statement (Candidate : Type v) where
  view : Nat
  candidate : Candidate

structure History (Validator : Type u) (Candidate : Type v) where
  signedVote : Phase → Statement Candidate → Validator → Bool
  signedReport : Validator → Nat → Option (Statement Candidate) → Prop

def HasQC (config : EpochConfig Validator) (history : History Validator Candidate)
    (phase : Phase) (vote : Statement Candidate) : Prop :=
  config.enough (history.signedVote phase vote)

/-- Distinct report signers carry only certificates from views earlier than the target. -/
structure ChangeCertificate (config : EpochConfig Validator) (history : History Validator Candidate)
    (target : Nat) where
  reporters : Validator → Bool
  prepared : Validator → Option (Statement Candidate)
  enough : config.enough reporters
  signed : ∀ validator, reporters validator = true →
    history.signedReport validator target (prepared validator)
  validPrepared : ∀ validator vote, reporters validator = true → prepared validator = some vote →
    vote.view < target ∧ HasQC config history .prepare vote

def ChangeCertificate.followsHighest {config : EpochConfig Validator}
    {history : History Validator Candidate} {target : Nat}
    (certificate : ChangeCertificate config history target) (candidate : Candidate) : Prop :=
  (∀ voter, certificate.reporters voter = true → certificate.prepared voter = none) ∨
    ∃ voter vote,
      certificate.reporters voter = true ∧ certificate.prepared voter = some vote ∧
        vote.candidate = candidate ∧
        (∀ other prior, certificate.reporters other = true → certificate.prepared other = some prior →
          prior.view ≤ vote.view)

/-- Local signing and admission obligations for honest validators in one epoch. -/
structure HonestRules (config : EpochConfig Validator) (history : History Validator Candidate) : Prop where
  prepareOnce : ∀ voter a b, config.byzantine voter = false → a.view = b.view →
    history.signedVote .prepare a voter = true → history.signedVote .prepare b voter = true →
    a.candidate = b.candidate
  commitRequiresPrepare : ∀ voter vote, config.byzantine voter = false →
    history.signedVote .commit vote voter = true → HasQC config history .prepare vote
  reportPreservesCommitLock : ∀ voter vote target reported, config.byzantine voter = false →
    history.signedVote .commit vote voter = true → history.signedReport voter target reported →
    vote.view < target → ∃ locked, reported = some locked ∧ vote.view ≤ locked.view
  recoveryPrepareFollowsHighest : ∀ voter vote, config.byzantine voter = false → 0 < vote.view →
    history.signedVote .prepare vote voter = true →
    ∃ certificate : ChangeCertificate config history vote.view, certificate.followsHighest vote.candidate

theorem same_view_prepare_agreement {config : EpochConfig Validator}
    {history : History Validator Candidate} (honest : HonestRules config history)
    {a b : Statement Candidate} (sameView : a.view = b.view)
    (first : HasQC config history .prepare a) (second : HasQC config history .prepare b) :
    a.candidate = b.candidate := by
  obtain ⟨voter, _, votedFirst, votedSecond, isHonest⟩ := quorum_overlap config first second
  exact honest.prepareOnce voter a b isHonest sameView votedFirst votedSecond

theorem commit_qc_has_prepare_qc {config : EpochConfig Validator}
    {history : History Validator Candidate} (honest : HonestRules config history)
    {vote : Statement Candidate} (commit : HasQC config history .commit vote) :
    HasQC config history .prepare vote := by
  obtain ⟨voter, _, voted, _, isHonest⟩ := quorum_overlap config commit commit
  exact honest.commitRequiresPrepare voter vote isHonest voted

/-- The induction considers every intermediate view in which a prepare certificate exists. -/
theorem commit_preserved_in_later_prepares {config : EpochConfig Validator}
    {history : History Validator Candidate} (honest : HonestRules config history)
    {decided proposed : Statement Candidate} (commit : HasQC config history .commit decided)
    (notEarlier : decided.view ≤ proposed.view) (prepare : HasQC config history .prepare proposed) :
    proposed.candidate = decided.candidate := by
  have decidedPrepared := commit_qc_has_prepare_qc honest commit
  have preserve : ∀ view, ∀ vote : Statement Candidate, vote.view = view →
      decided.view ≤ vote.view → HasQC config history .prepare vote →
        vote.candidate = decided.candidate := by
    intro view
    induction view using Nat.strongRecOn with
    | ind view earlier =>
        intro vote inView voteNotEarlier votePrepared
        by_cases sameView : vote.view = decided.view
        · exact same_view_prepare_agreement honest sameView votePrepared decidedPrepared
        have laterView : decided.view < vote.view := by omega
        have recoveryView : 0 < vote.view := by omega
        obtain ⟨preparer, _, voted, _, honestPreparer⟩ := quorum_overlap config votePrepared votePrepared
        obtain ⟨certificate, followsHighest⟩ :=
          honest.recoveryPrepareFollowsHighest preparer vote honestPreparer recoveryView voted
        obtain ⟨reporter, _, committed, reported, honestReporter⟩ :=
          quorum_overlap config commit certificate.enough
        obtain ⟨locked, reportedLock, lockNotEarlier⟩ := honest.reportPreservesCommitLock
          reporter decided vote.view (certificate.prepared reporter) honestReporter
          committed (certificate.signed reporter reported) laterView
        rcases followsHighest with allEmpty | ⟨source, highest, sent, reportedHighest, chosen, maximal⟩
        · have empty := allEmpty reporter reported
          rw [reportedLock] at empty
          cases empty
        · obtain ⟨highestEarlier, highestPrepared⟩ := certificate.validPrepared source highest sent reportedHighest
          have highestNotEarlier := Nat.le_trans lockNotEarlier (maximal reporter locked reported reportedLock)
          have matching := earlier highest.view (by rw [← inView]; exact highestEarlier) highest rfl
            highestNotEarlier highestPrepared
          exact chosen.symm.trans matching
  exact preserve proposed.view proposed rfl notEarlier prepare

/-- Complete commit certificates for one epoch agree, including across view changes. -/
theorem commit_agreement {config : EpochConfig Validator} {history : History Validator Candidate}
    (honest : HonestRules config history) {a b : Statement Candidate}
    (first : HasQC config history .commit a) (second : HasQC config history .commit b) :
    a.candidate = b.candidate := by
  rcases Nat.le_total a.view b.view with ordered | ordered
  · exact (commit_preserved_in_later_prepares honest first ordered
      (commit_qc_has_prepare_qc honest second)).symm
  · exact commit_preserved_in_later_prepares honest second ordered (commit_qc_has_prepare_qc honest first)

section DurableJournal

structure DurableState (Candidate : Type v) where
  view : Nat
  prepareSeal : Option Candidate
  commitSeal : Option Candidate
  lock : Option (Statement Candidate)
  reportSeal : Option (Option (Statement Candidate))

structure JournalState (Candidate : Type v) where
  durable : DurableState Candidate
  online : Bool

inductive JournalEvent (Candidate : Type v) where
  | silent
  | vote (phase : Phase) (statement : Statement Candidate)
  | report (target : Nat) (prepared : Option (Statement Candidate))

/-!
The recorded events authorize release of a vote or report. Sealing and release
can be separated by a crash. A failed write authorizes no event and can leave
the journal unavailable. Reopening resumes from the same durable record.
`sealLock` precedes `sealCommit`, so a crash between those steps retains the lock.
-/
inductive JournalStep (admissible certified : Statement Candidate → Prop) :
    JournalState Candidate → JournalEvent Candidate → JournalState Candidate → Prop where
  | idle {state} : JournalStep admissible certified state .silent state
  | crash {state} :
      JournalStep admissible certified state .silent { state with online := false }
  | reopen {state} (offline : state.online = false) :
      JournalStep admissible certified state .silent { state with online := true }
  | sealPrepare {state candidate} (online : state.online = true)
      (compatible : state.durable.prepareSeal = none ∨ state.durable.prepareSeal = some candidate)
      (proposal : admissible ⟨state.durable.view, candidate⟩) :
      JournalStep admissible certified state (.vote .prepare ⟨state.durable.view, candidate⟩)
        { state with durable := { state.durable with prepareSeal := some candidate } }
  | sealLock {state candidate} (online : state.online = true)
      (prepared : state.durable.prepareSeal = some candidate)
      (certificate : certified ⟨state.durable.view, candidate⟩)
      (monotone : ∀ prior, state.durable.lock = some prior → prior.view ≤ state.durable.view) :
      JournalStep admissible certified state .silent
        { state with durable := { state.durable with lock := some ⟨state.durable.view, candidate⟩ } }
  | sealCommit {state candidate} (online : state.online = true)
      (locked : state.durable.lock = some ⟨state.durable.view, candidate⟩)
      (compatible : state.durable.commitSeal = none ∨ state.durable.commitSeal = some candidate)
      (certificate : certified ⟨state.durable.view, candidate⟩) :
      JournalStep admissible certified state (.vote .commit ⟨state.durable.view, candidate⟩)
        { state with durable := { state.durable with commitSeal := some candidate } }
  | enterView {state target} (online : state.online = true) (later : state.durable.view < target) :
      JournalStep admissible certified state (.report target state.durable.lock)
        { state with durable := { state.durable with
            view := target, prepareSeal := none, commitSeal := none, reportSeal := some state.durable.lock } }

theorem restart_round_trip {admissible certified : Statement Candidate → Prop}
    (state : JournalState Candidate) (online : state.online = true) :
    ∃ offline, JournalStep admissible certified state .silent offline ∧
      offline.durable = state.durable ∧ JournalStep admissible certified offline .silent state := by
  cases state with
  | mk durable running =>
      cases running
      · cases online
      · exact ⟨⟨durable, false⟩, .crash, rfl, .reopen rfl⟩

structure DurableProgress (before after : DurableState Candidate) : Prop where
  viewGrows : before.view ≤ after.view
  prepareUnchangedInView : before.view = after.view → ∀ candidate,
    before.prepareSeal = some candidate → after.prepareSeal = some candidate
  lockGrows : ∀ prior, before.lock = some prior →
    ∃ current, after.lock = some current ∧ prior.view ≤ current.view

private theorem DurableProgress.refl (state : DurableState Candidate) : DurableProgress state state :=
  ⟨Nat.le_refl _, fun _ _ sealed => sealed, fun prior locked => ⟨prior, locked, Nat.le_refl _⟩⟩

private theorem DurableProgress.trans {a b c : DurableState Candidate}
    (first : DurableProgress a b) (second : DurableProgress b c) : DurableProgress a c := by
  refine ⟨Nat.le_trans first.viewGrows second.viewGrows, ?_, ?_⟩
  · intro same candidate sealed
    have between₁ := first.viewGrows
    have between₂ := second.viewGrows
    exact second.prepareUnchangedInView (by omega) candidate
      (first.prepareUnchangedInView (by omega) candidate sealed)
  · intro prior locked
    obtain ⟨intermediate, existsIntermediate, intermediateView⟩ := first.lockGrows prior locked
    obtain ⟨current, existsCurrent, currentView⟩ := second.lockGrows intermediate existsIntermediate
    exact ⟨current, existsCurrent, Nat.le_trans intermediateView currentView⟩

theorem JournalStep.progress {admissible certified : Statement Candidate → Prop} {before event after}
    (step : JournalStep admissible certified before event after) :
    DurableProgress before.durable after.durable := by
  cases step with
  | idle | crash | reopen => exact DurableProgress.refl _
  | sealCommit =>
      exact ⟨Nat.le_refl _, fun _ _ sealed => sealed, fun prior locked => ⟨prior, locked, Nat.le_refl _⟩⟩
  | sealPrepare _ compatible _ =>
      refine ⟨Nat.le_refl _, ?_, fun prior locked => ⟨prior, locked, Nat.le_refl _⟩⟩
      intro _ _ sealed
      rcases compatible with empty | same
      · rw [empty] at sealed
        cases sealed
      · rwa [same] at sealed
  | sealLock _ _ _ monotone =>
      exact ⟨Nat.le_refl _, fun _ _ sealed => sealed, fun prior locked => ⟨_, rfl, monotone prior locked⟩⟩
  | enterView _ later =>
      exact ⟨Nat.le_of_lt later, fun same => False.elim (Nat.ne_of_lt later same),
        fun prior locked => ⟨prior, locked, Nat.le_refl _⟩⟩

private theorem JournalStep.prepare_facts {admissible certified : Statement Candidate → Prop}
    {before after vote} (step : JournalStep admissible certified before (.vote .prepare vote) after) :
    after.durable.view = vote.view ∧ after.durable.prepareSeal = some vote.candidate ∧ admissible vote := by
  cases step with
  | sealPrepare _ _ proposal => exact ⟨rfl, rfl, proposal⟩

private theorem JournalStep.commit_facts {admissible certified : Statement Candidate → Prop}
    {before after vote} (step : JournalStep admissible certified before (.vote .commit vote) after) :
    before.durable.view = vote.view ∧ before.durable.lock = some vote ∧ certified vote := by
  cases step with
  | sealCommit _ locked _ certificate => exact ⟨rfl, locked, certificate⟩

private theorem JournalStep.report_facts {admissible certified : Statement Candidate → Prop}
    {before after target reported}
    (step : JournalStep admissible certified before (.report target reported) after) :
    after.durable.view = target ∧ reported = before.durable.lock := by
  cases step with
  | enterView => exact ⟨rfl, rfl⟩

/-- A finite execution can be extended by silent idle steps. -/
structure JournalTrace (admissible certified : Statement Candidate → Prop) where
  state : Nat → JournalState Candidate
  event : Nat → JournalEvent Candidate
  legal : ∀ time, JournalStep admissible certified (state time) (event time) (state (time + 1))

theorem JournalTrace.progress {admissible certified : Statement Candidate → Prop}
    (journal : JournalTrace admissible certified) {first last : Nat} (ordered : first ≤ last) :
    DurableProgress (journal.state first).durable (journal.state last).durable := by
  obtain ⟨distance, rfl⟩ := Nat.exists_eq_add_of_le ordered
  induction distance with
  | zero => exact DurableProgress.refl _
  | succ distance ih =>
      exact (ih (Nat.le_add_right first distance)).trans (journal.legal (first + distance)).progress

private theorem JournalTrace.prepare_at {admissible certified : Statement Candidate → Prop}
    (journal : JournalTrace admissible certified) {time vote}
    (event : journal.event time = .vote .prepare vote) :
    (journal.state (time + 1)).durable.view = vote.view ∧
      (journal.state (time + 1)).durable.prepareSeal = some vote.candidate ∧ admissible vote := by
  have step := journal.legal time
  rw [event] at step
  exact step.prepare_facts

private theorem JournalTrace.commit_at {admissible certified : Statement Candidate → Prop}
    (journal : JournalTrace admissible certified) {time vote}
    (event : journal.event time = .vote .commit vote) :
    (journal.state time).durable.view = vote.view ∧
      (journal.state time).durable.lock = some vote ∧ certified vote := by
  have step := journal.legal time
  rw [event] at step
  exact step.commit_facts

private theorem JournalTrace.report_at {admissible certified : Statement Candidate → Prop}
    (journal : JournalTrace admissible certified) {time target reported}
    (event : journal.event time = .report target reported) :
    (journal.state (time + 1)).durable.view = target ∧ reported = (journal.state time).durable.lock := by
  have step := journal.legal time
  rw [event] at step
  exact step.report_facts

private theorem JournalTrace.prepare_once {admissible certified : Statement Candidate → Prop}
    (journal : JournalTrace admissible certified) {first second : Nat} {a b : Statement Candidate}
    (earlier : first ≤ second) (sameView : a.view = b.view)
    (firstVote : journal.event first = .vote .prepare a) (secondVote : journal.event second = .vote .prepare b) :
    a.candidate = b.candidate := by
  obtain ⟨firstView, firstSeal, _⟩ := journal.prepare_at firstVote
  obtain ⟨secondView, secondSeal, _⟩ := journal.prepare_at secondVote
  have retained := (journal.progress (Nat.succ_le_succ earlier)).prepareUnchangedInView
    (firstView.trans (sameView.trans secondView.symm)) a.candidate firstSeal
  exact Option.some.inj (retained.symm.trans secondSeal)

private theorem JournalTrace.report_covers_commit {admissible certified : Statement Candidate → Prop}
    (journal : JournalTrace admissible certified) {commitTime reportTime : Nat}
    {vote : Statement Candidate} {target : Nat} {reported : Option (Statement Candidate)}
    (commit : journal.event commitTime = .vote .commit vote)
    (report : journal.event reportTime = .report target reported) (higher : vote.view < target) :
    ∃ locked, reported = some locked ∧ vote.view ≤ locked.view := by
  obtain ⟨commitView, commitLock, _⟩ := journal.commit_at commit
  obtain ⟨reportView, reportLock⟩ := journal.report_at report
  have ordered : commitTime ≤ reportTime := by
    by_cases inOrder : commitTime ≤ reportTime
    · exact inOrder
    · have growth := (journal.progress (first := reportTime + 1) (last := commitTime) (by omega)).viewGrows
      omega
  obtain ⟨locked, carried, notEarlier⟩ := (journal.progress ordered).lockGrows vote commitLock
  exact ⟨locked, reportLock.trans carried, notEarlier⟩

def Admissible (config : EpochConfig Validator) (history : History Validator Candidate)
    (vote : Statement Candidate) : Prop :=
  0 < vote.view → ∃ certificate : ChangeCertificate config history vote.view,
    certificate.followsHighest vote.candidate

/-- Authentication links each honest network statement to its durable authorization. -/
structure DurableRealization (config : EpochConfig Validator) (history : History Validator Candidate) where
  journal : Validator → JournalTrace (Admissible config history) (HasQC config history .prepare)
  voteSealed : ∀ voter phase vote, config.byzantine voter = false →
    history.signedVote phase vote voter = true → ∃ time, (journal voter).event time = .vote phase vote
  reportSealed : ∀ voter target reported, config.byzantine voter = false →
    history.signedReport voter target reported → ∃ time, (journal voter).event time = .report target reported

theorem DurableRealization.honest_rules {config : EpochConfig Validator}
    {history : History Validator Candidate} (durable : DurableRealization config history) :
    HonestRules config history where
  prepareOnce := by
    intro voter a b honest sameView votedA votedB
    obtain ⟨first, sealedA⟩ := durable.voteSealed voter .prepare a honest votedA
    obtain ⟨second, sealedB⟩ := durable.voteSealed voter .prepare b honest votedB
    rcases Nat.le_total first second with ordered | ordered
    · exact (durable.journal voter).prepare_once ordered sameView sealedA sealedB
    · exact ((durable.journal voter).prepare_once ordered sameView.symm sealedB sealedA).symm
  commitRequiresPrepare := by
    intro voter vote honest voted
    obtain ⟨_, sealed⟩ := durable.voteSealed voter .commit vote honest voted
    exact ((durable.journal voter).commit_at sealed).2.2
  reportPreservesCommitLock := by
    intro voter vote target reported honest voted sent higher
    obtain ⟨_, sealedCommit⟩ := durable.voteSealed voter .commit vote honest voted
    obtain ⟨_, sealedReport⟩ := durable.reportSealed voter target reported honest sent
    exact (durable.journal voter).report_covers_commit sealedCommit sealedReport higher
  recoveryPrepareFollowsHighest := by
    intro voter vote honest higher voted
    obtain ⟨_, sealed⟩ := durable.voteSealed voter .prepare vote honest voted
    exact ((durable.journal voter).prepare_at sealed).2.2 higher

theorem agreement_across_restarts {config : EpochConfig Validator}
    {history : History Validator Candidate} (durable : DurableRealization config history)
    {a b : Statement Candidate} (first : HasQC config history .commit a)
    (second : HasQC config history .commit b) : a.candidate = b.candidate :=
  commit_agreement durable.honest_rules first second

end DurableJournal

#print axioms commit_agreement
#print axioms agreement_across_restarts

end BlossomConsensusSafety
