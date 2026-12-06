import QuorumStructure

/-!
# Final certificate safety across Blossom topology rounds

The model fixes one epoch target, its authenticated parent committee, and one
canonical schedule with a positive number of topology rounds. Every certificate
is from that schedule's final round. Intermediate-round messages are arbitrary:
they may disagree and no partial-certificate agreement is assumed.

An honest validator's final epoch-hash signature must be a `send` event of its
durable journal. `reserve` seals one digest before a send; crash and reopen keep
the seal. The Byzantine set is fixed before the trace and fits the strict
one-third budget. The proof does not refine Rust storage, optional vote-log
configuration, signature verification, topology construction, availability,
transaction validity, or liveness.
-/

namespace BlossomTopologyRoundSafety

open BlossomQuorumAudit

structure EpochScope (Validator : Type u) (Target : Type w) where
  target : Target
  committee : Committee Validator
  positiveCommittee : 0 < committee.members.length
  byzantine : Validator → Bool
  boundedByzantine :
    committee.members.countP byzantine ≤ strictFaultBudget committee.members.length
  topologyRounds : Nat
  positiveRounds : 0 < topologyRounds

structure JournalState (Digest : Type v) where
  sealed : Option Digest
  online : Bool

inductive JournalEvent (Digest : Type v) where
  | idle
  | reserve (digest : Digest)
  | send (digest : Digest)
  | crash
  | reopen

/-- A successful reserve represents durable storage before the signature is sent. -/
inductive JournalStep {Digest : Type v} :
    JournalState Digest → JournalEvent Digest → JournalState Digest → Prop where
  | idle {state} : JournalStep state .idle state
  | reserve {state digest} (online : state.online = true)
      (compatible : state.sealed = none ∨ state.sealed = some digest) :
      JournalStep state (.reserve digest) { state with sealed := some digest }
  | send {state digest} (online : state.online = true)
      (sealed : state.sealed = some digest) :
      JournalStep state (.send digest) state
  | crash {state} :
      JournalStep state .crash { state with online := false }
  | reopen {state} (offline : state.online = false) :
      JournalStep state .reopen { state with online := true }

theorem JournalStep.preserves_seal {Digest : Type v}
    {before after : JournalState Digest} {event : JournalEvent Digest}
    (step : JournalStep before event after) :
    ∀ digest, before.sealed = some digest → after.sealed = some digest := by
  cases step with
  | idle | send | crash | reopen => exact fun _ sealed => sealed
  | reserve _ compatible =>
      intro prior sealed
      rcases compatible with empty | same
      · rw [empty] at sealed
        cases sealed
      · rwa [same] at sealed

theorem JournalStep.send_is_sealed {Digest : Type v}
    {before after : JournalState Digest} {digest : Digest}
    (step : JournalStep before (.send digest) after) :
    before.sealed = some digest := by
  cases step with
  | send _ sealed => exact sealed

/-- A crash/reopen pair cannot replace the sealed epoch digest. -/
theorem crash_reopen_preserves_seal {Digest : Type v}
    (state : JournalState Digest) (online : state.online = true) :
    ∃ offline, JournalStep state .crash offline ∧
      offline.sealed = state.sealed ∧ JournalStep offline .reopen state := by
  cases state with
  | mk sealed running =>
      cases running
      · cases online
      · exact ⟨⟨sealed, false⟩, .crash, rfl, .reopen rfl⟩

/-- The trace can be extended by idle steps; it has no bound on restarts. -/
structure JournalTrace (Digest : Type v) where
  state : Nat → JournalState Digest
  event : Nat → JournalEvent Digest
  legal : ∀ time, JournalStep (state time) (event time) (state (time + 1))

theorem JournalTrace.seal_persists {Digest : Type v} (trace : JournalTrace Digest)
    {first last : Nat} (ordered : first ≤ last) :
    ∀ digest, (trace.state first).sealed = some digest →
      (trace.state last).sealed = some digest := by
  obtain ⟨distance, rfl⟩ := Nat.exists_eq_add_of_le ordered
  induction distance with
  | zero => exact fun _ sealed => sealed
  | succ distance previous =>
      intro digest sealed
      have atPrevious := previous (Nat.le_add_right first distance) digest sealed
      exact (trace.legal (first + distance)).preserves_seal digest atPrevious

theorem JournalTrace.sends_one_digest {Digest : Type v} (trace : JournalTrace Digest)
    {first second : Nat} {a b : Digest}
    (sentA : trace.event first = .send a)
    (sentB : trace.event second = .send b) : a = b := by
  have sealedA : (trace.state first).sealed = some a := by
    have step := trace.legal first
    rw [sentA] at step
    exact step.send_is_sealed
  have sealedB : (trace.state second).sealed = some b := by
    have step := trace.legal second
    rw [sentB] at step
    exact step.send_is_sealed
  rcases Nat.le_total first second with order | order
  · exact Option.some.inj ((trace.seal_persists order a sealedA).symm.trans sealedB)
  · exact (Option.some.inj ((trace.seal_persists order b sealedB).symm.trans sealedA)).symm

/-- Prior topology rounds have no value-agreement constraint. -/
structure Execution (Validator : Type u) (Digest : Type v) where
  priorRoundMessage : Nat → Validator → Option Digest
  journal : Validator → JournalTrace Digest

/-- A verified global certificate for the one canonical final topology round. -/
structure FinalCertificate (scope : EpochScope Validator Target)
    (execution : Execution Validator Digest) where
  round : Nat
  isFinal : round + 1 = scope.topologyRounds
  digest : Digest
  voters : Validator → Bool
  quorum : ordinaryThreshold scope.committee.members.length ≤
    scope.committee.members.countP voters
  authenticatedHonestVote : ∀ voter, scope.byzantine voter = false →
    voters voter = true → ∃ time, (execution.journal voter).event time = .send digest

/-- Two authenticated global final certificates for one epoch have one digest. -/
theorem final_certificates_agree {Validator : Type u} {Digest : Type v} {Target : Type w}
    (scope : EpochScope Validator Target) (execution : Execution Validator Digest)
    (first second : FinalCertificate scope execution) :
    first.digest = second.digest := by
  obtain ⟨voter, _, inFirst, inSecond, honest⟩ :=
    ordinary_threshold_honest_intersection scope.committee first.voters second.voters
      scope.byzantine scope.positiveCommittee scope.boundedByzantine
      first.quorum second.quorum
  obtain ⟨firstTime, sentFirst⟩ := first.authenticatedHonestVote voter honest inFirst
  obtain ⟨secondTime, sentSecond⟩ := second.authenticatedHonestVote voter honest inSecond
  exact (execution.journal voter).sends_one_digest sentFirst sentSecond

#print axioms JournalTrace.sends_one_digest
#print axioms final_certificates_agree

end BlossomTopologyRoundSafety
