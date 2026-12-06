import Std

/-!
# Confirmed signer reservation boundary

This is a small model of the background verified archive's signing fence.
`durableCap` is the largest nonce retained in the signer marker; `exposedCap`
is the largest nonce the running process permits. A successful renewal writes
the marker before increasing `exposedCap`. A failed write can leave either the
old marker or a newer marker, but cannot increase `exposedCap`.

The model assumes a single signer identity and epoch target, checked nonce
arithmetic, no rollback or replacement of the durable marker and certified
archive, and a crash that discards all volatile signing state. On restart the
signer only resumes above the recovered marker cap. The archive watermark is
advanced only after a certified record is durably stored. These are runtime
refinement obligations, not conclusions of this file. This model does not prove
certificate validity, consensus agreement, storage atomicity, or liveness.
-/

namespace BlossomArchiveSigningReservation

structure State where
  archived : Nat
  durableCap : Nat
  exposedCap : Nat

/-- The running allowance is never ahead of its marker, and the marker was
credited by a durable archive prefix plus the configured window. -/
def Valid (window : Nat) (state : State) : Prop :=
  state.exposedCap ≤ state.durableCap ∧
    state.durableCap ≤ state.archived + window

def MaySignLive (state : State) (nonce : Nat) : Prop :=
  nonce ≤ state.exposedCap

def MaySignAfterRestart (recoveredCap nonce : Nat) : Prop :=
  recoveredCap < nonce

/-- Every nonce authorized in the live process is covered by the marker. -/
theorem live_authorization_is_durable {window : Nat} {state : State} {nonce : Nat}
    (invariant : Valid window state) (authorized : MaySignLive state nonce) :
    nonce ≤ state.durableCap := by
  exact Nat.le_trans authorized invariant.1

/-- Archive credit bounds every newly authorized nonce. -/
theorem live_authorization_within_archive_window {window : Nat}
    {state : State} {nonce : Nat} (invariant : Valid window state)
    (authorized : MaySignLive state nonce) :
    nonce ≤ state.archived + window := by
  exact Nat.le_trans (live_authorization_is_durable invariant authorized) invariant.2

/-- A renewal is published to the live process only after the marker write. -/
def completedRenewal (state : State) (newCap : Nat) : State :=
  { state with durableCap := newCap, exposedCap := newCap }

theorem completed_renewal_preserves_invariant {window : Nat} (state : State)
    (newCap : Nat) (monotone : state.durableCap ≤ newCap)
    (credited : newCap ≤ state.archived + window) :
    Valid window (completedRenewal state newCap) ∧
      state.durableCap ≤ (completedRenewal state newCap).durableCap := by
  exact ⟨⟨Nat.le_refl newCap, credited⟩, monotone⟩

/-- A write that never becomes durable leaves both caps unchanged. -/
def failedBeforeWrite (state : State) : State := state

/-- If the write fails before it becomes durable, neither cap advances. -/
theorem failed_write_preserves_invariant {window : Nat} (state : State)
    (invariant : Valid window state) :
    Valid window (failedBeforeWrite state) ∧
      (failedBeforeWrite state).exposedCap = state.exposedCap := by
  exact ⟨invariant, rfl⟩

/-- A renamed marker that later reports an error can only be more restrictive:
the running process still advertises its old allowance. -/
def withheldAfterWrite (state : State) (newCap : Nat) : State :=
  { state with durableCap := newCap }

theorem withheld_write_preserves_invariant {window : Nat} (state : State)
    (invariant : Valid window state) (newCap : Nat)
    (monotone : state.durableCap ≤ newCap)
    (credited : newCap ≤ state.archived + window) :
    Valid window (withheldAfterWrite state newCap) ∧
      (withheldAfterWrite state newCap).exposedCap = state.exposedCap := by
  exact ⟨⟨Nat.le_trans invariant.1 monotone, credited⟩, rfl⟩

/-- A monotonically advancing durable archive cannot invalidate its credit. -/
theorem archive_advance_preserves_invariant {window : Nat} (state : State)
    (invariant : Valid window state) (nextArchive : Nat)
    (monotone : state.archived ≤ nextArchive) :
    Valid window { state with archived := nextArchive } := by
  constructor
  · exact invariant.1
  · exact Nat.le_trans invariant.2 (Nat.add_le_add_right monotone window)

/-- No previously authorized nonce can be signed again after a crash when
recovery does not roll the durable marker back. -/
theorem restart_excludes_prior_authorization {window : Nat} {state : State}
    {nonce recoveredCap : Nat} (invariant : Valid window state)
    (authorized : MaySignLive state nonce)
    (noRollback : state.durableCap ≤ recoveredCap) :
    ¬ MaySignAfterRestart recoveredCap nonce := by
  intro resumed
  have oldBound := live_authorization_is_durable invariant authorized
  exact Nat.not_lt_of_ge (Nat.le_trans oldBound noRollback) resumed

/-- Concrete liveness counterexample: six identical signers recover head 1
and cap 8. Without an external certificate moving the head beyond the cap,
none can sign the next target 2. This is a limitation, not a safety failure. -/
theorem six_identical_restarts_can_stall :
    ∀ _validator : Fin 6, ¬ MaySignAfterRestart 8 2 := by
  intro _validator
  intro resumed
  exact Nat.not_lt_of_ge (by decide : 2 ≤ 8) resumed

#print axioms live_authorization_within_archive_window
#print axioms completed_renewal_preserves_invariant
#print axioms failed_write_preserves_invariant
#print axioms withheld_write_preserves_invariant
#print axioms restart_excludes_prior_authorization
#print axioms six_identical_restarts_can_stall

end BlossomArchiveSigningReservation
