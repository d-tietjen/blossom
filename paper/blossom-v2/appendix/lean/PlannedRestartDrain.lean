import Std

/-!
# Confirmed signing drain and planned restart

The draining branch of Blossom `confirmed_signing_renewal_cap` at
`3e04948b61689bbd96230ec8991842e9495c4fbd` computes its live and archive
credit from the smaller watermark. This natural-number model assumes the
addition fits the Rust nonce type, so saturation has no effect. It abstracts
a successful marker write and assumes the coordinator holds the same drain
operation and ceiling with no marker or certified archive rollback.

The readiness fields follow Eroica `ready_to_stop` at
`6686a128a496d5946cd399c6a4aaaa2df96c055f`. Each report is an observation of
one signer on the agreed chain. The cluster result assumes the operator
observes all six ready at one ceiling and reopens their retained markers.
A trace includes only drain renewals. Runtime snapshot consistency, storage
atomicity, authenticated certificates, and continued progress are assumptions
or separate refinement obligations.
-/

namespace BlossomPlannedRestartDrain

structure CreditSample where
  committed : Nat
  archived : Nat
  restartFenced : Bool

/-- Draining keeps a reached or restart-fenced reservation unchanged. -/
def drainCap (sample : CreditSample) (window ceiling reserved : Nat) : Nat :=
  if sample.restartFenced = true ∨ ceiling = reserved then reserved
  else max reserved (min ceiling (min sample.committed sample.archived + window))

theorem drain_cap_monotone_and_bounded (sample : CreditSample)
    {window ceiling reserved : Nat} (withinCeiling : reserved ≤ ceiling) :
    reserved ≤ drainCap sample window ceiling reserved ∧
      drainCap sample window ceiling reserved ≤ ceiling := by
  unfold drainCap
  split
  · exact ⟨Nat.le_refl _, withinCeiling⟩
  · exact ⟨Nat.le_max_left _ _, Nat.max_le.mpr ⟨withinCeiling, Nat.min_le_left _ _⟩⟩

theorem reached_drain_cap_stays_at_ceiling (sample : CreditSample)
    (window ceiling : Nat) : drainCap sample window ceiling ceiling = ceiling := by
  simp [drainCap]

theorem drain_reaches_ceiling_with_credit (sample : CreditSample)
    {window ceiling reserved : Nat} (unfenced : sample.restartFenced = false)
    (withinCeiling : reserved ≤ ceiling)
    (enoughCredit : ceiling ≤ min sample.committed sample.archived + window) :
    drainCap sample window ceiling reserved = ceiling := by
  by_cases already : ceiling = reserved
  · simp [drainCap, already]
  · simp [drainCap, unfenced, already, Nat.min_eq_left enoughCredit,
      Nat.max_eq_right withinCeiling]

structure StopReport (Digest : Type u) where
  throughNonce : Option Nat
  reservedThrough : Nat
  certifiedNonce : Nat
  archiveNonce : Option Nat
  appliedNonce : Nat
  certifiedHash : Digest
  appliedHash : Digest
  ledgerStateRoot : Option Digest

/-- The local Eroica readiness predicate at the agreed ceiling. -/
structure ReadyToStop {Digest : Type u} (report : StopReport Digest)
    (ceiling : Nat) : Prop where
  drainingThrough : report.throughNonce = some ceiling
  reservedAtCeiling : report.reservedThrough = ceiling
  certifiedAtCeiling : report.certifiedNonce = ceiling
  archivedAtCeiling : report.archiveNonce = some ceiling
  appliedAtCeiling : report.appliedNonce = ceiling
  matchingHash : report.appliedHash = report.certifiedHash
  aggregateRootPresent : ∃ root, report.ledgerStateRoot = some root

theorem ready_to_stop_target_matches {Digest : Type u} {report : StopReport Digest}
    {ceiling : Nat} (ready : ReadyToStop report ceiling) :
    (report.certifiedNonce, report.certifiedHash) = (ceiling, report.certifiedHash) ∧
      (report.appliedNonce, report.appliedHash) = (ceiling, report.certifiedHash) := by
  constructor
  · rw [ready.certifiedAtCeiling]
  · rw [ready.appliedAtCeiling, ready.matchingHash]

/-- Only the renewal steps while the same durable drain remains active. -/
def renewDuringHold (window ceiling reserved : Nat) : List CreditSample → Nat
  | [] => reserved
  | sample :: rest => renewDuringHold window ceiling (drainCap sample window ceiling reserved) rest

theorem held_drain_preserves_ceiling (window ceiling : Nat) (samples : List CreditSample) :
    renewDuringHold window ceiling ceiling samples = ceiling := by
  induction samples with
  | nil => rfl
  | cons sample rest ih =>
    rw [renewDuringHold, reached_drain_cap_stays_at_ceiling]
    exact ih

/-- Reopen installs a lower fence at the retained marker cap. -/
def SigningPermitted (blockedThrough reservedThrough nonce : Nat) : Prop :=
  blockedThrough < nonce ∧ nonce ≤ reservedThrough

theorem six_ready_signers_fenced_before_resume {Digest : Type u} (window ceiling : Nat)
    (reports : Fin 6 → StopReport Digest) (markers : Fin 6 → Nat)
    (samples : Fin 6 → List CreditSample)
    (ready : ∀ validator, ReadyToStop (reports validator) ceiling)
    (retained : ∀ validator, markers validator = (reports validator).reservedThrough) :
    ∀ validator nonce, ¬ SigningPermitted (markers validator)
      (renewDuringHold window ceiling (markers validator) (samples validator)) nonce := by
  intro validator nonce permitted
  have markerAtCeiling : markers validator = ceiling :=
    (retained validator).trans (ready validator).reservedAtCeiling
  rw [markerAtCeiling, held_drain_preserves_ceiling] at permitted
  exact (Nat.not_lt_of_ge permitted.2) permitted.1

#print axioms drain_cap_monotone_and_bounded
#print axioms drain_reaches_ceiling_with_credit
#print axioms ready_to_stop_target_matches
#print axioms held_drain_preserves_ceiling
#print axioms six_ready_signers_fenced_before_resume

end BlossomPlannedRestartDrain
