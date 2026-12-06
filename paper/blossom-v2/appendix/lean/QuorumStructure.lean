import Std

/-!
# Blossom quorum thresholds and rank selection

The threshold definitions follow `supermajority_count` and `view_quorum_size`
in Blossom `1024ceb27150da0a39613295ae35372266608816`. The rank definitions
follow the line arithmetic in `algorithm_with_size` and `push_quorum_members`.
They use natural-number arithmetic and a total lookup at each in-range rank.
Connecting the rank model to a Rust call
requires the stated span and bounds, successful checked arithmetic, and a valid
ordered-index and key mapping.
-/

namespace BlossomQuorumAudit

def strictFaultBudget (n : Nat) : Nat := (n - 1) / 3

def ordinaryThreshold (n : Nat) : Nat := n - n / 3

def verifiedViewThreshold (n : Nat) : Nat := n - strictFaultBudget n

theorem ordinary_threshold_intersection_bound {n : Nat} (positive : 0 < n) :
    n + strictFaultBudget n < 2 * ordinaryThreshold n := by
  unfold strictFaultBudget ordinaryThreshold
  omega

theorem verified_view_intersection_bound {n : Nat} (positive : 0 < n) :
    n + strictFaultBudget n < 2 * verifiedViewThreshold n := by
  unfold verifiedViewThreshold strictFaultBudget
  omega

theorem six_validator_thresholds :
    strictFaultBudget 6 = 1 ∧ ordinaryThreshold 6 = 4 ∧ verifiedViewThreshold 6 = 5 := by
  decide

variable {Validator : Type u}

structure Committee (Validator : Type u) where
  members : List Validator
  distinct : members.Nodup

private theorem vote_count_bound (members : List Validator)
    (left right byzantine : Validator → Bool) :
    members.countP left + members.countP right ≤
      members.length + members.countP byzantine +
        members.countP (fun v => left v && right v && !byzantine v) := by
  induction members with
  | nil => simp
  | cons v members ih =>
      cases hl : left v <;> cases hr : right v <;> cases hb : byzantine v <;>
        simp [hl, hr, hb] <;> omega

private theorem honest_intersection_of_count {members : List Validator}
    {left right byzantine : Validator → Bool}
    (h : members.length + members.countP byzantine <
      members.countP left + members.countP right) :
    ∃ v ∈ members, left v = true ∧ right v = true ∧ byzantine v = false := by
  have votes := vote_count_bound members left right byzantine
  have positive : 0 < members.countP (fun v => left v && right v && !byzantine v) := by
    omega
  obtain ⟨v, member, honest⟩ := List.countP_pos_iff.mp positive
  exact ⟨v, member, by simpa [Bool.and_assoc] using honest⟩

/-- The voter predicates count distinct members of the same committee. -/
theorem ordinary_threshold_honest_intersection (committee : Committee Validator)
    (left right byzantine : Validator → Bool) (positive : 0 < committee.members.length)
    (faults : committee.members.countP byzantine ≤ strictFaultBudget committee.members.length)
    (leftVotes : ordinaryThreshold committee.members.length ≤ committee.members.countP left)
    (rightVotes : ordinaryThreshold committee.members.length ≤ committee.members.countP right) :
    ∃ v ∈ committee.members, left v = true ∧ right v = true ∧ byzantine v = false := by
  apply honest_intersection_of_count
  have bound := ordinary_threshold_intersection_bound positive
  omega

theorem verified_view_honest_intersection (committee : Committee Validator)
    (left right byzantine : Validator → Bool) (positive : 0 < committee.members.length)
    (faults : committee.members.countP byzantine ≤ strictFaultBudget committee.members.length)
    (leftVotes : verifiedViewThreshold committee.members.length ≤ committee.members.countP left)
    (rightVotes : verifiedViewThreshold committee.members.length ≤ committee.members.countP right) :
    ∃ v ∈ committee.members, left v = true ∧ right v = true ∧ byzantine v = false := by
  apply honest_intersection_of_count
  have bound := verified_view_intersection_bound positive
  omega

def firstRank (i span stride : Nat) : Nat := i - i % span + i % stride

/-- Expanding the base-`q` digit at the stride recovers the original rank. -/
theorem rank_in_full_span_line (i q stride : Nat) (positiveWidth : 0 < q) :
    (i / stride) % q < q ∧
      firstRank i (q * stride) stride + ((i / stride) % q) * stride = i := by
  refine ⟨Nat.mod_lt _ positiveWidth, ?_⟩
  unfold firstRank
  rw [← Nat.mul_div_self_eq_mod_sub_self, Nat.mul_comm q stride,
    ← Nat.div_div_eq_div_mul i stride q, Nat.mul_comm ((i / stride) % q) stride]
  have digit := congrArg (fun d : Nat => stride * d) (Nat.mod_add_div (i / stride) q)
  change stride * ((i / stride) % q + q * (i / stride / q)) = stride * (i / stride) at digit
  rw [Nat.mul_add, ← Nat.mul_assoc] at digit
  have rank := Nat.mod_add_div i stride
  omega

theorem distinct_line_slots {first stride j k : Nat} (positiveStride : 0 < stride)
    (differentSlots : j ≠ k) : first + j * stride ≠ first + k * stride := by
  intro sameRank
  exact differentSlots (Nat.eq_of_mul_eq_mul_right positiveStride (Nat.add_left_cancel sameRank))

theorem disjoint_base_and_remainder_ranks {base baseRank remainderRank : Nat}
    (inBase : baseRank < base) : baseRank ≠ base + remainderRank := by
  omega

theorem folded_rank_in_two_segments {i n base : Nat} (inRange : i < n)
    (twoSegments : n < 2 * base) : i = i % base ∨ i = base + i % base := by
  have positive : 0 < base := by omega
  have quotient : i / base < 2 := (Nat.div_lt_iff_lt_mul positive).2 (by omega)
  rcases Nat.lt_succ_iff_lt_or_eq.mp quotient with first | second
  · left
    have zero : i / base = 0 := Nat.lt_one_iff.mp first
    simpa [zero] using (Nat.div_add_mod i base).symm
  · right
    simpa [second] using (Nat.div_add_mod i base).symm

theorem lift_folded_line_membership {i n base first q stride : Nat} (inRange : i < n)
    (twoSegments : n < 2 * base)
    (foldedOnLine : ∃ k < q, first + k * stride = i % base) :
    ∃ k < q, i = first + k * stride ∨ i = base + first + k * stride := by
  obtain ⟨k, digitBound, foldedRank⟩ := foldedOnLine
  refine ⟨k, digitBound, ?_⟩
  rcases folded_rank_in_two_segments inRange twoSegments with firstSegment | secondSegment
  · exact Or.inl (firstSegment.trans foldedRank.symm)
  · exact Or.inr (by rw [secondSegment, ← foldedRank, Nat.add_assoc])

/-- A total lookup on valid ranks models the composed ordered-index and key lookup. -/
def mappedLineContains {n : Nat} (keyAtRank : Fin n → Validator)
    (base first q stride : Nat) (key : Validator) : Prop :=
  ∃ i : Fin n, (∃ k < q, i.val = first + k * stride ∨ i.val = base + first + k * stride) ∧
    keyAtRank i = key

theorem mapped_self_in_two_segment_line {n base q stride : Nat}
    (keyAtRank : Fin n → Validator) (i : Fin n) (positiveWidth : 0 < q)
    (twoSegments : n < 2 * base) :
    mappedLineContains keyAtRank base (firstRank (i.val % base) (q * stride) stride)
      q stride (keyAtRank i) := by
  have folded := rank_in_full_span_line (i.val % base) q stride positiveWidth
  exact ⟨i, lift_folded_line_membership i.isLt twoSegments ⟨_, folded.1, folded.2⟩, rfl⟩

#print axioms ordinary_threshold_honest_intersection
#print axioms verified_view_honest_intersection
#print axioms mapped_self_in_two_segment_line

end BlossomQuorumAudit
