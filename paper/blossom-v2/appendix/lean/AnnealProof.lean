module
prelude
public import Expected
import Anneal.MirWp
import Init.Data.Int.Lemmas
import Init.RCases

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp

private theorem natBits (n : Nat) (bounded : n < 2 ^ 64) :
    (BitVec.ofNat 128 n).toNat = n :=
  Nat.mod_eq_of_lt (Nat.lt_trans bounded (by decide))

private theorem isizeBits (n : Nat) (bounded : n < 2 ^ 64) :
    (BitVec.ofNat 128 n).toNat < intWidthModulus .isize := by
  rw [natBits n bounded]
  exact bounded

private theorem checkWord (n : Nat) (bounded : n < 2 ^ 64) :
    checkVal (.scalar ⟨.isize, false, BitVec.ofNat 128 n⟩) (.int .isize false) = true := by
  have trunc := truncateBits_of_toNat_lt (isizeBits n bounded)
  unfold checkVal Val.ty? ScalarVal.wf
  dsimp only
  rw [trunc, beq_self_eq_true]
  rfl

private theorem truncateNat (n : Nat) (bounded : n < 2 ^ 64) :
    truncateBits .isize (bvOfInt 128 (Int.ofNat n)) = BitVec.ofNat 128 n := by
  apply bitVec_eq_of_toNat_eq
  rw [truncateBits_bvOfInt_ofNat_toNat, natBits n bounded]
  exact Nat.mod_eq_of_lt bounded

private theorem divideWord (n : Nat) (bounded : n < 2 ^ 64) :
    evalBinOp .div (.scalar ⟨.isize, false, BitVec.ofNat 128 n⟩)
      (.scalar ⟨.isize, false, BitVec.ofNat 128 3⟩) =
      .ok (.scalar ⟨.isize, false, BitVec.ofNat 128 (n / 3)⟩) := by
  have quotientBound := Nat.lt_of_le_of_lt (Nat.div_le_self n 3) bounded
  have decoded := decodeScalar_unsigned_of_lt (isizeBits n bounded)
  rw [natBits n bounded] at decoded
  dsimp only [evalBinOp]
  rw [ite_bool_false (b := BinOp.div.isShift) rfl,
    ite_bool_false (b := !(IntWidth.beq .isize .isize && (false == false))) rfl, decoded]
  change evalArithOp .div .isize false (Int.ofNat n) 3 = _
  dsimp only [evalArithOp]
  rw [ite_bool_false (b := (true && ((3 : Int) == 0))) rfl,
      ite_bool_false (b := (false && true && _)) rfl, truncateScalar_unsigned_eq]
  dsimp only
  rw [ite_bool_false (b := (_ && BinOp.div.isUnchecked)) (Bool.and_false _),
      ite_bool_false (b := BinOp.div.isOverflowing) rfl]
  change (Except.ok (.scalar ⟨.isize, false, truncateBits .isize (bvOfInt 128 (Int.ofNat (n / 3)))⟩) :
    Except FaultKind Val) = _
  rw [truncateNat (n / 3) quotientBound]

private theorem subtractWord (n m : Nat) (bounded : n < 2 ^ 64) (ordered : m ≤ n) :
    evalBinOp .sub (.scalar ⟨.isize, false, BitVec.ofNat 128 n⟩)
      (.scalar ⟨.isize, false, BitVec.ofNat 128 m⟩) =
      .ok (.scalar ⟨.isize, false, BitVec.ofNat 128 (n - m)⟩) := by
  have smaller := Nat.lt_of_le_of_lt ordered bounded
  rw [evalBinOp_sub_eq,
    decodeScalar_unsigned_of_lt (isizeBits n bounded),
    decodeScalar_unsigned_of_lt (isizeBits m smaller),
    natBits n bounded, natBits m smaller]
  have difference : Int.ofNat n - Int.ofNat m = Int.ofNat (n - m) := (Int.ofNat_sub ordered).symm
  rw [difference, truncateNat (n - m) (Nat.lt_of_le_of_lt (Nat.sub_le ..) bounded)]

private def word (n : Nat) : Val := .scalar ⟨.isize, false, BitVec.ofNat 128 n⟩

private def slot (v : Val) : LocalSlot := .immediate (some v)

private def uninit : LocalSlot := .immediate none

private noncomputable def machine (block statement : Nat) (locals : List LocalSlot)
    (memory : MemoryState := entryMemory) : State :=
  { frames := [{ defId := 0, blockIdx := block, stmtIdx := statement, locals := locals }],
    callerMem := ⟨[]⟩, mem := memory }

private noncomputable def assignment (block statement destination : Nat)
    (computed : Except FaultKind (Val × List LocalSlot × MemoryState)) : StepResult State TerminalOut :=
  match computed with
  | .error fault => .fault fault
  | .ok (value, locals, memory) =>
    match writePlace locals memory destination (.int .isize false) value with
    | .error fault => .fault fault
    | .ok (locals', memory') => .step (machine block statement locals' memory')

set_option maxHeartbeats 600000 in
private theorem execution (n : Nat) (bounded : n < 2 ^ 64) :
    execProg (entryProgForBody Captured.program 0) 64 { args := Spec.args n }
      (fun outcome => outcome = Spec.answer n) := by
  have quotientBound := Nat.lt_of_le_of_lt (Nat.div_le_self n 3) bounded
  have differenceBound := Nat.lt_of_le_of_lt (Nat.sub_le n (n / 3)) bounded
  let initial := machine 0 0 [uninit, slot (word n), .dead, .dead, .dead, uninit]
  have checkedInput : checkVal (word n) (.int .isize false) = true := checkWord n bounded
  have initialState : initState (entryProgForBody Captured.program 0) { args := Spec.args n } = .ok initial := by
    change (if !(checkVal (word n) (.int .isize false) && true) then
      (Except.error .unsupported : Except FaultKind State) else .ok initial) = _
    rw [checkedInput]
    rfl
  unfold execProg
  rw [initialState]
  refine stepV1_exec_step (s' := machine 0 1 [uninit, slot (word n), uninit, .dead, .dead, uninit]) rfl ?_
  refine stepV1_exec_step (s' := machine 0 2 [uninit, slot (word n), slot (word n), .dead, .dead, uninit]) ?_ ?_
  · change assignment 0 2 2 (.ok (word n, [uninit, slot (word n), uninit, .dead, .dead, uninit],
      entryMemory)) = _
    simp only [assignment, writePlace, checkedInput] <;> rfl
  refine stepV1_exec_step (s' := machine 0 3 [uninit, slot (word n), slot (word n), uninit, .dead, uninit]) rfl ?_
  refine stepV1_exec_step (s' := machine 0 4 [uninit, slot (word n), slot (word n), uninit, uninit, uninit]) rfl ?_
  refine stepV1_exec_step
    (s' := machine 0 5 [uninit, slot (word n), slot (word n), uninit, slot (word n), uninit]) ?_ ?_
  · change assignment 0 5 4 (.ok (word n, [uninit, slot (word n), slot (word n), uninit, uninit, uninit],
      entryMemory)) = _
    simp only [assignment, writePlace, checkedInput] <;> rfl
  refine stepV1_exec_step
    (s' := machine 0 6 [uninit, slot (word n), slot (word n), uninit, slot (word n), slot (.bool false)]) rfl ?_
  refine stepV1_exec_step
    (s' := machine 1 0 [uninit, slot (word n), slot (word n), uninit, slot (word n), uninit]) rfl ?_
  refine stepV1_exec_step
    (s' := machine 1 1 [uninit, slot (word n), slot (word n), slot (word (n / 3)), uninit, uninit]) ?_ ?_
  · change assignment 1 1 3 (match evalBinOp .div (word n) (word 3) with
      | .error fault => .error fault
      | .ok result => .ok (result, [uninit, slot (word n), slot (word n), uninit, uninit, uninit], entryMemory)) = _
    have divWord : evalBinOp .div (word n) (word 3) = .ok (word (n / 3)) := divideWord n bounded
    rw [divWord]
    have checked : checkVal (word (n / 3)) (.int .isize false) = true := checkWord _ quotientBound
    simp only [assignment, writePlace, checked] <;> rfl
  refine stepV1_exec_step
    (s' := machine 1 2 [uninit, slot (word n), slot (word n), slot (word (n / 3)), .dead, uninit]) rfl ?_
  refine stepV1_exec_step
    (s' := machine 1 3 [slot (word (n - n / 3)), slot (word n), uninit, uninit, .dead, uninit]) ?_ ?_
  · change assignment 1 3 0 (match evalBinOp .sub (word n) (word (n / 3)) with
      | .error fault => .error fault
      | .ok result => .ok (result, [uninit, slot (word n), uninit, uninit, .dead, uninit], entryMemory)) = _
    have subWord : evalBinOp .sub (word n) (word (n / 3)) = .ok (word (n - n / 3)) :=
      subtractWord n (n / 3) bounded (Nat.div_le_self n 3)
    rw [subWord]
    have checked : checkVal (word (n - n / 3)) (.int .isize false) = true := checkWord _ differenceBound
    simp only [assignment, writePlace, checked] <;> rfl
  refine stepV1_exec_step
    (s' := machine 1 4 [slot (word (n - n / 3)), slot (word n), uninit, .dead, .dead, uninit]) rfl ?_
  refine stepV1_exec_step
    (s' := machine 1 5 [slot (word (n - n / 3)), slot (word n), .dead, .dead, .dead, uninit]) rfl ?_
  exact stepV1_exec_done (out := Spec.answer n) rfl rfl

private theorem totalCorrectness : Spec.threshold Captured.program := by
  intro n bounded
  have ⟨post, terminates, out, returned, result⟩ :=
    wellFormed_and_spec_of_wp (entryProgForBody Captured.program 0)
      { args := Spec.args n } 64 (fun outcome => outcome = Spec.answer n)
      (wpProg_of_execProg (execution n bounded))
  exact ⟨post, terminates, result ▸ returned⟩

private theorem validArguments (args : List Val) (valid : ValidEntryArgs Captured.body_0 args) :
    ∃ n : Nat, n < 2 ^ 64 ∧ args = Spec.args n := by
  change checkArgsMatch args [.int .isize false] = true at valid
  obtain ⟨head, rest, rfl, check, restCheck⟩ := checkArgsMatch_cons_iff.mp valid
  have empty := checkArgsMatch_nil_iff.mp restCheck
  subst rest
  obtain ⟨bits, rfl, canonical⟩ := checkVal_int_iff.mp check
  have bitsMod := congrArg BitVec.toNat canonical
  rw [toNat_truncateBits] at bitsMod
  have bound := Nat.mod_lt bits.toNat (intWidth_modulus_pos .isize)
  change Nat.mod bits.toNat (intWidthModulus .isize) < intWidthModulus .isize at bound
  rw [bitsMod] at bound
  refine ⟨bits.toNat, bound, ?_⟩
  have word : BitVec.ofNat 128 bits.toNat = bits := by
    apply bitVec_eq_of_toNat_eq
    exact Nat.mod_eq_of_lt bits.isLt
  unfold Spec.args
  rw [word]

public theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, totalCorrectness⟩
  intro id body found
  cases id with
  | zero =>
      have same : Captured.body_0 = body := Option.some.inj found
      subst body
      refine ⟨found, rfl, ?_⟩
      intro args valid _
      obtain ⟨n, bounded, rfl⟩ := validArguments args valid
      exact (totalCorrectness n bounded).1.1
  | succ id => cases found

end Proof
