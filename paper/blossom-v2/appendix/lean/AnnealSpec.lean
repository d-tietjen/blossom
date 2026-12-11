module
prelude
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def args (total : Nat) : List Val := [.scalar ⟨.isize, false, BitVec.ofNat 128 total⟩]

def answer (total : Nat) : TerminalOut :=
  .returned ⟨.scalar ⟨.isize, false, BitVec.ofNat 128 (total - total / 3)⟩, ⟨[]⟩⟩

noncomputable def threshold (program : Program) : Prop :=
  ∀ total : Nat, total < 2 ^ 64 →
    let entry := entryProgForBody program 0
    let call : Query := { args := args total }
    SatisfiesPost entry call (fun outcome => outcome = answer total) ∧
      (¬ Diverges entry call) ∧ Behavior entry call (answer total)

noncomputable def specs : Specs := ⟨fun _ _ => True, threshold⟩

end Spec
end
