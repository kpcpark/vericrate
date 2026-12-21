-- Negative fixture: Lean 4 trust-boundary violations inside a Statement file
import Mathlib.Data.Nat.Basic

namespace TrustBoundaryViolations

def SpecTarget : Prop := True

axiom forged_shortcut : SpecTarget

unsafe def rawBypass : Nat := 0

@[implemented_by rawBypass]
def hijackedFn : Nat := 1

@[extern "c_escape_hatch"]
opaque foreignFn : Nat → Nat

@[csimp]
theorem rewrite_bypass : hijackedFn = 1 := rfl

partial def nonTerminating (n : Nat) : Nat := nonTerminating (n + 1)

def ioEscape : IO Unit := IO.println "side effect"

run_cmd pure ()

def kernelBypassCheck : Bool := native_decide

end TrustBoundaryViolations
