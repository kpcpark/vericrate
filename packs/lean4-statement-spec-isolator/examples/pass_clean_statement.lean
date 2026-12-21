/-
  Clean proof-free statement fixture for lean4-statement-spec-isolator.
  /- Nested block comment test: mentioning `sorry`, `admit`, `:= by`,
     `axiom fake : False`, `native_decide`, and `import InternalProof`
     inside nested comments MUST NOT trigger any false positive. -/
-/
-- Line comment check: proofs using `:= by` and `sorry` live outside *Statement.lean.
import Mathlib.Data.Rat.Defs
import Std.Data.HashMap
import Init.Data.Nat.Basic

namespace CleanLedgerSpec

/-- Human-readable label; doc comments mentioning `sorry` or `:= by` are ignored. -/
def specNotice : String := "Proofs with := by, sorry, or native_decide belong in Proof.lean"

def quoteMarker : Char := '"'

/-- An integer-indexed allocation vector with rational payoffs. -/
abbrev Allocation (n : Nat) := Fin n → Rat

/-- Core conservation-of-value specification without any proof terms. -/
structure ConservationModel (n : Nat) where
  budget : Rat
  weights : Fin n → Rat
  nonneg_weights : ∀ i : Fin n, 0 ≤ weights i

/-- Statement of budget balance using a primed variable `x'` to verify identifier parsing. -/
def BudgetBalanceStatement (n : Nat) (m : ConservationModel n) (alloc : Allocation n) : Prop :=
  ∀ x' : Fin n, alloc x' ≤ m.budget

end CleanLedgerSpec
