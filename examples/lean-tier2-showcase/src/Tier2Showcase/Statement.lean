/-
Proof-free Statement specification for the VeriCrate Tier 2 Lean 4 Showcase.
Zero external dependencies (0-Mathlib); contains pure definitions and Prop statements only.
-/

namespace Tier2Showcase

/-- Sum of natural numbers `0 + 1 + ... + n`. -/
def sumUpTo : Nat → Nat
  | 0 => 0
  | n + 1 => sumUpTo n + (n + 1)

/-- Definitional recurrence step for `sumUpTo` (axiom-free kernel term). -/
def SumUpToSuccStmt : Prop :=
  ∀ n : Nat, sumUpTo (n + 1) = sumUpTo n + (n + 1)

/-- Closed-form triangular number identity: `2 * sumUpTo n = n * (n + 1)`. -/
def SumUpToFormulaStmt : Prop :=
  ∀ n : Nat, 2 * sumUpTo n = n * (n + 1)

/-- List reversal is an involution on every finite list. -/
def ReverseInvolutiveStmt : Prop :=
  ∀ (α : Type) (xs : List α), xs.reverse.reverse = xs

/-- Classical existence witness from negated universal non-existence. -/
def ClassicalWitnessStmt : Prop :=
  ∀ (α : Type) (P : α → Prop), (¬ ∀ x, ¬ P x) → ∃ x, P x

end Tier2Showcase
