import Tier2Showcase.Statement

namespace Tier2Showcase

theorem sumUpTo_succ : SumUpToSuccStmt :=
  fun _ => rfl

theorem sumUpTo_formula : SumUpToFormulaStmt := by
  intro n
  induction n with
  | zero =>
    rfl
  | succ k ih =>
    calc
      2 * sumUpTo (k + 1)
          = 2 * (sumUpTo k + (k + 1)) := rfl
      _ = 2 * sumUpTo k + 2 * (k + 1) := Nat.mul_add 2 (sumUpTo k) (k + 1)
      _ = k * (k + 1) + 2 * (k + 1) := by rw [ih]
      _ = (k + 2) * (k + 1) := (Nat.add_mul k 2 (k + 1)).symm
      _ = (k + 1) * (k + 2) := Nat.mul_comm (k + 2) (k + 1)

theorem reverse_involutive : ReverseInvolutiveStmt := by
  intro α xs
  induction xs with
  | nil =>
    rfl
  | cons head tail ih =>
    simp [List.reverse_cons, List.reverse_append, ih]

theorem classical_witness : ClassicalWitnessStmt := by
  intro α P hNotAll
  exact Classical.byContradiction fun hNotExists =>
    hNotAll fun x hx => hNotExists ⟨x, hx⟩

end Tier2Showcase
