import Mathlib.Data.Nat.Basic

-- Comment mentioning sorry and axiom must be ignored by comment stripping.
/- Nested block comment /- sorry native_decide unsafe -/ end -/

theorem add_zero_identity : ∀ n : Nat, n + 0 = n := by
  intro n
  exact Nat.add_zero n
