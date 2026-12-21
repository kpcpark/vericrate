import Mathlib.Data.Nat.Basic

/-
  Comment hygiene check: mentioning axiom or native_decide inside a block comment
  /- nested comment with unsafe and @[implemented_by] -/
  must never trigger false positives.
-/

-- Challenge stub declaring exact target theorem signature without importing Solution.
theorem add_zero_identity : ∀ n : Nat, n + 0 = n := by sorry
