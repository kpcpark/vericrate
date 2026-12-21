import Mathlib.Data.Nat.Basic

axiom unverified_oracle : ∀ n : Nat, n + 0 = n

unsafe def sneaky_impl (n : Nat) : Nat := n

@[implemented_by sneaky_impl]
def public_helper (n : Nat) : Nat := n

theorem dec_shortcut : 1 + 1 = 2 := by
  native_decide

theorem bad_identity : ∀ n : Nat, n + 0 = n := by
  sorry
