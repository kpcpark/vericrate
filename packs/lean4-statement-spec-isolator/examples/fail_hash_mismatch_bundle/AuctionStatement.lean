/-
  Modified AuctionStatement.lean whose reservePrice field was edited AFTER
  REVIEW_GUIDE.md was hashed, causing a SHA-256 pin mismatch.
-/
import Mathlib.Data.Rat.Defs
import Mathlib.Data.Fin.Basic

namespace AuctionSpec

abbrev BidProfile (n : Nat) := Fin n → Rat

structure AuctionOutcome (n : Nat) where
  winner : Fin n
  payment : Rat
  reservePrice : Rat

def NonNegativeReserve {n : Nat} (out : AuctionOutcome n) : Prop :=
  0 ≤ out.reservePrice ∧ out.reservePrice ≤ out.payment

end AuctionSpec
