/-
  Proof-free formal specification for a second-price sealed-bid auction.
  Human referees audit ONLY this file and verify its LF-normalized SHA-256
  against REVIEW_GUIDE.md. All tactic proofs (`:= by`) live in separate modules.
-/
import Mathlib.Data.Rat.Defs
import Mathlib.Data.Fin.Basic

namespace AuctionSpec

/-- A sealed bid profile assigning a rational bid to each of `n` bidders. -/
abbrev BidProfile (n : Nat) := Fin n → Rat

/-- Outcome of a single-item sealed-bid auction. -/
structure AuctionOutcome (n : Nat) where
  winner : Fin n
  payment : Rat

/-- Abstract auction mechanism mapping bid profiles to outcomes. -/
structure AuctionMechanism (n : Nat) where
  run : BidProfile n → AuctionOutcome n
  nonneg_payment : ∀ b : BidProfile n, 0 ≤ (run b).payment

/-- Quasilinear utility of bidder `i` with true valuation `v_i`. -/
def bidderUtility {n : Nat} (v : BidProfile n) (out : AuctionOutcome n) (i : Fin n) : Rat :=
  if out.winner = i then v i - out.payment else 0

/-- Target theorem statement: truthful bidding is weakly dominant for every bidder. -/
def DominantStrategyTruthful {n : Nat} (M : AuctionMechanism n) : Prop :=
  ∀ (v b : BidProfile n) (i : Fin n),
    let bTruth : BidProfile n := fun j => if j = i then v i else b j
    bidderUtility v (M.run b) i ≤ bidderUtility v (M.run bTruth) i

end AuctionSpec
