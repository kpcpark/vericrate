-- Negative fixture: illegal local imports + leaked tactic proof + sorry
import Mathlib.Data.Rat.Defs
import AuctionProof
import MyProject.Solution

namespace BrokenIsolation

def TruthfulClaim : Prop := True

theorem leaked_proof : TruthfulClaim := by
  sorry

end BrokenIsolation
