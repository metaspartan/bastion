import BastionProofs.HypercubeMpc

namespace BastionProofs.QcMdpcBike

open BastionProofs.HypercubeMpc

theorem qcmdpc_syndrome_recovery_identity {R : Type} [Char2Field R]
    (h0 h0Inv h1 e0 e1 : R)
    (hInv : Char2Field.mul h0Inv h0 = Char2Field.one) :
    let h := Char2Field.mul h1 h0Inv
    let c0 := Char2Field.add e0 (Char2Field.mul e1 h)
    Char2Field.mul c0 h0 =
      Char2Field.add (Char2Field.mul e0 h0) (Char2Field.mul e1 h1) := by
  dsimp only
  rw [Char2Field.right_distrib]
  rw [Char2Field.mul_assoc e1 (Char2Field.mul h1 h0Inv) h0]
  rw [Char2Field.mul_assoc h1 h0Inv h0]
  rw [hInv]
  rw [Char2Field.mul_one]

theorem qcmdpc_fo_mask_cancellation {F : Type} [Char2Field F]
    (msg mask : F) :
    let c1 := Char2Field.add msg mask
    Char2Field.add c1 mask = msg := by
  dsimp only
  rw [Char2Field.add_assoc, Char2Field.add_self, Char2Field.add_zero]

def bgfThreshold (sWeight : Nat) : Nat :=
  141 + (sWeight * 16) / 100000

theorem bgf_threshold_lower_bound (s : Nat) :
    141 ≤ bgfThreshold s := by
  unfold bgfThreshold
  exact Nat.le_add_right 141 ((s * 16) / 100000)

theorem bgf_threshold_monotone (s1 s2 : Nat) (h : s1 ≤ s2) :
    bgfThreshold s1 ≤ bgfThreshold s2 := by
  unfold bgfThreshold
  apply Nat.add_le_add_left
  apply Nat.div_le_div_right
  exact Nat.mul_le_mul_right 16 h

theorem bastion_bike512_exact_params_and_wire_bounds :
    148013 % 2 = 1 ∧
    279 % 2 = 1 ∧
    558 = 2 * 279 ∧
    (148013 + 7) / 8 = 18502 ∧
    18502 + 64 = 18566 ∧
    18502 + 18566 = 37068 ∧
    37068 < 43152 ∧
    37068 < 67727 ∧
    18566 * 24 < 45130 * 10 ∧
    bgfThreshold 0 = 141 ∧
    bgfThreshold 63500 = 151 := by
  decide

end BastionProofs.QcMdpcBike
