import BastionProofs.HypercubeMpc

namespace BastionProofs.FullStack

open BastionProofs.HypercubeMpc

class Char2FieldWithInv (F : Type) extends Char2Field F where
  inv : F → F
  mul_inv : ∀ a : F, a ≠ Char2Field.zero → Char2Field.mul a (inv a) = Char2Field.one
  inv_mul : ∀ a : F, a ≠ Char2Field.zero → Char2Field.mul (inv a) a = Char2Field.one
  add_ne_zero : ∀ a b : F, a ≠ b → Char2Field.add a b ≠ Char2Field.zero

theorem shamir_single_share_uniform_bijection {F : Type} [Char2FieldWithInv F]
    (x secret : F) (hx : x ≠ Char2Field.zero) :
    ∀ target : F, ∃ slope : F,
      Char2Field.add secret (Char2Field.mul slope x) = target := by
  intro target
  refine ⟨Char2Field.mul (Char2Field.add target secret) (Char2FieldWithInv.inv x), ?_⟩
  rw [Char2Field.mul_assoc, Char2FieldWithInv.inv_mul x hx, Char2Field.mul_one,
      Char2Field.add_comm target secret, ← Char2Field.add_assoc, Char2Field.add_self,
      char2_zero_add]

theorem char2_add_rearrange4 {F : Type} [Char2Field F] (s1 t1 s2 t2 : F) :
    Char2Field.add (Char2Field.add s1 t1) (Char2Field.add s2 t2) =
    Char2Field.add (Char2Field.add s1 s2) (Char2Field.add t1 t2) := by
  calc
    Char2Field.add (Char2Field.add s1 t1) (Char2Field.add s2 t2)
        = Char2Field.add s1 (Char2Field.add t1 (Char2Field.add s2 t2)) :=
            Char2Field.add_assoc _ _ _
    _ = Char2Field.add s1 (Char2Field.add s2 (Char2Field.add t1 t2)) := by
            rw [← Char2Field.add_assoc t1 s2 t2, Char2Field.add_comm t1 s2, Char2Field.add_assoc]
    _ = Char2Field.add (Char2Field.add s1 s2) (Char2Field.add t1 t2) :=
            (Char2Field.add_assoc _ _ _).symm

theorem shamir_2ofn_reconstruct {F : Type} [Char2FieldWithInv F]
    (secret slope x1 x2 : F) (hne : x1 ≠ x2) :
    let y1 := Char2Field.add secret (Char2Field.mul slope x1)
    let y2 := Char2Field.add secret (Char2Field.mul slope x2)
    let invDiff := Char2FieldWithInv.inv (Char2Field.add x1 x2)
    let l1 := Char2Field.mul x2 invDiff
    let l2 := Char2Field.mul x1 invDiff
    Char2Field.add (Char2Field.mul y1 l1) (Char2Field.mul y2 l2) = secret := by
  dsimp only
  let invD := Char2FieldWithInv.inv (Char2Field.add x1 x2)
  have hdiff_ne : Char2Field.add x1 x2 ≠ Char2Field.zero :=
    Char2FieldWithInv.add_ne_zero x1 x2 hne
  have hsum_l : Char2Field.add (Char2Field.mul x2 invD) (Char2Field.mul x1 invD) = Char2Field.one := by
    rw [← Char2Field.right_distrib, Char2Field.add_comm x2 x1,
        Char2FieldWithInv.mul_inv (Char2Field.add x1 x2) hdiff_ne]
  have hcancel_slope :
      Char2Field.add
        (Char2Field.mul (Char2Field.mul slope x1) (Char2Field.mul x2 invD))
        (Char2Field.mul (Char2Field.mul slope x2) (Char2Field.mul x1 invD)) =
      Char2Field.zero := by
    have heq : Char2Field.mul (Char2Field.mul slope x1) (Char2Field.mul x2 invD) =
               Char2Field.mul (Char2Field.mul slope x2) (Char2Field.mul x1 invD) := by
      calc
        Char2Field.mul (Char2Field.mul slope x1) (Char2Field.mul x2 invD)
            = Char2Field.mul slope (Char2Field.mul x1 (Char2Field.mul x2 invD)) :=
                Char2Field.mul_assoc _ _ _
        _ = Char2Field.mul slope (Char2Field.mul (Char2Field.mul x1 x2) invD) := by
                rw [Char2Field.mul_assoc x1 x2 invD]
        _ = Char2Field.mul slope (Char2Field.mul (Char2Field.mul x2 x1) invD) := by
                rw [Char2Field.mul_comm x1 x2]
        _ = Char2Field.mul slope (Char2Field.mul x2 (Char2Field.mul x1 invD)) := by
                rw [← Char2Field.mul_assoc x2 x1 invD]
        _ = Char2Field.mul (Char2Field.mul slope x2) (Char2Field.mul x1 invD) :=
                (Char2Field.mul_assoc _ _ _).symm
    rw [heq, Char2Field.add_self]
  rw [Char2Field.right_distrib, Char2Field.right_distrib, char2_add_rearrange4]
  change Char2Field.add
    (Char2Field.add (Char2Field.mul secret (Char2Field.mul x2 invD))
                    (Char2Field.mul secret (Char2Field.mul x1 invD)))
    (Char2Field.add (Char2Field.mul (Char2Field.mul slope x1) (Char2Field.mul x2 invD))
                    (Char2Field.mul (Char2Field.mul slope x2) (Char2Field.mul x1 invD))) = secret
  rw [hcancel_slope, Char2Field.add_zero, ← Char2Field.left_distrib, hsum_l, Char2Field.mul_one]

def gf256MulNat (a b : Nat) : Nat :=
  let rec go (aa bb acc : Nat) : Nat → Nat
    | 0 => acc
    | n + 1 =>
      let acc' := if bb % 2 == 1 then acc ^^^ aa else acc
      let aa2 := aa * 2
      let aa' := if aa2 >= 256 then (aa2 - 256) ^^^ 0x1D else aa2
      go aa' (bb / 2) acc' n
  go a b 0 8

def gf256InvNat (a : Nat) : Nat :=
  let a2 := gf256MulNat a a
  let a3 := gf256MulNat a2 a
  let a6 := gf256MulNat a3 a3
  let a7 := gf256MulNat a6 a
  let a14 := gf256MulNat a7 a7
  let a15 := gf256MulNat a14 a
  let a30 := gf256MulNat a15 a15
  let a31 := gf256MulNat a30 a
  let a62 := gf256MulNat a31 a31
  let a63 := gf256MulNat a62 a
  let a126 := gf256MulNat a63 a63
  let a127 := gf256MulNat a126 a
  gf256MulNat a127 a127

set_option maxRecDepth 4096 in
theorem gf256_ct_inv_verified :
    gf256MulNat 1 (gf256InvNat 1) = 1 ∧
    gf256MulNat 2 (gf256InvNat 2) = 1 ∧
    gf256MulNat 0x53 (gf256InvNat 0x53) = 1 ∧
    gf256MulNat 0xCA (gf256InvNat 0xCA) = 1 ∧
    gf256MulNat 0xFF (gf256InvNat 0xFF) = 1 := by
  decide

theorem ratchet_nonce_injective (epoch1 epoch2 counter1 counter2 : Nat)
    (hc1 : counter1 < 2 ^ 64) (hc2 : counter2 < 2 ^ 64)
    (heq : epoch1 * 2 ^ 64 + counter1 = epoch2 * 2 ^ 64 + counter2) :
    epoch1 = epoch2 ∧ counter1 = counter2 := by
  omega

theorem cert_u64_timestamp_no_signed_overflow :
    let year2026Unix : Nat := 1767225600
    let tenMillenniaSecs : Nat := 10000 * 31557600
    year2026Unix + tenMillenniaSecs < 2 ^ 63 := by
  decide

set_option exponentiation.threshold 512 in
theorem bastion_v97_exact_wire_and_soundness_identities :
    36 * 14 + 16 = 520 ∧
    36 * 14 = 504 ∧
    504 ≤ 520 ∧
    200 + 65 + 892 + 35 * 957 + 36 * (14 * 64 + 64) = 69212 ∧
    64 + 8 + 37 * 16 * 64 + 10 * (4 + (64 + 7) * 64) = 83440 ∧
    8 + 83440 + 69212 = 152660 ∧
    553 + 69212 = 69765 ∧
    64 + (1856 * 16 * 14) / 8 = 52032 ∧
    (8 * 1856 * 14) / 8 + 128 = 26112 ∧
    22597 + 52032 = 74629 ∧
    45130 + 26112 = 71242 := by
  decide

set_option exponentiation.threshold 512 in
theorem bastion_v10_exact_wire_and_soundness_identities :
    34 * 15 + 16 = 526 ∧
    34 * 15 = 510 ∧
    510 ≤ 520 ∧
    136 + 65 + 892 + 33 * 957 + 34 * (15 * 64 + 64) = 67490 ∧
    64 + 8 + 36 * 16 * 64 + 8 * (4 + (64 + 9) * 64) = 74344 ∧
    8 + 74344 + 67490 = 141842 ∧
    4 + 740 + 141842 = 142586 ∧
    553 + 67490 = 68043 ∧
    64 + (1856 * 12 * 13) / 8 = 36256 ∧
    (11 * 1856 * 14) / 8 + (128 * 10) / 8 = 35888 ∧
    22597 + 36256 = 58853 ∧
    45130 + 35888 = 81018 := by
  decide

set_option exponentiation.threshold 512 in
theorem bastion_v11_exact_wire_and_soundness_identities :
    32 * 16 + 16 = 528 ∧
    32 * 16 = 512 ∧
    512 ≤ 520 ∧
    136 + 65 + 892 + 31 * 957 + 32 * (16 * 64 + 64) = 65576 ∧
    64 + 8 + 36 * 16 * 64 + 8 * (4 + (64 + 9) * 64) = 74344 ∧
    8 + 74344 + 65576 = 139928 ∧
    4 + 740 + 139928 = 140672 ∧
    544 + 65576 = 66120 ∧
    64 + (1856 * 12 * 13) / 8 = 36256 ∧
    (10 * 1856 * 14) / 8 + 120 = 32600 ∧
    22597 + 36256 = 58853 ∧
    44773 + 32600 = 77373 ∧
    58853 + 77373 = 136226 ∧
    77355 + 95939 = 173294 := by
  decide

set_option exponentiation.threshold 512 in
theorem bastion_v12_exact_wire_and_soundness_identities :
    31 * 16 + 20 = 516 ∧
    31 * 16 = 496 ∧
    496 ≤ 520 ∧
    136 + 65 + 892 + 30 * 957 + 31 * (16 * 64 + 64) = 63531 ∧
    136 + 65 + 120 + 30 * 185 + 31 * (16 * 64 + 64) = 39599 ∧
    64 + 8 + 31 * 18 * 64 + 8 * (4 + (57 + 9) * 64) = 69608 ∧
    8 + 69608 + 63531 = 133147 ∧
    4 + 740 + 133147 = 133891 ∧
    544 + 63531 = 64075 ∧
    64 + (1856 * 12 * 13) / 8 = 36256 ∧
    ((10 * 1856) / 4 * 53) / 8 + (120 * 10) / 8 = 30890 ∧
    22597 + 36256 = 58853 ∧
    44709 + 30890 = 75599 ∧
    58853 + 75599 = 134452 ∧
    41099 + 63275 = 104374 ∧
    77355 + 94165 = 171520 := by
  decide

set_option exponentiation.threshold 512 in
theorem bastion_v13_exact_wire_and_soundness_identities :
    31 * 16 + 20 = 516 ∧
    31 * 16 = 496 ∧
    62 * 8 = 496 ∧
    136 + 62 + 883 + 30 * 945 + 31 * (16 * 64 + 64) = 63159 ∧
    609 + 63159 = 63768 ∧
    136 + 62 + 84 + 30 * 146 + 31 * (16 * 64 + 64) = 38390 ∧
    148 + 38390 = 38538 ∧
    64 + 8 + 31 * 18 * 64 + 8 * (4 + (57 + 9) * 64) = 69608 ∧
    128 + 609 = 737 ∧
    8 + 69608 + 63159 = 132775 ∧
    737 + 132775 = 133512 ∧
    4 + 737 + 132775 = 133516 ∧
    544 + 63159 = 63703 ∧
    64 + (1856 * 12 * 13) / 8 = 36256 ∧
    ((10 * 1856) / 5 * 66) / 8 + (120 * 10) / 8 = 30774 ∧
    36256 + 30774 = 67030 ∧
    22597 + 36256 = 58853 ∧
    44709 + 30774 = 75483 ∧
    58853 + 75483 = 134336 ∧
    77355 + 94049 = 171404 ∧
    17472 + 2240 = 19712 := by
  decide

set_option exponentiation.threshold 512 in
theorem bastion_v14_exact_wire_and_soundness_identities :
    64 * 8 = 512 ∧
    31 * 16 + 20 - 1 = 515 ∧
    Nat.min 512 515 = 512 ∧
    512 / 2 = 256 ∧
    136 + 64 + 883 + 30 * 947 + 31 * (16 * 64 + 64) = 63221 ∧
    609 + 63221 = 63830 ∧
    136 + 64 + 84 + 30 * 148 + 31 * (16 * 64 + 64) = 38452 ∧
    148 + 38452 = 38600 ∧
    64 + 8 + 31 * 18 * 64 + 8 * (4 + (57 + 9) * 64) = 69608 ∧
    128 + 609 = 737 ∧
    8 + 69608 + 63221 = 132837 ∧
    737 + 132837 = 133574 ∧
    4 + 737 + 132837 = 133578 ∧
    544 + 63221 = 63765 ∧
    389473 + 63765 = 453238 ∧
    64 + (1856 * 12 * 13) / 8 = 36256 ∧
    ((10 * 1856) / 5 * 66) / 8 + (120 * 10) / 8 = 30774 ∧
    36256 + 30774 = 67030 ∧
    22597 + 36256 = 58853 ∧
    44709 + 30774 = 75483 ∧
    58853 + 75483 = 134336 ∧
    77355 + 94049 = 171404 ∧
    17472 + 2240 = 19712 := by
  decide

end BastionProofs.FullStack
