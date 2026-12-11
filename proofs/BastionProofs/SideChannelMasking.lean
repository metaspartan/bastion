import BastionProofs.Combiners
import BastionProofs.WhippedUov

namespace BastionProofs.SideChannelMasking

open BastionProofs.Combiners
open BastionProofs.WhippedUov

theorem boolean_mask_reconstruct (n : Nat) (s r : BitVec n) :
    (s ^^^ r) ^^^ r = s :=
  xor_mask_involution n s r

theorem boolean_mask_share_uniform (n : Nat) (s : BitVec n) :
    Bijective (fun r : BitVec n => s ^^^ r) :=
  xor_bijection_right n s

theorem arithmetic_mask_reconstruct (n : Nat) (s r : BitVec n) :
    (s - r) + r = s := by
  exact BitVec.sub_add_cancel s r

theorem arithmetic_mask_mul_linear (n : Nat) (bp s r : BitVec n) :
    bp * (s - r) + bp * r = bp * s := by
  rw [← BitVec.mul_add, BitVec.sub_add_cancel]

theorem arithmetic_mask_decrypt_exact (n : Nat) (c bp s r : BitVec n) :
    (c - bp * (s - r)) - bp * r = c - bp * s := by
  rw [BitVec.sub_sub, arithmetic_mask_mul_linear]

theorem bitvec_sub_sub_self (n : Nat) (s a : BitVec n) :
    s - (s - a) = a := by
  have h : (s - (s - a)) + (s - a) = a + (s - a) := by
    rw [BitVec.sub_add_cancel, BitVec.add_comm a (s - a), BitVec.sub_add_cancel]
  have h2 := congrArg (fun z => z - (s - a)) h
  simpa [BitVec.add_sub_cancel] using h2

theorem arithmetic_mask_share_uniform (n : Nat) (s : BitVec n) :
    Bijective (fun r : BitVec n => s - r) := by
  constructor
  · intro a b hab
    have h1 := congrArg (fun z => s - z) hab
    simpa [bitvec_sub_sub_self] using h1
  · intro target
    refine ⟨s - target, ?_⟩
    exact bitvec_sub_sub_self n s target

theorem ct_select_bitvec_correct (n : Nat) (c : Bool) (a b : BitVec n) :
    let mask : BitVec n := if c then BitVec.allOnes n else 0
    ((a &&& mask) ||| (b &&& ~~~mask)) = if c then a else b := by
  cases c <;> simp

theorem gf16_boolean_masking_linear_all_4096 :
    ∀ a : Fin 16, ∀ m : Fin 16, ∀ x : Fin 16,
      (gf16MulNat (a.val ^^^ m.val) x.val) ^^^ (gf16MulNat m.val x.val) =
      gf16MulNat a.val x.val := by
  decide

theorem gf16_unrolled_matches_iterative_all_256 :
    ∀ a : Fin 16, ∀ b : Fin 16,
      let aa := a.val
      let bb := b.val
      let p0 := if bb % 2 == 1 then aa else 0
      let p1 := if (bb / 2) % 2 == 1 then aa * 2 else 0
      let p2 := if (bb / 4) % 2 == 1 then aa * 4 else 0
      let p3 := if (bb / 8) % 2 == 1 then aa * 8 else 0
      let p := p0 ^^^ p1 ^^^ p2 ^^^ p3
      let hi := p / 16
      ((p % 16) ^^^ hi ^^^ (hi * 2)) = gf16MulNat aa bb := by
  decide

theorem bastion_trikem_exact_wire_sizes :
    52032 + 22597 + 18502 = 93131 ∧
    26112 + 45130 + 18566 = 89808 := by
  decide

end BastionProofs.SideChannelMasking
