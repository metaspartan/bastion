import BastionProofs.Combiners
import BastionProofs.WhippedUov
import BastionProofs.ExecutableSpec

namespace BastionProofs.SideChannelMasking

open BastionProofs.Combiners
open BastionProofs.WhippedUov
open BastionProofs.ExecutableSpec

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

theorem bastion_trikem_v10_exact_wire_sizes :
    36256 + 22597 + 18502 = 77355 ∧
    35888 + 45130 + 18566 = 99584 ∧
    77355 + 99584 = 176939 := by
  decide

def ctBitU64Spec (idx : Nat) : BitVec 64 :=
  let b : BitVec 64 := BitVec.ofNat 64 (idx % 64)
  let v0 : BitVec 64 := 1#64
  let m0 : BitVec 64 := (0#64) - (b &&& 1#64)
  let v1 : BitVec 64 := ((v0 <<< 1) &&& m0) ||| (v0 &&& (~~~m0))
  let m1 : BitVec 64 := (0#64) - ((b >>> 1) &&& 1#64)
  let v2 : BitVec 64 := ((v1 <<< 2) &&& m1) ||| (v1 &&& (~~~m1))
  let m2 : BitVec 64 := (0#64) - ((b >>> 2) &&& 1#64)
  let v3 : BitVec 64 := ((v2 <<< 4) &&& m2) ||| (v2 &&& (~~~m2))
  let m3 : BitVec 64 := (0#64) - ((b >>> 3) &&& 1#64)
  let v4 : BitVec 64 := ((v3 <<< 8) &&& m3) ||| (v3 &&& (~~~m3))
  let m4 : BitVec 64 := (0#64) - ((b >>> 4) &&& 1#64)
  let v5 : BitVec 64 := ((v4 <<< 16) &&& m4) ||| (v4 &&& (~~~m4))
  let m5 : BitVec 64 := (0#64) - ((b >>> 5) &&& 1#64)
  ((v5 <<< 32) &&& m5) ||| (v5 &&& (~~~m5))

theorem ct_bit_u64_exact_all_64 :
    ∀ idx : Fin 64, ctBitU64Spec idx.val = (1#64) <<< idx.val := by
  decide

def bgfBarrett100kSpec (sWeight : Nat) : Nat :=
  let mu : Nat := (1 <<< 64) / 100000
  let num : Nat := sWeight * 16
  let q : Nat := (num * mu) >>> 64
  let rem : Nat := num - q * 100000
  let addOne : Nat := if rem >= 100000 then 1 else 0
  141 + q + addOne

theorem bgf_barrett_100k_exact_boundaries :
    bgfBarrett100kSpec 0 = 141 ∧
    bgfBarrett100kSpec 6249 = 141 ∧
    bgfBarrett100kSpec 6250 = 142 ∧
    bgfBarrett100kSpec 74006 = 141 + (74006 * 16) / 100000 ∧
    bgfBarrett100kSpec 148013 = 141 + (148013 * 16) / 100000 := by
  decide

def signcryptionAadTuple
    (tag : List UInt8)
    (recipCommit : BitVec 512)
    (senderCommit : BitVec 512)
    (aad : List UInt8) :
    List UInt8 × BitVec 512 × BitVec 512 × Nat × List UInt8 :=
  (tag, recipCommit, senderCommit, aad.length, aad)

theorem signcryption_aad_binds_sender_and_recipient
    (tag : List UInt8)
    (r1 r2 s1 s2 : BitVec 512)
    (a1 a2 : List UInt8) :
    signcryptionAadTuple tag r1 s1 a1 = signcryptionAadTuple tag r2 s2 a2 →
    r1 = r2 ∧ s1 = s2 ∧ a1 = a2 := by
  intro h
  simp [signcryptionAadTuple] at h
  exact ⟨h.1, h.2.1, h.2.2.2⟩

theorem gf256_to_gf16_retraction_exact_all_16 :
    ∀ n : Fin 16,
      gf256ToGf16MaskSpec (f16ToF256Spec n.val.toUInt8) = (n.val.toUInt8, 0xFF) := by
  decide

private theorem gf256_to_gf16_mask_sound_grid :
    ∀ hi : Fin 16, ∀ lo : Fin 16,
      let b := (hi.val * 16 + lo.val).toUInt8
      let res := gf256ToGf16MaskSpec b
      (res.2 = 0xFF ∧ res.1 < 16 ∧ f16ToF256Spec res.1 = b) ∨
      (res.2 = 0x00 ∧ res.1 = 0x00 ∧ ∀ n : Fin 16, f16ToF256Spec n.val.toUInt8 ≠ b) := by
  decide

theorem gf256_to_gf16_mask_sound_all_256 :
    ∀ x : Fin 256,
      let res := gf256ToGf16MaskSpec x.val.toUInt8
      (res.2 = 0xFF ∧ res.1 < 16 ∧ f16ToF256Spec res.1 = x.val.toUInt8) ∨
      (res.2 = 0x00 ∧ res.1 = 0x00 ∧ ∀ n : Fin 16, f16ToF256Spec n.val.toUInt8 ≠ x.val.toUInt8) := by
  intro x
  have h := gf256_to_gf16_mask_sound_grid ⟨x.val / 16, by omega⟩ ⟨x.val % 16, by omega⟩
  have heq : x.val / 16 * 16 + x.val % 16 = x.val := by omega
  simpa [heq] using h

private theorem check_f3_elem_exact_grid :
    ∀ hi : Fin 16, ∀ lo : Fin 16,
      let b := (hi.val * 16 + lo.val).toUInt8
      (checkF3ElemSpec b = 1 ↔ (b = 0xFF ∨ b = 0x00 ∨ b = 0x01)) ∧
      (checkF3ElemSpec b = 0 ∨ checkF3ElemSpec b = 1) := by
  decide

theorem check_f3_elem_exact_all_256 :
    ∀ x : Fin 256,
      let b := x.val.toUInt8
      (checkF3ElemSpec b = 1 ↔ (b = 0xFF ∨ b = 0x00 ∨ b = 0x01)) ∧
      (checkF3ElemSpec b = 0 ∨ checkF3ElemSpec b = 1) := by
  intro x
  have h := check_f3_elem_exact_grid ⟨x.val / 16, by omega⟩ ⟨x.val % 16, by omega⟩
  have heq : x.val / 16 * 16 + x.val % 16 = x.val := by omega
  simpa [heq] using h

def ctLtMask64Spec (a b : BitVec 64) : BitVec 64 :=
  let diff : BitVec 128 := BitVec.setWidth 128 a - BitVec.setWidth 128 b
  let borrow : BitVec 64 := BitVec.setWidth 64 ((diff >>> 127) &&& 1#128)
  0#64 - borrow

theorem ct_lt_mask_64_exact (a b : BitVec 64) :
    ctLtMask64Spec a b = if a.toNat < b.toNat then BitVec.allOnes 64 else 0#64 := by
  have ha : a.toNat < 2 ^ 64 := a.isLt
  have hb : b.toNat < 2 ^ 64 := b.isLt
  apply BitVec.eq_of_toNat_eq
  unfold ctLtMask64Spec
  simp only [BitVec.toNat_sub, BitVec.toNat_setWidth, BitVec.toNat_and,
    BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
  split
  · next hlt =>
    have hmod : (2 ^ 128 - b.toNat % 2 ^ 128 + a.toNat % 2 ^ 128) % 2 ^ 128 =
        2 ^ 128 - b.toNat + a.toNat := by omega
    have hshift : (2 ^ 128 - b.toNat + a.toNat) >>> 127 = 1 := by
      rw [Nat.shiftRight_eq_div_pow]
      omega
    rw [hmod, hshift]
    decide
  · next hge =>
    have hmod : (2 ^ 128 - b.toNat % 2 ^ 128 + a.toNat % 2 ^ 128) % 2 ^ 128 =
        a.toNat - b.toNat := by omega
    have hshift : (a.toNat - b.toNat) >>> 127 = 0 := by
      rw [Nat.shiftRight_eq_div_pow]
      omega
    rw [hmod, hshift]
    decide

theorem ct_all_lt_step_exact (acc a b : BitVec 64) :
    (acc &&& ctLtMask64Spec a b = BitVec.allOnes 64) ↔
    (acc = BitVec.allOnes 64 ∧ a.toNat < b.toNat) := by
  rw [ct_lt_mask_64_exact]
  split
  · next hlt =>
    rw [BitVec.and_allOnes]
    simp [hlt]
  · next hge =>
    rw [BitVec.and_zero]
    simp [hge]

end BastionProofs.SideChannelMasking
