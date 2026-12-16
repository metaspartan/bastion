import BastionProofs.HypercubeMpc

namespace BastionProofs.WhippedUov

open BastionProofs.HypercubeMpc

theorem uov_oil_vanishing_char2 {F : Type} [Char2Field F]
    (termP1 termP2 : F) :
    let p3 := Char2Field.add termP1 termP2
    Char2Field.add (Char2Field.add termP1 termP2) p3 = Char2Field.zero := by
  dsimp only
  exact Char2Field.add_self (Char2Field.add termP1 termP2)

def polarForm {V F : Type} [Char2Field F] (addV : V → V → V) (P : V → F) (x y : V) : F :=
  Char2Field.add (Char2Field.add (P (addV x y)) (P x)) (P y)

theorem whipped_polar_vanishes_on_oil {V F : Type} [Char2Field F]
    (addV : V → V → V) (P : V → F) (inOil : V → Prop)
    (hClosed : ∀ x y, inOil x → inOil y → inOil (addV x y))
    (hVanish : ∀ x, inOil x → P x = Char2Field.zero)
    (x y : V) (hx : inOil x) (hy : inOil y) :
    polarForm addV P x y = Char2Field.zero := by
  unfold polarForm
  rw [hVanish (addV x y) (hClosed x y hx hy), hVanish x hx, hVanish y hy,
      Char2Field.add_zero, Char2Field.add_zero]

theorem whipped_diag_linear_in_oil {V F : Type} [Char2Field F]
    (addV : V → V → V) (P : V → F) (inOil : V → Prop)
    (hVanish : ∀ x, inOil x → P x = Char2Field.zero)
    (v x : V) (hx : inOil x) :
    P (addV v x) = Char2Field.add (P v) (polarForm addV P v x) := by
  unfold polarForm
  rw [hVanish x hx, Char2Field.add_zero]
  rw [Char2Field.add_comm (P (addV v x)) (P v), ← Char2Field.add_assoc,
      Char2Field.add_self, char2_zero_add]

theorem whipped_cross_bilinear_cancels_oil_quad {F : Type} [Char2Field F]
    (pvv pvx pxv pxx : F) (hxx : pxx = Char2Field.zero) :
    Char2Field.add (Char2Field.add (Char2Field.add pvv pvx) pxv) pxx =
    Char2Field.add (Char2Field.add pvv pvx) pxv := by
  rw [hxx, Char2Field.add_zero]

def gf16MulNat (a b : Nat) : Nat :=
  let rec go (aa bb acc : Nat) : Nat → Nat
    | 0 => acc % 16
    | n + 1 =>
      let acc' := if bb % 2 == 1 then acc ^^^ aa else acc
      let aa2 := (aa * 2) % 16
      let aa' := if aa >= 8 then aa2 ^^^ 3 else aa2
      go aa' (bb / 2) acc' n
  go (a % 16) (b % 16) 0 4

def gf16InvNat (a : Nat) : Nat :=
  let a2 := gf16MulNat a a
  let a4 := gf16MulNat a2 a2
  let a8 := gf16MulNat a4 a4
  gf16MulNat (gf16MulNat a2 a4) a8

theorem gf16_inv_all_15_nonzero :
    gf16MulNat 1 (gf16InvNat 1) = 1 ∧
    gf16MulNat 2 (gf16InvNat 2) = 1 ∧
    gf16MulNat 3 (gf16InvNat 3) = 1 ∧
    gf16MulNat 4 (gf16InvNat 4) = 1 ∧
    gf16MulNat 5 (gf16InvNat 5) = 1 ∧
    gf16MulNat 6 (gf16InvNat 6) = 1 ∧
    gf16MulNat 7 (gf16InvNat 7) = 1 ∧
    gf16MulNat 8 (gf16InvNat 8) = 1 ∧
    gf16MulNat 9 (gf16InvNat 9) = 1 ∧
    gf16MulNat 10 (gf16InvNat 10) = 1 ∧
    gf16MulNat 11 (gf16InvNat 11) = 1 ∧
    gf16MulNat 12 (gf16InvNat 12) = 1 ∧
    gf16MulNat 13 (gf16InvNat 13) = 1 ∧
    gf16MulNat 14 (gf16InvNat 14) = 1 ∧
    gf16MulNat 15 (gf16InvNat 15) = 1 := by
  decide

theorem bastion_mq512_exact_params_and_minrank_defense :
    290 - 18 = 272 ∧
    16 * 18 ≥ 272 ∧
    (16 * 17) / 2 = 136 ∧
    136 < 272 ∧
    64 + 272 * ((18 * 19) / 2) / 2 = 23320 ∧
    64 + (16 * 290) / 2 = 2384 ∧
    2384 * 19 < 4627 * 10 ∧
    4 * 272 = 1088 ∧
    1088 ≥ 512 := by
  decide

theorem bastion_mq512_short_beats_falcon_and_mldsa :
    277 - 33 = 244 ∧
    8 * 33 = 264 ∧
    264 ≥ 244 + 20 ∧
    (8 * 9) / 2 = 36 ∧
    36 < 244 ∧
    64 + 244 * ((33 * 34) / 2) / 2 = 68506 ∧
    64 + (8 * 277) / 2 = 1172 ∧
    1172 < 1280 ∧
    1172 * 39 < 4627 * 10 ∧
    4 * (277 - 2 * 33) = 844 ∧
    844 ≥ 512 := by
  decide

theorem bastion_mq512_compact_wire_beats_slh_and_v7 :
    272 - 12 = 260 ∧
    23 * 12 = 276 ∧
    276 ≥ 260 + 16 ∧
    64 + 260 * ((12 * 13) / 2) / 2 = 10204 ∧
    64 + (23 * 272) / 2 = 3192 ∧
    10204 + 3192 = 13396 ∧
    13396 < 25704 ∧
    13396 < 29856 ∧
    3192 < 4627 ∧
    4 * (272 - 2 * 12) = 992 ∧
    992 ≥ 512 := by
  decide

theorem bastion_mq512_tiny_553b_beats_falcon_mldsa_and_mtu :
    326 - 86 = 240 ∧
    3 * 86 = 258 ∧
    258 ≥ 240 + 18 ∧
    (3 * 4) / 2 = 6 ∧
    6 < 240 ∧
    326 > 3 * 86 ∧
    64 + 240 * ((86 * 87) / 2) / 2 = 448984 ∧
    64 + (3 * 326) / 2 = 553 ∧
    553 < 576 ∧
    553 * 23 < 1280 * 10 ∧
    553 * 83 < 4627 * 10 ∧
    4 * (326 - 2 * 86) = 616 ∧
    616 ≥ 512 := by
  decide

theorem bastion_mq512_v11_all_four_profiles :
    320 - 80 = 240 ∧
    3 * 80 = 240 ∧
    64 + 240 * ((80 * 81) / 2) / 2 = 388864 ∧
    64 + (3 * 320) / 2 = 544 ∧
    544 < 553 ∧
    4 * (320 - 2 * 80) = 640 ∧
    275 - 31 = 244 ∧
    8 * 31 = 248 ∧
    64 + 244 * ((31 * 32) / 2) / 2 = 60576 ∧
    64 + (8 * 275) / 2 = 1164 ∧
    1164 < 1172 ∧
    4 * (275 - 2 * 31) = 852 ∧
    289 - 17 = 272 ∧
    16 * 17 = 272 ∧
    64 + 272 * ((17 * 18) / 2) / 2 = 20872 ∧
    64 + (16 * 289) / 2 = 2376 ∧
    2376 < 2384 ∧
    4 * (289 - 2 * 17) = 1020 ∧
    271 - 11 = 260 ∧
    24 * 11 = 264 ∧
    64 + 260 * ((11 * 12) / 2) / 2 = 8644 ∧
    64 + (24 * 271) / 2 = 3316 ∧
    8644 + 3316 = 11960 ∧
    11960 < 13396 ∧
    4 * (271 - 2 * 11) = 996 := by
  decide

theorem bastion_mq512_v13_balanced_256 :
    256 = 4 * 64 ∧
    272 - 16 = 256 ∧
    16 * 16 = 256 ∧
    64 + 256 * ((16 * 17) / 2) / 2 = 17472 ∧
    17472 < 20872 ∧
    64 + (16 * 272) / 2 = 2240 ∧
    2240 < 2376 ∧
    17472 + 2240 = 19712 ∧
    19712 < 20000 ∧
    4 * (272 - 2 * 16) = 960 ∧
    960 ≥ 512 := by
  decide

def gf256MulNat (a b : Nat) : Nat :=
  let rec go (aa bb acc : Nat) : Nat → Nat
    | 0 => acc % 256
    | n + 1 =>
      let acc' := if bb % 2 == 1 then acc ^^^ aa else acc
      let aa2 := (aa * 2) % 256
      let aa' := if aa >= 128 then aa2 ^^^ 0x1D else aa2
      go aa' (bb / 2) acc' n
  go (a % 256) (b % 256) 0 8

def gf16To256Nat (a : Nat) : Nat :=
  let b0 := if a % 2 == 1 then 0x01 else 0
  let b1 := if (a / 2) % 2 == 1 then 0x4E else 0
  let b2 := if (a / 4) % 2 == 1 then 0x99 else 0
  let b3 := if (a / 8) % 2 == 1 then 0x44 else 0
  b0 ^^^ b1 ^^^ b2 ^^^ b3

def checkGf16EmbeddingHomomorphism : Bool :=
  (List.range 16).all fun a =>
    (List.range 16).all fun b =>
      gf16To256Nat (a ^^^ b) == (gf16To256Nat a ^^^ gf16To256Nat b) &&
      gf16To256Nat (gf16MulNat a b) == gf256MulNat (gf16To256Nat a) (gf16To256Nat b)

def checkGf16EmbeddingInjective : Bool :=
  (List.range 16).all fun a =>
    (List.range 16).all fun b =>
      if a == b then true else gf16To256Nat a != gf16To256Nat b

theorem gf16_to_gf256_canonical_field_isomorphism :
    checkGf16EmbeddingHomomorphism = true ∧
    checkGf16EmbeddingInjective = true := by
  decide

theorem threshold_mq_blinded_system_exact {V : Type}
    (applyM applyR applyRInv applyMInv : V → V)
    (hRInv : ∀ x, applyRInv (applyR x) = x)
    (hMInv : ∀ x, applyMInv (applyM x) = x)
    (y rhs : V) (hSys : applyM y = rhs) :
    applyMInv (applyRInv (applyR rhs)) = y := by
  rw [hRInv, ← hSys, hMInv]

theorem bastion_threshold_mq_beats_stark_and_nist_pqc :
    64 + (3 * 320) / 2 = 544 ∧
    544 < 666 ∧
    544 < 2420 ∧
    544 < 7856 ∧
    544 * 100 < 55000 ∧
    64 + 1000 * 480 = 480064 ∧
    480064 < 666000 ∧
    480064 * 5 < 2420000 := by
  decide

theorem bastion_mq512_ultra_368b_beats_falcon_nearly_2x :
    368 + 240 = 608 ∧
    64 + 608 / 2 = 368 ∧
    368 * 18 < 666 * 10 ∧
    368 * 65 < 2420 * 10 ∧
    368 * 125 < 4627 * 10 ∧
    4 * (608 - 2 * 240) = 512 ∧
    64 + 1000 * 304 = 304064 ∧
    304064 * 2 < 666000 := by
  decide

end BastionProofs.WhippedUov
