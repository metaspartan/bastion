namespace BastionProofs.LatticeAlgebra

def qPlainLwe : Nat := 65536
def nPlainLwe : Nat := 1856
def mBar : Nat := 8
def nBar : Nat := 16

theorem plain_lwe_message_bits : mBar * nBar * 4 = 512 := by decide

def encode4Bit (sym : Nat) : Int :=
  (sym % 16 : Nat) * 4096

def decode4Bit (x : Int) : Nat :=
  let r := x % 65536
  let r' := if r < 0 then r + 65536 else r
  (((r' + 2048) % 65536) / 4096).toNat

theorem plain_lwe_decode_correct_all (sym : Nat) (hsym : sym < 16) (e : Int)
    (hlo : -2047 ≤ e) (hhi : e ≤ 2047) :
    decode4Bit (encode4Bit sym + e) = sym := by
  unfold decode4Bit encode4Bit
  dsimp only
  have hmod_sym : sym % 16 = sym := Nat.mod_eq_of_lt hsym
  rw [hmod_sym]
  by_cases hzero : sym = 0
  · subst hzero
    by_cases hneg : e < 0
    · have h1 : (0 * 4096 + e) % 65536 = e + 65536 := by omega
      have h2 : (e + 65536 + 2048) % 65536 = e + 2048 := by omega
      omega
    · have h1 : (0 * 4096 + e) % 65536 = e := by omega
      have h2 : (e + 2048) % 65536 = e + 2048 := by omega
      omega
  · have hpos : 1 ≤ sym := by omega
    have h1 : ((sym : Int) * 4096 + e) % 65536 = (sym : Int) * 4096 + e := by omega
    have h2 : ((sym : Int) * 4096 + e + 2048) % 65536 = (sym : Int) * 4096 + e + 2048 := by omega
    omega

theorem int_sq_nonneg (a : Int) : 0 ≤ a * a := by
  by_cases h : 0 ≤ a
  · exact Int.mul_nonneg h h
  · have h2 : 0 ≤ -a := by omega
    have h3 : (-a) * (-a) = a * a := by
      rw [Int.neg_mul_neg]
    rw [← h3]
    exact Int.mul_nonneg h2 h2

theorem int_sq_ge_one (a : Int) (ha : a ≠ 0) : 1 ≤ a * a := by
  by_cases h : 1 ≤ a
  · have hm : 1 * 1 ≤ a * a := Int.mul_le_mul h h (by omega) (by omega)
    omega
  · have h2 : 1 ≤ -a := by omega
    have hm : 1 * 1 ≤ (-a) * (-a) := Int.mul_le_mul h2 h2 (by omega) (by omega)
    have h3 : (-a) * (-a) = a * a := Int.neg_mul_neg a a
    omega

theorem int_sq_parity (a : Int) : (a * a) % 2 = a % 2 := by
  rw [Int.mul_emod]
  have hmod : a % 2 = 0 ∨ a % 2 = 1 := by omega
  rcases hmod with h0 | h1
  · rw [h0]; decide
  · rw [h1]; decide

theorem e8_d8_nonzero_norm_sq_ge_two (c0 c1 c2 c3 c4 c5 c6 c7 : Int)
    (heven : (c0 + c1 + c2 + c3 + c4 + c5 + c6 + c7) % 2 = 0)
    (hneq : c0 ≠ 0 ∨ c1 ≠ 0 ∨ c2 ≠ 0 ∨ c3 ≠ 0 ∨ c4 ≠ 0 ∨ c5 ≠ 0 ∨ c6 ≠ 0 ∨ c7 ≠ 0) :
    2 ≤ c0 * c0 + c1 * c1 + c2 * c2 + c3 * c3 + c4 * c4 + c5 * c5 + c6 * c6 + c7 * c7 := by
  have nn0 := int_sq_nonneg c0
  have nn1 := int_sq_nonneg c1
  have nn2 := int_sq_nonneg c2
  have nn3 := int_sq_nonneg c3
  have nn4 := int_sq_nonneg c4
  have nn5 := int_sq_nonneg c5
  have nn6 := int_sq_nonneg c6
  have nn7 := int_sq_nonneg c7
  have p0 := int_sq_parity c0
  have p1 := int_sq_parity c1
  have p2 := int_sq_parity c2
  have p3 := int_sq_parity c3
  have p4 := int_sq_parity c4
  have p5 := int_sq_parity c5
  have p6 := int_sq_parity c6
  have p7 := int_sq_parity c7
  have hge1 : 1 ≤ c0 * c0 + c1 * c1 + c2 * c2 + c3 * c3 + c4 * c4 + c5 * c5 + c6 * c6 + c7 * c7 := by
    rcases hneq with h | h | h | h | h | h | h | h
    · have := int_sq_ge_one c0 h; omega
    · have := int_sq_ge_one c1 h; omega
    · have := int_sq_ge_one c2 h; omega
    · have := int_sq_ge_one c3 h; omega
    · have := int_sq_ge_one c4 h; omega
    · have := int_sq_ge_one c5 h; omega
    · have := int_sq_ge_one c6 h; omega
    · have := int_sq_ge_one c7 h; omega
  omega

theorem e8_half_coset_norm_sq_ge_eight (k0 k1 k2 k3 k4 k5 k6 k7 : Int) :
    8 ≤ (2 * k0 + 1) * (2 * k0 + 1) + (2 * k1 + 1) * (2 * k1 + 1) +
        (2 * k2 + 1) * (2 * k2 + 1) + (2 * k3 + 1) * (2 * k3 + 1) +
        (2 * k4 + 1) * (2 * k4 + 1) + (2 * k5 + 1) * (2 * k5 + 1) +
        (2 * k6 + 1) * (2 * k6 + 1) + (2 * k7 + 1) * (2 * k7 + 1) := by
  have h0 := int_sq_ge_one (2 * k0 + 1) (by omega)
  have h1 := int_sq_ge_one (2 * k1 + 1) (by omega)
  have h2 := int_sq_ge_one (2 * k2 + 1) (by omega)
  have h3 := int_sq_ge_one (2 * k3 + 1) (by omega)
  have h4 := int_sq_ge_one (2 * k4 + 1) (by omega)
  have h5 := int_sq_ge_one (2 * k5 + 1) (by omega)
  have h6 := int_sq_ge_one (2 * k6 + 1) (by omega)
  have h7 := int_sq_ge_one (2 * k7 + 1) (by omega)
  omega

theorem e8_coding_gain_and_v10_sizes :
    16 * 32 = 512 ∧
    16 * 8 = 128 ∧
    128 ≤ 11 * 12 ∧
    2 * (2048 * 2048) = 8388608 ∧
    64 + (1856 * 12 * 13) / 8 = 36256 ∧
    (11 * 1856 * 14) / 8 + (128 * 10) / 8 = 35888 ∧
    36256 + 35888 = 72144 ∧
    72144 < 78144 := by
  decide

end BastionProofs.LatticeAlgebra
