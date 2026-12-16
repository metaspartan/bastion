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

def listIntSum : List Int → Int
  | [] => 0
  | x :: xs => x + listIntSum xs

def listIntNormSq : List Int → Int
  | [] => 0
  | x :: xs => x * x + listIntNormSq xs

def listIntCount (p : Int → Bool) : List Int → Nat
  | [] => 0
  | x :: xs => (if p x then 1 else 0) + listIntCount p xs

theorem listIntNormSq_nonneg : ∀ (xs : List Int), 0 ≤ listIntNormSq xs
  | [] => by simp [listIntNormSq]
  | x :: xs => by
    have hx := int_sq_nonneg x
    have hxs := listIntNormSq_nonneg xs
    simp only [listIntNormSq]
    omega

theorem listIntNormSq_parity : ∀ (xs : List Int), (listIntNormSq xs) % 2 = (listIntSum xs) % 2
  | [] => by decide
  | x :: xs => by
    have ih := listIntNormSq_parity xs
    have hp := int_sq_parity x
    simp only [listIntNormSq, listIntSum]
    omega

theorem listIntNormSq_ge_one_of_mem_ne_zero : ∀ (xs : List Int),
    (∃ x ∈ xs, x ≠ 0) → 1 ≤ listIntNormSq xs
  | [], ⟨_, hx, _⟩ => by cases hx
  | x :: xs, ⟨y, hy, hne⟩ => by
    simp only [listIntNormSq]
    have hx := int_sq_nonneg x
    have hxs := listIntNormSq_nonneg xs
    rcases List.mem_cons.mp hy with rfl | hmem
    · have h1 := int_sq_ge_one y hne
      omega
    · have h2 := listIntNormSq_ge_one_of_mem_ne_zero xs ⟨y, hmem, hne⟩
      omega

theorem int_sq_ge_four_of_mod4_eq_two (a : Int) (h : a % 4 = 2) : 4 ≤ a * a := by
  by_cases hpos : 2 ≤ a
  · have hm : 2 * 2 ≤ a * a := Int.mul_le_mul hpos hpos (by omega) (by omega)
    omega
  · have hneg : 2 ≤ -a := by omega
    have hm : 2 * 2 ≤ (-a) * (-a) := Int.mul_le_mul hneg hneg (by omega) (by omega)
    have hsq : (-a) * (-a) = a * a := Int.neg_mul_neg a a
    omega

theorem int_sq_ge_nine_of_odd_not_pm1 (a : Int) (hodd : a % 2 = 1) (h1 : a ≠ 1) (hm1 : a ≠ -1) :
    9 ≤ a * a := by
  by_cases hpos : 3 ≤ a
  · have hm : 3 * 3 ≤ a * a := Int.mul_le_mul hpos hpos (by omega) (by omega)
    omega
  · have hneg : 3 ≤ -a := by omega
    have hm : 3 * 3 ≤ (-a) * (-a) := Int.mul_le_mul hneg hneg (by omega) (by omega)
    have hsq : (-a) * (-a) = a * a := Int.neg_mul_neg a a
    omega

theorem listIntNormSq_ge_four_mul_mod4_two : ∀ (xs : List Int),
    4 * (listIntCount (fun x => decide (x % 4 = 2)) xs : Int) ≤ listIntNormSq xs
  | [] => by simp [listIntCount, listIntNormSq]
  | x :: xs => by
    have ih := listIntNormSq_ge_four_mul_mod4_two xs
    have hx := int_sq_nonneg x
    simp only [listIntCount, listIntNormSq]
    by_cases h : x % 4 = 2
    · have h4 := int_sq_ge_four_of_mod4_eq_two x h
      simp only [h, decide_true, ↓reduceIte]
      omega
    · simp only [h, decide_false, Bool.false_eq_true, ↓reduceIte]
      omega

theorem leech24_case1_even_golay_norm_sq_ge_32 (xs : List Int)
    (hgolay : 8 ≤ listIntCount (fun x => decide (x % 4 = 2)) xs) :
    32 ≤ listIntNormSq xs := by
  have h := listIntNormSq_ge_four_mul_mod4_two xs
  omega

theorem listIntNormSq_scale4 : ∀ (qs : List Int),
    listIntNormSq (qs.map (fun q => 4 * q)) = 16 * listIntNormSq qs
  | [] => by simp [listIntNormSq]
  | q :: qs => by
    have ih := listIntNormSq_scale4 qs
    simp only [List.map_cons, listIntNormSq, ih]
    have hq : (4 * q) * (4 * q) = 16 * (q * q) := by
      rw [Int.mul_assoc, ← Int.mul_assoc q 4 q, Int.mul_comm q 4, Int.mul_assoc 4 q q, ← Int.mul_assoc]
      rfl
    omega

theorem leech24_case2_div4_even_norm_sq_ge_32 (qs : List Int)
    (heven : (listIntSum qs) % 2 = 0)
    (hneq : ∃ q ∈ qs, q ≠ 0) :
    32 ≤ listIntNormSq (qs.map (fun q => 4 * q)) := by
  rw [listIntNormSq_scale4]
  have h1 := listIntNormSq_ge_one_of_mem_ne_zero qs hneq
  have hp := listIntNormSq_parity qs
  have h2 : 2 ≤ listIntNormSq qs := by omega
  omega

theorem listIntSum_pm1_eq : ∀ (xs : List Int),
    (∀ x ∈ xs, x = 1 ∨ x = -1) →
    listIntSum xs = (xs.length : Int) - 2 * (listIntCount (fun x => decide (x % 4 = 3)) xs : Int)
  | [], _ => by simp [listIntSum, listIntCount]
  | x :: xs, hall => by
    have hx := hall x (List.mem_cons_self ..)
    have htail := listIntSum_pm1_eq xs (fun y hy => hall y (List.mem_cons_of_mem x hy))
    simp only [listIntSum, listIntCount, List.length_cons]
    rcases hx with rfl | rfl
    · simp only [show ((1 : Int) % 4 = 3) ↔ False by decide, decide_false, Bool.false_eq_true, ↓reduceIte]
      omega
    · simp only [show ((-1 : Int) % 4 = 3) ↔ True by decide, decide_true, ↓reduceIte]
      omega

theorem listIntNormSq_all_odd_ge_len : ∀ (xs : List Int),
    (∀ x ∈ xs, x % 2 = 1) →
    (xs.length : Int) ≤ listIntNormSq xs
  | [], _ => by simp [listIntNormSq]
  | x :: xs, hodd => by
    have hx := hodd x (List.mem_cons_self ..)
    have h1 := int_sq_ge_one x (by omega)
    have ih := listIntNormSq_all_odd_ge_len xs (fun y hy => hodd y (List.mem_cons_of_mem x hy))
    simp only [listIntNormSq, List.length_cons]
    omega

theorem listIntNormSq_odd_with_large_ge_len_plus_8 : ∀ (xs : List Int),
    (∀ x ∈ xs, x % 2 = 1) →
    (∃ x ∈ xs, x ≠ 1 ∧ x ≠ -1) →
    (xs.length : Int) + 8 ≤ listIntNormSq xs
  | [], _, ⟨_, hx, _⟩ => by cases hx
  | x :: xs, hodd, ⟨y, hy, hy1, hym1⟩ => by
    have htailOdd : ∀ z ∈ xs, z % 2 = 1 := fun z hz => hodd z (List.mem_cons_of_mem x hz)
    simp only [listIntNormSq, List.length_cons]
    rcases List.mem_cons.mp hy with rfl | hmem
    · have h9 := int_sq_ge_nine_of_odd_not_pm1 y (hodd y (List.mem_cons_self ..)) hy1 hym1
      have hlen := listIntNormSq_all_odd_ge_len xs htailOdd
      omega
    · have h1 := int_sq_ge_one x (by have := hodd x (List.mem_cons_self ..); omega)
      have ih := listIntNormSq_odd_with_large_ge_len_plus_8 xs htailOdd ⟨y, hmem, hy1, hym1⟩
      omega

theorem leech24_case3_odd_coset_norm_sq_ge_32 (xs : List Int)
    (hlen : xs.length = 24)
    (hodd : ∀ x ∈ xs, x % 2 = 1)
    (hgolayMod4 : listIntCount (fun x => decide (x % 4 = 3)) xs % 4 = 0)
    (hsum4 : (listIntSum xs) % 8 = 4) :
    32 ≤ listIntNormSq xs := by
  by_cases hall : ∀ x ∈ xs, x = 1 ∨ x = -1
  · have hsum := listIntSum_pm1_eq xs hall
    rw [hlen] at hsum
    omega
  · have hex : ∃ x ∈ xs, x ≠ 1 ∧ x ≠ -1 := by
      have hnot : ¬ ∀ x ∈ xs, x = 1 ∨ x = -1 := hall
      clear hlen hodd hgolayMod4 hsum4 hall
      induction xs with
      | nil => exact False.elim (hnot (fun _ h => by cases h))
      | cons a as ih =>
        by_cases ha : a = 1 ∨ a = -1
        · have hnotAs : ¬ ∀ x ∈ as, x = 1 ∨ x = -1 := by
            intro h
            apply hnot
            intro x hx
            rcases List.mem_cons.mp hx with rfl | hmem
            · exact ha
            · exact h x hmem
          obtain ⟨y, hy, hy1, hym1⟩ := ih hnotAs
          exact ⟨y, List.mem_cons_of_mem a hy, hy1, hym1⟩
        · exact ⟨a, List.mem_cons_self .., fun h => ha (Or.inl h), fun h => ha (Or.inr h)⟩
    have hge := listIntNormSq_odd_with_large_ge_len_plus_8 xs hodd hex
    omega

theorem leech24_coding_gain_and_v11_sizes :
    5 * 108 = 540 ∧
    540 ≥ 512 ∧
    5 * 24 = 120 ∧
    10 * 12 = 120 ∧
    32 * (1024 * 1024) = 33554432 ∧
    64 + (1856 * 12 * 13) / 8 = 36256 ∧
    (10 * 1856 * 14) / 8 + 120 = 32600 ∧
    36256 + 32600 = 68856 ∧
    68856 < 72144 := by
  decide

theorem barrett_9741_div_exact_all (v : Nat) (hv : v < 9741 ^ 4) :
    (v * 30299548832702272) / 2 ^ 68 = v / 9741 := by
  omega

theorem radix9741_pack_capacity_and_v12_sizes :
    9741 ^ 4 < 2 ^ 53 ∧
    ((10 * 1856) / 4 * 53) % 8 = 0 ∧
    ((10 * 1856) / 4 * 53) / 8 = 30740 ∧
    (120 * 10) / 8 = 150 ∧
    30740 + 150 = 30890 ∧
    36256 + 30890 = 67146 ∧
    67146 < 68856 := by
  decide

theorem barrett_9410_div_exact_all (v : Nat) (hv : v < 9410 ^ 5) :
    let q0 := ((v / 1024) * 62730691855335350) / 2 ^ 59
    let r0 := v - q0 * 9410
    let q := if r0 >= 9410 then q0 + 1 else q0
    q = v / 9410 := by
  dsimp only
  split <;> omega

theorem barrett_9410_decomp_exact_all (c : Nat) (hc : c < 9410) :
    ((c * 65536 + 4705) * 7478081210) / 2 ^ 46 = (c * 65536 + 4705) / 9410 := by
  omega

theorem radix9410_pack_capacity_and_v13_sizes :
    9410 ^ 5 < 2 ^ 66 ∧
    ((10 * 1856) / 5 * 66) % 8 = 0 ∧
    ((10 * 1856) / 5 * 66) / 8 = 30624 ∧
    (120 * 10) / 8 = 150 ∧
    30624 + 150 = 30774 ∧
    36256 + 30774 = 67030 ∧
    67030 < 67146 := by
  decide

theorem prime_kem_dfr_zero_no_wraparound (gr fe : Int)
    (hgr : -1496 ≤ gr ∧ gr ≤ 1496)
    (hfe : -1496 ≤ fe ∧ fe ≤ 1496) :
    -5985 ≤ gr + 3 * fe ∧ gr + 3 * fe ≤ 5985 := by
  omega

theorem barrett_11971_div_exact_all (v : Nat) (hv : v < 11971 ^ 3) :
    let q0 := (v * 1540952641693221) / 2 ^ 64
    let r0 := v - q0 * 11971
    let q := if r0 >= 11971 then q0 + 1 else q0
    q = v / 11971 := by
  dsimp only
  split <;> omega

theorem bastion_prime_kem_v18_exact_sizes :
    16 * 748 + 1 ≤ 11971 ∧
    11971 % 6 = 1 ∧
    (11971 - 1) / 3 = 3990 ∧
    3990 < 4096 ∧
    11971 ^ 3 < 2 ^ 41 ∧
    ((1879 + 2) / 3 * 41 + 7) / 8 = 3214 ∧
    (1879 * 12 + 7) / 8 = 2819 ∧
    3214 + 2819 = 6033 ∧
    2819 * 33 < 94049 ∧
    2819 * 7 < 21632 ∧
    2819 < 5154 := by
  decide

end BastionProofs.LatticeAlgebra
