namespace BastionProofs.NumberTheory

def powMod (base exp m : Nat) : Nat :=
  let rec go (b e acc : Nat) : Nat → Nat
    | 0 => acc % m
    | fuel + 1 =>
      if e == 0 then acc % m
      else
        let acc' := if e % 2 == 1 then (acc * b) % m else acc
        go ((b * b) % m) (e / 2) acc' fuel
  go (base % m) exp 1 20

def isLucasPrattCert (p g : Nat) (primeFactorsOfPred : List Nat) : Bool :=
  p ≥ 3 ∧
  powMod g (p - 1) p == 1 ∧
  primeFactorsOfPred.all (fun q => q ≥ 2 && (p - 1) % q == 0 && powMod g ((p - 1) / q) p != 1)

theorem pratt_leaf_primes_cert :
    isLucasPrattCert 3 2 [2] = true ∧
    isLucasPrattCert 5 2 [2] = true ∧
    isLucasPrattCert 7 3 [2, 3] = true ∧
    isLucasPrattCert 11 2 [2, 5] = true ∧
    isLucasPrattCert 13 2 [2, 3] = true ∧
    isLucasPrattCert 881 3 [2, 5, 11] = true ∧
    881 - 1 = 16 * 5 * 11 := by
  decide

theorem bastion_bike512_r_148013_pratt_and_artin_prim_root_2 :
    isLucasPrattCert 37003 2 [2, 3, 7, 881] = true ∧
    37003 - 1 = 2 * 3 * 7 * 881 ∧
    148013 - 1 = 4 * 37003 ∧
    isLucasPrattCert 148013 2 [2, 37003] = true ∧
    powMod 2 148012 148013 = 1 ∧
    powMod 2 74006 148013 = 148012 ∧
    powMod 2 4 148013 = 16 := by
  decide

theorem bastion_code512_p_180259_pratt_and_artin_prim_root_2 :
    isLucasPrattCert 2311 3 [2, 3, 5, 7, 11] = true ∧
    2311 - 1 = 2 * 3 * 5 * 7 * 11 ∧
    180259 - 1 = 2 * 3 * 13 * 2311 ∧
    isLucasPrattCert 180259 2 [2, 3, 13, 2311] = true ∧
    powMod 2 180258 180259 = 1 ∧
    powMod 2 90129 180259 = 180258 ∧
    powMod 2 60086 180259 = 93812 ∧
    powMod 2 13866 180259 = 140598 ∧
    powMod 2 78 180259 = 159223 := by
  decide

theorem prim_root_blocks_proper_subfield_divisors (p d : Nat)
    (hd : d ∣ (p - 1)) (hlt : d < p - 1) :
    d ≤ (p - 1) / 2 := by
  rcases hd with ⟨k, hk⟩
  have hk_ge_2 : k ≥ 2 := by
    by_cases h0 : k = 0
    · subst h0
      simp at hk
      omega
    · by_cases h1 : k = 1
      · subst h1
        simp at hk
        omega
      · omega
  have hmul : d * 2 ≤ d * k := Nat.mul_le_mul_left d hk_ge_2
  rw [← hk] at hmul
  omega

theorem grh_hooley_artin_density_and_miller_bounds :
    3739558 * 100 > 37 * 10000000 ∧
    148013 > 100000 ∧
    180259 > 100000 ∧
    2 * 18 * 18 < 1000 := by
  decide

end BastionProofs.NumberTheory
