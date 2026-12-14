namespace BastionProofs.HypercubeMpc

class Char2Field (F : Type) where
  zero : F
  one : F
  add : F → F → F
  mul : F → F → F
  add_comm : ∀ a b, add a b = add b a
  add_assoc : ∀ a b c, add (add a b) c = add a (add b c)
  add_zero : ∀ a, add a zero = a
  add_self : ∀ a, add a a = zero
  mul_comm : ∀ a b, mul a b = mul b a
  mul_assoc : ∀ a b c, mul (mul a b) c = mul a (mul b c)
  mul_one : ∀ a, mul a one = a
  mul_zero : ∀ a, mul a zero = zero
  left_distrib : ∀ a b c, mul a (add b c) = add (mul a b) (mul a c)
  right_distrib : ∀ a b c, mul (add a b) c = add (mul a c) (mul b c)
  no_zero_div : ∀ a b, mul a b = zero → a = zero ∨ b = zero

theorem char2_zero_add {F : Type} [Char2Field F] (a : F) :
    Char2Field.add Char2Field.zero a = a := by
  rw [Char2Field.add_comm, Char2Field.add_zero]

theorem char2_add_cancel_left {F : Type} [Char2Field F] (x y : F) :
    Char2Field.add x (Char2Field.add y x) = y := by
  rw [Char2Field.add_comm y x, ← Char2Field.add_assoc, Char2Field.add_self, char2_zero_add]

theorem char2_beaver_cancel {F : Type} [Char2Field F] (ep exq exb aq ab : F) :
    Char2Field.add
      (Char2Field.add ep (Char2Field.add exb ab))
      (Char2Field.add (Char2Field.add aq ab)
        (Char2Field.add ab (Char2Field.add (Char2Field.add exq exb) (Char2Field.add aq ab)))) =
    Char2Field.add ep exq := by
  have h1 : Char2Field.add ab (Char2Field.add (Char2Field.add exq exb) (Char2Field.add aq ab)) =
            Char2Field.add (Char2Field.add exq exb) aq := by
    calc
      Char2Field.add ab (Char2Field.add (Char2Field.add exq exb) (Char2Field.add aq ab))
          = Char2Field.add (Char2Field.add exq exb) (Char2Field.add ab (Char2Field.add aq ab)) := by
              rw [← Char2Field.add_assoc, Char2Field.add_comm ab (Char2Field.add exq exb), Char2Field.add_assoc]
      _ = Char2Field.add (Char2Field.add exq exb) aq := by
              rw [char2_add_cancel_left]
  rw [h1]
  have h2 : Char2Field.add (Char2Field.add aq ab) (Char2Field.add (Char2Field.add exq exb) aq) =
            Char2Field.add ab (Char2Field.add exq exb) := by
    calc
      Char2Field.add (Char2Field.add aq ab) (Char2Field.add (Char2Field.add exq exb) aq)
          = Char2Field.add (Char2Field.add ab aq) (Char2Field.add aq (Char2Field.add exq exb)) := by
              rw [Char2Field.add_comm aq ab, Char2Field.add_comm (Char2Field.add exq exb) aq]
      _ = Char2Field.add ab (Char2Field.add (Char2Field.add aq aq) (Char2Field.add exq exb)) := by
              rw [Char2Field.add_assoc, ← Char2Field.add_assoc aq aq]
      _ = Char2Field.add ab (Char2Field.add exq exb) := by
              rw [Char2Field.add_self, char2_zero_add]
  rw [h2]
  calc
    Char2Field.add (Char2Field.add ep (Char2Field.add exb ab)) (Char2Field.add ab (Char2Field.add exq exb))
        = Char2Field.add ep (Char2Field.add (Char2Field.add exb ab) (Char2Field.add ab (Char2Field.add exq exb))) := by
            rw [Char2Field.add_assoc]
    _ = Char2Field.add ep (Char2Field.add exb (Char2Field.add (Char2Field.add ab ab) (Char2Field.add exq exb))) := by
            rw [Char2Field.add_assoc exb ab, ← Char2Field.add_assoc ab ab]
    _ = Char2Field.add ep (Char2Field.add exb (Char2Field.add exq exb)) := by
            rw [Char2Field.add_self, char2_zero_add]
    _ = Char2Field.add ep (Char2Field.add exq (Char2Field.add exb exb)) := by
            rw [Char2Field.add_comm exq exb, ← Char2Field.add_assoc exb exb, Char2Field.add_comm (Char2Field.add exb exb)]
    _ = Char2Field.add ep exq := by
            rw [Char2Field.add_self, Char2Field.add_zero]

theorem beaver_mpc_zero_sum_identity {F : Type} [Char2Field F]
    (eps x q p a b : F) :
    let alpha := Char2Field.add (Char2Field.mul eps x) a
    let beta := Char2Field.add q b
    let c := Char2Field.mul a b
    let vSum := Char2Field.add
      (Char2Field.add (Char2Field.mul eps p) (Char2Field.mul alpha b))
      (Char2Field.add (Char2Field.mul beta a) (Char2Field.add c (Char2Field.mul alpha beta)))
    vSum = Char2Field.mul eps (Char2Field.add p (Char2Field.mul x q)) := by
  dsimp only
  have h1 : Char2Field.mul (Char2Field.add (Char2Field.mul eps x) a) (Char2Field.add q b) =
            Char2Field.add
              (Char2Field.add (Char2Field.mul (Char2Field.mul eps x) q) (Char2Field.mul (Char2Field.mul eps x) b))
              (Char2Field.add (Char2Field.mul a q) (Char2Field.mul a b)) := by
    rw [Char2Field.right_distrib, Char2Field.left_distrib, Char2Field.left_distrib]
  have h2 : Char2Field.mul (Char2Field.add (Char2Field.mul eps x) a) b =
            Char2Field.add (Char2Field.mul (Char2Field.mul eps x) b) (Char2Field.mul a b) :=
    Char2Field.right_distrib _ _ _
  have h3 : Char2Field.mul (Char2Field.add q b) a =
            Char2Field.add (Char2Field.mul a q) (Char2Field.mul a b) := by
    rw [Char2Field.mul_comm, Char2Field.left_distrib]
  rw [h1, h2, h3, char2_beaver_cancel, Char2Field.mul_assoc, Char2Field.left_distrib]

theorem beaver_mpc_completeness {F : Type} [Char2Field F]
    (eps x q p a b : F) (hvalid : Char2Field.mul x q = p) :
    let alpha := Char2Field.add (Char2Field.mul eps x) a
    let beta := Char2Field.add q b
    let c := Char2Field.mul a b
    Char2Field.add
      (Char2Field.add (Char2Field.mul eps p) (Char2Field.mul alpha b))
      (Char2Field.add (Char2Field.mul beta a) (Char2Field.add c (Char2Field.mul alpha beta))) =
    Char2Field.zero := by
  dsimp only
  rw [beaver_mpc_zero_sum_identity, hvalid, Char2Field.add_self, Char2Field.mul_zero]

theorem beaver_mpc_soundness {F : Type} [Char2Field F]
    (eps x q p a b : F) (heps : eps ≠ Char2Field.zero)
    (hpass :
      let alpha := Char2Field.add (Char2Field.mul eps x) a
      let beta := Char2Field.add q b
      let c := Char2Field.mul a b
      Char2Field.add
        (Char2Field.add (Char2Field.mul eps p) (Char2Field.mul alpha b))
        (Char2Field.add (Char2Field.mul beta a) (Char2Field.add c (Char2Field.mul alpha beta))) =
      Char2Field.zero) :
    Char2Field.mul x q = p := by
  dsimp only at hpass
  rw [beaver_mpc_zero_sum_identity] at hpass
  rcases Char2Field.no_zero_div eps (Char2Field.add p (Char2Field.mul x q)) hpass with h | h
  · exact False.elim (heps h)
  · have hadd := congrArg (Char2Field.add p) h
    rw [← Char2Field.add_assoc, Char2Field.add_self, char2_zero_add, Char2Field.add_zero] at hadd
    exact hadd

def countPred {α : Type} (P : α → Bool) : List α → Nat
  | [] => 0
  | x :: xs => (if P x then 1 else 0) + countPred P xs

theorem vanishing_poly_bounds_hamming_weight {F : Type} [Char2Field F] [DecidableEq F]
    (s : List F) (qEval : List F) (w : Nat)
    (hlen : s.length = qEval.length)
    (hvanish : ∀ p ∈ List.zip s qEval, Char2Field.mul p.1 p.2 = Char2Field.zero)
    (hroots : countPred (fun q => decide (q = Char2Field.zero)) qEval ≤ w) :
    countPred (fun v => decide (v ≠ Char2Field.zero)) s ≤ w := by
  have hle : countPred (fun v => decide (v ≠ Char2Field.zero)) s ≤
             countPred (fun q => decide (q = Char2Field.zero)) qEval := by
    clear hroots w
    induction s generalizing qEval with
    | nil =>
      cases qEval with
      | nil => exact Nat.le_refl 0
      | cons _ _ => simp at hlen
    | cons sv ss ih =>
      cases qEval with
      | nil => simp at hlen
      | cons qv qs =>
        have hlen' : ss.length = qs.length := by simpa using hlen
        have hhead : Char2Field.mul sv qv = Char2Field.zero :=
          hvanish (sv, qv) (by simp [List.zip])
        have htail : ∀ p ∈ List.zip ss qs, Char2Field.mul p.1 p.2 = Char2Field.zero := by
          intro p hp
          exact hvanish p (List.mem_cons_of_mem (sv, qv) hp)
        have ih' := ih qs hlen' htail
        simp only [countPred]
        by_cases hsv : sv = Char2Field.zero
        · have hne : ¬ (sv ≠ Char2Field.zero) := fun h => h hsv
          simp only [hne, decide_false, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
          omega
        · rcases Char2Field.no_zero_div sv qv hhead with h1 | h2
          · exact False.elim (hsv h1)
          · simp only [h2, decide_true, ↓reduceIte]
            have h1bit : (if decide (sv ≠ Char2Field.zero) = true then 1 else 0) ≤ 1 := by
              split <;> omega
            omega
  omega

theorem countPred_append {α : Type} (P : α → Bool) (xs ys : List α) :
    countPred P (xs ++ ys) = countPred P xs + countPred P ys := by
  induction xs with
  | nil => simp [countPred]
  | cons x xs ih =>
    simp only [List.cons_append, countPred, ih]
    omega

theorem split_weight_5block_total_bound {F : Type} [Char2Field F] [DecidableEq F]
    (s0 s1 s2 s3 s4 : List F) (bw : Nat)
    (h0 : countPred (fun v => decide (v ≠ Char2Field.zero)) s0 ≤ bw)
    (h1 : countPred (fun v => decide (v ≠ Char2Field.zero)) s1 ≤ bw)
    (h2 : countPred (fun v => decide (v ≠ Char2Field.zero)) s2 ≤ bw)
    (h3 : countPred (fun v => decide (v ≠ Char2Field.zero)) s3 ≤ bw)
    (h4 : countPred (fun v => decide (v ≠ Char2Field.zero)) s4 ≤ bw) :
    countPred (fun v => decide (v ≠ Char2Field.zero)) (s0 ++ s1 ++ s2 ++ s3 ++ s4) ≤ 5 * bw := by
  rw [countPred_append, countPred_append, countPred_append, countPred_append]
  omega

theorem quicksilver_vole_identity {F : Type} [Char2Field F]
    (delta ms mq s q : F) :
    let ks := Char2Field.add ms (Char2Field.mul delta s)
    let kq := Char2Field.add mq (Char2Field.mul delta q)
    Char2Field.mul ks kq =
      Char2Field.add
        (Char2Field.add
          (Char2Field.mul ms mq)
          (Char2Field.mul delta
            (Char2Field.add (Char2Field.mul ms q) (Char2Field.mul mq s))))
        (Char2Field.mul (Char2Field.mul delta delta) (Char2Field.mul s q)) := by
  dsimp only
  have h1 : Char2Field.mul (Char2Field.add ms (Char2Field.mul delta s))
                           (Char2Field.add mq (Char2Field.mul delta q)) =
            Char2Field.add
              (Char2Field.add (Char2Field.mul ms mq) (Char2Field.mul ms (Char2Field.mul delta q)))
              (Char2Field.add (Char2Field.mul (Char2Field.mul delta s) mq)
                              (Char2Field.mul (Char2Field.mul delta s) (Char2Field.mul delta q))) := by
    rw [Char2Field.right_distrib, Char2Field.left_distrib, Char2Field.left_distrib]
  have h2 : Char2Field.mul ms (Char2Field.mul delta q) = Char2Field.mul delta (Char2Field.mul ms q) := by
    rw [← Char2Field.mul_assoc, Char2Field.mul_comm ms delta, Char2Field.mul_assoc]
  have h3 : Char2Field.mul (Char2Field.mul delta s) mq = Char2Field.mul delta (Char2Field.mul mq s) := by
    rw [Char2Field.mul_assoc, Char2Field.mul_comm s mq]
  have h4 : Char2Field.mul (Char2Field.mul delta s) (Char2Field.mul delta q) =
            Char2Field.mul (Char2Field.mul delta delta) (Char2Field.mul s q) := by
    calc
      Char2Field.mul (Char2Field.mul delta s) (Char2Field.mul delta q)
          = Char2Field.mul delta (Char2Field.mul s (Char2Field.mul delta q)) := Char2Field.mul_assoc _ _ _
      _ = Char2Field.mul delta (Char2Field.mul (Char2Field.mul s delta) q) := by rw [← Char2Field.mul_assoc s delta q]
      _ = Char2Field.mul delta (Char2Field.mul (Char2Field.mul delta s) q) := by rw [Char2Field.mul_comm s delta]
      _ = Char2Field.mul delta (Char2Field.mul delta (Char2Field.mul s q)) := by rw [Char2Field.mul_assoc delta s q]
      _ = Char2Field.mul (Char2Field.mul delta delta) (Char2Field.mul s q) := (Char2Field.mul_assoc _ _ _).symm
  rw [h1, h2, h3, h4, ← Char2Field.add_assoc, Char2Field.add_assoc (Char2Field.mul ms mq),
      ← Char2Field.left_distrib delta]

theorem quicksilver_vole_completeness {F : Type} [Char2Field F]
    (delta ms mq s q : F) (hzero : Char2Field.mul s q = Char2Field.zero) :
    let ks := Char2Field.add ms (Char2Field.mul delta s)
    let kq := Char2Field.add mq (Char2Field.mul delta q)
    Char2Field.mul ks kq =
      Char2Field.add
        (Char2Field.mul ms mq)
        (Char2Field.mul delta (Char2Field.add (Char2Field.mul ms q) (Char2Field.mul mq s))) := by
  dsimp only
  rw [quicksilver_vole_identity, hzero, Char2Field.mul_zero, Char2Field.add_zero]

theorem quicksilver_vole_soundness {F : Type} [Char2Field F]
    (delta ms mq s q : F) (hdelta : delta ≠ Char2Field.zero)
    (hpass :
      let ks := Char2Field.add ms (Char2Field.mul delta s)
      let kq := Char2Field.add mq (Char2Field.mul delta q)
      Char2Field.mul ks kq =
        Char2Field.add
          (Char2Field.mul ms mq)
          (Char2Field.mul delta (Char2Field.add (Char2Field.mul ms q) (Char2Field.mul mq s)))) :
    Char2Field.mul s q = Char2Field.zero := by
  dsimp only at hpass
  rw [quicksilver_vole_identity] at hpass
  let base := Char2Field.add (Char2Field.mul ms mq)
    (Char2Field.mul delta (Char2Field.add (Char2Field.mul ms q) (Char2Field.mul mq s)))
  have h1 := congrArg (Char2Field.add base) hpass
  change Char2Field.add base (Char2Field.add base (Char2Field.mul (Char2Field.mul delta delta) (Char2Field.mul s q))) =
         Char2Field.add base base at h1
  rw [← Char2Field.add_assoc, Char2Field.add_self, char2_zero_add] at h1
  rcases Char2Field.no_zero_div (Char2Field.mul delta delta) (Char2Field.mul s q) h1 with hdd | hsq
  · rcases Char2Field.no_zero_div delta delta hdd with hd | hd
    · exact False.elim (hdelta hd)
    · exact False.elim (hdelta hd)
  · exact hsq

theorem split_weight_4block_total_bound {F : Type} [Char2Field F] [DecidableEq F]
    (s0 s1 s2 s3 : List F) (bw : Nat)
    (h0 : countPred (fun v => decide (v ≠ Char2Field.zero)) s0 ≤ bw)
    (h1 : countPred (fun v => decide (v ≠ Char2Field.zero)) s1 ≤ bw)
    (h2 : countPred (fun v => decide (v ≠ Char2Field.zero)) s2 ≤ bw)
    (h3 : countPred (fun v => decide (v ≠ Char2Field.zero)) s3 ≤ bw) :
    countPred (fun v => decide (v ≠ Char2Field.zero)) (s0 ++ s1 ++ s2 ++ s3) ≤ 4 * bw := by
  rw [countPred_append, countPred_append, countPred_append]
  omega

set_option exponentiation.threshold 512 in
theorem bastion_voleith_v9_params_and_wots256 :
    4 * 254 = 1016 ∧
    4 * 106 = 424 ∧
    254 < 256 ∧
    36 * 14 = 504 ∧
    36 * 14 + 16 = 520 ∧
    16384 ^ 36 = 2 ^ 504 ∧
    (64 * 255) / 2 = 8160 := by
  decide

set_option exponentiation.threshold 512 in
theorem bastion_voleith_v5_params_and_wots128 :
    5 * 212 = 1060 ∧
    5 * 87 = 435 ∧
    212 < 256 ∧
    22 * 12 = 264 ∧
    4096 ^ 22 = 2 ^ 264 ∧
    (128 - 1) * 74 < 128 ^ 2 := by
  decide

set_option exponentiation.threshold 512 in
theorem bastion_voleith_v10_params_and_525b_soundness :
    4 * 254 = 1016 ∧
    4 * 106 = 424 ∧
    254 < 256 ∧
    34 * 15 = 510 ∧
    34 * 15 + 16 = 526 ∧
    526 - 1 = 525 ∧
    (525 - 1) / 2 = 262 ∧
    32768 ^ 34 = 2 ^ 510 ∧
    136 + 65 + 892 + 33 * 957 + 34 * (15 * 64 + 64) = 67490 ∧
    67490 < 69212 := by
  decide

set_option exponentiation.threshold 512 in
theorem bastion_voleith_v11_params_and_527b_soundness :
    4 * 254 = 1016 ∧
    4 * 106 = 424 ∧
    254 < 256 ∧
    32 * 16 = 512 ∧
    32 * 16 + 16 = 528 ∧
    528 - 1 = 527 ∧
    (527 - 1) / 2 = 263 ∧
    65536 ^ 32 = 2 ^ 512 ∧
    136 + 65 + 892 + 31 * 957 + 32 * (16 * 64 + 64) = 65576 ∧
    65576 < 67490 := by
  decide

set_option exponentiation.threshold 512 in
theorem bastion_voleith_v12_31x16_20_and_mqom512 :
    31 * 16 = 496 ∧
    31 * 16 + 20 = 516 ∧
    516 - 1 = 515 ∧
    (515 - 1) / 2 = 257 ∧
    257 > 239 ∧
    65536 ^ 31 = 2 ^ 496 ∧
    136 + 65 + 892 + 30 * 957 + 31 * (16 * 64 + 64) = 63531 ∧
    63531 < 65576 ∧
    64 + 120 = 184 ∧
    136 + 65 + 120 + 30 * 185 + 31 * (16 * 64 + 64) = 39599 ∧
    184 + 39599 = 39783 ∧
    39783 < 49856 := by
  decide

set_option exponentiation.threshold 512 in
theorem bastion_voleith_v13_f496_zkp_and_f4_mqom :
    62 * 8 = 496 ∧
    31 * 16 = 496 ∧
    31 * 16 + 20 = 516 ∧
    4 * 252 = 1008 ∧
    4 * 105 = 420 ∧
    1008 - 463 = 545 ∧
    64 + 545 = 609 ∧
    463 + 420 = 883 ∧
    883 + 62 = 945 ∧
    136 + 62 + 883 + 30 * 945 + 31 * (16 * 64 + 64) = 63159 ∧
    63159 < 63531 ∧
    609 + 63159 = 63768 ∧
    336 / 4 = 84 ∧
    64 + 84 = 148 ∧
    84 + 62 = 146 ∧
    136 + 62 + 84 + 30 * 146 + 31 * (16 * 64 + 64) = 38390 ∧
    38390 < 39599 ∧
    148 + 38390 = 38538 ∧
    38538 < 39783 ∧
    38538 < 49856 := by
  decide

theorem kales_zaverucha_split_forgery_universal :
    ∀ c : Nat, c ≤ 31 → c * 16 + (31 - c) * 16 + 20 - 1 = 515 := by
  intro c hc
  omega

set_option exponentiation.threshold 512 in
theorem bastion_voleith_v14_f512_kales_zaverucha :
    64 * 8 = 512 ∧
    31 * 16 = 496 ∧
    31 * 16 + 20 - 1 = 515 ∧
    Nat.min 512 515 = 512 ∧
    512 / 2 = 256 ∧
    256 > 239 ∧
    883 + 64 = 947 ∧
    136 + 64 + 883 + 30 * 947 + 31 * (16 * 64 + 64) = 63221 ∧
    63221 < 63531 ∧
    609 + 63221 = 63830 ∧
    84 + 64 = 148 ∧
    136 + 64 + 84 + 30 * 148 + 31 * (16 * 64 + 64) = 38452 ∧
    38452 < 39599 ∧
    148 + 38452 = 38600 ∧
    38600 < 39783 ∧
    38600 < 49856 := by
  decide

end BastionProofs.HypercubeMpc
