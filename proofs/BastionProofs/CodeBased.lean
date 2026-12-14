namespace BastionProofs.CodeBased

def hammingDist : List Bool → List Bool → Nat
  | [], [] => 0
  | a :: as, b :: bs => (if a == b then 0 else 1) + hammingDist as bs
  | _, _ => 0

def hammingWeight : List Bool → Nat
  | [] => 0
  | b :: bs => (if b then 1 else 0) + hammingWeight bs

def xorVec : List Bool → List Bool → List Bool
  | [], [] => []
  | a :: as, b :: bs => (xor a b) :: xorVec as bs
  | _, _ => []

theorem hammingDist_self : ∀ (u : List Bool), hammingDist u u = 0
  | [] => rfl
  | a :: as => by
    simp [hammingDist, hammingDist_self as]

theorem hammingDist_symm : ∀ (u v : List Bool), hammingDist u v = hammingDist v u
  | [], [] => rfl
  | a :: as, b :: bs => by
    cases a <;> cases b <;> simp [hammingDist, hammingDist_symm as bs]
  | [], _ :: _ => rfl
  | _ :: _, [] => rfl

theorem hammingDist_triangle :
    ∀ (u v w : List Bool),
      u.length = v.length → v.length = w.length →
      hammingDist u w ≤ hammingDist u v + hammingDist v w
  | [], [], [], _, _ => Nat.le_refl 0
  | a :: as, b :: bs, c :: cs, h1, h2 => by
    have h1' : as.length = bs.length := by simpa using h1
    have h2' : bs.length = cs.length := by simpa using h2
    have ih := hammingDist_triangle as bs cs h1' h2'
    cases a <;> cases b <;> cases c <;> simp [hammingDist] <;> omega
  | [], _ :: _, _, h1, _ => by simp at h1
  | _ :: _, [], _, h1, _ => by simp at h1
  | _ :: _, _ :: _, [], _, h2 => by simp at h2

theorem hammingDist_xorVec_eq_weight :
    ∀ (c e : List Bool), c.length = e.length →
      hammingDist c (xorVec c e) = hammingWeight e
  | [], [], _ => rfl
  | a :: as, b :: bs, hlen => by
    have hlen' : as.length = bs.length := by simpa using hlen
    have ih := hammingDist_xorVec_eq_weight as bs hlen'
    cases a <;> cases b <;> simp [hammingDist, xorVec, hammingWeight, ih]
  | [], _ :: _, hlen => by simp at hlen
  | _ :: _, [], hlen => by simp at hlen

theorem xorVec_length :
    ∀ (c e : List Bool), c.length = e.length → (xorVec c e).length = c.length
  | [], [], _ => rfl
  | _ :: as, _ :: bs, hlen => by
    have hlen' : as.length = bs.length := by simpa using hlen
    simp [xorVec, xorVec_length as bs hlen']
  | [], _ :: _, hlen => by simp at hlen
  | _ :: _, [], hlen => by simp at hlen

theorem bounded_distance_decoding_unique
    (n t : Nat) (isCodeword : List Bool → Prop)
    (hlen : ∀ c, isCodeword c → c.length = n)
    (hminDist : ∀ c1 c2, isCodeword c1 → isCodeword c2 → c1 ≠ c2 → 2 * t + 1 ≤ hammingDist c1 c2)
    (c c' e : List Bool)
    (hc : isCodeword c) (hc' : isCodeword c')
    (heLen : e.length = n)
    (hwt : hammingWeight e ≤ t)
    (hclose : hammingDist c' (xorVec c e) ≤ t) :
    c' = c := by
  by_cases heq : c' = c
  · exact heq
  · have hcLen : c.length = n := hlen c hc
    have hc'Len : c'.length = n := hlen c' hc'
    have hceLen : c.length = e.length := by omega
    have hxorLen : (xorVec c e).length = n := by
      rw [xorVec_length c e hceLen, hcLen]
    have htri := hammingDist_triangle c' (xorVec c e) c (by omega) (by omega)
    have hdist_ce : hammingDist (xorVec c e) c = hammingWeight e := by
      rw [hammingDist_symm, hammingDist_xorVec_eq_weight c e hceLen]
    have hmin := hminDist c' c hc' hc heq
    omega

theorem bastion_rm_min_distance : 2 * 351 + 1 ≤ 704 := by decide
theorem bastion_rs_min_distance : 2 * 32 + 1 ≤ 65 := by decide

theorem bastion_rs126_v11_vtrunc_and_min_distance :
    126 - 64 = 62 ∧
    2 * 31 + 1 ≤ 63 ∧
    126 * 11 * 128 = 177408 ∧
    177408 % 64 = 0 ∧
    177408 / 8 = 22176 ∧
    22533 + 22176 + 64 = 44773 ∧
    44773 < 45130 := by
  decide

theorem bastion_code_v12_fo_44709b :
    22533 + 22176 = 44709 ∧
    44709 < 44773 ∧
    22597 + 44709 = 67306 ∧
    67306 < 67370 := by
  decide

end BastionProofs.CodeBased
