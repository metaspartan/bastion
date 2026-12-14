namespace BastionProofs.HashSignatures

def listSum : List Nat → Nat
  | [] => 0
  | x :: xs => x + listSum xs

def wotsChecksum (w : Nat) : List Nat → Nat
  | [] => 0
  | d :: ds => (w - 1 - d) + wotsChecksum w ds

def allBounded (w : Nat) : List Nat → Prop
  | [] => True
  | d :: ds => d < w ∧ allBounded w ds

def allGe : List Nat → List Nat → Prop
  | [], [] => True
  | a :: as, b :: bs => b ≤ a ∧ allGe as bs
  | _, _ => False

theorem listSum_le_of_allGe :
    ∀ (as bs : List Nat), as.length = bs.length → allGe bs as → listSum as ≤ listSum bs
  | [], [], _, _ => Nat.le_refl 0
  | x :: xs, y :: ys, hlen, ⟨hge, hrest⟩ => by
    have hlen' : xs.length = ys.length := by simpa using hlen
    have ih := listSum_le_of_allGe xs ys hlen' hrest
    simp only [listSum]
    omega
  | [], _ :: _, hlen, _ => by simp at hlen
  | _ :: _, [], hlen, _ => by simp at hlen

theorem listSum_gt_of_allGe_ne :
    ∀ (m m' : List Nat), m.length = m'.length → allGe m' m → m' ≠ m →
      listSum m < listSum m'
  | [], [], _, _, hne => False.elim (hne rfl)
  | a :: as, b :: bs, hlen, ⟨hge, hrest⟩, hne => by
    have hlen' : as.length = bs.length := by simpa using hlen
    by_cases hab : b = a
    · subst hab
      have hne' : bs ≠ as := by
        intro h
        exact hne (congrArg (List.cons b) h)
      have ih := listSum_gt_of_allGe_ne as bs hlen' hrest hne'
      simp only [listSum]
      omega
    · have hgt : a < b := Nat.lt_of_le_of_ne hge (Ne.symm hab)
      have hle : listSum as ≤ listSum bs := listSum_le_of_allGe as bs hlen' hrest
      simp only [listSum]
      omega
  | [], _ :: _, hlen, _, _ => by simp at hlen
  | _ :: _, [], hlen, _, _ => by simp at hlen

theorem checksum_add_sum (w : Nat) (hw : 1 ≤ w) :
    ∀ (m : List Nat), allBounded w m →
      wotsChecksum w m + listSum m = (w - 1) * m.length
  | [], _ => by simp [wotsChecksum, listSum]
  | d :: ds, ⟨hd, hds⟩ => by
    have ih := checksum_add_sum w hw ds hds
    simp only [wotsChecksum, listSum, List.length_cons]
    have hstep : w - 1 - d + d = w - 1 := by omega
    rw [Nat.mul_succ]
    omega

theorem wots_checksum_strictly_decreases (w : Nat) (hw : 1 ≤ w)
    (m m' : List Nat) (hlen : m.length = m'.length)
    (hb : allBounded w m) (hb' : allBounded w m')
    (hge : allGe m' m) (hne : m' ≠ m) :
    wotsChecksum w m' < wotsChecksum w m := by
  have hsum1 := checksum_add_sum w hw m hb
  have hsum2 := checksum_add_sum w hw m' hb'
  have hgt := listSum_gt_of_allGe_ne m m' hlen hge hne
  rw [← hlen] at hsum2
  omega

def toBaseW (w : Nat) : Nat → Nat → List Nat
  | 0, _ => []
  | len + 1, val => (val % w) :: toBaseW w len (val / w)

def fromBaseW (w : Nat) : List Nat → Nat
  | [] => 0
  | d :: ds => d + w * fromBaseW w ds

theorem toBaseW_length (w : Nat) : ∀ (len val : Nat), (toBaseW w len val).length = len
  | 0, _ => rfl
  | len + 1, val => by simp [toBaseW, toBaseW_length w len (val / w)]

theorem fromBaseW_toBaseW (w : Nat) (hw : 2 ≤ w) :
    ∀ (len val : Nat), val < w ^ len → fromBaseW w (toBaseW w len val) = val
  | 0, val, h => by
    simp only [Nat.pow_zero] at h
    have : val = 0 := by omega
    subst this
    rfl
  | len + 1, val, h => by
    simp only [toBaseW, fromBaseW]
    have hdiv : val / w < w ^ len := by
      have hpow : w ^ (len + 1) = w ^ len * w := Nat.pow_succ w len
      rw [hpow] at h
      exact Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm]; exact h)
    rw [fromBaseW_toBaseW w hw len (val / w) hdiv]
    have := Nat.div_add_mod val w
    omega

theorem exists_lt_of_fromBaseW_lt (w : Nat) (hw : 2 ≤ w) :
    ∀ (xs ys : List Nat), xs.length = ys.length →
      fromBaseW w xs < fromBaseW w ys →
      ∃ i : Nat, ∃ (hx : i < xs.length) (hy : i < ys.length),
        xs[i]'hx < ys[i]'hy
  | [], [], _, h => by simp [fromBaseW] at h
  | x :: xs, y :: ys, hlen, h => by
    have hlen' : xs.length = ys.length := by simpa using hlen
    by_cases hlt : x < y
    · exact ⟨0, by simp, by simp, hlt⟩
    · have hrec : fromBaseW w xs < fromBaseW w ys := by
        simp only [fromBaseW] at h
        by_cases hle : fromBaseW w xs < fromBaseW w ys
        · exact hle
        · have hge : fromBaseW w ys ≤ fromBaseW w xs := Nat.le_of_not_lt hle
          have hmul : w * fromBaseW w ys ≤ w * fromBaseW w xs := Nat.mul_le_mul_left w hge
          omega
      obtain ⟨i, hx, hy, hi⟩ := exists_lt_of_fromBaseW_lt w hw xs ys hlen' hrec
      exact ⟨i + 1, by simpa using Nat.succ_lt_succ hx, by simpa using Nat.succ_lt_succ hy, hi⟩
  | [], _ :: _, hlen, _ => by simp at hlen
  | _ :: _, [], hlen, _ => by simp at hlen

theorem exists_lt_of_not_allGe :
    ∀ (m m' : List Nat), m.length = m'.length → ¬ allGe m' m →
      ∃ i : Nat, ∃ (h1 : i < m'.length) (h2 : i < m.length),
        m'[i]'h1 < m[i]'h2
  | [], [], _, h => False.elim (h trivial)
  | a :: as, b :: bs, hlen, h => by
    have hlen' : as.length = bs.length := by simpa using hlen
    by_cases hba : b < a
    · exact ⟨0, by simp, by simp, hba⟩
    · have hge : a ≤ b := Nat.le_of_not_lt hba
      have hrest : ¬ allGe bs as := by
        intro hok
        exact h ⟨hge, hok⟩
      obtain ⟨i, h1, h2, hi⟩ := exists_lt_of_not_allGe as bs hlen' hrest
      exact ⟨i + 1, by simpa using Nat.succ_lt_succ h1, by simpa using Nat.succ_lt_succ h2, hi⟩
  | [], _ :: _, hlen, _ => by simp at hlen
  | _ :: _, [], hlen, _ => by simp at hlen

theorem wots_checksum_forces_chain_inversion
    (w len2 : Nat) (hw : 2 ≤ w)
    (m m' : List Nat) (hlen : m.length = m'.length)
    (hb : allBounded w m) (hb' : allBounded w m')
    (hcap : (w - 1) * m.length < w ^ len2)
    (hne : m' ≠ m) :
    (∃ i : Nat, ∃ (h1 : i < m'.length) (h2 : i < m.length), m'[i]'h1 < m[i]'h2) ∨
    (∃ j : Nat,
      ∃ (h1 : j < (toBaseW w len2 (wotsChecksum w m')).length)
        (h2 : j < (toBaseW w len2 (wotsChecksum w m)).length),
      (toBaseW w len2 (wotsChecksum w m'))[j]'h1 < (toBaseW w len2 (wotsChecksum w m))[j]'h2) := by
  by_cases hge : allGe m' m
  · right
    have hw1 : 1 ≤ w := by omega
    have hcs := wots_checksum_strictly_decreases w hw1 m m' hlen hb hb' hge hne
    have hsum1 := checksum_add_sum w hw1 m hb
    have hsum2 := checksum_add_sum w hw1 m' hb'
    have hbound1 : wotsChecksum w m < w ^ len2 := by omega
    have hbound2 : wotsChecksum w m' < w ^ len2 := by omega
    have hlen_c : (toBaseW w len2 (wotsChecksum w m')).length =
                  (toBaseW w len2 (wotsChecksum w m)).length := by
      rw [toBaseW_length, toBaseW_length]
    have hfrom : fromBaseW w (toBaseW w len2 (wotsChecksum w m')) <
                 fromBaseW w (toBaseW w len2 (wotsChecksum w m)) := by
      rw [fromBaseW_toBaseW w hw len2 (wotsChecksum w m') hbound2]
      rw [fromBaseW_toBaseW w hw len2 (wotsChecksum w m) hbound1]
      exact hcs
    exact exists_lt_of_fromBaseW_lt w hw _ _ hlen_c hfrom
  · left
    exact exists_lt_of_not_allGe m m' hlen hge

theorem bastion_wots_512_checksum_capacity : (16 - 1) * 128 < 16 ^ 4 := by decide

def evalIndexedMerkle {Digest : Type} (H : Digest × Digest → Digest)
    (leaf : Digest) : List Bool → List Digest → Digest
  | [], _ => leaf
  | _, [] => leaf
  | false :: ds, sib :: sibs => evalIndexedMerkle H (H (leaf, sib)) ds sibs
  | true :: ds, sib :: sibs => evalIndexedMerkle H (H (sib, leaf)) ds sibs

theorem merkle_indexed_path_binding {Digest : Type} (H : Digest × Digest → Digest) :
    ∀ (dirs : List Bool) (s1 s2 : List Digest) (l1 l2 : Digest),
      dirs.length = s1.length →
      dirs.length = s2.length →
      evalIndexedMerkle H l1 dirs s1 = evalIndexedMerkle H l2 dirs s2 →
      (l1 ≠ l2 ∨ s1 ≠ s2) →
      ∃ x y : Digest × Digest, x ≠ y ∧ H x = H y
  | [], [], [], l1, l2, _, _, heq, hdiff => by
    simp only [evalIndexedMerkle] at heq
    rcases hdiff with hne | hne
    · exact False.elim (hne heq)
    · exact False.elim (hne rfl)
  | false :: ds, a1 :: r1, a2 :: r2, l1, l2, h1, h2, heq, hdiff => by
    have h1' : ds.length = r1.length := by simpa using h1
    have h2' : ds.length = r2.length := by simpa using h2
    simp only [evalIndexedMerkle] at heq
    by_cases hnode : H (l1, a1) = H (l2, a2)
    · by_cases hpair : (l1, a1) = (l2, a2)
      · have hl : l1 = l2 := congrArg Prod.fst hpair
        have ha : a1 = a2 := congrArg Prod.snd hpair
        subst hl; subst ha
        have hr : r1 ≠ r2 := by
          rcases hdiff with h | h
          · exact False.elim (h rfl)
          · intro hrEq; exact h (congrArg (List.cons a1) hrEq)
        exact merkle_indexed_path_binding H ds r1 r2 (H (l1, a1)) (H (l1, a1)) h1' h2' heq (Or.inr hr)
      · exact ⟨(l1, a1), (l2, a2), hpair, hnode⟩
    · exact merkle_indexed_path_binding H ds r1 r2 (H (l1, a1)) (H (l2, a2)) h1' h2' heq (Or.inl hnode)
  | true :: ds, a1 :: r1, a2 :: r2, l1, l2, h1, h2, heq, hdiff => by
    have h1' : ds.length = r1.length := by simpa using h1
    have h2' : ds.length = r2.length := by simpa using h2
    simp only [evalIndexedMerkle] at heq
    by_cases hnode : H (a1, l1) = H (a2, l2)
    · by_cases hpair : (a1, l1) = (a2, l2)
      · have ha : a1 = a2 := congrArg Prod.fst hpair
        have hl : l1 = l2 := congrArg Prod.snd hpair
        subst ha; subst hl
        have hr : r1 ≠ r2 := by
          rcases hdiff with h | h
          · exact False.elim (h rfl)
          · intro hrEq; exact h (congrArg (List.cons a1) hrEq)
        exact merkle_indexed_path_binding H ds r1 r2 (H (a1, l1)) (H (a1, l1)) h1' h2' heq (Or.inr hr)
      · exact ⟨(a1, l1), (a2, l2), hpair, hnode⟩
    · exact merkle_indexed_path_binding H ds r1 r2 (H (a1, l1)) (H (a2, l2)) h1' h2' heq (Or.inl hnode)
  | [], _ :: _, _, _, _, h1, _, _, _ => by simp at h1
  | [], [], _ :: _, _, _, _, h2, _, _ => by simp at h2
  | _ :: _, [], _, _, _, h1, _, _, _ => by simp at h1
  | _ :: _, _ :: _, [], _, _, _, h2, _, _ => by simp at h2

theorem merkle_leaf_forgery_implies_collision {Digest : Type} (H : Digest × Digest → Digest)
    (dirs : List Bool) (honestSibs forgedSibs : List Digest)
    (honestLeaf forgedLeaf : Digest)
    (h1 : dirs.length = honestSibs.length)
    (h2 : dirs.length = forgedSibs.length)
    (hroot : evalIndexedMerkle H honestLeaf dirs honestSibs =
             evalIndexedMerkle H forgedLeaf dirs forgedSibs)
    (hne : honestLeaf ≠ forgedLeaf) :
    ∃ x y : Digest × Digest, x ≠ y ∧ H x = H y :=
  merkle_indexed_path_binding H dirs honestSibs forgedSibs honestLeaf forgedLeaf h1 h2 hroot (Or.inl hne)

theorem bastion_slh_v10_h72_d8_hp9_74344b :
    8 * 9 = 72 ∧
    2 ^ 72 = 4 * 2 ^ 70 ∧
    64 + 8 + 36 * 16 * 64 + 8 * (4 + (64 + 9) * 64) = 74344 ∧
    74344 < 83440 := by
  decide

theorem bastion_slh_v12_wots512_fors17_69608b :
    56 * 9 + 8 = 512 ∧
    56 + 1 = 57 ∧
    56 * 255 + 156 = 14436 ∧
    31 * 17 = 527 ∧
    64 + 8 + 31 * 18 * 64 + 8 * (4 + (57 + 9) * 64) = 69608 ∧
    69608 < 74344 := by
  decide

end BastionProofs.HashSignatures
