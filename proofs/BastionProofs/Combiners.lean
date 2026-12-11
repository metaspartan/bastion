namespace BastionProofs.Combiners

def HasCollision {α β : Type} (H : α → β) : Prop :=
  ∃ x y : α, x ≠ y ∧ H x = H y

def CollisionResistant {α β : Type} (H : α → β) : Prop :=
  ¬ HasCollision H

def DualHash {α β γ : Type} (H1 : α → β) (H2 : α → γ) (x : α) : β × γ :=
  (H1 x, H2 x)

theorem dual_hash_collision_implies_both
    {α β γ : Type} (H1 : α → β) (H2 : α → γ) :
    HasCollision (DualHash H1 H2) → HasCollision H1 ∧ HasCollision H2 := by
  rintro ⟨x, y, hneq, heq⟩
  have h1 : H1 x = H1 y := congrArg Prod.fst heq
  have h2 : H2 x = H2 y := congrArg Prod.snd heq
  exact ⟨⟨x, y, hneq, h1⟩, ⟨x, y, hneq, h2⟩⟩

theorem dual_hash_collision_resistant_left
    {α β γ : Type} (H1 : α → β) (H2 : α → γ) :
    CollisionResistant H1 → CollisionResistant (DualHash H1 H2) := by
  intro hcr hcol
  exact hcr (dual_hash_collision_implies_both H1 H2 hcol).1

theorem dual_hash_collision_resistant_right
    {α β γ : Type} (H1 : α → β) (H2 : α → γ) :
    CollisionResistant H2 → CollisionResistant (DualHash H1 H2) := by
  intro hcr hcol
  exact hcr (dual_hash_collision_implies_both H1 H2 hcol).2

theorem dual_hash_collision_resistant_either
    {α β γ : Type} (H1 : α → β) (H2 : α → γ) :
    (CollisionResistant H1 ∨ CollisionResistant H2) → CollisionResistant (DualHash H1 H2) := by
  rintro (h1 | h2)
  · exact dual_hash_collision_resistant_left H1 H2 h1
  · exact dual_hash_collision_resistant_right H1 H2 h2

def HasSecondPreimage {α β : Type} (H : α → β) (x : α) : Prop :=
  ∃ y : α, y ≠ x ∧ H y = H x

theorem dual_hash_spr_implies_both
    {α β γ : Type} (H1 : α → β) (H2 : α → γ) (x : α) :
    HasSecondPreimage (DualHash H1 H2) x →
      HasSecondPreimage H1 x ∧ HasSecondPreimage H2 x := by
  rintro ⟨y, hneq, heq⟩
  exact ⟨⟨y, hneq, congrArg Prod.fst heq⟩, ⟨y, hneq, congrArg Prod.snd heq⟩⟩

structure SigScheme (PK Msg Sig : Type) where
  verify : PK → Msg → Sig → Bool

def AndCombinerSig {PK1 PK2 Msg Sig1 Sig2 : Type}
    (S1 : SigScheme PK1 Msg Sig1)
    (S2 : SigScheme PK2 Msg Sig2) :
    SigScheme (PK1 × PK2) Msg (Sig1 × Sig2) where
  verify pk m sig := S1.verify pk.1 m sig.1 && S2.verify pk.2 m sig.2

def IsExistentialForgery {PK Msg Sig : Type}
    (S : SigScheme PK Msg Sig) (pk : PK) (queried : Msg → Prop)
    (m : Msg) (sig : Sig) : Prop :=
  ¬ queried m ∧ S.verify pk m sig = true

theorem and_combiner_euf_cma_reduction
    {PK1 PK2 Msg Sig1 Sig2 : Type}
    (S1 : SigScheme PK1 Msg Sig1)
    (S2 : SigScheme PK2 Msg Sig2)
    (pk1 : PK1) (pk2 : PK2) (queried : Msg → Prop)
    (m : Msg) (sig1 : Sig1) (sig2 : Sig2) :
    IsExistentialForgery (AndCombinerSig S1 S2) (pk1, pk2) queried m (sig1, sig2) →
      IsExistentialForgery S1 pk1 queried m sig1 ∧
      IsExistentialForgery S2 pk2 queried m sig2 := by
  rintro ⟨hfresh, hver⟩
  simp only [AndCombinerSig, Bool.and_eq_true] at hver
  exact ⟨⟨hfresh, hver.1⟩, ⟨hfresh, hver.2⟩⟩

def IsStrongForgery {PK Msg Sig : Type}
    (S : SigScheme PK Msg Sig) (pk : PK) (queried : Msg → Sig → Prop)
    (m : Msg) (sig : Sig) : Prop :=
  ¬ queried m sig ∧ S.verify pk m sig = true

theorem and_combiner_suf_cma_reduction
    {PK1 PK2 Msg Sig1 Sig2 : Type}
    (S1 : SigScheme PK1 Msg Sig1)
    (S2 : SigScheme PK2 Msg Sig2)
    (pk1 : PK1) (pk2 : PK2)
    (q1 : Msg → Sig1 → Prop) (q2 : Msg → Sig2 → Prop)
    (m : Msg) (sig1 : Sig1) (sig2 : Sig2) :
    IsStrongForgery (AndCombinerSig S1 S2) (pk1, pk2) (fun msg s => q1 msg s.1 ∧ q2 msg s.2) m (sig1, sig2) →
      IsStrongForgery S1 pk1 q1 m sig1 ∨ IsStrongForgery S2 pk2 q2 m sig2 := by
  rintro ⟨hnotq, hver⟩
  simp only [AndCombinerSig, Bool.and_eq_true] at hver
  by_cases h1 : q1 m sig1
  · right
    refine ⟨?_, hver.2⟩
    intro h2
    exact hnotq ⟨h1, h2⟩
  · left
    exact ⟨h1, hver.1⟩

def BoundCombinerSig {PK1 PK2 Msg Digest Sig1 Sig2 : Type}
    (H : PK1 × PK2 → Msg → Digest)
    (S1 : SigScheme PK1 Digest Sig1)
    (S2 : SigScheme PK2 Digest Sig2) :
    SigScheme (PK1 × PK2) Msg (Sig1 × Sig2) where
  verify pk m sig :=
    let d := H pk m
    S1.verify pk.1 d sig.1 && S2.verify pk.2 d sig.2

theorem bound_combiner_no_stripping
    {PK1 PK2 Msg Digest Sig1 Sig2 : Type}
    (H : PK1 × PK2 → Msg → Digest)
    (S1 : SigScheme PK1 Digest Sig1)
    (S2 : SigScheme PK2 Digest Sig2)
    (pk1 : PK1) (pk2 : PK2) (m : Msg) (sig1 : Sig1) (sig2 : Sig2) :
    (BoundCombinerSig H S1 S2).verify (pk1, pk2) m (sig1, sig2) = true →
      S1.verify pk1 (H (pk1, pk2) m) sig1 = true ∧
      S2.verify pk2 (H (pk1, pk2) m) sig2 = true := by
  intro h
  simp only [BoundCombinerSig, Bool.and_eq_true] at h
  exact h

theorem xor_mask_involution (n : Nat) (x y : BitVec n) :
    (x ^^^ y) ^^^ y = x := by
  rw [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

def Bijective {α β : Type} (f : α → β) : Prop :=
  (∀ a b, f a = f b → a = b) ∧ (∀ y, ∃ x, f x = y)

theorem xor_bijection_left (n : Nat) (k2 : BitVec n) :
    Bijective (fun k1 : BitVec n => k1 ^^^ k2) := by
  constructor
  · intro a b hab
    have h := congrArg (fun z => z ^^^ k2) hab
    simpa [xor_mask_involution] using h
  · intro target
    refine ⟨target ^^^ k2, ?_⟩
    exact xor_mask_involution n target k2

theorem xor_bijection_right (n : Nat) (k1 : BitVec n) :
    Bijective (fun k2 : BitVec n => k1 ^^^ k2) := by
  constructor
  · intro a b hab
    have hab' : a ^^^ k1 = b ^^^ k1 := by
      simpa [BitVec.xor_comm] using hab
    have h := congrArg (fun z => z ^^^ k1) hab'
    simpa [xor_mask_involution] using h
  · intro target
    refine ⟨target ^^^ k1, ?_⟩
    dsimp only
    rw [BitVec.xor_comm, xor_mask_involution]

theorem bastion_512_xor_combiner_bijective_left (k2 : BitVec 512) :
    Bijective (fun k1 : BitVec 512 => k1 ^^^ k2) :=
  xor_bijection_left 512 k2

theorem bastion_512_xor_combiner_bijective_right (k1 : BitVec 512) :
    Bijective (fun k2 : BitVec 512 => k1 ^^^ k2) :=
  xor_bijection_right 512 k1

theorem tri_xor_combiner_bijective_1 (k2 k3 : BitVec 512) :
    Bijective (fun k1 : BitVec 512 => (k1 ^^^ k2) ^^^ k3) := by
  have h := xor_bijection_left 512 (k2 ^^^ k3)
  simpa [BitVec.xor_assoc] using h

theorem tri_xor_combiner_bijective_2 (k1 k3 : BitVec 512) :
    Bijective (fun k2 : BitVec 512 => (k1 ^^^ k2) ^^^ k3) := by
  constructor
  · intro a b hab
    have h1 := congrArg (fun z => (z ^^^ k3) ^^^ k1) hab
    have hl : (((k1 ^^^ a) ^^^ k3) ^^^ k3) ^^^ k1 = a := by
      rw [xor_mask_involution, BitVec.xor_comm k1 a, xor_mask_involution]
    have hr : (((k1 ^^^ b) ^^^ k3) ^^^ k3) ^^^ k1 = b := by
      rw [xor_mask_involution, BitVec.xor_comm k1 b, xor_mask_involution]
    rw [hl, hr] at h1
    exact h1
  · intro target
    refine ⟨(target ^^^ k3) ^^^ k1, ?_⟩
    dsimp only
    rw [BitVec.xor_comm k1 ((target ^^^ k3) ^^^ k1), xor_mask_involution, xor_mask_involution]

theorem tri_xor_combiner_bijective_3 (k1 k2 : BitVec 512) :
    Bijective (fun k3 : BitVec 512 => (k1 ^^^ k2) ^^^ k3) :=
  xor_bijection_right 512 (k1 ^^^ k2)

theorem tri_pillar_security_any_one_suffices (P1 P2 P3 : Prop) :
    (P1 ∨ P2 ∨ P3) ↔ ¬ (¬ P1 ∧ ¬ P2 ∧ ¬ P3) := by
  constructor
  · intro h hnot
    rcases h with h1 | h2 | h3
    · exact hnot.1 h1
    · exact hnot.2.1 h2
    · exact hnot.2.2 h3
  · intro hnot
    by_cases h1 : P1
    · exact Or.inl h1
    · by_cases h2 : P2
      · exact Or.inr (Or.inl h2)
      · by_cases h3 : P3
        · exact Or.inr (Or.inr h3)
        · exact False.elim (hnot ⟨h1, h2, h3⟩)

theorem committed_pk_sig_reduction
    {PK1 PK2 Digest Msg Sig1 Sig2 : Type}
    (Commit : PK1 × PK2 → Digest)
    (S1 : SigScheme PK1 Msg Sig1)
    (S2 : SigScheme PK2 Msg Sig2)
    (honestPk : PK1 × PK2)
    (queried : Msg → Prop)
    (forgedPk : PK1 × PK2) (m : Msg) (sig1 : Sig1) (sig2 : Sig2)
    (hfresh : ¬ queried m)
    (hcommit : Commit forgedPk = Commit honestPk)
    (hver : (AndCombinerSig S1 S2).verify forgedPk m (sig1, sig2) = true) :
    HasSecondPreimage Commit honestPk ∨
      (IsExistentialForgery S1 honestPk.1 queried m sig1 ∧
       IsExistentialForgery S2 honestPk.2 queried m sig2) := by
  by_cases hpk : forgedPk = honestPk
  · right
    rw [hpk] at hver
    exact and_combiner_euf_cma_reduction S1 S2 honestPk.1 honestPk.2 queried m sig1 sig2 ⟨hfresh, hver⟩
  · left
    exact ⟨forgedPk, hpk, hcommit⟩

end BastionProofs.Combiners
