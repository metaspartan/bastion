namespace BastionProofs.ZkpSyndrome

class FieldOps (F : Type) where
  zero : F
  one : F
  add : F → F → F
  sub : F → F → F
  mul : F → F → F
  inv : F → F
  add_comm : ∀ a b, add a b = add b a
  add_assoc : ∀ a b c, add (add a b) c = add a (add b c)
  add_zero : ∀ a, add a zero = a
  sub_eq : ∀ a b, add (sub a b) b = a
  sub_self : ∀ a, sub a a = zero
  add_sub_cancel : ∀ a b, sub (add a b) b = a
  mul_comm : ∀ a b, mul a b = mul b a
  mul_assoc : ∀ a b c, mul (mul a b) c = mul a (mul b c)
  mul_one : ∀ a, mul a one = a
  mul_zero : ∀ a, mul a zero = zero
  left_distrib : ∀ a b c, mul a (add b c) = add (mul a b) (mul a c)
  left_distrib_sub : ∀ a b c, mul a (sub b c) = sub (mul a b) (mul a c)
  right_distrib_sub : ∀ a b c, mul (sub a b) c = sub (mul a c) (mul b c)
  mul_inv_cancel : ∀ a, a ≠ zero → mul a (inv a) = one
  inv_mul_cancel : ∀ a, a ≠ zero → mul (inv a) a = one
  sub_ne_zero : ∀ a b, a ≠ b → sub a b ≠ zero
  mul_eq_zero_left : ∀ a b, a ≠ zero → mul a b = zero → b = zero

structure LinSys (F V Y : Type) [FieldOps F] where
  vAdd : V → V → V
  vSub : V → V → V
  vScale : F → V → V
  yAdd : Y → Y → Y
  ySub : Y → Y → Y
  yScale : F → Y → Y
  H : V → Y
  wt : V → Nat
  v_sub_cancel : ∀ u v, vSub (vAdd u v) v = u
  v_add_sub_add : ∀ u v a1 a2,
    vSub (vAdd u (vScale a1 v)) (vAdd u (vScale a2 v)) = vScale (FieldOps.sub a1 a2) v
  v_scale_assoc : ∀ a b v, vScale a (vScale b v) = vScale (FieldOps.mul a b) v
  v_scale_one : ∀ v, vScale FieldOps.one v = v
  H_add : ∀ u v, H (vAdd u v) = yAdd (H u) (H v)
  H_sub : ∀ u v, H (vSub u v) = ySub (H u) (H v)
  H_scale : ∀ a v, H (vScale a v) = yScale a (H v)
  y_add_sub_cancel : ∀ a b, ySub (yAdd a b) b = a
  y_sub_eq_iff : ∀ a b c d, ySub a b = ySub c d → ySub a c = ySub b d
  y_sub_scale : ∀ a1 a2 y, ySub (yScale a1 y) (yScale a2 y) = yScale (FieldOps.sub a1 a2) y
  y_scale_assoc : ∀ a b y, yScale a (yScale b y) = yScale (FieldOps.mul a b) y
  y_scale_one : ∀ y, yScale FieldOps.one y = y

structure MonomialMap (F V : Type) [FieldOps F] (sys : LinSys F V Y) where
  apply : V → V
  unapply : V → V
  left_inv : ∀ v, unapply (apply v) = v
  right_inv : ∀ v, apply (unapply v) = v
  preserves_add : ∀ u v, apply (sys.vAdd u v) = sys.vAdd (apply u) (apply v)
  preserves_sub : ∀ u v, unapply (sys.vSub u v) = sys.vSub (unapply u) (unapply v)
  preserves_scale : ∀ a v, apply (sys.vScale a v) = sys.vScale a (apply v)
  unapply_scale : ∀ a v, unapply (sys.vScale a v) = sys.vScale a (unapply v)
  preserves_wt : ∀ v, sys.wt (apply v) = sys.wt v

theorem cve_5pass_completeness
    {F V Y : Type} [FieldOps F] (sys : LinSys F V Y)
    (M : MonomialMap F V sys)
    (y : Y) (s u : V) (w : Nat) (alpha : F)
    (hs_syn : sys.H s = y) (hs_wt : sys.wt s = w) :
    let beta := M.apply (sys.vAdd u (sys.vScale alpha s))
    let z := M.unapply beta
    let vs := M.apply s
    let vu := sys.vSub beta (sys.vScale alpha vs)
    sys.ySub (sys.H z) (sys.yScale alpha y) = sys.H u ∧
    sys.wt vs = w ∧
    vu = M.apply u := by
  dsimp only
  refine ⟨?_, ?_, ?_⟩
  · rw [M.left_inv, sys.H_add, sys.H_scale, hs_syn, sys.y_add_sub_cancel]
  · rw [M.preserves_wt, hs_wt]
  · rw [M.preserves_add, M.preserves_scale, sys.v_sub_cancel]

theorem cve_5pass_special_soundness_extractor
    {F V Y : Type} [FieldOps F] (sys : LinSys F V Y)
    (M : MonomialMap F V sys)
    (y hu : Y) (vu vs beta1 beta2 : V) (w : Nat) (a1 a2 : F)
    (hne : a1 ≠ a2)
    (hcheck0_1 : sys.ySub (sys.H (M.unapply beta1)) (sys.yScale a1 y) = hu)
    (hcheck0_2 : sys.ySub (sys.H (M.unapply beta2)) (sys.yScale a2 y) = hu)
    (hcheck1_wt : sys.wt vs = w)
    (hcheck1_1 : beta1 = sys.vAdd vu (sys.vScale a1 vs))
    (hcheck1_2 : beta2 = sys.vAdd vu (sys.vScale a2 vs)) :
    let sStar := M.unapply vs
    sys.H sStar = y ∧ sys.wt sStar = w := by
  dsimp only
  have hwt : sys.wt (M.unapply vs) = w := by
    have h1 := M.preserves_wt (M.unapply vs)
    rw [M.right_inv] at h1
    rw [← h1]
    exact hcheck1_wt
  have hdiff_ne : FieldOps.sub a1 a2 ≠ FieldOps.zero := FieldOps.sub_ne_zero a1 a2 hne
  have hinv_diff : FieldOps.mul (FieldOps.inv (FieldOps.sub a1 a2)) (FieldOps.sub a1 a2) = FieldOps.one :=
    FieldOps.inv_mul_cancel (FieldOps.sub a1 a2) hdiff_ne
  have hbeta_diff : sys.vSub beta1 beta2 = sys.vScale (FieldOps.sub a1 a2) vs := by
    rw [hcheck1_1, hcheck1_2]
    exact sys.v_add_sub_add vu vs a1 a2
  have hz_diff : sys.vSub (M.unapply beta1) (M.unapply beta2) =
                 sys.vScale (FieldOps.sub a1 a2) (M.unapply vs) := by
    rw [← M.preserves_sub, hbeta_diff, M.unapply_scale]
  have hy_eq : sys.ySub (sys.H (M.unapply beta1)) (sys.yScale a1 y) =
               sys.ySub (sys.H (M.unapply beta2)) (sys.yScale a2 y) := by
    rw [hcheck0_1, hcheck0_2]
  have hH_diff : sys.ySub (sys.H (M.unapply beta1)) (sys.H (M.unapply beta2)) =
                 sys.ySub (sys.yScale a1 y) (sys.yScale a2 y) :=
    sys.y_sub_eq_iff _ _ _ _ hy_eq
  have hscale_eq : sys.yScale (FieldOps.sub a1 a2) (sys.H (M.unapply vs)) =
                   sys.yScale (FieldOps.sub a1 a2) y := by
    rw [← sys.H_scale, ← hz_diff, sys.H_sub, hH_diff, sys.y_sub_scale]
  have hsyn : sys.H (M.unapply vs) = y := by
    have h := congrArg (sys.yScale (FieldOps.inv (FieldOps.sub a1 a2))) hscale_eq
    rw [sys.y_scale_assoc, sys.y_scale_assoc, hinv_diff, sys.y_scale_one, sys.y_scale_one] at h
    exact h
  exact ⟨hsyn, hwt⟩

set_option exponentiation.threshold 512 in
theorem bastion_zkp_sd_parameters_valid :
    let n := 1088
    let m := 544
    let w := 384
    let rounds := 272
    w < m ∧ 2 * m = n ∧ 256 ^ rounds * 2 ^ 270 < 510 ^ rounds := by
  decide

end BastionProofs.ZkpSyndrome
