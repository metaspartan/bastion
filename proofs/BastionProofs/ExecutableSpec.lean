namespace BastionProofs.ExecutableSpec

def listSum : List Nat → Nat
  | [] => 0
  | x :: xs => x + listSum xs

theorem list_ge_same_sum_eq : ∀ (xs ys : List Nat),
    xs.length = ys.length →
    listSum xs = listSum ys →
    (∀ i (h1 : i < xs.length) (h2 : i < ys.length), ys[i]'h2 ≤ xs[i]'h1) →
    xs = ys
  | [], [], _, _, _ => rfl
  | x :: xs, y :: ys, hlen, hsum, hge => by
    have hxy : y ≤ x := hge 0 (Nat.zero_lt_succ _) (Nat.zero_lt_succ _)
    have hlen' : xs.length = ys.length := Nat.succ.inj hlen
    have hge' : ∀ i (h1 : i < xs.length) (h2 : i < ys.length), ys[i]'h2 ≤ xs[i]'h1 := by
      intro i h1 h2
      exact hge (i + 1) (Nat.succ_lt_succ h1) (Nat.succ_lt_succ h2)
    have hsum_ge : listSum ys ≤ listSum xs := by
      clear hlen hsum hge hxy
      induction xs generalizing ys with
      | nil =>
        cases ys with
        | nil => exact Nat.le_refl 0
        | cons _ _ => cases hlen'
      | cons a as ih =>
        cases ys with
        | nil => cases hlen'
        | cons b bs =>
          have hab : b ≤ a := hge' 0 (Nat.zero_lt_succ _) (Nat.zero_lt_succ _)
          have htail := ih bs (Nat.succ.inj hlen') (fun i h1 h2 =>
            hge' (i + 1) (Nat.succ_lt_succ h1) (Nat.succ_lt_succ h2))
          simp only [listSum]
          omega
    simp only [listSum] at hsum
    have hx_eq_y : x = y := by omega
    have hsum' : listSum xs = listSum ys := by omega
    have htail_eq := list_ge_same_sum_eq xs ys hlen' hsum' hge'
    rw [hx_eq_y, htail_eq]

theorem wots_c_unforgeability (d1 d2 : List Nat)
    (hlen : d1.length = d2.length)
    (hsum : listSum d1 = listSum d2)
    (hne : d1 ≠ d2) :
    ¬ (∀ i (h1 : i < d1.length) (h2 : i < d2.length), d2[i]'h2 ≤ d1[i]'h1) := by
  intro hall
  exact hne (list_ge_same_sum_eq d1 d2 hlen hsum hall)

def gf16MulU8 (a b : UInt8) : UInt8 :=
  let rec go (aa bb acc : UInt8) : Nat → UInt8
    | 0 => acc &&& 0x0F
    | n + 1 =>
      let acc' := if (bb &&& 1) == 1 then acc ^^^ aa else acc
      let hi := (aa >>> 3) &&& 1
      let aa' := if hi == 1 then ((aa <<< 1) &&& 0x0F) ^^^ 0x03 else (aa <<< 1) &&& 0x0F
      go aa' (bb >>> 1) acc' n
  go (a &&& 0x0F) (b &&& 0x0F) 0 4

def gf16InvU8 (a : UInt8) : UInt8 :=
  let a2 := gf16MulU8 a a
  let a4 := gf16MulU8 a2 a2
  let a8 := gf16MulU8 a4 a4
  gf16MulU8 (gf16MulU8 a2 a4) a8

def gf256MulU8 (a b : UInt8) : UInt8 :=
  let rec go (aa bb acc : UInt8) : Nat → UInt8
    | 0 => acc
    | n + 1 =>
      let acc' := if (bb &&& 1) == 1 then acc ^^^ aa else acc
      let hi := (aa >>> 7) &&& 1
      let aa' := if hi == 1 then (aa <<< 1) ^^^ 0x1D else aa <<< 1
      go aa' (bb >>> 1) acc' n
  go a b 0 8

def gf256InvU8 (a : UInt8) : UInt8 :=
  let a2 := gf256MulU8 a a
  let a3 := gf256MulU8 a2 a
  let a6 := gf256MulU8 a3 a3
  let a7 := gf256MulU8 a6 a
  let a14 := gf256MulU8 a7 a7
  let a15 := gf256MulU8 a14 a
  let a30 := gf256MulU8 a15 a15
  let a31 := gf256MulU8 a30 a
  let a62 := gf256MulU8 a31 a31
  let a63 := gf256MulU8 a62 a
  let a126 := gf256MulU8 a63 a63
  let a127 := gf256MulU8 a126 a
  gf256MulU8 a127 a127

def gfPolyMulTrinomial (deg tap : Nat) (c0 : UInt8) (a b : Array UInt8) : Array UInt8 := Id.run do
  let mut prod := Array.replicate (2 * deg - 1) (0 : UInt8)
  for i in [:deg] do
    let ai := a.getD i 0
    for j in [:deg] do
      let bj := b.getD j 0
      let cur := prod.getD (i + j) 0
      prod := prod.set! (i + j) (cur ^^^ gf256MulU8 ai bj)
  let mut idx := 2 * deg - 2
  while idx >= deg do
    let v := prod.getD idx 0
    let pTap := idx - deg + tap
    let p0 := idx - deg
    prod := prod.set! pTap (prod.getD pTap 0 ^^^ v)
    prod := prod.set! p0 (prod.getD p0 0 ^^^ gf256MulU8 v c0)
    if idx == 0 then break
    idx := idx - 1
  return prod.extract 0 deg

def f264MulSpec (a b : Array UInt8) : Array UInt8 :=
  gfPolyMulTrinomial 33 3 0x02 a b

def f520MulSpec (a b : Array UInt8) : Array UInt8 :=
  gfPolyMulTrinomial 65 3 0x4B a b

def round14U16 (x : UInt16) : UInt16 :=
  ((x + 2) >>> 2) <<< 2

def pack14Spec (v : Array UInt16) : Array UInt8 := Id.run do
  let mut out : Array UInt8 := #[]
  let chunks := v.size / 4
  for c in [:chunks] do
    let mut buf : UInt64 := 0
    for i in [:4] do
      let elem := ((v.getD (4 * c + i) 0 >>> 2) &&& 0x3FFF).toUInt64
      buf := buf ||| (elem <<< (i * 14).toUInt64)
    for b in [:7] do
      out := out.push ((buf >>> (b * 8).toUInt64) &&& 0xFF).toUInt8
  return out

def unpack14Spec (bytes : Array UInt8) : Array UInt16 := Id.run do
  let mut out : Array UInt16 := #[]
  let chunks := bytes.size / 7
  for c in [:chunks] do
    let mut buf : UInt64 := 0
    for b in [:7] do
      buf := buf ||| ((bytes.getD (7 * c + b) 0).toUInt64 <<< (b * 8).toUInt64)
    for i in [:4] do
      let val := ((buf >>> (i * 14).toUInt64) &&& 0x3FFF).toUInt16 <<< 2
      out := out.push val
  return out

def baseW512DigitsSpec (msg : Array UInt8) : Array Nat := Id.run do
  let mut digits : Array Nat := #[]
  let mut bitPos : Nat := 0
  for _ in [:56] do
    let mut val : Nat := 0
    for b in [:9] do
      let byteIdx := bitPos >>> 3
      let bitIdx := bitPos &&& 7
      let bit := ((msg.getD byteIdx 0).toNat >>> bitIdx) &&& 1
      val := val ||| (bit <<< b)
      bitPos := bitPos + 1
    digits := digits.push val
  digits := digits.push (msg.getD 63 0).toNat
  return digits

def baseW128DigitsSpec (msg : Array UInt8) : Array Nat :=
  baseW512DigitsSpec msg

def wotsCSumSpec (digits : Array Nat) : Nat :=
  digits.foldl (· + ·) 0

def hexChar (n : UInt8) : Char :=
  if n < 10 then Char.ofNat (48 + n.toNat) else Char.ofNat (87 + n.toNat)

def bytesToHex (arr : Array UInt8) : String := Id.run do
  let mut s := ""
  for b in arr do
    s := s.push (hexChar (b >>> 4))
    s := s.push (hexChar (b &&& 0x0F))
  return s

def shamirLagrangeAtZero (xs ys : Array UInt8) : UInt8 := Id.run do
  let t := xs.size
  let mut secret : UInt8 := 0
  for i in [:t] do
    let xi := xs.getD i 0
    let mut num : UInt8 := 1
    let mut den : UInt8 := 1
    for j in [:t] do
      if i != j then
        let xj := xs.getD j 0
        num := gf256MulU8 num xj
        den := gf256MulU8 den (xi ^^^ xj)
    let lagrange := gf256MulU8 num (gf256InvU8 den)
    secret := secret ^^^ gf256MulU8 (ys.getD i 0) lagrange
  return secret

def f264Xor (a b : Array UInt8) : Array UInt8 := Id.run do
  let mut out := Array.replicate 33 (0 : UInt8)
  for i in [:33] do
    out := out.set! i (a.getD i 0 ^^^ b.getD i 0)
  return out

def f264MulF8 (a : Array UInt8) (s : UInt8) : Array UInt8 := Id.run do
  let mut out := Array.replicate 33 (0 : UInt8)
  for i in [:33] do
    out := out.set! i (gf256MulU8 (a.getD i 0) s)
  return out

def quicksilverCheckSpec (delta m1 m2 uStar vStar : Array UInt8) (x1 x2 : UInt8) : Bool :=
  let k1 := f264Xor m1 (f264MulF8 delta x1)
  let k2 := f264Xor m2 (f264MulF8 delta x2)
  let qStar := f264Xor vStar (f264MulSpec delta uStar)
  let a0 := f264Xor vStar (f264MulSpec m1 m2)
  let a1 := f264Xor uStar (f264Xor (f264MulF8 m1 x2) (f264MulF8 m2 x1))
  let b := f264Xor qStar (f264MulSpec k1 k2)
  let rhs := f264Xor a0 (f264MulSpec delta a1)
  b == rhs

theorem round14_is_multiple_of_4 (x : UInt16) :
    (round14U16 x).toNat % 4 = 0 := by
  unfold round14U16
  have h1 : (((x + 2) >>> 2) <<< 2).toNat = ((((x + 2) >>> 2).toNat * 4) % 65536) := by
    simp [UInt16.toNat_shiftLeft, Nat.shiftLeft_eq]
  rw [h1]
  omega

theorem quicksilver_grinded_soundness_v91 :
    39 * 13 + 12 = 519 ∧
    (519 - 1) / 2 = 259 ∧
    259 ≥ 256 ∧
    259 > 239 := by
  decide

def round13U16 (x : UInt16) : UInt16 :=
  ((x + 4) >>> 3) <<< 3

theorem round13_is_multiple_of_8 (x : UInt16) :
    (round13U16 x).toNat % 8 = 0 := by
  unfold round13U16
  have h1 : (((x + 4) >>> 3) <<< 3).toNat = ((((x + 4) >>> 3).toNat * 8) % 65536) := by
    simp [UInt16.toNat_shiftLeft, Nat.shiftLeft_eq]
  rw [h1]
  omega

def pack13Spec (v : Array UInt16) : Array UInt8 := Id.run do
  let mut out : Array UInt8 := #[]
  let chunks := v.size / 8
  for c in [:chunks] do
    let mut buf : Nat := 0
    for i in [:8] do
      let elem := ((v.getD (8 * c + i) 0 >>> 3) &&& 0x1FFF).toNat
      buf := buf ||| (elem <<< (i * 13))
    for b in [:13] do
      out := out.push (((buf >>> (b * 8)) &&& 0xFF).toUInt8)
  return out

def unpack13Spec (bytes : Array UInt8) : Array UInt16 := Id.run do
  let mut out : Array UInt16 := #[]
  let chunks := bytes.size / 13
  for c in [:chunks] do
    let mut buf : Nat := 0
    for b in [:13] do
      buf := buf ||| ((bytes.getD (13 * c + b) 0).toNat <<< (b * 8))
    for i in [:8] do
      let val := (((buf >>> (i * 13)) &&& 0x1FFF).toUInt16) <<< 3
      out := out.push val
  return out

def e8EncodeU32Spec (bits32 : UInt32) : Array UInt16 := Id.run do
  let mut c := Array.replicate 8 (0 : UInt8)
  let mut par : UInt8 := 0
  for i in [:7] do
    let nib := ((bits32 >>> (4 * i).toUInt32) &&& 0x0F).toUInt8
    c := c.set! i nib
    par := par ^^^ (nib &&& 1)
  let b7 := ((bits32 >>> 28) &&& 0x07).toUInt8
  c := c.set! 7 ((b7 <<< 1) ||| par)
  let half := ((bits32 >>> 31) &&& 1).toUInt16
  let halfOff : UInt16 := half * 2048
  let mut out : Array UInt16 := #[]
  for i in [:8] do
    let ci := (c.getD i 0).toUInt16
    out := out.push ((ci <<< 12) + halfOff)
  return out

def signedErr16 (diff : UInt16) : Int :=
  let n := diff.toNat
  if n >= 32768 then (n : Int) - 65536 else (n : Int)

def decodeD8Spec (v : Array UInt16) : Array UInt8 × Int := Id.run do
  let mut f := Array.replicate 8 (0 : UInt8)
  let mut parity : UInt8 := 0
  let mut dist : Int := 0
  let mut bestAbs : Int := -1
  let mut bestErr : Int := 0
  let mut bestI : Nat := 0
  let mut bestQ : UInt8 := 0
  let mut bestV : UInt16 := 0
  for i in [:8] do
    let vi := v.getD i 0
    let q := (((vi + 2048) >>> 12) &&& 0x0F).toUInt8
    let err := signedErr16 (vi - (q.toUInt16 <<< 12))
    let absErr := if err < 0 then -err else err
    if absErr > bestAbs then
      bestAbs := absErr
      bestErr := err
      bestI := i
      bestQ := q
      bestV := vi
    f := f.set! i q
    parity := parity ^^^ (q &&& 1)
    dist := dist + err * err
  if (parity &&& 1) == 1 then
    let qNew : UInt8 := if bestErr < 0 then (bestQ + 15) &&& 0x0F else (bestQ + 1) &&& 0x0F
    f := f.set! bestI qNew
    let errNew := signedErr16 (bestV - (qNew.toUInt16 <<< 12))
    dist := dist - bestErr * bestErr + errNew * errNew
  return (f, dist)

def e8DecodeU32Spec (v : Array UInt16) : UInt32 := Id.run do
  let (f0, d0) := decodeD8Spec v
  let mut shifted : Array UInt16 := #[]
  for i in [:8] do
    shifted := shifted.push (v.getD i 0 - 2048)
  let (f1, d1) := decodeD8Spec shifted
  let pick1 := d1 < d0
  let f := if pick1 then f1 else f0
  let mut out : UInt32 := 0
  for i in [:7] do
    out := out ||| (((f.getD i 0 &&& 0x0F).toUInt32) <<< (4 * i).toUInt32)
  let f7 := f.getD 7 0
  out := out ||| ((((f7 >>> 1) &&& 0x07).toUInt32) <<< 28)
  if pick1 then
    out := out ||| ((1 : UInt32) <<< 31)
  return out

def f4MulSpec (a b : Nat) : Nat :=
  match a % 4, b % 4 with
  | 0, _ => 0
  | _, 0 => 0
  | 1, x => x
  | x, 1 => x
  | 2, 2 => 3
  | 2, 3 => 1
  | 3, 2 => 1
  | 3, 3 => 2
  | _, _ => 0

def hexWordSpec (hIdx : Nat) : Array Nat :=
  let a := hIdx % 4
  let b := (hIdx / 4) % 4
  let c := (hIdx / 16) % 4
  let g0 : Array Nat := #[1, 0, 0, 1, 2, 3]
  let g1 : Array Nat := #[0, 1, 0, 1, 3, 2]
  let g2 : Array Nat := #[0, 0, 1, 1, 1, 1]
  Id.run do
    let mut out : Array Nat := #[]
    for j in [:6] do
      let v := (f4MulSpec a (g0.getD j 0)) ^^^ (f4MulSpec b (g1.getD j 0)) ^^^ (f4MulSpec c (g2.getD j 0))
      out := out.push v
    return out

def colLutSpec (p w s : Nat) : Nat := Id.run do
  let mut ans : Nat := 0
  for bits in [:16] do
    let r0 := bits &&& 1
    let r1 := (bits >>> 1) &&& 1
    let r2 := (bits >>> 2) &&& 1
    let r3 := (bits >>> 3) &&& 1
    let bp := (r0 + r1 + r2 + r3) &&& 1
    let bw := r1 ^^^ (r2 <<< 1) ^^^ (r3 ^^^ (r3 <<< 1))
    if bp == (p &&& 1) && bw == (w &&& 3) && r0 == (s &&& 1) then
      ans := bits
  return ans

def leech24EncodeSpec (bits108 : Nat) : Array UInt16 := Id.run do
  let m := bits108 &&& 1
  let hIdx := (bits108 >>> 1) &&& 63
  let p := (bits108 >>> 7) &&& 1
  let mut sb := (bits108 >>> 8) &&& 31
  let hw := hexWordSpec hIdx
  let mut sArr := Array.replicate 6 0
  let mut sPar := p
  for c in [:5] do
    let sc := sb &&& 1
    sArr := sArr.set! c sc
    sPar := sPar ^^^ sc
    sb := sb >>> 1
  sArr := sArr.set! 5 sPar
  let mut gBits := Array.replicate 24 0
  for c in [:6] do
    let col := colLutSpec p (hw.getD c 0) (sArr.getD c 0)
    gBits := gBits.set! (4 * c) (col &&& 1)
    gBits := gBits.set! (4 * c + 1) ((col >>> 1) &&& 1)
    gBits := gBits.set! (4 * c + 2) ((col >>> 2) &&& 1)
    gBits := gBits.set! (4 * c + 3) ((col >>> 3) &&& 1)
  let mut qArr := Array.replicate 24 0
  let mut qPar : Nat := 0
  let mut rem := bits108 >>> 13
  for i in [:23] do
    let qi := rem &&& 15
    qArr := qArr.set! i qi
    qPar := qPar ^^^ (qi &&& 1)
    rem := rem >>> 4
  let q23Hi := rem &&& 7
  qArr := qArr.set! 23 ((q23Hi <<< 1) ||| (qPar ^^^ m))
  let mut out : Array UInt16 := #[]
  for i in [:24] do
    let xi := ((qArr.getD i 0 <<< 2) + (gBits.getD i 0 <<< 1) + m) &&& 63
    out := out.push (xi.toUInt16 <<< 10)
  return out

def decodeHalfLeechSpec (v : Array UInt16) (m : Nat) : Nat × Int := Id.run do
  let inf : Int := 1000000000000000000
  let mut qVal := Array.replicate (24 * 4) 0
  let mut cVal := Array.replicate (24 * 4) (0 : Int)
  for i in [:24] do
    let vi := v.getD i 0
    for g in [:2] do
      for qp in [:2] do
        let off : UInt16 := ((qp <<< 2) + (g <<< 1)).toUInt16 <<< 10
        let t := ((vi - off + 4096) >>> 13).toNat
        let qi := ((t <<< 1) ||| qp) &&& 15
        let target : UInt16 := ((qi <<< 2) + (g <<< 1)).toUInt16 <<< 10
        let err := signedErr16 (vi - target)
        let idx := i * 4 + g * 2 + qp
        qVal := qVal.set! idx qi
        cVal := cVal.set! idx (err * err)
  let mut colCost := Array.replicate (2 * 6 * 4 * 2 * 2) inf
  let mut colQmask := Array.replicate (2 * 6 * 4 * 2 * 2) 0
  for p in [:2] do
    for c in [:6] do
      for w in [:4] do
        for s in [:2] do
          let col := colLutSpec p w s
          let g0 := col &&& 1
          let g1 := (col >>> 1) &&& 1
          let g2 := (col >>> 2) &&& 1
          let g3 := (col >>> 3) &&& 1
          let mut b0 := inf
          let mut b1 := inf
          let mut m0 := 0
          let mut m1 := 0
          for qm in [:16] do
            let qp0 := qm &&& 1
            let qp1 := (qm >>> 1) &&& 1
            let qp2 := (qm >>> 2) &&& 1
            let qp3 := (qm >>> 3) &&& 1
            let qpSum := (qp0 ^^^ qp1 ^^^ qp2 ^^^ qp3) &&& 1
            let cost := cVal.getD ((4 * c) * 4 + g0 * 2 + qp0) 0
              + cVal.getD ((4 * c + 1) * 4 + g1 * 2 + qp1) 0
              + cVal.getD ((4 * c + 2) * 4 + g2 * 2 + qp2) 0
              + cVal.getD ((4 * c + 3) * 4 + g3 * 2 + qp3) 0
            if qpSum == 0 then
              if cost < b0 then
                b0 := cost
                m0 := qm
            else
              if cost < b1 then
                b1 := cost
                m1 := qm
          let base := (((p * 6 + c) * 4 + w) * 2 + s) * 2
          colCost := colCost.set! base b0
          colCost := colCost.set! (base + 1) b1
          colQmask := colQmask.set! base m0
          colQmask := colQmask.set! (base + 1) m1
  let mut bestTotal := inf
  let mut bestP := 0
  let mut bestH := 0
  let mut bestChoices := 0
  for p in [:2] do
    let finalSt := (p <<< 1) ||| (m &&& 1)
    for hIdx in [:64] do
      let hw := hexWordSpec hIdx
      let mut dp : Array Int := #[0, inf, inf, inf]
      let mut bt : Array Nat := #[0, 0, 0, 0]
      for c in [:6] do
        let w := hw.getD c 0
        let base0 := (((p * 6 + c) * 4 + w) * 2) * 2
        let cc00 := colCost.getD base0 inf
        let cc01 := colCost.getD (base0 + 1) inf
        let cc10 := colCost.getD (base0 + 2) inf
        let cc11 := colCost.getD (base0 + 3) inf
        let mut ndp := Array.replicate 4 inf
        let mut nbt := Array.replicate 4 0
        for nst in [:4] do
          let mut bd := dp.getD nst inf + cc00
          let mut bb := (bt.getD nst 0 <<< 2) ||| 0
          let c1 := dp.getD (nst ^^^ 1) inf + cc01
          if c1 < bd then
            bd := c1
            bb := (bt.getD (nst ^^^ 1) 0 <<< 2) ||| 1
          let c2 := dp.getD (nst ^^^ 2) inf + cc10
          if c2 < bd then
            bd := c2
            bb := (bt.getD (nst ^^^ 2) 0 <<< 2) ||| 2
          let c3 := dp.getD (nst ^^^ 3) inf + cc11
          if c3 < bd then
            bd := c3
            bb := (bt.getD (nst ^^^ 3) 0 <<< 2) ||| 3
          ndp := ndp.set! nst bd
          nbt := nbt.set! nst bb
        dp := ndp
        bt := nbt
      let cand := dp.getD finalSt inf
      if cand < bestTotal then
        bestTotal := cand
        bestP := p
        bestH := hIdx
        bestChoices := bt.getD finalSt 0
  let hw := hexWordSpec bestH
  let mut colS := Array.replicate 6 0
  let mut colQp := Array.replicate 6 0
  let mut chRem := bestChoices
  for k in [:6] do
    let c := 5 - k
    let ch := chRem &&& 3
    colQp := colQp.set! c (ch &&& 1)
    colS := colS.set! c ((ch >>> 1) &&& 1)
    chRem := chRem >>> 2
  let mut qOut := Array.replicate 24 0
  for c in [:6] do
    let sc := colS.getD c 0
    let qpc := colQp.getD c 0
    let wc := hw.getD c 0
    let colBits := colLutSpec bestP wc sc
    let base := (((bestP * 6 + c) * 4 + wc) * 2 + sc) * 2 + qpc
    let qm := colQmask.getD base 0
    for r in [:4] do
      let idx := 4 * c + r
      let gr := (colBits >>> r) &&& 1
      let qpr := (qm >>> r) &&& 1
      qOut := qOut.set! idx (qVal.getD (idx * 4 + gr * 2 + qpr) 0)
  let mut bits108 : Nat := (qOut.getD 23 0 >>> 1) &&& 7
  for k in [:23] do
    let i := 22 - k
    bits108 := (bits108 <<< 4) ||| (qOut.getD i 0 &&& 15)
  let mut sBits : Nat := 0
  for k in [:5] do
    let c := 4 - k
    sBits := (sBits <<< 1) ||| (colS.getD c 0 &&& 1)
  bits108 := (bits108 <<< 5) ||| sBits
  bits108 := (bits108 <<< 1) ||| (bestP &&& 1)
  bits108 := (bits108 <<< 6) ||| (bestH &&& 63)
  bits108 := (bits108 <<< 1) ||| (m &&& 1)
  return (bits108, bestTotal)

def leech24DecodeSpec (v : Array UInt16) : Nat := Id.run do
  let (b0, d0) := decodeHalfLeechSpec v 0
  let mut shifted : Array UInt16 := #[]
  for i in [:24] do
    shifted := shifted.push (v.getD i 0 - 1024)
  let (b1, d1) := decodeHalfLeechSpec shifted 1
  if d1 < d0 then b1 else b0

def natToHex27 (n : Nat) : String := Id.run do
  let mut s := ""
  for k in [:27] do
    let shift := (26 - k) * 4
    let nib := ((n >>> shift) &&& 0x0F).toUInt8
    s := s.push (hexChar nib)
  return s

def f16ToF256Spec (x : UInt8) : UInt8 :=
  let b0 : UInt8 := if (x &&& 1) == 1 then 0x01 else 0
  let b1 : UInt8 := if ((x >>> 1) &&& 1) == 1 then 0x4E else 0
  let b2 : UInt8 := if ((x >>> 2) &&& 1) == 1 then 0x99 else 0
  let b3 : UInt8 := if ((x >>> 3) &&& 1) == 1 then 0x44 else 0
  b0 ^^^ b1 ^^^ b2 ^^^ b3

theorem f16ToF256Spec_homomorphism_all_256 :
    ∀ a b : Fin 16,
      f16ToF256Spec (a.val.toUInt8 ^^^ b.val.toUInt8) =
        f16ToF256Spec a.val.toUInt8 ^^^ f16ToF256Spec b.val.toUInt8 ∧
      f16ToF256Spec (gf16MulU8 a.val.toUInt8 b.val.toUInt8) =
        gf256MulU8 (f16ToF256Spec a.val.toUInt8) (f16ToF256Spec b.val.toUInt8) := by
  decide

def gf256ToGf16MaskSpec (x : UInt8) : UInt8 × UInt8 :=
  let b2 := (x >>> 7) &&& 1
  let b1 := (x >>> 1) &&& 1
  let b3 := ((x >>> 6) ^^^ b1) &&& 1
  let b0 := (x ^^^ b2) &&& 1
  let nib := b0 ||| (b1 <<< 1) ||| (b2 <<< 2) ||| (b3 <<< 3)
  let re := f16ToF256Spec nib
  let found : UInt8 := if x == re then 0xFF else 0x00
  (nib &&& found, found)

def checkF3ElemSpec (x : UInt8) : UInt8 :=
  let v : UInt8 := x + 1
  let isThree : UInt8 := if v == 3 then 1 else 0
  let outOfRange : UInt8 := (v &&& (~~~(3 : UInt8))) ||| isThree
  if outOfRange == 0 then 1 else 0

def compressCt9741Spec (x : UInt16) : UInt16 :=
  let c := (x.toNat * 9741 + 32768) >>> 16
  (if c == 9741 then 0 else c).toUInt16

def decompressCt9741Spec (c : UInt16) : UInt16 :=
  let num := c.toNat * 65536 + 4870
  ((num * 7223975381) >>> 46).toUInt16

def packRadix9741Spec (v : Array UInt16) : Array UInt8 := Id.run do
  let groups := v.size / 4
  let mut out : Array UInt8 := #[]
  let mut acc : Nat := 0
  let mut accBits : Nat := 0
  for g in [:groups] do
    let c0 := (compressCt9741Spec (v.getD (4 * g) 0)).toNat
    let c1 := (compressCt9741Spec (v.getD (4 * g + 1) 0)).toNat
    let c2 := (compressCt9741Spec (v.getD (4 * g + 2) 0)).toNat
    let c3 := (compressCt9741Spec (v.getD (4 * g + 3) 0)).toNat
    let packed := c0 + 9741 * (c1 + 9741 * (c2 + 9741 * c3))
    acc := acc ||| (packed <<< accBits)
    accBits := accBits + 53
    while accBits >= 8 do
      out := out.push (acc &&& 0xFF).toUInt8
      acc := acc >>> 8
      accBits := accBits - 8
  return out

def unpackRadix9741Spec (bytes : Array UInt8) : Array UInt16 := Id.run do
  let groups := (bytes.size * 8) / 53
  let mut out : Array UInt16 := #[]
  let mut acc : Nat := 0
  let mut accBits : Nat := 0
  let mut byteIdx : Nat := 0
  let mask53 : Nat := (1 <<< 53) - 1
  for _ in [:groups] do
    while accBits < 53 do
      acc := acc ||| ((bytes.getD byteIdx 0).toNat <<< accBits)
      byteIdx := byteIdx + 1
      accBits := accBits + 8
    let packed := acc &&& mask53
    acc := acc >>> 53
    accBits := accBits - 53
    let q1 := (packed * 30299548832702272) >>> 68
    let c0 := packed - q1 * 9741
    let q2 := (q1 * 30299548832702272) >>> 68
    let c1 := q1 - q2 * 9741
    let q3 := (q2 * 30299548832702272) >>> 68
    let c2 := q2 - q3 * 9741
    let c3 := q3
    out := out.push (decompressCt9741Spec c0.toUInt16)
    out := out.push (decompressCt9741Spec c1.toUInt16)
    out := out.push (decompressCt9741Spec c2.toUInt16)
    out := out.push (decompressCt9741Spec c3.toUInt16)
  return out

def f4MulU8 (a b : UInt8) : UInt8 :=
  let a0 := a &&& 1
  let a1 := (a >>> 1) &&& 1
  let b0 := b &&& 1
  let b1 := (b >>> 1) &&& 1
  let c0 := (a0 &&& b0) ^^^ (a1 &&& b1)
  let c1 := (a0 &&& b1) ^^^ (a1 &&& b0) ^^^ (a1 &&& b1)
  c0 ||| (c1 <<< 1)

def f4ToF256Spec (x : UInt8) : UInt8 :=
  let b0 : UInt8 := if (x &&& 1) == 1 then 0x01 else 0
  let b1 : UInt8 := if ((x >>> 1) &&& 1) == 1 then 0xD6 else 0
  b0 ^^^ b1

theorem f4ToF256Spec_homomorphism_all_16 :
    ∀ a b : Fin 4,
      f4ToF256Spec (a.val.toUInt8 ^^^ b.val.toUInt8) =
        f4ToF256Spec a.val.toUInt8 ^^^ f4ToF256Spec b.val.toUInt8 ∧
      f4ToF256Spec (f4MulU8 a.val.toUInt8 b.val.toUInt8) =
        gf256MulU8 (f4ToF256Spec a.val.toUInt8) (f4ToF256Spec b.val.toUInt8) := by
  decide

def f496MulSpec (a b : Array UInt8) : Array UInt8 := Id.run do
  let mut prod := Array.replicate (2 * 62 - 1) (0 : UInt8)
  for i in [:62] do
    let ai := a.getD i 0
    for j in [:62] do
      let bj := b.getD j 0
      let cur := prod.getD (i + j) 0
      prod := prod.set! (i + j) (cur ^^^ gf256MulU8 ai bj)
  let mut idx := 2 * 62 - 2
  while idx >= 62 do
    let v := prod.getD idx 0
    let base := idx - 62
    prod := prod.set! (base + 2) (prod.getD (base + 2) 0 ^^^ v)
    prod := prod.set! (base + 1) (prod.getD (base + 1) 0 ^^^ v)
    prod := prod.set! base (prod.getD base 0 ^^^ gf256MulU8 v 0x2B)
    if idx == 0 then break
    idx := idx - 1
  return prod.extract 0 62

def f512MulSpec (a b : Array UInt8) : Array UInt8 := Id.run do
  let mut prod := Array.replicate 127 (0 : UInt8)
  for i in [:64] do
    let ai := a.getD i 0
    for j in [:64] do
      let bj := b.getD j 0
      let cur := prod.getD (i + j) 0
      prod := prod.set! (i + j) (cur ^^^ gf256MulU8 ai bj)
  let mut idx := 126
  while idx >= 64 do
    let v := prod.getD idx 0
    let base := idx - 64
    prod := prod.set! (base + 5) (prod.getD (base + 5) 0 ^^^ v)
    prod := prod.set! (base + 3) (prod.getD (base + 3) 0 ^^^ v)
    prod := prod.set! base (prod.getD base 0 ^^^ gf256MulU8 v 0x07)
    if idx == 0 then break
    idx := idx - 1
  return prod.extract 0 64

def compressCt9410Spec (x : UInt16) : UInt16 :=
  let c := (x.toNat * 9410 + 32768) >>> 16
  (if c == 9410 then 0 else c).toUInt16

def decompressCt9410Spec (c : UInt16) : UInt16 :=
  let num := c.toNat * 65536 + 4705
  ((num * 7478081210) >>> 46).toUInt16

def barrettDiv9410Spec (v : Nat) : Nat × Nat :=
  let q0 := ((v >>> 10) * 62730691855335350) >>> 59
  let r0 := v - q0 * 9410
  if r0 >= 9410 then (q0 + 1, r0 - 9410) else (q0, r0)

def packRadix9410Spec (v : Array UInt16) : Array UInt8 := Id.run do
  let groups := v.size / 5
  let mut out : Array UInt8 := #[]
  let mut acc : Nat := 0
  let mut accBits : Nat := 0
  for g in [:groups] do
    let c0 := (compressCt9410Spec (v.getD (5 * g) 0)).toNat
    let c1 := (compressCt9410Spec (v.getD (5 * g + 1) 0)).toNat
    let c2 := (compressCt9410Spec (v.getD (5 * g + 2) 0)).toNat
    let c3 := (compressCt9410Spec (v.getD (5 * g + 3) 0)).toNat
    let c4 := (compressCt9410Spec (v.getD (5 * g + 4) 0)).toNat
    let packed := c0 + 9410 * (c1 + 9410 * (c2 + 9410 * (c3 + 9410 * c4)))
    acc := acc ||| (packed <<< accBits)
    accBits := accBits + 66
    while accBits >= 8 do
      out := out.push (acc &&& 0xFF).toUInt8
      acc := acc >>> 8
      accBits := accBits - 8
  return out

def unpackRadix9410Spec (bytes : Array UInt8) : Array UInt16 := Id.run do
  let groups := (bytes.size * 8) / 66
  let mut out : Array UInt16 := #[]
  let mut acc : Nat := 0
  let mut accBits : Nat := 0
  let mut byteIdx : Nat := 0
  let mask66 : Nat := (1 <<< 66) - 1
  for _ in [:groups] do
    while accBits < 66 do
      acc := acc ||| ((bytes.getD byteIdx 0).toNat <<< accBits)
      byteIdx := byteIdx + 1
      accBits := accBits + 8
    let packed := acc &&& mask66
    acc := acc >>> 66
    accBits := accBits - 66
    let (q1, c0) := barrettDiv9410Spec packed
    let (q2, c1) := barrettDiv9410Spec q1
    let (q3, c2) := barrettDiv9410Spec q2
    let (c4, c3) := barrettDiv9410Spec q3
    out := out.push (decompressCt9410Spec c0.toUInt16)
    out := out.push (decompressCt9410Spec c1.toUInt16)
    out := out.push (decompressCt9410Spec c2.toUInt16)
    out := out.push (decompressCt9410Spec c3.toUInt16)
    out := out.push (decompressCt9410Spec c4.toUInt16)
  return out

end BastionProofs.ExecutableSpec
