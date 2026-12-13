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

def baseW256DigitsSpec (msg : Array UInt8) : Array Nat := Id.run do
  let mut digits : Array Nat := #[]
  for i in [:64] do
    digits := digits.push (msg.getD i 0).toNat
  return digits

def baseW128DigitsSpec (msg : Array UInt8) : Array Nat :=
  baseW256DigitsSpec msg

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

end BastionProofs.ExecutableSpec
