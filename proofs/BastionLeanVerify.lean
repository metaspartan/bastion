import BastionProofs.ExecutableSpec

open BastionProofs.ExecutableSpec

def main : IO Unit := do
  let pairs : Array (UInt8 × UInt8) := #[
    (0x00, 0xFF), (0x01, 0xAB), (0x02, 0x80), (0x57, 0x83),
    (0xD4, 0xE5), (0xFF, 0xFF), (0x4B, 0xC9), (0x9E, 0x71)
  ]
  let gf256Muls := pairs.map (fun (a, b) => gf256MulU8 a b)
  let invInputs : Array UInt8 := #[0x01, 0x02, 0x57, 0x83, 0xD4, 0xFF]
  let gf256Invs := invInputs.map gf256InvU8

  let mut a264 : Array UInt8 := #[]
  let mut b264 : Array UInt8 := #[]
  for i in [:33] do
    a264 := a264.push ((i * 37 + 11) % 256).toUInt8
    b264 := b264.push ((i * 73 + 199) % 256).toUInt8
  let c264 := f264MulSpec a264 b264

  let mut a520 : Array UInt8 := #[]
  let mut b520 : Array UInt8 := #[]
  for i in [:65] do
    a520 := a520.push ((i * 53 + 7) % 256).toUInt8
    b520 := b520.push ((i * 97 + 131) % 256).toUInt8
  let c520 := f520MulSpec a520 b520

  let mut a496 : Array UInt8 := #[]
  let mut b496 : Array UInt8 := #[]
  for i in [:62] do
    a496 := a496.push ((i * 41 + 9) % 256).toUInt8
    b496 := b496.push ((i * 83 + 173) % 256).toUInt8
  let c496 := f496MulSpec a496 b496

  let mut a512 : Array UInt8 := #[]
  let mut b512 : Array UInt8 := #[]
  for i in [:64] do
    a512 := a512.push ((i * 47 + 11) % 256).toUInt8
    b512 := b512.push ((i * 89 + 191) % 256).toUInt8
  let c512 := f512MulSpec a512 b512

  let vals14 : Array UInt16 := #[
    round14U16 0, round14U16 1234, round14U16 32767, round14U16 65532,
    round14U16 4099, round14U16 16386, round14U16 50001, round14U16 65535
  ]
  let packed14 := pack14Spec vals14
  let unpacked14 := unpack14Spec packed14

  let vals13 : Array UInt16 := #[
    round13U16 0, round13U16 1234, round13U16 32767, round13U16 65528,
    round13U16 4099, round13U16 16386, round13U16 50001, round13U16 65535
  ]
  let packed13 := pack13Spec vals13
  let unpacked13 := unpack13Spec packed13
  let leechIn : Nat := 0x0A53C91E74B28D6F019E2A4C771
  let leechEnc := leech24EncodeSpec leechIn
  let leechNoisy := ((leechEnc.set! 0 (leechEnc.getD 0 0 + 2750)).set! 7 (leechEnc.getD 7 0 - 600)).set! 19 (leechEnc.getD 19 0 + 500)
  let leechDec := leech24DecodeSpec leechNoisy

  let mut wotsMsg : Array UInt8 := #[]
  for i in [:64] do
    wotsMsg := wotsMsg.push ((i * 29 + 5) % 256).toUInt8
  let wotsDigits := baseW128DigitsSpec wotsMsg
  let wotsSum := wotsCSumSpec wotsDigits

  let shamirXs : Array UInt8 := #[1, 3, 5]
  let shamirYs : Array UInt8 := #[0xC4, 0x3A, 0x91]
  let shamirZero := shamirLagrangeAtZero shamirXs shamirYs
  let qsValid := quicksilverCheckSpec a264 b264 c264 a264 b264 0x00 0x57

  let mut vals9410 : Array UInt16 := #[]
  for i in [:20] do
    let raw := ((i * 3277 + 17) % 65536).toUInt16
    vals9410 := vals9410.push (decompressCt9410Spec (compressCt9410Spec raw))
  let packed9410 := packRadix9410Spec vals9410
  let unpacked9410 := unpackRadix9410Spec packed9410

  let mut f16Embed : Array UInt8 := #[]
  for i in [:16] do
    f16Embed := f16Embed.push (f16ToF256Spec i.toUInt8)

  let mut f4Embed : Array UInt8 := #[]
  for i in [:4] do
    f4Embed := f4Embed.push (f4ToF256Spec i.toUInt8)

  let gf16Pairs : Array (UInt8 × UInt8) := #[
    (0, 15), (1, 13), (2, 8), (5, 11), (9, 14), (15, 15)
  ]
  let gf16Muls := gf16Pairs.map (fun (a, b) => gf16MulU8 a b)
  let gf16Invs := (#[1, 2, 5, 9, 13, 15] : Array UInt8).map gf16InvU8

  let retractInputs : Array UInt8 := #[
    0x00, 0x01, 0x4E, 0x99, 0x44, 0xD7, 0x02, 0x03,
    0x4F, 0x7F, 0x80, 0x98, 0xAA, 0xDD, 0xFE, 0xFF
  ]
  let mut retractOut : Array UInt8 := #[]
  for x in retractInputs do
    let (nib, mask) := gf256ToGf16MaskSpec x
    retractOut := retractOut.push nib
    retractOut := retractOut.push mask

  let f3Inputs : Array UInt8 := #[
    0xFE, 0xFF, 0x00, 0x01, 0x02, 0x03, 0x04, 0x7F,
    0x80, 0xFC, 0xFD, 0x81, 0x55, 0xAA, 0x0F, 0xF0
  ]
  let f3Checks := f3Inputs.map checkF3ElemSpec

  IO.println "{"
  IO.println "  \"suite_version\": \"18.0.0\","
  IO.println s!"  \"gf16_muls\": \"{bytesToHex gf16Muls}\","
  IO.println s!"  \"gf16_invs\": \"{bytesToHex gf16Invs}\","
  IO.println s!"  \"f16_to_f256_hex\": \"{bytesToHex f16Embed}\","
  IO.println s!"  \"gf256_to_gf16_retract_hex\": \"{bytesToHex retractOut}\","
  IO.println s!"  \"check_f3_elem_sample_hex\": \"{bytesToHex f3Checks}\","
  IO.println s!"  \"f4_to_f256_hex\": \"{bytesToHex f4Embed}\","
  IO.println s!"  \"gf256_muls\": \"{bytesToHex gf256Muls}\","
  IO.println s!"  \"gf256_invs\": \"{bytesToHex gf256Invs}\","
  IO.println s!"  \"f264_mul\": \"{bytesToHex c264}\","
  IO.println s!"  \"f496_mul\": \"{bytesToHex c496}\","
  IO.println s!"  \"f512_mul\": \"{bytesToHex c512}\","
  IO.println s!"  \"f520_mul\": \"{bytesToHex c520}\","
  IO.println s!"  \"pack14_hex\": \"{bytesToHex packed14}\","
  IO.println s!"  \"unpack14_u16\": [{unpacked14.getD 0 0}, {unpacked14.getD 1 0}, {unpacked14.getD 2 0}, {unpacked14.getD 3 0}, {unpacked14.getD 4 0}, {unpacked14.getD 5 0}, {unpacked14.getD 6 0}, {unpacked14.getD 7 0}],"
  IO.println s!"  \"pack13_hex\": \"{bytesToHex packed13}\","
  IO.println s!"  \"unpack13_u16\": [{unpacked13.getD 0 0}, {unpacked13.getD 1 0}, {unpacked13.getD 2 0}, {unpacked13.getD 3 0}, {unpacked13.getD 4 0}, {unpacked13.getD 5 0}, {unpacked13.getD 6 0}, {unpacked13.getD 7 0}],"
  IO.println s!"  \"pack9410_hex\": \"{bytesToHex packed9410}\","
  IO.println s!"  \"unpack9410_u16\": [{unpacked9410.getD 0 0}, {unpacked9410.getD 1 0}, {unpacked9410.getD 2 0}, {unpacked9410.getD 3 0}, {unpacked9410.getD 4 0}, {unpacked9410.getD 5 0}, {unpacked9410.getD 6 0}, {unpacked9410.getD 7 0}],"
  IO.println s!"  \"leech24_enc_first8\": [{leechEnc.getD 0 0}, {leechEnc.getD 1 0}, {leechEnc.getD 2 0}, {leechEnc.getD 3 0}, {leechEnc.getD 4 0}, {leechEnc.getD 5 0}, {leechEnc.getD 6 0}, {leechEnc.getD 7 0}],"
  IO.println s!"  \"leech24_dec_hex\": \"{natToHex27 leechDec}\","
  IO.println s!"  \"wots_c_sum\": {wotsSum},"
  IO.println s!"  \"wots_first4\": [{wotsDigits.getD 0 0}, {wotsDigits.getD 1 0}, {wotsDigits.getD 2 0}, {wotsDigits.getD 3 0}],"
  IO.println s!"  \"shamir_3of5_lagrange_zero\": {shamirZero.toNat},"
  IO.println s!"  \"quicksilver_f264_identity_holds\": {qsValid}"
  IO.println "}"
