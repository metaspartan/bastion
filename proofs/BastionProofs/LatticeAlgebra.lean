namespace BastionProofs.LatticeAlgebra

def qPlainLwe : Nat := 65536
def nPlainLwe : Nat := 2048
def mBar : Nat := 16
def nBar : Nat := 16

theorem plain_lwe_message_bits : mBar * nBar * 2 = 512 := by decide

def encode2Bit (sym : Nat) : Int :=
  (sym % 4 : Nat) * 16384

def decode2Bit (x : Int) : Nat :=
  let r := x % 65536
  let r' := if r < 0 then r + 65536 else r
  (((r' + 8192) % 65536) / 16384).toNat

theorem plain_lwe_decode_correct_0 (e : Int) (hlo : -8191 ≤ e) (hhi : e ≤ 8191) :
    decode2Bit (encode2Bit 0 + e) = 0 := by
  unfold decode2Bit encode2Bit
  dsimp only
  by_cases hneg : e < 0
  · have h1 : (0 + e) % 65536 = e + 65536 := by omega
    have h2 : (e + 65536 + 8192) % 65536 = e + 8192 := by omega
    omega
  · have h1 : (0 + e) % 65536 = e := by omega
    have h2 : (e + 8192) % 65536 = e + 8192 := by omega
    omega

theorem plain_lwe_decode_correct_1 (e : Int) (hlo : -8191 ≤ e) (hhi : e ≤ 8191) :
    decode2Bit (encode2Bit 1 + e) = 1 := by
  unfold decode2Bit encode2Bit
  dsimp only
  have h1 : (16384 + e) % 65536 = 16384 + e := by omega
  have h2 : (16384 + e + 8192) % 65536 = 24576 + e := by omega
  omega

theorem plain_lwe_decode_correct_2 (e : Int) (hlo : -8191 ≤ e) (hhi : e ≤ 8191) :
    decode2Bit (encode2Bit 2 + e) = 2 := by
  unfold decode2Bit encode2Bit
  dsimp only
  have h1 : (32768 + e) % 65536 = 32768 + e := by omega
  have h2 : (32768 + e + 8192) % 65536 = 40960 + e := by omega
  omega

theorem plain_lwe_decode_correct_3 (e : Int) (hlo : -8191 ≤ e) (hhi : e ≤ 8191) :
    decode2Bit (encode2Bit 3 + e) = 3 := by
  unfold decode2Bit encode2Bit
  dsimp only
  have h1 : (49152 + e) % 65536 = 49152 + e := by omega
  have h2 : (49152 + e + 8192) % 65536 = 57344 + e := by omega
  omega

theorem plain_lwe_decode_correct_all (sym : Nat) (hsym : sym < 4) (e : Int)
    (hlo : -8191 ≤ e) (hhi : e ≤ 8191) :
    decode2Bit (encode2Bit sym + e) = sym := by
  match sym with
  | 0 => exact plain_lwe_decode_correct_0 e hlo hhi
  | 1 => exact plain_lwe_decode_correct_1 e hlo hhi
  | 2 => exact plain_lwe_decode_correct_2 e hlo hhi
  | 3 => exact plain_lwe_decode_correct_3 e hlo hhi
  | k + 4 => omega

end BastionProofs.LatticeAlgebra
