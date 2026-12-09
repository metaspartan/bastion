namespace BastionProofs.LatticeAlgebra

def qPlainLwe : Nat := 65536
def nPlainLwe : Nat := 2048
def mBar : Nat := 8
def nBar : Nat := 16

theorem plain_lwe_message_bits : mBar * nBar * 4 = 512 := by decide

def encode4Bit (sym : Nat) : Int :=
  (sym % 16 : Nat) * 4096

def decode4Bit (x : Int) : Nat :=
  let r := x % 65536
  let r' := if r < 0 then r + 65536 else r
  (((r' + 2048) % 65536) / 4096).toNat

theorem plain_lwe_decode_correct_all (sym : Nat) (hsym : sym < 16) (e : Int)
    (hlo : -2047 ≤ e) (hhi : e ≤ 2047) :
    decode4Bit (encode4Bit sym + e) = sym := by
  unfold decode4Bit encode4Bit
  dsimp only
  have hmod_sym : sym % 16 = sym := Nat.mod_eq_of_lt hsym
  rw [hmod_sym]
  by_cases hzero : sym = 0
  · subst hzero
    by_cases hneg : e < 0
    · have h1 : (0 * 4096 + e) % 65536 = e + 65536 := by omega
      have h2 : (e + 65536 + 2048) % 65536 = e + 2048 := by omega
      omega
    · have h1 : (0 * 4096 + e) % 65536 = e := by omega
      have h2 : (e + 2048) % 65536 = e + 2048 := by omega
      omega
  · have hpos : 1 ≤ sym := by omega
    have h1 : ((sym : Int) * 4096 + e) % 65536 = (sym : Int) * 4096 + e := by omega
    have h2 : ((sym : Int) * 4096 + e + 2048) % 65536 = (sym : Int) * 4096 + e + 2048 := by omega
    omega

end BastionProofs.LatticeAlgebra
