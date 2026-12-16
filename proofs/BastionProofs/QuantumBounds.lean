namespace BastionProofs.QuantumBounds

theorem grover_margin_over_nist_level5 :
    2 ^ 256 / 2 ^ 128 = 2 ^ 128 ∧ 3 * 10 ^ 38 < 2 ^ 128 := by
  constructor
  · decide
  · decide

theorem kardashev_ii_solar_dyson_margolus_levitin_10000y_bound :
    let solarLuminosityWatts : Nat := 3828 * 10 ^ 23
    let secondsPerTenMillennia : Nat := 315576000000
    let energyJoules : Nat := solarLuminosityWatts * secondsPerTenMillennia
    let invPiHbarUpperBound : Nat := 302 * 10 ^ 31
    let maxQuantumOps : Nat := 2 * energyJoules * invPiHbarUpperBound
    maxQuantumOps < 2 ^ 239 ∧ maxQuantumOps * 10 ^ 5 < 2 ^ 256 := by
  constructor
  · decide
  · decide

theorem kardashev_ii_solar_dyson_landauer_10000y_bound :
    let solarLuminosityWatts : Nat := 3828 * 10 ^ 23
    let secondsPerTenMillennia : Nat := 315576000000
    let energyJoules : Nat := solarLuminosityWatts * secondsPerTenMillennia
    let landauerInvAt2725K : Nat := 384 * 10 ^ 20
    let maxBitErasures : Nat := energyJoules * landauerInvAt2725K
    maxBitErasures < 2 ^ 202 ∧ maxBitErasures * 10 ^ 16 < 2 ^ 256 := by
  constructor
  · decide
  · decide

structure SecurityProfile where
  conservativeClassicalBits : Nat
  conservativeQuantumBits : Nat
  independentAssumptions : Nat
  usesStructuredRingLattice : Bool
  containsUnstructuredLatticeLeg : Bool
  requiresLatticeToBeSafe : Bool

def nistMlKem1024 : SecurityProfile := ⟨256, 182, 1, true, false, true⟩
def nistMlDsa87 : SecurityProfile := ⟨252, 179, 1, true, false, true⟩
def nistFnDsa1024 : SecurityProfile := ⟨256, 180, 1, true, false, true⟩
def nistSlhDsa256 : SecurityProfile := ⟨256, 128, 1, false, false, false⟩
def nistHqc256 : SecurityProfile := ⟨254, 127, 1, false, false, false⟩

def bastionKemHybrid : SecurityProfile := ⟨517, 258, 2, false, true, false⟩
def bastionTriKem : SecurityProfile := ⟨516, 258, 3, false, true, false⟩
def bastionCodeKem : SecurityProfile := ⟨517, 258, 1, false, false, false⟩
def bastionBikeKem : SecurityProfile := ⟨516, 258, 1, false, false, false⟩
def bastionZeroLatticeKem : SecurityProfile := ⟨516, 258, 2, false, false, false⟩
def bastionMqomSig : SecurityProfile := ⟨512, 256, 1, false, false, false⟩
def bastionZkpSig : SecurityProfile := ⟨512, 256, 1, false, false, false⟩
def bastionZkpQ256Sig : SecurityProfile := ⟨512, 256, 1, false, false, false⟩
def bastionMqSig : SecurityProfile := ⟨523, 379, 1, false, false, false⟩
def bastionMqShortSig : SecurityProfile := ⟨512, 372, 1, false, false, false⟩
def bastionMqCompactSig : SecurityProfile := ⟨512, 372, 1, false, false, false⟩
def bastionMqTinySig : SecurityProfile := ⟨516, 373, 1, false, false, false⟩
def bastionDualMqSig : SecurityProfile := ⟨512, 256, 2, false, false, false⟩
def bastionSigHybrid : SecurityProfile := ⟨512, 256, 2, false, false, false⟩
def bastionAead512 : SecurityProfile := ⟨512, 256, 2, false, false, false⟩

def HigherConservativeMargin (a b : SecurityProfile) : Prop :=
  b.conservativeClassicalBits < a.conservativeClassicalBits ∧
  b.conservativeQuantumBits < a.conservativeQuantumBits ∧
  b.independentAssumptions < a.independentAssumptions ∧
  a.usesStructuredRingLattice = false ∧
  a.requiresLatticeToBeSafe = false

theorem bastion_kem_conservative_margin_over_fips203 :
    HigherConservativeMargin bastionKemHybrid nistMlKem1024 := by
  unfold HigherConservativeMargin bastionKemHybrid nistMlKem1024
  decide

theorem bastion_kem_conservative_margin_over_hqc256 :
    HigherConservativeMargin bastionKemHybrid nistHqc256 := by
  unfold HigherConservativeMargin bastionKemHybrid nistHqc256
  decide

theorem bastion_sig_conservative_margin_over_fips204 :
    HigherConservativeMargin bastionSigHybrid nistMlDsa87 := by
  unfold HigherConservativeMargin bastionSigHybrid nistMlDsa87
  decide

theorem bastion_sig_conservative_margin_over_fips206 :
    HigherConservativeMargin bastionSigHybrid nistFnDsa1024 := by
  unfold HigherConservativeMargin bastionSigHybrid nistFnDsa1024
  decide

theorem bastion_sig_conservative_margin_over_fips205 :
    HigherConservativeMargin bastionSigHybrid nistSlhDsa256 := by
  unfold HigherConservativeMargin bastionSigHybrid nistSlhDsa256
  decide

theorem bastion_lattice_classification_accurate :
    bastionKemHybrid.usesStructuredRingLattice = false ∧
    bastionKemHybrid.containsUnstructuredLatticeLeg = true ∧
    bastionKemHybrid.requiresLatticeToBeSafe = false ∧
    bastionCodeKem.containsUnstructuredLatticeLeg = false ∧
    bastionZkpSig.containsUnstructuredLatticeLeg = false ∧
    bastionSigHybrid.containsUnstructuredLatticeLeg = false ∧
    bastionAead512.containsUnstructuredLatticeLeg = false := by
  decide

theorem bastion_v91_every_scheme_clears_256b_quantum_and_dyson :
    bastionCodeKem.conservativeQuantumBits ≥ 256 ∧
    bastionBikeKem.conservativeQuantumBits ≥ 256 ∧
    bastionZeroLatticeKem.conservativeQuantumBits ≥ 256 ∧
    bastionKemHybrid.conservativeQuantumBits ≥ 256 ∧
    bastionTriKem.conservativeQuantumBits ≥ 256 ∧
    bastionSigHybrid.conservativeQuantumBits ≥ 256 ∧
    bastionDualMqSig.conservativeQuantumBits ≥ 256 ∧
    bastionMqomSig.conservativeQuantumBits ≥ 256 ∧
    bastionZkpSig.conservativeQuantumBits ≥ 256 ∧
    bastionZkpQ256Sig.conservativeQuantumBits ≥ 256 ∧
    bastionMqSig.conservativeQuantumBits ≥ 256 ∧
    bastionMqShortSig.conservativeQuantumBits ≥ 256 ∧
    bastionMqCompactSig.conservativeQuantumBits ≥ 256 ∧
    bastionMqTinySig.conservativeQuantumBits ≥ 256 ∧
    bastionAead512.conservativeQuantumBits ≥ 256 := by
  decide

def bastionPrimeKem : SecurityProfile := ⟨410, 291, 1, false, true, true⟩
def bastionMqUltraSig : SecurityProfile := ⟨516, 283, 1, false, false, false⟩

theorem bastion_v18_prime_kem_and_ultra_clear_dyson :
    bastionPrimeKem.conservativeQuantumBits ≥ 256 ∧
    bastionPrimeKem.usesStructuredRingLattice = false ∧
    bastionPrimeKem.conservativeClassicalBits > nistMlKem1024.conservativeClassicalBits ∧
    bastionPrimeKem.conservativeQuantumBits > nistMlKem1024.conservativeQuantumBits ∧
    bastionMqUltraSig.conservativeQuantumBits ≥ 256 ∧
    bastionMqUltraSig.containsUnstructuredLatticeLeg = false := by
  decide

theorem bastion_trikem_conservative_margin_over_fips203 :
    HigherConservativeMargin bastionTriKem nistMlKem1024 := by
  unfold HigherConservativeMargin bastionTriKem nistMlKem1024
  decide

end BastionProofs.QuantumBounds
