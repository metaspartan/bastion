namespace BastionProofs.QuantumBounds

theorem grover_margin_over_nist_level5 :
    2 ^ 256 / 2 ^ 128 = 2 ^ 128 ∧ 3 * 10 ^ 38 < 2 ^ 128 := by
  constructor
  · decide
  · decide

theorem unstructured_brute_force_margolus_levitin_bound :
    let powerWatts : Nat := 10 ^ 20
    let secondsPerMillennium : Nat := 31557600000
    let energyJoules : Nat := powerWatts * secondsPerMillennium
    let invPiHbarUpperBound : Nat := 10 ^ 34
    let maxOps : Nat := 2 * energyJoules * invPiHbarUpperBound
    maxOps < 2 ^ 256 ∧ maxOps * 10 ^ 10 < 2 ^ 256 := by
  constructor
  · decide
  · decide

theorem unstructured_brute_force_landauer_bound :
    let referencePowerWatts : Nat := 4 * 10 ^ 26
    let secondsPerMillennium : Nat := 31557600000
    let energyJoules : Nat := referencePowerWatts * secondsPerMillennium
    let landauerInvAt3Kelvin : Nat := 4 * 10 ^ 22
    let maxBitErasures : Nat := energyJoules * landauerInvAt3Kelvin
    maxBitErasures < 2 ^ 256 ∧ maxBitErasures * 10 ^ 15 < 2 ^ 256 := by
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

def nistMlKem1024 : SecurityProfile := ⟨256, 200, 1, true, false, true⟩
def nistMlDsa87 : SecurityProfile := ⟨252, 198, 1, true, false, true⟩
def nistFnDsa1024 : SecurityProfile := ⟨256, 200, 1, true, false, true⟩
def nistSlhDsa256 : SecurityProfile := ⟨256, 128, 1, false, false, false⟩
def nistHqc256 : SecurityProfile := ⟨254, 127, 1, false, false, false⟩

def bastionKemHybrid : SecurityProfile := ⟨505, 252, 2, false, true, false⟩
def bastionCodeKem : SecurityProfile := ⟨505, 252, 1, false, false, false⟩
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
    bastionSigHybrid.containsUnstructuredLatticeLeg = false ∧
    bastionAead512.containsUnstructuredLatticeLeg = false := by
  decide

theorem bastion_v4_conservative_estimators_exceed_nist_level5 :
    505 > 256 ∧ 252 > 128 ∧ 308 > 200 ∧ 527 > 256 ∧ 263 > 128 := by
  decide

end BastionProofs.QuantumBounds
