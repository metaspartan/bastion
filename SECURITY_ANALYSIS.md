# BastionPQ-512 Security Analysis & Cryptanalysis Report (`v4.0.0`)

**Status:** Experimental Research Prototype — Not Independently Audited  
**Copyright (c) 2026 Carsen Klock — MIT License**

---

## 1. Threat Model & Scientific Posture

BastionPQ-512 is a research prototype exploring post-quantum designs with large conservative security margins, zero structured cyclotomic polynomial rings, and explicit assumption diversity.

- **Primary real-world risk:** Structural algebraic or algorithmic cryptanalysis (as historically seen with SIKE, Rainbow, and HAWK), **not** unstructured brute force.
- **Unreviewed novel components:** `BastionZKP-SD-512` v4 (5-block $\mathbb{F}_{2^8}$ split-weight Hypercube-MPCitH) is a novel parameterization and has **not** received independent third-party cryptanalysis. In `BastionSig-512`, it is always AND-combined with the conservative dual-hash hypertree `BastionSLH-512` so that a break of the ZKP leg alone does not break `BastionSig-512` (proven in `Combiners.lean`).
- **Exact lattice classification:**
  - `BastionCode-512`, `BastionSLH-512`, `BastionZKP-SD-512`, `BastionSig-512`, and `BastionAEAD-512` are **100% lattice-free** (compilable standalone via `--no-default-features`).
  - `BastionPlainLWE-2048` **is an unstructured lattice scheme** (no cyclotomic rings, but still a lattice problem). `BastionKEM-512` is therefore a **lattice-hedged dual-pillar hybrid** (Code + Plain-LWE), not a "100% lattice-free" KEM.

---

## 2. Dual Cryptanalytic Bounds (Standard & Conservative Lower Bounds)

All numbers below are reproducibly computed and asserted by [`analysis/security_estimator.py`](analysis/security_estimator.py):

### 2.1 `BastionCode-512` (100% Lattice-Free QC-SD KEM)
- Parameters: $p = 180{,}259$ (verified prime with primitive root $2$, eliminating small factors of $X^p - 1$), $\omega = 263$, $\omega_r = \omega_e = 277$, $\text{RS}(128,64) \circ \text{RM}(1,7)^{11}$.
- **Standard Prange / Stern-Dumer ISD:** 526.55 bits classical / 263.28 bits Grover quantum.
- **DOOM Quasi-Cyclic Speedup ($-\frac{1}{2}\log_2 p = -8.73\text{ b}$ classical):** **517.82 bits classical / 258.91 bits quantum**.
- **Conservative DOOM + Sub-Linear BJMM Floor ($-12\text{ b}$ additional classical margin per Torres-Sendrier sub-linear ISD):** **505.82 bits classical / 252.91 bits quantum** (compared to HQC-256's DOOM-adjusted 254.52 bits classical / 127.26 bits quantum).
- **Decryption Failure Rate (KL-Chernoff):** $\text{DFR} \le 2^{-304.41}$.

### 2.2 `BastionPlainLWE-2048` (Unstructured Lattice KEM Leg — `plain-lwe` Feature)
- Parameters: $n = 2048$, $q = 65{,}536$, $\bar{m} = 8, \bar{n} = 16$, $\eta = 3$ ($\sigma = \sqrt{1.5}$), dense unstructured matrix $A$.
- **Primal uSVP BKZ blocksize:** $\beta = 1488$.
  - Standard Classical Core-SVP ($0.292\beta$): **434.50 bits**.
  - Standard Quantum Core-SVP ($0.265\beta$): **394.32 bits** (aggressive $0.257\beta$: **382.42 bits**).
  - **Paranoid Quantum-Walk Lower Bound ($0.2075\beta$):** **308.76 bits** (compared to ML-KEM-1024's 182.19 bits and ML-DSA-87's 179.28 bits under the same `0.2075·β` metric).
- **Decryption Failure Rate (Exact MGF Chernoff):** $\text{DFR} \le 2^{-270.66}$ (for Lean-4-proven safe noise threshold $|e| \le 2047$).

### 2.3 `BastionZKP-SD-512` v4 (100% Lattice-Free 5-Block $\mathbb{F}_{2^8}$ Hypercube-MPCitH)
- Parameters: $B = 5$ blocks of length $b_n = 240 < 256$, block weight $b_w = 82$ ($n = 1200, m = 600, w = 410$), $N = 2048$ parties, $R = 25$ rounds.
- **Uniqueness:** Regular witness entropy $4368.35\text{ bits} < 4800\text{ bits}$ syndrome (unique solution).
- **Regular Combinatorial Loss vs. Unrestricted SD:** $-15.66\text{ bits}$ explicitly subtracted.
- **Unrestricted Prange / Peters ISD:** 570.73 bits classical.
- **Regular-Adjusted Peters ISD:** **555.07 bits classical**.
- **Conservative Regular-BJMM Lower Bound ($0.95 \times \text{Peters}_{\text{reg}}$):** **527.31 bits classical / 263.66 bits quantum**.
- **Exact Combined Soundness Error:**
  - Each block numerator polynomial $F(X)(S_b(X) Q_b(X) - P_b(X))$ has degree $\le (b_n - 1) + b_w = 321$ evaluated over $65{,}536 - 256 = 65{,}280$ points in $\mathbb{F}_{2^{16}} \setminus \mathbb{F}_{2^8}$.
  - Two distinct challenge points yield Schwartz-Zippel error $\frac{321}{65280}\cdot\frac{320}{65279} \approx 2^{-15.34}$.
  - Combined per-round soundness with $N = 2048$ parties across $R = 25$ rounds: **$2^{-273.26}$** (tree-only soundness $2048^{-25} = 2^{-275.0}$).

### 2.4 `BastionSLH-512` v4 (100% Lattice-Free WOTS-64 Dual-Hash Hypertree)
- Dual-hash `SHA3-512` + `BLAKE3-512` ($n = 64$ B), WOTS+ $w = 64$ ($\ell = 89$), hypertree $(h=72, d=12, h'=6)$, FORS $(k=44, a=13)$.
- **Grover Preimage Margin:** $2^{256}$ quantum oracle queries.
- **FORS Multi-Target Forgery at $2^{64}$ Signatures:** $\le 2^{-514.69}$ classical ($\ge 257.3$ bits quantum).

---

## 3. Scope of Lean 4 Formal Proofs

`cd proofs && lake build` verifies 8 Lean 4.36.0 modules (20/20 jobs, 0 `sorry`, 0 custom axioms). As detailed in [`docs/FORMAL_PROOFS.md`](docs/FORMAL_PROOFS.md):
- **Proven:** Combiner security reductions (`Combiners.lean`), algebraic protocol completeness/soundness and 5-block weight bounds (`HypercubeMpc.lean`, `ZkpSyndrome.lean`), deterministic decoding (`LatticeAlgebra.lean`, `CodeBased.lean`), WOTS+/Merkle reductions (`HashSignatures.lean`), Shamir & CT $\mathbb{F}_{2^8}$ identities (`FullStack.lean`), and parameter arithmetic inequalities (`QuantumBounds.lean`).
- **Not Proven:** Computational hardness of SD/QC-SD/LWE, equivalence of the Rust code to Lean specs, or immunity to unknown cryptanalytic attacks.

---

## 4. Empirical Simulations & Informational Physical Bounds

Full JSON output: [`analysis/simulation_results.json`](analysis/simulation_results.json) (reproduced via `python analysis/attack_simulations.py`):

1. **Empirical LLL Reduction (`d = 8..20`):** Swap count ($72 \to 637$) and wall-clock scaling ($7.2\text{ ms} \to 1077.6\text{ ms}$) across toy unstructured lattices.
2. **Empirical GF(2) Prange ISD (`n = 16..28`):** Measured iterations ($1.32\times$ to $3.88\times$ theoretical Prange), validating baseline ISD formulas.
3. **Empirical MPCitH Cheating Prover (100,000 trials/$N$):** Measured single-round false acceptance matches $1/N$ across $N \in \{4, 16, 64, 256, 2048\}$ ($48/100{,}000 = 0.00048$ vs $1/2048 = 0.000488$).
4. **Monte Carlo DFR Stress Tests:** 5,000 Plain-LWE samples (including `c_mat` compression noise) yielded max $|e| = 407$ vs. Lean-4-proven bound `2047` (0 failures); 20,000 RM(1,7)×11 blocks at $p = 0.401$ yielded 0 failures prior to RS(128,64).
5. **Live Binary Entropy:** 131,072 bits from `bastion.exe`: `ones_fraction = 0.50119`, `monobit_z_score = 0.862`, 256/256 unique digests.
6. **Informational Thermodynamic Bounds on Unstructured Brute Force:** Even hypothetical $10^{20}\text{ W}$ Margolus-Levitin quantum limits ($2^{210.2}$–$2^{216.9}$ ops over $10^2$–$10^4$ years) and $3.83 \times 10^{26}\text{ W}$ Landauer bit-erasure bounds at $2.725\text{ K}$ ($2^{194.9}$–$2^{201.5}$) stay well below $2^{256}$. **Caveat:** Thermodynamic limits bound only *unstructured black-box search*; real-world cryptographic breaks come from *mathematical structure* or *implementation side channels*, never from brute-forcing $2^{256}$ states.

---

## 5. Wire-Size Trade-Off & Side-Channel Posture

- **Bandwidth Cost:** `BastionSig-512` v4 self-contained wire size is **169,640 B** (`57,056 B` for standalone `BastionZKP-SD-512` v4), and `BastionKEM-512` wire size is **166,223 B** (`67,727 B` for 100%-lattice-free `BastionCode-512`). This is 23×–53× larger than structured-ring NIST standards (`ML-KEM-1024`: 3,136 B; `ML-DSA-87`: 7,219 B) and represents a deliberate bandwidth-for-conservatism trade-off.
- **Side-Channel Hardening:** All equality checks (`ct_eq`), implicit rejections (`ct_select`), volatile secret zeroizations, and $\mathbb{F}_{2^8}$ multiplications/inversions (`gf256_mul_ct`, `gf256_inv_ct`) are implemented in branchless constant time without secret-indexed lookup tables. Note that sparse-vector polynomial multiplication in `code_kem.rs` and rejection sampling loops have not yet been formally audited against microarchitectural cache/power DPA on physical hardware.
