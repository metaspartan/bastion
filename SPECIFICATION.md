# BastionPQ-512 Formal Cryptographic Specification

**Version:** 6.0.0  
**Status:** Experimental Research Prototype (Not Production Audited)  
**Author & Copyright:** Carsen Klock (2026)  
**License:** MIT  

---

## 1. Scope, Profiles, and Security Objectives

BastionPQ-512 v6.0.0 defines an experimental, zero-dependency post-quantum cryptographic suite engineered around four goals:

1. **Conservative $\ge 256$-Bit Quantum Floor Across Every Primary Suite Primitive + Standalone `Q256` ZKP:** Every primary suite primitive (`BastionKEM-512`, `BastionCode-512`, `BastionPlainLWE-1920`, `BastionSig-512`, `BastionSLH-512`, `BastionZKP-SD-512-Q256`, `BastionAEAD-512`, `BastionHash-512`) clears **$\ge 256$ bits of quantum/QROM security** even under conservative lower-bound estimators (DOOM + sub-linear BJMM, regular split-weight BJMM, and Albrecht Primal + Dual paranoid `0.2075·β` quantum-walk LWE), placing generic-search work above the 10,000-year Full Solar Dyson Sphere Margolus-Levitin bound ($2^{238.72}$ ops). Compact standalone `BastionZKP-SD-512` (`34.5 KB`) provides 264.51b quantum ISD key-recovery and 263.0b classical / **131.5b QROM Grover Fiat-Shamir soundness** (exceeding NIST Category 5's 128b QROM bar).
2. **Zero Structured Cyclotomic Rings:** No Ring-LWE, Module-LWE, or NTRU polynomial rings.
3. **Compile-Time Profile Separation:**
   - **`ZeroLattice` (`--no-default-features`):** 100% lattice-free (`BastionCode-512`, `BastionSig-512`, `BastionZKP-SD-512`, `BastionZKP-SD-512-Q256`, `BastionSLH-512`, `BastionAEAD-512`, `BastionHash-512`, `BastionKDF-512`, `BastionRatchet-512`, `threshold`, `armor`, `cert`).
   - **`HybridDefenseInDepth` (default `plain-lwe` feature):** Adds unstructured `BastionPlainLWE-1920` (a non-ring lattice problem) hedged with non-lattice `BastionCode-512` in `BastionKEM-512`.
4. **Compact Keys & Frontier Wire Optimization:** 64-byte secret seeds and 64-byte committed signature public keys, with grinded VOLEitH+QuickSilver ZKP signatures (`34.5 KB` Cat 5+ / `74.8 KB` 257.5b QROM), WOTS+C/FORS+C dual-hash signatures (`87.7 KB`), and symmetric 14-bit/14-bit compressed Plain-LWE (`53.8 KB` PK / `27.0 KB` CT).

---

## 2. Primitive 1: `BastionHash-512` (Dual-Family Hash & XOF)

Combines NIST FIPS 202 `SHA3-512` / `SHAKE256` with `BLAKE3` via domain-separated dual hashing (`BastionHash-1024`, `BastionHash-512`, `BastionXOF`, `BastionTweak-512`).

---

## 3. Primitive 2: `BastionCode-512` v6 (100% Lattice-Free QC-SD KEM)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Ambient ring | $\mathbb{F}_2[X]/(X^p - 1)$, $p = 180{,}259$ | Prime $p > 180{,}224$ with primitive root $2$ |
| Weights $(\omega, \omega_r, \omega_e)$ | $(269, 275, 275)$ | 538.58b Prange; **529.85b DOOM**; **517.85b conservative DOOM+BJMM (258.92b Q)** |
| Outer / Inner code | $\text{RS}(128, 64)$ over CT $\mathbb{F}_{2^8}$ $\circ$ $\text{RM}(1, 7)^{11}$ | Corrects $t_1 = 32$ bytes; soft FHT decoder |
| Decryption Failure Rate | $\le 2^{-271.21}$ | Exact KL-Chernoff bound & Monte Carlo |
| PK / CT / Total Wire / SS | 22,597 B / 45,130 B / **67,727 B** / 64 B | Compact secret seed: 64 B |

---

## 4. Primitive 3: `BastionPlainLWE-1920` v6 (Unstructured Lattice KEM — `plain-lwe` Feature)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Matrix dimension $n$ / modulus $q$ | $1920$, $q = 65{,}536 = 2^{16}$ | Dense unstructured $A \in \mathbb{Z}_{65536}^{1920 \times 1920}$ |
| Noise & packing | $\eta = 2$ ($\sigma = 1.0$), $\bar{m}=8, \bar{n}=16$ (4 bits/entry) | Primal BKZ $\beta = 1322$: 386.0b (`0.292β`), **274.3b paranoid (`0.2075β`)**; Albrecht Dual: 371.4b (`0.292β`), **272.9b paranoid (`0.2075β`)** |
| Compression | Symmetric 14-bit `b_mat` (PK), 14-bit `bp_mat` (CT), 8-bit `c_mat` | Exact MGF Chernoff **$\text{DFR} \le 2^{-271.71}$** ($|e| \le 2047$ proven in Lean 4) |
| PK / CT / Total Wire / SS | **53,824 B** / **27,008 B** / **80,832 B** / 64 B | Compact secret seed: 64 B; domain tags `-v6` |

---

## 5. Primitive 4: `BastionKEM-512` v6 (Lattice-Hedged Dual-Pillar Combiner)

$$K_{\text{final}} = (ss_{\text{code}} \oplus ss_{\text{plwe}}) \oplus H_{512}(\text{"BASTION-HYBRID-KEM-COMBINE-v1"}, ss_{\text{code}} \mathbin{\Vert} ss_{\text{plwe}} \mathbin{\Vert} H(ct) \mathbin{\Vert} H(pk))$$

- **PK:** `22,597 + 53,824` = **76,421 B** | **CT:** `45,130 + 27,008` = **72,138 B** | **Total Wire:** **148,559 B**.

---

## 6. Primitive 5: `BastionSLH-512` v6 (100% Lattice-Free WOTS+C / FORS+C Dual-Hash Signature)

| Parameter | Value | Security Property |
| :--- | :--- | :--- |
| Hash node size $n$ | $64$ bytes (512 bits) | 512b classical / 256b Grover quantum (`SHA3-512` + `BLAKE3-512`) |
| WOTS+C parameter $w$ | $128$ ($\ell_1 = 74, \ell_2 = 0$, target sum $S = 4699$) | Checksum-free via 32-bit counter grinding (`wots_c_unforgeability` proven in Lean 4) |
| Hypertree $(h, d, h')$ / FORS+C | $(70, 10, 7)$ / 37 explicit trees ($a = 15$) + 15-bit PoW (`k_eff = 38`) | FORS forgery $\le 2^{-515.99}$ at $2^{64}$ sigs (**258.0b Q**) |
| PK / Exact Signature / Total Wire | 128 B / **89,840 B** / **89,968 B** | 100% lattice-free; domain tags `-v6` |

---

## 7. Primitive 6: `BastionZKP-SD-512` v6 & `BastionZKP-SD-512-Q256` v6 (VOLEitH + QuickSilver)

### 7.1 Parameters (Shared 637 B PK / 64 B SK)
| Parameter | Cat-5+ Mode (`BastionZKP-SD-512`) | Full-QROM Mode (`BastionZKP-SD-512-Q256`) |
| :--- | :--- | :--- |
| Extension field | $\mathbb{F}_{2^{264}} = \mathbb{F}_{2^8}[Y]/(Y^{33} + Y^3 + \text{0x02})$ | $\mathbb{F}_{2^{520}} = \mathbb{F}_{2^8}[Y]/(Y^{65} + Y^3 + \text{0x4B})$ |
| Split-weight code | $B = 5, b_n = 212, b_w = 87$ ($n = 1060, k = 487, m = 573, w = 435$) | Identical 5-block $\mathbb{F}_{2^8}$ SD keypair |
| ISD hardness | **529.02b C / 264.51b Q** conservative regular-BJMM | **529.02b C / 264.51b Q** conservative regular-BJMM |
| VOLEitH trees / depth / grind | $\tau = 19, d = 13, g = 17$ (`19×13+17 = 264b`) | $\tau = 42, d = 12, g = 12$ (`42×12+12 = 516b`) |
| QuickSilver FS soundness | **263.0b C / 131.5b QROM** *(exceeds NIST Cat 5)* | **515.0b C / 257.5b QROM** *(clears $2^{238.72}$ Solar Dyson)* |
| PK / Exact Sig / Total Wire | 637 B / **35,369 B** / **36,006 B** | 637 B / **76,598 B** / **77,235 B** |

---

## 8. Primitive 7: `BastionSig-512` v6 (100% Lattice-Free Dual Signature)

- **Compact Public Key Commitment:** 64 bytes (`BASTION-SIG-PK-COMMIT-v1` over the 765-byte full composite public key).
- **Signature Bytes:** `8 + 89,840 + 35,369` = **125,217 B**.
- **Self-Contained Wire Size (`full_pk + sig`):** `765 + 125,217` = **125,982 B**.

---

## 9. Primitive 8: `BastionAEAD-512`

- **Key:** 64 B, **Nonce:** 32 B, **Tag:** 64 B; dual-family XOF keystream + MAC with constant-time tag verification.
