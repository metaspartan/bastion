# BastionPQ-512 Formal Cryptographic Specification

**Version:** 11.0.0  
**Status:** Experimental Research Prototype (Not Production Audited)  
**Author & Copyright:** Carsen Klock (2026)  
**License:** MIT

---

## 1. Scope, Profiles, and Security Objectives

BastionPQ-512 `v11.0.0` defines an experimental, zero-dependency post-quantum cryptographic suite engineered around four goals:

1. **Conservative $\ge 256$-Bit Quantum Floor Across Every Primary Suite Primitive:** Every primary suite primitive (`BastionKEM-512`, `BastionTriKEM-512`, `BastionCode-512`, `BastionBIKE-512`, `BastionZeroLatticeKEM-512`, `BastionPlainLWE-1856`, `BastionSig-512`, `BastionSLH-512`, `BastionZKP-SD-512`, `BastionMQ-512` family, `BastionDualMQ-512`, `BastionAEAD-512`, `BastionAEAD-512-SIV`, `BastionHash-512`) clears **$\ge 256$ bits of quantum/QROM security** under conservative lower-bound estimators (DOOM + sub-linear BJMM, regular split-weight BJMM, Thomae-Wolf XL / MinRank, and Albrecht Primal + Dual paranoid `0.2075·β` quantum-walk LWE), placing generic-search work above the 10,000-year Full Solar Dyson Sphere Margolus-Levitin bound ($2^{238.72}$ ops).
2. **Zero Structured Cyclotomic Rings:** No Ring-LWE, Module-LWE, or NTRU polynomial rings.
3. **Compile-Time Profile Separation:**
   - **`ZeroLattice` (`--no-default-features`):** 100% lattice-free (`BastionCode-512`, `BastionBIKE-512`, `BastionZeroLatticeKEM-512`, `BastionSig-512`, `BastionZKP-SD-512`, `BastionSLH-512`, `BastionMQ-512` family, `BastionDualMQ-512`, `BastionAEAD-512`, `BastionAEAD-512-SIV`, `BastionHash-512`, `BastionKDF-512`, `BastionRatchet-512`, `threshold`, `armor`, `cert`, `easy::seal_box` / `easy::seal_vault`).
   - **`HybridDefenseInDepth` (default `plain-lwe` feature):** Adds unstructured `BastionPlainLWE-1856` (a non-ring lattice problem), dual-pillar `BastionKEM-512`, 3-pillar `BastionTriKEM-512`, and zero-SPOF `easy::seal_fortress`.
4. **Compact Keys & Multi-Paradigm Wire Options:** 64-byte secret seeds and 64-byte committed public keys, with 544 B `BastionMQ-512-Tiny` signatures, 36.2 KB `BastionBIKE-512` KEM wire, 65,576 B `BastionZKP-SD-512` (263.5b QROM), 74,344 B `BastionSLH-512` (WOTS-256+C/FORS+C), and 24D Leech Lattice $\Lambda_{24}$ `BastionPlainLWE-1856` (`36,256 B` PK / `32,600 B` CT).

---

## 2. Primitive 1: `BastionHash-512` (Dual-Family Hash & XOF)

Combines NIST FIPS 202 `SHA3-512` / `SHAKE256` with `BLAKE3` via domain-separated dual hashing (`BastionHash-1024`, `BastionHash-512`, `BastionXOF`, `BastionTweak-512`).

---

## 3. Primitive 2: `BastionCode-512` (100% Lattice-Free QC-SD KEM)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Ambient ring | $\mathbb{F}_2[X]/(X^p - 1)$, $p = 180{,}259$ | Lean-verified Pratt prime with primitive root $2$ |
| Weights $(\omega, \omega_r, \omega_e)$ | $(269, 275, 275)$ | 538.58b Prange; **529.85b DOOM**; **517.85b conservative DOOM+BJMM (258.92b Q)** |
| Outer / Inner code | $\text{RS}(126, 64)$ over CT $\mathbb{F}_{2^8}$ $\circ$ $\text{RM}(1, 7)^{11}$ (HQC R4 $v$-truncated) | Corrects $t_1 = 31$ bytes; exact `22,176 B` $v$, soft FHT decoder |
| Decryption Failure Rate | $\le 2^{-262.28}$ | Exact KL-Chernoff bound & Monte Carlo |
| PK / CT / Total Wire / SS | 22,597 B / **44,773 B** / **67,370 B** / 64 B | Compact secret seed: 64 B |

---

## 4. Primitive 3: `BastionBIKE-512` (100% Lattice-Free QC-MDPC KEM)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Ambient ring | $\mathbb{F}_2[X]/(X^r - 1)$, $r = 148{,}013$ | Lean-verified Pratt prime with primitive root $2$ (irreducible $\Phi_r(X)$) |
| Key / Error weights | $d = 279$ ($w = 558$), $t = 558$ | **516.6b classical / 258.3b quantum** conservative DOOM+BJMM |
| Inversion / Decoding | CT Itoh-Tsujii + 7-round bit-sliced BGF + FO | Oblivious barrel rotations + Barrett BGF threshold + implicit rejection |
| PK / CT / Total Wire / SS | **18,502 B** / **18,566 B** / **37,068 B** / 64 B | Compact secret seed: 64 B |

---

## 5. Primitive 4: `BastionPlainLWE-1856` (Unstructured Lattice KEM — `plain-lwe` Feature)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Matrix dimension $n$ / modulus $q$ | $1856$, $q = 65{,}536 = 2^{16}$ | Dense unstructured $A \in \mathbb{Z}_{65536}^{1856 \times 1856}$ |
| Noise & packing | $\eta = 2$ ($\sigma = 1.0$), $\bar{m}=10, \bar{n}=12$, 5 $\times$ 24D Leech Lattice $\Lambda_{24}$ blocks (540 capacity $\ge 512$ bits) | Primal uSVP $\beta = 1277$ (`264.98b` paranoid), tight DS20 $\beta = 1241$ (**`257.51b` paranoid `0.2075β`**) |
| Compression | 24D Leech $\Lambda_{24}$ quantizer (+6.02 dB coding gain, Conway-Sloane Hexacode 4-state DP), 13-bit `b_mat` (PK), 14-bit `bp_mat` (CT), 8-bit `c_mat` | Exact 196,560-minimal-vector Leech MGF Chernoff **$\text{DFR} \le 2^{-277.58}$** (3-case $\Lambda_{24}$ min norm $\ge 32$ proven in Lean 4) |
| PK / CT / Total Wire / SS | **36,256 B** / **32,600 B** / **68,856 B** / 64 B | Compact secret seed: 64 B |

---

## 6. Hybrid & Multi-Pillar KEM Combiners (`BastionKEM-512`, `BastionZeroLatticeKEM-512`, `BastionTriKEM-512`)

All multi-pillar KEM combiners mix the raw XOR of component shared secrets with a transcript- and PK-bound dual-hash KDF (`xor_mix ^ H(ss_i || ct || pk)`), formally verified bijective in `Combiners.lean`:

- **`BastionKEM-512`** (`Code-512` + `PlainLWE-1856`): **PK = 58,853 B**, **CT = 77,373 B**, **Wire = 136,226 B**.
- **`BastionZeroLatticeKEM-512`** (`BIKE-512` + `Code-512`, 0% lattice): **PK = 41,099 B**, **CT = 63,339 B**, **Wire = 104,438 B**.
- **`BastionTriKEM-512`** (`PlainLWE-1856` + `Code-512` + `BIKE-512`, 3-pillar): **PK = 77,355 B**, **CT = 95,939 B**, **Wire = 173,294 B**.

---

## 7. Primitive 5: `BastionSLH-512` (100% Lattice-Free WOTS-256+C / FORS+C Hypertree)

| Parameter | Value | Security Property |
| :--- | :--- | :--- |
| Hash node size $n$ | $64$ bytes (512 bits) | 512b classical / 256b Grover quantum (`SHA3-512` + `BLAKE3-512`) |
| WOTS+C parameter $w$ | $256$ ($\ell_1 = 64, \ell_2 = 0$, target sum $S = 8160$) | Checksum-free via 32-bit counter grinding (`wots_c_unforgeability` proven in Lean 4) |
| Hypertree $(h, d, h')$ / FORS+C | $(72, 8, 9)$ / 36 explicit trees ($a = 15$) + 15-bit PoW (`k_eff = 37`) | FORS forgery $\le 2^{-515.01}$ at $2^{64}$ sigs (**257.5b Q**) |
| PK / Exact Signature / Total Wire | 128 B / **74,344 B** / **74,472 B** | 100% lattice-free |

---

## 8. Primitive 6: `BastionZKP-SD-512` (4-Block VOLEitH + QuickSilver over $\mathbb{F}_{2^{520}}$)

| Parameter | Value | Security Property |
| :--- | :--- | :--- |
| Extension field | $\mathbb{F}_{2^{520}} = \mathbb{F}_{2^8}[Y]/(Y^{65} + Y^3 + \text{0x4B})$ | Rabin-verified irreducible over $\mathbb{F}_{2^8}$ |
| Split-weight code | $B = 4, b_n = 254, b_w = 106$ ($n = 1016, k = 468, m = 548, w = 424$) | **518.0b C / 259.0b Q** conservative regular-BJMM |
| VOLEitH trees / depth / grind | $\tau = 32, d = 16, g = 16$ (`32×16+16 = 528b`), zero-`h1` 136 B header | **527.0b C / 263.5b QROM** soundness (clears $2^{238.72}$ Solar Dyson standalone) |
| PK / Exact Sig / Total Wire | **612 B** / **65,576 B** / **66,188 B** | Compact secret seed: 64 B |

---

## 9. Primitive 7: `BastionMQ-512` Family (100% Lattice-Free Whipped-UOV over $\mathbb{F}_{16}$)

| Profile | $(m, v, o, k, n)$ | Full PK / Commit | Exact Sig | Total Wire | Conservative C / Q |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `BastionMQ-512-Tiny` | $(240, 240, 80, 3, 320)$ | 388,864 B / 64 B | **544 B** | 389,408 B | 516.6b / 373.6b |
| `BastionMQ-512-Short` | $(244, 244, 31, 8, 275)$ | 60,576 B / 64 B | **1,164 B** | 61,740 B | 512.9b / 372.7b |
| `BastionMQ-512` Balanced | $(272, 272, 17, 16, 289)$ | 20,872 B / 64 B | **2,376 B** | 23,248 B | 556.0b / 401.1b |
| `BastionMQ-512-Compact` | $(260, 260, 11, 24, 271)$ | 8,644 B / 64 B | **3,316 B** | **11,960 B** | 512.9b / 372.7b |

---

## 10. Dual Signatures (`BastionSig-512` & `BastionDualMQ-512`) & AEAD (`BastionAEAD-512` / `SIV`)

- **`BastionSig-512`** (`SLH-512` + `ZKP-SD-512`, 0% lattice): 64 B compact PK commit (740 B full PK), **139,928 B** signature (`140,668 B` self-contained envelope, `140,672 B` C99 `crypto_sign` wire with 4-byte length prefix).
- **`BastionDualMQ-512`** (`MQ-Tiny` + `ZKP-SD-512`, 0% lattice): 64 B compact PK commit (`389,476 B` full PK), **66,120 B** signature.
- **`BastionAEAD-512` & `BastionAEAD-512-SIV`:** 64 B key, 32 B nonce, 64 B CMT-4 key-committing tag/SIV, dual-family XOF keystream with constant-time tag verification.
