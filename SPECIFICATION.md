# BastionPQ-512 Formal Cryptographic Specification

**Version:** 18.0.0  
**Status:** Experimental Research Prototype (Not Production Audited)  
**Author & Copyright:** Carsen Klock (2026)  
**License:** MIT

---

## 1. Scope, Profiles, and Security Objectives

BastionPQ-512 `v18.0.0` defines an experimental, zero-dependency post-quantum cryptographic suite engineered around four goals:

1. **Conservative $\ge 256$-Bit Quantum Floor Across Every Primary Suite Primitive:** Every primary suite primitive (`BastionPrimeKEM-512`, `BastionKEM-512`, `BastionTriKEM-512`, `BastionCode-512`, `BastionBIKE-512`, `BastionZeroLatticeKEM-512`, `BastionPlainLWE-1856`, `BastionSig-512`, `BastionSLH-512`, `BastionZKP-SD-512`, `BastionMQOM-512`, `BastionMQ-512` family including `Ultra`, `BastionThresholdMQ-512`, `BastionBatchMQ-512`, `BastionDualMQ-512`, `BastionAEAD-512`, `BastionAEAD-512-SIV`, `BastionHash-512`) clears **$\ge 256$ bits of quantum/QROM security** under conservative lower-bound estimators (DOOM + sub-linear BJMM, regular split-weight BJMM, Thomae-Wolf XL / MinRank, Lokshtanov-Dinur, and Albrecht Primal + Dual paranoid `0.2075·β` quantum-walk LWE/NTRU Prime), placing generic-search work above the 10,000-year Full Solar Dyson Sphere Margolus-Levitin bound ($2^{238.72}$ ops).
2. **Zero Structured Cyclotomic Rings:** No Ring-LWE, Module-LWE, or cyclotomic $X^{2^k}+1$ NTRU rings (`BastionPrimeKEM-512` works over the Rabin-certified irreducible prime trinomial field $\mathbb{F}_{11971}[X]/(X^{1879} - X - 1)$ with zero subfields or Galois automorphisms).
3. **Compile-Time Profile Separation:**
   - **`ZeroLattice` (`--no-default-features`):** 100% lattice-free (`BastionCode-512`, `BastionBIKE-512`, `BastionZeroLatticeKEM-512`, `BastionSig-512`, `BastionMQOM-512`, `BastionZKP-SD-512`, `BastionSLH-512`, `BastionMQ-512` family including `Ultra`, `BastionThresholdMQ-512`, `BastionBatchMQ-512`, `BastionDualMQ-512`, `BastionAEAD-512`, `BastionAEAD-512-SIV`, `BastionHash-512`, `BastionKDF-512`, `BastionRatchet-512`, `threshold`, `armor`, `cert`, `easy::seal_box` / `easy::seal_vault`).
   - **`HybridDefenseInDepth` (default `plain-lwe` feature):** Adds compact non-cyclotomic `BastionPrimeKEM-512` (`2.75 KB` CT, exact `DFR = 0`), unstructured `BastionPlainLWE-1856` (non-ring lattice), dual-pillar `BastionKEM-512`, 3-pillar `BastionTriKEM-512`, and zero-SPOF `easy::seal_fortress`.
4. **Compact Keys & Multi-Paradigm Wire Options:** 64-byte secret seeds and 64-byte committed public keys, with **`2,819 B` (`2.75 KB`) `BastionPrimeKEM-512` ciphertexts (`5.89 KB` wire, `DFR = 0`)**, **`368 B` `BastionMQ-512-Ultra` pure UOV signatures**, **`544 B` `BastionMQ-512-Tiny` & `BastionThresholdMQ-512` ($N \to 1$ zero-STARK quorum aggregation)**, `19,712 B` Balanced `BastionMQ-512` wire, 37.1 KB `BastionBIKE-512` KEM wire, `38,452 B` zero-trapdoor $\mathbb{F}_4$ `BastionMQOM-512` (`148 B` PK, `512.0b C / 256.0b Q` Kales-Zaverucha QROM), `63,221 B` `BastionZKP-SD-512` (`609 B` PK, `512.0b C / 256.0b Q` QROM), `69,608 B` `BastionSLH-512` (`WOTS-512+C` / `FORS-17`), and 24D Leech Lattice $\Lambda_{24}$ + `5-in-66b` Barrett radix-`9410` `BastionPlainLWE-1856` (`36,256 B` PK / `30,774 B` CT).

---

## 2. Primitive 1: `BastionHash-512` (Dual-Family Hash & XOF)

Combines NIST FIPS 202 `SHA3-512` / `SHAKE256` with `BLAKE3` via domain-separated dual hashing (`BastionHash-1024`, `BastionHash-512`, `BastionXOF`, `BastionTweak-512`).

---

## 3. Primitive 2: `BastionCode-512` (100% Lattice-Free QC-SD KEM)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Ambient ring | $\mathbb{F}_2[X]/(X^p - 1)$, $p = 180{,}259$ | Lean-verified Pratt prime with primitive root $2$ |
| Weights $(\omega, \omega_r, \omega_e)$ | $(269, 275, 275)$ | 538.58b Prange; **529.85b DOOM**; **517.85b conservative DOOM+BJMM (258.92b Q)** |
| Outer / Inner code | $\text{RS}(126, 64)$ over CT $\mathbb{F}_{2^8}$ $\circ$ $\text{RM}(1, 7)^{11}$ (HQC R4 $v$-truncated + `FO_m^⊥`) | Corrects $t_1 = 31$ bytes; exact `22,176 B` $v$, soft FHT decoder, no redundant `d_tag` |
| Decryption Failure Rate | $\le 2^{-262.28}$ | Exact KL-Chernoff bound & Monte Carlo |
| PK / CT / Total Wire / SS | 22,597 B / **44,709 B** / **67,306 B** / 64 B | Compact secret seed: 64 B |

---

## 4. Primitive 3: `BastionBIKE-512` (100% Lattice-Free QC-MDPC KEM)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Ambient ring | $\mathbb{F}_2[X]/(X^r - 1)$, $r = 148{,}013$ | Lean-verified Pratt prime with primitive root $2$ (irreducible $\Phi_r(X)$) |
| Key / Error weights | $d = 279$ ($w = 558$), $t = 558$ | **516.6b classical / 258.3b quantum** conservative DOOM+BJMM |
| Inversion / Decoding | CT Itoh-Tsujii + 7-round bit-sliced BGF + FO | Oblivious barrel rotations + Barrett BGF threshold + implicit rejection |
| PK / CT / Total Wire / SS | **18,502 B** / **18,566 B** / **37,068 B** / 64 B | Compact secret seed: 64 B |

---

## 5. Primitive 4: `BastionPrimeKEM-512` (Non-Cyclotomic Prime-Field KEM, `DFR = 0`, `plain-lwe` Feature)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Ambient prime field | $\mathbb{F}_{11971}[X]/(X^{1879} - X - 1)$, $p=1879, q=11971$ | Rabin-certified irreducible prime trinomial (zero cyclotomic subfields or automorphisms, $q \equiv 1 \pmod 6$) |
| Weight & security | $w = 748$ ternary, BKZ $\beta = 1407$ | **410.84b classical (`0.292β`) / 372.86b quantum (`0.265β`) / 291.95b paranoid (`0.2075β`, +53.2b Dyson)** |
| Decryption failure | Exact $\text{DFR} = 0$ ($8w = 5984 < 5985 = (q-1)/2$) | Formally proven in `LatticeAlgebra.lean` (`prime_kem_dfr_zero_no_wraparound`) |
| Constant-time core | Bernstein-Yang `divsteps`, straight-line 19-op `fq_inv_ct`, 64-bit `ct_sort_u64`, zero-`DIV` Barrett `11971`, branchless `unpack_ct_12bit_ct` | Audited via `dudect` (valid vs. invalid & valid vs. malformed-coeff) + `-O3` ASM zero-branch gate |
| PK / CT / Total Wire / SS | **3,214 B (`3.14 KB`)** / **2,819 B (`2.75 KB`)** / **6,033 B (`5.89 KB`)** / 64 B | Compact secret seed: 64 B (34.2× smaller CT than `BastionTriKEM-512`) |

---

## 6. Primitive 5: `BastionPlainLWE-1856` (Unstructured Lattice KEM, `plain-lwe` Feature)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Matrix dimension $n$ / modulus $q$ | $1856$, $q = 65{,}536 = 2^{16}$ | Dense unstructured $A \in \mathbb{Z}_{65536}^{1856 \times 1856}$ |
| Noise & packing | $\eta = 2$ ($\sigma = 1.0$), $\bar{m}=10, \bar{n}=12$, 5 $\times$ 24D Leech Lattice $\Lambda_{24}$ blocks (540 capacity $\ge 512$ bits) | Primal uSVP $\beta = 1277$ (`264.98b` paranoid), tight DS20 $\beta = 1241$ (**`257.51b` paranoid `0.2075β`**) |
| Compression | 24D Leech $\Lambda_{24}$ quantizer (+6.02 dB coding gain, Conway-Sloane Hexacode 4-state DP), 13-bit `b_mat` (PK), `5-in-66b` Barrett radix-`9410` (`13.2`-bit, 99.9927% density) `bp_mat` (CT, `30,624 B`), 10-bit `c_mat` (`150 B`) | Exact 65,536-point rounding + 196,560-minimal-vector Leech MGF Chernoff **$\text{DFR} \le 2^{-260.02}$** (3-case $\Lambda_{24}$ min norm $\ge 32$ and universal Barrett radix-`9410` exactness proven in Lean 4) |
| PK / CT / Total Wire / SS | **36,256 B** / **30,774 B** / **67,030 B** / 64 B | Compact secret seed: 64 B |

---

## 6. Hybrid & Multi-Pillar KEM Combiners (`BastionKEM-512`, `BastionZeroLatticeKEM-512`, `BastionTriKEM-512`)

All multi-pillar KEM combiners mix the raw XOR of component shared secrets with a transcript- and PK-bound dual-hash KDF (`xor_mix ^ H(ss_i || ct || pk)`), formally verified bijective in `Combiners.lean`:

- **`BastionKEM-512`** (`Code-512` + `PlainLWE-1856`): **PK = 58,853 B**, **CT = 75,483 B**, **Wire = 134,336 B**.
- **`BastionZeroLatticeKEM-512`** (`BIKE-512` + `Code-512`, 0% lattice): **PK = 41,099 B**, **CT = 63,275 B**, **Wire = 104,374 B**.
- **`BastionTriKEM-512`** (`PlainLWE-1856` + `Code-512` + `BIKE-512`, 3-pillar): **PK = 77,355 B**, **CT = 94,049 B**, **Wire = 171,404 B**.

---

## 7. Primitive 5: `BastionSLH-512` (100% Lattice-Free WOTS-512+C / FORS-17 Hypertree)

| Parameter | Value | Security Property |
| :--- | :--- | :--- |
| Hash node size $n$ | $64$ bytes (512 bits) | 512b classical / 256b Grover quantum (`SHA3-512` + `BLAKE3-512`) |
| WOTS+C parameter $w$ | $512$ ($\ell_1 = 57$ [56 × 9b + 1 × 8b], $\ell_2 = 0$, target sum $S = 14{,}436$) | Checksum-free via 32-bit counter grinding (`wots_c_unforgeability` proven in Lean 4) |
| Hypertree $(h, d, h')$ / FORS+C | $(72, 8, 9)$ / 31 explicit trees ($a = 17$) + 17-bit PoW (`k_eff = 32`), L1-resident treehash | FORS forgery $\le 2^{-515.40}$ at $2^{64}$ sigs (**257.7b Q**) |
| PK / Exact Signature / Total Wire | 128 B / **69,608 B** / **69,736 B** | 100% lattice-free |

---

## 8. Primitive 6: `BastionZKP-SD-512` & `BastionMQOM-512` (VOLEitH + QuickSilver over $\mathbb{F}_{2^{512}}$)

| Parameter | `BastionZKP-SD-512` | `BastionMQOM-512` *(Zero-Trapdoor Random $\mathbb{F}_4$ MQ)* |
| :--- | :--- | :--- |
| Extension field | $\mathbb{F}_{2^{512}} = \mathbb{F}_{2^8}[Y]/(Y^{64} + Y^5 + Y^3 + \text{0x07})$ | $\mathbb{F}_{2^{512}} = \mathbb{F}_{2^8}[Y]/(Y^{64} + Y^5 + Y^3 + \text{0x07})$ |
| Hard problem | 4-block $\mathbb{F}_{2^8}$ SD ($n=1008, k=463, m=545, w=420$; `518.6b C / 259.3b Q`) | Random dense $\mathbb{F}_4$ MQ ($n=336, m=336$, zero trapdoor; `513.0b C / 319.7b Q` step-1 XL, `589.0b C / 294.5b Q` LD) |
| VOLEitH trees / depth / grind | $\tau = 31, d = 16, g = 20$ (`31×16+20 = 516b`), zero-`h1` 136 B header | $\tau = 31, d = 16, g = 20$ (`31×16+20 = 516b`), CT $\mathbb{F}_4 \hookrightarrow \mathbb{F}_{2^8}$ embedding (`0xD6`) |
| Kales-Zaverucha Soundness | **512.0b C / 256.0b QROM** *(R1: 512b, R2: 515b)* | **512.0b C / 256.0b QROM** *(R1: 512b, R2: 515b)* |
| PK / Exact Sig / Total Wire | **609 B** / **63,221 B** / **63,830 B** | **148 B** / **38,452 B** / **38,600 B** |

---

## 9. Primitive 7: `BastionMQ-512` Family, `BastionThresholdMQ-512` & `BastionBatchMQ-512` (100% Lattice-Free over $\mathbb{F}_{16}$)

| Profile | $(m, v, o, k, n)$ | Full PK / Commit | Exact Sig | Total Wire | Conservative C / Q |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `BastionMQ-512-Ultra` *(Pure UOV)* | $(240, 368, 240, 1, 608)$ | 3.31 MB / 64 B | **`368 B`** *(1.81× < Falcon-512)* | 3.31 MB *(64 B commit)* | 516.6b / 283.7b |
| `BastionMQ-512-Tiny` | $(240, 240, 80, 3, 320)$ | 388,864 B / 64 B | **544 B** | 389,408 B | 516.6b / 373.6b |
| `BastionThresholdMQ-512` *($N\to 1$ Agg)* | $t$-of-$N$ Shamir ($\mathbb{F}_{16} \hookrightarrow \mathbb{F}_{256}$) / Additive $N$ | 388,864 B / 64 B | **`544 B`** *(1,000 → 1, 0 STARK)* | **`544 B` on-chain** | 516.6b / 373.6b |
| `BastionBatchMQ-Ultra` *(No-DKG Batch)* | Independent `Ultra` signers, shared `block_salt` | 64 B commit / signer | **`304 B`/signer + 64 B** | **`304.06 KB` / 1,000 sigs** | 516.6b / 283.7b |
| `BastionMQ-512-Short` | $(244, 244, 31, 8, 275)$ | 60,576 B / 64 B | **1,164 B** | 61,740 B | 512.9b / 372.7b |
| `BastionMQ-512` Balanced | $(256, 256, 16, 16, 272)$ | **17,472 B** / 64 B | **2,240 B** | **19,712 B** | 523.2b / 379.6b |
| `BastionMQ-512-Compact` | $(260, 260, 11, 24, 271)$ | 8,644 B / 64 B | **3,316 B** | **11,960 B** | 512.9b / 372.7b |

---

## 10. Dual Signatures (`BastionSig-512` & `BastionDualMQ-512`) & AEAD (`BastionAEAD-512` / `SIV`)

- **`BastionSig-512`** (`SLH-512` + `ZKP-SD-512`, 0% lattice): 64 B compact PK commit (**737 B** full PK), **132,837 B** signature (`133,574 B` self-contained envelope, `133,578 B` C99 `crypto_sign` wire with 4-byte length prefix).
- **`BastionDualMQ-512`** (`MQ-Tiny` + `ZKP-SD-512`, 0% lattice): 64 B compact PK commit (`389,473 B` full PK), **63,765 B** signature.
- **`BastionAEAD-512` & `BastionAEAD-512-SIV`:** 64 B key, 32 B nonce, 64 B CMT-4 key-committing tag/SIV, dual-family XOF keystream with constant-time tag verification.
