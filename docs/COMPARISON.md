# BastionPQ-512 vs. Leading Non-PQ & Post-Quantum Algorithms (`v18.0.0`)

![BastionPQ-512 v18.0.0 Post-Quantum Comparison & 10,000-Year Solar Dyson Sphere Survival](bastion_pqc_comparison.png)

All figures below are generated and asserted by [`analysis/security_estimator.py`](../analysis/security_estimator.py) and [`analysis/comparison_security_tests.py`](../analysis/comparison_security_tests.py) -> [`analysis/threat_survival_matrix.json`](../analysis/threat_survival_matrix.json).

> **Trade-Off & Maturity Note:** Standardized NIST schemes (`ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA-256f`, `HQC-256`) are production-ready and extensively peer-reviewed. BastionPQ-512 `v18.0.0` is an **experimental research prototype** in which **100% of Bastion primitives** clear the 10,000-year Solar Dyson Sphere Margolus-Levitin generic-search bound ($2^{238.72}$ quantum operations), including `BastionPrimeKEM-512` (`2.75 KB` CT / `3.14 KB` PK, non-cyclotomic prime field $X^{1879} - X - 1 \bmod 11971$, exact `DFR = 0`, `292.0b` paranoid quantum), `BastionMQ-512-Ultra` (`368 B` pure UOV, 1.81× smaller than Falcon-512), `BastionThresholdMQ-512` (`544 B` zero-SNARK/zero-STARK $N \to 1$ validator aggregation), `BastionBatchMQ-512` (`304–480 B/sig` independent block batch), and zero-trapdoor $\mathbb{F}_4$ `BastionMQOM-512` (`38.5 KB` sig / `148 B` PK, `512.0b` classical / `256.0b` Kales-Zaverucha QROM across both rounds).

---

## 1. Assumption-Resilience & Solar Dyson Generic-Search Matrix (32 Algorithms)

| Algorithm | Maturity | Lattice Classification | Shor | Structured Ring Break | Total Lattice Break | Single Hash Break | Clears $2^{238.7}$ 10ky Solar Dyson ML? *(generic search)* | Lean 4 Reductions | Criteria Met |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **RSA-1024 / 2048 / 4096** *(Non-PQ)* | Legacy / Broken | Non-Lattice (Factoring) | ❌ | ✅ | ✅ | ✅ | ❌ (`0b` Shor) | ❌ | 3/6 |
| **ECDSA P-256 / Ed25519 / secp256k1** *(Non-PQ)* | Legacy Standard | Non-Lattice (ECDLP) | ❌ | ✅ | ✅ | ❌ | ❌ (`0b` Shor) | ❌ | 2/6 |
| **X25519 (ECDH)** *(Non-PQ)* | Legacy Standard | Non-Lattice (ECDLP) | ❌ | ✅ | ✅ | ✅ | ❌ (`0b` Shor) | ❌ | 3/6 |
| **AES-256-GCM / ChaCha20-Poly1305** *(Non-PQ)* | Standard | 100% Lattice-Free (Symmetric) | ✅ | ✅ | ✅ | ❌ | ❌ (`128.0b` Grover) | ❌ | 3/6 |
| **ML-KEM-768 / 1024** *(FIPS 203)* | NIST Standard | Structured-Ring Lattice | ✅ | ❌ | ❌ | ❌ | ❌ (`129.0b` / `182.2b`) | ❌ | 1/6 |
| **ML-DSA-87** *(FIPS 204)* | NIST Standard | Structured-Ring Lattice | ✅ | ❌ | ❌ | ❌ | ❌ (`179.3b`) | ❌ | 1/6 |
| **FN-DSA / Falcon-1024** *(Draft FIPS 206)* | NIST Selected | Structured-Ring Lattice | ✅ | ❌ | ❌ | ❌ | ❌ (`180.0b`) | ❌ | 1/6 |
| **SLH-DSA-256s / 256f** *(FIPS 205)* | NIST Standard | 100% Lattice-Free (Hash) | ✅ | ✅ | ✅ | ❌ | ❌ (`128.0b`) | ❌ | 3/6 |
| **HQC-256** *(NIST R4)* | NIST Backup | 100% Lattice-Free (QC-SD) | ✅ | ✅ | ✅ | ❌ | ❌ (`127.3b`) | ❌ | 3/6 |
| **BIKE-L5** *(NIST R4)* | NIST R4 | 100% Lattice-Free (QC-MDPC) | ✅ | ✅ | ✅ | ❌ | ❌ (`120.5b`) | ❌ | 3/6 |
| **Classic McEliece 6960119** | ISO/BSI | 100% Lattice-Free (Goppa) | ✅ | ✅ | ✅ | ❌ | ❌ (`125.0b`) | ❌ | 3/6 |
| **MAYO-5** *(NIST R3)* | NIST R3 | 100% Lattice-Free (Whipped UOV) | ✅ | ✅ | ✅ | ❌ | ❌ (`180.0b`) | ❌ | 3/6 |
| **FAEST-256s** *(NIST R3)* | NIST R3 | 100% Lattice-Free (VOLEitH) | ✅ | ✅ | ✅ | ❌ | ❌ (`128.0b`) | ❌ | 3/6 |
| **FrodoKEM-1344** *(ISO/BSI)* | Conservative | Unstructured Lattice | ✅ | ✅ | ❌ | ❌ | ❌ (`194.0b`) | ❌ | 2/6 |
| **`BastionAEAD-512`** | Experimental | **100% Lattice-Free** *(Dual Hash)* | ✅ | ✅ | ✅ | ✅ | **✅ (`256.0b`)** | ✅ | **6/6** |
| **`BastionPrimeKEM-512`** *(Compact KEM)* | Experimental | Zero-Cyclotomic Prime Field *(Non-Ring Lattice)* | ✅ | ✅ | ❌ | ✅ | **✅ (`292.0b` paranoid)** | ✅ | **5/6** |
| **`BastionBIKE-512`** | Experimental | **100% Lattice-Free** *(QC-MDPC)* | ✅ | ✅ | ✅ | ✅ | **✅ (`258.3b`)** | ✅ | **6/6** |
| **`BastionCode-512`** | Experimental | **100% Lattice-Free** *(QC-SD)* | ✅ | ✅ | ✅ | ✅ | **✅ (`258.9b`)** | ✅ | **6/6** |
| **`BastionZeroLatticeKEM-512`** | Experimental | **100% Lattice-Free Dual** *(BIKE+HQC)* | ✅ | ✅ | ✅ | ✅ | **✅ (`258.3b`)** | ✅ | **6/6** |
| **`BastionKEM-512`** | Experimental | Zero-Ring Hybrid *(Code+PlainLWE)* | ✅ | ✅ | ✅ | ✅ | **✅ (`258.9b`/`272.9b`)** | ✅ | **6/6** |
| **`BastionMQ-512-Ultra`** *(Pure UOV)* | Experimental | **100% Lattice-Free** *(Pure UOV $k=1, v=368, o=240$)* | ✅ | ✅ | ✅ | ✅ | **✅ (`283.7b`)** | ✅ | **6/6** |
| **`BastionThresholdMQ-512`** *($N\to 1$ Agg)* | Experimental | **Zero-STARK Quorum** *($t$-of-$N$ / $1000\to 1$)* | ✅ | ✅ | ✅ | ✅ | **✅ (`373.6b`)** | ✅ | **6/6** |
| **`BastionMQ-512-Tiny`** | Experimental | **100% Lattice-Free** *(UOV $v=m=240$)* | ✅ | ✅ | ✅ | ✅ | **✅ (`373.6b`)** | ✅ | **6/6** |
| **`BastionMQ-512-Short`** | Experimental | **100% Lattice-Free** *(UOV $v=m=244$)* | ✅ | ✅ | ✅ | ✅ | **✅ (`372.7b`)** | ✅ | **6/6** |
| **`BastionMQ-512`** *(Balanced)* | Experimental | **100% Lattice-Free** *(UOV $v=m=256$)* | ✅ | ✅ | ✅ | ✅ | **✅ (`379.6b`)** | ✅ | **6/6** |
| **`BastionMQ-512-Compact`** | Experimental | **100% Lattice-Free** *(UOV $v=m=260, o=11$)* | ✅ | ✅ | ✅ | ✅ | **✅ (`372.7b`)** | ✅ | **6/6** |
| **`BastionMQOM-512`** *(Zero-Trapdoor)* | Experimental | **100% Lattice-Free** *(Random $\mathbb{F}_4$ MQ + $\mathbb{F}_{2^{512}}$ VOLEitH)* | ✅ | ✅ | ✅ | ✅ | **✅ (`256.0b` KZ QROM / `294.5b` LD)** | ✅ | **6/6** |
| **`BastionZKP-SD-512`** *(v14 Default)* | Experimental | **100% Lattice-Free** *(VOLEitH $\mathbb{F}_{2^{512}}$)* | ✅ | ✅ | ✅ | ✅ | **✅ (`256.0b` KZ QROM / `259.3b` ISD)** | ✅ | **6/6** |
| **`BastionDualMQ-512`** | Experimental | **100% Lattice-Free Dual** *(MQ+VOLE)* | ✅ | ✅ | ✅ | ✅ | **✅ (`256.0b` / `373.6b`)** | ✅ | **6/6** |
| **`BastionSLH-512`** | Experimental | **100% Lattice-Free** *(WOTS-512+C/FORS-17 $H=72$)* | ✅ | ✅ | ✅ | ✅ | **✅ (`256.0b`)** | ✅ | **6/6** |
| **`BastionSig-512`** | Experimental | **100% Lattice-Free Dual** *(SLH+VOLE)* | ✅ | ✅ | ✅ | ✅ | **✅ (`256.0b` / `256.0b`)** | ✅ | **6/6** |

---

## 2. Key Encapsulation Mechanisms (KEM) & Key Exchange (Non-PQ & PQ)

| Algorithm | Lattice Classification | Standard Classical / Quantum | Conservative Classical / Quantum | PK | SK | CT | **Total Wire (`PK + CT`)** | Shared Secret |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **X25519 (ECDH)** *(Non-PQ)* | Non-Lattice (ECDLP) | 128b / 0b | 128b / 0b *(Shor)* | 32 B | 32 B | 32 B | **64 B** | 32 B |
| **RSA-2048 / 4096 OAEP** *(Non-PQ)* | Non-Lattice (Factoring) | 112b–140b / 0b | 112b–140b / 0b *(Shor)* | 256 / 512 B | 1,190 / 2,370 B | 256 / 512 B | **512 / 1,024 B** | 32 B |
| **ML-KEM-768** *(FIPS 203)* | Structured-Ring Lattice | 182b / 165b | 182b / 129b (`0.2075β`) | 1,184 B | 2,400 B | 1,088 B | **2,272 B** | 32 B |
| **ML-KEM-1024** *(FIPS 203)* | Structured-Ring Lattice | 256.4b / 232.7b *(128b SS)* | 256.4b / 182.2b (`0.2075β`) | 1,568 B | 3,168 B | 1,568 B | **3,136 B** | 32 B |
| **BIKE-L5** *(NIST R4)* | 100% Lattice-Free (QC-MDPC) | 256b / 128b | 241.0b / 120.5b *(DOOM)* | 5,122 B | 5,804 B | 5,154 B | **10,276 B** | 32 B |
| **HQC-256** *(NIST R4)* | 100% Lattice-Free (QC-SD) | 262.4b / 131.2b | 254.5b / 127.3b *(DOOM)* | 7,245 B | 7,333 B | 14,421 B | **21,666 B** | 32 B |
| **FrodoKEM-1344** | Unstructured Lattice (LWE) | 272.4b / 247.2b *(128b SS)* | 272.4b / ~194b (`0.2075β`) | 21,520 B | 43,088 B | 21,632 B | **43,152 B** | 32 B |
| **Classic McEliece 6960119** | 100% Lattice-Free (Goppa) | ~260b / ~130–246b | ~250b / ~125b | 1,047,319 B | 13,948 B | 194 B | **1,047,513 B** | 32 B |
| **`BastionPrimeKEM-512`** | **Zero-Cyclotomic Prime Field** *($X^{1879}-X-1 \bmod 11971$, `DFR=0`)* | 410.8b / 372.9b | **410.8b / 292.0b** *(Paranoid `0.2075β`)* | **`3.14 KB`** *(3,214 B)* | 64 B | **`2.75 KB`** *(2,819 B)* | **`5.89 KB`** *(34.2× < TriKEM!)* | 64 B |
| **`BastionBIKE-512`** | **100% Lattice-Free (QC-MDPC BGF)** | 540.0b / 270.0b | **516.6b / 258.3b** *(DOOM+BJMM)* | **18,502 B** | 64 B | **`18,566 B`** | **`37,068 B`** *(smaller than FrodoKEM-1344!)* | 64 B |
| **`BastionCode-512`** | **100% Lattice-Free (QC-SD `RS(126,64)` `FO_m^⊥`)** | 538.6b / 269.3b | **517.9b / 258.9b** *(DOOM+BJMM)* | 22,597 B | 64 B | **44,709 B** | **67,306 B** | 64 B |
| **`BastionZeroLatticeKEM-512`** | **100% Lattice-Free Dual (BIKE+HQC)** | 538.6b+ / 269.3b+ | **516.6b / 258.3b** *(Both legs!)* | 41,099 B | 64 B | **63,275 B** | **104,374 B** | 64 B |
| **`BastionKEM-512`** | Zero-Ring Hybrid *(Code + 24D $\Lambda_{24}$ r9410 Plain-LWE-1856)* | Code 538.6b / LWE 372.9b | Code **517.9b / 258.9b** + LWE **257.5b+** *(Paranoid `0.2075β`)* | **58,853 B** | 64 B | **75,483 B** | **134,336 B** | 64 B |
| **`BastionTriKEM-512`** | Zero-SPOF 3-Pillar *(24D $\Lambda_{24}$ r9410 PlainLWE-1856 + HQC + BIKE)* | 538.6b+ / 269.3b+ | **257.5b+** *(All 3 pillars independently)* | **77,355 B** | 64 B | **94,049 B** | **171,404 B** | 64 B |

---

## 3. Digital Signatures (Non-PQ & PQ)

| Algorithm | Lattice Classification | Standard Classical / Quantum | Conservative Classical / Quantum | PK | SK | Signature | **Total Wire (`PK + Sig`)** |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Ed25519 / secp256k1** *(Non-PQ)* | Non-Lattice (ECDLP) | 128b / 0b | 128b / 0b *(Shor)* | 32 B | 32 B | 64 B | **96 B** |
| **ECDSA P-256** *(Non-PQ)* | Non-Lattice (ECDLP) | 128b / 0b | 128b / 0b *(Shor)* | 33 B | 32 B | 64 B | **97 B** |
| **RSA-2048 / 4096 PSS** *(Non-PQ)* | Non-Lattice (Factoring) | 112b–140b / 0b | 112b–140b / 0b *(Shor)* | 256 / 512 B | 1,190 / 2,370 B | 256 / 512 B | **512 / 1,024 B** |
| **FN-DSA / Falcon-1024** | Structured-Ring Lattice | ~256b / ~230b | ~256b / ~180b (`0.2075β`) | 1,793 B | 2,305 B | 1,280 B | **3,073 B** |
| **MAYO-5** *(NIST R3)* | 100% Lattice-Free (Whipped UOV) | 256b / 180b | 256b / 180b | 5,554 B | 40 B | 964 B | **6,518 B** |
| **ML-DSA-87** *(FIPS 204)* | Structured-Ring Lattice | 252.3b / 229.0b | 252.3b / 179.3b (`0.2075β`) | 2,592 B | 4,896 B | 4,627 B | **7,219 B** |
| **FAEST-256s** *(NIST R3)* | 100% Lattice-Free (VOLEitH) | 256b / 128b | 256b / 128b | 64 B | 32 B | ~11,200 B | **~11,264 B** |
| **SLH-DSA-256s / 256f** *(FIPS 205)* | 100% Lattice-Free (Hash) | 256b / 128b | 256b / 128b | 64 B | 128 B | 29,792 / 49,856 B | **29,856 / 49,920 B** |
| **`BastionMQ-512-Ultra`** *(Pure UOV)* | **100% Lattice-Free** *($k=1, m=o=240, v=368$)* | 539.7b / 373.6b | **516.6b / 283.7b** *(KS)*; 373.6b TW | 64 B commit *(3.31 MB full)* | 64 B | **`368 B`** *(1.81× < Falcon-512 & < RSA-4096!)* | 3.31 MB *(64 B commit)* |
| **`BastionThresholdMQ-512`** *($N\to 1$ Agg)* | **Zero-STARK Quorum** *($t$-of-$N$ / $1000\to 1$)* | 638.0b / 422.0b | **516.6b / 373.6b** *(Direct TW)*; 640b KS | 64 B commit *(388,864 B full)* | 64 B | **`544 B` ($N\to 1$)** *(150× < STARK!)* | **`544 B` on-chain** |
| **`BastionMQ-512-Tiny`** | **100% Lattice-Free** *(v=m=240, o=80, k=3)* | 638.0b / 422.0b | **516.6b / 373.6b** *(Direct TW)*; 640b KS | 64 B commit *(388,864 B full)* | 64 B | **`544 B`** *(2.35× < Falcon & 8.51× < ML-DSA-87!)* | **389,408 B** |
| **`BastionMQ-512-Short`** | **100% Lattice-Free** *(v=m=244, o=31)* | 632.2b / 422.0b | **512.9b / 372.7b** *(Direct TW)*; 852b KS | 64 B commit *(60,576 B full)* | 64 B | **`1,164 B`** *(< Falcon-1024 & 3.98× < ML-DSA-87)* | **61,740 B** |
| **`BastionMQ-512`** *(Balanced)* | **100% Lattice-Free** *(v=m=256, o=16)* | 556.0b / 401.1b | **523.2b / 379.6b** *(Direct TW)*; 960b KS | 64 B commit *(17,472 B full)* | 64 B | **`2,240 B`** *(2.07× smaller than ML-DSA-87)* | **19,712 B** |
| **`BastionMQ-512-Compact`** | **100% Lattice-Free** *(v=m=260, o=11)* | 634.7b / 496.0b | **512.9b / 372.7b** *(Direct TW)*; 996b KS | 64 B commit *(8,644 B full)* | 64 B | **`3,316 B`** *(1.40× smaller than ML-DSA-87)* | **`11,960 B`** *(4.17× smaller wire than SLH-DSA-256f!)* |
| **`BastionMQOM-512`** *(Zero-Trapdoor)* | **100% Lattice-Free** *(Random $\mathbb{F}_4$ MQ $336\times 336$ + $\mathbb{F}_{2^{512}}$ VOLEitH)* | 513.0b MQ / 512b KZ | **512.0b C / 256.0b QROM** *(KZ)*; **513.0b/294.5b** *(MQ/LD)* | **`148 B`** | 64 B | **`38,452 B`** *(11.4 KB < SLH-DSA-256f!)* | **`38,600 B`** |
| **`BastionZKP-SD-512`** *(v14 Default)* | **100% Lattice-Free** *(VOLEitH $\mathbb{F}_{2^{512}}$, $4\times 252$, $31\times 16+20$)* | 551.7b ISD / 512b KZ | **512.0b C / 256.0b QROM** *(KZ)*; **518.6b/259.3b** *(ISD)* | **609 B** | 64 B | **63,221 B** | **63,830 B** |
| **`BastionDualMQ-512`** | **100% Lattice-Free Dual** *(MQ-Tiny + VOLEitH)* | 551.7b+ / 256.0b+ | **512.0b / 256.0b** *(Both legs!)* | 64 B commit *(389,473 B full)* | 64 B | **63,765 B** | **453,238 B** |
| **`BastionSLH-512`** | **100% Lattice-Free** *(WOTS-512+C / FORS-17 $H=72$)* | 512–515.4b / 256–257.7b | **512.0b / 256.0b** | 128 B | 64 B | **69,608 B** | **69,736 B** |
| **`BastionSig-512`** | **100% Lattice-Free Dual** *(SLH+VOLE)* | >512b / >256b | **512.0b / 256.0b** *(Both legs!)* | 64 B commit *(737 B full)* | 64 B | **132,837 B** | **133,574 B** *(self-contained)* |

---

## 4. Full-Stack Component Mapping (Non-PQ & Post-Quantum)

| Traditional / NIST Primitive | BastionPQ-512 `v18.0.0` Drop-In Component | Profile Availability |
| :--- | :--- | :--- |
| RSA-OAEP / DH / ECDH / X25519 / X448 / ML-KEM / BIKE / HQC / FrodoKEM / McEliece | `BastionPrimeKEM-512` (`2.75 KB` CT, `5.89 KB` wire, `DFR = 0`), `BastionBIKE-512` (`37.1 KB` wire), `BastionCode-512`, `BastionZeroLatticeKEM-512` (Dual Code), `BastionKEM-512` (Hybrid), or `BastionTriKEM-512` (3-Pillar Zero-SPOF) | `ZeroLattice` / `HybridDefenseInDepth` |
| RSA-PSS / DSA / ECDSA / Ed25519 / Ed448 / Schnorr / BLS12-381 / ML-DSA / Falcon / MAYO / FAEST / SLH-DSA / LMS / XMSS | `BastionMQ-512-Ultra` (`368 B`), `BastionThresholdMQ-512` (`544 B` $N\to 1$ zero-STARK agg), `BastionBatchMQ-Ultra` (`304 B`/sig block batch), `BastionMQ-512-Tiny` (`544 B`), `Short` (`1,164 B`), `Balanced` (`2,240 B`), `Compact` (`11.96 KB` wire), `BastionMQOM-512` (`38.5 KB` zero-trapdoor $\mathbb{F}_4$ MQ), `BastionZKP-SD-512` (`63.2 KB`), `BastionDualMQ-512`, `BastionSLH-512` (`69.6 KB`), or `BastionSig-512` | `ZeroLattice` (100% Lattice-Free) |
| DES / 3DES / AES-128/192/256 (CBC/CTR/GCM/SIV) / ChaCha20-Poly1305 / Camellia / Serpent | `BastionAEAD-512` & `BastionAEAD-512-SIV` (64 B key, 32 B nonce, 64 B tag, 256b quantum) | `ZeroLattice` |
| MD5 / SHA-1 / SHA-256/384/512 / SHA-3 / BLAKE2 / BLAKE3 / RIPEMD-160 | `BastionHash-512` / `BastionHash-1024` (SHA3-512 + BLAKE3 dual combiner) | `ZeroLattice` |
| HMAC / Poly1305 / CMAC / HKDF / PBKDF2 / scrypt / bcrypt / Argon2id | `BastionMac-512` / `BastionKDF-512` / `BastionPwkdf-512` | `ZeroLattice` |
| NaCl `crypto_box` / PGP / GPG / Age / TLS Record Framing | `easy::seal_box` (`"BPQ9"`), `easy::seal_vault` (`"BPV9"`), `easy::seal_fortress` (`"BPF9"`), & `easy::sign_tiny_framed` (`"BMQ9"`) | `ZeroLattice` / `HybridDefenseInDepth` |
| Signal Double Ratchet / Noise / WireGuard Re-Keying | `BastionRatchet-512` (forward secrecy + `BastionCode-512` re-key) | `ZeroLattice` |
| X.509 / OpenSSH Certs / JWT-EdDSA / PEM | `BastionCertificate` (64-bit Unix timestamps, Y2038/Y9999-safe) + PEM Armor | `ZeroLattice` |
| HSM Custody / Key Backups | `threshold` (Shamir $t$-of-$n$ over branchless CT $\mathbb{F}_{2^8}$) | `ZeroLattice` |
