# BastionPQ-512 vs. Leading Post-Quantum & Classical Algorithms

All figures below are generated and asserted by [`analysis/security_estimator.py`](../analysis/security_estimator.py) and [`analysis/comparison_security_tests.py`](../analysis/comparison_security_tests.py) → [`analysis/threat_survival_matrix.json`](../analysis/threat_survival_matrix.json).

> **Trade-Off & Maturity Note:** Standardized NIST schemes (`ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA-256f`, `HQC-256`) are production-ready, thoroughly peer-reviewed, and **much more bandwidth-efficient** than BastionPQ-512. BastionPQ-512 is an **experimental research prototype** exploring larger wire sizes (~57–170 KB) in exchange for higher conservative asymptotic margins, zero structured cyclotomic rings, dual-family combiners, and Lean-4-checked reductions.

---

## 1. Assumption-Resilience Matrix

| Algorithm | Maturity | Lattice Classification | Shor | Structured Ring Break | Total Lattice Break | Single Hash Break | $>2^{256}$ Grover Margin | Lean 4 Reductions | Criteria Met |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **RSA-1024 / 2048** | Legacy / Broken | Non-Lattice (Factoring) | ❌ | ✅ | ✅ | ✅ | ❌ | ❌ | 3/6 |
| **ECDSA P-256** | Legacy Standard | Non-Lattice (ECDLP) | ❌ | ✅ | ✅ | ❌ | ❌ | ❌ | 2/6 |
| **ML-KEM-1024** *(FIPS 203)* | NIST Standard | Structured-Ring Lattice | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | 1/6 |
| **ML-DSA-87** *(FIPS 204)* | NIST Standard | Structured-Ring Lattice | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | 1/6 |
| **FN-DSA-1024** *(Draft FIPS 206)* | NIST Selected | Structured-Ring Lattice | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | 1/6 |
| **SLH-DSA-256f** *(FIPS 205)* | NIST Standard | 100% Lattice-Free | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | 3/6 |
| **HQC-256** *(NIST R4)* | NIST Backup | 100% Lattice-Free | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | 3/6 |
| **FrodoKEM-1344** *(ISO/BSI)* | Conservative | Unstructured Lattice | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | 2/6 |
| **`BastionCode-512`** | Experimental | **100% Lattice-Free** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **6/6** |
| **`BastionKEM-512`** | Experimental | Lattice-Hedged Hybrid | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **6/6** |
| **`BastionZKP-SD-512` v4** | Experimental | **100% Lattice-Free** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **6/6** |
| **`BastionSig-512` v4** | Experimental | **100% Lattice-Free** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **6/6** |

---

## 2. Key Encapsulation Mechanisms (KEM) — Including Total Wire Cost

Conservative bounds apply DOOM ($-\frac{1}{2}\log_2 p$) + sub-linear BJMM margins to QC-SD schemes, and the paranoid `0.2075·β` quantum-walk lower bound alongside `0.265·β` to LWE schemes.

| Algorithm | Lattice Classification | Standard Classical / Quantum | Conservative Classical / Quantum | PK | SK | CT | **Total Wire (`PK + CT`)** | Shared Secret |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **ML-KEM-1024** *(FIPS 203)* | Structured-Ring Lattice | 256.4b / 232.7b *(128b SS)* | 256.4b / 182.2b (`0.2075β`) | 1,568 B | 3,168 B | 1,568 B | **3,136 B** | 32 B |
| **HQC-256** *(NIST R4)* | 100% Lattice-Free (QC-SD) | 262.4b / 131.2b | 254.5b / 127.3b *(DOOM)* | 7,245 B | 7,333 B | 14,421 B | **21,666 B** | 32 B |
| **FrodoKEM-1344** | Unstructured Lattice (LWE) | 272.4b / 247.2b *(128b SS)* | 272.4b / ~194b (`0.2075β`) | 21,520 B | 43,088 B | 21,632 B | **43,152 B** | 32 B |
| **Classic McEliece 6960119** | 100% Lattice-Free (Goppa) | ~260b / ~130–246b | ~250b / ~125b | 1,047,319 B | 13,948 B | 194 B | **1,047,513 B** | 32 B |
| **`BastionCode-512`** | **100% Lattice-Free (QC-SD)** | 526.6b / 263.3b | **505.8b / 252.9b** *(DOOM+BJMM)* | 22,597 B | 64 B | 45,130 B | **67,727 B** | 64 B |
| **`BastionKEM-512`** | Lattice-Hedged Hybrid *(QC-SD + Plain-LWE)* | Code 526.6b / LWE 434.5b | Code **505.8b / 252.9b** + LWE **308.8b** (`0.2075β`) | 88,197 B | 64 B | 78,026 B | **166,223 B** | 64 B |

---

## 3. Digital Signatures — Including Total Wire Cost

| Algorithm | Lattice Classification | Standard Classical / Quantum | Conservative Classical / Quantum | PK | SK | Signature | **Total Wire (`PK + Sig`)** |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **ECDSA P-256** | Non-Lattice (ECDLP) | 128b / 0b | 128b / 0b | 33 B | 32 B | 64 B | **97 B** |
| **FN-DSA / Falcon-1024** | Structured-Ring Lattice | ~256b / ~230b | ~256b / ~180b (`0.2075β`) | 1,793 B | 2,305 B | 1,280 B | **3,073 B** |
| **ML-DSA-87** *(FIPS 204)* | Structured-Ring Lattice | 252.3b / 229.0b | 252.3b / 179.3b (`0.2075β`) | 2,592 B | 4,896 B | 4,627 B | **7,219 B** |
| **FAEST-256s** *(NIST R3)* | 100% Lattice-Free (VOLEitH) | 256b / 128b | 256b / 128b | 64 B | 32 B | ~11,200 B | **~11,264 B** |
| **SLH-DSA-256s / 256f** *(FIPS 205)* | 100% Lattice-Free (Hash) | 256b / 128b | 256b / 128b | 64 B | 128 B | 29,792 / 49,856 B | **29,856 / 49,920 B** |
| **`BastionZKP-SD-512` v4** | **100% Lattice-Free** *(5-Block $\mathbb{F}_{2^8}$)* | 555.1b / 277.5b *(Reg-Peters)* | **527.3b / 263.7b** *(Reg-BJMM)*, $2^{-273.3}$ ZKP | 664 B | 64 B | **56,392 B** | **57,056 B** |
| **`BastionSLH-512` v4** | **100% Lattice-Free** *(WOTS-64 Dual-Hash)* | 512–514.7b / 256–257.4b | **512.0b / 256.0b** | 128 B | 64 B | **112,448 B** | **112,576 B** |
| **`BastionSig-512` v4** | **100% Lattice-Free** *(Dual SLH+ZKP)* | >512b / >256b | **512.0b / 256.0b** | 64 B commit *(792 B full)* | 64 B | **168,848 B** | **169,640 B** *(self-contained)* |

---

## 4. Full-Stack Component Mapping

| Traditional Primitive | BastionPQ-512 v4 Component | Profile Availability |
| :--- | :--- | :--- |
| RSA / ECDH / X25519 / ML-KEM | `BastionCode-512` (100% Lattice-Free) or `BastionKEM-512` (Hybrid) | `ZeroLattice` / `HybridDefenseInDepth` |
| ECDSA / Ed25519 / RSA / ML-DSA | `BastionSig-512` (`BastionSLH-512` + `BastionZKP-SD-512`) | `ZeroLattice` (100% Lattice-Free) |
| AES-256-GCM / ChaCha20-Poly1305 | `BastionAEAD-512` (64 B key, 32 B nonce, 64 B tag) | `ZeroLattice` |
| SHA-256 / SHA-3 / BLAKE2 | `BastionHash-512` / `BastionHash-1024` (SHA3-512 + BLAKE3) | `ZeroLattice` |
| HKDF / HMAC / Argon2 | `BastionKDF-512` / `BastionMac-512` / `BastionPwkdf-512` | `ZeroLattice` |
| Signal Double Ratchet | `BastionRatchet-512` (forward secrecy + `BastionCode-512` re-key) | `ZeroLattice` |
| X.509 / OpenSSH Certs | `BastionCertificate` (64-bit Unix timestamps, Y2038/Y9999-safe) + PEM Armor | `ZeroLattice` |
| HSM Custody / Key Backups | `threshold` (Shamir $t$-of-$n$ over branchless CT $\mathbb{F}_{2^8}$) | `ZeroLattice` |
