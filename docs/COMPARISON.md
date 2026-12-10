# BastionPQ-512 vs. Leading Post-Quantum & Classical Algorithms (`v8.0.0`)

All figures below are generated and asserted by [`analysis/security_estimator.py`](../analysis/security_estimator.py) and [`analysis/comparison_security_tests.py`](../analysis/comparison_security_tests.py) → [`analysis/threat_survival_matrix.json`](../analysis/threat_survival_matrix.json).

> **Trade-Off & Maturity Note:** Standardized NIST schemes (`ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA-256f`, `HQC-256`) are production-ready and extensively peer-reviewed. BastionPQ-512 v6 is an **experimental research prototype**: its standalone Cat-5+ `BastionZKP-SD-512` v6 (`36.0 KB` wire) is 27.9% smaller than `SLH-DSA-256f` (`49.9 KB` wire), its standalone full-QROM `BastionZKP-SD-512-Q256` v6 (`77.2 KB` wire, `364 ms`) clears the 10,000-year Solar Dyson Sphere bound by itself, and its dual-pillar schemes (`126.0 KB` Sig, `148.6 KB` KEM) trade larger wire sizes for assumption diversity, zero structured rings, and $\ge 256$-bit conservative quantum margins.

---

## 1. Assumption-Resilience & Solar Dyson Generic-Search Matrix

| Algorithm | Maturity | Lattice Classification | Shor | Structured Ring Break | Total Lattice Break | Single Hash Break | Clears $2^{238.7}$ 10ky Solar Dyson ML? *(generic search)* | Lean 4 Reductions | Criteria Met |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **RSA-1024 / 2048** | Legacy / Broken | Non-Lattice (Factoring) | ❌ | ✅ | ✅ | ✅ | ❌ | ❌ | 3/6 |
| **ECDSA P-256** | Legacy Standard | Non-Lattice (ECDLP) | ❌ | ✅ | ✅ | ❌ | ❌ | ❌ | 2/6 |
| **ML-KEM-1024** *(FIPS 203)* | NIST Standard | Structured-Ring Lattice | ✅ | ❌ | ❌ | ❌ | ❌ (`182.2b`) | ❌ | 1/6 |
| **ML-DSA-87** *(FIPS 204)* | NIST Standard | Structured-Ring Lattice | ✅ | ❌ | ❌ | ❌ | ❌ (`179.3b`) | ❌ | 1/6 |
| **FN-DSA-1024** *(Draft FIPS 206)* | NIST Selected | Structured-Ring Lattice | ✅ | ❌ | ❌ | ❌ | ❌ (`180.0b`) | ❌ | 1/6 |
| **SLH-DSA-256f** *(FIPS 205)* | NIST Standard | 100% Lattice-Free | ✅ | ✅ | ✅ | ❌ | ❌ (`128.0b`) | ❌ | 3/6 |
| **HQC-256** *(NIST R4)* | NIST Backup | 100% Lattice-Free | ✅ | ✅ | ✅ | ❌ | ❌ (`127.3b`) | ❌ | 3/6 |
| **FrodoKEM-1344** *(ISO/BSI)* | Conservative | Unstructured Lattice | ✅ | ✅ | ❌ | ❌ | ❌ (`194.0b`) | ❌ | 2/6 |
| **`BastionCode-512` v6** | Experimental | **100% Lattice-Free** | ✅ | ✅ | ✅ | ✅ | **✅ (`258.9b`)** | ✅ | **6/6** |
| **`BastionBIKE-512` v8** *(NEW!)* | Experimental | **100% Lattice-Free** *(QC-MDPC)* | ✅ | ✅ | ✅ | ✅ | **✅ (`258.3b`)** | ✅ | **6/6** |
| **`BastionKEM-512` v6** | Experimental | Lattice-Hedged Hybrid | ✅ | ✅ | ✅ | ✅ | **✅ (`258.9b`/`272.9b`)** | ✅ | **6/6** |
| **`BastionZKP-SD-512` v6** *(Cat 5+)* | Experimental | **100% Lattice-Free** | ✅ | ✅ | ✅ | ✅ | ❌ (`131.5b` QROM FS / `264.5b` Q ISD) | ✅ | 5/6 *(NIST L5+)* |
| **`BastionZKP-SD-512-Q256` v6** | Experimental | **100% Lattice-Free** | ✅ | ✅ | ✅ | ✅ | **✅ (`257.5b` QROM FS / `264.5b` Q ISD)** | ✅ | **6/6** |
| **`BastionMQ-512-Tiny` v8.1** *(NEW!)* | Experimental | **100% Lattice-Free** | ✅ | ✅ | ✅ | ✅ | **✅ (`373.6b`)** | ✅ | **6/6** |
| **`BastionMQ-512-Short` v8** | Experimental | **100% Lattice-Free** | ✅ | ✅ | ✅ | ✅ | **✅ (`372.7b`)** | ✅ | **6/6** |
| **`BastionMQ-512` v7** *(Balanced)* | Experimental | **100% Lattice-Free** | ✅ | ✅ | ✅ | ✅ | **✅ (`401.1b`)** | ✅ | **6/6** |
| **`BastionMQ-512-Compact` v8** *(NEW!)* | Experimental | **100% Lattice-Free** | ✅ | ✅ | ✅ | ✅ | **✅ (`374.5b`)** | ✅ | **6/6** |
| **`BastionSig-512` v6** | Experimental | **100% Lattice-Free** | ✅ | ✅ | ✅ | ✅ | **✅ (`256.0b`)** | ✅ | **6/6** |

---

## 2. Key Encapsulation Mechanisms (KEM) — Including Total Wire Cost

| Algorithm | Lattice Classification | Standard Classical / Quantum | Conservative Classical / Quantum | PK | SK | CT | **Total Wire (`PK + CT`)** | Shared Secret |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **ML-KEM-1024** *(FIPS 203)* | Structured-Ring Lattice | 256.4b / 232.7b *(128b SS)* | 256.4b / 182.2b (`0.2075β`) | 1,568 B | 3,168 B | 1,568 B | **3,136 B** | 32 B |
| **HQC-256** *(NIST R4)* | 100% Lattice-Free (QC-SD) | 262.4b / 131.2b | 254.5b / 127.3b *(DOOM)* | 7,245 B | 7,333 B | 14,421 B | **21,666 B** | 32 B |
| **FrodoKEM-1344** | Unstructured Lattice (LWE) | 272.4b / 247.2b *(128b SS)* | 272.4b / ~194b (`0.2075β`) | 21,520 B | 43,088 B | 21,632 B | **43,152 B** | 32 B |
| **Classic McEliece 6960119** | 100% Lattice-Free (Goppa) | ~260b / ~130–246b | ~250b / ~125b | 1,047,319 B | 13,948 B | 194 B | **1,047,513 B** | 32 B |
| **`BastionBIKE-512` v8** *(NEW!)* | **100% Lattice-Free (QC-MDPC BGF)** | 540.0b / 270.0b | **516.6b / 258.3b** *(DOOM+BJMM)* | **18,502 B** | 64 B | **`18,566 B`** | **`37,068 B`** *(smaller than FrodoKEM-1344!)* | 64 B |
| **`BastionCode-512` v6** | **100% Lattice-Free (QC-SD)** | 538.6b / 269.3b | **517.9b / 258.9b** *(DOOM+BJMM)* | 22,597 B | 64 B | 45,130 B | **67,727 B** | 64 B |
| **`BastionKEM-512` v6** | Lattice-Hedged Hybrid *(Code + 14b/14b Plain-LWE-1920)* | Code 538.6b / LWE 386.0b | Code **517.9b / 258.9b** + LWE **272.9b** *(Dual `0.2075β`)* | **76,421 B** | 64 B | **72,138 B** | **148,559 B** | 64 B |

---

## 3. Digital Signatures — Including Total Wire Cost

| Algorithm | Lattice Classification | Standard Classical / Quantum | Conservative Classical / Quantum | PK | SK | Signature | **Total Wire (`PK + Sig`)** |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **ECDSA P-256** | Non-Lattice (ECDLP) | 128b / 0b | 128b / 0b | 33 B | 32 B | 64 B | **97 B** |
| **FN-DSA / Falcon-1024** | Structured-Ring Lattice | ~256b / ~230b | ~256b / ~180b (`0.2075β`) | 1,793 B | 2,305 B | 1,280 B | **3,073 B** |
| **ML-DSA-87** *(FIPS 204)* | Structured-Ring Lattice | 252.3b / 229.0b | 252.3b / 179.3b (`0.2075β`) | 2,592 B | 4,896 B | 4,627 B | **7,219 B** |
| **FAEST-256s** *(NIST R3)* | 100% Lattice-Free (VOLEitH) | 256b / 128b | 256b / 128b | 64 B | 32 B | ~11,200 B | **~11,264 B** |
| **SLH-DSA-256s / 256f** *(FIPS 205)* | 100% Lattice-Free (Hash) | 256b / 128b | 256b / 128b | 64 B | 128 B | 29,792 / 49,856 B | **29,856 / 49,920 B** |
| **`BastionMQ-512-Tiny` v8.1** *(NEW!)* | **100% Lattice-Free** *(v=m=240, k=3)* | 638.0b / 422.0b | **516.6b / 373.6b** *(Direct TW)*; 616b KS | 64 B commit *(448,984 B full)* | 64 B | **`553 B`** *(2.31× < Falcon & 8.37× < ML-DSA-87!)* | **449,537 B** |
| **`BastionMQ-512-Short` v8** | **100% Lattice-Free** *(v=m=244)* | 632.2b / 422.0b | **512.9b / 372.7b** *(Direct TW)*; 844b KS | 64 B commit *(68,506 B full)* | 64 B | **`1,172 B`** *(< Falcon-1024 & 3.95× < ML-DSA-87)* | **69,678 B** |
| **`BastionMQ-512` v7** *(Balanced)* | **100% Lattice-Free** *(v=m=272)* | 589.8b / 424.9b | **556.0b / 401.1b** *(Direct TW)*; 1016b KS | 64 B commit *(23,320 B full)* | 64 B | **`2,384 B`** *(1.94× smaller than ML-DSA-87)* | **25,704 B** |
| **`BastionMQ-512-Compact` v8** *(NEW!)* | **100% Lattice-Free** *(v=m=260)* | 634.7b / 496.0b | **514.6b / 374.5b** *(Direct TW)*; 992b KS | 64 B commit *(10,204 B full)* | 64 B | **`3,192 B`** *(1.45× smaller than ML-DSA-87)* | **`13,396 B`** *(3.73× smaller wire than SLH-DSA-256f!)* |
| **`BastionZKP-SD-512` v6** *(Cat 5+)* | **100% Lattice-Free** *(VOLEitH+QS)* | 562.8b ISD / 263b FS | **263.0b C / 131.5b QROM** *(FS)*; **529b/264.5b** *(ISD)* | 637 B | 64 B | **35,369 B** | **36,006 B** |
| **`BastionZKP-SD-512-Q256` v6** | **100% Lattice-Free** *(VOLEitH $\mathbb{F}_{2^{520}}$)* | 562.8b ISD / 515b FS | **515.0b C / 257.5b QROM** *(FS)*; **529b/264.5b** *(ISD)* | 637 B | 64 B | **76,598 B** | **77,235 B** |
| **`BastionSLH-512` v6** | **100% Lattice-Free** *(WOTS+C / FORS+C)* | 512–516.0b / 256–258.0b | **512.0b / 256.0b** | 128 B | 64 B | **89,840 B** | **89,968 B** |
| **`BastionSig-512` v6** | **100% Lattice-Free** *(Dual SLH+VOLE)* | >512b / >256b | **512.0b / 256.0b** | 64 B commit *(765 B full)* | 64 B | **125,217 B** | **125,982 B** *(self-contained)* |

---

## 4. Full-Stack Component Mapping

| Traditional Primitive | BastionPQ-512 v6 Component | Profile Availability |
| :--- | :--- | :--- |
| RSA / ECDH / X25519 / ML-KEM | `BastionCode-512` (100% Lattice-Free) or `BastionKEM-512` (Hybrid) | `ZeroLattice` / `HybridDefenseInDepth` |
| ECDSA / Ed25519 / RSA / ML-DSA | `BastionZKP-SD-512` v6 (`34.5 KB` Cat 5+), `BastionZKP-SD-512-Q256` (`74.8 KB` 257.5b QROM), or dual `BastionSig-512` v6 (`122.3 KB`) | `ZeroLattice` (100% Lattice-Free) |
| AES-256-GCM / ChaCha20-Poly1305 | `BastionAEAD-512` (64 B key, 32 B nonce, 64 B tag) | `ZeroLattice` |
| SHA-256 / SHA-3 / BLAKE2 | `BastionHash-512` / `BastionHash-1024` (SHA3-512 + BLAKE3) | `ZeroLattice` |
| HKDF / HMAC / Argon2 | `BastionKDF-512` / `BastionMac-512` / `BastionPwkdf-512` | `ZeroLattice` |
| Signal Double Ratchet | `BastionRatchet-512` (forward secrecy + `BastionCode-512` re-key) | `ZeroLattice` |
| X.509 / OpenSSH Certs | `BastionCertificate` (64-bit Unix timestamps, Y2038/Y9999-safe) + PEM Armor | `ZeroLattice` |
| HSM Custody / Key Backups | `threshold` (Shamir $t$-of-$n$ over branchless CT $\mathbb{F}_{2^8}$) | `ZeroLattice` |
