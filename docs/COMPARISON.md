# BastionPQ-512 vs. Leading Post-Quantum & Classical Algorithms

## 1. Threat Survival Matrix (6 Catastrophic Scenarios)

Generated & verified by [`analysis/comparison_security_tests.py`](../analysis/comparison_security_tests.py) → [`analysis/threat_survival_matrix.json`](../analysis/threat_survival_matrix.json).

| Algorithm | Shor (Quantum) | Structured Ring Break | Total Lattice Break | Single Hash Break | 1,000-Yr Grover ($>2^{128}$) | 10,000-Yr Physical Limit | Lean 4 Proven | Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **RSA-1024 / RSA-2048** | ❌ | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | 3/6 |
| **ECDSA P-256** | ❌ | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | 2/6 |
| **ML-KEM-1024** *(FIPS 203)* | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | 1/6 |
| **ML-DSA-87** *(FIPS 204)* | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | 1/6 |
| **FN-DSA / Falcon-1024** *(FIPS 206)* | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | 1/6 |
| **SLH-DSA-256f** *(FIPS 205)* | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | 3/6 |
| **HQC-256** *(NIST R4)* | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | 3/6 |
| **FrodoKEM-1344** *(ISO/BSI)* | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | 2/6 |
| **`BastionCode-512`** *(0%-Lattice KEM)* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **6/6** |
| **`BastionKEM-512`** *(Dual-Pillar KEM)* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **6/6** |
| **`BastionSig-512`** *(0%-Lattice Dual Sig)* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **6/6** |

---

## 2. Key Encapsulation Mechanisms (KEM)

| Algorithm | Family / Standard | Structured Ring Risk | Classical Bits | Quantum Bits | Public Key | Secret Key | Ciphertext | Shared Secret |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **RSA-1024** | Factoring | Broken (Shor) | ~80 | **0** | 128 B | 600 B | 128 B | — |
| **RSA-2048** | Factoring | Broken (Shor) | ~112 | **0** | 256 B | 1,190 B | 256 B | — |
| **ML-KEM-1024** | NIST FIPS 203 (Module-LWE) | **Yes** (Cyclotomic) | 256.4 | 232.7 (128b SS) | 1,568 B | 3,168 B | 1,568 B | 32 B |
| **HQC-256** | NIST Round 4 (Code-Based) | None | 262.4 | 131.2 | 7,245 B | 32 B / 7,333 B | 14,421 B | 32 B |
| **FrodoKEM-1344** | ISO / BSI (Plain-LWE) | Unstructured Only | 272.4 | 247.2 (128b SS) | 21,520 B | 43,088 B | 21,632 B | 32 B |
| **Classic McEliece 6960119** | Goppa Code | None | ~260 | ~130–246 | 1,047,319 B | 13,948 B | 194 B | 32 B |
| **`BastionCode-512`** | **BastionPQ** (QC-SD + RS/RM) | **None (0% Lattice)** | **526.6** | **263.3** | 22,597 B | **64 B** | 45,130 B | **64 B** |
| **`BastionKEM-512`** | **BastionPQ** (Code + Plain-LWE) | **Zero Ring / Zero Dep.** | **434–526** | **263.3–394.3** | 88,197 B | **64 B** | 78,026 B | **64 B** |

---

## 3. Digital Signatures

| Algorithm | Family / Standard | Structured Ring Risk | Classical Bits | Quantum Bits | Public Key | Secret Key | Signature | Stateless |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **ECDSA P-256** | ECDLP | Broken (Shor) | 128 | **0** | 33 B | 32 B | 64 B | Yes |
| **ML-DSA-87** | NIST FIPS 204 (Module-LWE) | **Yes** (Cyclotomic) | 252.3 | 229.0 | 2,592 B | 4,896 B | 4,627 B | Yes |
| **FN-DSA / Falcon-1024** | NIST FIPS 206 (NTRU) | **Yes** (Cyclotomic) | ~256 | ~230 | 1,793 B | 2,305 B | ~1,280 B | Yes |
| **SLH-DSA-256s / 256f** | NIST FIPS 205 (Hash) | None | 256 | 128.0 | 64 B | 128 B | 29.8 / 49.9 KB | Yes |
| **FAEST-256s** | NIST Add. Sig R3 (MPCitH) | None | 256 | 128.0 | 64 B | 32 B | ~11.2 KB | Yes |
| **`BastionZKP-SD-512` v3** | **BastionPQ** (Hypercube-MPCitH) | **None (0% Lattice, CT)** | **543.1** | **271.5 / 275b ZKP** | 608 B | **64 B** | **71,692 B** | Yes |
| **`BastionSLH-512` v2** | **BastionPQ** (WOTS-32 Dual-Hash) | **None (0% Lattice)** | **512–514.7** | **256.0–257.4** | 128 B | **64 B** | **125,504 B** | Yes |
| **`BastionSig-512` v3** | **BastionPQ** (Dual Non-Lattice) | **None (2 Indep. Families)** | **>512** | **>256** | **64 B** / 736 B | **64 B** | **197,204 B** | Yes |

---

## 4. Full-Stack Legacy Replacement Matrix

| Legacy Primitive | BastionPQ-512 v3 Replacement | Quantum Security |
| :--- | :--- | :--- |
| RSA / ECDH / X25519 / ML-KEM | `BastionKEM-512` / `BastionCode-512` | $\ge 256$-bit (64 B shared secret) |
| ECDSA / Ed25519 / RSA / ML-DSA / Falcon | `BastionSig-512` (`SLH-512` + `ZKP-SD-512`) | $\ge 256$-bit (64 B compact PK/SK) |
| AES-256-GCM / ChaCha20-Poly1305 | `BastionAEAD-512` | 256-bit Grover (64 B key, 32 B nonce, 64 B tag) |
| SHA-256 / SHA-3 / BLAKE2 | `BastionHash-512` / `BastionHash-1024` | 256-bit Grover (dual SHA3 + BLAKE3) |
| HKDF / HMAC / Poly1305 | `BastionKDF-512` / `BastionMac-512` | 256-bit Grover (dual-family) |
| Argon2 / scrypt / PBKDF2 | `BastionPwkdf-512` | Memory-hard side-channel-safe mixing |
| Signal Double Ratchet / TLS 1.3 | `BastionRatchet-512` | Forward-secret + post-compromise PQ re-keying |
| X.509 / OpenSSH Certificates | `BastionCertificate` + `BastionArmor` | 64-bit timestamps valid through Year 12,026+ |
| HSM Custody / Key Backups | `threshold` ($t$-of-$n$ Shamir over CT $\mathbb{F}_{2^8}$) | Information-theoretic (unconditional) |
