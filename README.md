# BastionPQ-512

**Experimental Zero-Structured-Ring Post-Quantum Cryptographic Research Suite (v9.0.0)**

[![CI](https://github.com/metaspartan/bastion/actions/workflows/ci.yml/badge.svg)](https://github.com/metaspartan/bastion/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status: Experimental Research Prototype](https://img.shields.io/badge/Status-Experimental%20Research%20Prototype-yellow.svg)](#status--caveats)
[![Formal Proofs: Lean 4](https://img.shields.io/badge/Lean%204.36-12%20Modules%20%7C%200%20sorry%20%7C%20Rust%20Cross--Verified-brightgreen.svg)](docs/FORMAL_PROOFS.md)
[![Constant-Time Audit: dudect](https://img.shields.io/badge/dudect%20Timing-10%20Primitives%20%7C%20max%20%7Ct%7C%20%3D%203.36%20%3C%204.5-brightgreen.svg)](#side-channel--formal-verification-scope)
[![Rust Crypto Deps: Zero](https://img.shields.io/badge/Crypto%20Deps-Zero-success.svg)](crates/bastion-pq/Cargo.toml)

> **Status & Scientific Caveats:** BastionPQ-512 is a single-author **experimental research prototype** — **not production-audited cryptography**. Its novel **VOLE-in-the-Head + QuickSilver** signatures (`BastionZKP-SD-512` `34.5 KB` / `BastionZKP-SD-512-Q256` `74.8 KB`) and custom parameters have not undergone independent third-party cryptanalysis. Its Kardashev-II Solar Dyson Sphere physics bounds ($2^{238.72}$ Margolus-Levitin quantum ops / $2^{201.53}$ Landauer erasures over 10,000 years) strictly bound *generic/unstructured search*; structural algebraic cryptanalysis and microarchitectural side channels remain the primary real-world risks.

---

## v9.0.0 Frontier Breakthroughs

0. **NEW Dual-Paradigm 100% Lattice-Free Hedging, Batch MQ Verification, & 12th Lean 4 Number-Theory Module (GRH / Artin Primitive-Root Certificates):**
   - **`BastionZeroLatticeKEM-512` (`dual_code_kem.rs`, `41,099 B` PK / `63,696 B` CT / `104,795 B` wire):** Combines **two independent 100% lattice-free decoding paradigms** (`BastionBIKE-512` sparse QC-MDPC BGF + `BastionCode-512` dense HQC RS+RM Hadamard) via our Lean-4-proven bijective XOR + transcript-bound combiner inside the strictly `--no-default-features` (`ZeroLattice`) profile (`43.8 KB` smaller than `BastionKEM-512`, both legs clearing `>=258.3b` quantum DOOM+BJMM).
   - **`BastionDualMQ-512` (`dual_mq_sig.rs`, `77,151 B` sig, `64 B` SK / `64 B` committed PK):** Transcript-bound dual-family 100% lattice-free signature hedging **`BastionMQ-512-Tiny` (`553 B` Whipped-UOV)** with **`BastionZKP-SD-512-Q256` (`76,598 B` VOLEitH+QuickSilver SD)** (`48.1 KB` smaller and `6×` faster to sign than `BastionSig-512`, surviving a complete break of either Multivariate Quadratic OR Syndrome Decoding!).
   - **Single-Pass MQ Batch Verification (`mq_sig::verify_batch`):** Expands $P_1, P_2$ once across $N$ signatures from the same signer, accelerating `BastionMQ-512-Tiny` (`553 B` sig) verification to **`6.22 ms/sig`** (`1.92×` faster on 8-sig batches, zero soundness loss).
   - **12th Lean 4 Module ([`NumberTheory.lean`](proofs/BastionProofs/NumberTheory.lean), 33/33 Lake jobs, 0 `sorry`):** Machine-checks Pratt primality and Artin primitive-root-2 certificates for BOTH `r = 148,013` (`BastionBIKE-512`) and `p = 180,259` (`BastionCode-512`), proving $\Phi_{148013}(X)$ and $\Phi_{180259}(X)$ are unconditionally irreducible over $\mathbb{F}_2$ (zero subfield / weak-ideal attacks). Connected to Levent Alpöge's Nov 2026 Lean-verified proof of the Generalized Riemann Hypothesis (GRH) for Dirichlet $L$-functions, which renders Hooley's (1967) Artin primitive-root density ($A \approx 37.395\%$) and Miller's (1976) deterministic polynomial-time primality test unconditional for scaling BastionPQ to any future bit-length.
1. **`BastionMQ-512-Tiny` (`553 B` / `0.54 KB` Signature: `2.31×` Smaller Than `Falcon-1024`, `8.37×` Smaller Than `ML-DSA-87`, Fits Single 576 B IPv4 MTU!):**
   - Extends the 100% lattice-free bit-sliced Whipped-UOV engine with **branchless constant-time Gauss-Jordan RREF elimination** across four Pareto-optimal profiles (every profile enforcing $v = n - o = m$ against Furue-Ikematsu Rectangular MinRank and $n/o \ge 3.79 > 3$):
     - **`BastionMQ-512-Tiny` (`m=v=240, o=86, k=3, n=326`):** **`553 B` signature** (**2.31× smaller than `FN-DSA/Falcon-1024`**, **8.37× smaller than `ML-DSA-87`**, **90.2× smaller than `SLH-DSA-256f`**, fitting inside a single 576 B IPv4 minimum MTU packet), `64 B` SK / committed PK (`448,984 B` full PK), **`16.6 ms` Sign / `13.6 ms` Verify**, **`516.6b` C / `373.6b` Q** Direct XL-Wiedemann (`616b` KS).
     - **`BastionMQ-512-Short` (`m=v=244, o=33, k=8, n=277`):** **`1,172 B` signature** (< `Falcon-1024`, **3.95× smaller than `ML-DSA-87`**), `68,506 B` full PK, **`15.1 ms` Sign / `10.2 ms` Verify**, **`512.9b` C / `372.7b` Q** (`844b` KS).
     - **`BastionMQ-512` Balanced (`m=v=272, o=18, k=16, n=290`):** **`2,384 B` signature** (`1.94×` smaller than `ML-DSA-87`), `23,320 B` full PK, **`556.0b` C / `401.1b` Q**.
     - **`BastionMQ-512-Compact` (`m=v=260, o=12, k=23, n=272`):** **`10,204 B` full PK + `3,192 B` sig = `13,396 B` total wire** (`3.73×` smaller wire than `SLH-DSA-256f`, sig `1.45×` smaller than `ML-DSA-87`), **`514.6b` C / `374.5b` Q**.
   - **NEW `BastionBIKE-512` (`18,502 B` PK / `18,566 B` CT / `37,068 B` Total Wire, 100% Lattice-Free QC-MDPC KEM):** Instantiates QC-MDPC over $\mathbb{F}_2[X]/(X^{148013}-1)$ (verified primitive root `2`, irreducible $\Phi_r(X)$) with constant-time Itoh-Tsujii inversion, 7-round bit-sliced constant-time Black-Gray-Flip (BGF) decoding, and FO implicit rejection (`t = -0.344` on `dudect`, **`516.6b` C / `258.3b` Q DOOM+BJMM**). **`45.3%` smaller total wire than `BastionCode-512`**, **`2.43×` smaller CT**, and **smaller than `FrodoKEM-1344` (`43.2 KB`)** at +64 bits higher quantum security.
   - Proven in **11 Lean 4.36.0 modules (`31/31` Lake jobs, `0 sorry`)** adding [`QcMdpcBike.lean`](proofs/BastionProofs/QcMdpcBike.lean) and exported in the C99 ABI (`bastion_mq512_short_*`, `bastion_mq512_compact_*`, `bastion_bike512_*`). *(Honest caveat: MQ trapdoors carry richer algebraic structure than hash-only `BastionSLH-512`; use `BastionSig-512` when maximal assumption conservatism outweighs signature size.)*
1. **Standalone Full 257.5-Bit QROM Lattice-Free Signature (`BastionZKP-SD-512-Q256`, `76,598 B` / `74.80 KB`, `331 ms` sign / `312 ms` verify):**
   - Uses **VOLE-in-the-Head + QuickSilver** over the Rabin-verified irreducible 520-bit extension field $\mathbb{F}_{2^{520}} = \mathbb{F}_{2^8}[Y]/(Y^{65} + Y^3 + \text{0x4B})$ with 42 depth-12 GGM trees + 12-bit Fiat-Shamir grinding (`42 × 12 + 12 = 516` bits) on the **exact same 637 B PK / 64 B SK** as `BastionZKP-SD-512`.
   - Achieves **515.0b classical / 257.5b QROM** Fiat-Shamir soundness + **529.0b classical / 264.5b quantum** conservative Regular-BJMM ISD key-recovery — **clearing the 10,000-year Solar Dyson Sphere Margolus-Levitin bound ($2^{238.72}$) standalone by `+18.8` bits** in **364 ms** (**6.7× faster and 13 KB smaller** than `BastionSLH-512` v6).
2. **Ultra-Compact Cat-5+ QROM VOLEitH (`BastionZKP-SD-512` v6: `35,369 B` / `34.54 KB`, 29.1% smaller than NIST `SLH-DSA-256f`):**
   - Upgrades to 19 depth-13 GGM trees + 17-bit multi-core Fiat-Shamir grinding (`19 × 13 + 17 = 264` bits → `263.0b` classical / `131.5b` QROM Fiat-Shamir, exceeding NIST Cat 5's `128b` QROM bar), cutting standalone ZKP signatures **13.6× smaller than v1.0** (`481.5 KB → 34.5 KB`).
3. **Checksum-Free WOTS+C & FORS+C Hypertree (`BastionSLH-512` v6: `89,840 B`, Verify `52.7 ms`) & Dual `BastionSig-512` v6 (`125,217 B` / `122.3 KB`):**
   - Eliminates all WOTS+ checksum chains via target-sum grinding (`S = 4699`, formally proven unforgeable in Lean 4's `wots_c_unforgeability`) and removes 1 full FORS tree via 15-bit FORS+C grinding (`h = 70, d = 10, h' = 7`, FORS **516.0b C / 258.0b Q** at $2^{64}$ sigs), cutting dual 100%-lattice-free `BastionSig-512` down by **15.7 KB** (`140.9 KB → 122.3 KB`, **5.55× smaller than v1.0**).
4. **9× Faster Multi-Core `BastionPlainLWE-1920` v6 (`3.8 ms` KG / `5.1 ms` Dec, `-9.5 KB` Wire):**
   - Symmetric 14-bit PK (`53,824 B`) + 14-bit CT (`27,008 B`) at $n = 1920, \eta = 2$ with parallel row expansion, clearing **$\ge 272.9\text{b}$ paranoid `0.2075·β` quantum** under **BOTH Albrecht Primal uSVP (`274.3b`) AND Dual (`272.9b`)** attacks with exact MGF Chernoff $\text{DFR} \le 2^{-271.7}$. Combined `BastionKEM-512` v6 wire drops to **`148,559 B`** (`PK = 76,421 B, CT = 72,138 B`) in **~6.7 ms**.
5. **Executable Lean 4 ↔ Compiled Rust Differential Cross-Verification + Live `dudect` Timing Audit:**
   - Added 9th Lean 4 module [`ExecutableSpec.lean`](proofs/BastionProofs/ExecutableSpec.lean) + native binary `lake exe bastion_lean_verify` cross-checked **100% bit-for-bit** against compiled Rust (`bastion lean-check`) across $\mathbb{F}_{2^8}$, $\mathbb{F}_{2^{264}}$, $\mathbb{F}_{2^{520}}$, 14-bit LWE pack/unpack, and WOTS+C digits.
   - Added real `dudect` Welch's $t$-test timing harness (`bastion timing-audit`) across 7 constant-time operations including valid-vs-invalid KEM decapsulation (**`max |t| = 1.825 < 4.5`**).

---

## Transparent Wire Sizes & Conservative Security Bounds

All tables report **total wire bytes** (`PK + CT` or `PK + Sig`) alongside **conservative lower-bound security estimates** (DOOM, sub-linear BJMM, regular split-weight BJMM, and Albrecht Primal + Dual paranoid `0.2075·β` LWE):

| Scheme | Maturity | Lattice Classification | Conservative Classical / Quantum | PK / SK | Output (CT / Sig) | **Total Wire (`PK + Out`)** | Clears $2^{238.7}$ Solar Dyson ML? |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **ML-KEM-1024** *(FIPS 203)* | NIST Standard | Structured-Ring Lattice | 256.4b / 182.2b (`0.2075β`) | 1,568 B / 3,168 B | 1,568 B | **3,136 B** | ❌ |
| **FN-DSA / Falcon-1024** *(Draft 206)* | NIST Selected | Structured-Ring Lattice | 256.0b / 180.0b (`0.2075β`) | 1,793 B / 2,305 B | 1,280 B | **3,073 B** | ❌ |
| **ML-DSA-87** *(FIPS 204)* | NIST Standard | Structured-Ring Lattice | 252.3b / 179.3b (`0.2075β`) | 2,592 B / 4,896 B | 4,627 B | **7,219 B** | ❌ |
| **SLH-DSA-256f** *(FIPS 205)* | NIST Standard | 100% Lattice-Free | 256.0b / 128.0b | 64 B / 128 B | 49,856 B | **49,920 B** | ❌ |
| **HQC-256** *(NIST R4)* | NIST Backup | 100% Lattice-Free | 254.5b / 127.3b *(DOOM)* | 7,245 B / 7,333 B | 14,421 B | **21,666 B** | ❌ |
| **FrodoKEM-1344** *(ISO/BSI)* | Conservative | Unstructured Lattice | 272.4b / 194.0b (`0.2075β`) | 21,520 B / 43,088 B | 21,632 B | **43,152 B** | ❌ |
| **`BastionBIKE-512` v8** | Experimental | **100% Lattice-Free** *(QC-MDPC BGF)* | **516.6b / 258.3b** *(DOOM+BJMM)* | **18,502 B** / 64 B | **`18,566 B`** *(2.43× smaller CT vs HQC)* | **37,068 B** | **✅ (+19.6b)** |
| **`BastionCode-512` v6** | Experimental | **100% Lattice-Free** *(HQC)* | **517.9b / 258.9b** *(DOOM+BJMM)* | 22,597 B / 64 B | 45,130 B | **67,727 B** | **✅ (+20.2b)** |
| **`BastionZeroLatticeKEM-512` v9** *(NEW!)* | Experimental | **100% Lattice-Free Dual** *(BIKE + HQC)* | **516.6b / 258.3b** *(Dual Code)* | 41,099 B / 64 B | 63,696 B | **104,795 B** | **✅ (+19.6b)** |
| **`BastionKEM-512` v6** | Experimental | Lattice-Hedged Hybrid *(Code + Plain-LWE-1920)* | **517.9b / 258.9b** *(Code)* + **272.9b** *(Dual `0.2075β`)* | 76,421 B / 64 B | 72,138 B | **148,559 B** | **✅ (+20.2b)** |
| **`BastionMQ-512-Tiny` v8.1** | Experimental | **100% Lattice-Free** *(Whipped UOV $\mathbb{F}_{16}$)* | **516.6b / 373.6b** *(Direct TW)*; $v=m=240$ | **64 B commit** *(448,984 B full)* / **64 B** | **`553 B`** *(2.31× < Falcon & 8.37× < ML-DSA-87!)* | **449,537 B** | **✅ (+134.9b)** |
| **`BastionMQ-512-Short` v8** | Experimental | **100% Lattice-Free** *(Whipped UOV $\mathbb{F}_{16}$)* | **512.9b / 372.7b** *(Direct TW)*; $v=m=244$ | **64 B commit** *(68,506 B full)* / **64 B** | **`1,172 B`** *(< Falcon-1024 & 3.95× < ML-DSA-87)* | **69,678 B** | **✅ (+134.0b)** |
| **`BastionMQ-512` v7** *(Balanced)* | Experimental | **100% Lattice-Free** *(Whipped UOV $\mathbb{F}_{16}$)* | **556.0b / 401.1b** *(Direct TW)*; $v=m=272$ | **64 B commit** *(23,320 B full)* / **64 B** | **`2,384 B`** *(1.94× smaller than ML-DSA-87)* | **25,704 B** | **✅ (+162.4b)** |
| **`BastionMQ-512-Compact` v8** | Experimental | **100% Lattice-Free** *(Whipped UOV $\mathbb{F}_{16}$)* | **514.6b / 374.5b** *(Direct TW)*; $v=m=260$ | **64 B commit** *(10,204 B full)* / **64 B** | **`3,192 B`** *(1.45× smaller than ML-DSA-87)* | **`13,396 B`** | **✅ (+135.8b)** |
| **`BastionZKP-SD-512` v6** *(Cat 5+)* | Experimental | **100% Lattice-Free** *(VOLEitH+QS)* | **263.0b / 131.5b** *(QROM FS)*; **529b/264.5b** *(ISD)* | 637 B / 64 B | **35,369 B** | **36,006 B** | ❌ *(NIST L5+)* |
| **`BastionZKP-SD-512-Q256` v6** | Experimental | **100% Lattice-Free** *(VOLEitH $\mathbb{F}_{2^{520}}$)* | **515.0b / 257.5b** *(QROM FS)*; **529b/264.5b** *(ISD)* | 637 B / 64 B | **76,598 B** | **77,235 B** | **✅ (+18.8b)** |
| **`BastionDualMQ-512` v9** *(NEW!)* | Experimental | **100% Lattice-Free Dual** *(MQ-Tiny + VOLE-Q256)* | **515.0b / 257.5b** *(Dual MQ+SD)* | **64 B commit** *(449,621 B full)* / **64 B** | **77,151 B** | **526,772 B** | **✅ (+18.8b)** |
| **`BastionSLH-512` v6** *(Standalone)* | Experimental | **100% Lattice-Free** *(WOTS+C / FORS+C)* | **512.0b / 256.0b** *(FORS 516b/258b)* | 128 B / 64 B | **89,840 B** | **89,968 B** | **✅ (+17.3b)** |
| **`BastionSig-512` v6** *(Dual)* | Experimental | **100% Lattice-Free** *(Dual SLH+VOLE)* | **512.0b / 256.0b** | 64 B commit *(765 B full)* / 64 B | **125,217 B** | **125,982 B** *(self-contained)* | **✅ (+17.3b)** |

> **Key-Size vs. Wire-Size Trade-Off:** Secret keys and committed signature public keys are 64 bytes (40× smaller than `ML-DSA-87`'s 2,592 B PK), while signatures and ciphertexts are substantially larger than structured-ring lattice schemes (`ML-KEM` / `ML-DSA`) — the unavoidable cost of eliminating structured rings and doubling the quantum security floor to $\ge 256$ bits. Standalone `BastionZKP-SD-512` v6 (`36.0 KB` wire) is 27.9% smaller than NIST `SLH-DSA-256f` (`49.9 KB` wire).

---

## Full-Stack Drop-In Replacement Map

Every classical and post-quantum cryptographic primitive that BastionPQ-512 can replace end-to-end inside a single zero-dependency Rust/C99 library:

| Legacy or NIST Algorithm Replaced | BastionPQ-512 Replacement | Key / Output Highlights |
| :--- | :--- | :--- |
| **RSA-KEM, ECDH (P-256/P-384), X25519, ML-KEM (Kyber), HQC, BIKE, FrodoKEM** | `BastionBIKE-512` *(compact 0% lattice)*, `BastionCode-512` *(HQC)*, `BastionZeroLatticeKEM-512` *(dual code)*, or `BastionKEM-512` *(Code + Plain-LWE)* | `64 B` SK, `64 B` (`512`-bit) shared secret, `37.1 KB` wire (`BastionBIKE-512`), `>= 258.3b` quantum |
| **ECDSA, Ed25519, RSA-PSS, Schnorr, ML-DSA (Dilithium), FN-DSA (Falcon)** | `BastionMQ-512-Tiny` *(553 B sig)*, `BastionMQ-512-Short` *(1,172 B)*, `BastionMQ-512` *(2,384 B)*, or `BastionMQ-512-Compact` *(13.4 KB wire)* | `553 B` sig (`2.31× < Falcon-1024`, `8.37× < ML-DSA-87`, fits 576 B MTU), `6.22 ms/sig` batch verify |
| **SLH-DSA (SPHINCS+), FAEST, Ultra-Conservative Archival Signatures** | `BastionZKP-SD-512` *(35.4 KB Cat5+)*, `BastionZKP-SD-512-Q256` *(76.6 KB 257.5b QROM)*, `BastionDualMQ-512` *(77.2 KB MQ+VOLE)*, `BastionSLH-512`, or `BastionSig-512` | 100% lattice-free, `64 B` SK / committed PK, dual-family anti-stripping combiners |
| **AES-256-GCM, ChaCha20-Poly1305** | `BastionAEAD-512` (`aead::encrypt` / `decrypt`) | `64 B` key, `32 B` nonce, `64 B` authentication tag, ~72–84 MiB/s pure Rust |
| **SHA-256, SHA-512, SHA-3, BLAKE2, BLAKE3** | `BastionHash-512` / `BastionHash-1024` (`hash::bastion_hash_512`) | Dual-family `SHA3-512` + `BLAKE3` combiner (survives single hash family break) |
| **HKDF, HMAC-SHA256, Argon2 / PBKDF2 / scrypt** | `BastionKDF-512`, `BastionMac-512`, `BastionPwkdf-512` (`kdf::*`) | `512`-bit extract/expand, constant-time MAC, memory-hard password KDF |
| **Signal Double Ratchet / TLS Re-Keying** | `BastionRatchet-512` (`ratchet::BastionRatchetSession`) | Forward secrecy + replay rejection + post-compromise `BastionCode-512` re-keying |
| **X.509 / OpenSSH Certificates & PEM** | `BastionCertificate` (`cert::*`) + `armor::encode_pem` | Signed 64-bit Unix timestamps (Y2038/Y9999 safe), 64-byte committed CA keys |
| **Shamir / HSM Threshold Key Custody** | `threshold::split_secret_64` / `combine_secret_64` | Information-theoretic $t$-of-$n$ custody over branchless constant-time $\mathbb{F}_{2^8}$ |

### Short Rust Example: Replace X25519 + Ed25519 + AES-GCM in 15 Lines

```rust
use bastion_pq::{aead, mdpc_kem, mq_sig, rng};

fn main() {
    let mut drbg = rng::BastionDrbg::from_os().unwrap();

    let (kem_pk, kem_sk) = mdpc_kem::keygen_from_seed(drbg.next_64());
    let (ct, alice_ss) = mdpc_kem::encaps_from_seed(&kem_pk, drbg.next_64());
    let bob_ss = mdpc_kem::decaps(&kem_sk, &ct);
    assert_eq!(alice_ss, bob_ss);

    let (sig_pk, sig_sk) = mq_sig::keygen_tiny_from_seed(drbg.next_64());
    let sig = mq_sig::sign_hedged(&sig_sk, b"hello post-quantum world", &drbg.next_64());
    assert_eq!(sig.len(), 553);
    assert!(mq_sig::verify(&sig_pk, b"hello post-quantum world", &sig));

    let nonce = [0x11u8; 32];
    let sealed = aead::encrypt(&alice_ss, &nonce, b"header", b"secret payload");
    let opened = aead::decrypt(&bob_ss, &nonce, b"header", &sealed).unwrap();
    assert_eq!(opened, b"secret payload");
}
```

---

## Side-Channel & Formal Verification Scope

- **Lean 4.36.0 Formal Proofs (`proofs/`, 12 modules, 33 Lake jobs, 0 `sorry`, 0 custom axioms):** Machine-checks algebraic correctness (including Whipped-UOV oil vanishing, QC-MDPC syndrome recovery and BGF threshold monotonicity, Pratt primality and Artin primitive-root-2 certificates for `148,013` and `180,259` in `NumberTheory.lean`, QuickSilver VOLEitH degree-2 soundness, WOTS+C checksum-free unforgeability, 14-bit rounding, RS/RM & Plain-LWE decoding, Shamir secrecy), combiner reductions, and physics/wire inequalities, plus live bit-for-bit differential cross-verification (`python analysis/lean_rust_crosscheck.py`) between `lake exe bastion_lean_verify` and `bastion lean-check`. These proofs do **not** prove the asymptotic hardness of SD, MQ, QC-MDPC, or LWE, nor mechanically extract Rust machine code.
- **Empirical Constant-Time Timing Audit (`bastion timing-audit`):** Welch's $t$-test (`dudect`, 5%–95% trimmed) across 10 primitives (`ct_gf16_mul`, `ct_gf16_inv`, `ct_gf256_mul`, `ct_gf256_inv`, `f264_mul`, `f520_mul`, `ct_eq`, `code_kem::decaps`, `plain_lwe_kem::decaps`, and `mdpc_kem::decaps` valid vs. invalid) reports **`max |t| = 3.355 < 4.5`** (`bike_decaps_t = -0.344`).

---

## Quick Start

```bash
cargo test --workspace --tests --bins --lib
cargo test -p bastion-pq --no-default-features --tests --lib
cargo build --release --workspace
./target/release/bastion info
./target/release/bastion self-test
./target/release/bastion benchmark
./target/release/bastion timing-audit
cd proofs && lake build && cd ..
python analysis/lean_rust_crosscheck.py
python analysis/security_estimator.py && python analysis/comparison_security_tests.py && python analysis/attack_simulations.py
```

---

## Documentation Index

| Document | Contents |
| :--- | :--- |
| [`paper/bastionpq512.tex`](paper/bastionpq512.tex) | Complete arXiv `cs.CR` / IACR ePrint LaTeX manuscript + [`references.bib`](paper/references.bib) |
| [`challenges/CHALLENGES.md`](challenges/CHALLENGES.md) | 14-level verifiable cryptanalytic challenge ladder (`32b` toy to full `556b` MQ, `529b` SD, `516.6b` QC-MDPC, & LWE) |
| [`analysis/cryptanalysis_scrutiny.py`](analysis/cryptanalysis_scrutiny.py) | Self-attack scrutiny suite (XL/Gröbner, MinRank, Whipped-UOV, QC-MDPC, Albrecht Primal/DS20/BDD/Dual/Hybrid-MITM, Both-May, QROM) |
| [`docs/USAGE.md`](docs/USAGE.md) | CLI handbook, `ZeroLattice` vs. `HybridDefenseInDepth` Cargo features, 6 Rust examples, C99 quickstart |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | Full KEM, Signature, Total Wire-Size, and Assumption-Resilience comparison tables |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Measured v9.0.0 timings (`13.6 ms` MQ-Tiny, `6.22 ms/sig` batch verify, `2.3 ms` BIKE encaps) & compression history |
| [`docs/FORMAL_PROOFS.md`](docs/FORMAL_PROOFS.md) | 12-module Lean 4.36.0 proof catalog (incl. Pratt/Artin `NumberTheory.lean`), Lean↔Rust cross-check, & scope |
| [`SPECIFICATION.md`](SPECIFICATION.md) | Formal specification of VOLEitH+QuickSilver ($\mathbb{F}_{2^{264}}$ & $\mathbb{F}_{2^{520}}$), WOTS+C/FORS+C, 14b/14b Plain-LWE-1920 |
| [`SECURITY_ANALYSIS.md`](SECURITY_ANALYSIS.md) | Conservative cryptanalysis (DOOM, BJMM, Albrecht Primal+Dual `0.2075β`), Solar Dyson physics derivation, caveats |
| [`submissions/nist/SUBMISSION_PACKAGE.md`](submissions/nist/SUBMISSION_PACKAGE.md) | NIST PQC / SUPERCOP / `liboqs` C99 ABI & KAT harness |

## License

MIT License — Copyright (c) 2026 **Carsen Klock**. See [`LICENSE`](LICENSE). Independent cryptanalysis is welcomed via [`SECURITY.md`](SECURITY.md).
