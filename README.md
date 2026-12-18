# BastionPQ-512

**Zero-Structured-Ring Post-Quantum Cryptographic Suite (`v18.0.0`)**

[![CI](https://github.com/metaspartan/bastion/actions/workflows/ci.yml/badge.svg)](https://github.com/metaspartan/bastion/actions/workflows/ci.yml)
[![Paper: Research Preprint PDF](https://img.shields.io/badge/Paper-Research%20Preprint%20PDF-0F766E.svg)](paper/bastionpq512.pdf)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status: Experimental Research Prototype](https://img.shields.io/badge/Status-Experimental%20Research%20Prototype-yellow.svg)](#status--caveats)
[![Formal Proofs: Lean 4](https://img.shields.io/badge/Lean%204.36-13%20Modules%20%7C%200%20sorry%20%7C%20Rust%20Cross--Verified-brightgreen.svg)](docs/FORMAL_PROOFS.md)
[![Constant-Time Audit: dudect + ASM](https://img.shields.io/badge/CT%20Audit-30%20dudect%20%2B%2028%2F28%20Zero--Branch%20ASM-brightgreen.svg)](#production-hardening--formal-verification)
[![Rust Crypto Deps: Zero](https://img.shields.io/badge/Crypto%20Deps-Zero-success.svg)](crates/bastion-pq/Cargo.toml)

BastionPQ-512 is a zero-dependency Rust and C99 post-quantum cryptographic suite engineered to eliminate structured cyclotomic rings while targeting a conservative **$\ge 512$-bit classical / $\ge 256$-bit quantum** floor across **100% of its primitives** (every single scheme clears the 10,000-year Solar Dyson Sphere Margolus-Levitin generic-search bound of $2^{238.72}$ quantum operations).

> **Status & Scientific Caveats:** BastionPQ-512 is a single-author **experimental research prototype** awaiting independent third-party cryptanalysis and external security audits before production deployment. Its Kardashev-II Solar Dyson Sphere physics bounds ($2^{238.72}$ Margolus-Levitin quantum ops / $2^{201.53}$ Landauer erasures over 10,000 years) strictly bound *generic/unstructured search*. For maximum defense against unknown structural algebraic breaks and software/first-order physical side channels, use **`easy::seal_fortress`** (`BastionTriKEM-512` [24D Leech Lattice $\Lambda_{24}$ + `5-in-66b` Barrett radix-`9410` Unstructured PlainLWE + HQC `RS(126,64)` `FO_m^⊥` + BIKE] + `BastionSig-512` [Pure-Hash `WOTS-512+C` SLH + Unstructured Random-Matrix `4x252` $\mathbb{F}_{2^{512}}$ ZKP-SD] + `BastionAEAD-512-SIV`), or standalone zero-trapdoor **`BastionMQOM-512`** (`38,452 B` sig / `148 B` PK over random dense $\mathbb{F}_4$ MQ + $\mathbb{F}_{2^{512}}$ VOLEitH, 11.4 KB smaller than `SLH-DSA-256f` at $2\times$ quantum security across both Kales-Zaverucha rounds!), with cache-oblivious sampling/rotations, first-order Boolean/arithmetic DPA masking, 264-bit information-theoretic BDOZ linear MACs in `BastionThresholdMQ-512`, post-assembly fault-injection verification on every signer, and mandatory x86_64 `-O3` binary assembly verification across 595 secret-handling symbols (28/28 mandatory zero-branch targets, 27/27 mandatory zero-LUT targets, 42/42 zero-varshift targets, 0 cryptographic `DIV` whitelists, 30 `dudect` primitives, `analysis/asm_sidechannel_audit.py`, and 13 Lean 4 modules). Note that physical EM/power attacks on unshielded silicon still benefit from hardware shielding alongside software masking. See [`CHANGELOG.md`](CHANGELOG.md) for the full release history (`v1.0.0` to `v18.0.0`).

![BastionPQ-512 v18.0.0 Post-Quantum Comparison & 10,000-Year Solar Dyson Sphere Survival](docs/bastion_pqc_comparison.png)

![BastionPQ-512 Post-Quantum Blockchain TPS Ceiling](docs/bastion_blockchain_tps.png)

---

## Comparison vs. Leading Non-PQ & Post-Quantum Algorithms

All BastionPQ-512 figures report **total wire bytes (`PK + Out`)** alongside **conservative lower-bound security estimates** (DOOM, BJMM, Regular-BJMM, Thomae-Wolf Direct XL-Wiedemann at $\omega = 2.0$, and Albrecht Primal+Dual paranoid `0.2075·β` LWE). Every BastionPQ-512 scheme passes all 6 design criteria in [`analysis/comparison_security_tests.py`](analysis/comparison_security_tests.py).

| Algorithm | Family / Classification | Maturity | Cons. Classical / Quantum | PK / SK | Output (CT / Sig / Tag) | **Total Wire (`PK + Out`)** | Clears $2^{238.7}$ Solar Dyson ML? |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **RSA-1024** *(Non-PQ)* | Factoring | Broken | 80b / 0b *(Shor)* | 128 B / 600 B | 128 B | 256 B | ❌ |
| **RSA-2048** *(Non-PQ)* | Factoring | Legacy | 112b / 0b *(Shor)* | 256 B / 1,190 B | 256 B | 512 B | ❌ |
| **RSA-4096** *(Non-PQ)* | Factoring | Legacy | 140b / 0b *(Shor)* | 512 B / 2,370 B | 512 B | 1,024 B | ❌ |
| **ECDSA P-256** *(Non-PQ)* | ECDLP | Legacy | 128b / 0b *(Shor)* | 33 B / 32 B | 64 B | 97 B | ❌ |
| **Ed25519 / secp256k1** *(Non-PQ)* | ECDLP | Legacy | 128b / 0b *(Shor)* | 32 B / 32 B | 64 B | 96 B | ❌ |
| **X25519 (ECDH)** *(Non-PQ)* | ECDLP | Legacy | 128b / 0b *(Shor)* | 32 B / 32 B | 32 B | 64 B | ❌ |
| **AES-256-GCM / ChaCha20** *(Non-PQ)* | Symmetric AEAD | Standard | 256b / 128b *(Grover)* | 32 B key | 16 B tag | 48 B | ❌ |
| **ML-KEM-768** *(FIPS 203)* | Structured-Ring Lattice | NIST Standard | 182b / 129b (`0.2075β`) | 1,184 B / 2,400 B | 1,088 B | 2,272 B | ❌ |
| **ML-KEM-1024** *(FIPS 203)* | Structured-Ring Lattice | NIST Standard | 256.4b / 182.2b (`0.2075β`) | 1,568 B / 3,168 B | 1,568 B | 3,136 B | ❌ |
| **HQC-256** *(NIST R4)* | 100% Lattice-Free (QC-SD) | NIST Backup | 254.5b / 127.3b *(DOOM)* | 7,245 B / 7,333 B | 14,421 B | 21,666 B | ❌ |
| **BIKE-L5** *(NIST R4)* | 100% Lattice-Free (QC-MDPC) | NIST R4 | 241.0b / 120.5b *(DOOM)* | 5,122 B / 5,804 B | 5,154 B | 10,276 B | ❌ |
| **FrodoKEM-1344** *(ISO/BSI)* | Unstructured Lattice | Conservative | 272.4b / 194.0b (`0.2075β`) | 21,520 B / 43,088 B | 21,632 B | 43,152 B | ❌ |
| **Classic McEliece 6960119** | 100% Lattice-Free (Goppa) | ISO/BSI | 250b / 125b | 1,047,319 B / 13,948 B | 194 B | 1,047,513 B | ❌ |
| **ML-DSA-87** *(FIPS 204)* | Structured-Ring Lattice | NIST Standard | 252.3b / 179.3b (`0.2075β`) | 2,592 B / 4,896 B | 4,627 B | 7,219 B | ❌ |
| **FN-DSA / Falcon-1024** | Structured-Ring Lattice | NIST Draft 206 | 256.0b / 180.0b (`0.2075β`) | 1,793 B / 2,305 B | 1,280 B | 3,073 B | ❌ |
| **MAYO-5** *(NIST R3)* | 100% Lattice-Free (Whipped UOV) | NIST R3 | 256.0b / 180.0b | 5,554 B / 40 B | 964 B | 6,518 B | ❌ |
| **FAEST-256s** *(NIST R3)* | 100% Lattice-Free (VOLEitH) | NIST R3 | 256.0b / 128.0b | 64 B / 32 B | ~11,200 B | ~11,264 B | ❌ |
| **SLH-DSA-256s / 256f** *(FIPS 205)* | 100% Lattice-Free (Hash) | NIST Standard | 256.0b / 128.0b | 64 B / 128 B | 29,792 / 49,856 B | 29,856 / 49,920 B | ❌ |
| **`BastionAEAD-512`** | **100% Lattice-Free** *(Dual Hash)* | Experimental | **512.0b / 256.0b** | 64 B key | 64 B tag | 128 B | **✅ (+17.3b)** |
| **`BastionPrimeKEM-512`** *(Compact KEM)* | **Zero-Cyclotomic Prime Field** *($X^{1879}-X-1 \bmod 11971$, `DFR=0`)* | Experimental | **410.8b / 292.0b** *(`0.2075β`)* | **3.14 KB** / 64 B | **`2.75 KB`** *(34× < TriKEM!)* | **`5.89 KB`** | **✅ (+53.2b)** |
| **`BastionBIKE-512`** *(KEM)* | **100% Lattice-Free** *(QC-MDPC)* | Experimental | **516.6b / 258.3b** *(DOOM)* | 18.5 KB / 64 B | **18.6 KB** | **37.1 KB** | **✅ (+19.6b)** |
| **`BastionCode-512`** *(KEM)* | **100% Lattice-Free** *(HQC `RS(126,64)` `FO_m^⊥`)* | Experimental | **517.9b / 258.9b** *(DOOM)* | 22,597 B / 64 B | **44,709 B** | **67,306 B** | **✅ (+20.2b)** |
| **`BastionZeroLatticeKEM-512`** | **100% Lattice-Free Dual** *(BIKE+HQC)* | Experimental | **516.6b / 258.3b** | 41,099 B / 64 B | **63,275 B** | **104,374 B** | **✅ (+19.6b)** |
| **`BastionKEM-512`** *(Hybrid)* | Zero-Ring Hybrid *(HQC+24D $\Lambda_{24}$ r9410 PlainLWE)* | Experimental | **517.9b / 258.9b+** *(Dual)* | 58,853 B / 64 B | **75,483 B** | **134,336 B** | **✅ (+20.2b)** |
| **`BastionTriKEM-512`** *(Fortress)* | 3-Pillar Zero-SPOF *(24D $\Lambda_{24}$ r9410 PlainLWE+HQC+BIKE)* | Experimental | **516.6b / 258.3b+** *(Tri)* | 77,355 B / 64 B | **94,049 B** | **171,404 B** | **✅ (+19.6b)** |
| **`BastionMQ-512-Ultra`** *(Pure UOV)* | **100% Lattice-Free** *(Pure UOV $k=1, v=368, o=240$)* | Experimental | **516.6b / 283.7b** | 64 B commit *(3.31 MB full)* / 64 B | **`368 B`** *(1.81× < Falcon-512!)* | 3.31 MB *(64 B commit)* | **✅ (+45.0b)** |
| **`BastionThresholdMQ-512`** *(N→1 Agg)* | **Zero-SNARK / Zero-STARK Quorum** *($t$-of-$N$ / $1000\to 1$)* | Experimental | **516.6b / 373.6b** | 64 B commit *(389 KB full)* / 64 B | **`544 B`** *(100–350× < STARK!)* | **`544 B` on-chain** | **✅ (+134.9b)** |
| **`BastionMQ-512-Tiny`** *(Sig)* | **100% Lattice-Free** *(UOV $v=m=240, o=80$)* | Experimental | **516.6b / 373.6b** | 64 B commit *(389 KB full)* / 64 B | **`544 B`** *(1.22× < Falcon-512!)* | 389.4 KB | **✅ (+134.9b)** |
| **`BastionMQ-512-Short`** *(Sig)* | **100% Lattice-Free** *(UOV $v=m=244, o=31$)* | Experimental | **512.9b / 372.7b** | 64 B commit *(60,576 B full)* / 64 B | **`1,164 B`** *(< Falcon)* | 61,740 B | **✅ (+134.0b)** |
| **`BastionMQ-512`** *(Balanced)* | **100% Lattice-Free** *(UOV $v=m=256, o=16$)* | Experimental | **523.2b / 379.6b** | 64 B commit *(17,472 B full)* / 64 B | **`2,240 B`** *(2.07× < ML-DSA)* | **19,712 B** | **✅ (+140.9b)** |
| **`BastionMQ-512-Compact`** *(Sig)* | **100% Lattice-Free** *(UOV $v=m=260, o=11$)* | Experimental | **512.9b / 372.7b** | 64 B commit *(8,644 B full)* / 64 B | **`3,316 B`** *(1.40× < ML-DSA)* | **`11,960 B`** | **✅ (+134.0b)** |
| **`BastionMQOM-512`** *(Zero-Trapdoor)* | **100% Lattice-Free** *(Random Dense $\mathbb{F}_4$ MQ + $\mathbb{F}_{2^{512}}$ VOLEitH)* | Experimental | **512.0b / 256.0b** *(KZ QROM)* | **`148 B`** / 64 B | **`38,452 B`** *(11.4 KB < SLH-DSA-256f!)* | **`38,600 B`** | **✅ (+17.3b)** |
| **`BastionZKP-SD-512`** *(Sig)* | **100% Lattice-Free** *(VOLEitH $\mathbb{F}_{2^{512}}$, $4\times 252$, $31\times 16+20$)* | Experimental | **512.0b / 256.0b** *(KZ QROM)* | **609 B** / 64 B | **63,221 B** | **63,830 B** | **✅ (+17.3b)** |
| **`BastionDualMQ-512`** *(Dual)* | **100% Lattice-Free Dual** *(MQ+VOLE)* | Experimental | **512.0b / 256.0b** | 64 B commit *(389,473 B full)* / 64 B | **63,765 B** | 453,238 B | **✅ (+17.3b)** |
| **`BastionSLH-512`** *(Hash)* | **100% Lattice-Free** *(WOTS-512+C / FORS-17 $H=72$)* | Experimental | **512.0b / 256.0b** | 128 B / 64 B | **69,608 B** *(sub-70 KB!)* | **69,736 B** | **✅ (+17.3b)** |
| **`BastionSig-512`** *(Dual)* | **100% Lattice-Free Dual** *(SLH+VOLE)* | Experimental | **512.0b / 256.0b** *(Both legs!)* | 64 B commit *(737 B full)* / 64 B | **132,837 B** | 133,574 B | **✅ (+17.3b)** |

---

## Complete Drop-In Replacement Guide (Non-PQ & Post-Quantum)

BastionPQ-512 replaces the entire classical and post-quantum cryptographic stack inside one zero-dependency Rust crate (`bastion-pq`) and C99 ABI (`bastion-capi`):

| Non-PQ / Classical / NIST Algorithm Replaced | BastionPQ-512 Drop-In Replacement | Highlights |
| :--- | :--- | :--- |
| **RSA-1024/2048/3072/4096 (OAEP / PKCS#1), DH/DHE, ECDH (P-256/P-384/P-521/secp256k1), X25519, X448** | `BastionPrimeKEM-512` (`prime_kem`), `BastionBIKE-512` (`mdpc_kem`), `BastionCode-512` (`code_kem`), `BastionZeroLatticeKEM-512` (`dual_code_kem`), or `BastionKEM-512` (`hybrid_kem`) | `64 B` SK, `512`-bit shared secret, IND-CCA2 FO implicit rejection, `2.75 KB` CT (`DFR = 0`, `5.89 KB` wire) for `BastionPrimeKEM-512` or `37.1 KB` 100% lattice-free `BastionBIKE-512`, `>= 258.3b-292.0b` quantum |
| **ML-KEM-512/768/1024 (Kyber), HQC, BIKE, FrodoKEM, Classic McEliece** | `BastionPrimeKEM-512` / `BastionBIKE-512` / `BastionZeroLatticeKEM-512` / `BastionTriKEM-512` | Zero structured cyclotomic rings, Rabin-certified prime field $X^{1879}-X-1 \bmod 11971$ (`DFR = 0`) and Pratt/Artin Lean-certified irreducible cyclic moduli (`148,013` & `180,259`) |
| **RSA-PSS, DSA, ECDSA (P-256/P-384/P-521/secp256k1), Ed25519, Ed448, Schnorr (BIP-340), BLS12-381** | `BastionMQ-512-Ultra` (`368 B`), `BastionMQ-512-Tiny` (`544 B`), `BastionThresholdMQ-512` (`544 B` $N\to 1$ quorum agg), `BastionBatchMQ-512` (`304–480 B/sig` block batch), `BastionMQ-512` (`2.24 KB`), or `BastionMQ-512-Compact` (`11.96 KB` wire) | `368 B` pure UOV is `1.81x < Falcon-512` & `< RSA-4096`; `BastionThresholdMQ-512` folds 1,000 validators into ONE `544 B` sig with **zero SNARK/STARK circuits**; `>= 283.7b–379.6b` quantum |
| **ML-DSA (Dilithium), FN-DSA (Falcon), MAYO, UOV, FAEST, SLH-DSA (SPHINCS+), LMS/XMSS** | `BastionMQ-512-*`, `BastionMQOM-512` (`38.5 KB` zero-trapdoor $\mathbb{F}_4$ MQ), `BastionZKP-SD-512` (`256b` KZ QROM), `BastionDualMQ-512`, `BastionSLH-512` (`69.6 KB`), or `BastionSig-512` | 100% lattice-free; zero-trapdoor and dual-family options survive a complete break of either MQ or SD/Hash |
| **DES, 3DES, AES-128/192/256 (CBC/CTR/GCM/SIV), ChaCha20-Poly1305, Camellia, Serpent** | `BastionAEAD-512` (`aead::encrypt` / `decrypt`) | `64 B` key, `32 B` nonce, `64 B` authentication tag, ~72–84 MiB/s pure Rust, `256b` quantum |
| **MD5, SHA-1, SHA-256/384/512, SHA-3, BLAKE2b, BLAKE3, RIPEMD-160** | `BastionHash-512` / `BastionHash-1024` (`hash::bastion_hash_512`) | Dual-family `SHA3-512` + `BLAKE3` combiner (survives break of either hash family) |
| **HMAC-SHA256/512, Poly1305, CMAC, HKDF, PBKDF2, scrypt, bcrypt, Argon2id** | `BastionMac-512`, `BastionKDF-512`, `BastionPwkdf-512` (`kdf::*`) | Constant-time `512`-bit MAC, HKDF extract/expand, memory-hard password KDF |
| **NaCl `crypto_box`, PGP/GPG, Age File Encryption, TLS Record Framing** | `easy::seal_box` / `easy::open_box` & `easy::sign_tiny_framed` | One-call versioned (`"BPQ9"`) Encrypt-then-Sign (`BastionBIKE-512` + `BastionMQ-512-Tiny` + `BastionAEAD-512`), automatic OS CSPRNG |
| **Signal Double Ratchet / Noise / WireGuard Re-Keying** | `BastionRatchet-512` (`ratchet::BastionRatchetSession`) | Forward secrecy, atomic replay/MitM rejection, post-compromise `BastionCode-512` re-keying |
| **X.509 / OpenSSH Certificates / JWT-EdDSA / PEM** | `BastionCertificate` (`cert::*`) + `armor::encode_pem` | Signed 64-bit Unix timestamps (Y2038/Y9999 safe), `64 B` committed CA keys |
| **Shamir / HSM Multi-Party Key Custody** | `threshold::split_secret_64` / `combine_secret_64` | Information-theoretic $t$-of-$n$ sharing over branchless constant-time $\mathbb{F}_{2^8}$ |

### Short Rust Example: Post-Quantum Sealed Box & `544 B` Signature

```rust
use bastion_pq::easy;

fn main() -> Result<(), easy::BastionError> {
    let (bob_enc_pk, bob_enc_sk) = easy::generate_encryption_keypair()?;
    let (alice_sig_pk, alice_sig_sk) = easy::generate_signing_keypair()?;

    let signed = easy::sign_tiny_framed(&alice_sig_sk, b"authenticated release artifact")?;
    let verified = easy::verify_tiny_framed(&alice_sig_pk, &signed)?;
    assert_eq!(verified, b"authenticated release artifact");

    let sealed = easy::seal_box(&bob_enc_pk, &alice_sig_sk, b"hdr-v1", b"secret payload")?;
    let opened = easy::open_box(&bob_enc_sk, &alice_sig_pk, b"hdr-v1", &sealed)?;
    assert_eq!(opened, b"secret payload");
    Ok(())
}
```

---

## Production Hardening & Formal Verification

- **ASI-Longevity, Cache-Oblivious, Protocol & Fault-Injection Hardening (`v9.5.0`):** Complete volatile zeroization of Keccak-1600 sponges, BLAKE3 chaining stacks, dual-hash combiners, and BIKE Karatsuba/Itoh-Tsujii inversion intermediates (`keccak.rs`, `blake3.rs`, `hash.rs`, `mdpc_kem.rs`); 18-stage cache-oblivious cyclic barrel rotators across `BastionBIKE-512` and `BastionCode-512`; cache-oblivious `zkp_sd_sig` keygen and constant-time `slh_sig` FORS/WOTS; LLVM `black_box` barriers, loop-free `gf256_mul_ct`, Barrett `ct_mod_u32`, and Batcher sorting network (`ct.rs`); 100% oblivious GF(16) RREF solver (`mq_sig.rs`) and RS/RM decoding; Nonce-Misuse-Resistant SIV AEAD (`aead::encrypt_siv`/`decrypt_siv`); authenticated PQ ratchet rekeying blocking forged DoS desync (`ratchet.rs`); Verifiable Secret Sharing defeating Tompa-Woll share tampering + `threshold < 2` rejection (`threshold.rs`); fork-safe `BastionDrbg::reseed_from_os` (`rng.rs`); Bellcore/glitch fault checks; C99 FFI null/overflow/`catch_unwind`/zeroization guards (`bastion-capi`); `0600` non-clobber CLI secret key creation + `bastion post` (`bastion-cli`); and `[REDACTED]` `Debug` across all secret types.
- **Production Safety API & Multi-Paradigm ASI Vault (`crates/bastion-pq/src/easy.rs`):** Typed `BastionError` (`Display + Error`), volatile-zeroized `SecretBytes<N>`, recipient-bound Encrypt-then-Sign `seal_box` / `open_box` (`"BPQ9"`), and maximum-longevity multi-paradigm `seal_vault` / `open_vault` (`"BPV9"`, combining `BastionZeroLatticeKEM-512` [BIKE + HQC] + `BastionSig-512` [SLH + 259b-QROM ZKP-SD] + `BastionAEAD-512` [SHA3-512 + BLAKE3-512]: zero lattices, zero MQ, surviving simultaneous single-family breaks across every layer).
- **Lean 4.36.0 Formal Proofs (`proofs/`, 13 modules, 35 Lake jobs, 0 `sorry`, 0 custom axioms):** Machine-checks combiner reductions, universal **Kales-Zaverucha split-forgery VOLEitH soundness** (`kales_zaverucha_split_forgery_universal` over all $c \le 31$ trees + $\mathbb{F}_{2^{512}}$ Round-1 batching `512.0b` C / `256.0b` QROM), the full 3-case **24D Leech Lattice $\Lambda_{24}$ minimum squared norm $\ge 32$** theorem (`LatticeAlgebra.lean`), universal **Barrett radix-`9410` (`5-in-66b`) exact division & decompression** (`barrett_9410_div_exact_all` for all $v < 9410^5$, `barrett_9410_decomp_exact_all`), exhaustive **$\mathbb{F}_4 \hookrightarrow \mathbb{F}_{2^8}$ and $\mathbb{F}_{16} \hookrightarrow \mathbb{F}_{2^8}$ field homomorphisms & O(1) CT retraction** (`f4ToF256Spec_homomorphism_all_16`, `f16ToF256Spec_homomorphism_all_256`, `gf256_to_gf16_retraction_exact_all_16`, `gf256_to_gf16_mask_sound_all_256`), exhaustive **branchless ternary $\mathbb{F}_3$ secret validation** (`check_f3_elem_exact_all_256`), universal **64-bit constant-time `<` mask and support-bound accumulation** (`ct_lt_mask_64_exact`, `ct_all_lt_step_exact` across all $2^{128}$ pairs), Whipped-UOV oil-subspace vanishing and polar linearity (`WhippedUov.lean`), QC-MDPC syndrome recovery and BGF threshold monotonicity (`QcMdpcBike.lean`), exact Pratt primality and Artin primitive-root-2 certificates for `148,013` and `180,259` (`NumberTheory.lean`), WOTS-512+C unforgeability, 13-bit/radix-9410/14-bit rounding, RS(126,64)/RM & Plain-LWE decoding, Shamir secrecy, DPA masking (`SideChannelMasking.lean`), and physics/wire inequalities, plus live bit-for-bit Lean 4 ↔ compiled Rust cross-verification (`python analysis/lean_rust_crosscheck.py`, 25 vectors including `gf256_to_gf16_retract`, `check_f3_elem_ct`, 24D `leech24_encode_ct`/`decode_ct`, `pack_radix9410_66bit`, `f4_to_f256_ct`, `f512_mul`, and `WOTS-512+C`). These proofs do **not** prove asymptotic hardness of SD, MQ, QC-MDPC, or LWE, nor mechanically verify compiled Rust machine code.
- **Constant-Time `dudect` Timing Audit (`bastion timing-audit`):** Randomized interleaved Welch's $t$-tests (5%–95% trimmed, 2x confirmation re-test) across 30 constant-time primitives (including `threshold_mq_bdoz_mac_zero_vs_high`, `threshold_mq_round2_dpa_zero_vs_high`, `armor_b64_secret_zero_vs_random`, DPA-masked `prime_kem_decaps_valid_vs_invalid`, `prime_kem_decaps_valid_vs_malformed_coeff`, 24D `leech24_lattice_decode_ct`, `radix9410_pack_ct`, `f4_to_f256_ct`, `f16_to_f256_ct`, `ct_gf16_mul/inv`, `ct_gf256_mul/inv`, `f264_mul`, `f496_mul`, `f512_mul`, `f520_mul`, `ct_eq`, `rs_decode_0err_vs_31err`, `mq_solve_linear_ct`, `ct_sort_network_558`, `bike_rotate_oblivious`, oblivious sparse-to-word/sampling routines, and `code_kem`/`plain_lwe_kem`/`mdpc_kem` `decaps`; `max |t| = 2.247 < 4.5`) plus mandatory `-O3` x86_64 assembly verification (`analysis/asm_sidechannel_audit.py`: 0 `DIV`/`IDIV` across all 595 secret-handling functions with 0 cryptographic `DIV` whitelists, 0 secret `%cl` variable shifts across 42/42 audited targets, 28/28 mandatory zero-branch targets, 27/27 mandatory zero-LUT targets, and 6/6 volatile zeroization helpers with 0 missing symbols).

---

## Quick Start

```bash
cargo test --release -p bastion-pq --lib --tests
cargo test --release -p bastion-pq --no-default-features --lib --tests
cargo build --release --workspace
./target/release/bastion info
./target/release/bastion self-test
./target/release/bastion benchmark
./target/release/bastion timing-audit
cd proofs && lake build && cd ..
python analysis/lean_rust_crosscheck.py
python analysis/cryptanalysis_scrutiny.py && python analysis/comparison_security_tests.py
```

---

## Documentation Index

| Document | Contents |
| :--- | :--- |
| [`CHANGELOG.md`](CHANGELOG.md) | Complete versioned engineering history (`v1.0.0` to `v18.0.0`) |
| [`paper/bastionpq512.pdf`](paper/bastionpq512.pdf) | **Compiled 7-page Research Preprint PDF** (`v18.0.0`) + arXiv `cs.CR` / IACR ePrint [`bastionpq512.tex`](paper/bastionpq512.tex) & [`references.bib`](paper/references.bib) |
| [`challenges/CHALLENGES.md`](challenges/CHALLENGES.md) | 15-level verifiable cryptanalytic challenge ladder (`32b` toy to full `556b` MQ, `526.9b` v11 SD, `516.6b` QC-MDPC, & LWE) |
| [`analysis/cryptanalysis_scrutiny.py`](analysis/cryptanalysis_scrutiny.py) | Self-attack scrutiny suite (XL/Gröbner, MinRank, Whipped-UOV, QC-MDPC, Albrecht Primal/DS20/BDD/Dual/Hybrid-MITM, Both-May, QROM) |
| [`docs/USAGE.md`](docs/USAGE.md) | CLI handbook, `ZeroLattice` vs. `HybridDefenseInDepth` Cargo features, 6 Rust examples, C99 quickstart |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | Full KEM, Signature, AEAD, Total Wire-Size, and Assumption-Resilience comparison tables |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Measured release timings (`11.1 ms` 24D $\Lambda_{24}$ PlainLWE decaps, `4.47 ms/sig` MQ-Tiny batch verify, `23.7 ms` BIKE encaps) & compression history |
| [`docs/FORMAL_PROOFS.md`](docs/FORMAL_PROOFS.md) | 13-module Lean 4.36.0 proof catalog, 24D $\Lambda_{24}$ Leech norm proofs, Pratt/Artin certificates, Lean↔Rust cross-check, & scope |
| [`SPECIFICATION.md`](SPECIFICATION.md) | Formal specification of all BastionPQ-512 primitives |
| [`SECURITY_ANALYSIS.md`](SECURITY_ANALYSIS.md) | Conservative cryptanalysis, Solar Dyson physics derivation, and explicit caveats |
| [`submissions/nist/SUBMISSION_PACKAGE.md`](submissions/nist/SUBMISSION_PACKAGE.md) | NIST PQC / SUPERCOP / `liboqs` C99 ABI & KAT harness |

## License

MIT License, Copyright (c) 2026 **Carsen Klock**. See [`LICENSE`](LICENSE). Independent cryptanalysis is welcomed via [`SECURITY.md`](SECURITY.md).
