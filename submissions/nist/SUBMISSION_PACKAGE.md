# NIST PQC / SUPERCOP / OQS Submission Package (`v18.0.0`)

## 1. NIST PQC Cover Sheet

- **Name of Cryptosystem:** BastionPQ-512 (`BastionPrimeKEM-512`, `BastionBIKE-512`, `BastionCode-512`, `BastionZeroLatticeKEM-512`, `BastionKEM-512`, `BastionTriKEM-512`, `BastionMQ-512` [Ultra/Tiny/Short/Balanced/Compact], `BastionThresholdMQ-512`, `BastionBatchMQ-512`, `BastionMQOM-512`, `BastionZKP-SD-512`, `BastionDualMQ-512`, `BastionSLH-512`, `BastionSig-512`, `BastionAEAD-512` / `SIV`)
- **Version:** `18.0.0`
- **Target Security Category:** NIST Category 5+ ($\ge 512$-bit classical / $\ge 256$-bit quantum / QROM across 100% of suite primitives, exceeding the 10,000-year Solar Dyson Sphere Margolus-Levitin generic-search bound of $2^{238.72}$ quantum ops by $\ge 17.3$ bits)
- **Principal Submitter & Author:** Carsen Klock
- **Repository:** `https://github.com/metaspartan/bastion`
- **License & Intellectual Property:** MIT License (Copyright (c) 2026 Carsen Klock)
- **External Cryptographic Dependencies:** Zero (pure Rust `bastion-pq` + C99 ABI `bastion-capi`)

## 2. Parameter Sets & Exact Wire Sizes (`v18.0.0`)

| Primitive | Type | Security Floor (C / Q) | PK (Full / Commit) | SK | CT / Sig | Total Wire |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`BastionPrimeKEM-512`** | Non-Cyclotomic Prime-Field KEM (`DFR=0`) | `410.8b / 292.0b` *(0.2075b)* | **`3,214 B`** (`3.14 KB`) | `64 B` | **`2,819 B`** (`2.75 KB`) | **`6,033 B`** (`5.89 KB`) |
| **`BastionBIKE-512`** | Zero-Lattice QC-MDPC KEM | `516.6b / 258.3b` | `18,502 B` | `64 B` | `18,566 B` | `37,068 B` |
| **`BastionCode-512`** | Zero-Lattice HQC KEM (`RS(126,64)` `FO_m^⊥`) | `517.9b / 258.9b` | `22,597 B` | `64 B` | `44,709 B` | `67,306 B` |
| **`BastionZeroLatticeKEM-512`** | Zero-Lattice Dual KEM | `516.6b / 258.3b` | `41,099 B` | `64 B` | `63,275 B` | `104,374 B` |
| **`BastionPlainLWE-1856`** | 24D $\Lambda_{24}$ + r9410 Unstructured LWE KEM | `372.9b / 257.5b+` *(0.2075b)* | `36,256 B` | `64 B` | `30,774 B` | `67,030 B` |
| **`BastionKEM-512`** | Zero-Ring Hybrid KEM | `517.9b / 258.9b+` | `58,853 B` | `64 B` | `75,483 B` | `134,336 B` |
| **`BastionTriKEM-512`** | 3-Pillar Zero-SPOF KEM | `516.6b / 258.3b+` | `77,355 B` | `64 B` | `94,049 B` | `171,404 B` |
| **`BastionMQ-512-Ultra`** | Zero-Lattice Pure UOV Sig ($k=1$) | `516.6b / 283.7b` | `3.31 MB` / `64 B` | `64 B` | **`368 B`** | `3.31 MB` (`64 B` commit) |
| **`BastionThresholdMQ-512`** | Zero-STARK $N \to 1$ Quorum Agg | `516.6b / 373.6b` | `388,864 B` / `64 B` | `64 B` | **`544 B` ($N\to 1$)** | **`544 B` on-chain** |
| **`BastionMQ-512-Tiny`** | Zero-Lattice UOV Sig | `516.6b / 373.6b` | `388,864 B` / `64 B` | `64 B` | **`544 B`** | `389,408 B` |
| **`BastionMQ-512-Short`** | Zero-Lattice UOV Sig | `512.9b / 372.7b` | `60,576 B` / `64 B` | `64 B` | **`1,164 B`** | `61,740 B` |
| **`BastionMQ-512`** | Zero-Lattice UOV Sig (4-Word 256) | `523.2b / 379.6b` | **`17,472 B`** / `64 B` | `64 B` | **`2,240 B`** | **`19,712 B`** |
| **`BastionMQ-512-Compact`** | Zero-Lattice UOV Sig | `512.9b / 372.7b` | `8,644 B` / `64 B` | `64 B` | **`3,316 B`** | `11,960 B` |
| **`BastionMQOM-512`** | Zero-Trapdoor Random $\mathbb{F}_4$ MQ + $\mathbb{F}_{2^{512}}$ VOLEitH | `512.0b / 256.0b` | **`148 B`** | `64 B` | **`38,452 B`** | **`38,600 B`** |
| **`BastionZKP-SD-512`** | Zero-Lattice VOLEitH Sig ($\mathbb{F}_{2^{512}}$) | `512.0b / 256.0b` | **`609 B`** | `64 B` | **`63,221 B`** | `63,830 B` |
| **`BastionDualMQ-512`** | Dual Zero-Lattice Sig | `512.0b / 256.0b` | `389,473 B` / `64 B` | `64 B` | **`63,765 B`** | `453,238 B` |
| **`BastionSLH-512`** | Pure Hash Hypertree Sig (`WOTS-512+C`) | `512.0b / 256.0b` | `128 B` | `64 B` | **`69,608 B`** | `69,736 B` |
| **`BastionSig-512`** | Dual Zero-Trapdoor Sig | `512.0b / 256.0b` | `737 B` / `64 B` | `64 B` | **`132,837 B`** | `133,574 B` |

## 3. Structural Algebraic & Side-Channel Countermeasures

- **Zero Structural Single Point of Failure (`easy::seal_fortress`):** Pairs `BastionTriKEM-512` (unstructured dense 24D Leech Lattice $\Lambda_{24}$ + `5-in-66b` Barrett radix-`9410` `PlainLWE-1856` + zero-lattice `HQC` `FO_m^⊥` + zero-lattice `QC-MDPC`) with `BastionSig-512` (pure hash trees `SLH-512` + unstructured dense-matrix `ZKP-SD-512`) and Nonce-Misuse-Resistant `BastionAEAD-512-SIV`.
- **Constant-Time & Cache-Oblivious Execution:** 29/29 constant-time primitives verified via `dudect` Welch $t$-test (`max |t| = 1.813 < 4.5`), including `threshold_mq_round2_dpa_zero_vs_high`, `armor_b64_secret_zero_vs_random`, DPA-masked `prime_kem_decaps_valid_vs_invalid`, `prime_kem_decaps_valid_vs_malformed_coeff`, `radix9410_pack_ct`, `f4_to_f256_ct`, `f16_to_f256_ct`, `f496_mul`, `f512_mul`, the cache-oblivious 24D Leech Lattice decoder (`leech24_decode_ct`), straight-line zero-branch `fq_inv_ct` and `fq_mod_ct`, 18-stage logarithmic barrel rotators, cache-oblivious sparse encoders, fixed-iteration FO samplers, division-free Batcher oblivious sorting networks (`ct_sort_usize` & `ct_sort_u64`), branchless RS/RM decoding, and oblivious $\mathbb{F}_{16}$ Gaussian elimination, backed by mandatory `-O3` x86_64 assembly verification across 486 secret-handling symbols (24/24 mandatory zero-branch targets, 38 varshift targets, 0 cryptographic `DIV` whitelists, 0 missing symbols).
- **First-Order DPA Masking & Fault Injection Checks:** Per-invocation atomic-counter fresh masking (`ct::fresh_mask_seed`) across `PlainLWE`, `Code`, `BIKE`, and `MQ`, plus sign-then-verify / algebraic fault detection and volatile zeroization of all secret heap/stack buffers.
- **Formal Verification (Lean 4.36.0):** 13 proof modules, 0 `sorry`, 0 custom axioms, including `SideChannelMasking.lean`, `Combiners.lean`, `NumberTheory.lean`, and live bit-for-bit Lean-to-Rust differential cross-verification.

## 4. Intellectual Property Declaration

I, **Carsen Klock**, as author of **BastionPQ-512**, declare that no patents, patent applications, or proprietary IP encumbrances are claimed over the BastionPQ-512 algorithms, parameters, or implementations; all artifacts are unconditionally released under the **MIT License** (`LICENSE`).

## 5. Build, NIST KAT Generation, & Verification Instructions

```bash
cargo build --release --workspace
cargo test --release -p bastion-pq --lib --tests
cargo test --release -p bastion-pq --no-default-features --lib --tests
gcc -O2 submissions/nist/kat/PQCgenKAT_kem.c -I submissions/nist/include target/release/bastion_capi.dll -o target/release/PQCgenKAT_kem
./target/release/PQCgenKAT_kem
gcc -O2 submissions/nist/kat/PQCgenKAT_sign.c -I submissions/nist/include target/release/bastion_capi.dll -o target/release/PQCgenKAT_sign
./target/release/PQCgenKAT_sign
python submissions/nist/verify_nist_kats.py
gcc -O2 submissions/nist/e2e_protocol_verify.c -I submissions/nist/include target/release/bastion_capi.dll -o target/release/e2e_protocol_verify
./target/release/e2e_protocol_verify
./target/release/bastion post
./target/release/bastion timing-audit
cd proofs && lake build && cd .. && python analysis/lean_rust_crosscheck.py
```

## 6. Supporting Technical Artifacts

- **Specification:** [`SPECIFICATION.md`](../../SPECIFICATION.md)
- **Conservative Cryptanalysis & Solar Dyson Physics:** [`SECURITY_ANALYSIS.md`](../../SECURITY_ANALYSIS.md)
- **Lean 4 Formal Proofs (13 modules, 0 `sorry`):** [`docs/FORMAL_PROOFS.md`](../../docs/FORMAL_PROOFS.md)
- **NIST SP 800-22 / SAC / ACVP Compliance Tests:** [`crates/bastion-pq/tests/nist_compliance_tests.rs`](../../crates/bastion-pq/tests/nist_compliance_tests.rs)
- **Conservative Estimators & Scrutiny:** [`analysis/security_estimator.py`](../../analysis/security_estimator.py), [`analysis/cryptanalysis_scrutiny.py`](../../analysis/cryptanalysis_scrutiny.py), [`analysis/comparison_security_tests.py`](../../analysis/comparison_security_tests.py)
- **Benchmark Metadata:** [`submissions/oqs/META.yml`](../oqs/META.yml) and [`submissions/supercop/`](../supercop/)
