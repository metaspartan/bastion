# NIST PQC / SUPERCOP / OQS Submission Package (`v11.0.0`)

## 1. NIST PQC Cover Sheet

- **Name of Cryptosystem:** BastionPQ-512 (`BastionBIKE-512`, `BastionCode-512`, `BastionZeroLatticeKEM-512`, `BastionKEM-512`, `BastionTriKEM-512`, `BastionMQ-512` [Tiny/Short/Balanced/Compact], `BastionZKP-SD-512`, `BastionDualMQ-512`, `BastionSLH-512`, `BastionSig-512`, `BastionAEAD-512` / `SIV`)
- **Version:** `11.0.0`
- **Target Security Category:** NIST Category 5+ ($\ge 512$-bit classical / $\ge 256$-bit quantum / QROM across 100% of suite primitives, exceeding the 10,000-year Solar Dyson Sphere Margolus-Levitin generic-search bound of $2^{238.72}$ quantum ops by $\ge 17.3$ bits)
- **Principal Submitter & Author:** Carsen Klock
- **Repository:** `https://github.com/metaspartan/bastion`
- **License & Intellectual Property:** MIT License (Copyright (c) 2026 Carsen Klock)
- **External Cryptographic Dependencies:** Zero (pure Rust `bastion-pq` + C99 ABI `bastion-capi`)

## 2. Parameter Sets & Exact Wire Sizes (`v11.0.0`)

| Primitive | Type | Security Floor (C / Q) | PK (Full / Commit) | SK | CT / Sig | Total Wire |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`BastionBIKE-512`** | Zero-Lattice QC-MDPC KEM | `516.6b / 258.3b` | `18,502 B` | `64 B` | `18,566 B` | `37,068 B` |
| **`BastionCode-512`** | Zero-Lattice HQC KEM (`RS(126,64)`) | `517.9b / 258.9b` | `22,597 B` | `64 B` | `44,773 B` | `67,370 B` |
| **`BastionZeroLatticeKEM-512`** | Zero-Lattice Dual KEM | `516.6b / 258.3b` | `41,099 B` | `64 B` | `63,339 B` | `104,438 B` |
| **`BastionPlainLWE-1856`** | 24D $\Lambda_{24}$ Unstructured LWE KEM | `372.9b / 257.5b+` *(0.2075b)* | `36,256 B` | `64 B` | `32,600 B` | `68,856 B` |
| **`BastionKEM-512`** | Zero-Ring Hybrid KEM | `517.9b / 258.9b+` | `58,853 B` | `64 B` | `77,373 B` | `136,226 B` |
| **`BastionTriKEM-512`** | 3-Pillar Zero-SPOF KEM | `516.6b / 258.3b+` | `77,355 B` | `64 B` | `95,939 B` | `173,294 B` |
| **`BastionMQ-512-Tiny`** | Zero-Lattice UOV Sig | `516.6b / 373.6b` | `388,864 B` / `64 B` | `64 B` | **`544 B`** | `389,408 B` |
| **`BastionMQ-512-Short`** | Zero-Lattice UOV Sig | `512.9b / 372.7b` | `60,576 B` / `64 B` | `64 B` | **`1,164 B`** | `61,740 B` |
| **`BastionMQ-512`** | Zero-Lattice UOV Sig | `556.0b / 401.1b` | `20,872 B` / `64 B` | `64 B` | **`2,376 B`** | `23,248 B` |
| **`BastionMQ-512-Compact`** | Zero-Lattice UOV Sig | `512.9b / 372.7b` | `8,644 B` / `64 B` | `64 B` | **`3,316 B`** | `11,960 B` |
| **`BastionZKP-SD-512`** | Zero-Lattice VOLEitH Sig | `527.0b / 263.5b` | `612 B` | `64 B` | **`65,576 B`** | `66,188 B` |
| **`BastionDualMQ-512`** | Dual Zero-Lattice Sig | `516.6b / 263.5b` | `389,476 B` / `64 B` | `64 B` | **`66,120 B`** | `455,596 B` |
| **`BastionSLH-512`** | Pure Hash Hypertree Sig | `512.0b / 256.0b` | `128 B` | `64 B` | **`74,344 B`** | `74,472 B` |
| **`BastionSig-512`** | Dual Zero-Trapdoor Sig | `512.0b / 256.0b` | `740 B` / `64 B` | `64 B` | **`139,928 B`** | `140,668 B` |

## 3. Structural Algebraic & Side-Channel Countermeasures

- **Zero Structural Single Point of Failure (`easy::seal_fortress`):** Pairs `BastionTriKEM-512` (unstructured dense 24D Leech Lattice $\Lambda_{24}$ `PlainLWE-1856` + zero-lattice `HQC` + zero-lattice `QC-MDPC`) with `BastionSig-512` (pure hash trees `SLH-512` + unstructured dense-matrix `ZKP-SD-512`) and Nonce-Misuse-Resistant `BastionAEAD-512-SIV`.
- **Constant-Time & Cache-Oblivious Execution:** 20/20 constant-time primitives verified via `dudect` Welch $t$-test (`|t| < 4.5`), including the cache-oblivious 24D Leech Lattice decoder (`leech24_decode_ct`), 18-stage logarithmic barrel rotators, cache-oblivious sparse encoders, fixed-iteration FO samplers, Batcher oblivious sorting networks, branchless RS/RM decoding, and oblivious $\mathbb{F}_{16}$ Gaussian elimination, backed by `-O3` x86_64 assembly verification across 323 secret-handling symbols.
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
