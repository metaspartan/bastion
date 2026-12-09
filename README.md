# BastionPQ-512

**Experimental Zero-Structured-Ring Post-Quantum Cryptographic Research Suite (v4.0.0)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status: Experimental Research Prototype](https://img.shields.io/badge/Status-Experimental%20Research%20Prototype-yellow.svg)](#status--caveats)
[![Formal Proofs: Lean 4](https://img.shields.io/badge/Lean%204.36-8%20Modules%20%7C%200%20sorry-brightgreen.svg)](docs/FORMAL_PROOFS.md)
[![Rust Crypto Deps: Zero](https://img.shields.io/badge/Crypto%20Deps-Zero-success.svg)](crates/bastion-pq/Cargo.toml)

> **Status & Caveats:** BastionPQ-512 is a single-author **experimental research prototype** — **not production-audited cryptography**. Its novel components (in particular the 5-block $\mathbb{F}_{2^8}$ split-weight `BastionZKP-SD-512` Hypercube-MPCitH signature) have not undergone independent public cryptanalysis. Its design explicitly trades **substantially larger wire sizes** (~56–170 KB signatures, ~68–166 KB KEM exchanges vs. ~3–7 KB for ML-KEM/ML-DSA) for zero cyclotomic ring lattices, dual-assumption combiners, and higher nominal/conservative asymptotic security margins.

---

## Architecture & Exact Lattice Classification

BastionPQ-512 avoids **structured cyclotomic polynomial rings** (`ML-KEM`, `ML-DSA`, `FN-DSA`) entirely and exposes two compile-time profiles in [`crates/bastion-pq/Cargo.toml`](crates/bastion-pq/Cargo.toml):

1. **`ZeroLattice` Profile (`cargo build -p bastion-pq --no-default-features`) — 100% Lattice-Free:**
   - Compiles **zero lattice code**. Includes `BastionCode-512` (QC-SD code KEM), `BastionSig-512` (`BastionSLH-512` dual-hash hypertree + `BastionZKP-SD-512` 5-block $\mathbb{F}_{2^8}$ Hypercube-MPCitH), `BastionAEAD-512`, `BastionHash-512`, `BastionKDF-512`, `BastionRatchet-512`, Shamir $t$-of-$n$ custody, PEM armor, and 64-bit-timestamp PQ certificates.
2. **`HybridDefenseInDepth` Profile (default `plain-lwe` feature) — Zero Structured Rings, Lattice-Hedged:**
   - Adds `BastionPlainLWE-2048` (**unstructured matrix Learning With Errors**, which *is* a lattice problem, without polynomial ring structure) combined with non-lattice `BastionCode-512` into `BastionKEM-512`. If lattices fail completely, the non-lattice code leg remains intact; if QC-SD fails, the unstructured LWE leg remains intact.

---

## Transparent Wire Sizes & Conservative Security Bounds

Unlike key-only comparisons, the table below reports **total wire bytes** (`PK + CT` or `PK + Sig`) alongside **conservative lower-bound security estimates** (subtracting DOOM quasi-cyclic speedup, sub-linear BJMM margins, regular split-weight combinatorial loss, and the `0.2075·β` quantum-walk LWE lower bound):

| Scheme | Maturity | Lattice Classification | Conservative Classical / Quantum | PK / SK | Output (CT / Sig) | **Total Wire (`PK + Out`)** |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **ML-KEM-1024** *(FIPS 203)* | NIST Standard | Structured-Ring Lattice | 256.4b / 182b (`0.2075β`) | 1,568 B / 3,168 B | 1,568 B | **3,136 B** |
| **ML-DSA-87** *(FIPS 204)* | NIST Standard | Structured-Ring Lattice | 252.3b / 179b (`0.2075β`) | 2,592 B / 4,896 B | 4,627 B | **7,219 B** |
| **SLH-DSA-256f** *(FIPS 205)* | NIST Standard | 100% Lattice-Free | 256.0b / 128.0b | 64 B / 128 B | 49,856 B | **49,920 B** |
| **HQC-256** *(NIST R4)* | NIST Backup | 100% Lattice-Free | 254.5b / 127.3b *(DOOM)* | 7,245 B / 7,333 B | 14,421 B | **21,666 B** |
| **`BastionCode-512`** | Experimental | **100% Lattice-Free** | **505.8b / 252.9b** *(DOOM+BJMM)* | 22,597 B / 64 B | 45,130 B | **67,727 B** |
| **`BastionKEM-512`** | Experimental | Lattice-Hedged Hybrid *(Code + Plain-LWE)* | **505.8b / 252.9b** *(Code)* + **308.8b** *(LWE `0.2075β`)* | 88,197 B / 64 B | 78,026 B | **166,223 B** |
| **`BastionZKP-SD-512` v4** | Experimental | **100% Lattice-Free** *(5-Block $\mathbb{F}_{2^8}$)* | **527.3b / 263.7b** *(Reg-BJMM)*, $2^{-273.3}$ ZKP | 664 B / 64 B | **56,392 B** | **57,056 B** |
| **`BastionSig-512` v4** | Experimental | **100% Lattice-Free** *(Dual SLH+ZKP)* | **512.0b / 256.0b** | 64 B commit *(792 B full)* / 64 B | **168,848 B** | **169,640 B** *(self-contained)* |

> **Key-Size vs. Wire-Size Trade-Off:** `CompactSigPublicKey` (64 B) is a hash commitment to the 792 B full signature public key; `SelfContainedSignature` bundles the 792 B full key with the 168,848 B dual signature (**169,640 B total wire**). Full comparison tables live in [`docs/COMPARISON.md`](docs/COMPARISON.md).

---

## Scope of Lean 4 Formal Proofs

The 8 Lean 4.36.0 modules in [`proofs/`](proofs/) (`lake build`, 20/20 jobs, 0 `sorry`, 0 custom axioms) formally verify **algebraic correctness** (Beaver MPC identity, vanishing-polynomial 5-block weight bound, Plain-LWE decoding, RS/RM bounded-distance decoding, Shamir reconstruction, CT $\mathbb{F}_{2^8}$ Fermat inversion), **combiner reductions** (AND-combiner EUF-CMA/SUF-CMA, XOR-combiner bijection, committed-PK equivalence), and **parameter arithmetic inequalities**. They do **not** prove the asymptotic computational hardness of Syndrome Decoding or LWE, nor substitute for independent cryptanalysis. See [`docs/FORMAL_PROOFS.md`](docs/FORMAL_PROOFS.md).

---

## Quick Start

```bash
cargo test --workspace --tests --bins --lib
cargo test -p bastion-pq --no-default-features --tests --lib
cargo build --release --workspace
./target/release/bastion info
./target/release/bastion self-test
./target/release/bastion benchmark
```

Run the 5 Rust examples, Lean 4 proof checker, and cryptanalytic scripts:

```bash
cargo run --release --example 01_hybrid_kem_and_aead
cargo run --release --example 02_compact_64byte_signatures
cargo run --release --example 03_pq_ratchet_messaging
cargo run --release --example 04_shamir_threshold_custody
cargo run --release --example 05_ten_thousand_year_certificates
cd proofs && lake build
python analysis/security_estimator.py && python analysis/comparison_security_tests.py && python analysis/attack_simulations.py
```

---

## Documentation Index

| Document | Contents |
| :--- | :--- |
| [`docs/USAGE.md`](docs/USAGE.md) | CLI handbook, `ZeroLattice` vs. `HybridDefenseInDepth` Cargo features, Rust examples, C99 quickstart |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | Full KEM, Signature, Wire-Size, and Assumption-Resilience comparison tables |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Measured v4.0.0 timings, AEAD throughput, and v1.0 → v4.0 size compression history |
| [`docs/FORMAL_PROOFS.md`](docs/FORMAL_PROOFS.md) | Lean 4.36.0 proof inventory plus explicit scope boundaries |
| [`SPECIFICATION.md`](SPECIFICATION.md) | Mathematical specification, v4.0.0 5-block $\mathbb{F}_{2^8}$ MPCitH, WOTS-64, and wire formats |
| [`SECURITY_ANALYSIS.md`](SECURITY_ANALYSIS.md) | Conservative & standard cryptanalysis (DOOM, BJMM, `0.2075β`), empirical simulations, caveats |
| [`submissions/nist/SUBMISSION_PACKAGE.md`](submissions/nist/SUBMISSION_PACKAGE.md) | NIST PQC / SUPERCOP / `liboqs` C99 ABI & KAT harness |

## License

MIT License — Copyright (c) 2026 **Carsen Klock**. See [`LICENSE`](LICENSE). Independent cryptanalysis and bug reports are welcome via [`SECURITY.md`](SECURITY.md).
