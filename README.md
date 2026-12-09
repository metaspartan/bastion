# BastionPQ-512

**10,000-Year, Zero-Structured-Lattice, Full-Stack Post-Quantum Cryptographic Suite**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Formal Proofs: Lean 4](https://img.shields.io/badge/Lean%204.36-8%20Modules%20%7C%200%20sorry-brightgreen.svg)](docs/FORMAL_PROOFS.md)
[![Rust Crypto Deps: Zero](https://img.shields.io/badge/Crypto%20Deps-Zero-success.svg)](crates/bastion-pq/Cargo.toml)
[![NIST / SUPERCOP C99 ABI](https://img.shields.io/badge/C99%20ABI-NIST%20%2F%20SUPERCOP%20%2F%20OQS-orange.svg)](submissions/nist/SUBMISSION_PACKAGE.md)

**BastionPQ-512** is a zero-dependency Rust + C99 post-quantum cryptographic suite designed to replace legacy and NIST Level 5 cryptography across the entire stack. It eliminates structured cyclotomic ring lattices (`ML-KEM`, `ML-DSA`, `Falcon`), combines independent non-lattice hard problems at **512-bit classical / $\ge 256$-bit quantum security**, uses **64-byte compact keys**, and ships with **machine-checked Lean 4 proofs** and **live 10,000-year attack simulations**.

---

## Key Highlights

- **Zero Structured Rings & Zero Lattice Dependency:** `BastionSig-512` is **100% lattice-free** (`BastionSLH-512` dual-hash hypertree + novel `BastionZKP-SD-512` Hypercube Polynomial-Identity GGM-Tree MPCitH over unstructured $\mathbb{F}_{2^8}$ syndrome decoding). `BastionKEM-512` pairs 0%-lattice `BastionCode-512` with unstructured dense matrix `BastionPlainLWE-2048` (and works standalone in 0%-lattice mode).
- **64-Byte Compact Keys:** `CompactSigPublicKey` (**64 B** — 40× smaller than ML-DSA-87), `CompactSigSecretKey` (**64 B**), and `CompactKemSecretKey` (**64 B** — 49× smaller than ML-KEM-1024), proven EUF-CMA equivalent in Lean 4.
- **Branchless Constant-Time Core:** Zero secret-indexed finite-field lookup tables (`gf256_mul_ct`, `gf256_inv_ct`), constant-time equality/selection, and volatile secret zeroization on drop.
- **Full-Stack Drop-In Replacement:** KEM, Signatures, 512-bit AEAD (`78 MiB/s`), HKDF/MAC/Memory-Hard PWKDF, Forward-Secret PQ Ratchet, Information-Theoretic Shamir $t$-of-$n$ Custody, PEM Armor, 10,000-Year Certificates, CLI, and C99 ABI.

---

## Snapshot Comparison

| Scheme | Structured Ring Risk | Classical / Quantum | Compact PK / SK | Output (CT / Sig) | Survives All 6 Threats | Lean 4 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **RSA-2048 / ECDSA** | Broken (Shor) | 112–128b / **0b** | 33–256 B / 32–1190 B | 64–256 B | ❌ (2–3/6) | ❌ |
| **ML-KEM-1024** *(FIPS 203)* | **Yes** | 256b / 128b SS | 1,568 B / 3,168 B | 1,568 B | ❌ (1/6) | ❌ |
| **ML-DSA-87** *(FIPS 204)* | **Yes** | 252b / 128b | 2,592 B / 4,896 B | 4,627 B | ❌ (1/6) | ❌ |
| **SLH-DSA-256f** *(FIPS 205)* | None | 256b / 128b | 64 B / 128 B | 49,856 B | ❌ (3/6) | ❌ |
| **HQC-256** *(NIST R4)* | None | 262b / 131b | 7,245 B / 32 B | 14,421 B | ❌ (3/6) | ❌ |
| **`BastionCode-512`** *(0%-Lattice)* | **None** | **526.6b / 263.3b** | 22,597 B / **64 B** | 45,130 B | **✅ (6/6)** | **✅** |
| **`BastionKEM-512`** *(Dual-Pillar)* | **Zero Ring** | **434–526b / 263–394b** | 88,197 B / **64 B** | 78,026 B | **✅ (6/6)** | **✅** |
| **`BastionZKP-SD-512` v3** *(0%-Lattice)* | **None (CT)** | **543.1b / 275b ZKP** | 608 B / **64 B** | **71,692 B** | **✅ (6/6)** | **✅** |
| **`BastionSig-512` v3** *(Dual 0%-Lattice)* | **None (CT)** | **>512b / >256b** | **64 B / 64 B** | **197,204 B** | **✅ (6/6)** | **✅** |

> Full tables & threat survival audit: [`docs/COMPARISON.md`](docs/COMPARISON.md)

---

## Quick Start

```bash
cargo test --workspace --tests --bins --lib
cargo build --release --workspace
./target/release/bastion self-test
./target/release/bastion e2e-demo
./target/release/bastion benchmark
```

Run the 5 standalone Rust examples, Lean 4 proofs, and cryptanalytic simulations:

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

## Documentation & Submissions

| Document | Contents |
| :--- | :--- |
| [`docs/USAGE.md`](docs/USAGE.md) | CLI handbook (`keygen`, `sign`, `verify`, `encrypt`, `decrypt`), Rust examples, and C99 quickstart |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | Full KEM, Signature, Symmetric, Full-Stack & 6-Threat Survival comparison tables |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Measured timings, AEAD throughput, and v1.0 → v3.x size compression history |
| [`docs/FORMAL_PROOFS.md`](docs/FORMAL_PROOFS.md) | Complete index of all 8 Lean 4.36.0 proof modules (20/20 jobs, 0 `sorry`) |
| [`SPECIFICATION.md`](SPECIFICATION.md) | Formal mathematical specification, domain separation tags, and wire formats |
| [`SECURITY_ANALYSIS.md`](SECURITY_ANALYSIS.md) | Cryptanalysis report, 10,000-year physical limits, and scientific caveats |
| [`submissions/nist/SUBMISSION_PACKAGE.md`](submissions/nist/SUBMISSION_PACKAGE.md) | Official NIST PQC, SUPERCOP/eBACS, and Open Quantum Safe (`liboqs`) packages + `.req`/`.rsp` KATs |

## License

MIT License — Copyright (c) 2026 **Carsen Klock**. See [`LICENSE`](LICENSE). Open third-party cryptanalysis and formal audits are welcomed via [`SECURITY.md`](SECURITY.md).
