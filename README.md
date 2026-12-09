# BastionPQ-512

**Experimental Zero-Structured-Ring Post-Quantum Cryptographic Research Suite (v5.2.0)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status: Experimental Research Prototype](https://img.shields.io/badge/Status-Experimental%20Research%20Prototype-yellow.svg)](#status--caveats)
[![Formal Proofs: Lean 4](https://img.shields.io/badge/Lean%204.36-8%20Modules%20%7C%200%20sorry-brightgreen.svg)](docs/FORMAL_PROOFS.md)
[![Rust Crypto Deps: Zero](https://img.shields.io/badge/Crypto%20Deps-Zero-success.svg)](crates/bastion-pq/Cargo.toml)

> **Status & Scientific Caveats:** BastionPQ-512 is a single-author **experimental research prototype** — **not production-audited cryptography**. Its novel **VOLE-in-the-Head + QuickSilver** `BastionZKP-SD-512` v5 signature (`39.5 KB`) has not yet undergone independent third-party cryptanalysis. Its Kardashev-II Solar Dyson Sphere bounds ($2^{238.72}$ Margolus-Levitin quantum ops / $2^{201.53}$ Landauer erasures over 10,000 years) strictly bound *generic/unstructured search*; structural algebraic cryptanalysis and implementation side channels remain the primary real-world threats.

---

## v5.2.0 Frontier Breakthroughs

1. **`BastionZKP-SD-512` v5 — VOLE-in-the-Head + QuickSilver (`39,506 B` / `38.58 KB`, `161 ms` sign / `134 ms` verify):**
   - Replaces multi-round MPCitH with branchless constant-time **VOLEitH + QuickSilver** over $\mathbb{F}_{2^{264}} = \mathbb{F}_{2^8}[Y]/(Y^{33} + Y^3 + \text{0x02})$ on 5-block $\mathbb{F}_{2^8}$ Syndrome Decoding ($n = 1060, k = 487, m = 573, w = 435$, 22 GGM trees × 4096 leaves). Eliminates $P_b(X)$ completely, cutting ZKP signatures to **`39.5 KB`** (**12.2× smaller than v1.0**, **21% smaller than NIST FIPS 205 `SLH-DSA-256f`**) and accelerating signing **19.7× vs. v4** (`3.18 s` → **`161 ms`**) via unrolled Keccak, zero-alloc BLAKE3/XOF, and pure-`std` multi-core tree expansion. Achieves **529.0b C / 264.5b Q** conservative Regular-BJMM key recovery and **263.0b C / 131.5b QROM** Fiat-Shamir soundness (exceeding NIST Category 5).
2. **`BastionSLH-512` v5 (`101,440 B`, `1.53 s` sign) & Dual `BastionSig-512` v5 (`140,954 B`, `1.69 s` sign / `212 ms` verify):**
   - Upgrades to WOTS-128 ($\ell = 76$) + FORS $40 \times 14$ ($2^{-512.8}$ classical / $2^{256.4}$ QROM at $2^{64}$ sigs) with **7.8× faster multi-core signing**, bringing the 100%-lattice-free dual signature down to **`140.9 KB`** (**4.93× smaller than v1.0**).
3. **Every Primary Suite Primitive Clears the 10,000-Year Solar Dyson Sphere Margolus-Levitin Quantum Bound ($2^{238.72}$) Even Under Conservative Lower-Bound Estimators:**
   - `BastionCode-512` v5 ($\omega = 269, \omega_r = 275$): **517.9b classical / 258.9b quantum** conservative DOOM + sub-linear BJMM (zero extra bytes).
   - `BastionPlainLWE-2048` v5 ($\eta = 2$, 15-bit PK `61.5 KB`, 14-bit CT `28.8 KB`, `-8.2 KB` wire): **297.4b quantum** under the paranoid `0.2075·β` quantum-walk lower bound ($\text{DFR} \le 2^{-311.6}$).
   - `BastionSig-512` v5 (AND-combiner of `BastionSLH-512` + `BastionZKP-SD-512`), `BastionCode-512`, `BastionKEM-512`, and `BastionAEAD-512` all maintain a **$\ge 256$-bit conservative QROM/quantum floor** — exceeding a 100%-efficient Full Solar Dyson Sphere ($L_\odot = 3.828 \times 10^{26}\text{ W}$) running at the **Margolus-Levitin quantum speed limit** for 10,000 years ($2^{238.72}$ ops) by **$\ge 17.3$ bits ($>160{,}000\times$)** and its **2.725 K Landauer limit** ($2^{201.53}$) by **$\ge 54.5$ bits** (for generic search).
4. **Compile-Time Profile Separation (`ZeroLattice` vs. `HybridDefenseInDepth`):**
   - `--no-default-features` compiles a strictly **100% lattice-free** binary (`BastionCode-512`, `BastionSig-512`, `BastionAEAD-512`, `BastionRatchet-512`, Shamir, certs).
   - Default (`plain-lwe`) adds unstructured `BastionPlainLWE-2048` (which *is* a lattice problem, without cyclotomic rings) hedged with `BastionCode-512` in `BastionKEM-512`.

---

## Transparent Wire Sizes & Conservative Security Bounds

All tables report **total wire bytes** (`PK + CT` or `PK + Sig`) alongside **conservative lower-bound security estimates** (DOOM, sub-linear BJMM, regular split-weight BJMM, and `0.2075·β` paranoid quantum-walk LWE):

| Scheme | Maturity | Lattice Classification | Conservative Classical / Quantum | PK / SK | Output (CT / Sig) | **Total Wire (`PK + Out`)** | Clears $2^{238.7}$ Solar Dyson ML? |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **ML-KEM-1024** *(FIPS 203)* | NIST Standard | Structured-Ring Lattice | 256.4b / 182.2b (`0.2075β`) | 1,568 B / 3,168 B | 1,568 B | **3,136 B** | ❌ |
| **ML-DSA-87** *(FIPS 204)* | NIST Standard | Structured-Ring Lattice | 252.3b / 179.3b (`0.2075β`) | 2,592 B / 4,896 B | 4,627 B | **7,219 B** | ❌ |
| **SLH-DSA-256f** *(FIPS 205)* | NIST Standard | 100% Lattice-Free | 256.0b / 128.0b | 64 B / 128 B | 49,856 B | **49,920 B** | ❌ |
| **HQC-256** *(NIST R4)* | NIST Backup | 100% Lattice-Free | 254.5b / 127.3b *(DOOM)* | 7,245 B / 7,333 B | 14,421 B | **21,666 B** | ❌ |
| **`BastionCode-512` v5** | Experimental | **100% Lattice-Free** | **517.9b / 258.9b** *(DOOM+BJMM)* | 22,597 B / 64 B | 45,130 B | **67,727 B** | **✅ (+20.2b)** |
| **`BastionKEM-512` v5** | Experimental | Lattice-Hedged Hybrid *(Code + Plain-LWE)* | **517.9b / 258.9b** *(Code)* + **297.4b** *(LWE `0.2075β`)* | 84,101 B / 64 B | 73,930 B | **158,031 B** | **✅ (+20.2b)** |
| **`BastionZKP-SD-512` v5** *(Standalone)* | Experimental | **100% Lattice-Free** *(VOLEitH+QS)* | **263.0b / 131.5b** *(QROM FS)*; **529b/264.5b** *(ISD)* | 637 B / 64 B | **39,506 B** | **40,143 B** | ❌ *(NIST L5+)* |
| **`BastionSig-512` v5** | Experimental | **100% Lattice-Free** *(Dual SLH+VOLE)* | **512.0b / 256.0b** | 64 B commit *(765 B full)* / 64 B | **140,954 B** | **141,719 B** *(self-contained)* | **✅ (+17.3b)** |

> **Key-Size vs. Wire-Size Trade-Off:** `BastionZKP-SD-512` v5 (`40.1 KB` wire) is now smaller than NIST `SLH-DSA-256f` (`49.9 KB` wire), while dual-pillar `BastionSig-512` v5 (`141.7 KB` self-contained wire) and `BastionKEM-512` v5 (`158.0 KB` wire) remain ~20×–50× larger than structured-ring `ML-KEM`/`ML-DSA`. Full comparison tables live in [`docs/COMPARISON.md`](docs/COMPARISON.md).

---

## Scope of Lean 4 Formal Proofs

The 8 Lean 4.36.0 modules in [`proofs/`](proofs/) (`lake build`, 20/20 jobs, 0 `sorry`, 0 custom axioms) formally verify **algebraic correctness** (including QuickSilver VOLEitH degree-2 completeness & soundness, 5-block split-weight bounds, Plain-LWE decoding, RS/RM decoding, Shamir, CT $\mathbb{F}_{2^8}$ inversion), **combiner reductions**, and **wire/physics arithmetic inequalities**. They do **not** prove the asymptotic hardness of SD or LWE, nor verify the Rust code against Lean. See [`docs/FORMAL_PROOFS.md`](docs/FORMAL_PROOFS.md).

---

## Quick Start

```bash
cargo test --workspace --tests --bins --lib
cargo test -p bastion-pq --no-default-features --tests --lib
cargo build --release --workspace
./target/release/bastion info
./target/release/bastion self-test
./target/release/bastion benchmark
cd proofs && lake build
python analysis/security_estimator.py && python analysis/comparison_security_tests.py && python analysis/attack_simulations.py
```

---

## Documentation Index

| Document | Contents |
| :--- | :--- |
| [`docs/USAGE.md`](docs/USAGE.md) | CLI handbook, `ZeroLattice` vs. `HybridDefenseInDepth` Cargo features, 5 Rust examples, C99 quickstart |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | Full KEM, Signature, Total Wire-Size, and Assumption-Resilience comparison tables |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Measured v5.0.0 timings (`1.02 s` VOLEitH ZKP, `84 MiB/s` AEAD) and v1.0 → v5.0 compression history |
| [`docs/FORMAL_PROOFS.md`](docs/FORMAL_PROOFS.md) | Lean 4.36.0 proof inventory plus explicit scope boundaries |
| [`SPECIFICATION.md`](SPECIFICATION.md) | Formal specification of VOLEitH + QuickSilver over $\mathbb{F}_{2^{264}}$, WOTS-128, 15b/14b Plain-LWE, and wire formats |
| [`SECURITY_ANALYSIS.md`](SECURITY_ANALYSIS.md) | Conservative cryptanalysis (DOOM, BJMM, `0.2075β`), Kardashev-II Solar Dyson physics derivation, and caveats |
| [`submissions/nist/SUBMISSION_PACKAGE.md`](submissions/nist/SUBMISSION_PACKAGE.md) | NIST PQC / SUPERCOP / `liboqs` C99 ABI & KAT harness |

## License

MIT License — Copyright (c) 2026 **Carsen Klock**. See [`LICENSE`](LICENSE). Independent cryptanalysis is welcomed via [`SECURITY.md`](SECURITY.md).
