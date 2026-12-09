# BastionPQ-512

**Experimental Zero-Structured-Ring Post-Quantum Cryptographic Research Suite (v7.0.0)**

[![CI](https://github.com/metaspartan/bastion/actions/workflows/ci.yml/badge.svg)](https://github.com/metaspartan/bastion/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status: Experimental Research Prototype](https://img.shields.io/badge/Status-Experimental%20Research%20Prototype-yellow.svg)](#status--caveats)
[![Formal Proofs: Lean 4](https://img.shields.io/badge/Lean%204.36-10%20Modules%20%7C%200%20sorry%20%7C%20Rust%20Cross--Verified-brightgreen.svg)](docs/FORMAL_PROOFS.md)
[![Constant-Time Audit: dudect](https://img.shields.io/badge/dudect%20Timing-max%20%7Ct%7C%20%3D%201.83%20%3C%204.5-brightgreen.svg)](#side-channel--formal-verification-scope)
[![Rust Crypto Deps: Zero](https://img.shields.io/badge/Crypto%20Deps-Zero-success.svg)](crates/bastion-pq/Cargo.toml)

> **Status & Scientific Caveats:** BastionPQ-512 is a single-author **experimental research prototype** — **not production-audited cryptography**. Its novel **VOLE-in-the-Head + QuickSilver** signatures (`BastionZKP-SD-512` `34.5 KB` / `BastionZKP-SD-512-Q256` `74.8 KB`) and custom parameters have not undergone independent third-party cryptanalysis. Its Kardashev-II Solar Dyson Sphere physics bounds ($2^{238.72}$ Margolus-Levitin quantum ops / $2^{201.53}$ Landauer erasures over 10,000 years) strictly bound *generic/unstructured search*; structural algebraic cryptanalysis and microarchitectural side channels remain the primary real-world risks.

---

## v7.0.0 Frontier Breakthroughs

0. **NEW `BastionMQ-512` (100% Lattice-Free Whipped-UOV over $\mathbb{F}_{16}$, `2,384 B` / `2.33 KB` Signature, `1.94×` Smaller than `ML-DSA-87`, `39 ms` Sign / `22 ms` Verify):**
   - Scales the NIST Round 3 MAYO Whipped-UOV construction to $m = v = 272, o = 18, k = 16, n = 290, q = 16$ emulsified over the Rabin-proven irreducible polynomial $f(z) = z^{272} + z^5 + z^2 + \mathrm{0x02} \in \mathbb{F}_{16}[z]$ using 64-wide bit-sliced constant-time $\mathbb{F}_{16}$ arithmetic.
   - Enforces $v = n - o = m$ (neutralizing Furue-Ikematsu Rectangular MinRank attacks) and $n / o = 16.1 \gg 3$ (blocking intersection attacks), achieving **`556.0b` classical / `401.1b` quantum** against Thomae-Wolf underdetermined Direct XL-Wiedemann and **`1,016b` C / `508b` Q** against Kipnis-Shamir (clearing the 10,000-year Solar Dyson Sphere $2^{238.72}$ generic bound by **`+162.4` bits**).
   - **Signature = `2,384 B` (`2.33 KB`)**, **SK = `64 B`**, **Committed PK = `64 B`** (`23,320 B` full PK, `25,704 B` total wire: half the wire of NIST `SLH-DSA-256f`), with Whipped-UOV completeness formally proven in 10th Lean 4 module [`WhippedUov.lean`](proofs/BastionProofs/WhippedUov.lean) and exported in the C99 ABI (`bastion_mq512_*`). *(Honest caveat: MQ trapdoors carry richer algebraic structure than hash-only `BastionSLH-512`; use `BastionSig-512` when maximal assumption conservatism outweighs signature size.)*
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
| **ML-DSA-87** *(FIPS 204)* | NIST Standard | Structured-Ring Lattice | 252.3b / 179.3b (`0.2075β`) | 2,592 B / 4,896 B | 4,627 B | **7,219 B** | ❌ |
| **SLH-DSA-256f** *(FIPS 205)* | NIST Standard | 100% Lattice-Free | 256.0b / 128.0b | 64 B / 128 B | 49,856 B | **49,920 B** | ❌ |
| **HQC-256** *(NIST R4)* | NIST Backup | 100% Lattice-Free | 254.5b / 127.3b *(DOOM)* | 7,245 B / 7,333 B | 14,421 B | **21,666 B** | ❌ |
| **`BastionCode-512` v6** | Experimental | **100% Lattice-Free** | **517.9b / 258.9b** *(DOOM+BJMM)* | 22,597 B / 64 B | 45,130 B | **67,727 B** | **✅ (+20.2b)** |
| **`BastionKEM-512` v6** | Experimental | Lattice-Hedged Hybrid *(Code + Plain-LWE-1920)* | **517.9b / 258.9b** *(Code)* + **272.9b** *(Dual `0.2075β`)* | 76,421 B / 64 B | 72,138 B | **148,559 B** | **✅ (+20.2b)** |
| **`BastionMQ-512` v7** *(NEW!)* | Experimental | **100% Lattice-Free** *(Whipped UOV $\mathbb{F}_{16}$)* | **556.0b / 401.1b** *(Direct TW)*; $v=m$ *(no Rect-MR)* | **64 B commit** *(23,320 B full)* / **64 B** | **`2,384 B`** *(1.94× smaller than ML-DSA-87!)* | **25,704 B** | **✅ (+162.4b)** |
| **`BastionZKP-SD-512` v6** *(Cat 5+)* | Experimental | **100% Lattice-Free** *(VOLEitH+QS)* | **263.0b / 131.5b** *(QROM FS)*; **529b/264.5b** *(ISD)* | 637 B / 64 B | **35,369 B** | **36,006 B** | ❌ *(NIST L5+)* |
| **`BastionZKP-SD-512-Q256` v6** | Experimental | **100% Lattice-Free** *(VOLEitH $\mathbb{F}_{2^{520}}$)* | **515.0b / 257.5b** *(QROM FS)*; **529b/264.5b** *(ISD)* | 637 B / 64 B | **76,598 B** | **77,235 B** | **✅ (+18.8b)** |
| **`BastionSLH-512` v6** *(Standalone)* | Experimental | **100% Lattice-Free** *(WOTS+C / FORS+C)* | **512.0b / 256.0b** *(FORS 516b/258b)* | 128 B / 64 B | **89,840 B** | **89,968 B** | **✅ (+17.3b)** |
| **`BastionSig-512` v6** *(Dual)* | Experimental | **100% Lattice-Free** *(Dual SLH+VOLE)* | **512.0b / 256.0b** | 64 B commit *(765 B full)* / 64 B | **125,217 B** | **125,982 B** *(self-contained)* | **✅ (+17.3b)** |

> **Key-Size vs. Wire-Size Trade-Off:** Secret keys and committed signature public keys are 64 bytes (40× smaller than `ML-DSA-87`'s 2,592 B PK), while signatures and ciphertexts are substantially larger than structured-ring lattice schemes (`ML-KEM` / `ML-DSA`) — the unavoidable cost of eliminating structured rings and doubling the quantum security floor to $\ge 256$ bits. Standalone `BastionZKP-SD-512` v6 (`36.0 KB` wire) is 27.9% smaller than NIST `SLH-DSA-256f` (`49.9 KB` wire).

---

## Side-Channel & Formal Verification Scope

- **Lean 4.36.0 Formal Proofs (`proofs/`, 9 modules, 27 Lake jobs, 0 `sorry`, 0 custom axioms):** Machine-checks algebraic correctness (including QuickSilver VOLEitH degree-2 soundness, WOTS+C checksum-free unforgeability, 14-bit rounding, RS/RM & Plain-LWE decoding, Shamir secrecy), combiner reductions, and physics/wire inequalities — **plus live bit-for-bit differential cross-verification** (`python analysis/lean_rust_crosscheck.py`) between the compiled Lean 4 reference executable (`lake exe bastion_lean_verify`) and compiled Rust (`bastion lean-check`). These proofs do **not** prove the asymptotic hardness of SD or LWE, nor mechanically extract Rust machine code.
- **Empirical Constant-Time Timing Audit (`bastion timing-audit`):** Welch's $t$-test (`dudect`, 5%–95% trimmed) across `ct_gf256_mul`, `ct_gf256_inv`, `f264_mul`, `f520_mul`, `ct_eq`, `code_kem::decaps`, and `plain_lwe_kem::decaps` reports **`max |t| = 1.825 < 4.5`**.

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
| [`challenges/CHALLENGES.md`](challenges/CHALLENGES.md) | 7-level verifiable cryptanalytic challenge ladder (`32b` toy to full `529b` SD & LWE instances) |
| [`analysis/cryptanalysis_scrutiny.py`](analysis/cryptanalysis_scrutiny.py) | Self-attack scrutiny suite (XL/Gröbner, MinRank, Albrecht Primal/DS20/BDD/Dual/Hybrid-MITM, Both-May, QROM) |
| [`docs/USAGE.md`](docs/USAGE.md) | CLI handbook, `ZeroLattice` vs. `HybridDefenseInDepth` Cargo features, 6 Rust examples, C99 quickstart |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | Full KEM, Signature, Total Wire-Size, and Assumption-Resilience comparison tables |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Measured v6.0.0 timings (`3.8 ms` Plain-LWE, `364 ms` Q256 VOLEitH, `52.7 ms` SLH verify) & v1→v6 compression history |
| [`docs/FORMAL_PROOFS.md`](docs/FORMAL_PROOFS.md) | 9-module Lean 4.36.0 proof catalog, Lean↔Rust differential verification, and explicit scope boundaries |
| [`SPECIFICATION.md`](SPECIFICATION.md) | Formal specification of VOLEitH+QuickSilver ($\mathbb{F}_{2^{264}}$ & $\mathbb{F}_{2^{520}}$), WOTS+C/FORS+C, 14b/14b Plain-LWE-1920 |
| [`SECURITY_ANALYSIS.md`](SECURITY_ANALYSIS.md) | Conservative cryptanalysis (DOOM, BJMM, Albrecht Primal+Dual `0.2075β`), Solar Dyson physics derivation, caveats |
| [`submissions/nist/SUBMISSION_PACKAGE.md`](submissions/nist/SUBMISSION_PACKAGE.md) | NIST PQC / SUPERCOP / `liboqs` C99 ABI & KAT harness |

## License

MIT License — Copyright (c) 2026 **Carsen Klock**. See [`LICENSE`](LICENSE). Independent cryptanalysis is welcomed via [`SECURITY.md`](SECURITY.md).
