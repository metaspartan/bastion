# Benchmarks & Wire-Size Evolution (`v9.0.0`)

## 1. Measured Release Benchmarks (`v9.0.0`)

Measured on x86_64 hardware using `cargo build --release --workspace` and `./target/release/bastion benchmark` (pure Rust `std`, zero external dependencies: unrolled Keccak-f1600, zero-alloc BLAKE3 + in-place XOR XOF, 64-wide bit-sliced $\mathbb{F}_{16}$ Whipped-UOV, bit-sliced constant-time QC-MDPC BGF, and deterministic `std::thread::scope` multi-core parallelism):

| Primitive | KeyGen / Setup | Encaps / Sign / Encrypt | Decaps / Verify / Decrypt | Key & Wire Sizes (`PK + Out`) |
| :--- | :---: | :---: | :---: | :--- |
| **`BastionCode-512` v6 (CT GF256, 0% Lattice)** | **0.79 ms** | **1.68 ms** | **2.63 ms** | SK = 64 B, PK = 22,597 B, CT = 45,130 B (**Wire = 67,727 B**) |
| **`BastionBIKE-512` v8 (QC-MDPC BGF, 0% Lattice)** | **138.0 ms** | **1.85 ms** | **80.7 ms** | SK = 64 B, PK = **18,502 B**, CT = **`18,566 B`** (**Wire = `37,068 B`**) |
| **`BastionPlainLWE-1920` v6 ($\eta=2$, 14b/14b)** | **4.58 ms** | **5.71 ms** | **5.50 ms** | SK = 64 B, PK = **53,824 B**, CT = **27,008 B** (**Wire = 80,832 B**) |
| **`BastionKEM-512` v6 (Dual-Pillar Hybrid)** | **~5.4 ms** | **~7.4 ms** | **~8.1 ms** | SK = 64 B, PK = **76,421 B**, CT = **72,138 B** (**Wire = 148,559 B**) |
| **`BastionMQ-512-Tiny` v8.1 (553 B Sig, k=3)** | **47.4 ms** | **13.6 ms** | **11.9 ms** *(6.22 ms/sig batch8)* | SK = 64 B, PK = 448,984 B (64 B commit), Sig = **`553 B`** *(2.31× < Falcon-1024!)* |
| **`BastionMQ-512-Short` v8 (Whipped UOV $\mathbb{F}_{16}$)** | **22.5 ms** | **15.1 ms** | **10.2 ms** | SK = 64 B, PK = 68,506 B (64 B commit), Sig = **`1,172 B`** *(< Falcon-1024)* |
| **`BastionMQ-512` v7 (Balanced Whipped UOV)** | **20.8 ms** | **44.9 ms** | **29.9 ms** | SK = 64 B, PK = 23,320 B (64 B commit), Sig = **`2,384 B`** (**Wire = 25,704 B**) |
| **`BastionMQ-512-Compact` v8 (Smallest Wire)** | **15.0 ms** | **59.8 ms** | **41.8 ms** | SK = 64 B, PK = **10,204 B** (64 B commit), Sig = **`3,192 B`** (**Wire = `13,396 B`**) |
| **`BastionZKP-SD-512` v6 (19×13 + 17b grind)** | **1.58 ms** | **336.7 ms** | **296.0 ms** | SK = 64 B, PK = 637 B, Sig = **35,369 B** (**Wire = 36,006 B**) |
| **`BastionZKP-SD-512-Q256` v6 (42×12 + 12b, $\mathbb{F}_{2^{520}}$)** | **1.58 ms** | **363.9 ms** | **269.6 ms** | SK = 64 B, PK = 637 B, Sig = **76,598 B** (**Wire = 77,235 B**) |
| **`BastionSLH-512` v6 (WOTS+C / FORS+C)** | **149.2 ms** | **2.44 s** | **52.7 ms** *(1.5× faster)* | SK = 64 B, PK = 128 B, Sig = **89,840 B** (**Wire = 89,968 B**) |
| **`BastionSig-512` v6 (Dual 0%-Lattice)** | ~151 ms | ~2.77 s | ~349 ms | SK = 64 B, Compact PK = 64 B (Full 765 B), Sig = **125,217 B** (**Wire = 125,982 B**) |
| **`BastionAEAD-512` (1 MiB stream)** | — | **73.3–94.3 MiB/s** | **71.9–96.5 MiB/s** | Key = 64 B, Nonce = 32 B, Tag = 64 B |
| **`Shamir 3-of-5` (CT GF256)** | — | **27.3 µs** (split + combine) | — | 66 B per share |
| **`BastionPwkdf` (1024 blocks × 2 passes)** | — | **6.00 ms** | — | Salt = 32 B, Key = 64 B |

---

## 2. Size Compression Progression (`v1.0.0` → `v6.0.0`)

| Artifact | v1.0.0 | v2.0.0 | v3.0.0 | v4.0.0 | v5.2.0 | **v6.0.0 (Current)** | Total Reduction vs v1.0 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `BastionZKP-SD-512` Signature *(Cat 5+)* | 481,472 B | 75,684 B | 71,692 B | 56,392 B | 39,506 B | **35,369 B** | **13.61× smaller (-92.7%)** |
| `BastionZKP-SD-512-Q256` Signature *(257.5b QROM)* | — | — | — | — | — | **76,598 B** | *New standalone 257.5b QROM* |
| `BastionSLH-512` Signature *(256b QROM)* | 214,080 B | 125,504 B | 125,504 B | 112,448 B | 101,440 B | **89,840 B** | **2.38× smaller (-58.0%)** |
| `BastionSig-512` Combined Signature | 695,560 B | 201,196 B | 197,204 B | 168,848 B | 140,954 B | **125,217 B** | **5.55× smaller (-82.0%)** |
| `BastionPlainLWE` Public Key | 65,600 B | 65,600 B | 65,600 B | 65,600 B | 61,504 B | **53,824 B** | **-18.0% (-11.8 KB)** |
| `BastionPlainLWE` Ciphertext | 66,048 B | 32,896 B | 32,896 B | 32,896 B | 28,800 B | **27,008 B** | **2.45× smaller (-59.1%)** |
| `BastionKEM-512` Combined Wire (`PK + CT`) | 180,866 B | 143,626 B | 143,626 B | 166,283 B | 158,031 B | **148,559 B** | **-17.9% (-32.3 KB)** |

## 3. Constant-Time `dudect` Welch's $t$-Test Audit (`bastion timing-audit`, v8.0.0)

| Primitive Tested | Class 0 vs. Class 1 | Welch's $t$-Statistic | Pass (`|t| < 4.5`) |
| :--- | :--- | :---: | :---: |
| `ct_gf16_mul` | `0x00 * 0x01` vs `0x0F * random_hi` | `-0.787` | ✅ |
| `ct_gf16_inv` | `0x01` vs `random_odd_hi` | `-1.399` | ✅ |
| `ct_gf256_mul` | `0x00 * 0x01` vs `0xFF * random_hi` | `-0.429` | ✅ |
| `ct_gf256_inv` | `0x01` vs `random_odd_hi` | `0.846` | ✅ |
| `f264_mul` ($\mathbb{F}_{2^{264}}$) | all-zero vs all-`0xFF` | `2.196` | ✅ |
| `f520_mul` ($\mathbb{F}_{2^{520}}$) | all-zero vs all-`0xFF` | `3.355` | ✅ |
| `ct_eq` (64 B) | equal vs diff at byte 0 | `1.773` | ✅ |
| `BastionCode-512` `decaps` | valid CT vs corrupted CT (FO reject) | `-0.653` | ✅ |
| `BastionPlainLWE-1920` `decaps` | valid CT vs corrupted CT (FO reject) | `1.307` | ✅ |
| `BastionBIKE-512` `decaps` | valid CT vs corrupted CT (BGF + FO reject) | `-0.344` | ✅ |

## 4. Reproducing Benchmarks & Timing Audit

```bash
cargo build --release --workspace
./target/release/bastion benchmark
./target/release/bastion timing-audit
```
