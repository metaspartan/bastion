# Benchmarks & Wire-Size Evolution (`v9.12.0`)

## 1. Measured Release Benchmarks (`v9.12.0`)

Measured on x86_64 hardware using `cargo build --release --workspace` and `./target/release/bastion benchmark` (pure Rust `std`, zero external dependencies: unrolled Keccak-f1600, zero-alloc BLAKE3 + in-place XOR XOF, 64-wide bit-sliced $\mathbb{F}_{16}$ Whipped-UOV, bit-sliced constant-time QC-MDPC BGF, and deterministic `std::thread::scope` multi-core parallelism):

| Primitive | KeyGen / Setup | Encaps / Sign / Encrypt | Decaps / Verify / Decrypt | Key & Wire Sizes (`PK + Out`) |
| :--- | :---: | :---: | :---: | :--- |
| **`BastionCode-512` (CT GF256, 0% Lattice)** | **0.79 ms** | **1.68 ms** | **2.63 ms** | SK = 64 B, PK = 22,597 B, CT = 45,130 B (**Wire = 67,727 B**) |
| **`BastionBIKE-512` (QC-MDPC BGF, 0% Lattice)** | **138.0 ms** | **1.85 ms** | **80.7 ms** | SK = 64 B, PK = **18,502 B**, CT = **`18,566 B`** (**Wire = `37,068 B`**) |
| **`BastionPlainLWE-1856` ($\eta=2$, 14b/14b)** | **4.3 ms** | **5.4 ms** | **5.2 ms** | SK = 64 B, PK = **52,032 B**, CT = **26,112 B** (**Wire = 78,144 B**) |
| **`BastionKEM-512` (Dual-Pillar Hybrid)** | **~5.1 ms** | **~7.1 ms** | **~7.8 ms** | SK = 64 B, PK = **74,629 B**, CT = **71,242 B** (**Wire = 145,871 B**) |
| **`BastionTriKEM-512` (3-Pillar Zero-SPOF)** | **~143 ms** | **~9.0 ms** | **~89 ms** | SK = 64 B, PK = **93,131 B**, CT = **89,808 B** (**Wire = 182,939 B**) |
| **`BastionMQ-512-Tiny` (553 B Sig, k=3)** | **47.4 ms** | **13.6 ms** | **11.9 ms** *(6.22 ms/sig batch8)* | SK = 64 B, PK = 448,984 B (64 B commit), Sig = **`553 B`** *(2.31× < Falcon-1024!)* |
| **`BastionMQ-512-Short` (Whipped UOV $\mathbb{F}_{16}$)** | **22.5 ms** | **15.1 ms** | **10.2 ms** | SK = 64 B, PK = 68,506 B (64 B commit), Sig = **`1,172 B`** *(< Falcon-1024)* |
| **`BastionMQ-512` (Balanced Whipped UOV)** | **20.8 ms** | **44.9 ms** | **29.9 ms** | SK = 64 B, PK = 23,320 B (64 B commit), Sig = **`2,384 B`** (**Wire = 25,704 B**) |
| **`BastionMQ-512-Compact` (Smallest Wire)** | **15.0 ms** | **59.8 ms** | **41.8 ms** | SK = 64 B, PK = **10,204 B** (64 B commit), Sig = **`3,192 B`** (**Wire = `13,396 B`**) |
| **`BastionZKP-SD-512` (36×14 + 16b, $\mathbb{F}_{2^{520}}$)** | **1.5 ms** | **~340 ms** | **~250 ms** | SK = 64 B, PK = **612 B**, Sig = **69,212 B** (**Wire = 69,824 B**, 259.5b QROM) |
| **`BastionDualMQ-512` (MQ-Tiny + VOLEitH)** | **~49 ms** | **~354 ms** | **~262 ms** | SK = 64 B, Compact PK = 64 B, Sig = **69,765 B** |
| **`BastionSLH-512` (WOTS+C w=256 / FORS+C)** | **~145 ms** | **~2.3 s** | **~50 ms** | SK = 64 B, PK = 128 B, Sig = **83,440 B** (**Wire = 83,568 B**) |
| **`BastionSig-512` (Dual 0%-Lattice)** | ~147 ms | ~2.6 s | ~300 ms | SK = 64 B, Compact PK = 64 B (Full **740 B**), Sig = **152,660 B** (**Wire = 153,400 B**) |
| **`BastionAEAD-512` / `SIV` (1 MiB stream)** | — | **73.3–94.3 MiB/s** | **71.9–96.5 MiB/s** | Key = 64 B, Nonce = 32 B, Tag = 64 B |
| **`Shamir 3-of-5` (CT GF256)** | — | **27.3 µs** (split + combine) | — | 66 B per share |
| **`BastionPwkdf` (1024 blocks × 2 passes)** | — | **6.00 ms** | — | Salt = 32 B, Key = 64 B |

---

## 2. Size Compression Progression (`v1.0.0` → `v9.12.0`)

| Artifact | v1.0.0 | v2.0.0 | v4.0.0 | v5.2.0 | **v9.12.0 (Current)** | Total Reduction vs v1.0 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `BastionZKP-SD-512` Signature *(259.5b QROM)* | 481,472 B | 75,684 B | 56,392 B | 39,506 B | **69,212 B** *(full 259.5b QROM)* | **6.96× smaller (-85.6%)** |
| `BastionSLH-512` Signature *(256b QROM)* | 214,080 B | 125,504 B | 112,448 B | 101,440 B | **83,440 B** | **2.57× smaller (-61.0%)** |
| `BastionSig-512` Combined Signature | 695,560 B | 201,196 B | 168,848 B | 140,954 B | **152,660 B** *(both legs >=256b QROM)* | **4.56× smaller (-78.1%)** |
| `BastionPlainLWE` Public Key | 65,600 B | 65,600 B | 65,600 B | 61,504 B | **52,032 B** | **-20.7% (-13.6 KB)** |
| `BastionPlainLWE` Ciphertext | 66,048 B | 32,896 B | 32,896 B | 28,800 B | **26,112 B** | **2.53× smaller (-60.5%)** |
| `BastionKEM-512` Combined Wire (`PK + CT`) | 180,866 B | 143,626 B | 166,283 B | 158,031 B | **145,871 B** | **-19.3% (-35.0 KB)** |

## 3. Constant-Time `dudect` Welch's $t$-Test & `-O3` ASM Gate (`bastion timing-audit`, v9.12.0)

All **19 constant-time primitives** pass `dudect` Welch's t-test (`max |t| = 1.789 < 4.5` via randomized interleaved pairs), and `python3 analysis/asm_sidechannel_audit.py` verifies **0 secret `DIV`/`IDIV`, 0 secret variable shifts (`shl/shr %cl`), 0 secret branches in `ct_bit_u64`/`gf256_inv_ct`/`gf16_inv_ct`, and 0 dead-store-eliminated zeroize calls** across all `298` audited secret-handling functions in emitted `-O3` x86_64 machine code.

| Primitive Tested | Class 0 vs. Class 1 | Welch's $t$-Statistic | Pass (`|t| < 4.5`) |
| :--- | :--- | :---: | :---: |
| `ct_gf16_mul` | `0x00 * 0x01` vs `0x0F * random_hi` | `-0.766` | ✅ |
| `ct_gf16_inv` | `0x01` vs `random_odd_hi` | `0.337` | ✅ |
| `ct_gf256_mul` | `0x00 * 0x01` vs `0xFF * random_hi` | `0.999` | ✅ |
| `ct_gf256_inv` | `0x01` vs `random_odd_hi` | `0.352` | ✅ |
| `f264_mul` ($\mathbb{F}_{2^{264}}$) | all-zero vs all-`0xFF` | `-0.711` | ✅ |
| `f520_mul` ($\mathbb{F}_{2^{520}}$) | all-zero vs all-`0xFF` | `-0.583` | ✅ |
| `ct_eq` (64 B) | equal vs diff at byte 0 | `-0.956` | ✅ |
| `rs_decode_block_ct` | 0 errors vs 32 errors | `-0.258` | ✅ |
| `mq_solve_linear_ct` | early pivots vs late pivots | `0.737` | ✅ |
| `ct_sort_usize` (558) | ascending vs descending | `0.055` | ✅ |
| `bike_rotate_oblivious` | shift `0` vs shift `131,071` | `0.060` | ✅ |
| `code_sparse_to_words` | low indices vs high indices | `-1.079` | ✅ |
| `bike_positions_to_poly` | low indices vs high indices | `-0.292` | ✅ |
| `code_sample_fixed_weight` | seed A vs seed B | `-0.084` | ✅ |
| `bike_sample_error_pair` | seed A vs seed B | `0.795` | ✅ |
| `zkp_sample_secret_vector` | seed A vs seed B | `-0.120` | ✅ |
| `BastionCode-512` `decaps` | valid CT vs corrupted CT (FO reject) | `1.789` | ✅ |
| `BastionPlainLWE-1856` `decaps` | valid CT vs corrupted CT (FO reject) | `0.602` | ✅ |
| `BastionBIKE-512` `decaps` | valid CT vs corrupted CT (BGF + FO reject) | `0.919` | ✅ |

## 4. Reproducing Benchmarks & Timing Audit

```bash
cargo build --release --workspace
./target/release/bastion benchmark
./target/release/bastion timing-audit
```
