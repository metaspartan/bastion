# Benchmarks & Wire-Size Evolution (`v10.0.0`)

## 1. Measured Release Benchmarks (`v10.0.0`)

Measured on x86_64 hardware using `cargo build --release --workspace` and `./target/release/bastion benchmark` (pure Rust `std`, zero external dependencies: unrolled Keccak-f1600, zero-alloc BLAKE3 + in-place XOR XOF, 8D $E_8$ sphere-packing Plain-LWE quantizer, 64-wide bit-sliced $\mathbb{F}_{16}$ Whipped-UOV, bit-sliced constant-time QC-MDPC BGF, and deterministic `std::thread::scope` multi-core parallelism):

| Primitive | KeyGen / Setup | Encaps / Sign / Encrypt | Decaps / Verify / Decrypt | Key & Wire Sizes (`PK + Out`) |
| :--- | :---: | :---: | :---: | :--- |
| **`BastionCode-512` (CT GF256, 0% Lattice)** | **9.4 ms** | **20.7 ms** | **34.4 ms** | SK = 64 B, PK = 22,597 B, CT = 45,130 B (**Wire = 67,727 B**) |
| **`BastionBIKE-512` (QC-MDPC BGF, 0% Lattice)** | **129.3 ms** | **30.0 ms** | **348.8 ms** | SK = 64 B, PK = **18,502 B**, CT = **`18,566 B`** (**Wire = `37,068 B`**) |
| **`BastionPlainLWE-1856` (8D $E_8$, 13b/14b/10b)** | **7.1 ms** | **7.4 ms** | **8.2 ms** | SK = 64 B, PK = **36,256 B**, CT = **35,888 B** (**Wire = 72,144 B**) |
| **`BastionKEM-512` (Dual-Pillar Hybrid)** | **~16.5 ms** | **~28.1 ms** | **~42.6 ms** | SK = 64 B, PK = **58,853 B**, CT = **81,018 B** (**Wire = 139,871 B**) |
| **`BastionTriKEM-512` (3-Pillar Zero-SPOF)** | **~146 ms** | **~58 ms** | **~391 ms** | SK = 64 B, PK = **77,355 B**, CT = **99,584 B** (**Wire = 176,939 B**) |
| **`BastionMQ-512-Tiny` (553 B Sig, k=3)** | **57.8 ms** | **110.7 ms** | **14.8 ms** *(5.94 ms/sig batch8)* | SK = 64 B, PK = 448,984 B (64 B commit), Sig = **`553 B`** *(2.31× < Falcon-1024!)* |
| **`BastionMQ-512-Short` (Whipped UOV $\mathbb{F}_{16}$)** | **22.2 ms** | **104.9 ms** | **12.0 ms** | SK = 64 B, PK = 68,506 B (64 B commit), Sig = **`1,172 B`** *(< Falcon-1024)* |
| **`BastionMQ-512` (Balanced Whipped UOV)** | **22.7 ms** | **194.2 ms** | **36.3 ms** | SK = 64 B, PK = 23,320 B (64 B commit), Sig = **`2,384 B`** (**Wire = 25,704 B**) |
| **`BastionMQ-512-Compact` (Smallest Wire)** | **14.3 ms** | **240.5 ms** | **59.2 ms** | SK = 64 B, PK = **10,204 B** (64 B commit), Sig = **`3,192 B`** (**Wire = `13,396 B`**) |
| **`BastionZKP-SD-512` (34×15 + 16b, $\mathbb{F}_{2^{520}}$)** | **6.6 ms** | **3.18 s** | **2.53 s** | SK = 64 B, PK = **612 B**, Sig = **67,490 B** (**Wire = 68,102 B**, 262.5b QROM) |
| **`BastionDualMQ-512` (MQ-Tiny + VOLEitH)** | **~64 ms** | **~3.3 s** | **~2.54 s** | SK = 64 B, Compact PK = 64 B, Sig = **68,043 B** |
| **`BastionSLH-512` (WOTS+C w=256 / FORS+C $H=72$)** | **1.60 s** | **14.26 s** | **109.3 ms** | SK = 64 B, PK = 128 B, Sig = **74,344 B** (**Wire = 74,472 B**) |
| **`BastionSig-512` (Dual 0%-Lattice)** | ~1.61 s | ~17.4 s | ~2.64 s | SK = 64 B, Compact PK = 64 B (Full **740 B**), Sig = **141,842 B** (**Wire = 142,582 B**) |
| **`BastionAEAD-512` / `SIV` (1 MiB stream)** | — | **67.2–94.3 MiB/s** | **75.2–96.5 MiB/s** | Key = 64 B, Nonce = 32 B, Tag = 64 B |
| **`Shamir 3-of-5` (CT GF256)** | — | **31.1 µs** (split + combine) | — | 66 B per share |
| **`BastionPwkdf` (1024 blocks × 2 passes)** | — | **6.56 ms** | — | Salt = 32 B, Key = 64 B |

---

## 2. Size Compression Progression (`v1.0.0` → `v10.0.0`)

| Artifact | v1.0.0 | v2.0.0 | v4.0.0 | v9.14.0 | **v10.0.0 (Current)** | Total Reduction vs v1.0 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `BastionZKP-SD-512` Signature *(262.5b QROM)* | 481,472 B | 75,684 B | 56,392 B | 69,212 B | **67,490 B** *(full 262.5b QROM)* | **7.13× smaller (-86.0%)** |
| `BastionSLH-512` Signature *(256b QROM, $H=72$)* | 214,080 B | 125,504 B | 112,448 B | 83,440 B | **74,344 B** | **2.88× smaller (-65.3%)** |
| `BastionSig-512` Combined Signature | 695,560 B | 201,196 B | 168,848 B | 152,660 B | **141,842 B** *(both legs >=256b QROM)* | **4.90× smaller (-79.6%)** |
| `BastionPlainLWE` Public Key *(8D $E_8$)* | 65,600 B | 65,600 B | 65,600 B | 52,032 B | **36,256 B** | **-44.7% (-29.3 KB)** |
| `BastionPlainLWE` Total Wire *(PK + CT)* | 131,648 B | 98,496 B | 98,496 B | 78,144 B | **72,144 B** | **-45.2% (-59.5 KB)** |
| `BastionKEM-512` Combined Wire (`PK + CT`) | 180,866 B | 143,626 B | 166,283 B | 145,871 B | **139,871 B** | **-22.7% (-41.0 KB)** |

## 3. Constant-Time `dudect` Welch's $t$-Test & `-O3` ASM Gate (`bastion timing-audit`, v10.0.0)

All **20 constant-time primitives** (including the new 8D $E_8$ lattice decoder `e8_decode_u32_ct`) pass `dudect` Welch's t-test (`max |t| = 2.238 < 4.5` via randomized interleaved pairs), and `python3 analysis/asm_sidechannel_audit.py` verifies **0 secret `DIV`/`IDIV`, 0 secret variable shifts (`shl/shr %cl,`), 0 secret branches in `e8_decode_u32_ct`/`decode_d8_ct`/`ct_bit_u64`/`gf256_inv_ct`/`gf16_inv_ct`, and 0 dead-store-eliminated zeroize calls** across all `298` audited secret-handling functions in emitted `-O3` x86_64 machine code.

| Primitive Tested | Class 0 vs. Class 1 | Welch's $t$-Statistic | Pass (`|t| < 4.5`) |
| :--- | :--- | :---: | :---: |
| `ct_gf16_mul` | `0x00 * 0x01` vs `0x0F * random_hi` | `0.987` | ✅ |
| `ct_gf16_inv` | `0x01` vs `random_odd_hi` | `0.894` | ✅ |
| `ct_gf256_mul` | `0x00 * 0x01` vs `0xFF * random_hi` | `0.267` | ✅ |
| `ct_gf256_inv` | `0x01` vs `random_odd_hi` | `-1.003` | ✅ |
| `f264_mul` ($\mathbb{F}_{2^{264}}$) | all-zero vs all-`0xFF` | `0.320` | ✅ |
| `f520_mul` ($\mathbb{F}_{2^{520}}$) | all-zero vs all-`0xFF` | `0.572` | ✅ |
| `ct_eq` (64 B) | equal vs diff at byte 0 | `0.594` | ✅ |
| `rs_decode_block_ct` | 0 errors vs 32 errors | `0.154` | ✅ |
| `mq_solve_linear_ct` | early pivots vs late pivots | `0.452` | ✅ |
| `ct_sort_usize` (558) | ascending vs descending | `0.915` | ✅ |
| `bike_rotate_oblivious` | shift `0` vs shift `131,071` | `-1.062` | ✅ |
| `code_sparse_to_words` | low indices vs high indices | `0.715` | ✅ |
| `bike_positions_to_poly` | low indices vs high indices | `1.396` | ✅ |
| `code_sample_fixed_weight` | seed A vs seed B | `0.168` | ✅ |
| `bike_sample_error_pair` | seed A vs seed B | `-1.850` | ✅ |
| `zkp_sample_secret_vector` | seed A vs seed B | `-2.238` | ✅ |
| `e8_lattice_decode_ct` (8D $E_8$) | zero codeword vs spike-noisy `0xFFFFFFFF` | `-0.548` | ✅ |
| `BastionCode-512` `decaps` | valid CT vs corrupted CT (FO reject) | `-1.626` | ✅ |
| `BastionPlainLWE-1856` `decaps` | valid CT vs corrupted CT (FO reject) | `1.242` | ✅ |
| `BastionBIKE-512` `decaps` | valid CT vs corrupted CT (BGF + FO reject) | `0.293` | ✅ |

## 4. Reproducing Benchmarks & Timing Audit

```bash
cargo build --release --workspace
./target/release/bastion benchmark
./target/release/bastion timing-audit
```
