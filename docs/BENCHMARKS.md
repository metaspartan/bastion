# Benchmarks & Wire-Size Evolution (`v13.0.0`)

## 1. Measured Release Benchmarks (`v13.0.0`)

Measured on x86_64 hardware using `cargo build --release --workspace` and `./target/release/bastion benchmark` (pure Rust `std`, zero external dependencies: unrolled Keccak-f1600, zero-alloc BLAKE3 + in-place XOR XOF, 24D Leech Lattice $\Lambda_{24}$ + `5-in-66b` Barrett radix-`9410` Plain-LWE quantizer, HQC `RS(126,64)` $v$-truncated `FO_m^⊥` Code-KEM, zero-trapdoor random dense $\mathbb{F}_4$ MQ + $\mathbb{F}_{2^{496}}$ QuickSilver VOLEitH (`BastionMQOM-512`), 64-wide bit-sliced $\mathbb{F}_{16}$ Whipped-UOV including exact 4-word `m=v=256` Balanced, bit-sliced constant-time QC-MDPC BGF, L1-cache-resident `WOTS-512+C` / `FORS-17` SLH, and deterministic `std::thread::scope` multi-core parallelism):

| Primitive | KeyGen / Setup | Encaps / Sign / Encrypt | Decaps / Verify / Decrypt | Key & Wire Sizes (`PK + Out`) |
| :--- | :---: | :---: | :---: | :--- |
| **`BastionCode-512` (HQC `RS(126,64)` `FO_m^⊥`, 0% Lattice)** | **11.6 ms** | **25.5 ms** | **49.4 ms** | SK = 64 B, PK = 22,597 B, CT = **44,709 B** (**Wire = 67,306 B**) |
| **`BastionBIKE-512` (QC-MDPC BGF, 0% Lattice)** | **131.1 ms** | **27.6 ms** | **312.4 ms** | SK = 64 B, PK = **18,502 B**, CT = **`18,566 B`** (**Wire = `37,068 B`**) |
| **`BastionPlainLWE-1856` (24D $\Lambda_{24}$, 13b/r9410/10b)** | **6.6 ms** | **10.4 ms** | **9.6 ms** | SK = 64 B, PK = **36,256 B**, CT = **30,774 B** (**Wire = 67,030 B**) |
| **`BastionKEM-512` (Dual-Pillar Hybrid)** | **~18.2 ms** | **~35.8 ms** | **~59.0 ms** | SK = 64 B, PK = **58,853 B**, CT = **75,483 B** (**Wire = 134,336 B**) |
| **`BastionTriKEM-512` (3-Pillar Zero-SPOF)** | **~149 ms** | **~63 ms** | **~371 ms** | SK = 64 B, PK = **77,355 B**, CT = **94,049 B** (**Wire = 171,404 B**) |
| **`BastionMQ-512-Tiny` (544 B Sig, k=3)** | **46.8 ms** | **85.3 ms** | **12.0 ms** *(5.67 ms/sig batch8)* | SK = 64 B, PK = **388,864 B** (64 B commit), Sig = **`544 B`** *(2.35× < Falcon-1024!)* |
| **`BastionMQ-512-Short` (Whipped UOV $\mathbb{F}_{16}$)** | **22.8 ms** | **92.0 ms** | **11.3 ms** | SK = 64 B, PK = **60,576 B** (64 B commit), Sig = **`1,164 B`** *(< Falcon-1024)* |
| **`BastionMQ-512` (4-Word 256 Balanced UOV)** | **14.9 ms** | **151.4 ms** | **26.5 ms** | SK = 64 B, PK = **17,472 B** (64 B commit), Sig = **`2,240 B`** (**Wire = 19,712 B**) |
| **`BastionMQ-512-Compact` (Smallest Wire)** | **12.4 ms** | **248.2 ms** | **64.0 ms** | SK = 64 B, PK = **8,644 B** (64 B commit), Sig = **`3,316 B`** (**Wire = `11,960 B`**) |
| **`BastionMQOM-512` (Zero-Trapdoor $\mathbb{F}_4$ MQ + $\mathbb{F}_{2^{496}}$ VOLEitH)** | **10.0 ms** | **4.84 s** | **1.77 s** | SK = 64 B, PK = **`148 B`**, Sig = **`38,390 B`** (**Wire = `38,538 B`**, 257.5b QROM) |
| **`BastionZKP-SD-512` (`4x252`, 31×16 + 20b, $\mathbb{F}_{2^{496}}$)** | **5.2 ms** | **4.74 s** | **3.19 s** | SK = 64 B, PK = **609 B**, Sig = **63,159 B** (**Wire = 63,768 B**, 257.5b QROM) |
| **`BastionDualMQ-512` (MQ-Tiny + VOLEitH)** | **~52 ms** | **~4.83 s** | **~3.21 s** | SK = 64 B, Compact PK = 64 B (Full **389,473 B**), Sig = **63,703 B** |
| **`BastionSLH-512` (WOTS-512+C / FORS-17 $H=72$)** | **2.17 s** | **21.12 s** | **191.4 ms** | SK = 64 B, PK = 128 B, Sig = **69,608 B** (**Wire = 69,736 B**, sub-70 KB!) |
| **`BastionSig-512` (Dual 0%-Lattice)** | ~2.18 s | ~25.9 s | ~3.39 s | SK = 64 B, Compact PK = 64 B (Full **737 B**), Sig = **132,775 B** (**Wire = 133,512 B**) |
| **`BastionAEAD-512` / `SIV` (1 MiB stream)** | — | **73.5 MiB/s** | **67.7 MiB/s** | Key = 64 B, Nonce = 32 B, Tag = 64 B |
| **`Shamir 3-of-5` (CT GF256)** | — | **36.3 µs** (split + combine) | — | 66 B per share |
| **`BastionPwkdf` (1024 blocks × 2 passes)** | — | **5.95 ms** | — | Salt = 32 B, Key = 64 B |

---

## 2. Size Compression Progression (`v1.0.0` → `v13.0.0`)

| Artifact | v1.0.0 | v4.0.0 | v11.0.0 | v12.0.0 | **v13.0.0 (Current)** | Total Reduction vs v1.0 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Zero-Trapdoor VOLEitH Sig (`BastionMQOM-512`) | 481,472 B | 56,392 B | 65,576 B | 39,599 B | **`38,390 B`** *(148 B PK, 257.5b QROM)* | **12.54× smaller (-92.0%)** |
| `BastionZKP-SD-512` Signature *(257.5b QROM)* | 481,472 B | 56,392 B | 65,576 B | 63,531 B | **63,159 B** *(609 B PK)* | **7.62× smaller (-86.9%)** |
| `BastionMQ-512` Balanced Wire *(PK + Sig)* | — | — | 23,248 B | 23,248 B | **`19,712 B`** *(17,472 B PK + 2,240 B Sig)* | **Sub-20 KB wire (-15.2%)** |
| `BastionSLH-512` Signature *(256b QROM, $H=72$)* | 214,080 B | 112,448 B | 74,344 B | 69,608 B | **69,608 B** *(sub-70 KB!)* | **3.08× smaller (-67.5%)** |
| `BastionSig-512` Combined Signature | 695,560 B | 168,848 B | 139,928 B | 133,147 B | **132,775 B** | **5.24× smaller (-80.9%)** |
| `BastionPlainLWE` Total Wire *(PK + CT)* | 131,648 B | 98,496 B | 68,856 B | 67,146 B | **67,030 B** *(24D $\Lambda_{24}$ + r9410)* | **-49.1% (-64.6 KB)** |
| `BastionKEM-512` Combined Wire (`PK + CT`) | 180,866 B | 166,283 B | 136,226 B | 134,452 B | **134,336 B** | **-25.7% (-46.5 KB)** |

## 3. Constant-Time `dudect` Welch's $t$-Test & `-O3` ASM Gate (`bastion timing-audit`, v13.0.0)

All **24 constant-time primitives** (including `radix9410_pack_ct`, `f4_to_f256_ct`, `f496_mul`, `f16_to_f256_ct`, and the 24D Leech Lattice $\Lambda_{24}$ decoder `leech24_decode_ct`) pass `dudect` Welch's t-test (`max |t| = 1.498 < 4.5` via randomized interleaved pairs), and `python3 analysis/asm_sidechannel_audit.py` verifies **0 secret `DIV`/`IDIV` across all `375` audited secret-handling functions (including `mqom_sig` and `plain_lwe_kem`), 0 secret variable shifts (`shl/shr %cl,`), 0 secret branches in `ct_bit_u64`/`gf256_inv_ct`/`gf16_inv_ct`/`f4_mul_ct`/`f4_to_f256_ct`/`f16_to_f256_ct`/`compress_ct_9410`/`decompress_ct_9410`, and 0 dead-store-eliminated zeroize calls** in emitted `-O3` x86_64 machine code.

| Primitive Tested | Class 0 vs. Class 1 | Welch's $t$-Statistic | Pass (`|t| < 4.5`) |
| :--- | :--- | :---: | :---: |
| `ct_gf16_mul` | `0x00 * 0x01` vs `0x0F * random_hi` | `-0.275` | ✅ |
| `ct_gf16_inv` | `0x01` vs `random_odd_hi` | `-0.143` | ✅ |
| `ct_gf256_mul` | `0x00 * 0x01` vs `0xFF * random_hi` | `0.165` | ✅ |
| `ct_gf256_inv` | `0x01` vs `random_odd_hi` | `0.883` | ✅ |
| `f264_mul` ($\mathbb{F}_{2^{264}}$) | all-zero vs all-`0xFF` | `0.572` | ✅ |
| `f496_mul` ($\mathbb{F}_{2^{496}}$) | all-zero vs all-`0xFF` | `0.009` | ✅ |
| `f520_mul` ($\mathbb{F}_{2^{520}}$) | all-zero vs all-`0xFF` | `0.818` | ✅ |
| `ct_eq` (64 B) | equal vs diff at byte 0 | `-0.269` | ✅ |
| `rs_decode_block_ct` (`RS(126,64)`) | 0 errors vs 31 errors | `-1.498` | ✅ |
| `mq_solve_linear_ct` | early pivots vs late pivots | `-0.141` | ✅ |
| `ct_sort_usize` (558) | ascending vs descending | `-0.420` | ✅ |
| `bike_rotate_oblivious` | shift `0` vs shift `131,071` | `-0.200` | ✅ |
| `code_sparse_to_words` | low indices vs high indices | `0.501` | ✅ |
| `bike_positions_to_poly` | low indices vs high indices | `-0.294` | ✅ |
| `code_sample_fixed_weight` | seed A vs seed B | `-0.825` | ✅ |
| `bike_sample_error_pair` | seed A vs seed B | `0.306` | ✅ |
| `zkp_sample_secret_vector` | seed A vs seed B | `-0.618` | ✅ |
| `leech24_lattice_decode_ct` (24D $\Lambda_{24}$) | zero codeword vs multi-spike noisy 108-bit codeword | `-0.505` | ✅ |
| `radix9410_pack_ct` (66-bit Barrett) | all-zero vs all-`0xFFFF` | `0.499` | ✅ |
| `f16_to_f256_ct` ($\mathbb{F}_{16} \hookrightarrow \mathbb{F}_{2^8}$) | `0x00` vs random high nibbles | `-0.450` | ✅ |
| `f4_to_f256_ct` ($\mathbb{F}_4 \hookrightarrow \mathbb{F}_{2^8}$) | `0x00` vs random high pairs | `-0.462` | ✅ |
| `BastionCode-512` `decaps` | valid CT vs corrupted CT (FO reject) | `-0.813` | ✅ |
| `BastionPlainLWE-1856` `decaps` | valid CT vs corrupted CT (FO reject) | `-0.105` | ✅ |
| `BastionBIKE-512` `decaps` | valid CT vs corrupted CT (BGF + FO reject) | `-0.487` | ✅ |

## 4. Reproducing Benchmarks & Timing Audit

```bash
cargo build --release --workspace
./target/release/bastion benchmark
./target/release/bastion timing-audit
```
