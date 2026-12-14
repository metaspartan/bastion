# Benchmarks & Wire-Size Evolution (`v12.0.0`)

## 1. Measured Release Benchmarks (`v12.0.0`)

Measured on x86_64 hardware using `cargo build --release --workspace` and `./target/release/bastion benchmark` (pure Rust `std`, zero external dependencies: unrolled Keccak-f1600, zero-alloc BLAKE3 + in-place XOR XOF, 24D Leech Lattice $\Lambda_{24}$ + Barrett radix-`9741` Plain-LWE quantizer, HQC `RS(126,64)` $v$-truncated `FO_m^⊥` Code-KEM, zero-trapdoor random dense $\mathbb{F}_{16}$ MQ + QuickSilver VOLEitH (`BastionMQOM-512`), 64-wide bit-sliced $\mathbb{F}_{16}$ Whipped-UOV, bit-sliced constant-time QC-MDPC BGF, L1-cache-resident `WOTS-512+C` / `FORS-17` SLH, and deterministic `std::thread::scope` multi-core parallelism):

| Primitive | KeyGen / Setup | Encaps / Sign / Encrypt | Decaps / Verify / Decrypt | Key & Wire Sizes (`PK + Out`) |
| :--- | :---: | :---: | :---: | :--- |
| **`BastionCode-512` (HQC `RS(126,64)` `FO_m^⊥`, 0% Lattice)** | **11.0 ms** | **23.2 ms** | **53.1 ms** | SK = 64 B, PK = 22,597 B, CT = **44,709 B** (**Wire = 67,306 B**) |
| **`BastionBIKE-512` (QC-MDPC BGF, 0% Lattice)** | **121.8 ms** | **25.1 ms** | **275.7 ms** | SK = 64 B, PK = **18,502 B**, CT = **`18,566 B`** (**Wire = `37,068 B`**) |
| **`BastionPlainLWE-1856` (24D $\Lambda_{24}$, 13b/r9741/10b)** | **9.6 ms** | **11.4 ms** | **11.4 ms** | SK = 64 B, PK = **36,256 B**, CT = **30,890 B** (**Wire = 67,146 B**) |
| **`BastionKEM-512` (Dual-Pillar Hybrid)** | **~20.6 ms** | **~34.5 ms** | **~64.5 ms** | SK = 64 B, PK = **58,853 B**, CT = **75,599 B** (**Wire = 134,452 B**) |
| **`BastionTriKEM-512` (3-Pillar Zero-SPOF)** | **~142 ms** | **~60 ms** | **~340 ms** | SK = 64 B, PK = **77,355 B**, CT = **94,165 B** (**Wire = 171,520 B**) |
| **`BastionMQ-512-Tiny` (544 B Sig, k=3)** | **45.1 ms** | **79.1 ms** | **10.7 ms** *(5.33 ms/sig batch8)* | SK = 64 B, PK = **388,864 B** (64 B commit), Sig = **`544 B`** *(2.35× < Falcon-1024!)* |
| **`BastionMQ-512-Short` (Whipped UOV $\mathbb{F}_{16}$)** | **21.1 ms** | **94.8 ms** | **13.8 ms** | SK = 64 B, PK = **60,576 B** (64 B commit), Sig = **`1,164 B`** *(< Falcon-1024)* |
| **`BastionMQ-512` (Balanced Whipped UOV)** | **16.6 ms** | **173.0 ms** | **32.6 ms** | SK = 64 B, PK = **20,872 B** (64 B commit), Sig = **`2,376 B`** (**Wire = 23,248 B**) |
| **`BastionMQ-512-Compact` (Smallest Wire)** | **12.8 ms** | **243.2 ms** | **61.7 ms** | SK = 64 B, PK = **8,644 B** (64 B commit), Sig = **`3,316 B`** (**Wire = `11,960 B`**) |
| **`BastionMQOM-512` (Zero-Trapdoor $\mathbb{F}_{16}$ MQ + VOLEitH)** | **20.4 ms** | **5.15 s** | **1.83 s** | SK = 64 B, PK = **`184 B`**, Sig = **`39,599 B`** (**Wire = `39,783 B`**, 257.5b QROM) |
| **`BastionZKP-SD-512` (31×16 + 20b, $\mathbb{F}_{2^{520}}$)** | **7.0 ms** | **5.83 s** | **3.25 s** | SK = 64 B, PK = **612 B**, Sig = **63,531 B** (**Wire = 64,143 B**, 257.5b QROM) |
| **`BastionDualMQ-512` (MQ-Tiny + VOLEitH)** | **~52 ms** | **~5.91 s** | **~3.27 s** | SK = 64 B, Compact PK = 64 B (Full **389,476 B**), Sig = **64,075 B** |
| **`BastionSLH-512` (WOTS-512+C / FORS-17 $H=72$)** | **2.32 s** | **21.69 s** | **199.0 ms** | SK = 64 B, PK = 128 B, Sig = **69,608 B** (**Wire = 69,736 B**, sub-70 KB!) |
| **`BastionSig-512` (Dual 0%-Lattice)** | ~2.32 s | ~27.5 s | ~3.45 s | SK = 64 B, Compact PK = 64 B (Full **740 B**), Sig = **133,147 B** (**Wire = 133,887 B**) |
| **`BastionAEAD-512` / `SIV` (1 MiB stream)** | — | **78.6 MiB/s** | **78.6 MiB/s** | Key = 64 B, Nonce = 32 B, Tag = 64 B |
| **`Shamir 3-of-5` (CT GF256)** | — | **46.1 µs** (split + combine) | — | 66 B per share |
| **`BastionPwkdf` (1024 blocks × 2 passes)** | — | **5.41 ms** | — | Salt = 32 B, Key = 64 B |

---

## 2. Size Compression Progression (`v1.0.0` → `v12.0.0`)

| Artifact | v1.0.0 | v4.0.0 | v10.0.0 | v11.0.0 | **v12.0.0 (Current)** | Total Reduction vs v1.0 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Zero-Trapdoor VOLEitH Sig (`BastionMQOM-512`) | 481,472 B | 56,392 B | 67,490 B | 65,576 B | **`39,599 B`** *(184 B PK, 257.5b QROM)* | **12.16× smaller (-91.8%)** |
| `BastionZKP-SD-512` Signature *(257.5b QROM)* | 481,472 B | 56,392 B | 67,490 B | 65,576 B | **63,531 B** | **7.58× smaller (-86.8%)** |
| `BastionSLH-512` Signature *(256b QROM, $H=72$)* | 214,080 B | 112,448 B | 74,344 B | 74,344 B | **69,608 B** *(sub-70 KB!)* | **3.08× smaller (-67.5%)** |
| `BastionSig-512` Combined Signature | 695,560 B | 168,848 B | 141,842 B | 139,928 B | **133,147 B** | **5.22× smaller (-80.9%)** |
| `BastionPlainLWE` Total Wire *(PK + CT)* | 131,648 B | 98,496 B | 72,144 B | 68,856 B | **67,146 B** *(24D $\Lambda_{24}$ + r9741)* | **-49.0% (-64.5 KB)** |
| `BastionKEM-512` Combined Wire (`PK + CT`) | 180,866 B | 166,283 B | 139,871 B | 136,226 B | **134,452 B** | **-25.7% (-46.4 KB)** |

## 3. Constant-Time `dudect` Welch's $t$-Test & `-O3` ASM Gate (`bastion timing-audit`, v12.0.0)

All **22 constant-time primitives** (including `radix9741_pack_ct`, `f16_to_f256_ct`, and the 24D Leech Lattice $\Lambda_{24}$ decoder `leech24_decode_ct`) pass `dudect` Welch's t-test (`max |t| = 2.199 < 4.5` via randomized interleaved pairs), and `python3 analysis/asm_sidechannel_audit.py` verifies **0 secret `DIV`/`IDIV` across all `374` audited secret-handling functions (including `mqom_sig` and `plain_lwe_kem`), 0 secret variable shifts (`shl/shr %cl,`), 0 secret branches in `ct_bit_u64`/`gf256_inv_ct`/`gf16_inv_ct`/`f16_to_f256_ct`/`compress_ct_9741`/`decompress_ct_9741`, and 0 dead-store-eliminated zeroize calls** in emitted `-O3` x86_64 machine code.

| Primitive Tested | Class 0 vs. Class 1 | Welch's $t$-Statistic | Pass (`|t| < 4.5`) |
| :--- | :--- | :---: | :---: |
| `ct_gf16_mul` | `0x00 * 0x01` vs `0x0F * random_hi` | `0.975` | ✅ |
| `ct_gf16_inv` | `0x01` vs `random_odd_hi` | `0.537` | ✅ |
| `ct_gf256_mul` | `0x00 * 0x01` vs `0xFF * random_hi` | `0.618` | ✅ |
| `ct_gf256_inv` | `0x01` vs `random_odd_hi` | `-2.199` | ✅ |
| `f264_mul` ($\mathbb{F}_{2^{264}}$) | all-zero vs all-`0xFF` | `0.456` | ✅ |
| `f520_mul` ($\mathbb{F}_{2^{520}}$) | all-zero vs all-`0xFF` | `-0.461` | ✅ |
| `ct_eq` (64 B) | equal vs diff at byte 0 | `0.929` | ✅ |
| `rs_decode_block_ct` (`RS(126,64)`) | 0 errors vs 31 errors | `-1.828` | ✅ |
| `mq_solve_linear_ct` | early pivots vs late pivots | `-1.069` | ✅ |
| `ct_sort_usize` (558) | ascending vs descending | `0.336` | ✅ |
| `bike_rotate_oblivious` | shift `0` vs shift `131,071` | `-1.322` | ✅ |
| `code_sparse_to_words` | low indices vs high indices | `-0.469` | ✅ |
| `bike_positions_to_poly` | low indices vs high indices | `0.647` | ✅ |
| `code_sample_fixed_weight` | seed A vs seed B | `-0.014` | ✅ |
| `bike_sample_error_pair` | seed A vs seed B | `-0.560` | ✅ |
| `zkp_sample_secret_vector` | seed A vs seed B | `-0.230` | ✅ |
| `leech24_lattice_decode_ct` (24D $\Lambda_{24}$) | zero codeword vs multi-spike noisy 108-bit codeword | `0.131` | ✅ |
| `radix9741_pack_ct` (53-bit Barrett) | all-zero vs all-`0xFFFF` | `-0.245` | ✅ |
| `f16_to_f256_ct` ($\mathbb{F}_{16} \hookrightarrow \mathbb{F}_{2^8}$) | `0x00` vs random high nibbles | `-0.097` | ✅ |
| `BastionCode-512` `decaps` | valid CT vs corrupted CT (FO reject) | `0.258` | ✅ |
| `BastionPlainLWE-1856` `decaps` | valid CT vs corrupted CT (FO reject) | `-1.350` | ✅ |
| `BastionBIKE-512` `decaps` | valid CT vs corrupted CT (BGF + FO reject) | `-0.134` | ✅ |

## 4. Reproducing Benchmarks & Timing Audit

```bash
cargo build --release --workspace
./target/release/bastion benchmark
./target/release/bastion timing-audit
```
