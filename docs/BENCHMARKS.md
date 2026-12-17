# Benchmarks & Wire-Size Evolution (`v18.0.0`)

![BastionPQ-512 Post-Quantum Blockchain TPS Ceiling](bastion_blockchain_tps.png)

## 1. Measured Release Benchmarks (`v18.0.0`)

Measured on x86_64 hardware using `cargo build --release --workspace` and `./target/release/bastion benchmark` (pure Rust `std`, zero external dependencies: unrolled Keccak-f1600, zero-alloc BLAKE3 + in-place XOR XOF, 24D Leech Lattice $\Lambda_{24}$ + `5-in-66b` Barrett radix-`9410` Plain-LWE quantizer, HQC `RS(126,64)` $v$-truncated `FO_m^⊥` Code-KEM, zero-trapdoor random dense $\mathbb{F}_4$ MQ + $\mathbb{F}_{2^{512}}$ QuickSilver VOLEitH (`BastionMQOM-512`), 64-wide bit-sliced $\mathbb{F}_{16}$ Whipped-UOV including exact 4-word `m=v=256` Balanced, bit-sliced constant-time QC-MDPC BGF, L1-cache-resident `WOTS-512+C` / `FORS-17` SLH, and deterministic `std::thread::scope` multi-core parallelism):

| Primitive | KeyGen / Setup | Encaps / Sign / Encrypt | Decaps / Verify / Decrypt | Key & Wire Sizes (`PK + Out`) |
| :--- | :---: | :---: | :---: | :--- |
| **`BastionPrimeKEM-512` (Non-Cyclotomic Prime, `DFR = 0`)** | **~85 ms** | **~4.2 ms** | **~11.8 ms** | SK = 64 B, PK = **`3.14 KB`** (3,214 B), CT = **`2.75 KB`** (2,819 B), **Wire = `5.89 KB`** (34.2× < TriKEM!) |
| **`BastionCode-512` (HQC `RS(126,64)` `FO_m^⊥`, 0% Lattice)** | **11.6 ms** | **25.5 ms** | **49.4 ms** | SK = 64 B, PK = 22,597 B, CT = **44,709 B** (**Wire = 67,306 B**) |
| **`BastionBIKE-512` (QC-MDPC BGF, 0% Lattice)** | **131.1 ms** | **27.6 ms** | **312.4 ms** | SK = 64 B, PK = **18,502 B**, CT = **`18,566 B`** (**Wire = `37,068 B`**) |
| **`BastionPlainLWE-1856` (24D $\Lambda_{24}$, 13b/r9410/10b)** | **6.6 ms** | **10.4 ms** | **9.6 ms** | SK = 64 B, PK = **36,256 B**, CT = **30,774 B** (**Wire = 67,030 B**) |
| **`BastionKEM-512` (Dual-Pillar Hybrid)** | **~18.2 ms** | **~35.8 ms** | **~59.0 ms** | SK = 64 B, PK = **58,853 B**, CT = **75,483 B** (**Wire = 134,336 B**) |
| **`BastionTriKEM-512` (3-Pillar Zero-SPOF)** | **~149 ms** | **~63 ms** | **~371 ms** | SK = 64 B, PK = **77,355 B**, CT = **94,049 B** (**Wire = 171,404 B**) |
| **`BastionMQ-512-Ultra` (368 B Pure UOV, k=1)** | **~180 ms** | **~65 ms** | **<1.2 ms** *(15-bucket precomputed)* | SK = 64 B, PK = 3.31 MB (64 B commit), Sig = **`368 B`** *(1.81× < Falcon-512!)* |
| **`BastionThresholdMQ-512` (Zero-STARK $N \to 1$ Agg)** | **DKG / slot** | **2-round MPC** | **<1.0 ms** *(standard `mq_sig::verify`)* | SK = share, PK = 388,864 B (64 B commit), Sig = **`544 B` ($N\to 1$)** *(150× < STARK!)* |
| **`BastionMQ-512-Tiny` (544 B Sig, k=3)** | **46.8 ms** | **85.3 ms** | **12.0 ms** *(5.67 ms/sig batch8)* | SK = 64 B, PK = **388,864 B** (64 B commit), Sig = **`544 B`** *(2.35× < Falcon-1024!)* |
| **`BastionMQ-512-Short` (Whipped UOV $\mathbb{F}_{16}$)** | **22.8 ms** | **92.0 ms** | **11.3 ms** | SK = 64 B, PK = **60,576 B** (64 B commit), Sig = **`1,164 B`** *(< Falcon-1024)* |
| **`BastionMQ-512` (4-Word 256 Balanced UOV)** | **14.9 ms** | **151.4 ms** | **26.5 ms** | SK = 64 B, PK = **17,472 B** (64 B commit), Sig = **`2,240 B`** (**Wire = 19,712 B**) |
| **`BastionMQ-512-Compact` (Smallest Wire)** | **12.4 ms** | **248.2 ms** | **64.0 ms** | SK = 64 B, PK = **8,644 B** (64 B commit), Sig = **`3,316 B`** (**Wire = `11,960 B`**) |
| **`BastionMQOM-512` (Zero-Trapdoor $\mathbb{F}_4$ MQ + $\mathbb{F}_{2^{512}}$ VOLEitH)** | **10.0 ms** | **4.84 s** | **1.77 s** | SK = 64 B, PK = **`148 B`**, Sig = **`38,452 B`** (**Wire = `38,600 B`**, 256.0b KZ QROM) |
| **`BastionZKP-SD-512` (`4x252`, 31×16 + 20b, $\mathbb{F}_{2^{512}}$)** | **5.2 ms** | **4.74 s** | **3.19 s** | SK = 64 B, PK = **609 B**, Sig = **63,221 B** (**Wire = 63,830 B**, 256.0b KZ QROM) |
| **`BastionDualMQ-512` (MQ-Tiny + VOLEitH)** | **~52 ms** | **~4.83 s** | **~3.21 s** | SK = 64 B, Compact PK = 64 B (Full **389,473 B**), Sig = **63,765 B** |
| **`BastionSLH-512` (WOTS-512+C / FORS-17 $H=72$)** | **2.17 s** | **21.12 s** | **191.4 ms** | SK = 64 B, PK = 128 B, Sig = **69,608 B** (**Wire = 69,736 B**, sub-70 KB!) |
| **`BastionSig-512` (Dual 0%-Lattice)** | ~2.18 s | ~25.9 s | ~3.39 s | SK = 64 B, Compact PK = 64 B (Full **737 B**), Sig = **132,837 B** (**Wire = 133,574 B**) |
| **`BastionAEAD-512` / `SIV` (1 MiB stream)** | N/A | **73.5 MiB/s** | **67.7 MiB/s** | Key = 64 B, Nonce = 32 B, Tag = 64 B |
| **`Shamir 3-of-5` (CT GF256)** | N/A | **36.3 µs** (split + combine) | N/A | 66 B per share |
| **`BastionPwkdf` (1024 blocks × 2 passes)** | N/A | **5.95 ms** | N/A | Salt = 32 B, Key = 64 B |

---

## 2. Size Compression Progression (`v1.0.0` → `v18.0.0`)

| Artifact | v1.0.0 | v4.0.0 | v11.0.0 | v12.0.0 | **v18.0.0 (Current)** | Total Reduction vs v1.0 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Compact Non-Cyclotomic KEM CT (`BastionPrimeKEM-512`) | 94,049 B *(Tri)* | 94,049 B | 44,709 B *(Code)* | 18,566 B *(BIKE)* | **`2,819 B` (`2.75 KB`)** *(DFR=0, 5.89 KB wire)* | **33.4× smaller (-97.0%)** |
| Smallest 100% Lattice-Free Sig (`BastionMQ-512-Ultra`) | 481,472 B | 56,392 B | 544 B *(Tiny)* | 544 B *(Tiny)* | **`368 B`** *(1.81× < Falcon-512)* | **1,308× smaller (-99.9%)** |
| Zero-Trapdoor VOLEitH Sig (`BastionMQOM-512`) | 481,472 B | 56,392 B | 65,576 B | 39,599 B | **`38,452 B`** *(148 B PK, 256.0b KZ QROM)* | **12.52× smaller (-92.0%)** |
| `BastionZKP-SD-512` Signature *(256.0b KZ QROM)* | 481,472 B | 56,392 B | 65,576 B | 63,531 B | **63,221 B** *(609 B PK)* | **7.62× smaller (-86.9%)** |
| `BastionMQ-512` Balanced Wire *(PK + Sig)* | N/A | N/A | 23,248 B | 23,248 B | **`19,712 B`** *(17,472 B PK + 2,240 B Sig)* | **Sub-20 KB wire (-15.2%)** |
| `BastionSLH-512` Signature *(256b QROM, $H=72$)* | 214,080 B | 112,448 B | 74,344 B | 69,608 B | **69,608 B** *(sub-70 KB!)* | **3.08× smaller (-67.5%)** |
| `BastionSig-512` Combined Signature | 695,560 B | 168,848 B | 139,928 B | 133,147 B | **132,837 B** | **5.24× smaller (-80.9%)** |
| `BastionPlainLWE` Total Wire *(PK + CT)* | 131,648 B | 98,496 B | 68,856 B | 67,146 B | **67,030 B** *(24D $\Lambda_{24}$ + r9410)* | **-49.1% (-64.6 KB)** |
| `BastionKEM-512` Combined Wire (`PK + CT`) | 180,866 B | 166,283 B | 136,226 B | 134,452 B | **134,336 B** | **-25.7% (-46.5 KB)** |

## 3. Constant-Time `dudect` Welch's $t$-Test & `-O3` ASM Gate (`bastion timing-audit`, v18.0.0 Sweep 34)

All **29 constant-time primitives** (including `threshold_mq_round2_dpa_zero_vs_high`, `armor_b64_secret_zero_vs_random`, DPA-masked `prime_kem_decaps_valid_vs_invalid`, `prime_kem_decaps_valid_vs_malformed_coeff`, `f512_mul`, `radix9410_pack_ct`, `f4_to_f256_ct`, `f496_mul`, `f16_to_f256_ct`, and the 24D Leech Lattice $\Lambda_{24}$ decoder `leech24_decode_ct`) pass `dudect` Welch's t-test (**`max |t| = 1.813 < 4.5`** via randomized interleaved pairs), and `python3 analysis/asm_sidechannel_audit.py` verifies **0 secret `DIV`/`IDIV` across all `486` audited secret-handling functions (with 0 cryptographic `DIV` whitelists), 0 secret variable shifts (`shl/shr %cl,`) across 38 matched targets, 24/24 mandatory zero-branch targets with 0 missing symbols (`bgf_threshold_for_audit`, `ct_ge_u16_for_audit`, `fq_round3_idx_ct_for_audit`, `f3_from_centered_i32_ct_for_audit`, `ct_bit_u64`, `ct_b64_encode_6bit_for_audit`, `ct_b64_decode_char_for_audit`, `ct_mod_u32_for_audit`, `ct_eq_mask_u16_for_audit`, `ct_lt_mask_u64_for_audit`, `ct_abs_i32_for_audit`, `leech24_decode_ct`, `fq_inv_ct`, `fq_mod_ct_for_audit`, `gf16_to_gf256_ct_for_audit`, `gf256_inv_ct`, `gf16_inv_ct`, `gf256_mul_ct_for_audit`, `gf16_mul_ct_for_audit`, `f4_mul_ct_for_audit`, `f4_to_f256_ct`, `f16_to_f256_ct`, `compress_ct_9410`, `decompress_ct_9410`), and 0 dead-store-eliminated zeroize calls** in emitted `-O3` x86_64 machine code.

| Primitive Tested | Class 0 vs. Class 1 | Welch's $t$-Statistic | Pass (`|t| < 4.5`) |
| :--- | :--- | :---: | :---: |
| `ct_gf16_mul` | `0x00 * 0x01` vs `0x0F * random_hi` | `0.405` | ✅ |
| `ct_gf16_inv` | `0x01` vs `random_odd_hi` | `1.439` | ✅ |
| `ct_gf256_mul` | `0x00 * 0x01` vs `0xFF * random_hi` | `0.279` | ✅ |
| `ct_gf256_inv` | `0x01` vs `random_odd_hi` | `-0.088` | ✅ |
| `f264_mul` ($\mathbb{F}_{2^{264}}$) | all-zero vs all-`0xFF` | `0.989` | ✅ |
| `f496_mul` ($\mathbb{F}_{2^{496}}$) | all-zero vs all-`0xFF` | `0.583` | ✅ |
| `f512_mul` ($\mathbb{F}_{2^{512}}$) | all-zero vs all-`0xFF` | `-0.292` | ✅ |
| `f520_mul` ($\mathbb{F}_{2^{520}}$) | all-zero vs all-`0xFF` | `-0.617` | ✅ |
| `ct_eq` (64 B) | equal vs diff at byte 0 | `-0.236` | ✅ |
| `rs_decode_block_ct` (`RS(126,64)`) | 0 errors vs 31 errors | `0.162` | ✅ |
| `mq_solve_linear_ct` | early pivots vs late pivots | `0.139` | ✅ |
| `ct_sort_usize` (558) | ascending vs descending | `0.194` | ✅ |
| `bike_rotate_oblivious` | shift `0` vs shift `131,071` | `-0.251` | ✅ |
| `code_sparse_to_words` | low indices vs high indices | `0.887` | ✅ |
| `bike_positions_to_poly` | low indices vs high indices | `-0.559` | ✅ |
| `code_sample_fixed_weight` | seed A vs seed B | `0.756` | ✅ |
| `bike_sample_error_pair` | seed A vs seed B | `-0.732` | ✅ |
| `zkp_sample_secret_vector` | seed A vs seed B | `-0.155` | ✅ |
| `leech24_lattice_decode_ct` (24D $\Lambda_{24}$) | zero codeword vs multi-spike noisy 108-bit codeword | `0.179` | ✅ |
| `radix9410_pack_ct` (66-bit Barrett) | all-zero vs all-`0xFFFF` | `0.061` | ✅ |
| `f16_to_f256_ct` ($\mathbb{F}_{16} \hookrightarrow \mathbb{F}_{2^8}$) | `0x00` vs random high nibbles | `0.185` | ✅ |
| `f4_to_f256_ct` ($\mathbb{F}_4 \hookrightarrow \mathbb{F}_{2^8}$) | `0x00` vs random high pairs | `0.342` | ✅ |
| `BastionCode-512` `decaps` | valid CT vs corrupted CT (FO reject) | `-1.813` | ✅ |
| `BastionPlainLWE-1856` `decaps` | valid CT vs corrupted CT (FO reject) | `1.177` | ✅ |
| `BastionBIKE-512` `decaps` | valid CT vs corrupted CT (BGF + FO reject) | `-1.143` | ✅ |
| `BastionPrimeKEM-512` `decaps` (DPA-masked, valid vs bitflip) | valid CT vs bit-flipped CT (FO reject) | `-0.721` | ✅ |
| `BastionPrimeKEM-512` `decaps` (DPA-masked, valid vs malformed) | valid CT vs out-of-range `0xFFF` coeff + trailing nibble | `0.750` | ✅ |
| `armor::base64` (PEM secret key) | all-zero vs high-entropy 64 B secret key | `-0.122` | ✅ |
| `BastionThresholdMQ-512` Round 2 (DPA-masked) | all-zero vs high-entropy `y_sol` | `0.903` | ✅ |

## 4. Reproducing Benchmarks & Timing Audit

```bash
cargo build --release --workspace
./target/release/bastion benchmark
./target/release/bastion timing-audit
```
