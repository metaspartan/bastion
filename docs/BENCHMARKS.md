# Benchmarks & Wire-Size Evolution (`v11.0.0`)

## 1. Measured Release Benchmarks (`v11.0.0`)

Measured on x86_64 hardware using `cargo build --release --workspace` and `./target/release/bastion benchmark` (pure Rust `std`, zero external dependencies: unrolled Keccak-f1600, zero-alloc BLAKE3 + in-place XOR XOF, 24D Leech Lattice $\Lambda_{24}$ sphere-packing Plain-LWE quantizer, HQC `RS(126,64)` $v$-truncated Code-KEM, 64-wide bit-sliced $\mathbb{F}_{16}$ Whipped-UOV, bit-sliced constant-time QC-MDPC BGF, and deterministic `std::thread::scope` multi-core parallelism):

| Primitive | KeyGen / Setup | Encaps / Sign / Encrypt | Decaps / Verify / Decrypt | Key & Wire Sizes (`PK + Out`) |
| :--- | :---: | :---: | :---: | :--- |
| **`BastionCode-512` (HQC `RS(126,64)`, 0% Lattice)** | **10.6 ms** | **26.4 ms** | **48.7 ms** | SK = 64 B, PK = 22,597 B, CT = **44,773 B** (**Wire = 67,370 B**) |
| **`BastionBIKE-512` (QC-MDPC BGF, 0% Lattice)** | **117.7 ms** | **23.7 ms** | **296.0 ms** | SK = 64 B, PK = **18,502 B**, CT = **`18,566 B`** (**Wire = `37,068 B`**) |
| **`BastionPlainLWE-1856` (24D $\Lambda_{24}$, 13b/14b/8b)** | **19.8 ms** | **16.2 ms** | **11.1 ms** | SK = 64 B, PK = **36,256 B**, CT = **32,600 B** (**Wire = 68,856 B**) |
| **`BastionKEM-512` (Dual-Pillar Hybrid)** | **~30.4 ms** | **~42.6 ms** | **~59.9 ms** | SK = 64 B, PK = **58,853 B**, CT = **77,373 B** (**Wire = 136,226 B**) |
| **`BastionTriKEM-512` (3-Pillar Zero-SPOF)** | **~148 ms** | **~66 ms** | **~356 ms** | SK = 64 B, PK = **77,355 B**, CT = **95,939 B** (**Wire = 173,294 B**) |
| **`BastionMQ-512-Tiny` (544 B Sig, k=3)** | **42.2 ms** | **75.7 ms** | **10.2 ms** *(4.47 ms/sig batch8)* | SK = 64 B, PK = **388,864 B** (64 B commit), Sig = **`544 B`** *(2.35× < Falcon-1024!)* |
| **`BastionMQ-512-Short` (Whipped UOV $\mathbb{F}_{16}$)** | **19.6 ms** | **90.7 ms** | **11.0 ms** | SK = 64 B, PK = **60,576 B** (64 B commit), Sig = **`1,164 B`** *(< Falcon-1024)* |
| **`BastionMQ-512` (Balanced Whipped UOV)** | **16.5 ms** | **154.7 ms** | **30.1 ms** | SK = 64 B, PK = **20,872 B** (64 B commit), Sig = **`2,376 B`** (**Wire = 23,248 B**) |
| **`BastionMQ-512-Compact` (Smallest Wire)** | **10.9 ms** | **209.6 ms** | **51.3 ms** | SK = 64 B, PK = **8,644 B** (64 B commit), Sig = **`3,316 B`** (**Wire = `11,960 B`**) |
| **`BastionZKP-SD-512` (32×16 + 16b, $\mathbb{F}_{2^{520}}$)** | **5.4 ms** | **4.37 s** | **2.98 s** | SK = 64 B, PK = **612 B**, Sig = **65,576 B** (**Wire = 66,188 B**, 263.5b QROM) |
| **`BastionDualMQ-512` (MQ-Tiny + VOLEitH)** | **~48 ms** | **~4.44 s** | **~2.99 s** | SK = 64 B, Compact PK = 64 B (Full **389,476 B**), Sig = **66,120 B** |
| **`BastionSLH-512` (WOTS+C w=256 / FORS+C $H=72$)** | **1.44 s** | **11.12 s** | **86.3 ms** | SK = 64 B, PK = 128 B, Sig = **74,344 B** (**Wire = 74,472 B**) |
| **`BastionSig-512` (Dual 0%-Lattice)** | ~1.44 s | ~15.5 s | ~3.07 s | SK = 64 B, Compact PK = 64 B (Full **740 B**), Sig = **139,928 B** (**Wire = 140,668 B**) |
| **`BastionAEAD-512` / `SIV` (1 MiB stream)** | — | **84.1 MiB/s** | **85.4 MiB/s** | Key = 64 B, Nonce = 32 B, Tag = 64 B |
| **`Shamir 3-of-5` (CT GF256)** | — | **30.1 µs** (split + combine) | — | 66 B per share |
| **`BastionPwkdf` (1024 blocks × 2 passes)** | — | **4.68 ms** | — | Salt = 32 B, Key = 64 B |

---

## 2. Size Compression Progression (`v1.0.0` → `v11.0.0`)

| Artifact | v1.0.0 | v4.0.0 | v9.14.0 | v10.0.0 | **v11.0.0 (Current)** | Total Reduction vs v1.0 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `BastionZKP-SD-512` Signature *(263.5b QROM)* | 481,472 B | 56,392 B | 69,212 B | 67,490 B | **65,576 B** *(full 263.5b QROM)* | **7.34× smaller (-86.4%)** |
| `BastionSLH-512` Signature *(256b QROM, $H=72$)* | 214,080 B | 112,448 B | 83,440 B | 74,344 B | **74,344 B** | **2.88× smaller (-65.3%)** |
| `BastionSig-512` Combined Signature | 695,560 B | 168,848 B | 152,660 B | 141,842 B | **139,928 B** *(sub-140 KB!)* | **4.97× smaller (-79.9%)** |
| `BastionPlainLWE` Public Key *(24D $\Lambda_{24}$)* | 65,600 B | 65,600 B | 52,032 B | 36,256 B | **36,256 B** | **-44.7% (-29.3 KB)** |
| `BastionPlainLWE` Total Wire *(PK + CT)* | 131,648 B | 98,496 B | 78,144 B | 72,144 B | **68,856 B** | **-47.7% (-62.8 KB)** |
| `BastionKEM-512` Combined Wire (`PK + CT`) | 180,866 B | 166,283 B | 145,871 B | 139,871 B | **136,226 B** | **-24.7% (-44.6 KB)** |

## 3. Constant-Time `dudect` Welch's $t$-Test & `-O3` ASM Gate (`bastion timing-audit`, v11.0.0)

All **20 constant-time primitives** (including the new 24D Leech Lattice $\Lambda_{24}$ decoder `leech24_decode_ct`) pass `dudect` Welch's t-test (`max |t| = 1.890 < 4.5` via randomized interleaved pairs), and `python3 analysis/asm_sidechannel_audit.py` verifies **0 secret `DIV`/`IDIV` across all `323` audited secret-handling functions (including `plain_lwe_kem`), 0 secret variable shifts (`shl/shr %cl,`) across `leech24_encode_ct`/`leech24_decode_ct`/`decode_half_leech_ct` and all 15 targets, 0 secret branches in `ct_bit_u64`/`gf256_inv_ct`/`gf16_inv_ct`, and 0 dead-store-eliminated zeroize calls** in emitted `-O3` x86_64 machine code.

| Primitive Tested | Class 0 vs. Class 1 | Welch's $t$-Statistic | Pass (`|t| < 4.5`) |
| :--- | :--- | :---: | :---: |
| `ct_gf16_mul` | `0x00 * 0x01` vs `0x0F * random_hi` | `0.058` | ✅ |
| `ct_gf16_inv` | `0x01` vs `random_odd_hi` | `-0.171` | ✅ |
| `ct_gf256_mul` | `0x00 * 0x01` vs `0xFF * random_hi` | `0.004` | ✅ |
| `ct_gf256_inv` | `0x01` vs `random_odd_hi` | `-0.159` | ✅ |
| `f264_mul` ($\mathbb{F}_{2^{264}}$) | all-zero vs all-`0xFF` | `1.098` | ✅ |
| `f520_mul` ($\mathbb{F}_{2^{520}}$) | all-zero vs all-`0xFF` | `-0.559` | ✅ |
| `ct_eq` (64 B) | equal vs diff at byte 0 | `-1.607` | ✅ |
| `rs_decode_block_ct` (`RS(126,64)`) | 0 errors vs 31 errors | `0.997` | ✅ |
| `mq_solve_linear_ct` | early pivots vs late pivots | `1.890` | ✅ |
| `ct_sort_usize` (558) | ascending vs descending | `0.016` | ✅ |
| `bike_rotate_oblivious` | shift `0` vs shift `131,071` | `0.430` | ✅ |
| `code_sparse_to_words` | low indices vs high indices | `-0.346` | ✅ |
| `bike_positions_to_poly` | low indices vs high indices | `-0.454` | ✅ |
| `code_sample_fixed_weight` | seed A vs seed B | `-0.056` | ✅ |
| `bike_sample_error_pair` | seed A vs seed B | `1.784` | ✅ |
| `zkp_sample_secret_vector` | seed A vs seed B | `-0.036` | ✅ |
| `leech24_lattice_decode_ct` (24D $\Lambda_{24}$) | zero codeword vs multi-spike noisy 108-bit codeword | `-0.675` | ✅ |
| `BastionCode-512` `decaps` | valid CT vs corrupted CT (FO reject) | `-0.651` | ✅ |
| `BastionPlainLWE-1856` `decaps` | valid CT vs corrupted CT (FO reject) | `0.619` | ✅ |
| `BastionBIKE-512` `decaps` | valid CT vs corrupted CT (BGF + FO reject) | `0.101` | ✅ |

## 4. Reproducing Benchmarks & Timing Audit

```bash
cargo build --release --workspace
./target/release/bastion benchmark
./target/release/bastion timing-audit
```
