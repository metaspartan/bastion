# Benchmarks & Wire-Size Evolution (`v5.2.0`)

## 1. Measured Release Benchmarks (`v5.2.0`)

Measured on x86_64 hardware using `cargo build --release --workspace` and `./target/release/bastion benchmark` (pure Rust `std`, zero external dependencies — unrolled Keccak-f1600, zero-alloc single-chunk BLAKE3 + in-place XOR XOF, and deterministic `std::thread::scope` multi-core tree expansion):

| Primitive | KeyGen / Setup | Encaps / Sign / Encrypt | Decaps / Verify / Decrypt | Key & Wire Sizes (`PK + Out`) |
| :--- | :---: | :---: | :---: | :--- |
| **`BastionCode-512` v5 (CT GF256, 0% Lattice)** | **0.76 ms** | **1.68 ms** | **2.91 ms** | SK = 64 B, PK = 22,597 B, CT = 45,130 B (**Wire = 67,727 B**) |
| **`BastionPlainLWE-2048` v5 ($\eta=2$, 15b/14b)** | **35.37 ms** | **32.58 ms** | **33.23 ms** | SK = 64 B, PK = 61,504 B, CT = 28,800 B (**Wire = 90,304 B**) |
| **`BastionKEM-512` v5 (Dual-Pillar Hybrid)** | ~36.1 ms | ~34.3 ms | ~36.1 ms | SK = 64 B, PK = 84,101 B, CT = 73,930 B (**Wire = 158,031 B**) |
| **`BastionZKP-SD-512` v5 (VOLEitH + QuickSilver)** | **1.25 ms** | **161.2 ms** *(19.7× faster vs v4)* | **133.9 ms** *(21.2× faster vs v4)* | SK = 64 B, PK = 637 B, Sig = **39,506 B** (**Wire = 40,143 B**) |
| **`BastionSLH-512` v5 (WOTS-128 Dual-Hash)** | **97.7 ms** *(7.8× faster)* | **1.53 s** *(7.8× faster)* | **78.2 ms** | SK = 64 B, PK = 128 B, Sig = **101,440 B** (**Wire = 101,568 B**) |
| **`BastionSig-512` v5 (Dual 0%-Lattice)** | ~99 ms | **~1.69 s** *(7.7× faster)* | **~212 ms** *(5.2× faster)* | SK = 64 B, Compact PK = 64 B (Full 765 B), Sig = **140,954 B** (**Wire = 141,719 B**) |
| **`BastionAEAD-512` (1 MiB stream)** | — | **94.3 MiB/s** | **96.5 MiB/s** | Key = 64 B, Nonce = 32 B, Tag = 64 B |
| **`Shamir 3-of-5` (CT GF256)** | — | **28.1 µs** (split + combine) | — | 66 B per share |
| **`BastionPwkdf` (1024 blocks × 2 passes)** | — | **4.08 ms** | — | Salt = 32 B, Key = 64 B |

---

## 2. Size Compression Progression (`v1.0.0` → `v5.2.0`)

| Artifact | v1.0.0 | v2.0.0 | v3.0.0 | v4.0.0 | **v5.2.0 (Current)** | Total Reduction vs v1.0 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `BastionZKP-SD-512` Signature | 481,472 B | 75,684 B | 71,692 B | 56,392 B | **39,506 B** | **12.19× smaller (-91.8%)** |
| `BastionSLH-512` Signature | 214,080 B | 125,504 B | 125,504 B | 112,448 B | **101,440 B** | **2.11× smaller (-52.6%)** |
| `BastionSig-512` Combined Signature | 695,560 B | 201,196 B | 197,204 B | 168,848 B | **140,954 B** | **4.93× smaller (-79.7%)** |
| `BastionPlainLWE-2048` Public Key | 65,600 B | 65,600 B | 65,600 B | 65,600 B | **61,504 B** | **-6.2% (-4.1 KB)** |
| `BastionPlainLWE-2048` Ciphertext | 66,048 B | 32,896 B | 32,896 B | 32,896 B | **28,800 B** | **2.29× smaller (-56.4%)** |
| `BastionKEM-512` Combined Ciphertext | 115,266 B | 78,026 B | 78,026 B | 78,026 B | **73,930 B** | **-35.9% (-41.3 KB)** |

## 3. Reproducing Benchmarks

```bash
cargo build --release --workspace
./target/release/bastion benchmark
```
