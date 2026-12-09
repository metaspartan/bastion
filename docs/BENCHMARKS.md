# Benchmarks & Size Evolution

## 1. Measured Release Benchmarks (`v3.1.0`)

Measured on x86_64 hardware using `cargo build --release --workspace` and `./target/release/bastion benchmark`:

| Primitive | KeyGen / Setup | Encaps / Sign / Encrypt | Decaps / Verify / Decrypt | Compact Sizes |
| :--- | :---: | :---: | :---: | :--- |
| **`BastionCode-512` (CT GF256, 0% Lattice)** | **1.27 ms** | **2.25 ms** | **4.34 ms** | SK = 64 B, PK = 22,597 B, CT = 45,130 B |
| **`BastionPlainLWE-2048` (Zero-Ring)** | 46.57 ms | 43.08 ms | 41.29 ms | SK = 64 B, PK = 65,600 B, CT = 32,896 B |
| **`BastionKEM-512` (Dual-Pillar Hybrid)** | ~47.8 ms | ~45.3 ms | ~45.6 ms | SK = 64 B, PK = 88,197 B, CT = 78,026 B |
| **`BastionZKP-SD-512` v3 (CT GF256, $N=2048$)** | **22.09 ms** | 2.90 s | 2.13 s | SK = 64 B, PK = 608 B, Sig = **71,692 B** |
| **`BastionSLH-512` v2 (WOTS-32 Dual-Hash)** | 277.6 ms | 4.82 s | **28.15 ms** | SK = 64 B, PK = 128 B, Sig = **125,504 B** |
| **`BastionAEAD-512` (1 MiB stream)** | — | **78.3 MiB/s** | **72.8 MiB/s** | Key = 64 B, Nonce = 32 B, Tag = 64 B |
| **`Shamir 3-of-5` (CT GF256)** | — | **29.8 µs** (split + combine) | — | 66 B per share |
| **`BastionPwkdf` (1024 blocks × 2 passes)** | — | **4.36 ms** | — | Salt = 32 B, Key = 64 B |

---

## 2. Compression Progression (Zero Security Loss)

| Artifact | v1.0.0 | v1.1.0 | v2.0.0 | **v3.x (Current)** | Total Reduction |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `BastionZKP-SD-512` Signature | 481,472 B | 397,976 B | 75,684 B | **71,692 B** | **6.72× smaller (-85.1%)** |
| `BastionSLH-512` Signature | 214,080 B | 214,080 B | 125,504 B | **125,504 B** | **1.71× smaller (-41.4%)** |
| `BastionSig-512` Combined Signature | ~695,560 B | ~612,064 B | 201,196 B | **197,204 B** | **3.53× smaller (-71.6%)** |
| `BastionPlainLWE-2048` Ciphertext | 66,048 B | 32,896 B | 32,896 B | **32,896 B** | **2.01× smaller (-50.2%)** |
| `BastionKEM-512` Combined Ciphertext | 115,266 B | 78,026 B | 78,026 B | **78,026 B** | **-32.3% (-37.2 KB)** |

## 3. Reproducing Benchmarks

```bash
cargo build --release --workspace
./target/release/bastion benchmark
```
