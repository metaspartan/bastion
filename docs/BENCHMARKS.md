# Benchmarks & Wire-Size Evolution (`v4.0.0`)

## 1. Measured Release Benchmarks (`v4.0.0`)

Measured on x86_64 hardware using `cargo build --release --workspace` and `./target/release/bastion benchmark`:

| Primitive | KeyGen / Setup | Encaps / Sign / Encrypt | Decaps / Verify / Decrypt | Key & Wire Sizes (`PK + Out`) |
| :--- | :---: | :---: | :---: | :--- |
| **`BastionCode-512` (CT GF256, 0% Lattice)** | **1.16 ms** | **2.65 ms** | **3.98 ms** | SK = 64 B, PK = 22,597 B, CT = 45,130 B (**Wire = 67,727 B**) |
| **`BastionPlainLWE-2048` (Unstructured LWE)** | 70.28 ms | 54.52 ms | 46.16 ms | SK = 64 B, PK = 65,600 B, CT = 32,896 B (**Wire = 98,496 B**) |
| **`BastionKEM-512` (Dual-Pillar Hybrid)** | ~71.4 ms | ~57.2 ms | ~50.1 ms | SK = 64 B, PK = 88,197 B, CT = 78,026 B (**Wire = 166,223 B**) |
| **`BastionZKP-SD-512` v4 (5-Block $\mathbb{F}_{2^8}$, CT)** | **2.60 ms** *(8.5× faster vs v3)* | 3.18 s | 2.84 s | SK = 64 B, PK = 664 B, Sig = **56,392 B** (**Wire = 57,056 B**) |
| **`BastionSLH-512` v4 (WOTS-64 Dual-Hash)** | 467.1 ms | 7.40 s | **47.27 ms** | SK = 64 B, PK = 128 B, Sig = **112,448 B** (**Wire = 112,576 B**) |
| **`BastionSig-512` v4 (Dual 0%-Lattice)** | ~470 ms | ~10.6 s | ~2.88 s | SK = 64 B, Compact PK = 64 B (Full 792 B), Sig = **168,848 B** (**Wire = 169,640 B**) |
| **`BastionAEAD-512` (1 MiB stream)** | — | **72.2 MiB/s** | **78.2 MiB/s** | Key = 64 B, Nonce = 32 B, Tag = 64 B |
| **`Shamir 3-of-5` (CT GF256)** | — | **48 µs** (split + combine) | — | 66 B per share |
| **`BastionPwkdf` (1024 blocks × 2 passes)** | — | **5.41 ms** | — | Salt = 32 B, Key = 64 B |

---

## 2. Size Compression Progression (`v1.0.0` → `v4.0.0`)

| Artifact | v1.0.0 | v1.1.0 | v2.0.0 | v3.0.0 | **v4.0.0 (Current)** | Total Reduction vs v1.0 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `BastionZKP-SD-512` Signature | 481,472 B | 397,976 B | 75,684 B | 71,692 B | **56,392 B** | **8.54× smaller (-88.3%)** |
| `BastionSLH-512` Signature | 214,080 B | 214,080 B | 125,504 B | 125,504 B | **112,448 B** | **1.90× smaller (-47.5%)** |
| `BastionSig-512` Combined Signature | 695,560 B | 612,064 B | 201,196 B | 197,204 B | **168,848 B** | **4.12× smaller (-75.7%)** |
| `BastionPlainLWE-2048` Ciphertext | 66,048 B | 32,896 B | 32,896 B | 32,896 B | **32,896 B** | **2.01× smaller (-50.2%)** |
| `BastionKEM-512` Combined Ciphertext | 115,266 B | 78,026 B | 78,026 B | 78,026 B | **78,026 B** | **-32.3% (-37.2 KB)** |

### What Drove the v4.0.0 Reductions
1. **5-Block $\mathbb{F}_{2^8}$ Split-Weight Witness Polynomials (`BastionZKP-SD-512` v4):** Partitioning $n = 1200$ into 5 blocks of length $240 < 256$ places all evaluation points inside $\mathbb{F}_{2^8}$, shrinking $Q_b(X), P_b(X)$ coefficients from 2 bytes (`u16`) to **1 byte (`u8`)**, cutting witness size from `2,080 B` → `1,420 B` and ZKP signature size from `71,692 B` → **`56,392 B`** (-21.3%) while *increasing* conservative regular-BJMM security to 527.3b classical / 263.7b quantum and cutting keygen time 8.5× (`22.1 ms` → `2.60 ms`).
2. **WOTS-64 Winternitz Parameter (`BastionSLH-512` v4):** Moving from $w = 32$ ($\ell = 106$) to $w = 64$ ($\ell = 89$) cuts 13,056 bytes off `BastionSLH-512` (`125,504 B` → **`112,448 B`**) with identical 512-bit classical / 256-bit quantum hash security.

## 3. Reproducing Benchmarks

```bash
cargo build --release --workspace
./target/release/bastion benchmark
```
