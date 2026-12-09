# Benchmarks & Wire-Size Evolution (`v5.0.0`)

## 1. Measured Release Benchmarks (`v5.0.0`)

Measured on x86_64 hardware using `cargo build --release --workspace` and `./target/release/bastion benchmark`:

| Primitive | KeyGen / Setup | Encaps / Sign / Encrypt | Decaps / Verify / Decrypt | Key & Wire Sizes (`PK + Out`) |
| :--- | :---: | :---: | :---: | :--- |
| **`BastionCode-512` v5 (CT GF256, 0% Lattice)** | **0.77 ms** | **1.55 ms** | **2.42 ms** | SK = 64 B, PK = 22,597 B, CT = 45,130 B (**Wire = 67,727 B**) |
| **`BastionPlainLWE-2048` v5 ($\eta=2$, 15b/14b)** | **43.08 ms** | **43.54 ms** | **41.49 ms** | SK = 64 B, PK = 61,504 B, CT = 28,800 B (**Wire = 90,304 B**) |
| **`BastionKEM-512` v5 (Dual-Pillar Hybrid)** | ~43.9 ms | ~45.1 ms | ~43.9 ms | SK = 64 B, PK = 84,101 B, CT = 73,930 B (**Wire = 158,031 B**) |
| **`BastionZKP-SD-512` v5 (VOLEitH + QuickSilver)** | **2.57 ms** | **1.03 s** *(3.1× faster vs v4)* | **1.02 s** *(2.8× faster vs v4)* | SK = 64 B, PK = 637 B, Sig = **39,506 B** (**Wire = 40,143 B**) |
| **`BastionSLH-512` v5 (WOTS-128 Dual-Hash)** | 763.9 ms | 11.97 s | **82.09 ms** | SK = 64 B, PK = 128 B, Sig = **101,440 B** (**Wire = 101,568 B**) |
| **`BastionSig-512` v5 (Dual 0%-Lattice)** | ~766 ms | ~13.0 s | ~1.10 s | SK = 64 B, Compact PK = 64 B (Full 765 B), Sig = **140,954 B** (**Wire = 141,719 B**) |
| **`BastionAEAD-512` (1 MiB stream)** | — | **84.3 MiB/s** | **83.9 MiB/s** | Key = 64 B, Nonce = 32 B, Tag = 64 B |
| **`Shamir 3-of-5` (CT GF256)** | — | **30.6 µs** (split + combine) | — | 66 B per share |
| **`BastionPwkdf` (1024 blocks × 2 passes)** | — | **3.82 ms** | — | Salt = 32 B, Key = 64 B |

---

## 2. Size Compression Progression (`v1.0.0` → `v5.0.0`)

| Artifact | v1.0.0 | v2.0.0 | v3.0.0 | v4.0.0 | **v5.0.0 (Current)** | Total Reduction vs v1.0 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `BastionZKP-SD-512` Signature | 481,472 B | 75,684 B | 71,692 B | 56,392 B | **39,506 B** | **12.19× smaller (-91.8%)** |
| `BastionSLH-512` Signature | 214,080 B | 125,504 B | 125,504 B | 112,448 B | **101,440 B** | **2.11× smaller (-52.6%)** |
| `BastionSig-512` Combined Signature | 695,560 B | 201,196 B | 197,204 B | 168,848 B | **140,954 B** | **4.93× smaller (-79.7%)** |
| `BastionPlainLWE-2048` Public Key | 65,600 B | 65,600 B | 65,600 B | 65,600 B | **61,504 B** | **-6.2% (-4.1 KB)** |
| `BastionPlainLWE-2048` Ciphertext | 66,048 B | 32,896 B | 32,896 B | 32,896 B | **28,800 B** | **2.29× smaller (-56.4%)** |
| `BastionKEM-512` Combined Ciphertext | 115,266 B | 78,026 B | 78,026 B | 78,026 B | **73,930 B** | **-35.9% (-41.3 KB)** |

### What Drove the v5.0.0 Breakthroughs
1. **VOLE-in-the-Head + QuickSilver (`BastionZKP-SD-512` v5):** Eliminated the 5 quotient polynomials $P_b(X)$ entirely by verifying all $n = 1060$ degree-2 vanishing constraints $s_i \cdot Q_{b(i)}(\alpha_{j(i)}) = 0$ in a single QuickSilver check over $\mathbb{F}_{2^{264}} = \mathbb{F}_{2^8}[Y]/(Y^{33} + Y^3 + \text{0x02})$ (`33 B` proof element) backed by 22 depth-12 all-but-one GGM VOLE trees. Slashed ZKP signature size by **30.0% vs v4** (`56,392 B` → **`39,506 B`**, smaller than `SLH-DSA-256f`) AND sped up sign/verify by **~3×** (`3.18 s` → **`1.03 s`**) because polynomial evaluation runs **once** instead of $51{,}200$ times.
2. **WOTS-128 + FORS $40 \times 14$ (`BastionSLH-512` v5):** Cut `BastionSLH-512` below 100 KB (`112,448 B` → **`101,440 B`**) while maintaining 512.8-bit FORS security at $2^{64}$ signatures.
3. **15-Bit PK + 14-Bit CT Bit-Packing (`BastionPlainLWE-2048` v5, $\eta = 2$):** Shaved **8,192 bytes** off `BastionKEM-512` wire cost while *improving* DFR from $2^{-270.7}$ to **$2^{-311.6}$** and keeping paranoid `0.2075·β` quantum security at **297.4 bits**.

## 3. Reproducing Benchmarks

```bash
cargo build --release --workspace
./target/release/bastion benchmark
```
