# BastionPQ-512 Formal Cryptographic Specification

**Version:** 4.0.0  
**Status:** Experimental Research Prototype (Not Production Audited)  
**Author & Copyright:** Carsen Klock (2026)  
**License:** MIT  

---

## 1. Scope, Profiles, and Security Objectives

BastionPQ-512 defines an experimental, zero-dependency post-quantum cryptographic suite engineered around four design goals:

1. **High Asymptotic Margin:** 512-bit classical / $\ge 256$-bit quantum nominal targets, with conservative lower bounds (accounting for DOOM, sub-linear BJMM, regular split-weight entropy loss, and `0.2075·β` quantum-walk LWE) explicitly documented in [`SECURITY_ANALYSIS.md`](SECURITY_ANALYSIS.md).
2. **Zero Structured Cyclotomic Rings:** No Ring-LWE, Module-LWE, or NTRU polynomial rings.
3. **Explicit Profile Separation:**
   - **`ZeroLattice` (`--no-default-features`):** 100% lattice-free (`BastionCode-512`, `BastionSig-512`, `BastionAEAD-512`, `BastionHash-512`, `BastionKDF-512`, `BastionRatchet-512`, `threshold`, `armor`, `cert`).
   - **`HybridDefenseInDepth` (default `plain-lwe` feature):** Adds unstructured `BastionPlainLWE-2048` (a non-ring lattice problem) hedged with non-lattice `BastionCode-512` in `BastionKEM-512`.
4. **Compact Seed & Committed Keys (with Transparent Wire Costs):** 64-byte secret key seeds and 64-byte hash-committed signature public keys, explicitly acknowledging larger wire sizes (~57–170 KB) compared to structured-ring schemes (~3–7 KB).

---

## 2. Primitive 1: `BastionHash-512` (Dual-Family Hash & XOF)

### 2.1 Underlying Primitives
- **Family A (Sponge):** NIST FIPS 202 `SHA3-512` (rate 72 bytes, pad `0x06`) and `SHAKE256` (rate 136 bytes, pad `0x1F`).
- **Family B (ARX Merkle Tree):** BLAKE3 (7-round ChaCha-like compression, 1024-byte chunks, arbitrary XOF).

### 2.2 Combiner Definitions
For domain tag `dom` (length-prefixed as 8-byte little-endian `len(dom)`) and input chunks `M`:

- **`BastionHash-1024(dom, M)`** (128 bytes):
  $$H_{1024}(\text{dom}, M) = \text{SHA3-512}(\text{"\x00BASTION-DUAL-SHA3\x00"} \mathbin{\Vert} \text{le64}(|\text{dom}|) \mathbin{\Vert} \text{dom} \mathbin{\Vert} M) \;\Vert\; \text{BLAKE3}_{512}(\text{"\x01BASTION-DUAL-BLAKE3\x00"} \mathbin{\Vert} \text{le64}(|\text{dom}|) \mathbin{\Vert} \text{dom} \mathbin{\Vert} M)$$
- **`BastionHash-512(dom, M)`** (64 bytes):
  $$D = H_{1024}(\text{dom}, M)$$
  $$H_{512}(\text{dom}, M) = \text{SHA3-512}(\text{"BASTION-COMBINE-512-S\x00"} \mathbin{\Vert} \text{dom} \mathbin{\Vert} D) \oplus \text{BLAKE3}_{512}(\text{"BASTION-COMBINE-512-B\x00"} \mathbin{\Vert} \text{dom} \mathbin{\Vert} D)$$
- **`BastionXOF(dom, M, L)`** ($L$ bytes):
  $$\text{XOF}(\text{dom}, M, L) = \text{SHAKE256}(\text{"\x02BASTION-XOF-SHAKE\x00"} \mathbin{\Vert} \text{le64}(|\text{dom}|) \mathbin{\Vert} \text{dom} \mathbin{\Vert} M, L) \oplus \text{BLAKE3}(\text{"\x03BASTION-XOF-BLAKE3\x00"} \mathbin{\Vert} \text{le64}(|\text{dom}|) \mathbin{\Vert} \text{dom} \mathbin{\Vert} M, L)$$
- **`BastionTweak-512(dom, a, b, c, d)`** (64 bytes):
  $$T_{512} = \text{SHA3-512}(\text{"\x04"} \mathbin{\Vert} \text{dom} \mathbin{\Vert} a \mathbin{\Vert} b \mathbin{\Vert} c \mathbin{\Vert} d) \oplus \text{BLAKE3}_{512}(\text{"\x05"} \mathbin{\Vert} \text{dom} \mathbin{\Vert} a \mathbin{\Vert} b \mathbin{\Vert} c \mathbin{\Vert} d)$$

---

## 3. Primitive 2: `BastionCode-512` (100% Lattice-Free Code-Based KEM)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Ambient ring | $\mathbb{F}_2[X]/(X^p - 1)$, $p = 180{,}259$ | Prime $p > 180{,}224$ with $2$ primitive root mod $p$ |
| Key vector weight $\omega$ | $263$ | 526.55b Prange; **517.82b DOOM-adjusted**; **505.82b conservative DOOM+BJMM** (252.91b Q) |
| Encapsulation weights $\omega_r = \omega_e$ | $277$ | Bit error rate $p_{\text{bit}} = 0.40102$ |
| Outer / Inner code | $\text{RS}(128, 64)$ over CT $\mathbb{F}_{2^8}$ $\circ$ $\text{RM}(1, 7)^{11}$ | Corrects $t_1 = 32$ bytes; soft FHT decoder |
| Decryption Failure Rate | $\le 2^{-304.41}$ | Exact KL-Chernoff bound & Monte Carlo |
| PK / CT / Total Wire / Shared Secret | 22,597 B / 45,130 B / **67,727 B** / 64 B | Compact secret seed: 64 B |

---

## 4. Primitive 3: `BastionPlainLWE-2048` (Unstructured Matrix LWE KEM — `plain-lwe` Feature)

> **Classification:** Unstructured Learning With Errors **is a lattice problem** (without cyclotomic polynomial ring structure). It is compiled only when the `plain-lwe` Cargo feature is enabled.

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Matrix dimension $n$ | $2048$ | Unstructured $A \in \mathbb{Z}_{65536}^{2048 \times 2048}$ |
| Modulus $q$ / Packing | $65{,}536 = 2^{16}$, $\bar{m} = 8, \bar{n} = 16$ (4 bits/entry) | 512-bit plaintext with 8-bit `c_mat` compression |
| Noise distribution | Centered Binomial $\eta = 3$ ($\sigma = \sqrt{1.5}$) | BKZ $\beta = 1488$: 434.5b (`0.292β`), 394.3b (`0.265β`), **308.8b paranoid (`0.2075β`)** |
| Decryption Failure Rate | $\le 2^{-270.66}$ | Lean-4-proven exact decode for $|e| \le 2047$ |
| PK / CT / Total Wire / Shared Secret | 65,600 B / 32,896 B / **98,496 B** / 64 B | Compact secret seed: 64 B |

---

## 5. Primitive 4: `BastionKEM-512` (Lattice-Hedged Dual-Pillar IND-CCA2 Combiner)

Combines `BastionCode-512` (`ct_code`, `ss_code`) and `BastionPlainLWE-2048` (`ct_plwe`, `ss_plwe`):

$$K_{\text{final}} = (ss_{\text{code}} \oplus ss_{\text{plwe}}) \oplus H_{512}(\text{"BASTION-HYBRID-KEM-COMBINE-v1"}, ss_{\text{code}} \mathbin{\Vert} ss_{\text{plwe}} \mathbin{\Vert} H(ct) \mathbin{\Vert} H(pk))$$

- **Wire Format (`pk`):** 22,597 B + 65,600 B = **88,197 B**.
- **Wire Format (`ct`):** 45,130 B + 32,896 B = **78,026 B**.
- **Total Wire (`pk + ct`):** **166,223 B** (secret key seed: 64 B).

---

## 6. Primitive 5: `BastionSLH-512` v4 (512-Bit Dual-Hash WOTS-64 Stateless Signature)

| Parameter | Value | Security Property |
| :--- | :--- | :--- |
| Hash node size $n$ | $64$ bytes (512 bits) | 512-bit classical / 256-bit Grover quantum (SHA3-512 + BLAKE3) |
| WOTS+ parameter $w$ | $64$ ($\ell_1 = 86, \ell_2 = 3, \ell = 89$) | Checksum $(64-1)\cdot 86 = 5418 < 64^3$ verified in Lean 4 |
| Hypertree $(h, d, h')$ | $(72, 12, 6)$ | $2^{72}$ stateless leaf address space |
| FORS $(k, a)$ | $(44, 13)$ ($8192$ leaves/tree) | Forgery probability $\le 2^{-514.69}$ at $2^{64}$ sigs |
| PK / Exact Signature / Total Wire | 128 B / **112,448 B** / **112,576 B** | 100% lattice-free; domain tags suffixed `-v4` |

---

## 7. Primitive 6: `BastionZKP-SD-512` v4 (5-Block $\mathbb{F}_{2^8}$ Split-Weight Hypercube-MPCitH)

### 7.1 Parameters
| Parameter | Value | Security Property |
| :--- | :--- | :--- |
| Finite field embedding | $\mathbb{F}_{2^8}$ (`0x11D`) $\hookrightarrow \mathbb{F}_{2^{16}} = \mathbb{F}_{2^8}[u]/(u^2 + u + \text{0x20})$ | Branchless CT $\mathbb{F}_{2^8}$ arithmetic (`gf256_mul_ct`, `gf256_inv_ct`) |
| Split-weight code structure | $B = 5$ blocks of $b_n = 240 < 256$, block weight $b_w = 82$ ($n = 1200, m = 600, w = 410$) | Regular entropy $4368.35\text{ b} < 4800\text{ b}$ syndrome (unique solution) |
| ISD hardness | 555.07b regular-adjusted Peters; **527.31b conservative regular BJMM** (**263.66b Q**) | Accounts explicitly for $-15.66\text{ b}$ regular combinatorial loss |
| Virtual parties $N$ / Rounds $R$ | $N = 2048$ (depth-11 GGM tree), $R = 25$ | Tree soundness $2^{-275.0}$; **exact combined SZ+MPC soundness $2^{-273.26}$** |
| PK / Exact Signature / Total Wire | 664 B / **56,392 B** / **57,056 B** | 100% lattice-free; domain tags suffixed `-v4` |

### 7.2 Block-Local $\mathbb{F}_{2^8}$ Polynomial Identity & Beaver MPC Verification
Because each block length satisfies $b_n = 240 < 256$, the public evaluation points $\alpha_0, \dots, \alpha_{239}$ and barycentric weights $\lambda_j = \prod_{i \neq j} (\alpha_j \oplus \alpha_i)^{-1}$ lie directly in $\mathbb{F}_{2^8}$. For each block $b \in \{0,1,2,3,4\}$ with secret slice $s_b \in \mathbb{F}_{2^8}^{240}$ of weight $b_w = 82$:
- Vanishing polynomial $Q_b(X) = \prod_{j: s_{b,j} \neq 0} (X \oplus \alpha_j) \in \mathbb{F}_{2^8}[X]$ (monic, degree 82; **82 single-byte `u8` coefficients**).
- Quotient polynomial $P_b(X) = \sum_{j: s_{b,j} \neq 0} \lambda_j s_{b,j} \frac{Q_b(X)}{X \oplus \alpha_j} \in \mathbb{F}_{2^8}[X]$ ($\deg P_b < 82$; **82 single-byte `u8` coefficients**).
- Evaluated at two distinct challenge points $r_1, r_2 \in \mathbb{F}_{2^{16}} \setminus \mathbb{F}_{2^8}$ (`r >> 8 != 0`):
  $$\left(\sum_{j=0}^{239} \frac{\lambda_j s_{b,j}}{r \oplus \alpha_j}\right) \cdot Q_b(r) = P_b(r) \quad \forall b \in \{0..4\}$$
All $2 \times 5 = 10$ polynomial checks are verified inside $N = 2048$-party MPC-in-the-Head via Beaver triples with GGM seed-tree openings (`BastionProofs.HypercubeMpc.split_weight_5block_total_bound`).

---

## 8. Primitive 7: `BastionSig-512` v4 (100% Lattice-Free Dual-Family Signature)

$$d = H_{512}(\text{"BASTION-HYBRID-SIG-BIND-v1"}, pk_{\text{slh}} \mathbin{\Vert} pk_{\text{zkp}} \mathbin{\Vert} \text{le64}(|\text{ctx}|) \mathbin{\Vert} \text{ctx} \mathbin{\Vert} \text{msg})$$

- **Compact Public Key Commitment:** `CompactSigPublicKey` = 64 bytes (`BASTION-SIG-PK-COMMIT-v1` over the 792-byte full composite public key).
- **Signature Bytes:** `8 + 112,448 + 56,392` = **168,848 B**.
- **Self-Contained Wire Size (`full_pk + sig`):** `792 + 168,848` = **169,640 B**.

---

## 9. Primitive 8: `BastionAEAD-512`

- **Key:** 64 bytes (512 bits), **Nonce:** 32 bytes (256 bits), **Tag:** 64 bytes (512 bits).
- Derives separate `enc_key` and `mac_key` per `(key, nonce)` via `BastionHash-512`, encrypts via `BastionXOF` XOR keystream, and authenticates `(mac_key || nonce || le64(|aad|) || aad || le64(|ct|) || ct)` with constant-time tag verification.
