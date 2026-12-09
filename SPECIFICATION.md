# BastionPQ-512 Formal Cryptographic Specification

**Version:** 5.2.0  
**Status:** Experimental Research Prototype (Not Production Audited)  
**Author & Copyright:** Carsen Klock (2026)  
**License:** MIT  

---

## 1. Scope, Profiles, and Security Objectives

BastionPQ-512 v5.2.0 defines an experimental, zero-dependency post-quantum cryptographic suite engineered around four goals:

1. **Conservative $\ge 256$-Bit Quantum Floor Across Every Primary Suite Primitive:** Every primary suite primitive (`BastionKEM-512`, `BastionCode-512`, `BastionPlainLWE-2048`, `BastionSig-512`, `BastionSLH-512`, `BastionAEAD-512`, `BastionHash-512`) clears **$\ge 256$ bits of quantum/QROM security** even under conservative lower-bound estimators (DOOM + sub-linear BJMM, regular split-weight BJMM, and paranoid `0.2075·β` quantum-walk LWE), placing generic-search work above the 10,000-year Full Solar Dyson Sphere Margolus-Levitin bound ($2^{238.72}$ ops). Standalone `BastionZKP-SD-512` provides 264.51b quantum ISD key-recovery and 263.0b classical / **131.5b QROM Grover Fiat-Shamir soundness** (exceeding NIST Category 5's 128b QROM bar); full $\ge 256$b QROM signature security is provided by the dual AND-combiner `BastionSig-512`.
2. **Zero Structured Cyclotomic Rings:** No Ring-LWE, Module-LWE, or NTRU polynomial rings.
3. **Compile-Time Profile Separation:**
   - **`ZeroLattice` (`--no-default-features`):** 100% lattice-free (`BastionCode-512`, `BastionSig-512`, `BastionZKP-SD-512`, `BastionSLH-512`, `BastionAEAD-512`, `BastionHash-512`, `BastionKDF-512`, `BastionRatchet-512`, `threshold`, `armor`, `cert`).
   - **`HybridDefenseInDepth` (default `plain-lwe` feature):** Adds unstructured `BastionPlainLWE-2048` (a non-ring lattice problem) hedged with non-lattice `BastionCode-512` in `BastionKEM-512`.
4. **Compact Keys & Frontier Wire Optimization:** 64-byte secret seeds and 64-byte committed signature public keys, with VOLEitH+QuickSilver ZKP signatures (`39.5 KB`), WOTS-128 dual-hash signatures (`101.4 KB`), and 15-bit/14-bit compressed Plain-LWE (`61.5 KB` PK / `28.8 KB` CT).

---

## 2. Primitive 1: `BastionHash-512` (Dual-Family Hash & XOF)

Combines NIST FIPS 202 `SHA3-512` / `SHAKE256` with `BLAKE3` via domain-separated dual hashing (`BastionHash-1024`, `BastionHash-512`, `BastionXOF`, `BastionTweak-512`).

---

## 3. Primitive 2: `BastionCode-512` v5 (100% Lattice-Free QC-SD KEM)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Ambient ring | $\mathbb{F}_2[X]/(X^p - 1)$, $p = 180{,}259$ | Prime $p > 180{,}224$ with primitive root $2$ |
| Weights $(\omega, \omega_r, \omega_e)$ | $(269, 275, 275)$ | 538.58b Prange; **529.85b DOOM**; **517.85b conservative DOOM+BJMM (258.92b Q)** |
| Outer / Inner code | $\text{RS}(128, 64)$ over CT $\mathbb{F}_{2^8}$ $\circ$ $\text{RM}(1, 7)^{11}$ | Corrects $t_1 = 32$ bytes; soft FHT decoder |
| Decryption Failure Rate | $\le 2^{-271.21}$ | Exact KL-Chernoff bound & Monte Carlo |
| PK / CT / Total Wire / SS | 22,597 B / 45,130 B / **67,727 B** / 64 B | Compact secret seed: 64 B |

---

## 4. Primitive 3: `BastionPlainLWE-2048` v5 (Unstructured Lattice KEM — `plain-lwe` Feature)

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Matrix dimension $n$ / modulus $q$ | $2048$, $q = 65{,}536 = 2^{16}$ | Dense unstructured $A \in \mathbb{Z}_{65536}^{2048 \times 2048}$ |
| Noise & packing | $\eta = 2$ ($\sigma = 1.0$), $\bar{m}=8, \bar{n}=16$ (4 bits/entry) | BKZ $\beta = 1433$: 418.44b (`0.292β`), 379.75b (`0.265β`), **297.35b paranoid (`0.2075β`)** |
| Compression | 15-bit `b_mat` (PK), 14-bit `bp_mat` (CT), 8-bit `c_mat` | Exact MGF Chernoff **$\text{DFR} \le 2^{-311.55}$** ($|e| \le 2047$ proven in Lean 4) |
| PK / CT / Total Wire / SS | **61,504 B** / **28,800 B** / **90,304 B** / 64 B | Compact secret seed: 64 B; domain tags `-v5` |

---

## 5. Primitive 4: `BastionKEM-512` v5 (Lattice-Hedged Dual-Pillar Combiner)

$$K_{\text{final}} = (ss_{\text{code}} \oplus ss_{\text{plwe}}) \oplus H_{512}(\text{"BASTION-HYBRID-KEM-COMBINE-v1"}, ss_{\text{code}} \mathbin{\Vert} ss_{\text{plwe}} \mathbin{\Vert} H(ct) \mathbin{\Vert} H(pk))$$

- **PK:** `22,597 + 61,504` = **84,101 B** | **CT:** `45,130 + 28,800` = **73,930 B** | **Total Wire:** **158,031 B**.

---

## 6. Primitive 5: `BastionSLH-512` v5 (100% Lattice-Free WOTS-128 Dual-Hash Signature)

| Parameter | Value | Security Property |
| :--- | :--- | :--- |
| Hash node size $n$ | $64$ bytes (512 bits) | 512b classical / 256b Grover quantum (`SHA3-512` + `BLAKE3-512`) |
| WOTS+ parameter $w$ | $128$ ($\ell_1 = 74, \ell_2 = 2, \ell = 76$) | Checksum $(128-1)\cdot 74 = 9398 < 128^2$ verified in Lean 4 |
| Hypertree $(h, d, h')$ / FORS $(k, a)$ | $(72, 12, 6)$ / $(40, 14)$ | FORS forgery $\le 2^{-512.77}$ at $2^{64}$ sigs (256.38b Q) |
| PK / Exact Signature / Total Wire | 128 B / **101,440 B** / **101,568 B** | 100% lattice-free; domain tags `-v5` |

---

## 7. Primitive 6: `BastionZKP-SD-512` v5 (VOLE-in-the-Head + QuickSilver 5-Block $\mathbb{F}_{2^8}$ SD)

### 7.1 Parameters
| Parameter | Value | Security Property |
| :--- | :--- | :--- |
| Extension field | $\mathbb{F}_{2^{264}} = \mathbb{F}_{2^8}[Y]/(Y^{33} + Y^3 + \text{0x02})$ | Verified irreducible degree-33 trinomial over $\mathbb{F}_{2^8}$ (`0x11D`); branchless CT $\mathbb{F}_{2^8}$ |
| Split-weight code | $B = 5$ blocks of $b_n = 212 < 256$, $b_w = 87$ ($n = 1060, k = 487, m = 573, w = 435$) | Regular entropy $4492.0\text{ b} < 4584\text{ b}$ syndrome (unique solution) |
| ISD hardness | 562.79b regular-adjusted Peters; **529.02b conservative regular-BJMM (264.51b Q)** | Explicitly subtracts $-15.51\text{ b}$ regular combinatorial loss |
| VOLEitH trees / leaves | $\tau = 22$ trees, depth $12$ ($N = 4096$ leaves/tree), $\Delta \in \mathbb{F}_{2^{264}}$ | QuickSilver soundness **$2^{-263.0}$** (`quicksilver_vole_soundness` in Lean 4); **131.5b QROM Grover Fiat-Shamir** (exceeds NIST Cat 5's 128b QROM bar; use `BastionSig-512` for $\ge 256$b QROM) |
| PK / Exact Signature / Total Wire | 637 B / **39,506 B** / **40,143 B** | 100% lattice-free; domain tags `-v5` |

### 7.2 Protocol Mechanics (Zero Quotient Polynomials $P_b$)
1. **Witness ($\mathbf{w} \in \mathbb{F}_{2^8}^{922}$):** Consists solely of $s_{\text{info}} \in \mathbb{F}_{2^8}^{487}$ and the 5 monic degree-87 vanishing polynomials $Q_0, \dots, Q_4 \in \mathbb{F}_{2^8}[X]$ ($5 \times 87 = 435$ single-byte coefficients). No quotient polynomials $P_b(X)$ are required.
2. **All-But-One GGM VOLE:** Prover expands 22 depth-12 GGM trees into leaf tapes of length $922 + 33 = 955$ bytes, accumulating $\mathbf{u}_t$ and 12 bit-columns $\mathbf{V}_{t, b}$ per tree, committing $\mathbf{d} = \mathbf{w} \oplus \mathbf{u}_0$ (`922 B`) and consistency corrections $\mathbf{c}_t = \mathbf{u}_0 \oplus \mathbf{u}_t$ (`955 B`, $t = 1..21$). Packing the 264 bit-columns via the canonical $\mathbb{F}_2$-basis of $\mathbb{F}_{2^{264}}$ yields subfield VOLE tags $K_i = M_i \oplus \Delta \cdot w_i \in \mathbb{F}_{2^{264}}$.
3. **Single-Pass QuickSilver Degree-2 Check:** For all $i \in \{0..1059\}$ (block $b = \lfloor i / 212 \rfloor$, coordinate $j = i \bmod 212$, $\alpha_j = j \in \mathbb{F}_{2^8}$), both $s_i$ and $q_i = Q_b(\alpha_j)$ are affine in $\mathbf{w}$, giving tags $K_{s_i} = M_{s_i} \oplus \Delta s_i$ and $K_{q_i} = M_{q_i} \oplus \Delta q_i$. With random $\chi_i \in \mathbb{F}_{2^{264}}$ from $h_1$ and 33-byte VOLE mask $(U^*, V^*, Q^* = V^* \oplus \Delta U^*)$, prover commits $\tilde{A}_1 = U^* \oplus \sum_i \chi_i (M_{s_i} q_i \oplus M_{q_i} s_i)$ (`33 B`) and $\tilde{A}_0 = V^* \oplus \sum_i \chi_i M_{s_i} M_{q_i}$ into $h_2$, derives $\Delta$ from $h_2$, and opens 22 depth-12 GGM paths. Verifier checks $B \oplus \Delta \tilde{A}_1 = \tilde{A}_0$ where $B = Q^* \oplus \sum_i \chi_i K_{s_i} K_{q_i}$.

---

## 8. Primitive 7: `BastionSig-512` v5 (100% Lattice-Free Dual Signature)

- **Compact Public Key Commitment:** 64 bytes (`BASTION-SIG-PK-COMMIT-v1` over the 765-byte full composite public key).
- **Signature Bytes:** `8 + 101,440 + 39,506` = **140,954 B**.
- **Self-Contained Wire Size (`full_pk + sig`):** `765 + 140,954` = **141,719 B**.

---

## 9. Primitive 8: `BastionAEAD-512`

- **Key:** 64 B, **Nonce:** 32 B, **Tag:** 64 B; dual-family XOF keystream + MAC with constant-time tag verification (`~95 MiB/s`).
