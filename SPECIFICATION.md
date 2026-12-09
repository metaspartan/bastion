# BastionPQ-512 Formal Cryptographic Specification

**Version:** 3.0.0  
**Author & Copyright:** Carsen Klock (2026)  
**License:** MIT  

---

## 1. Scope and Security Objectives

BastionPQ-512 defines a self-contained post-quantum cryptographic suite engineered to achieve:

1. **512-bit classical security** and **$\ge 256$-bit quantum security** across all primitives (doubling the symmetric/hash quantum security of NIST Category 5).
2. **Zero structured cyclotomic lattice rings** (no Ring-LWE, Module-LWE, or NTRU polynomial rings).
3. **Zero single-assumption failure** via formally verified cryptographic combiners across independent mathematical families.
4. **64-byte compact key representations** for secret keys across all primitives and for committed signature public keys.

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
- **`BastionTweak-512(dom, a, b, c, d)`** (64 bytes, used in WOTS+/FORS/Merkle nodes):
  $$T_{512} = \text{SHA3-512}(\text{"\x04"} \mathbin{\Vert} \text{dom} \mathbin{\Vert} a \mathbin{\Vert} b \mathbin{\Vert} c \mathbin{\Vert} d) \oplus \text{BLAKE3}_{512}(\text{"\x05"} \mathbin{\Vert} \text{dom} \mathbin{\Vert} a \mathbin{\Vert} b \mathbin{\Vert} c \mathbin{\Vert} d)$$

---

## 3. Primitive 2: `BastionCode-512` (100% Non-Lattice Code-Based KEM)

### 3.1 Parameters
| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Ambient ring | $\mathbb{F}_2[X]/(X^p - 1)$, $p = 180{,}259$ | Prime $p > 180{,}224$ with $2$ primitive root mod $p$ |
| Key vector weight $\omega$ | $263$ | 526.55-bit classical / 263.28-bit quantum ISD |
| Encapsulation weights $\omega_r = \omega_e$ | $277$ | Bit error rate $p_{\text{bit}} = 0.40102$ |
| Outer code | Systematic $\text{RS}(128, 64)$ over $\mathbb{F}_{2^8}$ (`0x11D`) | Encodes 512-bit message, corrects $t_1 = 32$ byte errors |
| Inner code | $\text{RM}(1, 7)$ repeated $11\times$ ($1408$ bits/byte) | Minimum distance $d = 704$, soft-decision FHT decoder |
| Decryption Failure Rate | $\le 2^{-304.41}$ | Verified via exact KL-Chernoff bound & Monte Carlo |
| Public Key / Ciphertext / Shared Secret | 22,597 B / 45,130 B / 64 B | Compact secret seed: 64 B |

### 3.2 Algorithms (QROM Fujisaki-Okamoto with Implicit Rejection)
- **KeyGen(`seed`):** Derive `seed_h`, `seed_sk`, `z`. Expand dense $h \in \mathcal{R}_2$, sparse $(x, y)$ of weight $\omega = 263$. Compute $s = x + h \cdot y \pmod{X^p - 1}$. Public key: `(seed_h, s)`.
- **Encaps(`pk`, `m` $\in \{0,1\}^{512}$):** Compute `pk_hash`, `theta = H("THETA", m || pk_hash)`, `d = H("DTAG", m || pk_hash)`. Sample sparse $(r_1, r_2, e)$ of weights $(\omega_r, \omega_r, \omega_e)$ from `theta`. Output `u = r_1 + h * r_2`, `v = Encode(m) + s * r_2 + e`, `ct = (u, v, d)`, `ss = H("SS", m || ct || pk_hash)`.
- **Decaps(`sk`, `ct`):** Recover $m' = \text{Decode}(v - u \cdot y)$, re-encrypt to `(u', v', d')`. In constant time, return `H("SS", m' || ct || pk_hash)` if `(u', v', d') == (u, v, d)`, else return `H("REJ", z || ct || pk_hash)`.

---

## 4. Primitive 3: `BastionPlainLWE-2048` (Zero-Structured-Ring Matrix LWE KEM)

### 4.1 Parameters
| Parameter | Value | Justification |
| :--- | :--- | :--- |
| Matrix dimension $n$ | $2048$ | Unstructured $A \in \mathbb{Z}_{65536}^{2048 \times 2048}$ (zero ring structure) |
| Modulus $q$ | $65{,}536 = 2^{16}$ | Exact wrapping `u16` arithmetic |
| Message dimensions $\bar{m} \times \bar{n}$ | $8 \times 16$ (4 bits/entry) | Native 512-bit plaintext encapsulation with 8-bit compressed `c_mat` |
| Noise distribution | Centered Binomial $\eta = 3$ ($\sigma = \sqrt{1.5}$) | BKZ $\beta = 1488$: 434.5b classical / 394.3b quantum |
| Decryption Failure Rate | $\le 2^{-270.66}$ | Lean-4-proven exact decode for $|e| \le 2047$ |
| Public Key / Ciphertext / Shared Secret | 65,600 B / 32,896 B / 64 B | Compact secret seed: 64 B |

---

## 5. Primitive 4: `BastionKEM-512` (Dual-Pillar IND-CCA2 Combiner)

Combines `BastionCode-512` (`ct_code`, `ss_code`) and `BastionPlainLWE-2048` (`ct_plwe`, `ss_plwe`):

$$K_{\text{final}} = (ss_{\text{code}} \oplus ss_{\text{plwe}}) \oplus H_{512}(\text{"BASTION-HYBRID-KEM-COMBINE-v1"}, ss_{\text{code}} \mathbin{\Vert} ss_{\text{plwe}} \mathbin{\Vert} H(ct) \mathbin{\Vert} H(pk))$$

- **Compact Secret Key (`CompactKemSecretKey`):** 64-byte master seed expanding deterministically into both component keypairs.
- **Wire Format (`pk`):** `code_pk` (22,597 B) `||` `plwe_pk` (65,600 B) = **88,197 B**.
- **Wire Format (`ct`):** `code_ct` (45,130 B) `||` `plwe_ct` (32,896 B) = **78,026 B**.

---

## 6. Primitive 5: `BastionSLH-512` v2 (512-Bit Dual-Hash WOTS-32 Stateless Signature)

| Parameter | Value | Security Property |
| :--- | :--- | :--- |
| Hash node size $n$ | $64$ bytes (512 bits) | 512-bit classical / 256-bit Grover quantum |
| WOTS+ parameter $w$ | $32$ ($\ell_1 = 103, \ell_2 = 3, \ell = 106$) | Checksum invariant & capacity formally proven in Lean 4 |
| Hypertree $(h, d, h')$ | $(72, 12, 6)$ | $2^{72}$ stateless leaf address space |
| FORS $(k, a)$ | $(44, 13)$ ($8192$ leaves/tree) | Forgery probability $\le 2^{-514.7}$ at $2^{64}$ sigs |
| Public Key / Signature | 128 B / **125,504 B** | Zero algebraic or lattice assumptions |

---

## 7. Primitive 6: `BastionZKP-SD-512` v2 (Hypercube Polynomial-Identity GGM-Tree MPCitH)

### 7.1 Parameters
| Parameter | Value | Security Property |
| :--- | :--- | :--- |
| Finite field embedding | $\mathbb{F}_{2^8}$ (`0x11D`) $\hookrightarrow \mathbb{F}_{2^{16}} = \mathbb{F}_{2^8}[u]/(u^2 + u + \text{0x20})$ | Exact quadratic extension; zero algebraic ring structure in $H$ |
| Parity-check matrix $H$ | Systematic $[I_{544} \mid \tilde{H}] \in \mathbb{F}_{2^8}^{544 \times 1088}$ | Uniformly random $\tilde{H}$ expanded via `BastionXOF` |
| Secret weight $w$ | $384$ ($< d_{\text{GV}} = 415$) | Unique solution; 543.08b classical / 271.54b quantum ISD |
| Virtual parties $N$ / Rounds $R$ | $N = 1024$ (depth-10 GGM tree), $R = 27$ | Soundness error $1024^{-27} = 2^{-270}$ (Lean 4 proven) |
| Public Key / Exact Signature | 608 B / **75,684 B** | Compact secret seed: 64 B |

### 7.2 Barycentric Partial-Fraction Polynomial Identity & Beaver MPC Check
Let $\alpha_i \in \mathbb{F}_{2^{16}}$ ($i = 0, \dots, 1087$) be distinct public evaluation points with barycentric weights $w_i = \prod_{j \neq i} (\alpha_i \oplus \alpha_j)^{-1}$. For secret $s$ of weight $w = 384$:
- Vanishing polynomial $Q(X) = \prod_{i: s_i \neq 0} (X \oplus \alpha_i)$ (monic, degree 384).
- Quotient polynomial $P(X) = \sum_{i: s_i \neq 0} w_i s_i \frac{Q(X)}{X \oplus \alpha_i}$ ($\deg P < 384$).
- For every challenge point $r \notin \{\alpha_i\}$:
  $$\left(\sum_{i=0}^{1087} \frac{w_i s_i}{r \oplus \alpha_i}\right) \cdot Q(r) = P(r)$$
Verified in $N=1024$-party MPC-in-the-Head over two independent challenge points $(r_1, r_2)$ per round via Beaver triples with GGM binary seed-tree opening of $1023$ parties (formally proven complete & sound in `BastionProofs.HypercubeMpc`).

---

## 8. Primitive 7: `BastionSig-512` (100% Non-Lattice Dual-Family Signature)

### 8.1 Transcript Binding
$$d = H_{512}(\text{"BASTION-HYBRID-SIG-BIND-v1"}, pk_{\text{slh}} \mathbin{\Vert} pk_{\text{zkp}} \mathbin{\Vert} \text{le64}(|\text{ctx}|) \mathbin{\Vert} \text{ctx} \mathbin{\Vert} \text{msg})$$

Both `BastionSLH-512` and `BastionZKP-SD-512` sign $d$. Verification succeeds if and only if both verify.

### 8.2 64-Byte Compact Committed Keys
- **`CompactSigPublicKey` (64 bytes):** $pk_{\text{compact}} = H_{512}(\text{"BASTION-SIG-PK-COMMIT-v1"}, pk_{\text{slh}} \mathbin{\Vert} pk_{\text{zkp}})$.
- **`CompactSigSecretKey` (64 bytes):** 64-byte master seed.
- **`SelfContainedSignature`:** Bundles `(full_pk, sig)`; verifier enforces constant-time equality of `CompactSigPublicKey::from_full(full_pk) == pk_compact` prior to dual verification (formally proven EUF-CMA equivalent in `BastionProofs.Combiners.committed_pk_sig_reduction`).

---

## 9. Primitive 8: `BastionAEAD-512`

- **Key:** 64 bytes (512 bits), **Nonce:** 32 bytes (256 bits), **Tag:** 64 bytes (512 bits).
- Derives separate `enc_key` and `mac_key` per `(key, nonce)` via `BastionHash-512`.
- Encrypts plaintext via XOR with `BastionXOF("BASTION-AEAD-STREAM-v1", enc_key || nonce)`.
- Authenticates `(mac_key || nonce || le64(|aad|) || aad || le64(|ct|) || ct)` with `BastionHash-512`. Constant-time tag comparison rejects any modification before releasing plaintext.
