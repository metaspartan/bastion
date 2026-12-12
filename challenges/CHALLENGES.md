# BastionPQ-512 Public Cryptanalytic Challenge Ladder

To encourage independent third-party cryptanalysis by human researchers and automated solvers, BastionPQ-512 publishes a deterministic, verifiable challenge ladder in [`challenges.json`](challenges.json) (reproducible via [`generate_challenges.py`](generate_challenges.py)).

## Challenge Instances

| Challenge ID | Underlying Problem | Parameters | Estimated Classical Difficulty |
| :--- | :--- | :--- | :--- |
| `SD-L1-TOY-32b` | Regular $B$-Block $\mathbb{F}_{2^8}$ SD | $B=2, b_n=16, b_w=4, n=32, k=14, m=18, w=8$ | ~32 bits (solvable on laptop) |
| `SD-L2-REDUCED-64b` | Regular $B$-Block $\mathbb{F}_{2^8}$ SD | $B=3, b_n=28, b_w=8, n=84, k=38, m=46, w=24$ | ~64 bits (GPU / cluster target) |
| `SD-L3-MID-128b` | Regular $B$-Block $\mathbb{F}_{2^8}$ SD | $B=4, b_n=52, b_w=18, n=208, k=96, m=112, w=72$ | ~128 bits (frontier research) |
| `SD-L4-FULL-529b` | Full `BastionZKP-SD-512` v6 Instance | $B=5, b_n=212, b_w=87, n=1060, k=487, m=573, w=435$ | 529b C / 264.5b Q (Regular-BJMM, v6) |
| `SD-L5-FULL-V9-518b` | Full `BastionZKP-SD-512` v9 Instance | $B=4, b_n=254, b_w=106, n=1016, k=468, m=548, w=424$ | 518b C / 259b Q (Regular-BJMM, v9) |
| `LWE-L1-TOY-32b` | Unstructured Plain-LWE ($\eta=2, q=2^{16}$) | $n=48$ | ~32 bits (BKZ toy target) |
| `LWE-L2-REDUCED-80b` | Unstructured Plain-LWE ($\eta=2, q=2^{16}$) | $n=256$ | ~80 bits (BKZ research target) |
| `LWE-L3-MID-128b` | Unstructured Plain-LWE ($\eta=2, q=2^{16}$) | $n=512$ | ~128 bits (frontier BKZ target) |
| `MQ-L1-TOY-32b` | Whipped UOV over $\mathbb{F}_{16}$ ($v = m$) | $m=12, v=12, o=4, n=16, k=4$ | ~32 bits (Kipnis-Shamir / MinRank toy) |
| `MQ-L2-REDUCED-80b` | Whipped UOV over $\mathbb{F}_{16}$ ($v = m$) | $m=32, v=32, o=6, n=38, k=6$ | ~80 bits (reduced Whipped-UOV target) |
| `MQ-L3-FULL-556b` | Full `BastionMQ-512` Balanced Instance ($v = m$) | $m=272, v=272, o=18, n=290, k=16$ | 556b C / 401b Q (Direct XL-Wiedemann) |
| `MQ-L4-SHORT-519b` | Full `BastionMQ-512-Short` (`1,172 B` sig < Falcon-1024) | $m=244, v=244, o=33, n=277, k=8$ | 512.9b C / 372.7b Q (Direct XL-Wiedemann) |
| `MQ-L5-TINY-516b` | Full `BastionMQ-512-Tiny` (`553 B` sig: 2.31x < Falcon-1024) | $m=240, v=240, o=86, n=326, k=3$ | 516.6b C / 373.6b Q (Direct XL-Wiedemann) |
| `BIKE-L1-TOY-32b` | QC-MDPC over $\mathbb{F}_2[X]/(X^r - 1)$ | $r=421, d=17, t=34$ | ~32 bits (QC-MDPC ISD toy) |
| `BIKE-L2-FULL-516b` | Full `BastionBIKE-512` v8 (`37.1 KB` wire) | $r=148013, d=279, t=558$ | 516.6b C / 258.3b Q (DOOM + BJMM-ISD) |

## How to Verify and Report a Solution

1. Reconstruct the public matrix $H$ (for SD) or $A$ (for LWE) deterministically from `seed_h_hex` or `seed_a_hex` using the exact XOF specification in [`generate_challenges.py`](generate_challenges.py).
2. Recover the secret vector $s$ satisfying $H \cdot s = \text{syndrome}$ (exact block weight $b_w$ per block) or $\|b - A s\|_\infty \le 2 \pmod{65536}$.
3. Verify `SHA3-512(prefix || s)` matches `solution_sha3_512_commitment` in [`challenges.json`](challenges.json).
4. Open an issue or security advisory (see [`SECURITY.md`](../SECURITY.md)) with the recovered vector and attack methodology.
