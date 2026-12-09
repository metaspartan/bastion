# NIST / SUPERCOP / OQS Research Submission Package (`v4.0.0`)

## 1. Cover Sheet

- **Name of Cryptosystem:** BastionPQ-512 (`BastionKEM-512`, `BastionCode-512`, `BastionSig-512`)
- **Version:** 4.0.0 (**Experimental Research Prototype**)
- **Principal Submitter & Author:** Carsen Klock
- **Repository:** `https://github.com/metaspartan/bastion`
- **License & Intellectual Property:** MIT License (Copyright (c) 2026 Carsen Klock)
- **Target Security Margin:** Exceeds NIST Category 5 under both standard and conservative lower-bound estimators (DOOM + sub-linear BJMM, regular split-weight BJMM, and `0.2075·β` quantum-walk LWE), with zero structured cyclotomic lattice rings.
- **Primitives Included:**
  1. `BastionKEM-512` — Lattice-Hedged Dual-Pillar IND-CCA2 KEM (`BastionCode-512` + unstructured `BastionPlainLWE-2048`; PK = 88,197 B, CT = 78,026 B, Wire = 166,223 B).
  2. `BastionCode-512` — 100% Lattice-Free IND-CCA2 KEM (QC-SD with $\text{RS}(128,64) \circ \text{RM}(1,7)^{11}$; PK = 22,597 B, CT = 45,130 B, Wire = 67,727 B).
  3. `BastionSig-512` v4 — 100% Lattice-Free Stateless SUF-CMA Signature (`BastionSLH-512` WOTS-64 + `BastionZKP-SD-512` 5-block $\mathbb{F}_{2^8}$ Hypercube-MPCitH; compact PK = 64 B, full PK = 792 B, Sig = 168,848 B, self-contained Wire = 169,640 B).

## 2. Intellectual Property Declaration

I, **Carsen Klock**, as author of **BastionPQ-512**, declare that:

1. No patents, patent applications, or proprietary IP encumbrances are claimed over the BastionPQ-512 algorithms, parameters, or reference implementations.
2. The specification, Lean 4 formal proofs, Rust reference implementation, C99 ABI library, and KAT generators are released unconditionally under the **MIT License** (`LICENSE`).
3. Worldwide royalty-free use, implementation, evaluation, and redistribution are irrevocably granted.

## 3. Package Directory Layout

```text
submissions/nist/
├── SUBMISSION_PACKAGE.md        (Cover sheet, IP declaration, build & KAT guide)
├── include/
│   └── api.h                    (NIST / SUPERCOP C99 API header)
├── kat/
│   ├── PQCgenKAT_kem.c          (C99 NIST KEM KAT generator & verifier)
│   ├── PQCgenKAT_sign.c         (C99 NIST Signature KAT generator & verifier)
│   ├── PQCkemKAT_bastion512.req (Generated NIST KEM KAT request file)
│   ├── PQCkemKAT_bastion512.rsp (Generated NIST KEM KAT response file)
│   ├── PQCsignKAT_bastion512.req(Generated NIST Signature KAT request file)
│   └── PQCsignKAT_bastion512.rsp(Generated NIST Signature KAT response file)
└── e2e_protocol_verify.c        (End-to-end C99 authenticated handshake test)
```

## 4. Build, KAT Generation, and Verification Instructions

```bash
cargo build --release --workspace
gcc -O3 submissions/nist/kat/PQCgenKAT_kem.c target/release/bastion_capi.dll -o PQCgenKAT_kem
./PQCgenKAT_kem
gcc -O3 submissions/nist/kat/PQCgenKAT_sign.c target/release/bastion_capi.dll -o PQCgenKAT_sign
./PQCgenKAT_sign
gcc -O3 submissions/nist/e2e_protocol_verify.c target/release/bastion_capi.dll -o e2e_protocol_verify
./e2e_protocol_verify
```

## 5. Supporting Technical Artifacts

- **Algorithm Specification:** [`SPECIFICATION.md`](../../SPECIFICATION.md)
- **Conservative Cryptanalysis & Caveats:** [`SECURITY_ANALYSIS.md`](../../SECURITY_ANALYSIS.md)
- **Lean 4 Formal Proofs (8 modules, 0 `sorry`):** [`docs/FORMAL_PROOFS.md`](../../docs/FORMAL_PROOFS.md)
- **Conservative Security Estimator:** [`analysis/security_estimator.py`](../../analysis/security_estimator.py)
- **Empirical Cryptanalytic Simulations:** [`analysis/attack_simulations.py`](../../analysis/attack_simulations.py)
- **Benchmark Metadata:** [`submissions/oqs/META.yml`](../oqs/META.yml) and [`submissions/supercop/`](../supercop/)
