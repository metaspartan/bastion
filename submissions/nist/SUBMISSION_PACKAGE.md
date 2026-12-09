# NIST Post-Quantum Cryptography Submission Package

## 1. Official Cover Sheet

- **Name of Submitted Cryptosystem:** BastionPQ-512 (`BastionKEM-512`, `BastionCode-512`, `BastionSig-512`)
- **Version:** 3.0.0
- **Principal Submitter & Author:** Carsen Klock
- **Repository:** `https://github.com/metaspartan/bastion`
- **License & Intellectual Property:** MIT License (Copyright (c) 2026 Carsen Klock)
- **Claimed Security Strength:** Exceeds NIST Category 5 (512-bit classical / $\ge 256$-bit quantum security across every primitive, with zero structured cyclotomic lattice ring dependencies)
- **Cryptographic Primitives Included:**
  1. `BastionKEM-512` — Hybrid IND-CCA2 Key Encapsulation Mechanism (`BastionCode-512` + `BastionPlainLWE-2048`)
  2. `BastionCode-512` — Standalone 100% Non-Lattice IND-CCA2 Key Encapsulation Mechanism (QC-SD with concatenated $\text{RS}(128,64) \circ \text{RM}(1,7)^{11}$)
  3. `BastionSig-512` — 100% Non-Lattice Stateless SUF-CMA Digital Signature (`BastionSLH-512` + `BastionZKP-SD-512`) with 64-byte compact committed public keys

## 2. Statement Regarding Intellectual Property (NIST Patent Declaration)

I, **Carsen Klock**, as author and submitter of **BastionPQ-512**, hereby declare that:

1. No patents, patent applications, or proprietary intellectual property encumbrances are claimed over the BastionPQ-512 algorithms, parameters, or reference implementations.
2. The complete specification, Lean 4 formal proofs, Rust reference implementation, C99 NIST/SUPERCOP ABI library, and Known Answer Test generators are released unconditionally under the permissive **MIT License** (`LICENSE`).
3. If selected or referenced by NIST, IETF, ISO/IEC, or any open cryptographic benchmark (SUPERCOP, PQClean, Open Quantum Safe), worldwide royalty-free use, implementation, and redistribution are irrevocably granted.

## 3. Package Directory Layout (NIST Format)

```text
submissions/nist/
├── SUBMISSION_PACKAGE.md        # Cover sheet, IP declaration, submission guide
├── include/
│   └── api.h                    # Official NIST / SUPERCOP C99 API header
├── kat/
│   ├── PQCgenKAT_kem.c          # C99 NIST KEM KAT generator & verifier
│   ├── PQCgenKAT_sign.c         # C99 NIST Signature KAT generator & verifier
│   ├── PQCkemKAT_bastion512.req # Generated NIST KEM KAT request file
│   ├── PQCkemKAT_bastion512.rsp # Generated NIST KEM KAT response file
│   ├── PQCsignKAT_bastion512.req# Generated NIST Signature KAT request file
│   └── PQCsignKAT_bastion512.rsp# Generated NIST Signature KAT response file
└── e2e_protocol_verify.c        # End-to-end C99 authenticated handshake test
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

## 5. Supporting Technical Artifacts Included in Repository

- **Algorithm Specification:** [`SPECIFICATION.md`](../../SPECIFICATION.md)
- **Cryptanalysis & Security Proofs:** [`SECURITY_ANALYSIS.md`](../../SECURITY_ANALYSIS.md)
- **Machine-Checked Formal Proofs (Lean 4.36.0, 0 `sorry`):** [`proofs/`](../../proofs/)
- **Independent Security Parameter & DFR Verifier:** [`analysis/security_estimator.py`](../../analysis/security_estimator.py)
- **6 Live Cryptanalytic & 10,000-Year Survival Simulations:** [`analysis/attack_simulations.py`](../../analysis/attack_simulations.py)
- **Additional Benchmark Integration:** [`submissions/oqs/META.yml`](../oqs/META.yml) (PQClean / liboqs) and [`submissions/supercop/`](../supercop/) (SUPERCOP / eBACS)
