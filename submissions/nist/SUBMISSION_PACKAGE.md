# NIST / SUPERCOP / OQS Research Submission Package (`v5.0.0`)

## 1. Cover Sheet

- **Name of Cryptosystem:** BastionPQ-512 (`BastionKEM-512`, `BastionCode-512`, `BastionZKP-SD-512`, `BastionSig-512`)
- **Version:** 5.0.0 (**Experimental Research Prototype**)
- **Principal Submitter & Author:** Carsen Klock
- **Repository:** `https://github.com/metaspartan/bastion`
- **License & Intellectual Property:** MIT License (Copyright (c) 2026 Carsen Klock)
- **Target Security Margin:** $\ge 256$-bit quantum security across every primitive even under conservative lower-bound estimators (DOOM + sub-linear BJMM, regular split-weight BJMM, and paranoid `0.2075·β` quantum-walk LWE), exceeding the 10,000-year Solar Dyson Sphere Margolus-Levitin generic-search bound ($2^{238.72}$) by $\ge 17.3$ bits with zero structured cyclotomic lattice rings.
- **Primitives Included:**
  1. `BastionKEM-512` v5 — Lattice-Hedged Dual-Pillar IND-CCA2 KEM (`BastionCode-512` + 15b/14b unstructured `BastionPlainLWE-2048`; PK = 84,101 B, CT = 73,930 B, Wire = 158,031 B).
  2. `BastionCode-512` v5 — 100% Lattice-Free IND-CCA2 KEM (QC-SD with $\omega = 269, \omega_r = 275$; PK = 22,597 B, CT = 45,130 B, Wire = 67,727 B).
  3. `BastionZKP-SD-512` v5 — 100% Lattice-Free VOLEitH + QuickSilver Signature (5-block $\mathbb{F}_{2^8}$ SD over $\mathbb{F}_{2^{264}}$; PK = 637 B, Sig = 39,506 B, Wire = 40,143 B).
  4. `BastionSig-512` v5 — 100% Lattice-Free Dual Stateless SUF-CMA Signature (`BastionSLH-512` WOTS-128 + `BastionZKP-SD-512` VOLEitH; compact PK = 64 B, full PK = 765 B, Sig = 140,954 B, self-contained Wire = 141,719 B).

## 2. Intellectual Property Declaration

I, **Carsen Klock**, as author of **BastionPQ-512**, declare that no patents, patent applications, or proprietary IP encumbrances are claimed over the BastionPQ-512 algorithms, parameters, or implementations; all artifacts are unconditionally released under the **MIT License** (`LICENSE`).

## 3. Build, KAT Generation, and Verification Instructions

```bash
cargo build --release --workspace
gcc -O3 submissions/nist/kat/PQCgenKAT_kem.c target/release/bastion_capi.dll -o PQCgenKAT_kem
./PQCgenKAT_kem
gcc -O3 submissions/nist/kat/PQCgenKAT_sign.c target/release/bastion_capi.dll -o PQCgenKAT_sign
./PQCgenKAT_sign
gcc -O3 submissions/nist/e2e_protocol_verify.c target/release/bastion_capi.dll -o e2e_protocol_verify
./e2e_protocol_verify
```

## 4. Supporting Technical Artifacts

- **Specification:** [`SPECIFICATION.md`](../../SPECIFICATION.md)
- **Conservative Cryptanalysis & Solar Dyson Physics:** [`SECURITY_ANALYSIS.md`](../../SECURITY_ANALYSIS.md)
- **Lean 4 Formal Proofs (8 modules, 0 `sorry`):** [`docs/FORMAL_PROOFS.md`](../../docs/FORMAL_PROOFS.md)
- **Conservative Estimator & Simulations:** [`analysis/security_estimator.py`](../../analysis/security_estimator.py), [`analysis/attack_simulations.py`](../../analysis/attack_simulations.py)
- **Benchmark Metadata:** [`submissions/oqs/META.yml`](../oqs/META.yml) and [`submissions/supercop/`](../supercop/)
