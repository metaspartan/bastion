# Security Policy

## Reporting Cryptographic or Implementation Vulnerabilities

Security researchers, cryptanalysts, and formal verification engineers are strongly encouraged to audit **BastionPQ-512**, including:

- Mathematical attacks against `BastionCode-512`, `BastionBIKE-512`, `BastionPlainLWE-1856`, `BastionKEM-512`, `BastionTriKEM-512`, `BastionZKP-SD-512`, `BastionSLH-512`, `BastionMQ-512`, `BastionHash-512`, or `BastionAEAD-512` (standard and SIV).
- Side-channel, timing, cache-leakage, or fault-injection flaws in `crates/bastion-pq` or `crates/bastion-capi`.
- Any gap between the Lean 4 formal proofs in `proofs/` and the Rust implementation in `crates/bastion-pq`.

### Disclosure Process

1. Please open a private security advisory on GitHub or contact the maintainer (**Carsen Klock**) directly before public disclosure of exploitable vulnerabilities.
2. Include a reproducible proof-of-concept, mathematical reduction, or failing test case.
3. Validated findings will receive full attribution in `CHANGELOG.md` and `SECURITY_ANALYSIS.md`.

## Supported Versions

| Version | Status |
| :--- | :--- |
| `9.14.x` | Supported |
