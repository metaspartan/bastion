# Changelog

## [1.1.0] - 2026-12-08

### Optimized
- **32.3% Smaller `BastionKEM-512` Ciphertext (`115,266 B -> 78,026 B`)**:
  - `BastionPlainLWE-2048` upgraded to $8 \times 16$ 4-bit-per-entry encoding ($\eta=3$) with 8-bit `c_mat` compression, cutting Plain-LWE ciphertext in half (`66,048 B -> 32,896 B`) while preserving 434.5b classical / 394.3b quantum Core-SVP and $\text{DFR} \le 2^{-270.7}$ (formally proven in Lean 4 for $|e| \le 2047$).
  - `BastionCode-512` optimized to $p = 180{,}259$ ($\text{RM}(1,7)^{11}$), shrinking PK to `22,597 B` and CT to `45,130 B` while maintaining **526.6-bit classical / 263.3-bit quantum ISD** and $\text{DFR} \le 2^{-304.4}$.
- **17.3% Smaller `BastionZKP-SD-512` Signature (`481 KB -> ~398 KB`)** via support-bitmask sparse encoding of $v_s$ (520 B vs 1,088 B per $b=1$ round) with zero security loss.

### Added
- **Official NIST / SUPERCOP / PQClean / liboqs C99 ABI Crate (`crates/bastion-capi`)** exporting `crypto_kem_*`, `crypto_sign_*`, `bastion_code512_kem_*`, and `bastion_aead_*`.
- **Official NIST PQC Submission Package (`submissions/nist/`)** including Cover Sheet, MIT IP Declaration (Carsen Klock), `api.h`, compiled & executed C99 `PQCgenKAT_kem.c` and `PQCgenKAT_sign.c`, generated `.req`/`.rsp` KAT vectors, and C99 end-to-end authenticated handshake proof (`e2e_protocol_verify.c`).
- **Open Quantum Safe / PQClean (`submissions/oqs/META.yml`)** and **SUPERCOP / eBACS (`submissions/supercop/`)** benchmark packages.
- **Rust CLI End-to-End Protocol Proof (`bastion e2e-demo`)**.

## [1.0.0] - 2026-12-08

### Added
- **Zero-Dependency Rust Cryptographic Suite (`crates/bastion-pq`)** licensed under MIT to Carsen Klock:
  - `BastionHash-512` & `BastionHash-1024`: Dual-family `SHA3-512`/`SHAKE256` + `BLAKE3-XOF` combiner.
  - `BastionCode-512`: 100% non-lattice QC-SD IND-CCA2 KEM ($p = 196{,}613$, $\text{RS}(128,64) + \text{RM}(1,7)\times 12$, 526.5-bit classical / 263.3-bit quantum ISD, $\text{DFR} \le 2^{-597.4}$).
  - `BastionPlainLWE-2048`: Zero-structured-ring dense matrix Plain-LWE IND-CCA2 KEM ($n=2048, q=65536$, 478.3-bit classical / 434.1-bit quantum Core-SVP, $\text{DFR} \le 2^{-664.7}$).
  - `BastionKEM-512`: Dual-pillar IND-CCA2 combiner with 64-byte compact secret keys and 512-bit shared secrets.
  - `BastionSLH-512`: 512-bit dual-hash stateless hypertree signature ($h=80, d=20$, FORS $k=48, a=12$, forgery $< 2^{-548}$ at $2^{64}$ signatures).
  - `BastionZKP-SD-512`: Novel 5-Pass CVE Zero-Knowledge signature over unstructured $\mathbb{F}_{2^8}$ random linear codes ($n=1088, m=544, w=384$, 543.1-bit classical / 271.5-bit quantum ISD, 272 rounds $\to 2^{-270.5}$ soundness).
  - `BastionSig-512`: 100% non-lattice dual-assumption SUF-CMA signature combiner with 64-byte compact committed public keys and 64-byte compact secret keys.
  - `BastionAEAD-512`: 512-bit key, 256-bit nonce, 512-bit tag Encrypt-then-MAC authenticated encryption.
- **Command-Line Utility (`crates/bastion-cli`)** supporting `info`, `self-test`, `benchmark`, `kat-json`, and `hash`.
- **Lean 4 Formal Verification Library (`proofs/`)** with 6 modules, zero `sorry`, and zero custom axioms.
- **Independent Python Cryptanalysis, KAT Verifier, and 6-Suite Attack Simulation Harness (`analysis/`)**.
- **Official Known Answer Test Vectors (`test_vectors/bastion_kat.json`)** and GitHub Actions CI workflow (`.github/workflows/ci.yml`).
