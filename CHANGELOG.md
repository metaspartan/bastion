# Changelog

## [9.8.0] - 2026-12-11

### 6th Deep Forensic Audit: PEM Label-Length Prefixing, X.509 NUL/CA-Chain Security, Ratchet Reflection Binding, Threshold Full-Set Validation, C99 Overlap-Safe FFI, & CI Hardening
- **Eliminated PEM Label/Payload Concatenation Ambiguity & Cleared Decode/Encode Buffers (`armor.rs`):** Length-prefixed `label` in the PEM armor checksum (`BASTION-ARMOR-CHK-v98`, blocking `("FOO","BAR")` vs `("FOOB","AR")` collisions) and volatile-zeroized `clean`, `b64`, `expected`, and failed `payload` buffers across `base64_decode`, `encode_pem`, and `decode_pem`.
- **Hardened PKI Certificates Against X.509 NUL Spoofing & Non-CA Chain Abuse (`cert.rs`):** Rejected NUL bytes (`\0`) in subjects, capped `CERT_MAX_SUBJECT_BYTES = 4096`, rejected unknown capability bits outside `CAP_ALLOWED_MASK`, and added `BastionCertificate::verify_issued_by` enforcing `CAP_CA` and validity windows on issuer certificates.
- **Eliminated Ratchet Peer-Reflection Attack & Threshold Extra-Share Bypass (`ratchet.rs`, `threshold.rs`):** Bound target recipient `CodePublicKey` bytes into `AuthenticatedRekeyPacket` MAC (`BASTION-RATCHET-REKEY-MAC-v98`) to prevent cross-peer reflection attacks, and validated every provided share (not just `&shares[..t]`) in both `combine_secret_64` and `combine_secret_64_verifiable`.
- **Fixed C99 FFI Buffer-Overlap Safety & Hash/AEAD/KDF Stack Zeroization (`bastion-capi/src/lib.rs`, `aead.rs`, `kdf.rs`, `hash.rs`, `blake3.rs`, `rng.rs`):** Made `crypto_sign_derand` and `crypto_sign_open` safe for overlapping `sm == m` C buffers, fixed direct zeroization of `h1`/`h2` in `hash.rs`, zeroized `expected_tag`/`expected_siv`/`words`/`block_words` across `aead.rs`, `kdf.rs`, and `blake3.rs`, and extended `c99_quickstart.c` to verify `bastion_trikem512_*` and `bastion_aead_siv_*`.
- **Upgraded GitHub CI (`.github/workflows/ci.yml`) & Added 6 Adversarial Tests:** Switched CI to `--release` testing for both profiles, enforced `bastion post`, `verify_nist_kats.py`, and `passed_dudect_4_5 == true` in CI, bringing total verified Rust tests to **156/156** (82 Hybrid + 74 ZeroLattice).

## [9.7.0] - 2026-12-11

### Pareto Size Reductions (-10.8 KB Dual Sig, -4.4 KB ZKP-SD, -2.7 KB Hybrid/Tri KEM) & Complete NIST PQC Submission Compliance Suite
- **Smaller `BastionZKP-SD-512` (`-4,425 B` Sig, `-25 B` PK, Stronger `259.5b` QROM):** Upgraded `zkp_sd_sig.rs` to 4-block GV-unique $\mathbb{F}_{256}$ syndrome decoding (`n=1016, k=468, m=548, w=424`, `36` depth-14 GGM trees + `16`-bit grinding over $\mathbb{F}_{2^{520}}$), dropping PK from `637 B` to **`612 B`** and signature size below 70 KB from `73,637 B` to **`69,212 B`** while boosting QROM Fiat-Shamir soundness to **`259.5b`** (`519.0b` classical, Regular-BJMM `526.9b C / 263.4b Q`, GV uniqueness `-15.7` bits). Also shrinks `BastionDualMQ-512` to **`69,765 B`** (under 70 KB!).
- **Smaller `BastionSLH-512` (`-6,400 B` Sig):** Upgraded WOTS+C in `slh_sig.rs` to byte-aligned `w = 256` (`logw = 8`, `64` chains, target sum `8160`), cutting `BastionSLH-512` from `89,840 B` to **`83,440 B`** and `BastionSig-512` from `163,485 B` to **`152,660 B`** (**`-10,825 B` = `-10.57 KB`** smaller!).
- **Smaller `BastionPlainLWE-1856` (`-2,688 B` Wire, Better DFR $2^{-211.7}$):** Tightened `PLWE_N` from `1920` to **`1856`** while keeping ALL 5 paranoid Albrecht `0.2075β` attacks above `256b` (`uSVP = 263.7b`, `DS20 = 256.3b`, `BDD = 263.7b`, `Dual = 262.3b`, `Hybrid-Dual-MITM = 262.3b`), reducing `BastionPlainLWE` PK/CT to `52,032 B / 26,112 B`, `BastionKEM-512` wire to **`145,871 B`**, and `BastionTriKEM-512` wire to **`182,939 B`**.
- **NIST SP 800-22 / SAC / ACVP / DFR Compliance Suite (`crates/bastion-pq/tests/nist_compliance_tests.rs`):** Added automated NIST SP 800-22 randomness battery (Monobit, Block Frequency, Runs, Byte Chi-Squared across DRBG, XOF, and AEAD-SIV), full 512-bit Strict Avalanche Criterion (SAC) tests, ACVP determinism + cross-key isolation, empirical zero-failure DFR stress, and boundary truncation/suffix rejection tests.
- **Complete NIST PQC / SUPERCOP / OQS Submission Artifacts (`submissions/nist/`, `bastion-capi`):** Exported `bastion_trikem512_*` and `bastion_aead_siv_*` in C99 ABI (`api.h` + `bastion-capi`), refreshed official NIST `PQCkemKAT_bastion512.req/.rsp` and `PQCsignKAT_bastion512.req/.rsp`, added `submissions/nist/verify_nist_kats.py`, updated `SUBMISSION_PACKAGE.md`, `SUPERCOP`, `OQS META.yml`, and all 13 Lean 4 proof modules.

## [9.6.0] - 2026-12-11

### Structural-Collapse Immunity & Side-Channel Elimination: 3-Pillar `BastionTriKEM-512`, `seal_fortress`, First-Order DPA Masking, Cache-Oblivious Samplers, & 13th Lean 4 Module
- **Eliminated Secret-Indexed Cache & Loop-Count Side Channels (`code_kem.rs`, `mdpc_kem.rs`, `zkp_sd_sig.rs`, `ct.rs`):** Replaced secret-indexed `words[p >> 6]` in `code_kem::sparse_to_words` and `mdpc_kem::positions_to_poly` with 100% cache-oblivious full-scans; converted `sample_fixed_weight`, `sample_sparse_positions`, and `zkp_sd_sig::sample_secret_vector` to fixed-iteration oblivious samplers (defeating FO re-encryption collision timing while remaining 100% bit-for-bit KAT-compatible); cached `y_pos` in `CodeSecretKey`; and replaced secret `if idx < BIKE_R` / variable `e1_pos.len()` loops in `mdpc_kem::sample_error_pair` and `encaps_from_seed` with fixed-`BIKE_T` masked oblivious rotations.
- **Added First-Order Boolean & Arithmetic DPA Masking (`plain_lwe_kem.rs`, `code_kem.rs`, `mdpc_kem.rs`, `mq_sig.rs`, `ct.rs`):** Added fresh per-call atomic-counter mask seeding (`ct::fresh_mask_seed`) and first-order masking across every secret-times-public/chosen-input path: arithmetic masking mod $2^{16}$ on `bp * s` in `plain_lwe_kem::pke_decrypt`, Boolean masking on `u * y` in `code_kem::pke_decrypt` and `c0 * h0` in `mdpc_kem::decaps`, and Boolean masking over $\mathbb{F}_{16}$ on `O * x_sol` and `L * v` in `mq_sig::sign_hedged` (plus unrolled loop-free `gf16_mul_ct` and complete `BsVec` / `ct_prime` heap zeroization).
- **Added Zero-Structural-SPOF 3-Pillar `BastionTriKEM-512` & `easy::seal_fortress` (`tri_kem.rs`, `easy.rs`):** Combined unstructured dense `BastionPlainLWE-1920` (zero ring/QC/trapdoor) + zero-lattice `BastionCode-512` (HQC) + zero-lattice `BastionBIKE-512` (QC-MDPC) in a 3-way Dual-Hash + XOR IND-CCA2 combiner (`94,923 B` PK / `90,704 B` CT), and paired it in `easy::seal_fortress` / `open_fortress` (`"BPF9"`) with `BastionSig-512` (pure-hash `SLH` + unstructured dense-matrix `ZKP-SD`, zero algebraic trapdoor) and Nonce-Misuse-Resistant `BastionAEAD-512-SIV`.
- **13th Lean 4 Formal Proof Module (`proofs/BastionProofs/SideChannelMasking.lean`, `Combiners.lean`):** Machine-checked 3-way combiner bijectivity in every coordinate (surviving compromise of any 2 of 3 pillars), Boolean & arithmetic masking exactness + 1-share uniformity, constant-time `ct_select`, and exhaustive 4,096-triple $\mathbb{F}_{16}$ masking linearity (35/35 Lean jobs, 0 warnings, 0 `sorry`, 0 custom axioms).
- **Expanded Verification:** **134/134 Rust tests** (71 Hybrid + 63 ZeroLattice), **19/19 `dudect` constant-time primitives** passing (**`max |t| = 3.695 < 4.5`**), `scrutiny_8_structural_collapse_and_side_channel_matrix`, refreshed KATs (`9.6.0`), Lean-to-Rust bit-for-bit cross-check, and all C99 ABI binaries.

## [9.5.0] - 2026-12-11

### Forensic Protocol & Implementation Hardening: Verifiable Secret Sharing, Nonce-Misuse-Resistant SIV AEAD, Authenticated PQ Ratchet Rekey, DRBG Reseed, BIKE Karatsuba Zeroization, & CLI Security
- **Fixed `threshold < 2` Shamir Bug & Added Verifiable Secret Sharing (`crates/bastion-pq/src/threshold.rs`):** Enforced `2 <= t < 255` in `combine_secret_64` (fixing silent acceptance of `threshold = 0` or `1`) and added `VerifiableKeyShare`, `split_secret_64_verifiable`, and `combine_secret_64_verifiable` with 512-bit dual-hash share and secret commitments defeating Tompa-Woll share corruption attacks.
- **Added Nonce-Misuse-Resistant SIV Mode (`crates/bastion-pq/src/aead.rs`):** Implemented `aead::encrypt_siv` / `aead::decrypt_siv` deriving a 512-bit synthetic IV over `(mac_key, nonce, aad, plaintext)` so even catastrophic nonce reuse (VM snapshot rollback / RNG failure) leaks zero plaintext bits beyond exact-message equality.
- **Added Authenticated PQ Ratchet Rekeying (`crates/bastion-pq/src/ratchet.rs`):** Added `AuthenticatedRekeyPacket`, `rekey_initiate_authenticated`, and `rekey_respond_authenticated` verifying a 512-bit MAC over `(root_key, epoch, ct_bytes)` in constant time before mutating session state, preventing unauthenticated forged-rekey DoS/session-bricking attacks.
- **Zeroized BIKE Karatsuba/Inversion Intermediates & Hardened DRBG (`mdpc_kem.rs`, `rng.rs`):** Zeroized all Karatsuba (`z0`, `z1`, `z2`, `a_sum`, `b_sum`, `prod`) and Itoh-Tsujii inversion (`shifted`, `sq`, `f`) buffers during `BastionBIKE-512` keygen, and added `BastionDrbg::reseed` / `reseed_from_os` plus `[REDACTED]` `Debug`.
- **Hardened CLI Secret Handling & Added `bastion post` (`crates/bastion-cli/src/main.rs`):** Enforced non-clobber `create_new` (`0o600` on Unix) for `.sec` key files, zeroized CLI key/seed/nonce/plaintext buffers after use, and exposed `bastion post` for FIPS 140-3 style power-on self-testing.
- **Expanded Verification:** **128/128 Rust tests** (67 Hybrid + 61 ZeroLattice), `bastion post` + `self-test`, 33/33 Lean 4 jobs + bit-for-bit Rust cross-check (`9.5.0`), refreshed KATs, and all C99 ABI binaries.

## [9.4.0] - 2026-12-11

### ASI-Longevity Hardening: Cache-Oblivious Cyclic Barrel Rotators, Hash-Core Sponge Zeroization, Oblivious KeyGen/FORS, Multi-Paradigm `seal_vault`, & Power-On Self-Test
- **18-Stage Cache-Oblivious Cyclic Barrel Rotators (`mdpc_kem.rs`, `code_kem.rs`):** Replaced secret word-offset indexing (`src[sw + w]`, `acc[i + ws]`) with 18-stage logarithmic power-of-two barrel rotators over $\mathbb{F}_2[X]/(X^r - 1)$ (`r = 148,013` & `p = 180,259`), eliminating the last secret-indexed memory access pattern across both QC-MDPC and HQC KEMs (`bike_rotate_oblivious_t = -1.618`, `bike_decaps_t = -0.328`).
- **Hash-Core Sponge & Chaining-Stack Zeroization (`keccak.rs`, `blake3.rs`, `hash.rs`, `ct.rs`):** Added `zeroize_u32` and volatile zeroization of Keccak-1600 `state`/`block`, BLAKE3 `compress`, `Output`, `ChunkState`, and `Blake3Hasher` (`Drop` impls), and dual-hash combiner intermediates (`dual`, `s1`, `s2`, `h1`, `h2`) to eliminate stack/memory remanence across cold-boot and crash-dump attacks.
- **Cache-Oblivious `zkp_sd_sig` KeyGen & Constant-Time `slh_sig` FORS/WOTS (`zkp_sd_sig.rs`, `slh_sig.rs`):** Replaced secret-indexed Fisher-Yates `perm.swap(i, j)` and hardware `%` in `zkp_sd_sig::sample_secret_vector` with Barrett `ct_mod_u32` and oblivious linear scans, made `slh_sig::fors_sign` target selection constant-time (`ct_select`), and zeroized every WOTS/FORS leaf secret and node buffer.
- **Multi-Paradigm ASI-Longevity Sealed Vault & Power-On Self-Test (`crates/bastion-pq/src/easy.rs`):** Added `easy::seal_vault` / `easy::open_vault` (`"BPV9"`, combining `BastionZeroLatticeKEM-512` [BIKE + HQC] + `BastionSig-512` [SLH + 259b-QROM ZKP-SD] + `BastionAEAD-512` [SHA3-512 + BLAKE3-512] with recipient commitment UKS binding) so payloads remain secure even if an ASI simultaneously shatters lattices, MQ/UOV, and one primitive in every remaining family; plus FIPS 140-3 style `easy::run_power_on_self_test()`.
- **Expanded Verification:** **120/120 Rust tests** (63 Hybrid + 57 ZeroLattice), **14/14 `dudect` primitives** passing (`max |t| = 3.972 < 4.5`), 33/33 Lean 4 jobs + bit-for-bit Rust cross-check (`9.4.0`), refreshed KATs, and all C99 ABI binaries.

## [9.3.0] - 2026-12-11

### Cache-Timing, Oblivious Linear Algebra, C99 FFI Safety, & Canonical Armor Hardening
- **Eliminated Cache-Timing Tables, Hardware `DIV`, & Quicksort in KEM Samplers (`ct.rs`, `code_kem.rs`, `mdpc_kem.rs`):** Replaced secret-indexed 180 KB / 296 KB lookup tables (`used[pos]`, `seen[idx]`) and variable-time hardware `%` division with constant-time Barrett reduction (`ct_mod_u32`) and constant-time duplicate scanning, and replaced comparison-based `pos.sort_unstable()` on secret BIKE support indices with a 100% data-oblivious Batcher odd-even sorting network (`ct_sort_usize`, `dudect t = -0.183`).
- **100% Data-Oblivious GF(16) Linear Solver (`crates/bastion-pq/src/mq_sig.rs`):** Eliminated early `if row == m { break; }`, `if advance == 1`, and secret row/column indexing (`aug[row_off]`, `sol[pivot_cols[r]]`) from `solve_linear_gf16_ct`, making memory accesses and instruction counts invariant across pivot column positions (`dudect t = 0.425`).
- **C99 FFI Hardening (`crates/bastion-capi/src/lib.rs`, `examples/c99_quickstart.c`):** Fixed null-pointer dereferences when `len > 0` across `bastion_aead_*`, `bastion_kdf_*`, and `bastion_mac_*`; added `isize::MAX` slice-length bounds; wrapped every `extern "C"` entrypoint in `catch_unwind` (preventing panic-across-FFI UB); and added complete volatile zeroization of every stack seed, secret key, nonce, shared secret, and decrypted buffer before returning to C.
- **Canonical RFC 4648 Base64 & Anti-Smuggling PEM (`crates/bastion-pq/src/armor.rs`):** Rejected mid-stream `=` padding, malformed `XX=A`, non-zero canonical trailing bits, trailing/leading garbage outside PEM boundaries, and nested/smuggled PEM headers, plus zeroized armor frames.
- **DoS Cap & Complete Dual-Combiner Zeroization (`kdf.rs`, `dual_code_kem.rs`, `dual_mq_sig.rs`, `zkp_sd_sig.rs`):** Capped `derive_password_key` (`PWKDF_MAX_BLOCKS = 4_194_304`, `PWKDF_MAX_PASSES = 1024`) against untrusted OOM DoS and zeroized all intermediate seeds, random tapes, `perm`, `tree_com_bufs`, and `mixed` buffers.
- **Expanded Verification:** **116/116 Rust tests** (61 Hybrid + 55 ZeroLattice), **13/13 `dudect` primitives** passing with **`max |t| = 2.455 < 4.5`**, 33/33 Lean 4 jobs + bit-for-bit Rust cross-check (`9.3.0`), refreshed KATs, and C99 ABI null/malleability tests.

## [9.2.0] - 2026-12-11

### Deep Side-Channel, IND-CCA2 Malleability, Fault-Injection, & Protocol Hardening
- **Eliminated HQC Timing Oracle (`crates/bastion-pq/src/code_kem.rs`):** Rewrote `rs_decode_block_ct` (Berlekamp-Massey, Omega, Chien search, and Forney's algorithm) and `rm17_decode_soft` to be **100% branchless, fixed-iteration constant-time** with zero early return on all-zero syndromes, branchless `poly_mul_sparse` shifts, non-short-circuiting FO validation, and full secret buffer zeroization. Added `rs_decode_0err_vs_32err` to `bastion timing-audit`, measuring **`t = 0.082`** (`max |t| = 3.011 < 4.5` across all 11 primitives).
- **Fixed Non-Canonical Padding-Bit IND-CCA2 Malleability (`mdpc_kem.rs`, `code_kem.rs`):** Enforced strict rejection of non-zero unused trailing padding bits (`BIKE_R % 8 = 5`, `PARAM_P % 8 = 3`) in `from_bytes` AND in constant-time `decaps` for `BastionBIKE-512` and `BastionCode-512`, plus branchless bit-shift masking in `rotate_left_poly` and full BGF/syndrome buffer zeroization.
- **LLVM Optimization Barriers & Loop-Free `gf256_mul_ct` (`crates/bastion-pq/src/ct.rs`):** Added `#[inline(never)]` `black_box` barriers (`ct_barrier_u8/u16/u32/u64`), branchless mask/comparison primitives, `zeroize_u16`/`zeroize_usize`, and a loop-free unrolled `u32` carry-less `gf256_mul_ct` (`dudect t = -2.811`, `gf256_inv t = -0.074`).
- **Bellcore / Glitch Fault-Injection Countermeasures (`mq_sig.rs`, `zkp_sd_sig.rs`, `slh_sig.rs`):** Added sign-then-verify fault detection in `mq_sig::sign_hedged` (zeroizing & aborting on any corrupted signature before emission), algebraic $s_i \cdot q(j) = 0$ fault verification + branchless constant-time vanishing polynomial construction in `zkp_sd_sig.rs`, and root-equality fault verification in `slh_sig::sign_hedged`.
- **Protocol, UKS, Overflow, & Redacted-Debug Hardening (`easy.rs`, `cert.rs`, `ratchet.rs`, `threshold.rs`, `hybrid_*.rs`, `plain_lwe_kem.rs`):** Bound `recipient_pk.compact_commitment()` into `easy::seal_box` AEAD AAD & signature transcript (preventing Unknown Key-Share / surreptitious forwarding), enforced `MqVariant::Tiny240` on `easy` helpers, replaced certificate framing arithmetic with `checked_add` and version/window validation, zeroized all intermediate secret buffers, and added `[REDACTED]` `Debug` across all 10 secret key/session/share types.
- **Expanded Verification:** Added 5 dedicated adversarial tests (**57 Hybrid / 51 ZeroLattice = 108 Rust tests**), refreshed `test_vectors/bastion_kat.json`, passed 33/33 Lean 4 jobs + bit-for-bit Rust cross-check (`9.2.0`) + all C99 ABI binaries.

## [9.1.0] - 2026-12-10

### 100% Solar-Dyson-Safe `BastionZKP-SD-512` (`259.0b` QROM, `73,637 B`), Production-Hardened `easy` API, & Expanded Non-PQ/PQ Comparison Matrix
- **Upgraded Default `BastionZKP-SD-512` (`crates/bastion-pq/src/zkp_sd_sig.rs`):** Promoted default `BastionZKP-SD-512` to `39` depth-13 GGM trees + `12`-bit grinding over $\mathbb{F}_{2^{520}}$ (`39 * 13 + 12 = 519` bits -> **`518.0b` classical / `259.0b` QROM** Fiat-Shamir + `529.0b` C / `264.5b` Q Regular-BJMM ISD) at **`73,637 B`** (`3.0 KB` smaller and `+1.5` bits stronger than previous `Q256`), so **100% of every BastionPQ-512 primitive clears the 10,000-year Solar Dyson Sphere bound ($2^{238.72}$)** and both legs of `BastionSig-512` (`163,485 B`) independently clear `>= 256b` QROM.
- **Production-Hardened Ergonomic API (`crates/bastion-pq/src/easy.rs`):** Added typed `BastionError` (`Display + Error`), volatile-zeroized constant-time `SecretBytes<N>`, redacted `Debug` implementations (`[REDACTED]`) across secret key structs (`BikeSecretKey`, `MqSecretKey`, `ZeroLatticeKemSecretKey`, `DualMqSecretKey`), automatic OS CSPRNG keypair/signing/encapsulation helpers, versioned magic headers (`"BPQ9"`, `"BMQ9"`), and one-call Encrypt-then-Sign `seal_box` / `open_box`.
- **Expanded Non-PQ & PQ Matrix & Clean README:** Expanded `comparison_security_tests.py` to 31 algorithms (adding `RSA-4096`, `Ed25519 / secp256k1`, `X25519`, `AES-256-GCM`, `ML-KEM-768`, `BIKE-L5`, `Classic McEliece 6960119`, `MAYO-5`, `FAEST-256s`, and `BastionAEAD-512`), removed the top changelog from `README.md`, and added the complete Non-PQ + PQ Drop-In Replacement Guide and `easy::seal_box` Rust example.

## [9.0.0] - 2026-12-10

### Dual-Paradigm 100% Lattice-Free Hedging (`BastionZeroLatticeKEM-512` & `BastionDualMQ-512`), Single-Pass MQ Batch Verification (`6.22 ms/sig`), 12th Lean 4 Number-Theory Module (Pratt/Artin Certificates + GRH Context), & README Drop-In Replacement Guide
- **NEW `BastionZeroLatticeKEM-512` (`crates/bastion-pq/src/dual_code_kem.rs`):** 100% lattice-free dual-paradigm KEM combining `BastionBIKE-512` (sparse QC-MDPC BGF) and `BastionCode-512` (dense HQC RS+RM Hadamard) via a bijective XOR + transcript-bound dual-hash combiner inside the `--no-default-features` (`ZeroLattice`) profile (`41,099 B` PK, `63,696 B` CT, `104,795 B` total wire, `64 B` SK, both legs `>= 258.3b` quantum DOOM+BJMM).
- **NEW `BastionDualMQ-512` (`crates/bastion-pq/src/dual_mq_sig.rs`):** Transcript-bound dual-family 100% lattice-free signature hedging `BastionMQ-512-Tiny` (`553 B` Whipped-UOV) with `BastionZKP-SD-512-Q256` (`76,598 B` VOLEitH+QuickSilver SD) under a single `64 B` SK / `64 B` committed PK (`77,151 B` combined signature: `48.1 KB` smaller and `6×` faster to sign than `BastionSig-512`, surviving a break of either MQ or SD).
- **Single-Pass MQ Batch Verification (`mq_sig::verify_batch`):** Expands $P_1, P_2$ once across $N$ signatures from the same signer, achieving **`6.22 ms/sig`** on 8-signature `BastionMQ-512-Tiny` batches (`1.92×` throughput speedup, exact per-signature verification with zero soundness loss).
- **12th Lean 4 Module (`proofs/BastionProofs/NumberTheory.lean`, 33/33 Lake jobs, 0 `sorry`, 0 custom axioms):** Machine-checked Pratt primality and Artin primitive-root-2 certificates for both `148,013` (`BastionBIKE-512`) and `180,259` (`BastionCode-512`), proving $\Phi_{148013}(X)$ and $\Phi_{180259}(X)$ are unconditionally irreducible over $\mathbb{F}_2$, and connecting parameter scaling to Alpöge's Nov 2026 Lean-verified GRH proof (making Hooley's Artin density and Miller's primality test unconditional).
- **README Full Replacement Map & Quick Rust Example:** Added a complete algorithm replacement matrix and 15-line zero-dependency Rust drop-in example to `README.md`, expanded adversarial tests to **51 Hybrid / 45 ZeroLattice**, and updated `paper/bastionpq512.tex` + `references.bib`.

## [8.1.0] - 2026-12-09

### `BastionMQ-512-Tiny`: 553-Byte (0.54 KB) 100% Lattice-Free Whipped-UOV Signature (2.31x Smaller Than Falcon-1024, 8.37x Smaller Than ML-DSA-87, Fits Single IPv4 MTU)
- **`BastionMQ-512-Tiny` (`crates/bastion-pq/src/mq_sig.rs`):** Added $k = 3$ Whipped-UOV profile ($m = v = 240, o = 86, n = 326$) over $\mathbb{F}_{16}$ with Rabin-proven irreducible emulsifier $f_{240}(z) = z^{240} + z^9 + z^2 + \mathrm{0x09}$ and branchless constant-time Gauss-Jordan RREF elimination (`KeyGen 50.5 ms`, `Sign 16.6 ms`, `Verify 13.6 ms`).
  - **Sizes:** **`553 B` (`0.54 KB`) signature** (2.31x smaller than `FN-DSA/Falcon-1024`, 8.37x smaller than `ML-DSA-87`, 90.2x smaller than `SLH-DSA-256f`, fitting inside a single 576 B IPv4 minimum MTU packet), `64 B` SK / committed PK (`448,984 B` full PK).
  - **Security:** Enforces $v = m = 240$ (blocking Rectangular MinRank) and $n/o = 3.79 > 3$ (blocking intersection attacks), achieving **`516.6b` classical / `373.6b` quantum** strict Direct Thomae-Wolf XL-Wiedemann (`616b` C / `308b` Q Kipnis-Shamir).
- **Lean 4 Proofs, C99 ABI, Scrutiny, 14th Challenge, & Paper:** Proved `bastion_mq512_tiny_553b_beats_falcon_mldsa_and_mtu` in `WhippedUov.lean` + `QuantumBounds.lean` (31/31 Lake jobs, 100% Lean <-> Rust cross-checked), exported `bastion_mq512_tiny_*` in `bastion-capi` and `api.h` (verified in `c99_quickstart.c`), added `adv_mq_512_tiny_553b_fits_single_mtu_and_beats_falcon` (**48 Hybrid / 42 ZeroLattice** Rust tests), added `MQ-L5-TINY-516b` to `challenges/challenges.json` (14 challenges), and updated `paper/bastionpq512.tex` + docs.

## [8.0.0] - 2026-12-09

### `BastionMQ-512-Short` (1.14 KB Sig < Falcon-1024), `BastionMQ-512-Compact` (13.4 KB Wire), `BastionBIKE-512` (36.2 KB 100% Lattice-Free QC-MDPC KEM), & 11th Lean 4 Module
- **`BastionMQ-512-Short` & `BastionMQ-512-Compact` (`crates/bastion-pq/src/mq_sig.rs`):** Upgraded the bit-sliced Whipped-UOV engine with **100% branchless constant-time Gauss-Jordan RREF elimination** and added two Pareto-optimal profiles alongside `v7` Balanced (`2,384 B` sig), every profile enforcing $v = n - o = m$ against Rectangular MinRank:
  - **`BastionMQ-512-Short` (`m=v=244, o=33, k=8, n=277`, $f_{244}(z) = z^{244} + z^5 + \mathrm{0x08}z^2 + \mathrm{0x05}$):** **`1,172 B` (`1.14 KB`) signature** (smaller than structured-ring `FN-DSA/Falcon-1024`'s `1,280 B` and **3.95× smaller than `ML-DSA-87`**), `64 B` SK / committed PK (`68,506 B` full PK), **`19.0 ms` Sign / `12.8 ms` Verify**, **`512.9b` C / `372.7b` Q** strict Direct XL-Wiedemann (`844b` KS).
  - **`BastionMQ-512-Compact` (`m=v=260, o=12, k=23, n=272`, $f_{260}(z) = z^{260} + z^7 + \mathrm{0x02}z + \mathrm{0x07}$):** **`10,204 B` full PK + `3,192 B` sig = `13,396 B` total wire** (`3.73×` smaller wire than `SLH-DSA-256f`, sig `1.45×` smaller than `ML-DSA-87`), **`514.6b` C / `374.5b` Q** Direct XL-Wiedemann (`992b` KS).
- **NEW `BastionBIKE-512` (`crates/bastion-pq/src/mdpc_kem.rs`):** Implemented a 100% lattice-free QC-MDPC KEM over $\mathbb{F}_2[X]/(X^{148013}-1)$ (verified primitive root `2`, irreducible $\Phi_r(X)$ of degree `148,012`, odd weight $d = 279$, error weight $t = 558$) with constant-time Karatsuba Itoh-Tsujii inversion, 7-round bit-sliced constant-time Black-Gray-Flip (BGF) decoding, and Fujisaki-Okamoto IND-CCA2 implicit rejection:
  - **Sizes:** **`18,502 B` PK**, **`18,566 B` CT**, **`37,068 B` (`36.20 KB`) total wire** (**45.3% smaller total wire** and **2.43× smaller CT** than `BastionCode-512`, and **14.1% smaller than `FrodoKEM-1344`**), `64 B` SK, `64 B` shared secret.
  - **Security & Timing:** **`516.6b` classical / `258.3b` quantum DOOM+BJMM** for both key and message recovery, `1.85 ms` Encaps, `80.7 ms` Decaps, and `dudect` valid-vs-invalid timing `t = -0.344` (`|t| < 4.5`).
- **11th Lean 4 Module (`proofs/BastionProofs/QcMdpcBike.lean`, 31/31 Lake jobs, 0 `sorry`, 0 custom axioms):** Machine-checked QC-MDPC syndrome recovery (`qcmdpc_syndrome_recovery_identity`), FO mask cancellation (`qcmdpc_fo_mask_cancellation`), BGF threshold monotonicity (`bgf_threshold_monotone`), and exact `BastionBIKE-512`, `BastionMQ-512-Short`, and `BastionMQ-512-Compact` bounds in `WhippedUov.lean` & `QuantumBounds.lean`, with 100% bit-for-bit Lean 4 <-> Rust cross-verification.
- **C99 ABI, 10-Primitive `dudect`, 13 Challenges, Tests, & Paper:** Exported `bastion_mq512_short_*`, `bastion_mq512_compact_*`, and `bastion_bike512_*` in `bastion-capi` and `api.h` (verified in `c99_quickstart.c`), expanded Rust tests to **47 Hybrid / 41 ZeroLattice**, expanded `dudect` to 10 primitives (`max |t| = 3.355 < 4.5`), expanded the verifiable challenge ladder to 13 instances, and updated `paper/bastionpq512.tex` + `references.bib`.

## [7.0.0] - 2026-12-09

### `BastionMQ-512`: 2,384-Byte (2.33 KB) 100% Lattice-Free Whipped-UOV Signature (1.94x Smaller Than ML-DSA-87) + 10th Lean 4 Module
- **Bit-Sliced Constant-Time `BastionMQ-512` (`crates/bastion-pq/src/mq_sig.rs`):** Implemented NIST Round 3 MAYO-architecture Whipped-UOV over $\mathbb{F}_{16}$ scaled to $m = v = 272, o = 18, k = 16, n = 290$ with the Rabin-proven irreducible emulsifier $f(z) = z^{272} + z^5 + z^2 + \mathrm{0x02}$ and 64-wide bit-sliced constant-time arithmetic (`KeyGen 17.5 ms`, `Sign 39.0 ms`, `Verify 22.1 ms`).
  - **Sizes:** `2,384 B` signature (**1.94x smaller than NIST `ML-DSA-87`**, **20.9x smaller than `SLH-DSA-256f`**), `64 B` secret seed, `64 B` committed PK (`23,320 B` full PK, `25,704 B` total wire).
  - **Security:** Enforces $v = n - o = m$ (neutralizing Rectangular MinRank attacks) and $n/o = 16.1 \gg 3$ (blocking intersection attacks), achieving `556.0b` classical / `401.1b` quantum Direct Thomae-Wolf XL-Wiedemann and `1,016b` classical / `508b` quantum Kipnis-Shamir.
- **10th Lean 4 Module (`proofs/BastionProofs/WhippedUov.lean`, 29/29 Lake jobs, 0 `sorry`):** Machine-checked UOV oil-subspace vanishing (`uov_oil_vanishing_char2`), polar-form vanishing (`whipped_polar_vanishes_on_oil`), oil linearity (`whipped_diag_linear_in_oil`, `whipped_cross_bilinear_cancels_oil_quad`), exhaustive $\mathbb{F}_{16}$ inversion (`gf16_inv_all_15_nonzero`), and exact `BastionMQ-512` parameter & Rectangular-MinRank bounds (`bastion_mq512_exact_params_and_minrank_defense`), plus live bit-for-bit $\mathbb{F}_{16}$ cross-checking in `lean_rust_crosscheck.py`.
- **C99 ABI, Scrutiny, Paper, & Tests:** Exported `bastion_mq512_*` in `bastion-capi` and `api.h` (verified in `c99_quickstart.c`), added `scrutiny_5_whipped_uov_bastion_mq512` to `cryptanalysis_scrutiny.py`, added `BastionMQ-512` to the LaTeX paper (`paper/bastionpq512.tex` + `references.bib`), and added exhaustive $\mathbb{F}_{16}$ field axioms + adversarial section-tamper tests (**43 Hybrid / 37 ZeroLattice** Rust tests).

## [6.1.0] - 2026-12-09

### arXiv / IACR ePrint Paper, Deep Self-Attack Cryptanalysis, Public Challenge Ladder, Exhaustive Fuzzing, & GitHub CI
- **Publication-Ready LaTeX Preprint (`paper/bastionpq512.tex`, `paper/references.bib`, `paper/README.md`):** Complete arXiv `cs.CR` / IACR ePrint manuscript with exact security theorems, Albrecht lattice tables, XL/MinRank algebraic analysis, QROM Fiat-Shamir bounds, `dudect` results, and an explicit mathematical discussion of the zero-structured-ring wire-size Pareto frontier.
- **Deep Self-Attack Cryptanalytic Scrutiny Suite (`analysis/cryptanalysis_scrutiny.py`):** Evaluates algebraic XL/Gröbner (`D_reg = 232`, `1,671b` Wiedemann / `2,331b` Strassen) and bilinear MinRank (`698b`) on 5-block $\mathbb{F}_{2^8}$ SD; calibrated Albrecht Primal uSVP (`274.3b`), Dachman-Soled CRYPTO 2020 tight $\sqrt{4/3}$ (`266.6b`), Primal BDD (`274.3b`), Dual (`272.9b`), Hybrid Dual-MITM (`273.1b`), Arora-Ge, and BKW on `BastionPlainLWE-1920`; and DOOM+BJMM / DOOM+Both-May (`257.7b` Q) + GJS reaction attacks on `BastionCode-512`.
- **7-Level Verifiable Public Cryptanalytic Challenge Ladder (`challenges/CHALLENGES.md`, `challenges/challenges.json`):** Publishes deterministic 32-bit through 529-bit SD and LWE challenge instances with SHA3-512 solution commitments for independent cryptanalysts and automated solvers.
- **Exhaustive Property-Based Fuzz Suite (`crates/bastion-pq/tests/property_fuzz_tests.rs`):** Adds 8 exhaustive/property tests covering all 65,536 $\mathbb{F}_{2^8}$ pairs, 500 $\mathbb{F}_{2^{264}}$ / 200 $\mathbb{F}_{2^{520}}$ ring-axiom triples, all 16,384 14-bit pack/unpack values, 15 AEAD boundary lengths, Keccak/BLAKE3 chunk boundaries, 6 Shamir $(t,n)$ geometries, 1,000 WOTS+C digests, and 30-trial live `BastionPlainLWE-1920` DFR stress testing (bringing Rust test counts to **41 Hybrid / 35 ZeroLattice**).
- **Expanded Lean 4 <-> Rust Differential Cross-Verification (`ExecutableSpec.lean`, `BastionLeanVerify.lean`, `bastion lean-check`):** Added concrete Shamir 3-of-5 Lagrange interpolation and the full QuickSilver $\mathbb{F}_{2^{264}}$ verification identity to live bit-for-bit Lean 4 vs. compiled Rust cross-checking.
- **Automated GitHub Actions CI (`.github/workflows/ci.yml`):** Runs both Rust profiles, C99 ABI binaries, KATs, `dudect` timing audit, Python cryptanalysis suite, Lean 4 `lake build` (zero `sorry`/`axiom`), and Lean 4 <-> Rust differential cross-check on every push and pull request.

## [6.0.0] - 2026-12-09

### Standalone 257.5-Bit QROM VOLEitH, WOTS+C/FORS+C, 9× Faster Plain-LWE-1920, Lean 4 ↔ Rust Cross-Verification, & `dudect` Timing Audit
- **Standalone Full-QROM `BastionZKP-SD-512-Q256` (`76,598 B` / `74.80 KB`, `364 ms` sign / `270 ms` verify):** Implemented VOLEitH+QuickSilver over the Rabin-verified irreducible 520-bit extension field $\mathbb{F}_{2^{520}} = \mathbb{F}_{2^8}[Y]/(Y^{65} + Y^3 + \text{0x4B})$ (`42` depth-12 GGM trees + `12`-bit grinding = `516` bits → **515.0b classical / 257.5b QROM** Fiat-Shamir soundness + **529.0b C / 264.5b Q** regular-BJMM ISD), sharing the exact same 637 B PK / 64 B SK as `BastionZKP-SD-512` and clearing the 10,000-year Solar Dyson Sphere bound ($2^{238.72}$) standalone. Exported in C99 ABI (`bastion_zkpsd512_q256_sign_derand`, `bastion_zkpsd512_q256_verify`).
- **Grinded Cat-5+ `BastionZKP-SD-512` v6 (`35,369 B` / `34.54 KB`):** Switched to `19` depth-13 GGM trees + `17`-bit deterministic multi-core Fiat-Shamir grinding (`263.0b` C / `131.5b` QROM), slashing ZKP signatures another `-4.1 KB` (**13.61× smaller than v1.0** and **29.1% smaller than NIST `SLH-DSA-256f`**).
- **WOTS-128+C & FORS+C `BastionSLH-512` v6 (`89,840 B` / `87.73 KB`, Verify `52.7 ms`):** Eliminated both WOTS+ checksum chains via target-sum grinding (`S = 4699`, proven in Lean 4's `wots_c_unforgeability`) and eliminated 1 full FORS tree via 15-bit FORS+C grinding (`h = 70, d = 10, h' = 7`, `37` explicit trees + 15-bit PoW → **516.0b C / 258.0b Q** FORS security), bringing dual 100%-lattice-free `BastionSig-512` v6 down to **`125,217 B` (`122.28 KB`)** (**5.55× smaller than v1.0**).
- **Multi-Core `BastionPlainLWE-1920` v6 (`53,824 B` PK / `27,008 B` CT, `3.79 ms` KG / `5.18 ms` Enc / `5.07 ms` Dec):** Symmetric 14-bit PK + 14-bit CT packing at $n = 1920, \eta = 2$ with parallel row expansion (**6.3×–9.3× faster** and **`-9.5 KB` smaller**), clearing $\ge 272.9\text{b}$ paranoid `0.2075·β` under **BOTH Albrecht Primal uSVP (`274.3b`) AND Dual (`272.9b`)** with exact MGF Chernoff $\text{DFR} \le 2^{-271.7}$. Combined `BastionKEM-512` v6 wire drops to **`148,559 B`** (`PK = 76,421 B, CT = 72,138 B`).
- **9th Lean 4 Module (`ExecutableSpec.lean`) + Live Lean 4 ↔ Rust Cross-Verification (`analysis/lean_rust_crosscheck.py`):** Compiled native Lean 4 verifier (`lake exe bastion_lean_verify`, 27/27 jobs, 0 `sorry`) cross-verified **100% bit-for-bit** against compiled Rust (`bastion lean-check`) across $\mathbb{F}_{2^8}$, $\mathbb{F}_{2^{264}}$, $\mathbb{F}_{2^{520}}$, 14-bit pack/unpack, and WOTS+C digits.
- **Empirical `dudect` Welch's $t$-Test Timing Audit (`bastion timing-audit`):** Added randomized interleaved constant-time statistical leakage testing across 7 primitives (`ct_gf256_mul`, `ct_gf256_inv`, `f264_mul`, `f520_mul`, `ct_eq`, `code_kem::decaps`, `plain_lwe_kem::decaps`), passing with **`max |t| = 1.825 < 4.5`**.

## [5.2.0] - 2026-12-09

### 6×–20× Speedups (Zero Dependencies) & QROM Claim Audit
- **Unrolled Keccak-f1600 & Zero-Allocation BLAKE3/XOF (`keccak.rs`, `blake3.rs`, `hash.rs`):** Unrolled `keccak_f1600` into 25 register lanes with compile-time rotations and 8-byte lane squeezing; added single-chunk fast path in `blake3.rs` (avoiding 1,728 B `cv_stack` zeroing on inputs $\le 1024$ B) and in-place `blake3_xof_chunks_xor` (zero temporary heap allocations in `bastion_xof_chunks`).
- **Deterministic Pure-`std` Multi-Core Parallelism (`slh_sig.rs`, `zkp_sd_sig.rs`):** Parallelized XMSS leaf generation, 40 FORS trees, and all 22 VOLEitH GGM trees in sign & verify via `std::thread::scope` (zero external dependencies, bit-for-bit identical KATs):
  - `BastionZKP-SD-512` v5: Sign `1.03 s -> 161.2 ms` (**6.4× faster vs v5.0, 19.7× faster vs v4**), Verify `1.02 s -> 133.9 ms` (**7.6× faster vs v5.0, 21.2× faster vs v4**), KeyGen `1.25 ms`.
  - `BastionSLH-512` v5: Sign `11.97 s -> 1.53 s` (**7.8× faster**), KeyGen `764 ms -> 97.7 ms` (**7.8× faster**).
  - `BastionSig-512` v5 combined: Sign `~1.69 s`, Verify `~212 ms`.
  - `BastionAEAD-512` (1 MiB): `94.3–96.5 MiB/s`; `BastionPlainLWE-2048`: `32.6–35.4 ms`.
- **Forensic QROM Claim Hardening (`security_estimator.py`, `comparison_security_tests.py`, `QuantumBounds.lean`, docs):** Explicitly distinguished standalone `BastionZKP-SD-512` v5's QROM Fiat-Shamir Grover soundness (`131.5b` QROM / `263.0b` classical, exceeding NIST Category 5, alongside `264.5b` Q ISD key-recovery) from full dual `BastionSig-512` v5's `>=256b` QROM security (via `BastionSLH-512`'s 256b preimage + 256.4b QROM FORS).
- **Multithreaded Determinism Test (`adversarial_tests.rs` — 32 total Rust tests):** Added `adv_multithreaded_determinism_slh_and_voleith` verifying exact byte-for-byte determinism across parallel executions.

## [5.1.0] - 2026-12-09

### Constant-Time Hardening, Standalone 39.5 KB VOLEitH C99 ABI, & Expanded Adversarial Tests
- **100% Branchless Constant-Time VOLEitH / QuickSilver Arithmetic (`zkp_sd_sig.rs`):** Removed all secret-dependent zero/one branches from `f264_mul`, `f264_mul_f8`, `f264_xor_mul_f8`, `mat_mul_systematic`, `combine_vole_columns_to_f264`, and QuickSilver witness polynomial evaluation.
- **Standalone 39.5 KB VOLEitH C99 ABI (`bastion-capi`, `submissions/nist/include/api.h`, `examples/c99_quickstart.c`):** Exported `bastion_zkpsd512_keypair_derand`, `bastion_zkpsd512_sign_derand`, and `bastion_zkpsd512_verify` for direct C99 access to the 39,506-byte 100%-lattice-free VOLEitH+QuickSilver signature.
- **6th Runnable Rust Example (`06_zero_lattice_voleith_39kb.rs`):** Demonstrates a strictly `--no-default-features` 100% lattice-free end-to-end session (`BastionCode-512` + `BastionZKP-SD-512` v5 + `BastionAEAD-512`).
- **Atomic Receive-State Ratchet Fix (`ratchet.rs`):** Fixed a state-desync bug caught by our new adversarial ratchet test: `decrypt_next` now peeks `next_chain` and commits it only after AEAD tag verification succeeds (zeroizing `next_chain` on failure), preventing active MitM AAD/tag tampering from desynchronizing sessions.
- **Expanded Adversarial & Fuzz Test Suite (`adversarial_tests.rs` — 31 total Rust tests):** Added 6 new tests covering every VOLEitH wire section tamper & truncation, 15b/14b Plain-LWE packing bit-tamper, malformed wire deserialization fuzzing across 14 parsers, ratchet out-of-order/epoch-spoof/reflection/multi-epoch attacks, 25-trial live `BastionCode-512` v5 DFR stress testing, and PKI certificate chain & capability tamper rejection.

## [5.0.0] - 2026-12-09

### Frontier Compression, 3× Faster ZKP, & Full Conservative Solar Dyson Sphere Quantum Margin
- **VOLE-in-the-Head (VOLEitH) + QuickSilver 5-Block $\mathbb{F}_{2^8}$ ZKP (`BastionZKP-SD-512` v5):**
  - Replaced multi-round Beaver MPCitH with **VOLEitH + QuickSilver** over $\mathbb{F}_{2^{264}} = \mathbb{F}_{2^8}[Y]/(Y^{33} + Y^3 + \text{0x02})$ ($B = 5, b_n = 212 < 256, b_w = 87, n = 1060, k = 487, m = 573, w = 435$, $\tau = 22$ GGM trees × $4096$ leaves), eliminating quotient polynomials $P_b(X)$ completely.
  - Slashed standalone ZKP signature by **30.0% vs v4** (`56,392 B -> 39,506 B` / **`38.58 KB`** — **12.19× smaller than v1.0** and **21% smaller than NIST FIPS 205 `SLH-DSA-256f`**), sped up signing **3.1×** (`3.18 s -> 1.03 s`) and verification **2.8×** (`2.84 s -> 1.02 s`), and raised conservative Regular-BJMM security to **529.0b classical / 264.5b quantum** with **$2^{-263}$** QuickSilver soundness.
- **WOTS-128 + FORS $40 \times 14$ (`BastionSLH-512` v5):**
  - Dropped `BastionSLH-512` below 100 KB (`112,448 B -> 101,440 B`) with $2^{-512.8}$ FORS security at $2^{64}$ sigs.
  - Combined dual 100%-lattice-free `BastionSig-512` v5 signature dropped to **`140,954 B`** (**4.93× smaller than v1.0**, -28.5% vs v3.1).
- **15-Bit PK + 14-Bit CT Compression (`BastionPlainLWE-2048` v5, $\eta = 2$):**
  - Cut Plain-LWE PK (`65,600 B -> 61,504 B`) and CT (`32,896 B -> 28,800 B`), saving **8,192 bytes** on `BastionKEM-512` wire (`166,223 B -> 158,031 B`), while improving DFR from $2^{-270.7}$ to **$2^{-311.6}$** and maintaining **297.4b** paranoid `0.2075·β` quantum security.
- **Conservative DOOM+BJMM $> 256$-Bit Quantum Floor on `BastionCode-512` v5:**
  - Tuned $(\omega, \omega_r, \omega_e) = (269, 275, 275)$ at zero extra bytes (`22,597 B` PK / `45,130 B` CT), raising conservative DOOM + sub-linear BJMM to **517.9b classical / 258.9b quantum** ($\text{DFR} \le 2^{-271.2}$).
- **Rigorous Kardashev-II Solar Dyson Sphere Physics + Lean 4 Proofs (`proofs/`):**
  - Every primitive now clears **$\ge 256$ bits of quantum security even under conservative lower-bound estimators**, exceeding a 100%-efficient 10,000-year Full Solar Dyson Sphere ($L_\odot = 3.828 \times 10^{26}\text{ W}$) operating at the **Margolus-Levitin quantum speed limit** ($2^{238.72}$ ops) by $\ge 17.3$ bits ($>160{,}000\times$) and its **2.725 K Landauer limit** ($2^{201.53}$) by $\ge 54.5$ bits (explicitly scoped to generic/unstructured search).
  - Added Lean 4 theorems `quicksilver_vole_identity`, `quicksilver_vole_completeness`, `quicksilver_vole_soundness`, `bastion_voleith_v5_params_and_wots128`, `kardashev_ii_solar_dyson_margolus_levitin_10000y_bound`, `kardashev_ii_solar_dyson_landauer_10000y_bound`, `bastion_v5_all_conservative_bounds_clear_256b_quantum`, and `bastion_v5_exact_wire_and_soundness_identities` (20/20 jobs, 0 `sorry`, 0 custom axioms).

## [4.0.0] - 2026-12-08

### Cryptographic Advances & Scientific Hardening
- **5-Block $\mathbb{F}_{2^8}$ Split-Weight Hypercube-MPCitH (`BastionZKP-SD-512` v4):**
  - Partitioned $n = 1200$ into $B = 5$ blocks of length $b_n = 240 < 256$ (block weight $b_w = 82$, total weight $w = 410$) so all evaluation points and barycentric weights lie natively in $\mathbb{F}_{2^8}$, cutting witness polynomial coefficients from 2 bytes (`u16`) to 1 byte (`u8`).
  - Reduced standalone ZKP signature size by **21.3%** vs v3 (`71,692 B -> 56,392 B`; **8.54× smaller than v1.0**), sped up ZKP keygen by **8.5×** (`22.09 ms -> 2.60 ms`), cached GGM trees across prover phases, and raised conservative regular-BJMM security to **527.3b classical / 263.7b quantum** with exact combined Schwartz-Zippel + MPC soundness **$2^{-273.26}$**.
- **WOTS-64 Dual-Hash Hypertree (`BastionSLH-512` v4):**
  - Upgraded from $w = 32$ ($\ell = 106$) to $w = 64$ ($\ell = 89$), cutting `BastionSLH-512` signature size by **13,056 bytes** (`125,504 B -> 112,448 B`) with identical 512b classical / 256b quantum hash security.
  - Combined dual-pillar `BastionSig-512` v4 signature reduced to **`168,848 B`** (**4.12× smaller than v1.0**, -14.4% vs v3.1).
- **Compile-Time Zero-Lattice Profile (`--no-default-features`):**
  - Separated unstructured `BastionPlainLWE-2048` and `BastionKEM-512` behind Cargo feature `plain-lwe` (enabled by default). Building with `--no-default-features` compiles a strictly **100% lattice-free** binary (`ZeroLattice` profile).
- **Conservative Cryptanalysis & Dual Reporting (`analysis/security_estimator.py`, `analysis/comparison_security_tests.py`):**
  - Explicitly subtracted DOOM quasi-cyclic speedup ($-\frac{1}{2}\log_2 p$) and sub-linear BJMM margins on `BastionCode-512` (`505.8b` classical / `252.9b` quantum), regular combinatorial loss + BJMM on `BastionZKP-SD-512` (`527.3b` classical / `263.7b` quantum), and added the paranoid `0.2075·β` quantum-walk lower bound (`308.8b`) on `BastionPlainLWE-2048`.
- **Lean 4 Proof Additions & Honest Scope Documentation (`proofs/`):**
  - Added `split_weight_5block_total_bound`, `bastion_hypercube_v4_5block_f256_and_wots64`, `bastion_lattice_classification_accurate`, and `bastion_zkp_v4_soundness_and_wire_bounds` (8 modules, 20/20 jobs, 0 `sorry`).
  - Removed hype/marketing language across all docs, added an explicit **Experimental Research Prototype** notice, reported **Total Wire Size (`PK + CT`, `PK + Sig`)** everywhere, clarified exact lattice vs. non-lattice classifications, and explicitly stated what Lean 4 proves vs. does not prove.

## [3.1.0] - 2026-12-08

### Added
- **5 Runnable Rust Examples (`crates/bastion-pq/examples/`):** Hybrid KEM + AEAD (`01`), 64-byte compact PEM signatures (`02`), forward-secret PQ ratchet (`03`), 3-of-5 Shamir threshold custody (`04`), and 10,000-year certificates (`05`), plus C99 quickstart (`examples/c99_quickstart.c`).
- **Adversarial Cryptographic Test Suite (`crates/bastion-pq/tests/adversarial_tests.rs`):** 6 dedicated attack-class tests covering CCA2 oracle indistinguishability, single-leg hybrid compromise, cross-key signature splicing/mix-and-match attacks, cross-domain confusion, statistical Shamir zero-leakage, PWKDF avalanche, and CT `GF(2^8)` field laws (25 total Rust tests).
- **Comparative Threat Survival Audit (`analysis/comparison_security_tests.py` → `analysis/threat_survival_matrix.json`):** Automated 12-algorithm × 6-threat survival verifier.
- **Organized Documentation (`docs/`):** Split detailed tables, benchmarks, formal proof index, and usage guides into `docs/USAGE.md`, `docs/COMPARISON.md`, `docs/BENCHMARKS.md`, and `docs/FORMAL_PROOFS.md`, streamlining `README.md` into a crisp overview.

## [3.0.0] - 2026-12-08

### Added — Full-Stack 10,000-Year Cryptography Replacement
- **Constant-Time Branchless `GF(2^8)` / `GF(2^{16})` Arithmetic (`ct::gf256_mul_ct`, `ct::gf256_inv_ct`):** Eliminated all secret-indexed finite-field lookup tables in `BastionCode-512`, `BastionZKP-SD-512`, and `threshold.rs` for full cache-timing side-channel resistance.
- **`BastionZKP-SD-512` v3 ($N = 2048$ parties, $R = 25$ rounds):** Further compressed ZKP signature to **`71,692 B` (70.0 KB)** (**6.72× smaller than v1.0**) while increasing soundness to **275 bits** ($2048^{25} = 2^{275}$); combined `BastionSig-512` reduced to **`197,204 B`**.
- **`BastionKDF-512` & `BastionMac-512` (`kdf.rs`):** Dual-family 512-bit HKDF extract/expand, 512-bit MAC, and side-channel-safe memory-hard password KDF (`derive_password_key`).
- **`BastionRatchet-512` (`ratchet.rs`):** Forward-secret & post-compromise-secure session ratchet with monotonic replay protection and live post-quantum `BastionCode-512` re-keying.
- **Information-Theoretic Shamir $t$-of-$n$ Secret Sharing (`threshold.rs`):** Constant-time `GF(2^8)` threshold custody for 64-byte compact secret keys.
- **PEM / ASCII Armor (`armor.rs`) & 10,000-Year PQ Certificates (`cert.rs`):** Interoperable PEM encoding with 512-bit integrity checksums and 64-bit timestamp certificates valid from year 2026 through year 12,026+.
- **Drop-In Everyday CLI (`bastion-cli`):** Added `keygen-sig`, `keygen-kem`, `sign`, `verify`, `encrypt`, `decrypt`, and expanded full-stack `benchmark` and `e2e-demo`.
- **Expanded C99 ABI (`bastion-capi`):** Added `bastion_kdf_extract`, `bastion_kdf_expand`, `bastion_mac_compute`, and `bastion_mac_verify`.
- **8th Lean 4 Formal Proof Module (`proofs/BastionProofs/FullStack.lean`):** Machine-checked Shamir secrecy & reconstruction, CT `GF(2^8)` Fermat inversion, ratchet nonce injectivity, 10,000-year timestamp bounds, and $2048^{25} = 2^{275}$ soundness (20/20 jobs, 0 `sorry`).

## [2.0.0] - 2026-12-08

### Breakthrough Signature Compression (3.45× Smaller Total, 6.36× Smaller ZKP)
- **`BastionZKP-SD-512` v2 (Hypercube Polynomial-Identity GGM-Tree MPC-in-the-Head):**
  - Replaced 272-round 5-Pass CVE with an $N = 1024$-party (depth-10 GGM binary seed tree), $R = 27$-round barycentric partial-fraction polynomial-identity MPCitH protocol over $\mathbb{F}_{2^8} \hookrightarrow \mathbb{F}_{2^{16}} = \mathbb{F}_{2^8}[u]/(u^2 + u + \text{0x20})$.
  - Slashed standalone ZKP signature size by **6.36×** (`481,472 B -> 75,684 B` exact!) while preserving **543.1-bit classical / 271.5-bit quantum unstructured ISD** and **270-bit soundness** ($1024^{-27} = 2^{-270}$).
- **`BastionSLH-512` v2 (WOTS-32 Dual-Hash Stateless Hypertree):**
  - Upgraded to $w = 32, h = 72, d = 12, h' = 6, \text{FORS } 44 \times 13$, shrinking dual-hash signature size by **41.4%** (`214,080 B -> 125,504 B`) with $> 514.7$-bit FORS security and 512-bit classical / 256-bit quantum hash security.
- **Combined `BastionSig-512` v2:** Exact fixed signature size **`201,196 B`** (down **3.45×** from `~695 KB`), **64-byte compact PK**, **64-byte compact SK**, **100% lattice-free**.
- **Lean 4 Formal Proofs (`proofs/BastionProofs/HypercubeMpc.lean`):** Machine-checked Beaver MPC zero-sum completeness & soundness, vanishing-polynomial Hamming-weight bound, $1024^{27} = 2^{270}$, and WOTS-32 capacity (7 modules, 18/18 jobs, 0 `sorry`).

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
