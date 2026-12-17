# Usage Guide: Profiles, CLI, Rust Library & C99 ABI (`v18.0.0`)

## 1. Choosing a Compile-Time Profile (Zero-Lattice vs. Hybrid)

`bastion-pq` separates its strictly lattice-free primitives from its unstructured Plain-LWE hybrid leg via a Cargo feature flag (`plain-lwe`, enabled by default):

```bash
cargo build --release -p bastion-pq --no-default-features
cargo test -p bastion-pq --no-default-features --tests --lib
```

- **`--no-default-features` (`ZeroLattice` Profile):** **100% lattice-free**. Exposes `code_kem` (`BastionCode-512`), `mdpc_kem` (`BastionBIKE-512`), `dual_code_kem`, `mq_sig` (including `368 B` `BastionMQ-512-Ultra` & `MqVerifierKey::verify_precomputed`), `threshold_mq` (`BastionThresholdMQ-512` $N \to 1$ zero-STARK aggregation & `BastionBatchMQ-512`), `mqom_sig` (`BastionMQOM-512`), `slh_sig`, `zkp_sd_sig`, `hybrid_sig` (`BastionSig-512`), `dual_mq_sig`, `aead`, `hash`, `kdf`, `ratchet`, `threshold`, `armor`, and `cert`. Neither `prime_kem`, `plain_lwe_kem`, nor `hybrid_kem` is compiled.
- **Default (`HybridDefenseInDepth` Profile):** Zero structured cyclotomic rings; adds compact non-cyclotomic `prime_kem` (`BastionPrimeKEM-512`, `2.75 KB` CT, `DFR = 0`), unstructured `plain_lwe_kem` (`BastionPlainLWE-1856`), dual-pillar `hybrid_kem` (`BastionKEM-512`), and 3-pillar `tri_kem` (`BastionTriKEM-512`).

---

## 2. Command-Line Tool (`bastion`)

Build the release binary once:

```bash
cargo build --release --workspace
```

### Generate 64-Byte Compact Keys & Sign/Verify Files

```bash
./target/release/bastion keygen-sig my_identity
./target/release/bastion sign my_identity.sec document.pdf document.pdf.sig
./target/release/bastion verify my_identity.pub document.pdf document.pdf.sig
```

### Encrypt & Decrypt Files (Hybrid KEM + 512-Bit AEAD)

```bash
./target/release/bastion keygen-kem recipient
./target/release/bastion encrypt recipient.pub secret.tar.gz secret.tar.gz.bpq
./target/release/bastion decrypt recipient.sec secret.tar.gz.bpq recovered.tar.gz
```

### Built-In Diagnostics & Benchmarks

```bash
./target/release/bastion info
./target/release/bastion self-test
./target/release/bastion e2e-demo
./target/release/bastion benchmark
./target/release/bastion hash document.pdf
```

---

## 3. Runnable Rust Examples

All 6 runnable examples live in [`crates/bastion-pq/examples/`](../crates/bastion-pq/examples/):

```bash
cargo run --release --example 01_hybrid_kem_and_aead
cargo run --release --example 02_compact_64byte_signatures
cargo run --release --example 03_pq_ratchet_messaging
cargo run --release --example 04_shamir_threshold_custody
cargo run --release --example 05_ten_thousand_year_certificates
cargo run --release -p bastion-pq --no-default-features --example 06_zero_lattice_voleith_39kb
```

| Example | Demonstrates |
| :--- | :--- |
| [`01_hybrid_kem_and_aead.rs`](../crates/bastion-pq/examples/01_hybrid_kem_and_aead.rs) | `BastionKEM-512` (Hybrid) + 100%-lattice-free `BastionCode-512` + `BastionAEAD-512` |
| [`02_compact_64byte_signatures.rs`](../crates/bastion-pq/examples/02_compact_64byte_signatures.rs) | 64-byte committed PK/SK, PEM armor, and 100%-lattice-free `BastionSig-512` v14 |
| [`03_pq_ratchet_messaging.rs`](../crates/bastion-pq/examples/03_pq_ratchet_messaging.rs) | Forward-secret & post-compromise-secure PQ ratchet with replay rejection |
| [`04_shamir_threshold_custody.rs`](../crates/bastion-pq/examples/04_shamir_threshold_custody.rs) | 3-of-5 information-theoretic Shamir splitting & quorum key recovery |
| [`05_ten_thousand_year_certificates.rs`](../crates/bastion-pq/examples/05_ten_thousand_year_certificates.rs) | Issuing & verifying 64-bit-timestamp PQ certificates (Y2038/Y9999-safe encoding) |
| [`06_zero_lattice_voleith_39kb.rs`](../crates/bastion-pq/examples/06_zero_lattice_voleith_39kb.rs) | Strictly `--no-default-features` 100% lattice-free stack (`BastionCode-512` + 38.4 KB zero-trapdoor $\mathbb{F}_4$ `BastionMQOM-512` + 63.2 KB `BastionZKP-SD-512` + AEAD-SIV) |

---

## 4. C99 / NIST / SUPERCOP ABI Usage

See [`examples/c99_quickstart.c`](../examples/c99_quickstart.c) and [`submissions/nist/include/api.h`](../submissions/nist/include/api.h):

```bash
cargo build --release -p bastion-capi
gcc -O3 examples/c99_quickstart.c target/release/libbastion_capi.so -Wl,-rpath,'$ORIGIN/target/release' -o c99_quickstart
./c99_quickstart
```
