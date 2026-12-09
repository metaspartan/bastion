# Usage Guide — CLI, Rust Library & C99 ABI

## 1. Command-Line Tool (`bastion`)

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

### Built-In Diagnostics & Proofs

```bash
./target/release/bastion info
./target/release/bastion self-test
./target/release/bastion e2e-demo
./target/release/bastion benchmark
./target/release/bastion hash document.pdf
```

---

## 2. Runnable Rust Examples

All 5 runnable examples live in [`crates/bastion-pq/examples/`](../crates/bastion-pq/examples/):

```bash
cargo run --release --example 01_hybrid_kem_and_aead
cargo run --release --example 02_compact_64byte_signatures
cargo run --release --example 03_pq_ratchet_messaging
cargo run --release --example 04_shamir_threshold_custody
cargo run --release --example 05_ten_thousand_year_certificates
```

| Example | Demonstrates |
| :--- | :--- |
| [`01_hybrid_kem_and_aead.rs`](../crates/bastion-pq/examples/01_hybrid_kem_and_aead.rs) | `BastionKEM-512` + 0%-lattice `BastionCode-512` + `BastionAEAD-512` |
| [`02_compact_64byte_signatures.rs`](../crates/bastion-pq/examples/02_compact_64byte_signatures.rs) | 64-byte compact PK/SK, PEM armor, and lattice-free `BastionSig-512` |
| [`03_pq_ratchet_messaging.rs`](../crates/bastion-pq/examples/03_pq_ratchet_messaging.rs) | Forward-secret & post-compromise-secure PQ ratchet with replay rejection |
| [`04_shamir_threshold_custody.rs`](../crates/bastion-pq/examples/04_shamir_threshold_custody.rs) | 3-of-5 information-theoretic Shamir splitting & quorum key recovery |
| [`05_ten_thousand_year_certificates.rs`](../crates/bastion-pq/examples/05_ten_thousand_year_certificates.rs) | Issuing & verifying 10,000-year certificates valid through Year 12,026+ |

---

## 3. C99 / NIST / SUPERCOP ABI Usage

See [`examples/c99_quickstart.c`](../examples/c99_quickstart.c) and [`submissions/nist/include/api.h`](../submissions/nist/include/api.h):

```bash
cargo build --release -p bastion-capi
gcc -O3 examples/c99_quickstart.c target/release/libbastion_capi.so -Wl,-rpath,'$ORIGIN/target/release' -o c99_quickstart
./c99_quickstart
```
