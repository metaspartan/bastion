# SUPERCOP / eBACS Benchmark Integration

This directory follows the official **SUPERCOP** (`crypto_kem/` and `crypto_sign/`) API naming and header layout required for submission to the eBACS / SUPERCOP cryptographic benchmarking suite (`bench.cr.yp.to`).

- `crypto_kem/bastionkem512/api.h` — Declares `CRYPTO_SECRETKEYBYTES`, `CRYPTO_PUBLICKEYBYTES`, `CRYPTO_CIPHERTEXTBYTES`, `CRYPTO_BYTES`, and links against `libbastion_capi.a` built from `crates/bastion-capi`.
- `crypto_sign/bastionsig512/api.h` — Declares `CRYPTO_SECRETKEYBYTES`, `CRYPTO_PUBLICKEYBYTES`, `CRYPTO_BYTES`, and links against `libbastion_capi.a` built from `crates/bastion-capi`.

## Building the Static Library for SUPERCOP

```bash
cargo build --release -p bastion-capi
```

The resulting static archive (`target/release/libbastion_capi.a` on Unix or `target/release/bastion_capi.lib` / `bastion_capi.dll` on Windows) exports all required `crypto_kem_*` and `crypto_sign_*` C symbols directly.
