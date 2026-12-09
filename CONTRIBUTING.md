# Contributing to BastionPQ-512

Contributions, independent cryptanalysis, bitsliced constant-time optimizations, additional Lean 4 formalizations, and interoperability test vectors are welcome.

## Verification Checklist Before Opening a Pull Request

1. All Rust unit and integration tests pass:
   ```bash
   cargo test --workspace --tests --bins --lib
   ```
2. Release CLI self-test passes:
   ```bash
   cargo build --release --workspace
   ./target/release/bastion self-test
   ```
3. All Lean 4 formal proofs compile with zero errors, zero warnings, zero `sorry`, and zero custom axioms:
   ```bash
   cd proofs && lake build
   ```
4. Cryptanalysis bounds, KAT determinism, and empirical attack simulations pass:
   ```bash
   python analysis/security_estimator.py
   python analysis/verify_kats.py
   python analysis/attack_simulations.py
   ```

## License

All contributions are licensed under the MIT License (Copyright Carsen Klock).
