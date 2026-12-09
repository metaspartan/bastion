# Lean 4 Formal Verification Catalog (`v5.0.0`)

BastionPQ-512 ships with **8 self-contained Lean 4.36.0 proof modules** (`proofs/`) verified with **zero `sorry`**, **zero warnings**, and **zero custom axioms** (`lake build`, 20/20 jobs).

---

## What Lean 4 Proves — and What It Does Not Prove

- **What these proofs DO establish (machine-checked by the Lean 4 kernel):**
  - **Cryptographic Combiner Reductions:** Dual hash, AND-signature combiner, XOR-KEM combiner, and 64-byte committed-PK equivalence (`Combiners.lean`).
  - **Algebraic Protocol Correctness & Soundness Identities:** QuickSilver VOLEitH degree-2 completeness & soundness (`quicksilver_vole_completeness`, `quicksilver_vole_soundness`), Beaver MPC completeness/soundness, vanishing-polynomial & 5-block split-weight Hamming bounds (`HypercubeMpc.lean`), 5-Pass CVE special-soundness extraction (`ZkpSyndrome.lean`), deterministic Plain-LWE 4-bit decoding (`LatticeAlgebra.lean`), unique RS/RM bounded-distance decoding (`CodeBased.lean`), WOTS+ checksum inversion & Merkle collision extraction (`HashSignatures.lean`), and Shamir / CT $\mathbb{F}_{2^8}$ Fermat inversion (`FullStack.lean`).
  - **Concrete Parameter, Wire-Size & Physics Arithmetic Inequalities:** Exact v5 wire-size identities (`39506`, `101440`, `140954`, `61504`, `28800`), WOTS-128 capacity, $4096^{22} = 2^{264}$ VOLEitH soundness, and Kardashev-II Solar Dyson Sphere Margolus-Levitin ($< 2^{239} < 2^{256}$) & Landauer ($< 2^{202} < 2^{256}$) inequalities (`QuantumBounds.lean`, `FullStack.lean`).
- **What these proofs DO NOT establish:**
  - They do **not** prove the asymptotic computational hardness of Syndrome Decoding, QC-SD, Plain-LWE, SHA3-512, or BLAKE3.
  - They do **not** mechanically verify the Rust source code against the Lean specifications.
  - They do **not** guarantee immunity against future structural cryptanalytic breakthroughs or substitute for independent public cryptanalysis.

---

## Re-Verify Independently

```bash
cd proofs
lake build
```

## Module & Theorem Inventory

| Module | Key Machine-Checked Theorems | Mathematical Scope |
| :--- | :--- | :--- |
| [`Combiners.lean`](../proofs/BastionProofs/Combiners.lean) | `dual_hash_collision_resistant_either`, `dual_hash_spr_implies_both`, `and_combiner_euf_cma_reduction`, `and_combiner_suf_cma_reduction`, `bound_combiner_no_stripping`, `bastion_512_xor_combiner_bijective_left/right`, `committed_pk_sig_reduction` | Security reductions for dual hash, AND-signature combiner, XOR-KEM combiner, and 64-byte committed PK equivalence |
| [`HashSignatures.lean`](../proofs/BastionProofs/HashSignatures.lean) | `wots_checksum_forces_chain_inversion`, `bastion_wots_512_checksum_capacity`, `merkle_indexed_path_binding`, `merkle_leaf_forgery_implies_collision` | WOTS+ forgery forces backward hash inversion; Merkle forgery constructively extracts a hash collision |
| [`HypercubeMpc.lean`](../proofs/BastionProofs/HypercubeMpc.lean) | `quicksilver_vole_identity`, `quicksilver_vole_completeness`, `quicksilver_vole_soundness`, `beaver_mpc_completeness`, `beaver_mpc_soundness`, `vanishing_poly_bounds_hamming_weight`, `split_weight_5block_total_bound`, `bastion_voleith_v5_params_and_wots128` | QuickSilver degree-2 VOLEitH completeness & soundness, 5-block $\mathbb{F}_{2^8}$ split-weight Hamming bound ($212 < 256$), $4096^{22} = 2^{264}$, WOTS-128 capacity |
| [`FullStack.lean`](../proofs/BastionProofs/FullStack.lean) | `shamir_single_share_uniform_bijection`, `shamir_2ofn_reconstruct`, `gf256_ct_inv_verified`, `ratchet_nonce_injective`, `cert_u64_timestamp_no_signed_overflow`, `bastion_v5_exact_wire_and_soundness_identities` | Shamir secrecy & recovery, CT $\mathbb{F}_{2^8}$ Fermat inversion, injective ratchet nonces, signed 64-bit timestamp safety, exact v5 wire sizes |
| [`ZkpSyndrome.lean`](../proofs/BastionProofs/ZkpSyndrome.lean) | `cve_5pass_completeness`, `cve_5pass_special_soundness_extractor` | Completeness and special-soundness witness extraction for 5-Pass CVE over any finite field |
| [`LatticeAlgebra.lean`](../proofs/BastionProofs/LatticeAlgebra.lean) | `plain_lwe_message_bits`, `plain_lwe_decode_correct_all` | Exact deterministic 4-bit-per-entry Plain-LWE decoding for all $m \in \{0,\dots,15\}$ whenever $|e| \le 2047$ |
| [`CodeBased.lean`](../proofs/BastionProofs/CodeBased.lean) | `hammingDist_triangle`, `bounded_distance_decoding_unique`, `bastion_rm_min_distance`, `bastion_rs_min_distance` | Unique bounded-distance decoding for $\text{RM}(1,7)^{11}$ ($t=351$) and $\text{RS}(128,64)$ ($t=32$) |
| [`QuantumBounds.lean`](../proofs/BastionProofs/QuantumBounds.lean) | `grover_margin_over_nist_level5`, `kardashev_ii_solar_dyson_margolus_levitin_10000y_bound`, `kardashev_ii_solar_dyson_landauer_10000y_bound`, `bastion_kem_conservative_margin_over_fips203`, `bastion_sig_conservative_margin_over_fips204`, `bastion_lattice_classification_accurate`, `bastion_v5_all_primary_suite_bounds_clear_256b_quantum` | Kardashev-II Solar Dyson Sphere Margolus-Levitin ($< 2^{239}$) & Landauer ($< 2^{202}$) generic-search inequalities, accurate lattice & QROM classification, and $\ge 256$-bit conservative quantum verification across all primary suite primitives |
