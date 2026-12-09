# Lean 4 Formal Verification Catalog (`v4.0.0`)

BastionPQ-512 ships with **8 self-contained Lean 4.36.0 proof modules** (`proofs/`) verified with **zero `sorry`**, **zero warnings**, and **zero custom axioms** (`lake build`, 20/20 jobs).

---

## What Lean 4 Proves — and What It Does Not Prove

To avoid overclaiming formal verification, here is the exact trust boundary of the Lean 4 suite:

- **What these proofs DO establish (machine-checked by the Lean 4 kernel):**
  - **Cryptographic Combiner Reductions:** If at least one component of a dual hash, AND-signature combiner, or XOR-KEM combiner remains hard, breaking the composite breaks that component (`Combiners.lean`).
  - **Algebraic Protocol Correctness & Soundness Identities:** Characteristic-2 Beaver MPC completeness/soundness, vanishing-polynomial & 5-block split-weight Hamming bounds (`HypercubeMpc.lean`), 5-Pass CVE special-soundness extraction (`ZkpSyndrome.lean`), deterministic Plain-LWE 4-bit decoding for $|e| \le 2047$ (`LatticeAlgebra.lean`), unique bounded-distance decoding for RS/RM codes (`CodeBased.lean`), WOTS+ checksum inversion & Merkle collision extraction (`HashSignatures.lean`), and Shamir reconstruction / CT $\mathbb{F}_{2^8}$ Fermat inversion (`FullStack.lean`).
  - **Concrete Parameter Arithmetic Inequalities:** Exact wire-size identities, WOTS-64 checksum capacity, $2048^{25} = 2^{275}$ MPCitH tree soundness, 64-bit timestamp overflow bounds, and arithmetic inequalities comparing published conservative estimator numbers (`QuantumBounds.lean`, `FullStack.lean`).
- **What these proofs DO NOT establish:**
  - They do **not** prove the asymptotic computational hardness of Syndrome Decoding, Quasi-Cyclic Syndrome Decoding, Plain-LWE, SHA3-512, or BLAKE3.
  - They do **not** mechanically verify the Rust source code against the Lean specifications (no Rust-to-Lean extraction is present).
  - They do **not** guarantee immunity against future algorithmic or structural cryptanalytic breakthroughs, nor replace independent public cryptanalysis.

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
| [`HypercubeMpc.lean`](../proofs/BastionProofs/HypercubeMpc.lean) | `beaver_mpc_zero_sum_identity`, `beaver_mpc_completeness`, `beaver_mpc_soundness`, `vanishing_poly_bounds_hamming_weight`, `split_weight_5block_total_bound`, `bastion_hypercube_v4_5block_f256_and_wots64` | Characteristic-2 Beaver MPC completeness & soundness, vanishing-polynomial & 5-block split-weight Hamming bounds, $\mathbb{F}_{2^8}$ block embedding ($240 < 256$), WOTS-64 capacity |
| [`FullStack.lean`](../proofs/BastionProofs/FullStack.lean) | `shamir_single_share_uniform_bijection`, `shamir_2ofn_reconstruct`, `gf256_ct_inv_verified`, `ratchet_nonce_injective`, `cert_u64_timestamp_no_signed_overflow`, `bastion_zkp_v4_soundness_and_wire_bounds` | Shamir secrecy & recovery, CT $\mathbb{F}_{2^8}$ Fermat inversion, injective ratchet nonces, signed 64-bit timestamp safety, exact v4 wire sizes (`56392`, `112448`, `168848`) |
| [`ZkpSyndrome.lean`](../proofs/BastionProofs/ZkpSyndrome.lean) | `cve_5pass_completeness`, `cve_5pass_special_soundness_extractor` | Completeness and special-soundness witness extraction for 5-Pass CVE over any finite field |
| [`LatticeAlgebra.lean`](../proofs/BastionProofs/LatticeAlgebra.lean) | `plain_lwe_message_bits`, `plain_lwe_decode_correct_all` | Exact deterministic 4-bit-per-entry Plain-LWE decoding for all $m \in \{0,\dots,15\}$ whenever $|e| \le 2047$ |
| [`CodeBased.lean`](../proofs/BastionProofs/CodeBased.lean) | `hammingDist_triangle`, `bounded_distance_decoding_unique`, `bastion_rm_min_distance`, `bastion_rs_min_distance` | Unique bounded-distance decoding for $\text{RM}(1,7)^{11}$ ($t=351$) and $\text{RS}(128,64)$ ($t=32$) |
| [`QuantumBounds.lean`](../proofs/BastionProofs/QuantumBounds.lean) | `grover_margin_over_nist_level5`, `unstructured_brute_force_margolus_levitin_bound`, `unstructured_brute_force_landauer_bound`, `bastion_kem_conservative_margin_over_fips203`, `bastion_sig_conservative_margin_over_fips204`, `bastion_lattice_classification_accurate`, `bastion_v4_conservative_estimators_exceed_nist_level5` | Informational thermodynamic inequalities on unstructured search, explicit lattice/non-lattice profile classification, and conservative estimator comparisons |
