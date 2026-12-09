# Lean 4 Formal Verification Catalog

BastionPQ-512 ships with **8 self-contained Lean 4.36.0 proof modules** (`proofs/`) verified with **zero `sorry`**, **zero warnings**, and **zero custom axioms** (`lake build`, 20/20 jobs).

## Re-Verify Independently

```bash
cd proofs
lake build
```

## Module & Theorem Inventory

| Module | Key Machine-Checked Theorems | Mathematical Guarantee |
| :--- | :--- | :--- |
| [`Combiners.lean`](../proofs/BastionProofs/Combiners.lean) | `dual_hash_collision_resistant_either`, `dual_hash_spr_implies_both`, `and_combiner_euf_cma_reduction`, `and_combiner_suf_cma_reduction`, `bound_combiner_no_stripping`, `bastion_512_xor_combiner_bijective_left/right`, `committed_pk_sig_reduction` | Security holds if *at least one* primitive family survives; 64-byte committed PK is EUF-CMA equivalent to full composite PK |
| [`HashSignatures.lean`](../proofs/BastionProofs/HashSignatures.lean) | `wots_checksum_forces_chain_inversion`, `bastion_wots_512_checksum_capacity`, `merkle_indexed_path_binding`, `merkle_leaf_forgery_implies_collision` | WOTS+ forgery forces backward hash inversion; Merkle forgery constructively extracts a concrete hash collision |
| [`HypercubeMpc.lean`](../proofs/BastionProofs/HypercubeMpc.lean) | `beaver_mpc_zero_sum_identity`, `beaver_mpc_completeness`, `beaver_mpc_soundness`, `vanishing_poly_bounds_hamming_weight`, `bastion_hypercube_v2_soundness_and_wots32` | Characteristic-2 Beaver MPC completeness & soundness, vanishing-polynomial Hamming-weight bound, WOTS-32 capacity |
| [`FullStack.lean`](../proofs/BastionProofs/FullStack.lean) | `shamir_single_share_uniform_bijection`, `shamir_2ofn_reconstruct`, `gf256_ct_inv_verified`, `ratchet_nonce_injective`, `cert_10000_year_timestamp_no_overflow`, `bastion_zkp_v3_soundness_275_bits` | Information-theoretic Shamir secrecy & recovery, CT $\mathbb{F}_{2^8}$ Fermat inversion, injective ratchet nonces, 10,000-year cert timestamps, $2048^{25} = 2^{275}$ soundness |
| [`ZkpSyndrome.lean`](../proofs/BastionProofs/ZkpSyndrome.lean) | `cve_5pass_completeness`, `cve_5pass_special_soundness_extractor` | Completeness and special-soundness witness extraction for 5-Pass CVE over any finite field |
| [`LatticeAlgebra.lean`](../proofs/BastionProofs/LatticeAlgebra.lean) | `plain_lwe_message_bits`, `plain_lwe_decode_correct_all` | Exact deterministic 4-bit-per-entry Plain-LWE decoding for all $m \in \{0,\dots,15\}$ whenever $|e| \le 2047$ |
| [`CodeBased.lean`](../proofs/BastionProofs/CodeBased.lean) | `hammingDist_triangle`, `bounded_distance_decoding_unique`, `bastion_rm_min_distance`, `bastion_rs_min_distance` | Unique bounded-distance decoding for $\text{RM}(1,7)^{11}$ ($t=351$) and $\text{RS}(128,64)$ ($t=32$) |
| [`QuantumBounds.lean`](../proofs/BastionProofs/QuantumBounds.lean) | `grover_margin_over_nist_level5`, `bastion_512_exceeds_ten_thousand_year_quantum_limit`, `bastion_512_exceeds_solar_landauer_10000y_bound`, `bastion_kem_dominates_fips203`, `bastion_sig_dominates_fips204`, `bastion_sig_dominates_fips205`, `bastion_sig_dominates_fips206_falcon`, `bastion_suite_zero_lattice_dependency` | Physical impossibility of brute force over 10,000 years + strict dominance over FIPS 203/204/205/206 & HQC-256 |
