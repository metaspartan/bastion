# Lean 4 Formal Verification & Rust Cross-Check Catalog (`v9.12.0`)

BastionPQ-512 ships with **13 self-contained Lean 4.36.0 proof modules** plus a compiled Lean 4 executable verifier (`lake exe bastion_lean_verify`) verified with **zero `sorry`**, **zero warnings**, and **zero custom axioms** (`lake build`, 35/35 jobs).

---

## What Lean 4 Proves — and What It Does Not Prove

- **What these proofs DO establish (machine-checked by the Lean 4 kernel):**
  - **Cryptographic Combiner Reductions:** Dual hash, AND-signature combiner, 2-way & 3-way XOR-KEM combiners, and 64-byte committed-PK equivalence (`Combiners.lean`).
  - **Side-Channel Masking, Constant-Shift Barrel Shifter, & Signcryption Binding:** Boolean & arithmetic first-order DPA masking exactness and 1-share uniformity, exhaustive 4,096-triple $\mathbb{F}_{16}$ masking linearity, `ct_bit_u64` exactness over all 64 `BitVec 64` indices, `bgf_threshold` Barrett division exactness, and sender+recipient AAD injectivity blocking surreptitious forwarding (`SideChannelMasking.lean`).
  - **Algebraic Protocol Correctness & Soundness Identities:** QuickSilver VOLEitH degree-2 completeness & soundness (`quicksilver_vole_completeness`, `quicksilver_vole_soundness`), WOTS+C checksum-free target-sum unforgeability (`wots_c_unforgeability`), 14-bit rounding (`round14_is_multiple_of_4`), Beaver MPC completeness/soundness, vanishing-polynomial & split-weight Hamming bounds (`HypercubeMpc.lean`), 5-Pass CVE special-soundness extraction (`ZkpSyndrome.lean`), deterministic Plain-LWE 4-bit decoding (`LatticeAlgebra.lean`), unique RS/RM bounded-distance decoding (`CodeBased.lean`), WOTS+ checksum inversion & Merkle collision extraction (`HashSignatures.lean`), and Shamir / CT $\mathbb{F}_{2^8}$ Fermat inversion (`FullStack.lean`).
  - **Live Lean 4 ↔ Rust Differential Cross-Verification (`ExecutableSpec.lean` + `analysis/lean_rust_crosscheck.py`):** Executes the compiled Lean 4 reference spec (`lake exe bastion_lean_verify`) alongside compiled Rust (`bastion lean-check`) and asserts **100% bit-for-bit equivalence** across $\mathbb{F}_{16}$ / $\mathbb{F}_{2^8}$ multiplication/inversion, $\mathbb{F}_{2^{264}}$ and $\mathbb{F}_{2^{520}}$ trinomial multiplication, 14-bit Plain-LWE pack/unpack, and WOTS+C digit extraction.
  - **Concrete Parameter, Wire-Size & Physics Arithmetic Inequalities:** Exact current wire-size identities (`69212`, `83440`, `152660`, `52032`, `26112`, `74629`, `71242`, `93131`, `89808`, `37068`, `553`), grinded QuickSilver soundness (`36 * 14 + 16 = 520`, `519.0b` classical / `259.5b` QROM), and Kardashev-II Solar Dyson Sphere Margolus-Levitin ($< 2^{239} < 2^{256}$) & Landauer ($< 2^{202} < 2^{256}$) inequalities (`QuantumBounds.lean`, `FullStack.lean`, `SideChannelMasking.lean`).
- **What these proofs DO NOT establish:**
  - They do **not** prove the asymptotic computational hardness of Syndrome Decoding, QC-SD, Plain-LWE, SHA3-512, or BLAKE3.
  - Differential cross-verification checks functional equivalence on test vectors rather than mechanically verifying all compiled Rust machine code.
  - They do **not** guarantee immunity against future structural cryptanalytic breakthroughs or substitute for independent public cryptanalysis.

---

## Re-Verify Independently

```bash
cd proofs && lake build && cd ..
cargo build --release --workspace
python analysis/lean_rust_crosscheck.py
```

## Module & Theorem Inventory

| Module | Key Machine-Checked Theorems | Mathematical Scope |
| :--- | :--- | :--- |
| [`Combiners.lean`](../proofs/BastionProofs/Combiners.lean) | `dual_hash_collision_resistant_either`, `dual_hash_spr_implies_both`, `and_combiner_euf_cma_reduction`, `and_combiner_suf_cma_reduction`, `bound_combiner_no_stripping`, `bastion_512_xor_combiner_bijective_left/right`, `committed_pk_sig_reduction` | Security reductions for dual hash, AND-signature combiner, XOR-KEM combiner, and 64-byte committed PK equivalence |
| [`HashSignatures.lean`](../proofs/BastionProofs/HashSignatures.lean) | `wots_checksum_forces_chain_inversion`, `bastion_wots_512_checksum_capacity`, `merkle_indexed_path_binding`, `merkle_leaf_forgery_implies_collision` | WOTS+ forgery forces backward hash inversion; Merkle forgery constructively extracts a hash collision |
| [`HypercubeMpc.lean`](../proofs/BastionProofs/HypercubeMpc.lean) | `quicksilver_vole_identity`, `quicksilver_vole_completeness`, `quicksilver_vole_soundness`, `beaver_mpc_completeness`, `beaver_mpc_soundness`, `vanishing_poly_bounds_hamming_weight`, `split_weight_4block_total_bound`, `bastion_voleith_v9_params_and_wots256` | QuickSilver degree-2 VOLEitH completeness & soundness, 4-block $\mathbb{F}_{2^8}$ split-weight Hamming bound ($254 < 256$, $36 \times 14 + 16 = 520$) |
| [`ExecutableSpec.lean`](../proofs/BastionProofs/ExecutableSpec.lean) | `wots_c_unforgeability`, `round14_is_multiple_of_4`, `quicksilver_grinded_soundness_v6`, plus executable `gf256MulU8`, `gf256InvU8`, `f264MulSpec`, `f520MulSpec`, `pack14Spec`, `unpack14Spec`, `baseW128DigitsSpec` | WOTS+C checksum-free target-sum unforgeability, 14-bit rounding invariant, grinded Q256 soundness (`516` bits / `257.5b` QROM), and live Lean 4 ↔ Rust differential spec |
| [`FullStack.lean`](../proofs/BastionProofs/FullStack.lean) | `shamir_single_share_uniform_bijection`, `shamir_2ofn_reconstruct`, `gf256_ct_inv_verified`, `ratchet_nonce_injective`, `cert_u64_timestamp_no_signed_overflow`, `bastion_v6_exact_wire_and_soundness_identities` | Shamir secrecy & recovery, CT $\mathbb{F}_{2^8}$ Fermat inversion, injective ratchet nonces, signed 64-bit timestamp safety, exact v6 wire sizes |
| [`ZkpSyndrome.lean`](../proofs/BastionProofs/ZkpSyndrome.lean) | `cve_5pass_completeness`, `cve_5pass_special_soundness_extractor` | Completeness and special-soundness witness extraction for 5-Pass CVE over any finite field |
| [`LatticeAlgebra.lean`](../proofs/BastionProofs/LatticeAlgebra.lean) | `plain_lwe_message_bits`, `plain_lwe_decode_correct_all` | Exact deterministic 4-bit-per-entry Plain-LWE decoding for all $m \in \{0,\dots,15\}$ whenever $|e| \le 2047$ |
| [`CodeBased.lean`](../proofs/BastionProofs/CodeBased.lean) | `hammingDist_triangle`, `bounded_distance_decoding_unique`, `bastion_rm_min_distance`, `bastion_rs_min_distance` | Unique bounded-distance decoding for $\text{RM}(1,7)^{11}$ ($t=351$) and $\text{RS}(128,64)$ ($t=32$) |
| [`WhippedUov.lean`](../proofs/BastionProofs/WhippedUov.lean) | `uov_oil_vanishing_char2`, `whipped_polar_vanishes_on_oil`, `whipped_diag_linear_in_oil`, `whipped_cross_bilinear_cancels_oil_quad`, `gf16_inv_all_15_nonzero`, `bastion_mq512_exact_params_and_minrank_defense`, `bastion_mq512_short_beats_falcon_and_mldsa`, `bastion_mq512_compact_wire_beats_slh_and_v7`, `bastion_mq512_tiny_553b_beats_falcon_mldsa_and_mtu` | Whipped-UOV oil-subspace vanishing, bilinear polar cancellation, exhaustive $\mathbb{F}_{16}$ inversion, and exact `BastionMQ-512` / `Tiny` (`553 B` < 576 B MTU & 2.31x < Falcon) / `Short` (`1,172 B`) / `Compact` (`13,396 B` wire) Rectangular-MinRank bounds |
| [`QcMdpcBike.lean`](../proofs/BastionProofs/QcMdpcBike.lean) | `qcmdpc_syndrome_recovery_identity`, `qcmdpc_fo_mask_cancellation`, `bgf_threshold_lower_bound`, `bgf_threshold_monotone`, `bastion_bike512_exact_params_and_wire_bounds` | QC-MDPC syndrome recovery ($c_0 h_0 = e_0 h_0 + e_1 h_1$), FO mask cancellation, BGF threshold lower bound & monotonicity, and exact `BastionBIKE-512` (`37,068 B` wire) inequalities |
| [`NumberTheory.lean`](../proofs/BastionProofs/NumberTheory.lean) | `pratt_leaf_primes_cert`, `bastion_bike512_r_148013_pratt_and_artin_prim_root_2`, `bastion_code512_p_180259_pratt_and_artin_prim_root_2`, `prim_root_blocks_proper_subfield_divisors`, `grh_hooley_artin_density_and_miller_bounds` | Machine-checked Pratt primality and Artin primitive-root-2 certificates proving $\Phi_{148013}(X)$ and $\Phi_{180259}(X)$ are unconditionally irreducible over $\mathbb{F}_2$, plus GRH/Hooley-Artin scaling bounds |
| [`QuantumBounds.lean`](../proofs/BastionProofs/QuantumBounds.lean) | `grover_margin_over_nist_level5`, `kardashev_ii_solar_dyson_margolus_levitin_10000y_bound`, `kardashev_ii_solar_dyson_landauer_10000y_bound`, `bastion_kem_conservative_margin_over_fips203`, `bastion_sig_conservative_margin_over_fips204`, `bastion_lattice_classification_accurate`, `bastion_v8_all_primary_mq_and_bike_clear_256b_quantum` | Kardashev-II Solar Dyson Sphere Margolus-Levitin ($< 2^{239}$) & Landauer ($< 2^{202}$) generic-search inequalities, accurate lattice & QROM classification, and $\ge 256$-bit conservative quantum verification across all primary, MQ, and BIKE primitives |
