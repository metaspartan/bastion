use crate::ct::{
    ct_barrier_u32, ct_barrier_u8, ct_eq, ct_eq_mask_u16, ct_eq_mask_u8, ct_nonzero_mask_u8,
    fresh_mask_seed, gf256_inv_ct, gf256_mul_ct, zeroize_bytes, zeroize_u16,
};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};
use crate::mq_sig::{
    self, compute_vinegar_system_tiny, gf16_inv_ct, gf16_mul_ct, hash_target_tiny, o_mat_ref,
    sign_with_salt_tiny, sign_with_salt_ultra, MqPublicKey, MqSecretKey, MqVariant, MQ_TINY_K,
    MQ_TINY_M, MQ_TINY_N, MQ_TINY_O, MQ_TINY_SIG_BYTES, MQ_TINY_V, MQ_ULTRA_K, MQ_ULTRA_N,
    MQ_ULTRA_SIG_BYTES,
};
use crate::rng::BastionDrbg;

pub const THRESHOLD_MQ_SIG_BYTES: usize = MQ_TINY_SIG_BYTES;
pub const BDOZ_MAC_BYTES: usize = 33;
pub const BATCH_MQ_HEADER_BYTES: usize = 64;
pub const BATCH_MQ_ENTRY_BYTES: usize = (MQ_TINY_K * MQ_TINY_N) / 2;
pub const BATCH_MQ_ULTRA_ENTRY_BYTES: usize = (MQ_ULTRA_K * MQ_ULTRA_N) / 2;

#[inline]
pub fn gf16_to_gf256_ct(a: u8) -> u8 {
    let x = ct_barrier_u32((a & 0x0F) as u32);
    ((0u32.wrapping_sub(x & 1) & 0x01)
        ^ (0u32.wrapping_sub((x >> 1) & 1) & 0x4E)
        ^ (0u32.wrapping_sub((x >> 2) & 1) & 0x99)
        ^ (0u32.wrapping_sub((x >> 3) & 1) & 0x44)) as u8
}

#[inline(never)]
pub fn gf16_to_gf256_ct_for_audit(a: u8) -> u8 {
    gf16_to_gf256_ct(a)
}

#[inline]
fn gf256_to_gf16_mask_ct(x: u8) -> (u8, u8) {
    let xv = ct_barrier_u32(x as u32);
    let b2 = (xv >> 7) & 1;
    let b1 = (xv >> 1) & 1;
    let b3 = ((xv >> 6) ^ b1) & 1;
    let b0 = (xv ^ b2) & 1;
    let nib = (b0 | (b1 << 1) | (b2 << 2) | (b3 << 3)) as u8;
    let re = gf16_to_gf256_ct(nib);
    let found = ct_eq_mask_u8(x, re);
    (nib & found, found)
}

#[inline(never)]
pub fn gf256_to_gf16_mask_for_audit(x: u8) -> (u8, u8) {
    gf256_to_gf16_mask_ct(x)
}

#[inline]
pub fn gf256_to_gf16_ct(x: u8) -> Option<u8> {
    let (out, found) = gf256_to_gf16_mask_ct(x);
    if ct_barrier_u8(found) == 0xFF {
        Some(out)
    } else {
        None
    }
}

pub fn invert_matrix_gf16_ct(dim: usize, mat: &[u8]) -> Option<Vec<u8>> {
    if dim == 0 || dim >= (u16::MAX as usize) || mat.len() != dim.saturating_mul(dim) {
        return None;
    }
    let stride = dim * 2;
    let mut aug = vec![0u8; dim * stride];
    for r in 0..dim {
        for c in 0..dim {
            aug[r * stride + c] = mat[r * dim + c] & 0x0F;
        }
        aug[r * stride + dim + r] = 1;
    }

    let mut used_row = vec![0u8; dim];
    let mut row_pivot_col = vec![u16::MAX; dim];
    let mut is_piv = vec![0u8; dim];
    let mut piv = vec![0u8; stride];

    for col in 0..dim {
        piv.fill(0);
        let mut found_piv: u8 = 0;
        for r in 0..dim {
            let r_off = r * stride;
            let nz = ct_nonzero_mask_u8(aug[r_off + col]);
            let cand = (!used_row[r]) & nz & (!found_piv);
            found_piv |= cand;
            used_row[r] |= cand;
            is_piv[r] = cand;
            let c16 = (cand as u16) | ((cand as u16) << 8);
            row_pivot_col[r] = ((col as u16) & c16) | (row_pivot_col[r] & !c16);
            for c in col..stride {
                piv[c] ^= aug[r_off + c] & cand;
            }
        }

        let inv = gf16_inv_ct(piv[col]);
        let scale = (inv & found_piv) | (1u8 & !found_piv);
        for c in col..stride {
            piv[c] = gf16_mul_ct(piv[c], scale);
        }

        for r in 0..dim {
            let r_off = r * stride;
            let pr = is_piv[r];
            let inv_pr = !pr;
            let factor = aug[r_off + col] & found_piv & inv_pr;
            for c in col..stride {
                let elim = aug[r_off + c] ^ gf16_mul_ct(factor, piv[c]);
                aug[r_off + c] = (piv[c] & pr) | (elim & inv_pr);
            }
        }
    }

    let mut all_used: u8 = 0xFF;
    for r in 0..dim {
        all_used &= used_row[r];
    }
    if ct_barrier_u8(all_used) != 0xFF {
        zeroize_bytes(&mut aug);
        zeroize_bytes(&mut used_row);
        zeroize_bytes(&mut is_piv);
        zeroize_bytes(&mut piv);
        zeroize_u16(&mut row_pivot_col);
        return None;
    }

    let mut inv_mat = vec![0u8; dim * dim];
    for target_r in 0..dim {
        for r in 0..dim {
            let eq = ct_eq_mask_u16(row_pivot_col[r], target_r as u16);
            for c in 0..dim {
                inv_mat[target_r * dim + c] ^= (aug[r * stride + dim + c] & 0x0F) & eq;
            }
        }
    }

    zeroize_bytes(&mut aug);
    zeroize_bytes(&mut used_row);
    zeroize_bytes(&mut is_piv);
    zeroize_bytes(&mut piv);
    zeroize_u16(&mut row_pivot_col);
    Some(inv_mat)
}

fn mat_mul_gf16(dim: usize, a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; dim * dim];
    for r in 0..dim {
        let a_row = &a[r * dim..(r + 1) * dim];
        let o_row = &mut out[r * dim..(r + 1) * dim];
        for k in 0..dim {
            let aik = a_row[k];
            let b_row = &b[k * dim..(k + 1) * dim];
            for c in 0..dim {
                o_row[c] ^= gf16_mul_ct(aik, b_row[c]);
            }
        }
    }
    out
}

fn mat_vec_gf16(dim: usize, a: &[u8], x: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; dim];
    for r in 0..dim {
        let a_row = &a[r * dim..(r + 1) * dim];
        let mut acc = 0u8;
        for c in 0..dim {
            acc ^= gf16_mul_ct(a_row[c], x[c]);
        }
        out[r] = acc;
    }
    out
}

fn lagrange_at_zero_gf256(my_index: u8, quorum: &[u8]) -> Result<u8, &'static str> {
    if my_index == 0 || my_index == 255 {
        return Err("Invalid validator index");
    }
    let mut found = false;
    let mut num = 1u8;
    let mut den = 1u8;
    for (i, &xj) in quorum.iter().enumerate() {
        if xj == 0 || xj == 255 {
            return Err("Invalid quorum index");
        }
        for &xk in &quorum[i + 1..] {
            if xj == xk {
                return Err("Duplicate quorum index");
            }
        }
        if xj == my_index {
            found = true;
        } else {
            num = gf256_mul_ct(num, xj);
            den = gf256_mul_ct(den, xj ^ my_index);
        }
    }
    if !found {
        return Err("Validator not in quorum");
    }
    Ok(gf256_mul_ct(num, gf256_inv_ct(den)))
}

fn shamir_split_gf16_as_gf256(
    secret_gf16: &[u8],
    threshold: u8,
    total_shares: u8,
    drbg: &mut BastionDrbg,
) -> Vec<Vec<u8>> {
    let len = secret_gf16.len();
    let deg = (threshold - 1) as usize;
    let mut coeffs = vec![0u8; deg * len];
    drbg.fill_bytes(&mut coeffs);

    let mut out: Vec<Vec<u8>> = (0..total_shares as usize)
        .map(|_| vec![0u8; len])
        .collect();

    for (idx_pos, share) in out.iter_mut().enumerate() {
        let x = (idx_pos + 1) as u8;
        for pos in 0..len {
            let mut acc = 0u8;
            for d in (0..deg).rev() {
                acc = gf256_mul_ct(acc, x) ^ coeffs[d * len + pos];
            }
            acc = gf256_mul_ct(acc, x) ^ gf16_to_gf256_ct(secret_gf16[pos]);
            share[pos] = acc;
        }
    }
    zeroize_bytes(&mut coeffs);
    out
}

fn quorum_binding_hash(
    pk_commit: &[u8; 64],
    slot_id: u64,
    quorum: &[u8],
    msg: &[u8],
) -> [u8; 64] {
    let mut sorted = quorum.to_vec();
    sorted.sort_unstable();
    let slot_bytes = slot_id.to_le_bytes();
    let qlen = (sorted.len() as u64).to_le_bytes();
    bastion_hash_512_chunks(
        b"BASTION-THRMQ-QUORUM-BIND-v18",
        &[pk_commit, &slot_bytes, &qlen, &sorted, msg],
    )
}

fn ticket_commitment(pk_commit: &[u8; 64], pub_ticket: &ThresholdMqPublicTicket) -> [u8; 64] {
    let slot_bytes = pub_ticket.slot_id.to_le_bytes();
    let meta = [pub_ticket.threshold, pub_ticket.total_validators];
    bastion_hash_512_chunks(
        b"BASTION-THRMQ-TICKET-COMMIT-v18",
        &[
            pk_commit,
            &slot_bytes,
            &meta,
            &pub_ticket.salt,
            &pub_ticket.w_inv_gf16,
        ],
    )
}

fn expand_bdoz_alpha(delta_seed: &[u8; 64]) -> Vec<u8> {
    let mut out = vec![0u8; MQ_TINY_M * BDOZ_MAC_BYTES];
    bastion_xof_chunks(b"BASTION-THRMQ-BDOZ-ALPHA-v18", &[delta_seed], &mut out);
    out
}

fn expand_bdoz_pad(pad_seed: &[u8; 64]) -> Vec<u8> {
    let mut out = vec![0u8; (MQ_TINY_M + 1) * BDOZ_MAC_BYTES];
    bastion_xof_chunks(b"BASTION-THRMQ-BDOZ-PAD-v18", &[pad_seed], &mut out);
    out
}

fn compute_expected_bdoz_mac(
    delta_seed: &[u8; 64],
    pad_seed: &[u8; 64],
    target_256: &[u8],
    z_share: &[u8],
    lambda_j: u8,
) -> [u8; BDOZ_MAC_BYTES] {
    let mut alpha = expand_bdoz_alpha(delta_seed);
    let mut pad = expand_bdoz_pad(pad_seed);
    let mut pad_eval = [0u8; BDOZ_MAC_BYTES];
    pad_eval.copy_from_slice(&pad[MQ_TINY_M * BDOZ_MAC_BYTES..(MQ_TINY_M + 1) * BDOZ_MAC_BYTES]);
    for c in 0..MQ_TINY_M {
        let tc = target_256[c];
        let col = &pad[c * BDOZ_MAC_BYTES..(c + 1) * BDOZ_MAC_BYTES];
        for k in 0..BDOZ_MAC_BYTES {
            pad_eval[k] ^= gf256_mul_ct(tc, col[k]);
        }
    }
    let mut expected = [0u8; BDOZ_MAC_BYTES];
    for k in 0..BDOZ_MAC_BYTES {
        expected[k] = gf256_mul_ct(pad_eval[k], lambda_j);
    }
    for r in 0..MQ_TINY_M {
        let zr = z_share[r];
        let a_row = &alpha[r * BDOZ_MAC_BYTES..(r + 1) * BDOZ_MAC_BYTES];
        for k in 0..BDOZ_MAC_BYTES {
            expected[k] ^= gf256_mul_ct(zr, a_row[k]);
        }
    }
    zeroize_bytes(&mut alpha);
    zeroize_bytes(&mut pad);
    zeroize_bytes(&mut pad_eval);
    expected
}

struct BdozPeerProver {
    verifier_index: u8,
    mac_table: Vec<u8>,
}

impl Drop for BdozPeerProver {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.mac_table);
    }
}

struct BdozPeerVerifier {
    prover_index: u8,
    delta_seed: [u8; 64],
    pad_seed: [u8; 64],
}

impl Drop for BdozPeerVerifier {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.delta_seed);
        zeroize_bytes(&mut self.pad_seed);
    }
}

#[derive(Clone)]
pub struct ThresholdMqValidatorKey {
    pub index: u8,
    pub threshold: u8,
    pub total_validators: u8,
    pub committee_pk: MqPublicKey,
    o_share_gf256: Vec<u8>,
}

impl Drop for ThresholdMqValidatorKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.o_share_gf256);
    }
}

impl core::fmt::Debug for ThresholdMqValidatorKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ThresholdMqValidatorKey(index={}, {}-of-{}, [REDACTED])",
            self.index, self.threshold, self.total_validators
        )
    }
}

#[derive(Clone)]
pub struct ThresholdMqPublicTicket {
    pub slot_id: u64,
    pub threshold: u8,
    pub total_validators: u8,
    pub salt: [u8; 64],
    pub w_inv_gf16: Vec<u8>,
}

pub struct ThresholdMqSlotShare {
    pub index: u8,
    pub slot_id: u64,
    r1_consumed: bool,
    r2_consumed: bool,
    ticket_commit: [u8; 64],
    bound_quorum_hash: [u8; 64],
    self_z_share: Vec<u8>,
    r_share_gf256: Vec<u8>,
    b0_share_gf256: Vec<u8>,
    v_share_gf256: Vec<u8>,
    peer_provers: Vec<BdozPeerProver>,
    peer_verifiers: Vec<BdozPeerVerifier>,
}

impl Drop for ThresholdMqSlotShare {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.ticket_commit);
        zeroize_bytes(&mut self.bound_quorum_hash);
        zeroize_bytes(&mut self.self_z_share);
        zeroize_bytes(&mut self.r_share_gf256);
        zeroize_bytes(&mut self.b0_share_gf256);
        zeroize_bytes(&mut self.v_share_gf256);
        self.peer_provers.clear();
        self.peer_verifiers.clear();
    }
}

impl core::fmt::Debug for ThresholdMqSlotShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ThresholdMqSlotShare(index={}, slot={}, r1={}, r2={}, [REDACTED])",
            self.index, self.slot_id, self.r1_consumed, self.r2_consumed
        )
    }
}

#[derive(Clone)]
pub struct ThresholdMqRound1Share {
    pub index: u8,
    pub slot_id: u64,
    pub z_share_gf256: Vec<u8>,
    pub peer_macs: Vec<(u8, [u8; BDOZ_MAC_BYTES])>,
}

impl Drop for ThresholdMqRound1Share {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.z_share_gf256);
        for (_, mac) in &mut self.peer_macs {
            zeroize_bytes(mac);
        }
    }
}

impl core::fmt::Debug for ThresholdMqRound1Share {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ThresholdMqRound1Share(index={}, slot={}, peers={}, [REDACTED])",
            self.index,
            self.slot_id,
            self.peer_macs.len()
        )
    }
}

#[derive(Clone)]
pub struct ThresholdMqRound2Share {
    pub index: u8,
    pub slot_id: u64,
    pub u_share_gf256: Vec<u8>,
}

impl Drop for ThresholdMqRound2Share {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.u_share_gf256);
    }
}

impl core::fmt::Debug for ThresholdMqRound2Share {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ThresholdMqRound2Share(index={}, slot={}, [REDACTED])",
            self.index, self.slot_id
        )
    }
}

pub fn deal_committee_from_seed(
    threshold: u8,
    total_validators: u8,
    mut keygen_seed: [u8; 64],
    mut share_seed: [u8; 64],
) -> Result<(MqPublicKey, MqSecretKey, Vec<ThresholdMqValidatorKey>), &'static str> {
    if threshold < 2 || total_validators < threshold || total_validators == 255 {
        zeroize_bytes(&mut keygen_seed);
        zeroize_bytes(&mut share_seed);
        return Err("Invalid threshold parameters (require 2 <= t <= n <= 254)");
    }
    let (pk, sk) = mq_sig::keygen_tiny_from_seed(keygen_seed);
    zeroize_bytes(&mut keygen_seed);
    let mut drbg = BastionDrbg::from_seed(share_seed);
    zeroize_bytes(&mut share_seed);

    let o_shares = shamir_split_gf16_as_gf256(o_mat_ref(&sk), threshold, total_validators, &mut drbg);
    let mut validators = Vec::with_capacity(total_validators as usize);
    for (idx_pos, o_sh) in o_shares.into_iter().enumerate() {
        validators.push(ThresholdMqValidatorKey {
            index: (idx_pos + 1) as u8,
            threshold,
            total_validators,
            committee_pk: pk.clone(),
            o_share_gf256: o_sh,
        });
    }
    Ok((pk, sk, validators))
}

pub fn preprocess_slot_from_seed(
    sk: &MqSecretKey,
    threshold: u8,
    total_validators: u8,
    slot_id: u64,
    mut seed: [u8; 64],
) -> Result<(ThresholdMqPublicTicket, Vec<ThresholdMqSlotShare>), &'static str> {
    if sk.variant != MqVariant::Tiny240
        || sk.pk.variant != MqVariant::Tiny240
        || sk.l_mat.len() != MQ_TINY_V * MQ_TINY_O
        || MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &sk.pk.to_bytes()).is_err()
    {
        zeroize_bytes(&mut seed);
        return Err("Threshold MQ requires valid BastionMQ-512-Tiny committee key");
    }
    if threshold < 2 || total_validators < threshold || total_validators == 255 {
        zeroize_bytes(&mut seed);
        return Err("Invalid threshold parameters (require 2 <= t <= n <= 254)");
    }
    let m = MQ_TINY_M;
    let v_len = MQ_TINY_K * MQ_TINY_V;
    let slot_bytes = slot_id.to_le_bytes();
    let salt = bastion_hash_512_chunks(b"BASTION-THRMQ-SLOT-SALT-v17", &[&seed, &slot_bytes]);
    let mut drbg_seed = bastion_hash_512_chunks(
        b"BASTION-THRMQ-SLOT-DRBG-v17",
        &[&seed, &slot_bytes],
    );
    let mut drbg = BastionDrbg::from_seed(drbg_seed);
    zeroize_bytes(&mut drbg_seed);
    zeroize_bytes(&mut seed);

    let mut attempt = 0u32;
    loop {
        let mut raw_v = vec![0u8; (v_len + 1) / 2];
        let mut raw_r = vec![0u8; (m * m + 1) / 2];
        drbg.fill_bytes(&mut raw_v);
        drbg.fill_bytes(&mut raw_r);

        let mut v_vecs = vec![0u8; v_len];
        for i in 0..v_len {
            let b = raw_v[i >> 1];
            v_vecs[i] = if i & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
        }
        let mut r_mat = vec![0u8; m * m];
        for i in 0..(m * m) {
            let b = raw_r[i >> 1];
            r_mat[i] = if i & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
        }
        zeroize_bytes(&mut raw_v);
        zeroize_bytes(&mut raw_r);

        let (mut y_v, mut mat_a) = compute_vinegar_system_tiny(sk, &v_vecs);
        let mut w_mat = mat_mul_gf16(m, &r_mat, &mat_a);
        if let Some(w_inv) = invert_matrix_gf16_ct(m, &w_mat) {
            let mut b0 = mat_vec_gf16(m, &r_mat, &y_v);
            let r_shares = shamir_split_gf16_as_gf256(&r_mat, threshold, total_validators, &mut drbg);
            let b0_shares = shamir_split_gf16_as_gf256(&b0, threshold, total_validators, &mut drbg);
            let v_shares = shamir_split_gf16_as_gf256(&v_vecs, threshold, total_validators, &mut drbg);

            zeroize_bytes(&mut v_vecs);
            zeroize_bytes(&mut r_mat);
            zeroize_bytes(&mut y_v);
            zeroize_bytes(&mut mat_a);
            zeroize_bytes(&mut w_mat);
            zeroize_bytes(&mut b0);

            let pub_ticket = ThresholdMqPublicTicket {
                slot_id,
                threshold,
                total_validators,
                salt,
                w_inv_gf16: w_inv,
            };
            let pk_commit = sk.pk.compact_commitment();
            let tkt_commit = ticket_commitment(&pk_commit, &pub_ticket);
            let n = total_validators as usize;
            let mut prover_lists: Vec<Vec<BdozPeerProver>> =
                (0..n).map(|_| Vec::with_capacity(n - 1)).collect();
            let mut verifier_lists: Vec<Vec<BdozPeerVerifier>> =
                (0..n).map(|_| Vec::with_capacity(n - 1)).collect();
            for ver_pos in 0..n {
                let ver_idx = (ver_pos + 1) as u8;
                for prv_pos in 0..n {
                    if ver_pos == prv_pos {
                        continue;
                    }
                    let prv_idx = (prv_pos + 1) as u8;
                    let mut delta_seed = drbg.next_64();
                    let mut pad_seed = drbg.next_64();
                    let mut alpha = expand_bdoz_alpha(&delta_seed);
                    let mut mac_table = expand_bdoz_pad(&pad_seed);
                    let r_sh = &r_shares[prv_pos];
                    let b0_sh = &b0_shares[prv_pos];
                    for r in 0..m {
                        let a_row = &alpha[r * BDOZ_MAC_BYTES..(r + 1) * BDOZ_MAC_BYTES];
                        let r_row = &r_sh[r * m..(r + 1) * m];
                        for c in 0..m {
                            let coeff = r_row[c];
                            let dst = &mut mac_table[c * BDOZ_MAC_BYTES..(c + 1) * BDOZ_MAC_BYTES];
                            for k in 0..BDOZ_MAC_BYTES {
                                dst[k] ^= gf256_mul_ct(coeff, a_row[k]);
                            }
                        }
                        let b_coeff = b0_sh[r];
                        let b_dst = &mut mac_table[m * BDOZ_MAC_BYTES..(m + 1) * BDOZ_MAC_BYTES];
                        for k in 0..BDOZ_MAC_BYTES {
                            b_dst[k] ^= gf256_mul_ct(b_coeff, a_row[k]);
                        }
                    }
                    zeroize_bytes(&mut alpha);
                    prover_lists[prv_pos].push(BdozPeerProver {
                        verifier_index: ver_idx,
                        mac_table,
                    });
                    verifier_lists[ver_pos].push(BdozPeerVerifier {
                        prover_index: prv_idx,
                        delta_seed,
                        pad_seed,
                    });
                    zeroize_bytes(&mut delta_seed);
                    zeroize_bytes(&mut pad_seed);
                }
            }

            let mut slot_shares = Vec::with_capacity(n);
            for ((((idx_pos, r_sh), (b0_sh, v_sh)), provers), verifiers) in r_shares
                .into_iter()
                .enumerate()
                .zip(b0_shares.into_iter().zip(v_shares.into_iter()))
                .zip(prover_lists.into_iter())
                .zip(verifier_lists.into_iter())
            {
                slot_shares.push(ThresholdMqSlotShare {
                    index: (idx_pos + 1) as u8,
                    slot_id,
                    r1_consumed: false,
                    r2_consumed: false,
                    ticket_commit: tkt_commit,
                    bound_quorum_hash: [0u8; 64],
                    self_z_share: Vec::new(),
                    r_share_gf256: r_sh,
                    b0_share_gf256: b0_sh,
                    v_share_gf256: v_sh,
                    peer_provers: provers,
                    peer_verifiers: verifiers,
                });
            }
            return Ok((pub_ticket, slot_shares));
        }

        zeroize_bytes(&mut v_vecs);
        zeroize_bytes(&mut r_mat);
        zeroize_bytes(&mut y_v);
        zeroize_bytes(&mut mat_a);
        zeroize_bytes(&mut w_mat);
        attempt = attempt.wrapping_add(1);
        if attempt >= 1024 {
            return Err("Failed to sample invertible blinded Whipped-UOV slot ticket");
        }
    }
}

pub fn round1_partial_sign(
    validator: &ThresholdMqValidatorKey,
    ticket: &mut ThresholdMqSlotShare,
    pub_ticket: &ThresholdMqPublicTicket,
    quorum: &[u8],
    msg: &[u8],
) -> Result<ThresholdMqRound1Share, &'static str> {
    if validator.index != ticket.index
        || ticket.slot_id != pub_ticket.slot_id
        || validator.threshold != pub_ticket.threshold
        || validator.total_validators != pub_ticket.total_validators
        || pub_ticket.w_inv_gf16.len() != MQ_TINY_M * MQ_TINY_M
        || validator.committee_pk.variant != MqVariant::Tiny240
        || MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &validator.committee_pk.to_bytes())
            .is_err()
    {
        return Err("Validator or slot ticket mismatch");
    }
    for &nib in &pub_ticket.w_inv_gf16 {
        if nib >= 16 {
            return Err("Non-canonical public ticket matrix nibble");
        }
    }
    if ticket.r1_consumed {
        return Err("Slot ticket Round 1 already consumed");
    }
    if ticket.r_share_gf256.len() != MQ_TINY_M * MQ_TINY_M || ticket.b0_share_gf256.len() != MQ_TINY_M {
        return Err("Malformed Round 1 slot ticket share");
    }
    if quorum.len() != validator.threshold as usize {
        return Err("Quorum size does not match threshold");
    }
    let pk_commit = validator.committee_pk.compact_commitment();
    let expected_tkt = ticket_commitment(&pk_commit, pub_ticket);
    if !ct_eq(&expected_tkt, &ticket.ticket_commit) {
        return Err("Public ticket commitment mismatch");
    }
    let lambda = lagrange_at_zero_gf256(validator.index, quorum)?;
    for &peer_idx in quorum {
        if peer_idx == validator.index {
            continue;
        }
        if !ticket.peer_provers.iter().any(|p| {
            p.verifier_index == peer_idx && p.mac_table.len() == (MQ_TINY_M + 1) * BDOZ_MAC_BYTES
        }) {
            return Err("Missing BDOZ peer MAC prover material");
        }
    }
    let target = hash_target_tiny(&validator.committee_pk, msg, &pub_ticket.salt);
    let mut target_256 = vec![0u8; MQ_TINY_M];
    for i in 0..MQ_TINY_M {
        target_256[i] = gf16_to_gf256_ct(target[i]);
    }

    let mut z_share = vec![0u8; MQ_TINY_M];
    for r in 0..MQ_TINY_M {
        let r_row = &ticket.r_share_gf256[r * MQ_TINY_M..(r + 1) * MQ_TINY_M];
        let mut acc = ticket.b0_share_gf256[r];
        for c in 0..MQ_TINY_M {
            acc ^= gf256_mul_ct(r_row[c], target_256[c]);
        }
        z_share[r] = gf256_mul_ct(acc, lambda);
    }

    let mut peer_macs = Vec::with_capacity(quorum.len() - 1);
    for &peer_idx in quorum {
        if peer_idx == validator.index {
            continue;
        }
        let prover = ticket
            .peer_provers
            .iter()
            .find(|p| p.verifier_index == peer_idx)
            .ok_or("Missing BDOZ peer MAC prover material")?;
        let mut tag = [0u8; BDOZ_MAC_BYTES];
        tag.copy_from_slice(
            &prover.mac_table[MQ_TINY_M * BDOZ_MAC_BYTES..(MQ_TINY_M + 1) * BDOZ_MAC_BYTES],
        );
        for c in 0..MQ_TINY_M {
            let tc = target_256[c];
            let col = &prover.mac_table[c * BDOZ_MAC_BYTES..(c + 1) * BDOZ_MAC_BYTES];
            for k in 0..BDOZ_MAC_BYTES {
                tag[k] ^= gf256_mul_ct(tc, col[k]);
            }
        }
        for k in 0..BDOZ_MAC_BYTES {
            tag[k] = gf256_mul_ct(tag[k], lambda);
        }
        peer_macs.push((peer_idx, tag));
        zeroize_bytes(&mut tag);
    }
    zeroize_bytes(&mut target_256);

    ticket.r1_consumed = true;
    ticket.bound_quorum_hash = quorum_binding_hash(&pk_commit, ticket.slot_id, quorum, msg);
    ticket.self_z_share = z_share.clone();
    zeroize_bytes(&mut ticket.r_share_gf256);
    zeroize_bytes(&mut ticket.b0_share_gf256);
    ticket.r_share_gf256.clear();
    ticket.b0_share_gf256.clear();
    ticket.peer_provers.clear();

    Ok(ThresholdMqRound1Share {
        index: validator.index,
        slot_id: ticket.slot_id,
        z_share_gf256: z_share,
        peer_macs,
    })
}

pub fn aggregate_round1(
    pub_ticket: &ThresholdMqPublicTicket,
    shares: &[ThresholdMqRound1Share],
) -> Result<Vec<u8>, &'static str> {
    if shares.len() != pub_ticket.threshold as usize
        || pub_ticket.threshold < 2
        || pub_ticket.w_inv_gf16.len() != MQ_TINY_M * MQ_TINY_M
    {
        return Err("Insufficient Round 1 shares or malformed public ticket");
    }
    for &nib in &pub_ticket.w_inv_gf16 {
        if nib >= 16 {
            return Err("Non-canonical public ticket matrix nibble");
        }
    }
    let mut z_sum = vec![0u8; MQ_TINY_M];
    for (i, sh) in shares.iter().enumerate() {
        if sh.slot_id != pub_ticket.slot_id
            || sh.index == 0
            || sh.index > pub_ticket.total_validators
            || sh.z_share_gf256.len() != MQ_TINY_M
        {
            zeroize_bytes(&mut z_sum);
            return Err("Invalid Round 1 share");
        }
        for other in &shares[i + 1..] {
            if sh.index == other.index {
                zeroize_bytes(&mut z_sum);
                return Err("Duplicate Round 1 validator index");
            }
        }
        for r in 0..MQ_TINY_M {
            z_sum[r] ^= sh.z_share_gf256[r];
        }
    }

    let mut z_gf16 = vec![0u8; MQ_TINY_M];
    let mut all_in_gf16 = 0xFFu8;
    for r in 0..MQ_TINY_M {
        let (v, found) = gf256_to_gf16_mask_ct(z_sum[r]);
        z_gf16[r] = v;
        all_in_gf16 &= found;
    }
    if ct_barrier_u8(all_in_gf16) != 0xFF {
        zeroize_bytes(&mut z_sum);
        zeroize_bytes(&mut z_gf16);
        return Err("Byzantine Round 1 share outside GF(16) subfield");
    }
    let res = mat_vec_gf16(MQ_TINY_M, &pub_ticket.w_inv_gf16, &z_gf16);
    zeroize_bytes(&mut z_sum);
    zeroize_bytes(&mut z_gf16);
    Ok(res)
}

pub fn round2_partial_sign(
    validator: &ThresholdMqValidatorKey,
    ticket: &mut ThresholdMqSlotShare,
    pub_ticket: &ThresholdMqPublicTicket,
    quorum: &[u8],
    msg: &[u8],
    r1_shares: &[ThresholdMqRound1Share],
) -> Result<ThresholdMqRound2Share, &'static str> {
    if validator.index != ticket.index
        || ticket.slot_id != pub_ticket.slot_id
        || validator.threshold != pub_ticket.threshold
        || validator.total_validators != pub_ticket.total_validators
        || pub_ticket.w_inv_gf16.len() != MQ_TINY_M * MQ_TINY_M
        || validator.committee_pk.variant != MqVariant::Tiny240
        || MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &validator.committee_pk.to_bytes())
            .is_err()
    {
        return Err("Validator or public ticket mismatch");
    }
    for &nib in &pub_ticket.w_inv_gf16 {
        if nib >= 16 {
            return Err("Non-canonical public ticket matrix nibble");
        }
    }
    if !ticket.r1_consumed || ticket.r2_consumed {
        return Err("Invalid slot ticket state for Round 2");
    }
    if ticket.v_share_gf256.len() != MQ_TINY_K * MQ_TINY_V
        || validator.o_share_gf256.len() != MQ_TINY_V * MQ_TINY_O
        || ticket.self_z_share.len() != MQ_TINY_M
    {
        return Err("Malformed Round 2 validator or slot share");
    }
    if quorum.len() != validator.threshold as usize || r1_shares.len() != quorum.len() {
        return Err("Invalid Round 2 arguments");
    }
    let pk_commit = validator.committee_pk.compact_commitment();
    let expected_tkt = ticket_commitment(&pk_commit, pub_ticket);
    if !ct_eq(&expected_tkt, &ticket.ticket_commit) {
        return Err("Public ticket commitment mismatch in Round 2");
    }
    let qhash = quorum_binding_hash(&pk_commit, ticket.slot_id, quorum, msg);
    if !ct_eq(&qhash, &ticket.bound_quorum_hash) {
        return Err("Quorum or message mismatch between Round 1 and Round 2");
    }
    let lambda = lagrange_at_zero_gf256(validator.index, quorum)?;

    let mut seen_indices = Vec::with_capacity(quorum.len());
    for sh in r1_shares {
        if sh.slot_id != pub_ticket.slot_id
            || sh.index == 0
            || sh.index > validator.total_validators
            || sh.z_share_gf256.len() != MQ_TINY_M
            || !quorum.contains(&sh.index)
            || seen_indices.contains(&sh.index)
            || sh.peer_macs.len() != quorum.len() - 1
        {
            return Err("Invalid, duplicate, or out-of-quorum Round 1 share");
        }
        let mut seen_mac_peers = Vec::with_capacity(sh.peer_macs.len());
        for &(v_idx, _) in &sh.peer_macs {
            if v_idx == sh.index
                || !quorum.contains(&v_idx)
                || seen_mac_peers.contains(&v_idx)
            {
                return Err("Malformed or duplicate peer BDOZ MAC vector in Round 1 share");
            }
            seen_mac_peers.push(v_idx);
        }
        seen_indices.push(sh.index);
    }

    let target = hash_target_tiny(&validator.committee_pk, msg, &pub_ticket.salt);
    let mut target_256 = vec![0u8; MQ_TINY_M];
    for i in 0..MQ_TINY_M {
        target_256[i] = gf16_to_gf256_ct(target[i]);
    }

    let mut z_sum = vec![0u8; MQ_TINY_M];
    let mut mac_ok: u8 = 1;
    for sh in r1_shares {
        if sh.index == validator.index {
            mac_ok &= ct_eq(&sh.z_share_gf256, &ticket.self_z_share) as u8;
        } else {
            let ver = match ticket.peer_verifiers.iter().find(|v| v.prover_index == sh.index) {
                Some(v) => v,
                None => {
                    zeroize_bytes(&mut target_256);
                    zeroize_bytes(&mut z_sum);
                    return Err("Missing BDOZ peer verifier key");
                }
            };
            let claimed = match sh.peer_macs.iter().find(|(idx, _)| *idx == validator.index) {
                Some((_, tag)) => tag,
                None => {
                    zeroize_bytes(&mut target_256);
                    zeroize_bytes(&mut z_sum);
                    return Err("Missing peer BDOZ MAC tag for validator");
                }
            };
            let lambda_j = match lagrange_at_zero_gf256(sh.index, quorum) {
                Ok(l) => l,
                Err(e) => {
                    zeroize_bytes(&mut target_256);
                    zeroize_bytes(&mut z_sum);
                    return Err(e);
                }
            };
            let mut expected = compute_expected_bdoz_mac(
                &ver.delta_seed,
                &ver.pad_seed,
                &target_256,
                &sh.z_share_gf256,
                lambda_j,
            );
            mac_ok &= ct_eq(claimed, &expected) as u8;
            zeroize_bytes(&mut expected);
        }
        for r in 0..MQ_TINY_M {
            z_sum[r] ^= sh.z_share_gf256[r];
        }
    }
    zeroize_bytes(&mut target_256);
    if ct_barrier_u8(mac_ok) != 1 {
        zeroize_bytes(&mut z_sum);
        return Err("Byzantine Round 1 share failed 264-bit BDOZ linear MAC verification");
    }

    let mut z_gf16 = vec![0u8; MQ_TINY_M];
    let mut all_in_gf16 = 0xFFu8;
    for r in 0..MQ_TINY_M {
        let (v, found) = gf256_to_gf16_mask_ct(z_sum[r]);
        z_gf16[r] = v;
        all_in_gf16 &= found;
    }
    if ct_barrier_u8(all_in_gf16) != 0xFF {
        zeroize_bytes(&mut z_sum);
        zeroize_bytes(&mut z_gf16);
        return Err("Byzantine Round 1 share outside GF(16) subfield");
    }
    let mut y_sol_gf16 = mat_vec_gf16(MQ_TINY_M, &pub_ticket.w_inv_gf16, &z_gf16);
    zeroize_bytes(&mut z_sum);
    zeroize_bytes(&mut z_gf16);

    let mut y_256 = vec![0u8; MQ_TINY_K * MQ_TINY_O];
    for i in 0..y_256.len() {
        y_256[i] = gf16_to_gf256_ct(y_sol_gf16[i]);
    }
    zeroize_bytes(&mut y_sol_gf16);

    let mut mask_seed = fresh_mask_seed(
        b"BASTION-THRMQ-DPA-R2-v18",
        &validator.o_share_gf256,
        &qhash,
    );
    let mut o_share1 = vec![0u8; MQ_TINY_V * MQ_TINY_O];
    bastion_xof_chunks(b"BASTION-THRMQ-DPA-OMASK-v18", &[&mask_seed], &mut o_share1);
    let mut v_mask = vec![0u8; MQ_TINY_K * MQ_TINY_V];
    bastion_xof_chunks(b"BASTION-THRMQ-DPA-VMASK-v18", &[&mask_seed], &mut v_mask);
    zeroize_bytes(&mut mask_seed);
    let mut o_share0 = vec![0u8; MQ_TINY_V * MQ_TINY_O];
    for idx in 0..(MQ_TINY_V * MQ_TINY_O) {
        o_share0[idx] = validator.o_share_gf256[idx] ^ o_share1[idx];
    }

    let mut u_share = vec![0u8; MQ_TINY_K * MQ_TINY_V];
    for i in 0..MQ_TINY_K {
        let base_u = i * MQ_TINY_V;
        let base_y = i * MQ_TINY_O;
        for r in 0..MQ_TINY_V {
            let vm = v_mask[base_u + r];
            let mut acc0 = ticket.v_share_gf256[base_u + r] ^ vm;
            let mut acc1 = vm;
            let o0_row = &o_share0[r * MQ_TINY_O..(r + 1) * MQ_TINY_O];
            let o1_row = &o_share1[r * MQ_TINY_O..(r + 1) * MQ_TINY_O];
            for b in 0..MQ_TINY_O {
                let yb = y_256[base_y + b];
                acc0 ^= gf256_mul_ct(o0_row[b], yb);
                acc1 ^= gf256_mul_ct(o1_row[b], yb);
            }
            u_share[base_u + r] = gf256_mul_ct(acc0 ^ acc1, lambda);
        }
    }
    zeroize_bytes(&mut o_share0);
    zeroize_bytes(&mut o_share1);
    zeroize_bytes(&mut v_mask);
    zeroize_bytes(&mut y_256);

    ticket.r2_consumed = true;
    zeroize_bytes(&mut ticket.v_share_gf256);
    zeroize_bytes(&mut ticket.self_z_share);
    zeroize_bytes(&mut ticket.bound_quorum_hash);
    ticket.v_share_gf256.clear();
    ticket.self_z_share.clear();
    ticket.peer_verifiers.clear();

    Ok(ThresholdMqRound2Share {
        index: validator.index,
        slot_id: ticket.slot_id,
        u_share_gf256: u_share,
    })
}

#[inline(never)]
pub fn bdoz_mac_verify_for_audit(
    delta_seed: &[u8; 64],
    pad_seed: &[u8; 64],
    target_256: &[u8],
    z_share: &[u8],
    claimed: &[u8; BDOZ_MAC_BYTES],
    lambda_j: u8,
) -> bool {
    let mut expected = compute_expected_bdoz_mac(delta_seed, pad_seed, target_256, z_share, lambda_j);
    let ok = ct_eq(claimed, &expected);
    zeroize_bytes(&mut expected);
    ok
}

#[inline(never)]
pub fn round2_dpa_mul_for_audit(
    o_share_gf256: &[u8],
    v_share_gf256: &[u8],
    y_sol_gf16: &[u8],
    lambda: u8,
) -> Vec<u8> {
    let mut y_256 = vec![0u8; MQ_TINY_K * MQ_TINY_O];
    for i in 0..y_256.len() {
        y_256[i] = gf16_to_gf256_ct(y_sol_gf16[i]);
    }
    let mut mask_seed = fresh_mask_seed(b"BASTION-THRMQ-DPA-AUDIT-v18", o_share_gf256, y_sol_gf16);
    let mut o_share1 = vec![0u8; MQ_TINY_V * MQ_TINY_O];
    bastion_xof_chunks(b"BASTION-THRMQ-DPA-OMASK-v18", &[&mask_seed], &mut o_share1);
    let mut v_mask = vec![0u8; MQ_TINY_K * MQ_TINY_V];
    bastion_xof_chunks(b"BASTION-THRMQ-DPA-VMASK-v18", &[&mask_seed], &mut v_mask);
    zeroize_bytes(&mut mask_seed);
    let mut o_share0 = vec![0u8; MQ_TINY_V * MQ_TINY_O];
    for idx in 0..(MQ_TINY_V * MQ_TINY_O) {
        o_share0[idx] = o_share_gf256[idx] ^ o_share1[idx];
    }
    let mut u_share = vec![0u8; MQ_TINY_K * MQ_TINY_V];
    for i in 0..MQ_TINY_K {
        let base_u = i * MQ_TINY_V;
        let base_y = i * MQ_TINY_O;
        for r in 0..MQ_TINY_V {
            let vm = v_mask[base_u + r];
            let mut acc0 = v_share_gf256[base_u + r] ^ vm;
            let mut acc1 = vm;
            let o0_row = &o_share0[r * MQ_TINY_O..(r + 1) * MQ_TINY_O];
            let o1_row = &o_share1[r * MQ_TINY_O..(r + 1) * MQ_TINY_O];
            for b in 0..MQ_TINY_O {
                let yb = y_256[base_y + b];
                acc0 ^= gf256_mul_ct(o0_row[b], yb);
                acc1 ^= gf256_mul_ct(o1_row[b], yb);
            }
            u_share[base_u + r] = gf256_mul_ct(acc0 ^ acc1, lambda);
        }
    }
    zeroize_bytes(&mut o_share0);
    zeroize_bytes(&mut o_share1);
    zeroize_bytes(&mut v_mask);
    zeroize_bytes(&mut y_256);
    u_share
}

pub fn aggregate_round2_to_signature(
    committee_pk: &MqPublicKey,
    pub_ticket: &ThresholdMqPublicTicket,
    msg: &[u8],
    y_sol_gf16: &[u8],
    shares: &[ThresholdMqRound2Share],
) -> Result<Vec<u8>, &'static str> {
    if committee_pk.variant != MqVariant::Tiny240
        || MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &committee_pk.to_bytes()).is_err()
    {
        return Err("Committee public key must be valid BastionMQ-512-Tiny");
    }
    if shares.len() != pub_ticket.threshold as usize
        || pub_ticket.threshold < 2
        || y_sol_gf16.len() != MQ_TINY_K * MQ_TINY_O
    {
        return Err("Invalid Round 2 aggregation inputs");
    }
    for &nib in y_sol_gf16 {
        if nib >= 16 {
            return Err("Non-canonical oil vector nibble");
        }
    }
    let u_len = MQ_TINY_K * MQ_TINY_V;
    let mut u_sum = vec![0u8; u_len];
    for (i, sh) in shares.iter().enumerate() {
        if sh.slot_id != pub_ticket.slot_id
            || sh.index == 0
            || sh.index > pub_ticket.total_validators
            || sh.u_share_gf256.len() != u_len
        {
            zeroize_bytes(&mut u_sum);
            return Err("Invalid Round 2 share");
        }
        for other in &shares[i + 1..] {
            if sh.index == other.index {
                zeroize_bytes(&mut u_sum);
                return Err("Duplicate Round 2 validator index");
            }
        }
        for idx in 0..u_len {
            u_sum[idx] ^= sh.u_share_gf256[idx];
        }
    }

    let mut u_gf16 = vec![0u8; u_len];
    let mut all_in_gf16 = 0xFFu8;
    for idx in 0..u_len {
        let (v, found) = gf256_to_gf16_mask_ct(u_sum[idx]);
        u_gf16[idx] = v;
        all_in_gf16 &= found;
    }
    if ct_barrier_u8(all_in_gf16) != 0xFF {
        zeroize_bytes(&mut u_sum);
        zeroize_bytes(&mut u_gf16);
        return Err("Byzantine Round 2 share outside GF(16) subfield");
    }

    let mut s_nibs = vec![0u8; MQ_TINY_K * MQ_TINY_N];
    for i in 0..MQ_TINY_K {
        let base_s = i * MQ_TINY_N;
        let base_u = i * MQ_TINY_V;
        let base_y = i * MQ_TINY_O;
        s_nibs[base_s..base_s + MQ_TINY_V].copy_from_slice(&u_gf16[base_u..base_u + MQ_TINY_V]);
        s_nibs[base_s + MQ_TINY_V..base_s + MQ_TINY_N].copy_from_slice(&y_sol_gf16[base_y..base_y + MQ_TINY_O]);
    }

    let mut sig = Vec::with_capacity(MQ_TINY_SIG_BYTES);
    sig.extend_from_slice(&pub_ticket.salt);
    for idx in 0..((MQ_TINY_K * MQ_TINY_N) / 2) {
        sig.push((s_nibs[2 * idx] & 0x0F) | ((s_nibs[2 * idx + 1] & 0x0F) << 4));
    }
    zeroize_bytes(&mut u_sum);
    zeroize_bytes(&mut u_gf16);
    zeroize_bytes(&mut s_nibs);

    if ct_barrier_u8(mq_sig::verify(committee_pk, msg, &sig) as u8) != 1 {
        zeroize_bytes(&mut sig);
        return Err("Aggregated threshold signature failed Whipped-UOV verification");
    }
    Ok(sig)
}

#[derive(Clone)]
pub struct AdditiveMqValidatorKey {
    pub index: u32,
    pub total_validators: u32,
    pub committee_pk: MqPublicKey,
    o_share_gf16: Vec<u8>,
}

impl Drop for AdditiveMqValidatorKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.o_share_gf16);
    }
}

impl core::fmt::Debug for AdditiveMqValidatorKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "AdditiveMqValidatorKey(index={}, total={}, [REDACTED])",
            self.index, self.total_validators
        )
    }
}

pub struct AdditiveMqSlotShare {
    pub index: u32,
    pub slot_id: u64,
    r1_consumed: bool,
    r2_consumed: bool,
    ticket_commit: [u8; 64],
    r_share_gf16: Vec<u8>,
    b0_share_gf16: Vec<u8>,
    v_share_gf16: Vec<u8>,
}

impl Drop for AdditiveMqSlotShare {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.ticket_commit);
        zeroize_bytes(&mut self.r_share_gf16);
        zeroize_bytes(&mut self.b0_share_gf16);
        zeroize_bytes(&mut self.v_share_gf16);
    }
}

impl core::fmt::Debug for AdditiveMqSlotShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "AdditiveMqSlotShare(index={}, slot={}, [REDACTED])",
            self.index, self.slot_id
        )
    }
}

fn additive_split_gf16(secret_gf16: &[u8], n: usize, drbg: &mut BastionDrbg) -> Vec<Vec<u8>> {
    let len = secret_gf16.len();
    let mut shares = Vec::with_capacity(n);
    let mut last = secret_gf16.to_vec();
    let mut raw = vec![0u8; (len + 1) / 2];
    for _ in 0..(n - 1) {
        drbg.fill_bytes(&mut raw);
        let mut sh = vec![0u8; len];
        for i in 0..len {
            let b = raw[i >> 1];
            let nib = if i & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
            sh[i] = nib;
            last[i] ^= nib;
        }
        shares.push(sh);
    }
    zeroize_bytes(&mut raw);
    shares.push(last);
    shares
}

pub fn deal_additive_committee_from_seed(
    total_validators: u32,
    mut keygen_seed: [u8; 64],
    mut share_seed: [u8; 64],
) -> Result<(MqPublicKey, MqSecretKey, Vec<AdditiveMqValidatorKey>), &'static str> {
    if total_validators < 2 || total_validators > 100_000 {
        zeroize_bytes(&mut keygen_seed);
        zeroize_bytes(&mut share_seed);
        return Err("Invalid additive committee size");
    }
    let (pk, sk) = mq_sig::keygen_tiny_from_seed(keygen_seed);
    zeroize_bytes(&mut keygen_seed);
    let mut drbg = BastionDrbg::from_seed(share_seed);
    zeroize_bytes(&mut share_seed);

    let o_shares = additive_split_gf16(o_mat_ref(&sk), total_validators as usize, &mut drbg);
    let mut validators = Vec::with_capacity(total_validators as usize);
    for (idx, o_sh) in o_shares.into_iter().enumerate() {
        validators.push(AdditiveMqValidatorKey {
            index: idx as u32,
            total_validators,
            committee_pk: pk.clone(),
            o_share_gf16: o_sh,
        });
    }
    Ok((pk, sk, validators))
}

pub fn preprocess_additive_slot_from_seed(
    sk: &MqSecretKey,
    total_validators: u32,
    slot_id: u64,
    mut seed: [u8; 64],
) -> Result<(ThresholdMqPublicTicket, Vec<AdditiveMqSlotShare>), &'static str> {
    if sk.variant != MqVariant::Tiny240
        || sk.pk.variant != MqVariant::Tiny240
        || sk.l_mat.len() != MQ_TINY_V * MQ_TINY_O
        || MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &sk.pk.to_bytes()).is_err()
        || total_validators < 2
        || total_validators > 100_000
    {
        zeroize_bytes(&mut seed);
        return Err("Invalid additive slot parameters");
    }
    let m = MQ_TINY_M;
    let v_len = MQ_TINY_K * MQ_TINY_V;
    let slot_bytes = slot_id.to_le_bytes();
    let salt = bastion_hash_512_chunks(b"BASTION-ADDMQ-SLOT-SALT-v17", &[&seed, &slot_bytes]);
    let mut drbg_seed = bastion_hash_512_chunks(
        b"BASTION-ADDMQ-SLOT-DRBG-v17",
        &[&seed, &slot_bytes],
    );
    let mut drbg = BastionDrbg::from_seed(drbg_seed);
    zeroize_bytes(&mut drbg_seed);
    zeroize_bytes(&mut seed);

    let mut attempt = 0u32;
    loop {
        let mut raw_v = vec![0u8; (v_len + 1) / 2];
        let mut raw_r = vec![0u8; (m * m + 1) / 2];
        drbg.fill_bytes(&mut raw_v);
        drbg.fill_bytes(&mut raw_r);

        let mut v_vecs = vec![0u8; v_len];
        for i in 0..v_len {
            let b = raw_v[i >> 1];
            v_vecs[i] = if i & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
        }
        let mut r_mat = vec![0u8; m * m];
        for i in 0..(m * m) {
            let b = raw_r[i >> 1];
            r_mat[i] = if i & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
        }
        zeroize_bytes(&mut raw_v);
        zeroize_bytes(&mut raw_r);

        let (mut y_v, mut mat_a) = compute_vinegar_system_tiny(sk, &v_vecs);
        let mut w_mat = mat_mul_gf16(m, &r_mat, &mat_a);
        if let Some(w_inv) = invert_matrix_gf16_ct(m, &w_mat) {
            let mut b0 = mat_vec_gf16(m, &r_mat, &y_v);
            let n = total_validators as usize;
            let r_shares = additive_split_gf16(&r_mat, n, &mut drbg);
            let b0_shares = additive_split_gf16(&b0, n, &mut drbg);
            let v_shares = additive_split_gf16(&v_vecs, n, &mut drbg);

            zeroize_bytes(&mut v_vecs);
            zeroize_bytes(&mut r_mat);
            zeroize_bytes(&mut y_v);
            zeroize_bytes(&mut mat_a);
            zeroize_bytes(&mut w_mat);
            zeroize_bytes(&mut b0);

            let pub_ticket = ThresholdMqPublicTicket {
                slot_id,
                threshold: 0,
                total_validators: 0,
                salt,
                w_inv_gf16: w_inv,
            };
            let pk_commit = sk.pk.compact_commitment();
            let tkt_commit = ticket_commitment(&pk_commit, &pub_ticket);
            let mut slot_shares = Vec::with_capacity(n);
            for ((idx, r_sh), (b0_sh, v_sh)) in r_shares
                .into_iter()
                .enumerate()
                .zip(b0_shares.into_iter().zip(v_shares.into_iter()))
            {
                slot_shares.push(AdditiveMqSlotShare {
                    index: idx as u32,
                    slot_id,
                    r1_consumed: false,
                    r2_consumed: false,
                    ticket_commit: tkt_commit,
                    r_share_gf16: r_sh,
                    b0_share_gf16: b0_sh,
                    v_share_gf16: v_sh,
                });
            }
            return Ok((pub_ticket, slot_shares));
        }

        zeroize_bytes(&mut v_vecs);
        zeroize_bytes(&mut r_mat);
        zeroize_bytes(&mut y_v);
        zeroize_bytes(&mut mat_a);
        zeroize_bytes(&mut w_mat);
        attempt = attempt.wrapping_add(1);
        if attempt >= 1024 {
            return Err("Failed to sample invertible additive slot ticket");
        }
    }
}

pub fn additive_sign_committee(
    validators: &[AdditiveMqValidatorKey],
    tickets: &mut [AdditiveMqSlotShare],
    pub_ticket: &ThresholdMqPublicTicket,
    msg: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if validators.len() < 2
        || validators.len() != tickets.len()
        || validators.len() != validators[0].total_validators as usize
        || pub_ticket.w_inv_gf16.len() != MQ_TINY_M * MQ_TINY_M
    {
        return Err("Validator and slot ticket count mismatch");
    }
    let pk = &validators[0].committee_pk;
    if pk.variant != MqVariant::Tiny240
        || MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &pk.to_bytes()).is_err()
    {
        return Err("Additive committee public key must be valid BastionMQ-512-Tiny");
    }
    for &nib in &pub_ticket.w_inv_gf16 {
        if nib >= 16 {
            return Err("Non-canonical public ticket matrix nibble");
        }
    }
    let pk_commit = pk.compact_commitment();
    let expected_tkt = ticket_commitment(&pk_commit, pub_ticket);
    let mut seen = vec![false; validators.len()];
    let mut bad_nibble_hi: u8 = 0;
    for (val, tkt) in validators.iter().zip(tickets.iter()) {
        if val.total_validators != validators[0].total_validators
            || (val.index as usize) >= validators.len()
            || seen[val.index as usize]
            || val.index != tkt.index
            || tkt.slot_id != pub_ticket.slot_id
            || !ct_eq(&expected_tkt, &tkt.ticket_commit)
            || tkt.r1_consumed
            || tkt.r2_consumed
            || val.o_share_gf16.len() != MQ_TINY_V * MQ_TINY_O
            || tkt.r_share_gf16.len() != MQ_TINY_M * MQ_TINY_M
            || tkt.b0_share_gf16.len() != MQ_TINY_M
            || tkt.v_share_gf16.len() != MQ_TINY_K * MQ_TINY_V
            || !ct_eq(&val.committee_pk.compact_commitment(), &pk_commit)
        {
            return Err("Invalid, duplicate, or mismatched additive committee share");
        }
        for &x in &val.o_share_gf16 {
            bad_nibble_hi |= x & 0xF0;
        }
        for &x in &tkt.r_share_gf16 {
            bad_nibble_hi |= x & 0xF0;
        }
        for &x in &tkt.b0_share_gf16 {
            bad_nibble_hi |= x & 0xF0;
        }
        for &x in &tkt.v_share_gf16 {
            bad_nibble_hi |= x & 0xF0;
        }
        seen[val.index as usize] = true;
    }
    if ct_barrier_u8(bad_nibble_hi) != 0 {
        return Err("Non-canonical GF(16) secret share nibble in additive committee");
    }
    let target = hash_target_tiny(pk, msg, &pub_ticket.salt);
    let mut z_sum = vec![0u8; MQ_TINY_M];

    for (_val, tkt) in validators.iter().zip(tickets.iter_mut()) {
        for r in 0..MQ_TINY_M {
            let r_row = &tkt.r_share_gf16[r * MQ_TINY_M..(r + 1) * MQ_TINY_M];
            let mut acc = tkt.b0_share_gf16[r];
            for c in 0..MQ_TINY_M {
                acc ^= gf16_mul_ct(r_row[c], target[c]);
            }
            z_sum[r] ^= acc;
        }
        tkt.r1_consumed = true;
        zeroize_bytes(&mut tkt.r_share_gf16);
        zeroize_bytes(&mut tkt.b0_share_gf16);
        tkt.r_share_gf16.clear();
        tkt.b0_share_gf16.clear();
    }

    let mut y_sol = mat_vec_gf16(MQ_TINY_M, &pub_ticket.w_inv_gf16, &z_sum);
    zeroize_bytes(&mut z_sum);
    let mut u_sum = vec![0u8; MQ_TINY_K * MQ_TINY_V];

    for (val, tkt) in validators.iter().zip(tickets.iter_mut()) {
        let mut mask_seed = fresh_mask_seed(
            b"BASTION-ADDMQ-DPA-R2-v18",
            &val.o_share_gf16,
            &pub_ticket.salt,
        );
        let mut raw_omask = vec![0u8; (MQ_TINY_V * MQ_TINY_O + 1) / 2];
        bastion_xof_chunks(b"BASTION-ADDMQ-DPA-OMASK-v18", &[&mask_seed], &mut raw_omask);
        let mut raw_vmask = vec![0u8; (MQ_TINY_K * MQ_TINY_V + 1) / 2];
        bastion_xof_chunks(b"BASTION-ADDMQ-DPA-VMASK-v18", &[&mask_seed], &mut raw_vmask);
        zeroize_bytes(&mut mask_seed);
        let mut o_share0 = vec![0u8; MQ_TINY_V * MQ_TINY_O];
        let mut o_share1 = vec![0u8; MQ_TINY_V * MQ_TINY_O];
        for idx in 0..(MQ_TINY_V * MQ_TINY_O) {
            let b = raw_omask[idx >> 1];
            let m_nib = if idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
            o_share0[idx] = val.o_share_gf16[idx] ^ m_nib;
            o_share1[idx] = m_nib;
        }
        zeroize_bytes(&mut raw_omask);
        for i in 0..MQ_TINY_K {
            let base_u = i * MQ_TINY_V;
            let base_y = i * MQ_TINY_O;
            for r in 0..MQ_TINY_V {
                let v_idx = base_u + r;
                let vb = raw_vmask[v_idx >> 1];
                let vm = if v_idx & 1 == 0 { vb & 0x0F } else { (vb >> 4) & 0x0F };
                let mut acc0 = tkt.v_share_gf16[v_idx] ^ vm;
                let mut acc1 = vm;
                let o0_row = &o_share0[r * MQ_TINY_O..(r + 1) * MQ_TINY_O];
                let o1_row = &o_share1[r * MQ_TINY_O..(r + 1) * MQ_TINY_O];
                for b in 0..MQ_TINY_O {
                    let yb = y_sol[base_y + b];
                    acc0 ^= gf16_mul_ct(o0_row[b], yb);
                    acc1 ^= gf16_mul_ct(o1_row[b], yb);
                }
                u_sum[v_idx] ^= acc0 ^ acc1;
            }
        }
        zeroize_bytes(&mut raw_vmask);
        zeroize_bytes(&mut o_share0);
        zeroize_bytes(&mut o_share1);
        tkt.r2_consumed = true;
        zeroize_bytes(&mut tkt.v_share_gf16);
        tkt.v_share_gf16.clear();
    }

    let mut s_nibs = vec![0u8; MQ_TINY_K * MQ_TINY_N];
    for i in 0..MQ_TINY_K {
        let base_s = i * MQ_TINY_N;
        let base_u = i * MQ_TINY_V;
        let base_y = i * MQ_TINY_O;
        s_nibs[base_s..base_s + MQ_TINY_V].copy_from_slice(&u_sum[base_u..base_u + MQ_TINY_V]);
        s_nibs[base_s + MQ_TINY_V..base_s + MQ_TINY_N].copy_from_slice(&y_sol[base_y..base_y + MQ_TINY_O]);
    }
    zeroize_bytes(&mut y_sol);
    zeroize_bytes(&mut u_sum);

    let mut sig = Vec::with_capacity(MQ_TINY_SIG_BYTES);
    sig.extend_from_slice(&pub_ticket.salt);
    for idx in 0..((MQ_TINY_K * MQ_TINY_N) / 2) {
        sig.push((s_nibs[2 * idx] & 0x0F) | ((s_nibs[2 * idx + 1] & 0x0F) << 4));
    }
    zeroize_bytes(&mut s_nibs);

    if ct_barrier_u8(mq_sig::verify(pk, msg, &sig) as u8) != 1 {
        zeroize_bytes(&mut sig);
        return Err("Aggregated additive committee signature failed verification");
    }
    Ok(sig)
}

fn derive_block_signer_salt(block_salt: &[u8; 64], pk: &MqPublicKey, msg: &[u8]) -> [u8; 64] {
    let pk_commit = pk.compact_commitment();
    bastion_hash_512_chunks(
        b"BASTION-MQ-BLOCK-SALT-v17",
        &[block_salt, &pk_commit, msg],
    )
}

#[derive(Clone)]
pub struct BlockBatchSignature {
    pub block_salt: [u8; 64],
    pub entries: Vec<[u8; BATCH_MQ_ENTRY_BYTES]>,
}

impl BlockBatchSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BATCH_MQ_HEADER_BYTES + self.entries.len() * BATCH_MQ_ENTRY_BYTES);
        out.extend_from_slice(&self.block_salt);
        for e in &self.entries {
            out.extend_from_slice(e);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < BATCH_MQ_HEADER_BYTES + BATCH_MQ_ENTRY_BYTES {
            return Err("Block batch signature too short");
        }
        let body = bytes.len() - BATCH_MQ_HEADER_BYTES;
        if body % BATCH_MQ_ENTRY_BYTES != 0 {
            return Err("Invalid block batch signature length");
        }
        let mut block_salt = [0u8; 64];
        block_salt.copy_from_slice(&bytes[..64]);
        let count = body / BATCH_MQ_ENTRY_BYTES;
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let mut e = [0u8; BATCH_MQ_ENTRY_BYTES];
            let start = 64 + i * BATCH_MQ_ENTRY_BYTES;
            e.copy_from_slice(&bytes[start..start + BATCH_MQ_ENTRY_BYTES]);
            entries.push(e);
        }
        Ok(Self { block_salt, entries })
    }
}

pub fn sign_block_batch_entry(
    sk: &MqSecretKey,
    block_salt: &[u8; 64],
    msg: &[u8],
) -> Result<[u8; BATCH_MQ_ENTRY_BYTES], &'static str> {
    if sk.variant != MqVariant::Tiny240
        || sk.pk.variant != MqVariant::Tiny240
        || sk.o_mat.len() != MQ_TINY_V * MQ_TINY_O
        || sk.l_mat.len() != MQ_TINY_V * MQ_TINY_O
        || MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &sk.pk.to_bytes()).is_err()
    {
        return Err("Block batch compression requires valid BastionMQ-512-Tiny secret key");
    }
    let signer_salt = derive_block_signer_salt(block_salt, &sk.pk, msg);
    let full_sig = sign_with_salt_tiny(sk, msg, signer_salt);
    let mut entry = [0u8; BATCH_MQ_ENTRY_BYTES];
    entry.copy_from_slice(&full_sig[64..]);
    Ok(entry)
}

pub fn verify_block_batch(
    pks: &[&MqPublicKey],
    msg: &[u8],
    batch: &BlockBatchSignature,
) -> bool {
    if pks.is_empty() || pks.len() != batch.entries.len() {
        return false;
    }
    let mut commits: Vec<[u8; 64]> = Vec::with_capacity(pks.len());
    for pk in pks {
        if pk.variant != MqVariant::Tiny240
            || MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &pk.to_bytes()).is_err()
        {
            return false;
        }
        commits.push(pk.compact_commitment());
    }
    commits.sort_unstable();
    if commits.windows(2).any(|w| w[0] == w[1]) {
        return false;
    }
    let mut all_ok: u8 = 1;
    let mut full_sig = vec![0u8; MQ_TINY_SIG_BYTES];
    for (pk, entry) in pks.iter().zip(batch.entries.iter()) {
        let signer_salt = derive_block_signer_salt(&batch.block_salt, pk, msg);
        full_sig[..64].copy_from_slice(&signer_salt);
        full_sig[64..].copy_from_slice(entry);
        all_ok &= mq_sig::verify(pk, msg, &full_sig) as u8;
    }
    ct_barrier_u8(all_ok) == 1
}

#[derive(Clone)]
pub struct UltraBlockBatchSignature {
    pub block_salt: [u8; 64],
    pub entries: Vec<[u8; BATCH_MQ_ULTRA_ENTRY_BYTES]>,
}

impl UltraBlockBatchSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(BATCH_MQ_HEADER_BYTES + self.entries.len() * BATCH_MQ_ULTRA_ENTRY_BYTES);
        out.extend_from_slice(&self.block_salt);
        for e in &self.entries {
            out.extend_from_slice(e);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < BATCH_MQ_HEADER_BYTES + BATCH_MQ_ULTRA_ENTRY_BYTES {
            return Err("Ultra block batch signature too short");
        }
        let body = bytes.len() - BATCH_MQ_HEADER_BYTES;
        if body % BATCH_MQ_ULTRA_ENTRY_BYTES != 0 {
            return Err("Invalid ultra block batch signature length");
        }
        let mut block_salt = [0u8; 64];
        block_salt.copy_from_slice(&bytes[..64]);
        let count = body / BATCH_MQ_ULTRA_ENTRY_BYTES;
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let mut e = [0u8; BATCH_MQ_ULTRA_ENTRY_BYTES];
            let start = 64 + i * BATCH_MQ_ULTRA_ENTRY_BYTES;
            e.copy_from_slice(&bytes[start..start + BATCH_MQ_ULTRA_ENTRY_BYTES]);
            entries.push(e);
        }
        Ok(Self { block_salt, entries })
    }
}

pub fn sign_block_batch_ultra_entry(
    sk: &MqSecretKey,
    block_salt: &[u8; 64],
    msg: &[u8],
) -> Result<[u8; BATCH_MQ_ULTRA_ENTRY_BYTES], &'static str> {
    if sk.variant != MqVariant::Ultra368
        || sk.pk.variant != MqVariant::Ultra368
        || sk.o_mat.len() != mq_sig::MQ_ULTRA_V * mq_sig::MQ_ULTRA_O
        || sk.l_mat.len() != mq_sig::MQ_ULTRA_V * mq_sig::MQ_ULTRA_O
        || MqPublicKey::from_bytes_variant(MqVariant::Ultra368, &sk.pk.to_bytes()).is_err()
    {
        return Err("Ultra block batch compression requires valid BastionMQ-512-Ultra secret key");
    }
    let signer_salt = derive_block_signer_salt(block_salt, &sk.pk, msg);
    let full_sig = sign_with_salt_ultra(sk, msg, signer_salt);
    let mut entry = [0u8; BATCH_MQ_ULTRA_ENTRY_BYTES];
    entry.copy_from_slice(&full_sig[64..]);
    Ok(entry)
}

pub fn verify_block_batch_ultra(
    pks: &[&MqPublicKey],
    msg: &[u8],
    batch: &UltraBlockBatchSignature,
) -> bool {
    if pks.is_empty() || pks.len() != batch.entries.len() {
        return false;
    }
    let mut commits: Vec<[u8; 64]> = Vec::with_capacity(pks.len());
    for pk in pks {
        if pk.variant != MqVariant::Ultra368
            || MqPublicKey::from_bytes_variant(MqVariant::Ultra368, &pk.to_bytes()).is_err()
        {
            return false;
        }
        commits.push(pk.compact_commitment());
    }
    commits.sort_unstable();
    if commits.windows(2).any(|w| w[0] == w[1]) {
        return false;
    }
    let mut all_ok: u8 = 1;
    let mut full_sig = vec![0u8; MQ_ULTRA_SIG_BYTES];
    for (pk, entry) in pks.iter().zip(batch.entries.iter()) {
        let signer_salt = derive_block_signer_salt(&batch.block_salt, pk, msg);
        full_sig[..64].copy_from_slice(&signer_salt);
        full_sig[64..].copy_from_slice(entry);
        all_ok &= mq_sig::verify(pk, msg, &full_sig) as u8;
    }
    ct_barrier_u8(all_ok) == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn additive_committee_rejects_corrupted_secret_upper_nibbles() {
        let (pk, sk, vals) = deal_additive_committee_from_seed(3, [0xA1u8; 64], [0xA2u8; 64]).unwrap();

        let (pub1, mut t1) = preprocess_additive_slot_from_seed(&sk, 3, 17, [0xA3u8; 64]).unwrap();
        let mut bad_o = vals.clone();
        bad_o[0].o_share_gf16[0] |= 0x10;
        assert!(additive_sign_committee(&bad_o, &mut t1, &pub1, b"nibble-o").is_err());

        let (pub2, mut t2) = preprocess_additive_slot_from_seed(&sk, 3, 18, [0xA4u8; 64]).unwrap();
        let r_last = t2[1].r_share_gf16.len() - 1;
        t2[1].r_share_gf16[r_last] |= 0x20;
        assert!(additive_sign_committee(&vals, &mut t2, &pub2, b"nibble-r").is_err());

        let (pub3, mut t3) = preprocess_additive_slot_from_seed(&sk, 3, 19, [0xA5u8; 64]).unwrap();
        t3[2].b0_share_gf16[0] |= 0x40;
        assert!(additive_sign_committee(&vals, &mut t3, &pub3, b"nibble-b0").is_err());

        let (pub4, mut t4) = preprocess_additive_slot_from_seed(&sk, 3, 20, [0xA6u8; 64]).unwrap();
        let v_last = t4[0].v_share_gf16.len() - 1;
        t4[0].v_share_gf16[v_last] |= 0x80;
        assert!(additive_sign_committee(&vals, &mut t4, &pub4, b"nibble-v").is_err());

        let (pub_ok, mut t_ok) = preprocess_additive_slot_from_seed(&sk, 3, 21, [0xA7u8; 64]).unwrap();
        let sig = additive_sign_committee(&vals, &mut t_ok, &pub_ok, b"nibble-ok").unwrap();
        assert!(mq_sig::verify(&pk, b"nibble-ok", &sig));
    }
}
