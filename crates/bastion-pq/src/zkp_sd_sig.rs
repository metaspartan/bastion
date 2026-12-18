use crate::ct::{
    ct_barrier_u8, ct_eq, ct_eq_mask_usize, ct_lt_mask_usize, ct_mod_u32, ct_nonzero_mask_u8,
    gf256_mul_ct, thread_chunk_pow2, zeroize_bytes, zeroize_usize,
};
use crate::hash::{bastion_hash_512_chunks, bastion_tweak_512, bastion_xof_chunks};
use std::sync::OnceLock;

pub const ZKP_BLOCKS: usize = 4;
pub const ZKP_BLOCK_N: usize = 252;
pub const ZKP_BLOCK_W: usize = 105;
pub const ZKP_N: usize = ZKP_BLOCKS * ZKP_BLOCK_N;
pub const ZKP_K: usize = 463;
pub const ZKP_M: usize = ZKP_N - ZKP_K;
pub const ZKP_W: usize = ZKP_BLOCKS * ZKP_BLOCK_W;

pub const ZKP_GGM_DEPTH: usize = 16;
pub const ZKP_PARTIES: usize = 1 << ZKP_GGM_DEPTH;
pub const ZKP_TREES: usize = 31;
pub const ZKP_GRIND_BITS: usize = 20;
pub const ZKP_DELTA_BITS: usize = ZKP_TREES * ZKP_GGM_DEPTH;
pub const F264_BYTES: usize = 33;
pub const F496_BYTES: usize = 62;
pub const F512_BYTES: usize = 64;

pub const ZKP_Q256_GGM_DEPTH: usize = 16;
pub const ZKP_Q256_PARTIES: usize = 1 << ZKP_Q256_GGM_DEPTH;
pub const ZKP_Q256_TREES: usize = 31;
pub const ZKP_Q256_GRIND_BITS: usize = 20;
pub const ZKP_Q256_DELTA_BITS: usize = ZKP_Q256_TREES * ZKP_Q256_GGM_DEPTH;
pub const F520_BYTES: usize = 65;

pub const ZKP_PK_BYTES: usize = 64 + ZKP_M;
pub const ZKP_WITNESS_BYTES: usize = ZKP_K + ZKP_W;
pub const ZKP_VOLE_BYTES: usize = ZKP_WITNESS_BYTES + F512_BYTES;
pub const ZKP_SIG_BYTES: usize = 136
    + F512_BYTES
    + ZKP_WITNESS_BYTES
    + (ZKP_TREES - 1) * ZKP_VOLE_BYTES
    + ZKP_TREES * (ZKP_GGM_DEPTH * 64 + 64);

pub const ZKP_Q256_VOLE_BYTES: usize = ZKP_WITNESS_BYTES + F512_BYTES;
pub const ZKP_Q256_SIG_BYTES: usize = ZKP_SIG_BYTES;

pub type F264 = [u8; F264_BYTES];
pub type F496 = [u8; F496_BYTES];
pub type F512 = [u8; F512_BYTES];
pub type F520 = [u8; F520_BYTES];

trait ExtField: Copy + Send + Sync {
    const BYTES: usize;
    fn zero() -> Self;
    fn as_slice(&self) -> &[u8];
    fn as_mut_slice(&mut self) -> &mut [u8];
    fn xor_inplace(&mut self, other: &Self);
    fn xor_mul_f8(&mut self, other: &Self, scalar: u8);
    fn mul_f8(&self, scalar: u8) -> Self;
    fn mul(&self, other: &Self) -> Self;
    fn mul_y(&self) -> Self;
}

#[inline]
fn gf256_xtime(a: u8) -> u8 {
    let hi = (a >> 7) & 1;
    let mask = 0u8.wrapping_sub(hi);
    (a << 1) ^ (0x1D & mask)
}

pub fn f264_mul(a: &F264, b: &F264) -> F264 {
    let mut prod = [0u8; 2 * F264_BYTES - 1];
    for i in 0..F264_BYTES {
        let ai = a[i];
        for j in 0..F264_BYTES {
            prod[i + j] ^= gf256_mul_ct(ai, b[j]);
        }
    }
    for i in (F264_BYTES..(2 * F264_BYTES - 1)).rev() {
        let v = prod[i];
        prod[i - F264_BYTES + 3] ^= v;
        prod[i - F264_BYTES] ^= gf256_xtime(v);
    }
    let mut out = [0u8; F264_BYTES];
    out.copy_from_slice(&prod[..F264_BYTES]);
    zeroize_bytes(&mut prod);
    out
}

pub fn f496_mul(a: &F496, b: &F496) -> F496 {
    let mut prod = [0u8; 2 * F496_BYTES - 1];
    for i in 0..F496_BYTES {
        let ai = a[i];
        for j in 0..F496_BYTES {
            prod[i + j] ^= gf256_mul_ct(ai, b[j]);
        }
    }
    for i in (F496_BYTES..(2 * F496_BYTES - 1)).rev() {
        let v = prod[i];
        prod[i - F496_BYTES + 2] ^= v;
        prod[i - F496_BYTES + 1] ^= v;
        prod[i - F496_BYTES] ^= gf256_mul_ct(v, 0x2B);
    }
    let mut out = [0u8; F496_BYTES];
    out.copy_from_slice(&prod[..F496_BYTES]);
    zeroize_bytes(&mut prod);
    out
}

pub fn f512_mul(a: &F512, b: &F512) -> F512 {
    let mut prod = [0u8; 2 * F512_BYTES - 1];
    for i in 0..F512_BYTES {
        let ai = a[i];
        for j in 0..F512_BYTES {
            prod[i + j] ^= gf256_mul_ct(ai, b[j]);
        }
    }
    for i in (F512_BYTES..(2 * F512_BYTES - 1)).rev() {
        let v = prod[i];
        prod[i - F512_BYTES + 5] ^= v;
        prod[i - F512_BYTES + 3] ^= v;
        prod[i - F512_BYTES] ^= gf256_mul_ct(v, 0x07);
    }
    let mut out = [0u8; F512_BYTES];
    out.copy_from_slice(&prod[..F512_BYTES]);
    zeroize_bytes(&mut prod);
    out
}

pub fn f520_mul(a: &F520, b: &F520) -> F520 {
    let mut prod = [0u8; 2 * F520_BYTES - 1];
    for i in 0..F520_BYTES {
        let ai = a[i];
        for j in 0..F520_BYTES {
            prod[i + j] ^= gf256_mul_ct(ai, b[j]);
        }
    }
    for i in (F520_BYTES..(2 * F520_BYTES - 1)).rev() {
        let v = prod[i];
        prod[i - F520_BYTES + 3] ^= v;
        prod[i - F520_BYTES] ^= gf256_mul_ct(v, 0x4B);
    }
    let mut out = [0u8; F520_BYTES];
    out.copy_from_slice(&prod[..F520_BYTES]);
    zeroize_bytes(&mut prod);
    out
}

impl ExtField for F264 {
    const BYTES: usize = F264_BYTES;

    #[inline]
    fn zero() -> Self {
        [0u8; F264_BYTES]
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }

    #[inline]
    fn xor_inplace(&mut self, other: &Self) {
        for i in 0..F264_BYTES {
            self[i] ^= other[i];
        }
    }

    #[inline]
    fn xor_mul_f8(&mut self, other: &Self, scalar: u8) {
        for i in 0..F264_BYTES {
            self[i] ^= gf256_mul_ct(other[i], scalar);
        }
    }

    #[inline]
    fn mul_f8(&self, scalar: u8) -> Self {
        let mut out = [0u8; F264_BYTES];
        for i in 0..F264_BYTES {
            out[i] = gf256_mul_ct(self[i], scalar);
        }
        out
    }

    #[inline]
    fn mul(&self, other: &Self) -> Self {
        f264_mul(self, other)
    }

    #[inline]
    fn mul_y(&self) -> Self {
        let top = self[F264_BYTES - 1];
        let mut out = [0u8; F264_BYTES];
        out[1..F264_BYTES].copy_from_slice(&self[..F264_BYTES - 1]);
        out[0] ^= gf256_xtime(top);
        out[3] ^= top;
        out
    }
}

impl ExtField for F496 {
    const BYTES: usize = F496_BYTES;

    #[inline]
    fn zero() -> Self {
        [0u8; F496_BYTES]
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }

    #[inline]
    fn xor_inplace(&mut self, other: &Self) {
        for i in 0..F496_BYTES {
            self[i] ^= other[i];
        }
    }

    #[inline]
    fn xor_mul_f8(&mut self, other: &Self, scalar: u8) {
        for i in 0..F496_BYTES {
            self[i] ^= gf256_mul_ct(other[i], scalar);
        }
    }

    #[inline]
    fn mul_f8(&self, scalar: u8) -> Self {
        let mut out = [0u8; F496_BYTES];
        for i in 0..F496_BYTES {
            out[i] = gf256_mul_ct(self[i], scalar);
        }
        out
    }

    #[inline]
    fn mul(&self, other: &Self) -> Self {
        f496_mul(self, other)
    }

    #[inline]
    fn mul_y(&self) -> Self {
        let top = self[F496_BYTES - 1];
        let mut out = [0u8; F496_BYTES];
        out[1..F496_BYTES].copy_from_slice(&self[..F496_BYTES - 1]);
        out[0] ^= gf256_mul_ct(top, 0x2B);
        out[1] ^= top;
        out[2] ^= top;
        out
    }
}

impl ExtField for F512 {
    const BYTES: usize = F512_BYTES;

    #[inline]
    fn zero() -> Self {
        [0u8; F512_BYTES]
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }

    #[inline]
    fn xor_inplace(&mut self, other: &Self) {
        for i in 0..F512_BYTES {
            self[i] ^= other[i];
        }
    }

    #[inline]
    fn xor_mul_f8(&mut self, other: &Self, scalar: u8) {
        for i in 0..F512_BYTES {
            self[i] ^= gf256_mul_ct(other[i], scalar);
        }
    }

    #[inline]
    fn mul_f8(&self, scalar: u8) -> Self {
        let mut out = [0u8; F512_BYTES];
        for i in 0..F512_BYTES {
            out[i] = gf256_mul_ct(self[i], scalar);
        }
        out
    }

    #[inline]
    fn mul(&self, other: &Self) -> Self {
        f512_mul(self, other)
    }

    #[inline]
    fn mul_y(&self) -> Self {
        let top = self[F512_BYTES - 1];
        let mut out = [0u8; F512_BYTES];
        out[1..F512_BYTES].copy_from_slice(&self[..F512_BYTES - 1]);
        out[0] ^= gf256_mul_ct(top, 0x07);
        out[3] ^= top;
        out[5] ^= top;
        out
    }
}

impl ExtField for F520 {
    const BYTES: usize = F520_BYTES;

    #[inline]
    fn zero() -> Self {
        [0u8; F520_BYTES]
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }

    #[inline]
    fn xor_inplace(&mut self, other: &Self) {
        for i in 0..F520_BYTES {
            self[i] ^= other[i];
        }
    }

    #[inline]
    fn xor_mul_f8(&mut self, other: &Self, scalar: u8) {
        for i in 0..F520_BYTES {
            self[i] ^= gf256_mul_ct(other[i], scalar);
        }
    }

    #[inline]
    fn mul_f8(&self, scalar: u8) -> Self {
        let mut out = [0u8; F520_BYTES];
        for i in 0..F520_BYTES {
            out[i] = gf256_mul_ct(self[i], scalar);
        }
        out
    }

    #[inline]
    fn mul(&self, other: &Self) -> Self {
        f520_mul(self, other)
    }

    #[inline]
    fn mul_y(&self) -> Self {
        let top = self[F520_BYTES - 1];
        let mut out = [0u8; F520_BYTES];
        out[1..F520_BYTES].copy_from_slice(&self[..F520_BYTES - 1]);
        out[0] ^= gf256_mul_ct(top, 0x4B);
        out[3] ^= top;
        out
    }
}

struct EvalPowers {
    pows: [[u8; ZKP_BLOCK_W + 1]; ZKP_BLOCK_N],
}

impl EvalPowers {
    fn build() -> Self {
        let mut pows = [[0u8; ZKP_BLOCK_W + 1]; ZKP_BLOCK_N];
        for j in 0..ZKP_BLOCK_N {
            let a = j as u8;
            let mut cur = 1u8;
            for k in 0..=ZKP_BLOCK_W {
                pows[j][k] = cur;
                cur = gf256_mul_ct(cur, a);
            }
        }
        Self { pows }
    }
}

fn eval_powers() -> &'static EvalPowers {
    static CTX: OnceLock<EvalPowers> = OnceLock::new();
    CTX.get_or_init(EvalPowers::build)
}

fn expand_h_tilde(seed_h: &[u8; 64]) -> Vec<u8> {
    let mut mat = vec![0u8; ZKP_M * ZKP_K];
    bastion_xof_chunks(b"BASTION-ZKPSD-MAT-H-v13", &[seed_h], &mut mat);
    mat
}

fn mat_mul_systematic(h_tilde: &[u8], v: &[u8; ZKP_N]) -> [u8; ZKP_M] {
    let mut out = [0u8; ZKP_M];
    out.copy_from_slice(&v[..ZKP_M]);
    for r in 0..ZKP_M {
        let row = &h_tilde[r * ZKP_K..(r + 1) * ZKP_K];
        let mut acc = out[r];
        for c in 0..ZKP_K {
            acc ^= gf256_mul_ct(row[c], v[ZKP_M + c]);
        }
        out[r] = acc;
    }
    out
}

const ZKP_MOD_MU: [u64; ZKP_BLOCK_N + 1] = {
    let mut tbl = [0u64; ZKP_BLOCK_N + 1];
    let mut m = 1usize;
    while m <= ZKP_BLOCK_N {
        tbl[m] = ((1u128 << 64) / (m as u128)) as u64;
        m += 1;
    }
    tbl
};

#[inline]
fn read_byte_oblivious(raw: &[u8], base: usize, delta: usize, max_delta: usize) -> u8 {
    let mut out = 0u8;
    for d in 0..=max_delta {
        let eq = (ct_eq_mask_usize(d, delta) & 0xFF) as u8;
        out |= raw[base + d] & eq;
    }
    out
}

fn sample_secret_vector(seed_s: &[u8; 64]) -> [u8; ZKP_N] {
    let mut raw = vec![0u8; ZKP_N * 4 + 2048];
    bastion_xof_chunks(b"BASTION-ZKPSD-SEC-v13", &[seed_s], &mut raw);
    let mut s = [0u8; ZKP_N];
    let mut total_zeros = 0usize;
    let max_zero_slack = 32usize;
    let perm_bytes = 2 * (ZKP_BLOCK_N - 1);
    let block_min_stride = perm_bytes + ZKP_BLOCK_W;
    let fixed_val_steps = ZKP_BLOCK_W + max_zero_slack;

    for b in 0..ZKP_BLOCKS {
        let block_base = b * block_min_stride;
        let mut perm: [usize; ZKP_BLOCK_N] = core::array::from_fn(|i| i);
        let mut local_off = 0usize;
        for i in (1..ZKP_BLOCK_N).rev() {
            let b0 = if total_zeros <= max_zero_slack {
                read_byte_oblivious(&raw, block_base + local_off, total_zeros, max_zero_slack)
            } else {
                raw[block_base + total_zeros + local_off]
            };
            let b1 = if total_zeros <= max_zero_slack {
                read_byte_oblivious(&raw, block_base + local_off + 1, total_zeros, max_zero_slack)
            } else {
                raw[block_base + total_zeros + local_off + 1]
            };
            local_off += 2;
            let r = u16::from_le_bytes([b0, b1]) as u32;
            let m = (i + 1) as u32;
            let mu = ZKP_MOD_MU[i + 1];
            let j = ct_mod_u32(r, m, mu) as usize;
            let pi = perm[i];
            let mut pj = 0usize;
            for k in 0..=i {
                let eq = ct_eq_mask_usize(k, j) as usize;
                pj |= perm[k] & eq;
            }
            for k in 0..=i {
                let eq = ct_eq_mask_usize(k, j) as usize;
                perm[k] = (pi & eq) | (perm[k] & !eq);
            }
            perm[i] = pj;
        }

        let val_base = block_base + perm_bytes;
        let mut vals = [0u8; ZKP_BLOCK_W];
        let mut collected = 0usize;
        let mut zeros_in_block = 0usize;
        for step in 0..fixed_val_steps {
            let byte = if total_zeros <= max_zero_slack {
                read_byte_oblivious(&raw, val_base + step, total_zeros, max_zero_slack)
            } else {
                raw[val_base + total_zeros + step]
            };
            let nz = ct_nonzero_mask_u8(byte);
            let need = (ct_lt_mask_usize(collected, ZKP_BLOCK_W) & 0xFF) as u8;
            let accept = nz & need;
            let is_zero_needed = (!nz) & need;
            for idx in 0..ZKP_BLOCK_W {
                let target = ((ct_eq_mask_usize(idx, collected) & 0xFF) as u8) & accept;
                vals[idx] = (byte & target) | (vals[idx] & !target);
            }
            collected += (accept & 1) as usize;
            zeros_in_block += (is_zero_needed & 1) as usize;
        }
        let mut extra_step = fixed_val_steps;
        while collected < ZKP_BLOCK_W {
            let pos = val_base + total_zeros + extra_step;
            if pos >= raw.len() {
                let mut extra = bastion_hash_512_chunks(
                    b"BASTION-ZKPSD-REFILL-v17",
                    &[seed_s, &(raw.len() as u64).to_le_bytes()],
                );
                let old_len = raw.len();
                let mut next_raw = vec![0u8; old_len + 64];
                next_raw[..old_len].copy_from_slice(&raw);
                next_raw[old_len..].copy_from_slice(&extra);
                zeroize_bytes(&mut extra);
                zeroize_bytes(&mut raw);
                raw = next_raw;
            }
            let byte = raw[pos];
            extra_step += 1;
            if byte != 0 {
                vals[collected] = byte;
                collected += 1;
            } else {
                zeros_in_block += 1;
            }
        }
        total_zeros += zeros_in_block;

        let base = b * ZKP_BLOCK_N;
        for idx in 0..ZKP_BLOCK_W {
            let val = vals[idx];
            let target_pos = perm[idx];
            for k in 0..ZKP_BLOCK_N {
                let eq = (ct_eq_mask_usize(k, target_pos) & 0xFF) as u8;
                s[base + k] = (val & eq) | (s[base + k] & !eq);
            }
        }
        zeroize_bytes(&mut vals);
        zeroize_usize(&mut perm);
    }
    zeroize_bytes(&mut raw);
    s
}

pub fn sample_secret_vector_for_audit(seed_s: &[u8; 64]) -> [u8; ZKP_N] {
    sample_secret_vector(seed_s)
}

fn build_vanishing_polynomials(s: &[u8; ZKP_N]) -> [u8; ZKP_W] {
    let mut q_all = [0u8; ZKP_W];
    let mut q_full = [0u8; ZKP_BLOCK_W + 1];

    for b in 0..ZKP_BLOCKS {
        let base = b * ZKP_BLOCK_N;
        q_full.fill(0);
        q_full[0] = 1;
        for j in 0..ZKP_BLOCK_N {
            let nz = ct_nonzero_mask_u8(s[base + j]);
            let inv_nz = !nz;
            let a = j as u8;
            for k in (0..ZKP_BLOCK_W).rev() {
                let coeff = q_full[k];
                let next_k1 = q_full[k + 1] ^ coeff;
                let next_k = gf256_mul_ct(coeff, a);
                q_full[k + 1] = (next_k1 & nz) | (q_full[k + 1] & inv_nz);
                q_full[k] = (next_k & nz) | (q_full[k] & inv_nz);
            }
        }
        let dst = b * ZKP_BLOCK_W;
        q_all[dst..dst + ZKP_BLOCK_W].copy_from_slice(&q_full[..ZKP_BLOCK_W]);
    }
    zeroize_bytes(&mut q_full);
    q_all
}

fn ggm_expand_tree(
    domain_l: &[u8],
    domain_r: &[u8],
    parties: usize,
    salt: &[u8; 64],
    tree: u32,
    root: &[u8; 64],
) -> Vec<[u8; 64]> {
    let mut nodes = vec![[0u8; 64]; 2 * parties];
    nodes[1] = *root;
    let t_bytes = tree.to_le_bytes();
    for idx in 1..parties {
        let idx_bytes = (idx as u32).to_le_bytes();
        nodes[2 * idx] = bastion_tweak_512(domain_l, salt, &t_bytes, &idx_bytes, &nodes[idx]);
        nodes[2 * idx + 1] = bastion_tweak_512(domain_r, salt, &t_bytes, &idx_bytes, &nodes[idx]);
    }
    nodes
}

fn ggm_open_path(nodes: &[[u8; 64]], parties: usize, depth: usize, hidden_leaf: usize) -> Vec<u8> {
    let mut path = Vec::with_capacity(depth * 64);
    let mut idx = parties + hidden_leaf;
    for _ in 0..depth {
        path.extend_from_slice(&nodes[idx ^ 1]);
        idx >>= 1;
    }
    path
}

fn ggm_reconstruct_leaves(
    domain_l: &[u8],
    domain_r: &[u8],
    parties: usize,
    depth: usize,
    salt: &[u8; 64],
    tree: u32,
    hidden_leaf: usize,
    path: &[u8],
) -> Vec<[u8; 64]> {
    let mut nodes = vec![[0u8; 64]; 2 * parties];
    let mut known = vec![false; 2 * parties];
    let mut idx = parties + hidden_leaf;
    for lvl in 0..depth {
        let sib = idx ^ 1;
        nodes[sib].copy_from_slice(&path[lvl * 64..(lvl + 1) * 64]);
        known[sib] = true;
        idx >>= 1;
    }
    let t_bytes = tree.to_le_bytes();
    for node_idx in 1..parties {
        if known[node_idx] {
            let idx_bytes = (node_idx as u32).to_le_bytes();
            nodes[2 * node_idx] =
                bastion_tweak_512(domain_l, salt, &t_bytes, &idx_bytes, &nodes[node_idx]);
            nodes[2 * node_idx + 1] =
                bastion_tweak_512(domain_r, salt, &t_bytes, &idx_bytes, &nodes[node_idx]);
            known[2 * node_idx] = true;
            known[2 * node_idx + 1] = true;
        }
    }
    nodes[parties..2 * parties].to_vec()
}

fn expand_leaf_tape(
    domain: &[u8],
    salt: &[u8; 64],
    tree: u32,
    leaf: u32,
    seed: &[u8; 64],
    out: &mut [u8],
) {
    let t_bytes = tree.to_le_bytes();
    let l_bytes = leaf.to_le_bytes();
    bastion_xof_chunks(domain, &[salt, &t_bytes, &l_bytes, seed], out);
}

fn check_pow_zero(h2: &[u8; 64], grind_bits: usize) -> bool {
    let full_bytes = grind_bits / 8;
    let rem_bits = grind_bits % 8;
    for i in 0..full_bytes {
        if h2[i] != 0 {
            return false;
        }
    }
    if rem_bits > 0 {
        let mask = (1u8 << rem_bits) - 1;
        if (h2[full_bytes] & mask) != 0 {
            return false;
        }
    }
    true
}

fn grind_h2(
    domain: &[u8],
    h1: &[u8; 64],
    a1: &[u8],
    a0: &[u8],
    grind_bits: usize,
) -> (u64, [u8; 64]) {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    let batch_per_thread = if grind_bits >= 20 {
        65536u64
    } else if grind_bits >= 16 {
        16384u64
    } else {
        2048u64
    };
    let mut base = 0u64;
    loop {
        let mut found: Vec<Option<(u64, [u8; 64])>> = vec![None; threads];
        std::thread::scope(|s| {
            for (tid, slot) in found.iter_mut().enumerate() {
                let start = base + (tid as u64) * batch_per_thread;
                let end = start + batch_per_thread;
                s.spawn(move || {
                    for ctr in start..end {
                        let ctr_bytes = ctr.to_le_bytes();
                        let h2 = bastion_hash_512_chunks(domain, &[h1, a1, a0, &ctr_bytes]);
                        if check_pow_zero(&h2, grind_bits) {
                            *slot = Some((ctr, h2));
                            break;
                        }
                    }
                });
            }
        });
        if let Some(best) = found.into_iter().flatten().min_by_key(|x| x.0) {
            return best;
        }
        base = match base.checked_add((threads as u64) * batch_per_thread) {
            Some(v) => v,
            None => panic!("BastionZKP-SD-512 grinding counter exhausted"),
        };
    }
}

fn derive_quicksilver_challenges<F: ExtField>(domain: &[u8], h1: &[u8; 64]) -> Vec<F> {
    let mut raw = vec![0u8; ZKP_N * F::BYTES];
    bastion_xof_chunks(domain, &[h1], &mut raw);
    let mut out = vec![F::zero(); ZKP_N];
    for i in 0..ZKP_N {
        out[i]
            .as_mut_slice()
            .copy_from_slice(&raw[i * F::BYTES..(i + 1) * F::BYTES]);
    }
    out
}

fn derive_delta<F: ExtField>(
    domain: &[u8],
    trees: usize,
    depth: usize,
    h2: &[u8; 64],
) -> (Vec<usize>, F) {
    let delta_bits = trees * depth;
    let mut elem = F::zero();
    bastion_xof_chunks(domain, &[h2], elem.as_mut_slice());
    let raw = elem.as_mut_slice();
    for p in delta_bits..(F::BYTES * 8) {
        raw[p >> 3] &= !(1u8 << (p & 7));
    }
    if raw.iter().all(|&b| b == 0) {
        raw[0] = 1;
    }
    let mut indices = vec![0usize; trees];
    for t in 0..trees {
        let mut val = 0usize;
        for b in 0..depth {
            let p = t * depth + b;
            let bit = ((raw[p >> 3] >> (p & 7)) & 1) as usize;
            val |= bit << b;
        }
        indices[t] = val;
    }
    (indices, elem)
}

fn combine_vole_columns<F: ExtField>(cols: &[Vec<u8>], vole_bytes: usize, delta_bits: usize) -> Vec<F> {
    let mut out = vec![F::zero(); vole_bytes];
    for p in 0..delta_bits {
        let byte_idx = p >> 3;
        let basis_f8 = 1u8 << (p & 7);
        let col = &cols[p];
        for i in 0..vole_bytes {
            out[i].as_mut_slice()[byte_idx] ^= gf256_mul_ct(basis_f8, col[i]);
        }
    }
    out
}

fn horner_combine_mask<F: ExtField>(tags: &[F]) -> F {
    let mut acc = F::zero();
    for m in (0..F::BYTES).rev() {
        acc = acc.mul_y();
        acc.xor_inplace(&tags[m]);
    }
    acc
}

struct VoleDomains {
    salt: &'static [u8],
    roots: &'static [u8],
    troot: &'static [u8],
    ggml: &'static [u8],
    ggmr: &'static [u8],
    com: &'static [u8],
    tape: &'static [u8],
    rcom: &'static [u8],
    ch1: &'static [u8],
    qs_ch: &'static [u8],
    ch2: &'static [u8],
    delta: &'static [u8],
}

const DOMAINS_STD: VoleDomains = VoleDomains {
    salt: b"BASTION-VOLE-SALT-v14",
    roots: b"BASTION-VOLE-ROOTS-v14",
    troot: b"BASTION-VOLE-TROOT-v14",
    ggml: b"BASTION-VOLE-GGML-v14",
    ggmr: b"BASTION-VOLE-GGMR-v14",
    com: b"BASTION-VOLE-COM-v14",
    tape: b"BASTION-VOLE-TAPE-v14",
    rcom: b"BASTION-VOLE-RCOM-v14",
    ch1: b"BASTION-VOLE-CH1-v14",
    qs_ch: b"BASTION-VOLE-QS-CH-v14",
    ch2: b"BASTION-VOLE-CH2-v14",
    delta: b"BASTION-VOLE-DELTA-v14",
};

const DOMAINS_Q256: VoleDomains = VoleDomains {
    salt: b"BASTION-VOLEQ256-SALT-v14",
    roots: b"BASTION-VOLEQ256-ROOTS-v14",
    troot: b"BASTION-VOLEQ256-TROOT-v14",
    ggml: b"BASTION-VOLEQ256-GGML-v14",
    ggmr: b"BASTION-VOLEQ256-GGMR-v14",
    com: b"BASTION-VOLEQ256-COM-v14",
    tape: b"BASTION-VOLEQ256-TAPE-v14",
    rcom: b"BASTION-VOLEQ256-RCOM-v14",
    ch1: b"BASTION-VOLEQ256-CH1-v14",
    qs_ch: b"BASTION-VOLEQ256-QS-CH-v14",
    ch2: b"BASTION-VOLEQ256-CH2-v14",
    delta: b"BASTION-VOLEQ256-DELTA-v14",
};

#[derive(Clone)]
pub struct ZkpSdPublicKey {
    pub seed_h: [u8; 64],
    pub syndrome: [u8; ZKP_M],
}

impl ZkpSdPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ZKP_PK_BYTES);
        out.extend_from_slice(&self.seed_h);
        out.extend_from_slice(&self.syndrome);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != ZKP_PK_BYTES {
            return Err("Invalid BastionZKP-SD-512 public key length");
        }
        let mut seed_h = [0u8; 64];
        let mut syndrome = [0u8; ZKP_M];
        seed_h.copy_from_slice(&bytes[..64]);
        syndrome.copy_from_slice(&bytes[64..]);
        Ok(Self { seed_h, syndrome })
    }
}

#[derive(Clone)]
pub struct ZkpSdSecretKey {
    pub secret_s: [u8; ZKP_N],
    pub q_poly: [u8; ZKP_W],
    pub prf_key: [u8; 64],
    pub pk: ZkpSdPublicKey,
}

impl Drop for ZkpSdSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret_s);
        zeroize_bytes(&mut self.q_poly);
        zeroize_bytes(&mut self.prf_key);
    }
}

impl core::fmt::Debug for ZkpSdSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ZkpSdSecretKey([REDACTED])")
    }
}

pub fn validate_secret_key(sk: &ZkpSdSecretKey) -> bool {
    let mut weight_ok: u8 = 1;
    for b in 0..ZKP_BLOCKS {
        let base = b * ZKP_BLOCK_N;
        let mut w = 0usize;
        for j in 0..ZKP_BLOCK_N {
            w += (ct_nonzero_mask_u8(sk.secret_s[base + j]) & 1) as usize;
        }
        weight_ok &= (ct_eq_mask_usize(w, ZKP_BLOCK_W) & 1) as u8;
    }
    let h_tilde = expand_h_tilde(&sk.pk.seed_h);
    let mut syn = mat_mul_systematic(&h_tilde, &sk.secret_s);
    let syn_ok = ct_eq(&syn, &sk.pk.syndrome) as u8;
    zeroize_bytes(&mut syn);
    let mut q_check = build_vanishing_polynomials(&sk.secret_s);
    let q_ok = ct_eq(&q_check, &sk.q_poly) as u8;
    zeroize_bytes(&mut q_check);
    ct_barrier_u8(weight_ok & syn_ok & q_ok) == 1
}

pub fn keygen_from_seed(mut seed: [u8; 64]) -> (ZkpSdPublicKey, ZkpSdSecretKey) {
    let seed_h = bastion_hash_512_chunks(b"BASTION-ZKPSD-SEEDH-v10", &[&seed]);
    let mut seed_s = bastion_hash_512_chunks(b"BASTION-ZKPSD-SEEDS-v10", &[&seed]);
    let prf_key = bastion_hash_512_chunks(b"BASTION-ZKPSD-PRF-v10", &[&seed]);
    zeroize_bytes(&mut seed);

    let h_tilde = expand_h_tilde(&seed_h);
    let secret_s = sample_secret_vector(&seed_s);
    zeroize_bytes(&mut seed_s);
    let syndrome = mat_mul_systematic(&h_tilde, &secret_s);
    let q_poly = build_vanishing_polynomials(&secret_s);

    let pk = ZkpSdPublicKey { seed_h, syndrome };
    let sk = ZkpSdSecretKey {
        secret_s,
        q_poly,
        prf_key,
        pk: pk.clone(),
    };
    (pk, sk)
}

fn sign_generic<F: ExtField>(
    sk: &ZkpSdSecretKey,
    msg: &[u8],
    opt_rand: &[u8; 64],
    trees: usize,
    depth: usize,
    grind_bits: usize,
    dom: &VoleDomains,
) -> Vec<u8> {
    let parties = 1usize << depth;
    let delta_bits = trees * depth;
    let vole_bytes = ZKP_WITNESS_BYTES + F::BYTES;
    let ep = eval_powers();
    let h_tilde = expand_h_tilde(&sk.pk.seed_h);
    let pk_bytes = sk.pk.to_bytes();

    let mut witness = vec![0u8; ZKP_WITNESS_BYTES];
    witness[..ZKP_K].copy_from_slice(&sk.secret_s[ZKP_M..]);
    witness[ZKP_K..].copy_from_slice(&sk.q_poly);

    let salt = bastion_hash_512_chunks(dom.salt, &[&sk.prf_key, opt_rand, msg]);
    let mut master_root = bastion_hash_512_chunks(dom.roots, &[&sk.prf_key, &salt, msg]);

    let mut tree_nodes: Vec<Vec<[u8; 64]>> = vec![Vec::new(); trees];
    let mut tree_us: Vec<Vec<u8>> = vec![Vec::new(); trees];
    let mut tree_com_bufs: Vec<Vec<u8>> = vec![Vec::new(); trees];
    let mut v_cols = vec![vec![0u8; vole_bytes]; delta_bits];

    let (_, trees_per_thread) = thread_chunk_pow2(trees, trees);

    std::thread::scope(|s| {
        let salt_ref = &salt;
        let master_ref = &master_root;
        let mut nodes_rem = tree_nodes.as_mut_slice();
        let mut us_rem = tree_us.as_mut_slice();
        let mut com_rem = tree_com_bufs.as_mut_slice();
        let mut vcols_rem = v_cols.as_mut_slice();
        let mut start_t = 0usize;
        while !nodes_rem.is_empty() {
            let take = trees_per_thread.min(nodes_rem.len());
            let (nodes_chunk, nr) = nodes_rem.split_at_mut(take);
            let (us_chunk, ur) = us_rem.split_at_mut(take);
            let (com_chunk, cr) = com_rem.split_at_mut(take);
            let (vcols_chunk, vr) = vcols_rem.split_at_mut(take * depth);
            nodes_rem = nr;
            us_rem = ur;
            com_rem = cr;
            vcols_rem = vr;
            let st = start_t;
            start_t += take;
            s.spawn(move || {
                let mut tape = vec![0u8; vole_bytes];
                for local in 0..nodes_chunk.len() {
                    let t = st + local;
                    let t_bytes = (t as u32).to_le_bytes();
                    let mut root_t = bastion_hash_512_chunks(dom.troot, &[master_ref, &t_bytes]);
                    let nodes =
                        ggm_expand_tree(dom.ggml, dom.ggmr, parties, salt_ref, t as u32, &root_t);
                    zeroize_bytes(&mut root_t);
                    let leaves = &nodes[parties..2 * parties];

                    let mut u_t = vec![0u8; vole_bytes];
                    let mut com_buf = Vec::with_capacity(parties * 64);

                    for j in 0..parties {
                        let j_bytes = (j as u32).to_le_bytes();
                        let com_j = bastion_tweak_512(
                            dom.com,
                            salt_ref,
                            &t_bytes,
                            &j_bytes,
                            &leaves[j],
                        );
                        com_buf.extend_from_slice(&com_j);
                        expand_leaf_tape(dom.tape, salt_ref, t as u32, j as u32, &leaves[j], &mut tape);
                        for i in 0..vole_bytes {
                            u_t[i] ^= tape[i];
                        }
                        for b in 0..depth {
                            if ((j >> b) & 1) == 1 {
                                let col = &mut vcols_chunk[local * depth + b];
                                for i in 0..vole_bytes {
                                    col[i] ^= tape[i];
                                }
                            }
                        }
                    }
                    nodes_chunk[local] = nodes;
                    us_chunk[local] = u_t;
                    com_chunk[local] = com_buf;
                }
                zeroize_bytes(&mut tape);
            });
        }
    });

    let mut u0 = tree_us[0].clone();
    let mut d_witness = vec![0u8; ZKP_WITNESS_BYTES];
    for i in 0..ZKP_WITNESS_BYTES {
        d_witness[i] = witness[i] ^ u0[i];
    }
    let mut c_corrs: Vec<Vec<u8>> = Vec::with_capacity(trees - 1);
    let mut h_coms = Vec::with_capacity(trees * 64);
    let t0_bytes = 0u32.to_le_bytes();
    let h_com_0 = bastion_hash_512_chunks(
        dom.rcom,
        &[&salt, &t0_bytes, &tree_com_bufs[0], &d_witness],
    );
    h_coms.extend_from_slice(&h_com_0);
    for t in 1..trees {
        let t_bytes = (t as u32).to_le_bytes();
        let mut c_t = vec![0u8; vole_bytes];
        for i in 0..vole_bytes {
            c_t[i] = u0[i] ^ tree_us[t][i];
        }
        let h_com_t = bastion_hash_512_chunks(
            dom.rcom,
            &[&salt, &t_bytes, &tree_com_bufs[t], &c_t],
        );
        h_coms.extend_from_slice(&h_com_t);
        c_corrs.push(c_t);
    }
    for u in &mut tree_us {
        zeroize_bytes(u);
    }
    for com_b in &mut tree_com_bufs {
        zeroize_bytes(com_b);
    }

    let h1 = bastion_hash_512_chunks(dom.ch1, &[&pk_bytes, msg, &salt, &h_coms]);
    let chis: Vec<F> = derive_quicksilver_challenges(dom.qs_ch, &h1);
    let mut m_tags: Vec<F> = combine_vole_columns(&v_cols, vole_bytes, delta_bits);

    let mut a0_acc = F::zero();
    let mut a1_acc = F::zero();
    let mut fault_acc: u8 = 0;

    for i in 0..ZKP_N {
        let s_i = sk.secret_s[i];
        let mut m_si = F::zero();
        if i < ZKP_M {
            let h_row = &h_tilde[i * ZKP_K..(i + 1) * ZKP_K];
            let mut syn_check = sk.pk.syndrome[i];
            for c in 0..ZKP_K {
                m_si.xor_mul_f8(&m_tags[c], h_row[c]);
                syn_check ^= gf256_mul_ct(h_row[c], sk.secret_s[ZKP_M + c]);
            }
            fault_acc |= s_i ^ syn_check;
        } else {
            m_si = m_tags[i - ZKP_M];
        }

        let b = i / ZKP_BLOCK_N;
        let j = i % ZKP_BLOCK_N;
        let q_base = ZKP_K + b * ZKP_BLOCK_W;
        let pows = &ep.pows[j];
        let mut q_i = pows[ZKP_BLOCK_W];
        let mut m_qi = F::zero();
        for k in 0..ZKP_BLOCK_W {
            let pk_coeff = sk.q_poly[b * ZKP_BLOCK_W + k];
            let pwk = pows[k];
            q_i ^= gf256_mul_ct(pk_coeff, pwk);
            m_qi.xor_mul_f8(&m_tags[q_base + k], pwk);
        }

        fault_acc |= gf256_mul_ct(s_i, q_i);

        let mut term0 = m_si.mul(&m_qi);
        let mut term1 = m_si.mul_f8(q_i);
        term1.xor_mul_f8(&m_qi, s_i);

        let mut w0 = chis[i].mul(&term0);
        let mut w1 = chis[i].mul(&term1);
        a0_acc.xor_inplace(&w0);
        a1_acc.xor_inplace(&w1);
        zeroize_bytes(m_si.as_mut_slice());
        zeroize_bytes(m_qi.as_mut_slice());
        zeroize_bytes(term0.as_mut_slice());
        zeroize_bytes(term1.as_mut_slice());
        zeroize_bytes(w0.as_mut_slice());
        zeroize_bytes(w1.as_mut_slice());
    }

    if ct_barrier_u8(fault_acc) != 0 {
        zeroize_bytes(&mut witness);
        zeroize_bytes(&mut u0);
        zeroize_bytes(&mut master_root);
        zeroize_bytes(a0_acc.as_mut_slice());
        zeroize_bytes(a1_acc.as_mut_slice());
        for col in &mut v_cols {
            zeroize_bytes(col);
        }
        for tag in &mut m_tags {
            zeroize_bytes(tag.as_mut_slice());
        }
        for nodes in &mut tree_nodes {
            for n in nodes.iter_mut() {
                zeroize_bytes(n);
            }
        }
        panic!("BastionZKP-SD-512 signing fault-injection check failed");
    }

    let mut u_star = F::zero();
    u_star
        .as_mut_slice()
        .copy_from_slice(&u0[ZKP_WITNESS_BYTES..vole_bytes]);
    let mut v_star = horner_combine_mask(&m_tags[ZKP_WITNESS_BYTES..vole_bytes]);

    let mut a1_tilde = a1_acc;
    a1_tilde.xor_inplace(&u_star);
    let mut a0_tilde = a0_acc;
    a0_tilde.xor_inplace(&v_star);

    let (grind_ctr, h2) = grind_h2(
        dom.ch2,
        &h1,
        a1_tilde.as_slice(),
        a0_tilde.as_slice(),
        grind_bits,
    );
    let (deltas, _): (Vec<usize>, F) = derive_delta(dom.delta, trees, depth, &h2);

    let sig_len = 136
        + F::BYTES
        + ZKP_WITNESS_BYTES
        + (trees - 1) * vole_bytes
        + trees * (depth * 64 + 64);
    let mut sig = Vec::with_capacity(sig_len);
    sig.extend_from_slice(&salt);
    sig.extend_from_slice(&h2);
    sig.extend_from_slice(&grind_ctr.to_le_bytes());
    sig.extend_from_slice(a1_tilde.as_slice());
    sig.extend_from_slice(&d_witness);
    for c_t in &c_corrs {
        sig.extend_from_slice(c_t);
    }
    for t in 0..trees {
        let d_t = deltas[t];
        let path = ggm_open_path(&tree_nodes[t], parties, depth, d_t);
        let t_bytes = (t as u32).to_le_bytes();
        let j_bytes = (d_t as u32).to_le_bytes();
        let com_hidden = bastion_tweak_512(
            dom.com,
            &salt,
            &t_bytes,
            &j_bytes,
            &tree_nodes[t][parties + d_t],
        );
        sig.extend_from_slice(&path);
        sig.extend_from_slice(&com_hidden);
    }

    let mut post_fault: u8 = (sig.len() != sig_len) as u8;
    post_fault |= (!ct_eq(&sig[0..64], &salt)) as u8;
    post_fault |= (!ct_eq(&sig[128..136], &grind_ctr.to_le_bytes())) as u8;
    post_fault |= (!check_pow_zero(&h2, grind_bits)) as u8;
    let h2_recheck = bastion_hash_512_chunks(
        dom.ch2,
        &[
            &h1,
            &sig[136..136 + F::BYTES],
            a0_tilde.as_slice(),
            &sig[128..136],
        ],
    );
    post_fault |= (!ct_eq(&sig[64..128], &h2_recheck)) as u8;
    post_fault |= (!ct_eq(&sig[136..136 + F::BYTES], a1_tilde.as_slice())) as u8;
    let d_sig_off = 136 + F::BYTES;
    let mut d_diff: u8 = 0;
    for i in 0..ZKP_WITNESS_BYTES {
        d_diff |= sig[d_sig_off + i] ^ u0[i] ^ witness[i];
    }
    post_fault |= ct_nonzero_mask_u8(d_diff);
    let mut c_off = d_sig_off + ZKP_WITNESS_BYTES;
    for c_t in &c_corrs {
        post_fault |= (!ct_eq(&sig[c_off..c_off + vole_bytes], c_t)) as u8;
        c_off += vole_bytes;
    }
    let path_len = depth * 64;
    let mut t_off = c_off;
    for t in 0..trees {
        let d_t = deltas[t];
        let hidden_leaf = &tree_nodes[t][parties + d_t];
        let expected_path = ggm_open_path(&tree_nodes[t], parties, depth, d_t);
        post_fault |= (!ct_eq(&sig[t_off..t_off + path_len], &expected_path)) as u8;
        for lvl in 0..depth {
            let p_node = &sig[t_off + lvl * 64..t_off + (lvl + 1) * 64];
            post_fault |= ct_eq(p_node, hidden_leaf) as u8;
        }
        let t_bytes = (t as u32).to_le_bytes();
        let j_bytes = (d_t as u32).to_le_bytes();
        let expected_com = bastion_tweak_512(dom.com, &salt, &t_bytes, &j_bytes, hidden_leaf);
        post_fault |= (!ct_eq(&sig[t_off + path_len..t_off + path_len + 64], &expected_com)) as u8;
        t_off += path_len + 64;
    }
    post_fault |= (t_off != sig_len) as u8;

    zeroize_bytes(&mut witness);
    zeroize_bytes(&mut u0);
    zeroize_bytes(&mut master_root);
    zeroize_bytes(a0_acc.as_mut_slice());
    zeroize_bytes(a1_acc.as_mut_slice());
    zeroize_bytes(a0_tilde.as_mut_slice());
    zeroize_bytes(u_star.as_mut_slice());
    zeroize_bytes(v_star.as_mut_slice());
    for col in &mut v_cols {
        zeroize_bytes(col);
    }
    for tag in &mut m_tags {
        zeroize_bytes(tag.as_mut_slice());
    }
    for nodes in &mut tree_nodes {
        for n in nodes.iter_mut() {
            zeroize_bytes(n);
        }
    }
    if ct_barrier_u8(post_fault) != 0 {
        zeroize_bytes(&mut sig);
        panic!("BastionZKP-SD-512 post-assembly fault-injection check failed");
    }
    sig
}

fn verify_generic<F: ExtField>(
    pk: &ZkpSdPublicKey,
    msg: &[u8],
    sig: &[u8],
    trees: usize,
    depth: usize,
    grind_bits: usize,
    dom: &VoleDomains,
) -> bool {
    let parties = 1usize << depth;
    let delta_bits = trees * depth;
    let vole_bytes = ZKP_WITNESS_BYTES + F::BYTES;
    let expected_len = 136
        + F::BYTES
        + ZKP_WITNESS_BYTES
        + (trees - 1) * vole_bytes
        + trees * (depth * 64 + 64);
    if sig.len() != expected_len {
        return false;
    }

    let mut salt = [0u8; 64];
    let mut h2 = [0u8; 64];
    salt.copy_from_slice(&sig[0..64]);
    h2.copy_from_slice(&sig[64..128]);
    if !check_pow_zero(&h2, grind_bits) {
        return false;
    }

    let mut ctr_bytes = [0u8; 8];
    ctr_bytes.copy_from_slice(&sig[128..136]);

    let mut a1_tilde = F::zero();
    a1_tilde
        .as_mut_slice()
        .copy_from_slice(&sig[136..136 + F::BYTES]);

    let ep = eval_powers();
    let h_tilde = expand_h_tilde(&pk.seed_h);
    let pk_bytes = pk.to_bytes();

    let mut pos = 136 + F::BYTES;
    let d_witness = &sig[pos..pos + ZKP_WITNESS_BYTES];
    pos += ZKP_WITNESS_BYTES;

    let mut c_slices: Vec<&[u8]> = Vec::with_capacity(trees - 1);
    for _ in 1..trees {
        c_slices.push(&sig[pos..pos + vole_bytes]);
        pos += vole_bytes;
    }

    let (deltas, delta_elem): (Vec<usize>, F) = derive_delta(dom.delta, trees, depth, &h2);

    let mut q_cols = vec![vec![0u8; vole_bytes]; delta_bits];
    let mut tree_h_coms = vec![[0u8; 64]; trees];

    let path_len = depth * 64;
    let tree_stride = path_len + 64;
    let trees_sig = &sig[pos..pos + trees * tree_stride];
    let (_, trees_per_thread) = thread_chunk_pow2(trees, trees);

    std::thread::scope(|s| {
        let salt_ref = &salt;
        let deltas_ref = &deltas;
        let c_slices_ref = &c_slices;
        let mut hcom_rem = tree_h_coms.as_mut_slice();
        let mut qcols_rem = q_cols.as_mut_slice();
        let mut start_t = 0usize;
        while !hcom_rem.is_empty() {
            let take = trees_per_thread.min(hcom_rem.len());
            let (hcom_chunk, hr) = hcom_rem.split_at_mut(take);
            let (qcols_chunk, qr) = qcols_rem.split_at_mut(take * depth);
            hcom_rem = hr;
            qcols_rem = qr;
            let st = start_t;
            start_t += take;
            s.spawn(move || {
                let mut tape = vec![0u8; vole_bytes];
                let mut com_buf = Vec::with_capacity(parties * 64);
                for local in 0..hcom_chunk.len() {
                    let t = st + local;
                    let off = t * tree_stride;
                    let path = &trees_sig[off..off + path_len];
                    let com_hidden = &trees_sig[off + path_len..off + tree_stride];

                    let d_t = deltas_ref[t];
                    let leaves = ggm_reconstruct_leaves(
                        dom.ggml, dom.ggmr, parties, depth, salt_ref, t as u32, d_t, path,
                    );
                    let t_bytes = (t as u32).to_le_bytes();
                    com_buf.clear();

                    for j in 0..parties {
                        if j == d_t {
                            com_buf.extend_from_slice(com_hidden);
                            continue;
                        }
                        let j_bytes = (j as u32).to_le_bytes();
                        let com_j = bastion_tweak_512(
                            dom.com,
                            salt_ref,
                            &t_bytes,
                            &j_bytes,
                            &leaves[j],
                        );
                        com_buf.extend_from_slice(&com_j);
                        expand_leaf_tape(dom.tape, salt_ref, t as u32, j as u32, &leaves[j], &mut tape);
                        let mask = j ^ d_t;
                        for b in 0..depth {
                            if ((mask >> b) & 1) == 1 {
                                let col = &mut qcols_chunk[local * depth + b];
                                for i in 0..vole_bytes {
                                    col[i] ^= tape[i];
                                }
                            }
                        }
                    }

                    if t == 0 {
                        hcom_chunk[local] = bastion_hash_512_chunks(
                            dom.rcom,
                            &[salt_ref, &t_bytes, &com_buf, d_witness],
                        );
                    } else {
                        let c_t = c_slices_ref[t - 1];
                        for b in 0..depth {
                            if ((d_t >> b) & 1) == 1 {
                                let col = &mut qcols_chunk[local * depth + b];
                                for i in 0..vole_bytes {
                                    col[i] ^= c_t[i];
                                }
                            }
                        }
                        hcom_chunk[local] = bastion_hash_512_chunks(
                            dom.rcom,
                            &[salt_ref, &t_bytes, &com_buf, c_t],
                        );
                    }
                }
            });
        }
    });

    let mut h_coms = Vec::with_capacity(trees * 64);
    for hc in &tree_h_coms {
        h_coms.extend_from_slice(hc);
    }

    let h1_check = bastion_hash_512_chunks(dom.ch1, &[&pk_bytes, msg, &salt, &h_coms]);
    let chis: Vec<F> = derive_quicksilver_challenges(dom.qs_ch, &h1_check);

    let mut k_tags: Vec<F> = combine_vole_columns(&q_cols, vole_bytes, delta_bits);
    for i in 0..ZKP_WITNESS_BYTES {
        k_tags[i].xor_mul_f8(&delta_elem, d_witness[i]);
    }

    let mut b_acc = horner_combine_mask(&k_tags[ZKP_WITNESS_BYTES..vole_bytes]);

    for i in 0..ZKP_N {
        let mut k_si = F::zero();
        if i < ZKP_M {
            k_si.xor_mul_f8(&delta_elem, pk.syndrome[i]);
            let h_row = &h_tilde[i * ZKP_K..(i + 1) * ZKP_K];
            for c in 0..ZKP_K {
                k_si.xor_mul_f8(&k_tags[c], h_row[c]);
            }
        } else {
            k_si = k_tags[i - ZKP_M];
        }

        let b = i / ZKP_BLOCK_N;
        let j = i % ZKP_BLOCK_N;
        let q_base = ZKP_K + b * ZKP_BLOCK_W;
        let pows = &ep.pows[j];
        let mut k_qi = delta_elem.mul_f8(pows[ZKP_BLOCK_W]);
        for k in 0..ZKP_BLOCK_W {
            k_qi.xor_mul_f8(&k_tags[q_base + k], pows[k]);
        }

        let prod = k_si.mul(&k_qi);
        let term = chis[i].mul(&prod);
        b_acc.xor_inplace(&term);
    }

    let delta_a1 = delta_elem.mul(&a1_tilde);
    let mut a0_check = b_acc;
    a0_check.xor_inplace(&delta_a1);

    let h2_check = bastion_hash_512_chunks(
        dom.ch2,
        &[&h1_check, a1_tilde.as_slice(), a0_check.as_slice(), &ctr_bytes],
    );

    ct_eq(&h2, &h2_check)
}

pub fn sign_hedged(sk: &ZkpSdSecretKey, msg: &[u8], opt_rand: &[u8; 64]) -> Vec<u8> {
    sign_generic::<F512>(
        sk,
        msg,
        opt_rand,
        ZKP_TREES,
        ZKP_GGM_DEPTH,
        ZKP_GRIND_BITS,
        &DOMAINS_STD,
    )
}

pub fn verify(pk: &ZkpSdPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    verify_generic::<F512>(
        pk,
        msg,
        sig,
        ZKP_TREES,
        ZKP_GGM_DEPTH,
        ZKP_GRIND_BITS,
        &DOMAINS_STD,
    )
}

pub fn sign_q256_hedged(sk: &ZkpSdSecretKey, msg: &[u8], opt_rand: &[u8; 64]) -> Vec<u8> {
    sign_generic::<F512>(
        sk,
        msg,
        opt_rand,
        ZKP_Q256_TREES,
        ZKP_Q256_GGM_DEPTH,
        ZKP_Q256_GRIND_BITS,
        &DOMAINS_Q256,
    )
}

pub fn verify_q256(pk: &ZkpSdPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    verify_generic::<F512>(
        pk,
        msg,
        sig,
        ZKP_Q256_TREES,
        ZKP_Q256_GGM_DEPTH,
        ZKP_Q256_GRIND_BITS,
        &DOMAINS_Q256,
    )
}
