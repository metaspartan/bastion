use crate::ct::{ct_barrier_u32, ct_barrier_u8, ct_eq, gf256_mul_ct, thread_chunk_pow2, zeroize_bytes};
use crate::hash::{bastion_hash_512_chunks, bastion_tweak_512, bastion_xof_chunks};
use crate::zkp_sd_sig::{f512_mul, F512, F512_BYTES};

pub const MQOM_N: usize = 336;
pub const MQOM_M: usize = 336;
pub const MQOM_PAIRS: usize = (MQOM_N * (MQOM_N + 1)) / 2;
pub const MQOM_WITNESS_BYTES: usize = MQOM_N / 4;
pub const MQOM_Y_BYTES: usize = MQOM_M / 4;
pub const MQOM_PK_BYTES: usize = 64 + MQOM_Y_BYTES;
pub const MQOM_SK_BYTES: usize = 64;

pub const MQOM_TREES: usize = 31;
pub const MQOM_GGM_DEPTH: usize = 16;
pub const MQOM_PARTIES: usize = 1 << MQOM_GGM_DEPTH;
pub const MQOM_GRIND_BITS: usize = 20;
pub const MQOM_DELTA_BITS: usize = MQOM_TREES * MQOM_GGM_DEPTH;
pub const MQOM_VOLE_BYTES: usize = MQOM_WITNESS_BYTES + F512_BYTES;
pub const MQOM_SIG_BYTES: usize = 136
    + F512_BYTES
    + MQOM_WITNESS_BYTES
    + (MQOM_TREES - 1) * MQOM_VOLE_BYTES
    + MQOM_TREES * (MQOM_GGM_DEPTH * 64 + 64);

#[inline]
pub fn f4_mul_ct(a: u8, b: u8) -> u8 {
    let a0 = a & 1;
    let a1 = (a >> 1) & 1;
    let b0 = b & 1;
    let b1 = (b >> 1) & 1;
    let a0b0 = a0 & b0;
    let c0 = a0b0 ^ (a1 & b1);
    let c1 = ((a0 ^ a1) & (b0 ^ b1)) ^ a0b0;
    c0 | (c1 << 1)
}

#[inline(never)]
pub fn f4_mul_ct_for_audit(a: u8, b: u8) -> u8 {
    f4_mul_ct(a, b)
}

#[inline(never)]
pub fn f4_to_f256_ct(x: u8) -> u8 {
    let v = ct_barrier_u32((x & 0x03) as u32);
    let b0 = 0u32.wrapping_sub(v & 1);
    let b1 = 0u32.wrapping_sub((v >> 1) & 1);
    ((b0 & 0x01) ^ (b1 & 0xD6)) as u8
}

#[inline(never)]
pub fn f16_to_f256_ct(x: u8) -> u8 {
    let v = ct_barrier_u32((x & 0x0F) as u32);
    let b0 = 0u32.wrapping_sub(v & 1);
    let b1 = 0u32.wrapping_sub((v >> 1) & 1);
    let b2 = 0u32.wrapping_sub((v >> 2) & 1);
    let b3 = 0u32.wrapping_sub((v >> 3) & 1);
    ((b0 & 0x01) ^ (b1 & 0x4E) ^ (b2 & 0x99) ^ (b3 & 0x44)) as u8
}

#[inline]
fn f512_xor_inplace(dst: &mut F512, src: &F512) {
    for i in 0..F512_BYTES {
        dst[i] ^= src[i];
    }
}

#[inline]
fn f512_mul_f8(a: &F512, s: u8) -> F512 {
    let mut out = [0u8; F512_BYTES];
    for i in 0..F512_BYTES {
        out[i] = gf256_mul_ct(a[i], s);
    }
    out
}

#[inline]
fn f512_xor_mul_f8(dst: &mut F512, src: &F512, s: u8) {
    for i in 0..F512_BYTES {
        dst[i] ^= gf256_mul_ct(src[i], s);
    }
}

#[inline]
fn f512_mul_y(a: &F512) -> F512 {
    let mut out = [0u8; F512_BYTES];
    let hi = a[F512_BYTES - 1];
    out[1..F512_BYTES].copy_from_slice(&a[..F512_BYTES - 1]);
    out[5] ^= hi;
    out[3] ^= hi;
    out[0] ^= gf256_mul_ct(hi, 0x07);
    out
}

#[inline]
fn get_crumb(bytes: &[u8], idx: usize) -> u8 {
    (bytes[idx >> 2] >> ((idx & 3) * 2)) & 0x03
}

fn expand_eq_coeffs(seed_mq: &[u8; 64], eq_idx: usize, out: &mut [u8]) {
    let idx_bytes = (eq_idx as u32).to_le_bytes();
    bastion_xof_chunks(b"BASTION-MQOM-EQ-v14", &[seed_mq, &idx_bytes], out);
}

fn eval_mq_f4(seed_mq: &[u8; 64], x_packed: &[u8; MQOM_WITNESS_BYTES]) -> [u8; MQOM_Y_BYTES] {
    let mut x_crumbs = [0u8; MQOM_N];
    for i in 0..MQOM_N {
        x_crumbs[i] = get_crumb(x_packed, i);
    }
    let mut pairs = vec![0u8; MQOM_PAIRS];
    let mut p = 0usize;
    for i in 0..MQOM_N {
        let xi = x_crumbs[i];
        for j in i..MQOM_N {
            pairs[p] = f4_mul_ct(xi, x_crumbs[j]);
            p += 1;
        }
    }
    let eq_bytes = (MQOM_PAIRS + 3) / 4;
    let mut y_crumbs = vec![0u8; MQOM_M];
    let (_, eqs_per_thread) = thread_chunk_pow2(MQOM_M, 16);
    let pairs_ref = &pairs;
    std::thread::scope(|s| {
        for (chunk_idx, y_chunk) in y_crumbs.chunks_mut(eqs_per_thread).enumerate() {
            let start_e = chunk_idx * eqs_per_thread;
            s.spawn(move || {
                let mut raw = vec![0u8; eq_bytes];
                for (local, slot) in y_chunk.iter_mut().enumerate() {
                    let e = start_e + local;
                    expand_eq_coeffs(seed_mq, e, &mut raw);
                    let mut acc = 0u8;
                    for k in 0..MQOM_PAIRS {
                        let a = get_crumb(&raw, k);
                        acc ^= f4_mul_ct(a, pairs_ref[k]);
                    }
                    *slot = acc & 0x03;
                }
            });
        }
    });
    let mut y_packed = [0u8; MQOM_Y_BYTES];
    for i in 0..MQOM_Y_BYTES {
        y_packed[i] = (y_crumbs[4 * i] & 0x03)
            | ((y_crumbs[4 * i + 1] & 0x03) << 2)
            | ((y_crumbs[4 * i + 2] & 0x03) << 4)
            | ((y_crumbs[4 * i + 3] & 0x03) << 6);
    }
    zeroize_bytes(&mut x_crumbs);
    zeroize_bytes(&mut pairs);
    zeroize_bytes(&mut y_crumbs);
    y_packed
}

fn ggm_expand_tree(salt: &[u8; 64], tree: u32, root: &[u8; 64]) -> Vec<[u8; 64]> {
    let mut nodes = vec![[0u8; 64]; 2 * MQOM_PARTIES];
    nodes[1] = *root;
    let t_bytes = tree.to_le_bytes();
    let mut parent = [0u8; 64];
    for idx in 1..MQOM_PARTIES {
        let idx_bytes = (idx as u32).to_le_bytes();
        parent = nodes[idx];
        nodes[2 * idx] = bastion_tweak_512(
            b"BASTION-MQOM-GGML-v14",
            salt,
            &t_bytes,
            &idx_bytes,
            &parent,
        );
        nodes[2 * idx + 1] = bastion_tweak_512(
            b"BASTION-MQOM-GGMR-v14",
            salt,
            &t_bytes,
            &idx_bytes,
            &parent,
        );
    }
    zeroize_bytes(&mut parent);
    nodes
}

fn ggm_open_path(nodes: &[[u8; 64]], hidden_leaf: usize) -> Vec<[u8; 64]> {
    let mut path = Vec::with_capacity(MQOM_GGM_DEPTH);
    let mut idx = MQOM_PARTIES + hidden_leaf;
    for _ in 0..MQOM_GGM_DEPTH {
        path.push(nodes[idx ^ 1]);
        idx >>= 1;
    }
    path
}

fn ggm_reconstruct_leaves(
    salt: &[u8; 64],
    tree: u32,
    hidden_leaf: usize,
    path: &[[u8; 64]],
) -> Vec<[u8; 64]> {
    let mut nodes = vec![[0u8; 64]; 2 * MQOM_PARTIES];
    let mut known = vec![false; 2 * MQOM_PARTIES];
    let mut idx = MQOM_PARTIES + hidden_leaf;
    for d in 0..MQOM_GGM_DEPTH {
        let sib = idx ^ 1;
        nodes[sib] = path[d];
        known[sib] = true;
        idx >>= 1;
    }
    let t_bytes = tree.to_le_bytes();
    for node_idx in 1..MQOM_PARTIES {
        if known[node_idx] {
            let idx_bytes = (node_idx as u32).to_le_bytes();
            let parent = nodes[node_idx];
            nodes[2 * node_idx] = bastion_tweak_512(
                b"BASTION-MQOM-GGML-v14",
                salt,
                &t_bytes,
                &idx_bytes,
                &parent,
            );
            nodes[2 * node_idx + 1] = bastion_tweak_512(
                b"BASTION-MQOM-GGMR-v14",
                salt,
                &t_bytes,
                &idx_bytes,
                &parent,
            );
            known[2 * node_idx] = true;
            known[2 * node_idx + 1] = true;
        }
    }
    nodes[MQOM_PARTIES..2 * MQOM_PARTIES].to_vec()
}

fn expand_leaf_tape(salt: &[u8; 64], tree: u32, leaf: u32, seed: &[u8; 64], out: &mut [u8]) {
    let t_bytes = tree.to_le_bytes();
    let l_bytes = leaf.to_le_bytes();
    bastion_xof_chunks(
        b"BASTION-MQOM-TAPE-v14",
        &[salt, &t_bytes, &l_bytes, seed],
        out,
    );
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

fn grind_h2(h1: &[u8; 64], a1: &F512, a0: &F512) -> (u64, [u8; 64]) {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    let batch_per_thread = 65536u64;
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
                        let h2 = bastion_hash_512_chunks(
                            b"BASTION-MQOM-CH2-v14",
                            &[h1, a1, a0, &ctr_bytes],
                        );
                        if check_pow_zero(&h2, MQOM_GRIND_BITS) {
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
            None => panic!("BastionMQOM-512 grinding counter exhausted"),
        };
    }
}

fn derive_gammas(h1: &[u8; 64]) -> Vec<F512> {
    let mut raw = vec![0u8; MQOM_M * F512_BYTES];
    bastion_xof_chunks(b"BASTION-MQOM-GAMMA-v14", &[h1], &mut raw);
    let mut out = vec![[0u8; F512_BYTES]; MQOM_M];
    for e in 0..MQOM_M {
        out[e].copy_from_slice(&raw[e * F512_BYTES..(e + 1) * F512_BYTES]);
    }
    out
}

fn derive_delta(h2: &[u8; 64]) -> (Vec<usize>, F512) {
    let mut elem = [0u8; F512_BYTES];
    bastion_xof_chunks(b"BASTION-MQOM-DELTA-v14", &[h2], &mut elem);
    for p in MQOM_DELTA_BITS..(F512_BYTES * 8) {
        elem[p >> 3] &= !(1u8 << (p & 7));
    }
    if elem.iter().all(|&b| b == 0) {
        elem[0] = 1;
    }
    let mut indices = vec![0usize; MQOM_TREES];
    for t in 0..MQOM_TREES {
        let mut val = 0usize;
        for b in 0..MQOM_GGM_DEPTH {
            let p = t * MQOM_GGM_DEPTH + b;
            let bit = ((elem[p >> 3] >> (p & 7)) & 1) as usize;
            val |= bit << b;
        }
        indices[t] = val;
    }
    (indices, elem)
}

fn combine_vole_columns_mqom(cols: &[Vec<u8>]) -> (Vec<F512>, Vec<F512>) {
    let mut x_tags = vec![[0u8; F512_BYTES]; MQOM_N];
    let mut mask_tags = vec![[0u8; F512_BYTES]; F512_BYTES];
    for p in 0..MQOM_DELTA_BITS {
        let byte_idx = p >> 3;
        let basis_f8 = 1u8 << (p & 7);
        let col = &cols[p];
        for i in 0..MQOM_N {
            let c = get_crumb(col, i);
            let emb = f4_to_f256_ct(c);
            x_tags[i][byte_idx] ^= gf256_mul_ct(basis_f8, emb);
        }
        for m in 0..F512_BYTES {
            mask_tags[m][byte_idx] ^= gf256_mul_ct(basis_f8, col[MQOM_WITNESS_BYTES + m]);
        }
    }
    (x_tags, mask_tags)
}

fn horner_combine_mask(tags: &[F512]) -> F512 {
    let mut acc = [0u8; F512_BYTES];
    for m in (0..F512_BYTES).rev() {
        acc = f512_mul_y(&acc);
        f512_xor_inplace(&mut acc, &tags[m]);
    }
    acc
}

fn eval_prover_quicksilver(
    seed_mq: &[u8; 64],
    gammas: &[F512],
    m_tags: &[F512],
    x_emb: &[u8; MQOM_N],
) -> (F512, F512) {
    let mut mm_pairs = vec![[0u8; F512_BYTES]; MQOM_PAIRS];
    let mut mx_pairs = vec![[0u8; F512_BYTES]; MQOM_PAIRS];

    let (threads, chunk_pairs) = thread_chunk_pow2(MQOM_PAIRS, 16);
    let mut i_of_pair = vec![0u16; MQOM_PAIRS];
    let mut j_of_pair = vec![0u16; MQOM_PAIRS];
    let mut p = 0usize;
    for i in 0..MQOM_N {
        for j in i..MQOM_N {
            i_of_pair[p] = i as u16;
            j_of_pair[p] = j as u16;
            p += 1;
        }
    }
    let io_ref = &i_of_pair;
    let jo_ref = &j_of_pair;
    std::thread::scope(|s| {
        let mut mm_rem = mm_pairs.as_mut_slice();
        let mut mx_rem = mx_pairs.as_mut_slice();
        let mut start = 0usize;
        while !mm_rem.is_empty() {
            let take = chunk_pairs.min(mm_rem.len());
            let (mm_chunk, mr) = mm_rem.split_at_mut(take);
            let (mx_chunk, xr) = mx_rem.split_at_mut(take);
            mm_rem = mr;
            mx_rem = xr;
            let st = start;
            start += take;
            s.spawn(move || {
                for local in 0..mm_chunk.len() {
                    let idx = st + local;
                    let i = io_ref[idx] as usize;
                    let j = jo_ref[idx] as usize;
                    mm_chunk[local] = f512_mul(&m_tags[i], &m_tags[j]);
                    let mut mx = f512_mul_f8(&m_tags[i], x_emb[j]);
                    f512_xor_mul_f8(&mut mx, &m_tags[j], x_emb[i]);
                    mx_chunk[local] = mx;
                    zeroize_bytes(&mut mx);
                }
            });
        }
    });

    let eq_bytes = (MQOM_PAIRS + 3) / 4;
    let (eq_threads, eqs_per_thread) = thread_chunk_pow2(MQOM_M, threads);
    let mm_ref = &mm_pairs;
    let mx_ref = &mx_pairs;
    let mut partials = vec![([0u8; F512_BYTES], [0u8; F512_BYTES]); eq_threads];
    std::thread::scope(|s| {
        for (tid, slot) in partials.iter_mut().enumerate() {
            let start_e = tid * eqs_per_thread;
            let end_e = (start_e + eqs_per_thread).min(MQOM_M);
            s.spawn(move || {
                let mut raw = vec![0u8; eq_bytes];
                let mut a0_loc = [0u8; F512_BYTES];
                let mut a1_loc = [0u8; F512_BYTES];
                for e in start_e..end_e {
                    expand_eq_coeffs(seed_mq, e, &mut raw);
                    let mut b0 = [[0u8; F512_BYTES]; 4];
                    let mut b1 = [[0u8; F512_BYTES]; 4];
                    for k in 0..MQOM_PAIRS {
                        let c = get_crumb(&raw, k) as usize;
                        if c != 0 {
                            f512_xor_inplace(&mut b0[c], &mm_ref[k]);
                            f512_xor_inplace(&mut b1[c], &mx_ref[k]);
                        }
                    }
                    let mut eq0 = b0[1];
                    f512_xor_inplace(&mut eq0, &b0[3]);
                    let mut w0 = b0[2];
                    f512_xor_inplace(&mut w0, &b0[3]);
                    f512_xor_mul_f8(&mut eq0, &w0, 0xD6);

                    let mut eq1 = b1[1];
                    f512_xor_inplace(&mut eq1, &b1[3]);
                    let mut w1 = b1[2];
                    f512_xor_inplace(&mut w1, &b1[3]);
                    f512_xor_mul_f8(&mut eq1, &w1, 0xD6);

                    let mut t0 = f512_mul(&gammas[e], &eq0);
                    let mut t1 = f512_mul(&gammas[e], &eq1);
                    f512_xor_inplace(&mut a0_loc, &t0);
                    f512_xor_inplace(&mut a1_loc, &t1);
                    zeroize_bytes(&mut eq0);
                    zeroize_bytes(&mut eq1);
                    zeroize_bytes(&mut w0);
                    zeroize_bytes(&mut w1);
                    zeroize_bytes(&mut t0);
                    zeroize_bytes(&mut t1);
                    for row in &mut b0 {
                        zeroize_bytes(row);
                    }
                    for row in &mut b1 {
                        zeroize_bytes(row);
                    }
                }
                *slot = (a0_loc, a1_loc);
                zeroize_bytes(&mut a0_loc);
                zeroize_bytes(&mut a1_loc);
            });
        }
    });

    let mut a0_sum = [0u8; F512_BYTES];
    let mut a1_sum = [0u8; F512_BYTES];
    for (p0, p1) in &mut partials {
        f512_xor_inplace(&mut a0_sum, p0);
        f512_xor_inplace(&mut a1_sum, p1);
        zeroize_bytes(p0);
        zeroize_bytes(p1);
    }
    for row in &mut mm_pairs {
        zeroize_bytes(row);
    }
    for row in &mut mx_pairs {
        zeroize_bytes(row);
    }
    (a0_sum, a1_sum)
}

fn eval_verifier_quicksilver(seed_mq: &[u8; 64], gammas: &[F512], k_tags: &[F512]) -> F512 {
    let mut kk_pairs = vec![[0u8; F512_BYTES]; MQOM_PAIRS];
    let mut i_of_pair = vec![0u16; MQOM_PAIRS];
    let mut j_of_pair = vec![0u16; MQOM_PAIRS];
    let mut p = 0usize;
    for i in 0..MQOM_N {
        for j in i..MQOM_N {
            i_of_pair[p] = i as u16;
            j_of_pair[p] = j as u16;
            p += 1;
        }
    }
    let (threads, chunk_pairs) = thread_chunk_pow2(MQOM_PAIRS, 16);
    let io_ref = &i_of_pair;
    let jo_ref = &j_of_pair;
    std::thread::scope(|s| {
        let mut kk_rem = kk_pairs.as_mut_slice();
        let mut start = 0usize;
        while !kk_rem.is_empty() {
            let take = chunk_pairs.min(kk_rem.len());
            let (kk_chunk, kr) = kk_rem.split_at_mut(take);
            kk_rem = kr;
            let st = start;
            start += take;
            s.spawn(move || {
                for local in 0..kk_chunk.len() {
                    let idx = st + local;
                    let i = io_ref[idx] as usize;
                    let j = jo_ref[idx] as usize;
                    kk_chunk[local] = f512_mul(&k_tags[i], &k_tags[j]);
                }
            });
        }
    });

    let eq_bytes = (MQOM_PAIRS + 3) / 4;
    let (eq_threads, eqs_per_thread) = thread_chunk_pow2(MQOM_M, threads);
    let kk_ref = &kk_pairs;
    let mut partials = vec![[0u8; F512_BYTES]; eq_threads];
    std::thread::scope(|s| {
        for (tid, slot) in partials.iter_mut().enumerate() {
            let start_e = tid * eqs_per_thread;
            let end_e = (start_e + eqs_per_thread).min(MQOM_M);
            s.spawn(move || {
                let mut raw = vec![0u8; eq_bytes];
                let mut acc_loc = [0u8; F512_BYTES];
                for e in start_e..end_e {
                    expand_eq_coeffs(seed_mq, e, &mut raw);
                    let mut b = [[0u8; F512_BYTES]; 4];
                    for k in 0..MQOM_PAIRS {
                        let c = get_crumb(&raw, k) as usize;
                        if c != 0 {
                            f512_xor_inplace(&mut b[c], &kk_ref[k]);
                        }
                    }
                    let mut eq_val = b[1];
                    f512_xor_inplace(&mut eq_val, &b[3]);
                    let mut w = b[2];
                    f512_xor_inplace(&mut w, &b[3]);
                    f512_xor_mul_f8(&mut eq_val, &w, 0xD6);
                    let term = f512_mul(&gammas[e], &eq_val);
                    f512_xor_inplace(&mut acc_loc, &term);
                }
                *slot = acc_loc;
            });
        }
    });

    let mut total = [0u8; F512_BYTES];
    for p_acc in &partials {
        f512_xor_inplace(&mut total, p_acc);
    }
    total
}

#[derive(Clone)]
pub struct MqomPublicKey {
    pub seed_mq: [u8; 64],
    pub y_packed: [u8; MQOM_Y_BYTES],
}

impl MqomPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MQOM_PK_BYTES);
        out.extend_from_slice(&self.seed_mq);
        out.extend_from_slice(&self.y_packed);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != MQOM_PK_BYTES {
            return Err("Invalid BastionMQOM-512 public key length");
        }
        let mut seed_mq = [0u8; 64];
        let mut y_packed = [0u8; MQOM_Y_BYTES];
        seed_mq.copy_from_slice(&bytes[..64]);
        y_packed.copy_from_slice(&bytes[64..]);
        Ok(Self { seed_mq, y_packed })
    }

    pub fn compact_commitment(&self) -> [u8; 64] {
        bastion_hash_512_chunks(b"BASTION-MQOM-PK-COMMIT-v14", &[&self.seed_mq, &self.y_packed])
    }
}

#[derive(Clone)]
pub struct MqomSecretKey {
    pub x_packed: [u8; MQOM_WITNESS_BYTES],
    pub prf_key: [u8; 64],
    pub pk: MqomPublicKey,
}

impl Drop for MqomSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.x_packed);
        zeroize_bytes(&mut self.prf_key);
    }
}

impl core::fmt::Debug for MqomSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MqomSecretKey([REDACTED])")
    }
}

pub fn validate_secret_key(sk: &MqomSecretKey) -> bool {
    let mut y_check = eval_mq_f4(&sk.pk.seed_mq, &sk.x_packed);
    let ok = ct_eq(&y_check, &sk.pk.y_packed);
    zeroize_bytes(&mut y_check);
    ok
}

pub fn keygen_from_seed(mut seed: [u8; 64]) -> (MqomPublicKey, MqomSecretKey) {
    let seed_mq = bastion_hash_512_chunks(b"BASTION-MQOM-SEEDMQ-v14", &[&seed]);
    let mut seed_x = bastion_hash_512_chunks(b"BASTION-MQOM-SEEDX-v14", &[&seed]);
    let prf_key = bastion_hash_512_chunks(b"BASTION-MQOM-PRF-v14", &[&seed]);
    zeroize_bytes(&mut seed);

    let mut x_packed = [0u8; MQOM_WITNESS_BYTES];
    bastion_xof_chunks(b"BASTION-MQOM-WITX-v14", &[&seed_x], &mut x_packed);
    zeroize_bytes(&mut seed_x);

    let y_packed = eval_mq_f4(&seed_mq, &x_packed);
    let pk = MqomPublicKey { seed_mq, y_packed };
    let sk = MqomSecretKey {
        x_packed,
        prf_key,
        pk: pk.clone(),
    };
    (pk, sk)
}

pub fn sign_hedged(sk: &MqomSecretKey, msg: &[u8], opt_rand: &[u8; 64]) -> Vec<u8> {
    let pk_bytes = sk.pk.to_bytes();
    let salt = bastion_hash_512_chunks(b"BASTION-MQOM-SALT-v14", &[&sk.prf_key, opt_rand, msg]);
    let mut master_root =
        bastion_hash_512_chunks(b"BASTION-MQOM-ROOTS-v14", &[&sk.prf_key, &salt, msg]);

    let (_, trees_per_thread) = thread_chunk_pow2(MQOM_TREES, MQOM_TREES);

    let mut tree_nodes: Vec<Vec<[u8; 64]>> = (0..MQOM_TREES).map(|_| Vec::new()).collect();
    let mut tree_us: Vec<Vec<u8>> = (0..MQOM_TREES).map(|_| Vec::new()).collect();
    let mut tree_com_bufs: Vec<Vec<u8>> = (0..MQOM_TREES).map(|_| Vec::new()).collect();
    let mut v_cols: Vec<Vec<u8>> = (0..MQOM_DELTA_BITS)
        .map(|_| vec![0u8; MQOM_VOLE_BYTES])
        .collect();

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
            let (vcols_chunk, vr) = vcols_rem.split_at_mut(take * MQOM_GGM_DEPTH);
            nodes_rem = nr;
            us_rem = ur;
            com_rem = cr;
            vcols_rem = vr;
            let st = start_t;
            start_t += take;
            s.spawn(move || {
                let mut tape = vec![0u8; MQOM_VOLE_BYTES];
                for local in 0..nodes_chunk.len() {
                    let t = st + local;
                    let t_bytes = (t as u32).to_le_bytes();
                    let mut root_t = bastion_hash_512_chunks(
                        b"BASTION-MQOM-TROOT-v14",
                        &[master_ref, &t_bytes],
                    );
                    let nodes = ggm_expand_tree(salt_ref, t as u32, &root_t);
                    zeroize_bytes(&mut root_t);
                    let leaves = &nodes[MQOM_PARTIES..2 * MQOM_PARTIES];

                    let mut u_t = vec![0u8; MQOM_VOLE_BYTES];
                    let mut com_buf = Vec::with_capacity(MQOM_PARTIES * 64);

                    for j in 0..MQOM_PARTIES {
                        let j_bytes = (j as u32).to_le_bytes();
                        let com_j = bastion_tweak_512(
                            b"BASTION-MQOM-COM-v14",
                            salt_ref,
                            &t_bytes,
                            &j_bytes,
                            &leaves[j],
                        );
                        com_buf.extend_from_slice(&com_j);
                        expand_leaf_tape(salt_ref, t as u32, j as u32, &leaves[j], &mut tape);
                        for i in 0..MQOM_VOLE_BYTES {
                            u_t[i] ^= tape[i];
                        }
                        for b in 0..MQOM_GGM_DEPTH {
                            if ((j >> b) & 1) == 1 {
                                let col = &mut vcols_chunk[local * MQOM_GGM_DEPTH + b];
                                for i in 0..MQOM_VOLE_BYTES {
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
    let mut d_witness = [0u8; MQOM_WITNESS_BYTES];
    for i in 0..MQOM_WITNESS_BYTES {
        d_witness[i] = sk.x_packed[i] ^ u0[i];
    }
    let mut c_corrs: Vec<Vec<u8>> = Vec::with_capacity(MQOM_TREES - 1);
    let mut h_coms = Vec::with_capacity(MQOM_TREES * 64);
    let t0_bytes = 0u32.to_le_bytes();
    let h_com_0 = bastion_hash_512_chunks(
        b"BASTION-MQOM-RCOM-v14",
        &[&salt, &t0_bytes, &tree_com_bufs[0], &d_witness],
    );
    h_coms.extend_from_slice(&h_com_0);
    for t in 1..MQOM_TREES {
        let mut c_t = vec![0u8; MQOM_VOLE_BYTES];
        for i in 0..MQOM_VOLE_BYTES {
            c_t[i] = u0[i] ^ tree_us[t][i];
        }
        let t_bytes = (t as u32).to_le_bytes();
        let h_com_t = bastion_hash_512_chunks(
            b"BASTION-MQOM-RCOM-v14",
            &[&salt, &t_bytes, &tree_com_bufs[t], &c_t],
        );
        h_coms.extend_from_slice(&h_com_t);
        c_corrs.push(c_t);
    }

    let h1 = bastion_hash_512_chunks(b"BASTION-MQOM-CH1-v14", &[&pk_bytes, msg, &salt, &h_coms]);
    let gammas = derive_gammas(&h1);

    let (mut m_tags, mut mask_tags) = combine_vole_columns_mqom(&v_cols);
    let mut u_star = [0u8; F512_BYTES];
    u_star.copy_from_slice(&u0[MQOM_WITNESS_BYTES..MQOM_VOLE_BYTES]);
    let mut v_star = horner_combine_mask(&mask_tags);

    let mut x_emb = [0u8; MQOM_N];
    for i in 0..MQOM_N {
        x_emb[i] = f4_to_f256_ct(get_crumb(&sk.x_packed, i));
    }

    let (mut a0_acc, mut a1_acc) =
        eval_prover_quicksilver(&sk.pk.seed_mq, &gammas, &m_tags, &x_emb);
    f512_xor_inplace(&mut a0_acc, &v_star);
    f512_xor_inplace(&mut a1_acc, &u_star);

    let (ctr, h2) = grind_h2(&h1, &a1_acc, &a0_acc);
    let (delta_indices, _) = derive_delta(&h2);

    let mut sig = Vec::with_capacity(MQOM_SIG_BYTES);
    sig.extend_from_slice(&salt);
    sig.extend_from_slice(&h2);
    sig.extend_from_slice(&ctr.to_le_bytes());
    sig.extend_from_slice(&a1_acc);
    sig.extend_from_slice(&d_witness);
    for c_t in &c_corrs {
        sig.extend_from_slice(c_t);
    }
    let open_start = sig.len();
    let tree_stride = MQOM_GGM_DEPTH * 64 + 64;
    let mut post_fault = false;
    for t in 0..MQOM_TREES {
        let hidden = delta_indices[t];
        let path = ggm_open_path(&tree_nodes[t], hidden);
        let hidden_seed = &tree_nodes[t][MQOM_PARTIES + hidden];
        for node in &path {
            if ct_eq(node, hidden_seed) {
                post_fault = true;
            }
            sig.extend_from_slice(node);
        }
        sig.extend_from_slice(&tree_com_bufs[t][hidden * 64..(hidden + 1) * 64]);
        let t_off = open_start + t * tree_stride;
        for d in 0..MQOM_GGM_DEPTH {
            if !ct_eq(&sig[t_off + d * 64..t_off + (d + 1) * 64], &path[d])
                || ct_eq(&sig[t_off + d * 64..t_off + (d + 1) * 64], hidden_seed)
            {
                post_fault = true;
            }
        }
        if !ct_eq(
            &sig[t_off + MQOM_GGM_DEPTH * 64..t_off + tree_stride],
            &tree_com_bufs[t][hidden * 64..(hidden + 1) * 64],
        ) {
            post_fault = true;
        }
    }
    if sig.len() != MQOM_SIG_BYTES
        || !ct_eq(&sig[..64], &salt)
        || !ct_eq(&sig[64..128], &h2)
        || !ct_eq(&sig[128..136], &ctr.to_le_bytes())
    {
        post_fault = true;
    }

    zeroize_bytes(&mut master_root);
    zeroize_bytes(&mut u0);
    zeroize_bytes(&mut x_emb);
    zeroize_bytes(&mut u_star);
    zeroize_bytes(&mut v_star);
    zeroize_bytes(&mut a0_acc);
    zeroize_bytes(&mut a1_acc);
    for col in &mut v_cols {
        zeroize_bytes(col);
    }
    for m in &mut m_tags {
        zeroize_bytes(m);
    }
    for m in &mut mask_tags {
        zeroize_bytes(m);
    }
    for u in &mut tree_us {
        zeroize_bytes(u);
    }
    for com_b in &mut tree_com_bufs {
        zeroize_bytes(com_b);
    }
    for nodes in &mut tree_nodes {
        for n in nodes {
            zeroize_bytes(n);
        }
    }

    if post_fault || ct_barrier_u8(verify(&sk.pk, msg, &sig) as u8) != 1 {
        zeroize_bytes(&mut sig);
        panic!("BastionMQOM-512 signing fault-injection check failed");
    }
    sig
}

pub fn verify(pk: &MqomPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != MQOM_SIG_BYTES {
        return false;
    }
    let mut pos = 0usize;
    let mut salt = [0u8; 64];
    salt.copy_from_slice(&sig[pos..pos + 64]);
    pos += 64;
    let mut h2 = [0u8; 64];
    h2.copy_from_slice(&sig[pos..pos + 64]);
    pos += 64;
    let mut ctr_bytes = [0u8; 8];
    ctr_bytes.copy_from_slice(&sig[pos..pos + 8]);
    pos += 8;

    if !check_pow_zero(&h2, MQOM_GRIND_BITS) {
        return false;
    }

    let mut a1_tilde = [0u8; F512_BYTES];
    a1_tilde.copy_from_slice(&sig[pos..pos + F512_BYTES]);
    pos += F512_BYTES;

    let d_witness = &sig[pos..pos + MQOM_WITNESS_BYTES];
    pos += MQOM_WITNESS_BYTES;

    let mut c_corrs: Vec<&[u8]> = Vec::with_capacity(MQOM_TREES - 1);
    for _ in 1..MQOM_TREES {
        c_corrs.push(&sig[pos..pos + MQOM_VOLE_BYTES]);
        pos += MQOM_VOLE_BYTES;
    }

    let (delta_indices, delta_elem) = derive_delta(&h2);
    let tree_stride = MQOM_GGM_DEPTH * 64 + 64;
    let open_start = pos;

    let (_, trees_per_thread) = thread_chunk_pow2(MQOM_TREES, MQOM_TREES);

    let mut h_com_list = vec![[0u8; 64]; MQOM_TREES];
    let mut q_cols: Vec<Vec<u8>> = (0..MQOM_DELTA_BITS)
        .map(|_| vec![0u8; MQOM_VOLE_BYTES])
        .collect();

    std::thread::scope(|s| {
        let salt_ref = &salt;
        let delta_ref = &delta_indices;
        let c_ref = &c_corrs;
        let mut hcom_rem = h_com_list.as_mut_slice();
        let mut qcols_rem = q_cols.as_mut_slice();
        let mut start_t = 0usize;
        while !hcom_rem.is_empty() {
            let take = trees_per_thread.min(hcom_rem.len());
            let (hcom_chunk, hr) = hcom_rem.split_at_mut(take);
            let (qcols_chunk, qr) = qcols_rem.split_at_mut(take * MQOM_GGM_DEPTH);
            hcom_rem = hr;
            qcols_rem = qr;
            let st = start_t;
            start_t += take;
            s.spawn(move || {
                let mut tape = vec![0u8; MQOM_VOLE_BYTES];
                for local in 0..hcom_chunk.len() {
                    let t = st + local;
                    let hidden = delta_ref[t];
                    let t_off = open_start + t * tree_stride;
                    let mut path = Vec::with_capacity(MQOM_GGM_DEPTH);
                    for d in 0..MQOM_GGM_DEPTH {
                        let mut node = [0u8; 64];
                        node.copy_from_slice(&sig[t_off + d * 64..t_off + (d + 1) * 64]);
                        path.push(node);
                    }
                    let hidden_com = &sig[t_off + MQOM_GGM_DEPTH * 64..t_off + tree_stride];
                    let leaves = ggm_reconstruct_leaves(salt_ref, t as u32, hidden, &path);

                    let t_bytes = (t as u32).to_le_bytes();
                    let mut com_buf = Vec::with_capacity(MQOM_PARTIES * 64);

                    for j in 0..MQOM_PARTIES {
                        if j == hidden {
                            com_buf.extend_from_slice(hidden_com);
                            continue;
                        }
                        let j_bytes = (j as u32).to_le_bytes();
                        let com_j = bastion_tweak_512(
                            b"BASTION-MQOM-COM-v14",
                            salt_ref,
                            &t_bytes,
                            &j_bytes,
                            &leaves[j],
                        );
                        com_buf.extend_from_slice(&com_j);
                        expand_leaf_tape(salt_ref, t as u32, j as u32, &leaves[j], &mut tape);
                        let mask = j ^ hidden;
                        for b in 0..MQOM_GGM_DEPTH {
                            if ((mask >> b) & 1) == 1 {
                                let col = &mut qcols_chunk[local * MQOM_GGM_DEPTH + b];
                                for i in 0..MQOM_VOLE_BYTES {
                                    col[i] ^= tape[i];
                                }
                            }
                        }
                    }

                    if t >= 1 {
                        let c_t = c_ref[t - 1];
                        for b in 0..MQOM_GGM_DEPTH {
                            if ((hidden >> b) & 1) == 1 {
                                let col = &mut qcols_chunk[local * MQOM_GGM_DEPTH + b];
                                for i in 0..MQOM_VOLE_BYTES {
                                    col[i] ^= c_t[i];
                                }
                            }
                        }
                    }

                    let corr_slice = if t == 0 { d_witness } else { c_ref[t - 1] };
                    hcom_chunk[local] = bastion_hash_512_chunks(
                        b"BASTION-MQOM-RCOM-v14",
                        &[salt_ref, &t_bytes, &com_buf, corr_slice],
                    );
                }
            });
        }
    });

    let mut h_coms = Vec::with_capacity(MQOM_TREES * 64);
    for hc in &h_com_list {
        h_coms.extend_from_slice(hc);
    }

    let pk_bytes = pk.to_bytes();
    let h1_check =
        bastion_hash_512_chunks(b"BASTION-MQOM-CH1-v14", &[&pk_bytes, msg, &salt, &h_coms]);
    let gammas = derive_gammas(&h1_check);

    let (mut k_tags, mask_tags) = combine_vole_columns_mqom(&q_cols);
    for i in 0..MQOM_N {
        let d_emb = f4_to_f256_ct(get_crumb(d_witness, i));
        f512_xor_mul_f8(&mut k_tags[i], &delta_elem, d_emb);
    }

    let q_star = horner_combine_mask(&mask_tags);
    let mut b_acc = eval_verifier_quicksilver(&pk.seed_mq, &gammas, &k_tags);
    f512_xor_inplace(&mut b_acc, &q_star);

    let mut y_gamma = [0u8; F512_BYTES];
    for e in 0..MQOM_M {
        let y_emb = f4_to_f256_ct(get_crumb(&pk.y_packed, e));
        f512_xor_mul_f8(&mut y_gamma, &gammas[e], y_emb);
    }
    let delta2 = f512_mul(&delta_elem, &delta_elem);
    let d2_y = f512_mul(&delta2, &y_gamma);
    f512_xor_inplace(&mut b_acc, &d2_y);

    let delta_a1 = f512_mul(&delta_elem, &a1_tilde);
    let mut a0_check = b_acc;
    f512_xor_inplace(&mut a0_check, &delta_a1);

    let h2_check = bastion_hash_512_chunks(
        b"BASTION-MQOM-CH2-v14",
        &[&h1_check, &a1_tilde, &a0_check, &ctr_bytes],
    );
    ct_eq(&h2, &h2_check)
}
