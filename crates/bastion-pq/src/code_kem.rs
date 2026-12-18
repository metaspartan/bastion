use crate::ct::{
    ct_abs_i32, ct_all_lt_usize, ct_barrier_u64, ct_barrier_u8, ct_bit_u64, ct_eq,
    ct_eq_mask_usize, ct_gt_mask_i32, ct_le_mask_u32, ct_lt_mask_u32, ct_lt_mask_usize, ct_mod_u32,
    ct_nonzero_mask_u8, ct_select, ct_zero_mask_u8, fresh_mask_seed, gf256_inv_ct, gf256_mul_ct,
    zeroize_bytes, zeroize_i32, zeroize_u64, zeroize_usize,
};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};

pub const PARAM_P: usize = 180_259;
pub const PARAM_WORDS: usize = (PARAM_P + 63) / 64;
pub const PARAM_BYTES: usize = (PARAM_P + 7) / 8;
pub const PARAM_OMEGA: usize = 269;
pub const PARAM_OMEGA_R: usize = 275;
pub const PARAM_OMEGA_E: usize = 275;
pub const RS_N: usize = 126;
pub const RS_K: usize = 64;
pub const RS_PARITY: usize = RS_N - RS_K;
pub const RS_T: usize = RS_PARITY / 2;
pub const RM_REP: usize = 11;
pub const CODE_V_BITS: usize = RS_N * 128 * RM_REP;
pub const CODE_V_BYTES: usize = CODE_V_BITS / 8;

pub const CODE_PK_BYTES: usize = 64 + PARAM_BYTES;
pub const CODE_SK_BYTES: usize = 64 + 64 + CODE_PK_BYTES;
pub const CODE_CT_BYTES: usize = PARAM_BYTES + CODE_V_BYTES;

const GF_POLY: u16 = 0x11D;
const TAIL_PAD_MASK: u8 = !((1u8 << (PARAM_P & 7)) - 1);
const PARAM_P_MU: u64 = ((1u128 << 64) / (PARAM_P as u128)) as u64;

struct GfTables {
    exp: [u8; 512],
}

fn build_gf_tables() -> GfTables {
    let mut exp = [0u8; 512];
    let mut x: u16 = 1;
    for i in 0..255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= GF_POLY;
        }
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    GfTables { exp }
}

#[inline]
fn gf_mul(_t: &GfTables, a: u8, b: u8) -> u8 {
    gf256_mul_ct(a, b)
}

#[inline]
fn gf_inv(_t: &GfTables, a: u8) -> u8 {
    gf256_inv_ct(a)
}

fn rs_generator(t: &GfTables) -> [u8; RS_PARITY + 1] {
    let mut g = [0u8; RS_PARITY + 1];
    g[0] = 1;
    let mut deg = 0usize;
    for i in 1..=RS_PARITY {
        let root = t.exp[i];
        for j in (1..=deg + 1).rev() {
            g[j] = g[j - 1] ^ gf_mul(t, g[j], root);
        }
        g[0] = gf_mul(t, g[0], root);
        deg += 1;
    }
    g
}

pub fn rs_encode_block(msg: &[u8; RS_K]) -> [u8; RS_N] {
    let t = build_gf_tables();
    let gen = rs_generator(&t);
    let mut rem = [0u8; RS_PARITY];
    for i in (0..RS_K).rev() {
        let feedback = msg[i] ^ rem[RS_PARITY - 1];
        for j in (1..RS_PARITY).rev() {
            rem[j] = rem[j - 1] ^ gf_mul(&t, feedback, gen[j]);
        }
        rem[0] = gf_mul(&t, feedback, gen[0]);
    }
    let mut cw = [0u8; RS_N];
    cw[..RS_PARITY].copy_from_slice(&rem);
    cw[RS_PARITY..].copy_from_slice(msg);
    zeroize_bytes(&mut rem);
    cw
}

pub fn rs_decode_block_ct(received: &[u8; RS_N]) -> [u8; RS_K] {
    let t = build_gf_tables();
    let mut syn = [0u8; RS_PARITY];
    for i in 0..RS_PARITY {
        let alpha_i = t.exp[i + 1];
        let mut acc = 0u8;
        for j in (0..RS_N).rev() {
            acc = gf_mul(&t, acc, alpha_i) ^ received[j];
        }
        syn[i] = acc;
    }

    let mut c = [0u8; RS_PARITY + 1];
    let mut b_shift = [0u8; RS_PARITY + 1];
    let mut temp = [0u8; RS_PARITY + 1];
    c[0] = 1;
    b_shift[1] = 1;
    let mut l: u32 = 0;
    let mut bb: u8 = 1;

    for n in 0..RS_PARITY {
        let mut d = syn[n];
        for i in 1..=n {
            d ^= gf_mul(&t, c[i], syn[n - i]);
        }
        let d_nz = ct_nonzero_mask_u8(d);
        let cond_update = d_nz & ct_le_mask_u32(2 * l, n as u32);
        let coef = gf_mul(&t, d, gf_inv(&t, bb)) & d_nz;
        temp.copy_from_slice(&c);
        for i in 0..=RS_PARITY {
            c[i] ^= gf_mul(&t, coef, b_shift[i]);
        }
        let new_l = ((n as u32) + 1).wrapping_sub(l);
        let cu32 = 0u32.wrapping_sub((cond_update & 1) as u32);
        l = (new_l & cu32) | (l & !cu32);
        bb = (d & cond_update) | (bb & !cond_update);
        for i in (1..=RS_PARITY).rev() {
            b_shift[i] = (temp[i - 1] & cond_update) | (b_shift[i - 1] & !cond_update);
        }
        b_shift[0] = 0;
    }

    let mut omega = [0u8; RS_PARITY];
    for i in 0..RS_PARITY {
        let mut acc = 0u8;
        for j in 0..=i {
            acc ^= gf_mul(&t, c[j], syn[i - j]);
        }
        omega[i] = acc;
    }

    let mut corrected = *received;
    for pos in 0..RS_N {
        let x_inv = t.exp[(255 - pos) % 255];
        let mut eval_c = 0u8;
        let mut eval_omega = 0u8;
        let mut x_pow = 1u8;
        for j in 0..RS_PARITY {
            eval_c ^= gf_mul(&t, c[j], x_pow);
            let lt_l = !ct_le_mask_u32(l, j as u32);
            eval_omega ^= gf_mul(&t, omega[j] & lt_l, x_pow);
            x_pow = gf_mul(&t, x_pow, x_inv);
        }
        eval_c ^= gf_mul(&t, c[RS_PARITY], x_pow);

        let mut eval_deriv = 0u8;
        let mut xp_even = 1u8;
        let x_inv_sq = gf_mul(&t, x_inv, x_inv);
        let mut j = 1usize;
        while j < RS_PARITY {
            eval_deriv ^= gf_mul(&t, c[j], xp_even);
            xp_even = gf_mul(&t, xp_even, x_inv_sq);
            j += 2;
        }

        let is_root = ct_zero_mask_u8(eval_c);
        let deriv_nz = ct_nonzero_mask_u8(eval_deriv);
        let deg_ok = ct_le_mask_u32(l, RS_T as u32);
        let err = gf_mul(&t, eval_omega, gf_inv(&t, eval_deriv));
        corrected[pos] ^= err & is_root & deriv_nz & deg_ok;
    }

    let mut out = [0u8; RS_K];
    out.copy_from_slice(&corrected[RS_PARITY..]);
    zeroize_bytes(&mut syn);
    zeroize_bytes(&mut c);
    zeroize_bytes(&mut b_shift);
    zeroize_bytes(&mut temp);
    zeroize_bytes(&mut omega);
    zeroize_bytes(&mut corrected);
    out
}

fn rm17_encode_byte(byte: u8) -> [u64; 2] {
    let mut lo = 0u64;
    let mut hi = 0u64;
    let c0 = (byte >> 7) & 1;
    for x in 0..128usize {
        let mut bit = c0;
        for k in 0..7 {
            bit ^= ((byte >> k) & 1) & (((x >> k) & 1) as u8);
        }
        let b64 = bit as u64;
        if x < 64 {
            lo |= b64 << x;
        } else {
            hi |= b64 << (x - 64);
        }
    }
    [lo, hi]
}

fn rm17_decode_soft(blocks: &[[u64; 2]; RM_REP]) -> u8 {
    let mut scores = [0i32; 128];
    for blk in blocks {
        for i in 0..64 {
            let b0 = ((blk[0] >> i) & 1) as i32;
            scores[i] += 1 - 2 * b0;
            let b1 = ((blk[1] >> i) & 1) as i32;
            scores[i + 64] += 1 - 2 * b1;
        }
    }
    let mut step = 1usize;
    while step < 128 {
        let mut i = 0usize;
        while i < 128 {
            for j in 0..step {
                let a = scores[i + j];
                let b = scores[i + j + step];
                scores[i + j] = a + b;
                scores[i + j + step] = a - b;
            }
            i += 2 * step;
        }
        step <<= 1;
    }
    let mut best_idx = 0u32;
    let mut best_abs = -1i32;
    let mut best_score = 0i32;
    for i in 0..128u32 {
        let s = scores[i as usize];
        let v = ct_abs_i32(s);
        let gt = ct_gt_mask_i32(v, best_abs);
        let gt_i = gt as i32;
        best_abs = (v & gt_i) | (best_abs & !gt_i);
        best_idx = (i & gt) | (best_idx & !gt);
        best_score = (s & gt_i) | (best_score & !gt_i);
    }
    zeroize_i32(&mut scores);
    let sign_bit = (((best_score as u32) >> 31) as u8) << 7;
    ((best_idx & 0x7F) as u8) | sign_bit
}

fn encode_message(msg: &[u8; 64]) -> Vec<u64> {
    let mut rs_cw = rs_encode_block(msg);
    let mut words = vec![0u64; PARAM_WORDS];
    let mut w_idx = 0usize;
    for &b in &rs_cw {
        let mut cw = rm17_encode_byte(b);
        for _ in 0..RM_REP {
            words[w_idx] = cw[0];
            words[w_idx + 1] = cw[1];
            w_idx += 2;
        }
        zeroize_u64(&mut cw);
    }
    zeroize_bytes(&mut rs_cw);
    mask_top_word(&mut words);
    words
}

fn decode_message(words: &[u64]) -> [u8; 64] {
    let mut rs_rec = [0u8; RS_N];
    let mut w_idx = 0usize;
    let mut blocks = [[0u64; 2]; RM_REP];
    for i in 0..RS_N {
        for r in 0..RM_REP {
            blocks[r][0] = words[w_idx];
            blocks[r][1] = words[w_idx + 1];
            w_idx += 2;
        }
        rs_rec[i] = rm17_decode_soft(&blocks);
    }
    for blk in &mut blocks {
        zeroize_u64(blk);
    }
    let msg = rs_decode_block_ct(&rs_rec);
    zeroize_bytes(&mut rs_rec);
    msg
}

#[inline]
fn mask_top_word(words: &mut [u64]) {
    let rem = PARAM_P % 64;
    if rem != 0 {
        words[PARAM_WORDS - 1] &= (1u64 << rem) - 1;
    }
}

#[inline]
fn tail_padding_valid(bytes: &[u8]) -> bool {
    bytes.len() == PARAM_BYTES && (bytes[PARAM_BYTES - 1] & TAIL_PAD_MASK) == 0
}

fn words_to_bytes(words: &[u64]) -> Vec<u8> {
    let mut out = vec![0u8; PARAM_BYTES];
    for (i, &w) in words.iter().enumerate() {
        let b = w.to_le_bytes();
        let start = i * 8;
        let end = (start + 8).min(PARAM_BYTES);
        out[start..end].copy_from_slice(&b[..end - start]);
    }
    out
}

fn bytes_to_words(bytes: &[u8]) -> Vec<u64> {
    let mut words = vec![0u64; PARAM_WORDS];
    for i in 0..PARAM_WORDS {
        let start = i * 8;
        if start < bytes.len() {
            let n = (bytes.len() - start).min(8);
            let mut buf = [0u8; 8];
            buf[..n].copy_from_slice(&bytes[start..start + n]);
            words[i] = u64::from_le_bytes(buf);
        }
    }
    mask_top_word(&mut words);
    words
}

fn expand_dense(domain: &[u8], seed: &[u8; 64]) -> Vec<u64> {
    let mut raw = vec![0u8; PARAM_BYTES];
    bastion_xof_chunks(domain, &[seed], &mut raw);
    let words = bytes_to_words(&raw);
    zeroize_bytes(&mut raw);
    words
}

fn sample_fixed_weight(domain: &[u8], seed: &[u8; 64], weight: usize) -> Vec<usize> {
    let fixed_steps = weight + 32;
    let buf_len = (weight * 8 + 1024).max(fixed_steps * 4 + 64);
    let mut buf = vec![0u8; buf_len];
    bastion_xof_chunks(domain, &[seed], &mut buf);
    let mut positions = vec![usize::MAX; weight];
    let mut count = 0usize;
    let mut offset = 0usize;
    let limit = (u32::MAX / (PARAM_P as u32)) * (PARAM_P as u32);
    for _ in 0..fixed_steps {
        let v = u32::from_le_bytes([buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]]);
        offset += 4;
        let in_range = ct_lt_mask_u32(v, limit);
        let pos = ct_mod_u32(v, PARAM_P as u32, PARAM_P_MU) as usize;
        let mut dup = 0u64;
        for k in 0..weight {
            let valid_slot = ct_lt_mask_usize(k, count);
            dup |= ct_eq_mask_usize(positions[k], pos) & valid_slot;
        }
        let need_more = ct_lt_mask_usize(count, weight);
        let accept = in_range & (!dup) & need_more;
        for k in 0..weight {
            let target = (ct_eq_mask_usize(k, count) & accept) as usize;
            positions[k] = (pos & target) | (positions[k] & !target);
        }
        count += (accept & 1) as usize;
    }
    let mut counter = 0u64;
    while count < weight {
        if offset + 4 > buf.len() {
            counter += 1;
            let ctr_bytes = counter.to_le_bytes();
            bastion_xof_chunks(domain, &[seed, &ctr_bytes], &mut buf);
            offset = 0;
        }
        let v = u32::from_le_bytes([buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]]);
        offset += 4;
        if v < limit {
            let pos = ct_mod_u32(v, PARAM_P as u32, PARAM_P_MU) as usize;
            let mut dup = 0u64;
            for k in 0..count {
                dup |= ct_eq_mask_usize(positions[k], pos);
            }
            if ct_barrier_u64(dup) == 0 {
                positions[count] = pos;
                count += 1;
            }
        }
    }
    zeroize_bytes(&mut buf);
    positions
}

fn sparse_to_words(positions: &[usize]) -> Vec<u64> {
    let mut words = vec![0u64; PARAM_WORDS];
    for &p in positions {
        let target_w = p >> 6;
        let bit = ct_bit_u64(p);
        for w in 0..PARAM_WORDS {
            let eq = ct_eq_mask_usize(w, target_w);
            words[w] |= bit & eq;
        }
    }
    words
}

pub fn sparse_to_words_for_audit(positions: &[usize]) -> Vec<u64> {
    sparse_to_words(positions)
}

pub fn sample_fixed_weight_for_audit(seed: &[u8; 64]) -> Vec<usize> {
    sample_fixed_weight(b"BASTION-CODE-AUDIT-v9", seed, PARAM_OMEGA)
}

fn xor_words_inplace(dst: &mut [u64], src: &[u64]) {
    for i in 0..PARAM_WORDS {
        dst[i] ^= src[i];
    }
}

fn rotate_left_public_p(src: &[u64], shift: usize, dst: &mut [u64]) {
    let sw = shift >> 6;
    let sb = shift & 63;
    let first_len = PARAM_P - shift;
    let first_words = (first_len + 63) / 64;
    if sb == 0 {
        for w in 0..first_words {
            dst[w] = src[sw + w];
        }
    } else {
        let inv_sb = 64 - sb;
        for w in 0..first_words {
            let idx = sw + w;
            let lo = src[idx] >> sb;
            let hi = if idx + 1 < PARAM_WORDS {
                src[idx + 1] << inv_sb
            } else {
                0
            };
            dst[w] = lo | hi;
        }
    }
    let rem = first_len & 63;
    if rem != 0 {
        dst[first_words - 1] &= (1u64 << rem) - 1;
    }
    for w in first_words..PARAM_WORDS {
        dst[w] = 0;
    }
    let dw0 = first_len >> 6;
    let db0 = first_len & 63;
    let tail_words = (shift + 63) / 64;
    if db0 == 0 {
        for i in 0..tail_words {
            let mut v = src[i];
            if (i + 1) * 64 > shift {
                v &= (1u64 << (shift - i * 64)) - 1;
            }
            let dw = dw0 + i;
            if dw < PARAM_WORDS {
                dst[dw] ^= v;
            }
        }
    } else {
        let inv_db0 = 64 - db0;
        for i in 0..tail_words {
            let mut v = src[i];
            if (i + 1) * 64 > shift {
                v &= (1u64 << (shift - i * 64)) - 1;
            }
            let dw = dw0 + i;
            if dw < PARAM_WORDS {
                dst[dw] ^= v << db0;
            }
            if dw + 1 < PARAM_WORDS {
                dst[dw + 1] ^= v >> inv_db0;
            }
        }
    }
    mask_top_word(dst);
}

fn rotate_left_oblivious_p(src: &[u64], shift: usize, dst: &mut [u64], tmp: &mut [u64]) {
    dst.copy_from_slice(src);
    for k in 0..18usize {
        let step = 1usize << k;
        rotate_left_public_p(dst, step, tmp);
        let mask = ct_barrier_u64(0u64.wrapping_sub(((shift >> k) & 1) as u64));
        let inv_mask = !mask;
        for w in 0..PARAM_WORDS {
            dst[w] = (tmp[w] & mask) | (dst[w] & inv_mask);
        }
    }
    mask_top_word(dst);
}

fn poly_mul_sparse(dense: &[u64], sparse: &[usize]) -> Vec<u64> {
    let mut res = vec![0u64; PARAM_WORDS];
    let mut rot = vec![0u64; PARAM_WORDS];
    let mut tmp = vec![0u64; PARAM_WORDS];
    for &p in sparse {
        let is_zero = ct_eq_mask_usize(p, 0) as usize;
        let left_shift = PARAM_P.wrapping_sub(p) & !is_zero;
        rotate_left_oblivious_p(dense, left_shift, &mut rot, &mut tmp);
        for w in 0..PARAM_WORDS {
            res[w] ^= rot[w];
        }
    }
    zeroize_u64(&mut rot);
    zeroize_u64(&mut tmp);
    mask_top_word(&mut res);
    res
}

#[derive(Clone)]
pub struct CodePublicKey {
    pub seed_h: [u8; 64],
    pub s_bytes: Vec<u8>,
}

impl CodePublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CODE_PK_BYTES);
        out.extend_from_slice(&self.seed_h);
        out.extend_from_slice(&self.s_bytes);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != CODE_PK_BYTES {
            return Err("Invalid BastionCode-512 public key length");
        }
        let s_slice = &bytes[64..];
        if !tail_padding_valid(s_slice) {
            return Err("Non-canonical BastionCode-512 public key padding bits");
        }
        let mut seed_h = [0u8; 64];
        seed_h.copy_from_slice(&bytes[..64]);
        let s_bytes = s_slice.to_vec();
        Ok(Self { seed_h, s_bytes })
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !tail_padding_valid(&self.s_bytes) {
            return Err("Invalid or non-canonical BastionCode-512 public key");
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct CodeSecretKey {
    pub seed_sk: [u8; 64],
    pub z_implicit: [u8; 64],
    pub y_pos: Vec<usize>,
    pub pk: CodePublicKey,
}

impl Drop for CodeSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed_sk);
        zeroize_bytes(&mut self.z_implicit);
        zeroize_usize(&mut self.y_pos);
    }
}

impl core::fmt::Debug for CodeSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CodeSecretKey([REDACTED])")
    }
}

#[derive(Clone)]
pub struct CodeCiphertext {
    pub u_bytes: Vec<u8>,
    pub v_bytes: Vec<u8>,
}

impl CodeCiphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CODE_CT_BYTES);
        out.extend_from_slice(&self.u_bytes);
        out.extend_from_slice(&self.v_bytes);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != CODE_CT_BYTES {
            return Err("Invalid BastionCode-512 ciphertext length");
        }
        let u_slice = &bytes[..PARAM_BYTES];
        let v_slice = &bytes[PARAM_BYTES..PARAM_BYTES + CODE_V_BYTES];
        if !tail_padding_valid(u_slice) {
            return Err("Non-canonical BastionCode-512 ciphertext padding bits");
        }
        let u_bytes = u_slice.to_vec();
        let v_bytes = v_slice.to_vec();
        Ok(Self { u_bytes, v_bytes })
    }
}

pub fn keygen_from_seed(mut seed: [u8; 64]) -> (CodePublicKey, CodeSecretKey) {
    let seed_h = bastion_hash_512_chunks(b"BASTION-CODE-SEED-H-v12", &[&seed]);
    let seed_sk = bastion_hash_512_chunks(b"BASTION-CODE-SEED-SK-v12", &[&seed]);
    let z_implicit = bastion_hash_512_chunks(b"BASTION-CODE-SEED-Z-v12", &[&seed]);
    zeroize_bytes(&mut seed);

    let h = expand_dense(b"BASTION-CODE-POLY-H-v12", &seed_h);
    let mut x_pos = sample_fixed_weight(b"BASTION-CODE-VEC-X-v12", &seed_sk, PARAM_OMEGA);
    let y_pos = sample_fixed_weight(b"BASTION-CODE-VEC-Y-v12", &seed_sk, PARAM_OMEGA);

    let mut s = poly_mul_sparse(&h, &y_pos);
    let mut x_words = sparse_to_words(&x_pos);
    xor_words_inplace(&mut s, &x_words);
    zeroize_u64(&mut x_words);
    zeroize_usize(&mut x_pos);

    let pk = CodePublicKey {
        seed_h,
        s_bytes: words_to_bytes(&s),
    };
    let sk = CodeSecretKey {
        seed_sk,
        z_implicit,
        y_pos,
        pk: pk.clone(),
    };
    (pk, sk)
}

fn pke_encrypt(pk: &CodePublicKey, msg: &[u8; 64], theta: &[u8; 64]) -> (Vec<u8>, Vec<u8>) {
    let h = expand_dense(b"BASTION-CODE-POLY-H-v12", &pk.seed_h);
    let s = bytes_to_words(&pk.s_bytes);

    let mut r1_pos = sample_fixed_weight(b"BASTION-CODE-R1-v12", theta, PARAM_OMEGA_R);
    let mut r2_pos = sample_fixed_weight(b"BASTION-CODE-R2-v12", theta, PARAM_OMEGA_R);
    let mut e_pos = sample_fixed_weight(b"BASTION-CODE-ERR-v12", theta, PARAM_OMEGA_E);

    let mut u = poly_mul_sparse(&h, &r2_pos);
    let mut r1_words = sparse_to_words(&r1_pos);
    xor_words_inplace(&mut u, &r1_words);

    let mut v = encode_message(msg);
    let mut sr2 = poly_mul_sparse(&s, &r2_pos);
    let mut e_words = sparse_to_words(&e_pos);
    xor_words_inplace(&mut v, &sr2);
    xor_words_inplace(&mut v, &e_words);

    let u_bytes = words_to_bytes(&u);
    let mut v_full = words_to_bytes(&v);
    let v_bytes = v_full[..CODE_V_BYTES].to_vec();
    zeroize_bytes(&mut v_full);
    zeroize_usize(&mut r1_pos);
    zeroize_usize(&mut r2_pos);
    zeroize_usize(&mut e_pos);
    zeroize_u64(&mut r1_words);
    zeroize_u64(&mut sr2);
    zeroize_u64(&mut e_words);
    zeroize_u64(&mut u);
    zeroize_u64(&mut v);
    (u_bytes, v_bytes)
}

fn pke_decrypt(sk: &CodeSecretKey, u_bytes: &[u8], v_bytes: &[u8]) -> [u8; 64] {
    let mut mask_seed = fresh_mask_seed(b"BASTION-CODE-DPA-MASK-v12", &sk.z_implicit, u_bytes);
    let mut u_mask = expand_dense(b"BASTION-CODE-DPA-POLY-v12", &mask_seed);
    let mut u_masked = bytes_to_words(u_bytes);
    xor_words_inplace(&mut u_masked, &u_mask);
    let mut v = bytes_to_words(v_bytes);
    let mut uy0 = poly_mul_sparse(&u_masked, &sk.y_pos);
    let mut uy1 = poly_mul_sparse(&u_mask, &sk.y_pos);
    xor_words_inplace(&mut v, &uy0);
    xor_words_inplace(&mut v, &uy1);
    let msg = decode_message(&v);
    zeroize_bytes(&mut mask_seed);
    zeroize_u64(&mut u_mask);
    zeroize_u64(&mut u_masked);
    zeroize_u64(&mut uy0);
    zeroize_u64(&mut uy1);
    zeroize_u64(&mut v);
    msg
}

pub fn encaps_from_seed(pk: &CodePublicKey, mut m: [u8; 64]) -> (CodeCiphertext, [u8; 64]) {
    assert!(pk.validate().is_ok(), "Invalid or non-canonical BastionCode-512 public key");
    let pk_bytes = pk.to_bytes();
    let pk_hash = bastion_hash_512_chunks(b"BASTION-CODE-PKH-v12", &[&pk_bytes]);
    let mut theta = bastion_hash_512_chunks(b"BASTION-CODE-THETA-v12", &[&m, &pk_hash]);
    let (u_bytes, v_bytes) = pke_encrypt(pk, &m, &theta);
    let ct = CodeCiphertext { u_bytes, v_bytes };
    let ct_bytes = ct.to_bytes();
    let ss = bastion_hash_512_chunks(b"BASTION-CODE-SS-v12", &[&m, &ct_bytes, &pk_hash]);
    zeroize_bytes(&mut theta);
    zeroize_bytes(&mut m);
    (ct, ss)
}

pub fn decaps(sk: &CodeSecretKey, ct: &CodeCiphertext) -> [u8; 64] {
    assert_eq!(sk.y_pos.len(), PARAM_OMEGA);
    assert!(ct_all_lt_usize(&sk.y_pos, PARAM_P));
    let pk_bytes = sk.pk.to_bytes();
    let pk_hash = bastion_hash_512_chunks(b"BASTION-CODE-PKH-v12", &[&pk_bytes]);
    let mut m_prime = pke_decrypt(sk, &ct.u_bytes, &ct.v_bytes);
    let mut theta_prime = bastion_hash_512_chunks(b"BASTION-CODE-THETA-v12", &[&m_prime, &pk_hash]);
    let (mut u_prime, mut v_prime) = pke_encrypt(&sk.pk, &m_prime, &theta_prime);

    let ok_u = ct_eq(&u_prime, &ct.u_bytes) as u8;
    let ok_v = ct_eq(&v_prime, &ct.v_bytes) as u8;
    let ok_pad = (tail_padding_valid(&ct.u_bytes) as u8) & ((ct.v_bytes.len() == CODE_V_BYTES) as u8);
    let ok_pk = sk.pk.validate().is_ok() as u8;
    let valid = ct_barrier_u8(ok_u & ok_v & ok_pad & ok_pk) == 1;

    let ct_bytes = ct.to_bytes();
    let mut ss_real = bastion_hash_512_chunks(b"BASTION-CODE-SS-v12", &[&m_prime, &ct_bytes, &pk_hash]);
    let mut ss_rej = bastion_hash_512_chunks(
        b"BASTION-CODE-REJ-v12",
        &[&sk.z_implicit, &ct_bytes, &pk_hash],
    );

    let mut out = [0u8; 64];
    ct_select(valid, &ss_real, &ss_rej, &mut out);

    zeroize_bytes(&mut m_prime);
    zeroize_bytes(&mut theta_prime);
    zeroize_bytes(&mut u_prime);
    zeroize_bytes(&mut v_prime);
    zeroize_bytes(&mut ss_real);
    zeroize_bytes(&mut ss_rej);
    out
}
