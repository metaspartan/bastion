use crate::ct::{ct_eq, ct_select, zeroize_bytes, zeroize_u64};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};

pub const PARAM_P: usize = 196_613;
pub const PARAM_WORDS: usize = (PARAM_P + 63) / 64;
pub const PARAM_BYTES: usize = (PARAM_P + 7) / 8;
pub const PARAM_OMEGA: usize = 263;
pub const PARAM_OMEGA_R: usize = 277;
pub const PARAM_OMEGA_E: usize = 277;
pub const RS_N: usize = 128;
pub const RS_K: usize = 64;
pub const RS_T: usize = 32;
pub const RM_REP: usize = 12;

pub const CODE_PK_BYTES: usize = 64 + PARAM_BYTES;
pub const CODE_SK_BYTES: usize = 64 + 64 + CODE_PK_BYTES;
pub const CODE_CT_BYTES: usize = 2 * PARAM_BYTES + 64;

const GF_POLY: u16 = 0x11D;

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

fn build_gf_tables() -> GfTables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    for i in 0..255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= GF_POLY;
        }
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    GfTables { exp, log }
}

#[inline]
fn gf_mul(t: &GfTables, a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    t.exp[t.log[a as usize] as usize + t.log[b as usize] as usize]
}

#[inline]
fn gf_inv(t: &GfTables, a: u8) -> u8 {
    t.exp[255 - t.log[a as usize] as usize]
}

fn rs_generator(t: &GfTables) -> [u8; 65] {
    let mut g = [0u8; 65];
    g[0] = 1;
    let mut deg = 0usize;
    for i in 1..=64 {
        let root = t.exp[i];
        for j in (1..=deg + 1).rev() {
            g[j] = g[j - 1] ^ gf_mul(t, g[j], root);
        }
        g[0] = gf_mul(t, g[0], root);
        deg += 1;
    }
    g
}

fn rs_encode(msg: &[u8; RS_K]) -> [u8; RS_N] {
    let t = build_gf_tables();
    let gen = rs_generator(&t);
    let mut rem = [0u8; 64];
    for i in (0..RS_K).rev() {
        let feedback = msg[i] ^ rem[63];
        for j in (1..64).rev() {
            rem[j] = rem[j - 1] ^ gf_mul(&t, feedback, gen[j]);
        }
        rem[0] = gf_mul(&t, feedback, gen[0]);
    }
    let mut cw = [0u8; RS_N];
    cw[..64].copy_from_slice(&rem);
    cw[64..].copy_from_slice(msg);
    cw
}

fn rs_decode(received: &[u8; RS_N]) -> [u8; RS_K] {
    let t = build_gf_tables();
    let mut syn = [0u8; 64];
    let mut all_zero = true;
    for i in 0..64 {
        let alpha_i = t.exp[i + 1];
        let mut acc = 0u8;
        for j in (0..RS_N).rev() {
            acc = gf_mul(&t, acc, alpha_i) ^ received[j];
        }
        syn[i] = acc;
        if acc != 0 {
            all_zero = false;
        }
    }
    if all_zero {
        let mut out = [0u8; RS_K];
        out.copy_from_slice(&received[64..]);
        return out;
    }

    let mut c = [0u8; 65];
    let mut b = [0u8; 65];
    c[0] = 1;
    b[0] = 1;
    let mut l = 0usize;
    let mut m = 1usize;
    let mut bb = 1u8;

    for n in 0..64 {
        let mut d = syn[n];
        for i in 1..=l {
            d ^= gf_mul(&t, c[i], syn[n - i]);
        }
        if d == 0 {
            m += 1;
        } else if 2 * l <= n {
            let temp = c;
            let coef = gf_mul(&t, d, gf_inv(&t, bb));
            for i in m..65 {
                c[i] ^= gf_mul(&t, coef, b[i - m]);
            }
            l = n + 1 - l;
            b = temp;
            bb = d;
            m = 1;
        } else {
            let coef = gf_mul(&t, d, gf_inv(&t, bb));
            for i in m..65 {
                c[i] ^= gf_mul(&t, coef, b[i - m]);
            }
            m += 1;
        }
    }

    let mut omega = [0u8; 64];
    for i in 0..64 {
        let mut acc = 0u8;
        for j in 0..=i.min(l) {
            acc ^= gf_mul(&t, c[j], syn[i - j]);
        }
        omega[i] = acc;
    }

    let mut corrected = *received;
    for pos in 0..RS_N {
        let x_inv = t.exp[(255 - pos) % 255];
        let mut eval_c = 0u8;
        let mut x_pow = 1u8;
        for j in 0..=l {
            eval_c ^= gf_mul(&t, c[j], x_pow);
            x_pow = gf_mul(&t, x_pow, x_inv);
        }
        if eval_c == 0 {
            let mut eval_omega = 0u8;
            let mut xp = 1u8;
            for j in 0..l {
                eval_omega ^= gf_mul(&t, omega[j], xp);
                xp = gf_mul(&t, xp, x_inv);
            }
            let mut eval_deriv = 0u8;
            let mut xp_even = 1u8;
            let x_inv_sq = gf_mul(&t, x_inv, x_inv);
            let mut j = 1usize;
            while j <= l {
                eval_deriv ^= gf_mul(&t, c[j], xp_even);
                xp_even = gf_mul(&t, xp_even, x_inv_sq);
                j += 2;
            }
            if eval_deriv != 0 {
                let err = gf_mul(&t, eval_omega, gf_inv(&t, eval_deriv));
                corrected[pos] ^= err;
            }
        }
    }

    let mut out = [0u8; RS_K];
    out.copy_from_slice(&corrected[64..]);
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
        if bit != 0 {
            if x < 64 {
                lo |= 1u64 << x;
            } else {
                hi |= 1u64 << (x - 64);
            }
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
    let mut best_idx = 0usize;
    let mut best_abs = -1i32;
    for i in 0..128 {
        let v = scores[i].abs();
        if v > best_abs {
            best_abs = v;
            best_idx = i;
        }
    }
    let mut byte = (best_idx & 0x7F) as u8;
    if scores[best_idx] < 0 {
        byte |= 0x80;
    }
    byte
}

fn encode_message(msg: &[u8; 64]) -> Vec<u64> {
    let rs_cw = rs_encode(msg);
    let mut words = vec![0u64; PARAM_WORDS];
    let mut w_idx = 0usize;
    for &b in &rs_cw {
        let cw = rm17_encode_byte(b);
        for _ in 0..RM_REP {
            words[w_idx] = cw[0];
            words[w_idx + 1] = cw[1];
            w_idx += 2;
        }
    }
    mask_top_word(&mut words);
    words
}

fn decode_message(words: &[u64]) -> [u8; 64] {
    let mut rs_rec = [0u8; RS_N];
    let mut w_idx = 0usize;
    for i in 0..RS_N {
        let mut blocks = [[0u64; 2]; RM_REP];
        for r in 0..RM_REP {
            blocks[r][0] = words[w_idx];
            blocks[r][1] = words[w_idx + 1];
            w_idx += 2;
        }
        rs_rec[i] = rm17_decode_soft(&blocks);
    }
    rs_decode(&rs_rec)
}

#[inline]
fn mask_top_word(words: &mut [u64]) {
    let rem = PARAM_P % 64;
    if rem != 0 {
        words[PARAM_WORDS - 1] &= (1u64 << rem) - 1;
    }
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
        let end = (start + 8).min(bytes.len());
        let mut buf = [0u8; 8];
        buf[..end - start].copy_from_slice(&bytes[start..end]);
        words[i] = u64::from_le_bytes(buf);
    }
    mask_top_word(&mut words);
    words
}

fn expand_dense(domain: &[u8], seed: &[u8; 64]) -> Vec<u64> {
    let mut raw = vec![0u8; PARAM_BYTES];
    bastion_xof_chunks(domain, &[seed], &mut raw);
    bytes_to_words(&raw)
}

fn sample_fixed_weight(domain: &[u8], seed: &[u8; 64], weight: usize) -> Vec<usize> {
    let mut buf = vec![0u8; weight * 8 + 1024];
    bastion_xof_chunks(domain, &[seed], &mut buf);
    let mut used = vec![false; PARAM_P];
    let mut positions = Vec::with_capacity(weight);
    let mut offset = 0usize;
    let mut counter = 0u64;
    let limit = (u32::MAX as usize / PARAM_P) * PARAM_P;
    while positions.len() < weight {
        if offset + 4 > buf.len() {
            counter += 1;
            let ctr_bytes = counter.to_le_bytes();
            bastion_xof_chunks(domain, &[seed, &ctr_bytes], &mut buf);
            offset = 0;
        }
        let v = u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if v < limit {
            let pos = v % PARAM_P;
            if !used[pos] {
                used[pos] = true;
                positions.push(pos);
            }
        }
    }
    positions
}

fn sparse_to_words(positions: &[usize]) -> Vec<u64> {
    let mut words = vec![0u64; PARAM_WORDS];
    for &p in positions {
        words[p >> 6] |= 1u64 << (p & 63);
    }
    words
}

fn xor_words_inplace(dst: &mut [u64], src: &[u64]) {
    for i in 0..PARAM_WORDS {
        dst[i] ^= src[i];
    }
}

fn poly_mul_sparse(dense: &[u64], sparse: &[usize]) -> Vec<u64> {
    let ext_words = 2 * PARAM_WORDS;
    let mut acc = vec![0u64; ext_words];
    for &shift in sparse {
        let ws = shift >> 6;
        let bs = shift & 63;
        if bs == 0 {
            for i in 0..PARAM_WORDS {
                acc[i + ws] ^= dense[i];
            }
        } else {
            let inv_bs = 64 - bs;
            for i in 0..PARAM_WORDS {
                let v = dense[i];
                acc[i + ws] ^= v << bs;
                acc[i + ws + 1] ^= v >> inv_bs;
            }
        }
    }
    let mut res = vec![0u64; PARAM_WORDS];
    res.copy_from_slice(&acc[..PARAM_WORDS]);
    let hi_ws = PARAM_P >> 6;
    let hi_bs = PARAM_P & 63;
    for i in 0..PARAM_WORDS {
        let src_idx = i + hi_ws;
        if src_idx < ext_words {
            let lo_part = acc[src_idx] >> hi_bs;
            let hi_part = if hi_bs != 0 && src_idx + 1 < ext_words {
                acc[src_idx + 1] << (64 - hi_bs)
            } else {
                0
            };
            res[i] ^= lo_part | hi_part;
        }
    }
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
        let mut seed_h = [0u8; 64];
        seed_h.copy_from_slice(&bytes[..64]);
        let s_bytes = bytes[64..].to_vec();
        Ok(Self { seed_h, s_bytes })
    }
}

#[derive(Clone)]
pub struct CodeSecretKey {
    pub seed_sk: [u8; 64],
    pub z_implicit: [u8; 64],
    pub pk: CodePublicKey,
}

impl Drop for CodeSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed_sk);
        zeroize_bytes(&mut self.z_implicit);
    }
}

#[derive(Clone)]
pub struct CodeCiphertext {
    pub u_bytes: Vec<u8>,
    pub v_bytes: Vec<u8>,
    pub d_tag: [u8; 64],
}

impl CodeCiphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CODE_CT_BYTES);
        out.extend_from_slice(&self.u_bytes);
        out.extend_from_slice(&self.v_bytes);
        out.extend_from_slice(&self.d_tag);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != CODE_CT_BYTES {
            return Err("Invalid BastionCode-512 ciphertext length");
        }
        let u_bytes = bytes[..PARAM_BYTES].to_vec();
        let v_bytes = bytes[PARAM_BYTES..2 * PARAM_BYTES].to_vec();
        let mut d_tag = [0u8; 64];
        d_tag.copy_from_slice(&bytes[2 * PARAM_BYTES..]);
        Ok(Self {
            u_bytes,
            v_bytes,
            d_tag,
        })
    }
}

pub fn keygen_from_seed(seed: [u8; 64]) -> (CodePublicKey, CodeSecretKey) {
    let seed_h = bastion_hash_512_chunks(b"BASTION-CODE-SEED-H-v1", &[&seed]);
    let seed_sk = bastion_hash_512_chunks(b"BASTION-CODE-SEED-SK-v1", &[&seed]);
    let z_implicit = bastion_hash_512_chunks(b"BASTION-CODE-SEED-Z-v1", &[&seed]);

    let h = expand_dense(b"BASTION-CODE-POLY-H-v1", &seed_h);
    let x_pos = sample_fixed_weight(b"BASTION-CODE-VEC-X-v1", &seed_sk, PARAM_OMEGA);
    let y_pos = sample_fixed_weight(b"BASTION-CODE-VEC-Y-v1", &seed_sk, PARAM_OMEGA);

    let mut s = poly_mul_sparse(&h, &y_pos);
    let mut x_words = sparse_to_words(&x_pos);
    xor_words_inplace(&mut s, &x_words);
    zeroize_u64(&mut x_words);

    let pk = CodePublicKey {
        seed_h,
        s_bytes: words_to_bytes(&s),
    };
    let sk = CodeSecretKey {
        seed_sk,
        z_implicit,
        pk: pk.clone(),
    };
    (pk, sk)
}

fn pke_encrypt(pk: &CodePublicKey, msg: &[u8; 64], theta: &[u8; 64]) -> (Vec<u8>, Vec<u8>) {
    let h = expand_dense(b"BASTION-CODE-POLY-H-v1", &pk.seed_h);
    let s = bytes_to_words(&pk.s_bytes);

    let r1_pos = sample_fixed_weight(b"BASTION-CODE-R1-v1", theta, PARAM_OMEGA_R);
    let r2_pos = sample_fixed_weight(b"BASTION-CODE-R2-v1", theta, PARAM_OMEGA_R);
    let e_pos = sample_fixed_weight(b"BASTION-CODE-ERR-v1", theta, PARAM_OMEGA_E);

    let mut u = poly_mul_sparse(&h, &r2_pos);
    let r1_words = sparse_to_words(&r1_pos);
    xor_words_inplace(&mut u, &r1_words);

    let mut v = encode_message(msg);
    let sr2 = poly_mul_sparse(&s, &r2_pos);
    let e_words = sparse_to_words(&e_pos);
    xor_words_inplace(&mut v, &sr2);
    xor_words_inplace(&mut v, &e_words);

    (words_to_bytes(&u), words_to_bytes(&v))
}

fn pke_decrypt(sk: &CodeSecretKey, u_bytes: &[u8], v_bytes: &[u8]) -> [u8; 64] {
    let y_pos = sample_fixed_weight(b"BASTION-CODE-VEC-Y-v1", &sk.seed_sk, PARAM_OMEGA);
    let u = bytes_to_words(u_bytes);
    let mut v = bytes_to_words(v_bytes);
    let uy = poly_mul_sparse(&u, &y_pos);
    xor_words_inplace(&mut v, &uy);
    decode_message(&v)
}

pub fn encaps_from_seed(pk: &CodePublicKey, m: [u8; 64]) -> (CodeCiphertext, [u8; 64]) {
    let pk_bytes = pk.to_bytes();
    let pk_hash = bastion_hash_512_chunks(b"BASTION-CODE-PKH-v1", &[&pk_bytes]);
    let theta = bastion_hash_512_chunks(b"BASTION-CODE-THETA-v1", &[&m, &pk_hash]);
    let d_tag = bastion_hash_512_chunks(b"BASTION-CODE-DTAG-v1", &[&m, &pk_hash]);
    let (u_bytes, v_bytes) = pke_encrypt(pk, &m, &theta);
    let ct = CodeCiphertext {
        u_bytes,
        v_bytes,
        d_tag,
    };
    let ct_bytes = ct.to_bytes();
    let ss = bastion_hash_512_chunks(b"BASTION-CODE-SS-v1", &[&m, &ct_bytes, &pk_hash]);
    (ct, ss)
}

pub fn decaps(sk: &CodeSecretKey, ct: &CodeCiphertext) -> [u8; 64] {
    let pk_bytes = sk.pk.to_bytes();
    let pk_hash = bastion_hash_512_chunks(b"BASTION-CODE-PKH-v1", &[&pk_bytes]);
    let m_prime = pke_decrypt(sk, &ct.u_bytes, &ct.v_bytes);
    let theta_prime = bastion_hash_512_chunks(b"BASTION-CODE-THETA-v1", &[&m_prime, &pk_hash]);
    let d_prime = bastion_hash_512_chunks(b"BASTION-CODE-DTAG-v1", &[&m_prime, &pk_hash]);
    let (u_prime, v_prime) = pke_encrypt(&sk.pk, &m_prime, &theta_prime);

    let ok_u = ct_eq(&u_prime, &ct.u_bytes);
    let ok_v = ct_eq(&v_prime, &ct.v_bytes);
    let ok_d = ct_eq(&d_prime, &ct.d_tag);
    let valid = ok_u && ok_v && ok_d;

    let ct_bytes = ct.to_bytes();
    let ss_real = bastion_hash_512_chunks(b"BASTION-CODE-SS-v1", &[&m_prime, &ct_bytes, &pk_hash]);
    let ss_rej = bastion_hash_512_chunks(
        b"BASTION-CODE-REJ-v1",
        &[&sk.z_implicit, &ct_bytes, &pk_hash],
    );

    let mut out = [0u8; 64];
    ct_select(valid, &ss_real, &ss_rej, &mut out);
    out
}
