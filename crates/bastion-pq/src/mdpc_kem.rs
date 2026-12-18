use crate::ct::{
    ct_all_lt_usize, ct_barrier_u64, ct_barrier_u8, ct_bit_u64, ct_eq, ct_eq_mask_usize,
    ct_lt_mask_u32, ct_lt_mask_usize, ct_mod_u32, ct_select, ct_sort_usize, fresh_mask_seed,
    zeroize_bytes, zeroize_u16, zeroize_u64, zeroize_usize,
};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};

pub const BIKE_R: usize = 148_013;
pub const BIKE_D: usize = 279;
pub const BIKE_T: usize = 558;
pub const BIKE_WORDS: usize = (BIKE_R + 63) / 64;
pub const BIKE_R_BYTES: usize = (BIKE_R + 7) / 8;
pub const BIKE_PK_BYTES: usize = BIKE_R_BYTES;
pub const BIKE_CT_BYTES: usize = BIKE_R_BYTES + 64;
pub const BIKE_SK_BYTES: usize = 64;
pub const BIKE_SS_BYTES: usize = 64;

const LAST_WORD_BITS: usize = BIKE_R - (BIKE_WORDS - 1) * 64;
const LAST_WORD_MASK: u64 = if LAST_WORD_BITS == 64 {
    u64::MAX
} else {
    (1u64 << LAST_WORD_BITS) - 1
};
const TAIL_PAD_MASK: u8 = !((1u8 << (BIKE_R & 7)) - 1);
const BGF_ITERS: usize = 7;
const BGF_TAU: u16 = 5;
const BGF_T_MIN: u16 = 141;
const BIKE_R_U32: u32 = BIKE_R as u32;
const BIKE_R_MU: u64 = ((1u128 << 64) / (BIKE_R as u128)) as u64;
const BIKE_R_LIMIT: u32 = (u32::MAX / BIKE_R_U32) * BIKE_R_U32;
const BIKE_2R_U32: u32 = (2 * BIKE_R) as u32;
const BIKE_2R_MU: u64 = ((1u128 << 64) / ((2 * BIKE_R) as u128)) as u64;
const BIKE_2R_LIMIT: u32 = (u32::MAX / BIKE_2R_U32) * BIKE_2R_U32;
const BGF_DIV100K_MU: u128 = (1u128 << 64) / 100_000u128;

#[inline]
fn tail_padding_valid(bytes: &[u8]) -> bool {
    bytes.len() == BIKE_R_BYTES && (bytes[BIKE_R_BYTES - 1] & TAIL_PAD_MASK) == 0
}

#[inline]
fn mask_tail(a: &mut [u64]) {
    a[BIKE_WORDS - 1] &= LAST_WORD_MASK;
}

#[inline]
fn poly_weight(a: &[u64]) -> usize {
    let mut w = 0usize;
    for &x in a.iter().take(BIKE_WORDS) {
        w += x.count_ones() as usize;
    }
    w
}

#[inline]
fn poly_is_zero_ct(a: &[u64]) -> u8 {
    let mut acc = 0u64;
    for &x in a.iter().take(BIKE_WORDS) {
        acc |= x;
    }
    let nz = ((acc | acc.wrapping_neg()) >> 63) as u8;
    1u8 ^ nz
}

#[inline]
fn poly_to_bytes(a: &[u64]) -> Vec<u8> {
    let mut out = vec![0u8; BIKE_R_BYTES];
    for i in 0..BIKE_R_BYTES {
        let w = i >> 3;
        let b = (i & 7) << 3;
        out[i] = ((a[w] >> b) & 0xFF) as u8;
    }
    let rem = BIKE_R & 7;
    if rem != 0 {
        out[BIKE_R_BYTES - 1] &= (1u8 << rem) - 1;
    }
    out
}

#[inline]
fn bytes_to_poly(bytes: &[u8]) -> Vec<u64> {
    let mut out = vec![0u64; BIKE_WORDS];
    let lim = BIKE_R_BYTES.min(bytes.len());
    for i in 0..lim {
        let w = i >> 3;
        let b = (i & 7) << 3;
        out[w] |= (bytes[i] as u64) << b;
    }
    mask_tail(&mut out);
    out
}

#[inline]
fn clmul64(a: u64, b: u64) -> (u64, u64) {
    let mut lo = 0u64;
    let mut hi = 0u64;
    let mut cur_lo = a;
    let mut cur_hi = 0u64;
    let mut bb = b;
    for _ in 0..64 {
        let m = 0u64.wrapping_sub(bb & 1);
        lo ^= cur_lo & m;
        hi ^= cur_hi & m;
        cur_hi = (cur_hi << 1) | (cur_lo >> 63);
        cur_lo <<= 1;
        bb >>= 1;
    }
    (lo, hi)
}

fn schoolbook_clmul(a: &[u64], b: &[u64], out: &mut [u64]) {
    for x in out.iter_mut() {
        *x = 0;
    }
    for (i, &ai) in a.iter().enumerate() {
        for (j, &bj) in b.iter().enumerate() {
            let (lo, hi) = clmul64(ai, bj);
            out[i + j] ^= lo;
            out[i + j + 1] ^= hi;
        }
    }
}

fn karatsuba_clmul(a: &[u64], b: &[u64], out: &mut [u64]) {
    let n = a.len();
    if n <= 16 {
        schoolbook_clmul(a, b, out);
        return;
    }
    let half = n / 2;
    let hi_len = n - half;
    let (a0, a1) = a.split_at(half);
    let (b0, b1) = b.split_at(half);

    let mut z0 = vec![0u64; 2 * half];
    let mut z2 = vec![0u64; 2 * hi_len];
    let mut a_sum = vec![0u64; hi_len];
    let mut b_sum = vec![0u64; hi_len];
    for i in 0..half {
        a_sum[i] = a0[i] ^ a1[i];
        b_sum[i] = b0[i] ^ b1[i];
    }
    if hi_len > half {
        a_sum[half] = a1[half];
        b_sum[half] = b1[half];
    }
    let mut z1 = vec![0u64; 2 * hi_len];

    if n >= 512 {
        std::thread::scope(|s| {
            let t0 = s.spawn(|| karatsuba_clmul(a0, b0, &mut z0));
            let t2 = s.spawn(|| karatsuba_clmul(a1, b1, &mut z2));
            karatsuba_clmul(&a_sum, &b_sum, &mut z1);
            t0.join().unwrap();
            t2.join().unwrap();
        });
    } else {
        karatsuba_clmul(a0, b0, &mut z0);
        karatsuba_clmul(a1, b1, &mut z2);
        karatsuba_clmul(&a_sum, &b_sum, &mut z1);
    }

    for i in 0..z0.len() {
        z1[i] ^= z0[i];
    }
    for i in 0..z2.len() {
        z1[i] ^= z2[i];
    }
    for x in out.iter_mut() {
        *x = 0;
    }
    for i in 0..z0.len() {
        out[i] ^= z0[i];
    }
    for i in 0..z1.len() {
        out[half + i] ^= z1[i];
    }
    for i in 0..z2.len() {
        out[2 * half + i] ^= z2[i];
    }
    zeroize_u64(&mut z0);
    zeroize_u64(&mut z1);
    zeroize_u64(&mut z2);
    zeroize_u64(&mut a_sum);
    zeroize_u64(&mut b_sum);
}

fn poly_mul_mod(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut prod = vec![0u64; 2 * BIKE_WORDS];
    karatsuba_clmul(a, b, &mut prod);
    let mut out = vec![0u64; BIKE_WORDS];
    for w in 0..BIKE_WORDS {
        out[w] = prod[w];
    }
    out[BIKE_WORDS - 1] &= LAST_WORD_MASK;
    let rem_bits = 64 - LAST_WORD_BITS;
    for k in 0..BIKE_WORDS {
        let lo_word = prod[BIKE_WORDS - 1 + k];
        let hi_word = if BIKE_WORDS + k < prod.len() {
            prod[BIKE_WORDS + k]
        } else {
            0
        };
        let shifted = (lo_word >> LAST_WORD_BITS) | (hi_word << rem_bits);
        out[k] ^= shifted;
    }
    let wrap = out[BIKE_WORDS - 1] >> LAST_WORD_BITS;
    out[BIKE_WORDS - 1] &= LAST_WORD_MASK;
    out[0] ^= wrap;
    zeroize_u64(&mut prod);
    out
}

fn pow2_mod_r(k: usize) -> usize {
    let mut res = 1u64;
    let mut base = 2u64;
    let mut e = k as u64;
    let m = BIKE_R as u64;
    while e > 0 {
        if e & 1 == 1 {
            res = (res * base) % m;
        }
        base = (base * base) % m;
        e >>= 1;
    }
    res as usize
}

fn poly_pow2k_mod(a: &[u64], k: usize) -> Vec<u64> {
    let mut out = vec![0u64; BIKE_WORDS];
    let step = pow2_mod_r(k);
    let mut dst = 0usize;
    for i in 0..BIKE_R {
        let bit = (a[i >> 6] >> (i & 63)) & 1;
        out[dst >> 6] |= bit << (dst & 63);
        dst += step;
        if dst >= BIKE_R {
            dst -= BIKE_R;
        }
    }
    mask_tail(&mut out);
    out
}

pub fn poly_inv_mod(a: &[u64]) -> Vec<u64> {
    let exp = BIKE_R - 2;
    let msb = 63 - (exp as u64).leading_zeros() as usize;
    let mut f = a.to_vec();
    let mut cur_e = 1usize;
    for bit_idx in (0..msb).rev() {
        let mut shifted = poly_pow2k_mod(&f, cur_e);
        let next_f = poly_mul_mod(&shifted, &f);
        zeroize_u64(&mut shifted);
        zeroize_u64(&mut f);
        f = next_f;
        cur_e *= 2;
        if ((exp >> bit_idx) & 1) == 1 {
            let mut sq = poly_pow2k_mod(&f, 1);
            let next_f2 = poly_mul_mod(&sq, a);
            zeroize_u64(&mut sq);
            zeroize_u64(&mut f);
            f = next_f2;
            cur_e += 1;
        }
    }
    let res = poly_pow2k_mod(&f, 1);
    zeroize_u64(&mut f);
    res
}

fn poly_mul_sparse_mod(dense: &[u64], sparse_pos: &[usize]) -> Vec<u64> {
    let mut out = vec![0u64; BIKE_WORDS];
    let mut rot = vec![0u64; BIKE_WORDS];
    let mut scratch = vec![0u64; BIKE_WORDS];
    for &p in sparse_pos {
        let is_zero = ct_eq_mask_usize(p, 0) as usize;
        let left_shift = BIKE_R.wrapping_sub(p) & !is_zero;
        rotate_left_poly_oblivious(dense, left_shift, &mut rot, &mut scratch);
        for w in 0..BIKE_WORDS {
            out[w] ^= rot[w];
        }
    }
    zeroize_u64(&mut rot);
    zeroize_u64(&mut scratch);
    mask_tail(&mut out);
    out
}

fn poly_mul_sparse_masked_mod(dense: &[u64], sparse_pos: &[usize], active_masks: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; BIKE_WORDS];
    let mut rot = vec![0u64; BIKE_WORDS];
    let mut scratch = vec![0u64; BIKE_WORDS];
    for i in 0..sparse_pos.len() {
        let p = sparse_pos[i];
        let active = active_masks[i];
        let is_zero = ct_eq_mask_usize(p, 0) as usize;
        let left_shift = BIKE_R.wrapping_sub(p) & !is_zero;
        rotate_left_poly_oblivious(dense, left_shift, &mut rot, &mut scratch);
        for w in 0..BIKE_WORDS {
            out[w] ^= rot[w] & active;
        }
    }
    zeroize_u64(&mut rot);
    zeroize_u64(&mut scratch);
    mask_tail(&mut out);
    out
}

fn rotate_left_public(src: &[u64], shift: usize, dst: &mut [u64]) {
    let sw = shift >> 6;
    let sb = shift & 63;
    let first_len = BIKE_R - shift;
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
            let hi = if idx + 1 < BIKE_WORDS {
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
    for w in first_words..BIKE_WORDS {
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
            if dw < BIKE_WORDS {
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
            if dw < BIKE_WORDS {
                dst[dw] ^= v << db0;
            }
            if dw + 1 < BIKE_WORDS {
                dst[dw + 1] ^= v >> inv_db0;
            }
        }
    }
    mask_tail(dst);
}

fn rotate_left_poly_oblivious(src: &[u64], shift: usize, dst: &mut [u64], tmp: &mut [u64]) {
    dst.copy_from_slice(src);
    for k in 0..18usize {
        let step = 1usize << k;
        rotate_left_public(dst, step, tmp);
        let mask = ct_barrier_u64(0u64.wrapping_sub(((shift >> k) & 1) as u64));
        let inv_mask = !mask;
        for w in 0..BIKE_WORDS {
            dst[w] = (tmp[w] & mask) | (dst[w] & inv_mask);
        }
    }
    mask_tail(dst);
}

pub fn rotate_left_oblivious_for_audit(src: &[u64], shift: usize) -> Vec<u64> {
    let mut dst = vec![0u64; BIKE_WORDS];
    let mut tmp = vec![0u64; BIKE_WORDS];
    rotate_left_poly_oblivious(src, shift, &mut dst, &mut tmp);
    zeroize_u64(&mut tmp);
    dst
}

fn compute_upc_bitsliced(syndrome: &[u64], h_pos: &[usize]) -> Vec<u16> {
    let mut planes = vec![vec![0u64; BIKE_WORDS]; 9];
    let mut rot = vec![0u64; BIKE_WORDS];
    let mut scratch = vec![0u64; BIKE_WORDS];
    for &p in h_pos {
        rotate_left_poly_oblivious(syndrome, p, &mut rot, &mut scratch);
        for w in 0..BIKE_WORDS {
            let mut carry = rot[w];
            for pl in 0..9 {
                let sum = planes[pl][w] ^ carry;
                carry = planes[pl][w] & carry;
                planes[pl][w] = sum;
            }
        }
    }
    zeroize_u64(&mut rot);
    zeroize_u64(&mut scratch);
    let mut upc = vec![0u16; BIKE_R];
    for i in 0..BIKE_R {
        let w = i >> 6;
        let b = i & 63;
        let mut val = 0u16;
        for pl in 0..9 {
            val |= (((planes[pl][w] >> b) & 1) as u16) << pl;
        }
        upc[i] = val;
    }
    for pl in &mut planes {
        zeroize_u64(pl);
    }
    upc
}

fn sample_sparse_positions(
    domain: &[u8],
    seed: &[u8],
    weight: usize,
    range_u32: u32,
    mu_floor: u64,
    limit: u32,
) -> Vec<usize> {
    let fixed_steps = weight + 32;
    let buf_len = (weight * 8 + 256).max(fixed_steps * 4 + 64);
    let mut raw = vec![0u8; buf_len];
    bastion_xof_chunks(domain, &[seed], &mut raw);
    let mut pos = vec![usize::MAX; weight];
    let mut count = 0usize;
    let mut off = 0usize;
    for _ in 0..fixed_steps {
        let v = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        off += 4;
        let in_range = ct_lt_mask_u32(v, limit);
        let idx = ct_mod_u32(v, range_u32, mu_floor) as usize;
        let mut dup = 0u64;
        for k in 0..weight {
            let valid_slot = ct_lt_mask_usize(k, count);
            dup |= ct_eq_mask_usize(pos[k], idx) & valid_slot;
        }
        let need_more = ct_lt_mask_usize(count, weight);
        let accept = in_range & (!dup) & need_more;
        for k in 0..weight {
            let target = (ct_eq_mask_usize(k, count) & accept) as usize;
            pos[k] = (idx & target) | (pos[k] & !target);
        }
        count += (accept & 1) as usize;
    }
    while count < weight {
        if off + 4 > raw.len() {
            let mut extra = bastion_hash_512_chunks(
                b"BASTION-BIKE-REFILL-v8",
                &[seed, &(off as u64).to_le_bytes()],
            );
            let old_len = raw.len();
            let mut next_raw = vec![0u8; old_len + 64];
            next_raw[..old_len].copy_from_slice(&raw);
            next_raw[old_len..].copy_from_slice(&extra);
            zeroize_bytes(&mut extra);
            zeroize_bytes(&mut raw);
            raw = next_raw;
        }
        let v = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        off += 4;
        if v < limit {
            let idx = ct_mod_u32(v, range_u32, mu_floor) as usize;
            let mut dup = 0u64;
            for k in 0..count {
                dup |= ct_eq_mask_usize(pos[k], idx);
            }
            if ct_barrier_u64(dup) == 0 {
                pos[count] = idx;
                count += 1;
            }
        }
    }
    ct_sort_usize(&mut pos);
    zeroize_bytes(&mut raw);
    pos
}

fn positions_to_poly(pos: &[usize]) -> Vec<u64> {
    let mut poly = vec![0u64; BIKE_WORDS];
    for &p in pos {
        let target_w = p >> 6;
        let bit = ct_bit_u64(p);
        for w in 0..BIKE_WORDS {
            let eq = ct_eq_mask_usize(w, target_w);
            poly[w] |= bit & eq;
        }
    }
    mask_tail(&mut poly);
    poly
}

pub fn positions_to_poly_for_audit(pos: &[usize]) -> Vec<u64> {
    positions_to_poly(pos)
}

fn sample_error_pair(
    m_msg: &[u8; 64],
    pk_bytes: &[u8],
) -> (Vec<usize>, Vec<u64>, Vec<u64>, Vec<u64>) {
    let mut seed = bastion_hash_512_chunks(b"BASTION-BIKE-ERR-v8", &[m_msg, pk_bytes]);
    let mut combined = sample_sparse_positions(
        b"BASTION-BIKE-ERRPOS-v8",
        &seed,
        BIKE_T,
        BIKE_2R_U32,
        BIKE_2R_MU,
        BIKE_2R_LIMIT,
    );
    let mut e1_slots = vec![0usize; BIKE_T];
    let mut e1_masks = vec![0u64; BIKE_T];
    let mut e0 = vec![0u64; BIKE_WORDS];
    let mut e1 = vec![0u64; BIKE_WORDS];
    for i in 0..BIKE_T {
        let idx = combined[i];
        let is_e0 = ct_lt_mask_usize(idx, BIKE_R);
        let is_e1 = !is_e0;
        let p0 = idx & (is_e0 as usize);
        let p1 = idx.wrapping_sub(BIKE_R) & (is_e1 as usize);
        e1_slots[i] = p1;
        e1_masks[i] = is_e1;
        let w0 = p0 >> 6;
        let b0 = ct_bit_u64(p0) & is_e0;
        let w1 = p1 >> 6;
        let b1 = ct_bit_u64(p1) & is_e1;
        for w in 0..BIKE_WORDS {
            e0[w] |= b0 & ct_eq_mask_usize(w, w0);
            e1[w] |= b1 & ct_eq_mask_usize(w, w1);
        }
    }
    mask_tail(&mut e0);
    mask_tail(&mut e1);
    zeroize_bytes(&mut seed);
    zeroize_usize(&mut combined);
    (e1_slots, e1_masks, e0, e1)
}

pub fn sample_error_pair_for_audit(m_msg: &[u8; 64], pk_bytes: &[u8]) -> Vec<u64> {
    let (mut s1, mut m1, mut e0, mut e1) = sample_error_pair(m_msg, pk_bytes);
    let mut out = vec![0u64; BIKE_WORDS];
    for w in 0..BIKE_WORDS {
        out[w] = e0[w] ^ e1[w];
    }
    zeroize_usize(&mut s1);
    zeroize_u64(&mut m1);
    zeroize_u64(&mut e0);
    zeroize_u64(&mut e1);
    out
}

#[inline]
fn bgf_threshold(s_weight: usize) -> u16 {
    let num = (s_weight as u128) * 16u128;
    let q = (num * BGF_DIV100K_MU) >> 64;
    let rem = num.wrapping_sub(q * 100_000u128);
    let add_one = ((rem.wrapping_sub(100_000u128) >> 127) & 1) ^ 1;
    BGF_T_MIN.wrapping_add((q + add_one) as u16)
}

#[inline(never)]
pub fn bgf_threshold_for_audit(s_weight: usize) -> u16 {
    bgf_threshold(s_weight)
}

#[inline]
fn ct_ge_u16(a: u16, b: u16) -> u64 {
    let diff = (ct_barrier_u64(a as u64)).wrapping_sub(ct_barrier_u64(b as u64));
    let borrow = (diff >> 63) & 1;
    ct_barrier_u64(1u64 ^ borrow)
}

#[inline(never)]
pub fn ct_ge_u16_for_audit(a: u16, b: u16) -> u64 {
    ct_ge_u16(a, b)
}

fn update_syndrome(s_orig: &[u64], e0: &[u64], e1: &[u64], h0_pos: &[usize], h1_pos: &[usize]) -> Vec<u64> {
    let mut p0 = poly_mul_sparse_mod(e0, h0_pos);
    let mut p1 = poly_mul_sparse_mod(e1, h1_pos);
    let mut s = vec![0u64; BIKE_WORDS];
    for w in 0..BIKE_WORDS {
        s[w] = s_orig[w] ^ p0[w] ^ p1[w];
    }
    zeroize_u64(&mut p0);
    zeroize_u64(&mut p1);
    mask_tail(&mut s);
    s
}

fn bgf_decode(s_orig: &[u64], h0_pos: &[usize], h1_pos: &[usize]) -> (Vec<u64>, Vec<u64>, Vec<u64>) {
    let mut e0 = vec![0u64; BIKE_WORDS];
    let mut e1 = vec![0u64; BIKE_WORDS];
    let mut s = s_orig.to_vec();

    for iter in 0..BGF_ITERS {
        let s_wt = poly_weight(&s);
        let thresh = bgf_threshold(s_wt);
        let (mut upc0, mut upc1) = std::thread::scope(|sc| {
            let t0 = sc.spawn(|| compute_upc_bitsliced(&s, h0_pos));
            let u1 = compute_upc_bitsliced(&s, h1_pos);
            (t0.join().unwrap(), u1)
        });

        let mut black0 = vec![0u64; BIKE_WORDS];
        let mut black1 = vec![0u64; BIKE_WORDS];
        let mut gray0 = vec![0u64; BIKE_WORDS];
        let mut gray1 = vec![0u64; BIKE_WORDS];

        let gray_lo = thresh.saturating_sub(BGF_TAU);
        for i in 0..BIKE_R {
            let w = i >> 6;
            let b = i & 63;
            let f0 = ct_ge_u16(upc0[i], thresh);
            let f1 = ct_ge_u16(upc1[i], thresh);
            e0[w] ^= f0 << b;
            e1[w] ^= f1 << b;
            black0[w] |= f0 << b;
            black1[w] |= f1 << b;
            let g0 = ct_ge_u16(upc0[i], gray_lo) & (1 ^ f0);
            let g1 = ct_ge_u16(upc1[i], gray_lo) & (1 ^ f1);
            gray0[w] |= g0 << b;
            gray1[w] |= g1 << b;
        }
        zeroize_u16(&mut upc0);
        zeroize_u16(&mut upc1);
        let next_s = update_syndrome(s_orig, &e0, &e1, h0_pos, h1_pos);
        zeroize_u64(&mut s);
        s = next_s;

        if iter == 0 {
            let (mut upc0_b, mut upc1_b) = std::thread::scope(|sc| {
                let t0 = sc.spawn(|| compute_upc_bitsliced(&s, h0_pos));
                let u1 = compute_upc_bitsliced(&s, h1_pos);
                (t0.join().unwrap(), u1)
            });
            let masked_t = ((BIKE_D + 1) / 2 + 1) as u16;
            for i in 0..BIKE_R {
                let w = i >> 6;
                let b = i & 63;
                let is_b0 = (black0[w] >> b) & 1;
                let is_b1 = (black1[w] >> b) & 1;
                e0[w] ^= (ct_ge_u16(upc0_b[i], masked_t) & is_b0) << b;
                e1[w] ^= (ct_ge_u16(upc1_b[i], masked_t) & is_b1) << b;
            }
            zeroize_u16(&mut upc0_b);
            zeroize_u16(&mut upc1_b);
            let next_s_b = update_syndrome(s_orig, &e0, &e1, h0_pos, h1_pos);
            zeroize_u64(&mut s);
            s = next_s_b;

            let (mut upc0_g, mut upc1_g) = std::thread::scope(|sc| {
                let t0 = sc.spawn(|| compute_upc_bitsliced(&s, h0_pos));
                let u1 = compute_upc_bitsliced(&s, h1_pos);
                (t0.join().unwrap(), u1)
            });
            for i in 0..BIKE_R {
                let w = i >> 6;
                let b = i & 63;
                let is_g0 = (gray0[w] >> b) & 1;
                let is_g1 = (gray1[w] >> b) & 1;
                e0[w] ^= (ct_ge_u16(upc0_g[i], masked_t) & is_g0) << b;
                e1[w] ^= (ct_ge_u16(upc1_g[i], masked_t) & is_g1) << b;
            }
            zeroize_u16(&mut upc0_g);
            zeroize_u16(&mut upc1_g);
            let next_s_g = update_syndrome(s_orig, &e0, &e1, h0_pos, h1_pos);
            zeroize_u64(&mut s);
            s = next_s_g;
        }
        zeroize_u64(&mut black0);
        zeroize_u64(&mut black1);
        zeroize_u64(&mut gray0);
        zeroize_u64(&mut gray1);
    }
    (e0, e1, s)
}

#[derive(Clone)]
pub struct BikePublicKey {
    pub h_bytes: Vec<u8>,
}

impl BikePublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        self.h_bytes.clone()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != BIKE_PK_BYTES {
            return Err("Invalid BastionBIKE-512 public key length");
        }
        if !tail_padding_valid(bytes) {
            return Err("Non-canonical BastionBIKE-512 public key padding bits");
        }
        Ok(Self {
            h_bytes: bytes.to_vec(),
        })
    }

    pub fn compact_commitment(&self) -> [u8; 64] {
        bastion_hash_512_chunks(b"BASTION-BIKE-PK-COMMIT-v8", &[&self.h_bytes])
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !tail_padding_valid(&self.h_bytes) {
            return Err("Invalid or non-canonical BastionBIKE-512 public key");
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct BikeSecretKey {
    pub seed: [u8; 64],
    pub sigma: [u8; 64],
    pub h0_pos: Vec<usize>,
    pub h1_pos: Vec<usize>,
    pub pk: BikePublicKey,
}

impl Drop for BikeSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
        zeroize_bytes(&mut self.sigma);
        zeroize_usize(&mut self.h0_pos);
        zeroize_usize(&mut self.h1_pos);
    }
}

impl core::fmt::Debug for BikeSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BikeSecretKey([REDACTED])")
    }
}

#[derive(Clone)]
pub struct BikeCiphertext {
    pub c0_bytes: Vec<u8>,
    pub c1: [u8; 64],
}

impl BikeCiphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BIKE_CT_BYTES);
        out.extend_from_slice(&self.c0_bytes);
        out.extend_from_slice(&self.c1);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != BIKE_CT_BYTES {
            return Err("Invalid BastionBIKE-512 ciphertext length");
        }
        let c0_slice = &bytes[..BIKE_R_BYTES];
        if !tail_padding_valid(c0_slice) {
            return Err("Non-canonical BastionBIKE-512 ciphertext padding bits");
        }
        let c0_bytes = c0_slice.to_vec();
        let mut c1 = [0u8; 64];
        c1.copy_from_slice(&bytes[BIKE_R_BYTES..]);
        Ok(Self { c0_bytes, c1 })
    }
}

pub fn keygen_from_seed(seed: [u8; 64]) -> (BikePublicKey, BikeSecretKey) {
    let mut seed_h0 = bastion_hash_512_chunks(b"BASTION-BIKE-H0-v8", &[&seed]);
    let mut seed_h1 = bastion_hash_512_chunks(b"BASTION-BIKE-H1-v8", &[&seed]);
    let sigma = bastion_hash_512_chunks(b"BASTION-BIKE-SIGMA-v8", &[&seed]);

    let h0_pos = sample_sparse_positions(
        b"BASTION-BIKE-POS0-v8",
        &seed_h0,
        BIKE_D,
        BIKE_R_U32,
        BIKE_R_MU,
        BIKE_R_LIMIT,
    );
    let h1_pos = sample_sparse_positions(
        b"BASTION-BIKE-POS1-v8",
        &seed_h1,
        BIKE_D,
        BIKE_R_U32,
        BIKE_R_MU,
        BIKE_R_LIMIT,
    );

    let mut h0 = positions_to_poly(&h0_pos);
    let mut h0_inv = poly_inv_mod(&h0);
    let h = poly_mul_sparse_mod(&h0_inv, &h1_pos);
    let h_bytes = poly_to_bytes(&h);

    zeroize_bytes(&mut seed_h0);
    zeroize_bytes(&mut seed_h1);
    zeroize_u64(&mut h0);
    zeroize_u64(&mut h0_inv);

    let pk = BikePublicKey { h_bytes };
    let sk = BikeSecretKey {
        seed,
        sigma,
        h0_pos,
        h1_pos,
        pk: pk.clone(),
    };
    (pk, sk)
}

pub fn encaps_from_seed(pk: &BikePublicKey, mut m_seed: [u8; 64]) -> (BikeCiphertext, [u8; BIKE_SS_BYTES]) {
    assert!(pk.validate().is_ok(), "Invalid or non-canonical BastionBIKE-512 public key");
    let (mut e1_slots, mut e1_masks, mut e0, mut e1) = sample_error_pair(&m_seed, &pk.h_bytes);
    let h = bytes_to_poly(&pk.h_bytes);
    let mut c0 = poly_mul_sparse_masked_mod(&h, &e1_slots, &e1_masks);
    for w in 0..BIKE_WORDS {
        c0[w] ^= e0[w];
    }
    mask_tail(&mut c0);
    let c0_bytes = poly_to_bytes(&c0);

    let mut e0_bytes = poly_to_bytes(&e0);
    let mut e1_bytes = poly_to_bytes(&e1);
    let mut mask = bastion_hash_512_chunks(b"BASTION-BIKE-L-v8", &[&e0_bytes, &e1_bytes]);
    let mut c1 = [0u8; 64];
    for i in 0..64 {
        c1[i] = m_seed[i] ^ mask[i];
    }

    let pk_hash = pk.compact_commitment();
    let ss = bastion_hash_512_chunks(
        b"BASTION-BIKE-SS-v915",
        &[&m_seed, &c0_bytes, &c1, &pk_hash],
    );
    zeroize_usize(&mut e1_slots);
    zeroize_u64(&mut e1_masks);
    zeroize_u64(&mut e0);
    zeroize_u64(&mut e1);
    zeroize_bytes(&mut e0_bytes);
    zeroize_bytes(&mut e1_bytes);
    zeroize_bytes(&mut mask);
    zeroize_bytes(&mut m_seed);

    (BikeCiphertext { c0_bytes, c1 }, ss)
}

pub fn decaps(sk: &BikeSecretKey, ct: &BikeCiphertext) -> [u8; BIKE_SS_BYTES] {
    assert_eq!(sk.h0_pos.len(), BIKE_D);
    assert_eq!(sk.h1_pos.len(), BIKE_D);
    assert!(ct_all_lt_usize(&sk.h0_pos, BIKE_R));
    assert!(ct_all_lt_usize(&sk.h1_pos, BIKE_R));
    let mut mask_seed = fresh_mask_seed(b"BASTION-BIKE-DPA-MASK-v9", &sk.sigma, &ct.c0_bytes);
    let mut raw_mask = vec![0u8; BIKE_R_BYTES];
    bastion_xof_chunks(b"BASTION-BIKE-DPA-POLY-v9", &[&mask_seed], &mut raw_mask);
    let mut c0_mask = bytes_to_poly(&raw_mask);
    zeroize_bytes(&mut raw_mask);
    zeroize_bytes(&mut mask_seed);

    let mut c0_a = bytes_to_poly(&ct.c0_bytes);
    for w in 0..BIKE_WORDS {
        c0_a[w] ^= c0_mask[w];
    }
    let mut s0 = poly_mul_sparse_mod(&c0_a, &sk.h0_pos);
    let mut s1 = poly_mul_sparse_mod(&c0_mask, &sk.h0_pos);
    let mut s_orig = vec![0u64; BIKE_WORDS];
    for w in 0..BIKE_WORDS {
        s_orig[w] = s0[w] ^ s1[w];
    }
    mask_tail(&mut s_orig);
    zeroize_u64(&mut c0_mask);
    zeroize_u64(&mut c0_a);
    zeroize_u64(&mut s0);
    zeroize_u64(&mut s1);

    let (mut e0_hat, mut e1_hat, mut rem_s) = bgf_decode(&s_orig, &sk.h0_pos, &sk.h1_pos);

    let s_zero = poly_is_zero_ct(&rem_s);
    let mut e0_bytes = poly_to_bytes(&e0_hat);
    let mut e1_bytes = poly_to_bytes(&e1_hat);
    let mut mask = bastion_hash_512_chunks(b"BASTION-BIKE-L-v8", &[&e0_bytes, &e1_bytes]);

    let mut m_prime = [0u8; 64];
    for i in 0..64 {
        m_prime[i] = ct.c1[i] ^ mask[i];
    }

    let (mut re1_slots, mut re1_masks, mut re0, mut re1) =
        sample_error_pair(&m_prime, &sk.pk.h_bytes);
    let mut re0_bytes = poly_to_bytes(&re0);
    let mut re1_bytes = poly_to_bytes(&re1);

    let eq0 = ct_eq(&e0_bytes, &re0_bytes) as u8;
    let eq1 = ct_eq(&e1_bytes, &re1_bytes) as u8;
    let wt_ok = (ct_eq_mask_usize(poly_weight(&e0_hat) + poly_weight(&e1_hat), BIKE_T) & 1) as u8;
    let pad_ok = tail_padding_valid(&ct.c0_bytes) as u8;
    let pk_ok = sk.pk.validate().is_ok() as u8;
    let valid = ct_barrier_u8(s_zero & eq0 & eq1 & wt_ok & pad_ok & pk_ok) == 1;

    let pk_hash = sk.pk.compact_commitment();
    let mut ss_real = bastion_hash_512_chunks(
        b"BASTION-BIKE-SS-v915",
        &[&m_prime, &ct.c0_bytes, &ct.c1, &pk_hash],
    );
    let mut ss_fake = bastion_hash_512_chunks(
        b"BASTION-BIKE-REJ-v915",
        &[&sk.sigma, &ct.c0_bytes, &ct.c1, &pk_hash],
    );
    let mut ss = [0u8; 64];
    ct_select(valid, &ss_real, &ss_fake, &mut ss);

    zeroize_u64(&mut s_orig);
    zeroize_u64(&mut rem_s);
    zeroize_u64(&mut e0_hat);
    zeroize_u64(&mut e1_hat);
    zeroize_u64(&mut re0);
    zeroize_u64(&mut re1);
    zeroize_usize(&mut re1_slots);
    zeroize_u64(&mut re1_masks);
    zeroize_bytes(&mut e0_bytes);
    zeroize_bytes(&mut e1_bytes);
    zeroize_bytes(&mut re0_bytes);
    zeroize_bytes(&mut re1_bytes);
    zeroize_bytes(&mut mask);
    zeroize_bytes(&mut m_prime);
    zeroize_bytes(&mut ss_real);
    zeroize_bytes(&mut ss_fake);
    ss
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bike_internal_inversion_and_bgf_check() {
        let (pk, sk) = keygen_from_seed([0x42u8; 64]);
        let h0 = positions_to_poly(&sk.h0_pos);
        let h0_inv = poly_inv_mod(&h0);
        let prod = poly_mul_sparse_mod(&h0_inv, &sk.h0_pos);
        assert_eq!(prod[0], 1);
        for w in 1..BIKE_WORDS {
            assert_eq!(prod[w], 0, "word {} nonzero: {:x}", w, prod[w]);
        }
        let m_seed = [0x99u8; 64];
        let (_e0p, _e1p, e0, e1) = sample_error_pair(&m_seed, &pk.h_bytes);
        let (ct, _) = encaps_from_seed(&pk, m_seed);
        let c0 = bytes_to_poly(&ct.c0_bytes);
        let s_orig = poly_mul_sparse_mod(&c0, &sk.h0_pos);
        let s_exp = update_syndrome(&vec![0u64; BIKE_WORDS], &e0, &e1, &sk.h0_pos, &sk.h1_pos);
        assert_eq!(s_orig, s_exp, "syndrome identity failed");
        let (e0_hat, e1_hat, rem_s) = bgf_decode(&s_orig, &sk.h0_pos, &sk.h1_pos);
        assert_eq!(poly_weight(&rem_s), 0, "rem_s weight={} e0_wt={} e1_wt={}", poly_weight(&rem_s), poly_weight(&e0_hat), poly_weight(&e1_hat));
        assert_eq!(e0_hat, e0);
        assert_eq!(e1_hat, e1);
    }
}
