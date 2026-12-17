use crate::ct::{
    ct_barrier_u16, ct_barrier_u32, ct_barrier_u64, ct_barrier_u8, ct_eq, ct_eq_mask_u8,
    ct_eq_mask_usize, ct_mod_u32, ct_select, ct_sort_u64, fresh_mask_seed, zeroize_bytes,
    zeroize_i32, zeroize_u16, zeroize_u64,
};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};
use crate::rng::fill_os_random;

pub const PRIME_P: usize = 1879;
pub const PRIME_Q: u16 = 11971;
pub const PRIME_Q_HALF: i32 = 5985;
pub const PRIME_W: usize = 748;
pub const PRIME_ROUNDED_MAX: u16 = 3990;
pub const PRIME_PK_GROUPS: usize = (PRIME_P + 2) / 3;
pub const PRIME_PK_BYTES: usize = (PRIME_PK_GROUPS * 41 + 7) / 8;
pub const PRIME_CT_BYTES: usize = (PRIME_P * 12 + 7) / 8;
pub const PRIME_SK_BYTES: usize = 64;
pub const PRIME_SS_BYTES: usize = 64;

const Q_U64: u64 = 11971;
const Q_CUBED: u64 = Q_U64 * Q_U64 * Q_U64;
const MU_Q: u128 = 1_540_952_641_693_221;
const MU_3: u64 = 0x5555_5556;

#[inline(always)]
fn barrett_divmod_q(v: u64) -> (u64, u16) {
    let mut q_est = ((v as u128 * MU_Q) >> 64) as u64;
    let mut r = v.wrapping_sub(q_est.wrapping_mul(Q_U64));
    let ge1 = ct_barrier_u64(0u64.wrapping_sub(((r.wrapping_sub(Q_U64)) >> 63) ^ 1));
    r = r.wrapping_sub(Q_U64 & ge1);
    q_est = q_est.wrapping_add(1 & ge1);
    let ge2 = ct_barrier_u64(0u64.wrapping_sub(((r.wrapping_sub(Q_U64)) >> 63) ^ 1));
    r = r.wrapping_sub(Q_U64 & ge2);
    q_est = q_est.wrapping_add(1 & ge2);
    (q_est, r as u16)
}

#[inline(always)]
pub fn fq_mod_ct(v: u64) -> u16 {
    barrett_divmod_q(v).1
}

#[inline(never)]
pub fn fq_mod_ct_for_audit(v: u64) -> u16 {
    fq_mod_ct(v)
}

#[inline(always)]
fn fq_add_ct(a: u16, b: u16) -> u16 {
    let s = (a as u32) + (b as u32);
    let ge = ct_barrier_u32(0u32.wrapping_sub(((s.wrapping_sub(PRIME_Q as u32)) >> 31) ^ 1));
    s.wrapping_sub((PRIME_Q as u32) & ge) as u16
}

#[inline(always)]
fn fq_sub_ct(a: u16, b: u16) -> u16 {
    let d = (a as u32).wrapping_sub(b as u32);
    let borrow = ct_barrier_u32(0u32.wrapping_sub(d >> 31));
    d.wrapping_add((PRIME_Q as u32) & borrow) as u16
}

#[inline(always)]
fn fq_mul_ct(a: u16, b: u16) -> u16 {
    fq_mod_ct((a as u64) * (b as u64))
}

#[inline(never)]
pub fn fq_inv_ct(a: u16) -> u16 {
    let x1 = ct_barrier_u16(a);
    let x2 = fq_mul_ct(x1, x1);
    let x4 = fq_mul_ct(x2, x2);
    let x5 = fq_mul_ct(x4, x1);
    let x10 = fq_mul_ct(x5, x5);
    let x11 = fq_mul_ct(x10, x1);
    let x22 = fq_mul_ct(x11, x11);
    let x23 = fq_mul_ct(x22, x1);
    let x46 = fq_mul_ct(x23, x23);
    let x92 = fq_mul_ct(x46, x46);
    let x93 = fq_mul_ct(x92, x1);
    let x186 = fq_mul_ct(x93, x93);
    let x187 = fq_mul_ct(x186, x1);
    let x374 = fq_mul_ct(x187, x187);
    let x748 = fq_mul_ct(x374, x374);
    let x1496 = fq_mul_ct(x748, x748);
    let x2992 = fq_mul_ct(x1496, x1496);
    let x5984 = fq_mul_ct(x2992, x2992);
    let x11968 = fq_mul_ct(x5984, x5984);
    fq_mul_ct(x11968, x1)
}

#[inline(always)]
fn fq_to_centered_ct(a: u16) -> i32 {
    let v = a as i32;
    let gt = ct_barrier_u32(0u32.wrapping_sub((((PRIME_Q_HALF - v) as u32) >> 31) & 1)) as i32;
    v - ((PRIME_Q as i32) & gt)
}

#[inline(always)]
fn centered_to_fq_ct(v: i32) -> u16 {
    let neg = ct_barrier_u32(0u32.wrapping_sub(((v as u32) >> 31) & 1)) as i32;
    (v + ((PRIME_Q as i32) & neg)) as u16
}

#[inline(always)]
fn f3_from_centered_i32_ct(v: i32) -> i8 {
    let u = (v + 6000) as u32;
    let q = ((u as u64 * MU_3) >> 32) as u32;
    let r = u.wrapping_sub(q.wrapping_mul(3));
    let is_two = (ct_eq_mask_u8(r as u8, 2) as i8) as i32;
    (r as i32 - (3 & is_two)) as i8
}

#[inline(never)]
pub fn f3_from_centered_i32_ct_for_audit(v: i32) -> i8 {
    f3_from_centered_i32_ct(v)
}

#[inline(always)]
fn check_f3_elem_ct(x: i8) -> u8 {
    let v = ct_barrier_u8((x as u8).wrapping_add(1));
    let out_of_range = (v & !3u8) | (ct_eq_mask_u8(v, 3) & 1);
    ct_eq_mask_u8(out_of_range, 0) & 1
}

#[inline(never)]
pub fn check_f3_elem_ct_for_audit(x: i8) -> u8 {
    check_f3_elem_ct(x)
}

fn check_f3_poly_ct(poly: &[i8; PRIME_P]) -> u8 {
    let mut bad = 0u8;
    for &x in poly {
        let v = ct_barrier_u8((x as u8).wrapping_add(1));
        bad |= (v & !3u8) | (ct_eq_mask_u8(v, 3) & 1);
    }
    ct_eq_mask_u8(bad, 0) & 1
}

#[inline(always)]
fn f3_add_ct(a: i8, b: i8) -> i8 {
    let s = (a as i32) + (b as i32);
    let gt1 = ct_barrier_u32(0u32.wrapping_sub((((1 - s) as u32) >> 31) & 1)) as i32;
    let lt_m1 = ct_barrier_u32(0u32.wrapping_sub((((s + 1) as u32) >> 31) & 1)) as i32;
    (s - (3 & gt1) + (3 & lt_m1)) as i8
}

#[inline(always)]
fn f3_sub_ct(a: i8, b: i8) -> i8 {
    f3_add_ct(a, -b)
}

#[inline(always)]
fn fq_round3_idx_ct(a: u16) -> u16 {
    let c = fq_to_centered_ct(a);
    let s = (c + 5986) as u32;
    ((s as u64 * MU_3) >> 32) as u16
}

#[inline(never)]
pub fn fq_round3_idx_ct_for_audit(a: u16) -> u16 {
    fq_round3_idx_ct(a)
}

#[inline(always)]
fn fq_from_round3_idx_ct(idx: u16) -> u16 {
    let c = 3 * (idx as i32) - PRIME_Q_HALF;
    centered_to_fq_ct(c)
}

fn zeroize_i8(buf: &mut [i8]) {
    for x in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(x, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn poly_mul_fq_small(h: &[u16; PRIME_P], s: &[i8; PRIME_P]) -> [u16; PRIME_P] {
    let mut acc = [0i64; 2 * PRIME_P];
    for i in 0..PRIME_P {
        let si = s[i] as i64;
        for j in 0..PRIME_P {
            acc[i + j] += (h[j] as i64) * si;
        }
    }
    for k in (PRIME_P..(2 * PRIME_P - 1)).rev() {
        let v = acc[k];
        acc[k - PRIME_P] += v;
        acc[k - PRIME_P + 1] += v;
    }
    let bias: i64 = 100_000_000i64 * (PRIME_Q as i64);
    let mut out = [0u16; PRIME_P];
    for i in 0..PRIME_P {
        out[i] = fq_mod_ct((acc[i] + bias) as u64);
    }
    for x in acc.iter_mut() {
        unsafe {
            core::ptr::write_volatile(x, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    out
}

fn poly_mul_f3(a: &[i8; PRIME_P], b: &[i8; PRIME_P]) -> [i8; PRIME_P] {
    let mut acc = [0i32; 2 * PRIME_P];
    for i in 0..PRIME_P {
        let ai = a[i] as i32;
        for j in 0..PRIME_P {
            acc[i + j] += ai * (b[j] as i32);
        }
    }
    for k in (PRIME_P..(2 * PRIME_P - 1)).rev() {
        let v = acc[k];
        acc[k - PRIME_P] += v;
        acc[k - PRIME_P + 1] += v;
    }
    let mut out = [0i8; PRIME_P];
    for i in 0..PRIME_P {
        let u = (acc[i] + 6000) as u32;
        let q = ((u as u64 * MU_3) >> 32) as u32;
        let r = u.wrapping_sub(q.wrapping_mul(3));
        let is_two = (ct_eq_mask_u8(r as u8, 2) as i8) as i32;
        out[i] = (r as i32 - (3 & is_two)) as i8;
    }
    zeroize_i32(&mut acc);
    out
}

fn recip_f3_ct(input: &[i8; PRIME_P]) -> Option<[i8; PRIME_P]> {
    let mut f = [0i8; PRIME_P + 1];
    let mut g = [0i8; PRIME_P + 1];
    let mut v = [0i8; PRIME_P + 1];
    let mut r = [0i8; PRIME_P + 1];
    f[0] = 1;
    f[PRIME_P - 1] = -1;
    f[PRIME_P] = -1;
    for i in 0..PRIME_P {
        g[i] = input[PRIME_P - 1 - i];
    }
    r[0] = 1;
    let mut delta: i32 = 1;

    for _ in 0..(2 * PRIME_P - 1) {
        for i in (1..=PRIME_P).rev() {
            v[i] = v[i - 1];
        }
        v[0] = 0;

        let g0_u = g[0] as u8 as u32;
        let g0_nz = ((g0_u | g0_u.wrapping_neg()) >> 31) & 1;
        let d_pos = ((0i32.wrapping_sub(delta) as u32) >> 31) & 1;
        let swap32 = ct_barrier_u32(0u32.wrapping_sub(g0_nz & d_pos)) as i32;
        let swap = swap32 as i8;
        delta = ((-delta) & swap32) | (delta & !swap32);
        for i in 0..=PRIME_P {
            let tf = (f[i] ^ g[i]) & swap;
            f[i] ^= tf;
            g[i] ^= tf;
            let tv = (v[i] ^ r[i]) & swap;
            v[i] ^= tv;
            r[i] ^= tv;
        }
        delta += 1;
        let f0 = f[0];
        let g0 = g[0];
        for i in 0..=PRIME_P {
            g[i] = f3_sub_ct(f0 * g[i], g0 * f[i]);
            r[i] = f3_sub_ct(f0 * r[i], g0 * v[i]);
        }
        for i in 0..PRIME_P {
            g[i] = g[i + 1];
        }
        g[PRIME_P] = 0;
    }

    let ok = (delta == 0) & (f[0] != 0);
    let scale = f[0];
    let mut out = [0i8; PRIME_P];
    for i in 0..PRIME_P {
        out[i] = scale * v[PRIME_P - 1 - i];
    }
    zeroize_i8(&mut f);
    zeroize_i8(&mut g);
    zeroize_i8(&mut v);
    zeroize_i8(&mut r);
    if ct_barrier_u8(ok as u8) == 1 {
        Some(out)
    } else {
        zeroize_i8(&mut out);
        None
    }
}

fn recip_3f_fq_ct(f_small: &[i8; PRIME_P]) -> Option<[u16; PRIME_P]> {
    let mut f = [0u16; PRIME_P + 1];
    let mut g = [0u16; PRIME_P + 1];
    let mut v = [0u16; PRIME_P + 1];
    let mut r = [0u16; PRIME_P + 1];
    f[0] = 1;
    f[PRIME_P - 1] = PRIME_Q - 1;
    f[PRIME_P] = PRIME_Q - 1;
    for i in 0..PRIME_P {
        g[i] = centered_to_fq_ct(3 * (f_small[PRIME_P - 1 - i] as i32));
    }
    r[0] = 1;
    let mut delta: i32 = 1;

    for _ in 0..(2 * PRIME_P - 1) {
        for i in (1..=PRIME_P).rev() {
            v[i] = v[i - 1];
        }
        v[0] = 0;

        let g0_u = g[0] as u32;
        let g0_nz = ((g0_u | g0_u.wrapping_neg()) >> 31) & 1;
        let d_pos = ((0i32.wrapping_sub(delta) as u32) >> 31) & 1;
        let swap32 = ct_barrier_u32(0u32.wrapping_sub(g0_nz & d_pos)) as i32;
        let swap16 = swap32 as u16;
        delta = ((-delta) & swap32) | (delta & !swap32);
        for i in 0..=PRIME_P {
            let tf = (f[i] ^ g[i]) & swap16;
            f[i] ^= tf;
            g[i] ^= tf;
            let tv = (v[i] ^ r[i]) & swap16;
            v[i] ^= tv;
            r[i] ^= tv;
        }
        delta += 1;
        let f0 = f[0];
        let g0 = g[0];
        for i in 0..=PRIME_P {
            g[i] = fq_sub_ct(fq_mul_ct(f0, g[i]), fq_mul_ct(g0, f[i]));
            r[i] = fq_sub_ct(fq_mul_ct(f0, r[i]), fq_mul_ct(g0, v[i]));
        }
        for i in 0..PRIME_P {
            g[i] = g[i + 1];
        }
        g[PRIME_P] = 0;
    }

    let ok = (delta == 0) & (f[0] != 0);
    let scale = fq_inv_ct(f[0]);
    let mut out = [0u16; PRIME_P];
    for i in 0..PRIME_P {
        out[i] = fq_mul_ct(scale, v[PRIME_P - 1 - i]);
    }
    zeroize_u16(&mut f);
    zeroize_u16(&mut g);
    zeroize_u16(&mut v);
    zeroize_u16(&mut r);
    if ct_barrier_u8(ok as u8) == 1 {
        Some(out)
    } else {
        zeroize_u16(&mut out);
        None
    }
}

fn sample_short_weight_w_ct(domain: &[u8], seed: &[u8; 64], counter: u32) -> [i8; PRIME_P] {
    let ctr = counter.to_le_bytes();
    let mut raw = vec![0u8; PRIME_P * 6];
    bastion_xof_chunks(domain, &[seed, &ctr], &mut raw);
    let mut keys = vec![0u64; PRIME_P];
    for i in 0..PRIME_P {
        let off = i * 6;
        let r48 = (raw[off] as u64)
            | ((raw[off + 1] as u64) << 8)
            | ((raw[off + 2] as u64) << 16)
            | ((raw[off + 3] as u64) << 24)
            | ((raw[off + 4] as u64) << 32)
            | ((raw[off + 5] as u64) << 40);
        let top46 = (r48 & !3u64) << 16;
        let idx_part = (i as u64) << 2;
        let val = if i < PRIME_W {
            let sign_bit = ((r48 & 1) << 1) | 1;
            top46 | idx_part | sign_bit
        } else {
            top46 | idx_part
        };
        keys[i] = val;
    }
    zeroize_bytes(&mut raw);
    ct_sort_u64(&mut keys);
    let mut out = [0i8; PRIME_P];
    for i in 0..PRIME_P {
        let tag = (keys[i] & 3) as u8;
        let is_pos = ct_eq_mask_u8(tag, 1) as i8;
        let is_neg = ct_eq_mask_u8(tag, 3) as i8;
        out[i] = (1i8 & is_pos) | ((-1i8) & is_neg);
    }
    zeroize_u64(&mut keys);
    out
}

fn sample_uniform_f3(domain: &[u8], seed: &[u8; 64], counter: u32) -> [i8; PRIME_P] {
    let ctr = counter.to_le_bytes();
    let mut raw = vec![0u8; PRIME_P * 4];
    bastion_xof_chunks(domain, &[seed, &ctr], &mut raw);
    let mut out = [0i8; PRIME_P];
    for i in 0..PRIME_P {
        let off = i * 4;
        let u = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        let r = ct_mod_u32(u, 3, 0x5555_5555_5555_5555);
        let is_two = (ct_eq_mask_u8(r as u8, 2) as i8) as i32;
        out[i] = (r as i32 - (3 & is_two)) as i8;
    }
    zeroize_bytes(&mut raw);
    out
}

fn pack_pk_41bit(h: &[u16; PRIME_P]) -> Vec<u8> {
    let mut out = vec![0u8; PRIME_PK_BYTES];
    let mut bit_pos = 0usize;
    for grp in 0..PRIME_PK_GROUPS {
        let i0 = grp * 3;
        let a = h[i0] as u64;
        let b = if i0 + 1 < PRIME_P { h[i0 + 1] as u64 } else { 0 };
        let c = if i0 + 2 < PRIME_P { h[i0 + 2] as u64 } else { 0 };
        let packed = a + Q_U64 * (b + Q_U64 * c);
        let byte_idx = bit_pos >> 3;
        let bit_off = bit_pos & 7;
        let shifted = (packed as u128) << bit_off;
        for j in 0..6 {
            if byte_idx + j < PRIME_PK_BYTES {
                out[byte_idx + j] |= ((shifted >> (j * 8)) & 0xFF) as u8;
            }
        }
        bit_pos += 41;
    }
    out
}

fn unpack_pk_41bit(bytes: &[u8]) -> Result<[u16; PRIME_P], &'static str> {
    if bytes.len() != PRIME_PK_BYTES {
        return Err("Invalid BastionPrimeKEM-512 public key length");
    }
    let used_bits = PRIME_PK_GROUPS * 41;
    let rem_bits = used_bits & 7;
    if rem_bits != 0 && (bytes[PRIME_PK_BYTES - 1] >> rem_bits) != 0 {
        return Err("Non-canonical trailing bits in BastionPrimeKEM-512 public key");
    }
    let mut h = [0u16; PRIME_P];
    let mut bit_pos = 0usize;
    let mask41 = (1u64 << 41) - 1;
    for grp in 0..PRIME_PK_GROUPS {
        let byte_idx = bit_pos >> 3;
        let bit_off = bit_pos & 7;
        let mut word = 0u128;
        for j in 0..6 {
            if byte_idx + j < PRIME_PK_BYTES {
                word |= (bytes[byte_idx + j] as u128) << (j * 8);
            }
        }
        let packed = ((word >> bit_off) as u64) & mask41;
        if packed >= Q_CUBED {
            return Err("Non-canonical coefficient group in BastionPrimeKEM-512 public key");
        }
        let (q1, a) = barrett_divmod_q(packed);
        let (c_u64, b) = barrett_divmod_q(q1);
        let c = c_u64 as u16;
        let i0 = grp * 3;
        h[i0] = a;
        if i0 + 1 < PRIME_P {
            h[i0 + 1] = b;
        } else if b != 0 {
            return Err("Non-zero padding coefficient in BastionPrimeKEM-512 public key");
        }
        if i0 + 2 < PRIME_P {
            h[i0 + 2] = c;
        } else if c != 0 {
            return Err("Non-zero padding coefficient in BastionPrimeKEM-512 public key");
        }
        bit_pos += 41;
    }
    Ok(h)
}

fn pack_ct_12bit(idxs: &[u16; PRIME_P]) -> Vec<u8> {
    let mut out = vec![0u8; PRIME_CT_BYTES];
    let pairs = PRIME_P / 2;
    for i in 0..pairs {
        let a = idxs[2 * i];
        let b = idxs[2 * i + 1];
        out[3 * i] = (a & 0xFF) as u8;
        out[3 * i + 1] = (((a >> 8) & 0x0F) | ((b & 0x0F) << 4)) as u8;
        out[3 * i + 2] = ((b >> 4) & 0xFF) as u8;
    }
    if PRIME_P & 1 == 1 {
        let last = idxs[PRIME_P - 1];
        out[3 * pairs] = (last & 0xFF) as u8;
        out[3 * pairs + 1] = ((last >> 8) & 0x0F) as u8;
    }
    out
}

fn unpack_ct_12bit_ct(bytes: &[u8]) -> ([u16; PRIME_P], u8) {
    let mut idxs = [0u16; PRIME_P];
    if bytes.len() != PRIME_CT_BYTES {
        return (idxs, 0);
    }
    let pairs = PRIME_P / 2;
    let mut ok_mask: u32 = 0xFFFF_FFFF;
    if PRIME_P & 1 == 1 {
        let trail = (bytes[PRIME_CT_BYTES - 1] & 0xF0) as u32;
        let is_zero = ct_barrier_u32(0u32.wrapping_sub(((trail | trail.wrapping_neg()) >> 31) ^ 1));
        ok_mask &= is_zero;
    }
    let max_u32 = PRIME_ROUNDED_MAX as u32;
    for i in 0..pairs {
        let b0 = bytes[3 * i] as u32;
        let b1 = bytes[3 * i + 1] as u32;
        let b2 = bytes[3 * i + 2] as u32;
        let a = b0 | ((b1 & 0x0F) << 8);
        let b = (b1 >> 4) | (b2 << 4);
        let a_ok = ct_barrier_u32(0u32.wrapping_sub(((max_u32.wrapping_sub(a)) >> 31) ^ 1));
        let b_ok = ct_barrier_u32(0u32.wrapping_sub(((max_u32.wrapping_sub(b)) >> 31) ^ 1));
        ok_mask &= a_ok & b_ok;
        idxs[2 * i] = (a & a_ok) as u16;
        idxs[2 * i + 1] = (b & b_ok) as u16;
    }
    if PRIME_P & 1 == 1 {
        let last = (bytes[3 * pairs] as u32) | (((bytes[3 * pairs + 1] & 0x0F) as u32) << 8);
        let l_ok = ct_barrier_u32(0u32.wrapping_sub(((max_u32.wrapping_sub(last)) >> 31) ^ 1));
        ok_mask &= l_ok;
        idxs[PRIME_P - 1] = (last & l_ok) as u16;
    }
    (idxs, ct_barrier_u8((ok_mask & 1) as u8))
}

fn unpack_ct_12bit(bytes: &[u8]) -> Result<[u16; PRIME_P], &'static str> {
    if bytes.len() != PRIME_CT_BYTES {
        return Err("Invalid BastionPrimeKEM-512 ciphertext length");
    }
    let (idxs, ok) = unpack_ct_12bit_ct(bytes);
    if ok == 1 {
        Ok(idxs)
    } else {
        Err("Non-canonical or out-of-range BastionPrimeKEM-512 ciphertext")
    }
}

fn encode_small_bytes(r: &[i8; PRIME_P]) -> Vec<u8> {
    let mut out = vec![0u8; PRIME_P];
    for i in 0..PRIME_P {
        out[i] = (r[i] + 1) as u8;
    }
    out
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PrimeKemPublicKey {
    pub h: [u16; PRIME_P],
}

impl PrimeKemPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        pack_pk_41bit(&self.h)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        Ok(Self {
            h: unpack_pk_41bit(bytes)?,
        })
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        for &c in &self.h {
            if c >= PRIME_Q {
                return Err("Non-canonical coefficient in BastionPrimeKEM-512 public key");
            }
        }
        Ok(())
    }

    pub fn commitment(&self) -> [u8; 64] {
        let raw = self.to_bytes();
        bastion_hash_512_chunks(b"BASTION-PRIMEKEM-PKC-v18", &[&raw])
    }
}

#[derive(Clone)]
pub struct PrimeKemSecretKey {
    pub seed: [u8; 64],
    pub f: [i8; PRIME_P],
    pub g_inv_f3: [i8; PRIME_P],
    pub z_rej: [u8; 64],
    pub pk: PrimeKemPublicKey,
}

impl Drop for PrimeKemSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
        zeroize_bytes(&mut self.z_rej);
        for x in self.f.iter_mut() {
            unsafe {
                core::ptr::write_volatile(x, 0);
            }
        }
        for x in self.g_inv_f3.iter_mut() {
            unsafe {
                core::ptr::write_volatile(x, 0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl core::fmt::Debug for PrimeKemSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PrimeKemSecretKey([REDACTED])")
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PrimeKemCiphertext {
    pub bytes: Vec<u8>,
}

impl PrimeKemCiphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        let _ = unpack_ct_12bit(bytes)?;
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }
}

pub fn keygen_from_seed(seed: [u8; 64]) -> (PrimeKemPublicKey, PrimeKemSecretKey) {
    let f = sample_short_weight_w_ct(b"BASTION-PRIMEKEM-F-v18", &seed, 0);
    let mut g_ctr = 0u32;
    let (mut g, g_inv_f3) = loop {
        let mut cand = sample_uniform_f3(b"BASTION-PRIMEKEM-G-v18", &seed, g_ctr);
        if let Some(inv3) = recip_f3_ct(&cand) {
            break (cand, inv3);
        }
        zeroize_i8(&mut cand);
        g_ctr = g_ctr.wrapping_add(1);
        if g_ctr >= 4096 {
            panic!("BastionPrimeKEM-512 keygen retry limit exceeded");
        }
    };
    let mut inv_3f = recip_3f_fq_ct(&f).expect("X^1879 - X - 1 is irreducible over F_11971");
    let h = poly_mul_fq_small(&inv_3f, &g);
    zeroize_u16(&mut inv_3f);
    zeroize_i8(&mut g);
    let z_rej = bastion_hash_512_chunks(b"BASTION-PRIMEKEM-Z-v18", &[&seed]);
    let pk = PrimeKemPublicKey { h };
    let sk = PrimeKemSecretKey {
        seed,
        f,
        g_inv_f3,
        z_rej,
        pk: pk.clone(),
    };
    (pk, sk)
}

pub fn keygen() -> Result<(PrimeKemPublicKey, PrimeKemSecretKey), &'static str> {
    let mut seed = [0u8; 64];
    fill_os_random(&mut seed)?;
    let pair = keygen_from_seed(seed);
    zeroize_bytes(&mut seed);
    Ok(pair)
}

fn encrypt_deterministic(pk: &PrimeKemPublicKey, r: &[i8; PRIME_P]) -> Vec<u8> {
    let mut hr = poly_mul_fq_small(&pk.h, r);
    let mut idxs = [0u16; PRIME_P];
    for i in 0..PRIME_P {
        idxs[i] = fq_round3_idx_ct(hr[i]);
    }
    zeroize_u16(&mut hr);
    let out = pack_ct_12bit(&idxs);
    zeroize_u16(&mut idxs);
    out
}

pub fn encaps_from_seed(
    pk: &PrimeKemPublicKey,
    mut seed: [u8; 64],
) -> (PrimeKemCiphertext, [u8; PRIME_SS_BYTES]) {
    assert!(pk.validate().is_ok());
    let mut r = sample_short_weight_w_ct(b"BASTION-PRIMEKEM-R-v18", &seed, 0);
    zeroize_bytes(&mut seed);
    let ct_bytes = encrypt_deterministic(pk, &r);
    let mut r_bytes = encode_small_bytes(&r);
    zeroize_i8(&mut r);
    let pk_commit = pk.commitment();
    let ct_hash = bastion_hash_512_chunks(b"BASTION-PRIMEKEM-CTH-v18", &[&ct_bytes]);
    let ss = bastion_hash_512_chunks(b"BASTION-PRIMEKEM-SS-v18", &[&r_bytes, &ct_hash, &pk_commit]);
    zeroize_bytes(&mut r_bytes);
    (PrimeKemCiphertext { bytes: ct_bytes }, ss)
}

pub fn encaps(
    pk: &PrimeKemPublicKey,
) -> Result<(PrimeKemCiphertext, [u8; PRIME_SS_BYTES]), &'static str> {
    pk.validate()?;
    let mut seed = [0u8; 64];
    fill_os_random(&mut seed)?;
    let out = encaps_from_seed(pk, seed);
    zeroize_bytes(&mut seed);
    Ok(out)
}

pub fn decaps(sk: &PrimeKemSecretKey, ct: &PrimeKemCiphertext) -> [u8; PRIME_SS_BYTES] {
    let pk_commit = sk.pk.commitment();
    let ct_hash = bastion_hash_512_chunks(b"BASTION-PRIMEKEM-CTH-v18", &[&ct.bytes]);
    let mut ss_rej = bastion_hash_512_chunks(
        b"BASTION-PRIMEKEM-REJ-v18",
        &[&sk.z_rej, &ct_hash, &pk_commit],
    );

    let f_ok = check_f3_poly_ct(&sk.f);
    let g_ok = check_f3_poly_ct(&sk.g_inv_f3);
    if sk.pk.validate().is_err()
        || ct.bytes.len() != PRIME_CT_BYTES
        || ct_barrier_u8(f_ok & g_ok) != 1
    {
        return ss_rej;
    }
    let (mut idxs, decode_ok) = unpack_ct_12bit_ct(&ct.bytes);
    let mut c_poly = [0u16; PRIME_P];
    for i in 0..PRIME_P {
        c_poly[i] = fq_from_round3_idx_ct(idxs[i]);
    }
    zeroize_u16(&mut idxs);

    let mut mask_seed = fresh_mask_seed(b"BASTION-PRIMEKEM-DPA-v18", &sk.z_rej, &ct_hash);
    let mut raw_qmask = vec![0u8; PRIME_P * 4];
    bastion_xof_chunks(b"BASTION-PRIMEKEM-QMASK-v18", &[&mask_seed], &mut raw_qmask);
    let mut c0 = [0u16; PRIME_P];
    let mut c1 = [0u16; PRIME_P];
    for i in 0..PRIME_P {
        let off = i * 4;
        let u = u32::from_le_bytes([
            raw_qmask[off],
            raw_qmask[off + 1],
            raw_qmask[off + 2],
            raw_qmask[off + 3],
        ]);
        let mq = fq_mod_ct(u as u64);
        c0[i] = fq_sub_ct(c_poly[i], mq);
        c1[i] = mq;
    }
    zeroize_bytes(&mut raw_qmask);
    zeroize_u16(&mut c_poly);

    let mut cf0 = poly_mul_fq_small(&c0, &sk.f);
    let mut cf1 = poly_mul_fq_small(&c1, &sk.f);
    zeroize_u16(&mut c0);
    zeroize_u16(&mut c1);
    let mut e3 = [0i8; PRIME_P];
    for i in 0..PRIME_P {
        let cf_i = fq_add_ct(cf0[i], cf1[i]);
        let three_cf = fq_add_ct(fq_add_ct(cf_i, cf_i), cf_i);
        e3[i] = f3_from_centered_i32_ct(fq_to_centered_ct(three_cf));
    }
    zeroize_u16(&mut cf0);
    zeroize_u16(&mut cf1);

    let mut e1 = sample_uniform_f3(b"BASTION-PRIMEKEM-F3MASK-v18", &mask_seed, 0);
    zeroize_bytes(&mut mask_seed);
    let mut e0 = [0i8; PRIME_P];
    for i in 0..PRIME_P {
        e0[i] = f3_sub_ct(e3[i], e1[i]);
    }
    zeroize_i8(&mut e3);

    let mut r0 = poly_mul_f3(&e0, &sk.g_inv_f3);
    let mut r1 = poly_mul_f3(&e1, &sk.g_inv_f3);
    zeroize_i8(&mut e0);
    zeroize_i8(&mut e1);
    let mut r_rec = [0i8; PRIME_P];
    for i in 0..PRIME_P {
        r_rec[i] = f3_add_ct(r0[i], r1[i]);
    }
    zeroize_i8(&mut r0);
    zeroize_i8(&mut r1);
    let mut weight = 0usize;
    for &x in &r_rec {
        weight += (x & 1) as usize;
    }
    let wt_ok = ct_barrier_u8((ct_eq_mask_usize(weight, PRIME_W) & 1) as u8);
    let mut ct_re = encrypt_deterministic(&sk.pk, &r_rec);
    let ct_ok = ct_barrier_u8(ct_eq(&ct_re, &ct.bytes) as u8);
    zeroize_bytes(&mut ct_re);
    let valid = (decode_ok & wt_ok & ct_ok) == 1;

    let mut r_bytes = encode_small_bytes(&r_rec);
    zeroize_i8(&mut r_rec);
    let mut ss_ok = bastion_hash_512_chunks(b"BASTION-PRIMEKEM-SS-v18", &[&r_bytes, &ct_hash, &pk_commit]);
    zeroize_bytes(&mut r_bytes);
    let mut out = [0u8; PRIME_SS_BYTES];
    ct_select(valid, &ss_ok, &ss_rej, &mut out);
    zeroize_bytes(&mut ss_ok);
    zeroize_bytes(&mut ss_rej);
    out
}
