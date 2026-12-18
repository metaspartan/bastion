use core::hint::black_box;
use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, AtomicU64, Ordering};

static MASK_EPOCH_CTR: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

pub fn fresh_mask_seed(domain: &[u8], key_tag: &[u8], input_tag: &[u8]) -> [u8; 64] {
    let ctr = MASK_EPOCH_CTR.fetch_add(1, Ordering::Relaxed).to_le_bytes();
    let klen = (key_tag.len() as u64).to_le_bytes();
    let ilen = (input_tag.len() as u64).to_le_bytes();
    let mut os_ent = [0u8; 32];
    let _ = crate::rng::fill_os_random(&mut os_ent);
    let out = crate::hash::bastion_hash_512_chunks(
        domain,
        &[&klen, key_tag, &ilen, input_tag, &ctr, &os_ent],
    );
    zeroize_bytes(&mut os_ent);
    out
}

#[inline(never)]
pub fn ct_barrier_u8(x: u8) -> u8 {
    black_box(x)
}

#[inline(never)]
pub fn ct_barrier_u16(x: u16) -> u16 {
    black_box(x)
}

#[inline(never)]
pub fn ct_barrier_u32(x: u32) -> u32 {
    black_box(x)
}

#[inline(never)]
pub fn ct_barrier_u64(x: u64) -> u64 {
    black_box(x)
}

#[inline(always)]
pub fn ct_nonzero_mask_u8(x: u8) -> u8 {
    let v = ct_barrier_u8(x);
    let t = (v | v.wrapping_neg()) >> 7;
    ct_barrier_u8(0u8.wrapping_sub(t))
}

#[inline(always)]
pub fn ct_zero_mask_u8(x: u8) -> u8 {
    !ct_nonzero_mask_u8(x)
}

#[inline(always)]
pub fn ct_eq_mask_u8(a: u8, b: u8) -> u8 {
    ct_zero_mask_u8(a ^ b)
}

#[inline(always)]
pub fn ct_eq_mask_u16(a: u16, b: u16) -> u8 {
    let diff = ct_barrier_u16(a ^ b);
    let nz = ((diff | diff.wrapping_neg()) >> 15) as u8;
    ct_barrier_u8(0u8.wrapping_sub(1u8 ^ nz))
}

#[inline(never)]
pub fn ct_eq_mask_u16_for_audit(a: u16, b: u16) -> u8 {
    ct_eq_mask_u16(a, b)
}

#[inline(always)]
pub fn ct_mod_u32(v: u32, m: u32, mu_floor: u64) -> u32 {
    let q = ((v as u128 * mu_floor as u128) >> 64) as u64;
    let r = (v as u64).wrapping_sub(q.wrapping_mul(m as u64));
    let borrow = (r.wrapping_sub(m as u64) >> 63) & 1;
    let ge_mask = ct_barrier_u64(0u64.wrapping_sub(1u64 ^ borrow));
    let out = r.wrapping_sub((m as u64) & ge_mask) as u32;
    let m_is_one = ct_eq_mask_usize(m as usize, 1) as u32;
    out & !m_is_one
}

#[inline(never)]
pub fn ct_mod_u32_for_audit(v: u32, m: u32, mu_floor: u64) -> u32 {
    ct_mod_u32(v, m, mu_floor)
}

pub fn ct_sort_usize(slice: &mut [usize]) {
    let orig_len = slice.len();
    if orig_len <= 1 {
        return;
    }
    let n = orig_len.next_power_of_two();
    let mut buf = vec![usize::MAX; n];
    buf[..orig_len].copy_from_slice(slice);
    let mut p_shift = 0u32;
    let mut p = 1usize;
    while p < n {
        let mut k = p;
        while k >= 1 {
            let mut j = k & (p - 1);
            while j + k < n {
                let limit = k.min(n - j - k);
                for i in 0..limit {
                    let a_idx = i + j;
                    let b_idx = a_idx + k;
                    if (a_idx >> (p_shift + 1)) == (b_idx >> (p_shift + 1)) {
                        let a = buf[a_idx];
                        let b = buf[b_idx];
                        let diff = (b as u128).wrapping_sub(a as u128);
                        let a_gt_b = ((diff >> 127) & 1) as u64;
                        let mask = ct_barrier_u64(0u64.wrapping_sub(a_gt_b)) as usize;
                        buf[a_idx] = (b & mask) | (a & !mask);
                        buf[b_idx] = (a & mask) | (b & !mask);
                    }
                }
                j += k * 2;
            }
            k >>= 1;
        }
        p <<= 1;
        p_shift += 1;
    }
    slice.copy_from_slice(&buf[..orig_len]);
    zeroize_usize(&mut buf);
}

pub fn ct_sort_u64(slice: &mut [u64]) {
    let orig_len = slice.len();
    if orig_len <= 1 {
        return;
    }
    let n = orig_len.next_power_of_two();
    let mut buf = vec![u64::MAX; n];
    buf[..orig_len].copy_from_slice(slice);
    let mut p_shift = 0u32;
    let mut p = 1usize;
    while p < n {
        let mut k = p;
        while k >= 1 {
            let mut j = k & (p - 1);
            while j + k < n {
                let limit = k.min(n - j - k);
                for i in 0..limit {
                    let a_idx = i + j;
                    let b_idx = a_idx + k;
                    if (a_idx >> (p_shift + 1)) == (b_idx >> (p_shift + 1)) {
                        let a = buf[a_idx];
                        let b = buf[b_idx];
                        let diff = (b as u128).wrapping_sub(a as u128);
                        let a_gt_b = ((diff >> 127) & 1) as u64;
                        let mask = ct_barrier_u64(0u64.wrapping_sub(a_gt_b));
                        buf[a_idx] = (b & mask) | (a & !mask);
                        buf[b_idx] = (a & mask) | (b & !mask);
                    }
                }
                j += k * 2;
            }
            k >>= 1;
        }
        p <<= 1;
        p_shift += 1;
    }
    slice.copy_from_slice(&buf[..orig_len]);
    zeroize_u64(&mut buf);
}

#[inline(always)]
pub fn ct_eq_mask_usize(a: usize, b: usize) -> u64 {
    let diff = ct_barrier_u64((a ^ b) as u64);
    let nz = (diff | diff.wrapping_neg()) >> 63;
    ct_barrier_u64(0u64.wrapping_sub(1u64 ^ nz))
}

#[inline(always)]
pub fn ct_lt_mask_usize(a: usize, b: usize) -> u64 {
    let diff = (ct_barrier_u64(a as u64) as u128).wrapping_sub(ct_barrier_u64(b as u64) as u128);
    let borrow = ((diff >> 127) & 1) as u64;
    ct_barrier_u64(0u64.wrapping_sub(borrow))
}

#[inline(never)]
pub fn ct_all_lt_usize_step_for_audit(acc: u64, val: usize, bound: usize) -> u64 {
    acc & ct_lt_mask_usize(val, bound)
}

pub fn ct_all_lt_usize(vals: &[usize], bound: usize) -> bool {
    let mut acc = u64::MAX;
    for &v in vals {
        acc &= ct_lt_mask_usize(v, bound);
    }
    ct_barrier_u64(acc) == u64::MAX
}

#[inline(always)]
pub fn ct_lt_mask_u32(a: u32, b: u32) -> u64 {
    let diff = (ct_barrier_u64(a as u64)).wrapping_sub(ct_barrier_u64(b as u64));
    let borrow = (diff >> 63) & 1;
    ct_barrier_u64(0u64.wrapping_sub(borrow))
}

#[inline(always)]
pub fn ct_lt_mask_u64(a: u64, b: u64) -> u64 {
    let diff = (ct_barrier_u64(a) as u128).wrapping_sub(ct_barrier_u64(b) as u128);
    let borrow = ((diff >> 127) & 1) as u64;
    ct_barrier_u64(0u64.wrapping_sub(borrow))
}

#[inline(never)]
pub fn ct_lt_mask_u64_for_audit(a: u64, b: u64) -> u64 {
    ct_lt_mask_u64(a, b)
}

#[inline(always)]
pub fn ct_le_mask_u32(a: u32, b: u32) -> u8 {
    let diff = (ct_barrier_u64(b as u64)).wrapping_sub(ct_barrier_u64(a as u64));
    let borrow = (diff >> 63) as u8;
    ct_barrier_u8(0u8.wrapping_sub(1u8 ^ borrow))
}

#[inline(always)]
pub fn ct_gt_mask_i32(a: i32, b: i32) -> u32 {
    let diff = (ct_barrier_u64(b as i64 as u64)).wrapping_sub(ct_barrier_u64(a as i64 as u64));
    let neg = ((diff as i64) >> 63) & 1;
    ct_barrier_u32(0u32.wrapping_sub(neg as u32))
}

#[inline(always)]
pub fn ct_abs_i32(x: i32) -> i32 {
    let v = ct_barrier_u32(x as u32) as i32;
    let sign = v >> 31;
    (v ^ sign).wrapping_sub(sign)
}

#[inline(never)]
pub fn ct_abs_i32_for_audit(x: i32) -> i32 {
    ct_abs_i32(x)
}

#[inline]
pub fn thread_chunk_pow2(items: usize, max_threads: usize) -> (usize, usize) {
    let cap = max_threads.min(items.max(1));
    let raw = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(cap);
    let shift: u32 = if raw >= 16 {
        4
    } else if raw >= 8 {
        3
    } else if raw >= 4 {
        2
    } else if raw >= 2 {
        1
    } else {
        0
    };
    let threads = 1usize << shift;
    let chunk = ((items + threads - 1) >> shift).max(1);
    (threads, chunk)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    ct_barrier_u8(diff) == 0
}

#[inline(never)]
pub fn ct_bit_u64(idx: usize) -> u64 {
    let b = ct_barrier_u64((idx & 63) as u64);
    let mut v = 1u64;
    let m0 = ct_barrier_u64(0u64.wrapping_sub(b & 1));
    v = ((v << 1) & m0) | (v & !m0);
    let m1 = ct_barrier_u64(0u64.wrapping_sub((b >> 1) & 1));
    v = ((v << 2) & m1) | (v & !m1);
    let m2 = ct_barrier_u64(0u64.wrapping_sub((b >> 2) & 1));
    v = ((v << 4) & m2) | (v & !m2);
    let m3 = ct_barrier_u64(0u64.wrapping_sub((b >> 3) & 1));
    v = ((v << 8) & m3) | (v & !m3);
    let m4 = ct_barrier_u64(0u64.wrapping_sub((b >> 4) & 1));
    v = ((v << 16) & m4) | (v & !m4);
    let m5 = ct_barrier_u64(0u64.wrapping_sub((b >> 5) & 1));
    ((v << 32) & m5) | (v & !m5)
}

pub fn ct_select(condition: bool, a: &[u8], b: &[u8], out: &mut [u8]) {
    let n = out.len();
    assert!(a.len() >= n && b.len() >= n);
    let a = &a[..n];
    let b = &b[..n];
    let mask = ct_barrier_u8(0u8.wrapping_sub(condition as u8));
    let inv_mask = !mask;
    for i in 0..n {
        out[i] = (a[i] & mask) | (b[i] & inv_mask);
    }
}

#[inline]
pub fn gf256_mul_ct(a: u8, b: u8) -> u8 {
    let aa = ct_barrier_u32(a as u32);
    let bb = ct_barrier_u32(b as u32);
    let mut p = aa & 0u32.wrapping_sub(bb & 1);
    p ^= (aa << 1) & 0u32.wrapping_sub((bb >> 1) & 1);
    p ^= (aa << 2) & 0u32.wrapping_sub((bb >> 2) & 1);
    p ^= (aa << 3) & 0u32.wrapping_sub((bb >> 3) & 1);
    p ^= (aa << 4) & 0u32.wrapping_sub((bb >> 4) & 1);
    p ^= (aa << 5) & 0u32.wrapping_sub((bb >> 5) & 1);
    p ^= (aa << 6) & 0u32.wrapping_sub((bb >> 6) & 1);
    p ^= (aa << 7) & 0u32.wrapping_sub((bb >> 7) & 1);
    let hi = p >> 8;
    let r = (p & 0xFF) ^ hi ^ (hi << 2) ^ (hi << 3) ^ (hi << 4);
    let hi2 = r >> 8;
    ((r & 0xFF) ^ hi2 ^ (hi2 << 2) ^ (hi2 << 3) ^ (hi2 << 4)) as u8
}

#[inline(never)]
pub fn gf256_mul_ct_for_audit(a: u8, b: u8) -> u8 {
    gf256_mul_ct(a, b)
}

#[inline]
pub fn gf256_inv_ct(a: u8) -> u8 {
    let a2 = gf256_mul_ct(a, a);
    let a3 = gf256_mul_ct(a2, a);
    let a6 = gf256_mul_ct(a3, a3);
    let a7 = gf256_mul_ct(a6, a);
    let a14 = gf256_mul_ct(a7, a7);
    let a15 = gf256_mul_ct(a14, a);
    let a30 = gf256_mul_ct(a15, a15);
    let a31 = gf256_mul_ct(a30, a);
    let a62 = gf256_mul_ct(a31, a31);
    let a63 = gf256_mul_ct(a62, a);
    let a126 = gf256_mul_ct(a63, a63);
    let a127 = gf256_mul_ct(a126, a);
    gf256_mul_ct(a127, a127)
}

pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_u16(buf: &mut [u16]) {
    for x in buf.iter_mut() {
        unsafe {
            write_volatile(x, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_u32(buf: &mut [u32]) {
    for x in buf.iter_mut() {
        unsafe {
            write_volatile(x, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_i32(buf: &mut [i32]) {
    for x in buf.iter_mut() {
        unsafe {
            write_volatile(x, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_u64(buf: &mut [u64]) {
    for x in buf.iter_mut() {
        unsafe {
            write_volatile(x, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_usize(buf: &mut [usize]) {
    for x in buf.iter_mut() {
        unsafe {
            write_volatile(x, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}
