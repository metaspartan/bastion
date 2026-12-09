use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn ct_select(condition: bool, a: &[u8], b: &[u8], out: &mut [u8]) {
    let mask = 0u8.wrapping_sub(condition as u8);
    let n = out.len();
    for i in 0..n {
        out[i] = (a[i] & mask) | (b[i] & !mask);
    }
}

#[inline]
pub fn gf256_mul_ct(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        acc ^= a & mask;
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1Du8 & hi);
        b >>= 1;
    }
    acc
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
