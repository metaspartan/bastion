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
