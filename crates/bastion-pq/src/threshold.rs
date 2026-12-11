use crate::ct::{gf256_inv_ct, gf256_mul_ct, zeroize_bytes};
use crate::rng::BastionDrbg;

#[derive(Clone, PartialEq, Eq)]
pub struct KeyShare {
    pub index: u8,
    pub threshold: u8,
    pub data: [u8; 64],
}

impl KeyShare {
    pub fn to_bytes(&self) -> [u8; 66] {
        let mut out = [0u8; 66];
        out[0] = self.index;
        out[1] = self.threshold;
        out[2..66].copy_from_slice(&self.data);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != 66 || bytes[0] == 0 || bytes[1] < 2 {
            return Err("Invalid Shamir key share");
        }
        let mut data = [0u8; 64];
        data.copy_from_slice(&bytes[2..66]);
        Ok(Self {
            index: bytes[0],
            threshold: bytes[1],
            data,
        })
    }
}

impl Drop for KeyShare {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.data);
    }
}

impl core::fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "KeyShare(index={}, threshold={}, [REDACTED])",
            self.index, self.threshold
        )
    }
}

pub fn split_secret_64_with_seed(
    secret: &[u8; 64],
    threshold: u8,
    total_shares: u8,
    seed: [u8; 64],
) -> Result<Vec<KeyShare>, &'static str> {
    if threshold < 2 || total_shares < threshold || total_shares == 255 {
        return Err("Invalid threshold parameters (require 2 <= t <= n < 255)");
    }
    let mut drbg = BastionDrbg::from_seed(seed);
    let degree = (threshold - 1) as usize;
    let mut coeffs = vec![[0u8; 64]; degree];
    for c in &mut coeffs {
        drbg.fill_bytes(c);
    }

    let mut shares = Vec::with_capacity(total_shares as usize);
    for idx in 1..=total_shares {
        let mut data = [0u8; 64];
        for byte_pos in 0..64 {
            let mut acc = 0u8;
            for d in (0..degree).rev() {
                acc = gf256_mul_ct(acc, idx) ^ coeffs[d][byte_pos];
            }
            data[byte_pos] = gf256_mul_ct(acc, idx) ^ secret[byte_pos];
        }
        shares.push(KeyShare {
            index: idx,
            threshold,
            data,
        });
    }

    for c in &mut coeffs {
        zeroize_bytes(c);
    }
    Ok(shares)
}

pub fn split_secret_64(
    secret: &[u8; 64],
    threshold: u8,
    total_shares: u8,
) -> Result<Vec<KeyShare>, &'static str> {
    let mut drbg = BastionDrbg::from_os()?;
    split_secret_64_with_seed(secret, threshold, total_shares, drbg.next_64())
}

pub fn combine_secret_64(shares: &[KeyShare]) -> Result<[u8; 64], &'static str> {
    if shares.len() < 2 {
        return Err("At least 2 shares required");
    }
    let t = shares[0].threshold as usize;
    if shares.len() < t {
        return Err("Insufficient shares to meet threshold");
    }
    let active = &shares[..t];
    for i in 0..t {
        if active[i].index == 0 || active[i].threshold as usize != t {
            return Err("Inconsistent share metadata");
        }
        for j in (i + 1)..t {
            if active[i].index == active[j].index {
                return Err("Duplicate share index");
            }
        }
    }

    let mut secret = [0u8; 64];
    for i in 0..t {
        let xi = active[i].index;
        let mut num = 1u8;
        let mut den = 1u8;
        for j in 0..t {
            if i != j {
                let xj = active[j].index;
                num = gf256_mul_ct(num, xj);
                den = gf256_mul_ct(den, xi ^ xj);
            }
        }
        let lagrange = gf256_mul_ct(num, gf256_inv_ct(den));
        for byte_pos in 0..64 {
            secret[byte_pos] ^= gf256_mul_ct(active[i].data[byte_pos], lagrange);
        }
    }
    Ok(secret)
}
