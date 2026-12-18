use crate::ct::{ct_eq, gf256_inv_ct, gf256_mul_ct, zeroize_bytes};
use crate::hash::bastion_hash_512_chunks;
use crate::rng::BastionDrbg;

#[derive(Clone)]
pub struct KeyShare {
    pub index: u8,
    pub threshold: u8,
    pub data: [u8; 64],
}

impl PartialEq for KeyShare {
    fn eq(&self, other: &Self) -> bool {
        let idx_eq = crate::ct::ct_eq_mask_u8(self.index, other.index) & 1;
        let thr_eq = crate::ct::ct_eq_mask_u8(self.threshold, other.threshold) & 1;
        let data_eq = ct_eq(&self.data, &other.data) as u8;
        crate::ct::ct_barrier_u8(idx_eq & thr_eq & data_eq) == 1
    }
}

impl Eq for KeyShare {}

impl KeyShare {
    pub fn to_bytes(&self) -> [u8; 66] {
        let mut out = [0u8; 66];
        out[0] = self.index;
        out[1] = self.threshold;
        out[2..66].copy_from_slice(&self.data);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != 66 || bytes[0] == 0 || bytes[1] < 2 || bytes[1] == 255 {
            return Err("Invalid Shamir key share");
        }
        let mut ks = Self {
            index: bytes[0],
            threshold: bytes[1],
            data: [0u8; 64],
        };
        ks.data.copy_from_slice(&bytes[2..66]);
        Ok(ks)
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

#[derive(Clone)]
pub struct VerifiableKeyShare {
    pub share: KeyShare,
    pub secret_commitment: [u8; 64],
    pub share_commitment: [u8; 64],
    pub salt: [u8; 32],
}

impl Drop for VerifiableKeyShare {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.salt);
    }
}

impl core::fmt::Debug for VerifiableKeyShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "VerifiableKeyShare(index={}, threshold={}, [REDACTED])",
            self.share.index, self.share.threshold
        )
    }
}

fn commit_secret(salt: &[u8; 32], threshold: u8, secret: &[u8; 64]) -> [u8; 64] {
    bastion_hash_512_chunks(b"BASTION-VSS-SECRET-v95", &[salt, &[threshold], secret])
}

fn commit_share(salt: &[u8; 32], share: &KeyShare) -> [u8; 64] {
    bastion_hash_512_chunks(
        b"BASTION-VSS-SHARE-v95",
        &[salt, &[share.index, share.threshold], &share.data],
    )
}

pub fn split_secret_64_with_seed(
    secret: &[u8; 64],
    threshold: u8,
    total_shares: u8,
    mut seed: [u8; 64],
) -> Result<Vec<KeyShare>, &'static str> {
    if threshold < 2 || total_shares < threshold || total_shares == 255 {
        zeroize_bytes(&mut seed);
        return Err("Invalid threshold parameters (require 2 <= t <= n < 255)");
    }
    let mut drbg = BastionDrbg::from_seed(seed);
    zeroize_bytes(&mut seed);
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
        zeroize_bytes(&mut data);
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
    let mut seed = drbg.next_64();
    let res = split_secret_64_with_seed(secret, threshold, total_shares, seed);
    zeroize_bytes(&mut seed);
    res
}

pub fn combine_secret_64(shares: &[KeyShare]) -> Result<[u8; 64], &'static str> {
    if shares.len() < 2 {
        return Err("At least 2 shares required");
    }
    let t = shares[0].threshold as usize;
    if t < 2 || t >= 255 || shares.len() < t {
        return Err("Insufficient or invalid threshold metadata");
    }
    for i in 0..shares.len() {
        if shares[i].index == 0 || shares[i].threshold as usize != t {
            return Err("Inconsistent share metadata");
        }
        for j in (i + 1)..shares.len() {
            if shares[i].index == shares[j].index {
                return Err("Duplicate share index");
            }
        }
    }
    let active = &shares[..t];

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

    let mut extra_ok: u8 = 1;
    for extra in &shares[t..] {
        let x_eval = extra.index;
        let mut expected = [0u8; 64];
        for i in 0..t {
            let xi = active[i].index;
            let mut num = 1u8;
            let mut den = 1u8;
            for j in 0..t {
                if i != j {
                    let xj = active[j].index;
                    num = gf256_mul_ct(num, x_eval ^ xj);
                    den = gf256_mul_ct(den, xi ^ xj);
                }
            }
            let lagrange = gf256_mul_ct(num, gf256_inv_ct(den));
            for byte_pos in 0..64 {
                expected[byte_pos] ^= gf256_mul_ct(active[i].data[byte_pos], lagrange);
            }
        }
        extra_ok &= ct_eq(&expected, &extra.data) as u8;
        zeroize_bytes(&mut expected);
    }
    if crate::ct::ct_barrier_u8(extra_ok) != 1 {
        zeroize_bytes(&mut secret);
        return Err("Inconsistent share does not lie on threshold polynomial");
    }
    Ok(secret)
}

pub fn split_secret_64_verifiable_with_seed(
    secret: &[u8; 64],
    threshold: u8,
    total_shares: u8,
    mut seed: [u8; 64],
) -> Result<Vec<VerifiableKeyShare>, &'static str> {
    let mut drbg = BastionDrbg::from_seed(seed);
    zeroize_bytes(&mut seed);
    let mut split_seed = drbg.next_64();
    let mut salt = [0u8; 32];
    drbg.fill_bytes(&mut salt);
    let split_res = split_secret_64_with_seed(secret, threshold, total_shares, split_seed);
    zeroize_bytes(&mut split_seed);
    let shares = match split_res {
        Ok(s) => s,
        Err(e) => {
            zeroize_bytes(&mut salt);
            return Err(e);
        }
    };
    let secret_commitment = commit_secret(&salt, threshold, secret);
    let mut out = Vec::with_capacity(shares.len());
    for share in shares {
        let share_commitment = commit_share(&salt, &share);
        out.push(VerifiableKeyShare {
            share,
            secret_commitment,
            share_commitment,
            salt,
        });
    }
    zeroize_bytes(&mut salt);
    Ok(out)
}

pub fn split_secret_64_verifiable(
    secret: &[u8; 64],
    threshold: u8,
    total_shares: u8,
) -> Result<Vec<VerifiableKeyShare>, &'static str> {
    let mut drbg = BastionDrbg::from_os()?;
    let mut seed = drbg.next_64();
    let res = split_secret_64_verifiable_with_seed(secret, threshold, total_shares, seed);
    zeroize_bytes(&mut seed);
    res
}

pub fn combine_secret_64_verifiable(
    vshares: &[VerifiableKeyShare],
) -> Result<[u8; 64], &'static str> {
    if vshares.len() < 2 {
        return Err("At least 2 verifiable shares required");
    }
    let t = vshares[0].share.threshold as usize;
    if t < 2 || t >= 255 || vshares.len() < t {
        return Err("Insufficient or invalid verifiable share threshold");
    }
    let ref_salt = &vshares[0].salt;
    let ref_sec_com = &vshares[0].secret_commitment;
    let mut raw_shares = Vec::with_capacity(vshares.len());
    let mut manifest_ok: u8 = 1;
    let mut all_shares_ok: u8 = 1;
    for vs in vshares {
        manifest_ok &= (ct_eq(&vs.salt, ref_salt) as u8)
            & (ct_eq(&vs.secret_commitment, ref_sec_com) as u8);
        let mut expected_share_com = commit_share(ref_salt, &vs.share);
        all_shares_ok &= ct_eq(&vs.share_commitment, &expected_share_com) as u8;
        zeroize_bytes(&mut expected_share_com);
        raw_shares.push(vs.share.clone());
    }
    if crate::ct::ct_barrier_u8(manifest_ok) != 1 {
        return Err("Verifiable share commitment manifest mismatch");
    }
    if crate::ct::ct_barrier_u8(all_shares_ok) != 1 {
        return Err("Corrupted or tampered verifiable key share detected");
    }
    let mut secret = combine_secret_64(&raw_shares)?;
    let mut expected_sec_com = commit_secret(ref_salt, t as u8, &secret);
    let ok_sec = ct_eq(&expected_sec_com, ref_sec_com);
    zeroize_bytes(&mut expected_sec_com);
    if !ok_sec {
        zeroize_bytes(&mut secret);
        return Err("Reconstructed secret failed verifiable commitment check");
    }
    Ok(secret)
}
