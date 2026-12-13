use crate::ct::{
    ct_abs_i32, ct_barrier_u16, ct_barrier_u64, ct_barrier_u8, ct_eq, ct_eq_mask_u8,
    ct_gt_mask_i32, ct_select, fresh_mask_seed, zeroize_bytes, zeroize_u16,
};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};

pub const PLWE_N: usize = 1856;
pub const PLWE_MBAR: usize = 11;
pub const PLWE_NBAR: usize = 12;
pub const PLWE_ETA: usize = 2;
pub const PLWE_E8_BLOCKS: usize = 16;
pub const PLWE_C_ENTRIES: usize = PLWE_E8_BLOCKS * 8;
pub const PLWE_C_PACKED_BYTES: usize = (PLWE_C_ENTRIES * 10) / 8;

pub const PLWE_B_PACKED_BYTES: usize = (PLWE_N * PLWE_NBAR * 13) / 8;
pub const PLWE_BP_PACKED_BYTES: usize = (PLWE_MBAR * PLWE_N * 14) / 8;
pub const PLWE_PK_BYTES: usize = 64 + PLWE_B_PACKED_BYTES;
pub const PLWE_CT_BYTES: usize = PLWE_BP_PACKED_BYTES + PLWE_C_PACKED_BYTES;

fn sample_cbd_eta2(domain: &[u8], seed: &[u8; 64], count: usize) -> Vec<u16> {
    let mut raw = vec![0u8; (count + 1) / 2];
    bastion_xof_chunks(domain, &[seed], &mut raw);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let nibble = if i & 1 == 0 {
            raw[i >> 1] & 0x0F
        } else {
            raw[i >> 1] >> 4
        };
        let a = (nibble & 0x03).count_ones() as i32;
        let b = ((nibble >> 2) & 0x03).count_ones() as i32;
        out.push((a - b) as i16 as u16);
    }
    zeroize_bytes(&mut raw);
    out
}

fn expand_a_row(seed_a: &[u8; 64], row_idx: usize, row_out: &mut [u16; PLWE_N]) {
    let idx_bytes = (row_idx as u32).to_le_bytes();
    let mut raw = [0u8; PLWE_N * 2];
    bastion_xof_chunks(b"BASTION-PLWE-MAT-A-v10", &[seed_a, &idx_bytes], &mut raw);
    for j in 0..PLWE_N {
        row_out[j] = u16::from_le_bytes([raw[2 * j], raw[2 * j + 1]]);
    }
}

pub fn e8_encode_u32(bits32: u32) -> [u16; 8] {
    let mut c = [0u8; 8];
    let mut par = 0u8;
    for i in 0..7 {
        let nib = ((bits32 >> (4 * i)) & 0x0F) as u8;
        c[i] = nib;
        par ^= nib & 1;
    }
    let b7 = ((bits32 >> 28) & 0x07) as u8;
    c[7] = (b7 << 1) | par;
    let half = ((bits32 >> 31) & 1) as u16;
    let half_off = half.wrapping_mul(2048);
    let mut out = [0u16; 8];
    for i in 0..8 {
        out[i] = ((c[i] as u16) << 12).wrapping_add(half_off);
    }
    out
}

#[inline(always)]
fn decode_d8_step(
    i: usize,
    vi: u16,
    f: &mut [u8; 8],
    parity: &mut u8,
    dist: &mut i64,
    best_abs: &mut i32,
    best_err: &mut i32,
    best_i: &mut u8,
    best_q: &mut u8,
    best_v: &mut u16,
) {
    let q = (vi.wrapping_add(2048) >> 12) as u8 & 0x0F;
    let err = vi.wrapping_sub((q as u16) << 12) as i16 as i32;
    let abs_err = ct_abs_i32(err);
    let gt = ct_gt_mask_i32(abs_err, *best_abs);
    let gti = gt as i32;
    let gt8 = gt as u8;
    let gt16 = gt as u16;
    *best_abs = (abs_err & gti) | (*best_abs & !gti);
    *best_err = (err & gti) | (*best_err & !gti);
    *best_i = ((i as u8) & gt8) | (*best_i & !gt8);
    *best_q = (q & gt8) | (*best_q & !gt8);
    *best_v = (vi & gt16) | (*best_v & !gt16);
    f[i] = q;
    *parity ^= q & 1;
    *dist += (err as i64) * (err as i64);
}

#[inline(always)]
fn decode_d8_fix(i: usize, f: &mut [u8; 8], best_i: u8, odd_u8: u8, step: i8) {
    let sel = ct_eq_mask_u8(i as u8, best_i) & odd_u8;
    let q_alt = ((f[i] as i8).wrapping_add(step) as u8) & 0x0F;
    f[i] = (q_alt & sel) | (f[i] & !sel);
}

fn decode_d8_ct(v: &[u16; 8]) -> ([u8; 8], u64) {
    let mut f = [0u8; 8];
    let mut parity = 0u8;
    let mut dist = 0i64;
    let mut best_abs = -1i32;
    let mut best_err = 0i32;
    let mut best_i = 0u8;
    let mut best_q = 0u8;
    let mut best_v = 0u16;
    decode_d8_step(0, v[0], &mut f, &mut parity, &mut dist, &mut best_abs, &mut best_err, &mut best_i, &mut best_q, &mut best_v);
    decode_d8_step(1, v[1], &mut f, &mut parity, &mut dist, &mut best_abs, &mut best_err, &mut best_i, &mut best_q, &mut best_v);
    decode_d8_step(2, v[2], &mut f, &mut parity, &mut dist, &mut best_abs, &mut best_err, &mut best_i, &mut best_q, &mut best_v);
    decode_d8_step(3, v[3], &mut f, &mut parity, &mut dist, &mut best_abs, &mut best_err, &mut best_i, &mut best_q, &mut best_v);
    decode_d8_step(4, v[4], &mut f, &mut parity, &mut dist, &mut best_abs, &mut best_err, &mut best_i, &mut best_q, &mut best_v);
    decode_d8_step(5, v[5], &mut f, &mut parity, &mut dist, &mut best_abs, &mut best_err, &mut best_i, &mut best_q, &mut best_v);
    decode_d8_step(6, v[6], &mut f, &mut parity, &mut dist, &mut best_abs, &mut best_err, &mut best_i, &mut best_q, &mut best_v);
    decode_d8_step(7, v[7], &mut f, &mut parity, &mut dist, &mut best_abs, &mut best_err, &mut best_i, &mut best_q, &mut best_v);
    let neg_bit = ((best_err as u32) >> 31) as i8;
    let step = 1i8 - 2i8 * neg_bit;
    let odd_u8 = ct_barrier_u8(0u8.wrapping_sub(parity & 1));
    decode_d8_fix(0, &mut f, best_i, odd_u8, step);
    decode_d8_fix(1, &mut f, best_i, odd_u8, step);
    decode_d8_fix(2, &mut f, best_i, odd_u8, step);
    decode_d8_fix(3, &mut f, best_i, odd_u8, step);
    decode_d8_fix(4, &mut f, best_i, odd_u8, step);
    decode_d8_fix(5, &mut f, best_i, odd_u8, step);
    decode_d8_fix(6, &mut f, best_i, odd_u8, step);
    decode_d8_fix(7, &mut f, best_i, odd_u8, step);
    let q_new = ((best_q as i8).wrapping_add(step) as u8) & 0x0F;
    let err_new = best_v.wrapping_sub((q_new as u16) << 12) as i16 as i32;
    let dist_alt = dist - (best_err as i64) * (best_err as i64) + (err_new as i64) * (err_new as i64);
    let odd_u64 = ct_barrier_u64(0u64.wrapping_sub((parity & 1) as u64));
    let final_dist = ((dist_alt as u64) & odd_u64) | ((dist as u64) & !odd_u64);
    (f, final_dist)
}

pub fn e8_decode_u32_ct(vec: &[u16; 8]) -> u32 {
    let (f0, d0) = decode_d8_ct(vec);
    let mut shifted = [0u16; 8];
    for i in 0..8 {
        shifted[i] = vec[i].wrapping_sub(2048);
    }
    let (f1, d1) = decode_d8_ct(&shifted);
    zeroize_u16(&mut shifted);
    let d1_lt_d0 = ct_barrier_u64((d1.wrapping_sub(d0) >> 63) & 1);
    let pick1 = ct_barrier_u8(0u8.wrapping_sub(d1_lt_d0 as u8));
    let mut out = 0u32;
    for i in 0..7 {
        let fi = (f1[i] & pick1) | (f0[i] & !pick1);
        out |= ((fi & 0x0F) as u32) << (4 * i);
    }
    let f7 = (f1[7] & pick1) | (f0[7] & !pick1);
    out |= (((f7 >> 1) & 0x07) as u32) << 28;
    out |= (d1_lt_d0 as u32) << 31;
    out
}

fn encode_512bits_e8(msg: &[u8; 64]) -> [u16; PLWE_C_ENTRIES] {
    let mut out = [0u16; PLWE_C_ENTRIES];
    for blk in 0..PLWE_E8_BLOCKS {
        let bits32 = u32::from_le_bytes([
            msg[4 * blk],
            msg[4 * blk + 1],
            msg[4 * blk + 2],
            msg[4 * blk + 3],
        ]);
        let enc = e8_encode_u32(bits32);
        out[blk * 8..(blk + 1) * 8].copy_from_slice(&enc);
    }
    out
}

fn decode_512bits_e8(mat: &[u16; PLWE_C_ENTRIES]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for blk in 0..PLWE_E8_BLOCKS {
        let mut block = [0u16; 8];
        block.copy_from_slice(&mat[blk * 8..(blk + 1) * 8]);
        let bits32 = e8_decode_u32_ct(&block);
        zeroize_u16(&mut block);
        out[4 * blk..4 * blk + 4].copy_from_slice(&bits32.to_le_bytes());
    }
    out
}

#[inline]
pub fn compress_c10(x: u16) -> u16 {
    (x.wrapping_add(32) >> 6) & 0x03FF
}

#[inline]
pub fn decompress_c10(c: u16) -> u16 {
    (c & 0x03FF) << 6
}

pub fn pack_10bit(v: &[u16; PLWE_C_ENTRIES]) -> [u8; PLWE_C_PACKED_BYTES] {
    let mut out = [0u8; PLWE_C_PACKED_BYTES];
    for g in 0..(PLWE_C_ENTRIES / 4) {
        let mut buf = 0u64;
        for i in 0..4 {
            buf |= ((v[4 * g + i] & 0x03FF) as u64) << (i * 10);
        }
        let b = buf.to_le_bytes();
        out[5 * g..5 * g + 5].copy_from_slice(&b[..5]);
    }
    out
}

pub fn unpack_10bit(bytes: &[u8; PLWE_C_PACKED_BYTES]) -> [u16; PLWE_C_ENTRIES] {
    let mut out = [0u16; PLWE_C_ENTRIES];
    for g in 0..(PLWE_C_ENTRIES / 4) {
        let mut raw = [0u8; 8];
        raw[..5].copy_from_slice(&bytes[5 * g..5 * g + 5]);
        let buf = u64::from_le_bytes(raw);
        for i in 0..4 {
            out[4 * g + i] = ((buf >> (i * 10)) & 0x03FF) as u16;
        }
    }
    out
}

#[inline]
pub fn round_13bit(x: u16) -> u16 {
    (x.wrapping_add(4) >> 3) << 3
}

pub fn pack_13bit(v: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity((v.len() * 13) / 8);
    for c in v.chunks_exact(8) {
        let mut buf = 0u128;
        for i in 0..8 {
            buf |= (((c[i] >> 3) & 0x1FFF) as u128) << (i * 13);
        }
        let bytes = buf.to_le_bytes();
        out.extend_from_slice(&bytes[..13]);
    }
    out
}

pub fn unpack_13bit(bytes: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity((bytes.len() * 8) / 13);
    for c in bytes.chunks_exact(13) {
        let mut raw = [0u8; 16];
        raw[..13].copy_from_slice(c);
        let buf = u128::from_le_bytes(raw);
        for i in 0..8 {
            out.push((((buf >> (i * 13)) & 0x1FFF) as u16) << 3);
        }
    }
    out
}

#[inline]
pub fn round_14bit(x: u16) -> u16 {
    (x.wrapping_add(2) >> 2) << 2
}

pub fn pack_14bit(v: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity((v.len() * 14) / 8);
    for c in v.chunks_exact(4) {
        let mut buf = 0u64;
        for i in 0..4 {
            buf |= (((c[i] >> 2) & 0x3FFF) as u64) << (i * 14);
        }
        let bytes = buf.to_le_bytes();
        out.extend_from_slice(&bytes[..7]);
    }
    out
}

pub fn unpack_14bit(bytes: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity((bytes.len() * 8) / 14);
    for c in bytes.chunks_exact(7) {
        let mut raw = [0u8; 8];
        raw[..7].copy_from_slice(c);
        let buf = u64::from_le_bytes(raw);
        for i in 0..4 {
            out.push((((buf >> (i * 14)) & 0x3FFF) as u16) << 2);
        }
    }
    out
}

#[derive(Clone)]
pub struct PlainLwePublicKey {
    pub seed_a: [u8; 64],
    pub b_mat: Vec<u16>,
}

impl PlainLwePublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PLWE_PK_BYTES);
        out.extend_from_slice(&self.seed_a);
        out.extend_from_slice(&pack_13bit(&self.b_mat));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != PLWE_PK_BYTES {
            return Err("Invalid BastionPlainLWE-1856 public key length");
        }
        let mut seed_a = [0u8; 64];
        seed_a.copy_from_slice(&bytes[..64]);
        let b_mat = unpack_13bit(&bytes[64..]);
        Ok(Self { seed_a, b_mat })
    }
}

#[derive(Clone)]
pub struct PlainLweSecretKey {
    pub s_mat: Vec<u16>,
    pub z_implicit: [u8; 64],
    pub pk: PlainLwePublicKey,
}

impl Drop for PlainLweSecretKey {
    fn drop(&mut self) {
        zeroize_u16(&mut self.s_mat);
        zeroize_bytes(&mut self.z_implicit);
    }
}

impl core::fmt::Debug for PlainLweSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PlainLweSecretKey([REDACTED])")
    }
}

#[derive(Clone)]
pub struct PlainLweCiphertext {
    pub bp_mat: Vec<u16>,
    pub c_mat: [u8; PLWE_C_PACKED_BYTES],
}

impl PlainLweCiphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PLWE_CT_BYTES);
        out.extend_from_slice(&pack_14bit(&self.bp_mat));
        out.extend_from_slice(&self.c_mat);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != PLWE_CT_BYTES {
            return Err("Invalid BastionPlainLWE-1856 ciphertext length");
        }
        let bp_mat = unpack_14bit(&bytes[..PLWE_BP_PACKED_BYTES]);
        let mut c_mat = [0u8; PLWE_C_PACKED_BYTES];
        c_mat.copy_from_slice(&bytes[PLWE_BP_PACKED_BYTES..]);
        Ok(Self { bp_mat, c_mat })
    }
}

pub fn keygen_from_seed(mut seed: [u8; 64]) -> (PlainLwePublicKey, PlainLweSecretKey) {
    let seed_a = bastion_hash_512_chunks(b"BASTION-PLWE-SEEDA-v10", &[&seed]);
    let mut seed_se = bastion_hash_512_chunks(b"BASTION-PLWE-SEEDSE-v10", &[&seed]);
    let z_implicit = bastion_hash_512_chunks(b"BASTION-PLWE-SEEDZ-v10", &[&seed]);
    zeroize_bytes(&mut seed);

    let s_mat = sample_cbd_eta2(b"BASTION-PLWE-S-v10", &seed_se, PLWE_N * PLWE_NBAR);
    let mut b_mat = sample_cbd_eta2(b"BASTION-PLWE-E-v10", &seed_se, PLWE_N * PLWE_NBAR);
    zeroize_bytes(&mut seed_se);

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    let rows_per_chunk = (PLWE_N + threads - 1) / threads;
    let s_ref = &s_mat;
    let seed_a_ref = &seed_a;

    std::thread::scope(|s| {
        for (chunk_idx, b_chunk) in b_mat.chunks_mut(rows_per_chunk * PLWE_NBAR).enumerate() {
            let start_row = chunk_idx * rows_per_chunk;
            let num_rows = b_chunk.len() / PLWE_NBAR;
            s.spawn(move || {
                let mut a_row = [0u16; PLWE_N];
                for local in 0..num_rows {
                    let i = start_row + local;
                    expand_a_row(seed_a_ref, i, &mut a_row);
                    let b_row = &mut b_chunk[local * PLWE_NBAR..(local + 1) * PLWE_NBAR];
                    let mut acc = [0u16; PLWE_NBAR];
                    acc.copy_from_slice(b_row);
                    for k in 0..PLWE_N {
                        let aik = a_row[k];
                        let s_row = &s_ref[k * PLWE_NBAR..(k + 1) * PLWE_NBAR];
                        for j in 0..PLWE_NBAR {
                            acc[j] = acc[j].wrapping_add(aik.wrapping_mul(s_row[j]));
                        }
                    }
                    for j in 0..PLWE_NBAR {
                        b_row[j] = round_13bit(acc[j]);
                    }
                    zeroize_u16(&mut acc);
                }
            });
        }
    });

    let pk = PlainLwePublicKey { seed_a, b_mat };
    let sk = PlainLweSecretKey {
        s_mat,
        z_implicit,
        pk: pk.clone(),
    };
    (pk, sk)
}

fn pke_encrypt(
    pk: &PlainLwePublicKey,
    msg: &[u8; 64],
    coins: &[u8; 64],
) -> PlainLweCiphertext {
    let mut sp = sample_cbd_eta2(b"BASTION-PLWE-SP-v10", coins, PLWE_MBAR * PLWE_N);
    let ep = sample_cbd_eta2(b"BASTION-PLWE-EP-v10", coins, PLWE_MBAR * PLWE_N);
    let mut epp = sample_cbd_eta2(b"BASTION-PLWE-EPP-v10", coins, PLWE_C_ENTRIES);

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    let rows_per_chunk = (PLWE_N + threads - 1) / threads;
    let sp_ref = &sp;
    let seed_a_ref = &pk.seed_a;

    let mut partials: Vec<Vec<u16>> = (0..threads)
        .map(|_| vec![0u16; PLWE_MBAR * PLWE_N])
        .collect();

    std::thread::scope(|s| {
        for (chunk_idx, partial) in partials.iter_mut().enumerate() {
            let start_k = chunk_idx * rows_per_chunk;
            let end_k = (start_k + rows_per_chunk).min(PLWE_N);
            s.spawn(move || {
                let mut a_row = [0u16; PLWE_N];
                for k in start_k..end_k {
                    expand_a_row(seed_a_ref, k, &mut a_row);
                    for i in 0..PLWE_MBAR {
                        let sp_ik = sp_ref[i * PLWE_N + k];
                        let bp_row = &mut partial[i * PLWE_N..(i + 1) * PLWE_N];
                        for j in 0..PLWE_N {
                            bp_row[j] = bp_row[j].wrapping_add(sp_ik.wrapping_mul(a_row[j]));
                        }
                    }
                }
            });
        }
    });

    let mut bp_mat = ep;
    for partial in &partials {
        for idx in 0..(PLWE_MBAR * PLWE_N) {
            bp_mat[idx] = bp_mat[idx].wrapping_add(partial[idx]);
        }
    }
    for x in &mut bp_mat {
        *x = round_14bit(*x);
    }

    let mut encoded = encode_512bits_e8(msg);
    let mut c_vals = [0u16; PLWE_C_ENTRIES];
    let b_ok = pk.b_mat.len() == PLWE_N * PLWE_NBAR;
    for idx in 0..PLWE_C_ENTRIES {
        let i = idx / PLWE_NBAR;
        let j = idx % PLWE_NBAR;
        let mut acc = epp[idx].wrapping_add(encoded[idx]);
        if b_ok {
            for k in 0..PLWE_N {
                acc = acc.wrapping_add(
                    sp[i * PLWE_N + k].wrapping_mul(pk.b_mat[k * PLWE_NBAR + j]),
                );
            }
        }
        c_vals[idx] = compress_c10(acc);
    }
    let c_mat = pack_10bit(&c_vals);

    zeroize_u16(&mut sp);
    zeroize_u16(&mut epp);
    zeroize_u16(&mut encoded);
    zeroize_u16(&mut c_vals);
    for partial in &mut partials {
        zeroize_u16(partial);
    }

    PlainLweCiphertext { bp_mat, c_mat }
}

fn pke_decrypt(sk: &PlainLweSecretKey, ct: &PlainLweCiphertext) -> [u8; 64] {
    let mut mask_seed = fresh_mask_seed(b"BASTION-PLWE-DPA-MASK-v10", &sk.z_implicit, &ct.c_mat);
    let mut raw_mask = vec![0u8; PLWE_N * PLWE_NBAR * 2];
    bastion_xof_chunks(b"BASTION-PLWE-DPA-SHARES-v10", &[&mask_seed], &mut raw_mask);
    let mut s0 = vec![0u16; PLWE_N * PLWE_NBAR];
    let mut s1 = vec![0u16; PLWE_N * PLWE_NBAR];
    for idx in 0..(PLWE_N * PLWE_NBAR) {
        let r = u16::from_le_bytes([raw_mask[2 * idx], raw_mask[2 * idx + 1]]);
        s0[idx] = sk.s_mat[idx].wrapping_sub(r);
        s1[idx] = r;
    }
    zeroize_bytes(&mut mask_seed);
    zeroize_bytes(&mut raw_mask);

    let mut c_vals = unpack_10bit(&ct.c_mat);
    let mut m_mat = [0u16; PLWE_C_ENTRIES];
    let bp_ok = ct.bp_mat.len() == PLWE_MBAR * PLWE_N;
    for idx in 0..PLWE_C_ENTRIES {
        let i = idx / PLWE_NBAR;
        let j = idx % PLWE_NBAR;
        let mut acc0 = 0u16;
        let mut acc1 = 0u16;
        if bp_ok {
            for k in 0..PLWE_N {
                let bp = ct.bp_mat[i * PLWE_N + k];
                acc0 = acc0.wrapping_add(bp.wrapping_mul(s0[k * PLWE_NBAR + j]));
                acc1 = acc1.wrapping_add(bp.wrapping_mul(s1[k * PLWE_NBAR + j]));
            }
        }
        let c_val = decompress_c10(c_vals[idx]);
        m_mat[idx] = c_val.wrapping_sub(acc0).wrapping_sub(acc1);
    }
    let msg = decode_512bits_e8(&m_mat);
    zeroize_u16(&mut c_vals);
    zeroize_u16(&mut s0);
    zeroize_u16(&mut s1);
    zeroize_u16(&mut m_mat);
    msg
}

pub fn encaps_from_seed(
    pk: &PlainLwePublicKey,
    mut m: [u8; 64],
) -> (PlainLweCiphertext, [u8; 64]) {
    let pk_bytes = pk.to_bytes();
    let pk_hash = bastion_hash_512_chunks(b"BASTION-PLWE-PKH-v10", &[&pk_bytes]);
    let mut coins = bastion_hash_512_chunks(b"BASTION-PLWE-COINS-v10", &[&m, &pk_hash]);
    let ct = pke_encrypt(pk, &m, &coins);
    let ct_bytes = ct.to_bytes();
    let ss = bastion_hash_512_chunks(b"BASTION-PLWE-SS-v10", &[&m, &ct_bytes, &pk_hash]);
    zeroize_bytes(&mut coins);
    zeroize_bytes(&mut m);
    (ct, ss)
}

pub fn decaps(sk: &PlainLweSecretKey, ct: &PlainLweCiphertext) -> [u8; 64] {
    let pk_bytes = sk.pk.to_bytes();
    let pk_hash = bastion_hash_512_chunks(b"BASTION-PLWE-PKH-v10", &[&pk_bytes]);
    let mut m_prime = pke_decrypt(sk, ct);
    let mut coins_prime = bastion_hash_512_chunks(b"BASTION-PLWE-COINS-v10", &[&m_prime, &pk_hash]);
    let mut ct_prime = pke_encrypt(&sk.pk, &m_prime, &coins_prime);

    let ct_bytes = ct.to_bytes();
    let mut ct_prime_bytes = ct_prime.to_bytes();
    let mut low_bits = 0u16;
    for &x in &ct.bp_mat {
        low_bits |= x & 3;
    }
    let canon_ok = (ct_barrier_u16(low_bits) == 0) as u8;
    let eq_ok = ct_eq(&ct_bytes, &ct_prime_bytes) as u8;
    let valid = ct_barrier_u8(eq_ok & canon_ok) == 1;

    let mut ss_real = bastion_hash_512_chunks(b"BASTION-PLWE-SS-v10", &[&m_prime, &ct_bytes, &pk_hash]);
    let mut ss_rej = bastion_hash_512_chunks(
        b"BASTION-PLWE-REJ-v10",
        &[&sk.z_implicit, &ct_bytes, &pk_hash],
    );

    let mut out = [0u8; 64];
    ct_select(valid, &ss_real, &ss_rej, &mut out);
    zeroize_u16(&mut ct_prime.bp_mat);
    zeroize_bytes(&mut ct_prime.c_mat);
    zeroize_bytes(&mut ct_prime_bytes);
    zeroize_bytes(&mut m_prime);
    zeroize_bytes(&mut coins_prime);
    zeroize_bytes(&mut ss_real);
    zeroize_bytes(&mut ss_rej);
    out
}
