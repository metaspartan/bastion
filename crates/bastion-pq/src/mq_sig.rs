use crate::ct::{ct_eq, zeroize_bytes};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};

pub const MQ_M: usize = 272;
pub const MQ_V: usize = 272;
pub const MQ_O: usize = 18;
pub const MQ_N: usize = MQ_V + MQ_O;
pub const MQ_K: usize = 16;
pub const MQ_SHIFTS: usize = (MQ_K * (MQ_K + 1)) / 2;
pub const MQ_M_BYTES: usize = MQ_M / 2;
pub const MQ_M_WORDS: usize = (MQ_M + 63) / 64;
pub const MQ_P3_TERMS: usize = (MQ_O * (MQ_O + 1)) / 2;

pub const MQ_PK_BYTES: usize = 64 + MQ_P3_TERMS * MQ_M_BYTES;
pub const MQ_COMPACT_PK_BYTES: usize = 64;
pub const MQ_SK_BYTES: usize = 64;
pub const MQ_SIG_BYTES: usize = 64 + (MQ_K * MQ_N) / 2;

type BsVec = [[u64; 4]; MQ_M_WORDS];

const BS_ZERO: BsVec = [[0u64; 4]; MQ_M_WORDS];

#[inline]
pub fn gf16_mul_ct(mut a: u8, mut b: u8) -> u8 {
    a &= 0x0F;
    b &= 0x0F;
    let mut acc = 0u8;
    for _ in 0..4 {
        let mask = 0u8.wrapping_sub(b & 1);
        acc ^= a & mask;
        let hi = 0u8.wrapping_sub((a >> 3) & 1);
        a = ((a << 1) & 0x0F) ^ (0x03 & hi);
        b >>= 1;
    }
    acc & 0x0F
}

#[inline]
pub fn gf16_inv_ct(a: u8) -> u8 {
    let a = a & 0x0F;
    let a2 = gf16_mul_ct(a, a);
    let a4 = gf16_mul_ct(a2, a2);
    let a8 = gf16_mul_ct(a4, a4);
    gf16_mul_ct(gf16_mul_ct(a2, a4), a8)
}

#[inline]
fn gf16_xtime_ct(a: u8) -> u8 {
    let hi = 0u8.wrapping_sub((a >> 3) & 1);
    ((a << 1) & 0x0F) ^ (0x03 & hi)
}

#[inline]
fn bs_xor_inplace(dst: &mut BsVec, src: &BsVec) {
    for w in 0..MQ_M_WORDS {
        dst[w][0] ^= src[w][0];
        dst[w][1] ^= src[w][1];
        dst[w][2] ^= src[w][2];
        dst[w][3] ^= src[w][3];
    }
}

#[inline]
fn bs_xor_mul_scalar(dst: &mut BsVec, src: &BsVec, scalar: u8) {
    let s0 = 0u64.wrapping_sub((scalar & 1) as u64);
    let s1 = 0u64.wrapping_sub(((scalar >> 1) & 1) as u64);
    let s2 = 0u64.wrapping_sub(((scalar >> 2) & 1) as u64);
    let s3 = 0u64.wrapping_sub(((scalar >> 3) & 1) as u64);
    for w in 0..MQ_M_WORDS {
        let a0 = src[w][0];
        let a1 = src[w][1];
        let a2 = src[w][2];
        let a3 = src[w][3];
        let p0 = a0 & s0;
        let p1 = (a0 & s1) ^ (a1 & s0);
        let p2 = (a0 & s2) ^ (a1 & s1) ^ (a2 & s0);
        let p3 = (a0 & s3) ^ (a1 & s2) ^ (a2 & s1) ^ (a3 & s0);
        let p4 = (a1 & s3) ^ (a2 & s2) ^ (a3 & s1);
        let p5 = (a2 & s3) ^ (a3 & s2);
        let p6 = a3 & s3;
        dst[w][0] ^= p0 ^ p4;
        dst[w][1] ^= p1 ^ p4 ^ p5;
        dst[w][2] ^= p2 ^ p5 ^ p6;
        dst[w][3] ^= p3 ^ p6;
    }
}

fn bytes_to_bs(raw: &[u8]) -> BsVec {
    let mut out = BS_ZERO;
    for idx in 0..MQ_M_BYTES {
        let byte = raw[idx];
        let e0 = idx * 2;
        let n0 = byte & 0x0F;
        let w0 = e0 >> 6;
        let b0 = e0 & 63;
        out[w0][0] |= ((n0 & 1) as u64) << b0;
        out[w0][1] |= (((n0 >> 1) & 1) as u64) << b0;
        out[w0][2] |= (((n0 >> 2) & 1) as u64) << b0;
        out[w0][3] |= (((n0 >> 3) & 1) as u64) << b0;

        let e1 = e0 + 1;
        let n1 = (byte >> 4) & 0x0F;
        let w1 = e1 >> 6;
        let b1 = e1 & 63;
        out[w1][0] |= ((n1 & 1) as u64) << b1;
        out[w1][1] |= (((n1 >> 1) & 1) as u64) << b1;
        out[w1][2] |= (((n1 >> 2) & 1) as u64) << b1;
        out[w1][3] |= (((n1 >> 3) & 1) as u64) << b1;
    }
    out
}

fn bs_to_nibbles(v: &BsVec) -> [u8; MQ_M] {
    let mut out = [0u8; MQ_M];
    for e in 0..MQ_M {
        let w = e >> 6;
        let b = e & 63;
        let d0 = ((v[w][0] >> b) & 1) as u8;
        let d1 = ((v[w][1] >> b) & 1) as u8;
        let d2 = ((v[w][2] >> b) & 1) as u8;
        let d3 = ((v[w][3] >> b) & 1) as u8;
        out[e] = d0 | (d1 << 1) | (d2 << 2) | (d3 << 3);
    }
    out
}

fn bs_to_bytes(v: &BsVec, out: &mut [u8]) {
    let nibs = bs_to_nibbles(v);
    for i in 0..MQ_M_BYTES {
        out[i] = (nibs[2 * i] & 0x0F) | ((nibs[2 * i + 1] & 0x0F) << 4);
    }
}

fn reduce_mod_f272(poly: &mut [u8; MQ_M + MQ_SHIFTS]) -> [u8; MQ_M] {
    for i in (MQ_M..(MQ_M + MQ_SHIFTS)).rev() {
        let v = poly[i];
        poly[i - MQ_M + 5] ^= v;
        poly[i - MQ_M + 2] ^= v;
        poly[i - MQ_M] ^= gf16_xtime_ct(v);
    }
    let mut out = [0u8; MQ_M];
    out.copy_from_slice(&poly[..MQ_M]);
    out
}

fn shift_reduce_single(vec: &[u8; MQ_M], shift: usize) -> [u8; MQ_M] {
    let mut poly = [0u8; MQ_M + MQ_SHIFTS];
    poly[shift..shift + MQ_M].copy_from_slice(vec);
    reduce_mod_f272(&mut poly)
}

fn reduce_shift_accumulators(acc: &[BsVec; MQ_SHIFTS]) -> [u8; MQ_M] {
    let mut poly = [0u8; MQ_M + MQ_SHIFTS];
    for ell in 0..MQ_SHIFTS {
        let nibs = bs_to_nibbles(&acc[ell]);
        for i in 0..MQ_M {
            poly[ell + i] ^= nibs[i];
        }
    }
    reduce_mod_f272(&mut poly)
}

#[inline]
fn shift_index(i: usize, j: usize) -> usize {
    let (a, b) = if i <= j { (i, j) } else { (j, i) };
    a * MQ_K - (a * (a.wrapping_sub(1))) / 2 + (b - a)
}

fn expand_p12_row(seed_pk: &[u8; 64], row: usize, out_buf: &mut Vec<u8>) {
    let cols_p1 = MQ_V - row;
    let total_vecs = cols_p1 + MQ_O;
    out_buf.resize(total_vecs * MQ_M_BYTES, 0);
    let r_bytes = (row as u32).to_le_bytes();
    bastion_xof_chunks(b"BASTION-MQ-P12-ROW-v7", &[seed_pk, &r_bytes], out_buf);
}

fn expand_oil_matrix(seed_o: &[u8; 64]) -> Vec<[u8; MQ_O]> {
    let total_nibbles = MQ_V * MQ_O;
    let mut raw = vec![0u8; (total_nibbles + 1) / 2];
    bastion_xof_chunks(b"BASTION-MQ-OIL-v7", &[seed_o], &mut raw);
    let mut o_mat = vec![[0u8; MQ_O]; MQ_V];
    let mut idx = 0usize;
    for r in 0..MQ_V {
        for c in 0..MQ_O {
            let b = raw[idx >> 1];
            o_mat[r][c] = if idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
            idx += 1;
        }
    }
    zeroize_bytes(&mut raw);
    o_mat
}

fn unpack_p3_bs(p3_bytes: &[u8]) -> Vec<BsVec> {
    let mut out = Vec::with_capacity(MQ_P3_TERMS);
    for t in 0..MQ_P3_TERMS {
        out.push(bytes_to_bs(&p3_bytes[t * MQ_M_BYTES..(t + 1) * MQ_M_BYTES]));
    }
    out
}

#[derive(Clone)]
pub struct MqPublicKey {
    pub seed_pk: [u8; 64],
    pub p3_bytes: Vec<u8>,
}

impl MqPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MQ_PK_BYTES);
        out.extend_from_slice(&self.seed_pk);
        out.extend_from_slice(&self.p3_bytes);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != MQ_PK_BYTES {
            return Err("Invalid BastionMQ-512 public key length");
        }
        let mut seed_pk = [0u8; 64];
        seed_pk.copy_from_slice(&bytes[..64]);
        let p3_bytes = bytes[64..].to_vec();
        Ok(Self { seed_pk, p3_bytes })
    }

    pub fn compact_commitment(&self) -> [u8; MQ_COMPACT_PK_BYTES] {
        let raw = self.to_bytes();
        bastion_hash_512_chunks(b"BASTION-MQ-PK-COMMIT-v7", &[&raw])
    }
}

#[derive(Clone)]
pub struct MqSecretKey {
    pub seed: [u8; 64],
    pub prf_key: [u8; 64],
    pub o_mat: Vec<[u8; MQ_O]>,
    pub l_mat: Vec<[BsVec; MQ_O]>,
    pub pk: MqPublicKey,
}

impl Drop for MqSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
        zeroize_bytes(&mut self.prf_key);
        for row in &mut self.o_mat {
            zeroize_bytes(row);
        }
        for row in &mut self.l_mat {
            for v in row.iter_mut() {
                for w in v.iter_mut() {
                    for x in w.iter_mut() {
                        unsafe {
                            core::ptr::write_volatile(x, 0);
                        }
                    }
                }
            }
        }
    }
}

pub fn keygen_from_seed(seed: [u8; 64]) -> (MqPublicKey, MqSecretKey) {
    let seed_pk = bastion_hash_512_chunks(b"BASTION-MQ-PKSEED-v7", &[&seed]);
    let seed_o = bastion_hash_512_chunks(b"BASTION-MQ-OSEED-v7", &[&seed]);
    let prf_key = bastion_hash_512_chunks(b"BASTION-MQ-PRF-v7", &[&seed]);

    let o_mat = expand_oil_matrix(&seed_o);

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    let rows_per_chunk = (MQ_V + threads - 1) / threads;

    let mut partial_l: Vec<Vec<[BsVec; MQ_O]>> = (0..threads)
        .map(|_| vec![[BS_ZERO; MQ_O]; MQ_V])
        .collect();
    let mut partial_m3: Vec<[[BsVec; MQ_O]; MQ_O]> = vec![[[BS_ZERO; MQ_O]; MQ_O]; threads];

    let o_ref = &o_mat;
    let seed_pk_ref = &seed_pk;

    std::thread::scope(|s| {
        for (tid, (l_acc, m3_acc)) in partial_l
            .iter_mut()
            .zip(partial_m3.iter_mut())
            .enumerate()
        {
            let start_r = tid * rows_per_chunk;
            let end_r = (start_r + rows_per_chunk).min(MQ_V);
            s.spawn(move || {
                let mut raw = Vec::new();
                for r in start_r..end_r {
                    expand_p12_row(seed_pk_ref, r, &mut raw);
                    let cols_p1 = MQ_V - r;
                    let mut row_p1_o = [BS_ZERO; MQ_O];
                    for offset in 0..cols_p1 {
                        let c = r + offset;
                        let p1_rc =
                            bytes_to_bs(&raw[offset * MQ_M_BYTES..(offset + 1) * MQ_M_BYTES]);
                        for b in 0..MQ_O {
                            bs_xor_mul_scalar(&mut row_p1_o[b], &p1_rc, o_ref[c][b]);
                        }
                        if r < c {
                            for b in 0..MQ_O {
                                bs_xor_mul_scalar(&mut l_acc[r][b], &p1_rc, o_ref[c][b]);
                                bs_xor_mul_scalar(&mut l_acc[c][b], &p1_rc, o_ref[r][b]);
                            }
                        }
                    }
                    for b in 0..MQ_O {
                        let idx = cols_p1 + b;
                        let p2_rb = bytes_to_bs(&raw[idx * MQ_M_BYTES..(idx + 1) * MQ_M_BYTES]);
                        bs_xor_inplace(&mut l_acc[r][b], &p2_rb);
                        bs_xor_inplace(&mut row_p1_o[b], &p2_rb);
                    }
                    for a in 0..MQ_O {
                        let ora = o_ref[r][a];
                        for b in 0..MQ_O {
                            bs_xor_mul_scalar(&mut m3_acc[a][b], &row_p1_o[b], ora);
                        }
                    }
                }
            });
        }
    });

    let mut l_mat = vec![[BS_ZERO; MQ_O]; MQ_V];
    let mut m3_total = [[BS_ZERO; MQ_O]; MQ_O];
    for tid in 0..threads {
        for r in 0..MQ_V {
            for b in 0..MQ_O {
                bs_xor_inplace(&mut l_mat[r][b], &partial_l[tid][r][b]);
            }
        }
        for a in 0..MQ_O {
            for b in 0..MQ_O {
                bs_xor_inplace(&mut m3_total[a][b], &partial_m3[tid][a][b]);
            }
        }
    }

    let mut p3_bytes = vec![0u8; MQ_P3_TERMS * MQ_M_BYTES];
    let mut term_idx = 0usize;
    for a in 0..MQ_O {
        for b in a..MQ_O {
            let mut folded = m3_total[a][b];
            if a < b {
                bs_xor_inplace(&mut folded, &m3_total[b][a]);
            }
            bs_to_bytes(
                &folded,
                &mut p3_bytes[term_idx * MQ_M_BYTES..(term_idx + 1) * MQ_M_BYTES],
            );
            term_idx += 1;
        }
    }

    let pk = MqPublicKey { seed_pk, p3_bytes };
    let sk = MqSecretKey {
        seed,
        prf_key,
        o_mat,
        l_mat,
        pk: pk.clone(),
    };
    (pk, sk)
}

fn solve_linear_gf16(mat_a: &[[u8; MQ_K * MQ_O]; MQ_M], rhs: &[u8; MQ_M]) -> Option<[u8; MQ_K * MQ_O]> {
    const COLS: usize = MQ_K * MQ_O;
    let mut aug = [[0u8; COLS + 1]; MQ_M];
    for r in 0..MQ_M {
        aug[r][..COLS].copy_from_slice(&mat_a[r]);
        aug[r][COLS] = rhs[r] & 0x0F;
    }

    let mut pivot_cols = [0usize; MQ_M];
    let mut row = 0usize;
    for col in 0..COLS {
        if row == MQ_M {
            break;
        }
        let mut piv_row = None;
        for r in row..MQ_M {
            if aug[r][col] != 0 {
                piv_row = Some(r);
                break;
            }
        }
        let pr = match piv_row {
            Some(r) => r,
            None => continue,
        };
        if pr != row {
            aug.swap(pr, row);
        }
        let inv = gf16_inv_ct(aug[row][col]);
        for c in col..=COLS {
            aug[row][c] = gf16_mul_ct(aug[row][c], inv);
        }
        for r in 0..MQ_M {
            if r != row {
                let factor = aug[r][col];
                if factor != 0 {
                    for c in col..=COLS {
                        aug[r][c] ^= gf16_mul_ct(factor, aug[row][c]);
                    }
                }
            }
        }
        pivot_cols[row] = col;
        row += 1;
    }

    if row < MQ_M {
        return None;
    }

    let mut sol = [0u8; COLS];
    for r in 0..MQ_M {
        sol[pivot_cols[r]] = aug[r][COLS] & 0x0F;
    }
    Some(sol)
}

fn hash_target(pk: &MqPublicKey, msg: &[u8], salt: &[u8; 64]) -> [u8; MQ_M] {
    let pk_commit = pk.compact_commitment();
    let mut raw = [0u8; MQ_M_BYTES];
    bastion_xof_chunks(b"BASTION-MQ-TARGET-v7", &[&pk_commit, msg, salt], &mut raw);
    let mut t = [0u8; MQ_M];
    for i in 0..MQ_M_BYTES {
        t[2 * i] = raw[i] & 0x0F;
        t[2 * i + 1] = (raw[i] >> 4) & 0x0F;
    }
    t
}

pub fn sign_hedged(sk: &MqSecretKey, msg: &[u8], opt_rand: &[u8; 64]) -> Vec<u8> {
    let salt = bastion_hash_512_chunks(b"BASTION-MQ-SALT-v7", &[&sk.prf_key, opt_rand, msg]);
    let target = hash_target(&sk.pk, msg, &salt);

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    let rows_per_chunk = (MQ_V + threads - 1) / threads;

    let mut attempt = 0u32;
    loop {
        let att_bytes = attempt.to_le_bytes();
        let total_rand_nibs = MQ_K * MQ_V + MQ_K * MQ_O;
        let mut raw_rand = vec![0u8; (total_rand_nibs + 1) / 2];
        bastion_xof_chunks(
            b"BASTION-MQ-VINEGAR-v7",
            &[&sk.prf_key, &salt, &att_bytes],
            &mut raw_rand,
        );

        let mut v_vecs = [[0u8; MQ_V]; MQ_K];
        let mut r_oil = [0u8; MQ_K * MQ_O];
        let mut nib_idx = 0usize;
        for i in 0..MQ_K {
            for r in 0..MQ_V {
                let b = raw_rand[nib_idx >> 1];
                v_vecs[i][r] = if nib_idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
                nib_idx += 1;
            }
        }
        for idx in 0..(MQ_K * MQ_O) {
            let b = raw_rand[nib_idx >> 1];
            r_oil[idx] = if nib_idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
            nib_idx += 1;
        }
        zeroize_bytes(&mut raw_rand);

        let mut partial_acc: Vec<[BsVec; MQ_SHIFTS]> = vec![[BS_ZERO; MQ_SHIFTS]; threads];
        let seed_pk_ref = &sk.pk.seed_pk;
        let v_ref = &v_vecs;

        std::thread::scope(|s| {
            for (tid, acc) in partial_acc.iter_mut().enumerate() {
                let start_r = tid * rows_per_chunk;
                let end_r = (start_r + rows_per_chunk).min(MQ_V);
                s.spawn(move || {
                    let mut raw = Vec::new();
                    for r in start_r..end_r {
                        expand_p12_row(seed_pk_ref, r, &mut raw);
                        let cols_p1 = MQ_V - r;
                        for offset in 0..cols_p1 {
                            let c = r + offset;
                            let p1_rc =
                                bytes_to_bs(&raw[offset * MQ_M_BYTES..(offset + 1) * MQ_M_BYTES]);
                            let mut ell = 0usize;
                            for i in 0..MQ_K {
                                let vir = v_ref[i][r];
                                let vic = v_ref[i][c];
                                let diag_s = gf16_mul_ct(vir, vic);
                                bs_xor_mul_scalar(&mut acc[ell], &p1_rc, diag_s);
                                ell += 1;
                                for j in (i + 1)..MQ_K {
                                    let cross_s = gf16_mul_ct(vir, v_ref[j][c])
                                        ^ gf16_mul_ct(vic, v_ref[j][r]);
                                    bs_xor_mul_scalar(&mut acc[ell], &p1_rc, cross_s);
                                    ell += 1;
                                }
                            }
                        }
                    }
                });
            }
        });

        let mut acc_total = [BS_ZERO; MQ_SHIFTS];
        for tid in 0..threads {
            for ell in 0..MQ_SHIFTS {
                bs_xor_inplace(&mut acc_total[ell], &partial_acc[tid][ell]);
            }
        }
        let y_v = reduce_shift_accumulators(&acc_total);

        let mut lv = vec![[[0u8; MQ_M]; MQ_O]; MQ_K];
        for j in 0..MQ_K {
            for b in 0..MQ_O {
                let mut col_bs = BS_ZERO;
                for r in 0..MQ_V {
                    bs_xor_mul_scalar(&mut col_bs, &sk.l_mat[r][b], v_vecs[j][r]);
                }
                lv[j][b] = bs_to_nibbles(&col_bs);
            }
        }

        let mut mat_a = [[0u8; MQ_K * MQ_O]; MQ_M];
        for i in 0..MQ_K {
            for b in 0..MQ_O {
                let col_idx = i * MQ_O + b;
                let mut col_acc = [0u8; MQ_M];
                for j in 0..MQ_K {
                    let ell = shift_index(i, j);
                    let shifted = shift_reduce_single(&lv[j][b], ell);
                    for row in 0..MQ_M {
                        col_acc[row] ^= shifted[row];
                    }
                }
                for row in 0..MQ_M {
                    mat_a[row][col_idx] = col_acc[row];
                }
            }
        }

        let mut rhs = [0u8; MQ_M];
        for row in 0..MQ_M {
            let mut val = target[row] ^ y_v[row];
            for col in 0..(MQ_K * MQ_O) {
                val ^= gf16_mul_ct(mat_a[row][col], r_oil[col]);
            }
            rhs[row] = val;
        }

        if let Some(dx) = solve_linear_gf16(&mat_a, &rhs) {
            let mut x_sol = [0u8; MQ_K * MQ_O];
            for idx in 0..(MQ_K * MQ_O) {
                x_sol[idx] = dx[idx] ^ r_oil[idx];
            }

            let mut s_nibs = [0u8; MQ_K * MQ_N];
            for i in 0..MQ_K {
                let base_s = i * MQ_N;
                let base_x = i * MQ_O;
                for r in 0..MQ_V {
                    let mut val = v_vecs[i][r];
                    for b in 0..MQ_O {
                        val ^= gf16_mul_ct(sk.o_mat[r][b], x_sol[base_x + b]);
                    }
                    s_nibs[base_s + r] = val;
                }
                for b in 0..MQ_O {
                    s_nibs[base_s + MQ_V + b] = x_sol[base_x + b];
                }
            }

            let mut sig = Vec::with_capacity(MQ_SIG_BYTES);
            sig.extend_from_slice(&salt);
            for idx in 0..((MQ_K * MQ_N) / 2) {
                sig.push((s_nibs[2 * idx] & 0x0F) | ((s_nibs[2 * idx + 1] & 0x0F) << 4));
            }
            zeroize_bytes(&mut r_oil);
            zeroize_bytes(&mut x_sol);
            return sig;
        }

        attempt = attempt.wrapping_add(1);
    }
}

pub fn verify(pk: &MqPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != MQ_SIG_BYTES {
        return false;
    }
    let mut salt = [0u8; 64];
    salt.copy_from_slice(&sig[..64]);
    let target = hash_target(pk, msg, &salt);

    let mut s_vecs = [[0u8; MQ_N]; MQ_K];
    let s_bytes = &sig[64..];
    for i in 0..MQ_K {
        for pos in 0..MQ_N {
            let idx = i * MQ_N + pos;
            let b = s_bytes[idx >> 1];
            s_vecs[i][pos] = if idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
        }
    }

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    let rows_per_chunk = (MQ_V + threads - 1) / threads;
    let mut partial_acc: Vec<[BsVec; MQ_SHIFTS]> = vec![[BS_ZERO; MQ_SHIFTS]; threads];

    let seed_pk_ref = &pk.seed_pk;
    let s_ref = &s_vecs;

    std::thread::scope(|sc| {
        for (tid, acc) in partial_acc.iter_mut().enumerate() {
            let start_r = tid * rows_per_chunk;
            let end_r = (start_r + rows_per_chunk).min(MQ_V);
            sc.spawn(move || {
                let mut raw = Vec::new();
                for r in start_r..end_r {
                    expand_p12_row(seed_pk_ref, r, &mut raw);
                    let cols_p1 = MQ_V - r;
                    for offset in 0..cols_p1 {
                        let c = r + offset;
                        let p1_rc =
                            bytes_to_bs(&raw[offset * MQ_M_BYTES..(offset + 1) * MQ_M_BYTES]);
                        let mut ell = 0usize;
                        for i in 0..MQ_K {
                            let sir = s_ref[i][r];
                            let sic = s_ref[i][c];
                            let diag_s = gf16_mul_ct(sir, sic);
                            bs_xor_mul_scalar(&mut acc[ell], &p1_rc, diag_s);
                            ell += 1;
                            for j in (i + 1)..MQ_K {
                                let cross_s = gf16_mul_ct(sir, s_ref[j][c])
                                    ^ gf16_mul_ct(sic, s_ref[j][r]);
                                bs_xor_mul_scalar(&mut acc[ell], &p1_rc, cross_s);
                                ell += 1;
                            }
                        }
                    }
                    for b in 0..MQ_O {
                        let idx = cols_p1 + b;
                        let c = MQ_V + b;
                        let p2_rb = bytes_to_bs(&raw[idx * MQ_M_BYTES..(idx + 1) * MQ_M_BYTES]);
                        let mut ell = 0usize;
                        for i in 0..MQ_K {
                            let sir = s_ref[i][r];
                            let sic = s_ref[i][c];
                            let diag_s = gf16_mul_ct(sir, sic);
                            bs_xor_mul_scalar(&mut acc[ell], &p2_rb, diag_s);
                            ell += 1;
                            for j in (i + 1)..MQ_K {
                                let cross_s = gf16_mul_ct(sir, s_ref[j][c])
                                    ^ gf16_mul_ct(sic, s_ref[j][r]);
                                bs_xor_mul_scalar(&mut acc[ell], &p2_rb, cross_s);
                                ell += 1;
                            }
                        }
                    }
                }
            });
        }
    });

    let mut acc_total = [BS_ZERO; MQ_SHIFTS];
    for tid in 0..threads {
        for ell in 0..MQ_SHIFTS {
            bs_xor_inplace(&mut acc_total[ell], &partial_acc[tid][ell]);
        }
    }

    let p3_bs = unpack_p3_bs(&pk.p3_bytes);
    let mut term_idx = 0usize;
    for a in 0..MQ_O {
        let ra = MQ_V + a;
        for b in a..MQ_O {
            let cb = MQ_V + b;
            let p3_ab = &p3_bs[term_idx];
            let mut ell = 0usize;
            for i in 0..MQ_K {
                let sira = s_vecs[i][ra];
                let sicb = s_vecs[i][cb];
                let diag_s = gf16_mul_ct(sira, sicb);
                bs_xor_mul_scalar(&mut acc_total[ell], p3_ab, diag_s);
                ell += 1;
                for j in (i + 1)..MQ_K {
                    let cross_s = gf16_mul_ct(sira, s_vecs[j][cb])
                        ^ gf16_mul_ct(sicb, s_vecs[j][ra]);
                    bs_xor_mul_scalar(&mut acc_total[ell], p3_ab, cross_s);
                    ell += 1;
                }
            }
            term_idx += 1;
        }
    }

    let eval = reduce_shift_accumulators(&acc_total);
    ct_eq(&eval, &target)
}
