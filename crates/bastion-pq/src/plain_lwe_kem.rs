use crate::ct::{
    ct_barrier_u16, ct_barrier_u8, ct_eq, ct_eq_mask_u16, ct_eq_mask_u8, ct_lt_mask_u64, ct_select,
    fresh_mask_seed, zeroize_bytes, zeroize_u16, zeroize_u64,
};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};

pub const PLWE_N: usize = 1856;
pub const PLWE_MBAR: usize = 10;
pub const PLWE_NBAR: usize = 12;
pub const PLWE_ETA: usize = 2;
pub const PLWE_LEECH_BLOCKS: usize = 5;
pub const PLWE_C_ENTRIES: usize = PLWE_LEECH_BLOCKS * 24;
pub const PLWE_C_PACKED_BYTES: usize = (PLWE_C_ENTRIES * 10) / 8;

pub const PLWE_CT_RADIX: u64 = 9410;
pub const PLWE_CT_RADIX5: u128 = (PLWE_CT_RADIX as u128)
    * (PLWE_CT_RADIX as u128)
    * (PLWE_CT_RADIX as u128)
    * (PLWE_CT_RADIX as u128)
    * (PLWE_CT_RADIX as u128);
const PLWE_CT_DECOMP_MU46: u64 = 7_478_081_210;
const PLWE_CT_DIV_MU69: u128 = 62_730_691_855_335_350;

pub const PLWE_B_PACKED_BYTES: usize = (PLWE_N * PLWE_NBAR * 13) / 8;
pub const PLWE_BP_PACKED_BYTES: usize = ((PLWE_MBAR * PLWE_N) / 5 * 66) / 8;
pub const PLWE_PK_BYTES: usize = 64 + PLWE_B_PACKED_BYTES;
pub const PLWE_CT_BYTES: usize = PLWE_BP_PACKED_BYTES + PLWE_C_PACKED_BYTES;

const F4_MUL: [[u8; 4]; 4] = [
    [0, 0, 0, 0],
    [0, 1, 2, 3],
    [0, 2, 3, 1],
    [0, 3, 1, 2],
];

const HEX_GEN: [[u8; 6]; 3] = [
    [1, 0, 0, 1, 2, 3],
    [0, 1, 0, 1, 3, 2],
    [0, 0, 1, 1, 1, 1],
];

const fn build_hex_words() -> [[u8; 6]; 64] {
    let mut out = [[0u8; 6]; 64];
    let mut idx = 0usize;
    while idx < 64 {
        let a = idx & 3;
        let b = (idx >> 2) & 3;
        let c = (idx >> 4) & 3;
        let mut j = 0usize;
        while j < 6 {
            out[idx][j] = F4_MUL[a][HEX_GEN[0][j] as usize]
                ^ F4_MUL[b][HEX_GEN[1][j] as usize]
                ^ F4_MUL[c][HEX_GEN[2][j] as usize];
            j += 1;
        }
        idx += 1;
    }
    out
}

const fn build_col_lut() -> [[[u8; 2]; 4]; 2] {
    let mut out = [[[0u8; 2]; 4]; 2];
    let mut bits = 0u8;
    while bits < 16 {
        let r0 = bits & 1;
        let r1 = (bits >> 1) & 1;
        let r2 = (bits >> 2) & 1;
        let r3 = (bits >> 3) & 1;
        let p = ((r0 + r1 + r2 + r3) & 1) as usize;
        let w = (r1 ^ (r2 << 1) ^ (r3 ^ (r3 << 1))) as usize;
        let s = r0 as usize;
        out[p][w][s] = bits;
        bits += 1;
    }
    out
}

const HEX_WORDS: [[u8; 6]; 64] = build_hex_words();
const COL_LUT: [[[u8; 2]; 4]; 2] = build_col_lut();
const INF_COST: u64 = 1u64 << 60;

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
    bastion_xof_chunks(b"BASTION-PLWE-MAT-A-v12", &[seed_a, &idx_bytes], &mut raw);
    for j in 0..PLWE_N {
        row_out[j] = u16::from_le_bytes([raw[2 * j], raw[2 * j + 1]]);
    }
}

#[inline(always)]
fn oblivious_hex_word(h_idx: u8) -> [u8; 6] {
    let mut hw = [0u8; 6];
    for idx in 0..64usize {
        let m = ct_eq_mask_u8(idx as u8, h_idx);
        hw[0] |= HEX_WORDS[idx][0] & m;
        hw[1] |= HEX_WORDS[idx][1] & m;
        hw[2] |= HEX_WORDS[idx][2] & m;
        hw[3] |= HEX_WORDS[idx][3] & m;
        hw[4] |= HEX_WORDS[idx][4] & m;
        hw[5] |= HEX_WORDS[idx][5] & m;
    }
    hw
}

#[inline(always)]
fn oblivious_col_bits(p: u8, w: u8, s: u8) -> u8 {
    let mut col = 0u8;
    for pi in 0..2usize {
        let mp = ct_eq_mask_u8(pi as u8, p);
        for wi in 0..4usize {
            let mw = mp & ct_eq_mask_u8(wi as u8, w);
            for si in 0..2usize {
                let ms = mw & ct_eq_mask_u8(si as u8, s);
                col |= COL_LUT[pi][wi][si] & ms;
            }
        }
    }
    col
}

pub fn leech24_encode_ct(bits108: u128) -> [u16; 24] {
    let m = (bits108 & 1) as u8;
    let h_idx = ((bits108 >> 1) & 63) as u8;
    let p = ((bits108 >> 7) & 1) as u8;
    let mut sb = ((bits108 >> 8) & 31) as u8;
    let mut hw = oblivious_hex_word(h_idx);
    let mut s = [0u8; 6];
    let mut s_par = p;
    for c in 0..5 {
        let sc = sb & 1;
        s[c] = sc;
        s_par ^= sc;
        sb >>= 1;
    }
    s[5] = s_par;

    let mut g_bits = [0u8; 24];
    for c in 0..6 {
        let col = oblivious_col_bits(p, hw[c], s[c]);
        g_bits[4 * c] = col & 1;
        g_bits[4 * c + 1] = (col >> 1) & 1;
        g_bits[4 * c + 2] = (col >> 2) & 1;
        g_bits[4 * c + 3] = (col >> 3) & 1;
    }

    let mut q = [0u8; 24];
    let mut q_par = 0u8;
    let mut rem = bits108 >> 13;
    for i in 0..23 {
        let qi = (rem & 15) as u8;
        q[i] = qi;
        q_par ^= qi & 1;
        rem >>= 4;
    }
    let q23_hi = (rem & 7) as u8;
    q[23] = (q23_hi << 1) | (q_par ^ m);

    let mut out = [0u16; 24];
    for i in 0..24 {
        let xi = ((q[i] << 2).wrapping_add(g_bits[i] << 1).wrapping_add(m)) & 63;
        out[i] = (xi as u16) << 10;
    }
    zeroize_bytes(&mut hw);
    zeroize_bytes(&mut s);
    zeroize_bytes(&mut g_bits);
    zeroize_bytes(&mut q);
    out
}

fn decode_half_leech_ct(v: &[u16; 24], m: u8) -> (u128, u64) {
    let mut q_val = [[[0u8; 2]; 2]; 24];
    let mut c_val = [[[0u64; 2]; 2]; 24];
    for i in 0..24 {
        let vi = v[i];
        for g in 0..2usize {
            for qp in 0..2usize {
                let off = (((qp << 2) + (g << 1)) as u16) << 10;
                let t = (vi.wrapping_sub(off).wrapping_add(4096) >> 13) as u8;
                let qi = ((t << 1) | (qp as u8)) & 15;
                let target = (((qi << 2) + ((g as u8) << 1)) as u16) << 10;
                let err = vi.wrapping_sub(target) as i16 as i64;
                q_val[i][g][qp] = qi;
                c_val[i][g][qp] = (err * err) as u64;
            }
        }
    }

    let mut col_cost = [[[[[INF_COST; 2]; 2]; 4]; 6]; 2];
    let mut col_qmask = [[[[[0u8; 2]; 2]; 4]; 6]; 2];
    for p in 0..2usize {
        for c in 0..6usize {
            for w in 0..4usize {
                for s in 0..2usize {
                    let col = COL_LUT[p][w][s];
                    let g0 = (col & 1) as usize;
                    let g1 = ((col >> 1) & 1) as usize;
                    let g2 = ((col >> 2) & 1) as usize;
                    let g3 = ((col >> 3) & 1) as usize;
                    let mut best_c = [INF_COST; 2];
                    let mut best_qm = [0u8; 2];
                    for qm in 0..16usize {
                        let qp0 = qm & 1;
                        let qp1 = (qm >> 1) & 1;
                        let qp2 = (qm >> 2) & 1;
                        let qp3 = (qm >> 3) & 1;
                        let qp_sum = (qp0 ^ qp1 ^ qp2 ^ qp3) & 1;
                        let cost = c_val[4 * c][g0][qp0]
                            + c_val[4 * c + 1][g1][qp1]
                            + c_val[4 * c + 2][g2][qp2]
                            + c_val[4 * c + 3][g3][qp3];
                        let lt = ct_lt_mask_u64(cost, best_c[qp_sum]);
                        let lt8 = lt as u8;
                        best_c[qp_sum] = (cost & lt) | (best_c[qp_sum] & !lt);
                        best_qm[qp_sum] = ((qm as u8) & lt8) | (best_qm[qp_sum] & !lt8);
                    }
                    col_cost[p][c][w][s] = best_c;
                    col_qmask[p][c][w][s] = best_qm;
                }
            }
        }
    }

    let mut best_total = INF_COST;
    let mut best_p = 0u8;
    let mut best_h = 0u8;
    let mut best_choices = 0u16;

    for p in 0..2usize {
        let final_st = (p << 1) | (m as usize);
        for h_idx in 0..64usize {
            let hw = &HEX_WORDS[h_idx];
            let mut dp = [0u64, INF_COST, INF_COST, INF_COST];
            let mut bt = [0u16; 4];
            for c in 0..6usize {
                let w = hw[c] as usize;
                let cc00 = col_cost[p][c][w][0][0];
                let cc01 = col_cost[p][c][w][0][1];
                let cc10 = col_cost[p][c][w][1][0];
                let cc11 = col_cost[p][c][w][1][1];
                let mut ndp = [INF_COST; 4];
                let mut nbt = [0u16; 4];
                for nst in 0..4usize {
                    let cand0 = dp[nst].wrapping_add(cc00);
                    let mut best_d = cand0;
                    let mut best_b = (bt[nst] << 2) | 0u16;

                    let cand1 = dp[nst ^ 1].wrapping_add(cc01);
                    let lt1 = ct_lt_mask_u64(cand1, best_d);
                    best_d = (cand1 & lt1) | (best_d & !lt1);
                    best_b = (((bt[nst ^ 1] << 2) | 1u16) & (lt1 as u16)) | (best_b & !(lt1 as u16));

                    let cand2 = dp[nst ^ 2].wrapping_add(cc10);
                    let lt2 = ct_lt_mask_u64(cand2, best_d);
                    best_d = (cand2 & lt2) | (best_d & !lt2);
                    best_b = (((bt[nst ^ 2] << 2) | 2u16) & (lt2 as u16)) | (best_b & !(lt2 as u16));

                    let cand3 = dp[nst ^ 3].wrapping_add(cc11);
                    let lt3 = ct_lt_mask_u64(cand3, best_d);
                    best_d = (cand3 & lt3) | (best_d & !lt3);
                    best_b = (((bt[nst ^ 3] << 2) | 3u16) & (lt3 as u16)) | (best_b & !(lt3 as u16));

                    ndp[nst] = best_d;
                    nbt[nst] = best_b;
                }
                dp = ndp;
                bt = nbt;
            }
            let cand_total = dp[final_st];
            let lt = ct_lt_mask_u64(cand_total, best_total);
            let lt8 = lt as u8;
            let lt16 = lt as u16;
            best_total = (cand_total & lt) | (best_total & !lt);
            best_p = ((p as u8) & lt8) | (best_p & !lt8);
            best_h = ((h_idx as u8) & lt8) | (best_h & !lt8);
            best_choices = (bt[final_st] & lt16) | (best_choices & !lt16);
        }
    }

    let mut hw = oblivious_hex_word(best_h);
    let mut col_s = [0u8; 6];
    let mut col_qp = [0u8; 6];
    let mut ch_rem = best_choices;
    for c in (0..6usize).rev() {
        let ch = (ch_rem & 3) as u8;
        col_qp[c] = ch & 1;
        col_s[c] = (ch >> 1) & 1;
        ch_rem >>= 2;
    }

    let mut q_out = [0u8; 24];
    for c in 0..6usize {
        let sc = col_s[c];
        let qpc = col_qp[c];
        let wc = hw[c];
        let mut col_bits = 0u8;
        let mut qm = 0u8;
        for pi in 0..2usize {
            let mp = ct_eq_mask_u8(pi as u8, best_p);
            for wi in 0..4usize {
                let mw = mp & ct_eq_mask_u8(wi as u8, wc);
                for si in 0..2usize {
                    let ms = mw & ct_eq_mask_u8(si as u8, sc);
                    col_bits |= COL_LUT[pi][wi][si] & ms;
                    let m0 = ms & ct_eq_mask_u8(0, qpc);
                    let m1 = ms & ct_eq_mask_u8(1, qpc);
                    qm |= (col_qmask[pi][c][wi][si][0] & m0) | (col_qmask[pi][c][wi][si][1] & m1);
                }
            }
        }
        let g = [col_bits & 1, (col_bits >> 1) & 1, (col_bits >> 2) & 1, (col_bits >> 3) & 1];
        let qp = [qm & 1, (qm >> 1) & 1, (qm >> 2) & 1, (qm >> 3) & 1];
        for r in 0..4usize {
            let idx = 4 * c + r;
            let mg0 = ct_eq_mask_u8(0, g[r]);
            let mg1 = ct_eq_mask_u8(1, g[r]);
            let mq0 = ct_eq_mask_u8(0, qp[r]);
            let mq1 = ct_eq_mask_u8(1, qp[r]);
            q_out[idx] = (q_val[idx][0][0] & mg0 & mq0)
                | (q_val[idx][0][1] & mg0 & mq1)
                | (q_val[idx][1][0] & mg1 & mq0)
                | (q_val[idx][1][1] & mg1 & mq1);
        }
    }

    let mut bits108 = ((q_out[23] >> 1) & 7) as u128;
    for i in (0..23usize).rev() {
        bits108 = (bits108 << 4) | ((q_out[i] & 15) as u128);
    }
    let mut s_bits = 0u8;
    for c in (0..5usize).rev() {
        s_bits = (s_bits << 1) | (col_s[c] & 1);
    }
    bits108 = (bits108 << 5) | (s_bits as u128);
    bits108 = (bits108 << 1) | ((best_p & 1) as u128);
    bits108 = (bits108 << 6) | ((best_h & 63) as u128);
    bits108 = (bits108 << 1) | ((m & 1) as u128);

    zeroize_bytes(&mut hw);
    zeroize_bytes(&mut col_s);
    zeroize_bytes(&mut col_qp);
    zeroize_bytes(&mut q_out);
    for i in 0..24 {
        for g in 0..2 {
            zeroize_bytes(&mut q_val[i][g]);
            zeroize_u64(&mut c_val[i][g]);
        }
    }
    for p in 0..2 {
        for c in 0..6 {
            for w in 0..4 {
                for s in 0..2 {
                    zeroize_u64(&mut col_cost[p][c][w][s]);
                    zeroize_bytes(&mut col_qmask[p][c][w][s]);
                }
            }
        }
    }
    (bits108, best_total)
}

pub fn leech24_decode_ct(vec: &[u16; 24]) -> u128 {
    let (b0, d0) = decode_half_leech_ct(vec, 0);
    let mut shifted = [0u16; 24];
    for i in 0..24 {
        shifted[i] = vec[i].wrapping_sub(1024);
    }
    let (b1, d1) = decode_half_leech_ct(&shifted, 1);
    zeroize_u16(&mut shifted);
    let pick1_64 = ct_lt_mask_u64(d1, d0);
    let pick1 = ((pick1_64 as u128) << 64) | (pick1_64 as u128);
    (b1 & pick1) | (b0 & !pick1)
}

fn encode_512bits_leech24(msg: &[u8; 64]) -> [u16; PLWE_C_ENTRIES] {
    let mut out = [0u16; PLWE_C_ENTRIES];
    let mut off = 0usize;
    for blk in 0..PLWE_LEECH_BLOCKS {
        let len = if blk < 4 { 13 } else { 12 };
        let mut raw = [0u8; 16];
        raw[..len].copy_from_slice(&msg[off..off + len]);
        let bits108 = u128::from_le_bytes(raw);
        let mut enc = leech24_encode_ct(bits108);
        out[blk * 24..(blk + 1) * 24].copy_from_slice(&enc);
        zeroize_u16(&mut enc);
        zeroize_bytes(&mut raw);
        off += len;
    }
    out
}

fn decode_512bits_leech24(mat: &[u16; PLWE_C_ENTRIES]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut off = 0usize;
    for blk in 0..PLWE_LEECH_BLOCKS {
        let len = if blk < 4 { 13 } else { 12 };
        let mut block = [0u16; 24];
        block.copy_from_slice(&mat[blk * 24..(blk + 1) * 24]);
        let bits108 = leech24_decode_ct(&block);
        let mut raw = bits108.to_le_bytes();
        out[off..off + len].copy_from_slice(&raw[..len]);
        zeroize_u16(&mut block);
        zeroize_bytes(&mut raw);
        off += len;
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

pub fn pack_c10(vals: &[u16; PLWE_C_ENTRIES]) -> [u8; PLWE_C_PACKED_BYTES] {
    let mut out = [0u8; PLWE_C_PACKED_BYTES];
    for g in 0..(PLWE_C_ENTRIES / 4) {
        let mut buf = 0u64;
        for i in 0..4 {
            buf |= ((vals[4 * g + i] & 0x03FF) as u64) << (10 * i);
        }
        let b = buf.to_le_bytes();
        out[5 * g..5 * g + 5].copy_from_slice(&b[..5]);
    }
    out
}

pub fn unpack_c10(bytes: &[u8; PLWE_C_PACKED_BYTES]) -> [u16; PLWE_C_ENTRIES] {
    let mut out = [0u16; PLWE_C_ENTRIES];
    for g in 0..(PLWE_C_ENTRIES / 4) {
        let mut raw = [0u8; 8];
        raw[..5].copy_from_slice(&bytes[5 * g..5 * g + 5]);
        let buf = u64::from_le_bytes(raw);
        for i in 0..4 {
            out[4 * g + i] = ((buf >> (10 * i)) & 0x03FF) as u16;
        }
    }
    out
}

#[inline(never)]
pub fn compress_ct_9410(x: u16) -> u16 {
    let c = (((x as u32) * (PLWE_CT_RADIX as u32) + 32768) >> 16) as u16;
    let wrap = 0u16.wrapping_sub((ct_eq_mask_u16(c, PLWE_CT_RADIX as u16) & 1) as u16);
    c & !wrap
}

#[inline(never)]
pub fn decompress_ct_9410(c: u16) -> u16 {
    let num = (c as u64) * 65536 + (PLWE_CT_RADIX >> 1);
    ((num * PLWE_CT_DECOMP_MU46) >> 46) as u16
}

#[inline]
pub fn compress_ct_9741(x: u16) -> u16 {
    compress_ct_9410(x)
}

#[inline]
pub fn decompress_ct_9741(c: u16) -> u16 {
    decompress_ct_9410(c)
}

#[inline]
fn divmod_9410_u128(v: u128) -> (u128, u16) {
    let q0 = ((v >> 10) * PLWE_CT_DIV_MU69) >> 59;
    let r0 = v - q0 * (PLWE_CT_RADIX as u128);
    let ge = ((PLWE_CT_RADIX as u128 - 1).wrapping_sub(r0) >> 127) & 1;
    let q = q0 + ge;
    let r = (r0 - ge * (PLWE_CT_RADIX as u128)) as u16;
    (q, r)
}

pub fn pack_radix9410_66bit(v: &[u16]) -> Vec<u8> {
    let groups = v.len() / 5;
    let mut out = Vec::with_capacity((groups * 66) / 8);
    let mut acc = 0u128;
    let mut acc_bits = 0usize;
    let rad = PLWE_CT_RADIX as u128;
    for g in 0..groups {
        let c0 = compress_ct_9410(v[5 * g]) as u128;
        let c1 = compress_ct_9410(v[5 * g + 1]) as u128;
        let c2 = compress_ct_9410(v[5 * g + 2]) as u128;
        let c3 = compress_ct_9410(v[5 * g + 3]) as u128;
        let c4 = compress_ct_9410(v[5 * g + 4]) as u128;
        let packed = c0 + rad * (c1 + rad * (c2 + rad * (c3 + rad * c4)));
        acc |= packed << acc_bits;
        acc_bits += 66;
        while acc_bits >= 8 {
            out.push((acc & 0xFF) as u8);
            acc >>= 8;
            acc_bits -= 8;
        }
    }
    if acc_bits > 0 {
        out.push((acc & 0xFF) as u8);
    }
    out
}

pub fn unpack_radix9410_66bit(bytes: &[u8]) -> Result<Vec<u16>, &'static str> {
    if bytes.len() % 33 != 0 {
        return Err("Invalid radix-9410 packed length");
    }
    let groups = (bytes.len() / 33) * 4;
    let mut out = Vec::with_capacity(groups * 5);
    let mut acc = 0u128;
    let mut acc_bits = 0usize;
    let mut byte_idx = 0usize;
    let mask66: u128 = (1u128 << 66) - 1;
    for _ in 0..groups {
        while acc_bits < 66 {
            acc |= (bytes[byte_idx] as u128) << acc_bits;
            byte_idx += 1;
            acc_bits += 8;
        }
        let packed = acc & mask66;
        acc >>= 66;
        acc_bits -= 66;
        if packed >= PLWE_CT_RADIX5 {
            return Err("Non-canonical radix-9410 ciphertext chunk");
        }
        let (q1, c0) = divmod_9410_u128(packed);
        let (q2, c1) = divmod_9410_u128(q1);
        let (q3, c2) = divmod_9410_u128(q2);
        let (q4, c3) = divmod_9410_u128(q3);
        let c4 = q4 as u16;
        out.push(decompress_ct_9410(c0));
        out.push(decompress_ct_9410(c1));
        out.push(decompress_ct_9410(c2));
        out.push(decompress_ct_9410(c3));
        out.push(decompress_ct_9410(c4));
    }
    Ok(out)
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

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.b_mat.len() != PLWE_N * PLWE_NBAR {
            return Err("Invalid BastionPlainLWE-1856 public key matrix length");
        }
        let mut non_canon = 0u16;
        for &x in &self.b_mat {
            non_canon |= x & 0x0007;
        }
        if ct_barrier_u16(non_canon) != 0 {
            return Err("Non-canonical BastionPlainLWE-1856 public key low bits");
        }
        Ok(())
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
        out.extend_from_slice(&pack_radix9410_66bit(&self.bp_mat));
        out.extend_from_slice(&self.c_mat);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != PLWE_CT_BYTES {
            return Err("Invalid BastionPlainLWE-1856 ciphertext length");
        }
        let bp_mat = unpack_radix9410_66bit(&bytes[..PLWE_BP_PACKED_BYTES])?;
        let mut c_mat = [0u8; PLWE_C_PACKED_BYTES];
        c_mat.copy_from_slice(&bytes[PLWE_BP_PACKED_BYTES..]);
        Ok(Self { bp_mat, c_mat })
    }
}

pub fn keygen_from_seed(mut seed: [u8; 64]) -> (PlainLwePublicKey, PlainLweSecretKey) {
    let seed_a = bastion_hash_512_chunks(b"BASTION-PLWE-SEEDA-v13", &[&seed]);
    let mut seed_se = bastion_hash_512_chunks(b"BASTION-PLWE-SEEDSE-v13", &[&seed]);
    let z_implicit = bastion_hash_512_chunks(b"BASTION-PLWE-SEEDZ-v13", &[&seed]);
    zeroize_bytes(&mut seed);

    let s_mat = sample_cbd_eta2(b"BASTION-PLWE-S-v13", &seed_se, PLWE_N * PLWE_NBAR);
    let mut b_mat = sample_cbd_eta2(b"BASTION-PLWE-E-v13", &seed_se, PLWE_N * PLWE_NBAR);
    zeroize_bytes(&mut seed_se);

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 16);
    const CHUNK_SIZES: [usize; 17] = [
        PLWE_N,
        PLWE_N,
        (PLWE_N + 1) / 2,
        (PLWE_N + 2) / 3,
        (PLWE_N + 3) / 4,
        (PLWE_N + 4) / 5,
        (PLWE_N + 5) / 6,
        (PLWE_N + 6) / 7,
        (PLWE_N + 7) / 8,
        (PLWE_N + 8) / 9,
        (PLWE_N + 9) / 10,
        (PLWE_N + 10) / 11,
        (PLWE_N + 11) / 12,
        (PLWE_N + 12) / 13,
        (PLWE_N + 13) / 14,
        (PLWE_N + 14) / 15,
        (PLWE_N + 15) / 16,
    ];
    let rows_per_chunk = CHUNK_SIZES[threads];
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
    let mut sp = sample_cbd_eta2(b"BASTION-PLWE-SP-v13", coins, PLWE_MBAR * PLWE_N);
    let ep = sample_cbd_eta2(b"BASTION-PLWE-EP-v13", coins, PLWE_MBAR * PLWE_N);
    let mut epp = sample_cbd_eta2(b"BASTION-PLWE-EPP-v13", coins, PLWE_C_ENTRIES);

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 16);
    const CHUNK_SIZES: [usize; 17] = [
        PLWE_N,
        PLWE_N,
        (PLWE_N + 1) / 2,
        (PLWE_N + 2) / 3,
        (PLWE_N + 3) / 4,
        (PLWE_N + 4) / 5,
        (PLWE_N + 5) / 6,
        (PLWE_N + 6) / 7,
        (PLWE_N + 7) / 8,
        (PLWE_N + 8) / 9,
        (PLWE_N + 9) / 10,
        (PLWE_N + 10) / 11,
        (PLWE_N + 11) / 12,
        (PLWE_N + 12) / 13,
        (PLWE_N + 13) / 14,
        (PLWE_N + 14) / 15,
        (PLWE_N + 15) / 16,
    ];
    let rows_per_chunk = CHUNK_SIZES[threads];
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
        *x = decompress_ct_9410(compress_ct_9410(*x));
    }

    let mut encoded = encode_512bits_leech24(msg);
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
    let c_mat = pack_c10(&c_vals);
    zeroize_u16(&mut c_vals);

    zeroize_u16(&mut sp);
    zeroize_u16(&mut epp);
    zeroize_u16(&mut encoded);
    for partial in &mut partials {
        zeroize_u16(partial);
    }

    PlainLweCiphertext { bp_mat, c_mat }
}

fn pke_decrypt(sk: &PlainLweSecretKey, ct: &PlainLweCiphertext) -> [u8; 64] {
    let mut mask_seed = fresh_mask_seed(b"BASTION-PLWE-DPA-MASK-v13", &sk.z_implicit, &ct.c_mat);
    let mut raw_mask = vec![0u8; PLWE_N * PLWE_NBAR * 2];
    bastion_xof_chunks(b"BASTION-PLWE-DPA-SHARES-v13", &[&mask_seed], &mut raw_mask);
    let mut s0 = vec![0u16; PLWE_N * PLWE_NBAR];
    let mut s1 = vec![0u16; PLWE_N * PLWE_NBAR];
    let s_ok = sk.s_mat.len() == PLWE_N * PLWE_NBAR;
    for idx in 0..(PLWE_N * PLWE_NBAR) {
        let r = u16::from_le_bytes([raw_mask[2 * idx], raw_mask[2 * idx + 1]]);
        let sv = if s_ok { sk.s_mat[idx] } else { 0 };
        s0[idx] = sv.wrapping_sub(r);
        s1[idx] = r;
    }
    zeroize_bytes(&mut mask_seed);
    zeroize_bytes(&mut raw_mask);

    let mut c_vals = unpack_c10(&ct.c_mat);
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
    let msg = decode_512bits_leech24(&m_mat);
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
    assert!(pk.validate().is_ok(), "Invalid or non-canonical BastionPlainLWE-1856 public key");
    let pk_bytes = pk.to_bytes();
    let pk_hash = bastion_hash_512_chunks(b"BASTION-PLWE-PKH-v13", &[&pk_bytes]);
    let mut coins = bastion_hash_512_chunks(b"BASTION-PLWE-COINS-v13", &[&m, &pk_hash]);
    let ct = pke_encrypt(pk, &m, &coins);
    let ct_bytes = ct.to_bytes();
    let ss = bastion_hash_512_chunks(b"BASTION-PLWE-SS-v13", &[&m, &ct_bytes, &pk_hash]);
    zeroize_bytes(&mut coins);
    zeroize_bytes(&mut m);
    (ct, ss)
}

pub fn decaps(sk: &PlainLweSecretKey, ct: &PlainLweCiphertext) -> [u8; 64] {
    let pk_bytes = sk.pk.to_bytes();
    let pk_hash = bastion_hash_512_chunks(b"BASTION-PLWE-PKH-v13", &[&pk_bytes]);
    let mut m_prime = pke_decrypt(sk, ct);
    let mut coins_prime = bastion_hash_512_chunks(b"BASTION-PLWE-COINS-v13", &[&m_prime, &pk_hash]);
    let mut ct_prime = pke_encrypt(&sk.pk, &m_prime, &coins_prime);

    let ct_bytes = ct.to_bytes();
    let mut ct_prime_bytes = ct_prime.to_bytes();
    let mut non_canon = 0u16;
    for &x in &ct.bp_mat {
        non_canon |= x ^ decompress_ct_9410(compress_ct_9410(x));
    }
    let canon_ok = (ct_barrier_u16(non_canon) == 0) as u8;
    let len_ok = ((ct.bp_mat.len() == PLWE_MBAR * PLWE_N)
        && (ct.c_mat.len() == PLWE_C_PACKED_BYTES)
        && (sk.s_mat.len() == PLWE_N * PLWE_NBAR)
        && sk.pk.validate().is_ok()) as u8;
    let eq_ok = ct_eq(&ct_bytes, &ct_prime_bytes) as u8;
    let valid = ct_barrier_u8(eq_ok & canon_ok & len_ok) == 1;

    let mut ss_real = bastion_hash_512_chunks(b"BASTION-PLWE-SS-v13", &[&m_prime, &ct_bytes, &pk_hash]);
    let mut ss_rej = bastion_hash_512_chunks(
        b"BASTION-PLWE-REJ-v13",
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
