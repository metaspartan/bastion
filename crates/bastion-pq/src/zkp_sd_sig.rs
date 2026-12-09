use crate::ct::{ct_eq, gf256_inv_ct, gf256_mul_ct, zeroize_bytes};
use crate::hash::{bastion_hash_512_chunks, bastion_tweak_512, bastion_xof_chunks};
use std::sync::OnceLock;

pub const ZKP_BLOCKS: usize = 5;
pub const ZKP_BLOCK_N: usize = 240;
pub const ZKP_BLOCK_W: usize = 82;
pub const ZKP_N: usize = ZKP_BLOCKS * ZKP_BLOCK_N;
pub const ZKP_M: usize = 600;
pub const ZKP_K: usize = ZKP_N - ZKP_M;
pub const ZKP_W: usize = ZKP_BLOCKS * ZKP_BLOCK_W;
pub const ZKP_GGM_DEPTH: usize = 11;
pub const ZKP_PARTIES: usize = 1 << ZKP_GGM_DEPTH;
pub const ZKP_ROUNDS: usize = 25;
pub const ZKP_CHECKS: usize = 2 * ZKP_BLOCKS;

pub const ZKP_PK_BYTES: usize = 64 + ZKP_M;
pub const ZKP_WITNESS_BYTES: usize = ZKP_K + 2 * ZKP_W;
pub const ZKP_TAPE_BYTES: usize = ZKP_WITNESS_BYTES + ZKP_CHECKS * 6;
pub const ZKP_ROUND_BYTES: usize = ZKP_GGM_DEPTH * 64 + 64 + ZKP_WITNESS_BYTES + ZKP_CHECKS * 6;
pub const ZKP_SIG_BYTES: usize = 192 + ZKP_ROUNDS * ZKP_ROUND_BYTES;

const GF16_EXT_C: u8 = 0x20;
const VIEW_ENTRY_BYTES: usize = ZKP_CHECKS * 6;

struct Gf16Context {
    weights8: [u8; ZKP_BLOCK_N],
}

impl Gf16Context {
    fn build() -> Self {
        let mut weights8 = [0u8; ZKP_BLOCK_N];
        for i in 0..ZKP_BLOCK_N {
            let ai = i as u8;
            let mut prod = 1u8;
            for j in 0..ZKP_BLOCK_N {
                if i != j {
                    prod = gf256_mul_ct(prod, ai ^ (j as u8));
                }
            }
            weights8[i] = gf256_inv_ct(prod);
        }
        Self { weights8 }
    }

    #[inline]
    fn mul8(&self, a: u8, b: u8) -> u8 {
        gf256_mul_ct(a, b)
    }

    #[inline]
    fn mul16(&self, a: u16, b: u16) -> u16 {
        let a0 = (a & 0xFF) as u8;
        let a1 = (a >> 8) as u8;
        let b0 = (b & 0xFF) as u8;
        let b1 = (b >> 8) as u8;
        let a1b1 = gf256_mul_ct(a1, b1);
        let c0 = gf256_mul_ct(a0, b0) ^ gf256_mul_ct(GF16_EXT_C, a1b1);
        let c1 = gf256_mul_ct(a0, b1) ^ gf256_mul_ct(a1, b0) ^ a1b1;
        (c0 as u16) | ((c1 as u16) << 8)
    }

    #[inline]
    fn mul16_by_f8(&self, a: u16, b: u8) -> u16 {
        let a0 = (a & 0xFF) as u8;
        let a1 = (a >> 8) as u8;
        (gf256_mul_ct(a0, b) as u16) | ((gf256_mul_ct(a1, b) as u16) << 8)
    }

    #[inline]
    fn inv16(&self, a: u16) -> u16 {
        let a0 = (a & 0xFF) as u8;
        let a1 = (a >> 8) as u8;
        let a01 = a0 ^ a1;
        let norm = gf256_mul_ct(a0, a01) ^ gf256_mul_ct(GF16_EXT_C, gf256_mul_ct(a1, a1));
        let ni = gf256_inv_ct(norm);
        (gf256_mul_ct(a01, ni) as u16) | ((gf256_mul_ct(a1, ni) as u16) << 8)
    }
}

fn gf16_ctx() -> &'static Gf16Context {
    static CTX: OnceLock<Gf16Context> = OnceLock::new();
    CTX.get_or_init(Gf16Context::build)
}

fn expand_h_tilde(seed_h: &[u8; 64]) -> Vec<u8> {
    let mut mat = vec![0u8; ZKP_M * ZKP_K];
    bastion_xof_chunks(b"BASTION-ZKPSD-MAT-H-v4", &[seed_h], &mut mat);
    mat
}

fn mat_mul_systematic(gf: &Gf16Context, h_tilde: &[u8], v: &[u8; ZKP_N]) -> [u8; ZKP_M] {
    let mut out = [0u8; ZKP_M];
    out.copy_from_slice(&v[..ZKP_M]);
    for r in 0..ZKP_M {
        let row = &h_tilde[r * ZKP_K..(r + 1) * ZKP_K];
        let mut acc = out[r];
        for c in 0..ZKP_K {
            let vc = v[ZKP_M + c];
            if vc != 0 {
                acc ^= gf.mul8(row[c], vc);
            }
        }
        out[r] = acc;
    }
    out
}

fn sample_secret_vector(seed_s: &[u8; 64]) -> [u8; ZKP_N] {
    let mut raw = vec![0u8; ZKP_N * 4 + 2048];
    bastion_xof_chunks(b"BASTION-ZKPSD-SEC-v4", &[seed_s], &mut raw);
    let mut s = [0u8; ZKP_N];
    let mut off = 0usize;
    for b in 0..ZKP_BLOCKS {
        let mut perm: [usize; ZKP_BLOCK_N] = core::array::from_fn(|i| i);
        for i in (1..ZKP_BLOCK_N).rev() {
            let r = u16::from_le_bytes([raw[off], raw[off + 1]]) as usize;
            off += 2;
            let j = r % (i + 1);
            perm.swap(i, j);
        }
        let base = b * ZKP_BLOCK_N;
        for idx in 0..ZKP_BLOCK_W {
            let mut val = raw[off];
            off += 1;
            while val == 0 {
                val = raw[off];
                off += 1;
            }
            s[base + perm[idx]] = val;
        }
    }
    zeroize_bytes(&mut raw);
    s
}

fn build_witness_polynomials(gf: &Gf16Context, s: &[u8; ZKP_N]) -> ([u8; ZKP_W], [u8; ZKP_W]) {
    let mut q_all = [0u8; ZKP_W];
    let mut p_all = [0u8; ZKP_W];
    let mut supp = [0usize; ZKP_BLOCK_W];
    let mut q_full = [0u8; ZKP_BLOCK_W + 1];
    let mut quot = [0u8; ZKP_BLOCK_W];

    for b in 0..ZKP_BLOCKS {
        let base = b * ZKP_BLOCK_N;
        let mut cnt = 0usize;
        for j in 0..ZKP_BLOCK_N {
            if s[base + j] != 0 {
                supp[cnt] = j;
                cnt += 1;
            }
        }
        q_full.fill(0);
        q_full[0] = 1;
        for deg in 0..ZKP_BLOCK_W {
            let a = supp[deg] as u8;
            for k in (0..=deg).rev() {
                let coeff = q_full[k];
                q_full[k + 1] ^= coeff;
                q_full[k] = gf.mul8(coeff, a);
            }
        }
        let dst = b * ZKP_BLOCK_W;
        q_all[dst..dst + ZKP_BLOCK_W].copy_from_slice(&q_full[..ZKP_BLOCK_W]);

        let p_slice = &mut p_all[dst..dst + ZKP_BLOCK_W];
        p_slice.fill(0);
        for &pos in &supp {
            let a = pos as u8;
            let scale = gf.mul8(gf.weights8[pos], s[base + pos]);
            quot[ZKP_BLOCK_W - 1] = 1;
            for k in (0..ZKP_BLOCK_W - 1).rev() {
                quot[k] = q_full[k + 1] ^ gf.mul8(quot[k + 1], a);
            }
            for k in 0..ZKP_BLOCK_W {
                p_slice[k] ^= gf.mul8(scale, quot[k]);
            }
        }
    }
    (q_all, p_all)
}

fn pack_witness(s_info: &[u8; ZKP_K], q_poly: &[u8; ZKP_W], p_poly: &[u8; ZKP_W]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ZKP_WITNESS_BYTES);
    out.extend_from_slice(s_info);
    out.extend_from_slice(q_poly);
    out.extend_from_slice(p_poly);
    out
}

fn ggm_expand_tree(salt: &[u8; 64], round: u32, root: &[u8; 64]) -> Vec<[u8; 64]> {
    let mut nodes = vec![[0u8; 64]; 2 * ZKP_PARTIES];
    nodes[1] = *root;
    let r_bytes = round.to_le_bytes();
    for idx in 1..ZKP_PARTIES {
        let idx_bytes = (idx as u32).to_le_bytes();
        nodes[2 * idx] = bastion_tweak_512(
            b"BASTION-GGM-L-v4",
            salt,
            &r_bytes,
            &idx_bytes,
            &nodes[idx],
        );
        nodes[2 * idx + 1] = bastion_tweak_512(
            b"BASTION-GGM-R-v4",
            salt,
            &r_bytes,
            &idx_bytes,
            &nodes[idx],
        );
    }
    nodes
}

fn ggm_open_path(nodes: &[[u8; 64]], hidden_leaf: usize) -> Vec<u8> {
    let mut path = Vec::with_capacity(ZKP_GGM_DEPTH * 64);
    let mut idx = ZKP_PARTIES + hidden_leaf;
    for _ in 0..ZKP_GGM_DEPTH {
        path.extend_from_slice(&nodes[idx ^ 1]);
        idx >>= 1;
    }
    path
}

fn ggm_reconstruct_leaves(
    salt: &[u8; 64],
    round: u32,
    hidden_leaf: usize,
    path: &[u8],
) -> Vec<[u8; 64]> {
    let mut nodes = vec![[0u8; 64]; 2 * ZKP_PARTIES];
    let mut known = vec![false; 2 * ZKP_PARTIES];
    let mut idx = ZKP_PARTIES + hidden_leaf;
    for lvl in 0..ZKP_GGM_DEPTH {
        let sib = idx ^ 1;
        nodes[sib].copy_from_slice(&path[lvl * 64..(lvl + 1) * 64]);
        known[sib] = true;
        idx >>= 1;
    }
    let r_bytes = round.to_le_bytes();
    for node_idx in 1..ZKP_PARTIES {
        if known[node_idx] {
            let idx_bytes = (node_idx as u32).to_le_bytes();
            nodes[2 * node_idx] = bastion_tweak_512(
                b"BASTION-GGM-L-v4",
                salt,
                &r_bytes,
                &idx_bytes,
                &nodes[node_idx],
            );
            nodes[2 * node_idx + 1] = bastion_tweak_512(
                b"BASTION-GGM-R-v4",
                salt,
                &r_bytes,
                &idx_bytes,
                &nodes[node_idx],
            );
            known[2 * node_idx] = true;
            known[2 * node_idx + 1] = true;
        }
    }
    nodes[ZKP_PARTIES..2 * ZKP_PARTIES].to_vec()
}

fn expand_party_tape(salt: &[u8; 64], round: u32, party: u32, seed: &[u8; 64], out: &mut [u8]) {
    let r_bytes = round.to_le_bytes();
    let p_bytes = party.to_le_bytes();
    bastion_xof_chunks(
        b"BASTION-MPC-TAPE-v4",
        &[salt, &r_bytes, &p_bytes, seed],
        out,
    );
}

struct RoundEvalPrep {
    gamma: [u16; ZKP_BLOCK_N],
    mu_syn: [[u16; ZKP_K]; 3],
    x_pub: [u16; ZKP_BLOCKS],
    r_pows: [u16; ZKP_BLOCK_W],
    q_pub: u16,
}

fn prepare_eval(
    gf: &Gf16Context,
    h_tilde: &[u8],
    syndrome: &[u8; ZKP_M],
    r_pt: u16,
) -> RoundEvalPrep {
    let mut gamma = [0u16; ZKP_BLOCK_N];
    for j in 0..ZKP_BLOCK_N {
        gamma[j] = gf.mul16_by_f8(gf.inv16(r_pt ^ (j as u16)), gf.weights8[j]);
    }
    let mut mu_syn = [[0u16; ZKP_K]; 3];
    let mut x_pub = [0u16; ZKP_BLOCKS];
    for b in 0..3 {
        let base = b * ZKP_BLOCK_N;
        for j in 0..ZKP_BLOCK_N {
            let idx = base + j;
            let gj = gamma[j];
            if idx < ZKP_M {
                if syndrome[idx] != 0 {
                    x_pub[b] ^= gf.mul16_by_f8(gj, syndrome[idx]);
                }
                let h_row = &h_tilde[idx * ZKP_K..(idx + 1) * ZKP_K];
                for c in 0..ZKP_K {
                    let hc = h_row[c];
                    if hc != 0 {
                        mu_syn[b][c] ^= gf.mul16_by_f8(gj, hc);
                    }
                }
            } else {
                mu_syn[b][idx - ZKP_M] ^= gj;
            }
        }
    }
    let mut r_pows = [0u16; ZKP_BLOCK_W];
    let mut cur = 1u16;
    for k in 0..ZKP_BLOCK_W {
        r_pows[k] = cur;
        cur = gf.mul16(cur, r_pt);
    }
    RoundEvalPrep {
        gamma,
        mu_syn,
        x_pub,
        r_pows,
        q_pub: cur,
    }
}

fn eval_party_witness(
    gf: &Gf16Context,
    prep: &RoundEvalPrep,
    witness_bytes: &[u8],
) -> ([u16; ZKP_BLOCKS], [u16; ZKP_BLOCKS], [u16; ZKP_BLOCKS]) {
    let s_info = &witness_bytes[..ZKP_K];
    let mut xs = [0u16; ZKP_BLOCKS];
    for b in 0..3 {
        let mu = &prep.mu_syn[b];
        let mut x = 0u16;
        for c in 0..ZKP_K {
            let v = s_info[c];
            if v != 0 {
                x ^= gf.mul16_by_f8(mu[c], v);
            }
        }
        xs[b] = x;
    }
    let mut x3 = 0u16;
    let mut x4 = 0u16;
    for j in 0..ZKP_BLOCK_N {
        let gj = prep.gamma[j];
        let v3 = s_info[120 + j];
        if v3 != 0 {
            x3 ^= gf.mul16_by_f8(gj, v3);
        }
        let v4 = s_info[360 + j];
        if v4 != 0 {
            x4 ^= gf.mul16_by_f8(gj, v4);
        }
    }
    xs[3] = x3;
    xs[4] = x4;

    let q_off = ZKP_K;
    let p_off = ZKP_K + ZKP_W;
    let mut qs = [0u16; ZKP_BLOCKS];
    let mut ps = [0u16; ZKP_BLOCKS];
    for b in 0..ZKP_BLOCKS {
        let boff = b * ZKP_BLOCK_W;
        let q_slice = &witness_bytes[q_off + boff..q_off + boff + ZKP_BLOCK_W];
        let p_slice = &witness_bytes[p_off + boff..p_off + boff + ZKP_BLOCK_W];
        let mut q = 0u16;
        let mut p = 0u16;
        for k in 0..ZKP_BLOCK_W {
            let rk = prep.r_pows[k];
            let qk = q_slice[k];
            if qk != 0 {
                q ^= gf.mul16_by_f8(rk, qk);
            }
            let pk = p_slice[k];
            if pk != 0 {
                p ^= gf.mul16_by_f8(rk, pk);
            }
        }
        qs[b] = q;
        ps[b] = p;
    }
    (xs, qs, ps)
}

#[derive(Clone, Copy)]
struct RoundChallenge1 {
    r1: u16,
    r2: u16,
    e: [u16; ZKP_CHECKS],
}

fn derive_ch1(h1: &[u8; 64]) -> [RoundChallenge1; ZKP_ROUNDS] {
    let mut raw = [0u8; ZKP_ROUNDS * 32 + 512];
    bastion_xof_chunks(b"BASTION-MPC-CH1-EXPAND-v4", &[h1], &mut raw);
    let mut out = [RoundChallenge1 {
        r1: 0,
        r2: 0,
        e: [0u16; ZKP_CHECKS],
    }; ZKP_ROUNDS];
    let mut off = 0usize;
    let mut next_u16 = || -> u16 {
        let v = u16::from_le_bytes([raw[off], raw[off + 1]]);
        off += 2;
        v
    };
    for r in 0..ZKP_ROUNDS {
        let mut r1 = next_u16();
        while (r1 >> 8) == 0 {
            r1 = next_u16();
        }
        let mut r2 = next_u16();
        while (r2 >> 8) == 0 || r2 == r1 {
            r2 = next_u16();
        }
        let mut e = [0u16; ZKP_CHECKS];
        for c in 0..ZKP_CHECKS {
            let mut val = next_u16();
            while val == 0 {
                val = next_u16();
            }
            e[c] = val;
        }
        out[r] = RoundChallenge1 { r1, r2, e };
    }
    out
}

fn derive_ch2(h2: &[u8; 64]) -> [usize; ZKP_ROUNDS] {
    let mut raw = [0u8; ZKP_ROUNDS * 2];
    bastion_xof_chunks(b"BASTION-MPC-CH2-EXPAND-v4", &[h2], &mut raw);
    let mut out = [0usize; ZKP_ROUNDS];
    for r in 0..ZKP_ROUNDS {
        let v = u16::from_le_bytes([raw[2 * r], raw[2 * r + 1]]) as usize;
        out[r] = v & (ZKP_PARTIES - 1);
    }
    out
}

#[derive(Clone)]
pub struct ZkpSdPublicKey {
    pub seed_h: [u8; 64],
    pub syndrome: [u8; ZKP_M],
}

impl ZkpSdPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ZKP_PK_BYTES);
        out.extend_from_slice(&self.seed_h);
        out.extend_from_slice(&self.syndrome);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != ZKP_PK_BYTES {
            return Err("Invalid BastionZKP-SD-512 public key length");
        }
        let mut seed_h = [0u8; 64];
        let mut syndrome = [0u8; ZKP_M];
        seed_h.copy_from_slice(&bytes[..64]);
        syndrome.copy_from_slice(&bytes[64..]);
        Ok(Self { seed_h, syndrome })
    }
}

#[derive(Clone)]
pub struct ZkpSdSecretKey {
    pub secret_s: [u8; ZKP_N],
    pub q_poly: [u8; ZKP_W],
    pub p_poly: [u8; ZKP_W],
    pub prf_key: [u8; 64],
    pub pk: ZkpSdPublicKey,
}

impl Drop for ZkpSdSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret_s);
        zeroize_bytes(&mut self.q_poly);
        zeroize_bytes(&mut self.p_poly);
        zeroize_bytes(&mut self.prf_key);
    }
}

pub fn keygen_from_seed(seed: [u8; 64]) -> (ZkpSdPublicKey, ZkpSdSecretKey) {
    let gf = gf16_ctx();
    let seed_h = bastion_hash_512_chunks(b"BASTION-ZKPSD-SEEDH-v4", &[&seed]);
    let seed_s = bastion_hash_512_chunks(b"BASTION-ZKPSD-SEEDS-v4", &[&seed]);
    let prf_key = bastion_hash_512_chunks(b"BASTION-ZKPSD-PRF-v4", &[&seed]);

    let h_tilde = expand_h_tilde(&seed_h);
    let secret_s = sample_secret_vector(&seed_s);
    let syndrome = mat_mul_systematic(gf, &h_tilde, &secret_s);
    let (q_poly, p_poly) = build_witness_polynomials(gf, &secret_s);

    let pk = ZkpSdPublicKey { seed_h, syndrome };
    let sk = ZkpSdSecretKey {
        secret_s,
        q_poly,
        p_poly,
        prf_key,
        pk: pk.clone(),
    };
    (pk, sk)
}

pub fn sign_hedged(sk: &ZkpSdSecretKey, msg: &[u8], opt_rand: &[u8; 64]) -> Vec<u8> {
    let gf = gf16_ctx();
    let h_tilde = expand_h_tilde(&sk.pk.seed_h);
    let pk_bytes = sk.pk.to_bytes();

    let mut s_info = [0u8; ZKP_K];
    s_info.copy_from_slice(&sk.secret_s[ZKP_M..]);
    let mut witness = pack_witness(&s_info, &sk.q_poly, &sk.p_poly);

    let salt = bastion_hash_512_chunks(b"BASTION-MPC-SALT-v4", &[&sk.prf_key, opt_rand, msg]);
    let master_root =
        bastion_hash_512_chunks(b"BASTION-MPC-ROOTS-v4", &[&sk.prf_key, &salt, msg]);

    let mut round_nodes: Vec<Vec<[u8; 64]>> = Vec::with_capacity(ZKP_ROUNDS);
    let mut delta_ws = vec![vec![0u8; ZKP_WITNESS_BYTES]; ZKP_ROUNDS];
    let mut delta_cs = [[0u16; ZKP_CHECKS]; ZKP_ROUNDS];
    let mut round_a = [[0u16; ZKP_CHECKS]; ZKP_ROUNDS];
    let mut round_b = [[0u16; ZKP_CHECKS]; ZKP_ROUNDS];
    let mut h_coms = Vec::with_capacity(ZKP_ROUNDS * 64);

    let mut tape = vec![0u8; ZKP_TAPE_BYTES];
    let mut com_buf = Vec::with_capacity(ZKP_PARTIES * 64);

    for r in 0..ZKP_ROUNDS {
        let r_bytes = (r as u32).to_le_bytes();
        let root_r = bastion_hash_512_chunks(b"BASTION-MPC-RROOT-v4", &[&master_root, &r_bytes]);
        let nodes = ggm_expand_tree(&salt, r as u32, &root_r);
        let leaves = &nodes[ZKP_PARTIES..2 * ZKP_PARTIES];

        let mut sum_w = vec![0u8; ZKP_WITNESS_BYTES];
        let mut sum_a = [0u16; ZKP_CHECKS];
        let mut sum_b = [0u16; ZKP_CHECKS];
        let mut sum_c = [0u16; ZKP_CHECKS];
        com_buf.clear();

        for j in 0..ZKP_PARTIES {
            let j_bytes = (j as u32).to_le_bytes();
            let com_j =
                bastion_tweak_512(b"BASTION-MPC-COM-v4", &salt, &r_bytes, &j_bytes, &leaves[j]);
            com_buf.extend_from_slice(&com_j);
            expand_party_tape(&salt, r as u32, j as u32, &leaves[j], &mut tape);
            for i in 0..ZKP_WITNESS_BYTES {
                sum_w[i] ^= tape[i];
            }
            for c in 0..ZKP_CHECKS {
                let off = ZKP_WITNESS_BYTES + c * 6;
                sum_a[c] ^= u16::from_le_bytes([tape[off], tape[off + 1]]);
                sum_b[c] ^= u16::from_le_bytes([tape[off + 2], tape[off + 3]]);
                sum_c[c] ^= u16::from_le_bytes([tape[off + 4], tape[off + 5]]);
            }
        }

        for i in 0..ZKP_WITNESS_BYTES {
            delta_ws[r][i] = witness[i] ^ sum_w[i];
        }
        let mut dc_bytes = [0u8; ZKP_CHECKS * 2];
        for c in 0..ZKP_CHECKS {
            let dc = gf.mul16(sum_a[c], sum_b[c]) ^ sum_c[c];
            delta_cs[r][c] = dc;
            dc_bytes[2 * c..2 * c + 2].copy_from_slice(&dc.to_le_bytes());
        }
        round_a[r] = sum_a;
        round_b[r] = sum_b;

        let h_com_r = bastion_hash_512_chunks(
            b"BASTION-MPC-RCOM-v4",
            &[&salt, &r_bytes, &com_buf, &delta_ws[r], &dc_bytes],
        );
        h_coms.extend_from_slice(&h_com_r);
        round_nodes.push(nodes);
    }

    let h1 = bastion_hash_512_chunks(b"BASTION-MPC-CH1-v4", &[&pk_bytes, msg, &salt, &h_coms]);
    let ch1 = derive_ch1(&h1);

    let mut broadcast_alpha = [[0u16; ZKP_CHECKS]; ZKP_ROUNDS];
    let mut broadcast_beta = [[0u16; ZKP_CHECKS]; ZKP_ROUNDS];
    let mut broadcast_flat = Vec::with_capacity(ZKP_ROUNDS * ZKP_CHECKS * 4);
    let mut view_hashes = Vec::with_capacity(ZKP_ROUNDS * 64);
    let mut view_buf = Vec::with_capacity(ZKP_PARTIES * VIEW_ENTRY_BYTES);

    for r in 0..ZKP_ROUNDS {
        let rc = ch1[r];
        let prep1 = prepare_eval(gf, &h_tilde, &sk.pk.syndrome, rc.r1);
        let prep2 = prepare_eval(gf, &h_tilde, &sk.pk.syndrome, rc.r2);

        let (x1_lin, q1_lin, _) = eval_party_witness(gf, &prep1, &witness);
        let (x2_lin, q2_lin, _) = eval_party_witness(gf, &prep2, &witness);

        let mut alpha = [0u16; ZKP_CHECKS];
        let mut beta = [0u16; ZKP_CHECKS];
        let mut alpha_beta = [0u16; ZKP_CHECKS];
        let mut e_xpub = [0u16; ZKP_CHECKS];
        let mut q_pub_arr = [0u16; ZKP_CHECKS];

        for b in 0..ZKP_BLOCKS {
            let x1 = x1_lin[b] ^ prep1.x_pub[b];
            let q1 = q1_lin[b] ^ prep1.q_pub;
            alpha[b] = gf.mul16(rc.e[b], x1) ^ round_a[r][b];
            beta[b] = q1 ^ round_b[r][b];
            alpha_beta[b] = gf.mul16(alpha[b], beta[b]);
            e_xpub[b] = gf.mul16(rc.e[b], prep1.x_pub[b]);
            q_pub_arr[b] = prep1.q_pub;

            let c2 = ZKP_BLOCKS + b;
            let x2 = x2_lin[b] ^ prep2.x_pub[b];
            let q2 = q2_lin[b] ^ prep2.q_pub;
            alpha[c2] = gf.mul16(rc.e[c2], x2) ^ round_a[r][c2];
            beta[c2] = q2 ^ round_b[r][c2];
            alpha_beta[c2] = gf.mul16(alpha[c2], beta[c2]);
            e_xpub[c2] = gf.mul16(rc.e[c2], prep2.x_pub[b]);
            q_pub_arr[c2] = prep2.q_pub;
        }
        broadcast_alpha[r] = alpha;
        broadcast_beta[r] = beta;
        for c in 0..ZKP_CHECKS {
            broadcast_flat.extend_from_slice(&alpha[c].to_le_bytes());
            broadcast_flat.extend_from_slice(&beta[c].to_le_bytes());
        }

        let leaves = &round_nodes[r][ZKP_PARTIES..2 * ZKP_PARTIES];
        view_buf.clear();

        for j in 0..ZKP_PARTIES {
            expand_party_tape(&salt, r as u32, j as u32, &leaves[j], &mut tape);
            if j == ZKP_PARTIES - 1 {
                for i in 0..ZKP_WITNESS_BYTES {
                    tape[i] ^= delta_ws[r][i];
                }
            }
            let (x1_j, q1_j, p1_j) = eval_party_witness(gf, &prep1, &tape[..ZKP_WITNESS_BYTES]);
            let (x2_j, q2_j, p2_j) = eval_party_witness(gf, &prep2, &tape[..ZKP_WITNESS_BYTES]);

            for c in 0..ZKP_CHECKS {
                let off = ZKP_WITNESS_BYTES + c * 6;
                let a_j = u16::from_le_bytes([tape[off], tape[off + 1]]);
                let b_j = u16::from_le_bytes([tape[off + 2], tape[off + 3]]);
                let mut c_j = u16::from_le_bytes([tape[off + 4], tape[off + 5]]);
                if j == ZKP_PARTIES - 1 {
                    c_j ^= delta_cs[r][c];
                }
                let (x_j, q_j, p_j) = if c < ZKP_BLOCKS {
                    (x1_j[c], q1_j[c], p1_j[c])
                } else {
                    let b = c - ZKP_BLOCKS;
                    (x2_j[b], q2_j[b], p2_j[b])
                };
                let mut ta = gf.mul16(rc.e[c], x_j) ^ a_j;
                let mut tb = q_j ^ b_j;
                let mut tv =
                    gf.mul16(rc.e[c], p_j) ^ gf.mul16(alpha[c], b_j) ^ gf.mul16(beta[c], a_j) ^ c_j;
                if j == 0 {
                    ta ^= e_xpub[c];
                    tb ^= q_pub_arr[c];
                    tv ^= alpha_beta[c];
                }
                view_buf.extend_from_slice(&ta.to_le_bytes());
                view_buf.extend_from_slice(&tb.to_le_bytes());
                view_buf.extend_from_slice(&tv.to_le_bytes());
            }
        }

        let r_bytes = (r as u32).to_le_bytes();
        let vh = bastion_hash_512_chunks(b"BASTION-MPC-VIEW-v4", &[&salt, &r_bytes, &view_buf]);
        view_hashes.extend_from_slice(&vh);
    }

    let h2 = bastion_hash_512_chunks(
        b"BASTION-MPC-CH2-v4",
        &[&h1, &broadcast_flat, &view_hashes],
    );
    let hidden = derive_ch2(&h2);

    let mut sig = Vec::with_capacity(ZKP_SIG_BYTES);
    sig.extend_from_slice(&salt);
    sig.extend_from_slice(&h1);
    sig.extend_from_slice(&h2);

    for r in 0..ZKP_ROUNDS {
        let i_star = hidden[r];
        let path = ggm_open_path(&round_nodes[r], i_star);
        let r_bytes = (r as u32).to_le_bytes();
        let j_bytes = (i_star as u32).to_le_bytes();
        let com_hidden = bastion_tweak_512(
            b"BASTION-MPC-COM-v4",
            &salt,
            &r_bytes,
            &j_bytes,
            &round_nodes[r][ZKP_PARTIES + i_star],
        );
        sig.extend_from_slice(&path);
        sig.extend_from_slice(&com_hidden);
        sig.extend_from_slice(&delta_ws[r]);
        for c in 0..ZKP_CHECKS {
            sig.extend_from_slice(&delta_cs[r][c].to_le_bytes());
        }
        for c in 0..ZKP_CHECKS {
            sig.extend_from_slice(&broadcast_alpha[r][c].to_le_bytes());
            sig.extend_from_slice(&broadcast_beta[r][c].to_le_bytes());
        }
    }

    zeroize_bytes(&mut witness);
    zeroize_bytes(&mut tape);
    for nodes in &mut round_nodes {
        for n in nodes.iter_mut() {
            zeroize_bytes(n);
        }
    }
    sig
}

pub fn verify(pk: &ZkpSdPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != ZKP_SIG_BYTES {
        return false;
    }
    let gf = gf16_ctx();
    let h_tilde = expand_h_tilde(&pk.seed_h);
    let pk_bytes = pk.to_bytes();

    let mut salt = [0u8; 64];
    let mut h1 = [0u8; 64];
    let mut h2 = [0u8; 64];
    salt.copy_from_slice(&sig[0..64]);
    h1.copy_from_slice(&sig[64..128]);
    h2.copy_from_slice(&sig[128..192]);

    let ch1 = derive_ch1(&h1);
    let hidden = derive_ch2(&h2);

    let mut h_coms = Vec::with_capacity(ZKP_ROUNDS * 64);
    let mut broadcast_flat = Vec::with_capacity(ZKP_ROUNDS * ZKP_CHECKS * 4);
    let mut view_hashes = Vec::with_capacity(ZKP_ROUNDS * 64);

    let mut tape = vec![0u8; ZKP_TAPE_BYTES];
    let mut com_buf = Vec::with_capacity(ZKP_PARTIES * 64);
    let mut view_buf = vec![0u8; ZKP_PARTIES * VIEW_ENTRY_BYTES];

    let mut pos = 192usize;
    for r in 0..ZKP_ROUNDS {
        let path_len = ZKP_GGM_DEPTH * 64;
        let path = &sig[pos..pos + path_len];
        pos += path_len;
        let com_hidden = &sig[pos..pos + 64];
        pos += 64;
        let delta_w = &sig[pos..pos + ZKP_WITNESS_BYTES];
        pos += ZKP_WITNESS_BYTES;
        let dc_bytes = &sig[pos..pos + ZKP_CHECKS * 2];
        let mut dcs = [0u16; ZKP_CHECKS];
        for c in 0..ZKP_CHECKS {
            dcs[c] = u16::from_le_bytes([dc_bytes[2 * c], dc_bytes[2 * c + 1]]);
        }
        pos += ZKP_CHECKS * 2;

        let mut alpha = [0u16; ZKP_CHECKS];
        let mut beta = [0u16; ZKP_CHECKS];
        broadcast_flat.extend_from_slice(&sig[pos..pos + ZKP_CHECKS * 4]);
        for c in 0..ZKP_CHECKS {
            alpha[c] = u16::from_le_bytes([sig[pos + 4 * c], sig[pos + 4 * c + 1]]);
            beta[c] = u16::from_le_bytes([sig[pos + 4 * c + 2], sig[pos + 4 * c + 3]]);
        }
        pos += ZKP_CHECKS * 4;

        let i_star = hidden[r];
        let leaves = ggm_reconstruct_leaves(&salt, r as u32, i_star, path);

        let rc = ch1[r];
        let prep1 = prepare_eval(gf, &h_tilde, &pk.syndrome, rc.r1);
        let prep2 = prepare_eval(gf, &h_tilde, &pk.syndrome, rc.r2);

        let mut alpha_beta = [0u16; ZKP_CHECKS];
        let mut e_xpub = [0u16; ZKP_CHECKS];
        let mut q_pub_arr = [0u16; ZKP_CHECKS];
        for b in 0..ZKP_BLOCKS {
            alpha_beta[b] = gf.mul16(alpha[b], beta[b]);
            e_xpub[b] = gf.mul16(rc.e[b], prep1.x_pub[b]);
            q_pub_arr[b] = prep1.q_pub;

            let c2 = ZKP_BLOCKS + b;
            alpha_beta[c2] = gf.mul16(alpha[c2], beta[c2]);
            e_xpub[c2] = gf.mul16(rc.e[c2], prep2.x_pub[b]);
            q_pub_arr[c2] = prep2.q_pub;
        }

        let r_bytes = (r as u32).to_le_bytes();
        com_buf.clear();

        let mut xor_ta = alpha;
        let mut xor_tb = beta;
        let mut xor_tv = [0u16; ZKP_CHECKS];

        for j in 0..ZKP_PARTIES {
            if j == i_star {
                com_buf.extend_from_slice(com_hidden);
                continue;
            }
            let j_bytes = (j as u32).to_le_bytes();
            let com_j =
                bastion_tweak_512(b"BASTION-MPC-COM-v4", &salt, &r_bytes, &j_bytes, &leaves[j]);
            com_buf.extend_from_slice(&com_j);

            expand_party_tape(&salt, r as u32, j as u32, &leaves[j], &mut tape);
            if j == ZKP_PARTIES - 1 {
                for i in 0..ZKP_WITNESS_BYTES {
                    tape[i] ^= delta_w[i];
                }
            }
            let (x1_j, q1_j, p1_j) = eval_party_witness(gf, &prep1, &tape[..ZKP_WITNESS_BYTES]);
            let (x2_j, q2_j, p2_j) = eval_party_witness(gf, &prep2, &tape[..ZKP_WITNESS_BYTES]);

            let v_base = j * VIEW_ENTRY_BYTES;
            for c in 0..ZKP_CHECKS {
                let off = ZKP_WITNESS_BYTES + c * 6;
                let a_j = u16::from_le_bytes([tape[off], tape[off + 1]]);
                let b_j = u16::from_le_bytes([tape[off + 2], tape[off + 3]]);
                let mut c_j = u16::from_le_bytes([tape[off + 4], tape[off + 5]]);
                if j == ZKP_PARTIES - 1 {
                    c_j ^= dcs[c];
                }
                let (x_j, q_j, p_j) = if c < ZKP_BLOCKS {
                    (x1_j[c], q1_j[c], p1_j[c])
                } else {
                    let b = c - ZKP_BLOCKS;
                    (x2_j[b], q2_j[b], p2_j[b])
                };
                let mut ta = gf.mul16(rc.e[c], x_j) ^ a_j;
                let mut tb = q_j ^ b_j;
                let mut tv =
                    gf.mul16(rc.e[c], p_j) ^ gf.mul16(alpha[c], b_j) ^ gf.mul16(beta[c], a_j) ^ c_j;
                if j == 0 {
                    ta ^= e_xpub[c];
                    tb ^= q_pub_arr[c];
                    tv ^= alpha_beta[c];
                }
                xor_ta[c] ^= ta;
                xor_tb[c] ^= tb;
                xor_tv[c] ^= tv;

                let v_off = v_base + c * 6;
                view_buf[v_off..v_off + 2].copy_from_slice(&ta.to_le_bytes());
                view_buf[v_off + 2..v_off + 4].copy_from_slice(&tb.to_le_bytes());
                view_buf[v_off + 4..v_off + 6].copy_from_slice(&tv.to_le_bytes());
            }
        }

        let v_star = i_star * VIEW_ENTRY_BYTES;
        for c in 0..ZKP_CHECKS {
            let v_off = v_star + c * 6;
            view_buf[v_off..v_off + 2].copy_from_slice(&xor_ta[c].to_le_bytes());
            view_buf[v_off + 2..v_off + 4].copy_from_slice(&xor_tb[c].to_le_bytes());
            view_buf[v_off + 4..v_off + 6].copy_from_slice(&xor_tv[c].to_le_bytes());
        }

        let h_com_r = bastion_hash_512_chunks(
            b"BASTION-MPC-RCOM-v4",
            &[&salt, &r_bytes, &com_buf, delta_w, dc_bytes],
        );
        h_coms.extend_from_slice(&h_com_r);

        let vh = bastion_hash_512_chunks(b"BASTION-MPC-VIEW-v4", &[&salt, &r_bytes, &view_buf]);
        view_hashes.extend_from_slice(&vh);
    }

    let h1_check = bastion_hash_512_chunks(b"BASTION-MPC-CH1-v4", &[&pk_bytes, msg, &salt, &h_coms]);
    let h2_check = bastion_hash_512_chunks(
        b"BASTION-MPC-CH2-v4",
        &[&h1_check, &broadcast_flat, &view_hashes],
    );

    ct_eq(&h1, &h1_check) && ct_eq(&h2, &h2_check)
}
