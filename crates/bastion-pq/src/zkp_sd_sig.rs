use crate::ct::{ct_eq, zeroize_bytes};
use crate::hash::{bastion_hash_512_chunks, bastion_tweak_512, bastion_xof_chunks};
use std::sync::OnceLock;

pub const ZKP_N: usize = 1088;
pub const ZKP_M: usize = 544;
pub const ZKP_K: usize = ZKP_N - ZKP_M;
pub const ZKP_W: usize = 384;
pub const ZKP_GGM_DEPTH: usize = 10;
pub const ZKP_PARTIES: usize = 1 << ZKP_GGM_DEPTH;
pub const ZKP_ROUNDS: usize = 27;

pub const ZKP_PK_BYTES: usize = 64 + ZKP_M;
pub const ZKP_WITNESS_BYTES: usize = ZKP_K + ZKP_W * 2 + ZKP_W * 2;
pub const ZKP_TAPE_BYTES: usize = ZKP_WITNESS_BYTES + 12;
pub const ZKP_ROUND_BYTES: usize = ZKP_GGM_DEPTH * 64 + 64 + ZKP_WITNESS_BYTES + 12;
pub const ZKP_SIG_BYTES: usize = 192 + ZKP_ROUNDS * ZKP_ROUND_BYTES;

const GF8_POLY: u16 = 0x11D;
const GF16_EXT_C: u8 = 0x20;

struct Gf16Context {
    mul8: Vec<u8>,
    inv8: [u8; 256],
    weights: [u16; ZKP_N],
}

impl Gf16Context {
    fn build() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255 {
            exp[i] = x as u8;
            exp[i + 255] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= GF8_POLY;
            }
        }
        let mut mul8 = vec![0u8; 65536];
        let mut inv8 = [0u8; 256];
        for a in 1..256usize {
            inv8[a] = exp[255 - log[a] as usize];
            for b in 1..256usize {
                mul8[(a << 8) | b] = exp[log[a] as usize + log[b] as usize];
            }
        }
        let mut ctx = Self {
            mul8,
            inv8,
            weights: [0u16; ZKP_N],
        };
        for i in 0..ZKP_N {
            let ai = i as u16;
            let mut prod = 1u16;
            for j in 0..ZKP_N {
                if i != j {
                    prod = ctx.mul16(prod, ai ^ (j as u16));
                }
            }
            ctx.weights[i] = ctx.inv16(prod);
        }
        ctx
    }

    #[inline]
    fn mul8(&self, a: u8, b: u8) -> u8 {
        self.mul8[((a as usize) << 8) | (b as usize)]
    }

    #[inline]
    fn mul16(&self, a: u16, b: u16) -> u16 {
        let a0 = (a & 0xFF) as u8;
        let a1 = (a >> 8) as u8;
        let b0 = (b & 0xFF) as u8;
        let b1 = (b >> 8) as u8;
        let a1b1 = self.mul8(a1, b1);
        let c0 = self.mul8(a0, b0) ^ self.mul8(GF16_EXT_C, a1b1);
        let c1 = self.mul8(a0, b1) ^ self.mul8(a1, b0) ^ a1b1;
        (c0 as u16) | ((c1 as u16) << 8)
    }

    #[inline]
    fn mul16_by_f8(&self, a: u16, b: u8) -> u16 {
        let a0 = (a & 0xFF) as u8;
        let a1 = (a >> 8) as u8;
        (self.mul8(a0, b) as u16) | ((self.mul8(a1, b) as u16) << 8)
    }

    #[inline]
    fn inv16(&self, a: u16) -> u16 {
        let a0 = (a & 0xFF) as u8;
        let a1 = (a >> 8) as u8;
        let a01 = a0 ^ a1;
        let norm = self.mul8(a0, a01) ^ self.mul8(GF16_EXT_C, self.mul8(a1, a1));
        let ni = self.inv8[norm as usize];
        (self.mul8(a01, ni) as u16) | ((self.mul8(a1, ni) as u16) << 8)
    }
}

fn gf16_ctx() -> &'static Gf16Context {
    static CTX: OnceLock<Gf16Context> = OnceLock::new();
    CTX.get_or_init(Gf16Context::build)
}

fn expand_h_tilde(seed_h: &[u8; 64]) -> Vec<u8> {
    let mut mat = vec![0u8; ZKP_M * ZKP_K];
    bastion_xof_chunks(b"BASTION-ZKPSD-MAT-H-v2", &[seed_h], &mut mat);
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
    bastion_xof_chunks(b"BASTION-ZKPSD-SEC-v2", &[seed_s], &mut raw);
    let mut perm: [usize; ZKP_N] = core::array::from_fn(|i| i);
    let mut off = 0usize;
    for i in (1..ZKP_N).rev() {
        let r = u16::from_le_bytes([raw[off], raw[off + 1]]) as usize;
        off += 2;
        let j = r % (i + 1);
        perm.swap(i, j);
    }
    let mut s = [0u8; ZKP_N];
    for idx in 0..ZKP_W {
        let mut val = raw[off];
        off += 1;
        while val == 0 {
            val = raw[off];
            off += 1;
        }
        s[perm[idx]] = val;
    }
    zeroize_bytes(&mut raw);
    s
}

fn build_witness_polynomials(gf: &Gf16Context, s: &[u8; ZKP_N]) -> ([u16; ZKP_W], [u16; ZKP_W]) {
    let mut supp = Vec::with_capacity(ZKP_W);
    for i in 0..ZKP_N {
        if s[i] != 0 {
            supp.push(i);
        }
    }
    let mut q_full = [0u16; ZKP_W + 1];
    q_full[0] = 1;
    for (deg, &pos) in supp.iter().enumerate() {
        let a = pos as u16;
        for k in (0..=deg).rev() {
            let coeff = q_full[k];
            q_full[k + 1] ^= coeff;
            q_full[k] = gf.mul16(coeff, a);
        }
    }
    let mut q_low = [0u16; ZKP_W];
    q_low.copy_from_slice(&q_full[..ZKP_W]);

    let mut p_poly = [0u16; ZKP_W];
    let mut quot = [0u16; ZKP_W];
    for &pos in &supp {
        let a = pos as u16;
        let scale = gf.mul16_by_f8(gf.weights[pos], s[pos]);
        quot[ZKP_W - 1] = 1;
        for k in (0..ZKP_W - 1).rev() {
            quot[k] = q_full[k + 1] ^ gf.mul16(quot[k + 1], a);
        }
        for k in 0..ZKP_W {
            p_poly[k] ^= gf.mul16(scale, quot[k]);
        }
    }
    (q_low, p_poly)
}

fn pack_witness(s_info: &[u8; ZKP_K], q_poly: &[u16; ZKP_W], p_poly: &[u16; ZKP_W]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ZKP_WITNESS_BYTES);
    out.extend_from_slice(s_info);
    for &x in q_poly {
        out.extend_from_slice(&x.to_le_bytes());
    }
    for &x in p_poly {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

fn ggm_expand_tree(salt: &[u8; 64], round: u32, root: &[u8; 64]) -> Vec<[u8; 64]> {
    let mut nodes = vec![[0u8; 64]; 2 * ZKP_PARTIES];
    nodes[1] = *root;
    let r_bytes = round.to_le_bytes();
    for idx in 1..ZKP_PARTIES {
        let idx_bytes = (idx as u32).to_le_bytes();
        nodes[2 * idx] = bastion_tweak_512(
            b"BASTION-GGM-L-v2",
            salt,
            &r_bytes,
            &idx_bytes,
            &nodes[idx],
        );
        nodes[2 * idx + 1] = bastion_tweak_512(
            b"BASTION-GGM-R-v2",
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
                b"BASTION-GGM-L-v2",
                salt,
                &r_bytes,
                &idx_bytes,
                &nodes[node_idx],
            );
            nodes[2 * node_idx + 1] = bastion_tweak_512(
                b"BASTION-GGM-R-v2",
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
        b"BASTION-MPC-TAPE-v2",
        &[salt, &r_bytes, &p_bytes, seed],
        out,
    );
}

struct RoundEvalPrep {
    mu: [u16; ZKP_K],
    x_pub: u16,
    r_pows: [u16; ZKP_W],
    q_pub: u16,
}

fn prepare_eval(
    gf: &Gf16Context,
    h_tilde: &[u8],
    syndrome: &[u8; ZKP_M],
    r_pt: u16,
) -> RoundEvalPrep {
    let mut lam_syn = [0u16; ZKP_M];
    let mut x_pub = 0u16;
    for i in 0..ZKP_M {
        let lam = gf.mul16(gf.weights[i], gf.inv16(r_pt ^ (i as u16)));
        lam_syn[i] = lam;
        if syndrome[i] != 0 {
            x_pub ^= gf.mul16_by_f8(lam, syndrome[i]);
        }
    }
    let mut mu = [0u16; ZKP_K];
    for c in 0..ZKP_K {
        mu[c] = gf.mul16(
            gf.weights[ZKP_M + c],
            gf.inv16(r_pt ^ ((ZKP_M + c) as u16)),
        );
    }
    for row in 0..ZKP_M {
        let ls = lam_syn[row];
        let h_row = &h_tilde[row * ZKP_K..(row + 1) * ZKP_K];
        for c in 0..ZKP_K {
            let hc = h_row[c];
            if hc != 0 {
                mu[c] ^= gf.mul16_by_f8(ls, hc);
            }
        }
    }
    let mut r_pows = [0u16; ZKP_W];
    let mut cur = 1u16;
    for k in 0..ZKP_W {
        r_pows[k] = cur;
        cur = gf.mul16(cur, r_pt);
    }
    RoundEvalPrep {
        mu,
        x_pub,
        r_pows,
        q_pub: cur,
    }
}

fn eval_party_witness(
    gf: &Gf16Context,
    prep: &RoundEvalPrep,
    witness_bytes: &[u8],
) -> (u16, u16, u16) {
    let mut x = 0u16;
    for c in 0..ZKP_K {
        let v = witness_bytes[c];
        if v != 0 {
            x ^= gf.mul16_by_f8(prep.mu[c], v);
        }
    }
    let q_off = ZKP_K;
    let p_off = ZKP_K + ZKP_W * 2;
    let mut q = 0u16;
    let mut p = 0u16;
    for k in 0..ZKP_W {
        let qk = u16::from_le_bytes([
            witness_bytes[q_off + 2 * k],
            witness_bytes[q_off + 2 * k + 1],
        ]);
        let pk = u16::from_le_bytes([
            witness_bytes[p_off + 2 * k],
            witness_bytes[p_off + 2 * k + 1],
        ]);
        q ^= gf.mul16(qk, prep.r_pows[k]);
        p ^= gf.mul16(pk, prep.r_pows[k]);
    }
    (x, q, p)
}

fn derive_ch1(h1: &[u8; 64]) -> [(u16, u16, u16, u16); ZKP_ROUNDS] {
    let mut raw = [0u8; ZKP_ROUNDS * 16 + 256];
    bastion_xof_chunks(b"BASTION-MPC-CH1-EXPAND-v2", &[h1], &mut raw);
    let mut out = [(0u16, 0u16, 0u16, 0u16); ZKP_ROUNDS];
    let mut off = 0usize;
    let mut next_u16 = || -> u16 {
        let v = u16::from_le_bytes([raw[off], raw[off + 1]]);
        off += 2;
        v
    };
    for r in 0..ZKP_ROUNDS {
        let mut r1 = next_u16();
        while (r1 as usize) < ZKP_N {
            r1 = next_u16();
        }
        let mut r2 = next_u16();
        while (r2 as usize) < ZKP_N || r2 == r1 {
            r2 = next_u16();
        }
        let mut e1 = next_u16();
        while e1 == 0 {
            e1 = next_u16();
        }
        let mut e2 = next_u16();
        while e2 == 0 {
            e2 = next_u16();
        }
        out[r] = (r1, r2, e1, e2);
    }
    out
}

fn derive_ch2(h2: &[u8; 64]) -> [usize; ZKP_ROUNDS] {
    let mut raw = [0u8; ZKP_ROUNDS * 2];
    bastion_xof_chunks(b"BASTION-MPC-CH2-EXPAND-v2", &[h2], &mut raw);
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
    pub q_poly: [u16; ZKP_W],
    pub p_poly: [u16; ZKP_W],
    pub prf_key: [u8; 64],
    pub pk: ZkpSdPublicKey,
}

impl Drop for ZkpSdSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret_s);
        for x in &mut self.q_poly {
            unsafe {
                core::ptr::write_volatile(x, 0);
            }
        }
        for x in &mut self.p_poly {
            unsafe {
                core::ptr::write_volatile(x, 0);
            }
        }
        zeroize_bytes(&mut self.prf_key);
    }
}

pub fn keygen_from_seed(seed: [u8; 64]) -> (ZkpSdPublicKey, ZkpSdSecretKey) {
    let gf = gf16_ctx();
    let seed_h = bastion_hash_512_chunks(b"BASTION-ZKPSD-SEEDH-v2", &[&seed]);
    let seed_s = bastion_hash_512_chunks(b"BASTION-ZKPSD-SEEDS-v2", &[&seed]);
    let prf_key = bastion_hash_512_chunks(b"BASTION-ZKPSD-PRF-v2", &[&seed]);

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

    let salt = bastion_hash_512_chunks(b"BASTION-MPC-SALT-v2", &[&sk.prf_key, opt_rand, msg]);
    let master_root =
        bastion_hash_512_chunks(b"BASTION-MPC-ROOTS-v2", &[&sk.prf_key, &salt, msg]);

    let mut round_roots = [[0u8; 64]; ZKP_ROUNDS];
    let mut delta_ws = vec![vec![0u8; ZKP_WITNESS_BYTES]; ZKP_ROUNDS];
    let mut delta_cs = [[0u16; 2]; ZKP_ROUNDS];
    let mut round_ab = [[0u16; 4]; ZKP_ROUNDS];
    let mut h_coms = Vec::with_capacity(ZKP_ROUNDS * 64);

    let mut tape = vec![0u8; ZKP_TAPE_BYTES];
    let mut com_buf = Vec::with_capacity(ZKP_PARTIES * 64);

    for r in 0..ZKP_ROUNDS {
        let r_bytes = (r as u32).to_le_bytes();
        let root_r = bastion_hash_512_chunks(b"BASTION-MPC-RROOT-v2", &[&master_root, &r_bytes]);
        round_roots[r] = root_r;
        let nodes = ggm_expand_tree(&salt, r as u32, &root_r);
        let leaves = &nodes[ZKP_PARTIES..2 * ZKP_PARTIES];

        let mut sum_w = vec![0u8; ZKP_WITNESS_BYTES];
        let mut sum_a1 = 0u16;
        let mut sum_b1 = 0u16;
        let mut sum_c1 = 0u16;
        let mut sum_a2 = 0u16;
        let mut sum_b2 = 0u16;
        let mut sum_c2 = 0u16;
        com_buf.clear();

        for j in 0..ZKP_PARTIES {
            let j_bytes = (j as u32).to_le_bytes();
            let com_j = bastion_tweak_512(b"BASTION-MPC-COM-v2", &salt, &r_bytes, &j_bytes, &leaves[j]);
            com_buf.extend_from_slice(&com_j);
            expand_party_tape(&salt, r as u32, j as u32, &leaves[j], &mut tape);
            for i in 0..ZKP_WITNESS_BYTES {
                sum_w[i] ^= tape[i];
            }
            let off = ZKP_WITNESS_BYTES;
            sum_a1 ^= u16::from_le_bytes([tape[off], tape[off + 1]]);
            sum_b1 ^= u16::from_le_bytes([tape[off + 2], tape[off + 3]]);
            sum_c1 ^= u16::from_le_bytes([tape[off + 4], tape[off + 5]]);
            sum_a2 ^= u16::from_le_bytes([tape[off + 6], tape[off + 7]]);
            sum_b2 ^= u16::from_le_bytes([tape[off + 8], tape[off + 9]]);
            sum_c2 ^= u16::from_le_bytes([tape[off + 10], tape[off + 11]]);
        }

        for i in 0..ZKP_WITNESS_BYTES {
            delta_ws[r][i] = witness[i] ^ sum_w[i];
        }
        let dc1 = gf.mul16(sum_a1, sum_b1) ^ sum_c1;
        let dc2 = gf.mul16(sum_a2, sum_b2) ^ sum_c2;
        delta_cs[r] = [dc1, dc2];
        round_ab[r] = [sum_a1, sum_b1, sum_a2, sum_b2];

        let dc_bytes = [
            dc1.to_le_bytes()[0],
            dc1.to_le_bytes()[1],
            dc2.to_le_bytes()[0],
            dc2.to_le_bytes()[1],
        ];
        let h_com_r = bastion_hash_512_chunks(
            b"BASTION-MPC-RCOM-v2",
            &[&salt, &r_bytes, &com_buf, &delta_ws[r], &dc_bytes],
        );
        h_coms.extend_from_slice(&h_com_r);
    }

    let h1 = bastion_hash_512_chunks(b"BASTION-MPC-CH1-v2", &[&pk_bytes, msg, &salt, &h_coms]);
    let ch1 = derive_ch1(&h1);

    let mut broadcast_ab = [[0u16; 4]; ZKP_ROUNDS];
    let mut broadcast_flat = Vec::with_capacity(ZKP_ROUNDS * 8);
    let mut view_hashes = Vec::with_capacity(ZKP_ROUNDS * 64);
    let mut view_buf = Vec::with_capacity(ZKP_PARTIES * 12);

    for r in 0..ZKP_ROUNDS {
        let (r1, r2, e1, e2) = ch1[r];
        let prep1 = prepare_eval(gf, &h_tilde, &sk.pk.syndrome, r1);
        let prep2 = prepare_eval(gf, &h_tilde, &sk.pk.syndrome, r2);

        let (x1_lin, q1_lin, _) = eval_party_witness(gf, &prep1, &witness);
        let (x2_lin, q2_lin, _) = eval_party_witness(gf, &prep2, &witness);
        let x1 = x1_lin ^ prep1.x_pub;
        let q1 = q1_lin ^ prep1.q_pub;
        let x2 = x2_lin ^ prep2.x_pub;
        let q2 = q2_lin ^ prep2.q_pub;

        let alpha1 = gf.mul16(e1, x1) ^ round_ab[r][0];
        let beta1 = q1 ^ round_ab[r][1];
        let alpha2 = gf.mul16(e2, x2) ^ round_ab[r][2];
        let beta2 = q2 ^ round_ab[r][3];
        broadcast_ab[r] = [alpha1, beta1, alpha2, beta2];
        for &val in &broadcast_ab[r] {
            broadcast_flat.extend_from_slice(&val.to_le_bytes());
        }

        let nodes = ggm_expand_tree(&salt, r as u32, &round_roots[r]);
        let leaves = &nodes[ZKP_PARTIES..2 * ZKP_PARTIES];
        view_buf.clear();

        let alpha1_beta1 = gf.mul16(alpha1, beta1);
        let alpha2_beta2 = gf.mul16(alpha2, beta2);
        let e1_xpub1 = gf.mul16(e1, prep1.x_pub);
        let e2_xpub2 = gf.mul16(e2, prep2.x_pub);

        for j in 0..ZKP_PARTIES {
            expand_party_tape(&salt, r as u32, j as u32, &leaves[j], &mut tape);
            if j == ZKP_PARTIES - 1 {
                for i in 0..ZKP_WITNESS_BYTES {
                    tape[i] ^= delta_ws[r][i];
                }
            }
            let off = ZKP_WITNESS_BYTES;
            let a1_j = u16::from_le_bytes([tape[off], tape[off + 1]]);
            let b1_j = u16::from_le_bytes([tape[off + 2], tape[off + 3]]);
            let mut c1_j = u16::from_le_bytes([tape[off + 4], tape[off + 5]]);
            let a2_j = u16::from_le_bytes([tape[off + 6], tape[off + 7]]);
            let b2_j = u16::from_le_bytes([tape[off + 8], tape[off + 9]]);
            let mut c2_j = u16::from_le_bytes([tape[off + 10], tape[off + 11]]);
            if j == ZKP_PARTIES - 1 {
                c1_j ^= delta_cs[r][0];
                c2_j ^= delta_cs[r][1];
            }

            let (x1_j, q1_j, p1_j) = eval_party_witness(gf, &prep1, &tape[..ZKP_WITNESS_BYTES]);
            let (x2_j, q2_j, p2_j) = eval_party_witness(gf, &prep2, &tape[..ZKP_WITNESS_BYTES]);

            let mut ta1 = gf.mul16(e1, x1_j) ^ a1_j;
            let mut tb1 = q1_j ^ b1_j;
            let mut v1 = gf.mul16(e1, p1_j) ^ gf.mul16(alpha1, b1_j) ^ gf.mul16(beta1, a1_j) ^ c1_j;

            let mut ta2 = gf.mul16(e2, x2_j) ^ a2_j;
            let mut tb2 = q2_j ^ b2_j;
            let mut v2 = gf.mul16(e2, p2_j) ^ gf.mul16(alpha2, b2_j) ^ gf.mul16(beta2, a2_j) ^ c2_j;

            if j == 0 {
                ta1 ^= e1_xpub1;
                tb1 ^= prep1.q_pub;
                v1 ^= alpha1_beta1;
                ta2 ^= e2_xpub2;
                tb2 ^= prep2.q_pub;
                v2 ^= alpha2_beta2;
            }

            view_buf.extend_from_slice(&ta1.to_le_bytes());
            view_buf.extend_from_slice(&tb1.to_le_bytes());
            view_buf.extend_from_slice(&v1.to_le_bytes());
            view_buf.extend_from_slice(&ta2.to_le_bytes());
            view_buf.extend_from_slice(&tb2.to_le_bytes());
            view_buf.extend_from_slice(&v2.to_le_bytes());
        }

        let r_bytes = (r as u32).to_le_bytes();
        let vh = bastion_hash_512_chunks(b"BASTION-MPC-VIEW-v2", &[&salt, &r_bytes, &view_buf]);
        view_hashes.extend_from_slice(&vh);
    }

    let h2 = bastion_hash_512_chunks(
        b"BASTION-MPC-CH2-v2",
        &[&h1, &broadcast_flat, &view_hashes],
    );
    let hidden = derive_ch2(&h2);

    let mut sig = Vec::with_capacity(ZKP_SIG_BYTES);
    sig.extend_from_slice(&salt);
    sig.extend_from_slice(&h1);
    sig.extend_from_slice(&h2);

    for r in 0..ZKP_ROUNDS {
        let nodes = ggm_expand_tree(&salt, r as u32, &round_roots[r]);
        let i_star = hidden[r];
        let path = ggm_open_path(&nodes, i_star);
        let r_bytes = (r as u32).to_le_bytes();
        let j_bytes = (i_star as u32).to_le_bytes();
        let com_hidden = bastion_tweak_512(
            b"BASTION-MPC-COM-v2",
            &salt,
            &r_bytes,
            &j_bytes,
            &nodes[ZKP_PARTIES + i_star],
        );
        sig.extend_from_slice(&path);
        sig.extend_from_slice(&com_hidden);
        sig.extend_from_slice(&delta_ws[r]);
        sig.extend_from_slice(&delta_cs[r][0].to_le_bytes());
        sig.extend_from_slice(&delta_cs[r][1].to_le_bytes());
        for &val in &broadcast_ab[r] {
            sig.extend_from_slice(&val.to_le_bytes());
        }
    }

    zeroize_bytes(&mut witness);
    zeroize_bytes(&mut tape);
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
    let mut broadcast_flat = Vec::with_capacity(ZKP_ROUNDS * 8);
    let mut view_hashes = Vec::with_capacity(ZKP_ROUNDS * 64);

    let mut tape = vec![0u8; ZKP_TAPE_BYTES];
    let mut com_buf = Vec::with_capacity(ZKP_PARTIES * 64);
    let mut view_buf = vec![0u8; ZKP_PARTIES * 12];

    let mut pos = 192usize;
    for r in 0..ZKP_ROUNDS {
        let path_len = ZKP_GGM_DEPTH * 64;
        let path = &sig[pos..pos + path_len];
        pos += path_len;
        let com_hidden = &sig[pos..pos + 64];
        pos += 64;
        let delta_w = &sig[pos..pos + ZKP_WITNESS_BYTES];
        pos += ZKP_WITNESS_BYTES;
        let dc_bytes = &sig[pos..pos + 4];
        let dc1 = u16::from_le_bytes([sig[pos], sig[pos + 1]]);
        let dc2 = u16::from_le_bytes([sig[pos + 2], sig[pos + 3]]);
        pos += 4;
        let alpha1 = u16::from_le_bytes([sig[pos], sig[pos + 1]]);
        let beta1 = u16::from_le_bytes([sig[pos + 2], sig[pos + 3]]);
        let alpha2 = u16::from_le_bytes([sig[pos + 4], sig[pos + 5]]);
        let beta2 = u16::from_le_bytes([sig[pos + 6], sig[pos + 7]]);
        broadcast_flat.extend_from_slice(&sig[pos..pos + 8]);
        pos += 8;

        let i_star = hidden[r];
        let leaves = ggm_reconstruct_leaves(&salt, r as u32, i_star, path);

        let (r1, r2, e1, e2) = ch1[r];
        let prep1 = prepare_eval(gf, &h_tilde, &pk.syndrome, r1);
        let prep2 = prepare_eval(gf, &h_tilde, &pk.syndrome, r2);

        let alpha1_beta1 = gf.mul16(alpha1, beta1);
        let alpha2_beta2 = gf.mul16(alpha2, beta2);
        let e1_xpub1 = gf.mul16(e1, prep1.x_pub);
        let e2_xpub2 = gf.mul16(e2, prep2.x_pub);

        let r_bytes = (r as u32).to_le_bytes();
        com_buf.clear();

        let mut xor_ta1 = alpha1;
        let mut xor_tb1 = beta1;
        let mut xor_v1 = 0u16;
        let mut xor_ta2 = alpha2;
        let mut xor_tb2 = beta2;
        let mut xor_v2 = 0u16;

        for j in 0..ZKP_PARTIES {
            if j == i_star {
                com_buf.extend_from_slice(com_hidden);
                continue;
            }
            let j_bytes = (j as u32).to_le_bytes();
            let com_j = bastion_tweak_512(b"BASTION-MPC-COM-v2", &salt, &r_bytes, &j_bytes, &leaves[j]);
            com_buf.extend_from_slice(&com_j);

            expand_party_tape(&salt, r as u32, j as u32, &leaves[j], &mut tape);
            if j == ZKP_PARTIES - 1 {
                for i in 0..ZKP_WITNESS_BYTES {
                    tape[i] ^= delta_w[i];
                }
            }
            let off = ZKP_WITNESS_BYTES;
            let a1_j = u16::from_le_bytes([tape[off], tape[off + 1]]);
            let b1_j = u16::from_le_bytes([tape[off + 2], tape[off + 3]]);
            let mut c1_j = u16::from_le_bytes([tape[off + 4], tape[off + 5]]);
            let a2_j = u16::from_le_bytes([tape[off + 6], tape[off + 7]]);
            let b2_j = u16::from_le_bytes([tape[off + 8], tape[off + 9]]);
            let mut c2_j = u16::from_le_bytes([tape[off + 10], tape[off + 11]]);
            if j == ZKP_PARTIES - 1 {
                c1_j ^= dc1;
                c2_j ^= dc2;
            }

            let (x1_j, q1_j, p1_j) = eval_party_witness(gf, &prep1, &tape[..ZKP_WITNESS_BYTES]);
            let (x2_j, q2_j, p2_j) = eval_party_witness(gf, &prep2, &tape[..ZKP_WITNESS_BYTES]);

            let mut ta1 = gf.mul16(e1, x1_j) ^ a1_j;
            let mut tb1 = q1_j ^ b1_j;
            let mut v1 = gf.mul16(e1, p1_j) ^ gf.mul16(alpha1, b1_j) ^ gf.mul16(beta1, a1_j) ^ c1_j;

            let mut ta2 = gf.mul16(e2, x2_j) ^ a2_j;
            let mut tb2 = q2_j ^ b2_j;
            let mut v2 = gf.mul16(e2, p2_j) ^ gf.mul16(alpha2, b2_j) ^ gf.mul16(beta2, a2_j) ^ c2_j;

            if j == 0 {
                ta1 ^= e1_xpub1;
                tb1 ^= prep1.q_pub;
                v1 ^= alpha1_beta1;
                ta2 ^= e2_xpub2;
                tb2 ^= prep2.q_pub;
                v2 ^= alpha2_beta2;
            }

            xor_ta1 ^= ta1;
            xor_tb1 ^= tb1;
            xor_v1 ^= v1;
            xor_ta2 ^= ta2;
            xor_tb2 ^= tb2;
            xor_v2 ^= v2;

            let v_off = j * 12;
            view_buf[v_off..v_off + 2].copy_from_slice(&ta1.to_le_bytes());
            view_buf[v_off + 2..v_off + 4].copy_from_slice(&tb1.to_le_bytes());
            view_buf[v_off + 4..v_off + 6].copy_from_slice(&v1.to_le_bytes());
            view_buf[v_off + 6..v_off + 8].copy_from_slice(&ta2.to_le_bytes());
            view_buf[v_off + 8..v_off + 10].copy_from_slice(&tb2.to_le_bytes());
            view_buf[v_off + 10..v_off + 12].copy_from_slice(&v2.to_le_bytes());
        }

        let v_star = i_star * 12;
        view_buf[v_star..v_star + 2].copy_from_slice(&xor_ta1.to_le_bytes());
        view_buf[v_star + 2..v_star + 4].copy_from_slice(&xor_tb1.to_le_bytes());
        view_buf[v_star + 4..v_star + 6].copy_from_slice(&xor_v1.to_le_bytes());
        view_buf[v_star + 6..v_star + 8].copy_from_slice(&xor_ta2.to_le_bytes());
        view_buf[v_star + 8..v_star + 10].copy_from_slice(&xor_tb2.to_le_bytes());
        view_buf[v_star + 10..v_star + 12].copy_from_slice(&xor_v2.to_le_bytes());

        let h_com_r = bastion_hash_512_chunks(
            b"BASTION-MPC-RCOM-v2",
            &[&salt, &r_bytes, &com_buf, delta_w, dc_bytes],
        );
        h_coms.extend_from_slice(&h_com_r);

        let vh = bastion_hash_512_chunks(b"BASTION-MPC-VIEW-v2", &[&salt, &r_bytes, &view_buf]);
        view_hashes.extend_from_slice(&vh);
    }

    let h1_check = bastion_hash_512_chunks(b"BASTION-MPC-CH1-v2", &[&pk_bytes, msg, &salt, &h_coms]);
    let h2_check = bastion_hash_512_chunks(
        b"BASTION-MPC-CH2-v2",
        &[&h1, &broadcast_flat, &view_hashes],
    );
    ct_eq(&h1, &h1_check) && ct_eq(&h2, &h2_check)
}
