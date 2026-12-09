use crate::ct::{ct_eq, gf256_mul_ct, zeroize_bytes};
use crate::hash::{bastion_hash_512_chunks, bastion_tweak_512, bastion_xof_chunks};
use std::sync::OnceLock;

pub const ZKP_BLOCKS: usize = 5;
pub const ZKP_BLOCK_N: usize = 212;
pub const ZKP_BLOCK_W: usize = 87;
pub const ZKP_N: usize = ZKP_BLOCKS * ZKP_BLOCK_N;
pub const ZKP_K: usize = 487;
pub const ZKP_M: usize = ZKP_N - ZKP_K;
pub const ZKP_W: usize = ZKP_BLOCKS * ZKP_BLOCK_W;
pub const ZKP_GGM_DEPTH: usize = 12;
pub const ZKP_PARTIES: usize = 1 << ZKP_GGM_DEPTH;
pub const ZKP_TREES: usize = 22;
pub const ZKP_DELTA_BITS: usize = ZKP_TREES * ZKP_GGM_DEPTH;
pub const F264_BYTES: usize = ZKP_DELTA_BITS / 8;

pub const ZKP_PK_BYTES: usize = 64 + ZKP_M;
pub const ZKP_WITNESS_BYTES: usize = ZKP_K + ZKP_W;
pub const ZKP_VOLE_BYTES: usize = ZKP_WITNESS_BYTES + F264_BYTES;
pub const ZKP_SIG_BYTES: usize = 192
    + F264_BYTES
    + ZKP_WITNESS_BYTES
    + (ZKP_TREES - 1) * ZKP_VOLE_BYTES
    + ZKP_TREES * (ZKP_GGM_DEPTH * 64 + 64);

type F264 = [u8; F264_BYTES];

struct EvalPowers {
    pows: [[u8; ZKP_BLOCK_W + 1]; ZKP_BLOCK_N],
}

impl EvalPowers {
    fn build() -> Self {
        let mut pows = [[0u8; ZKP_BLOCK_W + 1]; ZKP_BLOCK_N];
        for j in 0..ZKP_BLOCK_N {
            let a = j as u8;
            let mut cur = 1u8;
            for k in 0..=ZKP_BLOCK_W {
                pows[j][k] = cur;
                cur = gf256_mul_ct(cur, a);
            }
        }
        Self { pows }
    }
}

fn eval_powers() -> &'static EvalPowers {
    static CTX: OnceLock<EvalPowers> = OnceLock::new();
    CTX.get_or_init(EvalPowers::build)
}

#[inline]
fn f264_xor_inplace(dst: &mut F264, src: &F264) {
    for i in 0..F264_BYTES {
        dst[i] ^= src[i];
    }
}

#[inline]
fn f264_xor_mul_f8(dst: &mut F264, src: &F264, scalar: u8) {
    for i in 0..F264_BYTES {
        dst[i] ^= gf256_mul_ct(src[i], scalar);
    }
}

#[inline]
fn f264_mul_f8(src: &F264, scalar: u8) -> F264 {
    let mut out = [0u8; F264_BYTES];
    for i in 0..F264_BYTES {
        out[i] = gf256_mul_ct(src[i], scalar);
    }
    out
}

#[inline]
fn gf256_xtime(a: u8) -> u8 {
    let hi = (a >> 7) & 1;
    let mask = 0u8.wrapping_sub(hi);
    (a << 1) ^ (0x1D & mask)
}

fn f264_mul(a: &F264, b: &F264) -> F264 {
    let mut prod = [0u8; 2 * F264_BYTES - 1];
    for i in 0..F264_BYTES {
        let ai = a[i];
        for j in 0..F264_BYTES {
            prod[i + j] ^= gf256_mul_ct(ai, b[j]);
        }
    }
    for i in (F264_BYTES..(2 * F264_BYTES - 1)).rev() {
        let v = prod[i];
        prod[i - F264_BYTES + 3] ^= v;
        prod[i - F264_BYTES] ^= gf256_xtime(v);
    }
    let mut out = [0u8; F264_BYTES];
    out.copy_from_slice(&prod[..F264_BYTES]);
    out
}

fn f264_mul_y(a: &F264) -> F264 {
    let top = a[F264_BYTES - 1];
    let mut out = [0u8; F264_BYTES];
    out[1..F264_BYTES].copy_from_slice(&a[..F264_BYTES - 1]);
    out[0] ^= gf256_xtime(top);
    out[3] ^= top;
    out
}

fn expand_h_tilde(seed_h: &[u8; 64]) -> Vec<u8> {
    let mut mat = vec![0u8; ZKP_M * ZKP_K];
    bastion_xof_chunks(b"BASTION-ZKPSD-MAT-H-v5", &[seed_h], &mut mat);
    mat
}

fn mat_mul_systematic(h_tilde: &[u8], v: &[u8; ZKP_N]) -> [u8; ZKP_M] {
    let mut out = [0u8; ZKP_M];
    out.copy_from_slice(&v[..ZKP_M]);
    for r in 0..ZKP_M {
        let row = &h_tilde[r * ZKP_K..(r + 1) * ZKP_K];
        let mut acc = out[r];
        for c in 0..ZKP_K {
            acc ^= gf256_mul_ct(row[c], v[ZKP_M + c]);
        }
        out[r] = acc;
    }
    out
}

fn sample_secret_vector(seed_s: &[u8; 64]) -> [u8; ZKP_N] {
    let mut raw = vec![0u8; ZKP_N * 4 + 2048];
    bastion_xof_chunks(b"BASTION-ZKPSD-SEC-v5", &[seed_s], &mut raw);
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

fn build_vanishing_polynomials(s: &[u8; ZKP_N]) -> [u8; ZKP_W] {
    let mut q_all = [0u8; ZKP_W];
    let mut supp = [0usize; ZKP_BLOCK_W];
    let mut q_full = [0u8; ZKP_BLOCK_W + 1];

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
                q_full[k] = gf256_mul_ct(coeff, a);
            }
        }
        let dst = b * ZKP_BLOCK_W;
        q_all[dst..dst + ZKP_BLOCK_W].copy_from_slice(&q_full[..ZKP_BLOCK_W]);
    }
    q_all
}

fn ggm_expand_tree(salt: &[u8; 64], tree: u32, root: &[u8; 64]) -> Vec<[u8; 64]> {
    let mut nodes = vec![[0u8; 64]; 2 * ZKP_PARTIES];
    nodes[1] = *root;
    let t_bytes = tree.to_le_bytes();
    for idx in 1..ZKP_PARTIES {
        let idx_bytes = (idx as u32).to_le_bytes();
        nodes[2 * idx] = bastion_tweak_512(
            b"BASTION-VOLE-GGML-v5",
            salt,
            &t_bytes,
            &idx_bytes,
            &nodes[idx],
        );
        nodes[2 * idx + 1] = bastion_tweak_512(
            b"BASTION-VOLE-GGMR-v5",
            salt,
            &t_bytes,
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
    tree: u32,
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
    let t_bytes = tree.to_le_bytes();
    for node_idx in 1..ZKP_PARTIES {
        if known[node_idx] {
            let idx_bytes = (node_idx as u32).to_le_bytes();
            nodes[2 * node_idx] = bastion_tweak_512(
                b"BASTION-VOLE-GGML-v5",
                salt,
                &t_bytes,
                &idx_bytes,
                &nodes[node_idx],
            );
            nodes[2 * node_idx + 1] = bastion_tweak_512(
                b"BASTION-VOLE-GGMR-v5",
                salt,
                &t_bytes,
                &idx_bytes,
                &nodes[node_idx],
            );
            known[2 * node_idx] = true;
            known[2 * node_idx + 1] = true;
        }
    }
    nodes[ZKP_PARTIES..2 * ZKP_PARTIES].to_vec()
}

fn expand_leaf_tape(salt: &[u8; 64], tree: u32, leaf: u32, seed: &[u8; 64], out: &mut [u8]) {
    let t_bytes = tree.to_le_bytes();
    let l_bytes = leaf.to_le_bytes();
    bastion_xof_chunks(
        b"BASTION-VOLE-TAPE-v5",
        &[salt, &t_bytes, &l_bytes, seed],
        out,
    );
}

fn derive_quicksilver_challenges(h1: &[u8; 64]) -> Vec<F264> {
    let mut raw = vec![0u8; ZKP_N * F264_BYTES];
    bastion_xof_chunks(b"BASTION-VOLE-QS-CH-v5", &[h1], &mut raw);
    let mut out = vec![[0u8; F264_BYTES]; ZKP_N];
    for i in 0..ZKP_N {
        out[i].copy_from_slice(&raw[i * F264_BYTES..(i + 1) * F264_BYTES]);
    }
    out
}

fn derive_delta(h2: &[u8; 64]) -> ([usize; ZKP_TREES], F264) {
    let mut raw = [0u8; F264_BYTES];
    bastion_xof_chunks(b"BASTION-VOLE-DELTA-v5", &[h2], &mut raw);
    if raw.iter().all(|&b| b == 0) {
        raw[0] = 1;
    }
    let mut indices = [0usize; ZKP_TREES];
    for t in 0..ZKP_TREES {
        let mut val = 0usize;
        for b in 0..ZKP_GGM_DEPTH {
            let p = t * ZKP_GGM_DEPTH + b;
            let bit = ((raw[p >> 3] >> (p & 7)) & 1) as usize;
            val |= bit << b;
        }
        indices[t] = val;
    }
    (indices, raw)
}

fn combine_vole_columns_to_f264(cols: &[Vec<u8>]) -> Vec<F264> {
    let mut out = vec![[0u8; F264_BYTES]; ZKP_VOLE_BYTES];
    for p in 0..ZKP_DELTA_BITS {
        let byte_idx = p >> 3;
        let basis_f8 = 1u8 << (p & 7);
        let col = &cols[p];
        for i in 0..ZKP_VOLE_BYTES {
            out[i][byte_idx] ^= gf256_mul_ct(basis_f8, col[i]);
        }
    }
    out
}

fn horner_combine_mask(tags: &[F264]) -> F264 {
    let mut acc = [0u8; F264_BYTES];
    for m in (0..F264_BYTES).rev() {
        acc = f264_mul_y(&acc);
        f264_xor_inplace(&mut acc, &tags[m]);
    }
    acc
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
    pub prf_key: [u8; 64],
    pub pk: ZkpSdPublicKey,
}

impl Drop for ZkpSdSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret_s);
        zeroize_bytes(&mut self.q_poly);
        zeroize_bytes(&mut self.prf_key);
    }
}

pub fn keygen_from_seed(seed: [u8; 64]) -> (ZkpSdPublicKey, ZkpSdSecretKey) {
    let seed_h = bastion_hash_512_chunks(b"BASTION-ZKPSD-SEEDH-v5", &[&seed]);
    let seed_s = bastion_hash_512_chunks(b"BASTION-ZKPSD-SEEDS-v5", &[&seed]);
    let prf_key = bastion_hash_512_chunks(b"BASTION-ZKPSD-PRF-v5", &[&seed]);

    let h_tilde = expand_h_tilde(&seed_h);
    let secret_s = sample_secret_vector(&seed_s);
    let syndrome = mat_mul_systematic(&h_tilde, &secret_s);
    let q_poly = build_vanishing_polynomials(&secret_s);

    let pk = ZkpSdPublicKey { seed_h, syndrome };
    let sk = ZkpSdSecretKey {
        secret_s,
        q_poly,
        prf_key,
        pk: pk.clone(),
    };
    (pk, sk)
}

pub fn sign_hedged(sk: &ZkpSdSecretKey, msg: &[u8], opt_rand: &[u8; 64]) -> Vec<u8> {
    let ep = eval_powers();
    let h_tilde = expand_h_tilde(&sk.pk.seed_h);
    let pk_bytes = sk.pk.to_bytes();

    let mut witness = vec![0u8; ZKP_WITNESS_BYTES];
    witness[..ZKP_K].copy_from_slice(&sk.secret_s[ZKP_M..]);
    witness[ZKP_K..].copy_from_slice(&sk.q_poly);

    let salt = bastion_hash_512_chunks(b"BASTION-VOLE-SALT-v5", &[&sk.prf_key, opt_rand, msg]);
    let master_root =
        bastion_hash_512_chunks(b"BASTION-VOLE-ROOTS-v5", &[&sk.prf_key, &salt, msg]);

    let mut tree_nodes: Vec<Vec<[u8; 64]>> = vec![Vec::new(); ZKP_TREES];
    let mut tree_us: Vec<Vec<u8>> = vec![Vec::new(); ZKP_TREES];
    let mut tree_com_bufs: Vec<Vec<u8>> = vec![Vec::new(); ZKP_TREES];
    let mut v_cols = vec![vec![0u8; ZKP_VOLE_BYTES]; ZKP_DELTA_BITS];

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(ZKP_TREES);
    let trees_per_thread = (ZKP_TREES + threads - 1) / threads;

    std::thread::scope(|s| {
        let salt_ref = &salt;
        let master_ref = &master_root;
        for (chunk_idx, (((nodes_chunk, us_chunk), com_chunk), vcols_chunk)) in tree_nodes
            .chunks_mut(trees_per_thread)
            .zip(tree_us.chunks_mut(trees_per_thread))
            .zip(tree_com_bufs.chunks_mut(trees_per_thread))
            .zip(v_cols.chunks_mut(trees_per_thread * ZKP_GGM_DEPTH))
            .enumerate()
        {
            let start_t = chunk_idx * trees_per_thread;
            s.spawn(move || {
                let mut tape = vec![0u8; ZKP_VOLE_BYTES];
                for local in 0..nodes_chunk.len() {
                    let t = start_t + local;
                    let t_bytes = (t as u32).to_le_bytes();
                    let root_t =
                        bastion_hash_512_chunks(b"BASTION-VOLE-TROOT-v5", &[master_ref, &t_bytes]);
                    let nodes = ggm_expand_tree(salt_ref, t as u32, &root_t);
                    let leaves = &nodes[ZKP_PARTIES..2 * ZKP_PARTIES];

                    let mut u_t = vec![0u8; ZKP_VOLE_BYTES];
                    let mut com_buf = Vec::with_capacity(ZKP_PARTIES * 64);

                    for j in 0..ZKP_PARTIES {
                        let j_bytes = (j as u32).to_le_bytes();
                        let com_j = bastion_tweak_512(
                            b"BASTION-VOLE-COM-v5",
                            salt_ref,
                            &t_bytes,
                            &j_bytes,
                            &leaves[j],
                        );
                        com_buf.extend_from_slice(&com_j);
                        expand_leaf_tape(salt_ref, t as u32, j as u32, &leaves[j], &mut tape);
                        for i in 0..ZKP_VOLE_BYTES {
                            u_t[i] ^= tape[i];
                        }
                        for b in 0..ZKP_GGM_DEPTH {
                            if ((j >> b) & 1) == 1 {
                                let col = &mut vcols_chunk[local * ZKP_GGM_DEPTH + b];
                                for i in 0..ZKP_VOLE_BYTES {
                                    col[i] ^= tape[i];
                                }
                            }
                        }
                    }
                    nodes_chunk[local] = nodes;
                    us_chunk[local] = u_t;
                    com_chunk[local] = com_buf;
                }
                zeroize_bytes(&mut tape);
            });
        }
    });

    let mut u0 = tree_us[0].clone();
    let mut d_witness = vec![0u8; ZKP_WITNESS_BYTES];
    for i in 0..ZKP_WITNESS_BYTES {
        d_witness[i] = witness[i] ^ u0[i];
    }
    let mut c_corrs: Vec<Vec<u8>> = Vec::with_capacity(ZKP_TREES - 1);
    let mut h_coms = Vec::with_capacity(ZKP_TREES * 64);
    let t0_bytes = 0u32.to_le_bytes();
    let h_com_0 = bastion_hash_512_chunks(
        b"BASTION-VOLE-RCOM-v5",
        &[&salt, &t0_bytes, &tree_com_bufs[0], &d_witness],
    );
    h_coms.extend_from_slice(&h_com_0);
    for t in 1..ZKP_TREES {
        let t_bytes = (t as u32).to_le_bytes();
        let mut c_t = vec![0u8; ZKP_VOLE_BYTES];
        for i in 0..ZKP_VOLE_BYTES {
            c_t[i] = u0[i] ^ tree_us[t][i];
        }
        let h_com_t = bastion_hash_512_chunks(
            b"BASTION-VOLE-RCOM-v5",
            &[&salt, &t_bytes, &tree_com_bufs[t], &c_t],
        );
        h_coms.extend_from_slice(&h_com_t);
        c_corrs.push(c_t);
    }
    for u in &mut tree_us {
        zeroize_bytes(u);
    }

    let h1 = bastion_hash_512_chunks(b"BASTION-VOLE-CH1-v5", &[&pk_bytes, msg, &salt, &h_coms]);
    let chis = derive_quicksilver_challenges(&h1);
    let m_tags = combine_vole_columns_to_f264(&v_cols);

    let mut a0_acc = [0u8; F264_BYTES];
    let mut a1_acc = [0u8; F264_BYTES];

    for i in 0..ZKP_N {
        let s_i = sk.secret_s[i];
        let mut m_si = [0u8; F264_BYTES];
        if i < ZKP_M {
            let h_row = &h_tilde[i * ZKP_K..(i + 1) * ZKP_K];
            for c in 0..ZKP_K {
                f264_xor_mul_f8(&mut m_si, &m_tags[c], h_row[c]);
            }
        } else {
            m_si = m_tags[i - ZKP_M];
        }

        let b = i / ZKP_BLOCK_N;
        let j = i % ZKP_BLOCK_N;
        let q_base = ZKP_K + b * ZKP_BLOCK_W;
        let pows = &ep.pows[j];
        let mut q_i = pows[ZKP_BLOCK_W];
        let mut m_qi = [0u8; F264_BYTES];
        for k in 0..ZKP_BLOCK_W {
            let pk_coeff = sk.q_poly[b * ZKP_BLOCK_W + k];
            let pwk = pows[k];
            q_i ^= gf256_mul_ct(pk_coeff, pwk);
            f264_xor_mul_f8(&mut m_qi, &m_tags[q_base + k], pwk);
        }

        let term0 = f264_mul(&m_si, &m_qi);
        let mut term1 = f264_mul_f8(&m_si, q_i);
        f264_xor_mul_f8(&mut term1, &m_qi, s_i);

        let w0 = f264_mul(&chis[i], &term0);
        let w1 = f264_mul(&chis[i], &term1);
        f264_xor_inplace(&mut a0_acc, &w0);
        f264_xor_inplace(&mut a1_acc, &w1);
    }

    let mut u_star = [0u8; F264_BYTES];
    u_star.copy_from_slice(&u0[ZKP_WITNESS_BYTES..ZKP_VOLE_BYTES]);
    let v_star = horner_combine_mask(&m_tags[ZKP_WITNESS_BYTES..ZKP_VOLE_BYTES]);

    let mut a1_tilde = a1_acc;
    f264_xor_inplace(&mut a1_tilde, &u_star);
    let mut a0_tilde = a0_acc;
    f264_xor_inplace(&mut a0_tilde, &v_star);

    let h2 = bastion_hash_512_chunks(b"BASTION-VOLE-CH2-v5", &[&h1, &a1_tilde, &a0_tilde]);
    let (deltas, _) = derive_delta(&h2);

    let mut sig = Vec::with_capacity(ZKP_SIG_BYTES);
    sig.extend_from_slice(&salt);
    sig.extend_from_slice(&h1);
    sig.extend_from_slice(&h2);
    sig.extend_from_slice(&a1_tilde);
    sig.extend_from_slice(&d_witness);
    for c_t in &c_corrs {
        sig.extend_from_slice(c_t);
    }
    for t in 0..ZKP_TREES {
        let d_t = deltas[t];
        let path = ggm_open_path(&tree_nodes[t], d_t);
        let t_bytes = (t as u32).to_le_bytes();
        let j_bytes = (d_t as u32).to_le_bytes();
        let com_hidden = bastion_tweak_512(
            b"BASTION-VOLE-COM-v5",
            &salt,
            &t_bytes,
            &j_bytes,
            &tree_nodes[t][ZKP_PARTIES + d_t],
        );
        sig.extend_from_slice(&path);
        sig.extend_from_slice(&com_hidden);
    }

    zeroize_bytes(&mut witness);
    zeroize_bytes(&mut u0);
    for nodes in &mut tree_nodes {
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
    let ep = eval_powers();
    let h_tilde = expand_h_tilde(&pk.seed_h);
    let pk_bytes = pk.to_bytes();

    let mut salt = [0u8; 64];
    let mut h1 = [0u8; 64];
    let mut h2 = [0u8; 64];
    let mut a1_tilde = [0u8; F264_BYTES];
    salt.copy_from_slice(&sig[0..64]);
    h1.copy_from_slice(&sig[64..128]);
    h2.copy_from_slice(&sig[128..192]);
    a1_tilde.copy_from_slice(&sig[192..192 + F264_BYTES]);

    let mut pos = 192 + F264_BYTES;
    let d_witness = &sig[pos..pos + ZKP_WITNESS_BYTES];
    pos += ZKP_WITNESS_BYTES;

    let mut c_slices: Vec<&[u8]> = Vec::with_capacity(ZKP_TREES - 1);
    for _ in 1..ZKP_TREES {
        c_slices.push(&sig[pos..pos + ZKP_VOLE_BYTES]);
        pos += ZKP_VOLE_BYTES;
    }

    let (deltas, delta_elem) = derive_delta(&h2);
    let chis = derive_quicksilver_challenges(&h1);

    let mut q_cols = vec![vec![0u8; ZKP_VOLE_BYTES]; ZKP_DELTA_BITS];
    let mut tree_h_coms = vec![[0u8; 64]; ZKP_TREES];

    let path_len = ZKP_GGM_DEPTH * 64;
    let tree_stride = path_len + 64;
    let trees_sig = &sig[pos..pos + ZKP_TREES * tree_stride];
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(ZKP_TREES);
    let trees_per_thread = (ZKP_TREES + threads - 1) / threads;

    std::thread::scope(|s| {
        let salt_ref = &salt;
        let deltas_ref = &deltas;
        let c_slices_ref = &c_slices;
        for (chunk_idx, (hcom_chunk, qcols_chunk)) in tree_h_coms
            .chunks_mut(trees_per_thread)
            .zip(q_cols.chunks_mut(trees_per_thread * ZKP_GGM_DEPTH))
            .enumerate()
        {
            let start_t = chunk_idx * trees_per_thread;
            s.spawn(move || {
                let mut tape = vec![0u8; ZKP_VOLE_BYTES];
                let mut com_buf = Vec::with_capacity(ZKP_PARTIES * 64);
                for local in 0..hcom_chunk.len() {
                    let t = start_t + local;
                    let off = t * tree_stride;
                    let path = &trees_sig[off..off + path_len];
                    let com_hidden = &trees_sig[off + path_len..off + tree_stride];

                    let d_t = deltas_ref[t];
                    let leaves = ggm_reconstruct_leaves(salt_ref, t as u32, d_t, path);
                    let t_bytes = (t as u32).to_le_bytes();
                    com_buf.clear();

                    for j in 0..ZKP_PARTIES {
                        if j == d_t {
                            com_buf.extend_from_slice(com_hidden);
                            continue;
                        }
                        let j_bytes = (j as u32).to_le_bytes();
                        let com_j = bastion_tweak_512(
                            b"BASTION-VOLE-COM-v5",
                            salt_ref,
                            &t_bytes,
                            &j_bytes,
                            &leaves[j],
                        );
                        com_buf.extend_from_slice(&com_j);
                        expand_leaf_tape(salt_ref, t as u32, j as u32, &leaves[j], &mut tape);
                        let mask = j ^ d_t;
                        for b in 0..ZKP_GGM_DEPTH {
                            if ((mask >> b) & 1) == 1 {
                                let col = &mut qcols_chunk[local * ZKP_GGM_DEPTH + b];
                                for i in 0..ZKP_VOLE_BYTES {
                                    col[i] ^= tape[i];
                                }
                            }
                        }
                    }

                    if t == 0 {
                        hcom_chunk[local] = bastion_hash_512_chunks(
                            b"BASTION-VOLE-RCOM-v5",
                            &[salt_ref, &t_bytes, &com_buf, d_witness],
                        );
                    } else {
                        let c_t = c_slices_ref[t - 1];
                        for b in 0..ZKP_GGM_DEPTH {
                            if ((d_t >> b) & 1) == 1 {
                                let col = &mut qcols_chunk[local * ZKP_GGM_DEPTH + b];
                                for i in 0..ZKP_VOLE_BYTES {
                                    col[i] ^= c_t[i];
                                }
                            }
                        }
                        hcom_chunk[local] = bastion_hash_512_chunks(
                            b"BASTION-VOLE-RCOM-v5",
                            &[salt_ref, &t_bytes, &com_buf, c_t],
                        );
                    }
                }
            });
        }
    });

    let mut h_coms = Vec::with_capacity(ZKP_TREES * 64);
    for hc in &tree_h_coms {
        h_coms.extend_from_slice(hc);
    }

    let h1_check = bastion_hash_512_chunks(b"BASTION-VOLE-CH1-v5", &[&pk_bytes, msg, &salt, &h_coms]);

    let mut k_tags = combine_vole_columns_to_f264(&q_cols);
    for i in 0..ZKP_WITNESS_BYTES {
        f264_xor_mul_f8(&mut k_tags[i], &delta_elem, d_witness[i]);
    }

    let mut b_acc = horner_combine_mask(&k_tags[ZKP_WITNESS_BYTES..ZKP_VOLE_BYTES]);

    for i in 0..ZKP_N {
        let mut k_si = [0u8; F264_BYTES];
        if i < ZKP_M {
            f264_xor_mul_f8(&mut k_si, &delta_elem, pk.syndrome[i]);
            let h_row = &h_tilde[i * ZKP_K..(i + 1) * ZKP_K];
            for c in 0..ZKP_K {
                f264_xor_mul_f8(&mut k_si, &k_tags[c], h_row[c]);
            }
        } else {
            k_si = k_tags[i - ZKP_M];
        }

        let b = i / ZKP_BLOCK_N;
        let j = i % ZKP_BLOCK_N;
        let q_base = ZKP_K + b * ZKP_BLOCK_W;
        let pows = &ep.pows[j];
        let mut k_qi = f264_mul_f8(&delta_elem, pows[ZKP_BLOCK_W]);
        for k in 0..ZKP_BLOCK_W {
            f264_xor_mul_f8(&mut k_qi, &k_tags[q_base + k], pows[k]);
        }

        let prod = f264_mul(&k_si, &k_qi);
        let term = f264_mul(&chis[i], &prod);
        f264_xor_inplace(&mut b_acc, &term);
    }

    let delta_a1 = f264_mul(&delta_elem, &a1_tilde);
    let mut a0_check = b_acc;
    f264_xor_inplace(&mut a0_check, &delta_a1);

    let h2_check = bastion_hash_512_chunks(b"BASTION-VOLE-CH2-v5", &[&h1_check, &a1_tilde, &a0_check]);

    ct_eq(&h1, &h1_check) && ct_eq(&h2, &h2_check)
}
