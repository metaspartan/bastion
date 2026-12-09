use crate::ct::{ct_eq, zeroize_bytes};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};

pub const ZKP_N: usize = 1088;
pub const ZKP_M: usize = 544;
pub const ZKP_K: usize = ZKP_N - ZKP_M;
pub const ZKP_W: usize = 384;
pub const ZKP_ROUNDS: usize = 272;
pub const ZKP_MASK_BYTES: usize = ZKP_N / 8;
pub const ZKP_SPARSE_VS_BYTES: usize = ZKP_MASK_BYTES + ZKP_W;

pub const ZKP_PK_BYTES: usize = 64 + ZKP_M;

fn pack_sparse_vs(v_s: &[u8; ZKP_N]) -> [u8; ZKP_SPARSE_VS_BYTES] {
    let mut out = [0u8; ZKP_SPARSE_VS_BYTES];
    let mut val_idx = ZKP_MASK_BYTES;
    for i in 0..ZKP_N {
        if v_s[i] != 0 {
            out[i / 8] |= 1u8 << (i % 8);
            out[val_idx] = v_s[i];
            val_idx += 1;
        }
    }
    out
}

fn unpack_sparse_vs(packed: &[u8]) -> Option<[u8; ZKP_N]> {
    if packed.len() != ZKP_SPARSE_VS_BYTES {
        return None;
    }
    let mut weight = 0usize;
    for i in 0..ZKP_MASK_BYTES {
        weight += packed[i].count_ones() as usize;
    }
    if weight != ZKP_W {
        return None;
    }
    let mut v_s = [0u8; ZKP_N];
    let mut val_idx = ZKP_MASK_BYTES;
    for i in 0..ZKP_N {
        if (packed[i / 8] >> (i % 8)) & 1 != 0 {
            let val = packed[val_idx];
            if val == 0 {
                return None;
            }
            v_s[i] = val;
            val_idx += 1;
        }
    }
    Some(v_s)
}

const GF_POLY: u16 = 0x11D;

struct Gf256 {
    mul: Vec<u8>,
    inv: [u8; 256],
}

impl Gf256 {
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255 {
            exp[i] = x as u8;
            exp[i + 255] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= GF_POLY;
            }
        }
        let mut mul = vec![0u8; 65536];
        let mut inv = [0u8; 256];
        for a in 1..256usize {
            inv[a] = exp[255 - log[a] as usize];
            for b in 1..256usize {
                mul[(a << 8) | b] = exp[log[a] as usize + log[b] as usize];
            }
        }
        Self { mul, inv }
    }

    #[inline]
    fn mul(&self, a: u8, b: u8) -> u8 {
        self.mul[((a as usize) << 8) | (b as usize)]
    }

    #[inline]
    fn inv(&self, a: u8) -> u8 {
        self.inv[a as usize]
    }
}

fn expand_h_tilde(seed_h: &[u8; 64]) -> Vec<u8> {
    let mut mat = vec![0u8; ZKP_M * ZKP_K];
    bastion_xof_chunks(b"BASTION-ZKPSD-MAT-H-v1", &[seed_h], &mut mat);
    mat
}

fn mat_mul_systematic(gf: &Gf256, h_tilde: &[u8], v: &[u8; ZKP_N]) -> [u8; ZKP_M] {
    let mut out = [0u8; ZKP_M];
    out.copy_from_slice(&v[..ZKP_M]);
    for r in 0..ZKP_M {
        let row = &h_tilde[r * ZKP_K..(r + 1) * ZKP_K];
        let mut acc = out[r];
        for c in 0..ZKP_K {
            let vc = v[ZKP_M + c];
            if vc != 0 {
                acc ^= gf.mul(row[c], vc);
            }
        }
        out[r] = acc;
    }
    out
}

fn hamming_weight_f256(v: &[u8]) -> usize {
    let mut w = 0usize;
    for &b in v {
        if b != 0 {
            w += 1;
        }
    }
    w
}

fn sample_secret_vector(seed_s: &[u8; 64]) -> [u8; ZKP_N] {
    let mut raw = vec![0u8; ZKP_N * 4 + 2048];
    bastion_xof_chunks(b"BASTION-ZKPSD-SEC-v1", &[seed_s], &mut raw);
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

fn expand_monomial(seed_m: &[u8; 64]) -> ([usize; ZKP_N], [u8; ZKP_N]) {
    let mut raw = vec![0u8; ZKP_N * 4 + 1024];
    bastion_xof_chunks(b"BASTION-ZKPSD-MONO-v1", &[seed_m], &mut raw);
    let mut perm: [usize; ZKP_N] = core::array::from_fn(|i| i);
    let mut off = 0usize;
    for i in (1..ZKP_N).rev() {
        let r = u16::from_le_bytes([raw[off], raw[off + 1]]) as usize;
        off += 2;
        let j = r % (i + 1);
        perm.swap(i, j);
    }
    let mut gamma = [0u8; ZKP_N];
    for i in 0..ZKP_N {
        let mut val = raw[off];
        off += 1;
        while val == 0 {
            val = raw[off];
            off += 1;
        }
        gamma[i] = val;
    }
    (perm, gamma)
}

fn apply_monomial(
    gf: &Gf256,
    perm: &[usize; ZKP_N],
    gamma: &[u8; ZKP_N],
    v: &[u8; ZKP_N],
) -> [u8; ZKP_N] {
    let mut out = [0u8; ZKP_N];
    for i in 0..ZKP_N {
        out[perm[i]] = gf.mul(gamma[i], v[i]);
    }
    out
}

fn unapply_monomial(
    gf: &Gf256,
    perm: &[usize; ZKP_N],
    gamma: &[u8; ZKP_N],
    v: &[u8; ZKP_N],
) -> [u8; ZKP_N] {
    let mut out = [0u8; ZKP_N];
    for i in 0..ZKP_N {
        out[i] = gf.mul(gf.inv(gamma[i]), v[perm[i]]);
    }
    out
}

fn derive_alphas(h1: &[u8; 64]) -> [u8; ZKP_ROUNDS] {
    let mut raw = [0u8; ZKP_ROUNDS * 4];
    bastion_xof_chunks(b"BASTION-ZKPSD-ALPHAS-v1", &[h1], &mut raw);
    let mut alphas = [0u8; ZKP_ROUNDS];
    let mut off = 0usize;
    for i in 0..ZKP_ROUNDS {
        let mut a = raw[off];
        off += 1;
        while a == 0 {
            a = raw[off];
            off += 1;
        }
        alphas[i] = a;
    }
    alphas
}

fn derive_bits(h2: &[u8; 64]) -> [u8; ZKP_ROUNDS] {
    let mut raw = [0u8; (ZKP_ROUNDS + 7) / 8];
    bastion_xof_chunks(b"BASTION-ZKPSD-BITS-v1", &[h2], &mut raw);
    let mut bits = [0u8; ZKP_ROUNDS];
    for i in 0..ZKP_ROUNDS {
        bits[i] = (raw[i / 8] >> (i % 8)) & 1;
    }
    bits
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
    pub prf_key: [u8; 64],
    pub pk: ZkpSdPublicKey,
}

impl Drop for ZkpSdSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret_s);
        zeroize_bytes(&mut self.prf_key);
    }
}

pub fn keygen_from_seed(seed: [u8; 64]) -> (ZkpSdPublicKey, ZkpSdSecretKey) {
    let gf = Gf256::new();
    let seed_h = bastion_hash_512_chunks(b"BASTION-ZKPSD-SEEDH-v1", &[&seed]);
    let seed_s = bastion_hash_512_chunks(b"BASTION-ZKPSD-SEEDS-v1", &[&seed]);
    let prf_key = bastion_hash_512_chunks(b"BASTION-ZKPSD-PRF-v1", &[&seed]);

    let h_tilde = expand_h_tilde(&seed_h);
    let secret_s = sample_secret_vector(&seed_s);
    let syndrome = mat_mul_systematic(&gf, &h_tilde, &secret_s);

    let pk = ZkpSdPublicKey { seed_h, syndrome };
    let sk = ZkpSdSecretKey {
        secret_s,
        prf_key,
        pk: pk.clone(),
    };
    (pk, sk)
}

pub fn sign_hedged(sk: &ZkpSdSecretKey, msg: &[u8], opt_rand: &[u8; 64]) -> Vec<u8> {
    let gf = Gf256::new();
    let h_tilde = expand_h_tilde(&sk.pk.seed_h);
    let pk_bytes = sk.pk.to_bytes();

    let salt = bastion_hash_512_chunks(b"BASTION-ZKPSD-SALT-v1", &[&sk.prf_key, opt_rand, msg]);
    let master_round =
        bastion_hash_512_chunks(b"BASTION-ZKPSD-ROUNDS-v1", &[&sk.prf_key, &salt, msg]);

    let mut seed_ms = vec![[0u8; 64]; ZKP_ROUNDS];
    let mut u_vecs = vec![[0u8; ZKP_N]; ZKP_ROUNDS];
    let mut perms = vec![[0usize; ZKP_N]; ZKP_ROUNDS];
    let mut gammas = vec![[0u8; ZKP_N]; ZKP_ROUNDS];
    let mut v_s_all = vec![[0u8; ZKP_N]; ZKP_ROUNDS];
    let mut c1_all = Vec::with_capacity(ZKP_ROUNDS * 64);
    let mut c2_all = Vec::with_capacity(ZKP_ROUNDS * 64);

    for r in 0..ZKP_ROUNDS {
        let r_bytes = (r as u32).to_le_bytes();
        let seed_m = bastion_hash_512_chunks(
            b"BASTION-ZKPSD-RSEEDM-v1",
            &[&master_round, &salt, &r_bytes],
        );
        let mut u = [0u8; ZKP_N];
        bastion_xof_chunks(
            b"BASTION-ZKPSD-RSEEDU-v1",
            &[&master_round, &salt, &r_bytes],
            &mut u,
        );
        let (perm, gamma) = expand_monomial(&seed_m);
        let hu = mat_mul_systematic(&gf, &h_tilde, &u);
        let v_u = apply_monomial(&gf, &perm, &gamma, &u);
        let v_s = apply_monomial(&gf, &perm, &gamma, &sk.secret_s);

        let c1 = bastion_hash_512_chunks(b"BASTION-ZKPSD-C1-v1", &[&salt, &r_bytes, &seed_m, &hu]);
        let c2 =
            bastion_hash_512_chunks(b"BASTION-ZKPSD-C2-v1", &[&salt, &r_bytes, &v_u, &v_s]);

        seed_ms[r] = seed_m;
        u_vecs[r] = u;
        perms[r] = perm;
        gammas[r] = gamma;
        v_s_all[r] = v_s;
        c1_all.extend_from_slice(&c1);
        c2_all.extend_from_slice(&c2);
    }

    let h1 = bastion_hash_512_chunks(
        b"BASTION-ZKPSD-CH1-v1",
        &[&pk_bytes, msg, &salt, &c1_all, &c2_all],
    );
    let alphas = derive_alphas(&h1);

    let mut betas_flat = Vec::with_capacity(ZKP_ROUNDS * ZKP_N);
    for r in 0..ZKP_ROUNDS {
        let alpha = alphas[r];
        let mut lin = [0u8; ZKP_N];
        for i in 0..ZKP_N {
            lin[i] = u_vecs[r][i] ^ gf.mul(alpha, sk.secret_s[i]);
        }
        let beta = apply_monomial(&gf, &perms[r], &gammas[r], &lin);
        betas_flat.extend_from_slice(&beta);
    }

    let h2 = bastion_hash_512_chunks(b"BASTION-ZKPSD-CH2-v1", &[&h1, &betas_flat]);
    let bits = derive_bits(&h2);

    let mut sig = Vec::with_capacity(64 + 64 + 64 + betas_flat.len() + ZKP_ROUNDS * 600);
    sig.extend_from_slice(&salt);
    sig.extend_from_slice(&h1);
    sig.extend_from_slice(&h2);
    sig.extend_from_slice(&betas_flat);

    for r in 0..ZKP_ROUNDS {
        if bits[r] == 0 {
            sig.extend_from_slice(&seed_ms[r]);
            sig.extend_from_slice(&c2_all[r * 64..(r + 1) * 64]);
        } else {
            let packed_vs = pack_sparse_vs(&v_s_all[r]);
            sig.extend_from_slice(&packed_vs);
            sig.extend_from_slice(&c1_all[r * 64..(r + 1) * 64]);
        }
    }

    for r in 0..ZKP_ROUNDS {
        zeroize_bytes(&mut u_vecs[r]);
        zeroize_bytes(&mut seed_ms[r]);
    }

    sig
}

pub fn verify(pk: &ZkpSdPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    let header_len = 64 + 64 + 64 + ZKP_ROUNDS * ZKP_N;
    if sig.len() < header_len {
        return false;
    }

    let mut salt = [0u8; 64];
    let mut h1 = [0u8; 64];
    let mut h2 = [0u8; 64];
    salt.copy_from_slice(&sig[0..64]);
    h1.copy_from_slice(&sig[64..128]);
    h2.copy_from_slice(&sig[128..192]);
    let betas_flat = &sig[192..header_len];

    let h2_check = bastion_hash_512_chunks(b"BASTION-ZKPSD-CH2-v1", &[&h1, betas_flat]);
    if !ct_eq(&h2, &h2_check) {
        return false;
    }

    let alphas = derive_alphas(&h1);
    let bits = derive_bits(&h2);

    let mut expected_len = header_len;
    for r in 0..ZKP_ROUNDS {
        expected_len += if bits[r] == 0 {
            64 + 64
        } else {
            ZKP_SPARSE_VS_BYTES + 64
        };
    }
    if sig.len() != expected_len {
        return false;
    }

    let gf = Gf256::new();
    let h_tilde = expand_h_tilde(&pk.seed_h);
    let mut c1_all = Vec::with_capacity(ZKP_ROUNDS * 64);
    let mut c2_all = Vec::with_capacity(ZKP_ROUNDS * 64);
    let mut pos = header_len;

    for r in 0..ZKP_ROUNDS {
        let r_bytes = (r as u32).to_le_bytes();
        let alpha = alphas[r];
        let mut beta = [0u8; ZKP_N];
        beta.copy_from_slice(&betas_flat[r * ZKP_N..(r + 1) * ZKP_N]);

        if bits[r] == 0 {
            let mut seed_m = [0u8; 64];
            seed_m.copy_from_slice(&sig[pos..pos + 64]);
            let c2 = &sig[pos + 64..pos + 128];
            pos += 128;

            let (perm, gamma) = expand_monomial(&seed_m);
            let z = unapply_monomial(&gf, &perm, &gamma, &beta);
            let mut hu = mat_mul_systematic(&gf, &h_tilde, &z);
            for i in 0..ZKP_M {
                hu[i] ^= gf.mul(alpha, pk.syndrome[i]);
            }
            let c1 =
                bastion_hash_512_chunks(b"BASTION-ZKPSD-C1-v1", &[&salt, &r_bytes, &seed_m, &hu]);
            c1_all.extend_from_slice(&c1);
            c2_all.extend_from_slice(c2);
        } else {
            let v_s = match unpack_sparse_vs(&sig[pos..pos + ZKP_SPARSE_VS_BYTES]) {
                Some(v) => v,
                None => return false,
            };
            let c1 = &sig[pos + ZKP_SPARSE_VS_BYTES..pos + ZKP_SPARSE_VS_BYTES + 64];
            pos += ZKP_SPARSE_VS_BYTES + 64;

            if hamming_weight_f256(&v_s) != ZKP_W {
                return false;
            }
            let mut v_u = [0u8; ZKP_N];
            for i in 0..ZKP_N {
                v_u[i] = beta[i] ^ gf.mul(alpha, v_s[i]);
            }
            let c2 =
                bastion_hash_512_chunks(b"BASTION-ZKPSD-C2-v1", &[&salt, &r_bytes, &v_u, &v_s]);
            c1_all.extend_from_slice(c1);
            c2_all.extend_from_slice(&c2);
        }
    }

    let pk_bytes = pk.to_bytes();
    let h1_check = bastion_hash_512_chunks(
        b"BASTION-ZKPSD-CH1-v1",
        &[&pk_bytes, msg, &salt, &c1_all, &c2_all],
    );
    ct_eq(&h1, &h1_check)
}
