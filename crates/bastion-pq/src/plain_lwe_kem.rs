use crate::ct::{ct_eq, ct_select, zeroize_bytes};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};

pub const PLWE_N: usize = 2048;
pub const PLWE_MBAR: usize = 16;
pub const PLWE_NBAR: usize = 16;
pub const PLWE_ETA: usize = 8;

pub const PLWE_PK_BYTES: usize = 64 + PLWE_N * PLWE_NBAR * 2;
pub const PLWE_CT_BYTES: usize = (PLWE_MBAR * PLWE_N + PLWE_MBAR * PLWE_NBAR) * 2;

fn sample_cbd_eta8(domain: &[u8], seed: &[u8; 64], count: usize) -> Vec<u16> {
    let mut raw = vec![0u8; count * 2];
    bastion_xof_chunks(domain, &[seed], &mut raw);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let a = raw[2 * i].count_ones() as i32;
        let b = raw[2 * i + 1].count_ones() as i32;
        out.push((a - b) as i16 as u16);
    }
    zeroize_bytes(&mut raw);
    out
}

fn expand_a_row(seed_a: &[u8; 64], row_idx: usize, row_out: &mut [u16; PLWE_N]) {
    let idx_bytes = (row_idx as u32).to_le_bytes();
    let mut raw = [0u8; PLWE_N * 2];
    bastion_xof_chunks(b"BASTION-PLWE-MAT-A-v1", &[seed_a, &idx_bytes], &mut raw);
    for j in 0..PLWE_N {
        row_out[j] = u16::from_le_bytes([raw[2 * j], raw[2 * j + 1]]);
    }
}

fn encode_512bits(msg: &[u8; 64]) -> [u16; PLWE_MBAR * PLWE_NBAR] {
    let mut out = [0u16; PLWE_MBAR * PLWE_NBAR];
    for idx in 0..(PLWE_MBAR * PLWE_NBAR) {
        let byte = msg[idx / 4];
        let sym = ((byte >> ((idx % 4) * 2)) & 0x03) as u16;
        out[idx] = sym.wrapping_mul(16384);
    }
    out
}

fn decode_512bits(mat: &[u16; PLWE_MBAR * PLWE_NBAR]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for idx in 0..(PLWE_MBAR * PLWE_NBAR) {
        let sym = (mat[idx].wrapping_add(8192) >> 14) as u8;
        out[idx / 4] |= (sym & 0x03) << ((idx % 4) * 2);
    }
    out
}

fn pack_u16_vec(v: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 2);
    for &x in v {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

fn unpack_u16_vec(bytes: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for c in bytes.chunks_exact(2) {
        out.push(u16::from_le_bytes([c[0], c[1]]));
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
        out.extend_from_slice(&pack_u16_vec(&self.b_mat));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != PLWE_PK_BYTES {
            return Err("Invalid BastionPlainLWE-2048 public key length");
        }
        let mut seed_a = [0u8; 64];
        seed_a.copy_from_slice(&bytes[..64]);
        let b_mat = unpack_u16_vec(&bytes[64..]);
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
        for x in &mut self.s_mat {
            unsafe {
                core::ptr::write_volatile(x, 0);
            }
        }
        zeroize_bytes(&mut self.z_implicit);
    }
}

#[derive(Clone)]
pub struct PlainLweCiphertext {
    pub bp_mat: Vec<u16>,
    pub c_mat: [u16; PLWE_MBAR * PLWE_NBAR],
}

impl PlainLweCiphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PLWE_CT_BYTES);
        out.extend_from_slice(&pack_u16_vec(&self.bp_mat));
        out.extend_from_slice(&pack_u16_vec(&self.c_mat));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != PLWE_CT_BYTES {
            return Err("Invalid BastionPlainLWE-2048 ciphertext length");
        }
        let split = PLWE_MBAR * PLWE_N * 2;
        let bp_mat = unpack_u16_vec(&bytes[..split]);
        let c_vec = unpack_u16_vec(&bytes[split..]);
        let mut c_mat = [0u16; PLWE_MBAR * PLWE_NBAR];
        c_mat.copy_from_slice(&c_vec);
        Ok(Self { bp_mat, c_mat })
    }
}

pub fn keygen_from_seed(seed: [u8; 64]) -> (PlainLwePublicKey, PlainLweSecretKey) {
    let seed_a = bastion_hash_512_chunks(b"BASTION-PLWE-SEEDA-v1", &[&seed]);
    let seed_se = bastion_hash_512_chunks(b"BASTION-PLWE-SEEDSE-v1", &[&seed]);
    let z_implicit = bastion_hash_512_chunks(b"BASTION-PLWE-SEEDZ-v1", &[&seed]);

    let s_mat = sample_cbd_eta8(b"BASTION-PLWE-S-v1", &seed_se, PLWE_N * PLWE_NBAR);
    let e_mat = sample_cbd_eta8(b"BASTION-PLWE-E-v1", &seed_se, PLWE_N * PLWE_NBAR);

    let mut b_mat = e_mat;
    let mut a_row = [0u16; PLWE_N];
    for i in 0..PLWE_N {
        expand_a_row(&seed_a, i, &mut a_row);
        let b_row = &mut b_mat[i * PLWE_NBAR..(i + 1) * PLWE_NBAR];
        for k in 0..PLWE_N {
            let aik = a_row[k];
            let s_row = &s_mat[k * PLWE_NBAR..(k + 1) * PLWE_NBAR];
            for j in 0..PLWE_NBAR {
                b_row[j] = b_row[j].wrapping_add(aik.wrapping_mul(s_row[j]));
            }
        }
    }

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
    let sp = sample_cbd_eta8(b"BASTION-PLWE-SP-v1", coins, PLWE_MBAR * PLWE_N);
    let ep = sample_cbd_eta8(b"BASTION-PLWE-EP-v1", coins, PLWE_MBAR * PLWE_N);
    let epp = sample_cbd_eta8(b"BASTION-PLWE-EPP-v1", coins, PLWE_MBAR * PLWE_NBAR);

    let mut bp_mat = ep;
    let mut a_row = [0u16; PLWE_N];
    for k in 0..PLWE_N {
        expand_a_row(&pk.seed_a, k, &mut a_row);
        for i in 0..PLWE_MBAR {
            let sp_ik = sp[i * PLWE_N + k];
            let bp_row = &mut bp_mat[i * PLWE_N..(i + 1) * PLWE_N];
            for j in 0..PLWE_N {
                bp_row[j] = bp_row[j].wrapping_add(sp_ik.wrapping_mul(a_row[j]));
            }
        }
    }

    let encoded = encode_512bits(msg);
    let mut c_mat = [0u16; PLWE_MBAR * PLWE_NBAR];
    for i in 0..PLWE_MBAR {
        for j in 0..PLWE_NBAR {
            let mut acc = epp[i * PLWE_NBAR + j].wrapping_add(encoded[i * PLWE_NBAR + j]);
            for k in 0..PLWE_N {
                acc = acc.wrapping_add(
                    sp[i * PLWE_N + k].wrapping_mul(pk.b_mat[k * PLWE_NBAR + j]),
                );
            }
            c_mat[i * PLWE_NBAR + j] = acc;
        }
    }

    PlainLweCiphertext { bp_mat, c_mat }
}

fn pke_decrypt(sk: &PlainLweSecretKey, ct: &PlainLweCiphertext) -> [u8; 64] {
    let mut m_mat = [0u16; PLWE_MBAR * PLWE_NBAR];
    for i in 0..PLWE_MBAR {
        for j in 0..PLWE_NBAR {
            let mut acc = 0u16;
            for k in 0..PLWE_N {
                acc = acc.wrapping_add(
                    ct.bp_mat[i * PLWE_N + k].wrapping_mul(sk.s_mat[k * PLWE_NBAR + j]),
                );
            }
            m_mat[i * PLWE_NBAR + j] = ct.c_mat[i * PLWE_NBAR + j].wrapping_sub(acc);
        }
    }
    decode_512bits(&m_mat)
}

pub fn encaps_from_seed(
    pk: &PlainLwePublicKey,
    m: [u8; 64],
) -> (PlainLweCiphertext, [u8; 64]) {
    let pk_bytes = pk.to_bytes();
    let pk_hash = bastion_hash_512_chunks(b"BASTION-PLWE-PKH-v1", &[&pk_bytes]);
    let coins = bastion_hash_512_chunks(b"BASTION-PLWE-COINS-v1", &[&m, &pk_hash]);
    let ct = pke_encrypt(pk, &m, &coins);
    let ct_bytes = ct.to_bytes();
    let ss = bastion_hash_512_chunks(b"BASTION-PLWE-SS-v1", &[&m, &ct_bytes, &pk_hash]);
    (ct, ss)
}

pub fn decaps(sk: &PlainLweSecretKey, ct: &PlainLweCiphertext) -> [u8; 64] {
    let pk_bytes = sk.pk.to_bytes();
    let pk_hash = bastion_hash_512_chunks(b"BASTION-PLWE-PKH-v1", &[&pk_bytes]);
    let m_prime = pke_decrypt(sk, ct);
    let coins_prime = bastion_hash_512_chunks(b"BASTION-PLWE-COINS-v1", &[&m_prime, &pk_hash]);
    let ct_prime = pke_encrypt(&sk.pk, &m_prime, &coins_prime);

    let ct_bytes = ct.to_bytes();
    let ct_prime_bytes = ct_prime.to_bytes();
    let valid = ct_eq(&ct_bytes, &ct_prime_bytes);

    let ss_real = bastion_hash_512_chunks(b"BASTION-PLWE-SS-v1", &[&m_prime, &ct_bytes, &pk_hash]);
    let ss_rej = bastion_hash_512_chunks(
        b"BASTION-PLWE-REJ-v1",
        &[&sk.z_implicit, &ct_bytes, &pk_hash],
    );

    let mut out = [0u8; 64];
    ct_select(valid, &ss_real, &ss_rej, &mut out);
    out
}
