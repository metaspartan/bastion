use crate::ct::{
    ct_barrier_u8, ct_eq, ct_eq_mask_u16, ct_nonzero_mask_u8, fresh_mask_seed, zeroize_bytes,
    zeroize_u16,
};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};

pub const MQ_M: usize = 256;
pub const MQ_V: usize = 256;
pub const MQ_O: usize = 16;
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

pub const MQ_SHORT_M: usize = 244;
pub const MQ_SHORT_V: usize = 244;
pub const MQ_SHORT_O: usize = 31;
pub const MQ_SHORT_N: usize = MQ_SHORT_V + MQ_SHORT_O;
pub const MQ_SHORT_K: usize = 8;
pub const MQ_SHORT_P3_TERMS: usize = (MQ_SHORT_O * (MQ_SHORT_O + 1)) / 2;
pub const MQ_SHORT_PK_BYTES: usize = 64 + MQ_SHORT_P3_TERMS * (MQ_SHORT_M / 2);
pub const MQ_SHORT_SIG_BYTES: usize = 64 + (MQ_SHORT_K * MQ_SHORT_N) / 2;

pub const MQ_WIRE_M: usize = 260;
pub const MQ_WIRE_V: usize = 260;
pub const MQ_WIRE_O: usize = 11;
pub const MQ_WIRE_N: usize = MQ_WIRE_V + MQ_WIRE_O;
pub const MQ_WIRE_K: usize = 24;
pub const MQ_WIRE_P3_TERMS: usize = (MQ_WIRE_O * (MQ_WIRE_O + 1)) / 2;
pub const MQ_WIRE_PK_BYTES: usize = 64 + MQ_WIRE_P3_TERMS * (MQ_WIRE_M / 2);
pub const MQ_WIRE_SIG_BYTES: usize = 64 + (MQ_WIRE_K * MQ_WIRE_N) / 2;

pub const MQ_TINY_M: usize = 240;
pub const MQ_TINY_V: usize = 240;
pub const MQ_TINY_O: usize = 80;
pub const MQ_TINY_N: usize = MQ_TINY_V + MQ_TINY_O;
pub const MQ_TINY_K: usize = 3;
pub const MQ_TINY_P3_TERMS: usize = (MQ_TINY_O * (MQ_TINY_O + 1)) / 2;
pub const MQ_TINY_PK_BYTES: usize = 64 + MQ_TINY_P3_TERMS * (MQ_TINY_M / 2);
pub const MQ_TINY_SIG_BYTES: usize = 64 + (MQ_TINY_K * MQ_TINY_N) / 2;

pub const MQ_ULTRA_M: usize = 240;
pub const MQ_ULTRA_V: usize = 368;
pub const MQ_ULTRA_O: usize = 240;
pub const MQ_ULTRA_N: usize = MQ_ULTRA_V + MQ_ULTRA_O;
pub const MQ_ULTRA_K: usize = 1;
pub const MQ_ULTRA_P3_TERMS: usize = (MQ_ULTRA_O * (MQ_ULTRA_O + 1)) / 2;
pub const MQ_ULTRA_PK_BYTES: usize = 64 + MQ_ULTRA_P3_TERMS * (MQ_ULTRA_M / 2);
pub const MQ_ULTRA_SIG_BYTES: usize = 64 + (MQ_ULTRA_K * MQ_ULTRA_N) / 2;

const MAX_M_WORDS: usize = 5;
type BsVec = [[u64; 4]; MAX_M_WORDS];
const BS_ZERO: BsVec = [[0u64; 4]; MAX_M_WORDS];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MqVariant {
    Balanced272,
    Short244,
    Compact256,
    Tiny240,
    Ultra368,
}

#[derive(Clone, Copy)]
struct MqSpec {
    m: usize,
    v: usize,
    o: usize,
    k: usize,
    tap_a: usize,
    tap_b: usize,
    coef_b: u8,
    coef_0: u8,
    dom_p12: &'static [u8],
    dom_oil: &'static [u8],
    dom_pk_commit: &'static [u8],
    dom_pkseed: &'static [u8],
    dom_oseed: &'static [u8],
    dom_prf: &'static [u8],
    dom_target: &'static [u8],
    dom_salt: &'static [u8],
    dom_vinegar: &'static [u8],
}

impl MqSpec {
    #[inline]
    const fn n(&self) -> usize {
        self.v + self.o
    }
    #[inline]
    const fn shifts(&self) -> usize {
        (self.k * (self.k + 1)) / 2
    }
    #[inline]
    const fn m_bytes(&self) -> usize {
        self.m / 2
    }
    #[inline]
    const fn m_words(&self) -> usize {
        (self.m + 63) / 64
    }
    #[inline]
    const fn p3_terms(&self) -> usize {
        (self.o * (self.o + 1)) / 2
    }
    #[inline]
    const fn pk_bytes(&self) -> usize {
        64 + self.p3_terms() * self.m_bytes()
    }
    #[inline]
    const fn sig_bytes(&self) -> usize {
        64 + (self.k * self.n()) / 2
    }
}

const SPEC_BALANCED_272: MqSpec = MqSpec {
    m: MQ_M,
    v: MQ_V,
    o: MQ_O,
    k: MQ_K,
    tap_a: 5,
    tap_b: 3,
    coef_b: 0x08,
    coef_0: 0x0E,
    dom_p12: b"BASTION-MQ-P12-ROW-v13",
    dom_oil: b"BASTION-MQ-OIL-v13",
    dom_pk_commit: b"BASTION-MQ-PK-COMMIT-v13",
    dom_pkseed: b"BASTION-MQ-PKSEED-v13",
    dom_oseed: b"BASTION-MQ-OSEED-v13",
    dom_prf: b"BASTION-MQ-PRF-v13",
    dom_target: b"BASTION-MQ-TARGET-v13",
    dom_salt: b"BASTION-MQ-SALT-v13",
    dom_vinegar: b"BASTION-MQ-VINEGAR-v13",
};

const SPEC_SHORT_244: MqSpec = MqSpec {
    m: MQ_SHORT_M,
    v: MQ_SHORT_V,
    o: MQ_SHORT_O,
    k: MQ_SHORT_K,
    tap_a: 5,
    tap_b: 2,
    coef_b: 0x08,
    coef_0: 0x05,
    dom_p12: b"BASTION-MQ-SHORT-P12-v11",
    dom_oil: b"BASTION-MQ-SHORT-OIL-v11",
    dom_pk_commit: b"BASTION-MQ-SHORT-PKC-v11",
    dom_pkseed: b"BASTION-MQ-SHORT-PKS-v11",
    dom_oseed: b"BASTION-MQ-SHORT-OS-v11",
    dom_prf: b"BASTION-MQ-SHORT-PRF-v11",
    dom_target: b"BASTION-MQ-SHORT-TGT-v11",
    dom_salt: b"BASTION-MQ-SHORT-SLT-v11",
    dom_vinegar: b"BASTION-MQ-SHORT-VIN-v11",
};

const SPEC_COMPACT_256: MqSpec = MqSpec {
    m: MQ_WIRE_M,
    v: MQ_WIRE_V,
    o: MQ_WIRE_O,
    k: MQ_WIRE_K,
    tap_a: 7,
    tap_b: 1,
    coef_b: 0x02,
    coef_0: 0x07,
    dom_p12: b"BASTION-MQ-COMP-P12-v11",
    dom_oil: b"BASTION-MQ-COMP-OIL-v11",
    dom_pk_commit: b"BASTION-MQ-COMP-PKC-v11",
    dom_pkseed: b"BASTION-MQ-COMP-PKS-v11",
    dom_oseed: b"BASTION-MQ-COMP-OS-v11",
    dom_prf: b"BASTION-MQ-COMP-PRF-v11",
    dom_target: b"BASTION-MQ-COMP-TGT-v11",
    dom_salt: b"BASTION-MQ-COMP-SLT-v11",
    dom_vinegar: b"BASTION-MQ-COMP-VIN-v11",
};

const SPEC_TINY_240: MqSpec = MqSpec {
    m: MQ_TINY_M,
    v: MQ_TINY_V,
    o: MQ_TINY_O,
    k: MQ_TINY_K,
    tap_a: 9,
    tap_b: 2,
    coef_b: 0x01,
    coef_0: 0x09,
    dom_p12: b"BASTION-MQ-TINY-P12-v11",
    dom_oil: b"BASTION-MQ-TINY-OIL-v11",
    dom_pk_commit: b"BASTION-MQ-TINY-PKC-v11",
    dom_pkseed: b"BASTION-MQ-TINY-PKS-v11",
    dom_oseed: b"BASTION-MQ-TINY-OS-v11",
    dom_prf: b"BASTION-MQ-TINY-PRF-v11",
    dom_target: b"BASTION-MQ-TINY-TGT-v11",
    dom_salt: b"BASTION-MQ-TINY-SLT-v11",
    dom_vinegar: b"BASTION-MQ-TINY-VIN-v11",
};

const SPEC_ULTRA_368: MqSpec = MqSpec {
    m: MQ_ULTRA_M,
    v: MQ_ULTRA_V,
    o: MQ_ULTRA_O,
    k: MQ_ULTRA_K,
    tap_a: 9,
    tap_b: 2,
    coef_b: 0x01,
    coef_0: 0x09,
    dom_p12: b"BASTION-MQ-ULTRA-P12-v17",
    dom_oil: b"BASTION-MQ-ULTRA-OIL-v17",
    dom_pk_commit: b"BASTION-MQ-ULTRA-PKC-v17",
    dom_pkseed: b"BASTION-MQ-ULTRA-PKS-v17",
    dom_oseed: b"BASTION-MQ-ULTRA-OS-v17",
    dom_prf: b"BASTION-MQ-ULTRA-PRF-v17",
    dom_target: b"BASTION-MQ-ULTRA-TGT-v17",
    dom_salt: b"BASTION-MQ-ULTRA-SLT-v17",
    dom_vinegar: b"BASTION-MQ-ULTRA-VIN-v17",
};

#[inline]
fn spec_for(variant: MqVariant) -> &'static MqSpec {
    match variant {
        MqVariant::Balanced272 => &SPEC_BALANCED_272,
        MqVariant::Short244 => &SPEC_SHORT_244,
        MqVariant::Compact256 => &SPEC_COMPACT_256,
        MqVariant::Tiny240 => &SPEC_TINY_240,
        MqVariant::Ultra368 => &SPEC_ULTRA_368,
    }
}

#[inline]
pub fn gf16_mul_ct(a: u8, b: u8) -> u8 {
    let aa = ct_barrier_u8(a & 0x0F) as u32;
    let bb = ct_barrier_u8(b & 0x0F) as u32;
    let p = (aa & 0u32.wrapping_sub(bb & 1))
        ^ ((aa << 1) & 0u32.wrapping_sub((bb >> 1) & 1))
        ^ ((aa << 2) & 0u32.wrapping_sub((bb >> 2) & 1))
        ^ ((aa << 3) & 0u32.wrapping_sub((bb >> 3) & 1));
    let hi = p >> 4;
    ((p & 0x0F) ^ hi ^ (hi << 1)) as u8
}

#[inline(never)]
pub fn gf16_mul_ct_for_audit(a: u8, b: u8) -> u8 {
    gf16_mul_ct(a, b)
}

fn zeroize_bs_slice(buf: &mut [BsVec]) {
    for v in buf.iter_mut() {
        for w in v.iter_mut() {
            for x in w.iter_mut() {
                unsafe {
                    core::ptr::write_volatile(x, 0);
                }
            }
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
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
fn bs_xor_inplace(dst: &mut BsVec, src: &BsVec, words: usize) {
    for w in 0..words {
        dst[w][0] ^= src[w][0];
        dst[w][1] ^= src[w][1];
        dst[w][2] ^= src[w][2];
        dst[w][3] ^= src[w][3];
    }
}

#[inline]
fn bs_xor_mul_scalar(dst: &mut BsVec, src: &BsVec, scalar: u8, words: usize) {
    let sc = ct_barrier_u8(scalar & 0x0F) as u64;
    let s0 = 0u64.wrapping_sub(sc & 1);
    let s1 = 0u64.wrapping_sub((sc >> 1) & 1);
    let s2 = 0u64.wrapping_sub((sc >> 2) & 1);
    let s3 = 0u64.wrapping_sub((sc >> 3) & 1);
    for w in 0..words {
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

fn bytes_to_bs(raw: &[u8], m_bytes: usize) -> BsVec {
    let mut out = BS_ZERO;
    for idx in 0..m_bytes {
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

fn bs_to_nibbles(v: &BsVec, m: usize) -> Vec<u8> {
    let mut out = vec![0u8; m];
    for e in 0..m {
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

fn bs_to_bytes(v: &BsVec, m: usize, out: &mut [u8]) {
    let mut nibs = bs_to_nibbles(v, m);
    for i in 0..(m / 2) {
        out[i] = (nibs[2 * i] & 0x0F) | ((nibs[2 * i + 1] & 0x0F) << 4);
    }
    zeroize_bytes(&mut nibs);
}

fn reduce_mod_emulsifier(spec: &MqSpec, poly: &mut [u8]) -> Vec<u8> {
    let m = spec.m;
    let total = m + spec.shifts();
    for i in (m..total).rev() {
        let v = poly[i];
        poly[i - m + spec.tap_a] ^= v;
        poly[i - m + spec.tap_b] ^= gf16_mul_ct(v, spec.coef_b);
        poly[i - m] ^= gf16_mul_ct(v, spec.coef_0);
    }
    let out = poly[..m].to_vec();
    zeroize_bytes(poly);
    out
}

fn shift_reduce_single(spec: &MqSpec, vec: &[u8], shift: usize) -> Vec<u8> {
    let mut poly = vec![0u8; spec.m + spec.shifts()];
    poly[shift..shift + spec.m].copy_from_slice(vec);
    reduce_mod_emulsifier(spec, &mut poly)
}

fn reduce_shift_accumulators(spec: &MqSpec, acc: &[BsVec]) -> Vec<u8> {
    let mut poly = vec![0u8; spec.m + spec.shifts()];
    for ell in 0..spec.shifts() {
        let mut nibs = bs_to_nibbles(&acc[ell], spec.m);
        for i in 0..spec.m {
            poly[ell + i] ^= nibs[i];
        }
        zeroize_bytes(&mut nibs);
    }
    reduce_mod_emulsifier(spec, &mut poly)
}

#[inline]
fn shift_index(k: usize, i: usize, j: usize) -> usize {
    let (a, b) = if i <= j { (i, j) } else { (j, i) };
    a * k - (a * (a.wrapping_sub(1))) / 2 + (b - a)
}

fn expand_p12_row(spec: &MqSpec, seed_pk: &[u8; 64], row: usize, out_buf: &mut Vec<u8>) {
    let cols_p1 = spec.v - row;
    let total_vecs = cols_p1 + spec.o;
    out_buf.resize(total_vecs * spec.m_bytes(), 0);
    let r_bytes = (row as u32).to_le_bytes();
    bastion_xof_chunks(spec.dom_p12, &[seed_pk, &r_bytes], out_buf);
}

fn expand_oil_matrix(spec: &MqSpec, seed_o: &[u8; 64]) -> Vec<u8> {
    let total_nibbles = spec.v * spec.o;
    let mut raw = vec![0u8; (total_nibbles + 1) / 2];
    bastion_xof_chunks(spec.dom_oil, &[seed_o], &mut raw);
    let mut o_mat = vec![0u8; total_nibbles];
    for idx in 0..total_nibbles {
        let b = raw[idx >> 1];
        o_mat[idx] = if idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
    }
    zeroize_bytes(&mut raw);
    o_mat
}

fn unpack_p3_bs(spec: &MqSpec, p3_bytes: &[u8]) -> Vec<BsVec> {
    let terms = spec.p3_terms();
    let mb = spec.m_bytes();
    let mut out = Vec::with_capacity(terms);
    for t in 0..terms {
        out.push(bytes_to_bs(&p3_bytes[t * mb..(t + 1) * mb], mb));
    }
    out
}

#[derive(Clone)]
pub struct MqPublicKey {
    pub variant: MqVariant,
    pub seed_pk: [u8; 64],
    pub p3_bytes: Vec<u8>,
}

impl MqPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let spec = spec_for(self.variant);
        let mut out = Vec::with_capacity(spec.pk_bytes());
        out.extend_from_slice(&self.seed_pk);
        out.extend_from_slice(&self.p3_bytes);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        Self::from_bytes_variant(MqVariant::Balanced272, bytes)
    }

    pub fn from_bytes_variant(variant: MqVariant, bytes: &[u8]) -> Result<Self, &'static str> {
        let spec = spec_for(variant);
        if bytes.len() != spec.pk_bytes() {
            return Err("Invalid BastionMQ-512 public key length");
        }
        let mut seed_pk = [0u8; 64];
        seed_pk.copy_from_slice(&bytes[..64]);
        let p3_bytes = bytes[64..].to_vec();
        Ok(Self {
            variant,
            seed_pk,
            p3_bytes,
        })
    }

    pub fn compact_commitment(&self) -> [u8; MQ_COMPACT_PK_BYTES] {
        let spec = spec_for(self.variant);
        let raw = self.to_bytes();
        bastion_hash_512_chunks(spec.dom_pk_commit, &[&raw])
    }
}

#[derive(Clone)]
pub struct MqSecretKey {
    pub variant: MqVariant,
    pub seed: [u8; 64],
    pub prf_key: [u8; 64],
    pub o_mat: Vec<u8>,
    pub l_mat: Vec<BsVec>,
    pub pk: MqPublicKey,
}

impl Drop for MqSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
        zeroize_bytes(&mut self.prf_key);
        zeroize_bytes(&mut self.o_mat);
        zeroize_bs_slice(&mut self.l_mat);
    }
}

impl core::fmt::Debug for MqSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MqSecretKey({:?}, [REDACTED])", self.variant)
    }
}

pub fn keygen_from_seed(seed: [u8; 64]) -> (MqPublicKey, MqSecretKey) {
    keygen_variant_from_seed(MqVariant::Balanced272, seed)
}

pub fn keygen_short_from_seed(seed: [u8; 64]) -> (MqPublicKey, MqSecretKey) {
    keygen_variant_from_seed(MqVariant::Short244, seed)
}

pub fn keygen_compact_from_seed(seed: [u8; 64]) -> (MqPublicKey, MqSecretKey) {
    keygen_variant_from_seed(MqVariant::Compact256, seed)
}

pub fn keygen_tiny_from_seed(seed: [u8; 64]) -> (MqPublicKey, MqSecretKey) {
    keygen_variant_from_seed(MqVariant::Tiny240, seed)
}

pub fn keygen_ultra_from_seed(seed: [u8; 64]) -> (MqPublicKey, MqSecretKey) {
    keygen_variant_from_seed(MqVariant::Ultra368, seed)
}

#[inline]
fn thread_chunk_params(v_dim: usize) -> (usize, usize) {
    let raw = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    let shift: u32 = if raw >= 16 {
        4
    } else if raw >= 8 {
        3
    } else if raw >= 4 {
        2
    } else if raw >= 2 {
        1
    } else {
        0
    };
    let threads = 1usize << shift;
    let rows_per_chunk = (v_dim + threads - 1) >> shift;
    (threads, rows_per_chunk)
}

pub fn keygen_variant_from_seed(variant: MqVariant, seed: [u8; 64]) -> (MqPublicKey, MqSecretKey) {
    let spec = spec_for(variant);
    let seed_pk = bastion_hash_512_chunks(spec.dom_pkseed, &[&seed]);
    let mut seed_o = bastion_hash_512_chunks(spec.dom_oseed, &[&seed]);
    let prf_key = bastion_hash_512_chunks(spec.dom_prf, &[&seed]);

    let o_mat = expand_oil_matrix(spec, &seed_o);
    zeroize_bytes(&mut seed_o);
    let v_dim = spec.v;
    let o_dim = spec.o;
    let words = spec.m_words();
    let mb = spec.m_bytes();

    let (threads, rows_per_chunk) = thread_chunk_params(v_dim);

    let mut partial_l: Vec<Vec<BsVec>> = (0..threads)
        .map(|_| vec![BS_ZERO; v_dim * o_dim])
        .collect();
    let mut partial_m3: Vec<Vec<BsVec>> = (0..threads)
        .map(|_| vec![BS_ZERO; o_dim * o_dim])
        .collect();

    let o_ref = &o_mat;
    let seed_pk_ref = &seed_pk;

    std::thread::scope(|s| {
        for (tid, (l_acc, m3_acc)) in partial_l
            .iter_mut()
            .zip(partial_m3.iter_mut())
            .enumerate()
        {
            let start_r = tid * rows_per_chunk;
            let end_r = (start_r + rows_per_chunk).min(v_dim);
            s.spawn(move || {
                let mut raw = Vec::new();
                let mut row_p1_o = vec![BS_ZERO; o_dim];
                for r in start_r..end_r {
                    expand_p12_row(spec, seed_pk_ref, r, &mut raw);
                    let cols_p1 = v_dim - r;
                    for b in 0..o_dim {
                        row_p1_o[b] = BS_ZERO;
                    }
                    for offset in 0..cols_p1 {
                        let c = r + offset;
                        let p1_rc = bytes_to_bs(&raw[offset * mb..(offset + 1) * mb], mb);
                        for b in 0..o_dim {
                            bs_xor_mul_scalar(&mut row_p1_o[b], &p1_rc, o_ref[c * o_dim + b], words);
                        }
                        if r < c {
                            for b in 0..o_dim {
                                bs_xor_mul_scalar(
                                    &mut l_acc[r * o_dim + b],
                                    &p1_rc,
                                    o_ref[c * o_dim + b],
                                    words,
                                );
                                bs_xor_mul_scalar(
                                    &mut l_acc[c * o_dim + b],
                                    &p1_rc,
                                    o_ref[r * o_dim + b],
                                    words,
                                );
                            }
                        }
                    }
                    for b in 0..o_dim {
                        let idx = cols_p1 + b;
                        let p2_rb = bytes_to_bs(&raw[idx * mb..(idx + 1) * mb], mb);
                        bs_xor_inplace(&mut l_acc[r * o_dim + b], &p2_rb, words);
                        bs_xor_inplace(&mut row_p1_o[b], &p2_rb, words);
                    }
                    for a in 0..o_dim {
                        let ora = o_ref[r * o_dim + a];
                        for b in 0..o_dim {
                            bs_xor_mul_scalar(&mut m3_acc[a * o_dim + b], &row_p1_o[b], ora, words);
                        }
                    }
                }
                zeroize_bs_slice(&mut row_p1_o);
                zeroize_bytes(&mut raw);
            });
        }
    });

    let mut l_mat = vec![BS_ZERO; v_dim * o_dim];
    let mut m3_total = vec![BS_ZERO; o_dim * o_dim];
    for tid in 0..threads {
        for idx in 0..(v_dim * o_dim) {
            bs_xor_inplace(&mut l_mat[idx], &partial_l[tid][idx], words);
        }
        for idx in 0..(o_dim * o_dim) {
            bs_xor_inplace(&mut m3_total[idx], &partial_m3[tid][idx], words);
        }
    }
    for pl in &mut partial_l {
        zeroize_bs_slice(pl);
    }
    for pm in &mut partial_m3 {
        zeroize_bs_slice(pm);
    }

    let mut p3_bytes = vec![0u8; spec.p3_terms() * mb];
    let mut term_idx = 0usize;
    for a in 0..o_dim {
        for b in a..o_dim {
            let mut folded = m3_total[a * o_dim + b];
            if a < b {
                bs_xor_inplace(&mut folded, &m3_total[b * o_dim + a], words);
            }
            bs_to_bytes(&folded, spec.m, &mut p3_bytes[term_idx * mb..(term_idx + 1) * mb]);
            term_idx += 1;
        }
    }
    zeroize_bs_slice(&mut m3_total);

    let pk = MqPublicKey {
        variant,
        seed_pk,
        p3_bytes,
    };
    let sk = MqSecretKey {
        variant,
        seed,
        prf_key,
        o_mat,
        l_mat,
        pk: pk.clone(),
    };
    (pk, sk)
}

pub fn solve_linear_gf16_ct_for_audit(
    m: usize,
    cols: usize,
    mat_a: &[u8],
    rhs: &[u8],
) -> Option<Vec<u8>> {
    solve_linear_gf16_ct(m, cols, mat_a, rhs)
}

fn solve_linear_gf16_ct(m: usize, cols: usize, mat_a: &[u8], rhs: &[u8]) -> Option<Vec<u8>> {
    if m == 0
        || cols == 0
        || cols >= (u16::MAX as usize)
        || mat_a.len() != m.saturating_mul(cols)
        || rhs.len() != m
    {
        return None;
    }
    let stride = cols + 1;
    let mut aug = vec![0u8; m * stride];
    for r in 0..m {
        for c in 0..cols {
            aug[r * stride + c] = mat_a[r * cols + c] & 0x0F;
        }
        aug[r * stride + cols] = rhs[r] & 0x0F;
    }

    let mut used_row = vec![0u8; m];
    let mut row_pivot_col = vec![u16::MAX; m];
    let mut is_piv = vec![0u8; m];
    let mut piv = vec![0u8; stride];

    for col in 0..cols {
        piv.fill(0);
        let mut found_piv: u8 = 0;
        for r in 0..m {
            let r_off = r * stride;
            let nz = ct_nonzero_mask_u8(aug[r_off + col]);
            let cand = (!used_row[r]) & nz & (!found_piv);
            found_piv |= cand;
            used_row[r] |= cand;
            is_piv[r] = cand;
            let c16 = (cand as u16) | ((cand as u16) << 8);
            row_pivot_col[r] = ((col as u16) & c16) | (row_pivot_col[r] & !c16);
            for c in col..=cols {
                piv[c] ^= aug[r_off + c] & cand;
            }
        }

        let inv = gf16_inv_ct(piv[col]);
        let scale = (inv & found_piv) | (1u8 & !found_piv);
        for c in col..=cols {
            piv[c] = gf16_mul_ct(piv[c], scale);
        }

        for r in 0..m {
            let r_off = r * stride;
            let pr = is_piv[r];
            let inv_pr = !pr;
            let factor = aug[r_off + col] & found_piv & inv_pr;
            for c in col..=cols {
                let elim = aug[r_off + c] ^ gf16_mul_ct(factor, piv[c]);
                aug[r_off + c] = (piv[c] & pr) | (elim & inv_pr);
            }
        }
    }

    let mut all_used: u8 = 0xFF;
    for r in 0..m {
        all_used &= used_row[r];
    }
    if ct_barrier_u8(all_used) != 0xFF {
        zeroize_bytes(&mut aug);
        zeroize_bytes(&mut used_row);
        zeroize_bytes(&mut is_piv);
        zeroize_bytes(&mut piv);
        zeroize_u16(&mut row_pivot_col);
        return None;
    }

    let mut sol = vec![0u8; cols];
    for c in 0..cols {
        let mut val = 0u8;
        for r in 0..m {
            let eq = ct_eq_mask_u16(row_pivot_col[r], c as u16);
            val ^= (aug[r * stride + cols] & 0x0F) & eq;
        }
        sol[c] = val;
    }

    zeroize_bytes(&mut aug);
    zeroize_bytes(&mut used_row);
    zeroize_bytes(&mut is_piv);
    zeroize_bytes(&mut piv);
    zeroize_u16(&mut row_pivot_col);
    Some(sol)
}

fn hash_target(spec: &MqSpec, pk: &MqPublicKey, msg: &[u8], salt: &[u8; 64]) -> Vec<u8> {
    let pk_commit = pk.compact_commitment();
    let mb = spec.m_bytes();
    let mut raw = vec![0u8; mb];
    bastion_xof_chunks(spec.dom_target, &[&pk_commit, msg, salt], &mut raw);
    let mut t = vec![0u8; spec.m];
    for i in 0..mb {
        t[2 * i] = raw[i] & 0x0F;
        t[2 * i + 1] = (raw[i] >> 4) & 0x0F;
    }
    t
}

pub fn sign_hedged(sk: &MqSecretKey, msg: &[u8], opt_rand: &[u8; 64]) -> Vec<u8> {
    assert_eq!(sk.variant, sk.pk.variant);
    let spec = spec_for(sk.variant);
    assert_eq!(sk.o_mat.len(), spec.v * spec.o);
    assert_eq!(sk.l_mat.len(), spec.v * spec.o);
    assert_eq!(sk.pk.p3_bytes.len(), spec.p3_terms() * spec.m_bytes());
    let salt = bastion_hash_512_chunks(spec.dom_salt, &[&sk.prf_key, opt_rand, msg]);
    sign_with_salt_inner(sk, msg, salt)
}

pub(crate) fn sign_with_salt_tiny(sk: &MqSecretKey, msg: &[u8], salt: [u8; 64]) -> Vec<u8> {
    assert_eq!(sk.variant, MqVariant::Tiny240);
    assert_eq!(sk.variant, sk.pk.variant);
    assert_eq!(sk.o_mat.len(), MQ_TINY_V * MQ_TINY_O);
    assert_eq!(sk.l_mat.len(), MQ_TINY_V * MQ_TINY_O);
    assert_eq!(sk.pk.p3_bytes.len(), SPEC_TINY_240.p3_terms() * SPEC_TINY_240.m_bytes());
    sign_with_salt_inner(sk, msg, salt)
}

pub(crate) fn sign_with_salt_ultra(sk: &MqSecretKey, msg: &[u8], salt: [u8; 64]) -> Vec<u8> {
    assert_eq!(sk.variant, MqVariant::Ultra368);
    assert_eq!(sk.variant, sk.pk.variant);
    assert_eq!(sk.o_mat.len(), MQ_ULTRA_V * MQ_ULTRA_O);
    assert_eq!(sk.l_mat.len(), MQ_ULTRA_V * MQ_ULTRA_O);
    assert_eq!(sk.pk.p3_bytes.len(), SPEC_ULTRA_368.p3_terms() * SPEC_ULTRA_368.m_bytes());
    sign_with_salt_inner(sk, msg, salt)
}

pub(crate) fn hash_target_tiny(pk: &MqPublicKey, msg: &[u8], salt: &[u8; 64]) -> Vec<u8> {
    assert_eq!(pk.variant, MqVariant::Tiny240);
    hash_target(&SPEC_TINY_240, pk, msg, salt)
}

pub(crate) fn o_mat_ref(sk: &MqSecretKey) -> &[u8] {
    &sk.o_mat
}

pub(crate) fn compute_vinegar_system_tiny(sk: &MqSecretKey, v_vecs: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(sk.variant, MqVariant::Tiny240);
    assert_eq!(sk.variant, sk.pk.variant);
    assert_eq!(sk.l_mat.len(), MQ_TINY_V * MQ_TINY_O);
    assert_eq!(v_vecs.len(), MQ_TINY_K * MQ_TINY_V);
    let spec = &SPEC_TINY_240;
    let m = spec.m;
    let v_dim = spec.v;
    let o_dim = spec.o;
    let k_dim = spec.k;
    let shifts = spec.shifts();
    let words = spec.m_words();
    let mb = spec.m_bytes();
    let cols = k_dim * o_dim;

    let (threads, rows_per_chunk) = thread_chunk_params(v_dim);

    let mut partial_acc: Vec<Vec<BsVec>> = (0..threads).map(|_| vec![BS_ZERO; shifts]).collect();
    let seed_pk_ref = &sk.pk.seed_pk;
    let v_ref = v_vecs;

    std::thread::scope(|s| {
        for (tid, acc) in partial_acc.iter_mut().enumerate() {
            let start_r = tid * rows_per_chunk;
            let end_r = (start_r + rows_per_chunk).min(v_dim);
            s.spawn(move || {
                let mut raw = Vec::new();
                for r in start_r..end_r {
                    expand_p12_row(spec, seed_pk_ref, r, &mut raw);
                    let cols_p1 = v_dim - r;
                    for offset in 0..cols_p1 {
                        let c = r + offset;
                        let p1_rc = bytes_to_bs(&raw[offset * mb..(offset + 1) * mb], mb);
                        let mut ell = 0usize;
                        for i in 0..k_dim {
                            let vir = v_ref[i * v_dim + r];
                            let vic = v_ref[i * v_dim + c];
                            let diag_s = gf16_mul_ct(vir, vic);
                            bs_xor_mul_scalar(&mut acc[ell], &p1_rc, diag_s, words);
                            ell += 1;
                            for j in (i + 1)..k_dim {
                                let cross_s = gf16_mul_ct(vir, v_ref[j * v_dim + c])
                                    ^ gf16_mul_ct(vic, v_ref[j * v_dim + r]);
                                bs_xor_mul_scalar(&mut acc[ell], &p1_rc, cross_s, words);
                                ell += 1;
                            }
                        }
                    }
                }
            });
        }
    });

    let mut acc_total = vec![BS_ZERO; shifts];
    for tid in 0..threads {
        for ell in 0..shifts {
            bs_xor_inplace(&mut acc_total[ell], &partial_acc[tid][ell], words);
        }
    }
    for pa in &mut partial_acc {
        zeroize_bs_slice(pa);
    }
    let y_v = reduce_shift_accumulators(spec, &acc_total);
    zeroize_bs_slice(&mut acc_total);

    let mut lv_mask_seed = fresh_mask_seed(b"BASTION-MQ-DPA-THLV-v18", &sk.prf_key, &sk.pk.seed_pk);
    let mut raw_vmask = vec![0u8; (k_dim * v_dim + 1) / 2];
    bastion_xof_chunks(b"BASTION-MQ-DPA-THVMASK-v18", &[&lv_mask_seed], &mut raw_vmask);
    let mut v_share0 = vec![0u8; k_dim * v_dim];
    let mut v_share1 = vec![0u8; k_dim * v_dim];
    for idx in 0..(k_dim * v_dim) {
        let b = raw_vmask[idx >> 1];
        let m_nib = if idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
        v_share0[idx] = v_vecs[idx] ^ m_nib;
        v_share1[idx] = m_nib;
    }
    zeroize_bytes(&mut lv_mask_seed);
    zeroize_bytes(&mut raw_vmask);

    let mut lv = vec![vec![0u8; m]; cols];
    for j in 0..k_dim {
        for b in 0..o_dim {
            let mut col_bs0 = BS_ZERO;
            let mut col_bs1 = BS_ZERO;
            for r in 0..v_dim {
                let l_rb = &sk.l_mat[r * o_dim + b];
                bs_xor_mul_scalar(&mut col_bs0, l_rb, v_share0[j * v_dim + r], words);
                bs_xor_mul_scalar(&mut col_bs1, l_rb, v_share1[j * v_dim + r], words);
            }
            bs_xor_inplace(&mut col_bs0, &col_bs1, words);
            lv[j * o_dim + b] = bs_to_nibbles(&col_bs0, m);
            zeroize_bs_slice(core::slice::from_mut(&mut col_bs0));
            zeroize_bs_slice(core::slice::from_mut(&mut col_bs1));
        }
    }
    zeroize_bytes(&mut v_share0);
    zeroize_bytes(&mut v_share1);

    let mut mat_a = vec![0u8; m * cols];
    for i in 0..k_dim {
        for b in 0..o_dim {
            let col_idx = i * o_dim + b;
            let mut col_acc = vec![0u8; m];
            for j in 0..k_dim {
                let ell = shift_index(k_dim, i, j);
                let mut shifted = shift_reduce_single(spec, &lv[j * o_dim + b], ell);
                for row in 0..m {
                    col_acc[row] ^= shifted[row];
                }
                zeroize_bytes(&mut shifted);
            }
            for row in 0..m {
                mat_a[row * cols + col_idx] = col_acc[row];
            }
            zeroize_bytes(&mut col_acc);
        }
    }
    for col in &mut lv {
        zeroize_bytes(col);
    }
    (y_v, mat_a)
}

fn sign_with_salt_inner(sk: &MqSecretKey, msg: &[u8], salt: [u8; 64]) -> Vec<u8> {
    let spec = spec_for(sk.variant);
    let target = hash_target(spec, &sk.pk, msg, &salt);

    let m = spec.m;
    let v_dim = spec.v;
    let o_dim = spec.o;
    let k_dim = spec.k;
    let n_dim = spec.n();
    let shifts = spec.shifts();
    let words = spec.m_words();
    let mb = spec.m_bytes();
    let cols = k_dim * o_dim;

    let (threads, rows_per_chunk) = thread_chunk_params(v_dim);

    let mut attempt = 0u32;
    loop {
        let att_bytes = attempt.to_le_bytes();
        let total_rand_nibs = k_dim * v_dim + cols;
        let mut raw_rand = vec![0u8; (total_rand_nibs + 1) / 2];
        bastion_xof_chunks(
            spec.dom_vinegar,
            &[&sk.prf_key, &salt, &att_bytes],
            &mut raw_rand,
        );

        let mut v_vecs = vec![0u8; k_dim * v_dim];
        let mut r_oil = vec![0u8; cols];
        let mut nib_idx = 0usize;
        for idx in 0..(k_dim * v_dim) {
            let b = raw_rand[nib_idx >> 1];
            v_vecs[idx] = if nib_idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
            nib_idx += 1;
        }
        for idx in 0..cols {
            let b = raw_rand[nib_idx >> 1];
            r_oil[idx] = if nib_idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
            nib_idx += 1;
        }
        zeroize_bytes(&mut raw_rand);

        let mut partial_acc: Vec<Vec<BsVec>> = (0..threads).map(|_| vec![BS_ZERO; shifts]).collect();
        let seed_pk_ref = &sk.pk.seed_pk;
        let v_ref = &v_vecs;

        std::thread::scope(|s| {
            for (tid, acc) in partial_acc.iter_mut().enumerate() {
                let start_r = tid * rows_per_chunk;
                let end_r = (start_r + rows_per_chunk).min(v_dim);
                s.spawn(move || {
                    let mut raw = Vec::new();
                    for r in start_r..end_r {
                        expand_p12_row(spec, seed_pk_ref, r, &mut raw);
                        let cols_p1 = v_dim - r;
                        for offset in 0..cols_p1 {
                            let c = r + offset;
                            let p1_rc = bytes_to_bs(&raw[offset * mb..(offset + 1) * mb], mb);
                            let mut ell = 0usize;
                            for i in 0..k_dim {
                                let vir = v_ref[i * v_dim + r];
                                let vic = v_ref[i * v_dim + c];
                                let diag_s = gf16_mul_ct(vir, vic);
                                bs_xor_mul_scalar(&mut acc[ell], &p1_rc, diag_s, words);
                                ell += 1;
                                for j in (i + 1)..k_dim {
                                    let cross_s = gf16_mul_ct(vir, v_ref[j * v_dim + c])
                                        ^ gf16_mul_ct(vic, v_ref[j * v_dim + r]);
                                    bs_xor_mul_scalar(&mut acc[ell], &p1_rc, cross_s, words);
                                    ell += 1;
                                }
                            }
                        }
                    }
                });
            }
        });

        let mut acc_total = vec![BS_ZERO; shifts];
        for tid in 0..threads {
            for ell in 0..shifts {
                bs_xor_inplace(&mut acc_total[ell], &partial_acc[tid][ell], words);
            }
        }
        for pa in &mut partial_acc {
            zeroize_bs_slice(pa);
        }
        let mut y_v = reduce_shift_accumulators(spec, &acc_total);
        zeroize_bs_slice(&mut acc_total);

        let mut lv_mask_seed = fresh_mask_seed(b"BASTION-MQ-DPA-LV-v9", &sk.prf_key, &salt);
        let mut raw_vmask = vec![0u8; (k_dim * v_dim + 1) / 2];
        bastion_xof_chunks(b"BASTION-MQ-DPA-VMASK-v9", &[&lv_mask_seed], &mut raw_vmask);
        let mut v_share0 = vec![0u8; k_dim * v_dim];
        let mut v_share1 = vec![0u8; k_dim * v_dim];
        for idx in 0..(k_dim * v_dim) {
            let b = raw_vmask[idx >> 1];
            let m_nib = if idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
            v_share0[idx] = v_vecs[idx] ^ m_nib;
            v_share1[idx] = m_nib;
        }
        zeroize_bytes(&mut lv_mask_seed);
        zeroize_bytes(&mut raw_vmask);

        let mut lv = vec![vec![0u8; m]; k_dim * o_dim];
        for j in 0..k_dim {
            for b in 0..o_dim {
                let mut col_bs0 = BS_ZERO;
                let mut col_bs1 = BS_ZERO;
                for r in 0..v_dim {
                    let l_rb = &sk.l_mat[r * o_dim + b];
                    bs_xor_mul_scalar(&mut col_bs0, l_rb, v_share0[j * v_dim + r], words);
                    bs_xor_mul_scalar(&mut col_bs1, l_rb, v_share1[j * v_dim + r], words);
                }
                bs_xor_inplace(&mut col_bs0, &col_bs1, words);
                lv[j * o_dim + b] = bs_to_nibbles(&col_bs0, m);
                zeroize_bs_slice(core::slice::from_mut(&mut col_bs0));
                zeroize_bs_slice(core::slice::from_mut(&mut col_bs1));
            }
        }
        zeroize_bytes(&mut v_share0);
        zeroize_bytes(&mut v_share1);

        let mut mat_a = vec![0u8; m * cols];
        for i in 0..k_dim {
            for b in 0..o_dim {
                let col_idx = i * o_dim + b;
                let mut col_acc = vec![0u8; m];
                for j in 0..k_dim {
                    let ell = shift_index(k_dim, i, j);
                    let mut shifted = shift_reduce_single(spec, &lv[j * o_dim + b], ell);
                    for row in 0..m {
                        col_acc[row] ^= shifted[row];
                    }
                    zeroize_bytes(&mut shifted);
                }
                for row in 0..m {
                    mat_a[row * cols + col_idx] = col_acc[row];
                }
                zeroize_bytes(&mut col_acc);
            }
        }

        let mut rhs = vec![0u8; m];
        for row in 0..m {
            let mut val = target[row] ^ y_v[row];
            for col in 0..cols {
                val ^= gf16_mul_ct(mat_a[row * cols + col], r_oil[col]);
            }
            rhs[row] = val;
        }
        zeroize_bytes(&mut y_v);

        if let Some(mut dx) = solve_linear_gf16_ct(m, cols, &mat_a, &rhs) {
            let mut x_sol = vec![0u8; cols];
            for idx in 0..cols {
                x_sol[idx] = dx[idx] ^ r_oil[idx];
            }

            let mut o_mask_seed = fresh_mask_seed(b"BASTION-MQ-DPA-O-v9", &sk.prf_key, &salt);
            let mut raw_omask = vec![0u8; (v_dim * o_dim + 1) / 2];
            bastion_xof_chunks(b"BASTION-MQ-DPA-OMASK-v9", &[&o_mask_seed], &mut raw_omask);
            let mut raw_vout_mask = vec![0u8; (k_dim * v_dim + 1) / 2];
            bastion_xof_chunks(b"BASTION-MQ-DPA-VOUTMASK-v18", &[&o_mask_seed], &mut raw_vout_mask);
            let mut o_share0 = vec![0u8; v_dim * o_dim];
            let mut o_share1 = vec![0u8; v_dim * o_dim];
            for idx in 0..(v_dim * o_dim) {
                let b = raw_omask[idx >> 1];
                let m_nib = if idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
                o_share0[idx] = sk.o_mat[idx] ^ m_nib;
                o_share1[idx] = m_nib;
            }
            zeroize_bytes(&mut o_mask_seed);
            zeroize_bytes(&mut raw_omask);

            let mut s_nibs = vec![0u8; k_dim * n_dim];
            for i in 0..k_dim {
                let base_s = i * n_dim;
                let base_x = i * o_dim;
                for r in 0..v_dim {
                    let v_idx = i * v_dim + r;
                    let vb = raw_vout_mask[v_idx >> 1];
                    let vm = if v_idx & 1 == 0 { vb & 0x0F } else { (vb >> 4) & 0x0F };
                    let mut val0 = v_vecs[v_idx] ^ vm;
                    let mut val1 = vm;
                    for b in 0..o_dim {
                        let xb = x_sol[base_x + b];
                        val0 ^= gf16_mul_ct(o_share0[r * o_dim + b], xb);
                        val1 ^= gf16_mul_ct(o_share1[r * o_dim + b], xb);
                    }
                    s_nibs[base_s + r] = val0 ^ val1;
                }
                for b in 0..o_dim {
                    s_nibs[base_s + v_dim + b] = x_sol[base_x + b];
                }
            }
            zeroize_bytes(&mut raw_vout_mask);
            zeroize_bytes(&mut o_share0);
            zeroize_bytes(&mut o_share1);

            let mut sig = Vec::with_capacity(spec.sig_bytes());
            sig.extend_from_slice(&salt);
            for idx in 0..((k_dim * n_dim) / 2) {
                sig.push((s_nibs[2 * idx] & 0x0F) | ((s_nibs[2 * idx + 1] & 0x0F) << 4));
            }
            zeroize_bytes(&mut dx);
            zeroize_bytes(&mut r_oil);
            zeroize_bytes(&mut x_sol);
            zeroize_bytes(&mut v_vecs);
            zeroize_bytes(&mut s_nibs);
            zeroize_bytes(&mut mat_a);
            zeroize_bytes(&mut rhs);
            for col in &mut lv {
                zeroize_bytes(col);
            }
            if ct_barrier_u8(verify(&sk.pk, msg, &sig) as u8) != 1 {
                zeroize_bytes(&mut sig);
                panic!("BastionMQ-512 signing fault-injection check failed");
            }
            return sig;
        }

        zeroize_bytes(&mut r_oil);
        zeroize_bytes(&mut v_vecs);
        zeroize_bytes(&mut mat_a);
        zeroize_bytes(&mut rhs);
        for col in &mut lv {
            zeroize_bytes(col);
        }
        attempt = attempt.wrapping_add(1);
        if attempt >= 1024 {
            panic!("BastionMQ-512 signing fault-injection check failed");
        }
    }
}

pub fn verify(pk: &MqPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    let spec = spec_for(pk.variant);
    if sig.len() != spec.sig_bytes() || pk.p3_bytes.len() != spec.p3_terms() * spec.m_bytes() {
        return false;
    }
    let mut salt = [0u8; 64];
    salt.copy_from_slice(&sig[..64]);
    let target = hash_target(spec, pk, msg, &salt);

    let v_dim = spec.v;
    let o_dim = spec.o;
    let k_dim = spec.k;
    let n_dim = spec.n();
    let shifts = spec.shifts();
    let words = spec.m_words();
    let mb = spec.m_bytes();

    let mut s_vecs = vec![0u8; k_dim * n_dim];
    let s_bytes = &sig[64..];
    for idx in 0..(k_dim * n_dim) {
        let b = s_bytes[idx >> 1];
        s_vecs[idx] = if idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
    }

    let (threads, rows_per_chunk) = thread_chunk_params(v_dim);
    let mut partial_acc: Vec<Vec<BsVec>> = (0..threads).map(|_| vec![BS_ZERO; shifts]).collect();

    let seed_pk_ref = &pk.seed_pk;
    let s_ref = &s_vecs;

    std::thread::scope(|sc| {
        for (tid, acc) in partial_acc.iter_mut().enumerate() {
            let start_r = tid * rows_per_chunk;
            let end_r = (start_r + rows_per_chunk).min(v_dim);
            sc.spawn(move || {
                let mut raw = Vec::new();
                for r in start_r..end_r {
                    expand_p12_row(spec, seed_pk_ref, r, &mut raw);
                    let cols_p1 = v_dim - r;
                    for offset in 0..cols_p1 {
                        let c = r + offset;
                        let p1_rc = bytes_to_bs(&raw[offset * mb..(offset + 1) * mb], mb);
                        let mut ell = 0usize;
                        for i in 0..k_dim {
                            let sir = s_ref[i * n_dim + r];
                            let sic = s_ref[i * n_dim + c];
                            let diag_s = gf16_mul_ct(sir, sic);
                            bs_xor_mul_scalar(&mut acc[ell], &p1_rc, diag_s, words);
                            ell += 1;
                            for j in (i + 1)..k_dim {
                                let cross_s = gf16_mul_ct(sir, s_ref[j * n_dim + c])
                                    ^ gf16_mul_ct(sic, s_ref[j * n_dim + r]);
                                bs_xor_mul_scalar(&mut acc[ell], &p1_rc, cross_s, words);
                                ell += 1;
                            }
                        }
                    }
                    for b in 0..o_dim {
                        let idx = cols_p1 + b;
                        let c = v_dim + b;
                        let p2_rb = bytes_to_bs(&raw[idx * mb..(idx + 1) * mb], mb);
                        let mut ell = 0usize;
                        for i in 0..k_dim {
                            let sir = s_ref[i * n_dim + r];
                            let sic = s_ref[i * n_dim + c];
                            let diag_s = gf16_mul_ct(sir, sic);
                            bs_xor_mul_scalar(&mut acc[ell], &p2_rb, diag_s, words);
                            ell += 1;
                            for j in (i + 1)..k_dim {
                                let cross_s = gf16_mul_ct(sir, s_ref[j * n_dim + c])
                                    ^ gf16_mul_ct(sic, s_ref[j * n_dim + r]);
                                bs_xor_mul_scalar(&mut acc[ell], &p2_rb, cross_s, words);
                                ell += 1;
                            }
                        }
                    }
                }
            });
        }
    });

    let mut acc_total = vec![BS_ZERO; shifts];
    for tid in 0..threads {
        for ell in 0..shifts {
            bs_xor_inplace(&mut acc_total[ell], &partial_acc[tid][ell], words);
        }
    }

    let p3_bs = unpack_p3_bs(spec, &pk.p3_bytes);
    let mut term_idx = 0usize;
    for a in 0..o_dim {
        let ra = v_dim + a;
        for b in a..o_dim {
            let cb = v_dim + b;
            let p3_ab = &p3_bs[term_idx];
            let mut ell = 0usize;
            for i in 0..k_dim {
                let sira = s_vecs[i * n_dim + ra];
                let sicb = s_vecs[i * n_dim + cb];
                let diag_s = gf16_mul_ct(sira, sicb);
                bs_xor_mul_scalar(&mut acc_total[ell], p3_ab, diag_s, words);
                ell += 1;
                for j in (i + 1)..k_dim {
                    let cross_s = gf16_mul_ct(sira, s_vecs[j * n_dim + cb])
                        ^ gf16_mul_ct(sicb, s_vecs[j * n_dim + ra]);
                    bs_xor_mul_scalar(&mut acc_total[ell], p3_ab, cross_s, words);
                    ell += 1;
                }
            }
            term_idx += 1;
        }
    }

    let eval = reduce_shift_accumulators(spec, &acc_total);
    ct_eq(&eval, &target)
}

pub fn verify_batch(pk: &MqPublicKey, items: &[(&[u8], &[u8])]) -> bool {
    let spec = spec_for(pk.variant);
    if items.is_empty() || pk.p3_bytes.len() != spec.p3_terms() * spec.m_bytes() {
        return false;
    }
    let batch = items.len();
    let v_dim = spec.v;
    let o_dim = spec.o;
    let k_dim = spec.k;
    let n_dim = spec.n();
    let shifts = spec.shifts();
    let words = spec.m_words();
    let mb = spec.m_bytes();

    let mut targets = Vec::with_capacity(batch);
    let mut all_s = Vec::with_capacity(batch);
    for &(msg, sig) in items {
        if sig.len() != spec.sig_bytes() {
            return false;
        }
        let mut salt = [0u8; 64];
        salt.copy_from_slice(&sig[..64]);
        targets.push(hash_target(spec, pk, msg, &salt));
        let mut s_vecs = vec![0u8; k_dim * n_dim];
        let s_bytes = &sig[64..];
        for idx in 0..(k_dim * n_dim) {
            let b = s_bytes[idx >> 1];
            s_vecs[idx] = if idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
        }
        all_s.push(s_vecs);
    }

    let (threads, rows_per_chunk) = thread_chunk_params(v_dim);
    let mut partial_acc: Vec<Vec<Vec<BsVec>>> = (0..threads)
        .map(|_| (0..batch).map(|_| vec![BS_ZERO; shifts]).collect())
        .collect();

    let seed_pk_ref = &pk.seed_pk;
    let all_s_ref = &all_s;

    std::thread::scope(|sc| {
        for (tid, acc_b) in partial_acc.iter_mut().enumerate() {
            let start_r = tid * rows_per_chunk;
            let end_r = (start_r + rows_per_chunk).min(v_dim);
            sc.spawn(move || {
                let mut raw = Vec::new();
                for r in start_r..end_r {
                    expand_p12_row(spec, seed_pk_ref, r, &mut raw);
                    let cols_p1 = v_dim - r;
                    for offset in 0..cols_p1 {
                        let c = r + offset;
                        let p1_rc = bytes_to_bs(&raw[offset * mb..(offset + 1) * mb], mb);
                        for u in 0..batch {
                            let s_ref = &all_s_ref[u];
                            let mut ell = 0usize;
                            for i in 0..k_dim {
                                let sir = s_ref[i * n_dim + r];
                                let sic = s_ref[i * n_dim + c];
                                let diag_s = gf16_mul_ct(sir, sic);
                                bs_xor_mul_scalar(&mut acc_b[u][ell], &p1_rc, diag_s, words);
                                ell += 1;
                                for j in (i + 1)..k_dim {
                                    let cross_s = gf16_mul_ct(sir, s_ref[j * n_dim + c])
                                        ^ gf16_mul_ct(sic, s_ref[j * n_dim + r]);
                                    bs_xor_mul_scalar(&mut acc_b[u][ell], &p1_rc, cross_s, words);
                                    ell += 1;
                                }
                            }
                        }
                    }
                    for b in 0..o_dim {
                        let idx = cols_p1 + b;
                        let c = v_dim + b;
                        let p2_rb = bytes_to_bs(&raw[idx * mb..(idx + 1) * mb], mb);
                        for u in 0..batch {
                            let s_ref = &all_s_ref[u];
                            let mut ell = 0usize;
                            for i in 0..k_dim {
                                let sir = s_ref[i * n_dim + r];
                                let sic = s_ref[i * n_dim + c];
                                let diag_s = gf16_mul_ct(sir, sic);
                                bs_xor_mul_scalar(&mut acc_b[u][ell], &p2_rb, diag_s, words);
                                ell += 1;
                                for j in (i + 1)..k_dim {
                                    let cross_s = gf16_mul_ct(sir, s_ref[j * n_dim + c])
                                        ^ gf16_mul_ct(sic, s_ref[j * n_dim + r]);
                                    bs_xor_mul_scalar(&mut acc_b[u][ell], &p2_rb, cross_s, words);
                                    ell += 1;
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    let p3_bs = unpack_p3_bs(spec, &pk.p3_bytes);
    let mut all_ok = true;
    for u in 0..batch {
        let mut acc_total = vec![BS_ZERO; shifts];
        for tid in 0..threads {
            for ell in 0..shifts {
                bs_xor_inplace(&mut acc_total[ell], &partial_acc[tid][u][ell], words);
            }
        }
        let s_vecs = &all_s[u];
        let mut term_idx = 0usize;
        for a in 0..o_dim {
            let ra = v_dim + a;
            for b in a..o_dim {
                let cb = v_dim + b;
                let p3_ab = &p3_bs[term_idx];
                let mut ell = 0usize;
                for i in 0..k_dim {
                    let sira = s_vecs[i * n_dim + ra];
                    let sicb = s_vecs[i * n_dim + cb];
                    let diag_s = gf16_mul_ct(sira, sicb);
                    bs_xor_mul_scalar(&mut acc_total[ell], p3_ab, diag_s, words);
                    ell += 1;
                    for j in (i + 1)..k_dim {
                        let cross_s = gf16_mul_ct(sira, s_vecs[j * n_dim + cb])
                            ^ gf16_mul_ct(sicb, s_vecs[j * n_dim + ra]);
                        bs_xor_mul_scalar(&mut acc_total[ell], p3_ab, cross_s, words);
                        ell += 1;
                    }
                }
                term_idx += 1;
            }
        }
        let eval = reduce_shift_accumulators(spec, &acc_total);
        all_ok &= ct_eq(&eval, &targets[u]);
    }
    all_ok
}

pub struct MqVerifierKey {
    pub variant: MqVariant,
    pub pk_commit: [u8; MQ_COMPACT_PK_BYTES],
    p_upper: Vec<BsVec>,
}

impl MqVerifierKey {
    pub fn from_public_key(pk: &MqPublicKey) -> Result<Self, &'static str> {
        let spec = spec_for(pk.variant);
        if pk.p3_bytes.len() != spec.p3_terms() * spec.m_bytes() {
            return Err("Invalid BastionMQ-512 public key length");
        }
        let v_dim = spec.v;
        let o_dim = spec.o;
        let n_dim = spec.n();
        let mb = spec.m_bytes();
        let total_terms = (n_dim * (n_dim + 1)) / 2;
        let pk_commit = pk.compact_commitment();

        let mut p_upper = vec![BS_ZERO; total_terms];
        let mut raw = Vec::new();
        let mut idx = 0usize;
        for r in 0..v_dim {
            expand_p12_row(spec, &pk.seed_pk, r, &mut raw);
            let cols_p1 = v_dim - r;
            for offset in 0..cols_p1 {
                p_upper[idx] = bytes_to_bs(&raw[offset * mb..(offset + 1) * mb], mb);
                idx += 1;
            }
            for b in 0..o_dim {
                let off = cols_p1 + b;
                p_upper[idx] = bytes_to_bs(&raw[off * mb..(off + 1) * mb], mb);
                idx += 1;
            }
        }
        let p3_bs = unpack_p3_bs(spec, &pk.p3_bytes);
        p_upper[idx..].copy_from_slice(&p3_bs);

        Ok(Self {
            variant: pk.variant,
            pk_commit,
            p_upper,
        })
    }

    pub fn verify_precomputed(&self, msg: &[u8], sig: &[u8]) -> bool {
        let spec = spec_for(self.variant);
        if sig.len() != spec.sig_bytes() {
            return false;
        }
        let mb = spec.m_bytes();
        let mut raw_t = vec![0u8; mb];
        bastion_xof_chunks(spec.dom_target, &[&self.pk_commit, msg, &sig[..64]], &mut raw_t);
        let mut target = vec![0u8; spec.m];
        for i in 0..mb {
            target[2 * i] = raw_t[i] & 0x0F;
            target[2 * i + 1] = (raw_t[i] >> 4) & 0x0F;
        }

        let k_dim = spec.k;
        let n_dim = spec.n();
        let shifts = spec.shifts();
        let words = spec.m_words();

        let mut s_vecs = vec![0u8; k_dim * n_dim];
        let s_bytes = &sig[64..];
        for idx in 0..(k_dim * n_dim) {
            let b = s_bytes[idx >> 1];
            s_vecs[idx] = if idx & 1 == 0 { b & 0x0F } else { (b >> 4) & 0x0F };
        }

        let mut buckets: Vec<[BsVec; 16]> = vec![[BS_ZERO; 16]; shifts];
        let mut term_idx = 0usize;
        if k_dim == 1 {
            let b0 = &mut buckets[0];
            for r in 0..n_dim {
                let sr = s_vecs[r];
                if sr == 0 {
                    term_idx += n_dim - r;
                    continue;
                }
                for c in r..n_dim {
                    let sc = s_vecs[c];
                    let prod = gf16_mul_ct(sr, sc) as usize;
                    if prod != 0 {
                        bs_xor_inplace(&mut b0[prod], &self.p_upper[term_idx], words);
                    }
                    term_idx += 1;
                }
            }
        } else {
            for r in 0..n_dim {
                for c in r..n_dim {
                    let p_rc = &self.p_upper[term_idx];
                    let mut ell = 0usize;
                    for i in 0..k_dim {
                        let sir = s_vecs[i * n_dim + r];
                        let sic = s_vecs[i * n_dim + c];
                        let diag_s = gf16_mul_ct(sir, sic) as usize;
                        if diag_s != 0 {
                            bs_xor_inplace(&mut buckets[ell][diag_s], p_rc, words);
                        }
                        ell += 1;
                        for j in (i + 1)..k_dim {
                            let cross_s = (gf16_mul_ct(sir, s_vecs[j * n_dim + c])
                                ^ gf16_mul_ct(sic, s_vecs[j * n_dim + r])) as usize;
                            if cross_s != 0 {
                                bs_xor_inplace(&mut buckets[ell][cross_s], p_rc, words);
                            }
                            ell += 1;
                        }
                    }
                    term_idx += 1;
                }
            }
        }

        let mut acc_total = vec![BS_ZERO; shifts];
        for ell in 0..shifts {
            for s in 1u8..16 {
                bs_xor_mul_scalar(&mut acc_total[ell], &buckets[ell][s as usize], s, words);
            }
        }
        let eval = reduce_shift_accumulators(spec, &acc_total);
        ct_eq(&eval, &target)
    }
}
