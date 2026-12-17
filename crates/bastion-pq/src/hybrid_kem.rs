use crate::code_kem::{
    self, CodeCiphertext, CodePublicKey, CodeSecretKey, CODE_CT_BYTES, CODE_PK_BYTES,
};
use crate::hash::bastion_hash_512_chunks;
use crate::plain_lwe_kem::{
    self, PlainLweCiphertext, PlainLwePublicKey, PlainLweSecretKey, PLWE_CT_BYTES, PLWE_PK_BYTES,
};
use crate::rng::BastionDrbg;

pub const HYBRID_KEM_PK_BYTES: usize = CODE_PK_BYTES + PLWE_PK_BYTES;
pub const HYBRID_KEM_CT_BYTES: usize = CODE_CT_BYTES + PLWE_CT_BYTES;
pub const COMPACT_KEM_SK_BYTES: usize = 64;

#[derive(Clone)]
pub struct CompactKemSecretKey {
    pub master_seed: [u8; COMPACT_KEM_SK_BYTES],
}

impl CompactKemSecretKey {
    pub fn to_bytes(&self) -> [u8; COMPACT_KEM_SK_BYTES] {
        self.master_seed
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != COMPACT_KEM_SK_BYTES {
            return Err("Invalid compact KEM secret key length");
        }
        let mut master_seed = [0u8; COMPACT_KEM_SK_BYTES];
        master_seed.copy_from_slice(bytes);
        Ok(Self { master_seed })
    }

    pub fn expand(&self) -> (BastionKemPublicKey, BastionKemSecretKey) {
        keygen_from_seed(self.master_seed)
    }
}

impl Drop for CompactKemSecretKey {
    fn drop(&mut self) {
        crate::ct::zeroize_bytes(&mut self.master_seed);
    }
}

impl core::fmt::Debug for CompactKemSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CompactKemSecretKey([REDACTED])")
    }
}

#[derive(Clone)]
pub struct BastionKemPublicKey {
    pub code_pk: CodePublicKey,
    pub plwe_pk: PlainLwePublicKey,
}

impl BastionKemPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_KEM_PK_BYTES);
        out.extend_from_slice(&self.code_pk.to_bytes());
        out.extend_from_slice(&self.plwe_pk.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != HYBRID_KEM_PK_BYTES {
            return Err("Invalid BastionKEM-512 public key length");
        }
        let code_pk = CodePublicKey::from_bytes(&bytes[..CODE_PK_BYTES])?;
        let plwe_pk = PlainLwePublicKey::from_bytes(&bytes[CODE_PK_BYTES..])?;
        Ok(Self { code_pk, plwe_pk })
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        self.code_pk.validate()?;
        self.plwe_pk.validate()
    }
}

#[derive(Clone)]
pub struct BastionKemSecretKey {
    pub code_sk: CodeSecretKey,
    pub plwe_sk: PlainLweSecretKey,
}

impl core::fmt::Debug for BastionKemSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BastionKemSecretKey([REDACTED])")
    }
}

#[derive(Clone)]
pub struct BastionKemCiphertext {
    pub code_ct: CodeCiphertext,
    pub plwe_ct: PlainLweCiphertext,
}

impl BastionKemCiphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_KEM_CT_BYTES);
        out.extend_from_slice(&self.code_ct.to_bytes());
        out.extend_from_slice(&self.plwe_ct.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != HYBRID_KEM_CT_BYTES {
            return Err("Invalid BastionKEM-512 ciphertext length");
        }
        let code_ct = CodeCiphertext::from_bytes(&bytes[..CODE_CT_BYTES])?;
        let plwe_ct = PlainLweCiphertext::from_bytes(&bytes[CODE_CT_BYTES..])?;
        Ok(Self { code_ct, plwe_ct })
    }
}

fn combine_shared_secrets(
    ss_code: &[u8; 64],
    ss_plwe: &[u8; 64],
    ct_bytes: &[u8],
    pk_bytes: &[u8],
) -> [u8; 64] {
    let mut xor_mix = [0u8; 64];
    for i in 0..64 {
        xor_mix[i] = ss_code[i] ^ ss_plwe[i];
    }
    let pk_hash = bastion_hash_512_chunks(b"BASTION-HYBRID-KEM-PKH-v1", &[pk_bytes]);
    let ct_hash = bastion_hash_512_chunks(b"BASTION-HYBRID-KEM-CTH-v1", &[ct_bytes]);
    let mut kdf_part = bastion_hash_512_chunks(
        b"BASTION-HYBRID-KEM-COMBINE-v1",
        &[ss_code, ss_plwe, &ct_hash, &pk_hash],
    );
    let mut final_ss = [0u8; 64];
    for i in 0..64 {
        final_ss[i] = xor_mix[i] ^ kdf_part[i];
    }
    crate::ct::zeroize_bytes(&mut xor_mix);
    crate::ct::zeroize_bytes(&mut kdf_part);
    final_ss
}

pub fn keygen_from_seed(mut seed: [u8; 64]) -> (BastionKemPublicKey, BastionKemSecretKey) {
    let mut seed_code = bastion_hash_512_chunks(b"BASTION-HYBRID-KEM-KG-CODE-v1", &[&seed]);
    let mut seed_plwe = bastion_hash_512_chunks(b"BASTION-HYBRID-KEM-KG-PLWE-v1", &[&seed]);
    let (code_pk, code_sk) = code_kem::keygen_from_seed(seed_code);
    let (plwe_pk, plwe_sk) = plain_lwe_kem::keygen_from_seed(seed_plwe);
    crate::ct::zeroize_bytes(&mut seed_code);
    crate::ct::zeroize_bytes(&mut seed_plwe);
    crate::ct::zeroize_bytes(&mut seed);
    (
        BastionKemPublicKey { code_pk, plwe_pk },
        BastionKemSecretKey { code_sk, plwe_sk },
    )
}

pub fn keygen() -> Result<(BastionKemPublicKey, BastionKemSecretKey), &'static str> {
    let mut drbg = BastionDrbg::from_os()?;
    let mut seed = drbg.next_64();
    let res = keygen_from_seed(seed);
    crate::ct::zeroize_bytes(&mut seed);
    Ok(res)
}

pub fn encaps_from_seed(
    pk: &BastionKemPublicKey,
    mut seed: [u8; 64],
) -> (BastionKemCiphertext, [u8; 64]) {
    assert!(pk.validate().is_ok(), "Invalid or non-canonical BastionKEM-512 public key");
    let mut m_code = bastion_hash_512_chunks(b"BASTION-HYBRID-KEM-ENC-CODE-v1", &[&seed]);
    let mut m_plwe = bastion_hash_512_chunks(b"BASTION-HYBRID-KEM-ENC-PLWE-v1", &[&seed]);
    let (code_ct, mut ss_code) = code_kem::encaps_from_seed(&pk.code_pk, m_code);
    let (plwe_ct, mut ss_plwe) = plain_lwe_kem::encaps_from_seed(&pk.plwe_pk, m_plwe);
    let ct = BastionKemCiphertext { code_ct, plwe_ct };
    let ct_bytes = ct.to_bytes();
    let pk_bytes = pk.to_bytes();
    let ss = combine_shared_secrets(&ss_code, &ss_plwe, &ct_bytes, &pk_bytes);
    crate::ct::zeroize_bytes(&mut m_code);
    crate::ct::zeroize_bytes(&mut m_plwe);
    crate::ct::zeroize_bytes(&mut ss_code);
    crate::ct::zeroize_bytes(&mut ss_plwe);
    crate::ct::zeroize_bytes(&mut seed);
    (ct, ss)
}

pub fn encaps(
    pk: &BastionKemPublicKey,
) -> Result<(BastionKemCiphertext, [u8; 64]), &'static str> {
    pk.validate()?;
    let mut drbg = BastionDrbg::from_os()?;
    let mut seed = drbg.next_64();
    let res = encaps_from_seed(pk, seed);
    crate::ct::zeroize_bytes(&mut seed);
    Ok(res)
}

pub fn decaps(sk: &BastionKemSecretKey, ct: &BastionKemCiphertext) -> [u8; 64] {
    let mut ss_code = code_kem::decaps(&sk.code_sk, &ct.code_ct);
    let mut ss_plwe = plain_lwe_kem::decaps(&sk.plwe_sk, &ct.plwe_ct);
    let pk = BastionKemPublicKey {
        code_pk: sk.code_sk.pk.clone(),
        plwe_pk: sk.plwe_sk.pk.clone(),
    };
    let ct_bytes = ct.to_bytes();
    let pk_bytes = pk.to_bytes();
    let ss = combine_shared_secrets(&ss_code, &ss_plwe, &ct_bytes, &pk_bytes);
    crate::ct::zeroize_bytes(&mut ss_code);
    crate::ct::zeroize_bytes(&mut ss_plwe);
    ss
}
