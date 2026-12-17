use crate::code_kem::{self, CodeCiphertext, CodePublicKey, CodeSecretKey};
use crate::ct::zeroize_bytes;
use crate::hash::bastion_hash_512_chunks;
use crate::mdpc_kem::{self, BikeCiphertext, BikePublicKey, BikeSecretKey};
use crate::plain_lwe_kem::{self, PlainLweCiphertext, PlainLwePublicKey, PlainLweSecretKey};
use crate::rng::BastionDrbg;

pub const TRI_KEM_PK_BYTES: usize =
    plain_lwe_kem::PLWE_PK_BYTES + code_kem::CODE_PK_BYTES + mdpc_kem::BIKE_PK_BYTES;
pub const TRI_KEM_CT_BYTES: usize =
    plain_lwe_kem::PLWE_CT_BYTES + code_kem::CODE_CT_BYTES + mdpc_kem::BIKE_CT_BYTES;
pub const TRI_KEM_SK_BYTES: usize = 64;
pub const TRI_KEM_SS_BYTES: usize = 64;

#[derive(Clone)]
pub struct TriKemPublicKey {
    pub plwe_pk: PlainLwePublicKey,
    pub code_pk: CodePublicKey,
    pub bike_pk: BikePublicKey,
}

impl TriKemPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TRI_KEM_PK_BYTES);
        out.extend_from_slice(&self.plwe_pk.to_bytes());
        out.extend_from_slice(&self.code_pk.to_bytes());
        out.extend_from_slice(&self.bike_pk.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != TRI_KEM_PK_BYTES {
            return Err("Invalid BastionTriKEM-512 public key length");
        }
        let s1 = plain_lwe_kem::PLWE_PK_BYTES;
        let s2 = s1 + code_kem::CODE_PK_BYTES;
        let plwe_pk = PlainLwePublicKey::from_bytes(&bytes[..s1])?;
        let code_pk = CodePublicKey::from_bytes(&bytes[s1..s2])?;
        let bike_pk = BikePublicKey::from_bytes(&bytes[s2..])?;
        Ok(Self {
            plwe_pk,
            code_pk,
            bike_pk,
        })
    }

    pub fn compact_commitment(&self) -> [u8; 64] {
        let raw = self.to_bytes();
        bastion_hash_512_chunks(b"BASTION-TRIKEM-PK-COMMIT-v9", &[&raw])
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        self.plwe_pk.validate()?;
        self.code_pk.validate()?;
        self.bike_pk.validate()
    }
}

#[derive(Clone)]
pub struct TriKemSecretKey {
    pub seed: [u8; 64],
    pub plwe_sk: PlainLweSecretKey,
    pub code_sk: CodeSecretKey,
    pub bike_sk: BikeSecretKey,
    pub pk: TriKemPublicKey,
}

impl Drop for TriKemSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
    }
}

impl core::fmt::Debug for TriKemSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TriKemSecretKey([REDACTED])")
    }
}

#[derive(Clone)]
pub struct TriKemCiphertext {
    pub plwe_ct: PlainLweCiphertext,
    pub code_ct: CodeCiphertext,
    pub bike_ct: BikeCiphertext,
}

impl TriKemCiphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TRI_KEM_CT_BYTES);
        out.extend_from_slice(&self.plwe_ct.to_bytes());
        out.extend_from_slice(&self.code_ct.to_bytes());
        out.extend_from_slice(&self.bike_ct.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != TRI_KEM_CT_BYTES {
            return Err("Invalid BastionTriKEM-512 ciphertext length");
        }
        let s1 = plain_lwe_kem::PLWE_CT_BYTES;
        let s2 = s1 + code_kem::CODE_CT_BYTES;
        let plwe_ct = PlainLweCiphertext::from_bytes(&bytes[..s1])?;
        let code_ct = CodeCiphertext::from_bytes(&bytes[s1..s2])?;
        let bike_ct = BikeCiphertext::from_bytes(&bytes[s2..])?;
        Ok(Self {
            plwe_ct,
            code_ct,
            bike_ct,
        })
    }
}

fn combine_tri_ss(
    ss_plwe: &[u8; 64],
    ss_code: &[u8; 64],
    ss_bike: &[u8; 64],
    ct_bytes: &[u8],
    pk_commit: &[u8; 64],
) -> [u8; 64] {
    let mut xor_mix = [0u8; 64];
    for i in 0..64 {
        xor_mix[i] = ss_plwe[i] ^ ss_code[i] ^ ss_bike[i];
    }
    let ct_hash = bastion_hash_512_chunks(b"BASTION-TRIKEM-CTH-v9", &[ct_bytes]);
    let mut kdf_part = bastion_hash_512_chunks(
        b"BASTION-TRIKEM-COMBINE-v9",
        &[ss_plwe, ss_code, ss_bike, &ct_hash, pk_commit],
    );
    let mut final_ss = [0u8; 64];
    for i in 0..64 {
        final_ss[i] = xor_mix[i] ^ kdf_part[i];
    }
    zeroize_bytes(&mut xor_mix);
    zeroize_bytes(&mut kdf_part);
    final_ss
}

pub fn keygen_from_seed(mut seed: [u8; 64]) -> (TriKemPublicKey, TriKemSecretKey) {
    let mut seed_plwe = bastion_hash_512_chunks(b"BASTION-TRIKEM-PLWE-SEED-v9", &[&seed]);
    let mut seed_code = bastion_hash_512_chunks(b"BASTION-TRIKEM-CODE-SEED-v9", &[&seed]);
    let mut seed_bike = bastion_hash_512_chunks(b"BASTION-TRIKEM-BIKE-SEED-v9", &[&seed]);
    let (plwe_pk, plwe_sk) = plain_lwe_kem::keygen_from_seed(seed_plwe);
    let (code_pk, code_sk) = code_kem::keygen_from_seed(seed_code);
    let (bike_pk, bike_sk) = mdpc_kem::keygen_from_seed(seed_bike);
    zeroize_bytes(&mut seed_plwe);
    zeroize_bytes(&mut seed_code);
    zeroize_bytes(&mut seed_bike);
    let pk = TriKemPublicKey {
        plwe_pk,
        code_pk,
        bike_pk,
    };
    let sk = TriKemSecretKey {
        seed,
        plwe_sk,
        code_sk,
        bike_sk,
        pk: pk.clone(),
    };
    zeroize_bytes(&mut seed);
    (pk, sk)
}

pub fn keygen() -> Result<(TriKemPublicKey, TriKemSecretKey), &'static str> {
    let mut drbg = BastionDrbg::from_os()?;
    let mut seed = drbg.next_64();
    let res = keygen_from_seed(seed);
    zeroize_bytes(&mut seed);
    Ok(res)
}

pub fn encaps_from_seed(
    pk: &TriKemPublicKey,
    mut seed: [u8; 64],
) -> (TriKemCiphertext, [u8; TRI_KEM_SS_BYTES]) {
    assert!(pk.validate().is_ok(), "Invalid or non-canonical BastionTriKEM-512 public key");
    let mut m_plwe = bastion_hash_512_chunks(b"BASTION-TRIKEM-PLWE-ENC-v9", &[&seed]);
    let mut m_code = bastion_hash_512_chunks(b"BASTION-TRIKEM-CODE-ENC-v9", &[&seed]);
    let mut m_bike = bastion_hash_512_chunks(b"BASTION-TRIKEM-BIKE-ENC-v9", &[&seed]);
    let (plwe_ct, mut ss_plwe) = plain_lwe_kem::encaps_from_seed(&pk.plwe_pk, m_plwe);
    let (code_ct, mut ss_code) = code_kem::encaps_from_seed(&pk.code_pk, m_code);
    let (bike_ct, mut ss_bike) = mdpc_kem::encaps_from_seed(&pk.bike_pk, m_bike);
    let ct = TriKemCiphertext {
        plwe_ct,
        code_ct,
        bike_ct,
    };
    let ct_bytes = ct.to_bytes();
    let pk_commit = pk.compact_commitment();
    let ss = combine_tri_ss(&ss_plwe, &ss_code, &ss_bike, &ct_bytes, &pk_commit);
    zeroize_bytes(&mut m_plwe);
    zeroize_bytes(&mut m_code);
    zeroize_bytes(&mut m_bike);
    zeroize_bytes(&mut ss_plwe);
    zeroize_bytes(&mut ss_code);
    zeroize_bytes(&mut ss_bike);
    zeroize_bytes(&mut seed);
    (ct, ss)
}

pub fn encaps(pk: &TriKemPublicKey) -> Result<(TriKemCiphertext, [u8; TRI_KEM_SS_BYTES]), &'static str> {
    pk.validate()?;
    let mut drbg = BastionDrbg::from_os()?;
    let mut seed = drbg.next_64();
    let res = encaps_from_seed(pk, seed);
    zeroize_bytes(&mut seed);
    Ok(res)
}

pub fn decaps(sk: &TriKemSecretKey, ct: &TriKemCiphertext) -> [u8; TRI_KEM_SS_BYTES] {
    let authoritative_pk = TriKemPublicKey {
        plwe_pk: sk.plwe_sk.pk.clone(),
        code_pk: sk.code_sk.pk.clone(),
        bike_pk: sk.bike_sk.pk.clone(),
    };
    assert!(
        crate::ct::ct_eq(&sk.pk.to_bytes(), &authoritative_pk.to_bytes()),
        "Inconsistent BastionTriKEM-512 secret key public copy"
    );
    let mut ss_plwe = plain_lwe_kem::decaps(&sk.plwe_sk, &ct.plwe_ct);
    let mut ss_code = code_kem::decaps(&sk.code_sk, &ct.code_ct);
    let mut ss_bike = mdpc_kem::decaps(&sk.bike_sk, &ct.bike_ct);
    let ct_bytes = ct.to_bytes();
    let pk_commit = authoritative_pk.compact_commitment();
    let ss = combine_tri_ss(&ss_plwe, &ss_code, &ss_bike, &ct_bytes, &pk_commit);
    zeroize_bytes(&mut ss_plwe);
    zeroize_bytes(&mut ss_code);
    zeroize_bytes(&mut ss_bike);
    ss
}
