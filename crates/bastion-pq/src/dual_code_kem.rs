use crate::code_kem::{self, CodeCiphertext, CodePublicKey, CodeSecretKey};
use crate::ct::zeroize_bytes;
use crate::hash::bastion_hash_512_chunks;
use crate::mdpc_kem::{self, BikeCiphertext, BikePublicKey, BikeSecretKey};
use crate::rng::BastionDrbg;

pub const ZL_KEM_PK_BYTES: usize = mdpc_kem::BIKE_PK_BYTES + code_kem::CODE_PK_BYTES;
pub const ZL_KEM_CT_BYTES: usize = mdpc_kem::BIKE_CT_BYTES + code_kem::CODE_CT_BYTES;
pub const ZL_KEM_SK_BYTES: usize = 64;
pub const ZL_KEM_SS_BYTES: usize = 64;

#[derive(Clone)]
pub struct ZeroLatticeKemPublicKey {
    pub bike_pk: BikePublicKey,
    pub code_pk: CodePublicKey,
}

impl ZeroLatticeKemPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ZL_KEM_PK_BYTES);
        out.extend_from_slice(&self.bike_pk.to_bytes());
        out.extend_from_slice(&self.code_pk.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != ZL_KEM_PK_BYTES {
            return Err("Invalid BastionZeroLatticeKEM-512 public key length");
        }
        let bike_pk = BikePublicKey::from_bytes(&bytes[..mdpc_kem::BIKE_PK_BYTES])?;
        let code_pk = CodePublicKey::from_bytes(&bytes[mdpc_kem::BIKE_PK_BYTES..])?;
        Ok(Self { bike_pk, code_pk })
    }

    pub fn compact_commitment(&self) -> [u8; 64] {
        let raw = self.to_bytes();
        bastion_hash_512_chunks(b"BASTION-ZLKEM-PK-COMMIT-v9", &[&raw])
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        self.bike_pk.validate()?;
        self.code_pk.validate()
    }
}

#[derive(Clone)]
pub struct ZeroLatticeKemSecretKey {
    pub seed: [u8; 64],
    pub bike_sk: BikeSecretKey,
    pub code_sk: CodeSecretKey,
    pub pk: ZeroLatticeKemPublicKey,
}

impl Drop for ZeroLatticeKemSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
    }
}

impl core::fmt::Debug for ZeroLatticeKemSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ZeroLatticeKemSecretKey([REDACTED])")
    }
}

#[derive(Clone)]
pub struct ZeroLatticeKemCiphertext {
    pub bike_ct: BikeCiphertext,
    pub code_ct: CodeCiphertext,
}

impl ZeroLatticeKemCiphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ZL_KEM_CT_BYTES);
        out.extend_from_slice(&self.bike_ct.to_bytes());
        out.extend_from_slice(&self.code_ct.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != ZL_KEM_CT_BYTES {
            return Err("Invalid BastionZeroLatticeKEM-512 ciphertext length");
        }
        let bike_ct = BikeCiphertext::from_bytes(&bytes[..mdpc_kem::BIKE_CT_BYTES])?;
        let code_ct = CodeCiphertext::from_bytes(&bytes[mdpc_kem::BIKE_CT_BYTES..])?;
        Ok(Self { bike_ct, code_ct })
    }
}

fn combine_dual_code_ss(
    ss_bike: &[u8; 64],
    ss_code: &[u8; 64],
    ct_bytes: &[u8],
    pk_commit: &[u8; 64],
) -> [u8; 64] {
    let mut xor_ss = [0u8; 64];
    for i in 0..64 {
        xor_ss[i] = ss_bike[i] ^ ss_code[i];
    }
    let mut kdf_part = bastion_hash_512_chunks(
        b"BASTION-ZLKEM-COMBINER-v9",
        &[&xor_ss, ss_bike, ss_code, pk_commit, ct_bytes],
    );
    let mut combined = [0u8; 64];
    for i in 0..64 {
        combined[i] = xor_ss[i] ^ kdf_part[i];
    }
    zeroize_bytes(&mut xor_ss);
    zeroize_bytes(&mut kdf_part);
    combined
}

pub fn keygen_from_seed(mut seed: [u8; 64]) -> (ZeroLatticeKemPublicKey, ZeroLatticeKemSecretKey) {
    let mut bike_seed = bastion_hash_512_chunks(b"BASTION-ZLKEM-BIKE-SEED-v9", &[&seed]);
    let mut code_seed = bastion_hash_512_chunks(b"BASTION-ZLKEM-CODE-SEED-v9", &[&seed]);
    let (bike_pk, bike_sk) = mdpc_kem::keygen_from_seed(bike_seed);
    let (code_pk, code_sk) = code_kem::keygen_from_seed(code_seed);
    zeroize_bytes(&mut bike_seed);
    zeroize_bytes(&mut code_seed);
    let pk = ZeroLatticeKemPublicKey { bike_pk, code_pk };
    let sk = ZeroLatticeKemSecretKey {
        seed,
        bike_sk,
        code_sk,
        pk: pk.clone(),
    };
    zeroize_bytes(&mut seed);
    (pk, sk)
}

pub fn keygen() -> Result<(ZeroLatticeKemPublicKey, ZeroLatticeKemSecretKey), &'static str> {
    let mut drbg = BastionDrbg::from_os()?;
    let mut seed = drbg.next_64();
    let res = keygen_from_seed(seed);
    zeroize_bytes(&mut seed);
    Ok(res)
}

pub fn encaps(
    pk: &ZeroLatticeKemPublicKey,
) -> Result<(ZeroLatticeKemCiphertext, [u8; ZL_KEM_SS_BYTES]), &'static str> {
    pk.validate()?;
    let mut drbg = BastionDrbg::from_os()?;
    let mut seed = drbg.next_64();
    let res = encaps_from_seed(pk, seed);
    zeroize_bytes(&mut seed);
    Ok(res)
}

pub fn encaps_from_seed(
    pk: &ZeroLatticeKemPublicKey,
    mut seed: [u8; 64],
) -> (ZeroLatticeKemCiphertext, [u8; ZL_KEM_SS_BYTES]) {
    assert!(pk.validate().is_ok(), "Invalid or non-canonical BastionZeroLatticeKEM-512 public key");
    let mut bike_m = bastion_hash_512_chunks(b"BASTION-ZLKEM-BIKE-ENC-v9", &[&seed]);
    let mut code_m = bastion_hash_512_chunks(b"BASTION-ZLKEM-CODE-ENC-v9", &[&seed]);
    let (bike_ct, mut ss_bike) = mdpc_kem::encaps_from_seed(&pk.bike_pk, bike_m);
    let (code_ct, mut ss_code) = code_kem::encaps_from_seed(&pk.code_pk, code_m);
    let ct = ZeroLatticeKemCiphertext { bike_ct, code_ct };
    let ct_bytes = ct.to_bytes();
    let pk_commit = pk.compact_commitment();
    let ss = combine_dual_code_ss(&ss_bike, &ss_code, &ct_bytes, &pk_commit);
    zeroize_bytes(&mut bike_m);
    zeroize_bytes(&mut code_m);
    zeroize_bytes(&mut seed);
    zeroize_bytes(&mut ss_bike);
    zeroize_bytes(&mut ss_code);
    (ct, ss)
}

pub fn decaps(sk: &ZeroLatticeKemSecretKey, ct: &ZeroLatticeKemCiphertext) -> [u8; ZL_KEM_SS_BYTES] {
    let authoritative_pk = ZeroLatticeKemPublicKey {
        bike_pk: sk.bike_sk.pk.clone(),
        code_pk: sk.code_sk.pk.clone(),
    };
    assert!(
        crate::ct::ct_eq(&sk.pk.to_bytes(), &authoritative_pk.to_bytes()),
        "Inconsistent BastionZeroLatticeKEM-512 secret key public copy"
    );
    let mut ss_bike = mdpc_kem::decaps(&sk.bike_sk, &ct.bike_ct);
    let mut ss_code = code_kem::decaps(&sk.code_sk, &ct.code_ct);
    let ct_bytes = ct.to_bytes();
    let pk_commit = authoritative_pk.compact_commitment();
    let ss = combine_dual_code_ss(&ss_bike, &ss_code, &ct_bytes, &pk_commit);
    zeroize_bytes(&mut ss_bike);
    zeroize_bytes(&mut ss_code);
    ss
}
