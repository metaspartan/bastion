use crate::hash::bastion_hash_512_chunks;
use crate::rng::BastionDrbg;
use crate::slh_sig::{self, SlhPublicKey, SlhSecretKey, SLH_PK_BYTES, SLH_SIG_BYTES};
use crate::zkp_sd_sig::{self, ZkpSdPublicKey, ZkpSdSecretKey, ZKP_PK_BYTES, ZKP_SIG_BYTES};

pub const HYBRID_SIG_PK_BYTES: usize = SLH_PK_BYTES + ZKP_PK_BYTES;
pub const HYBRID_SIG_BYTES: usize = 8 + SLH_SIG_BYTES + ZKP_SIG_BYTES;
pub const COMPACT_SIG_PK_BYTES: usize = 64;
pub const COMPACT_SIG_SK_BYTES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CompactSigPublicKey {
    pub commitment: [u8; COMPACT_SIG_PK_BYTES],
}

impl CompactSigPublicKey {
    pub fn from_full(pk: &BastionSigPublicKey) -> Self {
        let raw = pk.to_bytes();
        let commitment = bastion_hash_512_chunks(b"BASTION-SIG-PK-COMMIT-v1", &[&raw]);
        Self { commitment }
    }

    pub fn to_bytes(&self) -> [u8; COMPACT_SIG_PK_BYTES] {
        self.commitment
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != COMPACT_SIG_PK_BYTES {
            return Err("Invalid compact signature public key length");
        }
        let mut commitment = [0u8; COMPACT_SIG_PK_BYTES];
        commitment.copy_from_slice(bytes);
        Ok(Self { commitment })
    }
}

#[derive(Clone)]
pub struct CompactSigSecretKey {
    pub master_seed: [u8; COMPACT_SIG_SK_BYTES],
}

impl CompactSigSecretKey {
    pub fn to_bytes(&self) -> [u8; COMPACT_SIG_SK_BYTES] {
        self.master_seed
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != COMPACT_SIG_SK_BYTES {
            return Err("Invalid compact signature secret key length");
        }
        let mut master_seed = [0u8; COMPACT_SIG_SK_BYTES];
        master_seed.copy_from_slice(bytes);
        Ok(Self { master_seed })
    }

    pub fn expand(&self) -> (BastionSigPublicKey, BastionSigSecretKey) {
        keygen_from_seed(self.master_seed)
    }
}

impl Drop for CompactSigSecretKey {
    fn drop(&mut self) {
        crate::ct::zeroize_bytes(&mut self.master_seed);
    }
}

impl core::fmt::Debug for CompactSigSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CompactSigSecretKey([REDACTED])")
    }
}

#[derive(Clone)]
pub struct SelfContainedSignature {
    pub full_pk: BastionSigPublicKey,
    pub sig: BastionSignature,
}

pub fn sign_compact_hedged(
    sk: &BastionSigSecretKey,
    context: &[u8],
    msg: &[u8],
    opt_rand: &[u8; 64],
) -> SelfContainedSignature {
    let full_pk = BastionSigPublicKey {
        slh_pk: sk.slh_sk.pk.clone(),
        zkp_pk: sk.zkp_sk.pk.clone(),
    };
    let sig = sign_hedged(sk, context, msg, opt_rand);
    SelfContainedSignature { full_pk, sig }
}

pub fn verify_compact(
    compact_pk: &CompactSigPublicKey,
    context: &[u8],
    msg: &[u8],
    envelope: &SelfContainedSignature,
) -> bool {
    let recomputed = CompactSigPublicKey::from_full(&envelope.full_pk);
    if !crate::ct::ct_eq(&compact_pk.commitment, &recomputed.commitment) {
        return false;
    }
    verify(&envelope.full_pk, context, msg, &envelope.sig)
}

#[derive(Clone)]
pub struct BastionSigPublicKey {
    pub slh_pk: SlhPublicKey,
    pub zkp_pk: ZkpSdPublicKey,
}

impl BastionSigPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_SIG_PK_BYTES);
        out.extend_from_slice(&self.slh_pk.to_bytes());
        out.extend_from_slice(&self.zkp_pk.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != HYBRID_SIG_PK_BYTES {
            return Err("Invalid BastionSig-512 public key length");
        }
        let slh_pk = SlhPublicKey::from_bytes(&bytes[..SLH_PK_BYTES])?;
        let zkp_pk = ZkpSdPublicKey::from_bytes(&bytes[SLH_PK_BYTES..])?;
        Ok(Self { slh_pk, zkp_pk })
    }
}

#[derive(Clone)]
pub struct BastionSigSecretKey {
    pub slh_sk: SlhSecretKey,
    pub zkp_sk: ZkpSdSecretKey,
}

impl core::fmt::Debug for BastionSigSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BastionSigSecretKey([REDACTED])")
    }
}

#[derive(Clone)]
pub struct BastionSignature {
    pub slh_sig: Vec<u8>,
    pub zkp_sig: Vec<u8>,
}

impl BastionSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.slh_sig.len() + self.zkp_sig.len());
        out.extend_from_slice(&(self.slh_sig.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.zkp_sig.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.slh_sig);
        out.extend_from_slice(&self.zkp_sig);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 8 {
            return Err("Invalid BastionSig-512 signature header");
        }
        let slh_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let zkp_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        if slh_len != SLH_SIG_BYTES || zkp_len != ZKP_SIG_BYTES || bytes.len() != 8 + slh_len + zkp_len {
            return Err("Invalid BastionSig-512 signature length");
        }
        Ok(Self {
            slh_sig: bytes[8..8 + slh_len].to_vec(),
            zkp_sig: bytes[8 + slh_len..].to_vec(),
        })
    }
}

fn bound_transcript(pk: &BastionSigPublicKey, context: &[u8], msg: &[u8]) -> [u8; 64] {
    let pk_bytes = pk.to_bytes();
    let ctx_len = (context.len() as u64).to_le_bytes();
    bastion_hash_512_chunks(
        b"BASTION-HYBRID-SIG-BIND-v1",
        &[&pk_bytes, &ctx_len, context, msg],
    )
}

pub fn validate_secret_key(sk: &BastionSigSecretKey) -> bool {
    let ok_slh = slh_sig::validate_secret_key(&sk.slh_sk) as u8;
    let ok_zkp = zkp_sd_sig::validate_secret_key(&sk.zkp_sk) as u8;
    crate::ct::ct_barrier_u8(ok_slh & ok_zkp) == 1
}

pub fn keygen_from_seed(mut seed: [u8; 64]) -> (BastionSigPublicKey, BastionSigSecretKey) {
    let mut seed_slh = bastion_hash_512_chunks(b"BASTION-HYBRID-SIG-KG-SLH-v1", &[&seed]);
    let mut seed_zkp = bastion_hash_512_chunks(b"BASTION-HYBRID-SIG-KG-ZKP-v1", &[&seed]);
    let (slh_pk, slh_sk) = slh_sig::keygen_from_seed(seed_slh);
    let (zkp_pk, zkp_sk) = zkp_sd_sig::keygen_from_seed(seed_zkp);
    crate::ct::zeroize_bytes(&mut seed_slh);
    crate::ct::zeroize_bytes(&mut seed_zkp);
    crate::ct::zeroize_bytes(&mut seed);
    (
        BastionSigPublicKey { slh_pk, zkp_pk },
        BastionSigSecretKey { slh_sk, zkp_sk },
    )
}

pub fn keygen() -> Result<(BastionSigPublicKey, BastionSigSecretKey), &'static str> {
    let mut drbg = BastionDrbg::from_os()?;
    let mut seed = drbg.next_64();
    let res = keygen_from_seed(seed);
    crate::ct::zeroize_bytes(&mut seed);
    Ok(res)
}

pub fn sign_hedged(
    sk: &BastionSigSecretKey,
    context: &[u8],
    msg: &[u8],
    opt_rand: &[u8; 64],
) -> BastionSignature {
    let pk = BastionSigPublicKey {
        slh_pk: sk.slh_sk.pk.clone(),
        zkp_pk: sk.zkp_sk.pk.clone(),
    };
    let digest = bound_transcript(&pk, context, msg);
    let mut rand_slh = bastion_hash_512_chunks(b"BASTION-HYBRID-SIG-R-SLH-v1", &[opt_rand, &digest]);
    let mut rand_zkp = bastion_hash_512_chunks(b"BASTION-HYBRID-SIG-R-ZKP-v1", &[opt_rand, &digest]);

    let slh_sig = slh_sig::sign_hedged(&sk.slh_sk, &digest, &rand_slh);
    let zkp_sig = zkp_sd_sig::sign_hedged(&sk.zkp_sk, &digest, &rand_zkp);
    crate::ct::zeroize_bytes(&mut rand_slh);
    crate::ct::zeroize_bytes(&mut rand_zkp);
    BastionSignature { slh_sig, zkp_sig }
}

pub fn sign(
    sk: &BastionSigSecretKey,
    context: &[u8],
    msg: &[u8],
) -> Result<BastionSignature, &'static str> {
    let mut drbg = BastionDrbg::from_os()?;
    let mut opt_rand = drbg.next_64();
    let sig = sign_hedged(sk, context, msg, &opt_rand);
    crate::ct::zeroize_bytes(&mut opt_rand);
    Ok(sig)
}

pub fn verify(pk: &BastionSigPublicKey, context: &[u8], msg: &[u8], sig: &BastionSignature) -> bool {
    let digest = bound_transcript(pk, context, msg);
    let ok_slh = slh_sig::verify(&pk.slh_pk, &digest, &sig.slh_sig) as u8;
    let ok_zkp = zkp_sd_sig::verify(&pk.zkp_pk, &digest, &sig.zkp_sig) as u8;
    crate::ct::ct_barrier_u8(ok_slh & ok_zkp) == 1
}
