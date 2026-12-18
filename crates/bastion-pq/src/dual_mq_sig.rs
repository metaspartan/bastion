use crate::ct::{ct_barrier_u8, ct_eq, zeroize_bytes};
use crate::hash::bastion_hash_512_chunks;
use crate::mq_sig::{self, MqPublicKey, MqSecretKey, MqVariant};
use crate::zkp_sd_sig::{self, ZkpSdPublicKey, ZkpSdSecretKey};

pub const DUAL_MQ_PK_BYTES: usize = mq_sig::MQ_TINY_PK_BYTES + zkp_sd_sig::ZKP_PK_BYTES;
pub const DUAL_MQ_COMPACT_PK_BYTES: usize = 64;
pub const DUAL_MQ_SK_BYTES: usize = 64;
pub const DUAL_MQ_SIG_BYTES: usize = mq_sig::MQ_TINY_SIG_BYTES + zkp_sd_sig::ZKP_Q256_SIG_BYTES;

#[derive(Clone)]
pub struct DualMqPublicKey {
    pub mq_pk: MqPublicKey,
    pub zkp_pk: ZkpSdPublicKey,
}

impl DualMqPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DUAL_MQ_PK_BYTES);
        out.extend_from_slice(&self.mq_pk.to_bytes());
        out.extend_from_slice(&self.zkp_pk.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != DUAL_MQ_PK_BYTES {
            return Err("Invalid BastionDualMQ-512 public key length");
        }
        let mq_pk = MqPublicKey::from_bytes_variant(
            MqVariant::Tiny240,
            &bytes[..mq_sig::MQ_TINY_PK_BYTES],
        )?;
        let zkp_pk = ZkpSdPublicKey::from_bytes(&bytes[mq_sig::MQ_TINY_PK_BYTES..])?;
        Ok(Self { mq_pk, zkp_pk })
    }

    pub fn compact_commitment(&self) -> [u8; DUAL_MQ_COMPACT_PK_BYTES] {
        let raw = self.to_bytes();
        bastion_hash_512_chunks(b"BASTION-DUALMQ-PK-COMMIT-v9", &[&raw])
    }
}

#[derive(Clone)]
pub struct DualMqSecretKey {
    pub seed: [u8; 64],
    pub mq_sk: MqSecretKey,
    pub zkp_sk: ZkpSdSecretKey,
    pub pk: DualMqPublicKey,
}

impl Drop for DualMqSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
    }
}

impl core::fmt::Debug for DualMqSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DualMqSecretKey([REDACTED])")
    }
}

fn bound_transcript(pk_commit: &[u8; 64], ctx: &[u8], msg: &[u8]) -> [u8; 64] {
    bastion_hash_512_chunks(
        b"BASTION-DUALMQ-TRANSCRIPT-v9",
        &[pk_commit, &(ctx.len() as u64).to_le_bytes(), ctx, msg],
    )
}

pub fn keygen_from_seed(mut seed: [u8; 64]) -> (DualMqPublicKey, DualMqSecretKey) {
    let mut mq_seed = bastion_hash_512_chunks(b"BASTION-DUALMQ-MQSEED-v9", &[&seed]);
    let mut zkp_seed = bastion_hash_512_chunks(b"BASTION-DUALMQ-ZKPSEED-v9", &[&seed]);
    let (mq_pk, mq_sk) = mq_sig::keygen_tiny_from_seed(mq_seed);
    let (zkp_pk, zkp_sk) = zkp_sd_sig::keygen_from_seed(zkp_seed);
    zeroize_bytes(&mut mq_seed);
    zeroize_bytes(&mut zkp_seed);
    let pk = DualMqPublicKey { mq_pk, zkp_pk };
    let sk = DualMqSecretKey {
        seed,
        mq_sk,
        zkp_sk,
        pk: pk.clone(),
    };
    zeroize_bytes(&mut seed);
    (pk, sk)
}

pub fn sign_hedged(sk: &DualMqSecretKey, ctx: &[u8], msg: &[u8], opt_rand: &[u8; 64]) -> Vec<u8> {
    assert_eq!(sk.mq_sk.variant, MqVariant::Tiny240);
    assert_eq!(sk.pk.mq_pk.variant, MqVariant::Tiny240);
    assert_eq!(sk.mq_sk.pk.variant, MqVariant::Tiny240);
    let authoritative_pk = DualMqPublicKey {
        mq_pk: sk.mq_sk.pk.clone(),
        zkp_pk: sk.zkp_sk.pk.clone(),
    };
    assert!(
        ct_eq(&sk.pk.to_bytes(), &authoritative_pk.to_bytes()),
        "Inconsistent BastionDualMQ-512 secret key public copy"
    );
    let pk_commit = authoritative_pk.compact_commitment();
    let digest = bound_transcript(&pk_commit, ctx, msg);
    let mut r_mq = bastion_hash_512_chunks(b"BASTION-DUALMQ-RMQ-v9", &[opt_rand, &digest]);
    let mut r_zkp = bastion_hash_512_chunks(b"BASTION-DUALMQ-RZKP-v9", &[opt_rand, &digest]);
    let mq_s = mq_sig::sign_hedged(&sk.mq_sk, &digest, &r_mq);
    let zkp_s = zkp_sd_sig::sign_q256_hedged(&sk.zkp_sk, &digest, &r_zkp);
    zeroize_bytes(&mut r_mq);
    zeroize_bytes(&mut r_zkp);
    let mut out = Vec::with_capacity(DUAL_MQ_SIG_BYTES);
    out.extend_from_slice(&mq_s);
    out.extend_from_slice(&zkp_s);
    out
}

pub fn verify(pk: &DualMqPublicKey, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.mq_pk.variant != MqVariant::Tiny240 || sig.len() != DUAL_MQ_SIG_BYTES {
        return false;
    }
    let pk_commit = pk.compact_commitment();
    let digest = bound_transcript(&pk_commit, ctx, msg);
    let mq_ok = mq_sig::verify(&pk.mq_pk, &digest, &sig[..mq_sig::MQ_TINY_SIG_BYTES]) as u8;
    let zkp_ok =
        zkp_sd_sig::verify_q256(&pk.zkp_pk, &digest, &sig[mq_sig::MQ_TINY_SIG_BYTES..]) as u8;
    ct_barrier_u8(mq_ok & zkp_ok) == 1
}
