use crate::aead;
use crate::code_kem;
use crate::ct::{ct_all_lt_usize, ct_eq, ct_sort_usize, gf256_inv_ct, gf256_mul_ct, zeroize_bytes};
use crate::dual_code_kem::{
    self, ZeroLatticeKemCiphertext, ZeroLatticeKemPublicKey, ZeroLatticeKemSecretKey,
};
use crate::hash::bastion_hash_512;
use crate::hybrid_sig::{self, BastionSigPublicKey, BastionSigSecretKey, BastionSignature};
use crate::mdpc_kem::{self, BikeCiphertext, BikePublicKey, BikeSecretKey};
use crate::mq_sig::{self, MqPublicKey, MqSecretKey, MqVariant};
use crate::mqom_sig;
#[cfg(feature = "plain-lwe")]
use crate::plain_lwe_kem;
use crate::rng;
#[cfg(feature = "plain-lwe")]
use crate::tri_kem::{self, TriKemCiphertext, TriKemPublicKey, TriKemSecretKey};
use crate::zkp_sd_sig;
use core::fmt;

pub const SEALED_BOX_MAGIC: [u8; 4] = *b"BPQ9";
pub const SIGNED_MSG_MAGIC: [u8; 4] = *b"BMQ9";
pub const VAULT_BOX_MAGIC: [u8; 4] = *b"BPV9";
pub const FORTRESS_BOX_MAGIC: [u8; 4] = *b"BPF9";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BastionError {
    RngFailure,
    InvalidHeader,
    InvalidLength,
    DecryptionFailed,
    SignatureInvalid,
    KeyParseError,
    SelfTestFailed,
}

impl fmt::Display for BastionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BastionError::RngFailure => write!(f, "OS CSPRNG failure"),
            BastionError::InvalidHeader => write!(f, "Invalid BastionPQ wire magic header"),
            BastionError::InvalidLength => write!(f, "Invalid or truncated BastionPQ payload length"),
            BastionError::DecryptionFailed => write!(f, "AEAD authentication tag verification failed"),
            BastionError::SignatureInvalid => write!(f, "Post-quantum signature verification failed"),
            BastionError::KeyParseError => write!(f, "Malformed BastionPQ public or secret key"),
            BastionError::SelfTestFailed => write!(f, "Power-on cryptographic self-test failed"),
        }
    }
}

impl std::error::Error for BastionError {}

pub struct SecretBytes<const N: usize> {
    inner: [u8; N],
}

impl<const N: usize> SecretBytes<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self { inner: bytes }
    }

    pub fn random() -> Result<Self, BastionError> {
        let mut s = Self { inner: [0u8; N] };
        rng::fill_os_random(&mut s.inner).map_err(|_| BastionError::RngFailure)?;
        Ok(s)
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.inner
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.inner);
    }
}

impl<const N: usize> PartialEq for SecretBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.inner, &other.inner)
    }
}

impl<const N: usize> Eq for SecretBytes<N> {}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{}>([REDACTED])", N)
    }
}

pub fn generate_encryption_keypair() -> Result<(BikePublicKey, BikeSecretKey), BastionError> {
    let seed = SecretBytes::<64>::random()?;
    Ok(mdpc_kem::keygen_from_seed(*seed.as_bytes()))
}

pub fn generate_signing_keypair() -> Result<(MqPublicKey, MqSecretKey), BastionError> {
    let seed = SecretBytes::<64>::random()?;
    Ok(mq_sig::keygen_tiny_from_seed(*seed.as_bytes()))
}

fn validate_mq_tiny_sk(sk: &MqSecretKey) -> Result<(), BastionError> {
    if sk.variant != MqVariant::Tiny240
        || sk.pk.variant != MqVariant::Tiny240
        || sk.o_mat.len() != mq_sig::MQ_TINY_V * mq_sig::MQ_TINY_O
        || sk.l_mat.len() != mq_sig::MQ_TINY_V * mq_sig::MQ_TINY_O
    {
        return Err(BastionError::KeyParseError);
    }
    MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &sk.pk.to_bytes())
        .map_err(|_| BastionError::KeyParseError)?;
    Ok(())
}

fn validate_bike_sk(sk: &BikeSecretKey) -> Result<(), BastionError> {
    sk.pk.validate().map_err(|_| BastionError::KeyParseError)?;
    if sk.h0_pos.len() != mdpc_kem::BIKE_D
        || sk.h1_pos.len() != mdpc_kem::BIKE_D
        || !ct_all_lt_usize(&sk.h0_pos, mdpc_kem::BIKE_R)
        || !ct_all_lt_usize(&sk.h1_pos, mdpc_kem::BIKE_R)
    {
        return Err(BastionError::KeyParseError);
    }
    Ok(())
}

fn validate_code_sk(sk: &code_kem::CodeSecretKey) -> Result<(), BastionError> {
    code_kem::CodePublicKey::from_bytes(&sk.pk.to_bytes())
        .map_err(|_| BastionError::KeyParseError)?;
    if sk.y_pos.len() != code_kem::PARAM_OMEGA
        || !ct_all_lt_usize(&sk.y_pos, code_kem::PARAM_P)
    {
        return Err(BastionError::KeyParseError);
    }
    Ok(())
}

fn validate_dual_code_sk(sk: &ZeroLatticeKemSecretKey) -> Result<(), BastionError> {
    sk.pk.validate().map_err(|_| BastionError::KeyParseError)?;
    validate_code_sk(&sk.code_sk)?;
    validate_bike_sk(&sk.bike_sk)?;
    if !ct_eq(&sk.pk.bike_pk.h_bytes, &sk.bike_sk.pk.h_bytes)
        || !ct_eq(&sk.pk.code_pk.to_bytes(), &sk.code_sk.pk.to_bytes())
    {
        return Err(BastionError::KeyParseError);
    }
    Ok(())
}

#[cfg(feature = "plain-lwe")]
fn validate_tri_kem_sk(sk: &TriKemSecretKey) -> Result<(), BastionError> {
    sk.pk.validate().map_err(|_| BastionError::KeyParseError)?;
    validate_code_sk(&sk.code_sk)?;
    validate_bike_sk(&sk.bike_sk)?;
    if sk.plwe_sk.s_mat.len() != plain_lwe_kem::PLWE_N * plain_lwe_kem::PLWE_NBAR
        || sk.plwe_sk.pk.validate().is_err()
        || !ct_eq(&sk.pk.bike_pk.h_bytes, &sk.bike_sk.pk.h_bytes)
        || !ct_eq(&sk.pk.code_pk.to_bytes(), &sk.code_sk.pk.to_bytes())
        || !ct_eq(&sk.pk.plwe_pk.to_bytes(), &sk.plwe_sk.pk.to_bytes())
    {
        return Err(BastionError::KeyParseError);
    }
    Ok(())
}

pub fn sign_tiny_framed(sk: &MqSecretKey, msg: &[u8]) -> Result<Vec<u8>, BastionError> {
    validate_mq_tiny_sk(sk)?;
    let rand = SecretBytes::<64>::random()?;
    let mut transcript = Vec::with_capacity(4 + msg.len());
    transcript.extend_from_slice(&SIGNED_MSG_MAGIC);
    transcript.extend_from_slice(msg);
    let sig = mq_sig::sign_hedged(sk, &transcript, rand.as_bytes());
    let mut out = Vec::with_capacity(4 + sig.len() + msg.len());
    out.extend_from_slice(&SIGNED_MSG_MAGIC);
    out.extend_from_slice(&sig);
    out.extend_from_slice(msg);
    Ok(out)
}

pub fn verify_tiny_framed(pk: &MqPublicKey, framed: &[u8]) -> Result<Vec<u8>, BastionError> {
    if pk.variant != MqVariant::Tiny240 {
        return Err(BastionError::KeyParseError);
    }
    MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &pk.to_bytes())
        .map_err(|_| BastionError::KeyParseError)?;
    let min_len = 4 + mq_sig::MQ_TINY_SIG_BYTES;
    if framed.len() < min_len {
        return Err(BastionError::InvalidLength);
    }
    if framed[..4] != SIGNED_MSG_MAGIC {
        return Err(BastionError::InvalidHeader);
    }
    let sig = &framed[4..min_len];
    let msg = &framed[min_len..];
    let mut transcript = Vec::with_capacity(4 + msg.len());
    transcript.extend_from_slice(&SIGNED_MSG_MAGIC);
    transcript.extend_from_slice(msg);
    if !mq_sig::verify(pk, &transcript, sig) {
        return Err(BastionError::SignatureInvalid);
    }
    Ok(msg.to_vec())
}

fn build_bound_aad(
    recipient_pk_commit: &[u8; 64],
    sender_pk_commit: &[u8; 64],
    aad: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 64 + 64 + 8 + aad.len());
    out.extend_from_slice(b"BPQ9-AAD");
    out.extend_from_slice(recipient_pk_commit);
    out.extend_from_slice(sender_pk_commit);
    out.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    out.extend_from_slice(aad);
    out
}

pub fn seal_box(
    recipient_pk: &BikePublicKey,
    sender_sk: &MqSecretKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, BastionError> {
    validate_mq_tiny_sk(sender_sk)?;
    recipient_pk.validate().map_err(|_| BastionError::KeyParseError)?;
    let m_seed = SecretBytes::<64>::random()?;
    let nonce_sec = SecretBytes::<32>::random()?;
    let sig_rand = SecretBytes::<64>::random()?;

    let recip_commit = recipient_pk.compact_commitment();
    let sender_commit = sender_sk.pk.compact_commitment();
    let bound_aad = build_bound_aad(&recip_commit, &sender_commit, aad);

    let (kem_ct, mut ss) = mdpc_kem::encaps_from_seed(recipient_pk, *m_seed.as_bytes());
    let kem_ct_bytes = kem_ct.to_bytes();
    let aead_ct = aead::encrypt(&ss, nonce_sec.as_bytes(), &bound_aad, plaintext);
    zeroize_bytes(&mut ss);

    let body_len = 4 + kem_ct_bytes.len() + 32 + aead_ct.len();
    let mut out = Vec::with_capacity(body_len + mq_sig::MQ_TINY_SIG_BYTES);
    out.extend_from_slice(&SEALED_BOX_MAGIC);
    out.extend_from_slice(&kem_ct_bytes);
    out.extend_from_slice(nonce_sec.as_bytes());
    out.extend_from_slice(&aead_ct);

    let mut sig_input = Vec::with_capacity(8 + out.len() + bound_aad.len());
    sig_input.extend_from_slice(&(out.len() as u64).to_le_bytes());
    sig_input.extend_from_slice(&out);
    sig_input.extend_from_slice(&bound_aad);
    let sig = mq_sig::sign_hedged(sender_sk, &sig_input, sig_rand.as_bytes());
    out.extend_from_slice(&sig);
    Ok(out)
}

pub fn open_box(
    recipient_sk: &BikeSecretKey,
    sender_pk: &MqPublicKey,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, BastionError> {
    if sender_pk.variant != MqVariant::Tiny240 {
        return Err(BastionError::KeyParseError);
    }
    validate_bike_sk(recipient_sk)?;
    MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &sender_pk.to_bytes())
        .map_err(|_| BastionError::KeyParseError)?;
    let hdr_len = 4 + mdpc_kem::BIKE_CT_BYTES + 32;
    let min_len = hdr_len + aead::AEAD_TAG_BYTES + mq_sig::MQ_TINY_SIG_BYTES;
    if sealed.len() < min_len {
        return Err(BastionError::InvalidLength);
    }
    if sealed[..4] != SEALED_BOX_MAGIC {
        return Err(BastionError::InvalidHeader);
    }
    let sig_start = sealed.len() - mq_sig::MQ_TINY_SIG_BYTES;
    let body = &sealed[..sig_start];
    let sig = &sealed[sig_start..];

    let recip_commit = recipient_sk.pk.compact_commitment();
    let sender_commit = sender_pk.compact_commitment();
    let bound_aad = build_bound_aad(&recip_commit, &sender_commit, aad);

    let mut sig_input = Vec::with_capacity(8 + body.len() + bound_aad.len());
    sig_input.extend_from_slice(&(body.len() as u64).to_le_bytes());
    sig_input.extend_from_slice(body);
    sig_input.extend_from_slice(&bound_aad);
    if !mq_sig::verify(sender_pk, &sig_input, sig) {
        return Err(BastionError::SignatureInvalid);
    }

    let kem_ct = BikeCiphertext::from_bytes(&body[4..4 + mdpc_kem::BIKE_CT_BYTES])
        .map_err(|_| BastionError::InvalidLength)?;
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&body[4 + mdpc_kem::BIKE_CT_BYTES..hdr_len]);
    let aead_ct = &body[hdr_len..];

    let mut ss = mdpc_kem::decaps(recipient_sk, &kem_ct);
    let pt = aead::decrypt(&ss, &nonce, &bound_aad, aead_ct).map_err(|_| BastionError::DecryptionFailed);
    zeroize_bytes(&mut ss);
    zeroize_bytes(&mut nonce);
    pt
}

pub fn generate_vault_encryption_keypair(
) -> Result<(ZeroLatticeKemPublicKey, ZeroLatticeKemSecretKey), BastionError> {
    let seed = SecretBytes::<64>::random()?;
    Ok(dual_code_kem::keygen_from_seed(*seed.as_bytes()))
}

pub fn generate_vault_signing_keypair(
) -> Result<(BastionSigPublicKey, BastionSigSecretKey), BastionError> {
    let seed = SecretBytes::<64>::random()?;
    Ok(hybrid_sig::keygen_from_seed(*seed.as_bytes()))
}

fn build_vault_aad(
    recipient_pk_commit: &[u8; 64],
    sender_pk_commit: &[u8; 64],
    aad: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 64 + 64 + 8 + aad.len());
    out.extend_from_slice(b"BPV9-AAD");
    out.extend_from_slice(recipient_pk_commit);
    out.extend_from_slice(sender_pk_commit);
    out.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    out.extend_from_slice(aad);
    out
}

pub fn seal_vault(
    recipient_pk: &ZeroLatticeKemPublicKey,
    sender_sk: &BastionSigSecretKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, BastionError> {
    recipient_pk.validate().map_err(|_| BastionError::KeyParseError)?;
    if !hybrid_sig::validate_secret_key(sender_sk) {
        return Err(BastionError::KeyParseError);
    }
    let m_seed = SecretBytes::<64>::random()?;
    let nonce_sec = SecretBytes::<32>::random()?;
    let sig_rand = SecretBytes::<64>::random()?;

    let recip_commit = recipient_pk.compact_commitment();
    let sender_pk = BastionSigPublicKey {
        slh_pk: sender_sk.slh_sk.pk.clone(),
        zkp_pk: sender_sk.zkp_sk.pk.clone(),
    };
    let sender_commit = hybrid_sig::CompactSigPublicKey::from_full(&sender_pk).to_bytes();
    let bound_aad = build_vault_aad(&recip_commit, &sender_commit, aad);

    let (kem_ct, mut ss) = dual_code_kem::encaps_from_seed(recipient_pk, *m_seed.as_bytes());
    let kem_ct_bytes = kem_ct.to_bytes();
    let aead_ct = aead::encrypt(&ss, nonce_sec.as_bytes(), &bound_aad, plaintext);
    zeroize_bytes(&mut ss);

    let body_len = 4 + kem_ct_bytes.len() + 32 + aead_ct.len();
    let mut out = Vec::with_capacity(body_len + hybrid_sig::HYBRID_SIG_BYTES);
    out.extend_from_slice(&VAULT_BOX_MAGIC);
    out.extend_from_slice(&kem_ct_bytes);
    out.extend_from_slice(nonce_sec.as_bytes());
    out.extend_from_slice(&aead_ct);

    let sig = hybrid_sig::sign_hedged(sender_sk, &bound_aad, &out, sig_rand.as_bytes());
    out.extend_from_slice(&sig.to_bytes());
    Ok(out)
}

pub fn open_vault(
    recipient_sk: &ZeroLatticeKemSecretKey,
    sender_pk: &BastionSigPublicKey,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, BastionError> {
    validate_dual_code_sk(recipient_sk)?;
    BastionSigPublicKey::from_bytes(&sender_pk.to_bytes())
        .map_err(|_| BastionError::KeyParseError)?;
    let hdr_len = 4 + dual_code_kem::ZL_KEM_CT_BYTES + 32;
    let min_len = hdr_len + aead::AEAD_TAG_BYTES + hybrid_sig::HYBRID_SIG_BYTES;
    if sealed.len() < min_len {
        return Err(BastionError::InvalidLength);
    }
    if sealed[..4] != VAULT_BOX_MAGIC {
        return Err(BastionError::InvalidHeader);
    }
    let sig_start = sealed.len() - hybrid_sig::HYBRID_SIG_BYTES;
    let body = &sealed[..sig_start];
    let sig_bytes = &sealed[sig_start..];

    let sig = BastionSignature::from_bytes(sig_bytes).map_err(|_| BastionError::SignatureInvalid)?;
    let recip_commit = recipient_sk.pk.compact_commitment();
    let sender_commit = hybrid_sig::CompactSigPublicKey::from_full(sender_pk).to_bytes();
    let bound_aad = build_vault_aad(&recip_commit, &sender_commit, aad);
    if !hybrid_sig::verify(sender_pk, &bound_aad, body, &sig) {
        return Err(BastionError::SignatureInvalid);
    }

    let kem_ct = ZeroLatticeKemCiphertext::from_bytes(&body[4..4 + dual_code_kem::ZL_KEM_CT_BYTES])
        .map_err(|_| BastionError::InvalidLength)?;
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&body[4 + dual_code_kem::ZL_KEM_CT_BYTES..hdr_len]);
    let aead_ct = &body[hdr_len..];

    let mut ss = dual_code_kem::decaps(recipient_sk, &kem_ct);
    let pt = aead::decrypt(&ss, &nonce, &bound_aad, aead_ct)
        .map_err(|_| BastionError::DecryptionFailed);
    zeroize_bytes(&mut ss);
    zeroize_bytes(&mut nonce);
    pt
}

#[cfg(feature = "plain-lwe")]
pub fn generate_fortress_encryption_keypair() -> Result<(TriKemPublicKey, TriKemSecretKey), BastionError> {
    let seed = SecretBytes::<64>::random()?;
    Ok(tri_kem::keygen_from_seed(*seed.as_bytes()))
}

#[cfg(feature = "plain-lwe")]
pub fn generate_fortress_signing_keypair() -> Result<(BastionSigPublicKey, BastionSigSecretKey), BastionError> {
    let seed = SecretBytes::<64>::random()?;
    Ok(hybrid_sig::keygen_from_seed(*seed.as_bytes()))
}

#[cfg(feature = "plain-lwe")]
fn build_fortress_aad(
    recipient_pk_commit: &[u8; 64],
    sender_pk_commit: &[u8; 64],
    aad: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 64 + 64 + 8 + aad.len());
    out.extend_from_slice(b"BPF9-AAD");
    out.extend_from_slice(recipient_pk_commit);
    out.extend_from_slice(sender_pk_commit);
    out.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    out.extend_from_slice(aad);
    out
}

#[cfg(feature = "plain-lwe")]
pub fn seal_fortress(
    recipient_pk: &TriKemPublicKey,
    sender_sk: &BastionSigSecretKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, BastionError> {
    recipient_pk.validate().map_err(|_| BastionError::KeyParseError)?;
    if !hybrid_sig::validate_secret_key(sender_sk) {
        return Err(BastionError::KeyParseError);
    }
    let m_seed = SecretBytes::<64>::random()?;
    let nonce_sec = SecretBytes::<32>::random()?;
    let sig_rand = SecretBytes::<64>::random()?;

    let recip_commit = recipient_pk.compact_commitment();
    let sender_pk = BastionSigPublicKey {
        slh_pk: sender_sk.slh_sk.pk.clone(),
        zkp_pk: sender_sk.zkp_sk.pk.clone(),
    };
    let sender_commit = hybrid_sig::CompactSigPublicKey::from_full(&sender_pk).to_bytes();
    let bound_aad = build_fortress_aad(&recip_commit, &sender_commit, aad);

    let (kem_ct, mut ss) = tri_kem::encaps_from_seed(recipient_pk, *m_seed.as_bytes());
    let kem_ct_bytes = kem_ct.to_bytes();
    let aead_ct = aead::encrypt_siv(&ss, nonce_sec.as_bytes(), &bound_aad, plaintext);
    zeroize_bytes(&mut ss);

    let body_len = 4 + kem_ct_bytes.len() + 32 + aead_ct.len();
    let mut out = Vec::with_capacity(body_len + hybrid_sig::HYBRID_SIG_BYTES);
    out.extend_from_slice(&FORTRESS_BOX_MAGIC);
    out.extend_from_slice(&kem_ct_bytes);
    out.extend_from_slice(nonce_sec.as_bytes());
    out.extend_from_slice(&aead_ct);

    let sig = hybrid_sig::sign_hedged(sender_sk, &bound_aad, &out, sig_rand.as_bytes());
    out.extend_from_slice(&sig.to_bytes());
    Ok(out)
}

#[cfg(feature = "plain-lwe")]
pub fn open_fortress(
    recipient_sk: &TriKemSecretKey,
    sender_pk: &BastionSigPublicKey,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, BastionError> {
    validate_tri_kem_sk(recipient_sk)?;
    BastionSigPublicKey::from_bytes(&sender_pk.to_bytes())
        .map_err(|_| BastionError::KeyParseError)?;
    let hdr_len = 4 + tri_kem::TRI_KEM_CT_BYTES + 32;
    let min_len = hdr_len + aead::AEAD_TAG_BYTES + hybrid_sig::HYBRID_SIG_BYTES;
    if sealed.len() < min_len {
        return Err(BastionError::InvalidLength);
    }
    if sealed[..4] != FORTRESS_BOX_MAGIC {
        return Err(BastionError::InvalidHeader);
    }
    let sig_start = sealed.len() - hybrid_sig::HYBRID_SIG_BYTES;
    let body = &sealed[..sig_start];
    let sig_bytes = &sealed[sig_start..];

    let sig = BastionSignature::from_bytes(sig_bytes).map_err(|_| BastionError::SignatureInvalid)?;
    let recip_commit = recipient_sk.pk.compact_commitment();
    let sender_commit = hybrid_sig::CompactSigPublicKey::from_full(sender_pk).to_bytes();
    let bound_aad = build_fortress_aad(&recip_commit, &sender_commit, aad);
    if !hybrid_sig::verify(sender_pk, &bound_aad, body, &sig) {
        return Err(BastionError::SignatureInvalid);
    }

    let kem_ct = TriKemCiphertext::from_bytes(&body[4..4 + tri_kem::TRI_KEM_CT_BYTES])
        .map_err(|_| BastionError::InvalidLength)?;
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&body[4 + tri_kem::TRI_KEM_CT_BYTES..hdr_len]);
    let aead_ct = &body[hdr_len..];

    let mut ss = tri_kem::decaps(recipient_sk, &kem_ct);
    let pt = aead::decrypt_siv(&ss, &nonce, &bound_aad, aead_ct)
        .map_err(|_| BastionError::DecryptionFailed);
    zeroize_bytes(&mut ss);
    zeroize_bytes(&mut nonce);
    pt
}

pub fn verify_bike_keypair_pct(pk: &BikePublicKey, sk: &BikeSecretKey) -> Result<(), BastionError> {
    pk.validate().map_err(|_| BastionError::KeyParseError)?;
    validate_bike_sk(sk)?;
    let seed = SecretBytes::<64>::random()?;
    let (ct, mut ss_enc) = mdpc_kem::encaps_from_seed(pk, *seed.as_bytes());
    let mut ss_dec = mdpc_kem::decaps(sk, &ct);
    let ok = ct_eq(&ss_enc, &ss_dec);
    zeroize_bytes(&mut ss_enc);
    zeroize_bytes(&mut ss_dec);
    if !ok {
        return Err(BastionError::SelfTestFailed);
    }
    Ok(())
}

pub fn verify_mq_tiny_keypair_pct(
    pk: &MqPublicKey,
    sk: &MqSecretKey,
) -> Result<(), BastionError> {
    if pk.variant != MqVariant::Tiny240 {
        return Err(BastionError::KeyParseError);
    }
    validate_mq_tiny_sk(sk)?;
    MqPublicKey::from_bytes_variant(MqVariant::Tiny240, &pk.to_bytes())
        .map_err(|_| BastionError::KeyParseError)?;
    let rand = SecretBytes::<64>::random()?;
    let sig = mq_sig::sign_hedged(sk, b"BASTION-FIPS140-3-PCT-v16", rand.as_bytes());
    if !mq_sig::verify(pk, b"BASTION-FIPS140-3-PCT-v16", &sig) {
        return Err(BastionError::SelfTestFailed);
    }
    Ok(())
}

pub fn run_power_on_self_test() -> Result<(), BastionError> {
    let h1 = bastion_hash_512(b"BASTION-POST-v94", b"self-test-vector");
    let h2 = bastion_hash_512(b"BASTION-POST-v94", b"self-test-vector");
    let h3 = bastion_hash_512(b"BASTION-POST-v94", b"self-test-other");
    if !ct_eq(&h1, &h2) || ct_eq(&h1, &h3) {
        return Err(BastionError::SelfTestFailed);
    }
    for x in 1u8..=255 {
        if gf256_mul_ct(x, gf256_inv_ct(x)) != 1 {
            return Err(BastionError::SelfTestFailed);
        }
    }
    for x in 1u8..=15 {
        if mq_sig::gf16_mul_ct(x, mq_sig::gf16_inv_ct(x)) != 1 {
            return Err(BastionError::SelfTestFailed);
        }
        let m = (x.wrapping_mul(7) ^ 0x0A) & 0x0F;
        let a = (x.wrapping_mul(11) ^ 0x05) & 0x0F;
        if (mq_sig::gf16_mul_ct(a ^ m, x) ^ mq_sig::gf16_mul_ct(m, x)) != mq_sig::gf16_mul_ct(a, x) {
            return Err(BastionError::SelfTestFailed);
        }
    }
    let key = [0x42u8; 64];
    let nonce = [0x24u8; 32];
    let mut ct = aead::encrypt(&key, &nonce, b"post", b"bastion-post");
    let pt = aead::decrypt(&key, &nonce, b"post", &ct).map_err(|_| BastionError::SelfTestFailed)?;
    if pt != b"bastion-post" {
        return Err(BastionError::SelfTestFailed);
    }
    ct[0] ^= 0x01;
    if aead::decrypt(&key, &nonce, b"post", &ct).is_ok() {
        return Err(BastionError::SelfTestFailed);
    }
    let mut siv_ct = aead::encrypt_siv(&key, &nonce, b"post", b"bastion-siv");
    let siv_pt = aead::decrypt_siv(&key, &nonce, b"post", &siv_ct)
        .map_err(|_| BastionError::SelfTestFailed)?;
    if siv_pt != b"bastion-siv" {
        return Err(BastionError::SelfTestFailed);
    }
    siv_ct[0] ^= 0x01;
    if aead::decrypt_siv(&key, &nonce, b"post", &siv_ct).is_ok() {
        return Err(BastionError::SelfTestFailed);
    }
    let msg = [0xA5u8; code_kem::RS_K];
    let mut cw = code_kem::rs_encode_block(&msg);
    for i in 0..code_kem::RS_T {
        cw[i * 4] ^= (i as u8).wrapping_add(1);
    }
    if code_kem::rs_decode_block_ct(&cw) != msg {
        return Err(BastionError::SelfTestFailed);
    }
    let mut arr = [9usize, 2, 7, 1, 5, 3, 8, 4];
    ct_sort_usize(&mut arr);
    if arr != [1, 2, 3, 4, 5, 7, 8, 9] {
        return Err(BastionError::SelfTestFailed);
    }
    let mut arr64 = [90u64, 12, 77, 1, 55, 3, 88, 4];
    crate::ct::ct_sort_u64(&mut arr64);
    if arr64 != [1, 3, 4, 12, 55, 77, 88, 90] {
        return Err(BastionError::SelfTestFailed);
    }
    for nib in 0u8..16 {
        let emb = crate::threshold_mq::gf16_to_gf256_ct(nib);
        if crate::threshold_mq::gf256_to_gf16_ct(emb) != Some(nib) {
            return Err(BastionError::SelfTestFailed);
        }
    }
    let bdoz_d = [0x17u8; 64];
    let bdoz_p = [0x29u8; 64];
    let bdoz_t = [0x05u8; mq_sig::MQ_TINY_M];
    let bdoz_z = [0x00u8; mq_sig::MQ_TINY_M];
    let bad_tag = [0xFFu8; crate::threshold_mq::BDOZ_MAC_BYTES];
    if crate::threshold_mq::bdoz_mac_verify_for_audit(
        &bdoz_d,
        &bdoz_p,
        &bdoz_t,
        &bdoz_z,
        &bad_tag,
        0x03,
    ) {
        return Err(BastionError::SelfTestFailed);
    }
    let mut fa = [0u8; zkp_sd_sig::F512_BYTES];
    let mut fb = [0u8; zkp_sd_sig::F512_BYTES];
    let mut fc = [0u8; zkp_sd_sig::F512_BYTES];
    for i in 0..zkp_sd_sig::F512_BYTES {
        fa[i] = ((i * 31 + 7) & 0xFF) as u8;
        fb[i] = ((i * 53 + 13) & 0xFF) as u8;
        fc[i] = ((i * 71 + 29) & 0xFF) as u8;
    }
    let mut fbc = [0u8; zkp_sd_sig::F512_BYTES];
    for i in 0..zkp_sd_sig::F512_BYTES {
        fbc[i] = fb[i] ^ fc[i];
    }
    let lhs512 = zkp_sd_sig::f512_mul(&fa, &fbc);
    let fab = zkp_sd_sig::f512_mul(&fa, &fb);
    let fac = zkp_sd_sig::f512_mul(&fa, &fc);
    let mut rhs512 = [0u8; zkp_sd_sig::F512_BYTES];
    for i in 0..zkp_sd_sig::F512_BYTES {
        rhs512[i] = fab[i] ^ fac[i];
    }
    if !ct_eq(&lhs512, &rhs512) {
        return Err(BastionError::SelfTestFailed);
    }
    for a in 0u8..4 {
        for b in 0u8..4 {
            let p = mqom_sig::f4_mul_ct(a, b);
            if mqom_sig::f4_to_f256_ct(p)
                != gf256_mul_ct(mqom_sig::f4_to_f256_ct(a), mqom_sig::f4_to_f256_ct(b))
            {
                return Err(BastionError::SelfTestFailed);
            }
        }
    }
    for a in 0u8..16 {
        for b in 0u8..16 {
            let p = mq_sig::gf16_mul_ct(a, b);
            if mqom_sig::f16_to_f256_ct(p)
                != gf256_mul_ct(mqom_sig::f16_to_f256_ct(a), mqom_sig::f16_to_f256_ct(b))
            {
                return Err(BastionError::SelfTestFailed);
            }
        }
    }
    let armor_vec = [0x00u8, 0x10, 0x83, 0x55, 0xAA, 0xFF, 0x7E];
    let mut armor_pem = crate::armor::try_encode_pem("BASTION POST KEY", &armor_vec)
        .map_err(|_| BastionError::SelfTestFailed)?;
    let mut armor_dec = crate::armor::decode_pem("BASTION POST KEY", &armor_pem)
        .map_err(|_| BastionError::SelfTestFailed)?;
    let armor_ok = ct_eq(&armor_dec, &armor_vec)
        && crate::armor::decode_pem("WRONG LABEL", &armor_pem).is_err()
        && crate::armor::base64_decode("AB==").is_err();
    unsafe {
        zeroize_bytes(armor_pem.as_bytes_mut());
    }
    zeroize_bytes(&mut armor_dec);
    if !armor_ok {
        return Err(BastionError::SelfTestFailed);
    }
    #[cfg(feature = "plain-lwe")]
    {
        let leech_msg: u128 = 0x0A53_C91E_74B2_8D6F_019E_2A4C_771u128;
        let mut leech_v = plain_lwe_kem::leech24_encode_ct(leech_msg);
        leech_v[0] = leech_v[0].wrapping_add(2500);
        leech_v[11] = leech_v[11].wrapping_sub(600);
        if plain_lwe_kem::leech24_decode_ct(&leech_v) != leech_msg {
            return Err(BastionError::SelfTestFailed);
        }
        let mut rvals = [0u16; 20];
        for i in 0..20 {
            let c = plain_lwe_kem::compress_ct_9410((i as u16).wrapping_mul(3277).wrapping_add(19));
            rvals[i] = plain_lwe_kem::decompress_ct_9410(c);
        }
        let packed = plain_lwe_kem::pack_radix9410_66bit(&rvals);
        let unpacked = plain_lwe_kem::unpack_radix9410_66bit(&packed)
            .map_err(|_| BastionError::SelfTestFailed)?;
        if unpacked != rvals {
            return Err(BastionError::SelfTestFailed);
        }
        let inv7 = crate::prime_kem::fq_inv_ct(7);
        if crate::prime_kem::fq_mod_ct((7u64) * (inv7 as u64)) != 1 {
            return Err(BastionError::SelfTestFailed);
        }
        let (ppk, psk) = crate::prime_kem::keygen_from_seed([0x7Au8; 64]);
        let (pct, mut pss1) = crate::prime_kem::encaps_from_seed(&ppk, [0x7Bu8; 64]);
        let mut pss2 = crate::prime_kem::decaps(&psk, &pct);
        let prime_ok = ct_eq(&pss2, &pss1);
        let mut bad_pct = pct.clone();
        bad_pct.bytes[0] = 0xFF;
        bad_pct.bytes[1] |= 0x0F;
        let mut pss_bad = crate::prime_kem::decaps(&psk, &bad_pct);
        let prime_rej_ok = !ct_eq(&pss_bad, &pss1);
        zeroize_bytes(&mut pss1);
        zeroize_bytes(&mut pss2);
        zeroize_bytes(&mut pss_bad);
        if !prime_ok || !prime_rej_ok {
            return Err(BastionError::SelfTestFailed);
        }
    }
    Ok(())
}
