use crate::aead;
use crate::ct::{ct_eq, zeroize_bytes};
use crate::mdpc_kem::{self, BikeCiphertext, BikePublicKey, BikeSecretKey};
use crate::mq_sig::{self, MqPublicKey, MqSecretKey};
use crate::rng;
use core::fmt;

pub const SEALED_BOX_MAGIC: [u8; 4] = *b"BPQ9";
pub const SIGNED_MSG_MAGIC: [u8; 4] = *b"BMQ9";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BastionError {
    RngFailure,
    InvalidHeader,
    InvalidLength,
    DecryptionFailed,
    SignatureInvalid,
    KeyParseError,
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
        let mut buf = [0u8; N];
        rng::fill_os_random(&mut buf).map_err(|_| BastionError::RngFailure)?;
        Ok(Self { inner: buf })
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

pub fn sign_tiny_framed(sk: &MqSecretKey, msg: &[u8]) -> Result<Vec<u8>, BastionError> {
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

pub fn seal_box(
    recipient_pk: &BikePublicKey,
    sender_sk: &MqSecretKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, BastionError> {
    let m_seed = SecretBytes::<64>::random()?;
    let nonce_sec = SecretBytes::<32>::random()?;
    let sig_rand = SecretBytes::<64>::random()?;

    let (kem_ct, mut ss) = mdpc_kem::encaps_from_seed(recipient_pk, *m_seed.as_bytes());
    let kem_ct_bytes = kem_ct.to_bytes();
    let aead_ct = aead::encrypt(&ss, nonce_sec.as_bytes(), aad, plaintext);
    zeroize_bytes(&mut ss);

    let body_len = 4 + kem_ct_bytes.len() + 32 + aead_ct.len();
    let mut out = Vec::with_capacity(body_len + mq_sig::MQ_TINY_SIG_BYTES);
    out.extend_from_slice(&SEALED_BOX_MAGIC);
    out.extend_from_slice(&kem_ct_bytes);
    out.extend_from_slice(nonce_sec.as_bytes());
    out.extend_from_slice(&aead_ct);

    let mut sig_input = Vec::with_capacity(out.len() + 8 + aad.len());
    sig_input.extend_from_slice(&out);
    sig_input.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    sig_input.extend_from_slice(aad);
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

    let mut sig_input = Vec::with_capacity(body.len() + 8 + aad.len());
    sig_input.extend_from_slice(body);
    sig_input.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    sig_input.extend_from_slice(aad);
    if !mq_sig::verify(sender_pk, &sig_input, sig) {
        return Err(BastionError::SignatureInvalid);
    }

    let kem_ct = BikeCiphertext::from_bytes(&body[4..4 + mdpc_kem::BIKE_CT_BYTES])
        .map_err(|_| BastionError::InvalidLength)?;
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&body[4 + mdpc_kem::BIKE_CT_BYTES..hdr_len]);
    let aead_ct = &body[hdr_len..];

    let mut ss = mdpc_kem::decaps(recipient_sk, &kem_ct);
    let pt = aead::decrypt(&ss, &nonce, aad, aead_ct).map_err(|_| BastionError::DecryptionFailed);
    zeroize_bytes(&mut ss);
    pt
}
