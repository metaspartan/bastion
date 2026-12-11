use crate::ct::{ct_eq, zeroize_bytes};
use crate::hash::{bastion_hash_512_chunks, bastion_xof_chunks};

pub const AEAD_KEY_BYTES: usize = 64;
pub const AEAD_NONCE_BYTES: usize = 32;
pub const AEAD_TAG_BYTES: usize = 64;

pub fn encrypt(
    key: &[u8; AEAD_KEY_BYTES],
    nonce: &[u8; AEAD_NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut enc_key = bastion_hash_512_chunks(b"BASTION-AEAD-ENCKEY-v1", &[key, nonce]);
    let mut mac_key = bastion_hash_512_chunks(b"BASTION-AEAD-MACKEY-v1", &[key, nonce]);

    let mut keystream = vec![0u8; plaintext.len()];
    bastion_xof_chunks(b"BASTION-AEAD-STREAM-v1", &[&enc_key, nonce], &mut keystream);

    let mut ciphertext = Vec::with_capacity(plaintext.len() + AEAD_TAG_BYTES);
    for i in 0..plaintext.len() {
        ciphertext.push(plaintext[i] ^ keystream[i]);
    }

    let aad_len = (aad.len() as u64).to_le_bytes();
    let ct_len = (plaintext.len() as u64).to_le_bytes();
    let tag = bastion_hash_512_chunks(
        b"BASTION-AEAD-TAG-v1",
        &[&mac_key, nonce, &aad_len, aad, &ct_len, &ciphertext],
    );
    ciphertext.extend_from_slice(&tag);

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut keystream);
    ciphertext
}

pub fn decrypt(
    key: &[u8; AEAD_KEY_BYTES],
    nonce: &[u8; AEAD_NONCE_BYTES],
    aad: &[u8],
    ciphertext_with_tag: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ciphertext_with_tag.len() < AEAD_TAG_BYTES {
        return Err("Ciphertext shorter than 512-bit authentication tag");
    }
    let split = ciphertext_with_tag.len() - AEAD_TAG_BYTES;
    let ct = &ciphertext_with_tag[..split];
    let tag = &ciphertext_with_tag[split..];

    let mut enc_key = bastion_hash_512_chunks(b"BASTION-AEAD-ENCKEY-v1", &[key, nonce]);
    let mut mac_key = bastion_hash_512_chunks(b"BASTION-AEAD-MACKEY-v1", &[key, nonce]);

    let aad_len = (aad.len() as u64).to_le_bytes();
    let ct_len = (ct.len() as u64).to_le_bytes();
    let mut expected_tag = bastion_hash_512_chunks(
        b"BASTION-AEAD-TAG-v1",
        &[&mac_key, nonce, &aad_len, aad, &ct_len, ct],
    );

    let ok = ct_eq(tag, &expected_tag);
    zeroize_bytes(&mut expected_tag);
    if !ok {
        zeroize_bytes(&mut enc_key);
        zeroize_bytes(&mut mac_key);
        return Err("BastionAEAD-512 authentication tag verification failed");
    }

    let mut keystream = vec![0u8; ct.len()];
    bastion_xof_chunks(b"BASTION-AEAD-STREAM-v1", &[&enc_key, nonce], &mut keystream);
    let mut plaintext = Vec::with_capacity(ct.len());
    for i in 0..ct.len() {
        plaintext.push(ct[i] ^ keystream[i]);
    }

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut keystream);
    Ok(plaintext)
}

pub fn encrypt_siv(
    key: &[u8; AEAD_KEY_BYTES],
    nonce: &[u8; AEAD_NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut enc_key = bastion_hash_512_chunks(b"BASTION-AEAD-SIV-ENC-v95", &[key]);
    let mut mac_key = bastion_hash_512_chunks(b"BASTION-AEAD-SIV-MAC-v95", &[key]);
    let aad_len = (aad.len() as u64).to_le_bytes();
    let pt_len = (plaintext.len() as u64).to_le_bytes();
    let siv = bastion_hash_512_chunks(
        b"BASTION-AEAD-SIV-TAG-v95",
        &[&mac_key, nonce, &aad_len, aad, &pt_len, plaintext],
    );

    let mut keystream = vec![0u8; plaintext.len()];
    bastion_xof_chunks(
        b"BASTION-AEAD-SIV-STREAM-v95",
        &[&enc_key, nonce, &siv],
        &mut keystream,
    );

    let mut out = Vec::with_capacity(plaintext.len() + AEAD_TAG_BYTES);
    for i in 0..plaintext.len() {
        out.push(plaintext[i] ^ keystream[i]);
    }
    out.extend_from_slice(&siv);

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut keystream);
    out
}

pub fn decrypt_siv(
    key: &[u8; AEAD_KEY_BYTES],
    nonce: &[u8; AEAD_NONCE_BYTES],
    aad: &[u8],
    ciphertext_with_siv: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ciphertext_with_siv.len() < AEAD_TAG_BYTES {
        return Err("SIV ciphertext shorter than 512-bit synthetic IV");
    }
    let split = ciphertext_with_siv.len() - AEAD_TAG_BYTES;
    let ct = &ciphertext_with_siv[..split];
    let siv = &ciphertext_with_siv[split..];

    let mut enc_key = bastion_hash_512_chunks(b"BASTION-AEAD-SIV-ENC-v95", &[key]);
    let mut mac_key = bastion_hash_512_chunks(b"BASTION-AEAD-SIV-MAC-v95", &[key]);

    let mut keystream = vec![0u8; ct.len()];
    bastion_xof_chunks(
        b"BASTION-AEAD-SIV-STREAM-v95",
        &[&enc_key, nonce, siv],
        &mut keystream,
    );

    let mut plaintext = Vec::with_capacity(ct.len());
    for i in 0..ct.len() {
        plaintext.push(ct[i] ^ keystream[i]);
    }

    let aad_len = (aad.len() as u64).to_le_bytes();
    let pt_len = (plaintext.len() as u64).to_le_bytes();
    let mut expected_siv = bastion_hash_512_chunks(
        b"BASTION-AEAD-SIV-TAG-v95",
        &[&mac_key, nonce, &aad_len, aad, &pt_len, &plaintext],
    );

    let valid = ct_eq(siv, &expected_siv);
    zeroize_bytes(&mut expected_siv);
    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut keystream);
    if !valid {
        zeroize_bytes(&mut plaintext);
        return Err("BastionAEAD-512-SIV authentication failed");
    }
    Ok(plaintext)
}
