use bastion_pq::{aead, code_kem, hybrid_kem, hybrid_sig, kdf, mdpc_kem, mq_sig, rng, zkp_sd_sig};
use core::slice;

const CTX_NIST_SIGN: &[u8] = b"BASTION-NIST-SIGN-v1";

#[no_mangle]
pub unsafe extern "C" fn crypto_kem_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    if pk.is_null() || sk.is_null() || seed.is_null() {
        return -1;
    }
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (pub_k, _) = hybrid_kem::keygen_from_seed(s);
    let pk_bytes = pub_k.to_bytes();
    slice::from_raw_parts_mut(pk, hybrid_kem::HYBRID_KEM_PK_BYTES).copy_from_slice(&pk_bytes);
    slice::from_raw_parts_mut(sk, hybrid_kem::COMPACT_KEM_SK_BYTES).copy_from_slice(&s);
    0
}

#[no_mangle]
pub unsafe extern "C" fn crypto_kem_keypair(pk: *mut u8, sk: *mut u8) -> i32 {
    let mut s = [0u8; 64];
    if rng::fill_os_random(&mut s).is_err() {
        return -1;
    }
    crypto_kem_keypair_derand(pk, sk, s.as_ptr())
}

#[no_mangle]
pub unsafe extern "C" fn crypto_kem_enc_derand(
    ct: *mut u8,
    ss: *mut u8,
    pk: *const u8,
    seed: *const u8,
) -> i32 {
    if ct.is_null() || ss.is_null() || pk.is_null() || seed.is_null() {
        return -1;
    }
    let pk_slice = slice::from_raw_parts(pk, hybrid_kem::HYBRID_KEM_PK_BYTES);
    let pub_k = match hybrid_kem::BastionKemPublicKey::from_bytes(pk_slice) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (ciphertext, shared) = hybrid_kem::encaps_from_seed(&pub_k, s);
    let ct_bytes = ciphertext.to_bytes();
    slice::from_raw_parts_mut(ct, hybrid_kem::HYBRID_KEM_CT_BYTES).copy_from_slice(&ct_bytes);
    slice::from_raw_parts_mut(ss, 64).copy_from_slice(&shared);
    0
}

#[no_mangle]
pub unsafe extern "C" fn crypto_kem_enc(ct: *mut u8, ss: *mut u8, pk: *const u8) -> i32 {
    let mut s = [0u8; 64];
    if rng::fill_os_random(&mut s).is_err() {
        return -1;
    }
    crypto_kem_enc_derand(ct, ss, pk, s.as_ptr())
}

#[no_mangle]
pub unsafe extern "C" fn crypto_kem_dec(ss: *mut u8, ct: *const u8, sk: *const u8) -> i32 {
    if ss.is_null() || ct.is_null() || sk.is_null() {
        return -1;
    }
    let ct_slice = slice::from_raw_parts(ct, hybrid_kem::HYBRID_KEM_CT_BYTES);
    let ciphertext = match hybrid_kem::BastionKemCiphertext::from_bytes(ct_slice) {
        Ok(c) => c,
        Err(_) => return -1,
    };
    let sk_slice = slice::from_raw_parts(sk, hybrid_kem::COMPACT_KEM_SK_BYTES);
    let compact_sk = match hybrid_kem::CompactKemSecretKey::from_bytes(sk_slice) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let (_, full_sk) = compact_sk.expand();
    let shared = hybrid_kem::decaps(&full_sk, &ciphertext);
    slice::from_raw_parts_mut(ss, 64).copy_from_slice(&shared);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_code512_kem_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    if pk.is_null() || sk.is_null() || seed.is_null() {
        return -1;
    }
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (pub_k, _) = code_kem::keygen_from_seed(s);
    slice::from_raw_parts_mut(pk, code_kem::CODE_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
    slice::from_raw_parts_mut(sk, 64).copy_from_slice(&s);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_code512_kem_enc_derand(
    ct: *mut u8,
    ss: *mut u8,
    pk: *const u8,
    seed: *const u8,
) -> i32 {
    if ct.is_null() || ss.is_null() || pk.is_null() || seed.is_null() {
        return -1;
    }
    let pub_k = match code_kem::CodePublicKey::from_bytes(slice::from_raw_parts(
        pk,
        code_kem::CODE_PK_BYTES,
    )) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (ciphertext, shared) = code_kem::encaps_from_seed(&pub_k, s);
    slice::from_raw_parts_mut(ct, code_kem::CODE_CT_BYTES).copy_from_slice(&ciphertext.to_bytes());
    slice::from_raw_parts_mut(ss, 64).copy_from_slice(&shared);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_code512_kem_dec(
    ss: *mut u8,
    ct: *const u8,
    sk: *const u8,
) -> i32 {
    if ss.is_null() || ct.is_null() || sk.is_null() {
        return -1;
    }
    let ciphertext = match code_kem::CodeCiphertext::from_bytes(slice::from_raw_parts(
        ct,
        code_kem::CODE_CT_BYTES,
    )) {
        Ok(c) => c,
        Err(_) => return -1,
    };
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(sk, 64));
    let (_, full_sk) = code_kem::keygen_from_seed(s);
    let shared = code_kem::decaps(&full_sk, &ciphertext);
    slice::from_raw_parts_mut(ss, 64).copy_from_slice(&shared);
    0
}

#[no_mangle]
pub unsafe extern "C" fn crypto_sign_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    if pk.is_null() || sk.is_null() || seed.is_null() {
        return -1;
    }
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (full_pk, _) = hybrid_sig::keygen_from_seed(s);
    let compact_pk = hybrid_sig::CompactSigPublicKey::from_full(&full_pk);
    slice::from_raw_parts_mut(pk, hybrid_sig::COMPACT_SIG_PK_BYTES)
        .copy_from_slice(&compact_pk.to_bytes());
    slice::from_raw_parts_mut(sk, hybrid_sig::COMPACT_SIG_SK_BYTES).copy_from_slice(&s);
    0
}

#[no_mangle]
pub unsafe extern "C" fn crypto_sign_keypair(pk: *mut u8, sk: *mut u8) -> i32 {
    let mut s = [0u8; 64];
    if rng::fill_os_random(&mut s).is_err() {
        return -1;
    }
    crypto_sign_keypair_derand(pk, sk, s.as_ptr())
}

#[no_mangle]
pub unsafe extern "C" fn crypto_sign_derand(
    sm: *mut u8,
    smlen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
    opt_rand: *const u8,
) -> i32 {
    if sm.is_null() || smlen.is_null() || sk.is_null() || opt_rand.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let sk_slice = slice::from_raw_parts(sk, hybrid_sig::COMPACT_SIG_SK_BYTES);
    let compact_sk = match hybrid_sig::CompactSigSecretKey::from_bytes(sk_slice) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let (_, full_sk) = compact_sk.expand();
    let mut r = [0u8; 64];
    r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
    let env = hybrid_sig::sign_compact_hedged(&full_sk, CTX_NIST_SIGN, msg, &r);
    let full_pk_bytes = env.full_pk.to_bytes();
    let sig_bytes = env.sig.to_bytes();
    let sig_len = sig_bytes.len() as u32;
    let total = 4 + full_pk_bytes.len() + sig_bytes.len() + msg.len();
    let out = slice::from_raw_parts_mut(sm, total);
    out[0..4].copy_from_slice(&sig_len.to_le_bytes());
    let p1 = 4 + full_pk_bytes.len();
    out[4..p1].copy_from_slice(&full_pk_bytes);
    let p2 = p1 + sig_bytes.len();
    out[p1..p2].copy_from_slice(&sig_bytes);
    out[p2..total].copy_from_slice(msg);
    *smlen = total as u64;
    0
}

#[no_mangle]
pub unsafe extern "C" fn crypto_sign(
    sm: *mut u8,
    smlen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
) -> i32 {
    let mut r = [0u8; 64];
    if rng::fill_os_random(&mut r).is_err() {
        return -1;
    }
    crypto_sign_derand(sm, smlen, m, mlen, sk, r.as_ptr())
}

#[no_mangle]
pub unsafe extern "C" fn crypto_sign_open(
    m: *mut u8,
    mlen: *mut u64,
    sm: *const u8,
    smlen: u64,
    pk: *const u8,
) -> i32 {
    if m.is_null() || mlen.is_null() || sm.is_null() || pk.is_null() {
        return -1;
    }
    let min_hdr = 4 + hybrid_sig::HYBRID_SIG_PK_BYTES;
    if (smlen as usize) < min_hdr {
        return -1;
    }
    let sm_slice = slice::from_raw_parts(sm, smlen as usize);
    let sig_len = u32::from_le_bytes(sm_slice[0..4].try_into().unwrap()) as usize;
    let sig_start = min_hdr;
    let msg_start = match sig_start.checked_add(sig_len) {
        Some(v) if v <= sm_slice.len() => v,
        _ => return -1,
    };
    let full_pk = match hybrid_sig::BastionSigPublicKey::from_bytes(&sm_slice[4..sig_start]) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let sig = match hybrid_sig::BastionSignature::from_bytes(&sm_slice[sig_start..msg_start]) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let compact_pk = match hybrid_sig::CompactSigPublicKey::from_bytes(slice::from_raw_parts(
        pk,
        hybrid_sig::COMPACT_SIG_PK_BYTES,
    )) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let msg = &sm_slice[msg_start..];
    let env = hybrid_sig::SelfContainedSignature { full_pk, sig };
    if !hybrid_sig::verify_compact(&compact_pk, CTX_NIST_SIGN, msg, &env) {
        return -1;
    }
    if !msg.is_empty() {
        slice::from_raw_parts_mut(m, msg.len()).copy_from_slice(msg);
    }
    *mlen = msg.len() as u64;
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_aead_encrypt(
    ct: *mut u8,
    ctlen: *mut u64,
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aadlen: u64,
    pt: *const u8,
    ptlen: u64,
) -> i32 {
    if ct.is_null() || ctlen.is_null() || key.is_null() || nonce.is_null() {
        return -1;
    }
    let mut k = [0u8; 64];
    let mut n = [0u8; 32];
    k.copy_from_slice(slice::from_raw_parts(key, 64));
    n.copy_from_slice(slice::from_raw_parts(nonce, 32));
    let aad_s = if aadlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(aad, aadlen as usize)
    };
    let pt_s = if ptlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(pt, ptlen as usize)
    };
    let out = aead::encrypt(&k, &n, aad_s, pt_s);
    slice::from_raw_parts_mut(ct, out.len()).copy_from_slice(&out);
    *ctlen = out.len() as u64;
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_aead_decrypt(
    pt: *mut u8,
    ptlen: *mut u64,
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aadlen: u64,
    ct: *const u8,
    ctlen: u64,
) -> i32 {
    if pt.is_null() || ptlen.is_null() || key.is_null() || nonce.is_null() || ct.is_null() {
        return -1;
    }
    let mut k = [0u8; 64];
    let mut n = [0u8; 32];
    k.copy_from_slice(slice::from_raw_parts(key, 64));
    n.copy_from_slice(slice::from_raw_parts(nonce, 32));
    let aad_s = if aadlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(aad, aadlen as usize)
    };
    let ct_s = slice::from_raw_parts(ct, ctlen as usize);
    match aead::decrypt(&k, &n, aad_s, ct_s) {
        Ok(plain) => {
            if !plain.is_empty() {
                slice::from_raw_parts_mut(pt, plain.len()).copy_from_slice(&plain);
            }
            *ptlen = plain.len() as u64;
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn bastion_kdf_extract(
    prk: *mut u8,
    salt: *const u8,
    saltlen: u64,
    ikm: *const u8,
    ikmlen: u64,
) -> i32 {
    if prk.is_null() {
        return -1;
    }
    let s = if saltlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(salt, saltlen as usize)
    };
    let i = if ikmlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(ikm, ikmlen as usize)
    };
    let out = kdf::hkdf_extract(s, i);
    slice::from_raw_parts_mut(prk, 64).copy_from_slice(&out);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_kdf_expand(
    out: *mut u8,
    outlen: u64,
    prk: *const u8,
    info: *const u8,
    infolen: u64,
) -> i32 {
    if out.is_null() || prk.is_null() {
        return -1;
    }
    let mut p = [0u8; 64];
    p.copy_from_slice(slice::from_raw_parts(prk, 64));
    let inf = if infolen == 0 {
        &[]
    } else {
        slice::from_raw_parts(info, infolen as usize)
    };
    let dst = slice::from_raw_parts_mut(out, outlen as usize);
    kdf::hkdf_expand(&p, inf, dst);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mac_compute(
    tag: *mut u8,
    key: *const u8,
    msg: *const u8,
    msglen: u64,
) -> i32 {
    if tag.is_null() || key.is_null() {
        return -1;
    }
    let mut k = [0u8; 64];
    k.copy_from_slice(slice::from_raw_parts(key, 64));
    let m = if msglen == 0 {
        &[]
    } else {
        slice::from_raw_parts(msg, msglen as usize)
    };
    let t = kdf::mac_compute(&k, m);
    slice::from_raw_parts_mut(tag, 64).copy_from_slice(&t);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mac_verify(
    tag: *const u8,
    key: *const u8,
    msg: *const u8,
    msglen: u64,
) -> i32 {
    if tag.is_null() || key.is_null() {
        return -1;
    }
    let mut k = [0u8; 64];
    let mut t = [0u8; 64];
    k.copy_from_slice(slice::from_raw_parts(key, 64));
    t.copy_from_slice(slice::from_raw_parts(tag, 64));
    let m = if msglen == 0 {
        &[]
    } else {
        slice::from_raw_parts(msg, msglen as usize)
    };
    if kdf::mac_verify(&k, m, &t) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn bastion_zkpsd512_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    if pk.is_null() || sk.is_null() || seed.is_null() {
        return -1;
    }
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (pub_k, _) = zkp_sd_sig::keygen_from_seed(s);
    slice::from_raw_parts_mut(pk, zkp_sd_sig::ZKP_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
    slice::from_raw_parts_mut(sk, 64).copy_from_slice(&s);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_zkpsd512_sign_derand(
    sig: *mut u8,
    siglen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
    opt_rand: *const u8,
) -> i32 {
    if sig.is_null() || siglen.is_null() || sk.is_null() || opt_rand.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(sk, 64));
    let (_, full_sk) = zkp_sd_sig::keygen_from_seed(s);
    let mut r = [0u8; 64];
    r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
    let out = zkp_sd_sig::sign_hedged(&full_sk, msg, &r);
    slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
    *siglen = out.len() as u64;
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_zkpsd512_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    if sig.is_null() || pk.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let pub_k = match zkp_sd_sig::ZkpSdPublicKey::from_bytes(slice::from_raw_parts(
        pk,
        zkp_sd_sig::ZKP_PK_BYTES,
    )) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let sig_slice = slice::from_raw_parts(sig, siglen as usize);
    if zkp_sd_sig::verify(&pub_k, msg, sig_slice) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn bastion_zkpsd512_q256_sign_derand(
    sig: *mut u8,
    siglen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
    opt_rand: *const u8,
) -> i32 {
    if sig.is_null() || siglen.is_null() || sk.is_null() || opt_rand.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(sk, 64));
    let (_, full_sk) = zkp_sd_sig::keygen_from_seed(s);
    let mut r = [0u8; 64];
    r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
    let out = zkp_sd_sig::sign_q256_hedged(&full_sk, msg, &r);
    slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
    *siglen = out.len() as u64;
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_zkpsd512_q256_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    if sig.is_null() || pk.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let pub_k = match zkp_sd_sig::ZkpSdPublicKey::from_bytes(slice::from_raw_parts(
        pk,
        zkp_sd_sig::ZKP_PK_BYTES,
    )) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let sig_slice = slice::from_raw_parts(sig, siglen as usize);
    if zkp_sd_sig::verify_q256(&pub_k, msg, sig_slice) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    if pk.is_null() || sk.is_null() || seed.is_null() {
        return -1;
    }
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (pub_k, _) = mq_sig::keygen_from_seed(s);
    slice::from_raw_parts_mut(pk, mq_sig::MQ_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
    slice::from_raw_parts_mut(sk, mq_sig::MQ_SK_BYTES).copy_from_slice(&s);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_sign_derand(
    sig: *mut u8,
    siglen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
    opt_rand: *const u8,
) -> i32 {
    if sig.is_null() || siglen.is_null() || sk.is_null() || opt_rand.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(sk, 64));
    let (_, full_sk) = mq_sig::keygen_from_seed(s);
    let mut r = [0u8; 64];
    r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
    let out = mq_sig::sign_hedged(&full_sk, msg, &r);
    slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
    *siglen = out.len() as u64;
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    if sig.is_null() || pk.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let pub_k = match mq_sig::MqPublicKey::from_bytes(slice::from_raw_parts(pk, mq_sig::MQ_PK_BYTES)) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let sig_slice = slice::from_raw_parts(sig, siglen as usize);
    if mq_sig::verify(&pub_k, msg, sig_slice) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_short_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    if pk.is_null() || sk.is_null() || seed.is_null() {
        return -1;
    }
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (pub_k, _) = mq_sig::keygen_short_from_seed(s);
    slice::from_raw_parts_mut(pk, mq_sig::MQ_SHORT_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
    slice::from_raw_parts_mut(sk, mq_sig::MQ_SK_BYTES).copy_from_slice(&s);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_short_sign_derand(
    sig: *mut u8,
    siglen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
    opt_rand: *const u8,
) -> i32 {
    if sig.is_null() || siglen.is_null() || sk.is_null() || opt_rand.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(sk, 64));
    let (_, full_sk) = mq_sig::keygen_short_from_seed(s);
    let mut r = [0u8; 64];
    r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
    let out = mq_sig::sign_hedged(&full_sk, msg, &r);
    slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
    *siglen = out.len() as u64;
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_short_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    if sig.is_null() || pk.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let pub_k = match mq_sig::MqPublicKey::from_bytes_variant(
        mq_sig::MqVariant::Short244,
        slice::from_raw_parts(pk, mq_sig::MQ_SHORT_PK_BYTES),
    ) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let sig_slice = slice::from_raw_parts(sig, siglen as usize);
    if mq_sig::verify(&pub_k, msg, sig_slice) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_compact_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    if pk.is_null() || sk.is_null() || seed.is_null() {
        return -1;
    }
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (pub_k, _) = mq_sig::keygen_compact_from_seed(s);
    slice::from_raw_parts_mut(pk, mq_sig::MQ_WIRE_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
    slice::from_raw_parts_mut(sk, mq_sig::MQ_SK_BYTES).copy_from_slice(&s);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_compact_sign_derand(
    sig: *mut u8,
    siglen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
    opt_rand: *const u8,
) -> i32 {
    if sig.is_null() || siglen.is_null() || sk.is_null() || opt_rand.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(sk, 64));
    let (_, full_sk) = mq_sig::keygen_compact_from_seed(s);
    let mut r = [0u8; 64];
    r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
    let out = mq_sig::sign_hedged(&full_sk, msg, &r);
    slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
    *siglen = out.len() as u64;
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_compact_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    if sig.is_null() || pk.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let pub_k = match mq_sig::MqPublicKey::from_bytes_variant(
        mq_sig::MqVariant::Compact256,
        slice::from_raw_parts(pk, mq_sig::MQ_WIRE_PK_BYTES),
    ) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let sig_slice = slice::from_raw_parts(sig, siglen as usize);
    if mq_sig::verify(&pub_k, msg, sig_slice) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn bastion_bike512_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    if pk.is_null() || sk.is_null() || seed.is_null() {
        return -1;
    }
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (pub_k, _) = mdpc_kem::keygen_from_seed(s);
    slice::from_raw_parts_mut(pk, mdpc_kem::BIKE_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
    slice::from_raw_parts_mut(sk, mdpc_kem::BIKE_SK_BYTES).copy_from_slice(&s);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_bike512_enc_derand(
    ct: *mut u8,
    ss: *mut u8,
    pk: *const u8,
    seed: *const u8,
) -> i32 {
    if ct.is_null() || ss.is_null() || pk.is_null() || seed.is_null() {
        return -1;
    }
    let pub_k = match mdpc_kem::BikePublicKey::from_bytes(slice::from_raw_parts(
        pk,
        mdpc_kem::BIKE_PK_BYTES,
    )) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let mut m_seed = [0u8; 64];
    m_seed.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (c, k) = mdpc_kem::encaps_from_seed(&pub_k, m_seed);
    slice::from_raw_parts_mut(ct, mdpc_kem::BIKE_CT_BYTES).copy_from_slice(&c.to_bytes());
    slice::from_raw_parts_mut(ss, mdpc_kem::BIKE_SS_BYTES).copy_from_slice(&k);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_bike512_dec(
    ss: *mut u8,
    ct: *const u8,
    sk: *const u8,
) -> i32 {
    if ss.is_null() || ct.is_null() || sk.is_null() {
        return -1;
    }
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(sk, 64));
    let (_, full_sk) = mdpc_kem::keygen_from_seed(s);
    let c = match mdpc_kem::BikeCiphertext::from_bytes(slice::from_raw_parts(
        ct,
        mdpc_kem::BIKE_CT_BYTES,
    )) {
        Ok(v) => v,
        Err(_) => return -1,
    };
    let k = mdpc_kem::decaps(&full_sk, &c);
    slice::from_raw_parts_mut(ss, mdpc_kem::BIKE_SS_BYTES).copy_from_slice(&k);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_tiny_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    if pk.is_null() || sk.is_null() || seed.is_null() {
        return -1;
    }
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(seed, 64));
    let (pub_k, _) = mq_sig::keygen_tiny_from_seed(s);
    slice::from_raw_parts_mut(pk, mq_sig::MQ_TINY_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
    slice::from_raw_parts_mut(sk, mq_sig::MQ_SK_BYTES).copy_from_slice(&s);
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_tiny_sign_derand(
    sig: *mut u8,
    siglen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
    opt_rand: *const u8,
) -> i32 {
    if sig.is_null() || siglen.is_null() || sk.is_null() || opt_rand.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let mut s = [0u8; 64];
    s.copy_from_slice(slice::from_raw_parts(sk, 64));
    let (_, full_sk) = mq_sig::keygen_tiny_from_seed(s);
    let mut r = [0u8; 64];
    r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
    let out = mq_sig::sign_hedged(&full_sk, msg, &r);
    slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
    *siglen = out.len() as u64;
    0
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_tiny_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    if sig.is_null() || pk.is_null() {
        return -1;
    }
    if mlen > 0 && m.is_null() {
        return -1;
    }
    let pub_k = match mq_sig::MqPublicKey::from_bytes_variant(
        mq_sig::MqVariant::Tiny240,
        slice::from_raw_parts(pk, mq_sig::MQ_TINY_PK_BYTES),
    ) {
        Ok(k) => k,
        Err(_) => return -1,
    };
    let msg = if mlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(m, mlen as usize)
    };
    let sig_slice = slice::from_raw_parts(sig, siglen as usize);
    if mq_sig::verify(&pub_k, msg, sig_slice) {
        0
    } else {
        -1
    }
}
