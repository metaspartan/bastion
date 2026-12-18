use bastion_pq::ct::zeroize_bytes;
use bastion_pq::{
    aead, code_kem, easy, hash, hybrid_kem, hybrid_sig, kdf, mdpc_kem, mq_sig, mqom_sig, rng,
    tri_kem, zkp_sd_sig,
};
use core::slice;
use std::panic::{catch_unwind, AssertUnwindSafe};

const CTX_NIST_SIGN: &[u8] = b"BASTION-NIST-SIGN-v1";

fn ffi_guard<F: FnOnce() -> i32>(f: F) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(-1)
}

unsafe fn opt_slice<'a>(ptr: *const u8, len: u64) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() || len > (isize::MAX as u64) {
        return Err(-1);
    }
    Ok(slice::from_raw_parts(ptr, len as usize))
}

fn ranges_overlap(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let a0 = a as usize;
    let b0 = b as usize;
    let a1 = a0.saturating_add(a_len);
    let b1 = b0.saturating_add(b_len);
    a0 < b1 && b0 < a1
}

fn can_alloc(n: usize) -> bool {
    let mut probe: Vec<u8> = Vec::new();
    probe.try_reserve_exact(n).is_ok()
}

#[no_mangle]
pub unsafe extern "C" fn crypto_kem_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if pk.is_null()
            || sk.is_null()
            || seed.is_null()
            || ranges_overlap(
                pk,
                hybrid_kem::HYBRID_KEM_PK_BYTES,
                sk,
                hybrid_kem::COMPACT_KEM_SK_BYTES,
            )
        {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (pub_k, _) = hybrid_kem::keygen_from_seed(s);
        let pk_bytes = pub_k.to_bytes();
        slice::from_raw_parts_mut(pk, hybrid_kem::HYBRID_KEM_PK_BYTES).copy_from_slice(&pk_bytes);
        slice::from_raw_parts_mut(sk, hybrid_kem::COMPACT_KEM_SK_BYTES).copy_from_slice(&s);
        zeroize_bytes(&mut s);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn crypto_kem_keypair(pk: *mut u8, sk: *mut u8) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = crypto_kem_keypair_derand(pk, sk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn crypto_kem_enc_derand(
    ct: *mut u8,
    ss: *mut u8,
    pk: *const u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if ct.is_null()
            || ss.is_null()
            || pk.is_null()
            || seed.is_null()
            || ranges_overlap(ct, hybrid_kem::HYBRID_KEM_CT_BYTES, ss, 64)
        {
            return -1;
        }
        let pk_slice = slice::from_raw_parts(pk, hybrid_kem::HYBRID_KEM_PK_BYTES);
        let pub_k = match hybrid_kem::BastionKemPublicKey::from_bytes(pk_slice) {
            Ok(k) => k,
            Err(_) => return -1,
        };
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (ciphertext, mut shared) = hybrid_kem::encaps_from_seed(&pub_k, s);
        let ct_bytes = ciphertext.to_bytes();
        slice::from_raw_parts_mut(ct, hybrid_kem::HYBRID_KEM_CT_BYTES).copy_from_slice(&ct_bytes);
        slice::from_raw_parts_mut(ss, 64).copy_from_slice(&shared);
        zeroize_bytes(&mut s);
        zeroize_bytes(&mut shared);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn crypto_kem_enc(ct: *mut u8, ss: *mut u8, pk: *const u8) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = crypto_kem_enc_derand(ct, ss, pk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn crypto_kem_dec(ss: *mut u8, ct: *const u8, sk: *const u8) -> i32 {
    ffi_guard(|| {
        if ss.is_null() || ct.is_null() || sk.is_null() {
            return -1;
        }
        let ct_slice = slice::from_raw_parts(ct, hybrid_kem::HYBRID_KEM_CT_BYTES);
        let ciphertext = match hybrid_kem::BastionKemCiphertext::from_bytes(ct_slice) {
            Ok(c) => c,
            Err(_) => {
                if !ranges_overlap(ss, 64, ct, hybrid_kem::HYBRID_KEM_CT_BYTES)
                    && !ranges_overlap(ss, 64, sk, hybrid_kem::COMPACT_KEM_SK_BYTES)
                {
                    zeroize_bytes(slice::from_raw_parts_mut(ss, 64));
                }
                return -1;
            }
        };
        let sk_slice = slice::from_raw_parts(sk, hybrid_kem::COMPACT_KEM_SK_BYTES);
        let compact_sk = match hybrid_kem::CompactKemSecretKey::from_bytes(sk_slice) {
            Ok(k) => k,
            Err(_) => {
                if !ranges_overlap(ss, 64, ct, hybrid_kem::HYBRID_KEM_CT_BYTES)
                    && !ranges_overlap(ss, 64, sk, hybrid_kem::COMPACT_KEM_SK_BYTES)
                {
                    zeroize_bytes(slice::from_raw_parts_mut(ss, 64));
                }
                return -1;
            }
        };
        let (_, full_sk) = compact_sk.expand();
        let mut shared = hybrid_kem::decaps(&full_sk, &ciphertext);
        slice::from_raw_parts_mut(ss, 64).copy_from_slice(&shared);
        zeroize_bytes(&mut shared);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_code512_kem_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if pk.is_null()
            || sk.is_null()
            || seed.is_null()
            || ranges_overlap(pk, code_kem::CODE_PK_BYTES, sk, 64)
        {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (pub_k, _) = code_kem::keygen_from_seed(s);
        slice::from_raw_parts_mut(pk, code_kem::CODE_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
        slice::from_raw_parts_mut(sk, 64).copy_from_slice(&s);
        zeroize_bytes(&mut s);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_code512_kem_enc_derand(
    ct: *mut u8,
    ss: *mut u8,
    pk: *const u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if ct.is_null()
            || ss.is_null()
            || pk.is_null()
            || seed.is_null()
            || ranges_overlap(ct, code_kem::CODE_CT_BYTES, ss, 64)
        {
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
        let (ciphertext, mut shared) = code_kem::encaps_from_seed(&pub_k, s);
        slice::from_raw_parts_mut(ct, code_kem::CODE_CT_BYTES)
            .copy_from_slice(&ciphertext.to_bytes());
        slice::from_raw_parts_mut(ss, 64).copy_from_slice(&shared);
        zeroize_bytes(&mut s);
        zeroize_bytes(&mut shared);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_code512_kem_dec(
    ss: *mut u8,
    ct: *const u8,
    sk: *const u8,
) -> i32 {
    ffi_guard(|| {
        if ss.is_null() || ct.is_null() || sk.is_null() {
            return -1;
        }
        let ciphertext = match code_kem::CodeCiphertext::from_bytes(slice::from_raw_parts(
            ct,
            code_kem::CODE_CT_BYTES,
        )) {
            Ok(c) => c,
            Err(_) => {
                if !ranges_overlap(ss, 64, ct, code_kem::CODE_CT_BYTES)
                    && !ranges_overlap(ss, 64, sk, 64)
                {
                    zeroize_bytes(slice::from_raw_parts_mut(ss, 64));
                }
                return -1;
            }
        };
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(sk, 64));
        let (_, full_sk) = code_kem::keygen_from_seed(s);
        let mut shared = code_kem::decaps(&full_sk, &ciphertext);
        slice::from_raw_parts_mut(ss, 64).copy_from_slice(&shared);
        zeroize_bytes(&mut s);
        zeroize_bytes(&mut shared);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn crypto_sign_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if pk.is_null()
            || sk.is_null()
            || seed.is_null()
            || ranges_overlap(
                pk,
                hybrid_sig::COMPACT_SIG_PK_BYTES,
                sk,
                hybrid_sig::COMPACT_SIG_SK_BYTES,
            )
        {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (full_pk, _) = hybrid_sig::keygen_from_seed(s);
        let compact_pk = hybrid_sig::CompactSigPublicKey::from_full(&full_pk);
        slice::from_raw_parts_mut(pk, hybrid_sig::COMPACT_SIG_PK_BYTES)
            .copy_from_slice(&compact_pk.to_bytes());
        slice::from_raw_parts_mut(sk, hybrid_sig::COMPACT_SIG_SK_BYTES).copy_from_slice(&s);
        zeroize_bytes(&mut s);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn crypto_sign_keypair(pk: *mut u8, sk: *mut u8) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = crypto_sign_keypair_derand(pk, sk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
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
    ffi_guard(|| {
        if sm.is_null() || smlen.is_null() || sk.is_null() || opt_rand.is_null() {
            return -1;
        }
        let msg_slice = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let total = match 4usize
            .checked_add(hybrid_sig::HYBRID_SIG_PK_BYTES)
            .and_then(|v| v.checked_add(hybrid_sig::HYBRID_SIG_BYTES))
            .and_then(|v| v.checked_add(msg_slice.len()))
        {
            Some(v) if v <= (isize::MAX as usize) => v,
            _ => return -1,
        };
        if ranges_overlap(sm, total, smlen as *const u8, core::mem::size_of::<u64>())
            || ranges_overlap(
                smlen as *const u8,
                core::mem::size_of::<u64>(),
                sk,
                hybrid_sig::COMPACT_SIG_SK_BYTES,
            )
            || ranges_overlap(smlen as *const u8, core::mem::size_of::<u64>(), opt_rand, 64)
            || ranges_overlap(
                smlen as *const u8,
                core::mem::size_of::<u64>(),
                m,
                msg_slice.len(),
            )
        {
            return -1;
        }
        let mut msg_owned = Vec::new();
        if msg_owned.try_reserve_exact(msg_slice.len()).is_err() {
            return -1;
        }
        msg_owned.extend_from_slice(msg_slice);
        let sk_slice = slice::from_raw_parts(sk, hybrid_sig::COMPACT_SIG_SK_BYTES);
        let compact_sk = match hybrid_sig::CompactSigSecretKey::from_bytes(sk_slice) {
            Ok(k) => k,
            Err(_) => {
                zeroize_bytes(&mut msg_owned);
                return -1;
            }
        };
        let (_, full_sk) = compact_sk.expand();
        let mut r = [0u8; 64];
        r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
        let env = hybrid_sig::sign_compact_hedged(&full_sk, CTX_NIST_SIGN, &msg_owned, &r);
        zeroize_bytes(&mut r);
        let full_pk_bytes = env.full_pk.to_bytes();
        let sig_bytes = env.sig.to_bytes();
        let sig_len = sig_bytes.len() as u32;
        let out = slice::from_raw_parts_mut(sm, total);
        out[0..4].copy_from_slice(&sig_len.to_le_bytes());
        let p1 = 4 + full_pk_bytes.len();
        out[4..p1].copy_from_slice(&full_pk_bytes);
        let p2 = p1 + sig_bytes.len();
        out[p1..p2].copy_from_slice(&sig_bytes);
        out[p2..total].copy_from_slice(&msg_owned);
        zeroize_bytes(&mut msg_owned);
        *smlen = total as u64;
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn crypto_sign(
    sm: *mut u8,
    smlen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
) -> i32 {
    ffi_guard(|| {
        let mut r = [0u8; 64];
        if rng::fill_os_random(&mut r).is_err() {
            zeroize_bytes(&mut r);
            return -1;
        }
        let rc = crypto_sign_derand(sm, smlen, m, mlen, sk, r.as_ptr());
        zeroize_bytes(&mut r);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn crypto_sign_open(
    m: *mut u8,
    mlen: *mut u64,
    sm: *const u8,
    smlen: u64,
    pk: *const u8,
) -> i32 {
    ffi_guard(|| {
        if mlen.is_null() || sm.is_null() || pk.is_null() {
            return -1;
        }
        if ranges_overlap(
            mlen as *const u8,
            core::mem::size_of::<u64>(),
            pk,
            hybrid_sig::COMPACT_SIG_PK_BYTES,
        ) {
            return -1;
        }
        let min_hdr = 4 + hybrid_sig::HYBRID_SIG_PK_BYTES;
        if smlen > (isize::MAX as u64) {
            return -1;
        }
        if ranges_overlap(
            mlen as *const u8,
            core::mem::size_of::<u64>(),
            sm,
            smlen as usize,
        ) || (!m.is_null()
            && ranges_overlap(m, 1, mlen as *const u8, core::mem::size_of::<u64>()))
        {
            return -1;
        }
        if (smlen as usize) < min_hdr {
            *mlen = 0;
            return -1;
        }
        let sm_slice = slice::from_raw_parts(sm, smlen as usize);
        let sig_len = u32::from_le_bytes(sm_slice[0..4].try_into().unwrap()) as usize;
        let sig_start = min_hdr;
        let msg_start = match sig_start.checked_add(sig_len) {
            Some(v) if v <= sm_slice.len() => v,
            _ => {
                *mlen = 0;
                return -1;
            }
        };
        let msg_len = sm_slice.len() - msg_start;
        if msg_len > 0 {
            if !m.is_null()
                && ranges_overlap(m, msg_len, mlen as *const u8, core::mem::size_of::<u64>())
            {
                return -1;
            }
            if m.is_null() {
                *mlen = 0;
                return -1;
            }
        }
        let full_pk = match hybrid_sig::BastionSigPublicKey::from_bytes(&sm_slice[4..sig_start]) {
            Ok(k) => k,
            Err(_) => {
                *mlen = 0;
                return -1;
            }
        };
        let sig = match hybrid_sig::BastionSignature::from_bytes(&sm_slice[sig_start..msg_start]) {
            Ok(s) => s,
            Err(_) => {
                *mlen = 0;
                return -1;
            }
        };
        let compact_pk = match hybrid_sig::CompactSigPublicKey::from_bytes(slice::from_raw_parts(
            pk,
            hybrid_sig::COMPACT_SIG_PK_BYTES,
        )) {
            Ok(k) => k,
            Err(_) => {
                *mlen = 0;
                return -1;
            }
        };
        let msg_slice = &sm_slice[msg_start..];
        let env = hybrid_sig::SelfContainedSignature { full_pk, sig };
        if !hybrid_sig::verify_compact(&compact_pk, CTX_NIST_SIGN, msg_slice, &env) {
            *mlen = 0;
            return -1;
        }
        if msg_len > 0 {
            let mut msg_owned = Vec::new();
            if msg_owned.try_reserve_exact(msg_len).is_err() {
                *mlen = 0;
                return -1;
            }
            msg_owned.extend_from_slice(msg_slice);
            slice::from_raw_parts_mut(m, msg_len).copy_from_slice(&msg_owned);
            zeroize_bytes(&mut msg_owned);
        }
        *mlen = msg_len as u64;
        0
    })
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
    ffi_guard(|| {
        if ct.is_null()
            || ctlen.is_null()
            || key.is_null()
            || nonce.is_null()
            || aadlen > (isize::MAX as u64)
            || ptlen > (isize::MAX as u64) - (aead::AEAD_TAG_BYTES as u64)
            || ranges_overlap(
                ct,
                (ptlen as usize) + aead::AEAD_TAG_BYTES,
                ctlen as *const u8,
                core::mem::size_of::<u64>(),
            )
            || ranges_overlap(ctlen as *const u8, core::mem::size_of::<u64>(), key, 64)
            || ranges_overlap(ctlen as *const u8, core::mem::size_of::<u64>(), nonce, 32)
            || ranges_overlap(
                ctlen as *const u8,
                core::mem::size_of::<u64>(),
                aad,
                aadlen as usize,
            )
            || ranges_overlap(
                ctlen as *const u8,
                core::mem::size_of::<u64>(),
                pt,
                ptlen as usize,
            )
        {
            return -1;
        }
        let aad_s = match opt_slice(aad, aadlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let pt_s = match opt_slice(pt, ptlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if !can_alloc((ptlen as usize).saturating_mul(2).saturating_add(aead::AEAD_TAG_BYTES)) {
            return -1;
        }
        let mut k = [0u8; 64];
        let mut n = [0u8; 32];
        k.copy_from_slice(slice::from_raw_parts(key, 64));
        n.copy_from_slice(slice::from_raw_parts(nonce, 32));
        let out = aead::encrypt(&k, &n, aad_s, pt_s);
        zeroize_bytes(&mut k);
        zeroize_bytes(&mut n);
        slice::from_raw_parts_mut(ct, out.len()).copy_from_slice(&out);
        *ctlen = out.len() as u64;
        0
    })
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
    ffi_guard(|| {
        if ptlen.is_null()
            || key.is_null()
            || nonce.is_null()
            || ct.is_null()
            || ranges_overlap(ptlen as *const u8, core::mem::size_of::<u64>(), key, 64)
            || ranges_overlap(ptlen as *const u8, core::mem::size_of::<u64>(), nonce, 32)
        {
            return -1;
        }
        if aadlen > (isize::MAX as u64) || ctlen > (isize::MAX as u64) {
            return -1;
        }
        if ranges_overlap(
            ptlen as *const u8,
            core::mem::size_of::<u64>(),
            aad,
            aadlen as usize,
        ) || ranges_overlap(
            ptlen as *const u8,
            core::mem::size_of::<u64>(),
            ct,
            ctlen as usize,
        ) {
            return -1;
        }
        if ctlen < (aead::AEAD_TAG_BYTES as u64) {
            if !pt.is_null()
                && ranges_overlap(pt, 1, ptlen as *const u8, core::mem::size_of::<u64>())
            {
                return -1;
            }
            *ptlen = 0;
            return -1;
        }
        let plain_len = (ctlen as usize) - aead::AEAD_TAG_BYTES;
        if plain_len > 0 {
            if !pt.is_null()
                && ranges_overlap(
                    pt,
                    plain_len,
                    ptlen as *const u8,
                    core::mem::size_of::<u64>(),
                )
            {
                return -1;
            }
            if pt.is_null() {
                *ptlen = 0;
                return -1;
            }
        }
        if !can_alloc(plain_len.saturating_mul(2)) {
            *ptlen = 0;
            return -1;
        }
        let aad_s = match opt_slice(aad, aadlen) {
            Ok(v) => v,
            Err(e) => {
                *ptlen = 0;
                return e;
            }
        };
        let ct_s = match opt_slice(ct, ctlen) {
            Ok(v) => v,
            Err(e) => {
                *ptlen = 0;
                return e;
            }
        };
        let mut k = [0u8; 64];
        let mut n = [0u8; 32];
        k.copy_from_slice(slice::from_raw_parts(key, 64));
        n.copy_from_slice(slice::from_raw_parts(nonce, 32));
        let res = aead::decrypt(&k, &n, aad_s, ct_s);
        zeroize_bytes(&mut k);
        zeroize_bytes(&mut n);
        match res {
            Ok(mut plain) => {
                if !plain.is_empty() {
                    slice::from_raw_parts_mut(pt, plain.len()).copy_from_slice(&plain);
                }
                *ptlen = plain.len() as u64;
                zeroize_bytes(&mut plain);
                0
            }
            Err(_) => {
                *ptlen = 0;
                -1
            }
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_kdf_extract(
    prk: *mut u8,
    salt: *const u8,
    saltlen: u64,
    ikm: *const u8,
    ikmlen: u64,
) -> i32 {
    ffi_guard(|| {
        if prk.is_null() {
            return -1;
        }
        let s = match opt_slice(salt, saltlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let i = match opt_slice(ikm, ikmlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut out = kdf::hkdf_extract(s, i);
        slice::from_raw_parts_mut(prk, 64).copy_from_slice(&out);
        zeroize_bytes(&mut out);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_kdf_expand(
    out: *mut u8,
    outlen: u64,
    prk: *const u8,
    info: *const u8,
    infolen: u64,
) -> i32 {
    ffi_guard(|| {
        if prk.is_null() || outlen > (isize::MAX as u64) || (outlen > 0 && out.is_null()) {
            return -1;
        }
        let inf_slice = match opt_slice(info, infolen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut inf_owned = Vec::new();
        if inf_owned.try_reserve_exact(inf_slice.len()).is_err() {
            return -1;
        }
        inf_owned.extend_from_slice(inf_slice);
        let mut p = [0u8; 64];
        p.copy_from_slice(slice::from_raw_parts(prk, 64));
        if outlen > 0 {
            let out_slice = slice::from_raw_parts_mut(out, outlen as usize);
            kdf::hkdf_expand(&p, &inf_owned, out_slice);
        }
        zeroize_bytes(&mut inf_owned);
        zeroize_bytes(&mut p);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mac_compute(
    tag: *mut u8,
    key: *const u8,
    msg: *const u8,
    msglen: u64,
) -> i32 {
    ffi_guard(|| {
        if tag.is_null() || key.is_null() {
            return -1;
        }
        let m = match opt_slice(msg, msglen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut k = [0u8; 64];
        k.copy_from_slice(slice::from_raw_parts(key, 64));
        let t = kdf::mac_compute(&k, m);
        zeroize_bytes(&mut k);
        slice::from_raw_parts_mut(tag, 64).copy_from_slice(&t);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mac_verify(
    tag: *const u8,
    key: *const u8,
    msg: *const u8,
    msglen: u64,
) -> i32 {
    ffi_guard(|| {
        if tag.is_null() || key.is_null() {
            return -1;
        }
        let m = match opt_slice(msg, msglen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut k = [0u8; 64];
        let mut t = [0u8; 64];
        k.copy_from_slice(slice::from_raw_parts(key, 64));
        t.copy_from_slice(slice::from_raw_parts(tag, 64));
        let ok = kdf::mac_verify(&k, m, &t);
        zeroize_bytes(&mut k);
        zeroize_bytes(&mut t);
        if ok {
            0
        } else {
            -1
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_zkpsd512_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if pk.is_null()
            || sk.is_null()
            || seed.is_null()
            || ranges_overlap(pk, zkp_sd_sig::ZKP_PK_BYTES, sk, 64)
        {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (pub_k, _) = zkp_sd_sig::keygen_from_seed(s);
        slice::from_raw_parts_mut(pk, zkp_sd_sig::ZKP_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
        slice::from_raw_parts_mut(sk, 64).copy_from_slice(&s);
        zeroize_bytes(&mut s);
        0
    })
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
    ffi_guard(|| {
        if sig.is_null()
            || siglen.is_null()
            || sk.is_null()
            || opt_rand.is_null()
            || ranges_overlap(
                sig,
                zkp_sd_sig::ZKP_SIG_BYTES,
                siglen as *const u8,
                core::mem::size_of::<u64>(),
            )
            || ranges_overlap(siglen as *const u8, core::mem::size_of::<u64>(), sk, 64)
            || ranges_overlap(
                siglen as *const u8,
                core::mem::size_of::<u64>(),
                opt_rand,
                64,
            )
        {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if ranges_overlap(
            siglen as *const u8,
            core::mem::size_of::<u64>(),
            m,
            msg.len(),
        ) {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(sk, 64));
        let (_, full_sk) = zkp_sd_sig::keygen_from_seed(s);
        zeroize_bytes(&mut s);
        let mut r = [0u8; 64];
        r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
        let out = zkp_sd_sig::sign_hedged(&full_sk, msg, &r);
        zeroize_bytes(&mut r);
        slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
        *siglen = out.len() as u64;
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_zkpsd512_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    ffi_guard(|| {
        if sig.is_null() || pk.is_null() || siglen != (zkp_sd_sig::ZKP_SIG_BYTES as u64) {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let sig_slice = slice::from_raw_parts(sig, zkp_sd_sig::ZKP_SIG_BYTES);
        let pub_k = match zkp_sd_sig::ZkpSdPublicKey::from_bytes(slice::from_raw_parts(
            pk,
            zkp_sd_sig::ZKP_PK_BYTES,
        )) {
            Ok(k) => k,
            Err(_) => return -1,
        };
        if zkp_sd_sig::verify(&pub_k, msg, sig_slice) {
            0
        } else {
            -1
        }
    })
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
    ffi_guard(|| {
        if sig.is_null()
            || siglen.is_null()
            || sk.is_null()
            || opt_rand.is_null()
            || ranges_overlap(
                sig,
                zkp_sd_sig::ZKP_Q256_SIG_BYTES,
                siglen as *const u8,
                core::mem::size_of::<u64>(),
            )
            || ranges_overlap(siglen as *const u8, core::mem::size_of::<u64>(), sk, 64)
            || ranges_overlap(
                siglen as *const u8,
                core::mem::size_of::<u64>(),
                opt_rand,
                64,
            )
        {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if ranges_overlap(
            siglen as *const u8,
            core::mem::size_of::<u64>(),
            m,
            msg.len(),
        ) {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(sk, 64));
        let (_, full_sk) = zkp_sd_sig::keygen_from_seed(s);
        zeroize_bytes(&mut s);
        let mut r = [0u8; 64];
        r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
        let out = zkp_sd_sig::sign_q256_hedged(&full_sk, msg, &r);
        zeroize_bytes(&mut r);
        slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
        *siglen = out.len() as u64;
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_zkpsd512_q256_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    ffi_guard(|| {
        if sig.is_null() || pk.is_null() || siglen != (zkp_sd_sig::ZKP_Q256_SIG_BYTES as u64) {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let sig_slice = slice::from_raw_parts(sig, zkp_sd_sig::ZKP_Q256_SIG_BYTES);
        let pub_k = match zkp_sd_sig::ZkpSdPublicKey::from_bytes(slice::from_raw_parts(
            pk,
            zkp_sd_sig::ZKP_PK_BYTES,
        )) {
            Ok(k) => k,
            Err(_) => return -1,
        };
        if zkp_sd_sig::verify_q256(&pub_k, msg, sig_slice) {
            0
        } else {
            -1
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if pk.is_null()
            || sk.is_null()
            || seed.is_null()
            || ranges_overlap(pk, mq_sig::MQ_PK_BYTES, sk, mq_sig::MQ_SK_BYTES)
        {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (pub_k, _) = mq_sig::keygen_from_seed(s);
        slice::from_raw_parts_mut(pk, mq_sig::MQ_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
        slice::from_raw_parts_mut(sk, mq_sig::MQ_SK_BYTES).copy_from_slice(&s);
        zeroize_bytes(&mut s);
        0
    })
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
    ffi_guard(|| {
        if sig.is_null()
            || siglen.is_null()
            || sk.is_null()
            || opt_rand.is_null()
            || ranges_overlap(
                sig,
                mq_sig::MQ_SIG_BYTES,
                siglen as *const u8,
                core::mem::size_of::<u64>(),
            )
            || ranges_overlap(siglen as *const u8, core::mem::size_of::<u64>(), sk, 64)
            || ranges_overlap(
                siglen as *const u8,
                core::mem::size_of::<u64>(),
                opt_rand,
                64,
            )
        {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if ranges_overlap(
            siglen as *const u8,
            core::mem::size_of::<u64>(),
            m,
            msg.len(),
        ) {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(sk, 64));
        let (_, full_sk) = mq_sig::keygen_from_seed(s);
        zeroize_bytes(&mut s);
        let mut r = [0u8; 64];
        r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
        let out = mq_sig::sign_hedged(&full_sk, msg, &r);
        zeroize_bytes(&mut r);
        slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
        *siglen = out.len() as u64;
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    ffi_guard(|| {
        if sig.is_null() || pk.is_null() || siglen != (mq_sig::MQ_SIG_BYTES as u64) {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let sig_slice = slice::from_raw_parts(sig, mq_sig::MQ_SIG_BYTES);
        let pub_k =
            match mq_sig::MqPublicKey::from_bytes(slice::from_raw_parts(pk, mq_sig::MQ_PK_BYTES)) {
                Ok(k) => k,
                Err(_) => return -1,
            };
        if mq_sig::verify(&pub_k, msg, sig_slice) {
            0
        } else {
            -1
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_short_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if pk.is_null()
            || sk.is_null()
            || seed.is_null()
            || ranges_overlap(pk, mq_sig::MQ_SHORT_PK_BYTES, sk, mq_sig::MQ_SK_BYTES)
        {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (pub_k, _) = mq_sig::keygen_short_from_seed(s);
        slice::from_raw_parts_mut(pk, mq_sig::MQ_SHORT_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
        slice::from_raw_parts_mut(sk, mq_sig::MQ_SK_BYTES).copy_from_slice(&s);
        zeroize_bytes(&mut s);
        0
    })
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
    ffi_guard(|| {
        if sig.is_null()
            || siglen.is_null()
            || sk.is_null()
            || opt_rand.is_null()
            || ranges_overlap(
                sig,
                mq_sig::MQ_SHORT_SIG_BYTES,
                siglen as *const u8,
                core::mem::size_of::<u64>(),
            )
            || ranges_overlap(siglen as *const u8, core::mem::size_of::<u64>(), sk, 64)
            || ranges_overlap(
                siglen as *const u8,
                core::mem::size_of::<u64>(),
                opt_rand,
                64,
            )
        {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if ranges_overlap(
            siglen as *const u8,
            core::mem::size_of::<u64>(),
            m,
            msg.len(),
        ) {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(sk, 64));
        let (_, full_sk) = mq_sig::keygen_short_from_seed(s);
        zeroize_bytes(&mut s);
        let mut r = [0u8; 64];
        r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
        let out = mq_sig::sign_hedged(&full_sk, msg, &r);
        zeroize_bytes(&mut r);
        slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
        *siglen = out.len() as u64;
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_short_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    ffi_guard(|| {
        if sig.is_null() || pk.is_null() || siglen != (mq_sig::MQ_SHORT_SIG_BYTES as u64) {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let sig_slice = slice::from_raw_parts(sig, mq_sig::MQ_SHORT_SIG_BYTES);
        let pub_k = match mq_sig::MqPublicKey::from_bytes_variant(
            mq_sig::MqVariant::Short244,
            slice::from_raw_parts(pk, mq_sig::MQ_SHORT_PK_BYTES),
        ) {
            Ok(k) => k,
            Err(_) => return -1,
        };
        if mq_sig::verify(&pub_k, msg, sig_slice) {
            0
        } else {
            -1
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_compact_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if pk.is_null()
            || sk.is_null()
            || seed.is_null()
            || ranges_overlap(pk, mq_sig::MQ_WIRE_PK_BYTES, sk, mq_sig::MQ_SK_BYTES)
        {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (pub_k, _) = mq_sig::keygen_compact_from_seed(s);
        slice::from_raw_parts_mut(pk, mq_sig::MQ_WIRE_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
        slice::from_raw_parts_mut(sk, mq_sig::MQ_SK_BYTES).copy_from_slice(&s);
        zeroize_bytes(&mut s);
        0
    })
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
    ffi_guard(|| {
        if sig.is_null()
            || siglen.is_null()
            || sk.is_null()
            || opt_rand.is_null()
            || ranges_overlap(
                sig,
                mq_sig::MQ_WIRE_SIG_BYTES,
                siglen as *const u8,
                core::mem::size_of::<u64>(),
            )
            || ranges_overlap(siglen as *const u8, core::mem::size_of::<u64>(), sk, 64)
            || ranges_overlap(
                siglen as *const u8,
                core::mem::size_of::<u64>(),
                opt_rand,
                64,
            )
        {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if ranges_overlap(
            siglen as *const u8,
            core::mem::size_of::<u64>(),
            m,
            msg.len(),
        ) {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(sk, 64));
        let (_, full_sk) = mq_sig::keygen_compact_from_seed(s);
        zeroize_bytes(&mut s);
        let mut r = [0u8; 64];
        r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
        let out = mq_sig::sign_hedged(&full_sk, msg, &r);
        zeroize_bytes(&mut r);
        slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
        *siglen = out.len() as u64;
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_compact_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    ffi_guard(|| {
        if sig.is_null() || pk.is_null() || siglen != (mq_sig::MQ_WIRE_SIG_BYTES as u64) {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let sig_slice = slice::from_raw_parts(sig, mq_sig::MQ_WIRE_SIG_BYTES);
        let pub_k = match mq_sig::MqPublicKey::from_bytes_variant(
            mq_sig::MqVariant::Compact256,
            slice::from_raw_parts(pk, mq_sig::MQ_WIRE_PK_BYTES),
        ) {
            Ok(k) => k,
            Err(_) => return -1,
        };
        if mq_sig::verify(&pub_k, msg, sig_slice) {
            0
        } else {
            -1
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_bike512_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if pk.is_null()
            || sk.is_null()
            || seed.is_null()
            || ranges_overlap(pk, mdpc_kem::BIKE_PK_BYTES, sk, mdpc_kem::BIKE_SK_BYTES)
        {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (pub_k, _) = mdpc_kem::keygen_from_seed(s);
        slice::from_raw_parts_mut(pk, mdpc_kem::BIKE_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
        slice::from_raw_parts_mut(sk, mdpc_kem::BIKE_SK_BYTES).copy_from_slice(&s);
        zeroize_bytes(&mut s);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_bike512_enc_derand(
    ct: *mut u8,
    ss: *mut u8,
    pk: *const u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if ct.is_null()
            || ss.is_null()
            || pk.is_null()
            || seed.is_null()
            || ranges_overlap(ct, mdpc_kem::BIKE_CT_BYTES, ss, mdpc_kem::BIKE_SS_BYTES)
        {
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
        let (c, mut k) = mdpc_kem::encaps_from_seed(&pub_k, m_seed);
        slice::from_raw_parts_mut(ct, mdpc_kem::BIKE_CT_BYTES).copy_from_slice(&c.to_bytes());
        slice::from_raw_parts_mut(ss, mdpc_kem::BIKE_SS_BYTES).copy_from_slice(&k);
        zeroize_bytes(&mut m_seed);
        zeroize_bytes(&mut k);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_bike512_dec(
    ss: *mut u8,
    ct: *const u8,
    sk: *const u8,
) -> i32 {
    ffi_guard(|| {
        if ss.is_null() || ct.is_null() || sk.is_null() {
            return -1;
        }
        let c = match mdpc_kem::BikeCiphertext::from_bytes(slice::from_raw_parts(
            ct,
            mdpc_kem::BIKE_CT_BYTES,
        )) {
            Ok(v) => v,
            Err(_) => {
                if !ranges_overlap(ss, mdpc_kem::BIKE_SS_BYTES, ct, mdpc_kem::BIKE_CT_BYTES)
                    && !ranges_overlap(ss, mdpc_kem::BIKE_SS_BYTES, sk, 64)
                {
                    zeroize_bytes(slice::from_raw_parts_mut(ss, mdpc_kem::BIKE_SS_BYTES));
                }
                return -1;
            }
        };
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(sk, 64));
        let (_, full_sk) = mdpc_kem::keygen_from_seed(s);
        zeroize_bytes(&mut s);
        let mut k = mdpc_kem::decaps(&full_sk, &c);
        slice::from_raw_parts_mut(ss, mdpc_kem::BIKE_SS_BYTES).copy_from_slice(&k);
        zeroize_bytes(&mut k);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_tiny_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if pk.is_null()
            || sk.is_null()
            || seed.is_null()
            || ranges_overlap(pk, mq_sig::MQ_TINY_PK_BYTES, sk, mq_sig::MQ_SK_BYTES)
        {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (pub_k, _) = mq_sig::keygen_tiny_from_seed(s);
        slice::from_raw_parts_mut(pk, mq_sig::MQ_TINY_PK_BYTES).copy_from_slice(&pub_k.to_bytes());
        slice::from_raw_parts_mut(sk, mq_sig::MQ_SK_BYTES).copy_from_slice(&s);
        zeroize_bytes(&mut s);
        0
    })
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
    ffi_guard(|| {
        if sig.is_null()
            || siglen.is_null()
            || sk.is_null()
            || opt_rand.is_null()
            || ranges_overlap(
                sig,
                mq_sig::MQ_TINY_SIG_BYTES,
                siglen as *const u8,
                core::mem::size_of::<u64>(),
            )
            || ranges_overlap(siglen as *const u8, core::mem::size_of::<u64>(), sk, 64)
            || ranges_overlap(
                siglen as *const u8,
                core::mem::size_of::<u64>(),
                opt_rand,
                64,
            )
        {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if ranges_overlap(
            siglen as *const u8,
            core::mem::size_of::<u64>(),
            m,
            msg.len(),
        ) {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(sk, 64));
        let (_, full_sk) = mq_sig::keygen_tiny_from_seed(s);
        zeroize_bytes(&mut s);
        let mut r = [0u8; 64];
        r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
        let out = mq_sig::sign_hedged(&full_sk, msg, &r);
        zeroize_bytes(&mut r);
        slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
        *siglen = out.len() as u64;
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_tiny_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    ffi_guard(|| {
        if sig.is_null() || pk.is_null() || siglen != (mq_sig::MQ_TINY_SIG_BYTES as u64) {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let sig_slice = slice::from_raw_parts(sig, mq_sig::MQ_TINY_SIG_BYTES);
        let pub_k = match mq_sig::MqPublicKey::from_bytes_variant(
            mq_sig::MqVariant::Tiny240,
            slice::from_raw_parts(pk, mq_sig::MQ_TINY_PK_BYTES),
        ) {
            Ok(k) => k,
            Err(_) => return -1,
        };
        if mq_sig::verify(&pub_k, msg, sig_slice) {
            0
        } else {
            -1
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_trikem512_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if pk.is_null()
            || sk.is_null()
            || seed.is_null()
            || ranges_overlap(pk, tri_kem::TRI_KEM_PK_BYTES, sk, 64)
        {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (pub_k, _sec_k) = tri_kem::keygen_from_seed(s);
        let pk_bytes = pub_k.to_bytes();
        slice::from_raw_parts_mut(pk, pk_bytes.len()).copy_from_slice(&pk_bytes);
        slice::from_raw_parts_mut(sk, 64).copy_from_slice(&s);
        zeroize_bytes(&mut s);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_trikem512_enc_derand(
    ct: *mut u8,
    ss: *mut u8,
    pk: *const u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if ct.is_null()
            || ss.is_null()
            || pk.is_null()
            || seed.is_null()
            || ranges_overlap(ct, tri_kem::TRI_KEM_CT_BYTES, ss, 64)
        {
            return -1;
        }
        let pub_k = match tri_kem::TriKemPublicKey::from_bytes(slice::from_raw_parts(
            pk,
            tri_kem::TRI_KEM_PK_BYTES,
        )) {
            Ok(k) => k,
            Err(_) => return -1,
        };
        let mut m = [0u8; 64];
        m.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (c, mut shared) = tri_kem::encaps_from_seed(&pub_k, m);
        zeroize_bytes(&mut m);
        let ct_bytes = c.to_bytes();
        slice::from_raw_parts_mut(ct, ct_bytes.len()).copy_from_slice(&ct_bytes);
        slice::from_raw_parts_mut(ss, 64).copy_from_slice(&shared);
        zeroize_bytes(&mut shared);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_trikem512_dec(
    ss: *mut u8,
    ct: *const u8,
    sk: *const u8,
) -> i32 {
    ffi_guard(|| {
        if ss.is_null() || ct.is_null() || sk.is_null() {
            return -1;
        }
        let c = match tri_kem::TriKemCiphertext::from_bytes(slice::from_raw_parts(
            ct,
            tri_kem::TRI_KEM_CT_BYTES,
        )) {
            Ok(v) => v,
            Err(_) => {
                if !ranges_overlap(ss, 64, ct, tri_kem::TRI_KEM_CT_BYTES)
                    && !ranges_overlap(ss, 64, sk, 64)
                {
                    zeroize_bytes(slice::from_raw_parts_mut(ss, 64));
                }
                return -1;
            }
        };
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(sk, 64));
        let (_, sec_k) = tri_kem::keygen_from_seed(s);
        zeroize_bytes(&mut s);
        let mut shared = tri_kem::decaps(&sec_k, &c);
        slice::from_raw_parts_mut(ss, 64).copy_from_slice(&shared);
        zeroize_bytes(&mut shared);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_aead_siv_encrypt(
    ct: *mut u8,
    ctlen: *mut u64,
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aadlen: u64,
    pt: *const u8,
    ptlen: u64,
) -> i32 {
    ffi_guard(|| {
        if ct.is_null()
            || ctlen.is_null()
            || key.is_null()
            || nonce.is_null()
            || aadlen > (isize::MAX as u64)
            || ptlen > (isize::MAX as u64) - (aead::AEAD_TAG_BYTES as u64)
            || ranges_overlap(
                ct,
                (ptlen as usize) + aead::AEAD_TAG_BYTES,
                ctlen as *const u8,
                core::mem::size_of::<u64>(),
            )
            || ranges_overlap(ctlen as *const u8, core::mem::size_of::<u64>(), key, 64)
            || ranges_overlap(ctlen as *const u8, core::mem::size_of::<u64>(), nonce, 32)
            || ranges_overlap(
                ctlen as *const u8,
                core::mem::size_of::<u64>(),
                aad,
                aadlen as usize,
            )
            || ranges_overlap(
                ctlen as *const u8,
                core::mem::size_of::<u64>(),
                pt,
                ptlen as usize,
            )
        {
            return -1;
        }
        let aad_slice = match opt_slice(aad, aadlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let pt_slice = match opt_slice(pt, ptlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if !can_alloc((ptlen as usize).saturating_mul(2).saturating_add(aead::AEAD_TAG_BYTES)) {
            return -1;
        }
        let mut k = [0u8; 64];
        let mut n = [0u8; 32];
        k.copy_from_slice(slice::from_raw_parts(key, 64));
        n.copy_from_slice(slice::from_raw_parts(nonce, 32));
        let out = aead::encrypt_siv(&k, &n, aad_slice, pt_slice);
        zeroize_bytes(&mut k);
        zeroize_bytes(&mut n);
        slice::from_raw_parts_mut(ct, out.len()).copy_from_slice(&out);
        *ctlen = out.len() as u64;
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_aead_siv_decrypt(
    pt: *mut u8,
    ptlen: *mut u64,
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aadlen: u64,
    ct: *const u8,
    ctlen: u64,
) -> i32 {
    ffi_guard(|| {
        if ptlen.is_null()
            || key.is_null()
            || nonce.is_null()
            || ct.is_null()
            || ranges_overlap(ptlen as *const u8, core::mem::size_of::<u64>(), key, 64)
            || ranges_overlap(ptlen as *const u8, core::mem::size_of::<u64>(), nonce, 32)
        {
            return -1;
        }
        if aadlen > (isize::MAX as u64) || ctlen > (isize::MAX as u64) {
            return -1;
        }
        if ranges_overlap(
            ptlen as *const u8,
            core::mem::size_of::<u64>(),
            aad,
            aadlen as usize,
        ) || ranges_overlap(
            ptlen as *const u8,
            core::mem::size_of::<u64>(),
            ct,
            ctlen as usize,
        ) {
            return -1;
        }
        if ctlen < (aead::AEAD_TAG_BYTES as u64) {
            if !pt.is_null()
                && ranges_overlap(pt, 1, ptlen as *const u8, core::mem::size_of::<u64>())
            {
                return -1;
            }
            *ptlen = 0;
            return -1;
        }
        let plain_len = (ctlen as usize) - aead::AEAD_TAG_BYTES;
        if plain_len > 0 {
            if !pt.is_null()
                && ranges_overlap(
                    pt,
                    plain_len,
                    ptlen as *const u8,
                    core::mem::size_of::<u64>(),
                )
            {
                return -1;
            }
            if pt.is_null() {
                *ptlen = 0;
                return -1;
            }
        }
        if !can_alloc(plain_len.saturating_mul(2)) {
            *ptlen = 0;
            return -1;
        }
        let aad_slice = match opt_slice(aad, aadlen) {
            Ok(v) => v,
            Err(e) => {
                *ptlen = 0;
                return e;
            }
        };
        let ct_slice = match opt_slice(ct, ctlen) {
            Ok(v) => v,
            Err(e) => {
                *ptlen = 0;
                return e;
            }
        };
        let mut k = [0u8; 64];
        let mut n = [0u8; 32];
        k.copy_from_slice(slice::from_raw_parts(key, 64));
        n.copy_from_slice(slice::from_raw_parts(nonce, 32));
        let res = aead::decrypt_siv(&k, &n, aad_slice, ct_slice);
        zeroize_bytes(&mut k);
        zeroize_bytes(&mut n);
        match res {
            Ok(mut plain) => {
                if !plain.is_empty() {
                    slice::from_raw_parts_mut(pt, plain.len()).copy_from_slice(&plain);
                }
                *ptlen = plain.len() as u64;
                zeroize_bytes(&mut plain);
                0
            }
            Err(_) => {
                *ptlen = 0;
                -1
            }
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mqom512_keypair_derand(
    pk: *mut u8,
    sk: *mut u8,
    seed: *const u8,
) -> i32 {
    ffi_guard(|| {
        if pk.is_null()
            || sk.is_null()
            || seed.is_null()
            || ranges_overlap(pk, mqom_sig::MQOM_PK_BYTES, sk, mqom_sig::MQOM_SK_BYTES)
        {
            return -1;
        }
        let mut s = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(seed, 64));
        let (k_pk, _) = mqom_sig::keygen_from_seed(s);
        let pk_bytes = k_pk.to_bytes();
        slice::from_raw_parts_mut(pk, mqom_sig::MQOM_PK_BYTES).copy_from_slice(&pk_bytes);
        slice::from_raw_parts_mut(sk, mqom_sig::MQOM_SK_BYTES).copy_from_slice(&s);
        zeroize_bytes(&mut s);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mqom512_sign_derand(
    sig: *mut u8,
    siglen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
    opt_rand: *const u8,
) -> i32 {
    ffi_guard(|| {
        if sig.is_null()
            || siglen.is_null()
            || sk.is_null()
            || opt_rand.is_null()
            || ranges_overlap(
                sig,
                mqom_sig::MQOM_SIG_BYTES,
                siglen as *const u8,
                core::mem::size_of::<u64>(),
            )
            || ranges_overlap(siglen as *const u8, core::mem::size_of::<u64>(), sk, 64)
            || ranges_overlap(
                siglen as *const u8,
                core::mem::size_of::<u64>(),
                opt_rand,
                64,
            )
        {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if ranges_overlap(
            siglen as *const u8,
            core::mem::size_of::<u64>(),
            m,
            msg.len(),
        ) {
            return -1;
        }
        let mut s = [0u8; 64];
        let mut r = [0u8; 64];
        s.copy_from_slice(slice::from_raw_parts(sk, 64));
        r.copy_from_slice(slice::from_raw_parts(opt_rand, 64));
        let (_, k_sk) = mqom_sig::keygen_from_seed(s);
        let out = mqom_sig::sign_hedged(&k_sk, msg, &r);
        zeroize_bytes(&mut s);
        zeroize_bytes(&mut r);
        slice::from_raw_parts_mut(sig, out.len()).copy_from_slice(&out);
        *siglen = out.len() as u64;
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mqom512_verify(
    sig: *const u8,
    siglen: u64,
    m: *const u8,
    mlen: u64,
    pk: *const u8,
) -> i32 {
    ffi_guard(|| {
        if sig.is_null() || pk.is_null() || siglen != (mqom_sig::MQOM_SIG_BYTES as u64) {
            return -1;
        }
        let msg = match opt_slice(m, mlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let sig_slice = slice::from_raw_parts(sig, siglen as usize);
        let pk_slice = slice::from_raw_parts(pk, mqom_sig::MQOM_PK_BYTES);
        let k_pk = match mqom_sig::MqomPublicKey::from_bytes(pk_slice) {
            Ok(v) => v,
            Err(_) => return -1,
        };
        if mqom_sig::verify(&k_pk, msg, sig_slice) {
            0
        } else {
            -1
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_self_test() -> i32 {
    ffi_guard(|| {
        if easy::run_power_on_self_test().is_ok() {
            0
        } else {
            -1
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_hash_512_digest(
    out: *mut u8,
    data: *const u8,
    datalen: u64,
) -> i32 {
    ffi_guard(|| {
        if out.is_null() {
            return -1;
        }
        let s = match opt_slice(data, datalen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut digest = hash::bastion_hash_512(b"BASTION-NIST-KAT-DIGEST-v16", s);
        slice::from_raw_parts_mut(out, 64).copy_from_slice(&digest);
        zeroize_bytes(&mut digest);
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_code512_kem_keypair(pk: *mut u8, sk: *mut u8) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = bastion_code512_kem_keypair_derand(pk, sk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_code512_kem_enc(
    ct: *mut u8,
    ss: *mut u8,
    pk: *const u8,
) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = bastion_code512_kem_enc_derand(ct, ss, pk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_bike512_keypair(pk: *mut u8, sk: *mut u8) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = bastion_bike512_keypair_derand(pk, sk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_bike512_enc(
    ct: *mut u8,
    ss: *mut u8,
    pk: *const u8,
) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = bastion_bike512_enc_derand(ct, ss, pk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_trikem512_keypair(pk: *mut u8, sk: *mut u8) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = bastion_trikem512_keypair_derand(pk, sk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_trikem512_enc(
    ct: *mut u8,
    ss: *mut u8,
    pk: *const u8,
) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = bastion_trikem512_enc_derand(ct, ss, pk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mqom512_keypair(pk: *mut u8, sk: *mut u8) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = bastion_mqom512_keypair_derand(pk, sk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mqom512_sign(
    sig: *mut u8,
    siglen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
) -> i32 {
    ffi_guard(|| {
        let mut r = [0u8; 64];
        if rng::fill_os_random(&mut r).is_err() {
            zeroize_bytes(&mut r);
            return -1;
        }
        let rc = bastion_mqom512_sign_derand(sig, siglen, m, mlen, sk, r.as_ptr());
        zeroize_bytes(&mut r);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_zkpsd512_keypair(pk: *mut u8, sk: *mut u8) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = bastion_zkpsd512_keypair_derand(pk, sk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_zkpsd512_sign(
    sig: *mut u8,
    siglen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
) -> i32 {
    ffi_guard(|| {
        let mut r = [0u8; 64];
        if rng::fill_os_random(&mut r).is_err() {
            zeroize_bytes(&mut r);
            return -1;
        }
        let rc = bastion_zkpsd512_sign_derand(sig, siglen, m, mlen, sk, r.as_ptr());
        zeroize_bytes(&mut r);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_tiny_keypair(pk: *mut u8, sk: *mut u8) -> i32 {
    ffi_guard(|| {
        let mut s = [0u8; 64];
        if rng::fill_os_random(&mut s).is_err() {
            zeroize_bytes(&mut s);
            return -1;
        }
        let rc = bastion_mq512_tiny_keypair_derand(pk, sk, s.as_ptr());
        zeroize_bytes(&mut s);
        rc
    })
}

#[no_mangle]
pub unsafe extern "C" fn bastion_mq512_tiny_sign(
    sig: *mut u8,
    siglen: *mut u64,
    m: *const u8,
    mlen: u64,
    sk: *const u8,
) -> i32 {
    ffi_guard(|| {
        let mut r = [0u8; 64];
        if rng::fill_os_random(&mut r).is_err() {
            zeroize_bytes(&mut r);
            return -1;
        }
        let rc = bastion_mq512_tiny_sign_derand(sig, siglen, m, mlen, sk, r.as_ptr());
        zeroize_bytes(&mut r);
        rc
    })
}
