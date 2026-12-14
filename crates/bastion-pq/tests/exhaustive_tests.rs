use bastion_pq::{
    aead, armor, blake3, cert, code_kem, ct, hash, hybrid_sig, kdf, keccak, ratchet, rng, slh_sig,
    threshold, zkp_sd_sig,
};
#[cfg(feature = "plain-lwe")]
use bastion_pq::{hybrid_kem, plain_lwe_kem};

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

#[test]
fn kat_fips202_sha3_512_and_shake256() {
    let empty_sha3 = keccak::sha3_512(b"");
    assert_eq!(
        to_hex(&empty_sha3),
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
    );

    let abc_sha3 = keccak::sha3_512(b"abc");
    assert_eq!(
        to_hex(&abc_sha3),
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    );

    let mut shake_empty = [0u8; 32];
    keccak::shake256(b"", &mut shake_empty);
    assert_eq!(
        to_hex(&shake_empty),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    );

    let mut shake_abc = [0u8; 64];
    keccak::shake256(b"abc", &mut shake_abc);
    assert_eq!(
        to_hex(&shake_abc[..32]),
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
    );
}

#[test]
fn kat_blake3_empty_abc_and_multichunk_xof() {
    let empty = blake3::blake3_256(b"");
    assert_eq!(
        to_hex(&empty),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );

    let abc = blake3::blake3_256(b"abc");
    assert_eq!(
        to_hex(&abc),
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );

    let mut seq = Vec::with_capacity(2049);
    for i in 0..2049usize {
        seq.push((i % 251) as u8);
    }
    let multi_xof = blake3::blake3_512_chunks(&[&seq]);
    assert_eq!(
        to_hex(&multi_xof),
        "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b687952256303096de31d71d74103403822a2e0bc1eb193e7aecc9643a76b7bbc0c9f9c52e8783"
    );
}

#[test]
fn test_bastion_hash_domain_separation_and_avalanche() {
    let d1 = hash::bastion_hash_512(b"DOM-A", b"same payload");
    let d2 = hash::bastion_hash_512(b"DOM-B", b"same payload");
    assert_ne!(d1, d2);

    let mut total_flips = 0usize;
    let trials = 64usize;
    let mut base = [0x5Au8; 64];
    for t in 0..trials {
        base[0] = t as u8;
        let h1 = hash::bastion_hash_512(b"AVALANCHE", &base);
        let mut flipped = base;
        flipped[t % 64] ^= 1u8 << (t % 8);
        let h2 = hash::bastion_hash_512(b"AVALANCHE", &flipped);
        for i in 0..64 {
            total_flips += (h1[i] ^ h2[i]).count_ones() as usize;
        }
    }
    let avg_bits = (total_flips as f64) / (trials as f64);
    assert!(avg_bits > 235.0 && avg_bits < 277.0);
}

#[test]
fn test_bastion_xof_chi_squared_uniformity() {
    let mut sample = vec![0u8; 65536];
    hash::bastion_xof(b"UNIFORMITY-TEST", b"seed-entropy-bastion-512", &mut sample);
    let mut counts = [0u64; 256];
    for &b in &sample {
        counts[b as usize] += 1;
    }
    let expected = 65536.0 / 256.0;
    let mut chi2 = 0.0f64;
    for &c in &counts {
        let diff = (c as f64) - expected;
        chi2 += (diff * diff) / expected;
    }
    assert!(chi2 < 340.0);
}

#[test]
fn test_code_kem_roundtrip_and_cca2_implicit_rejection() {
    let mut drbg = rng::BastionDrbg::from_seed([0x12u8; 64]);
    for _ in 0..3 {
        let (pk, sk) = code_kem::keygen_from_seed(drbg.next_64());
        let pk_ser = pk.to_bytes();
        let pk_deser = code_kem::CodePublicKey::from_bytes(&pk_ser).unwrap();
        let (ct, ss_enc) = code_kem::encaps_from_seed(&pk_deser, drbg.next_64());
        let ct_ser = ct.to_bytes();
        let ct_deser = code_kem::CodeCiphertext::from_bytes(&ct_ser).unwrap();
        let ss_dec = code_kem::decaps(&sk, &ct_deser);
        assert_eq!(ss_enc, ss_dec);

        let mut bad_u = ct.clone();
        bad_u.u_bytes[0] ^= 0x01;
        let ss_bad_u = code_kem::decaps(&sk, &bad_u);
        assert_ne!(ss_enc, ss_bad_u);

        let mut bad_v = ct.clone();
        bad_v.v_bytes[100] ^= 0x80;
        let ss_bad_v = code_kem::decaps(&sk, &bad_v);
        assert_ne!(ss_enc, ss_bad_v);

        let mut bad_v2 = ct.clone();
        bad_v2.v_bytes[22175] ^= 0x01;
        let ss_bad_v2 = code_kem::decaps(&sk, &bad_v2);
        assert_ne!(ss_enc, ss_bad_v2);
        assert_ne!(ss_bad_v, ss_bad_v2);
    }
}

#[cfg(feature = "plain-lwe")]
#[test]
fn test_plain_lwe_kem_roundtrip_and_cca2_implicit_rejection() {
    let mut drbg = rng::BastionDrbg::from_seed([0x34u8; 64]);
    let (pk, sk) = plain_lwe_kem::keygen_from_seed(drbg.next_64());
    let pk_ser = pk.to_bytes();
    let pk_deser = plain_lwe_kem::PlainLwePublicKey::from_bytes(&pk_ser).unwrap();
    let (ct, ss_enc) = plain_lwe_kem::encaps_from_seed(&pk_deser, drbg.next_64());
    let ct_ser = ct.to_bytes();
    let ct_deser = plain_lwe_kem::PlainLweCiphertext::from_bytes(&ct_ser).unwrap();
    let ss_dec = plain_lwe_kem::decaps(&sk, &ct_deser);
    assert_eq!(ss_enc, ss_dec);

    let mut bad_bp = ct.clone();
    bad_bp.bp_mat[0] ^= 0x0004;
    let ss_bad = plain_lwe_kem::decaps(&sk, &bad_bp);
    assert_ne!(ss_enc, ss_bad);

    let mut bad_c = ct.clone();
    bad_c.c_mat[7] ^= 0x01;
    let ss_bad_c = plain_lwe_kem::decaps(&sk, &bad_c);
    assert_ne!(ss_enc, ss_bad_c);
}

#[cfg(feature = "plain-lwe")]
#[test]
fn test_hybrid_kem_combiner_full_flow_and_dual_tamper() {
    let mut drbg = rng::BastionDrbg::from_seed([0x56u8; 64]);
    let (pk, sk) = hybrid_kem::keygen_from_seed(drbg.next_64());
    let pk_bytes = pk.to_bytes();
    let pk2 = hybrid_kem::BastionKemPublicKey::from_bytes(&pk_bytes).unwrap();

    let (ct, ss1) = hybrid_kem::encaps_from_seed(&pk2, drbg.next_64());
    let ct_bytes = ct.to_bytes();
    let ct2 = hybrid_kem::BastionKemCiphertext::from_bytes(&ct_bytes).unwrap();
    let ss2 = hybrid_kem::decaps(&sk, &ct2);
    assert_eq!(ss1, ss2);

    let mut tamper_code = ct.clone();
    tamper_code.code_ct.u_bytes[42] ^= 0x04;
    assert_ne!(ss1, hybrid_kem::decaps(&sk, &tamper_code));

    let mut tamper_plwe = ct.clone();
    tamper_plwe.plwe_ct.c_mat[0] ^= 0x02;
    assert_ne!(ss1, hybrid_kem::decaps(&sk, &tamper_plwe));
}

#[test]
fn test_slh_512_sign_verify_and_forgery_rejection() {
    let mut drbg = rng::BastionDrbg::from_seed([0x78u8; 64]);
    let (pk, sk) = slh_sig::keygen_from_seed(drbg.next_64());
    let msg = b"Pure dual-hash stateless signature beyond FIPS 205";
    let sig = slh_sig::sign_hedged(&sk, msg, &drbg.next_64());
    assert_eq!(sig.len(), slh_sig::SLH_SIG_BYTES);
    assert_eq!(sig.len(), 69_608);
    assert!(slh_sig::verify(&pk, msg, &sig));

    assert!(!slh_sig::verify(&pk, b"altered message", &sig));

    for flip_pos in [0usize, 64, 1000, sig.len() / 2, sig.len() - 1] {
        let mut forged = sig.clone();
        forged[flip_pos] ^= 0x01;
        assert!(!slh_sig::verify(&pk, msg, &forged));
    }

    let (other_pk, _) = slh_sig::keygen_from_seed(drbg.next_64());
    assert!(!slh_sig::verify(&other_pk, msg, &sig));
}

#[test]
fn test_zkp_sd_512_sign_verify_and_forgery_rejection() {
    let mut drbg = rng::BastionDrbg::from_seed([0x9Au8; 64]);
    let (pk, sk) = zkp_sd_sig::keygen_from_seed(drbg.next_64());
    let msg = b"Hypercube polynomial-identity GGM-tree MPCitH GF(256) SD signature";
    let sig = zkp_sd_sig::sign_hedged(&sk, msg, &drbg.next_64());
    assert_eq!(sig.len(), zkp_sd_sig::ZKP_SIG_BYTES);
    assert_eq!(sig.len(), 63_221);
    assert!(zkp_sd_sig::verify(&pk, msg, &sig));

    assert!(!zkp_sd_sig::verify(&pk, b"altered message", &sig));

    for flip_pos in [0usize, 64, 128, 192, 5000, sig.len() - 1] {
        let mut forged = sig.clone();
        forged[flip_pos] ^= 0x01;
        assert!(!zkp_sd_sig::verify(&pk, msg, &forged));
    }

    let (other_pk, _) = zkp_sd_sig::keygen_from_seed(drbg.next_64());
    assert!(!zkp_sd_sig::verify(&other_pk, msg, &sig));
}

#[test]
fn test_hybrid_sig_non_lattice_combiner_binding_and_stripping_resistance() {
    let mut drbg = rng::BastionDrbg::from_seed([0xBCu8; 64]);
    let (pk, sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let pk_bytes = pk.to_bytes();
    let pk2 = hybrid_sig::BastionSigPublicKey::from_bytes(&pk_bytes).unwrap();

    let ctx = b"BASTION-PROD-DOMAIN-v1";
    let msg = b"Critical centuries-long root certificate";
    let sig = hybrid_sig::sign_hedged(&sk, ctx, msg, &drbg.next_64());
    let sig_bytes = sig.to_bytes();
    assert_eq!(sig_bytes.len(), 132_837);
    let sig2 = hybrid_sig::BastionSignature::from_bytes(&sig_bytes).unwrap();

    assert!(hybrid_sig::verify(&pk2, ctx, msg, &sig2));
    assert!(!hybrid_sig::verify(&pk2, b"WRONG-CTX", msg, &sig2));
    assert!(!hybrid_sig::verify(&pk2, ctx, b"wrong msg", &sig2));

    let mut bad_slh = sig.clone();
    bad_slh.slh_sig[10] ^= 0x01;
    assert!(!hybrid_sig::verify(&pk2, ctx, msg, &bad_slh));

    let mut bad_zkp = sig.clone();
    bad_zkp.zkp_sig[10] ^= 0x01;
    assert!(!hybrid_sig::verify(&pk2, ctx, msg, &bad_zkp));
}

#[test]
fn test_aead_512_roundtrip_and_authentication() {
    let key = [0xDEu8; 64];
    let nonce = [0xADu8; 32];
    let aad = b"associated-metadata";
    for &len in &[0usize, 1, 63, 64, 65, 4096] {
        let pt: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let ct_and_tag = aead::encrypt(&key, &nonce, aad, &pt);
        assert_eq!(ct_and_tag.len(), len + aead::AEAD_TAG_BYTES);
        let recovered = aead::decrypt(&key, &nonce, aad, &ct_and_tag).unwrap();
        assert_eq!(recovered, pt);

        assert!(aead::decrypt(&key, &nonce, b"tampered-aad", &ct_and_tag).is_err());

        let mut bad_tag = ct_and_tag.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        assert!(aead::decrypt(&key, &nonce, aad, &bad_tag).is_err());

        if len > 0 {
            let mut bad_ct = ct_and_tag.clone();
            bad_ct[0] ^= 0x01;
            assert!(aead::decrypt(&key, &nonce, aad, &bad_ct).is_err());
        }
    }
}

#[test]
fn test_compact_64byte_keys_and_committed_pk_verification() {
    let mut drbg = rng::BastionDrbg::from_seed([0xEFu8; 64]);
    #[cfg(feature = "plain-lwe")]
    {
        let kem_seed = drbg.next_64();
        let compact_kem_sk = hybrid_kem::CompactKemSecretKey::from_bytes(&kem_seed).unwrap();
        assert_eq!(compact_kem_sk.to_bytes().len(), 64);
        let (kem_pk, kem_sk) = compact_kem_sk.expand();
        let (ct, ss1) = hybrid_kem::encaps_from_seed(&kem_pk, drbg.next_64());
        let ss2 = hybrid_kem::decaps(&kem_sk, &ct);
        assert_eq!(ss1, ss2);
    }

    let sig_seed = drbg.next_64();
    let compact_sig_sk = hybrid_sig::CompactSigSecretKey::from_bytes(&sig_seed).unwrap();
    assert_eq!(compact_sig_sk.to_bytes().len(), 64);
    let (full_pk, sig_sk) = compact_sig_sk.expand();
    let compact_pk = hybrid_sig::CompactSigPublicKey::from_full(&full_pk);
    assert_eq!(compact_pk.to_bytes().len(), 64);

    let ctx = b"COMPACT-64B-KEY-TEST";
    let msg = b"64-byte public key + 64-byte secret key post-quantum signature";
    let env = hybrid_sig::sign_compact_hedged(&sig_sk, ctx, msg, &drbg.next_64());
    assert!(hybrid_sig::verify_compact(&compact_pk, ctx, msg, &env));

    let mut fake_compact_pk = compact_pk;
    fake_compact_pk.commitment[0] ^= 0x01;
    assert!(!hybrid_sig::verify_compact(&fake_compact_pk, ctx, msg, &env));

    let (other_pk, _) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let mut swapped_env = env.clone();
    swapped_env.full_pk = other_pk;
    assert!(!hybrid_sig::verify_compact(&compact_pk, ctx, msg, &swapped_env));
}

#[test]
fn test_ct_and_os_csprng() {
    assert!(ct::ct_eq(b"bastion512", b"bastion512"));
    assert!(!ct::ct_eq(b"bastion512", b"bastion513"));
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    rng::fill_os_random(&mut a).unwrap();
    rng::fill_os_random(&mut b).unwrap();
    assert_ne!(a, b);
    ct::zeroize_bytes(&mut a);
    assert_eq!(a, [0u8; 64]);
}

#[test]
fn test_ct_gf256_exhaustive_255_inverses_and_field_axioms() {
    for a in 1u8..=255u8 {
        let inv = ct::gf256_inv_ct(a);
        assert_eq!(ct::gf256_mul_ct(a, inv), 1);
        assert_eq!(ct::gf256_mul_ct(inv, a), 1);
        assert_eq!(ct::gf256_mul_ct(a, 0), 0);
        assert_eq!(ct::gf256_mul_ct(0, a), 0);
        assert_eq!(ct::gf256_mul_ct(a, 1), a);
    }
    assert_eq!(ct::gf256_inv_ct(0), 0);
}

#[test]
fn test_kdf_mac_and_memory_hard_pwkdf() {
    let prk = kdf::hkdf_extract(b"salt-512", b"input-key-material");
    let k1 = kdf::derive_subkey(&prk, b"ctx-encrypt");
    let k2 = kdf::derive_subkey(&prk, b"ctx-authenticate");
    assert_ne!(k1, k2);

    let tag = kdf::mac_compute(&k1, b"authenticated message");
    assert!(kdf::mac_verify(&k1, b"authenticated message", &tag));
    assert!(!kdf::mac_verify(&k1, b"tampered message", &tag));
    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    assert!(!kdf::mac_verify(&k1, b"authenticated message", &bad_tag));

    let salt = [0x77u8; 32];
    let pw1 = kdf::derive_password_key(b"ultra-strong-passphrase", &salt, 64, 2).unwrap();
    let pw2 = kdf::derive_password_key(b"ultra-strong-passphrase", &salt, 64, 2).unwrap();
    let pw3 = kdf::derive_password_key(b"wrong-passphrase", &salt, 64, 2).unwrap();
    assert_eq!(pw1, pw2);
    assert_ne!(pw1, pw3);
}

#[test]
fn test_shamir_threshold_secret_sharing_all_subsets() {
    let mut drbg = rng::BastionDrbg::from_seed([0x21u8; 64]);
    let secret = drbg.next_64();
    let shares = threshold::split_secret_64_with_seed(&secret, 3, 5, drbg.next_64()).unwrap();
    assert_eq!(shares.len(), 5);

    for i in 0..5 {
        for j in (i + 1)..5 {
            for k in (j + 1)..5 {
                let s_i = threshold::KeyShare::from_bytes(&shares[i].to_bytes()).unwrap();
                let s_j = threshold::KeyShare::from_bytes(&shares[j].to_bytes()).unwrap();
                let s_k = threshold::KeyShare::from_bytes(&shares[k].to_bytes()).unwrap();
                let rec = threshold::combine_secret_64(&[s_i, s_j, s_k]).unwrap();
                assert_eq!(rec, secret);
            }
        }
    }

    assert!(threshold::combine_secret_64(&shares[..2]).is_err());
    assert!(threshold::combine_secret_64(&[shares[0].clone(), shares[0].clone(), shares[1].clone()]).is_err());
}

#[test]
fn test_ratchet_forward_secrecy_replay_rejection_and_pq_rekey() {
    let mut drbg = rng::BastionDrbg::from_seed([0x44u8; 64]);
    let init_ss = drbg.next_64();
    let (mut alice, mut bob) = ratchet::BastionRatchetSession::init_pair(&init_ss);

    for i in 0..5 {
        let msg = format!("message-{}", i);
        let pkt = alice.encrypt_next(b"stream", msg.as_bytes());
        let dec = bob.decrypt_next(b"stream", &pkt).unwrap();
        assert_eq!(dec, msg.as_bytes());
        assert!(bob.decrypt_next(b"stream", &pkt).is_err());
    }

    let (bob_pk, bob_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let rekey_ct = alice.rekey_initiate(&bob_pk, drbg.next_64());
    bob.rekey_respond(&bob_sk, &rekey_ct);
    assert_eq!(alice.epoch(), 1);
    assert_eq!(bob.epoch(), 1);

    let pkt_e1 = alice.encrypt_next(b"epoch1", b"healed after compromise");
    let dec_e1 = bob.decrypt_next(b"epoch1", &pkt_e1).unwrap();
    assert_eq!(dec_e1, b"healed after compromise");

    let pkt_reply = bob.encrypt_next(b"reply", b"bob response");
    let dec_reply = alice.decrypt_next(b"reply", &pkt_reply).unwrap();
    assert_eq!(dec_reply, b"bob response");
}

#[test]
fn test_pem_armor_roundtrip_and_tamper_detection() {
    let payload = [0xABu8; 64];
    let pem = armor::encode_pem("BASTION-512 SIG PUBLIC KEY", &payload);
    assert!(pem.starts_with("-----BEGIN BASTION-512 SIG PUBLIC KEY-----"));
    let decoded = armor::decode_pem("BASTION-512 SIG PUBLIC KEY", &pem).unwrap();
    assert_eq!(decoded, payload);

    assert!(armor::decode_pem("WRONG LABEL", &pem).is_err());
    let tampered = pem.replacen('A', "B", 1);
    assert!(armor::decode_pem("BASTION-512 SIG PUBLIC KEY", &tampered).is_err());
}

#[test]
fn test_10000_year_pq_certificate_issue_verify_and_expiry() {
    let mut drbg = rng::BastionDrbg::from_seed([0x88u8; 64]);
    let (ca_full_pk, ca_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let ca_pk = hybrid_sig::CompactSigPublicKey::from_full(&ca_full_pk);

    let not_before: u64 = 1_796_790_000;
    let not_after: u64 = not_before + 10_000 * 31_557_600;
    let kem_hash = drbg.next_64();

    let c = cert::BastionCertificate::issue_hedged(
        &ca_sk,
        42,
        not_before,
        not_after,
        cert::CAP_SIGN | cert::CAP_CA,
        "root.bastion-10000y.org",
        ca_pk,
        kem_hash,
        &drbg.next_64(),
    );
    let ser = c.to_bytes();
    let parsed = cert::BastionCertificate::from_bytes(&ser).unwrap();

    assert!(parsed.verify_at(&ca_pk, not_before));
    assert!(parsed.verify_at(&ca_pk, not_before + 5000 * 31_557_600));
    assert!(parsed.verify_at(&ca_pk, not_after));
    assert!(!parsed.verify_at(&ca_pk, not_before - 1));
    assert!(!parsed.verify_at(&ca_pk, not_after + 1));

    let mut forged = parsed.clone();
    forged.subject = "evil.attacker.org".to_string();
    assert!(!forged.verify_at(&ca_pk, not_before));
}
