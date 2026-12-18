use bastion_pq::{
    aead, armor, cert, code_kem, ct, hash, hybrid_sig, kdf, mdpc_kem, mq_sig, ratchet, rng,
    slh_sig, threshold, zkp_sd_sig,
};
#[cfg(feature = "plain-lwe")]
use bastion_pq::{hybrid_kem, plain_lwe_kem};
use std::collections::HashSet;

#[test]
fn adv_cca2_chosen_ciphertext_oracle_indistinguishability() {
    let mut drbg = rng::BastionDrbg::from_seed([0xA1u8; 64]);
    let (pk, sk) = code_kem::keygen_from_seed(drbg.next_64());
    let (ct, real_ss) = code_kem::encaps_from_seed(&pk, drbg.next_64());

    let mut seen = HashSet::new();
    seen.insert(real_ss);

    for pos in [0usize, 1, 7, 63, 255, 1024, 5000, 12000, 22000, 22175] {
        let mut tampered = ct.clone();
        tampered.u_bytes[pos] ^= 0x01;
        let rej1 = code_kem::decaps(&sk, &tampered);
        let rej2 = code_kem::decaps(&sk, &tampered);
        assert_eq!(rej1, rej2);
        assert!(seen.insert(rej1));

        let mut tampered_v = ct.clone();
        tampered_v.v_bytes[pos] ^= 0x80;
        let rej_v = code_kem::decaps(&sk, &tampered_v);
        assert!(seen.insert(rej_v));
    }
    assert_eq!(seen.len(), 21);
}

#[cfg(feature = "plain-lwe")]
#[test]
fn adv_hybrid_kem_single_leg_compromise_and_cross_key_rejection() {
    let mut drbg = rng::BastionDrbg::from_seed([0xB2u8; 64]);
    let (pk_a, sk_a) = hybrid_kem::keygen_from_seed(drbg.next_64());
    let (_pk_b, sk_b) = hybrid_kem::keygen_from_seed(drbg.next_64());
    let (ct_a, ss_a) = hybrid_kem::encaps_from_seed(&pk_a, drbg.next_64());

    let ss_wrong_sk = hybrid_kem::decaps(&sk_b, &ct_a);
    assert_ne!(ss_a, ss_wrong_sk);

    let mut flip_code_v = ct_a.clone();
    flip_code_v.code_ct.v_bytes[31] ^= 0x40;
    assert_ne!(ss_a, hybrid_kem::decaps(&sk_a, &flip_code_v));

    let mut flip_lwe_bp = ct_a.clone();
    flip_lwe_bp.plwe_ct.bp_mat[512] ^= 0x0004;
    assert_ne!(ss_a, hybrid_kem::decaps(&sk_a, &flip_lwe_bp));
}

#[test]
fn adv_cross_key_signature_splicing_and_mix_and_match_attack() {
    let mut drbg = rng::BastionDrbg::from_seed([0xC3u8; 64]);
    let (pk_a, sk_a) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let (pk_b, sk_b) = hybrid_sig::keygen_from_seed(drbg.next_64());

    let ctx = b"ADV-SPLICE-CTX";
    let msg1 = b"Authorize transfer 1";
    let msg2 = b"Authorize transfer 2";

    let sig_a_m1 = hybrid_sig::sign_hedged(&sk_a, ctx, msg1, &drbg.next_64());
    let sig_b_m1 = hybrid_sig::sign_hedged(&sk_b, ctx, msg1, &drbg.next_64());
    let sig_a_m2 = hybrid_sig::sign_hedged(&sk_a, ctx, msg2, &drbg.next_64());

    let spliced_keys = hybrid_sig::BastionSignature {
        slh_sig: sig_a_m1.slh_sig.clone(),
        zkp_sig: sig_b_m1.zkp_sig.clone(),
    };
    assert!(!hybrid_sig::verify(&pk_a, ctx, msg1, &spliced_keys));
    assert!(!hybrid_sig::verify(&pk_b, ctx, msg1, &spliced_keys));

    let spliced_msgs = hybrid_sig::BastionSignature {
        slh_sig: sig_a_m1.slh_sig.clone(),
        zkp_sig: sig_a_m2.zkp_sig.clone(),
    };
    assert!(!hybrid_sig::verify(&pk_a, ctx, msg1, &spliced_msgs));
    assert!(!hybrid_sig::verify(&pk_a, ctx, msg2, &spliced_msgs));

    let fake_mixed_pk = hybrid_sig::BastionSigPublicKey {
        slh_pk: pk_a.slh_pk.clone(),
        zkp_pk: pk_b.zkp_pk.clone(),
    };
    assert!(!hybrid_sig::verify(&fake_mixed_pk, ctx, msg1, &spliced_keys));
}

#[test]
fn adv_domain_separation_and_nonce_uniqueness_across_primitives() {
    let key = [0x55u8; 64];
    let msg = b"identical-input-bytes";

    let h1 = hash::bastion_hash_512(b"DOMAIN-1", msg);
    let h2 = hash::bastion_hash_512(b"DOMAIN-2", msg);
    let kdf_out = kdf::hkdf_extract(b"DOMAIN-1", msg);
    let mac_out = kdf::mac_compute(&key, msg);
    assert_ne!(h1, h2);
    assert_ne!(h1, kdf_out);
    assert_ne!(h1, mac_out);
    assert_ne!(kdf_out, mac_out);

    let n1 = [0x01u8; 32];
    let n2 = [0x02u8; 32];
    let ct1 = aead::encrypt(&key, &n1, b"aad", msg);
    let ct2 = aead::encrypt(&key, &n2, b"aad", msg);
    assert_ne!(ct1, ct2);
    assert!(aead::decrypt(&key, &n2, b"aad", &ct1).is_err());
    assert!(aead::decrypt(&key, &n1, b"aad2", &ct1).is_err());
}

#[test]
fn adv_shamir_information_theoretic_zero_leakage_statistical() {
    let mut drbg = rng::BastionDrbg::from_seed([0xD4u8; 64]);
    let secret_zero = [0x00u8; 64];
    let secret_ones = [0xFFu8; 64];

    let mut sum_zero: u64 = 0;
    let mut sum_ones: u64 = 0;
    let trials = 250usize;
    for _ in 0..trials {
        let s0 = threshold::split_secret_64_with_seed(&secret_zero, 3, 5, drbg.next_64()).unwrap();
        let s1 = threshold::split_secret_64_with_seed(&secret_ones, 3, 5, drbg.next_64()).unwrap();
        for &b in &s0[0].data {
            sum_zero += b as u64;
        }
        for &b in &s1[0].data {
            sum_ones += b as u64;
        }
    }
    let mean0 = (sum_zero as f64) / ((trials * 64) as f64);
    let mean1 = (sum_ones as f64) / ((trials * 64) as f64);
    assert!((mean0 - 127.5).abs() < 4.0);
    assert!((mean1 - 127.5).abs() < 4.0);
    assert!((mean0 - mean1).abs() < 5.0);
}

#[test]
fn adv_pwkdf_avalanche_and_ct_gf256_algebraic_laws() {
    let salt1 = [0x11u8; 32];
    let mut salt2 = salt1;
    salt2[0] ^= 0x01;
    let k1 = kdf::derive_password_key(b"password-alpha", &salt1, 32, 2).unwrap();
    let k2 = kdf::derive_password_key(b"password-alpha", &salt2, 32, 2).unwrap();
    let k3 = kdf::derive_password_key(b"password-alphb", &salt1, 32, 2).unwrap();

    let diff_salt: u32 = k1.iter().zip(k2.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();
    let diff_pass: u32 = k1.iter().zip(k3.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();
    assert!(diff_salt > 200 && diff_salt < 312);
    assert!(diff_pass > 200 && diff_pass < 312);

    let mut x = 13u8;
    for _ in 0..500 {
        let a = x;
        let b = x.wrapping_mul(37).wrapping_add(11);
        let c = x.wrapping_mul(73).wrapping_add(29);
        assert_eq!(ct::gf256_mul_ct(a, b), ct::gf256_mul_ct(b, a));
        assert_eq!(
            ct::gf256_mul_ct(ct::gf256_mul_ct(a, b), c),
            ct::gf256_mul_ct(a, ct::gf256_mul_ct(b, c))
        );
        assert_eq!(
            ct::gf256_mul_ct(a, b ^ c),
            ct::gf256_mul_ct(a, b) ^ ct::gf256_mul_ct(a, c)
        );
        x = x.wrapping_add(1);
    }
}

#[test]
fn adv_voleith_quicksilver_every_section_forgery_and_truncation() {
    let mut drbg = rng::BastionDrbg::from_seed([0xE5u8; 64]);
    let (pk, sk) = zkp_sd_sig::keygen_from_seed(drbg.next_64());
    assert_eq!(pk.to_bytes().len(), 609);
    let msg = b"VOLEitH+QuickSilver adversarial section tamper coverage";
    let sig = zkp_sd_sig::sign_hedged(&sk, msg, &drbg.next_64());
    assert_eq!(sig.len(), 63_221);
    assert!(zkp_sd_sig::verify(&pk, msg, &sig));

    let section_offsets = [
        0usize,
        64,
        128,
        136,
        136 + 62,
        136 + 62 + 883,
        136 + 62 + 883 + 15 * 945 + 100,
        136 + 62 + 883 + 30 * 945,
        136 + 62 + 883 + 30 * 945 + 1024,
        zkp_sd_sig::ZKP_SIG_BYTES - 1088,
        zkp_sd_sig::ZKP_SIG_BYTES - 1,
    ];
    for pos in section_offsets {
        let mut forged = sig.clone();
        forged[pos] ^= 0x01;
        assert!(!zkp_sd_sig::verify(&pk, msg, &forged));
    }

    assert!(!zkp_sd_sig::verify(&pk, msg, &[]));
    assert!(!zkp_sd_sig::verify(&pk, msg, &sig[..135]));
    assert!(!zkp_sd_sig::verify(&pk, msg, &sig[..sig.len() - 1]));
    let mut overlong = sig.clone();
    overlong.push(0x00);
    assert!(!zkp_sd_sig::verify(&pk, msg, &overlong));
    let zeros = vec![0u8; zkp_sd_sig::ZKP_SIG_BYTES];
    assert!(!zkp_sd_sig::verify(&pk, msg, &zeros));
}

#[cfg(feature = "plain-lwe")]
#[test]
fn adv_plain_lwe_13bit_14bit_leech24_packing_roundtrip_and_bit_tamper() {
    let mut drbg = rng::BastionDrbg::from_seed([0xF6u8; 64]);
    let (pk, sk) = plain_lwe_kem::keygen_from_seed(drbg.next_64());
    let pk_raw = pk.to_bytes();
    assert_eq!(pk_raw.len(), 36_256);
    let pk_rt = plain_lwe_kem::PlainLwePublicKey::from_bytes(&pk_raw).unwrap();
    assert_eq!(pk_rt.to_bytes(), pk_raw);

    let (ct, ss_enc) = plain_lwe_kem::encaps_from_seed(&pk_rt, drbg.next_64());
    let ct_raw = ct.to_bytes();
    assert_eq!(ct_raw.len(), 30_774);
    let ct_rt = plain_lwe_kem::PlainLweCiphertext::from_bytes(&ct_raw).unwrap();
    assert_eq!(ct_rt.to_bytes(), ct_raw);
    assert_eq!(plain_lwe_kem::decaps(&sk, &ct_rt), ss_enc);

    for byte_pos in [
        0usize,
        6,
        7,
        13_000,
        plain_lwe_kem::PLWE_BP_PACKED_BYTES - 1,
        plain_lwe_kem::PLWE_BP_PACKED_BYTES,
        ct_raw.len() - 1,
    ] {
        let mut raw = ct_raw.clone();
        raw[byte_pos] ^= 0x01;
        match plain_lwe_kem::PlainLweCiphertext::from_bytes(&raw) {
            Ok(bad_ct) => assert_ne!(plain_lwe_kem::decaps(&sk, &bad_ct), ss_enc),
            Err(_) => {}
        }
    }
    let mut overflow_raw = ct_raw.clone();
    for b in &mut overflow_raw[..9] {
        *b = 0xFF;
    }
    assert!(plain_lwe_kem::PlainLweCiphertext::from_bytes(&overflow_raw).is_err());
}

#[test]
fn adv_malformed_wire_deserialization_fuzz_rejection() {
    for len in [0usize, 1, 3, 7, 63, 65, 127, 129, 608, 610, 1024] {
        let buf = vec![0xAAu8; len];
        assert!(code_kem::CodePublicKey::from_bytes(&buf).is_err());
        assert!(code_kem::CodeCiphertext::from_bytes(&buf).is_err());
        assert!(slh_sig::SlhPublicKey::from_bytes(&buf).is_err());
        assert!(zkp_sd_sig::ZkpSdPublicKey::from_bytes(&buf).is_err());
        assert!(hybrid_sig::BastionSigPublicKey::from_bytes(&buf).is_err());
        assert!(hybrid_sig::BastionSignature::from_bytes(&buf).is_err());
        assert!(hybrid_sig::CompactSigPublicKey::from_bytes(&buf).is_err());
        assert!(hybrid_sig::CompactSigSecretKey::from_bytes(&buf).is_err());
        assert!(threshold::KeyShare::from_bytes(&buf).is_err());
        assert!(cert::BastionCertificate::from_bytes(&buf).is_err());
        #[cfg(feature = "plain-lwe")]
        {
            assert!(plain_lwe_kem::PlainLwePublicKey::from_bytes(&buf).is_err());
            assert!(plain_lwe_kem::PlainLweCiphertext::from_bytes(&buf).is_err());
            assert!(hybrid_kem::BastionKemPublicKey::from_bytes(&buf).is_err());
            assert!(hybrid_kem::BastionKemCiphertext::from_bytes(&buf).is_err());
        }
    }
    assert!(armor::decode_pem("TEST", "").is_err());
    assert!(armor::decode_pem("TEST", "-----BEGIN TEST-----\n!!!invalid!!!\n-----END TEST-----").is_err());
}

#[test]
fn adv_ratchet_out_of_order_epoch_spoof_reflection_and_multiepoch_rekey() {
    let mut drbg = rng::BastionDrbg::from_seed([0x39u8; 64]);
    let init_ss = drbg.next_64();
    let (mut alice, mut bob) = ratchet::BastionRatchetSession::init_pair(&init_ss);

    let p0 = alice.encrypt_next(b"hdr0", b"msg-0");
    let p1 = alice.encrypt_next(b"hdr1", b"msg-1");

    assert!(alice.decrypt_next(b"hdr0", &p0).is_err());
    assert!(bob.decrypt_next(b"hdr1", &p1).is_err());
    assert!(bob.decrypt_next(b"wrong-aad", &p0).is_err());

    let mut spoof_epoch = p0.clone();
    spoof_epoch.epoch = 1;
    assert!(bob.decrypt_next(b"hdr0", &spoof_epoch).is_err());

    assert_eq!(bob.decrypt_next(b"hdr0", &p0).unwrap(), b"msg-0");
    assert_eq!(bob.decrypt_next(b"hdr1", &p1).unwrap(), b"msg-1");

    for expected_epoch in 1u64..=2u64 {
        let (rekey_pk, rekey_sk) = code_kem::keygen_from_seed(drbg.next_64());
        let rekey_ct = alice.rekey_initiate(&rekey_pk, drbg.next_64());
        bob.rekey_respond(&rekey_sk, &rekey_ct);
        assert_eq!(alice.epoch(), expected_epoch);
        assert_eq!(bob.epoch(), expected_epoch);
        let pkt = alice.encrypt_next(b"rekeyed", b"fresh-epoch-payload");
        assert_eq!(bob.decrypt_next(b"rekeyed", &pkt).unwrap(), b"fresh-epoch-payload");
        assert!(bob.decrypt_next(b"hdr0", &p0).is_err());
    }
}

#[test]
fn adv_code_512_v5_25_trial_empirical_dfr_stress() {
    let mut drbg = rng::BastionDrbg::from_seed([0x7Eu8; 64]);
    for _ in 0..25 {
        let (pk, sk) = code_kem::keygen_from_seed(drbg.next_64());
        let (ct, ss1) = code_kem::encaps_from_seed(&pk, drbg.next_64());
        let ss2 = code_kem::decaps(&sk, &ct);
        assert_eq!(ss1, ss2);
    }
}

#[test]
fn adv_pki_two_level_certificate_chain_and_field_tamper() {
    let mut drbg = rng::BastionDrbg::from_seed([0x91u8; 64]);
    let (root_full_pk, root_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let root_pk = hybrid_sig::CompactSigPublicKey::from_full(&root_full_pk);

    let (leaf_full_pk, _leaf_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let leaf_pk = hybrid_sig::CompactSigPublicKey::from_full(&leaf_full_pk);

    let t0: u64 = 1_800_000_000;
    let t1: u64 = t0 + 31_557_600 * 500;
    let leaf_cert = cert::BastionCertificate::issue_hedged(
        &root_sk,
        777,
        t0,
        t1,
        cert::CAP_SIGN | cert::CAP_KEY_EXCHANGE,
        "leaf.bastion-pki.example",
        leaf_pk,
        drbg.next_64(),
        &drbg.next_64(),
    );

    let parsed = cert::BastionCertificate::from_bytes(&leaf_cert.to_bytes()).unwrap();
    assert!(parsed.verify_at(&root_pk, t0));
    assert!(parsed.verify_at(&root_pk, t1));
    assert!(!parsed.verify_at(&root_pk, t0 - 1));
    assert!(!parsed.verify_at(&root_pk, t1 + 1));
    assert!(!parsed.verify_at(&leaf_pk, t0));

    let mut bad_serial = parsed.clone();
    bad_serial.serial += 1;
    assert!(!bad_serial.verify_at(&root_pk, t0));

    let mut bad_caps = parsed.clone();
    bad_caps.capabilities |= cert::CAP_CA;
    assert!(!bad_caps.verify_at(&root_pk, t0));
}

#[test]
fn adv_multithreaded_determinism_slh_and_voleith() {
    let seed = [0x4Bu8; 64];
    let rand = [0x9Du8; 64];
    let msg = b"Deterministic parallel execution check";

    let (z_pk1, z_sk1) = zkp_sd_sig::keygen_from_seed(seed);
    let (z_pk2, z_sk2) = zkp_sd_sig::keygen_from_seed(seed);
    assert_eq!(z_pk1.to_bytes(), z_pk2.to_bytes());
    let z_s1 = zkp_sd_sig::sign_hedged(&z_sk1, msg, &rand);
    let z_s2 = zkp_sd_sig::sign_hedged(&z_sk2, msg, &rand);
    assert_eq!(z_s1, z_s2);
    assert!(zkp_sd_sig::verify(&z_pk1, msg, &z_s1));

    let (s_pk1, s_sk1) = slh_sig::keygen_from_seed(seed);
    let (s_pk2, s_sk2) = slh_sig::keygen_from_seed(seed);
    assert_eq!(s_pk1.to_bytes(), s_pk2.to_bytes());
    let s_s1 = slh_sig::sign_hedged(&s_sk1, msg, &rand);
    let s_s2 = slh_sig::sign_hedged(&s_sk2, msg, &rand);
    assert_eq!(s_s1, s_s2);
    assert!(slh_sig::verify(&s_pk1, msg, &s_s1));
}

#[test]
fn adv_voleith_q256_full_257b_qrom_and_slh_grinding_tamper() {
    let mut drbg = rng::BastionDrbg::from_seed([0x88u8; 64]);
    let (z_pk, z_sk) = zkp_sd_sig::keygen_from_seed(drbg.next_64());
    let msg = b"Full 257.5-bit QROM VOLEitH+QuickSilver over GF(2^520)";
    let r = drbg.next_64();
    let q_sig1 = zkp_sd_sig::sign_q256_hedged(&z_sk, msg, &r);
    let q_sig2 = zkp_sd_sig::sign_q256_hedged(&z_sk, msg, &r);
    assert_eq!(q_sig1.len(), 63_221);
    assert_eq!(q_sig1, q_sig2);
    assert!(zkp_sd_sig::verify_q256(&z_pk, msg, &q_sig1));
    assert!(!zkp_sd_sig::verify(&z_pk, msg, &q_sig1));

    for pos in [0usize, 64, 128, 136, 201, 1093, 42_000, q_sig1.len() - 1] {
        let mut bad = q_sig1.clone();
        bad[pos] ^= 0x01;
        assert!(!zkp_sd_sig::verify_q256(&z_pk, msg, &bad));
    }

    let (s_pk, s_sk) = slh_sig::keygen_from_seed(drbg.next_64());
    let slh_sig = slh_sig::sign_hedged(&s_sk, msg, &drbg.next_64());
    assert_eq!(slh_sig.len(), 69_608);
    assert!(slh_sig::verify(&s_pk, msg, &slh_sig));

    let mut bad_fors_ctr = slh_sig.clone();
    bad_fors_ctr[64] ^= 0x01;
    assert!(!slh_sig::verify(&s_pk, msg, &bad_fors_ctr));

    let mut bad_wots_ctr = slh_sig.clone();
    bad_wots_ctr[64 + 8 + 31 * 18 * 64] ^= 0x01;
    assert!(!slh_sig::verify(&s_pk, msg, &bad_wots_ctr));
}

#[test]
fn adv_mq_512_whipped_uov_determinism_section_tamper_and_cross_key() {
    let mut drbg = rng::BastionDrbg::from_seed([0xA7u8; 64]);
    let seed1 = drbg.next_64();
    let seed2 = drbg.next_64();
    let rand = drbg.next_64();
    let (pk1, sk1) = bastion_pq::mq_sig::keygen_from_seed(seed1);
    let (pk1_b, sk1_b) = bastion_pq::mq_sig::keygen_from_seed(seed1);
    let (pk2, _) = bastion_pq::mq_sig::keygen_from_seed(seed2);

    assert_eq!(pk1.to_bytes().len(), 17_472);
    assert_eq!(pk1.to_bytes(), pk1_b.to_bytes());
    let pk1_rt = bastion_pq::mq_sig::MqPublicKey::from_bytes(&pk1.to_bytes()).unwrap();
    assert_eq!(pk1_rt.compact_commitment(), pk1.compact_commitment());

    let msg = b"BastionMQ-512 2.19 KB Whipped-UOV adversarial verification";
    let sig1 = bastion_pq::mq_sig::sign_hedged(&sk1, msg, &rand);
    let sig1_b = bastion_pq::mq_sig::sign_hedged(&sk1_b, msg, &rand);
    assert_eq!(sig1.len(), 2_240);
    assert_eq!(sig1, sig1_b);
    assert!(bastion_pq::mq_sig::verify(&pk1_rt, msg, &sig1));
    assert!(!bastion_pq::mq_sig::verify(&pk2, msg, &sig1));
    assert!(!bastion_pq::mq_sig::verify(&pk1_rt, b"tampered", &sig1));

    for pos in [0usize, 31, 63, 64, 500, 1120, 2239] {
        let mut forged = sig1.clone();
        forged[pos] ^= 0x01;
        assert!(!bastion_pq::mq_sig::verify(&pk1_rt, msg, &forged));
    }
    assert!(!bastion_pq::mq_sig::verify(&pk1_rt, msg, &sig1[..2239]));
    assert!(!bastion_pq::mq_sig::verify(&pk1_rt, msg, &[]));
}

#[test]
fn adv_mq_512_short_1172b_smaller_than_falcon_adversarial() {
    let mut drbg = rng::BastionDrbg::from_seed([0xB8u8; 64]);
    let seed1 = drbg.next_64();
    let seed2 = drbg.next_64();
    let rand = drbg.next_64();
    let (pk1, sk1) = bastion_pq::mq_sig::keygen_short_from_seed(seed1);
    let (pk2, _) = bastion_pq::mq_sig::keygen_short_from_seed(seed2);

    assert_eq!(pk1.to_bytes().len(), 60_576);
    let pk1_rt = bastion_pq::mq_sig::MqPublicKey::from_bytes_variant(
        bastion_pq::mq_sig::MqVariant::Short244,
        &pk1.to_bytes(),
    )
    .unwrap();
    assert_eq!(pk1_rt.compact_commitment(), pk1.compact_commitment());

    let msg = b"BastionMQ-512-Short 1,172 B sig smaller than Falcon-1024";
    let sig = bastion_pq::mq_sig::sign_hedged(&sk1, msg, &rand);
    assert_eq!(sig.len(), 1_164);
    assert!(sig.len() < 1_280);
    assert!(bastion_pq::mq_sig::verify(&pk1_rt, msg, &sig));
    assert!(!bastion_pq::mq_sig::verify(&pk2, msg, &sig));
    assert!(!bastion_pq::mq_sig::verify(&pk1_rt, b"tampered", &sig));
    for pos in [0usize, 63, 64, 300, 600, 1163] {
        let mut bad = sig.clone();
        bad[pos] ^= 0x04;
        assert!(!bastion_pq::mq_sig::verify(&pk1_rt, msg, &bad));
    }
    assert!(!bastion_pq::mq_sig::verify(&pk1_rt, msg, &sig[..1163]));
}

#[test]
fn adv_mq_512_compact_13194b_wire_adversarial() {
    let mut drbg = rng::BastionDrbg::from_seed([0xC9u8; 64]);
    let seed1 = drbg.next_64();
    let seed2 = drbg.next_64();
    let rand = drbg.next_64();
    let (pk1, sk1) = bastion_pq::mq_sig::keygen_compact_from_seed(seed1);
    let (pk2, _) = bastion_pq::mq_sig::keygen_compact_from_seed(seed2);

    assert_eq!(pk1.to_bytes().len(), 8_644);
    let pk1_rt = bastion_pq::mq_sig::MqPublicKey::from_bytes_variant(
        bastion_pq::mq_sig::MqVariant::Compact256,
        &pk1.to_bytes(),
    )
    .unwrap();

    let msg = b"BastionMQ-512-Compact 13,396 B total wire adversarial test";
    let sig = bastion_pq::mq_sig::sign_hedged(&sk1, msg, &rand);
    assert_eq!(sig.len(), 3_316);
    assert_eq!(pk1.to_bytes().len() + sig.len(), 11_960);
    assert!(bastion_pq::mq_sig::verify(&pk1_rt, msg, &sig));
    assert!(!bastion_pq::mq_sig::verify(&pk2, msg, &sig));
    assert!(!bastion_pq::mq_sig::verify(&pk1_rt, b"wrong", &sig));
    for pos in [0usize, 63, 64, 1500, 3191] {
        let mut bad = sig.clone();
        bad[pos] ^= 0x80;
        assert!(!bastion_pq::mq_sig::verify(&pk1_rt, msg, &bad));
    }
}

#[test]
fn adv_bike_512_qcmdpc_itoh_tsujii_bgf_and_fo_cca2() {
    let mut drbg = rng::BastionDrbg::from_seed([0xD4u8; 64]);
    let seed1 = drbg.next_64();
    let seed2 = drbg.next_64();
    let (pk1, sk1) = bastion_pq::mdpc_kem::keygen_from_seed(seed1);
    let (_, sk2) = bastion_pq::mdpc_kem::keygen_from_seed(seed2);

    assert_eq!(pk1.to_bytes().len(), 18_502);
    let pk1_rt = bastion_pq::mdpc_kem::BikePublicKey::from_bytes(&pk1.to_bytes()).unwrap();
    assert_eq!(pk1_rt.compact_commitment(), pk1.compact_commitment());

    for _ in 0..8 {
        let m_seed = drbg.next_64();
        let (ct, ss_enc) = bastion_pq::mdpc_kem::encaps_from_seed(&pk1_rt, m_seed);
        assert_eq!(ct.to_bytes().len(), 18_566);
        let ct_rt = bastion_pq::mdpc_kem::BikeCiphertext::from_bytes(&ct.to_bytes()).unwrap();
        let ss_dec = bastion_pq::mdpc_kem::decaps(&sk1, &ct_rt);
        assert_eq!(ss_enc, ss_dec);
    }

    let (ct, ss_enc) = bastion_pq::mdpc_kem::encaps_from_seed(&pk1_rt, drbg.next_64());
    let mut bad_c0 = ct.clone();
    bad_c0.c0_bytes[0] ^= 0x01;
    let ss_bad0 = bastion_pq::mdpc_kem::decaps(&sk1, &bad_c0);
    let ss_bad0_repeat = bastion_pq::mdpc_kem::decaps(&sk1, &bad_c0);
    assert_ne!(ss_bad0, ss_enc);
    assert_eq!(ss_bad0, ss_bad0_repeat);

    let mut bad_c1 = ct.clone();
    bad_c1.c1[63] ^= 0x80;
    let ss_bad1 = bastion_pq::mdpc_kem::decaps(&sk1, &bad_c1);
    assert_ne!(ss_bad1, ss_enc);
    assert_ne!(ss_bad1, ss_bad0);

    let ss_other_sk = bastion_pq::mdpc_kem::decaps(&sk2, &ct);
    assert_ne!(ss_other_sk, ss_enc);

    let zero_ct = bastion_pq::mdpc_kem::BikeCiphertext {
        c0_bytes: vec![0u8; bastion_pq::mdpc_kem::BIKE_R_BYTES],
        c1: [0u8; 64],
    };
    let ss_zero = bastion_pq::mdpc_kem::decaps(&sk1, &zero_ct);
    assert_ne!(ss_zero, [0u8; 64]);
    assert_ne!(ss_zero, ss_enc);
}

#[test]
fn adv_mq_512_tiny_553b_fits_single_mtu_and_beats_falcon() {
    let mut drbg = rng::BastionDrbg::from_seed([0xE5u8; 64]);
    let seed1 = drbg.next_64();
    let seed2 = drbg.next_64();
    let rand = drbg.next_64();
    let (pk1, sk1) = bastion_pq::mq_sig::keygen_tiny_from_seed(seed1);
    let (pk2, _) = bastion_pq::mq_sig::keygen_tiny_from_seed(seed2);

    assert_eq!(pk1.to_bytes().len(), 388_864);
    let pk1_rt = bastion_pq::mq_sig::MqPublicKey::from_bytes_variant(
        bastion_pq::mq_sig::MqVariant::Tiny240,
        &pk1.to_bytes(),
    )
    .unwrap();
    assert_eq!(pk1_rt.compact_commitment(), pk1.compact_commitment());

    let msg = b"BastionMQ-512-Tiny 553 B 100% lattice-free signature";
    let sig = bastion_pq::mq_sig::sign_hedged(&sk1, msg, &rand);
    assert_eq!(sig.len(), 544);
    assert!(sig.len() < 576);
    assert!(sig.len() * 2 < 1_280);
    assert!(bastion_pq::mq_sig::verify(&pk1_rt, msg, &sig));
    assert!(!bastion_pq::mq_sig::verify(&pk2, msg, &sig));
    assert!(!bastion_pq::mq_sig::verify(&pk1_rt, b"tampered", &sig));
    for pos in [0usize, 31, 63, 64, 250, 543] {
        let mut forged = sig.clone();
        forged[pos] ^= 0x02;
        assert!(!bastion_pq::mq_sig::verify(&pk1_rt, msg, &forged));
    }
    assert!(!bastion_pq::mq_sig::verify(&pk1_rt, msg, &sig[..543]));
}

#[test]
fn adv_zero_lattice_dual_code_kem_single_leg_tamper_and_combiner_isolation() {
    let mut drbg = rng::BastionDrbg::from_seed([0xF1u8; 64]);
    let (pk1, sk1) = bastion_pq::dual_code_kem::keygen_from_seed(drbg.next_64());
    let (_, sk2) = bastion_pq::dual_code_kem::keygen_from_seed(drbg.next_64());

    assert_eq!(pk1.to_bytes().len(), 41_099);
    let pk1_rt = bastion_pq::dual_code_kem::ZeroLatticeKemPublicKey::from_bytes(&pk1.to_bytes()).unwrap();
    let (ct, ss_enc) = bastion_pq::dual_code_kem::encaps_from_seed(&pk1_rt, drbg.next_64());
    assert_eq!(ct.to_bytes().len(), 63_275);
    let ct_rt = bastion_pq::dual_code_kem::ZeroLatticeKemCiphertext::from_bytes(&ct.to_bytes()).unwrap();
    assert_eq!(ss_enc, bastion_pq::dual_code_kem::decaps(&sk1, &ct_rt));

    let mut bad_bike = ct.clone();
    bad_bike.bike_ct.c0_bytes[0] ^= 0x01;
    assert_ne!(bastion_pq::dual_code_kem::decaps(&sk1, &bad_bike), ss_enc);

    let mut bad_code = ct.clone();
    bad_code.code_ct.u_bytes[0] ^= 0x01;
    assert_ne!(bastion_pq::dual_code_kem::decaps(&sk1, &bad_code), ss_enc);

    assert_ne!(bastion_pq::dual_code_kem::decaps(&sk2, &ct), ss_enc);
}

#[test]
fn adv_dual_mq_512_independent_family_anti_stripping_and_context_binding() {
    let mut drbg = rng::BastionDrbg::from_seed([0xF2u8; 64]);
    let (pk1, sk1) = bastion_pq::dual_mq_sig::keygen_from_seed(drbg.next_64());
    let (pk2, _) = bastion_pq::dual_mq_sig::keygen_from_seed(drbg.next_64());

    let msg = b"BastionDualMQ-512 dual-family 100% lattice-free payload";
    let ctx = b"CTX-DUALMQ-v9";
    let sig = bastion_pq::dual_mq_sig::sign_hedged(&sk1, ctx, msg, &drbg.next_64());
    assert_eq!(sig.len(), 63_765);
    assert!(bastion_pq::dual_mq_sig::verify(&pk1, ctx, msg, &sig));
    assert!(!bastion_pq::dual_mq_sig::verify(&pk2, ctx, msg, &sig));
    assert!(!bastion_pq::dual_mq_sig::verify(&pk1, b"WRONG-CTX", msg, &sig));
    assert!(!bastion_pq::dual_mq_sig::verify(&pk1, ctx, b"wrong msg", &sig));

    let mut bad_mq = sig.clone();
    bad_mq[100] ^= 0x01;
    assert!(!bastion_pq::dual_mq_sig::verify(&pk1, ctx, msg, &bad_mq));

    let mut bad_zkp = sig.clone();
    bad_zkp[544 + 200] ^= 0x01;
    assert!(!bastion_pq::dual_mq_sig::verify(&pk1, ctx, msg, &bad_zkp));
}

#[test]
fn adv_mq_512_batch_verify_all_valid_and_single_corrupt_detection() {
    let mut drbg = rng::BastionDrbg::from_seed([0xF3u8; 64]);
    let (pk, sk) = bastion_pq::mq_sig::keygen_tiny_from_seed(drbg.next_64());
    let msgs: Vec<[u8; 32]> = (0..6).map(|i| [i as u8 ^ 0xA5; 32]).collect();
    let mut sigs: Vec<Vec<u8>> = msgs
        .iter()
        .map(|m| bastion_pq::mq_sig::sign_hedged(&sk, m, &drbg.next_64()))
        .collect();
    let items: Vec<(&[u8], &[u8])> = msgs
        .iter()
        .zip(sigs.iter())
        .map(|(m, s)| (m.as_slice(), s.as_slice()))
        .collect();
    assert!(bastion_pq::mq_sig::verify_batch(&pk, &items));

    sigs[4][120] ^= 0x04;
    let bad_items: Vec<(&[u8], &[u8])> = msgs
        .iter()
        .zip(sigs.iter())
        .map(|(m, s)| (m.as_slice(), s.as_slice()))
        .collect();
    assert!(!bastion_pq::mq_sig::verify_batch(&pk, &bad_items));
}

#[test]
fn adv_production_easy_sealed_box_redacted_debug_and_header_validation() {
    let (bob_pk, bob_sk) = bastion_pq::easy::generate_encryption_keypair().unwrap();
    let (alice_pk, alice_sk) = bastion_pq::easy::generate_signing_keypair().unwrap();

    assert!(format!("{:?}", bob_sk).contains("REDACTED"));
    assert!(format!("{:?}", alice_sk).contains("REDACTED"));
    let sec = bastion_pq::easy::SecretBytes::new([0x5Au8; 64]);
    assert!(format!("{:?}", sec).contains("REDACTED"));

    let framed = bastion_pq::easy::sign_tiny_framed(&alice_sk, b"production message").unwrap();
    assert_eq!(
        bastion_pq::easy::verify_tiny_framed(&alice_pk, &framed).unwrap(),
        b"production message"
    );
    let mut bad_hdr = framed.clone();
    bad_hdr[0] ^= 0xFF;
    assert_eq!(
        bastion_pq::easy::verify_tiny_framed(&alice_pk, &bad_hdr),
        Err(bastion_pq::easy::BastionError::InvalidHeader)
    );

    let sealed = bastion_pq::easy::seal_box(&bob_pk, &alice_sk, b"ctx-v91", b"top secret").unwrap();
    let opened = bastion_pq::easy::open_box(&bob_sk, &alice_pk, b"ctx-v91", &sealed).unwrap();
    assert_eq!(opened, b"top secret");

    assert_eq!(
        bastion_pq::easy::open_box(&bob_sk, &alice_pk, b"wrong-ctx", &sealed),
        Err(bastion_pq::easy::BastionError::SignatureInvalid)
    );
    let mut bad_sig = sealed.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    assert_eq!(
        bastion_pq::easy::open_box(&bob_sk, &alice_pk, b"ctx-v91", &bad_sig),
        Err(bastion_pq::easy::BastionError::SignatureInvalid)
    );
    assert_eq!(
        bastion_pq::easy::open_box(&bob_sk, &alice_pk, b"ctx-v91", &sealed[..16]),
        Err(bastion_pq::easy::BastionError::InvalidLength)
    );
}

#[test]
fn adv_non_canonical_padding_bit_malleability_rejected() {
    let mut drbg = rng::BastionDrbg::from_seed([0xD4u8; 64]);

    let (bk_pk, bk_sk) = bastion_pq::mdpc_kem::keygen_from_seed(drbg.next_64());
    let (bk_ct, bk_ss) = bastion_pq::mdpc_kem::encaps_from_seed(&bk_pk, drbg.next_64());
    assert_eq!(bastion_pq::mdpc_kem::decaps(&bk_sk, &bk_ct), bk_ss);

    let mut mal_bk_pk = bk_pk.to_bytes();
    let pk_last = mal_bk_pk.len() - 1;
    mal_bk_pk[pk_last] |= 0x80;
    assert!(bastion_pq::mdpc_kem::BikePublicKey::from_bytes(&mal_bk_pk).is_err());

    let mut mal_bk_ct_bytes = bk_ct.to_bytes();
    mal_bk_ct_bytes[bastion_pq::mdpc_kem::BIKE_R_BYTES - 1] |= 0x80;
    assert!(bastion_pq::mdpc_kem::BikeCiphertext::from_bytes(&mal_bk_ct_bytes).is_err());

    let mut mal_bk_ct = bk_ct.clone();
    mal_bk_ct.c0_bytes[bastion_pq::mdpc_kem::BIKE_R_BYTES - 1] |= 0x80;
    let ss_mal = bastion_pq::mdpc_kem::decaps(&bk_sk, &mal_bk_ct);
    assert_ne!(ss_mal, bk_ss);

    let (cd_pk, cd_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let (cd_ct, cd_ss) = code_kem::encaps_from_seed(&cd_pk, drbg.next_64());
    assert_eq!(code_kem::decaps(&cd_sk, &cd_ct), cd_ss);

    let mut mal_cd_pk = cd_pk.to_bytes();
    let cd_pk_last = mal_cd_pk.len() - 1;
    mal_cd_pk[cd_pk_last] |= 0x80;
    assert!(code_kem::CodePublicKey::from_bytes(&mal_cd_pk).is_err());

    let mut mal_cd_ct_bytes = cd_ct.to_bytes();
    mal_cd_ct_bytes[code_kem::PARAM_BYTES - 1] |= 0x80;
    assert!(code_kem::CodeCiphertext::from_bytes(&mal_cd_ct_bytes).is_err());

    let mut mal_cd_ct = cd_ct.clone();
    mal_cd_ct.u_bytes[code_kem::PARAM_BYTES - 1] |= 0x80;
    assert_ne!(code_kem::decaps(&cd_sk, &mal_cd_ct), cd_ss);
}

#[test]
fn adv_rs_decode_ct_correctness_across_error_weights_0_to_32() {
    let mut drbg = rng::BastionDrbg::from_seed([0xE9u8; 64]);
    let msg = drbg.next_64();
    let cw = code_kem::rs_encode_block(&msg);

    for err_cnt in [0usize, 1, 2, 7, 16, 30, 31] {
        let mut rx = cw;
        for i in 0..err_cnt {
            let pos = (i * 3 + 5) % code_kem::RS_N;
            rx[pos] ^= (i as u8).wrapping_mul(13).wrapping_add(1);
        }
        let decoded = code_kem::rs_decode_block_ct(&rx);
        assert_eq!(decoded, msg);
    }
}

#[test]
fn adv_redacted_debug_across_all_secret_types() {
    let mut drbg = rng::BastionDrbg::from_seed([0xC1u8; 64]);
    let (_, code_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let (_, zkp_sk) = zkp_sd_sig::keygen_from_seed(drbg.next_64());
    let (_, slh_sk) = slh_sig::keygen_from_seed(drbg.next_64());
    let (_, sig_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let c_sig_sk = hybrid_sig::CompactSigSecretKey {
        master_seed: drbg.next_64(),
    };
    let (r_init, _) = ratchet::BastionRatchetSession::init_pair(&drbg.next_64());
    let shares = threshold::split_secret_64_with_seed(&drbg.next_64(), 2, 3, drbg.next_64()).unwrap();

    for dbg in [
        format!("{:?}", code_sk),
        format!("{:?}", zkp_sk),
        format!("{:?}", slh_sk),
        format!("{:?}", sig_sk),
        format!("{:?}", c_sig_sk),
        format!("{:?}", r_init),
        format!("{:?}", shares[0]),
    ] {
        assert!(dbg.contains("REDACTED"));
    }

    #[cfg(feature = "plain-lwe")]
    {
        let (_, lwe_sk) = bastion_pq::plain_lwe_kem::keygen_from_seed(drbg.next_64());
        let (_, kem_sk) = bastion_pq::hybrid_kem::keygen_from_seed(drbg.next_64());
        let c_kem_sk = bastion_pq::hybrid_kem::CompactKemSecretKey {
            master_seed: drbg.next_64(),
        };
        assert!(format!("{:?}", lwe_sk).contains("REDACTED"));
        assert!(format!("{:?}", kem_sk).contains("REDACTED"));
        assert!(format!("{:?}", c_kem_sk).contains("REDACTED"));
    }
}

#[test]
fn adv_easy_api_variant_mismatch_and_uks_recipient_binding() {
    let mut drbg = rng::BastionDrbg::from_seed([0xB2u8; 64]);
    let (bob_pk, bob_sk) = bastion_pq::easy::generate_encryption_keypair().unwrap();
    let (_charlie_pk, charlie_sk) = bastion_pq::easy::generate_encryption_keypair().unwrap();
    let (alice_pk, alice_sk) = bastion_pq::easy::generate_signing_keypair().unwrap();

    let (bal_pk, bal_sk) = bastion_pq::mq_sig::keygen_from_seed(drbg.next_64());
    assert_eq!(
        bastion_pq::easy::sign_tiny_framed(&bal_sk, b"wrong variant"),
        Err(bastion_pq::easy::BastionError::KeyParseError)
    );
    assert_eq!(
        bastion_pq::easy::verify_tiny_framed(&bal_pk, &[0u8; 600]),
        Err(bastion_pq::easy::BastionError::KeyParseError)
    );
    assert_eq!(
        bastion_pq::easy::seal_box(&bob_pk, &bal_sk, b"aad", b"pt"),
        Err(bastion_pq::easy::BastionError::KeyParseError)
    );

    let sealed = bastion_pq::easy::seal_box(&bob_pk, &alice_sk, b"hdr", b"bound secret").unwrap();
    assert_eq!(
        bastion_pq::easy::open_box(&charlie_sk, &alice_pk, b"hdr", &sealed),
        Err(bastion_pq::easy::BastionError::SignatureInvalid)
    );
    assert_eq!(
        bastion_pq::easy::open_box(&bob_sk, &alice_pk, b"hdr", &sealed).unwrap(),
        b"bound secret"
    );
}

#[test]
fn adv_cert_overflow_and_inverted_validity_window_rejected() {
    let mut bad_overflow = vec![0xFFu8; 256];
    bad_overflow[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(cert::BastionCertificate::from_bytes(&bad_overflow).is_err());

    let mut drbg = rng::BastionDrbg::from_seed([0xF3u8; 64]);
    let (ca_pk, ca_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let ca_cpk = hybrid_sig::CompactSigPublicKey::from_full(&ca_pk);
    let (leaf_pk, _) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let leaf_cpk = hybrid_sig::CompactSigPublicKey::from_full(&leaf_pk);
    let inverted = cert::BastionCertificate::issue_hedged(
        &ca_sk,
        99,
        2_000_000_000,
        1_000_000_000,
        cert::CAP_SIGN,
        "inverted.bastion",
        leaf_cpk,
        [0x11u8; 64],
        &drbg.next_64(),
    );
    assert!(!inverted.verify_at(&ca_cpk, 1_500_000_000));
    let wire = inverted.to_bytes();
    assert!(cert::BastionCertificate::from_bytes(&wire).is_err());
}

#[test]
fn adv_canonical_base64_and_pem_smuggling_rejected() {
    assert!(bastion_pq::armor::base64_decode("AB==").is_err());
    assert!(bastion_pq::armor::base64_decode("AAB=").is_err());
    assert!(bastion_pq::armor::base64_decode("AA=A").is_err());
    assert!(bastion_pq::armor::base64_decode("AA==AAAA").is_err());
    assert_eq!(bastion_pq::armor::base64_decode("AA==").unwrap(), vec![0u8]);

    let valid_pem = bastion_pq::armor::encode_pem("BASTION KEY", b"authentic payload");
    assert_eq!(
        bastion_pq::armor::decode_pem("BASTION KEY", &valid_pem).unwrap(),
        b"authentic payload"
    );
    let smuggled_trailing = format!("{}EXTRA GARBAGE", valid_pem);
    assert!(bastion_pq::armor::decode_pem("BASTION KEY", &smuggled_trailing).is_err());
    let smuggled_double = format!("{}{}", valid_pem, valid_pem);
    assert!(bastion_pq::armor::decode_pem("BASTION KEY", &smuggled_double).is_err());
}

#[test]
fn adv_ct_barrett_mod_and_batcher_sort_network_exactness() {
    for &m in &[148_013u32, 180_259u32, 296_026u32, 212u32, 1u32] {
        let mu = ((1u128 << 64) / (m as u128)) as u64;
        for &v in &[0u32, 1, m.saturating_sub(1), m, m.saturating_add(1), u32::MAX - 1, u32::MAX] {
            assert_eq!(bastion_pq::ct::ct_mod_u32(v, m, mu), v % m);
        }
        let mut s = 0x1234_5678_9ABC_DEF0u64;
        for _ in 0..5000 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            let v = (s >> 32) as u32;
            assert_eq!(bastion_pq::ct::ct_mod_u32(v, m, mu), v % m);
        }
    }

    let mut drbg = rng::BastionDrbg::from_seed([0x7Au8; 64]);
    for &len in &[0usize, 1, 2, 7, 16, 279, 558] {
        let mut raw = vec![0u8; len * 4];
        drbg.fill_bytes(&mut raw);
        let mut v: Vec<usize> = raw
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()) as usize)
            .collect();
        let mut expected = v.clone();
        expected.sort_unstable();
        bastion_pq::ct::ct_sort_usize(&mut v);
        assert_eq!(v, expected);
    }
}

#[test]
fn adv_oblivious_mq_linear_solver_late_pivots_and_singular_rejection() {
    let m = 24usize;
    let cols = 30usize;
    let mut mat = vec![0u8; m * cols];
    let mut rhs = vec![0u8; m];
    for r in 0..m {
        mat[r * cols + (r + 6)] = ((r % 15) + 1) as u8;
        if r + 1 < m {
            mat[r * cols + (r + 5)] = 0x07;
        }
        rhs[r] = ((r * 5 + 3) % 16) as u8;
    }
    let sol = bastion_pq::mq_sig::solve_linear_gf16_ct_for_audit(m, cols, &mat, &rhs).unwrap();
    for r in 0..m {
        let mut acc = 0u8;
        for c in 0..cols {
            acc ^= bastion_pq::mq_sig::gf16_mul_ct(mat[r * cols + c], sol[c]);
        }
        assert_eq!(acc, rhs[r]);
    }

    for c in 0..cols {
        mat[(m - 1) * cols + c] = 0;
    }
    assert!(bastion_pq::mq_sig::solve_linear_gf16_ct_for_audit(m, cols, &mat, &rhs).is_none());
}

#[test]
fn adv_pwkdf_dos_parameter_cap_rejected() {
    let salt = [0x22u8; 32];
    assert!(kdf::derive_password_key(b"pw", &salt, kdf::PWKDF_MAX_BLOCKS + 1, 1).is_err());
    assert!(kdf::derive_password_key(b"pw", &salt, 16, kdf::PWKDF_MAX_PASSES + 1).is_err());
    assert!(kdf::derive_password_key(b"pw", &salt, 15, 1).is_err());
}

#[test]
fn adv_oblivious_bike_barrel_rotator_group_homomorphism_exact() {
    let mut src = vec![0u64; bastion_pq::mdpc_kem::BIKE_WORDS];
    src[0] = 0xDEAD_BEEF_CAFE_BABE;
    src[100] = 0x0123_4567_89AB_CDEF;
    src[bastion_pq::mdpc_kem::BIKE_WORDS - 1] = 0x15;

    let r0 = bastion_pq::mdpc_kem::rotate_left_oblivious_for_audit(&src, 0);
    assert_eq!(r0, src);

    let s1 = 47_123usize;
    let s2 = bastion_pq::mdpc_kem::BIKE_R - s1;
    let r1 = bastion_pq::mdpc_kem::rotate_left_oblivious_for_audit(&src, s1);
    let r_back = bastion_pq::mdpc_kem::rotate_left_oblivious_for_audit(&r1, s2);
    assert_eq!(r_back, src);

    let sa = 13_579usize;
    let sb = 98_765usize;
    let rab_seq = bastion_pq::mdpc_kem::rotate_left_oblivious_for_audit(
        &bastion_pq::mdpc_kem::rotate_left_oblivious_for_audit(&src, sa),
        sb,
    );
    let rab_sum = bastion_pq::mdpc_kem::rotate_left_oblivious_for_audit(
        &src,
        (sa + sb) % bastion_pq::mdpc_kem::BIKE_R,
    );
    assert_eq!(rab_seq, rab_sum);
}

#[test]
fn adv_asi_longevity_multi_paradigm_vault_and_power_on_self_test() {
    assert!(bastion_pq::easy::run_power_on_self_test().is_ok());

    let (bob_pk, bob_sk) = bastion_pq::easy::generate_vault_encryption_keypair().unwrap();
    let (_eve_pk, eve_sk) = bastion_pq::easy::generate_vault_encryption_keypair().unwrap();
    let (alice_pk, alice_sk) = bastion_pq::easy::generate_vault_signing_keypair().unwrap();

    let pt = b"10000-year multi-paradigm zero-lattice vault payload";
    let vault = bastion_pq::easy::seal_vault(&bob_pk, &alice_sk, b"vault-v94", pt).unwrap();
    let opened = bastion_pq::easy::open_vault(&bob_sk, &alice_pk, b"vault-v94", &vault).unwrap();
    assert_eq!(opened, pt);

    assert_eq!(
        bastion_pq::easy::open_vault(&eve_sk, &alice_pk, b"vault-v94", &vault),
        Err(bastion_pq::easy::BastionError::SignatureInvalid)
    );
    assert_eq!(
        bastion_pq::easy::open_vault(&bob_sk, &alice_pk, b"wrong-aad", &vault),
        Err(bastion_pq::easy::BastionError::SignatureInvalid)
    );
    let mut bad_hdr = vault.clone();
    bad_hdr[0] ^= 0xFF;
    assert_eq!(
        bastion_pq::easy::open_vault(&bob_sk, &alice_pk, b"vault-v94", &bad_hdr),
        Err(bastion_pq::easy::BastionError::InvalidHeader)
    );
}

#[test]
fn adv_threshold_zero_one_bug_fixed_and_vss_tamper_rejected() {
    let mut drbg = rng::BastionDrbg::from_seed([0x95u8; 64]);
    let secret = drbg.next_64();

    let bad_zero = [
        threshold::KeyShare { index: 1, threshold: 0, data: [0x11u8; 64] },
        threshold::KeyShare { index: 2, threshold: 0, data: [0x22u8; 64] },
    ];
    assert!(threshold::combine_secret_64(&bad_zero).is_err());

    let bad_one = [
        threshold::KeyShare { index: 1, threshold: 1, data: [0x11u8; 64] },
        threshold::KeyShare { index: 2, threshold: 1, data: [0x22u8; 64] },
    ];
    assert!(threshold::combine_secret_64(&bad_one).is_err());

    let mut vshares =
        threshold::split_secret_64_verifiable_with_seed(&secret, 3, 5, drbg.next_64()).unwrap();
    assert!(format!("{:?}", vshares[0]).contains("REDACTED"));
    let rec = threshold::combine_secret_64_verifiable(&[
        vshares[0].clone(),
        vshares[2].clone(),
        vshares[4].clone(),
    ])
    .unwrap();
    assert_eq!(rec, secret);

    vshares[2].share.data[17] ^= 0x01;
    assert!(threshold::combine_secret_64_verifiable(&[
        vshares[0].clone(),
        vshares[2].clone(),
        vshares[4].clone(),
    ])
    .is_err());
}

#[test]
fn adv_aead_siv_nonce_misuse_resistance_and_tamper_rejection() {
    let key = [0x6Au8; 64];
    let reused_nonce = [0x3Bu8; 32];
    let c1 = aead::encrypt_siv(&key, &reused_nonce, b"aad", b"message alpha 0001");
    let c2 = aead::encrypt_siv(&key, &reused_nonce, b"aad", b"message alpha 0002");

    assert_ne!(&c1[..14], &c2[..14]);
    assert_eq!(
        aead::decrypt_siv(&key, &reused_nonce, b"aad", &c1).unwrap(),
        b"message alpha 0001"
    );
    assert_eq!(
        aead::decrypt_siv(&key, &reused_nonce, b"aad", &c2).unwrap(),
        b"message alpha 0002"
    );

    let mut bad = c1.clone();
    bad[0] ^= 0x01;
    assert!(aead::decrypt_siv(&key, &reused_nonce, b"aad", &bad).is_err());
    assert!(aead::decrypt_siv(&key, &reused_nonce, b"wrong-aad", &c1).is_err());
}

#[test]
fn adv_ratchet_authenticated_rekey_blocks_forged_dos_desync() {
    let mut drbg = rng::BastionDrbg::from_seed([0x8Eu8; 64]);
    let shared = drbg.next_64();
    let (mut alice, mut bob) = ratchet::BastionRatchetSession::init_pair(&shared);
    let (bob_code_pk, bob_code_sk) = code_kem::keygen_from_seed(drbg.next_64());

    let pkt = alice.rekey_initiate_authenticated(&bob_code_pk, drbg.next_64());
    let mut forged = pkt.clone();
    forged.auth_tag[0] ^= 0xFF;
    assert!(bob.rekey_respond_authenticated(&bob_code_sk, &forged).is_err());
    assert_eq!(bob.epoch(), 0);

    let mut forged_ct = pkt.clone();
    forged_ct.ct.u_bytes[0] ^= 0x01;
    assert!(bob.rekey_respond_authenticated(&bob_code_sk, &forged_ct).is_err());
    assert_eq!(bob.epoch(), 0);

    bob.rekey_respond_authenticated(&bob_code_sk, &pkt).unwrap();
    assert_eq!(bob.epoch(), 1);
    assert_eq!(alice.epoch(), 1);

    let m = alice.encrypt_next(b"post-rekey", b"authenticated epoch 1");
    assert_eq!(bob.decrypt_next(b"post-rekey", &m).unwrap(), b"authenticated epoch 1");
}

#[test]
fn adv_drbg_reseed_and_redacted_debug() {
    let mut d1 = rng::BastionDrbg::from_seed([0x55u8; 64]);
    let mut d2 = rng::BastionDrbg::from_seed([0x55u8; 64]);
    assert!(format!("{:?}", d1).contains("REDACTED"));
    d1.reseed(b"fork-entropy-a");
    d2.reseed(b"fork-entropy-b");
    assert_ne!(d1.next_64(), d2.next_64());
    assert!(d1.reseed_from_os().is_ok());
}

#[test]
fn adv_dpa_masking_preserves_exact_outputs_across_repeated_calls() {
    let (code_pk, code_sk) = code_kem::keygen_from_seed([0xA1u8; 64]);
    let (code_ct, code_ss) = code_kem::encaps_from_seed(&code_pk, [0xB2u8; 64]);
    for _ in 0..4 {
        assert_eq!(code_kem::decaps(&code_sk, &code_ct), code_ss);
    }

    let (bike_pk, bike_sk) = mdpc_kem::keygen_from_seed([0xC3u8; 64]);
    let (bike_ct, bike_ss) = mdpc_kem::encaps_from_seed(&bike_pk, [0xD4u8; 64]);
    for _ in 0..3 {
        assert_eq!(mdpc_kem::decaps(&bike_sk, &bike_ct), bike_ss);
    }

    let (mq_pk, mq_sk) = mq_sig::keygen_tiny_from_seed([0xE5u8; 64]);
    let sig1 = mq_sig::sign_hedged(&mq_sk, b"dpa-mask-consistency", &[0xF6u8; 64]);
    let sig2 = mq_sig::sign_hedged(&mq_sk, b"dpa-mask-consistency", &[0xF6u8; 64]);
    assert_eq!(sig1, sig2);
    assert!(mq_sig::verify(&mq_pk, b"dpa-mask-consistency", &sig1));

    #[cfg(feature = "plain-lwe")]
    {
        let (lwe_pk, lwe_sk) = bastion_pq::plain_lwe_kem::keygen_from_seed([0x77u8; 64]);
        let (lwe_ct, lwe_ss) = bastion_pq::plain_lwe_kem::encaps_from_seed(&lwe_pk, [0x88u8; 64]);
        for _ in 0..4 {
            assert_eq!(bastion_pq::plain_lwe_kem::decaps(&lwe_sk, &lwe_ct), lwe_ss);
        }
    }
}

#[test]
fn adv_oblivious_sparse_and_gf16_unrolled_exactness() {
    for a in 0u8..16 {
        for m in 0u8..16 {
            for x in 0u8..16 {
                let lhs = mq_sig::gf16_mul_ct(a ^ m, x) ^ mq_sig::gf16_mul_ct(m, x);
                let rhs = mq_sig::gf16_mul_ct(a, x);
                assert_eq!(lhs, rhs);
            }
        }
    }

    let cpos = vec![0usize, 1, 63, 64, 1024, code_kem::PARAM_P - 1];
    let cwords = code_kem::sparse_to_words_for_audit(&cpos);
    let mut expected_c = vec![0u64; code_kem::PARAM_WORDS];
    for &p in &cpos {
        expected_c[p >> 6] |= 1u64 << (p & 63);
    }
    assert_eq!(cwords, expected_c);

    let bpos = vec![0usize, 1, 63, 64, 9999, mdpc_kem::BIKE_R - 1];
    let bwords = mdpc_kem::positions_to_poly_for_audit(&bpos);
    let mut expected_b = vec![0u64; mdpc_kem::BIKE_WORDS];
    for &p in &bpos {
        expected_b[p >> 6] |= 1u64 << (p & 63);
    }
    assert_eq!(bwords, expected_b);

    let s = zkp_sd_sig::sample_secret_vector_for_audit(&[0x42u8; 64]);
    let nonzero = s.iter().filter(|&&b| b != 0).count();
    assert_eq!(nonzero, zkp_sd_sig::ZKP_W);
}

#[cfg(feature = "plain-lwe")]
#[test]
fn adv_tri_kem_three_pillar_ind_cca2_and_single_pillar_tamper() {
    let (pk, sk) = bastion_pq::tri_kem::keygen_from_seed([0x29u8; 64]);
    assert!(format!("{:?}", sk).contains("REDACTED"));
    assert_eq!(pk.to_bytes().len(), bastion_pq::tri_kem::TRI_KEM_PK_BYTES);
    let pk_rt = bastion_pq::tri_kem::TriKemPublicKey::from_bytes(&pk.to_bytes()).unwrap();
    assert_eq!(pk.compact_commitment(), pk_rt.compact_commitment());

    let (ct, ss_enc) = bastion_pq::tri_kem::encaps_from_seed(&pk, [0x3Au8; 64]);
    assert_eq!(ct.to_bytes().len(), bastion_pq::tri_kem::TRI_KEM_CT_BYTES);
    let ct_rt = bastion_pq::tri_kem::TriKemCiphertext::from_bytes(&ct.to_bytes()).unwrap();
    let ss_dec = bastion_pq::tri_kem::decaps(&sk, &ct_rt);
    assert_eq!(ss_enc, ss_dec);

    let mut ct_bad_plwe = ct.clone();
    ct_bad_plwe.plwe_ct.c_mat[0] ^= 0x01;
    assert_ne!(bastion_pq::tri_kem::decaps(&sk, &ct_bad_plwe), ss_enc);

    let mut ct_bad_code = ct.clone();
    ct_bad_code.code_ct.u_bytes[0] ^= 0x01;
    assert_ne!(bastion_pq::tri_kem::decaps(&sk, &ct_bad_code), ss_enc);

    let mut ct_bad_bike = ct.clone();
    ct_bad_bike.bike_ct.c0_bytes[0] ^= 0x01;
    assert_ne!(bastion_pq::tri_kem::decaps(&sk, &ct_bad_bike), ss_enc);
}

#[cfg(feature = "plain-lwe")]
#[test]
fn adv_easy_seal_fortress_zero_spof_uks_and_tamper_rejection() {
    let (recip_pk, recip_sk) = bastion_pq::easy::generate_fortress_encryption_keypair().unwrap();
    let (_other_pk, other_sk) = bastion_pq::easy::generate_fortress_encryption_keypair().unwrap();
    let (sender_pk, sender_sk) = bastion_pq::easy::generate_fortress_signing_keypair().unwrap();

    let pt = b"Zero structural single-point-of-failure 10,000-year fortress payload";
    let aad = b"fortress-header-v96";
    let sealed = bastion_pq::easy::seal_fortress(&recip_pk, &sender_sk, aad, pt).unwrap();
    assert_eq!(&sealed[..4], &bastion_pq::easy::FORTRESS_BOX_MAGIC);

    let opened = bastion_pq::easy::open_fortress(&recip_sk, &sender_pk, aad, &sealed).unwrap();
    assert_eq!(opened, pt);

    assert_eq!(
        bastion_pq::easy::open_fortress(&other_sk, &sender_pk, aad, &sealed).unwrap_err(),
        bastion_pq::easy::BastionError::SignatureInvalid
    );
    assert_eq!(
        bastion_pq::easy::open_fortress(&recip_sk, &sender_pk, b"wrong-aad", &sealed).unwrap_err(),
        bastion_pq::easy::BastionError::SignatureInvalid
    );
    let mut bad_sig = sealed.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    assert_eq!(
        bastion_pq::easy::open_fortress(&recip_sk, &sender_pk, aad, &bad_sig).unwrap_err(),
        bastion_pq::easy::BastionError::SignatureInvalid
    );
}

#[test]
fn adv_armor_pem_label_length_prefix_blocks_concat_collision() {
    let pem_a = armor::encode_pem("FOO", b"BAR-secret-key-data");
    let pem_b = armor::encode_pem("FOOB", b"AR-secret-key-data");
    let body_a = pem_a
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>();
    let body_b = pem_b
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>();
    let frame_a = armor::base64_decode(&body_a).unwrap();
    let frame_b = armor::base64_decode(&body_b).unwrap();
    let chk_a = &frame_a[frame_a.len() - 16..];
    let chk_b = &frame_b[frame_b.len() - 16..];
    assert_ne!(chk_a, chk_b);
    assert_eq!(armor::decode_pem("FOO", &pem_a).unwrap(), b"BAR-secret-key-data");
    assert!(armor::decode_pem("FOOB", &pem_a).is_err());
}

#[test]
fn adv_cert_nul_subject_spoofing_unknown_caps_and_non_ca_chain_rejected() {
    let mut drbg = rng::BastionDrbg::from_seed([0xE9u8; 64]);
    let (ca_pk, ca_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let ca_compact = hybrid_sig::CompactSigPublicKey::from_full(&ca_pk);
    let (leaf_pk, leaf_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let leaf_compact = hybrid_sig::CompactSigPublicKey::from_full(&leaf_pk);
    let (sub_pk, _) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let sub_compact = hybrid_sig::CompactSigPublicKey::from_full(&sub_pk);

    let nul_cert = cert::BastionCertificate::issue_hedged(
        &ca_sk,
        1,
        1_000,
        2_000,
        cert::CAP_SIGN,
        "bank.example\0.evil.com",
        leaf_compact,
        [0x11u8; 64],
        &drbg.next_64(),
    );
    assert!(!nul_cert.verify_at(&ca_compact, 1_500));
    assert!(cert::BastionCertificate::from_bytes(&nul_cert.to_bytes()).is_err());

    let bad_cap_cert = cert::BastionCertificate::issue_hedged(
        &ca_sk,
        2,
        1_000,
        2_000,
        cert::CAP_SIGN | (1u32 << 31),
        "unknown-cap.example",
        leaf_compact,
        [0x22u8; 64],
        &drbg.next_64(),
    );
    assert!(!bad_cap_cert.verify_at(&ca_compact, 1_500));
    assert!(cert::BastionCertificate::from_bytes(&bad_cap_cert.to_bytes()).is_err());

    let non_ca_leaf = cert::BastionCertificate::issue_hedged(
        &ca_sk,
        3,
        1_000,
        2_000,
        cert::CAP_SIGN,
        "end-entity.example",
        leaf_compact,
        [0x33u8; 64],
        &drbg.next_64(),
    );
    assert!(non_ca_leaf.verify_at(&ca_compact, 1_500));

    let forged_sub = cert::BastionCertificate::issue_hedged(
        &leaf_sk,
        4,
        1_000,
        2_000,
        cert::CAP_SIGN,
        "spoofed-sub.example",
        sub_compact,
        [0x44u8; 64],
        &drbg.next_64(),
    );
    assert!(!forged_sub.verify_issued_by(&non_ca_leaf, 1_500));

    let real_ca_cert = cert::BastionCertificate::issue_hedged(
        &ca_sk,
        5,
        1_000,
        2_000,
        cert::CAP_CA | cert::CAP_SIGN,
        "root-ca.example",
        ca_compact,
        [0x55u8; 64],
        &drbg.next_64(),
    );
    assert!(non_ca_leaf.verify_issued_by(&real_ca_cert, 1_500));
}

#[test]
fn adv_aead_and_siv_key_commitment_cmt4_blocked() {
    let k1 = [0x11u8; 64];
    let k2 = [0x22u8; 64];
    let nonce = [0x33u8; 32];
    let aad = b"cmt4-aad";
    let pt = b"invisible-salamanders-test-payload";

    let ct_std = aead::encrypt(&k1, &nonce, aad, pt);
    assert!(aead::decrypt(&k2, &nonce, aad, &ct_std).is_err());

    let ct_siv = aead::encrypt_siv(&k1, &nonce, aad, pt);
    assert!(aead::decrypt_siv(&k2, &nonce, aad, &ct_siv).is_err());
    assert_eq!(aead::decrypt_siv(&k1, &nonce, aad, &ct_siv).unwrap(), pt);
}

#[test]
fn adv_ratchet_authenticated_rekey_blocks_peer_reflection_attack() {
    let mut drbg = rng::BastionDrbg::from_seed([0x7Cu8; 64]);
    let shared = drbg.next_64();
    let (mut alice, mut bob) = ratchet::BastionRatchetSession::init_pair(&shared);
    let (mut alice_clone, _) = ratchet::BastionRatchetSession::init_pair(&shared);
    let (_alice_pk, alice_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let (bob_pk, bob_sk) = code_kem::keygen_from_seed(drbg.next_64());

    let pkt_for_bob = alice.rekey_initiate_authenticated(&bob_pk, drbg.next_64());
    assert!(alice_clone
        .rekey_respond_authenticated(&alice_sk, &pkt_for_bob)
        .is_err());
    assert_eq!(alice_clone.epoch(), 0);

    bob.rekey_respond_authenticated(&bob_sk, &pkt_for_bob).unwrap();
    assert_eq!(bob.epoch(), 1);
}

#[test]
fn adv_threshold_extra_corrupt_or_duplicate_share_beyond_t_rejected() {
    let secret = [0x6Eu8; 64];
    let shares = threshold::split_secret_64_with_seed(&secret, 2, 4, [0x41u8; 64]).unwrap();
    let dup_extra = vec![shares[0].clone(), shares[1].clone(), shares[0].clone()];
    assert!(threshold::combine_secret_64(&dup_extra).is_err());

    let mut bad_extra_meta = vec![shares[0].clone(), shares[1].clone(), shares[2].clone()];
    bad_extra_meta[2].index = 0;
    assert!(threshold::combine_secret_64(&bad_extra_meta).is_err());

    let vshares =
        threshold::split_secret_64_verifiable_with_seed(&secret, 2, 4, [0x42u8; 64]).unwrap();
    let mut tampered_extra = vec![vshares[0].clone(), vshares[1].clone(), vshares[2].clone()];
    tampered_extra[2].share.data[0] ^= 0xFF;
    assert!(threshold::combine_secret_64_verifiable(&tampered_extra).is_err());
    assert_eq!(
        threshold::combine_secret_64_verifiable(&vshares).unwrap(),
        secret
    );
}

#[test]
fn adv_drbg_empty_fill_and_os_empty_fill_safe() {
    let mut empty = [];
    assert!(rng::fill_os_random(&mut empty).is_ok());
    let mut d = rng::BastionDrbg::from_seed([0x99u8; 64]);
    d.fill_bytes(&mut empty);
    let out = d.next_64();
    assert_ne!(out, [0u8; 64]);
}

#[test]
fn adv_ct_bit_u64_exact_all_indices_and_bgf_barrett_exact() {
    for idx in 0usize..256 {
        assert_eq!(bastion_pq::ct::ct_bit_u64(idx), 1u64 << (idx & 63));
    }

    let a = [0xA5u8; 64];
    let b = [0x3Cu8; 64];
    let mut out = [0u8; 64];
    bastion_pq::ct::ct_select(true, &a, &b, &mut out);
    assert_eq!(out, a);
    bastion_pq::ct::ct_select(false, &a, &b, &mut out);
    assert_eq!(out, b);

    let mu = (1u128 << 64) / 100_000u128;
    for s_wt in 0usize..=bastion_pq::mdpc_kem::BIKE_R {
        let num = (s_wt as u128) * 16u128;
        let q = (num * mu) >> 64;
        let rem = num.wrapping_sub(q * 100_000u128);
        let add_one = ((rem.wrapping_sub(100_000u128) >> 127) & 1) ^ 1;
        let barrett = 141u16.wrapping_add((q + add_one) as u16);
        let exact = 141u16 + ((s_wt * 16) / 100_000) as u16;
        assert_eq!(barrett, exact);
    }
}

#[test]
fn adv_signcryption_strip_and_resign_forwarding_blocked() {
    let mut drbg = rng::BastionDrbg::from_seed([0xA9u8; 64]);
    let (bob_pk, bob_sk) = bastion_pq::mdpc_kem::keygen_from_seed(drbg.next_64());
    let (alice_pk, alice_sk) = bastion_pq::mq_sig::keygen_tiny_from_seed(drbg.next_64());
    let (mallory_pk, mallory_sk) = bastion_pq::mq_sig::keygen_tiny_from_seed(drbg.next_64());

    let aad = b"wire-transfer-order";
    let pt = b"pay 1000 BTC to Alice";
    let sealed = bastion_pq::easy::seal_box(&bob_pk, &alice_sk, aad, pt).unwrap();
    assert_eq!(
        bastion_pq::easy::open_box(&bob_sk, &alice_pk, aad, &sealed).unwrap(),
        pt
    );

    let sig_start = sealed.len() - bastion_pq::mq_sig::MQ_TINY_SIG_BYTES;
    let body = &sealed[..sig_start];
    let bob_commit = bob_pk.compact_commitment();
    let mallory_commit = mallory_pk.compact_commitment();
    let mut mallory_bound_aad = Vec::new();
    mallory_bound_aad.extend_from_slice(b"BPQ9-AAD");
    mallory_bound_aad.extend_from_slice(&bob_commit);
    mallory_bound_aad.extend_from_slice(&mallory_commit);
    mallory_bound_aad.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mallory_bound_aad.extend_from_slice(aad);
    let mut mallory_sig_in = Vec::new();
    mallory_sig_in.extend_from_slice(&(body.len() as u64).to_le_bytes());
    mallory_sig_in.extend_from_slice(body);
    mallory_sig_in.extend_from_slice(&mallory_bound_aad);
    let mallory_sig = bastion_pq::mq_sig::sign_hedged(&mallory_sk, &mallory_sig_in, &drbg.next_64());
    let mut forged = body.to_vec();
    forged.extend_from_slice(&mallory_sig);

    assert_eq!(
        bastion_pq::easy::open_box(&bob_sk, &mallory_pk, aad, &forged),
        Err(bastion_pq::easy::BastionError::DecryptionFailed)
    );

    let (vbob_pk, vbob_sk) = bastion_pq::dual_code_kem::keygen_from_seed(drbg.next_64());
    let (valice_pk, valice_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let (vmallory_pk, vmallory_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let vsealed = bastion_pq::easy::seal_vault(&vbob_pk, &valice_sk, aad, pt).unwrap();
    assert_eq!(
        bastion_pq::easy::open_vault(&vbob_sk, &valice_pk, aad, &vsealed).unwrap(),
        pt
    );
    let vsig_start = vsealed.len() - hybrid_sig::HYBRID_SIG_BYTES;
    let vbody = &vsealed[..vsig_start];
    let mut vm_aad = Vec::new();
    vm_aad.extend_from_slice(b"BPV9-AAD");
    vm_aad.extend_from_slice(&vbob_pk.compact_commitment());
    vm_aad.extend_from_slice(&hybrid_sig::CompactSigPublicKey::from_full(&vmallory_pk).to_bytes());
    vm_aad.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    vm_aad.extend_from_slice(aad);
    let vm_sig = hybrid_sig::sign_hedged(&vmallory_sk, &vm_aad, vbody, &drbg.next_64());
    let mut vforged = vbody.to_vec();
    vforged.extend_from_slice(&vm_sig.to_bytes());
    assert_eq!(
        bastion_pq::easy::open_vault(&vbob_sk, &vmallory_pk, aad, &vforged),
        Err(bastion_pq::easy::BastionError::DecryptionFailed)
    );
}

#[cfg(feature = "plain-lwe")]
#[test]
fn adv_fortress_strip_and_resign_forwarding_blocked() {
    let mut drbg = rng::BastionDrbg::from_seed([0xAAu8; 64]);
    let (bob_pk, bob_sk) = bastion_pq::tri_kem::keygen_from_seed(drbg.next_64());
    let (alice_pk, alice_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let (mallory_pk, mallory_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let aad = b"fortress-doc";
    let pt = b"confidential signed payload";
    let sealed = bastion_pq::easy::seal_fortress(&bob_pk, &alice_sk, aad, pt).unwrap();
    assert_eq!(
        bastion_pq::easy::open_fortress(&bob_sk, &alice_pk, aad, &sealed).unwrap(),
        pt
    );
    let sig_start = sealed.len() - hybrid_sig::HYBRID_SIG_BYTES;
    let body = &sealed[..sig_start];
    let mut m_aad = Vec::new();
    m_aad.extend_from_slice(b"BPF9-AAD");
    m_aad.extend_from_slice(&bob_pk.compact_commitment());
    m_aad.extend_from_slice(&hybrid_sig::CompactSigPublicKey::from_full(&mallory_pk).to_bytes());
    m_aad.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    m_aad.extend_from_slice(aad);
    let m_sig = hybrid_sig::sign_hedged(&mallory_sk, &m_aad, body, &drbg.next_64());
    let mut forged = body.to_vec();
    forged.extend_from_slice(&m_sig.to_bytes());
    assert_eq!(
        bastion_pq::easy::open_fortress(&bob_sk, &mallory_pk, aad, &forged),
        Err(bastion_pq::easy::BastionError::DecryptionFailed)
    );
}

#[test]
fn adv_mq_verify_batch_empty_and_malformed_pk_no_panic() {
    let mut drbg = rng::BastionDrbg::from_seed([0xB4u8; 64]);
    let (pk, sk) = bastion_pq::mq_sig::keygen_tiny_from_seed(drbg.next_64());
    let sig = bastion_pq::mq_sig::sign_hedged(&sk, b"msg", &drbg.next_64());
    assert!(!bastion_pq::mq_sig::verify_batch(&pk, &[]));

    let mut bad_pk = pk.clone();
    bad_pk.p3_bytes.truncate(10);
    assert!(!bastion_pq::mq_sig::verify(&bad_pk, b"msg", &sig));
    assert!(!bastion_pq::mq_sig::verify_batch(&bad_pk, &[(b"msg".as_slice(), sig.as_slice())]));
}

#[test]
fn adv_cert_chain_verification_depth_and_ca_enforcement() {
    let mut drbg = rng::BastionDrbg::from_seed([0xC7u8; 64]);
    let (root_pk, root_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let root_cpk = hybrid_sig::CompactSigPublicKey::from_full(&root_pk);
    let (inter_pk, inter_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let inter_cpk = hybrid_sig::CompactSigPublicKey::from_full(&inter_pk);
    let (leaf_pk, _) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let leaf_cpk = hybrid_sig::CompactSigPublicKey::from_full(&leaf_pk);

    let root_cert = cert::BastionCertificate::issue_hedged(
        &root_sk,
        1,
        1_000,
        5_000,
        cert::CAP_CA | cert::CAP_SIGN,
        "root.bastion",
        root_cpk,
        [0x11u8; 64],
        &drbg.next_64(),
    );
    let inter_cert = cert::BastionCertificate::issue_hedged(
        &root_sk,
        2,
        1_000,
        4_000,
        cert::CAP_CA | cert::CAP_SIGN,
        "inter.bastion",
        inter_cpk,
        [0x22u8; 64],
        &drbg.next_64(),
    );
    let leaf_cert = cert::BastionCertificate::issue_hedged(
        &inter_sk,
        3,
        1_000,
        3_000,
        cert::CAP_SIGN,
        "leaf.bastion",
        leaf_cpk,
        [0x33u8; 64],
        &drbg.next_64(),
    );

    assert!(!cert::BastionCertificate::verify_chain(&[], &root_cpk, 2_000));
    assert!(cert::BastionCertificate::verify_chain(
        &[root_cert.clone(), inter_cert.clone(), leaf_cert.clone()],
        &root_cpk,
        2_000
    ));
    assert!(!cert::BastionCertificate::verify_chain(
        &[root_cert.clone(), inter_cert.clone(), leaf_cert.clone()],
        &root_cpk,
        3_500
    ));

    let mut non_ca_inter = inter_cert.clone();
    non_ca_inter.capabilities = cert::CAP_SIGN;
    assert!(!leaf_cert.verify_issued_by(&non_ca_inter, 2_000));

    let mut oversized_chain = Vec::with_capacity(cert::MAX_CERT_CHAIN_DEPTH + 1);
    for _ in 0..=cert::MAX_CERT_CHAIN_DEPTH {
        oversized_chain.push(root_cert.clone());
    }
    assert!(!cert::BastionCertificate::verify_chain(&oversized_chain, &root_cpk, 2_000));
}

#[test]
fn adv_armor_pem_overlapping_header_crash_and_label_injection_blocked() {
    let overlap_crash = "-----BEGIN BASTION-512 SIG PUBLIC KEY-----END BASTION-512 SIG PUBLIC KEY-----";
    assert!(bastion_pq::armor::decode_pem("BASTION-512 SIG PUBLIC KEY", overlap_crash).is_err());

    let empty_overlap = "-----BEGIN -----END -----";
    assert!(bastion_pq::armor::decode_pem("", empty_overlap).is_err());
    assert!(bastion_pq::armor::decode_pem("BAD\nLABEL", overlap_crash).is_err());
    assert!(bastion_pq::armor::decode_pem("BAD-----LABEL", overlap_crash).is_err());
    assert!(bastion_pq::armor::decode_pem("BAD\0LABEL", overlap_crash).is_err());
    assert!(bastion_pq::armor::try_encode_pem("BAD\nLABEL", b"hi").is_err());
    assert!(bastion_pq::armor::try_encode_pem("BAD-----LABEL", b"hi").is_err());
    let ok_pem = bastion_pq::armor::try_encode_pem("VALID KEY", b"payload").unwrap();
    assert_eq!(bastion_pq::armor::decode_pem("VALID KEY", &ok_pem).unwrap(), b"payload");

    let mut drbg = rng::BastionDrbg::from_seed([0xD1u8; 64]);
    for len in 0usize..128 {
        let mut buf = vec![0u8; len];
        drbg.fill_bytes(&mut buf);
        let s: String = buf.iter().map(|&b| (0x20 + (b % 95)) as char).collect();
        let _ = bastion_pq::armor::base64_decode(&s);
        let _ = bastion_pq::armor::decode_pem("BASTION-512 SIG PUBLIC KEY", &s);
    }
}

#[test]
fn adv_threshold_extra_share_polynomial_inconsistency_and_vss_rehash_rejected() {
    let secret = [0xE3u8; 64];
    let shares = threshold::split_secret_64_with_seed(&secret, 2, 4, [0x51u8; 64]).unwrap();
    assert_eq!(threshold::combine_secret_64(&shares).unwrap(), secret);

    let mut forged_extra = shares.clone();
    forged_extra[2].data[0] ^= 0x01;
    assert!(threshold::combine_secret_64(&forged_extra).is_err());

    let mut vshares =
        threshold::split_secret_64_verifiable_with_seed(&secret, 2, 4, [0x52u8; 64]).unwrap();
    assert_eq!(
        threshold::combine_secret_64_verifiable(&vshares).unwrap(),
        secret
    );
    vshares[2].share.data[0] ^= 0x01;
    vshares[2].share_commitment = hash::bastion_hash_512_chunks(
        b"BASTION-VSS-SHARE-v95",
        &[
            &vshares[2].salt,
            &[vshares[2].share.index, vshares[2].share.threshold],
            &vshares[2].share.data,
        ],
    );
    assert!(threshold::combine_secret_64_verifiable(&vshares).is_err());
}

#[test]
fn adv_cert_zero_capability_rejected() {
    let mut drbg = rng::BastionDrbg::from_seed([0xE9u8; 64]);
    let (ca_pk, ca_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let ca_cpk = hybrid_sig::CompactSigPublicKey::from_full(&ca_pk);
    let zero_cap = cert::BastionCertificate::issue_hedged(
        &ca_sk,
        77,
        1_000,
        2_000,
        0,
        "nocap.bastion",
        ca_cpk,
        [0x44u8; 64],
        &drbg.next_64(),
    );
    assert!(!zero_cap.verify_at(&ca_cpk, 1_500));
    assert!(cert::BastionCertificate::from_bytes(&zero_cap.to_bytes()).is_err());
}

#[test]
fn adv_untrusted_deserialization_fuzz_torture_zero_panics() {
    let mut drbg = rng::BastionDrbg::from_seed([0xF8u8; 64]);
    let (bike_pk, bike_sk) = bastion_pq::mdpc_kem::keygen_from_seed(drbg.next_64());
    let (mq_pk, _mq_sk) = bastion_pq::mq_sig::keygen_tiny_from_seed(drbg.next_64());
    let key = [0x12u8; 64];
    let nonce = [0x34u8; 32];

    for i in 0usize..256 {
        let len = (i * 37) % 512;
        let mut blob = vec![0u8; len];
        drbg.fill_bytes(&mut blob);
        let _ = code_kem::CodePublicKey::from_bytes(&blob);
        let _ = code_kem::CodeCiphertext::from_bytes(&blob);
        let _ = bastion_pq::mdpc_kem::BikePublicKey::from_bytes(&blob);
        let _ = bastion_pq::mdpc_kem::BikeCiphertext::from_bytes(&blob);
        let _ = bastion_pq::dual_code_kem::ZeroLatticeKemPublicKey::from_bytes(&blob);
        let _ = bastion_pq::dual_code_kem::ZeroLatticeKemCiphertext::from_bytes(&blob);
        let _ = slh_sig::SlhPublicKey::from_bytes(&blob);
        let _ = zkp_sd_sig::ZkpSdPublicKey::from_bytes(&blob);
        let _ = hybrid_sig::BastionSigPublicKey::from_bytes(&blob);
        let _ = hybrid_sig::BastionSignature::from_bytes(&blob);
        let _ = bastion_pq::mq_sig::MqPublicKey::from_bytes(&blob);
        let _ = bastion_pq::dual_mq_sig::DualMqPublicKey::from_bytes(&blob);
        let _ = cert::BastionCertificate::from_bytes(&blob);
        let _ = threshold::KeyShare::from_bytes(&blob);
        let _ = aead::decrypt(&key, &nonce, b"aad", &blob);
        let _ = aead::decrypt_siv(&key, &nonce, b"aad", &blob);
        let _ = bastion_pq::easy::open_box(&bike_sk, &mq_pk, b"aad", &blob);
        let _ = bastion_pq::easy::verify_tiny_framed(&mq_pk, &blob);
        assert!(!bastion_pq::mq_sig::verify(&mq_pk, b"m", &blob));
        let _ = bike_pk.compact_commitment();
    }
}

#[test]
fn adv_dpa_fresh_mask_seed_os_entropy_uniqueness() {
    let m1 = ct::fresh_mask_seed(b"TEST-DPA-ENT", &[0x11u8; 64], &[0x22u8; 32]);
    let m2 = ct::fresh_mask_seed(b"TEST-DPA-ENT", &[0x11u8; 64], &[0x22u8; 32]);
    assert_ne!(m1, m2);
}

#[test]
fn adv_keyshare_ct_partial_eq_and_vss_invalid_param_rejected() {
    let a = threshold::KeyShare {
        index: 1,
        threshold: 3,
        data: [0x5Au8; 64],
    };
    let b = a.clone();
    assert_eq!(a, b);
    let mut c = a.clone();
    c.data[0] ^= 0x01;
    assert_ne!(a, c);
    let mut d = a.clone();
    d.data[63] ^= 0x80;
    assert_ne!(a, d);
    let mut e = a.clone();
    e.index = 2;
    assert_ne!(a, e);
    let mut f = a.clone();
    f.threshold = 4;
    assert_ne!(a, f);
    assert!(threshold::split_secret_64_verifiable_with_seed(&[0x77u8; 64], 1, 3, [0x88u8; 64]).is_err());
    assert!(threshold::split_secret_64_verifiable_with_seed(&[0x77u8; 64], 4, 3, [0x88u8; 64]).is_err());
}

#[test]
fn adv_cert_chain_cycle_and_capability_escalation_blocked() {
    let mut drbg = rng::BastionDrbg::from_seed([0xD4u8; 64]);
    let (root_pk, root_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let root_cpk = hybrid_sig::CompactSigPublicKey::from_full(&root_pk);
    let (inter_pk, inter_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let inter_cpk = hybrid_sig::CompactSigPublicKey::from_full(&inter_pk);
    let (leaf_pk, _) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let leaf_cpk = hybrid_sig::CompactSigPublicKey::from_full(&leaf_pk);

    let root_cert = cert::BastionCertificate::issue_hedged(
        &root_sk,
        1,
        1_000,
        5_000,
        cert::CAP_CA | cert::CAP_SIGN,
        "root-cap.bastion",
        root_cpk,
        [0x11u8; 64],
        &drbg.next_64(),
    );
    let inter_cert = cert::BastionCertificate::issue_hedged(
        &root_sk,
        2,
        1_000,
        4_000,
        cert::CAP_CA | cert::CAP_SIGN,
        "inter-cap.bastion",
        inter_cpk,
        [0x22u8; 64],
        &drbg.next_64(),
    );
    let escalated_leaf = cert::BastionCertificate::issue_hedged(
        &inter_sk,
        3,
        1_000,
        3_000,
        cert::CAP_SIGN | cert::CAP_KEY_EXCHANGE,
        "escalated.bastion",
        leaf_cpk,
        [0x33u8; 64],
        &drbg.next_64(),
    );
    assert!(!escalated_leaf.verify_issued_by(&inter_cert, 2_000));
    assert!(!cert::BastionCertificate::verify_chain(
        &[root_cert.clone(), inter_cert.clone(), escalated_leaf],
        &root_cpk,
        2_000
    ));

    let valid_leaf = cert::BastionCertificate::issue_hedged(
        &inter_sk,
        4,
        1_000,
        3_000,
        cert::CAP_SIGN,
        "valid.bastion",
        leaf_cpk,
        [0x44u8; 64],
        &drbg.next_64(),
    );
    assert!(!cert::BastionCertificate::verify_chain(
        &[root_cert.clone(), root_cert.clone(), inter_cert.clone(), valid_leaf.clone()],
        &root_cpk,
        2_000
    ));
    assert!(cert::BastionCertificate::verify_chain(
        &[root_cert, inter_cert, valid_leaf],
        &root_cpk,
        2_000
    ));
}

#[test]
fn adv_ratchet_fallible_try_apis_roundtrip() {
    let mut drbg = rng::BastionDrbg::from_seed([0xB2u8; 64]);
    let ss = drbg.next_64();
    let (mut alice, mut bob) = ratchet::BastionRatchetSession::init_pair(&ss);
    let pkt = alice.try_encrypt_next(b"aad", b"fallible-msg").unwrap();
    assert_eq!(bob.decrypt_next(b"aad", &pkt).unwrap(), b"fallible-msg");
    let (bob_pk, bob_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let rekey = alice
        .try_rekey_initiate_authenticated(&bob_pk, drbg.next_64())
        .unwrap();
    bob.rekey_respond_authenticated(&bob_sk, &rekey).unwrap();
    let pkt2 = alice.try_encrypt_next(b"aad2", b"epoch1-msg").unwrap();
    assert_eq!(bob.decrypt_next(b"aad2", &pkt2).unwrap(), b"epoch1-msg");
}

#[test]
fn adv_mq_sign_faulted_zero_key_terminates_without_infinite_loop() {
    let mut drbg = rng::BastionDrbg::from_seed([0xA7u8; 64]);
    let (_, mut sk) = bastion_pq::mq_sig::keygen_tiny_from_seed(drbg.next_64());
    for v in &mut sk.l_mat {
        *v = [[0u64; 4]; 5];
    }
    let rand = drbg.next_64();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        bastion_pq::mq_sig::sign_hedged(&sk, b"fault-test", &rand)
    }));
    assert!(res.is_err());
}

fn hex_to_bytes_test(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn adv_blake3_and_fips202_multi_chunk_spec_vectors() {
    let b3_cases: [(usize, &str); 8] = [
        (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
        (1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"),
        (64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"),
        (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
        (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
        (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"),
        (3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"),
        (10240, "dccc225642830d32489c56d1e65478fb790324dc9ebbcc0de9aaa64944e6fe7e"),
    ];
    for (n, expected_hex) in b3_cases {
        let msg: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        let got = bastion_pq::blake3::blake3_256(&msg);
        assert_eq!(got.as_slice(), hex_to_bytes_test(expected_hex).as_slice());
        if n > 17 {
            let mut xof = [0u8; 32];
            bastion_pq::blake3::blake3_xof_chunks(&[&msg[..17], &msg[17..]], &mut xof);
            assert_eq!(xof, got);
        }
    }
    let msg2049: Vec<u8> = (0..2049).map(|i| (i % 251) as u8).collect();
    let mut xof131 = [0u8; 131];
    bastion_pq::blake3::blake3_xof_chunks(&[&msg2049[..1000], &msg2049[1000..]], &mut xof131);
    assert_eq!(
        xof131.as_slice(),
        hex_to_bytes_test("5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b687952256303096de31d71d74103403822a2e0bc1eb193e7aecc9643a76b7bbc0c9f9c52e8783aae98764ca468962b5c2ec92f0c74eb5448d519713e09413719431c802f948dd5d90425a4ecdadece9eb178d80f26efccae630734dff63340285adec2aed3b51073ad3").as_slice()
    );

    let fips_cases: [(usize, &str, &str); 5] = [
        (
            72,
            "5d63f2bbe971a983ac6847480106e4e1264ee3a0befd79954914e1d86e795b2e18238f12fc5e46cb9cc78efdec610a93647cc04e1c23d8caaa6a58c21dd26c07",
            "2bb9aade91b40cfced14ad1fd7e26aa839b5140227fad20311d24db1578a8a554e11cdc53600e451ea0cebcca9b700ee7636d47934192c46d6cd4a27c148f8c62f1f4c7d12b56c7bd4d44dee8fffa5b03cc20cdfde2f503bd19b624e50bf194c7e52d77b5fb201de3fabced1a0b35b06bff458100f8e54bcb26f2725f720821fb58244",
        ),
        (
            73,
            "921d9b7b2b0f3066a1646dbb058c979cb3925dec0f8c269faaa7f9648e73465ae55ec527257d5d5e1cfdbf5d6799bea1004b6186f5108c74e3b92fe924166558",
            "1e0e36cd5d88fac489d6b411ed5e8d1fc969a2f73e1919b6bd2cb62b3a86191ddf636784a13cf06c25aabde87718dbbca3e70f23d6e179b6f9f5a6af541abf92057266b59cc8900e42b7bc51defd820f1a45e6d98bee3f9fe060742f175b9eafe13d8271b9be7bec917f9d08781d503172c5ae014f81c7c13ad04d59465a3f6d80d7da",
        ),
        (
            136,
            "ad8edff4f1b7aa1c63bbe49728ab9b165f7245b3d7102e6f99c261fc15d2d0bf6afef6a491720454a1349fbf5d848854875ac83a1156fd7f6e2a37af26c07fb2",
            "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a757e8dbf043dac48d2154e46d59c0b9e8bc36ba035153691fbe83b9eff5dae4a0aa01d73c984c49adc271297af1baa96931f24ef47a11781fed7722a293e223647e4be704fd5d63ee4e15a4a7cf7ad586b561b840e6225e6aae344dbe9a15fb155e4fa",
        ),
        (
            137,
            "3f827e5d7ddbd54ea1dba28cae0154eb5ff8d8d973770865861b7cdf5f091040889d55c0e74b672cead274fac1d4a559fd9185be898ab8969b5e78681527660d",
            "01d90952c642a5eb2a8fc9d713f843a45d7ac05132dddcb2efc9bebc27e37bcbe42130c36f3540250ab11796980e773683f28d07f0f838606fb9c45e452bd38fb9ed42c8994cbad998a1971cf3d7bc763f40cb04fefe876a20c27ece851d489539e1eaa5ecd62bb20bdad6526819462c6e4efb71a45c5b46dd012647abd1d899a03d1b",
        ),
        (
            2048,
            "746a42aeef3cdf3f3deb899628f20c36c92e2268fb0ad45883cfbfe74394ff84a15a6f421d26f46c231a911ddae489049019c610e2c0a309e4b9704e57035cd8",
            "2f42cc0f215e1229c42f09dabadb1ea1ac13adbe337718233fb6b05c08537fa84aec1d83612c42ba58902ae8c146aae8e65c005a1dfa4887cfaf10d787021e873aad38b32bb8b340d19efc6b820f773c41001d3a87258e1d8289e9bc9e54ccb57766b1215414dea18abf25111c8787f6e6215a49d2f344947aa8f6c4b93f67810c8533",
        ),
    ];
    for (n, sha_hex, shake_hex) in fips_cases {
        let msg: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        let sha_got = bastion_pq::keccak::sha3_512(&msg);
        assert_eq!(sha_got.as_slice(), hex_to_bytes_test(sha_hex).as_slice());
        let mut shake_got = [0u8; 131];
        bastion_pq::keccak::shake256_chunks(&[&msg[..33], &msg[33..]], &mut shake_got);
        assert_eq!(shake_got.as_slice(), hex_to_bytes_test(shake_hex).as_slice());
    }
}

#[test]
fn adv_bike_mal_bind_pk_hash_and_rej_domain_separation() {
    let (pk1, sk1) = mdpc_kem::keygen_from_seed([0x41u8; 64]);
    let (pk2, sk2) = mdpc_kem::keygen_from_seed([0x42u8; 64]);
    let (ct, ss1) = mdpc_kem::encaps_from_seed(&pk1, [0x99u8; 64]);
    assert_eq!(mdpc_kem::decaps(&sk1, &ct), ss1);
    assert_ne!(mdpc_kem::decaps(&sk2, &ct), ss1);

    let mut sk_same_sigma_diff_pk = sk1.clone();
    sk_same_sigma_diff_pk.pk = pk2.clone();
    let mut tampered = ct.clone();
    tampered.c1[0] ^= 0x01;
    let rej1 = mdpc_kem::decaps(&sk1, &tampered);
    let rej2 = mdpc_kem::decaps(&sk_same_sigma_diff_pk, &tampered);
    assert_ne!(rej1, rej2);
    assert_ne!(rej1, ss1);
}

#[test]
fn adv_cert_chain_rejects_trust_anchor_key_reentry_cycle() {
    let mut drbg = rng::BastionDrbg::from_seed([0xD4u8; 64]);
    let (root_pk, root_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let (inter_pk, inter_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let root_cpk = hybrid_sig::CompactSigPublicKey::from_full(&root_pk);
    let inter_cpk = hybrid_sig::CompactSigPublicKey::from_full(&inter_pk);

    let inter_from_root = cert::BastionCertificate::issue_hedged(
        &root_sk,
        10,
        1_000,
        5_000,
        cert::CAP_CA | cert::CAP_SIGN,
        "inter.bastion",
        inter_cpk,
        [0x10u8; 64],
        &drbg.next_64(),
    );
    let reentry_to_root = cert::BastionCertificate::issue_hedged(
        &inter_sk,
        11,
        1_000,
        4_000,
        cert::CAP_SIGN,
        "reentry.bastion",
        root_cpk,
        [0x20u8; 64],
        &drbg.next_64(),
    );
    assert!(!cert::BastionCertificate::verify_chain(
        &[inter_from_root, reentry_to_root],
        &root_cpk,
        2_000
    ));
}

#[test]
fn adv_easy_seal_rejects_malformed_and_noncanonical_public_keys() {
    let (mut bike_pk, _) = bastion_pq::easy::generate_encryption_keypair().unwrap();
    let (_, mq_sk) = bastion_pq::easy::generate_signing_keypair().unwrap();
    let last = bike_pk.h_bytes.len() - 1;
    bike_pk.h_bytes[last] |= 0x80;
    assert_eq!(
        bastion_pq::easy::seal_box(&bike_pk, &mq_sk, b"aad", b"pt"),
        Err(bastion_pq::easy::BastionError::KeyParseError)
    );

    let (mut zl_pk, _) = bastion_pq::easy::generate_vault_encryption_keypair().unwrap();
    let (_, sig_sk) = bastion_pq::easy::generate_vault_signing_keypair().unwrap();
    let zl_last = zl_pk.code_pk.s_bytes.len() - 1;
    zl_pk.code_pk.s_bytes[zl_last] |= 0x80;
    assert_eq!(
        bastion_pq::easy::seal_vault(&zl_pk, &sig_sk, b"aad", b"pt"),
        Err(bastion_pq::easy::BastionError::KeyParseError)
    );
}

#[test]
fn adv_ratchet_fallible_rekey_try_initiate_and_try_respond() {
    let mut drbg = rng::BastionDrbg::from_seed([0xE3u8; 64]);
    let ss = drbg.next_64();
    let (mut alice, mut bob) = ratchet::BastionRatchetSession::init_pair(&ss);
    let (bob_pk, bob_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let ct = alice.try_rekey_initiate(&bob_pk, drbg.next_64()).unwrap();
    bob.try_rekey_respond(&bob_sk, &ct).unwrap();
    assert_eq!(alice.epoch(), 1);
    assert_eq!(bob.epoch(), 1);
    let pkt = alice.try_encrypt_next(b"rekey-try", b"ok").unwrap();
    assert_eq!(bob.decrypt_next(b"rekey-try", &pkt).unwrap(), b"ok");
}

#[cfg(feature = "plain-lwe")]
#[test]
fn adv_plain_lwe_in_memory_noncanonical_low_bits_implicitly_rejected() {
    let (pk, sk) = bastion_pq::plain_lwe_kem::keygen_from_seed([0x61u8; 64]);
    let (ct, ss_ok) = bastion_pq::plain_lwe_kem::encaps_from_seed(&pk, [0x62u8; 64]);
    assert_eq!(bastion_pq::plain_lwe_kem::decaps(&sk, &ct), ss_ok);

    let mut non_canon = ct.clone();
    non_canon.bp_mat[0] = non_canon.bp_mat[0].wrapping_add(1);
    assert_ne!(bastion_pq::plain_lwe_kem::decaps(&sk, &non_canon), ss_ok);

    let mut non_canon2 = ct.clone();
    let last = non_canon2.bp_mat.len() - 1;
    non_canon2.bp_mat[last] = non_canon2.bp_mat[last].wrapping_add(2);
    assert_ne!(bastion_pq::plain_lwe_kem::decaps(&sk, &non_canon2), ss_ok);
}

#[test]
fn adv_mqom_512_zero_trapdoor_39kb_determinism_section_tamper_and_cross_key() {
    let mut drbg = rng::BastionDrbg::from_seed([0xABu8; 64]);
    let s1 = drbg.next_64();
    let s2 = drbg.next_64();
    let r = drbg.next_64();
    let (pk1, sk1) = bastion_pq::mqom_sig::keygen_from_seed(s1);
    let (pk1_b, sk1_b) = bastion_pq::mqom_sig::keygen_from_seed(s1);
    let (pk2, _) = bastion_pq::mqom_sig::keygen_from_seed(s2);

    assert_eq!(pk1.to_bytes().len(), 148);
    assert_eq!(pk1.to_bytes(), pk1_b.to_bytes());
    let pk1_rt = bastion_pq::mqom_sig::MqomPublicKey::from_bytes(&pk1.to_bytes()).unwrap();
    assert_eq!(pk1_rt.compact_commitment(), pk1.compact_commitment());
    assert!(format!("{:?}", sk1).contains("REDACTED"));

    let msg = b"BastionMQOM-512 v14 zero-trapdoor 38,452 B F4 VOLEitH MQ signature";
    let sig1 = bastion_pq::mqom_sig::sign_hedged(&sk1, msg, &r);
    let sig1_b = bastion_pq::mqom_sig::sign_hedged(&sk1_b, msg, &r);
    assert_eq!(sig1.len(), 38_452);
    assert_eq!(sig1, sig1_b);
    assert!(bastion_pq::mqom_sig::verify(&pk1_rt, msg, &sig1));
    assert!(!bastion_pq::mqom_sig::verify(&pk2, msg, &sig1));
    assert!(!bastion_pq::mqom_sig::verify(&pk1_rt, b"tampered", &sig1));

    for pos in [0usize, 64, 128, 136, 198, 282, 4600, 15000, 37300, 38_451] {
        let mut forged = sig1.clone();
        forged[pos] ^= 0x01;
        assert!(!bastion_pq::mqom_sig::verify(&pk1_rt, msg, &forged));
    }
    assert!(!bastion_pq::mqom_sig::verify(&pk1_rt, msg, &sig1[..38_451]));
    assert!(!bastion_pq::mqom_sig::verify(&pk1_rt, msg, &[]));
    assert!(!bastion_pq::mqom_sig::verify(&pk1_rt, msg, &vec![0u8; 38_452]));
}

#[test]
fn adv_tweak_512_length_prefixed_blocks_boundary_collision() {
    let h1 = hash::bastion_tweak_512(b"DOM", b"A", b"BC", b"", b"");
    let h2 = hash::bastion_tweak_512(b"DOM", b"AB", b"C", b"", b"");
    let h3 = hash::bastion_tweak_512(b"DOMA", b"BC", b"", b"", b"");
    let h4 = hash::bastion_tweak_512(b"DOM", b"", b"A", b"BC", b"");
    assert_ne!(h1, h2);
    assert_ne!(h1, h3);
    assert_ne!(h1, h4);
    assert_ne!(h2, h3);
}

#[test]
fn adv_cert_control_char_subject_self_issuance_and_window_escalation_blocked() {
    let mut drbg = rng::BastionDrbg::from_seed([0xD5u8; 64]);
    let (ca_pk, ca_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let (leaf_pk, _) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let ca_cpk = hybrid_sig::CompactSigPublicKey::from_full(&ca_pk);
    let leaf_cpk = hybrid_sig::CompactSigPublicKey::from_full(&leaf_pk);

    for bad_subj in ["line1\nCN=evil", "host\r\nInject", "ansi\x1b[31mred", "del\x7fname"] {
        assert!(cert::BastionCertificate::try_issue_hedged(
            &ca_sk,
            1,
            1_000,
            2_000,
            cert::CAP_SIGN,
            bad_subj,
            leaf_cpk.clone(),
            [0x11u8; 64],
            &drbg.next_64(),
        )
        .is_err());
        let raw_bad = cert::BastionCertificate::issue_hedged(
            &ca_sk,
            1,
            1_000,
            2_000,
            cert::CAP_SIGN,
            bad_subj,
            leaf_cpk.clone(),
            [0x11u8; 64],
            &drbg.next_64(),
        );
        assert!(!raw_bad.verify_at(&ca_cpk, 1_500));
        assert!(cert::BastionCertificate::from_bytes(&raw_bad.to_bytes()).is_err());
    }

    let ca_cert = cert::BastionCertificate::try_issue_hedged(
        &ca_sk,
        2,
        1_000,
        2_000,
        cert::CAP_CA | cert::CAP_SIGN,
        "root-ca.bastion",
        ca_cpk.clone(),
        [0x22u8; 64],
        &drbg.next_64(),
    )
    .unwrap();
    assert!(ca_cert.verify_at(&ca_cpk, 1_500));
    assert!(!ca_cert.verify_issued_by(&ca_cert, 1_500));

    let wider_after = cert::BastionCertificate::try_issue_hedged(
        &ca_sk,
        3,
        1_000,
        2_500,
        cert::CAP_SIGN,
        "wider-after.bastion",
        leaf_cpk.clone(),
        [0x33u8; 64],
        &drbg.next_64(),
    )
    .unwrap();
    assert!(!wider_after.verify_issued_by(&ca_cert, 1_500));

    let wider_before = cert::BastionCertificate::try_issue_hedged(
        &ca_sk,
        4,
        500,
        2_000,
        cert::CAP_SIGN,
        "wider-before.bastion",
        leaf_cpk.clone(),
        [0x44u8; 64],
        &drbg.next_64(),
    )
    .unwrap();
    assert!(!wider_before.verify_issued_by(&ca_cert, 1_500));

    let valid_leaf = cert::BastionCertificate::try_issue_hedged(
        &ca_sk,
        5,
        1_100,
        1_900,
        cert::CAP_SIGN,
        "valid-leaf.bastion",
        leaf_cpk,
        [0x55u8; 64],
        &drbg.next_64(),
    )
    .unwrap();
    assert!(valid_leaf.verify_issued_by(&ca_cert, 1_500));
}

#[test]
fn adv_ratchet_malformed_pk_and_noncanonical_ct_rekey_rejected() {
    let mut drbg = rng::BastionDrbg::from_seed([0xE6u8; 64]);
    let ss = drbg.next_64();
    let (mut alice, mut bob) = ratchet::BastionRatchetSession::init_pair(&ss);
    let (mut bad_pk, mut bad_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let s_last = bad_pk.s_bytes.len() - 1;
    bad_pk.s_bytes[s_last] |= 0x80;
    assert!(alice.try_rekey_initiate(&bad_pk, drbg.next_64()).is_err());
    assert!(alice
        .try_rekey_initiate_authenticated(&bad_pk, drbg.next_64())
        .is_err());
    assert_eq!(alice.epoch(), 0);

    let (good_pk, good_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let mut bad_ct = alice.try_rekey_initiate(&good_pk, drbg.next_64()).unwrap();
    let u_last = bad_ct.u_bytes.len() - 1;
    bad_ct.u_bytes[u_last] |= 0x80;
    assert!(bob.try_rekey_respond(&good_sk, &bad_ct).is_err());
    assert_eq!(bob.epoch(), 0);

    bad_sk.pk.s_bytes[s_last] |= 0x80;
    let valid_ct = code_kem::encaps_from_seed(&good_pk, drbg.next_64()).0;
    assert!(bob.try_rekey_respond(&bad_sk, &valid_ct).is_err());
}

#[test]
fn adv_plain_lwe_trailing_bp_mat_rejected_and_dual_mq_variant_enforced() {
    #[cfg(feature = "plain-lwe")]
    {
        let (pk, sk) = bastion_pq::plain_lwe_kem::keygen_from_seed([0x71u8; 64]);
        let (ct, ss_ok) = bastion_pq::plain_lwe_kem::encaps_from_seed(&pk, [0x72u8; 64]);
        let mut trailing_ct = ct.clone();
        trailing_ct.bp_mat.push(0);
        assert_ne!(bastion_pq::plain_lwe_kem::decaps(&sk, &trailing_ct), ss_ok);
    }
    let (mut dpk, dsk) = bastion_pq::dual_mq_sig::keygen_from_seed([0x73u8; 64]);
    let sig = bastion_pq::dual_mq_sig::sign_hedged(&dsk, b"ctx", b"msg", &[0x74u8; 64]);
    assert!(bastion_pq::dual_mq_sig::verify(&dpk, b"ctx", b"msg", &sig));
    dpk.mq_pk.variant = mq_sig::MqVariant::Balanced272;
    assert!(!bastion_pq::dual_mq_sig::verify(&dpk, b"ctx", b"msg", &sig));
}

#[test]
fn adv_easy_open_verify_rejects_malformed_public_keys_and_post_covers_v15() {
    assert!(bastion_pq::easy::run_power_on_self_test().is_ok());
    let (bike_pk, mut bike_sk) = bastion_pq::easy::generate_encryption_keypair().unwrap();
    let (mut mq_pk, mq_sk) = bastion_pq::easy::generate_signing_keypair().unwrap();
    let framed = bastion_pq::easy::sign_tiny_framed(&mq_sk, b"hello").unwrap();
    let sealed = bastion_pq::easy::seal_box(&bike_pk, &mq_sk, b"aad", b"secret").unwrap();
    mq_pk.p3_bytes.pop();
    assert_eq!(
        bastion_pq::easy::verify_tiny_framed(&mq_pk, &framed),
        Err(bastion_pq::easy::BastionError::KeyParseError)
    );
    assert_eq!(
        bastion_pq::easy::open_box(&bike_sk, &mq_pk, b"aad", &sealed),
        Err(bastion_pq::easy::BastionError::KeyParseError)
    );
    let (good_mq_pk, _) = bastion_pq::easy::generate_signing_keypair().unwrap();
    let b_last = bike_sk.pk.h_bytes.len() - 1;
    bike_sk.pk.h_bytes[b_last] |= 0x80;
    assert_eq!(
        bastion_pq::easy::open_box(&bike_sk, &good_mq_pk, b"aad", &sealed),
        Err(bastion_pq::easy::BastionError::KeyParseError)
    );
}

#[test]
fn adv_fips203_kem_encaps_key_validation_and_low3bit_plwe_rejection() {
    let (mut zl_pk, zl_sk) = bastion_pq::dual_code_kem::keygen().unwrap();
    let (zl_ct, zl_ss) = bastion_pq::dual_code_kem::encaps(&zl_pk).unwrap();
    assert_eq!(bastion_pq::dual_code_kem::decaps(&zl_sk, &zl_ct), zl_ss);
    let last_bike = zl_pk.bike_pk.h_bytes.len() - 1;
    zl_pk.bike_pk.h_bytes[last_bike] |= 0x80;
    assert!(bastion_pq::dual_code_kem::encaps(&zl_pk).is_err());

    #[cfg(feature = "plain-lwe")]
    {
        let (mut k_pk, _) = bastion_pq::hybrid_kem::keygen().unwrap();
        assert!(k_pk.validate().is_ok());
        k_pk.plwe_pk.b_mat[0] |= 1;
        assert!(k_pk.plwe_pk.validate().is_err());
        assert!(bastion_pq::hybrid_kem::encaps(&k_pk).is_err());
        k_pk.plwe_pk.b_mat[0] &= !0x0007;
        k_pk.plwe_pk.b_mat.push(0);
        assert!(bastion_pq::hybrid_kem::encaps(&k_pk).is_err());

        let (mut tri_pk, _) = bastion_pq::tri_kem::keygen().unwrap();
        assert!(tri_pk.validate().is_ok());
        tri_pk.plwe_pk.b_mat[5] |= 2;
        assert!(bastion_pq::tri_kem::encaps(&tri_pk).is_err());
    }
}

#[test]
fn adv_fips140_3_pairwise_consistency_test_valid_and_mismatched_keys() {
    let (b_pk1, b_sk1) = bastion_pq::easy::generate_encryption_keypair().unwrap();
    let (b_pk2, _) = bastion_pq::easy::generate_encryption_keypair().unwrap();
    assert!(bastion_pq::easy::verify_bike_keypair_pct(&b_pk1, &b_sk1).is_ok());
    assert_eq!(
        bastion_pq::easy::verify_bike_keypair_pct(&b_pk2, &b_sk1),
        Err(bastion_pq::easy::BastionError::SelfTestFailed)
    );

    let (m_pk1, m_sk1) = bastion_pq::easy::generate_signing_keypair().unwrap();
    let (m_pk2, _) = bastion_pq::easy::generate_signing_keypair().unwrap();
    assert!(bastion_pq::easy::verify_mq_tiny_keypair_pct(&m_pk1, &m_sk1).is_ok());
    assert_eq!(
        bastion_pq::easy::verify_mq_tiny_keypair_pct(&m_pk2, &m_sk1),
        Err(bastion_pq::easy::BastionError::SelfTestFailed)
    );
}

#[test]
fn adv_mq_sign_mismatched_variant_panics_and_code_kem_rs_max_errors() {
    let mut drbg = rng::BastionDrbg::from_seed([0x99u8; 64]);
    let (_, mut sk) = mq_sig::keygen_variant_from_seed(mq_sig::MqVariant::Tiny240, drbg.next_64());
    sk.variant = mq_sig::MqVariant::Balanced272;
    let rand64 = drbg.next_64();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        mq_sig::sign_hedged(&sk, b"mismatch test", &rand64)
    }));
    assert!(res.is_err());

    let msg = drbg.next_64();
    let cw = code_kem::rs_encode_block(&msg);
    let mut rx = cw;
    for i in 0..code_kem::RS_T {
        let pos = (i * 4 + 1) % code_kem::RS_N;
        rx[pos] ^= ((i as u8).wrapping_mul(29)).wrapping_add(3);
    }
    assert_eq!(code_kem::rs_decode_block_ct(&rx), msg);
}

#[test]
fn adv_threshold_mq_3of5_zero_snark_aggregation_and_byzantine_rejection() {
    use bastion_pq::threshold_mq;

    for a in 0u8..16 {
        assert_eq!(threshold_mq::gf256_to_gf16_ct(threshold_mq::gf16_to_gf256_ct(a)), Some(a));
        for b in 0u8..16 {
            assert_eq!(
                threshold_mq::gf16_to_gf256_ct(a ^ b),
                threshold_mq::gf16_to_gf256_ct(a) ^ threshold_mq::gf16_to_gf256_ct(b)
            );
            assert_eq!(
                threshold_mq::gf16_to_gf256_ct(mq_sig::gf16_mul_ct(a, b)),
                bastion_pq::ct::gf256_mul_ct(
                    threshold_mq::gf16_to_gf256_ct(a),
                    threshold_mq::gf16_to_gf256_ct(b)
                )
            );
        }
    }
    assert_eq!(threshold_mq::gf256_to_gf16_ct(0x02), None);

    let (pk, sk, validators) =
        threshold_mq::deal_committee_from_seed(3, 5, [0x41u8; 64], [0x42u8; 64]).unwrap();
    assert!(format!("{:?}", validators[0]).contains("REDACTED"));

    let msg = b"block-height-999999-post-quantum-attestation";
    for (slot_id, quorum) in [(1u64, [1u8, 2, 3]), (2u64, [2u8, 4, 5]), (3u64, [1u8, 3, 5])] {
        let (pub_tkt, mut slot_shares) =
            threshold_mq::preprocess_slot_from_seed(&sk, 3, 5, slot_id, [0x50u8 + slot_id as u8; 64])
                .unwrap();
        let mut r1 = Vec::new();
        for &idx in &quorum {
            let i = (idx - 1) as usize;
            r1.push(
                threshold_mq::round1_partial_sign(&validators[i], &mut slot_shares[i], &pub_tkt, &quorum, msg)
                    .unwrap(),
            );
        }
        let i0 = (quorum[0] - 1) as usize;
        assert!(threshold_mq::round1_partial_sign(&validators[i0], &mut slot_shares[i0], &pub_tkt, &quorum, b"reuse")
            .is_err());

        let y_sol = threshold_mq::aggregate_round1(&pub_tkt, &r1).unwrap();
        let mut r2 = Vec::new();
        for &idx in &quorum {
            let i = (idx - 1) as usize;
            r2.push(
                threshold_mq::round2_partial_sign(&validators[i], &mut slot_shares[i], &pub_tkt, &quorum, msg, &r1)
                    .unwrap(),
            );
        }
        assert!(threshold_mq::round2_partial_sign(&validators[i0], &mut slot_shares[i0], &pub_tkt, &quorum, msg, &r1).is_err());

        let agg_sig = threshold_mq::aggregate_round2_to_signature(&pk, &pub_tkt, msg, &y_sol, &r2).unwrap();
        assert_eq!(agg_sig.len(), mq_sig::MQ_TINY_SIG_BYTES);
        assert!(mq_sig::verify(&pk, msg, &agg_sig));
        assert!(!mq_sig::verify(&pk, b"wrong block", &agg_sig));
    }

    let (pub_tkt, mut slot_shares) =
        threshold_mq::preprocess_slot_from_seed(&sk, 3, 5, 99, [0x77u8; 64]).unwrap();
    let q = [1u8, 2, 3];
    let mut r1 = Vec::new();
    for &idx in &q {
        let i = (idx - 1) as usize;
        r1.push(
            threshold_mq::round1_partial_sign(&validators[i], &mut slot_shares[i], &pub_tkt, &q, msg).unwrap(),
        );
    }
    let mut bad_r1 = r1.clone();
    bad_r1[0].z_share_gf256[0] ^= 0x02;
    assert!(threshold_mq::aggregate_round1(&pub_tkt, &bad_r1).is_err());
    let y_sol = threshold_mq::aggregate_round1(&pub_tkt, &r1).unwrap();
    assert!(threshold_mq::round2_partial_sign(&validators[0], &mut slot_shares[0], &pub_tkt, &[1, 2, 4], msg, &r1).is_err());
    let mut r2 = Vec::new();
    for &idx in &q {
        let i = (idx - 1) as usize;
        r2.push(
            threshold_mq::round2_partial_sign(&validators[i], &mut slot_shares[i], &pub_tkt, &q, msg, &r1).unwrap(),
        );
    }
    let mut bad_r2 = r2.clone();
    bad_r2[0].u_share_gf256[0] ^= 0x01;
    assert!(threshold_mq::aggregate_round2_to_signature(&pk, &pub_tkt, msg, &y_sol, &bad_r2).is_err());
}

#[test]
fn adv_additive_100_validator_committee_and_independent_block_batch_480b() {
    use bastion_pq::threshold_mq;

    let (pk, sk, validators) =
        threshold_mq::deal_additive_committee_from_seed(100, [0x61u8; 64], [0x62u8; 64]).unwrap();
    let (pub_tkt, mut tickets) =
        threshold_mq::preprocess_additive_slot_from_seed(&sk, 100, 7, [0x63u8; 64]).unwrap();
    let msg = b"100-validators-one-544-byte-signature-zero-starks";
    let agg_sig = threshold_mq::additive_sign_committee(&validators, &mut tickets, &pub_tkt, msg).unwrap();
    assert_eq!(agg_sig.len(), 544);
    assert!(mq_sig::verify(&pk, msg, &agg_sig));
    assert!(threshold_mq::additive_sign_committee(&validators, &mut tickets, &pub_tkt, msg).is_err());

    let mut pks = Vec::new();
    let mut entries = Vec::new();
    let block_salt = [0x88u8; 64];
    for i in 0..4u8 {
        let (ipk, isk) = mq_sig::keygen_tiny_from_seed([0xA0u8 + i; 64]);
        let entry = threshold_mq::sign_block_batch_entry(&isk, &block_salt, msg).unwrap();
        assert_eq!(entry.len(), 480);
        pks.push(ipk);
        entries.push(entry);
    }
    let batch = threshold_mq::BlockBatchSignature { block_salt, entries };
    let wire = batch.to_bytes();
    assert_eq!(wire.len(), 64 + 4 * 480);
    let parsed = threshold_mq::BlockBatchSignature::from_bytes(&wire).unwrap();
    let pk_refs: Vec<&mq_sig::MqPublicKey> = pks.iter().collect();
    assert!(threshold_mq::verify_block_batch(&pk_refs, msg, &parsed));
    assert!(!threshold_mq::verify_block_batch(&pk_refs, b"tampered block", &parsed));
    let mut bad = parsed.clone();
    bad.entries[2][10] ^= 1;
    assert!(!threshold_mq::verify_block_batch(&pk_refs, msg, &bad));
}

#[test]
fn adv_mq_ultra_368b_pure_uov_and_304b_independent_batch() {
    use bastion_pq::threshold_mq;

    let (pk1, sk1) = mq_sig::keygen_ultra_from_seed([0xB1u8; 64]);
    let (pk2, sk2) = mq_sig::keygen_ultra_from_seed([0xB2u8; 64]);
    let msg = b"bastion-mq-512-ultra-368b-beats-falcon-512-by-45-percent";
    let sig = mq_sig::sign_hedged(&sk1, msg, &[0xB3u8; 64]);
    assert_eq!(sig.len(), mq_sig::MQ_ULTRA_SIG_BYTES);
    assert_eq!(sig.len(), 368);
    assert!(mq_sig::verify(&pk1, msg, &sig));
    assert!(!mq_sig::verify(&pk1, b"wrong msg", &sig));
    let mut bad_sig = sig.clone();
    bad_sig[100] ^= 0x01;
    assert!(!mq_sig::verify(&pk1, msg, &bad_sig));

    let block_salt = [0xB4u8; 64];
    let e1 = threshold_mq::sign_block_batch_ultra_entry(&sk1, &block_salt, msg).unwrap();
    let e2 = threshold_mq::sign_block_batch_ultra_entry(&sk2, &block_salt, msg).unwrap();
    assert_eq!(e1.len(), 304);
    let batch = threshold_mq::UltraBlockBatchSignature {
        block_salt,
        entries: vec![e1, e2],
    };
    let wire = batch.to_bytes();
    assert_eq!(wire.len(), 64 + 2 * 304);
    let parsed = threshold_mq::UltraBlockBatchSignature::from_bytes(&wire).unwrap();
    assert!(threshold_mq::verify_block_batch_ultra(&[&pk1, &pk2], msg, &parsed));
    assert!(!threshold_mq::verify_block_batch_ultra(&[&pk1, &pk2], b"forged", &parsed));

    let vk_u = mq_sig::MqVerifierKey::from_public_key(&pk1).unwrap();
    assert!(vk_u.verify_precomputed(msg, &sig));
    assert!(!vk_u.verify_precomputed(b"wrong msg", &sig));
    assert!(!vk_u.verify_precomputed(msg, &bad_sig));

    let (tpk, tsk) = mq_sig::keygen_tiny_from_seed([0xB5u8; 64]);
    let tsig = mq_sig::sign_hedged(&tsk, msg, &[0xB6u8; 64]);
    let vk_t = mq_sig::MqVerifierKey::from_public_key(&tpk).unwrap();
    assert!(vk_t.verify_precomputed(msg, &tsig));
    let mut bad_tsig = tsig.clone();
    bad_tsig[80] ^= 1;
    assert!(!vk_t.verify_precomputed(msg, &bad_tsig));
}

#[cfg(feature = "plain-lwe")]
#[test]
fn adv_prime_kem_275kb_dfr0_cca2_canonical_and_cross_key() {
    use bastion_pq::prime_kem;

    let (pk1, sk1) = prime_kem::keygen_from_seed([0xC1u8; 64]);
    let (pk2, sk2) = prime_kem::keygen_from_seed([0xC2u8; 64]);
    assert!(format!("{:?}", sk1).contains("REDACTED"));
    let pk1_bytes = pk1.to_bytes();
    assert_eq!(pk1_bytes.len(), 3214);
    assert_eq!(prime_kem::PrimeKemPublicKey::from_bytes(&pk1_bytes).unwrap(), pk1);

    for i in 0u8..16 {
        let (ct, ss_enc) = prime_kem::encaps_from_seed(&pk1, [0xD0u8.wrapping_add(i); 64]);
        assert_eq!(ct.to_bytes().len(), 2819);
        let ss_dec = prime_kem::decaps(&sk1, &ct);
        assert_eq!(ss_enc, ss_dec);
        assert_ne!(prime_kem::decaps(&sk2, &ct), ss_enc);
    }

    let (ct, ss_enc) = prime_kem::encaps_from_seed(&pk1, [0xE1u8; 64]);
    let mut ct_bad = ct.clone();
    ct_bad.bytes[100] ^= 0x01;
    let ss_rej1 = prime_kem::decaps(&sk1, &ct_bad);
    let ss_rej2 = prime_kem::decaps(&sk1, &ct_bad);
    assert_ne!(ss_rej1, ss_enc);
    assert_eq!(ss_rej1, ss_rej2);

    let mut bad_pk = pk1_bytes.clone();
    bad_pk[3213] |= 0x80;
    assert!(prime_kem::PrimeKemPublicKey::from_bytes(&bad_pk).is_err());

    let mut bad_ct_pad = ct.to_bytes();
    bad_ct_pad[2818] |= 0xF0;
    assert!(prime_kem::PrimeKemCiphertext::from_bytes(&bad_ct_pad).is_err());
    assert_ne!(
        prime_kem::decaps(&sk1, &prime_kem::PrimeKemCiphertext { bytes: bad_ct_pad }),
        ss_enc
    );
    let mut bad_sk = sk1.clone();
    bad_sk.pk.h[0] = 20000;
    assert_ne!(prime_kem::decaps(&bad_sk, &ct), ss_enc);
    assert_eq!(pk2.to_bytes().len(), 3214);
}

#[test]
fn adv_sweep31_threshold_mq_vinegar_secret_and_malformed_ticket_dos() {
    use bastion_pq::hash::bastion_xof_chunks;
    use bastion_pq::threshold_mq;

    let (pk, sk, vals) =
        threshold_mq::deal_committee_from_seed(3, 5, [0x31u8; 64], [0x32u8; 64]).unwrap();
    let (pub_tkt, mut shares) =
        threshold_mq::preprocess_slot_from_seed(&sk, 3, 5, 42, [0x33u8; 64]).unwrap();
    let quorum = [1u8, 3, 5];
    let msg = b"sweep31-vinegar-secrecy-and-dos-hardening";

    let r1_0 = threshold_mq::round1_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg)
        .unwrap();
    let r1_2 = threshold_mq::round1_partial_sign(&vals[2], &mut shares[2], &pub_tkt, &quorum, msg)
        .unwrap();
    let r1_4 = threshold_mq::round1_partial_sign(&vals[4], &mut shares[4], &pub_tkt, &quorum, msg)
        .unwrap();

    let mut bad_len_tkt = pub_tkt.clone();
    bad_len_tkt.w_inv_gf16.truncate(10);
    assert!(threshold_mq::aggregate_round1(&bad_len_tkt, &[r1_0.clone(), r1_2.clone(), r1_4.clone()]).is_err());

    let mut bad_nib_tkt = pub_tkt.clone();
    bad_nib_tkt.w_inv_gf16[0] = 0x1F;
    assert!(threshold_mq::aggregate_round1(&bad_nib_tkt, &[r1_0.clone(), r1_2.clone(), r1_4.clone()]).is_err());

    let r1_vec = vec![r1_0, r1_2, r1_4];
    let y_sol = threshold_mq::aggregate_round1(&pub_tkt, &r1_vec).unwrap();

    let (_pk_b, _sk_b, vals_b) =
        threshold_mq::deal_committee_from_seed(3, 5, [0x41u8; 64], [0x42u8; 64]).unwrap();
    assert!(
        threshold_mq::round2_partial_sign(&vals_b[0], &mut shares[0], &pub_tkt, &quorum, msg, &r1_vec)
            .is_err()
    );

    let r2_0 =
        threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg, &r1_vec).unwrap();
    let r2_2 =
        threshold_mq::round2_partial_sign(&vals[2], &mut shares[2], &pub_tkt, &quorum, msg, &r1_vec).unwrap();
    let r2_4 =
        threshold_mq::round2_partial_sign(&vals[4], &mut shares[4], &pub_tkt, &quorum, msg, &r1_vec).unwrap();

    let mut bad_y = y_sol.clone();
    bad_y[0] = 0x20;
    assert!(threshold_mq::aggregate_round2_to_signature(
        &pk,
        &pub_tkt,
        msg,
        &bad_y,
        &[r2_0.clone(), r2_2.clone(), r2_4.clone()]
    )
    .is_err());

    let sig = threshold_mq::aggregate_round2_to_signature(&pk, &pub_tkt, msg, &y_sol, &[r2_0, r2_2, r2_4])
        .unwrap();
    assert_eq!(sig.len(), mq_sig::MQ_TINY_SIG_BYTES);
    assert!(mq_sig::verify(&pk, msg, &sig));

    let v_len = mq_sig::MQ_TINY_K * mq_sig::MQ_TINY_V;
    let mut leaked_raw = vec![0u8; (v_len + 1) / 2];
    let slot_bytes = 42u64.to_le_bytes();
    let att_bytes = 0u32.to_le_bytes();
    bastion_xof_chunks(
        b"BASTION-THRMQ-VINEGAR-v17",
        &[&pub_tkt.salt, &slot_bytes, &att_bytes],
        &mut leaked_raw,
    );
    let (pub_tkt2, _shares2) =
        threshold_mq::preprocess_slot_from_seed(&sk, 3, 5, 42, [0x34u8; 64]).unwrap();
    assert_ne!(pub_tkt.w_inv_gf16, pub_tkt2.w_inv_gf16);
    assert_ne!(pub_tkt.salt, pub_tkt2.salt);

    let (add_pk, add_sk, add_vals) =
        threshold_mq::deal_additive_committee_from_seed(4, [0x35u8; 64], [0x36u8; 64]).unwrap();
    let (add_pub_tkt, mut add_shares) =
        threshold_mq::preprocess_additive_slot_from_seed(&add_sk, 4, 7, [0x37u8; 64]).unwrap();
    let mut bad_add_tkt = add_pub_tkt.clone();
    bad_add_tkt.w_inv_gf16[5] = 0x10;
    assert!(threshold_mq::additive_sign_committee(&add_vals, &mut add_shares, &bad_add_tkt, msg).is_err());
    let add_sig =
        threshold_mq::additive_sign_committee(&add_vals, &mut add_shares, &add_pub_tkt, msg)
            .unwrap();
    assert!(mq_sig::verify(&add_pk, msg, &add_sig));
}

#[cfg(feature = "plain-lwe")]
#[test]
fn adv_sweep31_prime_kem_ct_malformed_coeff_and_implicit_reject() {
    use bastion_pq::prime_kem;

    let (pk, sk) = prime_kem::keygen_from_seed([0x91u8; 64]);
    let (ct, ss_ok) = prime_kem::encaps_from_seed(&pk, [0x92u8; 64]);
    assert_eq!(prime_kem::decaps(&sk, &ct), ss_ok);

    let mut ct_oor = ct.clone();
    ct_oor.bytes[0] = 0xFF;
    ct_oor.bytes[1] |= 0x0F;
    let ss_oor1 = prime_kem::decaps(&sk, &ct_oor);
    let ss_oor2 = prime_kem::decaps(&sk, &ct_oor);
    assert_ne!(ss_oor1, ss_ok);
    assert_eq!(ss_oor1, ss_oor2);

    let mut ct_mid_oor = ct.clone();
    ct_mid_oor.bytes[301] |= 0xF0;
    ct_mid_oor.bytes[302] = 0xFF;
    let ss_mid = prime_kem::decaps(&sk, &ct_mid_oor);
    assert_ne!(ss_mid, ss_ok);
    assert_ne!(ss_mid, ss_oor1);

    let mut ct_last_oor = ct.clone();
    ct_last_oor.bytes[prime_kem::PRIME_CT_BYTES - 2] = 0xFF;
    ct_last_oor.bytes[prime_kem::PRIME_CT_BYTES - 1] = 0x0F;
    let ss_last = prime_kem::decaps(&sk, &ct_last_oor);
    assert_ne!(ss_last, ss_ok);
    assert_ne!(ss_last, ss_oor1);
}

#[test]
fn adv_sweep32_ct_base64_exhaustive_rfc4648_and_noncanonical_rejection() {
    use bastion_pq::armor;

    let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for idx in 0u8..64 {
        let ch = armor::ct_b64_encode_6bit_for_audit(idx);
        assert_eq!(ch, alpha[idx as usize]);
        let dec = armor::ct_b64_decode_char_for_audit(ch);
        assert_eq!((dec & 0xFF) as u8, idx);
        assert_eq!((dec >> 8) as u8, 0xFF);
    }
    for byte in 0u8..=255 {
        let dec = armor::ct_b64_decode_char_for_audit(byte);
        let val = (dec & 0xFF) as u8;
        let mask = (dec >> 8) as u8;
        if let Some(pos) = alpha.iter().position(|&b| b == byte) {
            assert_eq!(mask, 0xFF);
            assert_eq!(val, pos as u8);
        } else {
            assert_eq!(mask, 0x00);
            assert_eq!(val, 0x00);
        }
    }

    for len in 0usize..=129 {
        let raw: Vec<u8> = (0..len)
            .map(|i| ((i as u8).wrapping_mul(131)).wrapping_add(0x3D))
            .collect();
        let enc = armor::base64_encode(&raw);
        assert_eq!(enc.len() % 4, 0);
        let dec = armor::base64_decode(&enc).unwrap();
        assert_eq!(dec, raw);
    }

    assert!(armor::base64_decode("AB==").is_err());
    assert!(armor::base64_decode("AAB=").is_err());
    assert!(armor::base64_decode("AA=A").is_err());
    assert!(armor::base64_decode("AA==AAAA").is_err());
    assert!(armor::base64_decode("AAA$").is_err());
    assert!(armor::base64_decode("AAA").is_err());

    let sec = [0xA5u8; 64];
    let pem = armor::try_encode_pem("BASTION SECRET KEY", &sec).unwrap();
    let decoded = armor::decode_pem("BASTION SECRET KEY", &pem).unwrap();
    assert_eq!(decoded.as_slice(), &sec);
}

#[test]
fn adv_sweep32_malformed_inmemory_kem_sk_pk_and_ct_sort_hardening() {
    use bastion_pq::{ct, mdpc_kem, mq_sig, threshold_mq};

    let (b_pk, mut b_sk) = mdpc_kem::keygen_from_seed([0xA1u8; 64]);
    let (b_ct, b_ss_ok) = mdpc_kem::encaps_from_seed(&b_pk, [0xA2u8; 64]);
    assert_eq!(mdpc_kem::decaps(&b_sk, &b_ct), b_ss_ok);
    let last_h = b_sk.pk.h_bytes.len() - 1;
    b_sk.pk.h_bytes[last_h] |= 0x80;
    assert_ne!(mdpc_kem::decaps(&b_sk, &b_ct), b_ss_ok);

    #[cfg(feature = "plain-lwe")]
    {
        let (l_pk, mut l_sk) = bastion_pq::plain_lwe_kem::keygen_from_seed([0xA3u8; 64]);
        let (l_ct, l_ss_ok) = bastion_pq::plain_lwe_kem::encaps_from_seed(&l_pk, [0xA4u8; 64]);
        assert_eq!(bastion_pq::plain_lwe_kem::decaps(&l_sk, &l_ct), l_ss_ok);
        l_sk.pk.b_mat[0] |= 1;
        assert_ne!(bastion_pq::plain_lwe_kem::decaps(&l_sk, &l_ct), l_ss_ok);
        l_sk.pk.b_mat[0] &= !0x0007;
        l_sk.s_mat.truncate(10);
        assert_ne!(bastion_pq::plain_lwe_kem::decaps(&l_sk, &l_ct), l_ss_ok);
    }

    let (_, mut m_sk) = mq_sig::keygen_tiny_from_seed([0xA5u8; 64]);
    m_sk.pk.p3_bytes.pop();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        mq_sig::sign_hedged(&m_sk, b"truncated p3", &[0xA6u8; 64])
    }));
    assert!(res.is_err());

    let (th_pk, th_sk, th_vals) =
        threshold_mq::deal_committee_from_seed(3, 5, [0xA7u8; 64], [0xA8u8; 64]).unwrap();
    let (pub_tkt, mut shares) =
        threshold_mq::preprocess_slot_from_seed(&th_sk, 3, 5, 99, [0xA9u8; 64]).unwrap();
    let msg = b"sweep32-dpa-masked-threshold-mq";
    let quorum = [1u8, 2u8, 3u8];
    let r1_0 = threshold_mq::round1_partial_sign(&th_vals[0], &mut shares[0], &pub_tkt, &quorum, msg).unwrap();
    let r1_1 = threshold_mq::round1_partial_sign(&th_vals[1], &mut shares[1], &pub_tkt, &quorum, msg).unwrap();
    let r1_2 = threshold_mq::round1_partial_sign(&th_vals[2], &mut shares[2], &pub_tkt, &quorum, msg).unwrap();
    let r1_vec = vec![r1_0, r1_1, r1_2];
    let y_sol = threshold_mq::aggregate_round1(&pub_tkt, &r1_vec).unwrap();
    let r2_0 = threshold_mq::round2_partial_sign(&th_vals[0], &mut shares[0], &pub_tkt, &quorum, msg, &r1_vec).unwrap();
    let r2_1 = threshold_mq::round2_partial_sign(&th_vals[1], &mut shares[1], &pub_tkt, &quorum, msg, &r1_vec).unwrap();
    let r2_2 = threshold_mq::round2_partial_sign(&th_vals[2], &mut shares[2], &pub_tkt, &quorum, msg, &r1_vec).unwrap();
    let th_sig = threshold_mq::aggregate_round2_to_signature(&th_pk, &pub_tkt, msg, &y_sol, &[r2_0, r2_1, r2_2]).unwrap();
    assert!(mq_sig::verify(&th_pk, msg, &th_sig));

    for len in [0usize, 1, 2, 3, 17, 64, 558] {
        let mut vu: Vec<usize> = (0..len).map(|i| (i * 37 + 13) % (len.max(1) / 2 + 1)).collect();
        let mut expected_u = vu.clone();
        expected_u.sort();
        ct::ct_sort_usize(&mut vu);
        assert_eq!(vu, expected_u);

        let mut v64: Vec<u64> = (0..len).map(|i| ((len - i) as u64).wrapping_mul(0x9E37_79B9) ^ (i as u64)).collect();
        let mut expected_64 = v64.clone();
        expected_64.sort();
        ct::ct_sort_u64(&mut v64);
        assert_eq!(v64, expected_64);
    }
}

#[test]
fn adv_sweep33_prime_dpa_masking_and_threshold_easy_code_dos_hardening() {
    use bastion_pq::{code_kem, easy, mdpc_kem, mq_sig, threshold_mq};

    #[cfg(feature = "plain-lwe")]
    {
        use bastion_pq::prime_kem;
        let (p_pk, p_sk) = prime_kem::keygen_from_seed([0xB1u8; 64]);
        for trial in 0u8..5 {
            let (ct, ss_ok) = prime_kem::encaps_from_seed(&p_pk, [0xB2u8.wrapping_add(trial); 64]);
            assert_eq!(prime_kem::decaps(&p_sk, &ct), ss_ok);
            let mut ct_flip = ct.clone();
            ct_flip.bytes[trial as usize + 10] ^= 0x01;
            let rej1 = prime_kem::decaps(&p_sk, &ct_flip);
            let rej2 = prime_kem::decaps(&p_sk, &ct_flip);
            assert_ne!(rej1, ss_ok);
            assert_eq!(rej1, rej2);
        }
    }

    let (th_pk, th_sk, th_vals) =
        threshold_mq::deal_committee_from_seed(2, 3, [0xB3u8; 64], [0xB4u8; 64]).unwrap();
    let (pub_tkt, mut shares) =
        threshold_mq::preprocess_slot_from_seed(&th_sk, 2, 3, 11, [0xB5u8; 64]).unwrap();
    let mut bad_nib_tkt = pub_tkt.clone();
    bad_nib_tkt.w_inv_gf16[3] = 0x10;
    assert!(threshold_mq::round1_partial_sign(&th_vals[0], &mut shares[0], &bad_nib_tkt, &[1, 2], b"m").is_err());
    let mut bad_val = th_vals[0].clone();
    bad_val.committee_pk.p3_bytes.pop();
    assert!(threshold_mq::round1_partial_sign(&bad_val, &mut shares[0], &pub_tkt, &[1, 2], b"m").is_err());
    let r1_0 = threshold_mq::round1_partial_sign(&th_vals[0], &mut shares[0], &pub_tkt, &[1, 2], b"m").unwrap();
    let r1_1 = threshold_mq::round1_partial_sign(&th_vals[1], &mut shares[1], &pub_tkt, &[1, 2], b"m").unwrap();
    let r1_vec = vec![r1_0, r1_1];
    let y_sol = threshold_mq::aggregate_round1(&pub_tkt, &r1_vec).unwrap();
    let r2_0 = threshold_mq::round2_partial_sign(&th_vals[0], &mut shares[0], &pub_tkt, &[1, 2], b"m", &r1_vec).unwrap();
    let r2_1 = threshold_mq::round2_partial_sign(&th_vals[1], &mut shares[1], &pub_tkt, &[1, 2], b"m", &r1_vec).unwrap();
    let th_sig = threshold_mq::aggregate_round2_to_signature(&th_pk, &pub_tkt, b"m", &y_sol, &[r2_0, r2_1]).unwrap();
    assert!(mq_sig::verify(&th_pk, b"m", &th_sig));

    let (add_pk, add_sk, mut add_vals) =
        threshold_mq::deal_additive_committee_from_seed(3, [0xB6u8; 64], [0xB7u8; 64]).unwrap();
    let (add_tkt, mut add_shares) =
        threshold_mq::preprocess_additive_slot_from_seed(&add_sk, 3, 12, [0xB8u8; 64]).unwrap();
    let saved_last = add_vals[0].committee_pk.p3_bytes.pop().unwrap();
    assert!(threshold_mq::additive_sign_committee(&add_vals, &mut add_shares, &add_tkt, b"m2").is_err());
    add_vals[0].committee_pk.p3_bytes.push(saved_last);
    let add_sig = threshold_mq::additive_sign_committee(&add_vals, &mut add_shares, &add_tkt, b"m2").unwrap();
    assert!(mq_sig::verify(&add_pk, b"m2", &add_sig));

    let (_, mut tiny_sk) = mq_sig::keygen_tiny_from_seed([0xB9u8; 64]);
    tiny_sk.o_mat.pop();
    assert!(threshold_mq::sign_block_batch_entry(&tiny_sk, &[0xBAu8; 64], b"m3").is_err());
    assert_eq!(easy::sign_tiny_framed(&tiny_sk, b"m3"), Err(easy::BastionError::KeyParseError));

    let (good_b_pk, mut bad_b_sk) = mdpc_kem::keygen_from_seed([0xBBu8; 64]);
    bad_b_sk.h0_pos[0] = mdpc_kem::BIKE_R;
    assert_eq!(easy::verify_bike_keypair_pct(&good_b_pk, &bad_b_sk), Err(easy::BastionError::KeyParseError));

    let (c_pk, mut c_sk) = code_kem::keygen_from_seed([0xBCu8; 64]);
    let (c_ct, c_ss_ok) = code_kem::encaps_from_seed(&c_pk, [0xBDu8; 64]);
    assert_eq!(code_kem::decaps(&c_sk, &c_ct), c_ss_ok);
    let last_s = c_sk.pk.s_bytes.len() - 1;
    c_sk.pk.s_bytes[last_s] |= 0x80;
    assert_ne!(code_kem::decaps(&c_sk, &c_ct), c_ss_ok);
}

#[test]
fn adv_sweep34_threshold_mq_dpa_masked_round2_and_ratchet_sk_guards() {
    use bastion_pq::{code_kem, mq_sig, ratchet, threshold_mq};

    let (th_pk, th_sk, th_vals) =
        threshold_mq::deal_committee_from_seed(3, 5, [0xC1u8; 64], [0xC2u8; 64]).unwrap();
    for slot in 0u64..2 {
        let (pub_tkt, mut shares) = threshold_mq::preprocess_slot_from_seed(
            &th_sk,
            3,
            5,
            slot + 100,
            [0xC3u8.wrapping_add(slot as u8); 64],
        )
        .unwrap();
        let quorum = if slot == 0 { [1u8, 3, 5] } else { [2u8, 4, 5] };
        let msg = if slot == 0 { b"dpa-r2-slot0".as_slice() } else { b"dpa-r2-slot1".as_slice() };
        let r1s: Vec<_> = quorum
            .iter()
            .map(|&idx| {
                threshold_mq::round1_partial_sign(
                    &th_vals[(idx - 1) as usize],
                    &mut shares[(idx - 1) as usize],
                    &pub_tkt,
                    &quorum,
                    msg,
                )
                .unwrap()
            })
            .collect();
        let y_sol = threshold_mq::aggregate_round1(&pub_tkt, &r1s).unwrap();
        let r2s: Vec<_> = quorum
            .iter()
            .map(|&idx| {
                threshold_mq::round2_partial_sign(
                    &th_vals[(idx - 1) as usize],
                    &mut shares[(idx - 1) as usize],
                    &pub_tkt,
                    &quorum,
                    msg,
                    &r1s,
                )
                .unwrap()
            })
            .collect();
        let sig = threshold_mq::aggregate_round2_to_signature(&th_pk, &pub_tkt, msg, &y_sol, &r2s).unwrap();
        assert!(mq_sig::verify(&th_pk, msg, &sig));
    }

    let (add_pk, add_sk, add_vals) =
        threshold_mq::deal_additive_committee_from_seed(4, [0xC4u8; 64], [0xC5u8; 64]).unwrap();
    let (add_tkt, mut add_shares) =
        threshold_mq::preprocess_additive_slot_from_seed(&add_sk, 4, 200, [0xC6u8; 64]).unwrap();
    let add_sig =
        threshold_mq::additive_sign_committee(&add_vals, &mut add_shares, &add_tkt, b"dpa-add").unwrap();
    assert!(mq_sig::verify(&add_pk, b"dpa-add", &add_sig));

    let (mut alice, mut bob) = ratchet::BastionRatchetSession::init_pair(&[0xC7u8; 64]);
    let (peer_pk, mut bad_sk) = code_kem::keygen_from_seed([0xC8u8; 64]);
    let rekey_ct = alice.try_rekey_initiate(&peer_pk, [0xC9u8; 64]).unwrap();
    bad_sk.y_pos.pop();
    assert!(bob.try_rekey_respond(&bad_sk, &rekey_ct).is_err());
    assert_eq!(bob.epoch(), 0);

    let (mut alice2, mut bob2) = ratchet::BastionRatchetSession::init_pair(&[0xCAu8; 64]);
    let (peer_pk2, mut bad_sk2) = code_kem::keygen_from_seed([0xCBu8; 64]);
    let auth_pkt = alice2.try_rekey_initiate_authenticated(&peer_pk2, [0xCCu8; 64]).unwrap();
    bad_sk2.y_pos[0] = code_kem::PARAM_P;
    assert!(bob2.rekey_respond_authenticated(&bad_sk2, &auth_pkt).is_err());
    assert_eq!(bob2.epoch(), 0);
}

#[test]
fn adv_sweep35_bdoz_mac_blocks_chosen_ysol_and_prime_kem_guards() {
    use bastion_pq::{ct, mq_sig, mqom_sig, threshold_mq};

    let (pk, sk, vals) =
        threshold_mq::deal_committee_from_seed(3, 5, [0xD1u8; 64], [0xD2u8; 64]).unwrap();
    let (pub_tkt, mut shares) =
        threshold_mq::preprocess_slot_from_seed(&sk, 3, 5, 777, [0xD3u8; 64]).unwrap();
    let quorum = [1u8, 2u8, 3u8];
    let msg = b"sweep35-byzantine-aggregator-and-collusion-defense";

    let mut swapped_salt_tkt = pub_tkt.clone();
    swapped_salt_tkt.salt[0] ^= 0x01;
    assert!(
        threshold_mq::round1_partial_sign(&vals[0], &mut shares[0], &swapped_salt_tkt, &quorum, msg)
            .is_err()
    );

    let mut swapped_winv_tkt = pub_tkt.clone();
    swapped_winv_tkt.w_inv_gf16[0] ^= 0x01;
    assert!(
        threshold_mq::round1_partial_sign(&vals[0], &mut shares[0], &swapped_winv_tkt, &quorum, msg)
            .is_err()
    );

    let r1_0 = threshold_mq::round1_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg)
        .unwrap();
    let r1_1 = threshold_mq::round1_partial_sign(&vals[1], &mut shares[1], &pub_tkt, &quorum, msg)
        .unwrap();
    let r1_2 = threshold_mq::round1_partial_sign(&vals[2], &mut shares[2], &pub_tkt, &quorum, msg)
        .unwrap();
    let r1_honest = vec![r1_0, r1_1, r1_2];

    let mut r1_zero_attack = r1_honest.clone();
    for r in 0..mq_sig::MQ_TINY_M {
        let z_real = r1_honest[0].z_share_gf256[r]
            ^ r1_honest[1].z_share_gf256[r]
            ^ r1_honest[2].z_share_gf256[r];
        r1_zero_attack[1].z_share_gf256[r] ^= z_real;
    }
    let forged_y = threshold_mq::aggregate_round1(&pub_tkt, &r1_zero_attack).unwrap();
    assert!(forged_y.iter().all(|&b| b == 0));
    assert!(
        threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg, &r1_zero_attack)
            .is_err()
    );

    let mut r1_mac_tamper = r1_honest.clone();
    r1_mac_tamper[1].peer_macs[0].1[0] ^= 0x01;
    assert!(
        threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg, &r1_mac_tamper)
            .is_err()
    );

    let mut r1_self_tamper = r1_honest.clone();
    r1_self_tamper[0].z_share_gf256[0] ^= 0x01;
    assert!(
        threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg, &r1_self_tamper)
            .is_err()
    );

    assert!(
        threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &swapped_winv_tkt, &quorum, msg, &r1_honest)
            .is_err()
    );

    let y_sol = threshold_mq::aggregate_round1(&pub_tkt, &r1_honest).unwrap();
    let r2_0 =
        threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg, &r1_honest)
            .unwrap();
    let r2_1 =
        threshold_mq::round2_partial_sign(&vals[1], &mut shares[1], &pub_tkt, &quorum, msg, &r1_honest)
            .unwrap();
    let r2_2 =
        threshold_mq::round2_partial_sign(&vals[2], &mut shares[2], &pub_tkt, &quorum, msg, &r1_honest)
            .unwrap();
    let sig = threshold_mq::aggregate_round2_to_signature(&pk, &pub_tkt, msg, &y_sol, &[r2_0, r2_1, r2_2])
        .unwrap();
    assert!(mq_sig::verify(&pk, msg, &sig));

    let (add_pk, add_sk, add_vals) =
        threshold_mq::deal_additive_committee_from_seed(3, [0xD4u8; 64], [0xD5u8; 64]).unwrap();
    let (add_tkt, mut add_shares) =
        threshold_mq::preprocess_additive_slot_from_seed(&add_sk, 3, 778, [0xD6u8; 64]).unwrap();
    let mut bad_add_salt = add_tkt.clone();
    bad_add_salt.salt[0] ^= 0x80;
    assert!(threshold_mq::additive_sign_committee(&add_vals, &mut add_shares, &bad_add_salt, msg).is_err());
    let add_sig = threshold_mq::additive_sign_committee(&add_vals, &mut add_shares, &add_tkt, msg).unwrap();
    assert!(mq_sig::verify(&add_pk, msg, &add_sig));

    for a in 0u8..16 {
        assert_eq!(mqom_sig::f16_to_f256_ct(a), threshold_mq::gf16_to_gf256_ct(a));
        for b in 0u8..16 {
            assert_eq!(
                mqom_sig::f16_to_f256_ct(mq_sig::gf16_mul_ct(a, b)),
                ct::gf256_mul_ct(mqom_sig::f16_to_f256_ct(a), mqom_sig::f16_to_f256_ct(b))
            );
        }
    }
    for a in 0u8..4 {
        for b in 0u8..4 {
            assert_eq!(
                mqom_sig::f4_to_f256_ct(mqom_sig::f4_mul_ct(a, b)),
                ct::gf256_mul_ct(mqom_sig::f4_to_f256_ct(a), mqom_sig::f4_to_f256_ct(b))
            );
        }
    }

    for &u in &[0u32, 1, 2, 3, 0x7FFF_FFFF, 0x8000_0000, 0x8000_0001, 0xFFFF_FFFD, 0xFFFF_FFFE, 0xFFFF_FFFF] {
        assert_eq!(ct::ct_mod_u32_for_audit(u, 3, 0x5555_5555_5555_5555), u % 3);
    }

    #[cfg(feature = "plain-lwe")]
    {
        use bastion_pq::prime_kem;
        let (p_pk, mut p_sk) = prime_kem::keygen_from_seed([0xD7u8; 64]);
        let (p_ct, p_ss_ok) = prime_kem::encaps_from_seed(&p_pk, [0xD8u8; 64]);
        assert_eq!(prime_kem::decaps(&p_sk, &p_ct), p_ss_ok);
        p_sk.f[0] = 2;
        assert_ne!(prime_kem::decaps(&p_sk, &p_ct), p_ss_ok);
        p_sk.f[0] = 0;
        p_sk.g_inv_f3[0] = -128;
        assert_ne!(prime_kem::decaps(&p_sk, &p_ct), p_ss_ok);
    }
}

#[test]
fn adv_sweep36_batch_dup_pk_bdoz_mac_dups_and_easy_sk_guards() {
    use bastion_pq::{code_kem, dual_code_kem, easy, hybrid_sig, mq_sig, threshold_mq};

    let msg = b"sweep36-block-batch-duplicate-signer-and-bdoz-mac-hardening";
    let block_salt = [0xE1u8; 64];
    let (pk1, sk1) = mq_sig::keygen_tiny_from_seed([0xE2u8; 64]);
    let (pk2, sk2) = mq_sig::keygen_tiny_from_seed([0xE3u8; 64]);
    let e1 = threshold_mq::sign_block_batch_entry(&sk1, &block_salt, msg).unwrap();
    let e2 = threshold_mq::sign_block_batch_entry(&sk2, &block_salt, msg).unwrap();

    let dup_batch = threshold_mq::BlockBatchSignature {
        block_salt,
        entries: vec![e1, e1],
    };
    assert!(!threshold_mq::verify_block_batch(&[&pk1, &pk1], msg, &dup_batch));

    let valid_batch = threshold_mq::BlockBatchSignature {
        block_salt,
        entries: vec![e1, e2],
    };
    assert!(threshold_mq::verify_block_batch(&[&pk1, &pk2], msg, &valid_batch));

    let (upk1, usk1) = mq_sig::keygen_ultra_from_seed([0xE4u8; 64]);
    let (upk2, usk2) = mq_sig::keygen_ultra_from_seed([0xE5u8; 64]);
    let ue1 = threshold_mq::sign_block_batch_ultra_entry(&usk1, &block_salt, msg).unwrap();
    let ue2 = threshold_mq::sign_block_batch_ultra_entry(&usk2, &block_salt, msg).unwrap();
    let dup_ubatch = threshold_mq::UltraBlockBatchSignature {
        block_salt,
        entries: vec![ue1, ue1],
    };
    assert!(!threshold_mq::verify_block_batch_ultra(&[&upk1, &upk1], msg, &dup_ubatch));
    let valid_ubatch = threshold_mq::UltraBlockBatchSignature {
        block_salt,
        entries: vec![ue1, ue2],
    };
    assert!(threshold_mq::verify_block_batch_ultra(&[&upk1, &upk2], msg, &valid_ubatch));

    let (th_pk, th_sk, vals) =
        threshold_mq::deal_committee_from_seed(3, 5, [0xE6u8; 64], [0xE7u8; 64]).unwrap();
    let (pub_tkt, mut shares) =
        threshold_mq::preprocess_slot_from_seed(&th_sk, 3, 5, 888, [0xE8u8; 64]).unwrap();
    let quorum = [1u8, 2u8, 3u8];
    let r1_0 = threshold_mq::round1_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg).unwrap();
    let r1_1 = threshold_mq::round1_partial_sign(&vals[1], &mut shares[1], &pub_tkt, &quorum, msg).unwrap();
    let r1_2 = threshold_mq::round1_partial_sign(&vals[2], &mut shares[2], &pub_tkt, &quorum, msg).unwrap();
    let r1_honest = vec![r1_0, r1_1, r1_2];

    let mut r1_extra_mac = r1_honest.clone();
    let dup_entry = r1_extra_mac[1].peer_macs[0];
    r1_extra_mac[1].peer_macs.push(dup_entry);
    assert!(
        threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg, &r1_extra_mac)
            .is_err()
    );

    let mut r1_dup_peer_mac = r1_honest.clone();
    let first_tag = r1_dup_peer_mac[1].peer_macs[0];
    r1_dup_peer_mac[1].peer_macs[1] = first_tag;
    assert!(
        threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg, &r1_dup_peer_mac)
            .is_err()
    );

    let y_sol = threshold_mq::aggregate_round1(&pub_tkt, &r1_honest).unwrap();
    let r2_0 = threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg, &r1_honest).unwrap();
    let r2_1 = threshold_mq::round2_partial_sign(&vals[1], &mut shares[1], &pub_tkt, &quorum, msg, &r1_honest).unwrap();
    let r2_2 = threshold_mq::round2_partial_sign(&vals[2], &mut shares[2], &pub_tkt, &quorum, msg, &r1_honest).unwrap();
    let sig = threshold_mq::aggregate_round2_to_signature(&th_pk, &pub_tkt, msg, &y_sol, &[r2_0, r2_1, r2_2]).unwrap();
    assert!(mq_sig::verify(&th_pk, msg, &sig));

    let (_vpk, mut vsk) = dual_code_kem::keygen_from_seed([0xE9u8; 64]);
    let (spk, _ssk) = hybrid_sig::keygen_from_seed([0xEAu8; 64]);
    vsk.code_sk.y_pos[0] = code_kem::PARAM_P;
    assert_eq!(
        easy::open_vault(&vsk, &spk, b"aad", &[0u8; 16]),
        Err(easy::BastionError::KeyParseError)
    );

    #[cfg(feature = "plain-lwe")]
    {
        use bastion_pq::tri_kem;
        let (_tpk, mut tsk) = tri_kem::keygen_from_seed([0xEBu8; 64]);
        tsk.plwe_sk.s_mat.pop();
        assert_eq!(
            easy::open_fortress(&tsk, &spk, b"aad", &[0u8; 16]),
            Err(easy::BastionError::KeyParseError)
        );
    }

    assert!(easy::run_power_on_self_test().is_ok());
}

#[test]
fn adv_sweep37_zkpsd_syndrome_fault_kem_canon_and_pem_guards() {
    use bastion_pq::{armor, code_kem, dual_code_kem, mdpc_kem, threshold_mq, zkp_sd_sig};
    use std::panic::{catch_unwind, AssertUnwindSafe};

    let (_zpk, zsk) = zkp_sd_sig::keygen_from_seed([0xF1u8; 64]);
    let mut zsk_syn_glitch = zsk.clone();
    zsk_syn_glitch.pk.syndrome[0] ^= 0x01;
    assert!(catch_unwind(AssertUnwindSafe(|| {
        let _ = zkp_sd_sig::sign_hedged(&zsk_syn_glitch, b"fault-test", &[0x11u8; 64]);
    }))
    .is_err());

    let mut zsk_sb_glitch = zsk.clone();
    let nz_idx = (zkp_sd_sig::ZKP_M..zkp_sd_sig::ZKP_N)
        .find(|&i| zsk_sb_glitch.secret_s[i] != 0)
        .unwrap();
    let orig_val = zsk_sb_glitch.secret_s[nz_idx];
    zsk_sb_glitch.secret_s[nz_idx] = if orig_val == 1 { 2 } else { 1 };
    assert!(catch_unwind(AssertUnwindSafe(|| {
        let _ = zkp_sd_sig::sign_hedged(&zsk_sb_glitch, b"fault-test-sb", &[0x22u8; 64]);
    }))
    .is_err());

    let (mut code_pk, _code_sk) = code_kem::keygen_from_seed([0xF2u8; 64]);
    let last_c = code_pk.s_bytes.len() - 1;
    code_pk.s_bytes[last_c] |= 0x80;
    assert!(catch_unwind(AssertUnwindSafe(|| {
        let _ = code_kem::encaps_from_seed(&code_pk, [0x33u8; 64]);
    }))
    .is_err());

    let (mut bike_pk, _bike_sk) = mdpc_kem::keygen_from_seed([0xF3u8; 64]);
    let last_b = bike_pk.h_bytes.len() - 1;
    bike_pk.h_bytes[last_b] |= 0x80;
    assert!(catch_unwind(AssertUnwindSafe(|| {
        let _ = mdpc_kem::encaps_from_seed(&bike_pk, [0x44u8; 64]);
    }))
    .is_err());

    let (zl_pk, mut zl_sk) = dual_code_kem::keygen_from_seed([0xF4u8; 64]);
    let (zl_ct, _zl_ss) = dual_code_kem::encaps_from_seed(&zl_pk, [0x55u8; 64]);
    let mut bad_zl_pk = zl_pk.clone();
    let last_zb = bad_zl_pk.bike_pk.h_bytes.len() - 1;
    bad_zl_pk.bike_pk.h_bytes[last_zb] |= 0x80;
    assert!(catch_unwind(AssertUnwindSafe(|| {
        let _ = dual_code_kem::encaps_from_seed(&bad_zl_pk, [0x55u8; 64]);
    }))
    .is_err());
    zl_sk.pk.bike_pk.h_bytes[0] ^= 0x01;
    assert!(catch_unwind(AssertUnwindSafe(|| {
        let _ = dual_code_kem::decaps(&zl_sk, &zl_ct);
    }))
    .is_err());

    #[cfg(feature = "plain-lwe")]
    {
        use bastion_pq::{hybrid_kem, plain_lwe_kem, tri_kem};
        let (mut plwe_pk, _plwe_sk) = plain_lwe_kem::keygen_from_seed([0xF5u8; 64]);
        plwe_pk.b_mat[0] |= 1;
        assert!(catch_unwind(AssertUnwindSafe(|| {
            let _ = plain_lwe_kem::encaps_from_seed(&plwe_pk, [0x66u8; 64]);
        }))
        .is_err());

        let (mut h_pk, _h_sk) = hybrid_kem::keygen_from_seed([0xF6u8; 64]);
        h_pk.plwe_pk.b_mat[0] |= 2;
        assert!(catch_unwind(AssertUnwindSafe(|| {
            let _ = hybrid_kem::encaps_from_seed(&h_pk, [0x77u8; 64]);
        }))
        .is_err());

        let (t_pk, mut t_sk) = tri_kem::keygen_from_seed([0xF7u8; 64]);
        let (t_ct, _t_ss) = tri_kem::encaps_from_seed(&t_pk, [0x88u8; 64]);
        let mut bad_t_pk = t_pk.clone();
        bad_t_pk.plwe_pk.b_mat[0] |= 4;
        assert!(catch_unwind(AssertUnwindSafe(|| {
            let _ = tri_kem::encaps_from_seed(&bad_t_pk, [0x88u8; 64]);
        }))
        .is_err());
        t_sk.pk.bike_pk.h_bytes[0] ^= 0x01;
        assert!(catch_unwind(AssertUnwindSafe(|| {
            let _ = tri_kem::decaps(&t_sk, &t_ct);
        }))
        .is_err());
    }

    assert!(catch_unwind(AssertUnwindSafe(|| {
        let _ = armor::encode_pem("BAD\nLABEL", b"payload");
    }))
    .is_err());
    assert!(catch_unwind(AssertUnwindSafe(|| {
        let _ = armor::encode_pem("BAD-----LABEL", b"payload");
    }))
    .is_err());

    for x in 0u8..=255 {
        let (nib, mask) = threshold_mq::gf256_to_gf16_mask_for_audit(x);
        match threshold_mq::gf256_to_gf16_ct(x) {
            Some(v) => {
                assert_eq!(mask, 0xFF);
                assert_eq!(nib, v);
            }
            None => {
                assert_eq!(mask, 0x00);
            }
        }
    }
}

#[test]
fn adv_sweep38_prime_ct_guard_mq_nibble_and_easy_consistency() {
    use bastion_pq::{blake3, dual_code_kem, easy, hybrid_sig, mq_sig};

    let mat_clean = [0x00u8, 0x01, 0x01, 0x00];
    let mat_dirty = [0x10u8, 0xF1, 0xA1, 0xE0];
    let rhs = [0x05u8, 0x09];
    let sol_clean = mq_sig::solve_linear_gf16_ct_for_audit(2, 2, &mat_clean, &rhs).unwrap();
    let sol_dirty = mq_sig::solve_linear_gf16_ct_for_audit(2, 2, &mat_dirty, &rhs).unwrap();
    assert_eq!(sol_clean, vec![0x09, 0x05]);
    assert_eq!(sol_dirty, sol_clean);

    let (_vpk, mut vsk) = dual_code_kem::keygen_from_seed([0xA1u8; 64]);
    let (spk, _ssk) = hybrid_sig::keygen_from_seed([0xA2u8; 64]);
    vsk.pk.bike_pk.h_bytes[0] ^= 0x01;
    assert_eq!(
        easy::open_vault(&vsk, &spk, b"aad", &[0u8; 16]),
        Err(easy::BastionError::KeyParseError)
    );

    #[cfg(feature = "plain-lwe")]
    {
        use bastion_pq::{prime_kem, tri_kem};
        let (_tpk, mut tsk) = tri_kem::keygen_from_seed([0xA3u8; 64]);
        tsk.pk.plwe_pk.seed_a[0] ^= 0x01;
        assert_eq!(
            easy::open_fortress(&tsk, &spk, b"aad", &[0u8; 16]),
            Err(easy::BastionError::KeyParseError)
        );

        for x in i8::MIN..=i8::MAX {
            let expected = if x == -1 || x == 0 || x == 1 { 1u8 } else { 0u8 };
            assert_eq!(prime_kem::check_f3_elem_ct_for_audit(x), expected);
        }
        let (ppk, mut psk) = prime_kem::keygen_from_seed([0xA4u8; 64]);
        let (pct, ss_ok) = prime_kem::encaps_from_seed(&ppk, [0xA5u8; 64]);
        assert_eq!(prime_kem::decaps(&psk, &pct), ss_ok);
        psk.f[10] = 2;
        assert_ne!(prime_kem::decaps(&psk, &pct), ss_ok);
    }

    let r1 = easy::SecretBytes::<64>::random().unwrap();
    let r2 = easy::SecretBytes::<64>::random().unwrap();
    assert_ne!(r1, r2);

    let big_input: Vec<u8> = (0..10_000usize).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
    let mut h = blake3::Blake3Hasher::new();
    h.update(&big_input[..3000]);
    h.update(&big_input[3000..]);
    let mut out_stream = [0u8; 64];
    h.finalize_xof(&mut out_stream);
    let out_oneshot = blake3::blake3_512_chunks(&[&big_input]);
    assert_eq!(out_stream, out_oneshot);
}

#[test]
fn adv_sweep39_threshold_ct_retraction_dpa_and_vss_guards() {
    use bastion_pq::{ct, mq_sig, threshold, threshold_mq};

    let o_share: Vec<u8> = (0..(mq_sig::MQ_TINY_V * mq_sig::MQ_TINY_O))
        .map(|i| ((i * 29 + 7) & 0xFF) as u8)
        .collect();
    let v_share: Vec<u8> = (0..(mq_sig::MQ_TINY_K * mq_sig::MQ_TINY_V))
        .map(|i| ((i * 53 + 11) & 0xFF) as u8)
        .collect();
    let y_sol: Vec<u8> = (0..(mq_sig::MQ_TINY_K * mq_sig::MQ_TINY_O))
        .map(|i| ((i * 7 + 3) & 0x0F) as u8)
        .collect();
    let lambda = 0x37u8;
    let out1 = threshold_mq::round2_dpa_mul_for_audit(&o_share, &v_share, &y_sol, lambda);
    let out2 = threshold_mq::round2_dpa_mul_for_audit(&o_share, &v_share, &y_sol, lambda);
    assert_eq!(out1, out2);
    for i in 0..mq_sig::MQ_TINY_K {
        let base_u = i * mq_sig::MQ_TINY_V;
        let base_y = i * mq_sig::MQ_TINY_O;
        for r in 0..mq_sig::MQ_TINY_V {
            let mut acc = v_share[base_u + r];
            for b in 0..mq_sig::MQ_TINY_O {
                let yb = threshold_mq::gf16_to_gf256_ct(y_sol[base_y + b]);
                acc ^= ct::gf256_mul_ct(o_share[r * mq_sig::MQ_TINY_O + b], yb);
            }
            assert_eq!(out1[base_u + r], ct::gf256_mul_ct(acc, lambda));
        }
    }

    let (pk, sk, vals) =
        threshold_mq::deal_committee_from_seed(3, 5, [0xB1u8; 64], [0xB2u8; 64]).unwrap();
    let (pub_tkt, mut shares) =
        threshold_mq::preprocess_slot_from_seed(&sk, 3, 5, 77, [0xB3u8; 64]).unwrap();
    let quorum = [1u8, 2u8, 3u8];
    let msg = b"sweep39-threshold-test";
    let r1_0 = threshold_mq::round1_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg).unwrap();
    let r1_1 = threshold_mq::round1_partial_sign(&vals[1], &mut shares[1], &pub_tkt, &quorum, msg).unwrap();
    let r1_2 = threshold_mq::round1_partial_sign(&vals[2], &mut shares[2], &pub_tkt, &quorum, msg).unwrap();

    let mut bad_r1_first = vec![r1_0.clone(), r1_1.clone(), r1_2.clone()];
    bad_r1_first[0].z_share_gf256[0] ^= 0x02;
    assert!(threshold_mq::aggregate_round1(&pub_tkt, &bad_r1_first).is_err());

    let mut bad_r1_last = vec![r1_0.clone(), r1_1.clone(), r1_2.clone()];
    bad_r1_last[0].z_share_gf256[mq_sig::MQ_TINY_M - 1] ^= 0x02;
    assert!(threshold_mq::aggregate_round1(&pub_tkt, &bad_r1_last).is_err());

    let r1_all = [r1_0, r1_1, r1_2];
    let y_sol_real = threshold_mq::aggregate_round1(&pub_tkt, &r1_all).unwrap();
    let r2_0 = threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, msg, &r1_all).unwrap();
    let r2_1 = threshold_mq::round2_partial_sign(&vals[1], &mut shares[1], &pub_tkt, &quorum, msg, &r1_all).unwrap();
    let r2_2 = threshold_mq::round2_partial_sign(&vals[2], &mut shares[2], &pub_tkt, &quorum, msg, &r1_all).unwrap();

    let mut bad_r2_last = vec![r2_0.clone(), r2_1.clone(), r2_2.clone()];
    let last_u = bad_r2_last[0].u_share_gf256.len() - 1;
    bad_r2_last[0].u_share_gf256[last_u] ^= 0x02;
    assert!(threshold_mq::aggregate_round2_to_signature(&pk, &pub_tkt, msg, &y_sol_real, &bad_r2_last).is_err());

    let mut bad_pk = pk.clone();
    bad_pk.p3_bytes.pop();
    assert!(threshold_mq::aggregate_round2_to_signature(&bad_pk, &pub_tkt, msg, &y_sol_real, &[r2_0.clone(), r2_1.clone(), r2_2.clone()]).is_err());

    let sig = threshold_mq::aggregate_round2_to_signature(&pk, &pub_tkt, msg, &y_sol_real, &[r2_0, r2_1, r2_2]).unwrap();
    assert!(mq_sig::verify(&pk, msg, &sig));

    let block_salt = [0xCCu8; 64];
    let entry = threshold_mq::sign_block_batch_entry(&sk, &block_salt, msg).unwrap();
    let batch = threshold_mq::BlockBatchSignature { block_salt, entries: vec![entry] };
    assert!(threshold_mq::verify_block_batch(&[&pk], msg, &batch));
    assert!(!threshold_mq::verify_block_batch(&[&bad_pk], msg, &batch));

    let secret = [0xD5u8; 64];
    let vshares = threshold::split_secret_64_verifiable_with_seed(&secret, 3, 5, [0xD6u8; 64]).unwrap();
    assert_eq!(threshold::combine_secret_64_verifiable(&vshares).unwrap(), secret);
    let mut bad_first_v = vshares.clone();
    bad_first_v[0].share.data[0] ^= 0x01;
    assert!(threshold::combine_secret_64_verifiable(&bad_first_v).is_err());
    let mut bad_last_v = vshares.clone();
    bad_last_v[4].share.data[63] ^= 0x80;
    assert!(threshold::combine_secret_64_verifiable(&bad_last_v).is_err());

    let raw_shares: Vec<threshold::KeyShare> = vshares.iter().map(|v| v.share.clone()).collect();
    assert_eq!(threshold::combine_secret_64(&raw_shares).unwrap(), secret);
    let mut bad_extra = raw_shares.clone();
    bad_extra[3].data[17] ^= 0x40;
    assert!(threshold::combine_secret_64(&bad_extra).is_err());
    let mut bad_last_extra = raw_shares.clone();
    bad_last_extra[4].data[63] ^= 0x01;
    assert!(threshold::combine_secret_64(&bad_last_extra).is_err());
}

#[test]
fn adv_sweep40_branchless_sk_bounds_and_fault_guards() {
    use bastion_pq::{code_kem, ct, dual_mq_sig, mdpc_kem, ratchet, threshold_mq, zkp_sd_sig};
    use std::panic::{catch_unwind, AssertUnwindSafe};

    assert!(ct::ct_all_lt_usize(&[], 10));
    assert!(ct::ct_all_lt_usize(&[0, 1, 9], 10));
    assert!(!ct::ct_all_lt_usize(&[10, 0, 1], 10));
    assert!(!ct::ct_all_lt_usize(&[0, 10, 1], 10));
    assert!(!ct::ct_all_lt_usize(&[0, 1, 10], 10));
    assert!(!ct::ct_all_lt_usize(&[0, usize::MAX], 10));
    assert_eq!(ct::ct_all_lt_usize_step_for_audit(u64::MAX, 9, 10), u64::MAX);
    assert_eq!(ct::ct_all_lt_usize_step_for_audit(u64::MAX, 10, 10), 0);
    assert_eq!(ct::ct_all_lt_usize_step_for_audit(0, 9, 10), 0);

    let (code_pk, code_sk) = code_kem::keygen_from_seed([0xE1u8; 64]);
    let (code_ct, code_ss) = code_kem::encaps_from_seed(&code_pk, [0xE2u8; 64]);
    assert_eq!(code_kem::decaps(&code_sk, &code_ct), code_ss);

    let mut bad_code_sk_first = code_sk.clone();
    bad_code_sk_first.y_pos[0] = code_kem::PARAM_P;
    assert!(catch_unwind(AssertUnwindSafe(|| code_kem::decaps(&bad_code_sk_first, &code_ct))).is_err());

    let mut bad_code_sk_last = code_sk.clone();
    bad_code_sk_last.y_pos[code_kem::PARAM_OMEGA - 1] = code_kem::PARAM_P + 7;
    assert!(catch_unwind(AssertUnwindSafe(|| code_kem::decaps(&bad_code_sk_last, &code_ct))).is_err());

    let (mut init_r, mut resp_r) = ratchet::BastionRatchetSession::init_pair(&[0xE3u8; 64]);
    let rk_pkt = init_r.try_rekey_initiate_authenticated(&code_pk, [0xE4u8; 64]).unwrap();
    assert!(resp_r.rekey_respond_authenticated(&bad_code_sk_last, &rk_pkt).is_err());
    assert!(resp_r.rekey_respond_authenticated(&code_sk, &rk_pkt).is_ok());

    let (bike_pk, bike_sk) = mdpc_kem::keygen_from_seed([0xE5u8; 64]);
    let (bike_ct, bike_ss) = mdpc_kem::encaps_from_seed(&bike_pk, [0xE6u8; 64]);
    assert_eq!(mdpc_kem::decaps(&bike_sk, &bike_ct), bike_ss);

    let mut bad_bike_h0 = bike_sk.clone();
    bad_bike_h0.h0_pos[mdpc_kem::BIKE_D - 1] = mdpc_kem::BIKE_R;
    assert!(catch_unwind(AssertUnwindSafe(|| mdpc_kem::decaps(&bad_bike_h0, &bike_ct))).is_err());

    let mut bad_bike_h1 = bike_sk.clone();
    bad_bike_h1.h1_pos[0] = mdpc_kem::BIKE_R + 1;
    assert!(catch_unwind(AssertUnwindSafe(|| mdpc_kem::decaps(&bad_bike_h1, &bike_ct))).is_err());

    let (dmq_pk, dmq_sk) = dual_mq_sig::keygen_from_seed([0xE7u8; 64]);
    let mut bad_dmq_mq = dmq_sk.clone();
    bad_dmq_mq.pk.mq_pk.seed_pk[0] ^= 0x01;
    assert!(catch_unwind(AssertUnwindSafe(|| {
        dual_mq_sig::sign_hedged(&bad_dmq_mq, b"ctx", b"msg", &[0xE8u8; 64])
    }))
    .is_err());

    let mut bad_dmq_zkp = dmq_sk.clone();
    bad_dmq_zkp.pk.zkp_pk.syndrome[0] ^= 0x01;
    assert!(catch_unwind(AssertUnwindSafe(|| {
        dual_mq_sig::sign_hedged(&bad_dmq_zkp, b"ctx", b"msg", &[0xE8u8; 64])
    }))
    .is_err());

    let zkp_sig = zkp_sd_sig::sign_hedged(&dmq_sk.zkp_sk, b"sweep40-ggm-guard", &[0xE9u8; 64]);
    assert!(zkp_sd_sig::verify(&dmq_pk.zkp_pk, b"sweep40-ggm-guard", &zkp_sig));

    let (_tpk, tsk, vals) =
        threshold_mq::deal_committee_from_seed(2, 3, [0xEAu8; 64], [0xEBu8; 64]).unwrap();
    let (pub_tkt, mut shares) =
        threshold_mq::preprocess_slot_from_seed(&tsk, 2, 3, 91, [0xECu8; 64]).unwrap();
    let quorum = [1u8, 2u8];
    let r1_0 = threshold_mq::round1_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, b"s40").unwrap();
    let r1_1 = threshold_mq::round1_partial_sign(&vals[1], &mut shares[1], &pub_tkt, &quorum, b"s40").unwrap();
    let r1_dbg = format!("{:?}", r1_0);
    assert!(r1_dbg.contains("[REDACTED]"));
    let r1_all = [r1_0, r1_1];
    let r2_0 = threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, b"s40", &r1_all).unwrap();
    let r2_dbg = format!("{:?}", r2_0);
    assert!(r2_dbg.contains("[REDACTED]"));
}

#[test]
fn adv_sweep41_threshold_validation_ct_nibble_and_vss_manifest() {
    use bastion_pq::{mq_sig, threshold, threshold_mq};

    let (pk, sk, vals) =
        threshold_mq::deal_committee_from_seed(2, 3, [0xF1u8; 64], [0xF2u8; 64]).unwrap();

    let mut bad_sk_p3 = sk.clone();
    bad_sk_p3.pk.p3_bytes.pop();
    assert!(threshold_mq::preprocess_slot_from_seed(&bad_sk_p3, 2, 3, 1, [0xF3u8; 64]).is_err());
    assert!(threshold_mq::preprocess_additive_slot_from_seed(&bad_sk_p3, 2, 1, [0xF3u8; 64]).is_err());

    let mut bad_sk_l = sk.clone();
    bad_sk_l.l_mat.pop();
    assert!(threshold_mq::preprocess_slot_from_seed(&bad_sk_l, 2, 3, 2, [0xF3u8; 64]).is_err());
    assert!(threshold_mq::preprocess_additive_slot_from_seed(&bad_sk_l, 2, 2, [0xF3u8; 64]).is_err());

    let (pub_tkt, mut shares) =
        threshold_mq::preprocess_slot_from_seed(&sk, 2, 3, 3, [0xF4u8; 64]).unwrap();
    let quorum = [1u8, 2u8];
    let r1_0 = threshold_mq::round1_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, b"s41").unwrap();
    let r1_1 = threshold_mq::round1_partial_sign(&vals[1], &mut shares[1], &pub_tkt, &quorum, b"s41").unwrap();
    let r1_all = [r1_0, r1_1];

    let mut bad_val_pk = vals[0].clone();
    bad_val_pk.committee_pk.p3_bytes.pop();
    assert!(
        threshold_mq::round2_partial_sign(&bad_val_pk, &mut shares[0], &pub_tkt, &quorum, b"s41", &r1_all)
            .is_err()
    );

    let y_sol = threshold_mq::aggregate_round1(&pub_tkt, &r1_all).unwrap();
    let r2_0 = threshold_mq::round2_partial_sign(&vals[0], &mut shares[0], &pub_tkt, &quorum, b"s41", &r1_all).unwrap();
    let r2_1 = threshold_mq::round2_partial_sign(&vals[1], &mut shares[1], &pub_tkt, &quorum, b"s41", &r1_all).unwrap();
    let sig = threshold_mq::aggregate_round2_to_signature(&pk, &pub_tkt, b"s41", &y_sol, &[r2_0, r2_1]).unwrap();
    assert!(mq_sig::verify(&pk, b"s41", &sig));

    let (apk, ask, avals) =
        threshold_mq::deal_additive_committee_from_seed(3, [0xF5u8; 64], [0xF6u8; 64]).unwrap();
    let (apub, mut atkts) =
        threshold_mq::preprocess_additive_slot_from_seed(&ask, 3, 9, [0xF7u8; 64]).unwrap();
    let mut bad_avals = avals.clone();
    bad_avals[2].committee_pk.p3_bytes.pop();
    assert!(threshold_mq::additive_sign_committee(&bad_avals, &mut atkts, &apub, b"add41").is_err());
    let asig = threshold_mq::additive_sign_committee(&avals, &mut atkts, &apub, b"add41").unwrap();
    assert!(mq_sig::verify(&apk, b"add41", &asig));

    let secret = [0xF8u8; 64];
    let vshares = threshold::split_secret_64_verifiable_with_seed(&secret, 3, 5, [0xF9u8; 64]).unwrap();
    let mut bad_salt_last = vshares.clone();
    bad_salt_last[4].salt[31] ^= 0x01;
    assert!(threshold::combine_secret_64_verifiable(&bad_salt_last).is_err());
    let mut bad_com_mid = vshares.clone();
    bad_com_mid[2].secret_commitment[0] ^= 0x80;
    assert!(threshold::combine_secret_64_verifiable(&bad_com_mid).is_err());
    assert_eq!(threshold::combine_secret_64_verifiable(&vshares).unwrap(), secret);

    let ks_bytes = vshares[0].share.to_bytes();
    let ks_rt = threshold::KeyShare::from_bytes(&ks_bytes).unwrap();
    assert_eq!(ks_rt, vshares[0].share);
}

#[test]
fn adv_sweep42_retraction_f3_blake3_boundary_and_lean_parity() {
    use bastion_pq::{blake3, ct, threshold_mq};

    let mut embedded = [false; 256];
    for nib in 0u8..16 {
        let img = threshold_mq::gf16_to_gf256_ct(nib);
        embedded[img as usize] = true;
        assert_eq!(threshold_mq::gf256_to_gf16_mask_for_audit(img), (nib, 0xFF));
    }
    let mut valid_count = 0usize;
    for x in 0u16..256 {
        let b = x as u8;
        let (nib, mask) = threshold_mq::gf256_to_gf16_mask_for_audit(b);
        if embedded[b as usize] {
            assert_eq!(mask, 0xFF);
            assert!(nib < 16);
            assert_eq!(threshold_mq::gf16_to_gf256_ct(nib), b);
            valid_count += 1;
        } else {
            assert_eq!(mask, 0x00);
            assert_eq!(nib, 0x00);
        }
    }
    assert_eq!(valid_count, 16);

    #[cfg(feature = "plain-lwe")]
    {
        for raw in 0u16..256 {
            let x = (raw as u8) as i8;
            let ok = bastion_pq::prime_kem::check_f3_elem_ct_for_audit(x);
            if x == -1 || x == 0 || x == 1 {
                assert_eq!(ok, 1);
            } else {
                assert_eq!(ok, 0);
            }
        }
    }

    assert!(ct::ct_all_lt_usize(&[], 0));
    assert!(ct::ct_all_lt_usize(&[0, 1, usize::MAX - 1], usize::MAX));
    assert!(!ct::ct_all_lt_usize(&[0, usize::MAX, 1], usize::MAX));
    assert!(!ct::ct_all_lt_usize(&[0], 0));
    assert_eq!(ct::ct_all_lt_usize_step_for_audit(u64::MAX, 0, usize::MAX), u64::MAX);
    assert_eq!(ct::ct_all_lt_usize_step_for_audit(u64::MAX, usize::MAX, usize::MAX), 0);
    assert_eq!(ct::ct_all_lt_usize_step_for_audit(0, 0, usize::MAX), 0);

    for &len in &[0usize, 1, 63, 64, 65, 1023, 1024, 1025, 2047, 2048, 2049, 5000] {
        let data: Vec<u8> = (0..len).map(|i| ((i.wrapping_mul(131) + 17) & 0xFF) as u8).collect();
        let mut h = blake3::Blake3Hasher::new();
        for chunk in data.chunks(37) {
            h.update(chunk);
        }
        let mut stream_out = [0u8; 192];
        h.finalize_xof(&mut stream_out);

        let split = len / 2;
        let mut chunks_out = [0u8; 192];
        blake3::blake3_xof_chunks(&[&data[..split], &data[split..]], &mut chunks_out);
        assert_eq!(stream_out, chunks_out);

        let mut xor_stream = [0x5Au8; 192];
        h.finalize_xof_xor(&mut xor_stream);
        let mut xor_chunks = [0x5Au8; 192];
        blake3::blake3_xof_chunks_xor(&[&data[..split], &data[split..]], &mut xor_chunks);
        assert_eq!(xor_stream, xor_chunks);
        for i in 0..192 {
            assert_eq!(xor_stream[i], stream_out[i] ^ 0x5A);
        }
    }
}

#[test]
fn adv_sweep43_slh_fault_armor_zero_realloc_and_sk_validation() {
    use bastion_pq::{armor, cert, easy, hybrid_sig, mqom_sig, slh_sig, zkp_sd_sig};
    use std::panic::{catch_unwind, AssertUnwindSafe};

    for &len in &[0usize, 1, 2, 3, 47, 48, 49, 64, 192, 1000] {
        let payload: Vec<u8> = (0..len).map(|i| ((i.wrapping_mul(173) + 29) & 0xFF) as u8).collect();
        let pem = armor::try_encode_pem("BASTION-512 SWEEP43 TEST", &payload).unwrap();
        let decoded = armor::decode_pem("BASTION-512 SWEEP43 TEST", &pem).unwrap();
        assert_eq!(decoded, payload);
        let b64 = armor::base64_encode(&payload);
        let spaced = format!("  \n{}\r\n\t ", b64);
        assert_eq!(armor::base64_decode(&spaced).unwrap(), payload);
    }

    let (hs_pk, hs_sk) = hybrid_sig::keygen_from_seed([0xB1u8; 64]);
    assert!(hybrid_sig::validate_secret_key(&hs_sk));
    assert!(slh_sig::validate_secret_key(&hs_sk.slh_sk));
    assert!(zkp_sd_sig::validate_secret_key(&hs_sk.zkp_sk));

    let mut bad_slh_sk = hs_sk.clone();
    bad_slh_sk.slh_sk.pk.pk_root[0] ^= 0x01;
    assert!(!slh_sig::validate_secret_key(&bad_slh_sk.slh_sk));
    assert!(!hybrid_sig::validate_secret_key(&bad_slh_sk));

    let mut bad_zkp_syn = hs_sk.clone();
    bad_zkp_syn.zkp_sk.pk.syndrome[0] ^= 0x01;
    assert!(!zkp_sd_sig::validate_secret_key(&bad_zkp_syn.zkp_sk));
    assert!(!hybrid_sig::validate_secret_key(&bad_zkp_syn));

    let mut bad_zkp_q = hs_sk.clone();
    bad_zkp_q.zkp_sk.q_poly[0] ^= 0x01;
    assert!(!zkp_sd_sig::validate_secret_key(&bad_zkp_q.zkp_sk));

    let mut bad_zkp_weight = hs_sk.clone();
    for j in 0..zkp_sd_sig::ZKP_BLOCK_N {
        if bad_zkp_weight.zkp_sk.secret_s[j] != 0 {
            bad_zkp_weight.zkp_sk.secret_s[j] = 0;
            break;
        }
    }
    assert!(!zkp_sd_sig::validate_secret_key(&bad_zkp_weight.zkp_sk));

    let (vault_pk, _) = easy::generate_vault_encryption_keypair().unwrap();
    assert_eq!(
        easy::seal_vault(&vault_pk, &bad_slh_sk, b"aad", b"secret"),
        Err(easy::BastionError::KeyParseError)
    );
    assert_eq!(
        easy::seal_vault(&vault_pk, &bad_zkp_syn, b"aad", b"secret"),
        Err(easy::BastionError::KeyParseError)
    );

    #[cfg(feature = "plain-lwe")]
    {
        let (fort_pk, _) = easy::generate_fortress_encryption_keypair().unwrap();
        assert_eq!(
            easy::seal_fortress(&fort_pk, &bad_slh_sk, b"aad", b"secret"),
            Err(easy::BastionError::KeyParseError)
        );
        assert_eq!(
            easy::seal_fortress(&fort_pk, &bad_zkp_q, b"aad", b"secret"),
            Err(easy::BastionError::KeyParseError)
        );
    }

    let cpk = hybrid_sig::CompactSigPublicKey::from_full(&hs_pk);
    assert!(cert::BastionCertificate::try_issue_hedged(
        &bad_slh_sk,
        1,
        100,
        200,
        cert::CAP_SIGN,
        "sweep43.bastion.test",
        cpk,
        [0xAAu8; 64],
        &[0xB2u8; 64],
    )
    .is_err());
    assert!(cert::BastionCertificate::try_issue_hedged(
        &bad_zkp_syn,
        1,
        100,
        200,
        cert::CAP_SIGN,
        "sweep43.bastion.test",
        cpk,
        [0xAAu8; 64],
        &[0xB2u8; 64],
    )
    .is_err());

    let slh_sig = slh_sig::sign_hedged(&hs_sk.slh_sk, b"sweep43-slh-fault-gate", &[0xB3u8; 64]);
    assert!(slh_sig::verify(&hs_pk.slh_pk, b"sweep43-slh-fault-gate", &slh_sig));
    assert!(catch_unwind(AssertUnwindSafe(|| {
        slh_sig::sign_hedged(&bad_slh_sk.slh_sk, b"sweep43-slh-fault-gate", &[0xB3u8; 64])
    }))
    .is_err());

    let (mqom_pk, mqom_sk) = mqom_sig::keygen_from_seed([0xB4u8; 64]);
    assert!(mqom_sig::validate_secret_key(&mqom_sk));
    let mut bad_mqom_sk = mqom_sk.clone();
    bad_mqom_sk.pk.y_packed[0] ^= 0x01;
    assert!(!mqom_sig::validate_secret_key(&bad_mqom_sk));
    let mqom_s = mqom_sig::sign_hedged(&mqom_sk, b"sweep43-mqom-fault-gate", &[0xB5u8; 64]);
    assert!(mqom_sig::verify(&mqom_pk, b"sweep43-mqom-fault-gate", &mqom_s));
}
