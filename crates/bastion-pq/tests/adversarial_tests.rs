use bastion_pq::{aead, code_kem, ct, hash, hybrid_sig, kdf, rng, threshold};
#[cfg(feature = "plain-lwe")]
use bastion_pq::hybrid_kem;
use std::collections::HashSet;

#[test]
fn adv_cca2_chosen_ciphertext_oracle_indistinguishability() {
    let mut drbg = rng::BastionDrbg::from_seed([0xA1u8; 64]);
    let (pk, sk) = code_kem::keygen_from_seed(drbg.next_64());
    let (ct, real_ss) = code_kem::encaps_from_seed(&pk, drbg.next_64());

    let mut seen = HashSet::new();
    seen.insert(real_ss);

    for pos in [0usize, 1, 7, 63, 255, 1024, 5000, 12000, 22000, 22530] {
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

    let mut flip_code_tag = ct_a.clone();
    flip_code_tag.code_ct.d_tag[31] ^= 0x40;
    assert_ne!(ss_a, hybrid_kem::decaps(&sk_a, &flip_code_tag));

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
