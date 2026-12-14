use bastion_pq::{
    aead, code_kem, dual_code_kem, dual_mq_sig, hash, hybrid_sig, kdf, mdpc_kem, mq_sig, rng,
    slh_sig, zkp_sd_sig,
};
#[cfg(feature = "plain-lwe")]
use bastion_pq::{hybrid_kem, plain_lwe_kem, tri_kem};

fn assert_sp800_22_randomness(stream: &[u8], label: &str) {
    let n_bits = (stream.len() * 8) as f64;
    let ones: usize = stream.iter().map(|b| b.count_ones() as usize).sum();
    let pi = (ones as f64) / n_bits;
    let s_obs = ((2.0 * (ones as f64) - n_bits).abs()) / n_bits.sqrt();
    assert!(s_obs < 3.5, "{} monobit failed: s_obs={:.3}", label, s_obs);

    let block_bytes = 16usize;
    let n_blocks = stream.len() / block_bytes;
    let mut chi2_block = 0.0f64;
    for b in 0..n_blocks {
        let b_ones: usize = stream[b * block_bytes..(b + 1) * block_bytes]
            .iter()
            .map(|x| x.count_ones() as usize)
            .sum();
        let prop = (b_ones as f64) / 128.0;
        let d = prop - 0.5;
        chi2_block += 4.0 * 128.0 * d * d;
    }
    let df_b = n_blocks as f64;
    let z_block = (chi2_block - df_b) / (2.0 * df_b).sqrt();
    assert!(z_block.abs() < 4.5, "{} block freq failed: z={:.3}", label, z_block);

    let mut runs = 1usize;
    let mut prev = stream[0] & 1;
    for i in 1..(stream.len() * 8) {
        let cur = (stream[i >> 3] >> (i & 7)) & 1;
        if cur != prev {
            runs += 1;
            prev = cur;
        }
    }
    let expected_runs = 2.0 * n_bits * pi * (1.0 - pi) + 1.0;
    let sd_runs = (2.0 * n_bits * pi * (1.0 - pi) * (2.0 * n_bits * pi * (1.0 - pi) - 1.0)
        / (n_bits - 1.0))
        .sqrt();
    let z_runs = ((runs as f64) - expected_runs).abs() / sd_runs;
    assert!(z_runs < 4.0, "{} runs test failed: z={:.3}", label, z_runs);

    let mut counts = [0usize; 256];
    for &b in stream {
        counts[b as usize] += 1;
    }
    let exp = (stream.len() as f64) / 256.0;
    let chi2: f64 = counts
        .iter()
        .map(|&c| {
            let d = (c as f64) - exp;
            d * d / exp
        })
        .sum();
    assert!(
        (170.0..=350.0).contains(&chi2),
        "{} byte chi2 out of bounds: {:.2}",
        label,
        chi2
    );
}

#[test]
fn nist_sp800_22_statistical_randomness_drbg_xof_and_siv() {
    let mut drbg = rng::BastionDrbg::from_seed([0x3Cu8; 64]);
    let mut drbg_stream = vec![0u8; 16_384];
    drbg.fill_bytes(&mut drbg_stream);
    assert_sp800_22_randomness(&drbg_stream, "BastionDrbg");

    let mut xof_stream = vec![0u8; 16_384];
    hash::bastion_xof_chunks(b"BASTION-SP80022-XOF-v97", &[&[0xA5u8; 64]], &mut xof_stream);
    assert_sp800_22_randomness(&xof_stream, "BastionXOF");

    let key = [0x71u8; 64];
    let nonce = [0x19u8; 32];
    let zeros = vec![0u8; 16_384];
    let siv_ct = aead::encrypt_siv(&key, &nonce, b"sp800-22", &zeros);
    assert_sp800_22_randomness(&siv_ct[..16_384], "BastionAEAD-SIV");
}

#[test]
fn nist_strict_avalanche_criterion_hash_aead_siv_kdf() {
    let base_in = [0x5Au8; 64];
    let base_hash = hash::bastion_hash_512(b"BASTION-SAC-v97", &base_in);
    let mut total_flips = 0usize;
    for bit in 0..512usize {
        let mut flipped = base_in;
        flipped[bit >> 3] ^= 1u8 << (bit & 7);
        let h = hash::bastion_hash_512(b"BASTION-SAC-v97", &flipped);
        let dist: usize = base_hash
            .iter()
            .zip(h.iter())
            .map(|(a, b)| (a ^ b).count_ones() as usize)
            .sum();
        assert!(
            (190..=322).contains(&dist),
            "SAC hash bit {} had distance {}",
            bit,
            dist
        );
        total_flips += dist;
    }
    let mean = (total_flips as f64) / 512.0;
    assert!(
        (240.0..=272.0).contains(&mean),
        "SAC hash mean distance {:.2} out of bounds",
        mean
    );

    let key = [0x11u8; 64];
    let nonce = [0x22u8; 32];
    let pt = [0x33u8; 64];
    let ct0 = aead::encrypt_siv(&key, &nonce, b"sac-aad", &pt);
    let mut pt1 = pt;
    pt1[63] ^= 0x01;
    let ct1 = aead::encrypt_siv(&key, &nonce, b"sac-aad", &pt1);
    let siv_dist: usize = ct0
        .iter()
        .zip(ct1.iter())
        .map(|(a, b)| (a ^ b).count_ones() as usize)
        .sum();
    assert!((380..=644).contains(&siv_dist));

    let k0 = kdf::hkdf_extract(b"salt", &base_in);
    let mut in1 = base_in;
    in1[0] ^= 0x80;
    let k1 = kdf::hkdf_extract(b"salt", &in1);
    let kdf_dist: usize = k0
        .iter()
        .zip(k1.iter())
        .map(|(a, b)| (a ^ b).count_ones() as usize)
        .sum();
    assert!((190..=322).contains(&kdf_dist));
}

#[test]
fn nist_acvp_exact_wire_sizes_determinism_and_cross_key_isolation() {
    assert_eq!(zkp_sd_sig::ZKP_PK_BYTES, 609);
    assert_eq!(zkp_sd_sig::ZKP_SIG_BYTES, 63_159);
    assert_eq!(bastion_pq::mqom_sig::MQOM_PK_BYTES, 148);
    assert_eq!(bastion_pq::mqom_sig::MQOM_SIG_BYTES, 38_390);
    assert_eq!(slh_sig::SLH_SIG_BYTES, 69_608);
    assert_eq!(hybrid_sig::HYBRID_SIG_PK_BYTES, 737);
    assert_eq!(hybrid_sig::HYBRID_SIG_BYTES, 132_775);
    assert_eq!(dual_mq_sig::DUAL_MQ_SIG_BYTES, 63_703);
    assert_eq!(code_kem::CODE_PK_BYTES, 22_597);
    assert_eq!(code_kem::CODE_CT_BYTES, 44_709);
    assert_eq!(mdpc_kem::BIKE_PK_BYTES, 18_502);
    assert_eq!(mdpc_kem::BIKE_CT_BYTES, 18_566);

    let (zl_pk1, zl_sk1) = dual_code_kem::keygen_from_seed([0x10u8; 64]);
    let (zl_pk1_dup, _) = dual_code_kem::keygen_from_seed([0x10u8; 64]);
    let (_, zl_sk2) = dual_code_kem::keygen_from_seed([0x20u8; 64]);
    assert_eq!(zl_pk1.to_bytes(), zl_pk1_dup.to_bytes());
    let (zl_ct, zl_ss) = dual_code_kem::encaps_from_seed(&zl_pk1, [0x30u8; 64]);
    assert_eq!(dual_code_kem::decaps(&zl_sk1, &zl_ct), zl_ss);
    assert_ne!(dual_code_kem::decaps(&zl_sk2, &zl_ct), zl_ss);

    let (sig_pk1, sig_sk1) = hybrid_sig::keygen_from_seed([0x40u8; 64]);
    let (sig_pk2, _) = hybrid_sig::keygen_from_seed([0x50u8; 64]);
    let s1 = hybrid_sig::sign_hedged(&sig_sk1, b"acvp", b"payload", &[0x60u8; 64]);
    let s1_dup = hybrid_sig::sign_hedged(&sig_sk1, b"acvp", b"payload", &[0x60u8; 64]);
    assert_eq!(s1.to_bytes(), s1_dup.to_bytes());
    assert_eq!(s1.to_bytes().len(), 132_775);
    assert!(hybrid_sig::verify(&sig_pk1, b"acvp", b"payload", &s1));
    assert!(!hybrid_sig::verify(&sig_pk2, b"acvp", b"payload", &s1));

    #[cfg(feature = "plain-lwe")]
    {
        assert_eq!(plain_lwe_kem::PLWE_N, 1856);
        assert_eq!(plain_lwe_kem::PLWE_PK_BYTES, 36_256);
        assert_eq!(plain_lwe_kem::PLWE_CT_BYTES, 30_774);
        assert_eq!(hybrid_kem::HYBRID_KEM_PK_BYTES, 58_853);
        assert_eq!(hybrid_kem::HYBRID_KEM_CT_BYTES, 75_483);
        assert_eq!(tri_kem::TRI_KEM_PK_BYTES, 77_355);
        assert_eq!(tri_kem::TRI_KEM_CT_BYTES, 94_049);

        let (tri_pk1, tri_sk1) = tri_kem::keygen_from_seed([0x70u8; 64]);
        let (_, tri_sk2) = tri_kem::keygen_from_seed([0x80u8; 64]);
        let (tri_ct, tri_ss) = tri_kem::encaps_from_seed(&tri_pk1, [0x90u8; 64]);
        assert_eq!(tri_kem::decaps(&tri_sk1, &tri_ct), tri_ss);
        assert_ne!(tri_kem::decaps(&tri_sk2, &tri_ct), tri_ss);
    }
}

#[test]
fn nist_empirical_dfr_zero_failure_stress() {
    let mut drbg = rng::BastionDrbg::from_seed([0xB7u8; 64]);
    for _kp in 0..2 {
        let (b_pk, b_sk) = mdpc_kem::keygen_from_seed(drbg.next_64());
        for _t in 0..4 {
            let (ct, ss) = mdpc_kem::encaps_from_seed(&b_pk, drbg.next_64());
            assert_eq!(mdpc_kem::decaps(&b_sk, &ct), ss);
        }
    }

    #[cfg(feature = "plain-lwe")]
    {
        for _kp in 0..4 {
            let (l_pk, l_sk) = plain_lwe_kem::keygen_from_seed(drbg.next_64());
            for _t in 0..8 {
                let (ct, ss) = plain_lwe_kem::encaps_from_seed(&l_pk, drbg.next_64());
                assert_eq!(plain_lwe_kem::decaps(&l_sk, &ct), ss);
            }
        }
    }
}

#[test]
fn nist_boundary_truncation_suffix_and_all_zero_rejection() {
    let (mq_pk, mq_sk) = mq_sig::keygen_tiny_from_seed([0xD1u8; 64]);
    let mq_sig_bytes = mq_sig::sign_hedged(&mq_sk, b"boundary", &[0xD2u8; 64]);
    assert!(mq_sig::verify(&mq_pk, b"boundary", &mq_sig_bytes));
    assert!(!mq_sig::verify(&mq_pk, b"boundary", &mq_sig_bytes[..mq_sig_bytes.len() - 1]));
    let mut mq_ext = mq_sig_bytes.clone();
    mq_ext.push(0);
    assert!(!mq_sig::verify(&mq_pk, b"boundary", &mq_ext));
    assert!(!mq_sig::verify(&mq_pk, b"boundary", &vec![0u8; mq_sig::MQ_TINY_SIG_BYTES]));

    let (slh_pk, slh_sk) = slh_sig::keygen_from_seed([0xD3u8; 64]);
    let slh_s = slh_sig::sign_hedged(&slh_sk, b"boundary", &[0xD4u8; 64]);
    assert!(slh_sig::verify(&slh_pk, b"boundary", &slh_s));
    assert!(!slh_sig::verify(&slh_pk, b"boundary", &slh_s[..slh_s.len() - 1]));
    let mut slh_ext = slh_s.clone();
    slh_ext.push(0);
    assert!(!slh_sig::verify(&slh_pk, b"boundary", &slh_ext));
    assert!(!slh_sig::verify(&slh_pk, b"boundary", &vec![0u8; slh_sig::SLH_SIG_BYTES]));

    let (b_pk, _) = mdpc_kem::keygen_from_seed([0xD5u8; 64]);
    let (b_ct, _) = mdpc_kem::encaps_from_seed(&b_pk, [0xD6u8; 64]);
    let b_raw = b_ct.to_bytes();
    assert!(mdpc_kem::BikeCiphertext::from_bytes(&b_raw[..b_raw.len() - 1]).is_err());
    let mut b_ext = b_raw.clone();
    b_ext.push(0);
    assert!(mdpc_kem::BikeCiphertext::from_bytes(&b_ext).is_err());
}
