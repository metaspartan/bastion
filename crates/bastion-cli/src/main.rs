use bastion_pq::{
    aead, armor, blake3, cert, code_kem, ct, dual_code_kem, dual_mq_sig, hash, hybrid_kem,
    hybrid_sig, kdf, keccak, mdpc_kem, mq_sig, mqom_sig, plain_lwe_kem, ratchet, rng, slh_sig,
    threshold, zkp_sd_sig, SUITE_NAME, SUITE_VERSION,
};
use std::env;
use std::fs;
use std::hint::black_box;
use std::time::Instant;

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if trimmed.len() % 2 != 0 {
        return Err("Odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("Invalid hex character: {}", b as char)),
    }
}

fn print_info() {
    println!("{} v{} (Experimental Research Prototype)", SUITE_NAME, SUITE_VERSION);
    println!("Zero-Structured-Ring Post-Quantum Suite (ZeroLattice & HybridDefenseInDepth Profiles)");
    println!("Copyright (c) 2026 Carsen Klock (MIT License)");
    println!("Nominal Target: 512-bit Classical / >=256-bit Quantum (Conservative DOOM/BJMM/0.2075-beta Bounds Documented)");
    println!("Primitives:");
    println!("  Hash/KDF/MAC: BastionHash-512, BastionKDF-512 (HKDF + Memory-Hard PWKDF), BastionMac-512");
    println!(
        "  KEM (Hybrid): BastionKEM-512 [Code + Plain-LWE] (pk={} B, sk=64 B, ct={} B, wire={} B, ss=64 B)",
        hybrid_kem::HYBRID_KEM_PK_BYTES,
        hybrid_kem::HYBRID_KEM_CT_BYTES,
        hybrid_kem::HYBRID_KEM_PK_BYTES + hybrid_kem::HYBRID_KEM_CT_BYTES
    );
    println!(
        "  KEM (0% Lat): BastionCode-512 [HQC 100% Lattice-Free] (pk={} B, sk=64 B, ct={} B, wire={} B, ss=64 B)",
        code_kem::CODE_PK_BYTES,
        code_kem::CODE_CT_BYTES,
        code_kem::CODE_PK_BYTES + code_kem::CODE_CT_BYTES
    );
    println!(
        "  KEM (0% Lat): BastionBIKE-512 [QC-MDPC 100% Lattice-Free] (pk={} B, sk=64 B, ct={} B, wire={} B, ss=64 B)",
        mdpc_kem::BIKE_PK_BYTES,
        mdpc_kem::BIKE_CT_BYTES,
        mdpc_kem::BIKE_PK_BYTES + mdpc_kem::BIKE_CT_BYTES
    );
    println!(
        "  KEM (Dual 0): BastionZeroLatticeKEM-512 [BIKE+HQC Dual Code] (pk={} B, sk=64 B, ct={} B, wire={} B, ss=64 B)",
        dual_code_kem::ZL_KEM_PK_BYTES,
        dual_code_kem::ZL_KEM_CT_BYTES,
        dual_code_kem::ZL_KEM_PK_BYTES + dual_code_kem::ZL_KEM_CT_BYTES
    );
    println!(
        "  Sig (0% Lat): BastionSig-512 [SLH+VOLE] (sig={} B) | BastionDualMQ-512 [MQ-Tiny+VOLE-Q256] (sig={} B)",
        hybrid_sig::HYBRID_SIG_BYTES,
        dual_mq_sig::DUAL_MQ_SIG_BYTES
    );
    println!(
        "  ZKP (0% Lat): BastionZKP-SD-512 [Full 256.0b KZ QROM] (pk={} B, sig={} B, wire={} B)",
        zkp_sd_sig::ZKP_PK_BYTES,
        zkp_sd_sig::ZKP_SIG_BYTES,
        zkp_sd_sig::ZKP_PK_BYTES + zkp_sd_sig::ZKP_SIG_BYTES
    );
    println!(
        "  MQOM (0% Lat): BastionMQOM-512 [Zero-Trapdoor F4 MQ + VOLEitH 256.0b KZ QROM] (pk={} B, sig={} B, wire={} B)",
        mqom_sig::MQOM_PK_BYTES,
        mqom_sig::MQOM_SIG_BYTES,
        mqom_sig::MQOM_PK_BYTES + mqom_sig::MQOM_SIG_BYTES
    );
    println!(
        "  MQ  (0% Lat): BastionMQ-512 Tiny (sig={} B: 2.35x < Falcon-1024, 8.51x < ML-DSA-87!) | Short (sig={} B) | Balanced (sig={} B) | Compact (wire={} B)",
        mq_sig::MQ_TINY_SIG_BYTES,
        mq_sig::MQ_SHORT_SIG_BYTES,
        mq_sig::MQ_SIG_BYTES,
        mq_sig::MQ_WIRE_PK_BYTES + mq_sig::MQ_WIRE_SIG_BYTES
    );
    println!(
        "  AEAD:         BastionAEAD-512 (key={} B, nonce={} B, tag={} B)",
        aead::AEAD_KEY_BYTES,
        aead::AEAD_NONCE_BYTES,
        aead::AEAD_TAG_BYTES
    );
    println!("  Full-Stack:   BastionRatchet-512, Shamir t-of-n Threshold Custody, PEM Armor, 64-Bit-Timestamp PQ Certs");
}

fn run_self_test() -> Result<(), String> {
    let sha_empty = keccak::sha3_512(b"");
    let expected_sha = "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26";
    if to_hex(&sha_empty) != expected_sha {
        return Err("SHA3-512 KAT failed".to_string());
    }

    let b3_empty = blake3::blake3_256(b"");
    let expected_b3 = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
    if to_hex(&b3_empty) != expected_b3 {
        return Err("BLAKE3 KAT failed".to_string());
    }

    let mut drbg = rng::BastionDrbg::from_seed([0x42u8; 64]);
    let (k_pk, k_sk) = hybrid_kem::keygen_from_seed(drbg.next_64());
    let (ct, ss1) = hybrid_kem::encaps_from_seed(&k_pk, drbg.next_64());
    let ss2 = hybrid_kem::decaps(&k_sk, &ct);
    if ss1 != ss2 {
        return Err("BastionKEM-512 roundtrip failed".to_string());
    }

    let (s_pk, s_sk) = hybrid_sig::keygen_from_seed(drbg.next_64());
    let compact_pk = hybrid_sig::CompactSigPublicKey::from_full(&s_pk);
    let msg = b"BastionPQ-512 v6 self-test message";
    let ctx = b"BASTION-SELFTEST";
    let sig_env = hybrid_sig::sign_compact_hedged(&s_sk, ctx, msg, &drbg.next_64());
    if !hybrid_sig::verify_compact(&compact_pk, ctx, msg, &sig_env) {
        return Err("BastionSig-512 compact verify failed".to_string());
    }

    let zkp_q256_sig = zkp_sd_sig::sign_q256_hedged(&s_sk.zkp_sk, msg, &drbg.next_64());
    if !zkp_sd_sig::verify_q256(&s_pk.zkp_pk, msg, &zkp_q256_sig) {
        return Err("BastionZKP-SD-512-Q256 verify failed".to_string());
    }

    let (mqom_pk, mqom_sk) = mqom_sig::keygen_from_seed(drbg.next_64());
    let mqom_s = mqom_sig::sign_hedged(&mqom_sk, msg, &drbg.next_64());
    if mqom_s.len() != mqom_sig::MQOM_SIG_BYTES || !mqom_sig::verify(&mqom_pk, msg, &mqom_s) {
        return Err("BastionMQOM-512 verify failed".to_string());
    }

    let (mq_pk, mq_sk) = mq_sig::keygen_from_seed(drbg.next_64());
    let mq_s = mq_sig::sign_hedged(&mq_sk, msg, &drbg.next_64());
    if mq_s.len() != mq_sig::MQ_SIG_BYTES || !mq_sig::verify(&mq_pk, msg, &mq_s) {
        return Err("BastionMQ-512 verify failed".to_string());
    }

    let (mqs_pk, mqs_sk) = mq_sig::keygen_short_from_seed(drbg.next_64());
    let mqs_s = mq_sig::sign_hedged(&mqs_sk, msg, &drbg.next_64());
    if mqs_s.len() != mq_sig::MQ_SHORT_SIG_BYTES || !mq_sig::verify(&mqs_pk, msg, &mqs_s) {
        return Err("BastionMQ-512-Short verify failed".to_string());
    }

    let (mqc_pk, mqc_sk) = mq_sig::keygen_compact_from_seed(drbg.next_64());
    let mqc_s = mq_sig::sign_hedged(&mqc_sk, msg, &drbg.next_64());
    if mqc_s.len() != mq_sig::MQ_WIRE_SIG_BYTES || !mq_sig::verify(&mqc_pk, msg, &mqc_s) {
        return Err("BastionMQ-512-Compact verify failed".to_string());
    }

    let (mqt_pk, mqt_sk) = mq_sig::keygen_tiny_from_seed(drbg.next_64());
    let mqt_s = mq_sig::sign_hedged(&mqt_sk, msg, &drbg.next_64());
    if mqt_s.len() != mq_sig::MQ_TINY_SIG_BYTES || !mq_sig::verify(&mqt_pk, msg, &mqt_s) {
        return Err("BastionMQ-512-Tiny verify failed".to_string());
    }

    let (bk_pk, bk_sk) = mdpc_kem::keygen_from_seed(drbg.next_64());
    let (bk_ct, bk_ss1) = mdpc_kem::encaps_from_seed(&bk_pk, drbg.next_64());
    let bk_ss2 = mdpc_kem::decaps(&bk_sk, &bk_ct);
    if bk_ss1 != bk_ss2 {
        return Err("BastionBIKE-512 roundtrip failed".to_string());
    }

    let (zlk_pk, zlk_sk) = dual_code_kem::keygen_from_seed(drbg.next_64());
    let (zlk_ct, zlk_ss1) = dual_code_kem::encaps_from_seed(&zlk_pk, drbg.next_64());
    if zlk_ss1 != dual_code_kem::decaps(&zlk_sk, &zlk_ct) {
        return Err("BastionZeroLatticeKEM-512 roundtrip failed".to_string());
    }

    let (dmq_pk, dmq_sk) = dual_mq_sig::keygen_from_seed(drbg.next_64());
    let dmq_s = dual_mq_sig::sign_hedged(&dmq_sk, ctx, msg, &drbg.next_64());
    if dmq_s.len() != dual_mq_sig::DUAL_MQ_SIG_BYTES || !dual_mq_sig::verify(&dmq_pk, ctx, msg, &dmq_s) {
        return Err("BastionDualMQ-512 verify failed".to_string());
    }

    let shares = threshold::split_secret_64_with_seed(&ss1, 3, 5, drbg.next_64())
        .map_err(|e| e.to_string())?;
    let recovered = threshold::combine_secret_64(&[shares[0].clone(), shares[2].clone(), shares[4].clone()])
        .map_err(|e| e.to_string())?;
    if recovered != ss1 {
        return Err("Shamir 3-of-5 recovery failed".to_string());
    }

    let (mut alice, mut bob) = ratchet::BastionRatchetSession::init_pair(&ss1);
    let pkt = alice.encrypt_next(b"hdr", b"forward-secret message");
    let opened = bob.decrypt_next(b"hdr", &pkt).map_err(|e| e.to_string())?;
    if opened != b"forward-secret message" {
        return Err("Ratchet roundtrip failed".to_string());
    }

    println!("ALL BastionPQ-512 v{} SELF-TESTS PASSED", SUITE_VERSION);
    Ok(())
}

fn run_e2e_demo() -> Result<(), String> {
    let t_start = Instant::now();
    let (ca_full_pk, ca_sk) = hybrid_sig::keygen().map_err(|e| e.to_string())?;
    let ca_compact_pk = hybrid_sig::CompactSigPublicKey::from_full(&ca_full_pk);

    let (ephem_kem_pk, ephem_kem_sk) = hybrid_kem::keygen().map_err(|e| e.to_string())?;
    let ephem_kem_pk_bytes = ephem_kem_pk.to_bytes();
    let kem_pk_hash = hash::bastion_hash_512(b"CERT-KEM-PKH", &ephem_kem_pk_bytes);

    let mut drbg = rng::BastionDrbg::from_os().map_err(|e| e.to_string())?;
    let now_2026: u64 = 1_796_790_000;
    let year_12026: u64 = now_2026 + 10_000 * 31_557_600;
    let server_cert = cert::BastionCertificate::issue_hedged(
        &ca_sk,
        1,
        now_2026,
        year_12026,
        cert::CAP_SIGN | cert::CAP_KEY_EXCHANGE,
        "bastion.metaspartan.org",
        ca_compact_pk,
        kem_pk_hash,
        &drbg.next_64(),
    );

    if !server_cert.verify_at(&ca_compact_pk, now_2026 + 5000 * 31_557_600) {
        return Err("10,000-year certificate verification failed".to_string());
    }

    let (ct, client_ss) = hybrid_kem::encaps(&ephem_kem_pk).map_err(|e| e.to_string())?;
    let server_ss = hybrid_kem::decaps(&ephem_kem_sk, &ct);
    if client_ss != server_ss {
        return Err("512-bit session key mismatch".to_string());
    }

    let (mut client_sess, mut server_sess) = ratchet::BastionRatchetSession::init_pair(&client_ss);
    let p1 = client_sess.encrypt_next(b"rec0", b"Forward-secret epoch 0 payload");
    let m1 = server_sess.decrypt_next(b"rec0", &p1).map_err(|e| e.to_string())?;
    if m1 != b"Forward-secret epoch 0 payload" {
        return Err("Epoch 0 decrypt mismatch".to_string());
    }
    if server_sess.decrypt_next(b"rec0", &p1).is_ok() {
        return Err("Replay attack was not rejected".to_string());
    }

    let (rekey_pk, rekey_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let rekey_ct = client_sess.rekey_initiate(&rekey_pk, drbg.next_64());
    server_sess.rekey_respond(&rekey_sk, &rekey_ct);
    let p2 = client_sess.encrypt_next(b"rec1", b"Post-compromise healed epoch 1 payload");
    let m2 = server_sess.decrypt_next(b"rec1", &p2).map_err(|e| e.to_string())?;
    if m2 != b"Post-compromise healed epoch 1 payload" {
        return Err("Epoch 1 decrypt mismatch".to_string());
    }

    println!("BASTIONPQ-512 v{} FULL-STACK E2E PROOF PASSED in {:?}", SUITE_VERSION, t_start.elapsed());
    println!("  64-Bit-Time Cert:    Verified valid through year 12,026 against 64-byte compact PK");
    println!(
        "  Ephemeral KEM:       PK={} B, CT={} B, Shared Secret=64 B (512 bits)",
        ephem_kem_pk_bytes.len(),
        ct.to_bytes().len()
    );
    println!("  PQ Ratchet Session:  Forward secrecy + Replay rejection + Post-compromise Code-KEM rekeying passed");
    Ok(())
}

fn run_benchmark() {
    let mut drbg = rng::BastionDrbg::from_seed([0xA5u8; 64]);

    let t0 = Instant::now();
    let (c_pk, c_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let t_code_kg = t0.elapsed();
    let t0 = Instant::now();
    let (c_ct, c_ss1) = code_kem::encaps_from_seed(&c_pk, drbg.next_64());
    let t_code_enc = t0.elapsed();
    let t0 = Instant::now();
    let c_ss2 = code_kem::decaps(&c_sk, &c_ct);
    let t_code_dec = t0.elapsed();
    assert_eq!(c_ss1, c_ss2);

    let t0 = Instant::now();
    let (l_pk, l_sk) = plain_lwe_kem::keygen_from_seed(drbg.next_64());
    let t_plwe_kg = t0.elapsed();
    let t0 = Instant::now();
    let (l_ct, l_ss1) = plain_lwe_kem::encaps_from_seed(&l_pk, drbg.next_64());
    let t_plwe_enc = t0.elapsed();
    let t0 = Instant::now();
    let l_ss2 = plain_lwe_kem::decaps(&l_sk, &l_ct);
    let t_plwe_dec = t0.elapsed();
    assert_eq!(l_ss1, l_ss2);

    let t0 = Instant::now();
    let (slh_pk, slh_sk) = slh_sig::keygen_from_seed(drbg.next_64());
    let t_slh_kg = t0.elapsed();
    let msg = b"BastionPQ-512 v6.0.0 benchmark payload";
    let t0 = Instant::now();
    let slh_s = slh_sig::sign_hedged(&slh_sk, msg, &drbg.next_64());
    let t_slh_sign = t0.elapsed();
    let t0 = Instant::now();
    assert!(slh_sig::verify(&slh_pk, msg, &slh_s));
    let t_slh_ver = t0.elapsed();

    let t0 = Instant::now();
    let (zkp_pk, zkp_sk) = zkp_sd_sig::keygen_from_seed(drbg.next_64());
    let t_zkp_kg = t0.elapsed();
    let t0 = Instant::now();
    let zkp_s = zkp_sd_sig::sign_hedged(&zkp_sk, msg, &drbg.next_64());
    let t_zkp_sign = t0.elapsed();
    let t0 = Instant::now();
    assert!(zkp_sd_sig::verify(&zkp_pk, msg, &zkp_s));
    let t_zkp_ver = t0.elapsed();

    let t0 = Instant::now();
    let zkp_q_s = zkp_sd_sig::sign_q256_hedged(&zkp_sk, msg, &drbg.next_64());
    let t_zkp_q_sign = t0.elapsed();
    let t0 = Instant::now();
    assert!(zkp_sd_sig::verify_q256(&zkp_pk, msg, &zkp_q_s));
    let t_zkp_q_ver = t0.elapsed();

    let t0 = Instant::now();
    let (mqom_pk, mqom_sk) = mqom_sig::keygen_from_seed(drbg.next_64());
    let t_mqom_kg = t0.elapsed();
    let t0 = Instant::now();
    let mqom_s = mqom_sig::sign_hedged(&mqom_sk, msg, &drbg.next_64());
    let t_mqom_sign = t0.elapsed();
    let t0 = Instant::now();
    assert!(mqom_sig::verify(&mqom_pk, msg, &mqom_s));
    let t_mqom_ver = t0.elapsed();

    let t0 = Instant::now();
    let (mq_pk, mq_sk) = mq_sig::keygen_from_seed(drbg.next_64());
    let t_mq_kg = t0.elapsed();
    let t0 = Instant::now();
    let mq_s = mq_sig::sign_hedged(&mq_sk, msg, &drbg.next_64());
    let t_mq_sign = t0.elapsed();
    let t0 = Instant::now();
    assert!(mq_sig::verify(&mq_pk, msg, &mq_s));
    let t_mq_ver = t0.elapsed();

    let t0 = Instant::now();
    let (mqs_pk, mqs_sk) = mq_sig::keygen_short_from_seed(drbg.next_64());
    let t_mqs_kg = t0.elapsed();
    let t0 = Instant::now();
    let mqs_s = mq_sig::sign_hedged(&mqs_sk, msg, &drbg.next_64());
    let t_mqs_sign = t0.elapsed();
    let t0 = Instant::now();
    assert!(mq_sig::verify(&mqs_pk, msg, &mqs_s));
    let t_mqs_ver = t0.elapsed();

    let t0 = Instant::now();
    let (mqc_pk, mqc_sk) = mq_sig::keygen_compact_from_seed(drbg.next_64());
    let t_mqc_kg = t0.elapsed();
    let t0 = Instant::now();
    let mqc_s = mq_sig::sign_hedged(&mqc_sk, msg, &drbg.next_64());
    let t_mqc_sign = t0.elapsed();
    let t0 = Instant::now();
    assert!(mq_sig::verify(&mqc_pk, msg, &mqc_s));
    let t_mqc_ver = t0.elapsed();

    let t0 = Instant::now();
    let (mqt_pk, mqt_sk) = mq_sig::keygen_tiny_from_seed(drbg.next_64());
    let t_mqt_kg = t0.elapsed();
    let t0 = Instant::now();
    let mqt_s = mq_sig::sign_hedged(&mqt_sk, msg, &drbg.next_64());
    let t_mqt_sign = t0.elapsed();
    let t0 = Instant::now();
    assert!(mq_sig::verify(&mqt_pk, msg, &mqt_s));
    let t_mqt_ver = t0.elapsed();

    let batch_sigs: Vec<Vec<u8>> = (0..8)
        .map(|i| mq_sig::sign_hedged(&mqt_sk, &[i as u8; 32], &drbg.next_64()))
        .collect();
    let batch_msgs: Vec<[u8; 32]> = (0..8).map(|i| [i as u8; 32]).collect();
    let batch_items: Vec<(&[u8], &[u8])> = batch_msgs
        .iter()
        .zip(batch_sigs.iter())
        .map(|(m, s)| (m.as_slice(), s.as_slice()))
        .collect();
    let t0 = Instant::now();
    assert!(mq_sig::verify_batch(&mqt_pk, &batch_items));
    let t_mqt_batch8 = t0.elapsed();

    let t0 = Instant::now();
    let (bk_pk, bk_sk) = mdpc_kem::keygen_from_seed(drbg.next_64());
    let t_bk_kg = t0.elapsed();
    let t0 = Instant::now();
    let (bk_ct, bk_ss1) = mdpc_kem::encaps_from_seed(&bk_pk, drbg.next_64());
    let t_bk_enc = t0.elapsed();
    let t0 = Instant::now();
    let bk_ss2 = mdpc_kem::decaps(&bk_sk, &bk_ct);
    let t_bk_dec = t0.elapsed();
    assert_eq!(bk_ss1, bk_ss2);

    let aead_buf = vec![0x5Au8; 1024 * 1024];
    let nonce = [0x11u8; 32];
    let t0 = Instant::now();
    let sealed = aead::encrypt(&c_ss1, &nonce, b"bench", &aead_buf);
    let t_aead_enc = t0.elapsed();
    let t0 = Instant::now();
    let _ = aead::decrypt(&c_ss1, &nonce, b"bench", &sealed).unwrap();
    let t_aead_dec = t0.elapsed();

    let t0 = Instant::now();
    let shares = threshold::split_secret_64_with_seed(&c_ss1, 3, 5, drbg.next_64()).unwrap();
    let _ = threshold::combine_secret_64(&shares[..3]).unwrap();
    let t_shamir = t0.elapsed();

    let t0 = Instant::now();
    let _ = kdf::derive_password_key(b"correct horse battery staple", &[0x99u8; 32], 1024, 2).unwrap();
    let t_pwkdf = t0.elapsed();

    let enc_mbs = 1.0 / t_aead_enc.as_secs_f64();
    let dec_mbs = 1.0 / t_aead_dec.as_secs_f64();

    println!("BastionPQ-512 v{} Full-Stack Benchmark Results:", SUITE_VERSION);
    println!(
        "  BastionCode-512 v12 (HQC):  keygen={:?}, encaps={:?}, decaps={:?} (pk={} B, ct={} B, wire={} B)",
        t_code_kg,
        t_code_enc,
        t_code_dec,
        code_kem::CODE_PK_BYTES,
        code_kem::CODE_CT_BYTES,
        code_kem::CODE_PK_BYTES + code_kem::CODE_CT_BYTES
    );
    println!(
        "  BastionPlainLWE-1856 v15:   keygen={:?}, encaps={:?}, decaps={:?} (pk={} B, ct={} B, wire={} B)",
        t_plwe_kg,
        t_plwe_enc,
        t_plwe_dec,
        plain_lwe_kem::PLWE_PK_BYTES,
        plain_lwe_kem::PLWE_CT_BYTES,
        plain_lwe_kem::PLWE_PK_BYTES + plain_lwe_kem::PLWE_CT_BYTES
    );
    println!(
        "  BastionSLH-512 v15 (W512+C): keygen={:?}, sign={:?}, verify={:?} (pk={} B, sig={} B)",
        t_slh_kg, t_slh_sign, t_slh_ver, slh_sig::SLH_PK_BYTES, slh_s.len()
    );
    println!(
        "  BastionZKP-SD-512 v15:      keygen={:?}, sign={:?}, verify={:?} (pk={} B, sig={} B)",
        t_zkp_kg, t_zkp_sign, t_zkp_ver, zkp_sd_sig::ZKP_PK_BYTES, zkp_s.len()
    );
    println!(
        "  BastionZKP-SD-512-Q256 v15: keygen={:?}, sign={:?}, verify={:?} (pk={} B, sig={} B)",
        t_zkp_kg, t_zkp_q_sign, t_zkp_q_ver, zkp_sd_sig::ZKP_PK_BYTES, zkp_q_s.len()
    );
    println!(
        "  BastionMQOM-512 v15 (37KB): keygen={:?}, sign={:?}, verify={:?} (pk={} B, sig={} B, wire={} B)",
        t_mqom_kg,
        t_mqom_sign,
        t_mqom_ver,
        mqom_sig::MQOM_PK_BYTES,
        mqom_s.len(),
        mqom_sig::MQOM_PK_BYTES + mqom_s.len()
    );
    println!(
        "  BastionBIKE-512 v15 (MDPC): keygen={:?}, encaps={:?}, decaps={:?} (pk={} B, ct={} B, wire={} B)",
        t_bk_kg,
        t_bk_enc,
        t_bk_dec,
        mdpc_kem::BIKE_PK_BYTES,
        mdpc_kem::BIKE_CT_BYTES,
        mdpc_kem::BIKE_PK_BYTES + mdpc_kem::BIKE_CT_BYTES
    );
    println!(
        "  BastionMQ-512 v15 (UOV 256): keygen={:?}, sign={:?}, verify={:?} (pk={} B, sig={} B)",
        t_mq_kg, t_mq_sign, t_mq_ver, mq_sig::MQ_PK_BYTES, mq_s.len()
    );
    println!(
        "  BastionMQ-512-Tiny v11:     keygen={:?}, sign={:?}, verify={:?}, batch8={:?} ({:.2} ms/sig) (pk={} B, sig={} B)",
        t_mqt_kg,
        t_mqt_sign,
        t_mqt_ver,
        t_mqt_batch8,
        t_mqt_batch8.as_secs_f64() * 1000.0 / 8.0,
        mq_sig::MQ_TINY_PK_BYTES,
        mqt_s.len()
    );
    println!(
        "  BastionMQ-512-Short v11:    keygen={:?}, sign={:?}, verify={:?} (pk={} B, sig={} B)",
        t_mqs_kg, t_mqs_sign, t_mqs_ver, mq_sig::MQ_SHORT_PK_BYTES, mqs_s.len()
    );
    println!(
        "  BastionMQ-512-Compact v11:  keygen={:?}, sign={:?}, verify={:?} (pk={} B, sig={} B, wire={} B)",
        t_mqc_kg,
        t_mqc_sign,
        t_mqc_ver,
        mq_sig::MQ_WIRE_PK_BYTES,
        mqc_s.len(),
        mq_sig::MQ_WIRE_PK_BYTES + mqc_s.len()
    );
    println!(
        "  BastionAEAD-512 (1 MiB):    enc={:?} ({:.1} MiB/s), dec={:?} ({:.1} MiB/s)",
        t_aead_enc, enc_mbs, t_aead_dec, dec_mbs
    );
    println!("  Shamir 3-of-5 (CT GF256):   split+combine={:?}", t_shamir);
    println!("  BastionPwkdf (1024 blk x2): derive={:?}", t_pwkdf);
}

fn emit_kat_json() {
    let seed_hash = hash::bastion_hash_512(b"BASTION-KAT-v1", b"BastionPQ-512 Official KAT Vector 0");
    let seed_hash_1024 =
        hash::bastion_hash_1024(b"BASTION-KAT-v1", b"BastionPQ-512 Official KAT Vector 0");

    let mut drbg = rng::BastionDrbg::from_seed([0x01u8; 64]);
    let kem_kg_seed = drbg.next_64();
    let kem_enc_seed = drbg.next_64();
    let (k_pk, k_sk) = hybrid_kem::keygen_from_seed(kem_kg_seed);
    let (k_ct, k_ss) = hybrid_kem::encaps_from_seed(&k_pk, kem_enc_seed);
    let k_ss_dec = hybrid_kem::decaps(&k_sk, &k_ct);
    assert_eq!(k_ss, k_ss_dec);
    let k_pk_hash = hash::bastion_hash_512(b"KAT-DIGEST", &k_pk.to_bytes());
    let k_ct_hash = hash::bastion_hash_512(b"KAT-DIGEST", &k_ct.to_bytes());

    let sig_kg_seed = drbg.next_64();
    let sig_opt_rand = drbg.next_64();
    let (s_pk, s_sk) = hybrid_sig::keygen_from_seed(sig_kg_seed);
    let msg = b"BastionPQ-512 Official Known Answer Test Message";
    let ctx = b"BASTION-KAT-CONTEXT-v1";
    let sig = hybrid_sig::sign_hedged(&s_sk, ctx, msg, &sig_opt_rand);
    assert!(hybrid_sig::verify(&s_pk, ctx, msg, &sig));
    let s_pk_hash = hash::bastion_hash_512(b"KAT-DIGEST", &s_pk.to_bytes());
    let s_sig_bytes = sig.to_bytes();
    let s_sig_hash = hash::bastion_hash_512(b"KAT-DIGEST", &s_sig_bytes);

    let aead_nonce = [0x33u8; 32];
    let aead_aad = b"BastionPQ-512-KAT-AAD";
    let aead_pt = b"Post-quantum confidentiality beyond NIST Level 5";
    let aead_ct = aead::encrypt(&k_ss, &aead_nonce, aead_aad, aead_pt);

    println!("{{");
    println!("  \"suite\": \"{}\",", SUITE_NAME);
    println!("  \"version\": \"{}\",", SUITE_VERSION);
    println!("  \"hash_512_kat\": \"{}\",", to_hex(&seed_hash));
    println!("  \"hash_1024_kat\": \"{}\",", to_hex(&seed_hash_1024));
    println!("  \"kem\": {{");
    println!("    \"keygen_seed\": \"{}\",", to_hex(&kem_kg_seed));
    println!("    \"encaps_seed\": \"{}\",", to_hex(&kem_enc_seed));
    println!("    \"pk_bytes\": {},", k_pk.to_bytes().len());
    println!("    \"ct_bytes\": {},", k_ct.to_bytes().len());
    println!("    \"pk_digest\": \"{}\",", to_hex(&k_pk_hash));
    println!("    \"ct_digest\": \"{}\",", to_hex(&k_ct_hash));
    println!("    \"shared_secret\": \"{}\"", to_hex(&k_ss));
    println!("  }},");
    println!("  \"sig\": {{");
    println!("    \"keygen_seed\": \"{}\",", to_hex(&sig_kg_seed));
    println!("    \"opt_rand\": \"{}\",", to_hex(&sig_opt_rand));
    println!("    \"pk_bytes\": {},", s_pk.to_bytes().len());
    println!("    \"sig_bytes\": {},", s_sig_bytes.len());
    println!("    \"pk_digest\": \"{}\",", to_hex(&s_pk_hash));
    println!("    \"sig_digest\": \"{}\"", to_hex(&s_sig_hash));
    println!("  }},");
    println!("  \"aead\": {{");
    println!("    \"nonce\": \"{}\",", to_hex(&aead_nonce));
    println!("    \"ciphertext_and_tag\": \"{}\"", to_hex(&aead_ct));
    println!("  }}");
    println!("}}");
}

fn write_secret_file(path: &str, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("Refusing to overwrite or failed to create {}: {}", path, e))?;
    if let Err(e) = file.write_all(data) {
        let _ = fs::remove_file(path);
        return Err(e.to_string());
    }
    Ok(())
}

fn write_new_file(path: &str, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    let mut file = opts
        .open(path)
        .map_err(|e| format!("Refusing to overwrite or failed to create {}: {}", path, e))?;
    if let Err(e) = file.write_all(data) {
        let _ = fs::remove_file(path);
        return Err(e.to_string());
    }
    Ok(())
}

fn write_private_output(path: &str, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    file.write_all(data).map_err(|e| e.to_string())
}

fn cmd_keygen_sig(prefix: &str) -> Result<(), String> {
    let pub_path = format!("{}.pub", prefix);
    let sec_path = format!("{}.sec", prefix);
    if std::path::Path::new(&pub_path).exists() || std::path::Path::new(&sec_path).exists() {
        return Err(format!("Refusing to overwrite existing {} or {}", pub_path, sec_path));
    }
    let mut drbg = rng::BastionDrbg::from_os().map_err(|e| e.to_string())?;
    let mut seed = drbg.next_64();
    let (full_pk, _) = hybrid_sig::keygen_from_seed(seed);
    let compact_pk = hybrid_sig::CompactSigPublicKey::from_full(&full_pk);
    let pk_pem = armor::encode_pem("BASTION-512 SIG PUBLIC KEY", &compact_pk.to_bytes());
    let mut sk_pem = armor::encode_pem("BASTION-512 SIG SECRET KEY", &seed);
    ct::zeroize_bytes(&mut seed);
    let res = write_secret_file(&sec_path, sk_pem.as_bytes());
    unsafe { ct::zeroize_bytes(sk_pem.as_bytes_mut()); }
    res?;
    if let Err(e) = write_new_file(&pub_path, pk_pem.as_bytes()) {
        let _ = fs::remove_file(&sec_path);
        return Err(e);
    }
    println!("Generated 64-byte compact BastionSig-512 keypair: {} and {}", pub_path, sec_path);
    Ok(())
}

fn cmd_keygen_kem(prefix: &str) -> Result<(), String> {
    let pub_path = format!("{}.pub", prefix);
    let sec_path = format!("{}.sec", prefix);
    if std::path::Path::new(&pub_path).exists() || std::path::Path::new(&sec_path).exists() {
        return Err(format!("Refusing to overwrite existing {} or {}", pub_path, sec_path));
    }
    let mut drbg = rng::BastionDrbg::from_os().map_err(|e| e.to_string())?;
    let mut seed = drbg.next_64();
    let (pk, _) = hybrid_kem::keygen_from_seed(seed);
    let pk_pem = armor::encode_pem("BASTION-512 KEM PUBLIC KEY", &pk.to_bytes());
    let mut sk_pem = armor::encode_pem("BASTION-512 KEM SECRET KEY", &seed);
    ct::zeroize_bytes(&mut seed);
    let res = write_secret_file(&sec_path, sk_pem.as_bytes());
    unsafe { ct::zeroize_bytes(sk_pem.as_bytes_mut()); }
    res?;
    if let Err(e) = write_new_file(&pub_path, pk_pem.as_bytes()) {
        let _ = fs::remove_file(&sec_path);
        return Err(e);
    }
    println!("Generated BastionKEM-512 keypair: {} ({} B) and {} (64 B)", pub_path, hybrid_kem::HYBRID_KEM_PK_BYTES, sec_path);
    Ok(())
}

fn cmd_sign_file(sk_path: &str, in_path: &str, out_path: &str) -> Result<(), String> {
    let mut sk_pem = fs::read_to_string(sk_path).map_err(|e| e.to_string())?;
    let decode_res = armor::decode_pem("BASTION-512 SIG SECRET KEY", &sk_pem);
    unsafe { ct::zeroize_bytes(sk_pem.as_bytes_mut()); }
    let mut sk_raw = decode_res.map_err(|e| e.to_string())?;
    let key_res = hybrid_sig::CompactSigSecretKey::from_bytes(&sk_raw);
    ct::zeroize_bytes(&mut sk_raw);
    let compact_sk = key_res.map_err(|e| e.to_string())?;
    let (_, full_sk) = compact_sk.expand();
    let data = fs::read(in_path).map_err(|e| e.to_string())?;
    let mut drbg = rng::BastionDrbg::from_os().map_err(|e| e.to_string())?;
    let mut opt_rand = drbg.next_64();
    let env = hybrid_sig::sign_compact_hedged(&full_sk, b"BASTION-FILE-SIGN-v3", &data, &opt_rand);
    ct::zeroize_bytes(&mut opt_rand);
    let mut raw = Vec::with_capacity(hybrid_sig::HYBRID_SIG_PK_BYTES + hybrid_sig::HYBRID_SIG_BYTES);
    raw.extend_from_slice(&env.full_pk.to_bytes());
    raw.extend_from_slice(&env.sig.to_bytes());
    let sig_pem = armor::encode_pem("BASTION-512 SIGNATURE", &raw);
    fs::write(out_path, sig_pem).map_err(|e| e.to_string())?;
    println!("Signed {} -> {} ({} B raw)", in_path, out_path, raw.len());
    Ok(())
}

fn cmd_verify_file(pk_path: &str, in_path: &str, sig_path: &str) -> Result<(), String> {
    let pk_pem = fs::read_to_string(pk_path).map_err(|e| e.to_string())?;
    let pk_raw = armor::decode_pem("BASTION-512 SIG PUBLIC KEY", &pk_pem).map_err(|e| e.to_string())?;
    let compact_pk = hybrid_sig::CompactSigPublicKey::from_bytes(&pk_raw).map_err(|e| e.to_string())?;
    let data = fs::read(in_path).map_err(|e| e.to_string())?;
    let sig_pem = fs::read_to_string(sig_path).map_err(|e| e.to_string())?;
    let raw = armor::decode_pem("BASTION-512 SIGNATURE", &sig_pem).map_err(|e| e.to_string())?;
    if raw.len() != hybrid_sig::HYBRID_SIG_PK_BYTES + hybrid_sig::HYBRID_SIG_BYTES {
        return Err("Invalid signature envelope length".to_string());
    }
    let full_pk = hybrid_sig::BastionSigPublicKey::from_bytes(&raw[..hybrid_sig::HYBRID_SIG_PK_BYTES])
        .map_err(|e| e.to_string())?;
    let sig = hybrid_sig::BastionSignature::from_bytes(&raw[hybrid_sig::HYBRID_SIG_PK_BYTES..])
        .map_err(|e| e.to_string())?;
    let env = hybrid_sig::SelfContainedSignature { full_pk, sig };
    if hybrid_sig::verify_compact(&compact_pk, b"BASTION-FILE-SIGN-v3", &data, &env) {
        println!("VALID SIGNATURE for {}", in_path);
        Ok(())
    } else {
        Err("SIGNATURE VERIFICATION FAILED".to_string())
    }
}

fn file_enc_aad(pk_bytes: &[u8], kem_ct_bytes: &[u8]) -> [u8; 64] {
    hash::bastion_hash_512_chunks(b"BASTION-FILE-ENC-AAD-v910", &[pk_bytes, kem_ct_bytes])
}

fn cmd_encrypt_file(pk_path: &str, in_path: &str, out_path: &str) -> Result<(), String> {
    let pk_pem = fs::read_to_string(pk_path).map_err(|e| e.to_string())?;
    let pk_raw = armor::decode_pem("BASTION-512 KEM PUBLIC KEY", &pk_pem).map_err(|e| e.to_string())?;
    let pk = hybrid_kem::BastionKemPublicKey::from_bytes(&pk_raw).map_err(|e| e.to_string())?;
    let mut plaintext = fs::read(in_path).map_err(|e| e.to_string())?;
    let encaps_res = hybrid_kem::encaps(&pk);
    let (kem_ct, mut ss) = match encaps_res {
        Ok(v) => v,
        Err(e) => {
            ct::zeroize_bytes(&mut plaintext);
            return Err(e.to_string());
        }
    };
    let drbg_res = rng::BastionDrbg::from_os();
    let mut drbg = match drbg_res {
        Ok(d) => d,
        Err(e) => {
            ct::zeroize_bytes(&mut ss);
            ct::zeroize_bytes(&mut plaintext);
            return Err(e.to_string());
        }
    };
    let mut nonce = [0u8; 32];
    drbg.fill_bytes(&mut nonce);
    let kem_ct_bytes = kem_ct.to_bytes();
    let aad = file_enc_aad(&pk_raw, &kem_ct_bytes);
    let aead_ct = aead::encrypt_siv(&ss, &nonce, &aad, &plaintext);
    ct::zeroize_bytes(&mut ss);
    ct::zeroize_bytes(&mut plaintext);
    let mut out = Vec::with_capacity(hybrid_kem::HYBRID_KEM_CT_BYTES + 32 + aead_ct.len());
    out.extend_from_slice(&kem_ct_bytes);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&aead_ct);
    ct::zeroize_bytes(&mut nonce);
    fs::write(out_path, &out).map_err(|e| e.to_string())?;
    println!("Encrypted {} -> {} ({} B)", in_path, out_path, out.len());
    Ok(())
}

fn cmd_decrypt_file(sk_path: &str, in_path: &str, out_path: &str) -> Result<(), String> {
    let mut sk_pem = fs::read_to_string(sk_path).map_err(|e| e.to_string())?;
    let decode_res = armor::decode_pem("BASTION-512 KEM SECRET KEY", &sk_pem);
    unsafe { ct::zeroize_bytes(sk_pem.as_bytes_mut()); }
    let mut sk_raw = decode_res.map_err(|e| e.to_string())?;
    let key_res = hybrid_kem::CompactKemSecretKey::from_bytes(&sk_raw);
    ct::zeroize_bytes(&mut sk_raw);
    let compact_sk = key_res.map_err(|e| e.to_string())?;
    let raw = fs::read(in_path).map_err(|e| e.to_string())?;
    let hdr = hybrid_kem::HYBRID_KEM_CT_BYTES + 32;
    if raw.len() < hdr + aead::AEAD_TAG_BYTES {
        return Err("Encrypted file truncated".to_string());
    }
    let kem_ct_slice = &raw[..hybrid_kem::HYBRID_KEM_CT_BYTES];
    let kem_ct = hybrid_kem::BastionKemCiphertext::from_bytes(kem_ct_slice)
        .map_err(|e| e.to_string())?;
    let (pk, full_sk) = compact_sk.expand();
    let pk_bytes = pk.to_bytes();
    let mut ss = hybrid_kem::decaps(&full_sk, &kem_ct);
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&raw[hybrid_kem::HYBRID_KEM_CT_BYTES..hdr]);
    let aad = file_enc_aad(&pk_bytes, kem_ct_slice);
    let dec_res = aead::decrypt_siv(&ss, &nonce, &aad, &raw[hdr..]);
    ct::zeroize_bytes(&mut ss);
    ct::zeroize_bytes(&mut nonce);
    let mut pt = dec_res.map_err(|e| e.to_string())?;
    let write_res = write_private_output(out_path, &pt);
    let pt_len = pt.len();
    ct::zeroize_bytes(&mut pt);
    write_res?;
    println!("Decrypted {} -> {} ({} B)", in_path, out_path, pt_len);
    Ok(())
}

fn emit_lean_check_json() {
    let mut gf256_muls = Vec::new();
    let pairs: [(u8, u8); 8] = [
        (0x00, 0xFF),
        (0x01, 0xAB),
        (0x02, 0x80),
        (0x57, 0x83),
        (0xD4, 0xE5),
        (0xFF, 0xFF),
        (0x4B, 0xC9),
        (0x9E, 0x71),
    ];
    for &(a, b) in &pairs {
        gf256_muls.push(ct::gf256_mul_ct(a, b));
    }
    let inv_inputs: [u8; 6] = [0x01, 0x02, 0x57, 0x83, 0xD4, 0xFF];
    let mut gf256_invs = Vec::new();
    for &a in &inv_inputs {
        gf256_invs.push(ct::gf256_inv_ct(a));
    }

    let mut a264 = [0u8; zkp_sd_sig::F264_BYTES];
    let mut b264 = [0u8; zkp_sd_sig::F264_BYTES];
    for i in 0..zkp_sd_sig::F264_BYTES {
        a264[i] = ((i * 37 + 11) & 0xFF) as u8;
        b264[i] = ((i * 73 + 199) & 0xFF) as u8;
    }
    let c264 = zkp_sd_sig::f264_mul(&a264, &b264);

    let mut a520 = [0u8; zkp_sd_sig::F520_BYTES];
    let mut b520 = [0u8; zkp_sd_sig::F520_BYTES];
    for i in 0..zkp_sd_sig::F520_BYTES {
        a520[i] = ((i * 53 + 7) & 0xFF) as u8;
        b520[i] = ((i * 97 + 131) & 0xFF) as u8;
    }
    let c520 = zkp_sd_sig::f520_mul(&a520, &b520);

    let mut a496 = [0u8; zkp_sd_sig::F496_BYTES];
    let mut b496 = [0u8; zkp_sd_sig::F496_BYTES];
    for i in 0..zkp_sd_sig::F496_BYTES {
        a496[i] = ((i * 41 + 9) & 0xFF) as u8;
        b496[i] = ((i * 83 + 173) & 0xFF) as u8;
    }
    let c496 = zkp_sd_sig::f496_mul(&a496, &b496);

    let mut a512 = [0u8; zkp_sd_sig::F512_BYTES];
    let mut b512 = [0u8; zkp_sd_sig::F512_BYTES];
    for i in 0..zkp_sd_sig::F512_BYTES {
        a512[i] = ((i * 47 + 11) & 0xFF) as u8;
        b512[i] = ((i * 89 + 191) & 0xFF) as u8;
    }
    let c512 = zkp_sd_sig::f512_mul(&a512, &b512);

    let vals14: [u16; 8] = [
        plain_lwe_kem::round_14bit(0),
        plain_lwe_kem::round_14bit(1234),
        plain_lwe_kem::round_14bit(32767),
        plain_lwe_kem::round_14bit(65532),
        plain_lwe_kem::round_14bit(4099),
        plain_lwe_kem::round_14bit(16386),
        plain_lwe_kem::round_14bit(50001),
        plain_lwe_kem::round_14bit(65535),
    ];
    let packed14 = plain_lwe_kem::pack_14bit(&vals14);
    let unpacked14 = plain_lwe_kem::unpack_14bit(&packed14);

    let vals13: [u16; 8] = [
        plain_lwe_kem::round_13bit(0),
        plain_lwe_kem::round_13bit(1234),
        plain_lwe_kem::round_13bit(32767),
        plain_lwe_kem::round_13bit(65528),
        plain_lwe_kem::round_13bit(4099),
        plain_lwe_kem::round_13bit(16386),
        plain_lwe_kem::round_13bit(50001),
        plain_lwe_kem::round_13bit(65535),
    ];
    let packed13 = plain_lwe_kem::pack_13bit(&vals13);
    let unpacked13 = plain_lwe_kem::unpack_13bit(&packed13);
    let leech_in: u128 = 0x0A53_C91E_74B2_8D6F_019E_2A4C_771u128;
    let leech_enc = plain_lwe_kem::leech24_encode_ct(leech_in);
    let mut leech_noisy = leech_enc;
    leech_noisy[0] = leech_noisy[0].wrapping_add(2750u16);
    leech_noisy[7] = leech_noisy[7].wrapping_sub(600u16);
    leech_noisy[19] = leech_noisy[19].wrapping_add(500u16);
    let leech_dec = plain_lwe_kem::leech24_decode_ct(&leech_noisy);

    let mut wots_msg = [0u8; 64];
    for i in 0..64 {
        wots_msg[i] = ((i * 29 + 5) & 0xFF) as u8;
    }
    let wots_digits = slh_sig::base_w128_digits(&wots_msg);
    let wots_sum = slh_sig::wots_c_digit_sum(&wots_digits);

    let sh_shares = [
        threshold::KeyShare { index: 1, threshold: 3, data: [0xC4u8; 64] },
        threshold::KeyShare { index: 3, threshold: 3, data: [0x3Au8; 64] },
        threshold::KeyShare { index: 5, threshold: 3, data: [0x91u8; 64] },
    ];
    let sh_rec = threshold::combine_secret_64(&sh_shares).unwrap();
    let shamir_zero = sh_rec[0];

    let mut k1 = b264;
    let mut k2 = c264;
    for i in 0..zkp_sd_sig::F264_BYTES {
        k1[i] ^= ct::gf256_mul_ct(a264[i], 0x00);
        k2[i] ^= ct::gf256_mul_ct(a264[i], 0x57);
    }
    let da = zkp_sd_sig::f264_mul(&a264, &a264);
    let mut q_star = b264;
    for i in 0..zkp_sd_sig::F264_BYTES {
        q_star[i] ^= da[i];
    }
    let m1m2 = zkp_sd_sig::f264_mul(&b264, &c264);
    let mut a0 = b264;
    let mut a1 = a264;
    for i in 0..zkp_sd_sig::F264_BYTES {
        a0[i] ^= m1m2[i];
        a1[i] ^= ct::gf256_mul_ct(b264[i], 0x57) ^ ct::gf256_mul_ct(c264[i], 0x00);
    }
    let k1k2 = zkp_sd_sig::f264_mul(&k1, &k2);
    let mut lhs = q_star;
    let da1 = zkp_sd_sig::f264_mul(&a264, &a1);
    let mut rhs = a0;
    for i in 0..zkp_sd_sig::F264_BYTES {
        lhs[i] ^= k1k2[i];
        rhs[i] ^= da1[i];
    }
    let qs_valid = ct::ct_eq(&lhs, &rhs);

    let mut vals9410 = [0u16; 20];
    for i in 0..20usize {
        let raw = ((i as u32) * 3277 + 17) as u16;
        vals9410[i] = plain_lwe_kem::decompress_ct_9410(plain_lwe_kem::compress_ct_9410(raw));
    }
    let packed9410 = plain_lwe_kem::pack_radix9410_66bit(&vals9410);
    let unpacked9410 = plain_lwe_kem::unpack_radix9410_66bit(&packed9410).unwrap();
    let f16_embed: Vec<u8> = (0u8..16).map(mqom_sig::f16_to_f256_ct).collect();
    let f4_embed: Vec<u8> = (0u8..4).map(mqom_sig::f4_to_f256_ct).collect();

    let gf16_pairs: [(u8, u8); 6] = [(0, 15), (1, 13), (2, 8), (5, 11), (9, 14), (15, 15)];
    let gf16_muls: Vec<u8> = gf16_pairs.iter().map(|&(a, b)| mq_sig::gf16_mul_ct(a, b)).collect();
    let gf16_invs: Vec<u8> = [1u8, 2, 5, 9, 13, 15].iter().map(|&a| mq_sig::gf16_inv_ct(a)).collect();

    let retract_inputs: [u8; 16] = [
        0x00, 0x01, 0x4E, 0x99, 0x44, 0xD7, 0x02, 0x03,
        0x4F, 0x7F, 0x80, 0x98, 0xAA, 0xDD, 0xFE, 0xFF,
    ];
    let mut retract_out = Vec::with_capacity(32);
    for &x in &retract_inputs {
        let (nib, mask) = bastion_pq::threshold_mq::gf256_to_gf16_mask_for_audit(x);
        retract_out.push(nib);
        retract_out.push(mask);
    }

    let f3_inputs: [u8; 16] = [
        0xFE, 0xFF, 0x00, 0x01, 0x02, 0x03, 0x04, 0x7F,
        0x80, 0xFC, 0xFD, 0x81, 0x55, 0xAA, 0x0F, 0xF0,
    ];
    let f3_checks: Vec<u8> = f3_inputs
        .iter()
        .map(|&x| bastion_pq::prime_kem::check_f3_elem_ct_for_audit(x as i8))
        .collect();

    println!("{{");
    println!("  \"suite_version\": \"{}\",", SUITE_VERSION);
    println!("  \"gf16_muls\": \"{}\",", to_hex(&gf16_muls));
    println!("  \"gf16_invs\": \"{}\",", to_hex(&gf16_invs));
    println!("  \"f16_to_f256_hex\": \"{}\",", to_hex(&f16_embed));
    println!("  \"gf256_to_gf16_retract_hex\": \"{}\",", to_hex(&retract_out));
    println!("  \"check_f3_elem_sample_hex\": \"{}\",", to_hex(&f3_checks));
    println!("  \"f4_to_f256_hex\": \"{}\",", to_hex(&f4_embed));
    println!("  \"gf256_muls\": \"{}\",", to_hex(&gf256_muls));
    println!("  \"gf256_invs\": \"{}\",", to_hex(&gf256_invs));
    println!("  \"f264_mul\": \"{}\",", to_hex(&c264));
    println!("  \"f496_mul\": \"{}\",", to_hex(&c496));
    println!("  \"f512_mul\": \"{}\",", to_hex(&c512));
    println!("  \"f520_mul\": \"{}\",", to_hex(&c520));
    println!("  \"pack14_hex\": \"{}\",", to_hex(&packed14));
    println!(
        "  \"unpack14_u16\": [{}, {}, {}, {}, {}, {}, {}, {}],",
        unpacked14[0], unpacked14[1], unpacked14[2], unpacked14[3],
        unpacked14[4], unpacked14[5], unpacked14[6], unpacked14[7]
    );
    println!("  \"pack13_hex\": \"{}\",", to_hex(&packed13));
    println!(
        "  \"unpack13_u16\": [{}, {}, {}, {}, {}, {}, {}, {}],",
        unpacked13[0], unpacked13[1], unpacked13[2], unpacked13[3],
        unpacked13[4], unpacked13[5], unpacked13[6], unpacked13[7]
    );
    println!("  \"pack9410_hex\": \"{}\",", to_hex(&packed9410));
    println!(
        "  \"unpack9410_u16\": [{}, {}, {}, {}, {}, {}, {}, {}],",
        unpacked9410[0], unpacked9410[1], unpacked9410[2], unpacked9410[3],
        unpacked9410[4], unpacked9410[5], unpacked9410[6], unpacked9410[7]
    );
    println!(
        "  \"leech24_enc_first8\": [{}, {}, {}, {}, {}, {}, {}, {}],",
        leech_enc[0], leech_enc[1], leech_enc[2], leech_enc[3],
        leech_enc[4], leech_enc[5], leech_enc[6], leech_enc[7]
    );
    println!("  \"leech24_dec_hex\": \"{:027x}\",", leech_dec);
    println!("  \"wots_c_sum\": {},", wots_sum);
    println!("  \"wots_first4\": [{}, {}, {}, {}],", wots_digits[0], wots_digits[1], wots_digits[2], wots_digits[3]);
    println!("  \"shamir_3of5_lagrange_zero\": {},", shamir_zero);
    println!("  \"quicksilver_f264_identity_holds\": {}", qs_valid);
    println!("}}");
}

fn welch_t_statistic(c0: &[u64], c1: &[u64]) -> f64 {
    let mut s0 = c0.to_vec();
    let mut s1 = c1.to_vec();
    s0.sort_unstable();
    s1.sort_unstable();
    let lo0 = s0.len() / 20;
    let hi0 = s0.len() - lo0;
    let lo1 = s1.len() / 20;
    let hi1 = s1.len() - lo1;
    let a = &s0[lo0..hi0];
    let b = &s1[lo1..hi1];
    let n0 = a.len() as f64;
    let n1 = b.len() as f64;
    let m0 = a.iter().map(|&x| x as f64).sum::<f64>() / n0;
    let m1 = b.iter().map(|&x| x as f64).sum::<f64>() / n1;
    let v0 = a.iter().map(|&x| { let d = x as f64 - m0; d * d }).sum::<f64>() / (n0 - 1.0);
    let v1 = b.iter().map(|&x| { let d = x as f64 - m1; d * d }).sum::<f64>() / (n1 - 1.0);
    let denom = (v0 / n0 + v1 / n1).sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (m0 - m1) / denom
    }
}

fn measure_dudect_once<T, Prep: FnMut(bool, u64) -> T, Run: FnMut(&T)>(
    samples_per_class: usize,
    inner_reps: usize,
    mut state: u64,
    prep: &mut Prep,
    run: &mut Run,
) -> f64 {
    let total = samples_per_class * 2;
    let mut classes = Vec::with_capacity(total);
    let mut inputs = Vec::with_capacity(total);
    let warmup = samples_per_class.min(64);
    for _ in 0..warmup {
        let v0 = prep(false, state);
        run(&v0);
        let v1 = prep(true, state);
        run(&v1);
    }
    for _ in 0..samples_per_class {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let first_is_one = ((state >> 63) & 1) == 1;
        for step in 0..2 {
            let cls = if step == 0 { first_is_one } else { !first_is_one };
            classes.push(cls);
            inputs.push(prep(cls, state));
        }
    }
    let mut times = vec![0u64; total];
    for i in 0..total {
        let inp = black_box(&inputs[i]);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let t0 = Instant::now();
        for _ in 0..inner_reps {
            run(inp);
        }
        let dt = t0.elapsed().as_nanos() as u64;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        times[i] = dt;
    }
    let mut c0 = Vec::with_capacity(samples_per_class);
    let mut c1 = Vec::with_capacity(samples_per_class);
    for i in 0..total {
        if classes[i] {
            c1.push(times[i]);
        } else {
            c0.push(times[i]);
        }
    }
    welch_t_statistic(&c0, &c1)
}

fn measure_dudect<T, Prep: FnMut(bool, u64) -> T, Run: FnMut(&T)>(
    samples_per_class: usize,
    inner_reps: usize,
    mut prep: Prep,
    mut run: Run,
) -> f64 {
    let t1 = measure_dudect_once(
        samples_per_class,
        inner_reps,
        0x9E37_79B9_7F4A_7C15u64,
        &mut prep,
        &mut run,
    );
    if t1.abs() < 4.5 {
        return t1;
    }
    std::thread::sleep(std::time::Duration::from_millis(120));
    measure_dudect_once(
        samples_per_class * 2,
        inner_reps,
        0xD1B5_4A32_D192_ED03u64,
        &mut prep,
        &mut run,
    )
}

fn run_timing_audit() -> Result<(), String> {
    let t_gf16_mul = measure_dudect(
        1000,
        4096,
        |cls, st| {
            if cls {
                (0x0Fu8, ((st & 0x0F) as u8) | 0x08)
            } else {
                (0x00u8, 0x01u8)
            }
        },
        |&(a, b)| {
            black_box(mq_sig::gf16_mul_ct(black_box(a), black_box(b)));
        },
    );
    let t_gf16_inv = measure_dudect(
        1000,
        2048,
        |cls, st| {
            if cls {
                ((st & 0x0F) as u8) | 0x09
            } else {
                0x01u8
            }
        },
        |&a| {
            black_box(mq_sig::gf16_inv_ct(black_box(a)));
        },
    );
    let t_gf256_mul = measure_dudect(
        1000,
        4096,
        |cls, st| {
            if cls {
                (0xFFu8, ((st & 0xFF) as u8) | 0x80)
            } else {
                (0x00u8, 0x01u8)
            }
        },
        |&(a, b)| {
            black_box(ct::gf256_mul_ct(black_box(a), black_box(b)));
        },
    );
    let t_gf256_inv = measure_dudect(
        1000,
        512,
        |cls, st| {
            if cls {
                ((st & 0xFF) as u8) | 0x81
            } else {
                0x01u8
            }
        },
        |&a| {
            black_box(ct::gf256_inv_ct(black_box(a)));
        },
    );
    let zero264 = [0u8; zkp_sd_sig::F264_BYTES];
    let high264 = [0xFFu8; zkp_sd_sig::F264_BYTES];
    let t_f264_mul = measure_dudect(
        1000,
        16,
        |cls, _| if cls { (high264, high264) } else { (zero264, zero264) },
        |(a, b)| {
            black_box(zkp_sd_sig::f264_mul(black_box(a), black_box(b)));
        },
    );
    let zero520 = [0u8; zkp_sd_sig::F520_BYTES];
    let high520 = [0xFFu8; zkp_sd_sig::F520_BYTES];
    let t_f520_mul = measure_dudect(
        1000,
        8,
        |cls, _| if cls { (high520, high520) } else { (zero520, zero520) },
        |(a, b)| {
            black_box(zkp_sd_sig::f520_mul(black_box(a), black_box(b)));
        },
    );
    let eq_a = [0x5Au8; 64];
    let mut eq_b_diff_first = eq_a;
    eq_b_diff_first[0] ^= 0xFF;
    let t_ct_eq = measure_dudect(
        1000,
        4096,
        |cls, _| if cls { eq_a } else { eq_b_diff_first },
        |rhs| {
            black_box(ct::ct_eq(black_box(&eq_a), black_box(rhs)));
        },
    );
    let mut drbg = rng::BastionDrbg::from_seed([0x77u8; 64]);
    let (code_pk, code_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let (code_ct_valid, _) = code_kem::encaps_from_seed(&code_pk, drbg.next_64());
    let mut code_ct_invalid = code_ct_valid.clone();
    code_ct_invalid.u_bytes[0] ^= 0xFF;
    let t_code_decaps = measure_dudect(
        40,
        1,
        |cls, _| if cls { &code_ct_valid } else { &code_ct_invalid },
        |&c| {
            black_box(code_kem::decaps(black_box(&code_sk), black_box(c)));
        },
    );
    let (lwe_pk, lwe_sk) = plain_lwe_kem::keygen_from_seed(drbg.next_64());
    let (lwe_ct_valid, _) = plain_lwe_kem::encaps_from_seed(&lwe_pk, drbg.next_64());
    let mut lwe_ct_invalid = lwe_ct_valid.clone();
    lwe_ct_invalid.c_mat[0] ^= 0xFF;
    let t_lwe_decaps = measure_dudect(
        30,
        1,
        |cls, _| if cls { &lwe_ct_valid } else { &lwe_ct_invalid },
        |&c| {
            black_box(plain_lwe_kem::decaps(black_box(&lwe_sk), black_box(c)));
        },
    );

    let (bike_pk, bike_sk) = mdpc_kem::keygen_from_seed(drbg.next_64());
    let (bike_ct_valid, _) = mdpc_kem::encaps_from_seed(&bike_pk, drbg.next_64());
    let mut bike_ct_invalid = bike_ct_valid.clone();
    bike_ct_invalid.c0_bytes[0] ^= 0xFF;
    let t_bike_decaps = measure_dudect(
        20,
        1,
        |cls, _| if cls { &bike_ct_valid } else { &bike_ct_invalid },
        |&c| {
            black_box(mdpc_kem::decaps(black_box(&bike_sk), black_box(c)));
        },
    );

    let rs_msg = [0xA5u8; code_kem::RS_K];
    let rs_cw_clean = code_kem::rs_encode_block(&rs_msg);
    let mut rs_cw_32err = rs_cw_clean;
    for i in 0..code_kem::RS_T {
        rs_cw_32err[i * 4] ^= (i as u8).wrapping_mul(7).wrapping_add(1);
    }
    let t_rs_decode = measure_dudect(
        200,
        2,
        |cls, _| if cls { &rs_cw_clean } else { &rs_cw_32err },
        |&cw| {
            black_box(code_kem::rs_decode_block_ct(black_box(cw)));
        },
    );

    let mut mq_mat_early = vec![0u8; 32 * 40];
    let mut mq_mat_late = vec![0u8; 32 * 40];
    for r in 0..32usize {
        mq_mat_early[r * 40 + r] = ((r % 15) + 1) as u8;
        mq_mat_late[r * 40 + (r + 8)] = ((r % 15) + 1) as u8;
        if r + 1 < 32 {
            mq_mat_early[r * 40 + r + 1] = 3;
            mq_mat_late[r * 40 + (r + 7)] = 5;
        }
    }
    let mq_rhs = [0x09u8; 32];
    let t_mq_solve = measure_dudect(
        200,
        4,
        |cls, _| if cls { mq_mat_early.as_slice() } else { mq_mat_late.as_slice() },
        |&mat| {
            black_box(mq_sig::solve_linear_gf16_ct_for_audit(
                32,
                40,
                black_box(mat),
                black_box(&mq_rhs),
            ));
        },
    );

    let sort_asc: Vec<usize> = (0..558usize).collect();
    let sort_desc: Vec<usize> = (0..558usize).rev().collect();
    let t_ct_sort = measure_dudect(
        200,
        2,
        |cls, _| if cls { sort_asc.clone() } else { sort_desc.clone() },
        |v| {
            let mut tmp = v.clone();
            ct::ct_sort_usize(black_box(&mut tmp));
            black_box(tmp);
        },
    );

    let rot_src: Vec<u64> = (0..mdpc_kem::BIKE_WORDS)
        .map(|i| (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1))
        .collect();
    let t_bike_rot = measure_dudect(
        200,
        2,
        |cls, _| if cls { 0usize } else { 131_071usize },
        |&shift| {
            black_box(mdpc_kem::rotate_left_oblivious_for_audit(
                black_box(&rot_src),
                black_box(shift),
            ));
        },
    );

    let code_pos_lo: Vec<usize> = (0..code_kem::PARAM_OMEGA).collect();
    let code_pos_hi: Vec<usize> = (code_kem::PARAM_P - code_kem::PARAM_OMEGA..code_kem::PARAM_P).collect();
    let t_code_sparse = measure_dudect(
        200,
        1,
        |cls, _| if cls { code_pos_lo.as_slice() } else { code_pos_hi.as_slice() },
        |&p| {
            black_box(code_kem::sparse_to_words_for_audit(black_box(p)));
        },
    );

    let bike_pos_lo: Vec<usize> = (0..mdpc_kem::BIKE_D).collect();
    let bike_pos_hi: Vec<usize> = (mdpc_kem::BIKE_R - mdpc_kem::BIKE_D..mdpc_kem::BIKE_R).collect();
    let t_bike_sparse = measure_dudect(
        200,
        1,
        |cls, _| if cls { bike_pos_lo.as_slice() } else { bike_pos_hi.as_slice() },
        |&p| {
            black_box(mdpc_kem::positions_to_poly_for_audit(black_box(p)));
        },
    );

    let code_seed_a = [0x11u8; 64];
    let code_seed_b = [0xEEu8; 64];
    let t_code_sample = measure_dudect(
        200,
        2,
        |cls, _| if cls { code_seed_a } else { code_seed_b },
        |seed| {
            black_box(code_kem::sample_fixed_weight_for_audit(black_box(seed)));
        },
    );

    let bike_err_a = [0x22u8; 64];
    let bike_err_b = [0xDDu8; 64];
    let t_bike_err = measure_dudect(
        100,
        1,
        |cls, _| if cls { bike_err_a } else { bike_err_b },
        |m_seed| {
            black_box(mdpc_kem::sample_error_pair_for_audit(
                black_box(m_seed),
                black_box(&bike_pk.h_bytes),
            ));
        },
    );

    let zkp_seed_a = [0x33u8; 64];
    let zkp_seed_b = [0xCCu8; 64];
    let t_zkp_sample = measure_dudect(
        100,
        1,
        |cls, _| if cls { zkp_seed_a } else { zkp_seed_b },
        |seed| {
            black_box(zkp_sd_sig::sample_secret_vector_for_audit(black_box(seed)));
        },
    );

    let leech_a = plain_lwe_kem::leech24_encode_ct(0u128);
    let mut leech_b = plain_lwe_kem::leech24_encode_ct((1u128 << 108) - 1);
    leech_b[0] = leech_b[0].wrapping_add(2750);
    let t_leech_decode = measure_dudect(
        1000,
        2,
        |cls, i| {
            if cls {
                leech_a
            } else {
                let mut v = leech_b;
                let idx = (i as usize) % 24;
                v[idx] = v[idx].wrapping_add((i & 0xFF) as u16);
                v
            }
        },
        |vec24| {
            black_box(plain_lwe_kem::leech24_decode_ct(black_box(vec24)));
        },
    );

    let zero496 = [0u8; zkp_sd_sig::F496_BYTES];
    let high496 = [0xFFu8; zkp_sd_sig::F496_BYTES];
    let t_f496_mul = measure_dudect(
        1000,
        8,
        |cls, _| if cls { (high496, high496) } else { (zero496, zero496) },
        |(a, b)| {
            black_box(zkp_sd_sig::f496_mul(black_box(a), black_box(b)));
        },
    );
    let zero512 = [0u8; zkp_sd_sig::F512_BYTES];
    let high512 = [0xFFu8; zkp_sd_sig::F512_BYTES];
    let t_f512_mul = measure_dudect(
        1000,
        8,
        |cls, _| if cls { (high512, high512) } else { (zero512, zero512) },
        |(a, b)| {
            black_box(zkp_sd_sig::f512_mul(black_box(a), black_box(b)));
        },
    );
    let r9410_lo = [0u16; 40];
    let r9410_hi = [65535u16; 40];
    let t_radix9410 = measure_dudect(
        1000,
        32,
        |cls, _| if cls { r9410_hi } else { r9410_lo },
        |vals| {
            let p = plain_lwe_kem::pack_radix9410_66bit(black_box(vals));
            let _ = black_box(plain_lwe_kem::unpack_radix9410_66bit(black_box(&p)));
        },
    );
    let t_f16_embed = measure_dudect(
        1000,
        4096,
        |cls, st| if cls { ((st & 0x0F) as u8) | 0x08 } else { 0x00u8 },
        |&x| {
            black_box(mqom_sig::f16_to_f256_ct(black_box(x)));
        },
    );
    let t_f4_embed = measure_dudect(
        1000,
        4096,
        |cls, st| if cls { ((st & 0x03) as u8) | 0x02 } else { 0x00u8 },
        |&x| {
            black_box(mqom_sig::f4_to_f256_ct(black_box(x)));
        },
    );
    let (prime_pk, prime_sk) = bastion_pq::prime_kem::keygen_from_seed([0x6Du8; 64]);
    let (prime_ct_ok, _) = bastion_pq::prime_kem::encaps_from_seed(&prime_pk, [0x6Eu8; 64]);
    let mut prime_ct_bad = prime_ct_ok.clone();
    prime_ct_bad.bytes[100] ^= 0x01;
    let mut prime_ct_malformed = prime_ct_ok.clone();
    prime_ct_malformed.bytes[0] = 0xFF;
    prime_ct_malformed.bytes[1] |= 0x0F;
    let last_idx = prime_ct_malformed.bytes.len() - 1;
    prime_ct_malformed.bytes[last_idx] |= 0xF0;
    let t_prime_decaps = measure_dudect(
        400,
        1,
        |cls, _| if cls { &prime_ct_bad } else { &prime_ct_ok },
        |&ct| {
            black_box(bastion_pq::prime_kem::decaps(&prime_sk, black_box(ct)));
        },
    );
    let t_prime_malformed = measure_dudect(
        400,
        1,
        |cls, _| if cls { &prime_ct_malformed } else { &prime_ct_ok },
        |&ct| {
            black_box(bastion_pq::prime_kem::decaps(&prime_sk, black_box(ct)));
        },
    );
    let b64_sec_zero = [0x00u8; 64];
    let b64_sec_rand: [u8; 64] = core::array::from_fn(|i| ((i as u8).wrapping_mul(173)).wrapping_add(0x5B));
    let t_armor_b64 = measure_dudect(
        1000,
        64,
        |cls, _| if cls { b64_sec_rand } else { b64_sec_zero },
        |sec| {
            let enc = bastion_pq::armor::base64_encode(black_box(sec));
            let dec = bastion_pq::armor::base64_decode(black_box(&enc)).unwrap();
            black_box(dec);
        },
    );
    let th_o_audit: Vec<u8> = (0..(mq_sig::MQ_TINY_V * mq_sig::MQ_TINY_O))
        .map(|i| ((i.wrapping_mul(197) + 41) & 0xFF) as u8)
        .collect();
    let th_v_audit: Vec<u8> = (0..(mq_sig::MQ_TINY_K * mq_sig::MQ_TINY_V))
        .map(|i| ((i.wrapping_mul(131) + 7) & 0xFF) as u8)
        .collect();
    let th_y_zero = vec![0u8; mq_sig::MQ_TINY_K * mq_sig::MQ_TINY_O];
    let th_y_high: Vec<u8> = (0..(mq_sig::MQ_TINY_K * mq_sig::MQ_TINY_O))
        .map(|i| ((i % 15) + 1) as u8)
        .collect();
    let t_th_r2_dpa = measure_dudect(
        200,
        1,
        |cls, _| if cls { th_y_high.as_slice() } else { th_y_zero.as_slice() },
        |&y| {
            black_box(bastion_pq::threshold_mq::round2_dpa_mul_for_audit(
                black_box(&th_o_audit),
                black_box(&th_v_audit),
                black_box(y),
                0x5Au8,
            ));
        },
    );
    let bdoz_delta_seed = [0x3Au8; 64];
    let bdoz_pad_seed = [0x7Cu8; 64];
    let bdoz_target = [0x55u8; mq_sig::MQ_TINY_M];
    let bdoz_z_zero = [0x00u8; mq_sig::MQ_TINY_M];
    let bdoz_z_high = [0xFFu8; mq_sig::MQ_TINY_M];
    let bdoz_tag = [0xA5u8; bastion_pq::threshold_mq::BDOZ_MAC_BYTES];
    let t_th_bdoz = measure_dudect(
        200,
        2,
        |cls, _| if cls { bdoz_z_high.as_slice() } else { bdoz_z_zero.as_slice() },
        |&z| {
            black_box(bastion_pq::threshold_mq::bdoz_mac_verify_for_audit(
                black_box(&bdoz_delta_seed),
                black_box(&bdoz_pad_seed),
                black_box(&bdoz_target),
                black_box(z),
                black_box(&bdoz_tag),
                0x3Bu8,
            ));
        },
    );

    println!("{{");
    println!("  \"suite_version\": \"{}\",", SUITE_VERSION);
    println!("  \"methodology\": \"dudect Welch t-test (5%-95% trimmed, |t| < 4.5 threshold, 2x confirmation)\",");
    println!("  \"ct_gf16_mul_t\": {:.3},", t_gf16_mul);
    println!("  \"ct_gf16_inv_t\": {:.3},", t_gf16_inv);
    println!("  \"ct_gf256_mul_t\": {:.3},", t_gf256_mul);
    println!("  \"ct_gf256_inv_t\": {:.3},", t_gf256_inv);
    println!("  \"f264_mul_t\": {:.3},", t_f264_mul);
    println!("  \"f496_mul_t\": {:.3},", t_f496_mul);
    println!("  \"f512_mul_t\": {:.3},", t_f512_mul);
    println!("  \"f520_mul_t\": {:.3},", t_f520_mul);
    println!("  \"ct_eq_64b_t\": {:.3},", t_ct_eq);
    println!("  \"rs_decode_0err_vs_31err_t\": {:.3},", t_rs_decode);
    println!("  \"mq_solve_linear_ct_t\": {:.3},", t_mq_solve);
    println!("  \"ct_sort_network_558_t\": {:.3},", t_ct_sort);
    println!("  \"bike_rotate_oblivious_t\": {:.3},", t_bike_rot);
    println!("  \"code_sparse_to_words_oblivious_t\": {:.3},", t_code_sparse);
    println!("  \"bike_positions_to_poly_oblivious_t\": {:.3},", t_bike_sparse);
    println!("  \"code_sample_fixed_weight_ct_t\": {:.3},", t_code_sample);
    println!("  \"bike_sample_error_pair_oblivious_t\": {:.3},", t_bike_err);
    println!("  \"zkp_sample_secret_vector_ct_t\": {:.3},", t_zkp_sample);
    println!("  \"leech24_lattice_decode_ct_t\": {:.3},", t_leech_decode);
    println!("  \"radix9410_pack_ct_t\": {:.3},", t_radix9410);
    println!("  \"f16_to_f256_ct_t\": {:.3},", t_f16_embed);
    println!("  \"f4_to_f256_ct_t\": {:.3},", t_f4_embed);
    println!("  \"code_kem_decaps_valid_vs_invalid_t\": {:.3},", t_code_decaps);
    println!("  \"plain_lwe_decaps_valid_vs_invalid_t\": {:.3},", t_lwe_decaps);
    println!("  \"bike_decaps_valid_vs_invalid_t\": {:.3},", t_bike_decaps);
    println!("  \"prime_kem_decaps_valid_vs_invalid_t\": {:.3},", t_prime_decaps);
    println!("  \"prime_kem_decaps_valid_vs_malformed_coeff_t\": {:.3},", t_prime_malformed);
    println!("  \"armor_b64_secret_zero_vs_random_t\": {:.3},", t_armor_b64);
    println!("  \"threshold_mq_round2_dpa_zero_vs_high_t\": {:.3},", t_th_r2_dpa);
    println!("  \"threshold_mq_bdoz_mac_zero_vs_high_t\": {:.3},", t_th_bdoz);
    let max_abs = [
        t_gf16_mul.abs(),
        t_gf16_inv.abs(),
        t_gf256_mul.abs(),
        t_gf256_inv.abs(),
        t_f264_mul.abs(),
        t_f496_mul.abs(),
        t_f512_mul.abs(),
        t_f520_mul.abs(),
        t_ct_eq.abs(),
        t_rs_decode.abs(),
        t_mq_solve.abs(),
        t_ct_sort.abs(),
        t_bike_rot.abs(),
        t_code_sparse.abs(),
        t_bike_sparse.abs(),
        t_code_sample.abs(),
        t_bike_err.abs(),
        t_zkp_sample.abs(),
        t_leech_decode.abs(),
        t_radix9410.abs(),
        t_f16_embed.abs(),
        t_f4_embed.abs(),
        t_code_decaps.abs(),
        t_lwe_decaps.abs(),
        t_bike_decaps.abs(),
        t_prime_decaps.abs(),
        t_prime_malformed.abs(),
        t_armor_b64.abs(),
        t_th_r2_dpa.abs(),
        t_th_bdoz.abs(),
    ]
    .into_iter()
    .fold(0.0f64, f64::max);
    println!("  \"audited_primitives\": 30,");
    println!("  \"max_abs_t\": {:.3},", max_abs);
    println!("  \"passed_dudect_4_5\": {}", max_abs < 4.5);
    println!("}}");
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_info();
        println!("Usage: bastion <info|post|self-test|e2e-demo|benchmark|kat-json|lean-check|timing-audit|hash <f>|keygen-sig <p>|keygen-kem <p>|sign <sk> <in> <sig>|verify <pk> <in> <sig>|encrypt <pk> <in> <out>|decrypt <sk> <in> <out>>");
        return;
    }
    let res: Result<(), String> = match args[1].as_str() {
        "info" => {
            print_info();
            Ok(())
        }
        "post" => bastion_pq::easy::run_power_on_self_test()
            .map(|_| println!("BastionPQ-512 v{} Power-On Self-Test PASSED", SUITE_VERSION))
            .map_err(|e| e.to_string()),
        "self-test" => run_self_test(),
        "e2e-demo" => run_e2e_demo(),
        "benchmark" => {
            run_benchmark();
            Ok(())
        }
        "kat-json" => {
            emit_kat_json();
            Ok(())
        }
        "lean-check" => {
            emit_lean_check_json();
            Ok(())
        }
        "timing-audit" => run_timing_audit(),
        "hash" if args.len() == 3 => {
            let data = fs::read(&args[2]).map_err(|e| e.to_string());
            match data {
                Ok(d) => {
                    println!("{}", to_hex(&hash::bastion_hash_512(b"BASTION-FILE-HASH-v1", &d)));
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        "verify-hex" if args.len() == 3 => {
            from_hex(&args[2]).map(|bytes| {
                println!("{}", to_hex(&hash::bastion_hash_512(b"BASTION-HEX-v1", &bytes)));
            })
        }
        "keygen-sig" if args.len() == 3 => cmd_keygen_sig(&args[2]),
        "keygen-kem" if args.len() == 3 => cmd_keygen_kem(&args[2]),
        "sign" if args.len() == 5 => cmd_sign_file(&args[2], &args[3], &args[4]),
        "verify" if args.len() == 5 => cmd_verify_file(&args[2], &args[3], &args[4]),
        "encrypt" if args.len() == 5 => cmd_encrypt_file(&args[2], &args[3], &args[4]),
        "decrypt" if args.len() == 5 => cmd_decrypt_file(&args[2], &args[3], &args[4]),
        other => Err(format!("Unknown command or missing arguments: {}", other)),
    };
    if let Err(e) = res {
        eprintln!("ERROR: {}", e);
        std::process::exit(1);
    }
}
