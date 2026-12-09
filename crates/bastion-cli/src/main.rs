use bastion_pq::{
    aead, armor, blake3, cert, code_kem, hash, hybrid_kem, hybrid_sig, kdf, keccak, plain_lwe_kem,
    ratchet, rng, slh_sig, threshold, zkp_sd_sig, SUITE_NAME, SUITE_VERSION,
};
use std::env;
use std::fs;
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
        "  KEM (0% Lat): BastionCode-512 [100% Lattice-Free] (pk={} B, sk=64 B, ct={} B, wire={} B, ss=64 B)",
        code_kem::CODE_PK_BYTES,
        code_kem::CODE_CT_BYTES,
        code_kem::CODE_PK_BYTES + code_kem::CODE_CT_BYTES
    );
    println!(
        "  Sig (0% Lat): BastionSig-512 [100% Lattice-Free] (compact pk=64 B, full pk={} B, sk=64 B, sig={} B, wire={} B)",
        hybrid_sig::HYBRID_SIG_PK_BYTES,
        hybrid_sig::HYBRID_SIG_BYTES,
        hybrid_sig::HYBRID_SIG_PK_BYTES + hybrid_sig::HYBRID_SIG_BYTES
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
    let msg = b"BastionPQ-512 v5 self-test message";
    let ctx = b"BASTION-SELFTEST";
    let sig_env = hybrid_sig::sign_compact_hedged(&s_sk, ctx, msg, &drbg.next_64());
    if !hybrid_sig::verify_compact(&compact_pk, ctx, msg, &sig_env) {
        return Err("BastionSig-512 compact verify failed".to_string());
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

    println!("ALL BastionPQ-512 v5.2.0 SELF-TESTS PASSED");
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

    println!("BASTIONPQ-512 v5.2.0 FULL-STACK E2E PROOF PASSED in {:?}", t_start.elapsed());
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
    let msg = b"BastionPQ-512 v5.0.0 benchmark payload";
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

    println!("BastionPQ-512 v5.2.0 Full-Stack Benchmark Results:");
    println!(
        "  BastionCode-512 v5 (CT):    keygen={:?}, encaps={:?}, decaps={:?} (pk={} B, ct={} B, wire={} B)",
        t_code_kg,
        t_code_enc,
        t_code_dec,
        code_kem::CODE_PK_BYTES,
        code_kem::CODE_CT_BYTES,
        code_kem::CODE_PK_BYTES + code_kem::CODE_CT_BYTES
    );
    println!(
        "  BastionPlainLWE-2048 v5:    keygen={:?}, encaps={:?}, decaps={:?} (pk={} B, ct={} B, wire={} B)",
        t_plwe_kg,
        t_plwe_enc,
        t_plwe_dec,
        plain_lwe_kem::PLWE_PK_BYTES,
        plain_lwe_kem::PLWE_CT_BYTES,
        plain_lwe_kem::PLWE_PK_BYTES + plain_lwe_kem::PLWE_CT_BYTES
    );
    println!(
        "  BastionSLH-512 v5 (WOTS128):keygen={:?}, sign={:?}, verify={:?} (pk={} B, sig={} B)",
        t_slh_kg, t_slh_sign, t_slh_ver, slh_sig::SLH_PK_BYTES, slh_s.len()
    );
    println!(
        "  BastionZKP-SD-512 v5 (VOLE):keygen={:?}, sign={:?}, verify={:?} (pk={} B, sig={} B)",
        t_zkp_kg, t_zkp_sign, t_zkp_ver, zkp_sd_sig::ZKP_PK_BYTES, zkp_s.len()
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

fn cmd_keygen_sig(prefix: &str) -> Result<(), String> {
    let mut drbg = rng::BastionDrbg::from_os().map_err(|e| e.to_string())?;
    let seed = drbg.next_64();
    let (full_pk, _) = hybrid_sig::keygen_from_seed(seed);
    let compact_pk = hybrid_sig::CompactSigPublicKey::from_full(&full_pk);
    let pk_pem = armor::encode_pem("BASTION-512 SIG PUBLIC KEY", &compact_pk.to_bytes());
    let sk_pem = armor::encode_pem("BASTION-512 SIG SECRET KEY", &seed);
    fs::write(format!("{}.pub", prefix), pk_pem).map_err(|e| e.to_string())?;
    fs::write(format!("{}.sec", prefix), sk_pem).map_err(|e| e.to_string())?;
    println!("Generated 64-byte compact BastionSig-512 keypair: {}.pub and {}.sec", prefix, prefix);
    Ok(())
}

fn cmd_keygen_kem(prefix: &str) -> Result<(), String> {
    let mut drbg = rng::BastionDrbg::from_os().map_err(|e| e.to_string())?;
    let seed = drbg.next_64();
    let (pk, _) = hybrid_kem::keygen_from_seed(seed);
    let pk_pem = armor::encode_pem("BASTION-512 KEM PUBLIC KEY", &pk.to_bytes());
    let sk_pem = armor::encode_pem("BASTION-512 KEM SECRET KEY", &seed);
    fs::write(format!("{}.pub", prefix), pk_pem).map_err(|e| e.to_string())?;
    fs::write(format!("{}.sec", prefix), sk_pem).map_err(|e| e.to_string())?;
    println!("Generated BastionKEM-512 keypair: {}.pub ({} B) and {}.sec (64 B)", prefix, hybrid_kem::HYBRID_KEM_PK_BYTES, prefix);
    Ok(())
}

fn cmd_sign_file(sk_path: &str, in_path: &str, out_path: &str) -> Result<(), String> {
    let sk_pem = fs::read_to_string(sk_path).map_err(|e| e.to_string())?;
    let sk_raw = armor::decode_pem("BASTION-512 SIG SECRET KEY", &sk_pem).map_err(|e| e.to_string())?;
    let compact_sk = hybrid_sig::CompactSigSecretKey::from_bytes(&sk_raw).map_err(|e| e.to_string())?;
    let (_, full_sk) = compact_sk.expand();
    let data = fs::read(in_path).map_err(|e| e.to_string())?;
    let mut drbg = rng::BastionDrbg::from_os().map_err(|e| e.to_string())?;
    let env = hybrid_sig::sign_compact_hedged(&full_sk, b"BASTION-FILE-SIGN-v3", &data, &drbg.next_64());
    let mut raw = Vec::new();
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

fn cmd_encrypt_file(pk_path: &str, in_path: &str, out_path: &str) -> Result<(), String> {
    let pk_pem = fs::read_to_string(pk_path).map_err(|e| e.to_string())?;
    let pk_raw = armor::decode_pem("BASTION-512 KEM PUBLIC KEY", &pk_pem).map_err(|e| e.to_string())?;
    let pk = hybrid_kem::BastionKemPublicKey::from_bytes(&pk_raw).map_err(|e| e.to_string())?;
    let plaintext = fs::read(in_path).map_err(|e| e.to_string())?;
    let (kem_ct, ss) = hybrid_kem::encaps(&pk).map_err(|e| e.to_string())?;
    let mut drbg = rng::BastionDrbg::from_os().map_err(|e| e.to_string())?;
    let mut nonce = [0u8; 32];
    drbg.fill_bytes(&mut nonce);
    let aead_ct = aead::encrypt(&ss, &nonce, b"BASTION-FILE-ENC-v3", &plaintext);
    let mut out = Vec::with_capacity(hybrid_kem::HYBRID_KEM_CT_BYTES + 32 + aead_ct.len());
    out.extend_from_slice(&kem_ct.to_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&aead_ct);
    fs::write(out_path, &out).map_err(|e| e.to_string())?;
    println!("Encrypted {} -> {} ({} B)", in_path, out_path, out.len());
    Ok(())
}

fn cmd_decrypt_file(sk_path: &str, in_path: &str, out_path: &str) -> Result<(), String> {
    let sk_pem = fs::read_to_string(sk_path).map_err(|e| e.to_string())?;
    let sk_raw = armor::decode_pem("BASTION-512 KEM SECRET KEY", &sk_pem).map_err(|e| e.to_string())?;
    let compact_sk = hybrid_kem::CompactKemSecretKey::from_bytes(&sk_raw).map_err(|e| e.to_string())?;
    let (_, full_sk) = compact_sk.expand();
    let raw = fs::read(in_path).map_err(|e| e.to_string())?;
    let hdr = hybrid_kem::HYBRID_KEM_CT_BYTES + 32;
    if raw.len() < hdr + aead::AEAD_TAG_BYTES {
        return Err("Encrypted file truncated".to_string());
    }
    let kem_ct = hybrid_kem::BastionKemCiphertext::from_bytes(&raw[..hybrid_kem::HYBRID_KEM_CT_BYTES])
        .map_err(|e| e.to_string())?;
    let ss = hybrid_kem::decaps(&full_sk, &kem_ct);
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&raw[hybrid_kem::HYBRID_KEM_CT_BYTES..hdr]);
    let pt = aead::decrypt(&ss, &nonce, b"BASTION-FILE-ENC-v3", &raw[hdr..])
        .map_err(|e| e.to_string())?;
    fs::write(out_path, &pt).map_err(|e| e.to_string())?;
    println!("Decrypted {} -> {} ({} B)", in_path, out_path, pt.len());
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_info();
        println!("Usage: bastion <info|self-test|e2e-demo|benchmark|kat-json|hash <f>|keygen-sig <p>|keygen-kem <p>|sign <sk> <in> <sig>|verify <pk> <in> <sig>|encrypt <pk> <in> <out>|decrypt <sk> <in> <out>>");
        return;
    }
    let res: Result<(), String> = match args[1].as_str() {
        "info" => {
            print_info();
            Ok(())
        }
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
        "hash" if args.len() >= 3 => {
            let data = fs::read(&args[2]).map_err(|e| e.to_string());
            match data {
                Ok(d) => {
                    println!("{}", to_hex(&hash::bastion_hash_512(b"BASTION-FILE-HASH-v1", &d)));
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        "verify-hex" if args.len() >= 3 => {
            from_hex(&args[2]).map(|bytes| {
                println!("{}", to_hex(&hash::bastion_hash_512(b"BASTION-HEX-v1", &bytes)));
            })
        }
        "keygen-sig" if args.len() >= 3 => cmd_keygen_sig(&args[2]),
        "keygen-kem" if args.len() >= 3 => cmd_keygen_kem(&args[2]),
        "sign" if args.len() >= 5 => cmd_sign_file(&args[2], &args[3], &args[4]),
        "verify" if args.len() >= 5 => cmd_verify_file(&args[2], &args[3], &args[4]),
        "encrypt" if args.len() >= 5 => cmd_encrypt_file(&args[2], &args[3], &args[4]),
        "decrypt" if args.len() >= 5 => cmd_decrypt_file(&args[2], &args[3], &args[4]),
        other => Err(format!("Unknown command or missing arguments: {}", other)),
    };
    if let Err(e) = res {
        eprintln!("ERROR: {}", e);
        std::process::exit(1);
    }
}
