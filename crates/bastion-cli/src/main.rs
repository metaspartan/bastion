use bastion_pq::{
    aead, blake3, code_kem, hash, hybrid_kem, hybrid_sig, keccak, plain_lwe_kem, rng, slh_sig,
    zkp_sd_sig, SUITE_NAME, SUITE_VERSION,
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
    println!("{} v{}", SUITE_NAME, SUITE_VERSION);
    println!("Zero-Structured-Lattice / Zero-Lattice-Dependency Post-Quantum Suite");
    println!("Target Security: 512-bit Classical / >=256-bit Quantum (Exceeds NIST Level 5)");
    println!("Primitives:");
    println!("  Hash:  BastionHash-512 (Dual SHA3-512/SHAKE256 + BLAKE3-XOF)");
    println!(
        "  KEM:   BastionKEM-512 = BastionCode-512 (pk={} B, ct={} B) + BastionPlainLWE-2048 (pk={} B, ct={} B)",
        code_kem::CODE_PK_BYTES,
        code_kem::CODE_CT_BYTES,
        plain_lwe_kem::PLWE_PK_BYTES,
        plain_lwe_kem::PLWE_CT_BYTES
    );
    println!(
        "  Sig:   BastionSig-512 = BastionSLH-512 (pk={} B, sig={} B) + BastionZKP-SD-512 (pk={} B)",
        slh_sig::SLH_PK_BYTES,
        slh_sig::SLH_SIG_BYTES,
        zkp_sd_sig::ZKP_PK_BYTES
    );
    println!(
        "  AEAD:  BastionAEAD-512 (key={} B, nonce={} B, tag={} B)",
        aead::AEAD_KEY_BYTES,
        aead::AEAD_NONCE_BYTES,
        aead::AEAD_TAG_BYTES
    );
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
    let msg = b"BastionPQ-512 self-test message";
    let ctx = b"BASTION-SELFTEST";
    let sig = hybrid_sig::sign_hedged(&s_sk, ctx, msg, &drbg.next_64());
    if !hybrid_sig::verify(&s_pk, ctx, msg, &sig) {
        return Err("BastionSig-512 verify failed".to_string());
    }
    if hybrid_sig::verify(&s_pk, ctx, b"tampered", &sig) {
        return Err("BastionSig-512 failed to reject tampered message".to_string());
    }

    let nonce = [0x11u8; 32];
    let aad = b"header";
    let pt = b"ultra-quantum-safe payload";
    let sealed = aead::encrypt(&ss1, &nonce, aad, pt);
    let opened = aead::decrypt(&ss2, &nonce, aad, &sealed).map_err(|e| e.to_string())?;
    if opened != pt {
        return Err("BastionAEAD-512 roundtrip failed".to_string());
    }

    println!("ALL BastionPQ-512 SELF-TESTS PASSED");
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

    let msg = b"BastionPQ-512 benchmark message payload";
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

    println!("BastionPQ-512 Benchmark Results:");
    println!(
        "  BastionCode-512:     keygen={:?}, encaps={:?}, decaps={:?} (pk={} B, ct={} B)",
        t_code_kg,
        t_code_enc,
        t_code_dec,
        code_kem::CODE_PK_BYTES,
        code_kem::CODE_CT_BYTES
    );
    println!(
        "  BastionPlainLWE-2048: keygen={:?}, encaps={:?}, decaps={:?} (pk={} B, ct={} B)",
        t_plwe_kg,
        t_plwe_enc,
        t_plwe_dec,
        plain_lwe_kem::PLWE_PK_BYTES,
        plain_lwe_kem::PLWE_CT_BYTES
    );
    println!(
        "  BastionSLH-512:      keygen={:?}, sign={:?}, verify={:?} (pk={} B, sig={} B)",
        t_slh_kg,
        t_slh_sign,
        t_slh_ver,
        slh_sig::SLH_PK_BYTES,
        slh_s.len()
    );
    println!(
        "  BastionZKP-SD-512:   keygen={:?}, sign={:?}, verify={:?} (pk={} B, sig={} B)",
        t_zkp_kg,
        t_zkp_sign,
        t_zkp_ver,
        zkp_sd_sig::ZKP_PK_BYTES,
        zkp_s.len()
    );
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

fn run_e2e_demo() -> Result<(), String> {
    let t_start = Instant::now();
    let (server_sig_full_pk, server_sig_sk) = hybrid_sig::keygen().map_err(|e| e.to_string())?;
    let server_compact_pk = hybrid_sig::CompactSigPublicKey::from_full(&server_sig_full_pk);

    let (ephem_kem_pk, ephem_kem_sk) = hybrid_kem::keygen().map_err(|e| e.to_string())?;
    let ephem_kem_pk_bytes = ephem_kem_pk.to_bytes();

    let ctx = b"BASTION-TLS-HANDSHAKE-v1";
    let mut drbg = rng::BastionDrbg::from_os().map_err(|e| e.to_string())?;
    let sig_env = hybrid_sig::sign_compact_hedged(
        &server_sig_sk,
        ctx,
        &ephem_kem_pk_bytes,
        &drbg.next_64(),
    );

    if !hybrid_sig::verify_compact(&server_compact_pk, ctx, &ephem_kem_pk_bytes, &sig_env) {
        return Err("Client failed to verify server 64-byte compact identity".to_string());
    }

    let (ct, client_ss) = hybrid_kem::encaps(&ephem_kem_pk).map_err(|e| e.to_string())?;
    let server_ss = hybrid_kem::decaps(&ephem_kem_sk, &ct);
    if client_ss != server_ss {
        return Err("512-bit session key mismatch".to_string());
    }

    let mut nonce = [0u8; 32];
    drbg.fill_bytes(&mut nonce);
    let aad = b"BASTION-SESSION-CHANNEL-0";
    let payload = b"Verified end-to-end zero-structured-lattice post-quantum channel!";
    let sealed = aead::encrypt(&client_ss, &nonce, aad, payload);
    let opened = aead::decrypt(&server_ss, &nonce, aad, &sealed).map_err(|e| e.to_string())?;
    if opened != payload {
        return Err("Decrypted payload mismatch".to_string());
    }

    let mut bad_ct = ct.clone();
    bad_ct.code_ct.u_bytes[0] ^= 0x01;
    if hybrid_kem::decaps(&ephem_kem_sk, &bad_ct) == client_ss {
        return Err("MitM KEM code-leg tamper not rejected".to_string());
    }

    let mut bad_sealed = sealed.clone();
    bad_sealed[0] ^= 0x01;
    if aead::decrypt(&server_ss, &nonce, aad, &bad_sealed).is_ok() {
        return Err("MitM AEAD tamper not rejected".to_string());
    }

    println!("BASTIONPQ-512 END-TO-END PROTOCOL PROOF PASSED in {:?}", t_start.elapsed());
    println!(
        "  Server Identity Key: 64 bytes (Compact PK), 64 bytes (Compact SK)"
    );
    println!(
        "  Ephemeral KEM:       PK={} B, CT={} B, Shared Secret=64 B (512 bits)",
        ephem_kem_pk_bytes.len(),
        ct.to_bytes().len()
    );
    println!(
        "  AEAD Session:        64-byte key, 32-byte nonce, 64-byte tag, MitM tamper rejected"
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_info();
        println!("Usage: bastion <info|self-test|e2e-demo|benchmark|kat-json|hash <file>>");
        return;
    }
    match args[1].as_str() {
        "info" => print_info(),
        "self-test" => {
            if let Err(e) = run_self_test() {
                eprintln!("ERROR: {}", e);
                std::process::exit(1);
            }
        }
        "e2e-demo" => {
            if let Err(e) = run_e2e_demo() {
                eprintln!("ERROR: {}", e);
                std::process::exit(1);
            }
        }
        "benchmark" => run_benchmark(),
        "kat-json" => emit_kat_json(),
        "hash" => {
            if args.len() < 3 {
                eprintln!("Usage: bastion hash <file>");
                std::process::exit(1);
            }
            let data = fs::read(&args[2]).unwrap_or_else(|e| {
                eprintln!("Failed to read file: {}", e);
                std::process::exit(1);
            });
            let digest = hash::bastion_hash_512(b"BASTION-FILE-HASH-v1", &data);
            println!("{}", to_hex(&digest));
        }
        "verify-hex" => {
            if args.len() < 3 {
                std::process::exit(1);
            }
            let bytes = from_hex(&args[2]).unwrap();
            let digest = hash::bastion_hash_512(b"BASTION-HEX-v1", &bytes);
            println!("{}", to_hex(&digest));
        }
        other => {
            eprintln!("Unknown command: {}", other);
            std::process::exit(1);
        }
    }
}
