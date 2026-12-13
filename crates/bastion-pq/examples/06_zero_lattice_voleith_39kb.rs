use bastion_pq::{aead, code_kem, rng, zkp_sd_sig, ACTIVE_PROFILE, HAS_UNSTRUCTURED_LATTICE_LEG};

fn main() -> Result<(), &'static str> {
    let mut drbg = rng::BastionDrbg::from_os()?;

    let (kem_pk, kem_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let (kem_ct, ss_sender) = code_kem::encaps_from_seed(&kem_pk, drbg.next_64());
    let ss_receiver = code_kem::decaps(&kem_sk, &kem_ct);
    assert_eq!(ss_sender, ss_receiver);

    let (sig_pk, sig_sk) = zkp_sd_sig::keygen_from_seed(drbg.next_64());
    let transcript = kem_ct.to_bytes();
    let sig = zkp_sd_sig::sign_hedged(&sig_sk, &transcript, &drbg.next_64());
    assert_eq!(sig.len(), zkp_sd_sig::ZKP_SIG_BYTES);
    assert!(zkp_sd_sig::verify(&sig_pk, &transcript, &sig));

    let mut bad_sig = sig.clone();
    bad_sig[200] ^= 0x80;
    assert!(!zkp_sd_sig::verify(&sig_pk, &transcript, &bad_sig));

    let sig_q256 = zkp_sd_sig::sign_q256_hedged(&sig_sk, &transcript, &drbg.next_64());
    assert_eq!(sig_q256.len(), zkp_sd_sig::ZKP_Q256_SIG_BYTES);
    assert!(zkp_sd_sig::verify_q256(&sig_pk, &transcript, &sig_q256));

    let mut nonce = [0u8; 32];
    drbg.fill_bytes(&mut nonce);
    let pt = b"100% lattice-free KEM + 65,576 B 263.5b-QROM VOLEitH ZKP + 512-bit AEAD-SIV";
    let sealed = aead::encrypt_siv(&ss_sender, &nonce, b"zero-lattice-v11", pt);
    let opened = aead::decrypt_siv(&ss_receiver, &nonce, b"zero-lattice-v11", &sealed)?;
    assert_eq!(opened, pt);

    println!("Example 06 PASSED (Profile={}, has_lattice_leg={}):", ACTIVE_PROFILE, HAS_UNSTRUCTURED_LATTICE_LEG);
    println!("  BastionCode-512 KEM:        PK={} B, CT={} B, Wire={} B", code_kem::CODE_PK_BYTES, code_kem::CODE_CT_BYTES, code_kem::CODE_PK_BYTES + code_kem::CODE_CT_BYTES);
    println!("  BastionZKP-SD-512 v11:      PK={} B, Sig={} B, Wire={} B (Full 263.5b QROM)", zkp_sd_sig::ZKP_PK_BYTES, sig.len(), zkp_sd_sig::ZKP_PK_BYTES + sig.len());
    println!("  BastionZKP-SD-512-Q256:     PK={} B, Sig={} B, Wire={} B (Full 263.5b QROM)", zkp_sd_sig::ZKP_PK_BYTES, sig_q256.len(), zkp_sd_sig::ZKP_PK_BYTES + sig_q256.len());
    println!("  BastionAEAD-512-SIV:        Authenticated {} bytes", pt.len());
    Ok(())
}
