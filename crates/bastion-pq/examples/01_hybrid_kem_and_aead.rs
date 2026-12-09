use bastion_pq::{aead, code_kem, hybrid_kem, rng};

fn main() -> Result<(), &'static str> {
    let (pk, sk) = hybrid_kem::keygen()?;
    let (ct, sender_secret) = hybrid_kem::encaps(&pk)?;
    let receiver_secret = hybrid_kem::decaps(&sk, &ct);
    assert_eq!(sender_secret, receiver_secret);

    let mut drbg = rng::BastionDrbg::from_os()?;
    let mut nonce = [0u8; 32];
    drbg.fill_bytes(&mut nonce);

    let aad = b"example-01-hybrid-kem-aead";
    let plaintext = b"Confidential message protected by 512-bit BastionKEM + BastionAEAD";
    let sealed = aead::encrypt(&sender_secret, &nonce, aad, plaintext);
    let opened = aead::decrypt(&receiver_secret, &nonce, aad, &sealed)?;
    assert_eq!(opened, plaintext);

    let (code_pk, code_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let (code_ct, ss_a) = code_kem::encaps_from_seed(&code_pk, drbg.next_64());
    let ss_b = code_kem::decaps(&code_sk, &code_ct);
    assert_eq!(ss_a, ss_b);

    println!("Example 01 PASSED:");
    println!(
        "  BastionKEM-512:  PK={} B, CT={} B, SharedSecret=64 B",
        pk.to_bytes().len(),
        ct.to_bytes().len()
    );
    println!(
        "  BastionCode-512: PK={} B, CT={} B, SharedSecret=64 B (0% lattice)",
        code_pk.to_bytes().len(),
        code_ct.to_bytes().len()
    );
    println!("  BastionAEAD-512: Encrypted & authenticated {} bytes", opened.len());
    Ok(())
}
