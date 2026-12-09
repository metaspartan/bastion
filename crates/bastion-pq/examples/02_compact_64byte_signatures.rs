use bastion_pq::{armor, hybrid_sig, rng};

fn main() -> Result<(), &'static str> {
    let mut drbg = rng::BastionDrbg::from_os()?;
    let master_seed = drbg.next_64();

    let compact_sk = hybrid_sig::CompactSigSecretKey::from_bytes(&master_seed)?;
    let (full_pk, full_sk) = compact_sk.expand();
    let compact_pk = hybrid_sig::CompactSigPublicKey::from_full(&full_pk);

    let pk_pem = armor::encode_pem("BASTION-512 SIG PUBLIC KEY", &compact_pk.to_bytes());
    let sk_pem = armor::encode_pem("BASTION-512 SIG SECRET KEY", &compact_sk.to_bytes());

    let decoded_pk_bytes = armor::decode_pem("BASTION-512 SIG PUBLIC KEY", &pk_pem)?;
    let restored_pk = hybrid_sig::CompactSigPublicKey::from_bytes(&decoded_pk_bytes)?;

    let ctx = b"EXAMPLE-02-COMPACT-SIGNATURES";
    let msg = b"100% lattice-free signature authenticated against a 64-byte public key";
    let envelope = hybrid_sig::sign_compact_hedged(&full_sk, ctx, msg, &drbg.next_64());

    assert!(hybrid_sig::verify_compact(&restored_pk, ctx, msg, &envelope));
    assert!(!hybrid_sig::verify_compact(&restored_pk, ctx, b"tampered", &envelope));
    assert!(!hybrid_sig::verify_compact(&restored_pk, b"WRONG-CTX", msg, &envelope));

    println!("Example 02 PASSED:");
    println!("  Compact Public Key: {} bytes (PEM armored {} chars)", compact_pk.to_bytes().len(), pk_pem.len());
    println!("  Compact Secret Key: {} bytes (PEM armored {} chars)", compact_sk.to_bytes().len(), sk_pem.len());
    println!("  Dual Non-Lattice Signature: {} bytes", envelope.sig.to_bytes().len());
    Ok(())
}
