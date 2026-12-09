use bastion_pq::{cert, hash, hybrid_kem, hybrid_sig, rng};

fn main() -> Result<(), &'static str> {
    let mut drbg = rng::BastionDrbg::from_os()?;
    let (ca_full_pk, ca_sk) = hybrid_sig::keygen()?;
    let ca_compact_pk = hybrid_sig::CompactSigPublicKey::from_full(&ca_full_pk);

    let (srv_sig_full_pk, _) = hybrid_sig::keygen()?;
    let srv_compact_pk = hybrid_sig::CompactSigPublicKey::from_full(&srv_sig_full_pk);
    let (srv_kem_pk, _) = hybrid_kem::keygen()?;
    let srv_kem_hash = hash::bastion_hash_512(b"CERT-KEM-PKH", &srv_kem_pk.to_bytes());

    let year_2026: u64 = 1_796_790_000;
    let year_12026: u64 = year_2026 + 10_000 * 31_557_600;

    let srv_cert = cert::BastionCertificate::issue_hedged(
        &ca_sk,
        20260001,
        year_2026,
        year_12026,
        cert::CAP_SIGN | cert::CAP_KEY_EXCHANGE,
        "vault.bastion-10000y.org",
        srv_compact_pk,
        srv_kem_hash,
        &drbg.next_64(),
    );

    let wire = srv_cert.to_bytes();
    let parsed = cert::BastionCertificate::from_bytes(&wire)?;

    let year_7026 = year_2026 + 5_000 * 31_557_600;
    assert!(parsed.verify_at(&ca_compact_pk, year_2026));
    assert!(parsed.verify_at(&ca_compact_pk, year_7026));
    assert!(parsed.verify_at(&ca_compact_pk, year_12026));
    assert!(!parsed.verify_at(&ca_compact_pk, year_12026 + 1));

    println!("Example 05 PASSED:");
    println!("  Issued 10,000-year BastionCertificate for '{}'", parsed.subject);
    println!("  Verified valid in Year 2026, Year 7026, and Year 12026 against 64-byte CA public key");
    println!("  Rejected expired timestamp in Year 12026+1s (serialized cert: {} B)", wire.len());
    Ok(())
}
