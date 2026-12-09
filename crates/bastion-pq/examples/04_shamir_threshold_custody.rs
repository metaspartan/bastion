use bastion_pq::{hybrid_kem, rng, threshold};

fn main() -> Result<(), &'static str> {
    let mut drbg = rng::BastionDrbg::from_os()?;
    let master_sk_seed = drbg.next_64();

    let (pk, _) = hybrid_kem::keygen_from_seed(master_sk_seed);
    let (ct, expected_ss) = hybrid_kem::encaps(&pk)?;

    let shares = threshold::split_secret_64(&master_sk_seed, 3, 5)?;
    assert!(threshold::combine_secret_64(&shares[..2]).is_err());

    let quorum = [shares[0].clone(), shares[2].clone(), shares[4].clone()];
    let recovered_seed = threshold::combine_secret_64(&quorum)?;
    assert_eq!(recovered_seed, master_sk_seed);

    let compact_sk = hybrid_kem::CompactKemSecretKey::from_bytes(&recovered_seed)?;
    let (_, recovered_sk) = compact_sk.expand();
    let decapped_ss = hybrid_kem::decaps(&recovered_sk, &ct);
    assert_eq!(decapped_ss, expected_ss);

    println!("Example 04 PASSED:");
    println!("  Split 64-byte BastionKEM-512 master secret into 5 information-theoretic shares (3-of-5 quorum)");
    println!("  2-share recovery rejected; shares {{1, 3, 5}} reconstructed secret and decapsulated 512-bit key");
    Ok(())
}
