use bastion_pq::{code_kem, hybrid_kem, ratchet, rng};

fn main() -> Result<(), &'static str> {
    let (pk, sk) = hybrid_kem::keygen()?;
    let (ct, ss_alice) = hybrid_kem::encaps(&pk)?;
    let ss_bob = hybrid_kem::decaps(&sk, &ct);
    assert_eq!(ss_alice, ss_bob);

    let (mut alice, mut bob) = ratchet::BastionRatchetSession::init_pair(&ss_alice);

    for idx in 0..3 {
        let text = format!("Epoch 0 forward-secret message #{}", idx);
        let pkt = alice.encrypt_next(b"chat-v3", text.as_bytes());
        let plain = bob.decrypt_next(b"chat-v3", &pkt)?;
        assert_eq!(plain, text.as_bytes());
        assert!(bob.decrypt_next(b"chat-v3", &pkt).is_err());
    }

    let mut drbg = rng::BastionDrbg::from_os()?;
    let (bob_rekey_pk, bob_rekey_sk) = code_kem::keygen_from_seed(drbg.next_64());
    let rekey_pkt = alice.try_rekey_initiate_authenticated(&bob_rekey_pk, drbg.next_64())?;
    bob.rekey_respond_authenticated(&bob_rekey_sk, &rekey_pkt)?;

    let healed_pkt = alice.encrypt_next(b"chat-v3", b"Epoch 1 post-compromise healed payload");
    let healed_plain = bob.decrypt_next(b"chat-v3", &healed_pkt)?;
    assert_eq!(healed_plain, b"Epoch 1 post-compromise healed payload");

    let reply_pkt = bob.encrypt_next(b"chat-v3", b"Bob acknowledges healed epoch 1");
    let reply_plain = alice.decrypt_next(b"chat-v3", &reply_pkt)?;
    assert_eq!(reply_plain, b"Bob acknowledges healed epoch 1");

    println!("Example 03 PASSED:");
    println!("  Forward secrecy: 3 epoch-0 messages verified + replay attacks rejected");
    println!("  Post-compromise healing: re-keyed to epoch {} using 0%-lattice BastionCode-512", alice.epoch());
    Ok(())
}
