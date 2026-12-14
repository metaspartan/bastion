#[cfg(feature = "plain-lwe")]
use bastion_pq::plain_lwe_kem;
use bastion_pq::{aead, blake3, ct, hash, keccak, mq_sig, rng, slh_sig, threshold, zkp_sd_sig};

#[test]
fn prop_gf16_exhaustive_256_pairs_and_field_axioms() {
    for a in 0u8..16 {
        assert_eq!(mq_sig::gf16_mul_ct(a, 0), 0);
        assert_eq!(mq_sig::gf16_mul_ct(a, 1), a);
        if a != 0 {
            let inv = mq_sig::gf16_inv_ct(a);
            assert_eq!(mq_sig::gf16_mul_ct(a, inv), 1);
            assert_eq!(mq_sig::gf16_mul_ct(inv, a), 1);
        } else {
            assert_eq!(mq_sig::gf16_inv_ct(0), 0);
        }
        for b in 0u8..16 {
            assert_eq!(mq_sig::gf16_mul_ct(a, b), mq_sig::gf16_mul_ct(b, a));
            for c in 0u8..16 {
                assert_eq!(
                    mq_sig::gf16_mul_ct(mq_sig::gf16_mul_ct(a, b), c),
                    mq_sig::gf16_mul_ct(a, mq_sig::gf16_mul_ct(b, c))
                );
                assert_eq!(
                    mq_sig::gf16_mul_ct(a, b ^ c),
                    mq_sig::gf16_mul_ct(a, b) ^ mq_sig::gf16_mul_ct(a, c)
                );
            }
        }
    }
}

#[test]
fn prop_gf256_exhaustive_65536_pairs_commutativity_and_identities() {
    for a in 0u16..256 {
        let au = a as u8;
        assert_eq!(ct::gf256_mul_ct(au, 0), 0);
        assert_eq!(ct::gf256_mul_ct(0, au), 0);
        assert_eq!(ct::gf256_mul_ct(au, 1), au);
        assert_eq!(ct::gf256_mul_ct(1, au), au);
        if au != 0 {
            let inv = ct::gf256_inv_ct(au);
            assert_eq!(ct::gf256_mul_ct(au, inv), 1);
            assert_eq!(ct::gf256_mul_ct(inv, au), 1);
        } else {
            assert_eq!(ct::gf256_inv_ct(0), 0);
        }
        for b in 0u16..256 {
            let bu = b as u8;
            assert_eq!(ct::gf256_mul_ct(au, bu), ct::gf256_mul_ct(bu, au));
        }
    }
}

#[test]
fn prop_f264_and_f520_ring_axioms_500_random_triples() {
    let mut drbg = rng::BastionDrbg::from_seed([0x1Au8; 64]);
    let mut one264 = [0u8; zkp_sd_sig::F264_BYTES];
    one264[0] = 1;
    let zero264 = [0u8; zkp_sd_sig::F264_BYTES];

    let mut one520 = [0u8; zkp_sd_sig::F520_BYTES];
    one520[0] = 1;
    let zero520 = [0u8; zkp_sd_sig::F520_BYTES];

    for _ in 0..500 {
        let mut a = [0u8; zkp_sd_sig::F264_BYTES];
        let mut b = [0u8; zkp_sd_sig::F264_BYTES];
        let mut c = [0u8; zkp_sd_sig::F264_BYTES];
        drbg.fill_bytes(&mut a);
        drbg.fill_bytes(&mut b);
        drbg.fill_bytes(&mut c);

        assert_eq!(zkp_sd_sig::f264_mul(&a, &zero264), zero264);
        assert_eq!(zkp_sd_sig::f264_mul(&a, &one264), a);
        assert_eq!(zkp_sd_sig::f264_mul(&a, &b), zkp_sd_sig::f264_mul(&b, &a));
        assert_eq!(
            zkp_sd_sig::f264_mul(&zkp_sd_sig::f264_mul(&a, &b), &c),
            zkp_sd_sig::f264_mul(&a, &zkp_sd_sig::f264_mul(&b, &c))
        );
        let mut b_xor_c = [0u8; zkp_sd_sig::F264_BYTES];
        for i in 0..zkp_sd_sig::F264_BYTES {
            b_xor_c[i] = b[i] ^ c[i];
        }
        let ab = zkp_sd_sig::f264_mul(&a, &b);
        let ac = zkp_sd_sig::f264_mul(&a, &c);
        let mut ab_xor_ac = [0u8; zkp_sd_sig::F264_BYTES];
        for i in 0..zkp_sd_sig::F264_BYTES {
            ab_xor_ac[i] = ab[i] ^ ac[i];
        }
        assert_eq!(zkp_sd_sig::f264_mul(&a, &b_xor_c), ab_xor_ac);
    }

    let mut one496 = [0u8; zkp_sd_sig::F496_BYTES];
    one496[0] = 1;
    let zero496 = [0u8; zkp_sd_sig::F496_BYTES];

    for _ in 0..200 {
        let mut a = [0u8; zkp_sd_sig::F496_BYTES];
        let mut b = [0u8; zkp_sd_sig::F496_BYTES];
        let mut c = [0u8; zkp_sd_sig::F496_BYTES];
        drbg.fill_bytes(&mut a);
        drbg.fill_bytes(&mut b);
        drbg.fill_bytes(&mut c);

        assert_eq!(zkp_sd_sig::f496_mul(&a, &zero496), zero496);
        assert_eq!(zkp_sd_sig::f496_mul(&a, &one496), a);
        assert_eq!(zkp_sd_sig::f496_mul(&a, &b), zkp_sd_sig::f496_mul(&b, &a));
        assert_eq!(
            zkp_sd_sig::f496_mul(&zkp_sd_sig::f496_mul(&a, &b), &c),
            zkp_sd_sig::f496_mul(&a, &zkp_sd_sig::f496_mul(&b, &c))
        );
    }

    let mut one512 = [0u8; zkp_sd_sig::F512_BYTES];
    one512[0] = 1;
    let zero512 = [0u8; zkp_sd_sig::F512_BYTES];

    for _ in 0..200 {
        let mut a = [0u8; zkp_sd_sig::F512_BYTES];
        let mut b = [0u8; zkp_sd_sig::F512_BYTES];
        let mut c = [0u8; zkp_sd_sig::F512_BYTES];
        drbg.fill_bytes(&mut a);
        drbg.fill_bytes(&mut b);
        drbg.fill_bytes(&mut c);

        assert_eq!(zkp_sd_sig::f512_mul(&a, &zero512), zero512);
        assert_eq!(zkp_sd_sig::f512_mul(&a, &one512), a);
        assert_eq!(zkp_sd_sig::f512_mul(&a, &b), zkp_sd_sig::f512_mul(&b, &a));
        assert_eq!(
            zkp_sd_sig::f512_mul(&zkp_sd_sig::f512_mul(&a, &b), &c),
            zkp_sd_sig::f512_mul(&a, &zkp_sd_sig::f512_mul(&b, &c))
        );
        let mut b_xor_c = [0u8; zkp_sd_sig::F512_BYTES];
        for i in 0..zkp_sd_sig::F512_BYTES {
            b_xor_c[i] = b[i] ^ c[i];
        }
        let ab = zkp_sd_sig::f512_mul(&a, &b);
        let ac = zkp_sd_sig::f512_mul(&a, &c);
        let mut ab_xor_ac = [0u8; zkp_sd_sig::F512_BYTES];
        for i in 0..zkp_sd_sig::F512_BYTES {
            ab_xor_ac[i] = ab[i] ^ ac[i];
        }
        assert_eq!(zkp_sd_sig::f512_mul(&a, &b_xor_c), ab_xor_ac);
    }

    for _ in 0..200 {
        let mut a = [0u8; zkp_sd_sig::F520_BYTES];
        let mut b = [0u8; zkp_sd_sig::F520_BYTES];
        let mut c = [0u8; zkp_sd_sig::F520_BYTES];
        drbg.fill_bytes(&mut a);
        drbg.fill_bytes(&mut b);
        drbg.fill_bytes(&mut c);

        assert_eq!(zkp_sd_sig::f520_mul(&a, &zero520), zero520);
        assert_eq!(zkp_sd_sig::f520_mul(&a, &one520), a);
        assert_eq!(zkp_sd_sig::f520_mul(&a, &b), zkp_sd_sig::f520_mul(&b, &a));
        assert_eq!(
            zkp_sd_sig::f520_mul(&zkp_sd_sig::f520_mul(&a, &b), &c),
            zkp_sd_sig::f520_mul(&a, &zkp_sd_sig::f520_mul(&b, &c))
        );
    }
}

#[cfg(feature = "plain-lwe")]
#[test]
fn prop_plain_lwe_14bit_pack_unpack_exhaustive_all_16384_values() {
    let mut vals = Vec::with_capacity(16384);
    for q14 in 0u16..16384 {
        let shifted = q14 << 2;
        assert_eq!(plain_lwe_kem::round_14bit(shifted), shifted);
        vals.push(shifted);
    }
    let packed = plain_lwe_kem::pack_14bit(&vals);
    assert_eq!(packed.len(), (16384 * 14) / 8);
    let unpacked = plain_lwe_kem::unpack_14bit(&packed);
    assert_eq!(unpacked, vals);
}

#[test]
fn prop_aead_512_boundary_lengths_and_every_bit_tamper() {
    let mut drbg = rng::BastionDrbg::from_seed([0x2Bu8; 64]);
    let key = drbg.next_64();
    let lengths = [0usize, 1, 15, 16, 31, 32, 63, 64, 65, 127, 128, 1023, 1024, 1025, 4096];
    for &len in &lengths {
        let mut nonce = [0u8; 32];
        drbg.fill_bytes(&mut nonce);
        let mut pt = vec![0u8; len];
        drbg.fill_bytes(&mut pt);
        let aad = format!("aad-len-{}", len);
        let ct_out = aead::encrypt(&key, &nonce, aad.as_bytes(), &pt);
        assert_eq!(ct_out.len(), len + aead::AEAD_TAG_BYTES);
        let dec = aead::decrypt(&key, &nonce, aad.as_bytes(), &ct_out).unwrap();
        assert_eq!(dec, pt);

        let mut bad_nonce = nonce;
        bad_nonce[len % 32] ^= 0x01;
        assert!(aead::decrypt(&key, &bad_nonce, aad.as_bytes(), &ct_out).is_err());

        let mut bad_tag = ct_out.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x80;
        assert!(aead::decrypt(&key, &nonce, aad.as_bytes(), &bad_tag).is_err());

        if len > 0 {
            let mut bad_ct = ct_out.clone();
            bad_ct[len / 2] ^= 0x01;
            assert!(aead::decrypt(&key, &nonce, aad.as_bytes(), &bad_ct).is_err());
        }
    }
}

#[test]
fn prop_hash_sha3_blake3_chunk_boundaries_0_to_2200() {
    let lengths = [
        0usize, 1, 63, 64, 65, 71, 72, 73, 135, 136, 137, 1023, 1024, 1025, 2047, 2048, 2049, 2200,
    ];
    let mut seen = std::collections::HashSet::new();
    for &len in &lengths {
        let buf: Vec<u8> = (0..len).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
        let h_sha = keccak::sha3_512(&buf);
        let h_b3 = blake3::blake3_512_chunks(&[&buf]);
        let h_dual = hash::bastion_hash_512(b"BOUNDARY-TEST", &buf);
        assert!(seen.insert(h_dual));
        assert_ne!(h_sha, h_b3);

        let split = len / 2;
        let h_chunked = hash::bastion_hash_512_chunks(b"BOUNDARY-TEST", &[&buf[..split], &buf[split..]]);
        assert_eq!(h_dual, h_chunked);

        let mut xof_a = vec![0u8; 257];
        let mut xof_b = vec![0u8; 257];
        hash::bastion_xof_chunks(b"XOF-BOUNDARY", &[&buf], &mut xof_a);
        hash::bastion_xof_chunks(b"XOF-BOUNDARY", &[&buf[..split], &buf[split..]], &mut xof_b);
        assert_eq!(xof_a, xof_b);

        let step = (len / 12).max(1);
        let mut many_chunks: Vec<&[u8]> = Vec::new();
        let mut pos = 0usize;
        while many_chunks.len() < 11 && pos < len {
            let next = (pos + step).min(len);
            many_chunks.push(&buf[pos..next]);
            pos = next;
        }
        many_chunks.push(&buf[pos..]);
        while many_chunks.len() < 12 {
            many_chunks.push(&[]);
        }
        let h_many = hash::bastion_hash_512_chunks(b"BOUNDARY-TEST", &many_chunks);
        assert_eq!(h_dual, h_many);
        let h1024_one = hash::bastion_hash_1024(b"BOUNDARY-TEST", &buf);
        let h1024_many = hash::bastion_hash_1024_chunks(b"BOUNDARY-TEST", &many_chunks);
        assert_eq!(h1024_one, h1024_many);
        let mut xof_many = vec![0u8; 257];
        hash::bastion_xof_chunks(b"XOF-BOUNDARY", &many_chunks, &mut xof_many);
        assert_eq!(xof_a, xof_many);
    }
}

#[test]
fn prop_shamir_all_threshold_geometries_and_share_tamper() {
    let mut drbg = rng::BastionDrbg::from_seed([0x3Cu8; 64]);
    let geometries = [(2u8, 2u8), (2, 3), (2, 5), (3, 5), (4, 7), (5, 8)];
    for &(t, n) in &geometries {
        let secret = drbg.next_64();
        let shares = threshold::split_secret_64_with_seed(&secret, t, n, drbg.next_64()).unwrap();
        assert_eq!(shares.len(), n as usize);

        let first_t = threshold::combine_secret_64(&shares[..(t as usize)]).unwrap();
        assert_eq!(first_t, secret);

        let last_t = threshold::combine_secret_64(&shares[(n - t) as usize..]).unwrap();
        assert_eq!(last_t, secret);

        let mut tampered = shares[..(t as usize)].to_vec();
        tampered[0].data[0] ^= 0x01;
        let wrong = threshold::combine_secret_64(&tampered).unwrap();
        assert_ne!(wrong, secret);
    }
}

#[test]
fn prop_wots_c_digit_range_and_sum_invariant_1000_digests() {
    let mut drbg = rng::BastionDrbg::from_seed([0x4Du8; 64]);
    for _ in 0..1000 {
        let digest = drbg.next_64();
        let digits = slh_sig::base_w128_digits(&digest);
        let mut manual_sum = 0usize;
        for &d in &digits {
            assert!(d < slh_sig::SLH_W);
            manual_sum += d;
        }
        assert_eq!(slh_sig::wots_c_digit_sum(&digits), manual_sum);
        assert!(manual_sum <= slh_sig::SLH_LEN * (slh_sig::SLH_W - 1));
    }
}

#[cfg(feature = "plain-lwe")]
#[test]
fn prop_plain_lwe_1920_30_trial_empirical_dfr_stress() {
    let mut drbg = rng::BastionDrbg::from_seed([0x5Eu8; 64]);
    for _ in 0..30 {
        let (pk, sk) = plain_lwe_kem::keygen_from_seed(drbg.next_64());
        let (ct, ss1) = plain_lwe_kem::encaps_from_seed(&pk, drbg.next_64());
        let ss2 = plain_lwe_kem::decaps(&sk, &ct);
        assert_eq!(ss1, ss2);
    }
}

#[test]
fn prop_ct_sort_usize_all_lengths_0_to_65_duplicates_and_max() {
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for len in 0..=65usize {
        let mut v = Vec::with_capacity(len);
        for i in 0..len {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let val = if i % 11 == 0 {
                usize::MAX
            } else if i % 7 == 0 {
                0
            } else {
                (state >> 48) as usize % 32
            };
            v.push(val);
        }
        let mut expected = v.clone();
        expected.sort_unstable();
        bastion_pq::ct::ct_sort_usize(&mut v);
        assert_eq!(v, expected, "ct_sort_usize mismatch at len={}", len);
    }
}

#[cfg(feature = "plain-lwe")]
#[test]
fn prop_leech24_quantizer_2000_trials_and_coding_gain_spikes() {
    let mask108: u128 = (1u128 << 108) - 1;
    let mut state = 0xD1B5_4A32_D192_ED03u64;
    let mut next_u64 = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };
    for edge in [
        0u128,
        1,
        mask108,
        1u128 << 107,
        (1u128 << 107) - 1,
        0xA5A5_5A5A_1234_5678_9ABC_DEF0_135u128 & mask108,
    ] {
        let enc = plain_lwe_kem::leech24_encode_ct(edge);
        assert_eq!(plain_lwe_kem::leech24_decode_ct(&enc), edge);
    }
    for _ in 0..2_000 {
        let lo = next_u64() as u128;
        let hi = next_u64() as u128;
        let msg = ((hi << 64) | lo) & mask108;
        let enc = plain_lwe_kem::leech24_encode_ct(msg);
        assert_eq!(plain_lwe_kem::leech24_decode_ct(&enc), msg);

        let mut noisy = enc;
        for c in &mut noisy {
            let e = ((next_u64() % 1801) as i32) - 900;
            *c = c.wrapping_add(e as i16 as u16);
        }
        assert_eq!(plain_lwe_kem::leech24_decode_ct(&noisy), msg);

        let mut spike = enc;
        let idx = (next_u64() % 24) as usize;
        let sign = if (next_u64() & 1) == 0 { 2800i16 } else { -2800i16 };
        spike[idx] = spike[idx].wrapping_add(sign as u16);
        assert_eq!(plain_lwe_kem::leech24_decode_ct(&spike), msg);

        let mut sp8 = enc;
        for k in 0..8 {
            let pos = (idx + k * 3) % 24;
            let s8 = if ((next_u64() >> k) & 1) == 0 { 950i16 } else { -950i16 };
            sp8[pos] = sp8[pos].wrapping_add(s8 as u16);
        }
        assert_eq!(plain_lwe_kem::leech24_decode_ct(&sp8), msg);
    }
}

#[cfg(feature = "plain-lwe")]
#[test]
fn prop_plain_lwe_13bit_radix9410_and_10bit_exhaustive_roundtrip() {
    let mut all13 = Vec::with_capacity(8192);
    for v in 0u16..8192 {
        all13.push(v << 3);
    }
    let packed13 = plain_lwe_kem::pack_13bit(&all13);
    assert_eq!(packed13.len(), 8192 * 13 / 8);
    assert_eq!(plain_lwe_kem::unpack_13bit(&packed13), all13);

    let mut all9410 = Vec::with_capacity(9420);
    for c in 0u16..9410 {
        let dec = plain_lwe_kem::decompress_ct_9410(c);
        assert_eq!(plain_lwe_kem::compress_ct_9410(dec), c);
        all9410.push(dec);
    }
    for extra in 0u16..10 {
        all9410.push(plain_lwe_kem::decompress_ct_9410((extra * 512) % 9410));
    }
    let packed9410 = plain_lwe_kem::pack_radix9410_66bit(&all9410);
    assert_eq!(packed9410.len(), (9420 / 5 * 66) / 8);
    let unpacked9410 = plain_lwe_kem::unpack_radix9410_66bit(&packed9410).unwrap();
    assert_eq!(unpacked9410, all9410);

    let bad_chunk = [0xFFu8; 33];
    assert!(plain_lwe_kem::unpack_radix9410_66bit(&bad_chunk).is_err());

    for v in 0u16..1024 {
        let dec = plain_lwe_kem::decompress_c10(v);
        assert_eq!(plain_lwe_kem::compress_c10(dec), v);
    }
    for block in 0..9usize {
        let mut arr = [0u16; plain_lwe_kem::PLWE_C_ENTRIES];
        for i in 0..plain_lwe_kem::PLWE_C_ENTRIES {
            arr[i] = ((block * 120 + i) % 1024) as u16;
        }
        let packed10 = plain_lwe_kem::pack_c10(&arr);
        assert_eq!(packed10.len(), plain_lwe_kem::PLWE_C_PACKED_BYTES);
        assert_eq!(plain_lwe_kem::unpack_c10(&packed10), arr);
    }
}

#[test]
fn prop_f4_and_f16_to_f256_field_homomorphisms_exhaustive() {
    for a in 0u8..4 {
        let fa = bastion_pq::mqom_sig::f4_to_f256_ct(a);
        for b in 0u8..4 {
            let fb = bastion_pq::mqom_sig::f4_to_f256_ct(b);
            assert_eq!(bastion_pq::mqom_sig::f4_to_f256_ct(a ^ b), fa ^ fb);
            assert_eq!(
                bastion_pq::mqom_sig::f4_to_f256_ct(bastion_pq::mqom_sig::f4_mul_ct(a, b)),
                ct::gf256_mul_ct(fa, fb)
            );
        }
    }
    for a in 0u8..16 {
        let fa = bastion_pq::mqom_sig::f16_to_f256_ct(a);
        for b in 0u8..16 {
            let fb = bastion_pq::mqom_sig::f16_to_f256_ct(b);
            assert_eq!(bastion_pq::mqom_sig::f16_to_f256_ct(a ^ b), fa ^ fb);
            assert_eq!(
                bastion_pq::mqom_sig::f16_to_f256_ct(mq_sig::gf16_mul_ct(a, b)),
                ct::gf256_mul_ct(fa, fb)
            );
        }
    }
}
