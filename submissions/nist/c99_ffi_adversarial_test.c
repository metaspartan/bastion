#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "api.h"

#define CHECK(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); return 1; } } while (0)

int main(void) {
    unsigned char seed[64];
    unsigned char rand64[64];
    unsigned char key[64];
    unsigned char nonce[32];
    memset(seed, 0x42, sizeof(seed));
    memset(rand64, 0x77, sizeof(rand64));
    memset(key, 0x11, sizeof(key));
    memset(nonce, 0x22, sizeof(nonce));

    unsigned char *kem_pk = malloc(BASTION_KEM_PUBLICKEYBYTES);
    unsigned char kem_sk[64];
    unsigned char *kem_ct = malloc(BASTION_KEM_CIPHERTEXTBYTES);
    unsigned char ss1[64], ss2[64];
    unsigned char *mqt_pk = malloc(BASTION_MQ512_TINY_PUBLICKEYBYTES);
    unsigned char *sm = malloc(BASTION_SIGN_MAX_BYTES + 64);
    unsigned char *opened = malloc(64);
    if (!kem_pk || !kem_ct || !mqt_pk || !sm || !opened) {
        free(kem_pk);
        free(kem_ct);
        free(mqt_pk);
        free(sm);
        free(opened);
        return 1;
    }

    CHECK(crypto_kem_keypair_derand(NULL, kem_sk, seed) == -1, "kem kg null pk");
    CHECK(crypto_kem_keypair_derand(kem_pk, NULL, seed) == -1, "kem kg null sk");
    CHECK(crypto_kem_keypair_derand(kem_pk, kem_sk, NULL) == -1, "kem kg null seed");
    CHECK(crypto_kem_keypair_derand(kem_pk, kem_pk, seed) == -1, "kem kg overlap pk==sk");
    CHECK(crypto_kem_keypair_derand(kem_pk, kem_pk + 100, seed) == -1, "kem kg partial overlap");
    CHECK(crypto_kem_keypair_derand(kem_pk, kem_sk, seed) == 0, "kem kg valid");

    CHECK(crypto_kem_enc_derand(kem_ct, kem_ct, kem_pk, seed) == -1, "kem enc overlap ct==ss");
    CHECK(crypto_kem_enc_derand(kem_ct, kem_ct + 100, kem_pk, seed) == -1, "kem enc partial overlap");
    CHECK(crypto_kem_enc_derand(kem_ct, ss1, kem_pk, seed) == 0, "kem enc valid");
    CHECK(crypto_kem_dec(ss2, kem_ct, kem_sk) == 0, "kem dec valid");
    CHECK(memcmp(ss1, ss2, 64) == 0, "kem ss match");

    unsigned char ct_buf[256];
    unsigned char pt_buf[256];
    unsigned long long ctlen = 0, ptlen = 0;

    CHECK(bastion_aead_encrypt(ct_buf, &ctlen, key, nonce, NULL, 0, NULL, 0) == 0, "aead empty pt/aad null ptrs");
    CHECK(ctlen == BASTION_AEAD_TAGBYTES, "aead empty ctlen == 64");
    CHECK(bastion_aead_decrypt(NULL, &ptlen, key, nonce, NULL, 0, ct_buf, ctlen) == 0, "aead decrypt empty with null pt");
    CHECK(ptlen == 0, "aead empty ptlen == 0");

    CHECK(bastion_aead_encrypt(ct_buf, &ctlen, key, nonce, NULL, 1, NULL, 0) == -1, "aead null aad len 1");
    CHECK(bastion_aead_encrypt(ct_buf, &ctlen, key, nonce, NULL, 0, NULL, 1) == -1, "aead null pt len 1");
    CHECK(bastion_aead_encrypt(ct_buf, &ctlen, key, nonce, NULL, 0, pt_buf, UINT64_MAX) == -1, "aead ptlen UINT64_MAX");
    CHECK(bastion_aead_encrypt((unsigned char *)&ctlen, &ctlen, key, nonce, NULL, 0, NULL, 0) == -1, "aead ct overlaps ctlen");

    const unsigned char msg[] = "in-place-aead-and-siv-test-payload";
    memcpy(ct_buf, msg, sizeof(msg));
    CHECK(bastion_aead_encrypt(ct_buf, &ctlen, key, nonce, (const unsigned char *)"aad", 3, ct_buf, sizeof(msg)) == 0, "aead in-place encrypt");
    CHECK(bastion_aead_decrypt(ct_buf, &ptlen, key, nonce, (const unsigned char *)"aad", 3, ct_buf, ctlen) == 0, "aead in-place decrypt");
    CHECK(ptlen == sizeof(msg) && memcmp(ct_buf, msg, sizeof(msg)) == 0, "aead in-place roundtrip");
    CHECK(bastion_aead_decrypt((unsigned char *)&ptlen, &ptlen, key, nonce, (const unsigned char *)"aad", 3, ct_buf, ctlen) == -1, "aead decrypt pt overlaps ptlen");
    ct_buf[0] ^= 1;
    ptlen = 777;
    CHECK(bastion_aead_decrypt(pt_buf, &ptlen, key, nonce, (const unsigned char *)"aad", 3, ct_buf, ctlen) == -1 && ptlen == 0, "aead decrypt tamper zeroes ptlen");
    ptlen = 555;
    CHECK(bastion_aead_decrypt(pt_buf, &ptlen, key, nonce, NULL, 1, ct_buf, ctlen) == -1 && ptlen == 0, "aead decrypt bad aad zeroes ptlen");

    memcpy(ct_buf, msg, sizeof(msg));
    CHECK(bastion_aead_siv_encrypt(ct_buf, &ctlen, key, nonce, NULL, 0, ct_buf, sizeof(msg)) == 0, "siv in-place encrypt");
    CHECK(bastion_aead_siv_decrypt((unsigned char *)&ptlen, &ptlen, key, nonce, NULL, 0, ct_buf, ctlen) == -1, "siv decrypt pt overlaps ptlen");
    CHECK(bastion_aead_siv_decrypt(ct_buf, &ptlen, key, nonce, NULL, 0, ct_buf, ctlen) == 0, "siv in-place decrypt");
    CHECK(ptlen == sizeof(msg) && memcmp(ct_buf, msg, sizeof(msg)) == 0, "siv in-place roundtrip");
    CHECK(bastion_aead_siv_encrypt(ct_buf, &ctlen, key, nonce, NULL, 0, NULL, 0) == 0, "siv empty encrypt");
    ct_buf[0] ^= 1;
    ptlen = 888;
    CHECK(bastion_aead_siv_decrypt(pt_buf, &ptlen, key, nonce, NULL, 0, ct_buf, ctlen) == -1 && ptlen == 0, "siv decrypt tamper zeroes ptlen");
    ct_buf[0] ^= 1;
    CHECK(bastion_aead_siv_decrypt(NULL, &ptlen, key, nonce, NULL, 0, ct_buf, ctlen) == 0 && ptlen == 0, "siv empty decrypt null pt");
    CHECK(bastion_aead_siv_encrypt((unsigned char *)&ctlen, &ctlen, key, nonce, NULL, 0, NULL, 0) == -1, "siv ct overlaps ctlen");

    unsigned char kdf_buf[128];
    memset(kdf_buf, 0x33, sizeof(kdf_buf));
    CHECK(bastion_kdf_extract(kdf_buf, kdf_buf, 32, kdf_buf + 16, 32) == 0, "kdf extract in-place");
    CHECK(bastion_kdf_expand(kdf_buf, 128, kdf_buf, kdf_buf + 32, 32) == 0, "kdf expand in-place overlap");
    CHECK(bastion_kdf_expand(NULL, 0, kdf_buf, NULL, 0) == 0, "kdf expand zero len null out");
    CHECK(bastion_kdf_expand(NULL, 1, kdf_buf, NULL, 0) == -1, "kdf expand len 1 null out");
    CHECK(bastion_kdf_expand(kdf_buf, UINT64_MAX, kdf_buf, NULL, 0) == -1, "kdf expand UINT64_MAX");
    CHECK(bastion_mac_compute(kdf_buf, kdf_buf, kdf_buf, 64) == 0, "mac compute in-place");
    unsigned char mac_tag[64];
    CHECK(bastion_mac_compute(mac_tag, key, NULL, 0) == 0, "mac empty msg null ptr");
    CHECK(bastion_mac_verify(mac_tag, key, NULL, 0) == 0, "mac verify empty msg");
    mac_tag[0] ^= 1;
    CHECK(bastion_mac_verify(mac_tag, key, NULL, 0) == -1, "mac verify tampered");

    unsigned char mqt_sk[64];
    unsigned char mqt_sig[BASTION_MQ512_TINY_SIGBYTES];
    unsigned long long siglen = 0;
    CHECK(bastion_mq512_tiny_keypair_derand(mqt_pk, mqt_pk, seed) == -1, "mqt kg overlap");
    CHECK(bastion_mq512_tiny_keypair_derand(mqt_pk, mqt_sk, seed) == 0, "mqt kg valid");
    CHECK(bastion_mq512_tiny_sign_derand((unsigned char *)&siglen, &siglen, NULL, 0, mqt_sk, rand64) == -1, "mqt sig overlaps siglen");
    CHECK(bastion_mq512_tiny_sign_derand(mqt_sig, &siglen, NULL, 0, mqt_sk, rand64) == 0, "mqt sign empty msg");
    CHECK(siglen == BASTION_MQ512_TINY_SIGBYTES, "mqt siglen exact");
    CHECK(bastion_mq512_tiny_verify(mqt_sig, siglen, NULL, 0, mqt_pk) == 0, "mqt verify empty msg");
    CHECK(bastion_mq512_tiny_verify(mqt_sig, siglen - 1, NULL, 0, mqt_pk) == -1, "mqt verify truncated");
    CHECK(bastion_mq512_tiny_verify(NULL, 0, NULL, 0, mqt_pk) == -1, "mqt verify null sig");

    unsigned char sig_pk[64], sig_sk[64];
    unsigned long long smlen = 0, mlen = 0;
    CHECK(crypto_sign_keypair_derand(sig_pk, sig_pk, seed) == -1, "sig kg overlap");
    CHECK(crypto_sign_keypair_derand(sig_pk, sig_sk, seed) == 0, "sig kg valid");
    CHECK(crypto_sign_derand(sm, &smlen, NULL, 0, sig_sk, rand64) == 0, "sig empty msg");
    CHECK(crypto_sign_open(NULL, &mlen, sm, smlen, sig_pk) == 0 && mlen == 0, "sig open empty with null m");
    CHECK(crypto_sign_derand((unsigned char *)&smlen, &smlen, NULL, 0, sig_sk, rand64) == -1, "sig sm overlaps smlen");
    mlen = 444;
    CHECK(crypto_sign_open(opened, &mlen, sm, 10, sig_pk) == -1 && mlen == 0, "sig open truncated zeroes mlen");
    CHECK(crypto_sign_open(opened, &mlen, sm, UINT64_MAX, sig_pk) == -1 && mlen == 0, "sig open UINT64_MAX zeroes mlen");
    sm[smlen - 1] ^= 1;
    mlen = 999;
    CHECK(crypto_sign_open(opened, &mlen, sm, smlen, sig_pk) == -1 && mlen == 0, "sig open tamper zeroes mlen");
    CHECK(crypto_sign_derand(sm, &smlen, msg, sizeof(msg), sig_sk, rand64) == 0, "sig non-empty msg");
    sm[smlen - 1] ^= 1;
    unsigned long long sig_overlap_len = 0x5566778899AABBCCULL;
    CHECK(crypto_sign_open((unsigned char *)&sig_overlap_len, &sig_overlap_len, sm, smlen, sig_pk) == -1 && sig_overlap_len == 0x5566778899AABBCCULL, "sign_open bad sig with m==mlen preserves sentinel");
    sm[smlen - 1] ^= 1;
    CHECK(crypto_sign_open(sm, &mlen, sm, smlen, sig_pk) == 0 && mlen == sizeof(msg) && memcmp(sm, msg, sizeof(msg)) == 0, "sig open in-place m==sm");

    unsigned char mqom_pk[BASTION_MQOM512_PUBLICKEYBYTES];
    unsigned char mqom_sk[BASTION_MQOM512_SECRETKEYBYTES];
    unsigned char *mqom_sig = malloc(BASTION_MQOM512_SIGBYTES);
    CHECK(mqom_sig != NULL, "mqom alloc");
    CHECK(bastion_mqom512_keypair_derand(mqom_pk, mqom_pk, seed) == -1, "mqom kg overlap");
    CHECK(bastion_mqom512_keypair_derand(mqom_pk, mqom_sk, seed) == 0, "mqom kg valid");
    CHECK(bastion_mqom512_sign_derand((unsigned char *)&siglen, &siglen, NULL, 0, mqom_sk, rand64) == -1, "mqom sig overlaps siglen");
    CHECK(bastion_mqom512_sign_derand(mqom_sig, &siglen, NULL, 0, mqom_sk, rand64) == 0, "mqom sign empty msg");
    CHECK(siglen == BASTION_MQOM512_SIGBYTES, "mqom siglen exact");
    CHECK(bastion_mqom512_verify(mqom_sig, siglen, NULL, 0, mqom_pk) == 0, "mqom verify empty msg");
    CHECK(bastion_mqom512_verify(mqom_sig, siglen - 1, NULL, 0, mqom_pk) == -1, "mqom verify truncated");
    free(mqom_sig);

    uint64_t huge_siglen = ((uint64_t)1 << 50);
    CHECK(bastion_mq512_tiny_verify(mqt_sig, huge_siglen, NULL, 0, mqt_pk) == -1, "mqt verify forged huge siglen");
    CHECK(bastion_mq512_verify(mqt_sig, huge_siglen, NULL, 0, mqt_pk) == -1, "mq verify forged huge siglen");
    CHECK(bastion_mq512_short_verify(mqt_sig, huge_siglen, NULL, 0, mqt_pk) == -1, "mq short verify forged huge siglen");
    CHECK(bastion_mq512_compact_verify(mqt_sig, huge_siglen, NULL, 0, mqt_pk) == -1, "mq compact verify forged huge siglen");
    CHECK(bastion_zkpsd512_verify(mqt_sig, huge_siglen, NULL, 0, mqt_pk) == -1, "zkp verify forged huge siglen");
    CHECK(bastion_zkpsd512_q256_verify(mqt_sig, huge_siglen, NULL, 0, mqt_pk) == -1, "zkp q256 verify forged huge siglen");

    unsigned long long aligned_alias[16];
    memset(aligned_alias, 0x5A, sizeof(aligned_alias));
    CHECK(bastion_aead_encrypt(ct_buf, &aligned_alias[0], (const unsigned char *)aligned_alias, nonce, NULL, 0, msg, sizeof(msg)) == -1, "aead ctlen overlaps key");
    CHECK(bastion_aead_decrypt(pt_buf, &aligned_alias[0], (const unsigned char *)aligned_alias, nonce, NULL, 0, ct_buf, ctlen) == -1, "aead ptlen overlaps key");
    CHECK(bastion_aead_siv_encrypt(ct_buf, &aligned_alias[0], key, (const unsigned char *)aligned_alias, NULL, 0, msg, sizeof(msg)) == -1, "siv ctlen overlaps nonce");
    CHECK(bastion_aead_siv_decrypt(pt_buf, &aligned_alias[0], (const unsigned char *)aligned_alias, nonce, NULL, 0, ct_buf, ctlen) == -1, "siv ptlen overlaps key");
    CHECK(crypto_sign_open(opened, &aligned_alias[0], sm, smlen, (const unsigned char *)aligned_alias) == -1, "sign open mlen overlaps pk");
    CHECK(bastion_mq512_tiny_sign_derand(mqt_sig, &aligned_alias[0], NULL, 0, (const unsigned char *)aligned_alias, rand64) == -1, "mqt siglen overlaps sk");

    CHECK(BASTION_SIGN_BYTES == 133578, "exact BASTION_SIGN_BYTES macro");
    CHECK(bastion_self_test() == 0, "fips140-3 bastion_self_test");
    unsigned char dig512[64];
    CHECK(bastion_hash_512_digest(NULL, msg, sizeof(msg)) == -1, "hash digest null out");
    CHECK(bastion_hash_512_digest(dig512, NULL, 1) == -1, "hash digest null non-empty");
    CHECK(bastion_hash_512_digest(dig512, NULL, 0) == 0, "hash digest empty");

    unsigned char *code_pk = malloc(BASTION_CODE512_PUBLICKEYBYTES);
    unsigned char code_sk[64];
    unsigned char *code_ct = malloc(BASTION_CODE512_CIPHERTEXTBYTES);
    unsigned char zero64[64];
    memset(zero64, 0, sizeof(zero64));
    CHECK(code_pk != NULL && code_ct != NULL, "code alloc");
    CHECK(bastion_code512_kem_keypair(code_pk, code_sk) == 0, "code rand keypair");
    CHECK(bastion_code512_kem_enc(code_ct, ss1, code_pk) == 0, "code rand enc");
    CHECK(bastion_code512_kem_dec(ss2, code_ct, code_sk) == 0 && memcmp(ss1, ss2, 64) == 0, "code rand dec match");
    code_ct[22532] |= 0x80;
    memset(ss2, 0xAA, 64);
    CHECK(bastion_code512_kem_dec(ss2, code_ct, code_sk) == -1 && memcmp(ss2, zero64, 64) == 0, "code malformed ct zeroizes ss");
    free(code_pk);
    free(code_ct);

    kem_ct[22532] |= 0x80;
    memset(ss2, 0xAA, 64);
    CHECK(crypto_kem_dec(ss2, kem_ct, kem_sk) == -1 && memcmp(ss2, zero64, 64) == 0, "kem malformed ct zeroizes ss");

    unsigned char *bike_pk = malloc(BASTION_BIKE512_PUBLICKEYBYTES);
    unsigned char bike_sk[64];
    unsigned char *bike_ct = malloc(BASTION_BIKE512_CIPHERTEXTBYTES);
    CHECK(bike_pk != NULL && bike_ct != NULL && bastion_bike512_keypair_derand(bike_pk, bike_sk, seed) == 0 && bastion_bike512_enc_derand(bike_ct, ss1, bike_pk, rand64) == 0, "bike setup");
    bike_ct[18501] |= 0x80;
    memset(ss2, 0xAA, 64);
    CHECK(bastion_bike512_dec(ss2, bike_ct, bike_sk) == -1 && memcmp(ss2, zero64, 64) == 0, "bike malformed ct zeroizes ss");
    free(bike_pk);
    free(bike_ct);

    unsigned char *tri_pk = malloc(BASTION_TRIKEM_PUBLICKEYBYTES);
    unsigned char tri_sk[64];
    unsigned char *tri_ct = malloc(BASTION_TRIKEM_CIPHERTEXTBYTES);
    CHECK(tri_pk != NULL && tri_ct != NULL && bastion_trikem512_keypair_derand(tri_pk, tri_sk, seed) == 0 && bastion_trikem512_enc_derand(tri_ct, ss1, tri_pk, rand64) == 0, "trikem setup");
    tri_ct[BASTION_TRIKEM_CIPHERTEXTBYTES - 65] |= 0x80;
    memset(ss2, 0xAA, 64);
    CHECK(bastion_trikem512_dec(ss2, tri_ct, tri_sk) == -1 && memcmp(ss2, zero64, 64) == 0, "trikem malformed ct zeroizes ss");
    free(tri_pk);
    free(tri_ct);

    CHECK(bastion_mq512_tiny_keypair(mqt_pk, mqt_sk) == 0, "mqt rand keypair");
    CHECK(bastion_mq512_tiny_sign(mqt_sig, &siglen, msg, sizeof(msg), mqt_sk) == 0 && siglen == BASTION_MQ512_TINY_SIGBYTES, "mqt rand sign");
    CHECK(bastion_mq512_tiny_verify(mqt_sig, siglen, msg, sizeof(msg), mqt_pk) == 0, "mqt rand verify");

    unsigned long long alias_sentinel = 0x1122334455667788ULL;
    unsigned char alias_out[32];
    CHECK(bastion_aead_decrypt(alias_out, &alias_sentinel, key, nonce, msg, sizeof(msg), (const unsigned char *)&alias_sentinel, UINT64_MAX) == -1 && alias_sentinel == 0x1122334455667788ULL, "aead oversized ctlen preserves aliased ptlen");
    CHECK(bastion_aead_siv_decrypt(alias_out, &alias_sentinel, key, nonce, msg, sizeof(msg), (const unsigned char *)&alias_sentinel, UINT64_MAX) == -1 && alias_sentinel == 0x1122334455667788ULL, "siv oversized ctlen preserves aliased ptlen");
    CHECK(crypto_sign_open(alias_out, &alias_sentinel, (const unsigned char *)&alias_sentinel, UINT64_MAX, sig_pk) == -1 && alias_sentinel == 0x1122334455667788ULL, "sign_open oversized smlen preserves aliased mlen");

    unsigned char bad_ct[80];
    memset(bad_ct, 0x5A, sizeof(bad_ct));
    unsigned long long pt_overlap_len = 0x5566778899AABBCCULL;
    CHECK(bastion_aead_decrypt((unsigned char *)&pt_overlap_len, &pt_overlap_len, key, nonce, msg, sizeof(msg), bad_ct, sizeof(bad_ct)) == -1 && pt_overlap_len == 0x5566778899AABBCCULL, "aead bad tag with pt==ptlen preserves sentinel");
    CHECK(bastion_aead_siv_decrypt((unsigned char *)&pt_overlap_len, &pt_overlap_len, key, nonce, msg, sizeof(msg), bad_ct, sizeof(bad_ct)) == -1 && pt_overlap_len == 0x5566778899AABBCCULL, "siv bad tag with pt==ptlen preserves sentinel");
    CHECK(crypto_sign_open((unsigned char *)&pt_overlap_len, &pt_overlap_len, sm, smlen, sig_pk) == -1 && pt_overlap_len == 0x5566778899AABBCCULL, "sign_open bad hdr with m==mlen preserves sentinel");

    unsigned long long huge_alloc_len = (1ULL << 60);
    unsigned long long oom_len_out = 0xAABBCCDDEEFF0011ULL;
    CHECK(bastion_aead_encrypt(ct_buf, &oom_len_out, key, nonce, NULL, 0, pt_buf, huge_alloc_len) == -1 && oom_len_out == 0xAABBCCDDEEFF0011ULL, "aead encrypt can_alloc rejects 2^60");
    CHECK(bastion_aead_siv_encrypt(ct_buf, &oom_len_out, key, nonce, NULL, 0, pt_buf, huge_alloc_len) == -1 && oom_len_out == 0xAABBCCDDEEFF0011ULL, "siv encrypt can_alloc rejects 2^60");
    oom_len_out = 0x123456789ABCDEF0ULL;
    CHECK(bastion_aead_decrypt(pt_buf, &oom_len_out, key, nonce, NULL, 0, ct_buf, huge_alloc_len) == -1 && oom_len_out == 0, "aead decrypt can_alloc rejects 2^60");
    oom_len_out = 0x123456789ABCDEF0ULL;
    CHECK(bastion_aead_siv_decrypt(pt_buf, &oom_len_out, key, nonce, NULL, 0, ct_buf, huge_alloc_len) == -1 && oom_len_out == 0, "siv decrypt can_alloc rejects 2^60");

    unsigned char saved_ct_head[64];
    unsigned char saved_sk[64];
    memcpy(saved_ct_head, kem_ct, 64);
    memcpy(saved_sk, kem_sk, 64);
    CHECK(crypto_kem_dec(kem_ct, kem_ct, kem_sk) == -1 && memcmp(kem_ct, saved_ct_head, 64) == 0, "kem malformed ct with ss==ct preserves ct");
    CHECK(crypto_kem_dec(kem_sk, kem_ct, kem_sk) == -1 && memcmp(kem_sk, saved_sk, 64) == 0, "kem malformed ct with ss==sk preserves sk");

    free(kem_pk);
    free(kem_ct);
    free(mqt_pk);
    free(sm);
    free(opened);
    printf("C99 ADVERSARIAL FFI TORTURE SUITE PASSED (95/95 checks)\n");
    return 0;
}
