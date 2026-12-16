#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../submissions/nist/include/api.h"

int main(void) {
    unsigned char *pk = (unsigned char *)malloc(BASTION_KEM_PUBLICKEYBYTES);
    unsigned char sk[BASTION_KEM_SECRETKEYBYTES];
    unsigned char *ct = (unsigned char *)malloc(BASTION_KEM_CIPHERTEXTBYTES);
    unsigned char ss_enc[BASTION_KEM_BYTES];
    unsigned char ss_dec[BASTION_KEM_BYTES];

    if (crypto_kem_keypair(pk, sk) != 0) return 1;
    if (crypto_kem_enc(ct, ss_enc, pk) != 0) return 2;
    if (crypto_kem_dec(ss_dec, ct, sk) != 0) return 3;
    if (memcmp(ss_enc, ss_dec, BASTION_KEM_BYTES) != 0) return 4;

    unsigned char prk[64];
    unsigned char derived_key[64];
    unsigned char mac_tag[64];
    const unsigned char salt[] = "c99-quickstart-salt";
    const unsigned char info[] = "c99-quickstart-mac-key";
    const unsigned char msg[] = "Authenticated via BastionPQ-512 v17 C99 ABI";

    if (bastion_kdf_extract(prk, salt, sizeof(salt) - 1, ss_enc, 64) != 0) return 5;
    if (bastion_kdf_expand(derived_key, 64, prk, info, sizeof(info) - 1) != 0) return 6;
    if (bastion_mac_compute(mac_tag, derived_key, msg, sizeof(msg) - 1) != 0) return 7;
    if (bastion_mac_verify(mac_tag, derived_key, msg, sizeof(msg) - 1) != 0) return 8;

    mac_tag[0] ^= 0x01;
    if (bastion_mac_verify(mac_tag, derived_key, msg, sizeof(msg) - 1) == 0) return 9;

    unsigned char zkp_seed[64];
    unsigned char zkp_rand[64];
    memset(zkp_seed, 0x3C, 64);
    memset(zkp_rand, 0x7A, 64);
    unsigned char zkp_pk[BASTION_ZKPSD512_PUBLICKEYBYTES];
    unsigned char zkp_sk[BASTION_ZKPSD512_SECRETKEYBYTES];
    unsigned char *zkp_sig = (unsigned char *)malloc(BASTION_ZKPSD512_SIGBYTES);
    unsigned long long zkp_siglen = 0;

    if (bastion_zkpsd512_keypair_derand(zkp_pk, zkp_sk, zkp_seed) != 0) return 10;
    if (bastion_zkpsd512_sign_derand(zkp_sig, &zkp_siglen, msg, sizeof(msg) - 1, zkp_sk, zkp_rand) != 0) return 11;
    if (zkp_siglen != BASTION_ZKPSD512_SIGBYTES) return 12;
    if (bastion_zkpsd512_verify(zkp_sig, zkp_siglen, msg, sizeof(msg) - 1, zkp_pk) != 0) return 13;

    zkp_sig[200] ^= 0x01;
    if (bastion_zkpsd512_verify(zkp_sig, zkp_siglen, msg, sizeof(msg) - 1, zkp_pk) == 0) return 14;

    unsigned char *zkp_q256_sig = (unsigned char *)malloc(BASTION_ZKPSD512_Q256_SIGBYTES);
    unsigned long long zkp_q256_siglen = 0;
    if (bastion_zkpsd512_q256_sign_derand(zkp_q256_sig, &zkp_q256_siglen, msg, sizeof(msg) - 1, zkp_sk, zkp_rand) != 0) return 15;
    if (zkp_q256_siglen != BASTION_ZKPSD512_Q256_SIGBYTES) return 16;
    if (bastion_zkpsd512_q256_verify(zkp_q256_sig, zkp_q256_siglen, msg, sizeof(msg) - 1, zkp_pk) != 0) return 17;

    zkp_q256_sig[200] ^= 0x01;
    if (bastion_zkpsd512_q256_verify(zkp_q256_sig, zkp_q256_siglen, msg, sizeof(msg) - 1, zkp_pk) == 0) return 18;

    unsigned char *mq_pk = (unsigned char *)malloc(BASTION_MQ512_PUBLICKEYBYTES);
    unsigned char mq_sk[BASTION_MQ512_SECRETKEYBYTES];
    unsigned char mq_sig[BASTION_MQ512_SIGBYTES];
    unsigned long long mq_siglen = 0;
    if (bastion_mq512_keypair_derand(mq_pk, mq_sk, zkp_seed) != 0) return 19;
    if (bastion_mq512_sign_derand(mq_sig, &mq_siglen, msg, sizeof(msg) - 1, mq_sk, zkp_rand) != 0) return 20;
    if (mq_siglen != BASTION_MQ512_SIGBYTES) return 21;
    if (bastion_mq512_verify(mq_sig, mq_siglen, msg, sizeof(msg) - 1, mq_pk) != 0) return 22;
    mq_sig[64] ^= 0x01;
    if (bastion_mq512_verify(mq_sig, mq_siglen, msg, sizeof(msg) - 1, mq_pk) == 0) return 23;

    unsigned char *mqs_pk = (unsigned char *)malloc(BASTION_MQ512_SHORT_PUBLICKEYBYTES);
    unsigned char mqs_sk[BASTION_MQ512_SHORT_SECRETKEYBYTES];
    unsigned char mqs_sig[BASTION_MQ512_SHORT_SIGBYTES];
    unsigned long long mqs_siglen = 0;
    if (bastion_mq512_short_keypair_derand(mqs_pk, mqs_sk, zkp_seed) != 0) return 24;
    if (bastion_mq512_short_sign_derand(mqs_sig, &mqs_siglen, msg, sizeof(msg) - 1, mqs_sk, zkp_rand) != 0) return 25;
    if (mqs_siglen != BASTION_MQ512_SHORT_SIGBYTES) return 26;
    if (bastion_mq512_short_verify(mqs_sig, mqs_siglen, msg, sizeof(msg) - 1, mqs_pk) != 0) return 27;
    mqs_sig[64] ^= 0x01;
    if (bastion_mq512_short_verify(mqs_sig, mqs_siglen, msg, sizeof(msg) - 1, mqs_pk) == 0) return 28;

    unsigned char *bike_pk = (unsigned char *)malloc(BASTION_BIKE512_PUBLICKEYBYTES);
    unsigned char bike_sk[BASTION_BIKE512_SECRETKEYBYTES];
    unsigned char *bike_ct = (unsigned char *)malloc(BASTION_BIKE512_CIPHERTEXTBYTES);
    unsigned char bike_ss1[BASTION_BIKE512_BYTES];
    unsigned char bike_ss2[BASTION_BIKE512_BYTES];
    if (bastion_bike512_keypair_derand(bike_pk, bike_sk, zkp_seed) != 0) return 29;
    if (bastion_bike512_enc_derand(bike_ct, bike_ss1, bike_pk, zkp_rand) != 0) return 30;
    if (bastion_bike512_dec(bike_ss2, bike_ct, bike_sk) != 0) return 31;
    if (memcmp(bike_ss1, bike_ss2, BASTION_BIKE512_BYTES) != 0) return 32;

    unsigned char *mqt_pk = (unsigned char *)malloc(BASTION_MQ512_TINY_PUBLICKEYBYTES);
    unsigned char mqt_sk[BASTION_MQ512_TINY_SECRETKEYBYTES];
    unsigned char mqt_sig[BASTION_MQ512_TINY_SIGBYTES];
    unsigned long long mqt_siglen = 0;
    if (bastion_mq512_tiny_keypair_derand(mqt_pk, mqt_sk, zkp_seed) != 0) return 33;
    if (bastion_mq512_tiny_sign_derand(mqt_sig, &mqt_siglen, msg, sizeof(msg) - 1, mqt_sk, zkp_rand) != 0) return 34;
    if (mqt_siglen != BASTION_MQ512_TINY_SIGBYTES) return 35;
    if (bastion_mq512_tiny_verify(mqt_sig, mqt_siglen, msg, sizeof(msg) - 1, mqt_pk) != 0) return 36;
    mqt_sig[64] ^= 0x01;
    if (bastion_mq512_tiny_verify(mqt_sig, mqt_siglen, msg, sizeof(msg) - 1, mqt_pk) == 0) return 37;

    unsigned char dummy_out[128];
    unsigned long long dummy_len = 0;
    if (bastion_aead_encrypt(dummy_out, &dummy_len, bike_ss1, zkp_seed, NULL, 8, msg, 4) == 0) return 38;
    if (bastion_kdf_extract(dummy_out, NULL, 16, msg, 4) == 0) return 39;
    if (bastion_mac_compute(dummy_out, bike_ss1, NULL, 8) == 0) return 40;
    bike_ct[BASTION_BIKE512_PUBLICKEYBYTES - 1] |= 0x80;
    if (bastion_bike512_dec(bike_ss2, bike_ct, bike_sk) == 0) return 41;

    unsigned char *tri_pk = (unsigned char *)malloc(BASTION_TRIKEM_PUBLICKEYBYTES);
    unsigned char tri_sk[BASTION_TRIKEM_SECRETKEYBYTES];
    unsigned char *tri_ct = (unsigned char *)malloc(BASTION_TRIKEM_CIPHERTEXTBYTES);
    unsigned char tri_ss1[BASTION_TRIKEM_BYTES];
    unsigned char tri_ss2[BASTION_TRIKEM_BYTES];
    if (bastion_trikem512_keypair_derand(tri_pk, tri_sk, zkp_seed) != 0) return 42;
    if (bastion_trikem512_enc_derand(tri_ct, tri_ss1, tri_pk, zkp_rand) != 0) return 43;
    if (bastion_trikem512_dec(tri_ss2, tri_ct, tri_sk) != 0) return 44;
    if (memcmp(tri_ss1, tri_ss2, BASTION_TRIKEM_BYTES) != 0) return 45;

    unsigned char siv_ct[128];
    unsigned char siv_pt[128];
    unsigned long long siv_ctlen = 0, siv_ptlen = 0;
    if (bastion_aead_siv_encrypt(siv_ct, &siv_ctlen, tri_ss1, zkp_seed, msg, 4, msg, sizeof(msg) - 1) != 0) return 46;
    if (bastion_aead_siv_decrypt(siv_pt, &siv_ptlen, tri_ss1, zkp_seed, msg, 4, siv_ct, siv_ctlen) != 0) return 47;
    if (siv_ptlen != sizeof(msg) - 1 || memcmp(siv_pt, msg, sizeof(msg) - 1) != 0) return 48;
    siv_ct[0] ^= 0x01;
    if (bastion_aead_siv_decrypt(siv_pt, &siv_ptlen, tri_ss1, zkp_seed, msg, 4, siv_ct, siv_ctlen) == 0) return 49;

    unsigned char kdf_overlap[64];
    unsigned char kdf_ref[64];
    memcpy(kdf_overlap, "overlap-info-seed", 17);
    if (bastion_kdf_expand(kdf_ref, 64, tri_ss1, kdf_overlap, 17) != 0) return 50;
    if (bastion_kdf_expand(kdf_overlap, 64, tri_ss1, kdf_overlap, 17) != 0) return 51;
    if (memcmp(kdf_overlap, kdf_ref, 64) != 0) return 52;
    if (bastion_kdf_expand(NULL, 0, tri_ss1, msg, 4) != 0) return 53;

    unsigned char empty_ct[64];
    unsigned long long empty_ctlen = 0, empty_ptlen = 99;
    if (bastion_aead_encrypt(empty_ct, &empty_ctlen, tri_ss1, zkp_seed, msg, 4, NULL, 0) != 0) return 54;
    if (empty_ctlen != 64) return 55;
    if (bastion_aead_decrypt(NULL, &empty_ptlen, tri_ss1, zkp_seed, msg, 4, empty_ct, empty_ctlen) != 0) return 56;
    if (empty_ptlen != 0) return 57;

    tri_ct[BASTION_TRIKEM_CIPHERTEXTBYTES - 65] |= 0x80;
    if (bastion_trikem512_dec(tri_ss2, tri_ct, tri_sk) == 0) return 58;
    if (bastion_bike512_keypair_derand(bike_pk, bike_pk, zkp_seed) == 0) return 59;
    if (bastion_bike512_enc_derand(bike_ct, bike_ct, bike_pk, zkp_rand) == 0) return 60;
    if (bastion_trikem512_keypair_derand(tri_pk, tri_pk, zkp_seed) == 0) return 61;
    if (bastion_trikem512_enc_derand(tri_ct, tri_ct, tri_pk, zkp_rand) == 0) return 62;

    unsigned char mqom_pk[BASTION_MQOM512_PUBLICKEYBYTES];
    unsigned char mqom_sk[BASTION_MQOM512_SECRETKEYBYTES];
    unsigned char *mqom_sig = (unsigned char *)malloc(BASTION_MQOM512_SIGBYTES);
    unsigned long long mqom_siglen = 0;
    if (bastion_mqom512_keypair_derand(mqom_pk, mqom_sk, zkp_seed) != 0) return 63;
    if (bastion_mqom512_sign_derand(mqom_sig, &mqom_siglen, msg, sizeof(msg) - 1, mqom_sk, zkp_rand) != 0) return 64;
    if (mqom_siglen != BASTION_MQOM512_SIGBYTES) return 65;
    if (bastion_mqom512_verify(mqom_sig, mqom_siglen, msg, sizeof(msg) - 1, mqom_pk) != 0) return 66;
    mqom_sig[200] ^= 0x01;
    if (bastion_mqom512_verify(mqom_sig, mqom_siglen, msg, sizeof(msg) - 1, mqom_pk) == 0) return 67;

    free(mqom_sig);
    free(tri_pk);
    free(tri_ct);
    free(pk);
    free(ct);
    free(zkp_sig);
    free(zkp_q256_sig);
    free(mq_pk);
    free(mqs_pk);
    free(mqt_pk);
    free(bike_pk);
    free(bike_ct);
    printf("C99 Quickstart Example PASSED (HybridKEM + TriKEM-512 + AEAD-SIV + 36.2 KB BIKE-512 + HKDF/MAC + 37.5 KB MQOM-512 + ZKP + Q256 + 2.19 KB MQ + 1.14 KB MQ-Short + 544 B MQ-Tiny)\n");
    return 0;
}
