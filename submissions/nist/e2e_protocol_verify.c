#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "include/api.h"

static void secure_zero(void *p, size_t n) {
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) {
        *vp++ = 0;
    }
}

int main(void) {
    if (bastion_self_test() != 0) {
        fprintf(stderr, "FIPS 140-3 power-on self-test failed\n");
        return 1;
    }

    unsigned char server_sig_pk[BASTION_SIGN_PUBLICKEYBYTES];
    unsigned char server_sig_sk[BASTION_SIGN_SECRETKEYBYTES];
    unsigned char server_kem_sk[BASTION_KEM_SECRETKEYBYTES];
    unsigned char client_ss[BASTION_KEM_BYTES];
    unsigned char server_ss[BASTION_KEM_BYTES];
    unsigned char mitm_ss[BASTION_KEM_BYTES];
    unsigned char decrypted[256];
    memset(server_sig_sk, 0, sizeof(server_sig_sk));
    memset(server_kem_sk, 0, sizeof(server_kem_sk));
    memset(client_ss, 0, sizeof(client_ss));
    memset(server_ss, 0, sizeof(server_ss));
    memset(mitm_ss, 0, sizeof(mitm_ss));
    memset(decrypted, 0, sizeof(decrypted));
    unsigned char *server_kem_pk = NULL;
    unsigned char *signed_ephem = NULL;
    unsigned char *verified_kem_pk = NULL;
    unsigned char *kem_ct = NULL;
    int rc = 0;

    if (crypto_sign_keypair(server_sig_pk, server_sig_sk) != 0) {
        fprintf(stderr, "Server identity keygen failed\n");
        rc = 1;
        goto cleanup;
    }

    server_kem_pk = (unsigned char *)malloc(BASTION_KEM_PUBLICKEYBYTES);
    if (!server_kem_pk || crypto_kem_keypair(server_kem_pk, server_kem_sk) != 0) {
        fprintf(stderr, "Server ephemeral KEM keygen failed\n");
        rc = 2;
        goto cleanup;
    }

    signed_ephem = (unsigned char *)malloc(BASTION_SIGN_BYTES + BASTION_KEM_PUBLICKEYBYTES);
    unsigned long long signed_len = 0;
    if (!signed_ephem || crypto_sign(signed_ephem, &signed_len, server_kem_pk, BASTION_KEM_PUBLICKEYBYTES, server_sig_sk) != 0) {
        fprintf(stderr, "Server signing ephemeral KEM PK failed\n");
        rc = 3;
        goto cleanup;
    }

    verified_kem_pk = (unsigned char *)malloc(BASTION_KEM_PUBLICKEYBYTES);
    unsigned long long verified_len = 0;
    if (!verified_kem_pk || crypto_sign_open(verified_kem_pk, &verified_len, signed_ephem, signed_len, server_sig_pk) != 0) {
        fprintf(stderr, "Client failed to authenticate Server ephemeral key against 64-byte compact PK\n");
        rc = 4;
        goto cleanup;
    }
    if (verified_len != BASTION_KEM_PUBLICKEYBYTES ||
        memcmp(verified_kem_pk, server_kem_pk, BASTION_KEM_PUBLICKEYBYTES) != 0) {
        fprintf(stderr, "Authenticated KEM PK mismatch\n");
        rc = 5;
        goto cleanup;
    }

    signed_ephem[750] ^= 0x01;
    unsigned long long forged_len = 999;
    if (crypto_sign_open(verified_kem_pk, &forged_len, signed_ephem, signed_len, server_sig_pk) == 0 ||
        forged_len != 0) {
        fprintf(stderr, "Active MitM signature tamper was not rejected\n");
        rc = 14;
        goto cleanup;
    }
    signed_ephem[750] ^= 0x01;

    kem_ct = (unsigned char *)malloc(BASTION_KEM_CIPHERTEXTBYTES);
    if (!kem_ct || crypto_kem_enc(kem_ct, client_ss, verified_kem_pk) != 0) {
        fprintf(stderr, "Client KEM encapsulation failed\n");
        rc = 6;
        goto cleanup;
    }

    if (crypto_kem_dec(server_ss, kem_ct, server_kem_sk) != 0) {
        fprintf(stderr, "Server KEM decapsulation failed\n");
        rc = 7;
        goto cleanup;
    }
    if (memcmp(client_ss, server_ss, BASTION_KEM_BYTES) != 0) {
        fprintf(stderr, "512-bit session key mismatch\n");
        rc = 8;
        goto cleanup;
    }

    const unsigned char aad[] = "TLS1.4-BASTIONPQ512-RECORD-0";
    const unsigned char msg[] = "End-to-end verified post-quantum confidential payload via C99 NIST ABI!";
    unsigned char nonce[BASTION_AEAD_NONCEBYTES];
    memset(nonce, 0x5A, sizeof(nonce));

    unsigned char aead_ct[256];
    unsigned long long aead_ct_len = 0;
    if (bastion_aead_encrypt(aead_ct, &aead_ct_len, client_ss, nonce, aad, sizeof(aad) - 1, msg, sizeof(msg) - 1) != 0) {
        fprintf(stderr, "Client AEAD encryption failed\n");
        rc = 9;
        goto cleanup;
    }

    unsigned long long dec_len = 0;
    if (bastion_aead_decrypt(decrypted, &dec_len, server_ss, nonce, aad, sizeof(aad) - 1, aead_ct, aead_ct_len) != 0) {
        fprintf(stderr, "Server AEAD decryption failed\n");
        rc = 10;
        goto cleanup;
    }
    if (dec_len != sizeof(msg) - 1 || memcmp(decrypted, msg, (size_t)dec_len) != 0) {
        fprintf(stderr, "Decrypted plaintext mismatch\n");
        rc = 11;
        goto cleanup;
    }

    aead_ct[aead_ct_len - 1] ^= 0x80;
    unsigned long long tamper_len = 999;
    if (bastion_aead_decrypt(decrypted, &tamper_len, server_ss, nonce, aad, sizeof(aad) - 1, aead_ct, aead_ct_len) == 0 ||
        tamper_len != 0) {
        fprintf(stderr, "Active MitM AEAD tag tamper was not rejected\n");
        rc = 12;
        goto cleanup;
    }

    kem_ct[100] ^= 0x04;
    if (crypto_kem_dec(mitm_ss, kem_ct, server_kem_sk) != 0 ||
        memcmp(mitm_ss, client_ss, BASTION_KEM_BYTES) == 0) {
        fprintf(stderr, "Active MitM KEM ciphertext tamper was not rejected\n");
        rc = 13;
        goto cleanup;
    }

    printf("C99 END-TO-END PROTOCOL VERIFICATION PASSED:\n");
    printf("  0. FIPS 140-3 bastion_self_test() passed\n");
    printf("  1. Server 64-byte compact identity key authenticated ephemeral KEM key (%llu B signed)\n", signed_len);
    printf("  2. Dual-pillar BastionKEM-512 established identical 512-bit session secret (%d B CT)\n", BASTION_KEM_CIPHERTEXTBYTES);
    printf("  3. BastionAEAD-512 encrypted & authenticated application payload (%llu B)\n", dec_len);
    printf("  4. Active MitM attacks on signature, KEM ciphertext, and AEAD tag all rejected.\n");

cleanup:
    secure_zero(server_sig_sk, sizeof(server_sig_sk));
    secure_zero(server_kem_sk, sizeof(server_kem_sk));
    secure_zero(client_ss, sizeof(client_ss));
    secure_zero(server_ss, sizeof(server_ss));
    secure_zero(mitm_ss, sizeof(mitm_ss));
    secure_zero(decrypted, sizeof(decrypted));
    free(server_kem_pk);
    free(signed_ephem);
    free(verified_kem_pk);
    free(kem_ct);
    return rc;
}
