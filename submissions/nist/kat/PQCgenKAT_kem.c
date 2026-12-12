#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/api.h"

static void fprint_bstr(FILE *fp, const char *label, const unsigned char *data, size_t len) {
    fprintf(fp, "%s", label);
    for (size_t i = 0; i < len; i++) {
        fprintf(fp, "%02X", data[i]);
    }
    fprintf(fp, "\n");
}

static void derive_seed(unsigned char out[64], int count, unsigned char tag) {
    for (int i = 0; i < 64; i++) {
        out[i] = (unsigned char)((count * 37 + i * 17 + tag) & 0xFF);
    }
}

int main(void) {
    FILE *fp_req = fopen("submissions/nist/kat/PQCkemKAT_bastion512.req", "w");
    FILE *fp_rsp = fopen("submissions/nist/kat/PQCkemKAT_bastion512.rsp", "w");
    if (!fp_req || !fp_rsp) {
        fprintf(stderr, "Failed to open KAT output files\n");
        return 1;
    }

    fprintf(fp_rsp, "# %s\n\n", BASTION_KEM_ALGNAME);

    unsigned char *pk = (unsigned char *)malloc(BASTION_KEM_PUBLICKEYBYTES);
    unsigned char *sk = (unsigned char *)malloc(BASTION_KEM_SECRETKEYBYTES);
    unsigned char *ct = (unsigned char *)malloc(BASTION_KEM_CIPHERTEXTBYTES);
    if (!pk || !sk || !ct) {
        free(pk);
        free(sk);
        free(ct);
        fclose(fp_req);
        fclose(fp_rsp);
        return 8;
    }
    unsigned char ss[BASTION_KEM_BYTES];
    unsigned char ss_dec[BASTION_KEM_BYTES];
    unsigned char seed_kg[64];
    unsigned char seed_enc[64];

    for (int count = 0; count < 3; count++) {
        derive_seed(seed_kg, count, 0x11);
        derive_seed(seed_enc, count, 0x22);

        fprintf(fp_req, "count = %d\n", count);
        fprint_bstr(fp_req, "seed = ", seed_kg, 64);
        fprintf(fp_req, "pk =\nsk =\nct =\nss =\n\n");

        if (crypto_kem_keypair_derand(pk, sk, seed_kg) != 0) {
            fprintf(stderr, "crypto_kem_keypair_derand failed at count %d\n", count);
            return 2;
        }
        if (crypto_kem_enc_derand(ct, ss, pk, seed_enc) != 0) {
            fprintf(stderr, "crypto_kem_enc_derand failed at count %d\n", count);
            return 3;
        }
        if (crypto_kem_dec(ss_dec, ct, sk) != 0) {
            fprintf(stderr, "crypto_kem_dec failed at count %d\n", count);
            return 4;
        }
        if (memcmp(ss, ss_dec, BASTION_KEM_BYTES) != 0) {
            fprintf(stderr, "Shared secret mismatch at count %d\n", count);
            return 5;
        }

        ct[0] ^= 0x01;
        unsigned char ss_bad[BASTION_KEM_BYTES];
        if (crypto_kem_dec(ss_bad, ct, sk) != 0) {
            fprintf(stderr, "Implicit reject decaps failed at count %d\n", count);
            return 6;
        }
        if (memcmp(ss, ss_bad, BASTION_KEM_BYTES) == 0) {
            fprintf(stderr, "Tampered ciphertext produced matching secret at count %d\n", count);
            return 7;
        }
        ct[0] ^= 0x01;

        fprintf(fp_rsp, "count = %d\n", count);
        fprint_bstr(fp_rsp, "seed = ", seed_kg, 64);
        fprint_bstr(fp_rsp, "enc_seed = ", seed_enc, 64);
        fprint_bstr(fp_rsp, "pk_prefix = ", pk, 64);
        fprint_bstr(fp_rsp, "sk = ", sk, BASTION_KEM_SECRETKEYBYTES);
        fprint_bstr(fp_rsp, "ct_prefix = ", ct, 64);
        fprint_bstr(fp_rsp, "ss = ", ss, BASTION_KEM_BYTES);
        fprintf(fp_rsp, "\n");
    }

    free(pk);
    free(sk);
    free(ct);
    fclose(fp_req);
    fclose(fp_rsp);
    printf("PQCgenKAT_kem PASSED: 3 NIST KAT vectors generated and verified (PK=%d B, SK=%d B, CT=%d B, SS=%d B)\n",
           BASTION_KEM_PUBLICKEYBYTES,
           BASTION_KEM_SECRETKEYBYTES,
           BASTION_KEM_CIPHERTEXTBYTES,
           BASTION_KEM_BYTES);
    return 0;
}
