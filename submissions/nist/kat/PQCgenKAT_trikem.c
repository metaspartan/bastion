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
        out[i] = (unsigned char)((count * 41 + i * 23 + tag) & 0xFF);
    }
}

int main(void) {
    if (bastion_self_test() != 0) {
        fprintf(stderr, "FIPS 140-3 power-on self-test failed\n");
        return 1;
    }

    FILE *fp_req = fopen("submissions/nist/kat/PQCkemKAT_bastion_trikem512.req", "w");
    FILE *fp_rsp = fopen("submissions/nist/kat/PQCkemKAT_bastion_trikem512.rsp", "w");
    if (!fp_req || !fp_rsp) {
        if (fp_req) fclose(fp_req);
        if (fp_rsp) fclose(fp_rsp);
        fprintf(stderr, "Failed to open TriKEM KAT output files\n");
        return 1;
    }

    fprintf(fp_rsp, "# %s\n\n", BASTION_TRIKEM_ALGNAME);

    unsigned char *pk = (unsigned char *)malloc(BASTION_TRIKEM_PUBLICKEYBYTES);
    unsigned char *sk = (unsigned char *)malloc(BASTION_TRIKEM_SECRETKEYBYTES);
    unsigned char *ct = (unsigned char *)malloc(BASTION_TRIKEM_CIPHERTEXTBYTES);
    int rc = 0;
    if (!pk || !sk || !ct) {
        rc = 8;
        goto cleanup;
    }
    unsigned char ss[BASTION_TRIKEM_BYTES];
    unsigned char ss_dec[BASTION_TRIKEM_BYTES];
    unsigned char ss_bad[BASTION_TRIKEM_BYTES];
    unsigned char pk_dig[64];
    unsigned char ct_dig[64];
    unsigned char seed_kg[64];
    unsigned char seed_enc[64];

    for (int count = 0; count < 2; count++) {
        derive_seed(seed_kg, count, 0x51);
        derive_seed(seed_enc, count, 0x62);

        fprintf(fp_req, "count = %d\n", count);
        fprint_bstr(fp_req, "seed = ", seed_kg, 64);
        fprintf(fp_req, "pk =\nsk =\nct =\nss =\n\n");

        if (bastion_trikem512_keypair_derand(pk, sk, seed_kg) != 0) {
            fprintf(stderr, "bastion_trikem512_keypair_derand failed\n");
            rc = 2;
            goto cleanup;
        }
        if (bastion_trikem512_enc_derand(ct, ss, pk, seed_enc) != 0) {
            fprintf(stderr, "bastion_trikem512_enc_derand failed\n");
            rc = 3;
            goto cleanup;
        }
        if (bastion_trikem512_dec(ss_dec, ct, sk) != 0 ||
            memcmp(ss, ss_dec, BASTION_TRIKEM_BYTES) != 0) {
            fprintf(stderr, "bastion_trikem512_dec mismatch\n");
            rc = 4;
            goto cleanup;
        }

        ct[0] ^= 0x01;
        if (bastion_trikem512_dec(ss_bad, ct, sk) != 0 ||
            memcmp(ss, ss_bad, BASTION_TRIKEM_BYTES) == 0) {
            fprintf(stderr, "TriKEM implicit reject failed\n");
            rc = 5;
            goto cleanup;
        }
        ct[0] ^= 0x01;

        if (bastion_hash_512_digest(pk_dig, pk, BASTION_TRIKEM_PUBLICKEYBYTES) != 0 ||
            bastion_hash_512_digest(ct_dig, ct, BASTION_TRIKEM_CIPHERTEXTBYTES) != 0) {
            fprintf(stderr, "TriKEM KAT digest failed\n");
            rc = 6;
            goto cleanup;
        }

        fprintf(fp_rsp, "count = %d\n", count);
        fprint_bstr(fp_rsp, "seed = ", seed_kg, 64);
        fprint_bstr(fp_rsp, "enc_seed = ", seed_enc, 64);
        fprint_bstr(fp_rsp, "pk_digest_512 = ", pk_dig, 64);
        fprint_bstr(fp_rsp, "sk = ", sk, BASTION_TRIKEM_SECRETKEYBYTES);
        fprint_bstr(fp_rsp, "ct_digest_512 = ", ct_dig, 64);
        fprint_bstr(fp_rsp, "ss = ", ss, BASTION_TRIKEM_BYTES);
        fprintf(fp_rsp, "\n");
    }

    printf("PQCgenKAT_trikem PASSED: 2 NIST TriKEM KAT vectors generated and verified (PK=%d B, CT=%d B, SS=%d B)\n",
           BASTION_TRIKEM_PUBLICKEYBYTES,
           BASTION_TRIKEM_CIPHERTEXTBYTES,
           BASTION_TRIKEM_BYTES);

cleanup:
    free(pk);
    free(sk);
    free(ct);
    fclose(fp_req);
    fclose(fp_rsp);
    return rc;
}
