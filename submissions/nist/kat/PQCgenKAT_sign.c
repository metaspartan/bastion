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
        out[i] = (unsigned char)((count * 53 + i * 29 + tag) & 0xFF);
    }
}

int main(void) {
    if (bastion_self_test() != 0) {
        fprintf(stderr, "FIPS 140-3 power-on self-test failed\n");
        return 1;
    }

    FILE *fp_req = fopen("submissions/nist/kat/PQCsignKAT_bastion512.req", "w");
    FILE *fp_rsp = fopen("submissions/nist/kat/PQCsignKAT_bastion512.rsp", "w");
    if (!fp_req || !fp_rsp) {
        if (fp_req) fclose(fp_req);
        if (fp_rsp) fclose(fp_rsp);
        fprintf(stderr, "Failed to open signature KAT output files\n");
        return 1;
    }

    fprintf(fp_rsp, "# %s\n\n", BASTION_SIGN_ALGNAME);

    unsigned char pk[BASTION_SIGN_PUBLICKEYBYTES];
    unsigned char sk[BASTION_SIGN_SECRETKEYBYTES];
    unsigned char *sm = (unsigned char *)malloc(BASTION_SIGN_BYTES + 256);
    unsigned char *m_out = (unsigned char *)malloc(256);
    int rc = 0;
    if (!sm || !m_out) {
        rc = 7;
        goto cleanup;
    }
    unsigned char seed_kg[64];
    unsigned char opt_rand[64];
    unsigned char sm_dig[64];

    for (int count = 0; count < 2; count++) {
        derive_seed(seed_kg, count, 0x33);
        derive_seed(opt_rand, count, 0x44);

        unsigned long long mlen = (unsigned long long)(33 * (count + 1));
        unsigned char msg[128];
        for (unsigned long long i = 0; i < mlen; i++) {
            msg[i] = (unsigned char)((i * 7 + count) & 0xFF);
        }

        fprintf(fp_req, "count = %d\n", count);
        fprint_bstr(fp_req, "seed = ", seed_kg, 64);
        fprintf(fp_req, "mlen = %llu\n", mlen);
        fprint_bstr(fp_req, "msg = ", msg, (size_t)mlen);
        fprintf(fp_req, "pk =\nsk =\nsmlen =\nsm =\n\n");

        if (crypto_sign_keypair_derand(pk, sk, seed_kg) != 0) {
            fprintf(stderr, "crypto_sign_keypair_derand failed\n");
            rc = 2;
            goto cleanup;
        }

        unsigned long long smlen = 0;
        if (crypto_sign_derand(sm, &smlen, msg, mlen, sk, opt_rand) != 0) {
            fprintf(stderr, "crypto_sign_derand failed\n");
            rc = 3;
            goto cleanup;
        }

        unsigned long long m_out_len = 0;
        if (crypto_sign_open(m_out, &m_out_len, sm, smlen, pk) != 0) {
            fprintf(stderr, "crypto_sign_open failed on valid signature\n");
            rc = 4;
            goto cleanup;
        }
        if (m_out_len != mlen || memcmp(msg, m_out, (size_t)mlen) != 0) {
            fprintf(stderr, "Opened message mismatch\n");
            rc = 5;
            goto cleanup;
        }

        sm[smlen - 1] ^= 0x01;
        if (crypto_sign_open(m_out, &m_out_len, sm, smlen, pk) == 0 || m_out_len != 0) {
            fprintf(stderr, "Tampered signed message was falsely accepted\n");
            rc = 6;
            goto cleanup;
        }
        sm[smlen - 1] ^= 0x01;

        if (bastion_hash_512_digest(sm_dig, sm, smlen) != 0) {
            fprintf(stderr, "Full-buffer SM KAT digest failed\n");
            rc = 8;
            goto cleanup;
        }

        fprintf(fp_rsp, "count = %d\n", count);
        fprint_bstr(fp_rsp, "seed = ", seed_kg, 64);
        fprintf(fp_rsp, "mlen = %llu\n", mlen);
        fprint_bstr(fp_rsp, "msg = ", msg, (size_t)mlen);
        fprint_bstr(fp_rsp, "pk = ", pk, BASTION_SIGN_PUBLICKEYBYTES);
        fprint_bstr(fp_rsp, "sk = ", sk, BASTION_SIGN_SECRETKEYBYTES);
        fprintf(fp_rsp, "smlen = %llu\n", smlen);
        fprint_bstr(fp_rsp, "sm_prefix = ", sm, 64);
        fprint_bstr(fp_rsp, "sm_suffix = ", sm + (smlen - 64), 64);
        fprint_bstr(fp_rsp, "sm_digest_512 = ", sm_dig, 64);
        fprintf(fp_rsp, "\n");
    }

    printf("PQCgenKAT_sign PASSED: 2 NIST KAT vectors generated and verified (Compact PK=%d B, Compact SK=%d B, SigOverhead=%d B)\n",
           BASTION_SIGN_PUBLICKEYBYTES,
           BASTION_SIGN_SECRETKEYBYTES,
           BASTION_SIGN_BYTES);

cleanup:
    free(sm);
    free(m_out);
    fclose(fp_req);
    fclose(fp_rsp);
    return rc;
}
