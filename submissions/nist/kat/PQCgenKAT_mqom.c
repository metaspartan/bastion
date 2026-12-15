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
        out[i] = (unsigned char)((count * 59 + i * 31 + tag) & 0xFF);
    }
}

int main(void) {
    if (bastion_self_test() != 0) {
        fprintf(stderr, "FIPS 140-3 power-on self-test failed\n");
        return 1;
    }

    FILE *fp_req = fopen("submissions/nist/kat/PQCsignKAT_bastion_mqom512.req", "w");
    FILE *fp_rsp = fopen("submissions/nist/kat/PQCsignKAT_bastion_mqom512.rsp", "w");
    if (!fp_req || !fp_rsp) {
        if (fp_req) fclose(fp_req);
        if (fp_rsp) fclose(fp_rsp);
        fprintf(stderr, "Failed to open MQOM KAT output files\n");
        return 1;
    }

    fprintf(fp_rsp, "# BastionMQOM-512\n\n");

    unsigned char pk[BASTION_MQOM512_PUBLICKEYBYTES];
    unsigned char sk[BASTION_MQOM512_SECRETKEYBYTES];
    unsigned char *sig = (unsigned char *)malloc(BASTION_MQOM512_SIGBYTES);
    int rc = 0;
    if (!sig) {
        rc = 7;
        goto cleanup;
    }
    unsigned char seed_kg[64];
    unsigned char opt_rand[64];
    unsigned char sig_dig[64];

    for (int count = 0; count < 2; count++) {
        derive_seed(seed_kg, count, 0x71);
        derive_seed(opt_rand, count, 0x82);

        unsigned long long mlen = (unsigned long long)(33 * (count + 1));
        unsigned char msg[128];
        for (unsigned long long i = 0; i < mlen; i++) {
            msg[i] = (unsigned char)((i * 11 + count) & 0xFF);
        }

        fprintf(fp_req, "count = %d\n", count);
        fprint_bstr(fp_req, "seed = ", seed_kg, 64);
        fprintf(fp_req, "mlen = %llu\n", mlen);
        fprint_bstr(fp_req, "msg = ", msg, (size_t)mlen);
        fprintf(fp_req, "pk =\nsk =\nsiglen =\nsig =\n\n");

        if (bastion_mqom512_keypair_derand(pk, sk, seed_kg) != 0) {
            fprintf(stderr, "bastion_mqom512_keypair_derand failed\n");
            rc = 2;
            goto cleanup;
        }
        unsigned long long siglen = 0;
        if (bastion_mqom512_sign_derand(sig, &siglen, msg, mlen, sk, opt_rand) != 0 ||
            siglen != BASTION_MQOM512_SIGBYTES) {
            fprintf(stderr, "bastion_mqom512_sign_derand failed\n");
            rc = 3;
            goto cleanup;
        }
        if (bastion_mqom512_verify(sig, siglen, msg, mlen, pk) != 0) {
            fprintf(stderr, "bastion_mqom512_verify failed on valid signature\n");
            rc = 4;
            goto cleanup;
        }

        sig[siglen - 1] ^= 0x01;
        if (bastion_mqom512_verify(sig, siglen, msg, mlen, pk) == 0) {
            fprintf(stderr, "MQOM tampered signature was falsely accepted\n");
            rc = 5;
            goto cleanup;
        }
        sig[siglen - 1] ^= 0x01;

        if (bastion_hash_512_digest(sig_dig, sig, siglen) != 0) {
            fprintf(stderr, "MQOM KAT digest failed\n");
            rc = 6;
            goto cleanup;
        }

        fprintf(fp_rsp, "count = %d\n", count);
        fprint_bstr(fp_rsp, "seed = ", seed_kg, 64);
        fprintf(fp_rsp, "mlen = %llu\n", mlen);
        fprint_bstr(fp_rsp, "msg = ", msg, (size_t)mlen);
        fprint_bstr(fp_rsp, "pk = ", pk, BASTION_MQOM512_PUBLICKEYBYTES);
        fprint_bstr(fp_rsp, "sk = ", sk, BASTION_MQOM512_SECRETKEYBYTES);
        fprintf(fp_rsp, "siglen = %llu\n", siglen);
        fprint_bstr(fp_rsp, "sig_prefix = ", sig, 64);
        fprint_bstr(fp_rsp, "sig_suffix = ", sig + (siglen - 64), 64);
        fprint_bstr(fp_rsp, "sig_digest_512 = ", sig_dig, 64);
        fprintf(fp_rsp, "\n");
    }

    printf("PQCgenKAT_mqom PASSED: 2 NIST MQOM KAT vectors generated and verified (PK=%d B, SK=%d B, Sig=%d B)\n",
           BASTION_MQOM512_PUBLICKEYBYTES,
           BASTION_MQOM512_SECRETKEYBYTES,
           BASTION_MQOM512_SIGBYTES);

cleanup:
    free(sig);
    fclose(fp_req);
    fclose(fp_rsp);
    return rc;
}
