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
    const unsigned char msg[] = "Authenticated via BastionPQ-512 C99 ABI";

    if (bastion_kdf_extract(prk, salt, sizeof(salt) - 1, ss_enc, 64) != 0) return 5;
    if (bastion_kdf_expand(derived_key, 64, prk, info, sizeof(info) - 1) != 0) return 6;
    if (bastion_mac_compute(mac_tag, derived_key, msg, sizeof(msg) - 1) != 0) return 7;
    if (bastion_mac_verify(mac_tag, derived_key, msg, sizeof(msg) - 1) != 0) return 8;

    mac_tag[0] ^= 0x01;
    if (bastion_mac_verify(mac_tag, derived_key, msg, sizeof(msg) - 1) == 0) return 9;

    free(pk);
    free(ct);
    printf("C99 Quickstart Example PASSED (KEM + HKDF-512 + MAC-512 + tamper rejection)\n");
    return 0;
}
