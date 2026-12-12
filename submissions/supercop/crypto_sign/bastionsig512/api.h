#ifndef SUPERCOP_BASTIONSIG512_API_H
#define SUPERCOP_BASTIONSIG512_API_H

#define CRYPTO_SECRETKEYBYTES 64
#define CRYPTO_PUBLICKEYBYTES 64
#define CRYPTO_BYTES 153404
#define CRYPTO_ALGNAME "BastionSig-512"
#define CRYPTO_VERSION "9.13.0"

int crypto_sign_keypair(unsigned char *pk, unsigned char *sk);
int crypto_sign(unsigned char *sm, unsigned long long *smlen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk);
int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm, unsigned long long smlen, const unsigned char *pk);

#endif
