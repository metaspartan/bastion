#ifndef SUPERCOP_BASTIONKEM512_API_H
#define SUPERCOP_BASTIONKEM512_API_H

#define CRYPTO_SECRETKEYBYTES 64
#define CRYPTO_PUBLICKEYBYTES 74629
#define CRYPTO_CIPHERTEXTBYTES 71242
#define CRYPTO_BYTES 64
#define CRYPTO_ALGNAME "BastionKEM-512"
#define CRYPTO_VERSION "9.10.0"

int crypto_kem_keypair(unsigned char *pk, unsigned char *sk);
int crypto_kem_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
int crypto_kem_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);

#endif
