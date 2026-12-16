#ifndef SUPERCOP_BASTIONTRIKEM512_API_H
#define SUPERCOP_BASTIONTRIKEM512_API_H

#define CRYPTO_SECRETKEYBYTES 64
#define CRYPTO_PUBLICKEYBYTES 77355
#define CRYPTO_CIPHERTEXTBYTES 94049
#define CRYPTO_BYTES 64
#define CRYPTO_ALGNAME "BastionTriKEM-512"
#define CRYPTO_VERSION "18.0.0"

int bastion_trikem512_keypair(unsigned char *pk, unsigned char *sk);
int bastion_trikem512_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
int bastion_trikem512_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);

#endif
