#ifndef BASTION_PQ_API_H
#define BASTION_PQ_API_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BASTION_KEM_ALGNAME "BastionKEM-512"
#define BASTION_KEM_PUBLICKEYBYTES 88197
#define BASTION_KEM_SECRETKEYBYTES 64
#define BASTION_KEM_CIPHERTEXTBYTES 78026
#define BASTION_KEM_BYTES 64

#define BASTION_CODE512_PUBLICKEYBYTES 22597
#define BASTION_CODE512_SECRETKEYBYTES 64
#define BASTION_CODE512_CIPHERTEXTBYTES 45130
#define BASTION_CODE512_BYTES 64

#define BASTION_SIGN_ALGNAME "BastionSig-512"
#define BASTION_SIGN_PUBLICKEYBYTES 64
#define BASTION_SIGN_SECRETKEYBYTES 64
#define BASTION_SIGN_MAX_BYTES 700000

#define BASTION_AEAD_KEYBYTES 64
#define BASTION_AEAD_NONCEBYTES 32
#define BASTION_AEAD_TAGBYTES 64

int crypto_kem_keypair(unsigned char *pk, unsigned char *sk);
int crypto_kem_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int crypto_kem_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
int crypto_kem_enc_derand(unsigned char *ct, unsigned char *ss, const unsigned char *pk, const unsigned char *seed);
int crypto_kem_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);

int bastion_code512_kem_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int bastion_code512_kem_enc_derand(unsigned char *ct, unsigned char *ss, const unsigned char *pk, const unsigned char *seed);
int bastion_code512_kem_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);

int crypto_sign_keypair(unsigned char *pk, unsigned char *sk);
int crypto_sign_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int crypto_sign(unsigned char *sm, unsigned long long *smlen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk);
int crypto_sign_derand(unsigned char *sm, unsigned long long *smlen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk, const unsigned char *opt_rand);
int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm, unsigned long long smlen, const unsigned char *pk);

int bastion_aead_encrypt(unsigned char *ct, unsigned long long *ctlen, const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, unsigned long long aadlen, const unsigned char *pt, unsigned long long ptlen);
int bastion_aead_decrypt(unsigned char *pt, unsigned long long *ptlen, const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, unsigned long long aadlen, const unsigned char *ct, unsigned long long ctlen);

#ifdef __cplusplus
}
#endif

#endif
