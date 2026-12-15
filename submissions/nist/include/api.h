#ifndef BASTION_PQ_API_H
#define BASTION_PQ_API_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BASTION_KEM_ALGNAME "BastionKEM-512"
#define BASTION_KEM_PUBLICKEYBYTES 58853
#define BASTION_KEM_SECRETKEYBYTES 64
#define BASTION_KEM_CIPHERTEXTBYTES 75483
#define BASTION_KEM_BYTES 64

#define BASTION_TRIKEM_ALGNAME "BastionTriKEM-512"
#define BASTION_TRIKEM_PUBLICKEYBYTES 77355
#define BASTION_TRIKEM_SECRETKEYBYTES 64
#define BASTION_TRIKEM_CIPHERTEXTBYTES 94049
#define BASTION_TRIKEM_BYTES 64

#define BASTION_CODE512_PUBLICKEYBYTES 22597
#define BASTION_CODE512_SECRETKEYBYTES 64
#define BASTION_CODE512_CIPHERTEXTBYTES 44709
#define BASTION_CODE512_BYTES 64

#define BASTION_SIGN_ALGNAME "BastionSig-512"
#define BASTION_SIGN_PUBLICKEYBYTES 64
#define BASTION_SIGN_SECRETKEYBYTES 64
#define BASTION_SIGN_BYTES 133578
#define BASTION_SIGN_MAX_BYTES 133578

#define BASTION_ZKPSD512_PUBLICKEYBYTES 609
#define BASTION_ZKPSD512_SECRETKEYBYTES 64
#define BASTION_ZKPSD512_SIGBYTES 63221
#define BASTION_ZKPSD512_Q256_SIGBYTES 63221

#define BASTION_MQOM512_PUBLICKEYBYTES 148
#define BASTION_MQOM512_SECRETKEYBYTES 64
#define BASTION_MQOM512_SIGBYTES 38452

#define BASTION_MQ512_PUBLICKEYBYTES 17472
#define BASTION_MQ512_SECRETKEYBYTES 64
#define BASTION_MQ512_SIGBYTES 2240

#define BASTION_MQ512_SHORT_PUBLICKEYBYTES 60576
#define BASTION_MQ512_SHORT_SECRETKEYBYTES 64
#define BASTION_MQ512_SHORT_SIGBYTES 1164

#define BASTION_MQ512_COMPACT_PUBLICKEYBYTES 8644
#define BASTION_MQ512_COMPACT_SECRETKEYBYTES 64
#define BASTION_MQ512_COMPACT_SIGBYTES 3316

#define BASTION_MQ512_TINY_PUBLICKEYBYTES 388864
#define BASTION_MQ512_TINY_SECRETKEYBYTES 64
#define BASTION_MQ512_TINY_SIGBYTES 544

#define BASTION_BIKE512_PUBLICKEYBYTES 18502
#define BASTION_BIKE512_SECRETKEYBYTES 64
#define BASTION_BIKE512_CIPHERTEXTBYTES 18566
#define BASTION_BIKE512_BYTES 64

#define BASTION_AEAD_KEYBYTES 64
#define BASTION_AEAD_NONCEBYTES 32
#define BASTION_AEAD_TAGBYTES 64

int crypto_kem_keypair(unsigned char *pk, unsigned char *sk);
int crypto_kem_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int crypto_kem_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
int crypto_kem_enc_derand(unsigned char *ct, unsigned char *ss, const unsigned char *pk, const unsigned char *seed);
int crypto_kem_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);

int bastion_code512_kem_keypair(unsigned char *pk, unsigned char *sk);
int bastion_code512_kem_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int bastion_code512_kem_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
int bastion_code512_kem_enc_derand(unsigned char *ct, unsigned char *ss, const unsigned char *pk, const unsigned char *seed);
int bastion_code512_kem_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);

int crypto_sign_keypair(unsigned char *pk, unsigned char *sk);
int crypto_sign_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int crypto_sign(unsigned char *sm, unsigned long long *smlen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk);
int crypto_sign_derand(unsigned char *sm, unsigned long long *smlen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk, const unsigned char *opt_rand);
int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm, unsigned long long smlen, const unsigned char *pk);

int bastion_aead_encrypt(unsigned char *ct, unsigned long long *ctlen, const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, unsigned long long aadlen, const unsigned char *pt, unsigned long long ptlen);
int bastion_aead_decrypt(unsigned char *pt, unsigned long long *ptlen, const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, unsigned long long aadlen, const unsigned char *ct, unsigned long long ctlen);

int bastion_kdf_extract(unsigned char *prk, const unsigned char *salt, unsigned long long saltlen, const unsigned char *ikm, unsigned long long ikmlen);
int bastion_kdf_expand(unsigned char *out, unsigned long long outlen, const unsigned char *prk, const unsigned char *info, unsigned long long infolen);
int bastion_mac_compute(unsigned char *tag, const unsigned char *key, const unsigned char *msg, unsigned long long msglen);
int bastion_mac_verify(const unsigned char *tag, const unsigned char *key, const unsigned char *msg, unsigned long long msglen);

int bastion_zkpsd512_keypair(unsigned char *pk, unsigned char *sk);
int bastion_zkpsd512_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int bastion_zkpsd512_sign(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk);
int bastion_zkpsd512_sign_derand(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk, const unsigned char *opt_rand);
int bastion_zkpsd512_verify(const unsigned char *sig, unsigned long long siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *pk);

int bastion_zkpsd512_q256_sign_derand(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk, const unsigned char *opt_rand);
int bastion_zkpsd512_q256_verify(const unsigned char *sig, unsigned long long siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *pk);

int bastion_mq512_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int bastion_mq512_sign_derand(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk, const unsigned char *opt_rand);
int bastion_mq512_verify(const unsigned char *sig, unsigned long long siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *pk);

int bastion_mq512_short_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int bastion_mq512_short_sign_derand(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk, const unsigned char *opt_rand);
int bastion_mq512_short_verify(const unsigned char *sig, unsigned long long siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *pk);

int bastion_mq512_compact_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int bastion_mq512_compact_sign_derand(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk, const unsigned char *opt_rand);
int bastion_mq512_compact_verify(const unsigned char *sig, unsigned long long siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *pk);

int bastion_mq512_tiny_keypair(unsigned char *pk, unsigned char *sk);
int bastion_mq512_tiny_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int bastion_mq512_tiny_sign(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk);
int bastion_mq512_tiny_sign_derand(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk, const unsigned char *opt_rand);
int bastion_mq512_tiny_verify(const unsigned char *sig, unsigned long long siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *pk);

int bastion_bike512_keypair(unsigned char *pk, unsigned char *sk);
int bastion_bike512_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int bastion_bike512_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
int bastion_bike512_enc_derand(unsigned char *ct, unsigned char *ss, const unsigned char *pk, const unsigned char *seed);
int bastion_bike512_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);

int bastion_trikem512_keypair(unsigned char *pk, unsigned char *sk);
int bastion_trikem512_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int bastion_trikem512_enc(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
int bastion_trikem512_enc_derand(unsigned char *ct, unsigned char *ss, const unsigned char *pk, const unsigned char *seed);
int bastion_trikem512_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);

int bastion_aead_siv_encrypt(unsigned char *ct, unsigned long long *ctlen, const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, unsigned long long aadlen, const unsigned char *pt, unsigned long long ptlen);
int bastion_aead_siv_decrypt(unsigned char *pt, unsigned long long *ptlen, const unsigned char *key, const unsigned char *nonce, const unsigned char *aad, unsigned long long aadlen, const unsigned char *ct, unsigned long long ctlen);

int bastion_mqom512_keypair(unsigned char *pk, unsigned char *sk);
int bastion_mqom512_keypair_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int bastion_mqom512_sign(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk);
int bastion_mqom512_sign_derand(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk, const unsigned char *opt_rand);
int bastion_mqom512_verify(const unsigned char *sig, unsigned long long siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *pk);

int bastion_self_test(void);
int bastion_hash_512_digest(unsigned char *out, const unsigned char *data, unsigned long long datalen);

#ifdef __cplusplus
}
#endif

#endif
