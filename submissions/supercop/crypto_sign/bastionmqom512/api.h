#ifndef SUPERCOP_BASTIONMQOM512_API_H
#define SUPERCOP_BASTIONMQOM512_API_H

#define CRYPTO_SECRETKEYBYTES 64
#define CRYPTO_PUBLICKEYBYTES 148
#define CRYPTO_BYTES 38452
#define CRYPTO_ALGNAME "BastionMQOM-512"
#define CRYPTO_VERSION "18.0.0"

int bastion_mqom512_keypair(unsigned char *pk, unsigned char *sk);
int bastion_mqom512_sign(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *sk);
int bastion_mqom512_verify(const unsigned char *sig, unsigned long long siglen, const unsigned char *m, unsigned long long mlen, const unsigned char *pk);

#endif
