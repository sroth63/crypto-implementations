#ifndef SHA3_H
#define SHA3_H

#include <stddef.h>
#include <stdint.h>

void sha3_224(uint8_t out[28], const void *in, size_t inlen);
void sha3_256(uint8_t out[32], const void *in, size_t inlen);
void sha3_384(uint8_t out[48], const void *in, size_t inlen);
void sha3_512(uint8_t out[64], const void *in, size_t inlen);

void shake128(uint8_t *out, size_t outlen, const void *in, size_t inlen);
void shake256(uint8_t *out, size_t outlen, const void *in, size_t inlen);

#endif
