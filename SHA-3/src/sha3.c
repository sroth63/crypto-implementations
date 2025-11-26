#include <stddef.h>
#include <stdint.h>
#include "keccak.h"

/*
 * C implementation of the SHA3 family
 * `out` is an array of type uint8_t in which the array will be written
 * for SHAKE128 and SHAKE256, `outlen` is the desired output length in **bits** (not necessarilly a multiple of 8)
 * `in` is the input
 * `inlen` is the size of the input in **bits** (not necessarilly a multiple of 8)
 */

void sha3_224(uint8_t out[28], const void *in, size_t inlen) {
    sha3_generic(224, (const uint8_t *)in, inlen, out);
}

void sha3_256(uint8_t out[32], const void *in, size_t inlen) {
    sha3_generic(256, (const uint8_t *)in, inlen, out);
}

void sha3_384(uint8_t out[48], const void *in, size_t inlen) {
    sha3_generic(384, (const uint8_t *)in, inlen, out);
}

void sha3_512(uint8_t out[64], const void *in, size_t inlen) {
    sha3_generic(512, (const uint8_t *)in, inlen, out);
}

void shake128(uint8_t *out, size_t outlen, const void *in, size_t inlen) {
    shake_generic(256, (const uint8_t *)in, inlen, outlen, out);
}

void shake256(uint8_t *out, size_t outlen, const void *in, size_t inlen) {
    shake_generic(512, (const uint8_t *)in, inlen, outlen, out);
}
