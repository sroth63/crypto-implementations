#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "sha3.h"

int main(void) {
    uint8_t out[512];

    // NIST test vectors
    // taken from https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
    uint8_t msg0[1] = {0};
    uint8_t msg5[1] = {19};
    uint8_t msg30[4] = {83,88,123,25};
    uint8_t msg1600[200] = {163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163};
    uint8_t msg1605[201] = {163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,3};
    uint8_t msg1630[204] = {163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,163,35};

    sha3_224(out, msg0, 0);
    printf("SHA3-224(NIST    0-bit test vector) = ");
    for (int i = 0; i < 28; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_224(out, msg5, 5);
    printf("SHA3-224(NIST    5-bit test vector) = ");
    for (int i = 0; i < 28; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_224(out, msg30, 30);
    printf("SHA3-224(NIST   30-bit test vector) = ");
    for (int i = 0; i < 28; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_224(out, msg1600, 1600);
    printf("SHA3-224(NIST 1600-bit test vector) = ");
    for (int i = 0; i < 28; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_224(out, msg1605, 1605);
    printf("SHA3-224(NIST 1605-bit test vector) = ");
    for (int i = 0; i < 28; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_224(out, msg1630, 1630);
    printf("SHA3-224(NIST 1630-bit test vector) = ");
    for (int i = 0; i < 28; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_256(out, msg0, 0);
    printf("SHA3-256(NIST    0-bit test vector) = ");
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_256(out, msg5, 5);
    printf("SHA3-256(NIST    5-bit test vector) = ");
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_256(out, msg30, 30);
    printf("SHA3-256(NIST   30-bit test vector) = ");
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_256(out, msg1600, 1600);
    printf("SHA3-256(NIST 1600-bit test vector) = ");
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_256(out, msg1605, 1605);
    printf("SHA3-256(NIST 1605-bit test vector) = ");
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_256(out, msg1630, 1630);
    printf("SHA3-256(NIST 1630-bit test vector) = ");
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_384(out, msg0, 0);
    printf("SHA3-384(NIST    0-bit test vector) = ");
    for (int i = 0; i < 48; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_384(out, msg5, 5);
    printf("SHA3-384(NIST    5-bit test vector) = ");
    for (int i = 0; i < 48; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_384(out, msg30, 30);
    printf("SHA3-384(NIST   30-bit test vector) = ");
    for (int i = 0; i < 48; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_384(out, msg1600, 1600);
    printf("SHA3-384(NIST 1600-bit test vector) = ");
    for (int i = 0; i < 48; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_384(out, msg1605, 1605);
    printf("SHA3-384(NIST 1605-bit test vector) = ");
    for (int i = 0; i < 48; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_384(out, msg1630, 1630);
    printf("SHA3-384(NIST 1630-bit test vector) = ");
    for (int i = 0; i < 48; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_512(out, msg0, 0);
    printf("SHA3-512(NIST    0-bit test vector) = ");
    for (int i = 0; i < 64; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_512(out, msg5, 5);
    printf("SHA3-512(NIST    5-bit test vector) = ");
    for (int i = 0; i < 64; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_512(out, msg30, 30);
    printf("SHA3-512(NIST   30-bit test vector) = ");
    for (int i = 0; i < 64; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_512(out, msg1600, 1600);
    printf("SHA3-512(NIST 1600-bit test vector) = ");
    for (int i = 0; i < 64; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_512(out, msg1605, 1605);
    printf("SHA3-512(NIST 1605-bit test vector) = ");
    for (int i = 0; i < 64; i++) printf("%02x", out[i]);
    printf("\n");

    sha3_512(out, msg1630, 1630);
    printf("SHA3-512(NIST 1630-bit test vector) = ");
    for (int i = 0; i < 64; i++) printf("%02x", out[i]);
    printf("\n");

    shake128(out, 4096, msg0, 0);
    printf("SHAKE128(NIST    0-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    shake128(out, 4096, msg5, 5);
    printf("SHAKE128(NIST    5-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    shake128(out, 4096, msg30, 30);
    printf("SHAKE128(NIST   30-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    shake128(out, 4096, msg1600, 1600);
    printf("SHAKE128(NIST 1600-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    shake128(out, 4096, msg1605, 1605);
    printf("SHAKE128(NIST 1605-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    shake128(out, 4096, msg1630, 1630);
    printf("SHAKE128(NIST 1630-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    shake256(out, 4096, msg0, 0);
    printf("SHAKE256(NIST    0-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    shake256(out, 4096, msg5, 5);
    printf("SHAKE256(NIST    5-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    shake256(out, 4096, msg30, 30);
    printf("SHAKE256(NIST   30-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    shake256(out, 4096, msg1600, 1600);
    printf("SHAKE256(NIST 1600-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    shake256(out, 4096, msg1605, 1605);
    printf("SHAKE256(NIST 1605-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    shake256(out, 4096, msg1630, 1630);
    printf("SHAKE256(NIST 1630-bit test vector) = ");
    for (int i = 0; i < 512; i++) printf("%02x", out[i]);
    printf("\n");

    return 0;
}
