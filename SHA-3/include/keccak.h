#ifndef SHA3_H
#define SHA3_H

#include <stddef.h>
#include <stdint.h>

void sha3_generic(int d, const uint8_t *M, int len_M_bits, uint8_t *Z);
void shake_generic(int c, const uint8_t *M, int len_M_bits, int d, uint8_t *Z);

#endif
