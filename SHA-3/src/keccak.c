#include <bits/types.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define b 1600
#define w 64
#define l 6


void stringToStateArray(uint64_t A[5][5], const uint8_t S[b/8]) {
    for (int x = 0; x < 5; x++) {
        for (int y = 0; y < 5; y++) {
            A[x][y] = 0;
            for (int z = 0; z < w; z++) {
                int bit_index = w * (5*y+x) + z;
                uint8_t byte = S[bit_index / 8];
                int bit = (byte >> (bit_index % 8)) & 1;
                A[x][y] |= ((uint64_t)bit) << z;
            }
        }
    }
}

void stateArrayToString(const uint64_t A[5][5], uint8_t S[b/8]) {
    memset(S, 0, b/8);
    for (int y = 0; y < 5; y++) {
        for (int x = 0; x < 5; x++) {
            for (int z = 0; z < w; z++) {
                int bit_index = w * (5*y+x) + z;
                uint8_t bit = (A[x][y] >> z) & 1;
                S[bit_index / 8] |= bit << (bit_index % 8);
            }
        }
    }
}

uint64_t leftRotate(uint64_t x, unsigned shift) {
    shift %= 64;
    if (shift == 0) return x;
    return (x << shift) | (x >> (64 - shift));
}

void theta(uint64_t A[5][5]) {
    uint64_t C[5], D[5];
    for (int x = 0; x < 5; x++) {
        C[x] = A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4];
    }
    for (int x = 0; x < 5; x++){
        D[x] = C[(x+4) % 5] ^ leftRotate(C[(x+1) % 5], 1);
    }
    for (int x = 0; x < 5; x++){
        for (int y = 0; y < 5; y++){
            A[x][y] ^= D[x];
        }
    }
}

void rho(uint64_t A[5][5]) {
    int x = 1; int y = 0;
    for (int t = 0; t < 24; t++) {
        A[x][y] = leftRotate(A[x][y], ((t+1)*(t+2))/2);
        int new_x = y;
        y = (2*x + 3*y) % 5;
        x = new_x;
    }
}

void pi(uint64_t A[5][5]) {
    uint64_t B[5][5];
    for (int x = 0; x < 5; x++){
        for (int y = 0; y < 5; y++){
            B[x][y] = A[(x+3*y) % 5][x];
        }
    }
    for (int x = 0; x < 5; x++)
        for (int y = 0; y < 5; y++)
            A[x][y] = B[x][y];
}

void chi(uint64_t A[5][5]) {
    uint64_t B[5][5];
    for (int x = 0; x < 5; x++){
        for (int y = 0; y < 5; y++){
            B[x][y] = A[x][y] ^ (~A[(x+1)%5][y] & A[(x+2)%5][y]);
        }
    }
    for (int x = 0; x < 5; x++)
        for (int y = 0; y < 5; y++)
            A[x][y] = B[x][y];
}

int rc(int t) {
    if (t%255 == 0) return 1;
    uint8_t R = 1;
    for (int i = 1; i <= (t%255); i++) {
        uint8_t last_bit = R >> 7;
        R <<= 1;
        R ^= last_bit;
        R ^= last_bit << 4;
        R ^= last_bit << 5;
        R ^= last_bit << 6;
    }
    return (int)(R & 1);
}

void iota(uint64_t A[5][5], int ir) {
    uint64_t RC = 0;
    for (int j = 0; j <= l; j++) {
        uint64_t bit = (uint64_t)rc(j + 7 * ir);
        uint64_t pos = ((uint64_t)1 << j) - 1;
        RC |= bit << pos;
    }
    A[0][0] ^= RC;
}

void rnd(uint64_t A[5][5], int ir) {
    theta(A); rho(A); pi(A); chi(A); iota(A, ir);
}

void keccakP(uint64_t A[5][5], uint8_t S[b/8], int nr) {
    stringToStateArray(A, S);
    for (int ir = 12 + 2*l - nr; ir < 12 + 2*l; ir++) rnd(A, ir);
    stateArrayToString(A, S);
}

void keccak(int c, const uint8_t *N, int len_N_bits, int d, uint8_t *Z) {

    // padding

    int len_N_bytes = (len_N_bits + 7) / 8;
    int r = 1600 - c;
    int j = (- len_N_bits - 2) % r + r;
    int len_P_bits = len_N_bits + j + 2;
    int len_P_bytes = (len_P_bits + 7) / 8;

    uint8_t P[len_P_bytes];
    for (int i = 0; i < len_N_bytes; i++) P[i] = N[i];
    for (int i = len_N_bytes; i < len_P_bytes; i++) P[i] = 0;
    P[len_N_bits / 8] |= 1 << (len_N_bits % 8);
    P[(len_P_bits - 1) / 8] |= 1 << ((len_P_bits-1) % 8);

    // keccak permutations

    int n = len_P_bits / r;
    uint8_t S[b/8] = {0};
    uint64_t A[5][5] = {0};
    for (int i = 0; i < n; i++) {
        for (int byte = 0; byte < r/8; byte++) {
            S[byte] = S[byte] ^ P[r/8 * i + byte];
        }
        keccakP(A, S, 24);
    }


    // writing the result into Z

    int byte_index = 0;
    while (byte_index < d/8) {
        Z[byte_index] = S[byte_index % (r/8)];
        byte_index++;
        if (byte_index % (r/8) == 0) keccakP(A, S, 24);
    }
    if (d%8 != 0) { // writing the remaining bits
        Z[byte_index] = S[byte_index % (r/8)] % (1 << (d%8));
    }
}

void sha3_generic(int d, const uint8_t *M, int len_M_bits, uint8_t *Z) {

    // construct N = M || 01

    int len_M_bytes = (len_M_bits + 7) / 8;
    int len_N_bits = len_M_bits + 2;
    int len_N_bytes = (len_N_bits + 7) / 8;
    uint8_t N[len_N_bytes];
    for (int i = 0; i < len_M_bytes; i++) N[i] = M[i];
    for (int i = len_M_bytes; i < len_N_bytes; i++) N[i] = 0;
    N[(len_N_bits-1) / 8] |= 1 << ((len_N_bits-1) % 8);

    // call keccak

    keccak(2*d, N, len_N_bits, d, Z);
}

void shake_generic(int c, const uint8_t *M, int len_M_bits, int d, uint8_t *Z) {

    // construct N = M || 1111

    int len_M_bytes = (len_M_bits + 7) / 8;
    int len_N_bits = len_M_bits + 4;
    int len_N_bytes = (len_N_bits + 7) / 8;
    uint8_t N[len_N_bytes];
    for (int i = 0; i < len_M_bytes; i++) N[i] = M[i];
    for (int i = len_M_bytes; i < len_N_bytes; i++) N[i] = 0;
    for (int i = len_M_bits; i < len_N_bits; i++) {
        N[i / 8] |= 1 << (i % 8);
    }

    // call keccak

    keccak(c, N, len_N_bits, d, Z);
}
