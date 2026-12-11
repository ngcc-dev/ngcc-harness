/* Witness driver for the TSUOV-512 AVX2 signed horizontal sum.
 * unit mode (link with fast_matrix_opt.c only): VECTOR_mul_MATRIX with every coordinate 30 against
 *   an exact scalar product, at N = 230 (TSUOV-512), 119 (256) and 64 (128).
 * api mode (link with a full TSUOV_512 tree): key from a fixed ICCS DRNG seed (base, key), signs
 *   messages 0..last and prints, per message, FNV-1a hashes of pk and signature and sig_verify's result. */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef UNIT
void VECTOR_mul_MATRIX(const uint8_t *V, const uint8_t *M, uint8_t *C, int V_cols, int M_cols, int C_cols);
int main(void)
{
    static uint8_t V[512] __attribute__((aligned(32))), M[512] __attribute__((aligned(32)));
    int ns[3] = {230, 119, 64};
    for (int t = 0; t < 3; t++) {
        int n = ns[t], pad = (n + 31) & ~31;
        uint8_t C[2];
        memset(V, 0, sizeof V); memset(M, 0, sizeof M);
        for (int k = 0; k < n; k++) V[k] = V[pad + k] = M[k] = M[pad + k] = 30;
        VECTOR_mul_MATRIX(V, M, C, n, 1, 1);
        long s0 = 0, s1 = 0;
        for (int k = 0; k < n; k++) {
            s0 += V[k] * M[k] + 3L * V[pad + k] * M[pad + k];
            s1 += V[k] * M[pad + k] + V[pad + k] * M[k];
        }
        printf("N=%d avx2=(%d,%d) exact=(%ld,%ld) %s\n", n, C[0], C[1], s0 % 31, s1 % 31,
               (C[0] == s0 % 31 && C[1] == s1 % 31) ? "match" : "MISMATCH");
    }
    return 0;
}
#else
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
static uint64_t fnv(const unsigned char *b, size_t n)
{
    uint64_t h = 1469598103934665603ULL;
    while (n--) { h ^= *b++; h *= 1099511628211ULL; }
    return h;
}
int main(int argc, char **argv)
{
    static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sn[CRYPTO_BYTES];
    unsigned long base = argc > 1 ? strtoul(argv[1], 0, 0) : 7;
    long k = argc > 2 ? atol(argv[2]) : 0, last = argc > 3 ? atol(argv[3]) : 0;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i * 13 + 5);
    memcpy(seed, &base, sizeof base);
    memcpy(seed + 8, &k, sizeof k);
    init_random_number(&drng_algorithm, seed, 48);
    unsigned long long pl = sizeof pk, sl = sizeof sk, nl = sizeof sn;
    if (sig_keygen(pk, &pl, sk, &sl)) return 2;
    for (long j = 0; j <= last; j++) {
        unsigned char m[24];
        memset(m, 0, sizeof m);
        memcpy(m, &k, sizeof k); memcpy(m + 8, &j, sizeof j); memcpy(m + 16, &base, sizeof base);
        if (sig_sign(sk, sl, m, sizeof m, sn, &nl)) return 2;
        printf("msg %ld pk %016llx sig %016llx verify %d\n", j, (unsigned long long)fnv(pk, sizeof pk),
               (unsigned long long)fnv(sn, sizeof sn), sig_verify(pk, pl, sn, nl, m, sizeof m));
    }
    return 0;
}
#endif
