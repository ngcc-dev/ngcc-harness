/* VDOO (sign-33): after sig_keygen returns, does the function-static A_prime_tri in apply_T_to_F
   still hold F o T?  argv[1] = (address of A_prime_tri) - (address of drng), from nm. Checks the
   residue against S^-1 o P computed from the returned key pair, byte for byte, and compares
   polar-form ranks of residue and public polynomials. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "gf_config.h"
#include "rng.h"
#include "vdoo_config.h"
#include "vdoo_keypair.h"

extern DRNG_ctx drng;
#define NM SUM_K(VDOO_N)
#define RL ((size_t)VDOO_M_BYTE * NM)

static int polar_rank(const unsigned char *Q, int poly)
{
    int n = VDOO_N, r = 0, idx = 0;
    uint8_t *B = calloc((size_t)n * n, 1);
    for (int i = 0; i < n; i++) for (int j = i; j < n; j++, idx++) {
        uint8_t c = gfv_get_ele(Q, idx * VDOO_M + poly);
        if (i != j) { B[i * n + j] ^= c; B[j * n + i] ^= c; }
    }
    for (int c = 0; c < n && r < n; c++) {
        int p = -1;
        for (int i = r; i < n; i++) if (B[i * n + c]) { p = i; break; }
        if (p < 0) continue;
        for (int k = 0; k < n; k++) { uint8_t t = B[p * n + k]; B[p * n + k] = B[r * n + k]; B[r * n + k] = t; }
        uint8_t inv = gfv_inv(B[r * n + c]);
        for (int k = 0; k < n; k++) B[r * n + k] = gfv_mul(B[r * n + k], inv);
        for (int i = 0; i < n; i++) if (i != r && B[i * n + c]) {
            uint8_t f = B[i * n + c];
            for (int k = 0; k < n; k++) B[i * n + k] ^= gfv_mul(f, B[r * n + k]);
        }
        r++;
    }
    free(B);
    return r;
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    long off = strtol(argv[1], NULL, 0);
    const unsigned char *res = (const unsigned char *)&drng + off;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0xa5 ^ i);
    init_randombytes(seed, 48);
    unsigned long long pl, sl;
    unsigned char *pk = malloc(sig_get_pk_len_bytes()), *sk = malloc(sig_get_sk_len_bytes());
    size_t nz0 = 0, nz = 0, match = 0;
    for (size_t i = 0; i < RL; i++) nz0 += res[i] != 0;
    int r = sig_keygen(pk, &pl, sk, &sl);
    for (size_t i = 0; i < RL; i++) nz += res[i] != 0;
    /* F o T = S^-1 o P, coefficient block by coefficient block */
    const sk_t *K = (const sk_t *)sk;
    static unsigned char ft[RL];
    memset(ft, 0, sizeof ft);
    for (int k = 0; k < NM; k++)
        for (int row = 0; row < VDOO_M; row++) {
            uint8_t s = 0;
            for (int col = 0; col < VDOO_M; col++)
                s ^= gfv_mul(gfv_get_ele(K->invS + col * VDOO_M_BYTE, row), gfv_get_ele(pk + (size_t)k * VDOO_M_BYTE, col));
            gfv_set_ele(ft + (size_t)k * VDOO_M_BYTE, row, s);
        }
    for (size_t i = 0; i < RL; i++) match += res[i] == ft[i];
    /* the caller wipes its key buffers; the library copy is unaffected */
    memset(sk, 0, sig_get_sk_len_bytes());
    size_t still = 0;
    for (size_t i = 0; i < RL; i++) still += res[i] == ft[i];
    uint64_t h = 1469598103934665603ULL;                        /* FNV-1a of the public key */
    for (unsigned long long i = 0; i < pl; i++) h = (h ^ pk[i]) * 1099511628211ULL;
    printf("keygen=%d residue_bytes=%zu nonzero_before=%zu nonzero_after=%zu equal_to_invS_P=%zu equal_after_sk_wipe=%zu pk_fnv=%016llx\n",
           r, RL, nz0, nz, match, still, (unsigned long long)h);
    int polys[] = {0, VDOO_D - 1, VDOO_D, VDOO_D + VDOO_O1, VDOO_M - 1};
    for (int i = 0; i < 5; i++)
        printf("poly %3d: polar rank residue=%3d pk=%3d (n=%d)\n", polys[i], polar_rank(res, polys[i]),
               polar_rank(pk, polys[i]), VDOO_N);
    return 0;
}
