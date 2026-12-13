/* kem-11-3 (extension): COMPASS-KEM key generation hashes coins || K in place with hash_g, the contest pseudohash,
 * and ignores its status (indcpa.c:257-259, symmetric.h:42-43). When the helper's first allocation
 * fails, buf keeps the raw coins as the public seed and K || 31 stale stack bytes as the noise seed;
 * the secret is sampled from it (indcpa.c:263-264) and kem_keygen returns 0.
 * Linked with -Wl,--wrap=malloc,--wrap=pseudohash: the malloc wrapper fails the first 35-byte
 * allocation (pseudohash_512's copy of the 33-byte input, auxfunc.c:229) when armed; the pseudohash
 * wrapper only copies the buffer it was asked to overwrite. Usage: ./w <fault 0|1> <seed>.
 * Prints rc, failed allocations, helper status, round trip, whether the secret part of sk equals the
 * one recomputed from (K || stale bytes), and the 32-byte noise seed. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "params.h"
#include "poly.h"
#include "polyvec.h"
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_pseudohash(int, const unsigned char *, unsigned long long, unsigned char *);
static int armed, nfail, hrc = 99;
static unsigned char seen[2 * COMPASS_KEM_SYMBYTES];
void *__wrap_malloc(size_t n)
{
    if (armed && n == COMPASS_KEM_SYMBYTES + 1 + 2) { armed = 0; nfail++; return NULL; }
    return __real_malloc(n);
}
int __wrap_pseudohash(int bits, const unsigned char *in, unsigned long long len, unsigned char *out)
{
    int r = __real_pseudohash(bits, in, len, out);
    if (bits == 512 && in == out && len == 8 * (COMPASS_KEM_SYMBYTES + 1)) { memcpy(seen, out, sizeof seen); hrc = r; }
    return r;
}
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int fault = atoi(argv[1]), sd = atoi(argv[2]);
    unsigned char b[48];
    for (int i = 0; i < 48; i++) b[i] = (unsigned char)(sd * 31 + i);
    init_random_number(&drng_algorithm, b, 48);
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes(), CT = kem_get_ct_len_bytes(), a, c;
    unsigned char *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), k1[64], k2[64];
    armed = fault;
    int rc = kem_keygen(pk, &a, sk, &c);
    armed = 0;
    polyvec s;
    unsigned char packed[COMPASS_KEM_POLYVECBYTES];
    for (int i = 0; i < COMPASS_KEM_K; i++) poly_getnoise_eta1(&s.vec[i], seen + COMPASS_KEM_SYMBYTES, (uint8_t)i);
    polyvec_ntt(&s);
    polyvec_tobytes(packed, &s);
    int re = kem_enc(pk, PK, k1, &a, ct, &c), rd = kem_dec(sk, SK, ct, CT, k2, &a);
    printf("rc=%d faults=%d hash_rc=%d roundtrip=%d sk_from_stale_seed=%d seed:", rc, nfail, hrc,
           re == 0 && rd == 0 && !memcmp(k1, k2, kem_get_ss_len_bytes()), !memcmp(packed, sk, COMPASS_KEM_POLYVECBYTES));
    for (int i = COMPASS_KEM_SYMBYTES; i < 2 * COMPASS_KEM_SYMBYTES; i++) printf(" %02x", seen[i]);
    printf("\n");
    return 0;
}
