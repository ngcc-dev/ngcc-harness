/* kem-01-5 (extension): Aigis-Enc+ key generation discards the status of its noise KDF. kdf128/256/512 are void
 * wrappers around the contest pseudoXOF (hashkdf.c:12, :23, :38); poly_ss_getnoise samples s from its
 * uninitialised stack buffer whatever happened (poly.c:40-48) and mkem_keygen returns 0 (kem.c:11-20).
 *
 * Linked with -Wl,--wrap=malloc,--wrap=cbd_etas. Mode "s" fails the first allocation of the size that
 * pseudoXOF requests for the s seed (SEED_BYTES + 1 + 4 bytes, auxfunc.c); mode "none" is the control.
 * The cbd_etas wrapper only records the polynomial that key generation sampled. Each run is a fresh
 * process whose first KEM call is kem_keygen. Prints: rc, failed allocations, round trip, then s. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kat_test/KEM_AlgorithmInstance.h"
#include "kat_test/drng.h"
#include "params.h"
#include "poly.h"
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
void __real_cbd_etas(poly *, const uint8_t *);
static int armed, nfail, logged;
static poly s_sampled;
void *__wrap_malloc(size_t n)
{
    if (armed && n == SEED_BYTES + 5) { armed = 0; nfail++; return NULL; }
    return __real_malloc(n);
}
void __wrap_cbd_etas(poly *r, const uint8_t *b)
{
    __real_cbd_etas(r, b);
    if (!logged++) s_sampled = *r;
}
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int fault = !strcmp(argv[1], "s"), sd = atoi(argv[2]);
    unsigned char b[80];
    for (int i = 0; i < 80; i++) b[i] = (unsigned char)(sd * 131 + i * 7);
    init_random_number(&drng_algorithm, b, 48);
    unsigned long long pl = kem_get_pk_len_bytes(), sl = kem_get_sk_len_bytes(), kl = kem_get_ss_len_bytes(),
                       cl = kem_get_ct_len_bytes();
    unsigned char *pk = malloc(pl), *sk = malloc(sl), *ct = malloc(cl), k1[64], k2[64];
    armed = fault;
    int rc = kem_keygen(pk, &pl, sk, &sl);
    armed = 0;
    int re = kem_enc(pk, pl, k1, &kl, ct, &cl), rd = kem_dec(sk, sl, ct, cl, k2, &kl);
    printf("rc=%d faults=%d roundtrip=%d :", rc, nfail, re == 0 && rd == 0 && !memcmp(k1, k2, kl));
    for (int i = 0; i < PARAM_N; i++) printf(" %d", (int)(int16_t)s_sampled.coeffs[i]);
    printf("\n");
    return 0;
}
