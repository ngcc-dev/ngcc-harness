/* kem-13 (DKEM): DKE_CPA_keygen_derand expands the coins in place with dke_hash_g, a void wrapper around
 * the contest pseudoXOF (dkecpa.c:35-36, dke_hash.c:45-50). When the helper's first allocation fails,
 * the matrix seed rho published in pk is the raw DRNG coins and the noise seed sigma is never written,
 * so s and e are sampled from stale stack; kem_keygen returns 0.
 * Linked with -Wl,--wrap=malloc,--wrap=pseudoXOF: the malloc wrapper fails the first allocation of
 * SEEDBYTES + 4 bytes (pseudoXOF's input copy) when armed; the pseudoXOF wrapper only copies the buffer
 * it was asked to overwrite. Usage: ./w <fault 0|1> <seed>. The faulted key generation is the first KEM
 * call of the process; an unfaulted key generation from the same DRBG seed follows for comparison. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "parameters.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
static int armed, capture, nfail, got;
static unsigned char seen[2 * DKE_SEEDBYTES];
void *__wrap_malloc(size_t n) { if (armed && n == DKE_SEEDBYTES + 4) { armed = 0; nfail++; return NULL; } return __real_malloc(n); }
int __wrap_pseudoXOF(unsigned long long ol, const unsigned char *m, unsigned long long ml, unsigned char *o)
{
    int r = __real_pseudoXOF(ol, m, ml, o);
    if (capture && !got && m == o && ml == 8ULL * DKE_SEEDBYTES) { got = 1; memcpy(seen, o, sizeof seen); }
    return r;
}
static uint8_t pk[DKE_PKBYTES], sk[DKE_SKBYTES], pk0[DKE_PKBYTES], sk0[DKE_SKBYTES], ct[DKE_CTBYTES], k1[DKE_SSBYTES], k2[DKE_SSBYTES];
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int fault = atoi(argv[1]), sd = atoi(argv[2]);
    uint8_t b[48], coins[DKE_SEEDBYTES];
    unsigned long long a, c;
    for (int i = 0; i < 48; i++) b[i] = (uint8_t)(sd * 37 + i);
    init_random_number(&drng_algorithm, b, 48);
    DRNG_ctx v = drng_algorithm; get_random_number(&v, coins, sizeof coins * 8);   /* the coins kem_keygen draws */
    armed = fault; capture = 1;
    int rk = kem_keygen(pk, &a, sk, &c);
    armed = capture = 0;
    int re = kem_enc(pk, sizeof pk, k1, &a, ct, &c), rd = kem_dec(sk, sizeof sk, ct, sizeof ct, k2, &a);
    init_random_number(&drng_algorithm, b, 48);
    kem_keygen(pk0, &a, sk0, &c);
    printf("rc=%d faults=%d rho_is_coins=%d roundtrip=%d secret_differs_from_unfaulted=%d sigma:", rk, nfail,
           !memcmp(pk + DKE_PKBYTES - DKE_SEEDBYTES, coins, DKE_SEEDBYTES), re == 0 && rd == 0 && !memcmp(k1, k2, sizeof k1),
           !!memcmp(sk, sk0, DKE_CPA_SKABYTES));
    for (int i = DKE_SEEDBYTES; i < 2 * DKE_SEEDBYTES; i++) printf(" %02x", seen[i]);
    printf("\n");
    return 0;
}
