/*
 * kem-20-6 driver: honest kem_keygen / kem_enc / kem_dec round trips
 * through the unmodified API_PKC interface of one MAMBA-Frost instance.
 *
 * usage: t <iterations> <clean|dirty>
 * "dirty" first leaves 1 MiB of the caller's stack holding 0x5a, as earlier
 * work in any real caller leaves it nonzero. Prints the number of round trips
 * whose two shared secrets differ and a fingerprint of the first public key.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

__attribute__((noinline)) static void use_stack(void)
{
    volatile unsigned char buf[1 << 20];
    for (size_t i = 0; i < sizeof buf; i++) buf[i] = 0x5a;
}

static uint64_t fnv1a(const unsigned char *p, size_t n)
{
    uint64_t h = 1469598103934665603ULL;
    while (n--) { h ^= *p++; h *= 1099511628211ULL; }
    return h;
}

int main(int argc, char **argv)
{
    unsigned long n = argc > 1 ? strtoul(argv[1], NULL, 10) : 10, fail = 0;
    int dirty = argc > 2 && strcmp(argv[2], "dirty") == 0;
    unsigned char seed[64];
    unsigned long long pl, sl, cl, el, dl;
    uint64_t pk0 = 0;

    for (size_t j = 0; j < sizeof seed; ++j) seed[j] = (unsigned char)(j * 29U + 7U);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;
    unsigned char *pk = malloc(kem_get_pk_len_bytes()), *sk = malloc(kem_get_sk_len_bytes());
    unsigned char *ct = malloc(kem_get_ct_len_bytes());
    unsigned char *ss_e = malloc(kem_get_ss_len_bytes()), *ss_d = malloc(kem_get_ss_len_bytes());
    if (!pk || !sk || !ct || !ss_e || !ss_d) return 2;

    for (unsigned long i = 0; i < n; i++) {
        if (dirty) use_stack();
        if (kem_keygen(pk, &pl, sk, &sl) != 0 || kem_enc(pk, pl, ss_e, &el, ct, &cl) != 0 ||
            kem_dec(sk, sl, ct, cl, ss_d, &dl) != 0) {
            printf("%s call failed at iteration %lu\n", ALGORITHM_INSTANCE, i);
            return 3;
        }
        if (i == 0) pk0 = fnv1a(pk, (size_t)pl);
        fail += memcmp(ss_e, ss_d, (size_t)el) != 0;
    }
    printf("%s stack=%s failures=%lu/%lu pk0=%016llx\n", ALGORITHM_INSTANCE,
           dirty ? "dirty" : "clean", fail, n, (unsigned long long)pk0);
    return 0;
}
