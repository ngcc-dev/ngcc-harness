/* ADKEX (kex-01) and DKEX (kex-04): DKE_CPA_keygen_derand expands the key-generation coins in place
 * with dke_hash_g, a void wrapper around the contest pseudoXOF (dkecpa.c:35-36, dke_hash.c:45-50).
 * When the helper's first allocation fails, rho in the published key is the raw DRNG coins and the
 * noise seed sigma is never written; every API call returns its normal code.
 * Linked with -Wl,--wrap=malloc,--wrap=pseudoXOF: the malloc wrapper fails the first allocation of
 * SEEDBYTES + 4 bytes inside one API call (which = 1: kex_init_b, 2: kex_generate_pass1_msg_a,
 * 0: none); the pseudoXOF wrapper only copies the buffer it was asked to overwrite.
 * Usage: ./w <which> <seed>. Runs the KAT_KEX.c call order once in a fresh process and prints one line. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "KEX_AlgorithmInstance.h"
#include "ADKEX_parameters.h"
#include "parameters.h"
#include "drng.h"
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
#define TOT 65536
static uint8_t pka[TOT], ska[TOT], pkb[TOT], skb[TOT], sta[TOT], stb[TOT], m1[TOT], m2[TOT], m3[TOT], ssa[256], ssb[256];
static unsigned long long pkal, skal, pkbl, skbl, stal, stbl, m1l, m2l, m3l, ssal, ssbl;
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int which = atoi(argv[1]), t = atoi(argv[2]), r[7] = {0};
    uint8_t s[48], cb[DKE_SEEDBYTES], c1[DKE_SEEDBYTES];
    for (int i = 0; i < 48; i++) s[i] = (uint8_t)(t * 37 + i);
    init_random_number(&drng_algorithm, s, 48);
    r[0] = kex_init_a(pka, &pkal, ska, &skal, sta, &stal);
    { DRNG_ctx v = drng_algorithm; get_random_number(&v, cb, sizeof cb * 8); }
    armed = capture = which == 1;
    r[1] = kex_init_b(pkb, &pkbl, skb, &skbl, stb, &stbl);
    armed = capture = 0;
    { DRNG_ctx v = drng_algorithm; get_random_number(&v, c1, sizeof c1 * 8); }
    armed = capture = which == 2;
    r[2] = kex_generate_pass1_msg_a(ska, skal, pkb, pkbl, sta, &stal, m1, &m1l);
    armed = capture = 0;
    r[3] = kex_generate_pass2_msg_b(skb, skbl, pka, pkal, m1, m1l, stb, &stbl, m2, &m2l);
    const uint8_t *ma = m1; unsigned long long mal = m1l;
    if (ADKEX_PASSES_NUM == 3) { r[4] = kex_generate_pass3_msg_a(ska, skal, pkb, pkbl, m2, m2l, sta, &stal, m3, &m3l); ma = m3; mal = m3l; }
    r[5] = kex_derive_ss_a(ska, skal, pkb, pkbl, m2, m2l, sta, stal, ssa, &ssal);
    r[6] = kex_derive_ss_b(skb, skbl, pka, pkal, (uint8_t *)ma, mal, stb, stbl, ssb, &ssbl);
    printf("faults=%d rc=%d,%d,%d,%d,%d,%d,%d agree=%d initb_coins_in_pkB=%d pass1_coins_in_m1=%d sigma:", nfail,
           r[0], r[1], r[2], r[3], r[4], r[5], r[6], ssal == ssbl && !memcmp(ssa, ssb, ssal),
           memmem(pkb, pkbl, cb, DKE_SEEDBYTES) != NULL, memmem(m1, m1l, c1, DKE_SEEDBYTES) != NULL);
    for (int i = DKE_SEEDBYTES; i < 2 * DKE_SEEDBYTES; i++) printf(" %02x", seen[i]);
    printf("\n");
    return 0;
}
