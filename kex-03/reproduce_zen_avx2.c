/* kex-03 driver: one CreTAKE exchange through the public KEX API (the flow of the
 * submitted test_correctness.c). argv[1] = offset of both message buffers from a
 * 32-byte boundary, argv[2] = DRBG seed byte. */
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static unsigned char *al(unsigned long long n, int off) {
    void *p;
    if (posix_memalign(&p, 32, n + 64)) exit(9);
    memset(p, 0, n + 64);
    return (unsigned char *)p + off;
}

int main(int argc, char **argv) {
    int off = argc > 1 ? atoi(argv[1]) : 0;
    unsigned char seed[64];
    unsigned long long a1, a2, a3, b1, b2, b3, l1, l2, sa, sb, T = kex_get_total_msg_len_bytes();
    unsigned char *pka = al(kex_get_pk_len_bytes(), 0), *ska = al(kex_get_sk_len_bytes(), 0);
    unsigned char *pkb = al(kex_get_pk_len_bytes(), 0), *skb = al(kex_get_sk_len_bytes(), 0);
    unsigned char *sta = al(kex_get_sta_len_bytes() + 64, 0), *stb = al(kex_get_stb_len_bytes() + 64, 0);
    unsigned char *ssa = al(64, 0), *ssb = al(64, 0), *m1 = al(T, off), *m2 = al(T, off);
    memset(seed, argc > 2 ? atoi(argv[2]) : 0, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    printf("m%%32=%u ", (unsigned)((uintptr_t)m1 % 32)); fflush(stdout);
    int r = kex_init_a(pka, &a1, ska, &a2, sta, &a3); printf("init_a=%d ", r); fflush(stdout);
    r = kex_init_b(pkb, &b1, skb, &b2, stb, &b3); printf("init_b=%d ", r); fflush(stdout);
    r = kex_generate_pass1_msg_a(ska, a2, pkb, b1, sta, &a3, m1, &l1); printf("pass1=%d ", r); fflush(stdout);
    r = kex_generate_pass2_msg_b(skb, b2, pka, a1, m1, l1, stb, &b3, m2, &l2); printf("pass2=%d ", r); fflush(stdout);
    r = kex_derive_ss_a(ska, a2, pkb, b1, m2, l2, sta, a3, ssa, &sa); printf("derive_a=%d ", r); fflush(stdout);
    r = kex_derive_ss_b(skb, b2, pka, a1, m1, l1, stb, b3, ssb, &sb); printf("derive_b=%d ", r);
    printf("agree=%d\n", sa == sb && memcmp(ssa, ssb, sa) == 0);
    return 0;
}
