/* kex-07 AVX2 driver: one two-pass NEV-AKE exchange through the ICCS KEX API;
 * prints NTT_Y's offset from a 32-byte boundary first. */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "kat_test/drng.h"
#include "kat_test/KEX_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
extern int16_t NTT_Y[];

static unsigned char *buf(unsigned long long n) { unsigned char *p = calloc(n + 64, 1); if (!p) exit(2); return p; }

int main(void) {
    unsigned long long T = kex_get_total_msg_len_bytes(), a1, a2, a3, b1, b2, b3, l1, l2, sa, sb;
    unsigned char *pka = buf(kex_get_pk_len_bytes()), *ska = buf(kex_get_sk_len_bytes());
    unsigned char *pkb = buf(kex_get_pk_len_bytes()), *skb = buf(kex_get_sk_len_bytes());
    unsigned char *sta = buf(kex_get_sta_len_bytes()), *stb = buf(kex_get_stb_len_bytes());
    unsigned char *m1 = buf(T), *m2 = buf(T), *ssa = buf(64), *ssb = buf(64);
    unsigned char seed[48];
    printf("NTT_Y%%32=%u\n", (unsigned)((uintptr_t)NTT_Y % 32));
    fflush(stdout);
    memset(seed, 7, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    int r1 = kex_init_a(pka, &a1, ska, &a2, sta, &a3);
    int r2 = kex_init_b(pkb, &b1, skb, &b2, stb, &b3);
    int r3 = kex_generate_pass1_msg_a(ska, a2, pkb, b1, sta, &a3, m1, &l1);
    int r4 = kex_generate_pass2_msg_b(skb, b2, pka, a1, m1, l1, stb, &b3, m2, &l2);
    int r5 = kex_derive_ss_a(ska, a2, pkb, b1, m2, l2, sta, a3, ssa, &sa);
    int r6 = kex_derive_ss_b(skb, b2, pka, a1, m1, l1, stb, b3, ssb, &sb);
    printf("init=%d,%d pass=%d,%d derive=%d,%d agree=%d\n", r1, r2, r3, r4, r5, r6, sa == sb && memcmp(ssa, ssb, sa) == 0);
    return 0;
}
