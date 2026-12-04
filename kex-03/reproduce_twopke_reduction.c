/* Driver for reproduce_twopke_reduction.sh (CreTAKE K2K-PLAC512 / -PLAC512Star).
 * Calls only the unmodified KEX API.
 *   honest N        N honest sessions; the DRNG seed of session i is i (little-endian), rest zero.
 *                   Prints each session where both derive calls return 0 but the keys differ.
 *   malformed T     one honest initiator state, then a pseudo-random m2 (trial T) to kex_derive_ss_a.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

typedef unsigned long long ull;
typedef unsigned char uc;

static void seed_drng(uint64_t idx)
{
    uc seed[64];
    memset(seed, 0, sizeof seed);
    for (int i = 0; i < 8; i++) seed[i] = (uc)(idx >> (8 * i));
    init_random_number(&drng_algorithm, seed, sizeof seed);
}

int main(int argc, char **argv)
{
    if (argc != 3) { fprintf(stderr, "usage: %s honest N | malformed T\n", argv[0]); return 2; }
    long n = atol(argv[2]);
    int honest = !strcmp(argv[1], "honest");
    uc *pka = calloc(1, kex_get_pk_len_bytes()), *ska = calloc(1, kex_get_sk_len_bytes());
    uc *pkb = calloc(1, kex_get_pk_len_bytes()), *skb = calloc(1, kex_get_sk_len_bytes());
    uc *sta = calloc(1, kex_get_sta_len_bytes()), *stb = calloc(1, kex_get_stb_len_bytes());
    uc *ssa = calloc(1, kex_get_ss_len_bytes()), *ssb = calloc(1, kex_get_ss_len_bytes());
    uc *m1 = calloc(1, kex_get_total_msg_len_bytes()), *m2 = calloc(1, kex_get_total_msg_len_bytes());
    long bad = 0, err = 0, runs = honest ? n : 1;
    for (long i = 0; i < runs; i++) {
        ull pka_l = 0, ska_l = 0, pkb_l = 0, skb_l = 0, sta_l = 0, stb_l = 0, ssa_l = 0, ssb_l = 0, m1_l = 0, m2_l = 0;
        seed_drng(honest ? (uint64_t)i : 7);
        if (kex_init_a(pka, &pka_l, ska, &ska_l, sta, &sta_l) || kex_init_b(pkb, &pkb_l, skb, &skb_l, stb, &stb_l) ||
            kex_generate_pass1_msg_a(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l) ||
            kex_generate_pass2_msg_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l) < 0) { err++; continue; }
        if (!honest) {
            uint64_t x = 0x0123456789abcdefULL ^ (uint64_t)n;
            for (ull j = 0; j < m2_l; j++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; m2[j] = (uc)(x >> 24); }
            int ra = kex_derive_ss_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, sta_l, ssa, &ssa_l);
            printf("malformed trial=%ld rc_a=%d\n", n, ra);
            return 0;
        }
        int ra = kex_derive_ss_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, sta_l, ssa, &ssa_l);
        int rb = kex_derive_ss_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, stb_l, ssb, &ssb_l);
        if (ra || rb) { err++; continue; }
        if (ssa_l != ssb_l || memcmp(ssa, ssb, ssa_l)) { bad++; printf("mismatch seed=%ld rc_a=0 rc_b=0\n", i); fflush(stdout); }
    }
    printf("RESULT sessions=%ld silent_mismatches=%ld error_returns=%ld\n", n, bad, err);
    return 0;
}
