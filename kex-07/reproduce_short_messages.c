/* kex-07-2: the NEV-AKE KEX wrappers cast every incoming length to void
 * (kat_test/KEX_AlgorithmInstance.c) and ake.c reads each input at its fixed
 * size. One input is copied into a heap buffer of exactly the declared length.
 * usage: ./t {full|m1|m1one|pka|mb}
 *   full:  honest session (control)
 *   m1:    kex_generate_pass2_msg_b with m1_len_bytes = M1 - 1
 *   m1one: kex_generate_pass2_msg_b with a 1-byte m1
 *   pka:   kex_generate_pass2_msg_b with pka_len_bytes = PK - 1
 *   mb:    kex_derive_ss_a with mb_len_bytes = M2 - 1 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"

typedef unsigned long long ull;
DRNG_ctx drng_algorithm;
ull kex_get_pk_len_bytes(void), kex_get_sk_len_bytes(void), kex_get_sta_len_bytes(void), kex_get_stb_len_bytes(void);
ull kex_get_ss_len_bytes(void), kex_get_total_msg_len_bytes(void);
int kex_init_a(unsigned char *, ull *, unsigned char *, ull *, unsigned char *, ull *);
int kex_init_b(unsigned char *, ull *, unsigned char *, ull *, unsigned char *, ull *);
int kex_generate_pass1_msg_a(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
int kex_generate_pass2_msg_b(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
int kex_derive_ss_a(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *);

static unsigned char *dup(const unsigned char *x, ull n) { unsigned char *p = malloc(n); memcpy(p, x, n); return p; }

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "full";
    ull PK = kex_get_pk_len_bytes(), SK = kex_get_sk_len_bytes(), STA = kex_get_sta_len_bytes(), STB = kex_get_stb_len_bytes();
    ull SS = kex_get_ss_len_bytes(), TOT = kex_get_total_msg_len_bytes(), a, b, c, m1l, m2l, stbl, ssl;
    unsigned char *pka = malloc(PK), *ska = malloc(SK), *pkb = malloc(PK), *skb = malloc(SK), *sta = malloc(STA), *stb = malloc(STB + 64);
    unsigned char *m1 = malloc(TOT), *m2 = malloc(TOT), *ssa = malloc(SS + 64), seed[48];
    int rc, rd = -9;

    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)i;
    init_random_number(&drng_algorithm, seed, 48);
    kex_init_a(pka, &a, ska, &b, sta, &c);
    kex_init_b(pkb, &a, skb, &b, stb, &c);
    kex_generate_pass1_msg_a(ska, SK, pkb, PK, sta, &c, m1, &m1l);
    ull d1 = !strcmp(mode, "m1") ? m1l - 1 : !strcmp(mode, "m1one") ? 1 : m1l;
    ull dp = !strcmp(mode, "pka") ? PK - 1 : PK;
    rc = kex_generate_pass2_msg_b(skb, SK, dup(pka, dp), dp, dup(m1, d1), d1, stb, &stbl, m2, &m2l);
    ull d2 = !strcmp(mode, "mb") ? m2l - 1 : m2l;
    if (!strcmp(mode, "full") || !strcmp(mode, "mb"))
        rd = kex_derive_ss_a(ska, SK, pkb, PK, dup(m2, d2), d2, sta, STA, ssa, &ssl);
    printf("%s: PK=%llu M1=%llu M2=%llu declared pka=%llu m1=%llu mb=%llu pass2=%d derive_a=%d keys_equal=%d\n",
           mode, PK, m1l, m2l, dp, d1, d2, rc, rd, !memcmp(ssa, stb, SS));
    return 0;
}
