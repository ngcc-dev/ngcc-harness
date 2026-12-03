/* kex-05-11: honest Loom 4-pass handshakes through the public KEX API (ICCS
 * DRNG seeded per session); prints how many sessions agreed and the stage of
 * any failure. Built with -DLOOM_HDR=\"KEX_LoomKEX-<L>.h\". */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include LOOM_HDR
#include "drng.h"
DRNG_ctx drng_algorithm;
int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 20, ok = 0, fail[8] = {0};
    unsigned long long pkl = kex_get_pk_len_bytes(), skl = kex_get_sk_len_bytes();
    unsigned long long sal = kex_get_sta_len_bytes(), sbl = kex_get_stb_len_bytes();
    unsigned long long cap = kex_get_total_msg_len_bytes(), ssl = kex_get_ss_len_bytes();
    for (int s = 0; s < n; s++) {
        unsigned char seed[64];
        for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(0x42 + s * 7 + i);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        unsigned long long pka_l = pkl, ska_l = skl, pkb_l = pkl, skb_l = skl, sta_l = sal, stb_l = sbl;
        unsigned long long m1_l = cap, m2_l = cap, m3_l = cap, m4_l = cap, ssa_l = ssl, ssb_l = ssl;
        unsigned char *pka = calloc(1, pkl), *ska = calloc(1, skl), *pkb = calloc(1, pkl), *skb = calloc(1, skl);
        unsigned char *sta = calloc(1, sal), *stb = calloc(1, sbl), *m1 = calloc(1, cap), *m2 = calloc(1, cap);
        unsigned char *m3 = calloc(1, cap), *m4 = calloc(1, cap), *ssa = calloc(1, ssl), *ssb = calloc(1, ssl);
        int st = 0, r;
        if ((r = kex_init_a(pka, &pka_l, ska, &ska_l, sta, &sta_l))) st = 1;
        else if ((r = kex_init_b(pkb, &pkb_l, skb, &skb_l, stb, &stb_l))) st = 2;
        else if ((r = kex_generate_pass1_msg_a(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l))) st = 3;
        else if ((r = kex_generate_pass2_msg_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l))) st = 4;
        else if ((r = kex_generate_pass3_msg_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, &sta_l, m3, &m3_l))) st = 5;
        else if ((r = kex_generate_pass4_msg_b(skb, skb_l, pka, pka_l, m3, m3_l, stb, &stb_l, m4, &m4_l)) < 0) st = 6;
        else if ((r = kex_derive_ss_a(ska, ska_l, pkb, pkb_l, m4, m4_l, sta, sta_l, ssa, &ssa_l))) st = 7;
        else if ((r = kex_derive_ss_b(skb, skb_l, pka, pka_l, m3, m3_l, stb, stb_l, ssb, &ssb_l))) st = 7;
        else if (memcmp(ssa, ssb, ssl)) st = 7;
        if (st) { fail[st]++; if (fail[st] == 1) printf("session %d: stage %d rc=%d\n", s, st, r); } else ok++;
        free(pka); free(ska); free(pkb); free(skb); free(sta); free(stb);
        free(m1); free(m2); free(m3); free(m4); free(ssa); free(ssb);
    }
    printf("%s: %d/%d sessions agreed; failures init=%d pass1=%d pass2=%d pass3=%d pass4=%d ss=%d\n",
           ALGORITHM_INSTANCE, ok, n, fail[1] + fail[2], fail[3], fail[4], fail[5], fail[6], fail[7]);
    return ok == n ? 0 : 1;
}
