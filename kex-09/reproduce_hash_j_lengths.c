/* kex-09-5: TriQ-KEX two-pass handshake through the public KEX API with fixed
 * DRNG seeds: once honestly, then with one byte of ct_a in pass 1 flipped
 * (u[0], u[6200], u[6250]), which makes the responder use the
 * implicit-rejection key. Prints the responder's session key prefix. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static int run(long flip, unsigned char out[8], int *eq)
{
    unsigned char seed[48];
    memset(seed, 0x42, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    unsigned long long pka_l = kex_get_pk_len_bytes(), ska_l = kex_get_sk_len_bytes(), pkb_l = pka_l, skb_l = ska_l;
    unsigned long long sta_l = kex_get_sta_len_bytes(), stb_l = kex_get_stb_len_bytes(), cap = kex_get_total_msg_len_bytes();
    unsigned long long ssa_l = kex_get_ss_len_bytes(), ssb_l = ssa_l, m1_l = 0, m2_l = 0;
    unsigned char *pka = calloc(1, pka_l), *ska = calloc(1, ska_l), *sta = calloc(1, sta_l);
    unsigned char *pkb = calloc(1, pkb_l), *skb = calloc(1, skb_l), *stb = calloc(1, stb_l);
    unsigned char *m1 = calloc(1, cap), *m2 = calloc(1, cap), *ssa = calloc(1, ssa_l), *ssb = calloc(1, ssb_l);
    int r = 0;
    r |= kex_init_a(pka, &pka_l, ska, &ska_l, sta, &sta_l);
    r |= kex_init_b(pkb, &pkb_l, skb, &skb_l, stb, &stb_l);
    sta_l = kex_get_sta_len_bytes();
    stb_l = kex_get_stb_len_bytes();
    r |= kex_generate_pass1_msg_a(ska, ska_l, pkb, pkb_l, sta, &sta_l, m1, &m1_l);
    if (flip >= 0) m1[8 + flip] ^= 0x01;          /* ct_a follows the 8-byte identity pair */
    r |= kex_generate_pass2_msg_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, &stb_l, m2, &m2_l) < 0;
    r |= kex_derive_ss_b(skb, skb_l, pka, pka_l, m1, m1_l, stb, stb_l, ssb, &ssb_l);
    r |= kex_derive_ss_a(ska, ska_l, pkb, pkb_l, m2, m2_l, sta, sta_l, ssa, &ssa_l);
    *eq = memcmp(ssa, ssb, ssa_l) == 0;
    memcpy(out, ssb, 8);
    free(pka); free(ska); free(sta); free(pkb); free(skb); free(stb);
    free(m1); free(m2); free(ssa); free(ssb);
    return r;
}

int main(void)
{
    static const long flips[] = {-1, 0, 6200, 6250};
    for (int i = 0; i < 4; i++) {
        unsigned char o[8];
        int eq, r = run(flips[i], o, &eq);
        printf("%s%ld rc=%d agree=%d ssb=", flips[i] < 0 ? "honest" : "flip u", flips[i] < 0 ? 0 : flips[i], r, eq);
        for (int j = 0; j < 8; j++) printf("%02x", o[j]);
        printf("\n");
    }
    return 0;
}
