/* kex-03 CreTAKE K2K-PLAC128 (reference): the embedded PolarLAC decoder computes
 * llr[i] = llr_table[centered + RATIO - 1] from each decrypted coefficient
 * (Common/primitives/kem/POLARLAC-128/poly.c:332). Run under Valgrind memcheck
 * by kex-03/reproduce_polarlac_llr_lookup.sh: the responder's static PolarLAC
 * secret is marked undefined before it answers an honest first message, so
 * memcheck reports every branch and load address that depends on it.
 * Argument "control" leaves the secret defined. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "cretake_params.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
typedef unsigned long long U;
U kex_get_pk_len_bytes_initiator(void), kex_get_pk_len_bytes_responder(void),
    kex_get_sk_len_bytes_initiator(void), kex_get_sk_len_bytes_responder(void),
    kex_get_sta_len_bytes(void), kex_get_stb_len_bytes(void), kex_get_total_msg_len_bytes(void);
int kex_init_a(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_init_b(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass1_msg_a(unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass2_msg_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);

int main(int argc, char **argv)
{
    U PKA = kex_get_pk_len_bytes_initiator(), SKA = kex_get_sk_len_bytes_initiator();
    U PKB = kex_get_pk_len_bytes_responder(), SKB = kex_get_sk_len_bytes_responder();
    U ML = kex_get_total_msg_len_bytes() + 64, ST = kex_get_sta_len_bytes() + kex_get_stb_len_bytes() + 64;
    unsigned char *pka = calloc(PKA, 1), *ska = calloc(SKA, 1), *pkb = calloc(PKB, 1), *skb = calloc(SKB, 1);
    unsigned char *sta = calloc(ST, 1), *stb = calloc(ST, 1), *m1 = calloc(ML, 1), *m2 = calloc(ML, 1), x[64];
    U a = PKA, b = SKA, c = 0, sl = 0, l1 = 0, l2 = 0;
    memset(x, 5, sizeof x);
    init_random_number(&drng_algorithm, x, sizeof x);
    kex_init_a(pka, &a, ska, &b, sta, &c);
    a = PKB; b = SKB;
    kex_init_b(pkb, &a, skb, &b, stb, &c);
    kex_generate_pass1_msg_a(ska, SKA, pkb, PKB, sta, &sl, m1, &l1);
    if (!(argc > 1 && !strcmp(argv[1], "control")))
        VALGRIND_MAKE_MEM_UNDEFINED(skb, PKE_SECRET_KEY_BYTES); /* the responder's static PolarLAC secret */
    kex_generate_pass2_msg_b(skb, SKB, pka, PKA, m1, l1, stb, &sl, m2, &l2);
    printf("pass 2 done\n");
    return 0;
}
