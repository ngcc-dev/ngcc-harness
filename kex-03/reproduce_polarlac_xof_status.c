/* kex-03 CreTAKE K2K-PLAC128 (reference, SM3 backend): the embedded PolarLAC PKE
 * ignores the status of bit_xof and bit_xof128_stream_squeeze (pke.c:114,
 * sample.c:40, :62), which reach the contest pseudoXOF; PKE_Encrypt and
 * PKE_Decrypt return void. One failed helper allocation then gives success
 * with a wrong result.
 *
 * Built by kex-03/reproduce_polarlac_xof_status.sh, linked with
 * -Wl,--wrap=malloc,--wrap=kem_dec. Modes (one DRBG seed per run):
 *   n  no failure
 *   k  the first allocation of KEM_SEED_LEN_BYTES + 4 bytes (PKE_KeyGen's
 *      seed expansion) fails inside kex_init_b, the responder's long-term
 *      key generation
 *   d  the first allocation of the ternary-sampler XOF input size
 *      (seed || nonce || counter, plus 4) fails inside the responder's
 *      kem_dec of c_j during pass 2
 * Prints rc of kex_init_b, pass 1, pass 2, both derivations; whether pk_B
 * differs from the unfaulted key of the same DRBG output; whether the two
 * session keys agree. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cretake_params.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
typedef unsigned long long U;
U kex_get_pk_len_bytes_initiator(void), kex_get_pk_len_bytes_responder(void),
    kex_get_sk_len_bytes_initiator(void), kex_get_sk_len_bytes_responder(void),
    kex_get_sta_len_bytes(void), kex_get_stb_len_bytes(void), kex_get_ss_len_bytes(void), kex_get_total_msg_len_bytes(void);
int kex_init_a(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_init_b(unsigned char *, U *, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass1_msg_a(unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_generate_pass2_msg_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *, unsigned char *, U *);
int kex_derive_ss_a(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *);
int kex_derive_ss_b(unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U, unsigned char *, U *);

void *__real_malloc(size_t);
static size_t fsz;
static int nf, dec_arm;
void *__wrap_malloc(size_t n)
{
    if (fsz && n == fsz) { fsz = 0; nf++; return NULL; }
    return __real_malloc(n);
}
int __real_kem_dec(unsigned char *, U, unsigned char *, U, unsigned char *, U *);
int __wrap_kem_dec(unsigned char *sk, U skl, unsigned char *ct, U ctl, unsigned char *ss, U *ssl)
{
    if (dec_arm) fsz = KEM_SEED_LEN_BYTES + 5 + 4;
    int r = __real_kem_dec(sk, skl, ct, ctl, ss, ssl);
    fsz = 0;
    return r;
}

static void seed_drbg(int v)
{
    unsigned char x[64];
    for (int i = 0; i < 64; i++) x[i] = (unsigned char)(0x47 + 13 * i + 59 * v);
    init_random_number(&drng_algorithm, x, 64);
}

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    char m = argv[1][0];
    int sd = atoi(argv[2]);
    U PKA = kex_get_pk_len_bytes_initiator(), SKA = kex_get_sk_len_bytes_initiator();
    U PKB = kex_get_pk_len_bytes_responder(), SKB = kex_get_sk_len_bytes_responder(), SS = kex_get_ss_len_bytes();
    U ML = kex_get_total_msg_len_bytes() + 64, ST = kex_get_sta_len_bytes() + kex_get_stb_len_bytes() + 64;
    unsigned char *pka = calloc(PKA, 1), *ska = calloc(SKA, 1), *pkb = calloc(PKB, 1), *skb = calloc(SKB, 1);
    unsigned char *pk0 = calloc(PKB, 1), *sk0 = calloc(SKB, 1), *sta = calloc(ST, 1), *stb = calloc(ST, 1);
    unsigned char *m1 = calloc(ML, 1), *m2 = calloc(ML, 1), *ka = calloc(SS + 64, 1), *kb = calloc(SS + 64, 1);
    U a, b, c = 0, sal = 0, sbl = 0, l1 = 0, l2 = 0, kal = 0, kbl = 0;

    /* unfaulted responder key from the same DRBG output, for comparison */
    seed_drbg(sd); a = PKB; b = SKB; kex_init_b(pk0, &a, sk0, &b, stb, &c);
    seed_drbg(sd);
    nf = 0; fsz = m == 'k' ? KEM_SEED_LEN_BYTES + 4 : 0;
    a = PKB; b = SKB;
    int rk = kex_init_b(pkb, &a, skb, &b, stb, &c);
    fsz = 0;
    int fk = nf;
    a = PKA; b = SKA;
    kex_init_a(pka, &a, ska, &b, sta, &c);
    int r1 = kex_generate_pass1_msg_a(ska, SKA, pkb, PKB, sta, &sal, m1, &l1);
    nf = 0; dec_arm = m == 'd';
    int r2 = kex_generate_pass2_msg_b(skb, SKB, pka, PKA, m1, l1, stb, &sbl, m2, &l2);
    dec_arm = 0;
    int fd = nf;
    memset(ka, 0xA5, SS); memset(kb, 0x5A, SS);
    int ra = kex_derive_ss_a(ska, SKA, pkb, PKB, m2, l2, sta, sal, ka, &kal);
    int rb = kex_derive_ss_b(skb, SKB, pka, PKA, m1, l1, stb, sbl, kb, &kbl);
    printf("mode=%c faults=%d,%d rc=%d,%d,%d,%d,%d pk_differs_from_unfaulted=%d keys_agree=%d\n", m, fk, fd, rk, r1, r2,
           ra, rb, !!memcmp(pkb, pk0, PKB), kal == SS && kbl == SS && !memcmp(ka, kb, SS));
    return 0;
}
