/* AFS-KEX: one failed allocation inside the contest pseudohash behind hash_g
 * during kex_init_b's long-term key generation. Built against the unmodified
 * reference sources with -Wl,--wrap=malloc; the wrapper fails exactly
 * allocation #0 of the armed call. Own keys, no network.
 *   1. two faulted kex_init_b calls (different DRBG seeds): same pk_s and sk_s;
 *   2. attacker M runs one ordinary session with B as initiator, recovers
 *      seed_B from its own state, and adds sk_e(seed_B) to the sk_s that its
 *      own faulted key generation produced: csk_B;
 *   3. M answers an honest initiator A as B; A's pass 3 must accept and both
 *      derive the same key. Control: the same steps against an unfaulted B. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "drng.h"
#include "KEX_AlgorithmInstance.h"
#include "indcpa.h"
#include "polyvec.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static int armed, nfailed;
static long cnt, fail_at = -1;
static size_t failed_size;
void *__wrap_malloc(size_t n)
{
    if (armed && cnt++ == fail_at) { nfailed++; failed_size = n; return NULL; }
    return __real_malloc(n);
}
static void seed(int s)
{
    unsigned char b[48];
    for (int i = 0; i < 48; i++) b[i] = (unsigned char)(s * 53 + i * 3);
    init_random_number(&drng_algorithm, b, sizeof b);
}
#define PKB (2 * KYBER_PUBLICKEYBYTES)
#define SKB (2 * KYBER_SECRETKEYBYTES)
#define STB (4 * KYBER_SYMBYTES)
#define MSG (2 * KYBER_CIPHERTEXTBYTES + 2 * KYBER_SYMBYTES)
typedef struct { unsigned char pk[PKB], sk[SKB], st[STB]; } party;
static int init(party *p, int b, int s, long f)
{
    unsigned long long x, y, z; int r;
    seed(s); cnt = 0; fail_at = f; armed = 1;
    r = b ? kex_init_b(p->pk, &x, p->sk, &y, p->st, &z) : kex_init_a(p->pk, &x, p->sk, &y, p->st, &z);
    armed = 0; fail_at = -1; return r;
}
static int allz(const unsigned char *p, size_t n) { while (n--) if (*p++) return 0; return 1; }

/* A (initiator) and B (responder) run passes 1-4; returns A's pass-3 rc and
 * whether the derived keys agree. B's st must already hold seed_B. */
static void session(party *a, party *b, int s, int *rc3, int *eq, unsigned char *m2out)
{
    static unsigned char m1[MSG], m2[MSG], m3[MSG], m4[MSG], ka[64], kb[64];
    unsigned long long l1, l2, l3, l4, sl, kal = 0, kbl = 0;
    seed(s);
    sl = STB; kex_generate_pass1_msg_a(a->sk, SKB, b->pk, PKB, a->st, &sl, m1, &l1);
    sl = STB; kex_generate_pass2_msg_b(b->sk, SKB, a->pk, PKB, m1, l1, b->st, &sl, m2, &l2);
    sl = STB; *rc3 = kex_generate_pass3_msg_a(a->sk, SKB, b->pk, PKB, m2, l2, a->st, &sl, m3, &l3);
    sl = STB; kex_generate_pass4_msg_b(b->sk, SKB, a->pk, PKB, m3, l3, b->st, &sl, m4, &l4);
    kex_derive_ss_a(a->sk, SKB, b->pk, PKB, m2, l2, a->st, STB, ka, &kal);
    kex_derive_ss_b(b->sk, SKB, a->pk, PKB, m3, l3, b->st, STB, kb, &kbl);
    *eq = kal == kbl && kal > 0 && !memcmp(ka, kb, kal);
    if (m2out) memcpy(m2out, m2, l2);
}

int main(void)
{
    static party B, X, M, A, Mb;
    static unsigned char m2[MSG];
    const size_t SSK = KYBER_INDCPA_SECRETKEYBYTES;   /* polyvec part of sk_s */
    int r1, r2, rc3, eq;

    /* 1. fixed long-term pair */
    for (int f = 0; f <= 1; f++) {
        nfailed = 0; failed_size = 0;
        r1 = init(&B, 1, 1, f ? 0 : -1);
        r2 = init(&X, 1, 2, f ? 0 : -1);
        printf("init_b %s: rc=%d,%d failed=%d size=%zu pk_s equal:%d sk_s equal:%d rho(pk_s)_zero:%d cpk equal:%d\n",
               f ? "fault  " : "control", r1, r2, nfailed, failed_size,
               !memcmp(B.pk + KYBER_PUBLICKEYBYTES, X.pk + KYBER_PUBLICKEYBYTES, KYBER_PUBLICKEYBYTES),
               !memcmp(B.sk + KYBER_SECRETKEYBYTES, X.sk + KYBER_SECRETKEYBYTES, SSK),
               allz(B.pk + PKB - KYBER_SYMBYTES, KYBER_SYMBYTES),
               !memcmp(B.pk, X.pk, KYBER_PUBLICKEYBYTES));
    }

    /* 2-3. impersonation of B, against a faulted and an unfaulted B */
    for (int f = 0; f <= 1; f++) {
        init(&B, 1, 11, f ? 0 : -1);        /* victim */
        init(&X, 1, 77, 0);                 /* M's own faulted key generation: sk_s */
        init(&M, 0, 12, -1);                /* M's ordinary initiator key */
        int brc3, beq;
        session(&M, &B, 13, &brc3, &beq, m2);   /* one ordinary session M -> B */
        unsigned char seedB[KYBER_SYMBYTES];
        for (int i = 0; i < KYBER_SYMBYTES; i++)
            seedB[i] = M.st[2 * KYBER_SYMBYTES + i] ^ m2[KYBER_CIPHERTEXTBYTES + i];
        /* csk_B = sk_s + sk_e(seed_B) */
        unsigned char pk_e[KYBER_INDCPA_PUBLICKEYBYTES], sk_e[KYBER_INDCPA_SECRETKEYBYTES];
        polyvec s1, s2, c;
        indcpa_keypair_ekeygen(B.pk, seedB, pk_e, sk_e);
        polyvec_frombytes(&s1, X.sk + KYBER_SECRETKEYBYTES);
        polyvec_frombytes(&s2, sk_e);
        polyvec_add(&c, &s1, &s2);
        polyvec_reduce(&c);
        memset(&Mb, 0, sizeof Mb);
        memcpy(Mb.pk, B.pk, PKB);                                   /* public */
        polyvec_tobytes(Mb.sk, &c);
        memcpy(Mb.sk + KYBER_INDCPA_SECRETKEYBYTES, B.pk, KYBER_PUBLICKEYBYTES);
        memcpy(Mb.sk + KYBER_SECRETKEYBYTES - PREFIXHASHBYTES - KYBER_SYMBYTES, B.pk, PREFIXHASHBYTES);
        memcpy(Mb.st, seedB, KYBER_SYMBYTES);
        int csk_eq = !memcmp(Mb.sk, B.sk, KYBER_SECRETKEYBYTES - KYBER_SYMBYTES);   /* all but z */
        init(&A, 0, 21, -1);                /* honest initiator */
        session(&A, &Mb, 22, &rc3, &eq, NULL);
        printf("victim %s: M->B session rc3=%d keys_equal:%d | M's csk_B == B's csk (except z):%d | A->M-as-B: A pass3 rc=%d keys_equal:%d\n",
               f ? "fault  " : "control", brc3, beq, csk_eq, rc3, eq);
    }
    return 0;
}
