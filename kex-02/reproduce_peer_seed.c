/* kex-02-1 follow-up: a former peer plus the static secret keys recover past sessions.
 *
 * kex_init_self draws seed_e once and keeps it at the front of the state
 * (KEX_AlgorithmInstance.c:72-74,103). Each session sends that seed to the peer
 * under K_ENC (pass 2: c_seed^B, :198; pass 3: c_seed^A, :228), and the peer
 * recovers it to check the composite key (:235,:264). An attacker M that has run
 * one ordinary session with A (as responder) and one with B (as initiator) thus
 * holds seed_A and seed_B. It records a later A-B session; after the static KEM
 * secret keys sk_s (the second halves of ska/skb) are revealed, it adds
 * sk_e(seed) to them, decapsulates m1 and the ct_A prefix of m2, and applies the
 * session KDF.
 *
 * Controls: the static keys alone do not recover the key; a second kex_init
 * changes the static key too; a fresh seed in A's state makes B reject pass 4.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEX_AlgorithmInstance.h"
#include "auxfunc.h"
#include "drng.h"
#include "indcpa.h"
#include "kem.h"
#include "params.h"
#include "polyvec.h"

DRNG_ctx drng_algorithm;

#define PK_CAP (2 * KYBER_PUBLICKEYBYTES)
#define SK_CAP (2 * KYBER_SECRETKEYBYTES)
#define ST_CAP (4 * KYBER_SYMBYTES)
#define MSG_CAP (2 * KYBER_CIPHERTEXTBYTES + 2 * KYBER_SYMBYTES)
#define S KYBER_SYMBYTES
#define KEX_VERIFY_FAILURE_EXPECTED (-1) /* KEX_VERIFY_FAILURE, KEX_AlgorithmInstance.c:26 */

struct party {
    unsigned char pk[PK_CAP], sk[SK_CAP], st0[ST_CAP];
    unsigned long long pk_len, sk_len, st_len;
};
struct session {
    unsigned char sta[ST_CAP], stb[ST_CAP];
    unsigned char m1[MSG_CAP], m2[MSG_CAP], m3[MSG_CAP], m4[MSG_CAP];
    unsigned char ssa[S], ssb[S];
    int rc3, rc4;
};

static void die(const char *what)
{
    printf("driver error: %s\n", what);
    exit(2);
}

static void init_party(struct party *p)
{
    p->pk_len = PK_CAP; p->sk_len = SK_CAP; p->st_len = ST_CAP;
    memset(p->st0, 0, ST_CAP);
    if (kex_init_a(p->pk, &p->pk_len, p->sk, &p->sk_len, p->st0, &p->st_len) != 0)
        die("kex_init failed");
}

/* One four-pass session between initiator a and responder b, each starting
 * from the state its kex_init returned. */
static void run(struct session *x, const struct party *a, const struct party *b)
{
    unsigned long long sta_len = ST_CAP, stb_len = ST_CAP;
    unsigned long long m1_len = MSG_CAP, m2_len = MSG_CAP, m3_len = MSG_CAP, m4_len = 0;
    unsigned long long la = S, lb = S;
    memcpy(x->sta, a->st0, ST_CAP);
    memcpy(x->stb, b->st0, ST_CAP);
    if (kex_generate_pass1_msg_a((unsigned char *)a->sk, a->sk_len, (unsigned char *)b->pk, b->pk_len,
                                 x->sta, &sta_len, x->m1, &m1_len) != 0) die("pass 1");
    if (kex_generate_pass2_msg_b((unsigned char *)b->sk, b->sk_len, (unsigned char *)a->pk, a->pk_len,
                                 x->m1, m1_len, x->stb, &stb_len, x->m2, &m2_len) != 0) die("pass 2");
    x->rc3 = kex_generate_pass3_msg_a((unsigned char *)a->sk, a->sk_len, (unsigned char *)b->pk, b->pk_len,
                                      x->m2, m2_len, x->sta, &sta_len, x->m3, &m3_len);
    x->rc4 = kex_generate_pass4_msg_b((unsigned char *)b->sk, b->sk_len, (unsigned char *)a->pk, a->pk_len,
                                      x->m3, m3_len, x->stb, &stb_len, x->m4, &m4_len);
    kex_derive_ss_a((unsigned char *)a->sk, a->sk_len, (unsigned char *)b->pk, b->pk_len,
                    x->m4, m4_len, x->sta, sta_len, x->ssa, &la);
    kex_derive_ss_b((unsigned char *)b->sk, b->sk_len, (unsigned char *)a->pk, a->pk_len,
                    x->m3, m3_len, x->stb, stb_len, x->ssb, &lb);
}

static void kdf(unsigned char out[S], const unsigned char kb[S], const unsigned char ka[S])
{
    unsigned char in[2 * S], ex[3 * S];
    memcpy(in, kb, S);
    memcpy(in + S, ka, S);
    if (pseudoXOF(sizeof ex * 8ULL, in, sizeof in * 8ULL, ex) != 0) die("KDF");
    memcpy(out, ex, S);
}

/* Composite KEM secret key from the public key, the static secret key and seed_e.
 * The implicit-rejection value z (last S bytes) is not needed for valid ciphertexts. */
static void composite(unsigned char csk[KYBER_SECRETKEYBYTES], const unsigned char *pk,
                      const unsigned char *sk_s, const unsigned char seed[S])
{
    unsigned char pk_e[KYBER_PUBLICKEYBYTES], sk_e[KYBER_INDCPA_SECRETKEYBYTES];
    polyvec a, b, c;
    indcpa_keypair_ekeygen(pk, seed, pk_e, sk_e);
    polyvec_frombytes(&a, sk_s);
    polyvec_frombytes(&b, sk_e);
    polyvec_add(&c, &a, &b);
    polyvec_reduce(&c);
    memset(csk, 0, KYBER_SECRETKEYBYTES);
    polyvec_tobytes(csk, &c);
    memcpy(csk + KYBER_INDCPA_SECRETKEYBYTES, pk, KYBER_PUBLICKEYBYTES);
    memcpy(csk + KYBER_SECRETKEYBYTES - PREFIXHASHBYTES - S, pk, PREFIXHASHBYTES);
}

static void hex8(const unsigned char *x)
{
    for (int i = 0; i < 8; i++) printf("%02x", x[i]);
}

int main(void)
{
    static struct party A, B, M, A2;
    static struct session s1, s2, s3, s4;
    unsigned char seed[55], seed_A[S], seed_B[S];
    unsigned char csk_A[KYBER_SECRETKEYBYTES], csk_B[KYBER_SECRETKEYBYTES];
    unsigned char kb[S], ka[S], rec[S], ctl[S];
    int ok = 1;

    for (size_t i = 0; i < sizeof seed; i++) seed[i] = (unsigned char)(0x17u + 31u * i);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) die("DRBG init");
    init_party(&A);
    init_party(&B);
    init_party(&M);

    /* M's own sessions: as responder to A, then as initiator to B. */
    run(&s1, &A, &M);
    run(&s2, &M, &B);
    if (s1.rc3 != 0 || s1.rc4 != 1 || s2.rc3 != 0 || s2.rc4 != 1 ||
        memcmp(s1.ssa, s1.ssb, S) || memcmp(s2.ssa, s2.ssb, S)) die("M's sessions failed");
    for (int i = 0; i < S; i++) {
        seed_A[i] = s1.stb[3 * S + i] ^ s1.m3[i];                       /* K_ENC^A ^ c_seed^A */
        seed_B[i] = s2.sta[2 * S + i] ^ s2.m2[KYBER_CIPHERTEXTBYTES + i]; /* K_ENC^B ^ c_seed^B */
    }

    /* The target: a later A-B session that M only records (m1, m2). */
    run(&s3, &A, &B);
    if (s3.rc3 != 0 || s3.rc4 != 1 || memcmp(s3.ssa, s3.ssb, S)) die("A-B session failed");
    memset(s3.sta, 0, ST_CAP);
    memset(s3.stb, 0, ST_CAP);

    /* Later: only the static KEM secret keys sk_s (second halves) are revealed. */
    const unsigned char *sks_A = A.sk + KYBER_SECRETKEYBYTES, *sks_B = B.sk + KYBER_SECRETKEYBYTES;
    composite(csk_A, A.pk, sks_A, seed_A);
    composite(csk_B, B.pk, sks_B, seed_B);
    int csk_match = !memcmp(csk_A, A.sk, KYBER_SECRETKEYBYTES - S) &&
                    !memcmp(csk_B, B.sk, KYBER_SECRETKEYBYTES - S);
    crypto_kem_dec(kb, s3.m1, csk_B);
    crypto_kem_dec(ka, s3.m2, csk_A);
    kdf(rec, kb, ka);
    int recovered = !memcmp(rec, s3.ssa, S);

    /* Control 1: the static keys alone. */
    crypto_kem_dec(kb, s3.m1, sks_B);
    crypto_kem_dec(ka, s3.m2, sks_A);
    kdf(ctl, kb, ka);
    int static_only = !memcmp(ctl, s3.ssa, S);

    /* Control 2: a second kex_init gives a new seed_e but also a new static key. */
    init_party(&A2);
    int new_static = memcmp(A2.pk + KYBER_PUBLICKEYBYTES, A.pk + KYBER_PUBLICKEYBYTES, KYBER_PUBLICKEYBYTES) != 0;

    /* Control 3: A keeps its keys but puts a fresh seed in its state; B rejects pass 4. */
    struct party Af = A;
    for (int i = 0; i < S; i++) Af.st0[i] ^= 0x5a;
    run(&s4, &Af, &B);
    int fresh_rejected = s4.rc4 == KEX_VERIFY_FAILURE_EXPECTED;

    printf("seed_A learnt in M's session equals A's stored seed: %s; seed_B: %s\n",
           memcmp(seed_A, A.st0, S) ? "no" : "yes", memcmp(seed_B, B.st0, S) ? "no" : "yes");
    printf("composite keys rebuilt from sk_s + sk_e(seed) equal the API csk (except z): %s\n", csk_match ? "yes" : "no");
    printf("recorded A-B session key ");
    hex8(s3.ssa);
    printf("...; recovered ");
    hex8(rec);
    printf("... (%s); static keys alone: %s\n", recovered ? "equal" : "DIFFERENT", static_only ? "EQUAL" : "different");
    printf("second kex_init changes pk_s: %s; fresh seed in A's state: B pass 4 returns %d\n",
           new_static ? "yes" : "no", s4.rc4);
    ok = csk_match && recovered && !static_only && new_static && fresh_rejected;
    if (ok)
        printf("ATTACK kex-02-1 %s CONFIRMED: after one session with each party, the revealed static secret keys "
               "recover a recorded A-B session key\n", ALGORITHM_INSTANCE);
    else
        printf("NOT CONFIRMED kex-02-1 %s\n", ALGORITHM_INSTANCE);
    return ok ? 0 : 1;
}
