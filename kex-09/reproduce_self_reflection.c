/* TriQ-KEX self-session reflection witness (driver for reproduce_self_reflection.sh).
 *
 * Victim A initiates with peer key = its own static key pk_A. The attacker,
 * holding no key material, intercepts M1 = (ID_A, ID_B, CT_A, ek_T) and
 * answers with M2 = (ID_A, ID_B, CT_B := CT_A, CT_T), where CT_T is its own
 * encapsulation to ek_T (so it knows K_T). A decapsulates CT_B = CT_A with its
 * own key, gets K_B = K_A, and G(K_A',ST) ^ G(K_B',ST) cancels.
 *
 * The attacker predicts A's key two ways, from public values and K_T only:
 *   (1) the Section III-G formula, SK = G(KDF(s, K_T), ST), via pseudoXOF;
 *   (2) the library's own responder derivation kex_derive_ss_b() fed a state
 *       with K_A = K_B = 0 and its K_T (only the public-key prefix of the
 *       "secret" key is read there).
 * Controls: (a) the same reflection when A's peer is a distinct party B;
 *           (b) a self-session in which the attacker sends a fresh CT_B that
 *               it encapsulated itself to pk_A (it knows K_B and K_T, not K_A);
 *           (c) an honest A<->B exchange agrees;
 *           (d) an honest self-session (A to pk_A, A answering) agrees.
 * Uses only kex_* API calls, crypto_kem_enc (api.h) and the contest pseudoXOF.
 * KDF_S must be defined as the brace initializer of the public salt kdf_s. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "api.h"
#include "auxfunc.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

#define PK CRYPTO_PUBLICKEYBYTES
#define CT CRYPTO_CIPHERTEXTBYTES
#define SS CRYPTO_BYTES
static const unsigned char kdf_s[] = KDF_S;
#define SALTB (sizeof kdf_s)

static unsigned char *put(unsigned char *p, const void *x, size_t n) { memcpy(p, x, n); return p + n; }

/* Section III-G with the submitted encodings (labels as in the code). */
static void g_of(unsigned char *out, const unsigned char *k, const unsigned char *st, size_t stlen)
{
    unsigned char kin[13 + 64 + 64], kp[64], *p = kin, *gin = malloc(11 + 64 + stlen), *q = gin;
    p = put(p, "TriQ-FSXY-KDF", 13); p = put(p, kdf_s, SALTB); p = put(p, k, SS);
    pseudoXOF(8ULL * SALTB, kin, 8ULL * (size_t)(p - kin), kp);        /* K' = KDF(s, K), |K'| = |s| */
    q = put(q, "TriQ-FSXY-G", 11); q = put(q, kp, SALTB); q = put(q, st, stlen);
    pseudoXOF(8ULL * SS, gin, 8ULL * (size_t)(q - gin), out);
    free(gin);
}

static size_t make_st(unsigned char *st, const unsigned char *pka, const unsigned char *pkb,
                      const unsigned char *ct_a, const unsigned char *pk_t,
                      const unsigned char *ct_b, const unsigned char *ct_t)
{
    unsigned char *p = st;
    p = put(p, "TriQ-FSXY-ST", 12); p = put(p, "ID_AID_B", 8);
    p = put(p, pka, PK); p = put(p, pkb, PK); p = put(p, ct_a, CT);
    p = put(p, pk_t, PK); p = put(p, ct_b, CT); p = put(p, ct_t, CT);
    return (size_t)(p - st);
}

static void hex8(const unsigned char *x) { for (int i = 0; i < 8; i++) printf("%02x", x[i]); }

int main(void)
{
    const unsigned long long skl = kex_get_sk_len_bytes(), stal = kex_get_sta_len_bytes(),
                             stbl = kex_get_stb_len_bytes();
    unsigned char *pkA = malloc(PK), *pkB = malloc(PK), *skA = malloc(skl), *skB = malloc(skl),
                  *sta = malloc(stal), *stb = malloc(stbl), *m1 = malloc(8 + CT + PK),
                  *m2 = malloc(8 + 2 * CT), *st = malloc(20 + 3 * PK + 3 * CT),
                  *fsk = calloc(1, skl), *fstb = calloc(1, stbl);
    unsigned char ct_t[CT], k_t[SS], ct_x[CT], k_x[SS], ssA[SS], ssB[SS], p1[SS], p2[SS], gx[SS], seed[48];
    unsigned long long a, b, c, l1, l2, l3, l4, l5;
    int bad = 0, hits = 0;

    for (int s = 0; s < 3; s++) {
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(29 * s + 3 * i + 1);
        init_random_number(&drng_algorithm, seed, 48);
        if (kex_init_a(pkA, &a, skA, &b, sta, &c) || kex_init_b(pkB, &a, skB, &b, stb, &c)) { puts("init failed"); return 2; }

        /* (c) honest exchange */
        int h1 = kex_generate_pass1_msg_a(skA, skl, pkB, PK, sta, &l1, m1, &l2);
        int h2 = kex_generate_pass2_msg_b(skB, skl, pkA, PK, m1, l2, stb, &l3, m2, &l4);
        int h3 = kex_derive_ss_b(skB, skl, pkA, PK, m1, l2, stb, l3, ssB, &l5);
        int h4 = kex_derive_ss_a(skA, skl, pkB, PK, m2, l4, sta, l1, ssA, &l5);
        int honest = h1 == 0 && h2 == 1 && h3 == 0 && h4 == 0 && !memcmp(ssA, ssB, SS);
        printf("seed=%d honest A<->B rc=%d,%d,%d,%d agree=%d\n", s, h1, h2, h3, h4, honest);
        bad |= !honest;

        /* (d) honest self-session: A initiates to pk_A, A's responder role answers */
        h1 = kex_generate_pass1_msg_a(skA, skl, pkA, PK, sta, &l1, m1, &l2);
        h2 = kex_generate_pass2_msg_b(skA, skl, pkA, PK, m1, l2, stb, &l3, m2, &l4);
        h3 = kex_derive_ss_b(skA, skl, pkA, PK, m1, l2, stb, l3, ssB, &l5);
        h4 = kex_derive_ss_a(skA, skl, pkA, PK, m2, l4, sta, l1, ssA, &l5);
        honest = h1 == 0 && h2 == 1 && h3 == 0 && h4 == 0 && !memcmp(ssA, ssB, SS);
        printf("seed=%d honest A<->A self-session rc=%d,%d,%d,%d agree=%d\n", s, h1, h2, h3, h4, honest);
        bad |= !honest;

        for (int run = 0; run < 3; run++) {       /* 0: reflection, peer = A; 1: (a) peer = B; 2: (b) fresh CT_B */
            const unsigned char *peer = run == 1 ? pkB : pkA;
            int r1 = kex_generate_pass1_msg_a(skA, skl, (unsigned char *)peer, PK, sta, &l1, m1, &l2);
            const unsigned char *ct_a = m1 + 8, *pk_t = m1 + 8 + CT;
            crypto_kem_enc(ct_t, k_t, pk_t);                          /* attacker -> ek_T */
            memcpy(m2, m1, 8);                                        /* role labels */
            if (run == 2) { crypto_kem_enc(ct_x, k_x, pkA); memcpy(m2 + 8, ct_x, CT); }
            else memcpy(m2 + 8, ct_a, CT);                            /* CT_B := CT_A */
            memcpy(m2 + 8 + CT, ct_t, CT);
            int r2 = kex_derive_ss_a(skA, skl, (unsigned char *)peer, PK, m2, 8 + 2 * CT, sta, l1, ssA, &l5);

            /* (1) formula prediction */
            size_t n = make_st(st, pkA, peer, ct_a, pk_t, m2 + 8, ct_t);
            g_of(p1, k_t, st, n);
            if (run == 2) { g_of(gx, k_x, st, n); for (int i = 0; i < SS; i++) p1[i] ^= gx[i]; } /* knows K_B, K_T */
            /* (2) library prediction: kex_derive_ss_b with K_A = K_B = 0, K_T = attacker's */
            memcpy(fsk, peer, PK);                                    /* "skb" = public key prefix only */
            memcpy(fstb, m2 + 8, CT); memcpy(fstb + CT, ct_t, CT);
            memset(fstb + 2 * CT, 0, 2 * SS); memcpy(fstb + 2 * CT + 2 * SS, k_t, SS);
            if (run == 2) memcpy(fstb + 2 * CT + SS, k_x, SS);
            int r3 = kex_derive_ss_b(fsk, skl, pkA, PK, m1, l2, fstb, stbl, p2, &l5);

            int m_1 = !memcmp(ssA, p1, SS), m_2 = !memcmp(ssA, p2, SS);
            printf("seed=%d %-34s pass1=%d derive_a=%d SK_A=", s,
                   run == 0 ? "peer=A, CT_B:=CT_A (attack)" : run == 1 ? "peer=B, CT_B:=CT_A (control a)"
                                                                       : "peer=A, fresh CT_B (control b)", r1, r2);
            hex8(ssA); printf(" formula="); hex8(p1); printf(" lib(rc=%d)=", r3); hex8(p2);
            printf(" match=%d,%d\n", m_1, m_2);
            if (r1 != 0 || r2 != 0 || r3 != 0) bad = 1;
            if (run == 0) { if (!(m_1 && m_2)) bad = 1; else hits++; }
            else if (m_1 || m_2) bad = 1;
        }
    }
    printf("RESULT reflected=%d/3 bad=%d\n", hits, bad);
    return bad;
}
