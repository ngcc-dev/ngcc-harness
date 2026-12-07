/* kex-09: concurrent TriQ-KEX calls share the static PRNG context (all trees) and, in the
 * optimized trees, the PKE workspaces.  T threads call the unmodified ICCS KEX API in lockstep
 * (one barrier per call); the ICCS get_random_number is serialised by a mutex (-Wl,--wrap), so
 * only the candidate's own state is shared.  All checks run single-threaded afterwards.
 *
 *   init: thread t calls kex_init_a (t even) or kex_init_b (t odd).  Counts
 *     shared      pairs of callers in one iteration whose public key and KEM secret key are equal;
 *     shared_imp  of these, pairs where caller u, with its own unmodified secret key, completes a
 *                 session as caller t with an honest responder that derives the same key;
 *     owner_bad   (full) static keys whose owner does not decapsulate an honest encapsulation;
 *     other_sk    (full) static keys for which another caller's secret, under the owner's public
 *                 key, decapsulates an honest encapsulation to the encapsulated key;
 *     other_imp   of these, keys for which that secret completes a session as the owner with an
 *                 honest responder that derives the same key;
 *     pub_key     (full) static keys for which decoding v alone, with no secret, gives the key of
 *                 an honest encapsulation;
 *     pub_imp     of these, keys as whose holder an attacker with no key material completes a
 *                 session with an honest responder that derives the attacker's key.
 *   sess: before the threads start, 2T static key pairs are made serially; thread t runs a
 *     session between A_t and B_t (pass 1, pass 2, derive A, derive B, one barrier each).
 *     Counts
 *     bad         sessions whose two keys differ (rc_nonzero counts failed calls);
 *     passive_b   sessions whose responder key an eavesdropper computes from the public keys and
 *                 the two messages alone: it decodes CT_A, CT_B and CT_T from v without a secret
 *                 and derives the session key as the responder does;
 *     passive_a   the same for the initiator's key;
 *     xa, xb, xt  sessions in which decoding without a secret, or a party of another session
 *                 (static or ephemeral secret), gives the K_A, K_B or K_T that B_t holds;
 *     insider_b   sessions in which these together give all three, and so B_t's session key.
 * Usage: ./w init|sess N T threads|serial full|quick seed
 * Output: one line of counters. */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "KEX_AlgorithmInstance.h"
#include "drng.h"
#include "parameters.h"
#include "data_structures.h"
#include "parsing.h"
#include "symmetric.h"
#include "triq_pke.h"
#include "code.h"
#define PK CRYPTO_PUBLICKEYBYTES
#define KSK CRYPTO_SECRETKEYBYTES
#define CT CRYPTO_CIPHERTEXTBYTES
#define SS CRYPTO_BYTES
#define SK (KSK + 2 * SEED_BYTES)
#define M1 (8 + CT + PK)
#define M2 (8 + 2 * CT)
#define STA (CT + PK + KSK + SS)
#define STB (2 * CT + 3 * SS)
#define MB PARAM_SECURITY_BYTES
#define MAXT 8

DRNG_ctx drng_algorithm;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
int __real_get_random_number(DRNG_ctx *, unsigned char *, unsigned long long);
int __wrap_get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long b)
{
    pthread_mutex_lock(&mu);
    int r = __real_get_random_number(d, o, b);
    pthread_mutex_unlock(&mu);
    return r;
}

static long N;
static int T, mode_init;
static pthread_barrier_t bar;
static unsigned char *pks[MAXT], *sks[MAXT];                  /* init: per iteration; sess: A_t */
static unsigned char *pkb[MAXT], *skb[MAXT];                  /* sess: B_t */
static unsigned char *m1s[MAXT], *m2s[MAXT], *stas[MAXT], *stbs[MAXT], *ssas[MAXT], *ssbs[MAXT];
static long rcs[MAXT];

static int init_call(int t, unsigned char *pk, unsigned char *sk)
{
    unsigned long long a, b, c;
    unsigned char st[1];
    return (t & 1) ? kex_init_b(pk, &a, sk, &b, st, &c) : kex_init_a(pk, &a, sk, &b, st, &c);
}

static void sess_step(int t, long i, int step)
{
    unsigned long long l, ml;
    unsigned char *m1 = m1s[t] + i * M1, *m2 = m2s[t] + i * M2, *sta = stas[t] + i * STA, *stb = stbs[t] + i * STB;
    int r = 0;
    switch (step) {
    case 0: r = kex_generate_pass1_msg_a(sks[t], SK, pkb[t], PK, sta, &l, m1, &ml); break;
    case 1: r = kex_generate_pass2_msg_b(skb[t], SK, pks[t], PK, m1, M1, stb, &l, m2, &ml) != 1; break;
    case 2: r = kex_derive_ss_a(sks[t], SK, pkb[t], PK, m2, M2, sta, STA, ssas[t] + i * SS, &l); break;
    case 3: r = kex_derive_ss_b(skb[t], SK, pks[t], PK, m1, M1, stb, STB, ssbs[t] + i * SS, &l); break;
    }
    if (r != 0)
        rcs[t]++;
}

static void *thr(void *a)
{
    int t = (int)(long)a;
    for (long i = 0; i < N; i++) {
        if (mode_init) {
            pthread_barrier_wait(&bar);
            if (init_call(t, pks[t] + i * PK, sks[t] + i * SK) != 0)
                rcs[t]++;
        } else
            for (int s = 0; s < 4; s++) {
                pthread_barrier_wait(&bar);
                sess_step(t, i, s);
            }
    }
    return NULL;
}

/* the key G(H(pk), m, salt) for the m that the PKE secret of ksk decrypts from c, or, with
 * ksk == NULL, that decoding v alone gives (no secret: the decryption with y = 0) */
static void key_of(unsigned char *K, const unsigned char *ksk, const unsigned char *pk, const unsigned char *c)
{
    ciphertext_pke_t cp;
    uint8_t salt[SALT_BYTES], h[SEED_BYTES], kt[SHARED_SECRET_BYTES + SEED_BYTES];
    uint64_t mm[64] = {0};
    triq_c_kem_from_string(&cp, salt, c);
    if (ksk)
        triq_pke_decrypt(mm, ksk + PK, &cp);
    else
        code_decode(mm, cp.v);
    hash_h(h, pk);
    hash_g(kt, h, (const uint8_t *)mm, salt);
    memcpy(K, kt, SS);
}

static int opens(const unsigned char *ksk, const unsigned char *pk, const unsigned char *c, const unsigned char *K)
{
    unsigned char k[SS];
    key_of(k, ksk, pk, c);
    return memcmp(k, K, SS) == 0;
}

/* honest encapsulation to pk; does the KEM secret key (pk || PKE secret of src || ...) decapsulate it? */
static int decaps_as(const unsigned char *pk, const unsigned char *src)
{
    static unsigned char forged[KSK], c[CT];
    unsigned char K[SS], k[SS];
    memcpy(forged, pk, PK);
    memcpy(forged + PK, src + PK, KSK - PK);
    crypto_kem_enc(c, K, pk);
    crypto_kem_dec(k, c, forged);
    return memcmp(k, K, SS) == 0;
}

/* initiator secret key ska_use completes a session as the holder of pka with an honest B */
static int session_as(const unsigned char *pka, unsigned char *ska_use, unsigned char *pkB, unsigned char *skB)
{
    static unsigned char m1[M1], m2[M2], sta[STA], stb[STB];
    unsigned char sa[SS], sb[SS];
    unsigned long long l, ml;
    if (kex_generate_pass1_msg_a(ska_use, SK, pkB, PK, sta, &l, m1, &ml) != 0)
        return 0;
    if (kex_generate_pass2_msg_b(skB, SK, (unsigned char *)pka, PK, m1, M1, stb, &l, m2, &ml) != 1)
        return 0;
    if (kex_derive_ss_a(ska_use, SK, pkB, PK, m2, M2, sta, STA, sa, &l) != 0)
        return 0;
    if (kex_derive_ss_b(skB, SK, (unsigned char *)pka, PK, m1, M1, stb, STB, sb, &l) != 0)
        return 0;
    return memcmp(sa, sb, SS) == 0;
}

/* B's session key from the public transcript and three KEM keys (B reads only pkb from its sk) */
static void key_from_parts(unsigned char *out, unsigned char *pka, const unsigned char *pkB, unsigned char *m1,
                           const unsigned char *m2, const unsigned char *ka, const unsigned char *kb,
                           const unsigned char *kt)
{
    static unsigned char skx[SK], stb[STB];
    unsigned long long l;
    memset(skx, 0, SK);
    memcpy(skx, pkB, PK);
    memcpy(stb, m2 + 8, 2 * CT);
    memcpy(stb + 2 * CT, ka, SS);
    memcpy(stb + 2 * CT + SS, kb, SS);
    memcpy(stb + 2 * CT + 2 * SS, kt, SS);
    if (kex_derive_ss_b(skx, SK, pka, PK, m1, M1, stb, STB, out, &l) != 0)
        memset(out, 0xa5, SS);
}

/* an attacker with no key material acts as the holder of pka: it runs pass 1 with arbitrary PRF
 * keys, decodes CT_B from v alone, decrypts CT_T with its own ephemeral key, and computes the key */
static int session_public(unsigned char *pka, unsigned char *pkB, unsigned char *skB)
{
    static unsigned char junk[SK], m1[M1], m2[M2], sta[STA], stb[STB];
    unsigned char sb[SS], kb[SS], kt[SS], k[SS];
    unsigned long long l, ml;
    memset(junk, 0x33, SK);
    if (kex_generate_pass1_msg_a(junk, SK, pkB, PK, sta, &l, m1, &ml) != 0)
        return 0;
    if (kex_generate_pass2_msg_b(skB, SK, pka, PK, m1, M1, stb, &l, m2, &ml) != 1)
        return 0;
    if (kex_derive_ss_b(skB, SK, pka, PK, m1, M1, stb, STB, sb, &l) != 0)
        return 0;
    key_of(kb, NULL, pka, m2 + 8);
    key_of(kt, sta + CT + PK, m1 + 8 + CT, m2 + 8 + CT);
    key_from_parts(k, pka, pkB, m1, m2, sta + CT + PK + KSK, kb, kt);
    return memcmp(k, sb, SS) == 0;
}

int main(int argc, char **argv)
{
    if (argc != 7) {
        fprintf(stderr, "usage: %s init|sess N T threads|serial full|quick seed\n", argv[0]);
        return 2;
    }
    mode_init = !strcmp(argv[1], "init");
    N = atol(argv[2]);
    T = atoi(argv[3]);
    int serial = !strcmp(argv[4], "serial"), full = !strcmp(argv[5], "full");
    if (N < 1 || T < 2 || T > MAXT)
        return 2;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++)
        seed[i] = (unsigned char)(i + 31 * atoi(argv[6]));
    init_random_number(&drng_algorithm, seed, 48);
    long M = mode_init ? N : 1;
    for (int t = 0; t < T; t++) {
        pks[t] = calloc(M, PK);
        sks[t] = calloc(M, SK);
        pkb[t] = calloc(1, PK);
        skb[t] = calloc(1, SK);
        if (!pks[t] || !sks[t] || !pkb[t] || !skb[t])
            return 2;
        if (!mode_init) {
            m1s[t] = calloc(N, M1);
            m2s[t] = calloc(N, M2);
            stas[t] = calloc(N, STA);
            stbs[t] = calloc(N, STB);
            ssas[t] = calloc(N, SS);
            ssbs[t] = calloc(N, SS);
            if (!m1s[t] || !m2s[t] || !stas[t] || !stbs[t] || !ssas[t] || !ssbs[t])
                return 2;
            if (init_call(0, pks[t], sks[t]) != 0 || init_call(1, pkb[t], skb[t]) != 0)
                return 2;
        }
    }
    /* an honest responder for the init checks */
    unsigned char *hpk = calloc(1, PK), *hsk = calloc(1, SK);
    if (!hpk || !hsk || init_call(1, hpk, hsk) != 0)
        return 2;
    if (serial) {
        for (long i = 0; i < N; i++)
            for (int t = 0; t < T; t++) {
                if (mode_init) {
                    if (init_call(t, pks[t] + i * PK, sks[t] + i * SK) != 0)
                        rcs[t]++;
                } else
                    for (int s = 0; s < 4; s++)
                        sess_step(t, i, s);
            }
    } else {
        pthread_barrier_init(&bar, NULL, (unsigned)T);
        pthread_attr_t at;
        pthread_attr_init(&at);
        pthread_attr_setstacksize(&at, 16u << 20);
        pthread_t th[MAXT];
        for (int t = 0; t < T; t++)
            pthread_create(&th[t], &at, thr, (void *)(long)t);
        for (int t = 0; t < T; t++)
            pthread_join(th[t], NULL);
    }
    long rc = 0;
    for (int t = 0; t < T; t++)
        rc += rcs[t];
    if (mode_init) {
        long shared = 0, shared_imp = 0, owner_bad = 0, other_sk = 0, other_imp = 0, pub_key = 0, pub_imp = 0;
        unsigned char *forged = calloc(1, SK);
        if (!forged)
            return 2;
        for (long i = 0; i < N; i++) {
            for (int t = 0; t < T; t++)
                for (int u = t + 1; u < T; u++) {
                    unsigned char *pt = pks[t] + i * PK, *st = sks[t] + i * SK, *su = sks[u] + i * SK;
                    if (memcmp(pt, pks[u] + i * PK, PK) || memcmp(st, su, KSK))
                        continue;
                    shared++;
                    shared_imp += session_as(pt, su, hpk, hsk); /* caller u acts as caller t */
                }
            if (full)
                for (int t = 0; t < T; t++) {
                    unsigned char *pt = pks[t] + i * PK;
                    owner_bad += !decaps_as(pt, sks[t] + i * SK);
                    {
                        static unsigned char c[CT];
                        unsigned char K[SS];
                        crypto_kem_enc(c, K, pt);
                        if (opens(NULL, pt, c, K)) {
                            pub_key++;
                            pub_imp += session_public(pt, hpk, hsk);
                        }
                    }
                    int x = 0;
                    for (int u = 0; u < T && !x; u++)
                        if (u != t && memcmp(sks[u] + i * SK + PK, sks[t] + i * SK + PK, SEED_BYTES) &&
                            decaps_as(pt, sks[u] + i * SK)) {
                            x = 1;
                            memcpy(forged, pt, PK); /* caller u's secret under caller t's public key */
                            memcpy(forged + PK, sks[u] + i * SK + PK, SK - PK);
                            other_imp += session_as(pt, forged, hpk, hsk);
                        }
                    other_sk += x;
                }
        }
        printf("init %s T=%d calls=%ld rc_nonzero=%ld shared=%ld shared_imp=%ld owner_bad=%ld other_sk=%ld other_imp=%ld pub_key=%ld pub_imp=%ld\n",
               serial ? "serial" : "threads", T, N * T, rc, shared, shared_imp, owner_bad, other_sk, other_imp, pub_key, pub_imp);
    } else {
        long bad = 0, xa = 0, xb = 0, xt = 0, ins_b = 0, pas_a = 0, pas_b = 0;
        for (long i = 0; i < N; i++)
            for (int t = 0; t < T; t++) {
                unsigned char *m1 = m1s[t] + i * M1, *m2 = m2s[t] + i * M2, *stb = stbs[t] + i * STB;
                unsigned char *ssa = ssas[t] + i * SS, *ssb = ssbs[t] + i * SS;
                const unsigned char *cta = m1 + 8, *pkt = m1 + 8 + CT, *ctb = m2 + 8, *ctt = m2 + 8 + CT;
                const unsigned char *ka = stb + 2 * CT, *kb = ka + SS, *kt = kb + SS;
                unsigned char pa[SS], pb[SS], pt[SS], k[SS];
                bad += memcmp(ssa, ssb, SS) != 0;
                /* passive eavesdropper: public keys and the two messages only */
                key_of(pa, NULL, pkb[t], cta);
                key_of(pb, NULL, pks[t], ctb);
                key_of(pt, NULL, pkt, ctt);
                key_from_parts(k, pks[t], pkb[t], m1, m2, pa, pb, pt);
                pas_b += memcmp(k, ssb, SS) == 0;
                pas_a += memcmp(k, ssa, SS) == 0;
                /* the parties of the other sessions (static and ephemeral secrets), plus public decoding */
                int ga = !memcmp(pa, ka, SS), gb = !memcmp(pb, kb, SS), gt = !memcmp(pt, kt, SS);
                for (int u = 0; u < T; u++) {
                    if (u == t)
                        continue;
                    const unsigned char *keys[3] = {sks[u], skb[u], stas[u] + i * STA + CT + PK};
                    for (int j = 0; j < 3; j++) {
                        ga |= opens(keys[j], pkb[t], cta, ka);
                        gb |= opens(keys[j], pks[t], ctb, kb);
                        gt |= opens(keys[j], pkt, ctt, kt);
                    }
                }
                xa += ga;
                xb += gb;
                xt += gt;
                if (ga && gb && gt) {
                    key_from_parts(k, pks[t], pkb[t], m1, m2, ka, kb, kt);
                    ins_b += memcmp(k, ssb, SS) == 0;
                }
            }
        printf("sess %s T=%d sessions=%ld rc_nonzero=%ld bad=%ld xa=%ld xb=%ld xt=%ld insider_b=%ld passive_b=%ld passive_a=%ld\n",
               serial ? "serial" : "threads", T, N * T, rc, bad, xa, xb, xt, ins_b, pas_b, pas_a);
    }
    return 0;
}
