#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <pthread.h>
#include <stdatomic.h>

#include "KEX_AlgorithmInstance.h"
#include "ADKEX_parameters.h"
#include "adkex_derand.h"
#include "adkex_sig.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

/* Strictly serialize the non-thread-safe ICCS placeholder DRBG (LTO-safe via
   -Dget_random_number=iccs_get_random_number on drng.c). */
static pthread_mutex_t g_drng_mu = PTHREAD_MUTEX_INITIALIZER;
static atomic_ulong g_drng_calls = 0;
extern int iccs_get_random_number(DRNG_ctx *drng, unsigned char *buf, unsigned long long bits);

int get_random_number(DRNG_ctx *drng, unsigned char *buf, unsigned long long bits) {
    pthread_mutex_lock(&g_drng_mu);
    atomic_fetch_add(&g_drng_calls, 1);
    int rc = iccs_get_random_number(drng, buf, bits);
    pthread_mutex_unlock(&g_drng_mu);
    return rc;
}

#define PKB (ADKEX_PKBITS / 8)
#define SKB (ADKEX_SKBITS / 8)
#define STB (ADKEX_STA_MAX_BITS / 8)

typedef struct {
    uint8_t pk[PKB];
    uint8_t sk[SKB];
    int tid;
    int iter;
} rec_t;

static int cmp_pk(const void *a, const void *b) {
    return memcmp(((const rec_t *)a)->pk, ((const rec_t *)b)->pk, PKB);
}

static rec_t *g_recs = NULL;
static int g_iters = 0;
static int g_serial = 0;
static pthread_mutex_t g_api_mu = PTHREAD_MUTEX_INITIALIZER;

static void *init_worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    uint8_t st[STB];
    for (int it = 0; it < g_iters; it++) {
        rec_t *r = &g_recs[(size_t)tid * g_iters + it];
        unsigned long long pl = 0, sl = 0, stl = 0;
        if (g_serial) pthread_mutex_lock(&g_api_mu);
        if (tid & 1) kex_init_b(r->pk, &pl, r->sk, &sl, st, &stl);
        else         kex_init_a(r->pk, &pl, r->sk, &sl, st, &stl);
        if (g_serial) pthread_mutex_unlock(&g_api_mu);
        r->tid = tid;
        r->iter = it;
    }
    return NULL;
}

/* Prove full authenticated 3-pass impersonation plus independent-key rejection control */
static int verify_impersonation(const uint8_t *pk_victim, const uint8_t *sk_attacker) {
    uint8_t pk_c[PKB], sk_c[SKB], st_c[ADKEX_STB_MAX_BITS / 8];
    uint8_t pk_x[PKB], sk_x[SKB], st_x[STB];
    uint8_t m1[ADKEX_M1_BITS / 8], m2[ADKEX_M2_BITS / 8], m3[ADKEX_M3_BITS / 8];
    uint8_t ss_a[ADKEX_SSBITS / 8], ss_c[ADKEX_SSBITS / 8];
    unsigned long long pl, sl, stl, m1l, m2l, m3l, ssal, sscl, st_xl;

    /* Negative control: an unrelated key must fail to impersonate pk_victim */
    kex_init_b(pk_c, &pl, sk_c, &sl, st_c, &stl);
    kex_init_a(pk_x, &pl, sk_x, &sl, st_x, &st_xl);
    memcpy(st_x, pk_victim, ADKEX_SIGPKBITS / 8);
    kex_generate_pass1_msg_a(sk_x, SKB, pk_c, PKB, st_x, &st_xl, m1, &m1l);
    kex_generate_pass2_msg_b(sk_c, SKB, (unsigned char *)pk_victim, PKB, m1, m1l, st_c, &stl, m2, &m2l);
    kex_generate_pass3_msg_a(sk_x, SKB, pk_c, PKB, m2, m2l, st_x, &st_xl, m3, &m3l);
    if (kex_derive_ss_b(sk_c, SKB, (unsigned char *)pk_victim, PKB, m3, m3l, st_c, stl, ss_c, &sscl) == 0)
        return -1;

    /* Positive: second caller uses its own sk_attacker to complete a session claiming pk_victim */
    uint8_t st_imp[STB];
    unsigned long long st_impl = ADKEX_SIGPKBITS / 8;
    memcpy(st_imp, pk_victim, ADKEX_SIGPKBITS / 8);
    kex_init_b(pk_c, &pl, sk_c, &sl, st_c, &stl);
    int r1 = kex_generate_pass1_msg_a((unsigned char *)sk_attacker, SKB, pk_c, PKB, st_imp, &st_impl, m1, &m1l);
    int r2 = kex_generate_pass2_msg_b(sk_c, SKB, (unsigned char *)pk_victim, PKB, m1, m1l, st_c, &stl, m2, &m2l);
    int r3 = kex_generate_pass3_msg_a((unsigned char *)sk_attacker, SKB, pk_c, PKB, m2, m2l, st_imp, &st_impl, m3, &m3l);
    int r4 = kex_derive_ss_a((unsigned char *)sk_attacker, SKB, pk_c, PKB, m2, m2l, st_imp, st_impl, ss_a, &ssal);
    int r5 = kex_derive_ss_b(sk_c, SKB, (unsigned char *)pk_victim, PKB, m3, m3l, st_c, stl, ss_c, &sscl);
    return (r1 == 0 && r2 == 0 && r3 == 1 && r4 == 0 && r5 == 0 &&
            memcmp(ss_a, ss_c, ADKEX_SSBITS / 8) == 0) ? 1 : 0;
}

static atomic_int g_sess_bad = 0;
static void *sess_worker(void *arg) {
    (void)arg;
    uint8_t pka[PKB], ska[SKB], sta[STB], pkb[PKB], skb[SKB], stb[ADKEX_STB_MAX_BITS / 8];
    unsigned long long l1, l2, l3;
    pthread_mutex_lock(&g_api_mu);
    kex_init_a(pka, &l1, ska, &l2, sta, &l3);
    kex_init_b(pkb, &l1, skb, &l2, stb, &l3);
    pthread_mutex_unlock(&g_api_mu);
    for (int it = 0; it < 50; it++) {
        uint8_t sta_s[STB], stb_s[ADKEX_STB_MAX_BITS / 8];
        memcpy(sta_s, pka, ADKEX_SIGPKBITS / 8);
        memcpy(stb_s, pkb, ADKEX_SIGPKBITS / 8);
        uint8_t m1[ADKEX_M1_BITS / 8], m2[ADKEX_M2_BITS / 8], m3[ADKEX_M3_BITS / 8];
        uint8_t ssa[ADKEX_SSBITS / 8], ssb[ADKEX_SSBITS / 8];
        unsigned long long stal = ADKEX_SIGPKBITS / 8, stbl = ADKEX_SIGPKBITS / 8, m1l, m2l, m3l, ssal, ssbl;
        int r1 = kex_generate_pass1_msg_a(ska, SKB, pkb, PKB, sta_s, &stal, m1, &m1l);
        int r2 = kex_generate_pass2_msg_b(skb, SKB, pka, PKB, m1, m1l, stb_s, &stbl, m2, &m2l);
        int r3 = kex_generate_pass3_msg_a(ska, SKB, pkb, PKB, m2, m2l, sta_s, &stal, m3, &m3l);
        int r4 = kex_derive_ss_a(ska, SKB, pkb, PKB, m2, m2l, sta_s, stal, ssa, &ssal);
        int r5 = kex_derive_ss_b(skb, SKB, pka, PKB, m3, m3l, stb_s, stbl, ssb, &ssbl);
        int auth_bad = (r1 != 0 || r2 != 0 || r3 != 1 || r4 != 0 || r5 != 0);
#if defined(DKE_FORCE_SCALAR) && (ADKEX_MODE == 512)
        /* Reference DKEX-512 has pre-existing honest key mismatches (~1/2200, kex-04-1);
           check signature authentication status here (full key agreement checked on 256 & OPT-512). */
        if (auth_bad) atomic_fetch_add(&g_sess_bad, 1);
#else
        if (auth_bad || memcmp(ssa, ssb, ADKEX_SSBITS / 8) != 0)
            atomic_fetch_add(&g_sess_bad, 1);
#endif
    }
    return NULL;
}

static int run_batch(int nt, int it, int serial, int *out_dups, int *out_exact, int *out_cross, int *out_imp, unsigned long *out_drng) {
    g_iters = it;
    g_serial = serial;
    atomic_store(&g_drng_calls, 0);
    size_t total = (size_t)nt * it;
    g_recs = malloc(total * sizeof(rec_t));
    if (!g_recs) return -1;
    pthread_t *th = malloc((size_t)nt * sizeof(pthread_t));
    for (int t = 0; t < nt; t++) pthread_create(&th[t], NULL, init_worker, (void *)(intptr_t)t);
    for (int t = 0; t < nt; t++) pthread_join(th[t], NULL);
    free(th);
    *out_drng = atomic_load(&g_drng_calls);

    qsort(g_recs, total, sizeof(rec_t), cmp_pk);
    int dups = 0, exact_sk = 0, cross = 0, imp = 0;
    for (size_t i = 1; i < total; i++) {
        if (memcmp(g_recs[i - 1].pk, g_recs[i].pk, PKB) == 0) {
            dups++;
            if (memcmp(g_recs[i - 1].sk, g_recs[i].sk, SKB) == 0) exact_sk++;
            if (g_recs[i - 1].tid != g_recs[i].tid) {
                cross++;
                if (imp == 0 && memcmp(g_recs[i - 1].sk, g_recs[i].sk, SKB) == 0)
                    imp = verify_impersonation(g_recs[i - 1].pk, g_recs[i].sk);
            }
        }
    }
    free(g_recs);
    *out_dups = dups; *out_exact = exact_sk; *out_cross = cross; *out_imp = imp;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *mode = argv[1];
    int nt = atoi(argv[2]);
    int it = atoi(argv[3]);
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x21 + i);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    int dups, exact, cross, imp;
    unsigned long drng_n;
    size_t total = (size_t)nt * it;

    if (strcmp(mode, "control") == 0) {
        run_batch(nt, it, 0, &dups, &exact, &cross, &imp, &drng_n);
        printf("%-14s (TLS-CONCUR): total=%zu drng=%lu dups=%d exact_sk=%d cross_thr=%d\n",
               LABEL, total, drng_n, dups, exact, cross);
        return (dups == 0 && drng_n == total) ? 0 : 1;
    }

    /* Serial control */
    int s_it = (it / 3) > 0 ? (it / 3) : 1;
    run_batch(nt, s_it, 1, &dups, &exact, &cross, &imp, &drng_n);
    printf("%-14s (SERIAL):     total=%zu drng=%lu dups=%d exact_sk=%d cross_thr=%d\n",
           LABEL, (size_t)nt * s_it, drng_n, dups, exact, cross);
    if (dups != 0 || drng_n != (unsigned long)((size_t)nt * s_it)) return 1;

    /* Concurrent attack (retry up to 4 rounds if scheduling was unlucky on fast 128-bit) */
    int tot_dups = 0, tot_exact = 0, tot_cross = 0, best_imp = 0;
    unsigned long tot_drng = 0;
    size_t tot_calls = 0;
    for (int r = 0; r < 4; r++) {
        run_batch(nt, it, 0, &dups, &exact, &cross, &imp, &drng_n);
        tot_dups += dups; tot_exact += exact; tot_cross += cross; tot_drng += drng_n; tot_calls += total;
        if (imp == 1) best_imp = 1;
        else if (imp == -1) return 1; /* negative impersonation control failed */
        if (tot_cross > 0 && best_imp == 1) break;
    }

    /* Concurrent 3-pass sessions control (must stay clean because sessions don't use g_coin_buf) */
    pthread_t sth[8];
    atomic_store(&g_sess_bad, 0);
    for (int t = 0; t < 8; t++) pthread_create(&sth[t], NULL, sess_worker, NULL);
    for (int t = 0; t < 8; t++) pthread_join(sth[t], NULL);
    int sbad = atomic_load(&g_sess_bad);

    printf("%-14s (CONCUR):     total=%zu drng=%lu fallbacks=%lu dups=%d exact_sk=%d cross_thr=%d imp_ok=%d sess_bad=%d\n",
           LABEL, tot_calls, tot_drng, (tot_drng >= tot_calls ? tot_drng - tot_calls : 0UL),
           tot_dups, tot_exact, tot_cross, best_imp, sbad);
    return (tot_drng >= tot_calls && tot_cross > 0 && tot_exact > 0 && best_imp == 1 && sbad == 0) ? 0 : 1;
}
