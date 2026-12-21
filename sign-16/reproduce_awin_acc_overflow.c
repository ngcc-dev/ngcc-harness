#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include <dlfcn.h>
#include <pthread.h>

#include "parameters.h"
#include "poly.h"
#include "ring.h"
#include "crt.h"
#include "uniform.h"
#include "sign_ring.h"
#include "sign.h"
#include "ntt_param.h"
#include "intt_param.h"
#include "drng.h"
#define RRLWR_HASH_DOMAIN_SIGN
#include "hash_domain.h"

DRNG_ctx drng_algorithm;

extern void ntt_avx(int32_t *coeffs, int32_t prime, const int32_t *ntt_param);
extern void intt_avx(int32_t *coeffs, int32_t prime, const int32_t *intt_param);

typedef int (*fn_init)(const unsigned char *, unsigned long long);
typedef int (*fn_kg)(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
typedef int (*fn_sign)(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
typedef int (*fn_ver)(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long);

static uint64_t xorshift64(uint64_t *st) {
    uint64_t x = *st;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return (*st = x);
}

static void exact_mul_Awin32x2(ring_element *r, const ring_element_Awinx2 *a, const ring_element *b) {
    ring_elementx2 bx2, rx2;
    ring_ntt32x2(&bx2, b);
    for (int p_idx = 0; p_idx < 2; p_idx++) {
        int32_t prime = (p_idx == 0) ? RRLWR_SIGN_PRIME1 : RRLWR_SIGN_PRIME2;
        int32_t primeinv = (p_idx == 0) ? RRLWR_SIGN_PRIME1INV : RRLWR_SIGN_PRIME2INV;
        const int32_t *intt_p = (p_idx == 0) ? RRLWR_SIGN_INTT_FUSED_AVX_PARAMS1 : RRLWR_SIGN_INTT_FUSED_AVX_PARAMS2;
        const ring_element_Awin *aw = (p_idx == 0) ? &a->xp1 : &a->xp2;
        const ring_element *bv = (p_idx == 0) ? &bx2.xp1 : &bx2.xp2;
        ring_element *rv = (p_idx == 0) ? &rx2.xp1 : &rx2.xp2;
        for (int i = RRLWR_K - 1; i >= 0; i--) {
            const poly *row = &aw->x[RRLWR_K - 1 - i];
            for (int f = 0; f < RRLWR_N; f++) {
                int64_t acc = 0;
                for (int j = 0; j < RRLWR_K; j++) {
                    int64_t prod = (int64_t)row[j].coeffs[f] * (int64_t)bv->x[j].coeffs[f];
                    int32_t m = (int32_t)((uint32_t)(uint64_t)prod * (uint32_t)primeinv);
                    int32_t red = (int32_t)((prod + (int64_t)m * (int64_t)prime) >> 32);
                    acc += red;
                }
                rv->x[i].coeffs[f] = (int32_t)(acc % prime);
            }
            intt_avx(rv->x[i].coeffs, prime, intt_p);
            poly_conditional_final_reduce32(&rv->x[i], prime);
        }
    }
    ring_crt(r, &rx2.xp1, &rx2.xp2);
}

static void build_sig_b1zero(unsigned char *sig, const unsigned char *pk, const unsigned char *msg, size_t mlen,
                             const ring_element *z, const ring_element *w) {
    unsigned char tr[RRLWR_SIGN_TR_LEN], mu[RRLWR_SIGN_MU_LEN];
    unsigned char w1[RRLWR_SIGN_PACKED_W1_LEN], ctilde[RRLWR_SIGN_CTILDE_LEN];
    ring_element h;
    memset(&h, 0, sizeof(h));
    RRLWR_SIGN_HASH_TR(tr, (unsigned char *)pk);
    RRLWR_SIGN_HASH_MU(mu, tr, (unsigned char *)msg, mlen);
    ring_w1(w1, w);
    RRLWR_SIGN_HASH_CH(ctilde, mu, w1);
    memcpy(sig, ctilde, RRLWR_SIGN_CTILDE_LEN);
    ring_pack(sig + RRLWR_SIGN_CTILDE_LEN, z, RRLWR_SIGN_LOG_GAMMA1 + 1);
    ring_pack_hint(sig + RRLWR_SIGN_CTILDE_LEN + RRLWR_SIGN_PACKED_Z_LEN, &h);
}

/* Mode 1: Pinned honest Octarine-512 end-to-end API failures */
static int run_honest(const char *ref_so, const char *opt_so, const char *fix_so) {
    void *hr = dlopen(ref_so, RTLD_NOW | RTLD_LOCAL);
    void *ho = dlopen(opt_so, RTLD_NOW | RTLD_LOCAL);
    void *hf = dlopen(fix_so, RTLD_NOW | RTLD_LOCAL);
    if (!hr || !ho || !hf) { fprintf(stderr, "dlopen failed\n"); return 2; }
    fn_init r_init = dlsym(hr, "w_init"), o_init = dlsym(ho, "w_init"), f_init = dlsym(hf, "w_init");
    fn_kg   r_kg   = dlsym(hr, "w_keygen"), o_kg = dlsym(ho, "w_keygen"), f_kg = dlsym(hf, "w_keygen");
    fn_sign r_sign = dlsym(hr, "w_sign"), o_sign = dlsym(ho, "w_sign"), f_sign = dlsym(hf, "w_sign");
    fn_ver  r_ver  = dlsym(hr, "w_verify"), o_ver = dlsym(ho, "w_verify"), f_ver = dlsym(hf, "w_verify");

    unsigned char seed[48], sseed[48];
    unsigned char pk_r[RRLWR_SIGN_PK_LEN], sk_r[RRLWR_SIGN_SK_LEN];
    unsigned char pk_o[RRLWR_SIGN_PK_LEN], sk_o[RRLWR_SIGN_SK_LEN];
    unsigned char pk_f[RRLWR_SIGN_PK_LEN], sk_f[RRLWR_SIGN_SK_LEN];
    unsigned char sig_r[RRLWR_SIGN_SIG_LEN], sig_o[RRLWR_SIGN_SIG_LEN], sig_f[RRLWR_SIGN_SIG_LEN];
    unsigned long long pkl, skl, sigl;
    unsigned char msg[32] = "Octarine-512 E2E verification!!";

    /* 1a. Honest sig_keygen (seed trial 23796): Opt overflows on A*s1 and returns a broken key pair */
    int trial = 23796;
    memset(seed, 0, sizeof(seed));
    seed[0] = (unsigned char)(trial & 0xff);
    seed[1] = (unsigned char)((trial >> 8) & 0xff);
    seed[2] = (unsigned char)((trial >> 16) & 0xff);
    seed[3] = 0x11;

    r_init(seed, sizeof(seed)); if (r_kg(pk_r, &pkl, sk_r, &skl) != 0) return 1;
    o_init(seed, sizeof(seed)); if (o_kg(pk_o, &pkl, sk_o, &skl) != 0) return 1;
    f_init(seed, sizeof(seed)); if (f_kg(pk_f, &pkl, sk_f, &skl) != 0) return 1;

    int pk_ro_diff = (memcmp(pk_r, pk_o, RRLWR_SIGN_PK_LEN) != 0);
    int pk_rf_eq   = (memcmp(pk_r, pk_f, RRLWR_SIGN_PK_LEN) == 0);
    int sk_rf_eq   = (memcmp(sk_r, sk_f, RRLWR_SIGN_SK_LEN) == 0);
    int o_self = 0, o_refv = 0, r_self = 0, f_self = 0;
    for (int m = 0; m < 5; m++) {
        msg[0] = (unsigned char)m;
        o_sign(sk_o, RRLWR_SIGN_SK_LEN, msg, sizeof(msg), sig_o, &sigl);
        if (o_ver(pk_o, RRLWR_SIGN_PK_LEN, sig_o, sigl, msg, sizeof(msg)) == 0) o_self++;
        if (r_ver(pk_o, RRLWR_SIGN_PK_LEN, sig_o, sigl, msg, sizeof(msg)) == 0) o_refv++;
        r_sign(sk_r, RRLWR_SIGN_SK_LEN, msg, sizeof(msg), sig_r, &sigl);
        if (r_ver(pk_r, RRLWR_SIGN_PK_LEN, sig_r, sigl, msg, sizeof(msg)) == 0) r_self++;
        f_sign(sk_f, RRLWR_SIGN_SK_LEN, msg, sizeof(msg), sig_f, &sigl);
        if (r_ver(pk_f, RRLWR_SIGN_PK_LEN, sig_f, sigl, msg, sizeof(msg)) == 0) f_self++;
    }
    printf("honest keygen (seed=23796): pk(opt!=ref)=%d pk/sk(fix==ref)=%d/%d opt_key_verify=(opt:%d/5 ref:%d/5) ref_key_verify=%d/5 fix_key_verify=%d/5\n",
           pk_ro_diff, pk_rf_eq, sk_rf_eq, o_self, o_refv, r_self, f_self);
    if (!pk_ro_diff || !pk_rf_eq || !sk_rf_eq || o_self != 0 || o_refv != 0 || r_self != 5 || f_self != 5)
        return 1;

    /* 1b. Honest normal key (seed 0x42): Opt == Ref == Fix */
    memset(seed, 0x42, sizeof(seed));
    r_init(seed, sizeof(seed)); r_kg(pk_r, &pkl, sk_r, &skl);
    o_init(seed, sizeof(seed)); o_kg(pk_o, &pkl, sk_o, &skl);
    f_init(seed, sizeof(seed)); f_kg(pk_f, &pkl, sk_f, &skl);
    if (memcmp(pk_r, pk_o, RRLWR_SIGN_PK_LEN) != 0 || memcmp(sk_r, sk_o, RRLWR_SIGN_SK_LEN) != 0)
        return 1;

    /* 1c. Honest sig_sign failure (s = 1147): Opt returns 0 with a signature rejected by Opt and Ref */
    int s = 1147;
    memset(sseed, 0, sizeof(sseed));
    sseed[0] = (unsigned char)(s & 0xff); sseed[1] = (unsigned char)((s >> 8) & 0xff);
    sseed[2] = (unsigned char)((s >> 16) & 0xff); sseed[3] = 0x77;
    memcpy(msg, "Octarine-512 E2E verification!!", 32);
    msg[0] = (unsigned char)(s & 0xff); msg[1] = (unsigned char)((s >> 8) & 0xff);

    o_init(sseed, sizeof(sseed)); int rc_o = o_sign(sk_o, RRLWR_SIGN_SK_LEN, msg, sizeof(msg), sig_o, &sigl);
    r_init(sseed, sizeof(sseed)); int rc_r = r_sign(sk_r, RRLWR_SIGN_SK_LEN, msg, sizeof(msg), sig_r, &sigl);
    f_init(sseed, sizeof(sseed)); int rc_f = f_sign(sk_f, RRLWR_SIGN_SK_LEN, msg, sizeof(msg), sig_f, &sigl);
    int vo_o = o_ver(pk_o, RRLWR_SIGN_PK_LEN, sig_o, sigl, msg, sizeof(msg));
    int vr_o = r_ver(pk_o, RRLWR_SIGN_PK_LEN, sig_o, sigl, msg, sizeof(msg));
    int vo_r = o_ver(pk_o, RRLWR_SIGN_PK_LEN, sig_r, sigl, msg, sizeof(msg));
    int vr_r = r_ver(pk_r, RRLWR_SIGN_PK_LEN, sig_r, sigl, msg, sizeof(msg));
    int sig_rf_eq = (memcmp(sig_r, sig_f, RRLWR_SIGN_SIG_LEN) == 0);
    printf("honest sign (key=0x42, s=1147): rc=(opt:%d ref:%d fix:%d) opt_sig_ver=(opt:%d ref:%d) ref_sig_ver=(opt:%d ref:%d) sig(fix==ref)=%d\n",
           rc_o, rc_r, rc_f, vo_o, vr_o, vo_r, vr_r, sig_rf_eq);
    if (rc_o != 0 || rc_r != 0 || rc_f != 0 || vo_o == 0 || vr_o == 0 || vo_r != 0 || vr_r != 0 || !sig_rf_eq)
        return 1;

    /* 1d. Honest sig_verify split (s = 33081): identical honest signature accepted by Ref & Fix, rejected by Opt */
    s = 33081;
    memset(sseed, 0, sizeof(sseed));
    sseed[0] = (unsigned char)(s & 0xff); sseed[1] = (unsigned char)((s >> 8) & 0xff);
    sseed[2] = (unsigned char)((s >> 16) & 0xff); sseed[3] = 0x77;
    memcpy(msg, "Octarine-512 E2E verification!!", 32);
    msg[0] = (unsigned char)(s & 0xff); msg[1] = (unsigned char)((s >> 8) & 0xff);

    o_init(sseed, sizeof(sseed)); o_sign(sk_o, RRLWR_SIGN_SK_LEN, msg, sizeof(msg), sig_o, &sigl);
    r_init(sseed, sizeof(sseed)); r_sign(sk_r, RRLWR_SIGN_SK_LEN, msg, sizeof(msg), sig_r, &sigl);
    f_init(sseed, sizeof(sseed)); f_sign(sk_f, RRLWR_SIGN_SK_LEN, msg, sizeof(msg), sig_f, &sigl);
    int sig_all_eq = (memcmp(sig_o, sig_r, RRLWR_SIGN_SIG_LEN) == 0 && memcmp(sig_r, sig_f, RRLWR_SIGN_SIG_LEN) == 0);
    int vr_s = r_ver(pk_r, RRLWR_SIGN_PK_LEN, sig_r, sigl, msg, sizeof(msg));
    int vf_s = f_ver(pk_f, RRLWR_SIGN_PK_LEN, sig_r, sigl, msg, sizeof(msg));
    int vo_s = o_ver(pk_o, RRLWR_SIGN_PK_LEN, sig_r, sigl, msg, sizeof(msg));
    printf("honest verify split (key=0x42, s=33081): sig(opt==ref==fix)=%d verify=(ref:%d fix:%d opt:%d)\n",
           sig_all_eq, vr_s, vf_s, vo_s);
    if (!sig_all_eq || vr_s != 0 || vf_s != 0 || vo_s == 0)
        return 1;
    return 0;
}

/* Multithreaded search helper for K=2 rho/z */
typedef struct {
    int tid, iters;
    int best_p, best_f;
    int64_t best_sum;
    uint8_t best_rho[RRLWR_SIGN_RHO_LEN];
} rho_w_t;

static void *rho_worker(void *arg) {
    rho_w_t *w = (rho_w_t *)arg;
    uint64_t rng = 0x1234567890abcdefULL ^ ((uint64_t)w->tid * 0x9e3779b97f4a7c15ULL);
    uint8_t rho[RRLWR_SIGN_RHO_LEN];
    ring_element_Awinx2 ax2;
    w->best_sum = 0;
    for (int s = 0; s < w->iters; s++) {
        for (int i = 0; i < RRLWR_SIGN_RHO_LEN; i++) rho[i] = (uint8_t)xorshift64(&rng);
        ring_uniform_Awinx2(&ax2, RRLWR_SIGN_LOGQ, rho, RRLWR_SIGN_RHO_LEN);
        for (int f = 0; f < RRLWR_N; f++) {
            int64_t s1 = 0, s2 = 0;
            for (int j = 0; j < RRLWR_K; j++) {
                s1 += llabs(ax2.xp1.x[j].coeffs[f]);
                s2 += llabs(ax2.xp2.x[j].coeffs[f]);
            }
            if (s1 > w->best_sum) { w->best_sum = s1; w->best_p = 1; w->best_f = f; memcpy(w->best_rho, rho, sizeof(rho)); }
            if (s2 > w->best_sum) { w->best_sum = s2; w->best_p = 2; w->best_f = f; memcpy(w->best_rho, rho, sizeof(rho)); }
        }
    }
    return NULL;
}

typedef struct {
    int tid, iters, prime_idx, target_f;
    int want[RRLWR_K];
    int32_t top_v[RRLWR_K][8];
    poly top_z[RRLWR_K][8];
} z_w_t;

static void *z_worker(void *arg) {
    z_w_t *w = (z_w_t *)arg;
    uint64_t rng = 0xfedcba0987654321ULL ^ ((uint64_t)w->tid * 0x517cc1b727220a95ULL);
    int32_t bound = RRLWR_SIGN_GAMMA1 - RRLWR_SIGN_BETA;
    int32_t prime = (w->prime_idx == 1) ? RRLWR_SIGN_PRIME1 : RRLWR_SIGN_PRIME2;
    const int32_t *ntt_p = (w->prime_idx == 1) ? RRLWR_SIGN_NTT_AVX_PARAMS1 : RRLWR_SIGN_NTT_AVX_PARAMS2;
    memset(w->top_v, 0, sizeof(w->top_v));
    poly cand __attribute__((aligned(32))), tmp __attribute__((aligned(32)));
    for (int tr = 0; tr < w->iters; tr++) {
        for (int k = 0; k < RRLWR_N; k++) {
            int32_t r = (int32_t)(xorshift64(&rng) % (uint64_t)(2 * bound - 1)) - (bound - 1);
            cand.coeffs[k] = r; tmp.coeffs[k] = r;
        }
        ntt_avx(tmp.coeffs, prime, ntt_p);
        int32_t v = tmp.coeffs[w->target_f];
        for (int j = 0; j < RRLWR_K; j++) {
            int32_t aligned = v * w->want[j];
            int mi = 0;
            for (int c = 1; c < 8; c++) if (w->top_v[j][c] < w->top_v[j][mi]) mi = c;
            if (aligned > w->top_v[j][mi]) { w->top_v[j][mi] = aligned; w->top_z[j][mi] = cand; }
        }
    }
    return NULL;
}

/* Mode 2: Two-way verifier split through unmodified sig_verify (Opt=0/Ref=-1 and Ref=0/Opt=-1) */
static int run_split(const char *ref_so, const char *fix_so, const char *label) {
    void *hr = dlopen(ref_so, RTLD_NOW | RTLD_LOCAL);
    void *hf = dlopen(fix_so, RTLD_NOW | RTLD_LOCAL);
    if (!hr || !hf) { fprintf(stderr, "dlopen failed\n"); return 2; }
    fn_ver ref_ver = dlsym(hr, "w_verify");
    fn_ver fix_ver = dlsym(hf, "w_verify");

    int nthr = (RRLWR_K == 2) ? 8 : 1;
    int r_per = (RRLWR_K == 2) ? 4000 : 16;
    pthread_t th[8];
    rho_w_t rw[8];
    for (int t = 0; t < nthr; t++) { rw[t].tid = t; rw[t].iters = r_per; pthread_create(&th[t], NULL, rho_worker, &rw[t]); }
    int bi = 0;
    for (int t = 0; t < nthr; t++) { pthread_join(th[t], NULL); if (rw[t].best_sum > rw[bi].best_sum) bi = t; }

    int bp = rw[bi].best_p, bf = rw[bi].best_f;
    int32_t prime = (bp == 1) ? RRLWR_SIGN_PRIME1 : RRLWR_SIGN_PRIME2;
    int32_t primeinv = (bp == 1) ? RRLWR_SIGN_PRIME1INV : RRLWR_SIGN_PRIME2INV;
    ring_element_Awinx2 ax2;
    ring_uniform_Awinx2(&ax2, RRLWR_SIGN_LOGQ, rw[bi].best_rho, RRLWR_SIGN_RHO_LEN);
    const poly *Arow = (bp == 1) ? &ax2.xp1.x[0] : &ax2.xp2.x[0];

    int z_per = (RRLWR_K == 2) ? 100000 : 3000;
    z_w_t *zw = calloc((size_t)nthr, sizeof(z_w_t));
    for (int t = 0; t < nthr; t++) {
        zw[t].tid = t; zw[t].iters = z_per; zw[t].prime_idx = bp; zw[t].target_f = bf;
        for (int j = 0; j < RRLWR_K; j++) zw[t].want[j] = (Arow[j].coeffs[bf] >= 0) ? 1 : -1;
        pthread_create(&th[t], NULL, z_worker, &zw[t]);
    }
    for (int t = 0; t < nthr; t++) pthread_join(th[t], NULL);

    ring_element z;
    int found = 0;
    int loop_ovf = 0, mont_ovf = 0;
    if (RRLWR_K == 2) {
        /* Collect best 16 for j=0 and j=1 across threads and search pairs for montreduce_acc overflow */
        poly c0[64], c1[64];
        int n0 = 0, n1 = 0;
        for (int t = 0; t < nthr; t++) {
            for (int c = 0; c < 8; c++) { c0[n0++] = zw[t].top_z[0][c]; c1[n1++] = zw[t].top_z[1][c]; }
        }
        for (int a = 0; a < n0 && !found; a++) {
            for (int b = 0; b < n1 && !found; b++) {
                z.x[0] = c0[a]; z.x[1] = c1[b];
                ring_elementx2 zx2; ring_ntt32x2(&zx2, &z);
                const ring_element *zb = (bp == 1) ? &zx2.xp1 : &zx2.xp2;
                int64_t acc = (int64_t)Arow[0].coeffs[bf] * zb->x[0].coeffs[bf]
                            + (int64_t)Arow[1].coeffs[bf] * zb->x[1].coeffs[bf];
                int32_t m = (int32_t)((uint32_t)(uint64_t)acc * (uint32_t)primeinv);
                __int128 sum = (__int128)acc + (__int128)m * (__int128)prime;
                if (sum > INT64_MAX || sum < INT64_MIN) { found = 1; mont_ovf = 1; }
            }
        }
    } else {
        for (int j = 0; j < RRLWR_K; j++) {
            int bc = 0;
            for (int c = 1; c < 8; c++) if (zw[0].top_v[j][c] > zw[0].top_v[j][bc]) bc = c;
            z.x[j] = zw[0].top_z[j][bc];
        }
        ring_elementx2 zx2; ring_ntt32x2(&zx2, &z);
        const ring_element *zb = (bp == 1) ? &zx2.xp1 : &zx2.xp2;
        __int128 acc = 0; int64_t acc64 = 0;
        for (int j = 0; j < RRLWR_K; j++) {
            __int128 prod = (__int128)Arow[j].coeffs[bf] * (__int128)zb->x[j].coeffs[bf];
            acc += prod;
            acc64 = (int64_t)((uint64_t)acc64 + (uint64_t)(int64_t)prod);
        }
        if (acc > INT64_MAX || acc < INT64_MIN) loop_ovf = 1;
        int32_t m = (int32_t)((uint32_t)(uint64_t)acc64 * (uint32_t)primeinv);
        __int128 sum = (__int128)acc64 + (__int128)m * (__int128)prime;
        if (sum > INT64_MAX || sum < INT64_MIN) mont_ovf = 1;
        found = (loop_ovf || mont_ovf);
    }
    free(zw);
    if (!found) { printf("split %s: no overflow found\n", label); return 1; }

    unsigned char pk[RRLWR_SIGN_PK_LEN];
    ring_element b1_zero;
    memset(&b1_zero, 0, sizeof(b1_zero));
    memcpy(pk, rw[bi].best_rho, RRLWR_SIGN_RHO_LEN);
    ring_pack(pk + RRLWR_SIGN_RHO_LEN, &b1_zero, RRLWR_SIGN_LOGP - RRLWR_SIGN_D);

    ring_element w_opt, w_ref;
    ring_mul_Awin32x2(&w_opt, &ax2, &z);
    exact_mul_Awin32x2(&w_ref, &ax2, &z);

    unsigned char msg[32] = "Octarine verifier split test!!!";
    unsigned char sig_opt[RRLWR_SIGN_SIG_LEN], sig_ref[RRLWR_SIGN_SIG_LEN], sig_ctrl[RRLWR_SIGN_SIG_LEN];
    build_sig_b1zero(sig_opt, pk, msg, sizeof(msg), &z, &w_opt);
    build_sig_b1zero(sig_ref, pk, msg, sizeof(msg), &z, &w_ref);

    uint64_t crng = 0x1122334455667788ULL;
    ring_element z_ctrl, w_ctrl;
    for (int j = 0; j < RRLWR_K; j++)
        for (int k = 0; k < RRLWR_N; k++)
            z_ctrl.x[j].coeffs[k] = (int32_t)(xorshift64(&crng) % 201) - 100;
    ring_mul_Awin32x2(&w_ctrl, &ax2, &z_ctrl);
    build_sig_b1zero(sig_ctrl, pk, msg, sizeof(msg), &z_ctrl, &w_ctrl);

    int o_o = sig_verify(pk, sizeof(pk), sig_opt, sizeof(sig_opt), msg, sizeof(msg));
    int r_o = ref_ver(pk, sizeof(pk), sig_opt, sizeof(sig_opt), msg, sizeof(msg));
    int f_o = fix_ver(pk, sizeof(pk), sig_opt, sizeof(sig_opt), msg, sizeof(msg));

    int o_r = sig_verify(pk, sizeof(pk), sig_ref, sizeof(sig_ref), msg, sizeof(msg));
    int r_r = ref_ver(pk, sizeof(pk), sig_ref, sizeof(sig_ref), msg, sizeof(msg));
    int f_r = fix_ver(pk, sizeof(pk), sig_ref, sizeof(sig_ref), msg, sizeof(msg));

    int o_c = sig_verify(pk, sizeof(pk), sig_ctrl, sizeof(sig_ctrl), msg, sizeof(msg));
    int r_c = ref_ver(pk, sizeof(pk), sig_ctrl, sizeof(sig_ctrl), msg, sizeof(msg));
    int f_c = fix_ver(pk, sizeof(pk), sig_ctrl, sizeof(sig_ctrl), msg, sizeof(msg));

    printf("split %-16s (K=%d, p%d, f=%d, loop_ovf=%d, mont_ovf=%d): sig_opt=(avx:%d ref:%d fix:%d) sig_ref=(avx:%d ref:%d fix:%d) ctrl=(avx:%d ref:%d fix:%d)\n",
           label, RRLWR_K, bp, bf, loop_ovf, mont_ovf, o_o, r_o, f_o, o_r, r_r, f_r, o_c, r_c, f_c);
    return (o_o == 0 && r_o != 0 && f_o != 0 &&
            o_r != 0 && r_r == 0 && f_r == 0 &&
            o_c == 0 && r_c == 0 && f_c == 0) ? 0 : 1;
}

/* Mode 3: Negative control for Octarine-128 (K = 1) */
static int run_ctrl128(const char *ref_so, const char *fix_so) {
    void *hr = dlopen(ref_so, RTLD_NOW | RTLD_LOCAL);
    void *hf = dlopen(fix_so, RTLD_NOW | RTLD_LOCAL);
    if (!hr || !hf) return 2;
    fn_init r_init = dlsym(hr, "w_init");
    fn_kg r_kg = dlsym(hr, "w_keygen");
    fn_sign r_sign = dlsym(hr, "w_sign");
    fn_ver r_ver = dlsym(hr, "w_verify"), f_ver = dlsym(hf, "w_verify");

    unsigned char seed[48] = {0x12, 0x34}, pk[RRLWR_SIGN_PK_LEN], sk[RRLWR_SIGN_SK_LEN], sig[RRLWR_SIGN_SIG_LEN];
    unsigned long long pkl, skl, sigl;
    unsigned char msg[32] = "Octarine-128 K=1 control";
    r_init(seed, sizeof(seed));
    r_kg(pk, &pkl, sk, &skl);
    int fails = 0;
    for (int i = 0; i < 200; i++) {
        msg[0] = (unsigned char)i;
        r_sign(sk, RRLWR_SIGN_SK_LEN, msg, sizeof(msg), sig, &sigl);
        if (sig_verify(pk, RRLWR_SIGN_PK_LEN, sig, sigl, msg, sizeof(msg)) != 0 ||
            r_ver(pk, RRLWR_SIGN_PK_LEN, sig, sigl, msg, sizeof(msg)) != 0 ||
            f_ver(pk, RRLWR_SIGN_PK_LEN, sig, sigl, msg, sizeof(msg)) != 0)
            fails++;
    }
    /* Also check 2000 random (A, z) ring products for zero overflow */
    uint64_t rng = 0x55aa55aa12345678ULL;
    ring_element_Awinx2 ax2;
    ring_element z, w_opt, w_ex;
    uint8_t rho[RRLWR_SIGN_RHO_LEN];
    int diffs = 0;
    for (int t = 0; t < 2000; t++) {
        if (t % 100 == 0) {
            for (int i = 0; i < RRLWR_SIGN_RHO_LEN; i++) rho[i] = (uint8_t)xorshift64(&rng);
            ring_uniform_Awinx2(&ax2, RRLWR_SIGN_LOGQ, rho, RRLWR_SIGN_RHO_LEN);
        }
        for (int k = 0; k < RRLWR_N; k++)
            z.x[0].coeffs[k] = (int32_t)(xorshift64(&rng) % (2 * RRLWR_SIGN_GAMMA1)) - RRLWR_SIGN_GAMMA1;
        ring_mul_Awin32x2(&w_opt, &ax2, &z);
        exact_mul_Awin32x2(&w_ex, &ax2, &z);
        if (memcmp(&w_opt, &w_ex, sizeof(w_opt)) != 0) diffs++;
    }
    printf("control Octarine-128 (K=1): 200 honest sigs fails=%d, 2000 random products diffs=%d\n", fails, diffs);
    return (fails == 0 && diffs == 0) ? 0 : 1;
}

/* Mode 4 (NGCC_LONG=1): Empirical honest (A, y) overflow rate in Octarine-512 */
static int run_rate(int ntrials) {
    uint64_t rng = 0x13579bdf2468ace0ULL;
    ring_element_Awinx2 ax2;
    ring_element y;
    ring_elementx2 yx2;
    uint8_t rho[RRLWR_SIGN_RHO_LEN];
    int hits = 0, loop_hits = 0, mont_hits = 0;
    for (int t = 0; t < ntrials; t++) {
        if (t % 200 == 0) {
            for (int i = 0; i < RRLWR_SIGN_RHO_LEN; i++) rho[i] = (uint8_t)xorshift64(&rng);
            ring_uniform_Awinx2(&ax2, RRLWR_SIGN_LOGQ, rho, RRLWR_SIGN_RHO_LEN);
        }
        for (int j = 0; j < RRLWR_K; j++)
            for (int k = 0; k < RRLWR_N; k++)
                y.x[j].coeffs[k] = (int32_t)(xorshift64(&rng) % (2 * RRLWR_SIGN_GAMMA1)) - RRLWR_SIGN_GAMMA1;
        ring_ntt32x2(&yx2, &y);
        int bad = 0;
        for (int p_idx = 0; p_idx < 2; p_idx++) {
            int32_t prime = (p_idx == 0) ? RRLWR_SIGN_PRIME1 : RRLWR_SIGN_PRIME2;
            int32_t primeinv = (p_idx == 0) ? RRLWR_SIGN_PRIME1INV : RRLWR_SIGN_PRIME2INV;
            const ring_element_Awin *aw = (p_idx == 0) ? &ax2.xp1 : &ax2.xp2;
            const ring_element *bv = (p_idx == 0) ? &yx2.xp1 : &yx2.xp2;
            for (int row_idx = 0; row_idx < RRLWR_K; row_idx++) {
                const poly *row = &aw->x[row_idx];
                for (int f = 0; f < RRLWR_N; f++) {
                    __int128 acc = 0; int64_t acc64 = 0; int lo = 0;
                    for (int j = 0; j < RRLWR_K; j++) {
                        __int128 prod = (__int128)row[j].coeffs[f] * (__int128)bv->x[j].coeffs[f];
                        acc += prod;
                        acc64 = (int64_t)((uint64_t)acc64 + (uint64_t)(int64_t)prod);
                        if (acc > INT64_MAX || acc < INT64_MIN) lo = 1;
                    }
                    int32_t m = (int32_t)((uint32_t)(uint64_t)acc64 * (uint32_t)primeinv);
                    __int128 sum = (__int128)acc64 + (__int128)m * (__int128)prime;
                    int mo = (sum > INT64_MAX || sum < INT64_MIN);
                    if (lo) { loop_hits++; bad = 1; }
                    if (mo) { mont_hits++; bad = 1; }
                }
            }
        }
        if (bad) hits++;
    }
    printf("honest Octarine-512 rate (%d random (A,y)): hits=%d (%.2e), loop_ovf=%d, mont_ovf=%d\n",
           ntrials, hits, (double)hits / ntrials, loop_hits, mont_hits);
    return (hits > 0) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "honest") == 0)  return run_honest(argv[2], argv[3], argv[4]);
    if (strcmp(argv[1], "split") == 0)   return run_split(argv[2], argv[3], argv[4]);
    if (strcmp(argv[1], "ctrl128") == 0) return run_ctrl128(argv[2], argv[3]);
    if (strcmp(argv[1], "rate") == 0)    return run_rate(atoi(argv[2]));
    return 2;
}
