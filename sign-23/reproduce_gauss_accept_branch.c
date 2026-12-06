/* sign-23 Shuttle: SampleY's per-candidate accept decision is a branch
 * (polyvec.c:574 and :610-615 in the reference trees, :1006-1007 and
 * :1078-1079 in the optimized trees). gauss_finalize computes
 * keep = accept & !(cand == 0 & sgn) without branches (sampler.c:272-283),
 * and the caller then branches on keep and stores to dst[coefcnt++].
 *
 *   memcheck <n>  own key pair; n signatures with only the master seed K
 *                 marked undefined (seed_y = H(K || rnd || mu || kappa)); run
 *                 under Valgrind memcheck by the script.
 *   trace <n>     n SampleY draws on fresh seeds. A replica of
 *                 gauss_stream_chunk built from the tree's own exported
 *                 functions (gauss_stream_init, gs_ensure, sampler_sigma2,
 *                 approx_exp_accept_q64_x4, gauss_finalize) must reproduce
 *                 sample_y exactly (checked on the first 256); it records, per output, the number R of
 *                 candidates rejected before it (what the branch reveals).
 *                 R is compared between outputs with sign bit 0 and 1, and,
 *                 as a null control, between even and odd output indices.
 *                 Exact per-candidate keep probabilities come from the RCDT
 *                 table and approx_exp_accept_q64_x4.
 * Own keys and seeds, local only. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "SIG_AlgorithmInstance.h"
#include "approx_exp.h"
#include "drng.h"
#include "params.h"
#include "polyvec.h"
#include "rcdt_tables.h"
#include "sampler.h"

DRNG_ctx drng_algorithm;
#define NCMP 256

static int run_memcheck(int n)
{
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sn[CRYPTO_BYTES + 64];
    unsigned char seed[48], msg[32];
    unsigned long long a = 0, b = 0, l;
    const size_t koff = SEEDBYTES + (size_t)EM * POLYPK_PACKEDBYTES;   /* pack_sk: seedA | b | K | tr | s | e' */
    int ok = 0;
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i * 29 + 7);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    if (sig_keygen(pk, &a, sk, &b) != 0) { puts("keygen failed"); return 2; }
    for (int t = 0; t < n; t++) {
        int r;
        memset(msg, t, sizeof msg);
        VALGRIND_MAKE_MEM_UNDEFINED(sk + koff, CHALLENGESEEDBYTES);   /* K only */
        r = sig_sign(sk, sizeof sk, msg, sizeof msg, sn, &l);
        VALGRIND_MAKE_MEM_DEFINED(sk, sizeof sk);
        VALGRIND_MAKE_MEM_DEFINED(sn, sizeof sn);
        VALGRIND_MAKE_MEM_DEFINED(&l, sizeof l);
        VALGRIND_MAKE_MEM_DEFINED(&r, sizeof r);
        ok += r == 0 && sig_verify(pk, sizeof pk, sn, l, msg, sizeof msg) == 0;
    }
    printf("RESULT memcheck sign+verify ok=%d n=%d\n", ok, n);
    return 0;
}

/* replica of gauss_stream_chunk (identical candidate order and decisions) */
static void replica_chunk(gauss_stream *gs, int32_t *dst, uint8_t *sgnout, uint32_t *R, size_t count)
{
    uint8_t signs[SIGN_BYTES_PER_CHUNK + SIGN_PAD_AVX512];
    size_t signbytes = (count + 7) / 8, coefcnt = 0;
    uint32_t rej = 0;
    memset(signs, 0, sizeof signs);
    gs_ensure(gs, signbytes);
    memcpy(signs, gs->buf + gs->pos, signbytes);
    gs->pos += signbytes;
    while (coefcnt < count) {
        int32_t x[GAUSS_BATCH], yv[GAUSS_BATCH];
        uint64_t phat[GAUSS_BATCH];
        const uint8_t *yp, *tailp;
        gs_ensure(gs, MINIBATCH_RAND_BYTES);
        sampler_sigma2(x, gs->buf + gs->pos);
        yp = gs->buf + gs->pos + SIGMA_S_RAND_BYTES;
        for (int j = 0; j < GAUSS_BATCH; j++) yv[j] = (int32_t)yp[j];
        tailp = gs->buf + gs->pos + SIGMA_S_RAND_BYTES + Y_RAND_BYTES;
        for (int j = 0; j < GAUSS_BATCH; j += 4) {
            int xi[4], yi[4];
            uint64_t po[4];
            for (int g = 0; g < 4; g++) { xi[g] = x[j + g]; yi[g] = yv[j + g]; }
            approx_exp_accept_q64_x4(xi, yi, po);
            for (int g = 0; g < 4; g++) phat[j + g] = po[g];
        }
        for (int j = 0; j < GAUSS_BATCH && coefcnt < count; j++) {
            int32_t r;
            uint32_t sgn = (uint32_t)(signs[coefcnt >> 3] >> (coefcnt & 7)) & 1u;
            if (gauss_finalize(&r, x[j], yv[j], phat[j], tailp + (size_t)j * GAUSS_RAND_BYTES, sgn)) {
                dst[coefcnt] = r; sgnout[coefcnt] = (uint8_t)sgn; R[coefcnt] = rej;
                rej = 0; coefcnt++;
            } else
                rej++;
        }
        gs->pos += MINIBATCH_RAND_BYTES;
    }
}

static long double u96(const uint32_t z[3])
{
    return ((long double)z[2] * 18446744073709551616.0L + (long double)z[1] * 4294967296.0L + (long double)z[0]) /
           79228162514264337593543950336.0L;   /* 2^96 */
}

static int run_trace(int n)
{
    const size_t ntot = (size_t)KVEC * N, wy = ntot / XOF_STREAMS;
    static poly y[KVEC];
    int32_t *rep = malloc(ntot * sizeof *rep);
    uint8_t *sg = malloc(ntot);
    uint32_t *R = malloc(ntot * sizeof *R);
    uint8_t seedY[SEEDBYTES];
    double cnt[2] = {0, 0}, rge1[2] = {0, 0}, rsum[2] = {0, 0}, pc[2] = {0, 0}, pr[2] = {0, 0};
    int mism = 0;

    /* exact per-candidate probabilities: x from the RCDT table, y uniform byte */
    long double px[RCDT_Z_ENTRIES + 1], prev = 1.0L, a = 0, eps;
    for (int i = 0; i < RCDT_Z_ENTRIES; i++) { long double t = u96(SHUTTLE_RCDT_Z[i]); px[i] = prev - t; prev = t; }
    px[RCDT_Z_ENTRIES] = prev;
    uint64_t ph00 = 0;
    for (int x = 0; x <= RCDT_Z_ENTRIES; x++)
        for (int yy = 0; yy < 256; yy += 4) {
            int xi[4] = {x, x, x, x}, yi[4] = {yy, yy + 1, yy + 2, yy + 3};
            uint64_t po[4];
            approx_exp_accept_q64_x4(xi, yi, po);
            for (int g = 0; g < 4; g++) a += px[x] / 256.0L * ((long double)po[g] / 18446744073709551616.0L);
            if (x == 0 && yy == 0) ph00 = po[0];
        }
    eps = px[0] / 256.0L * ((long double)ph00 / 18446744073709551616.0L);
    /* mutual information between R (geometric, keep prob a or a - eps) and a uniform sign bit */
    double I = 0, a0 = (double)a, a1 = (double)(a - eps);
    for (int r = 0; r < 60; r++) {
        double p0 = a0 * pow(1 - a0, r), p1 = a1 * pow(1 - a1, r), m = (p0 + p1) / 2;
        if (p0 > 0) I += 0.5 * p0 * log2(p0 / m);
        if (p1 > 0) I += 0.5 * p1 * log2(p1 / m);
    }
    printf("exact: P(x=0) = %.6Lf, per-candidate keep probability a = %.6Lf (sign bit 0), a - eps with eps = P(cand=0 and accept) = %.3Le (sign bit 1)\n",
           px[0], a, eps);
    printf("exact: P(R>=1 | sgn=1) - P(R>=1 | sgn=0) = eps = %.3Le; mutual information I(R; sgn) = %.2e bits per output, %.2e bits per SampleY call (%zu outputs)\n",
           eps, I, I * ntot, ntot);

    for (int t = 0; t < n; t++) {
        for (int i = 0; i < SEEDBYTES; i += 8) {        /* distinct seeds: splitmix64 of (t, i) */
            uint64_t z = ((uint64_t)t << 8 | (uint64_t)i) + 0x9E3779B97F4A7C15ULL;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL; z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL; z ^= z >> 31;
            for (int j = 0; j < 8 && i + j < SEEDBYTES; j++) seedY[i + j] = (uint8_t)(z >> (8 * j));
        }
        if (t < NCMP) sample_y(y, seedY);           /* the submitted SampleY, first NCMP calls */
        for (unsigned s = 0; s < XOF_STREAMS; s++) {
            gauss_stream gs;
            gauss_stream_init(&gs, DS_SAMPLE_Y, seedY, s);
            replica_chunk(&gs, rep + s * wy, sg + s * wy, R + s * wy, wy);
        }
        if (t < NCMP && memcmp(rep, y[0].coeffs, ntot * sizeof *rep) != 0) mism++;
        for (size_t k = 0; k < ntot; k++) {
            int s = sg[k];
            cnt[s] += 1; rge1[s] += R[k] >= 1; rsum[s] += R[k];
            pc[k & 1] += 1; pr[k & 1] += R[k] >= 1;
        }
    }
    double p0 = rge1[0] / cnt[0], p1 = rge1[1] / cnt[1];
    double se = sqrt(p0 * (1 - p0) / cnt[0] + p1 * (1 - p1) / cnt[1]);
    double q0 = pr[0] / pc[0], q1 = pr[1] / pc[1];
    double se2 = sqrt(q0 * (1 - q0) / pc[0] + q1 * (1 - q1) / pc[1]);
    int ncmp = n < NCMP ? n : NCMP;
    printf("replica == sample_y in %d/%d compared calls\n", ncmp - mism, ncmp);
    printf("trace: sgn=0: %.0f outputs, P(R>=1) = %.6f, mean R = %.6f; sgn=1: %.0f outputs, P(R>=1) = %.6f, mean R = %.6f; "
           "difference %.3e (z = %.1f; exact eps %.3Le)\n",
           cnt[0], p0, rsum[0] / cnt[0], cnt[1], p1, rsum[1] / cnt[1], p1 - p0, (p1 - p0) / se, eps);
    printf("null control (even vs odd output index): P(R>=1) = %.6f vs %.6f, difference %.3e (z = %.1f)\n", q0, q1, q1 - q0,
           (q1 - q0) / se2);
    printf("RESULT trace match=%d ncmp=%d z=%.2f znull=%.2f\n", ncmp - mism, ncmp, (p1 - p0) / se, (q1 - q0) / se2);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "memcheck")) return run_memcheck(atoi(argv[2]));
    if (argc > 2 && !strcmp(argv[1], "trace")) return run_trace(atoi(argv[2]));
    fprintf(stderr, "usage: %s memcheck <n> | trace <n>\n", argv[0]);
    return 2;
}
