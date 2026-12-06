/* sign-02-3 BiT: an offline search of the kappa-bit mask seed seed_y against
 * stored signatures recovers s0 from a single signature.
 *
 * Built by sign-02/reproduce_seed_search.sh against an unmodified BiT
 * reference tree (BiT-128, -256 or -512), linked with
 *   -Wl,--wrap=bit_xof256_3            (squeezes seed_y, sign.c; Fig. 5 line 7)
 *   -Wl,--wrap=check_reject_sample_z0z1 (called once per signing attempt)
 * The wrappers call the submitted functions unchanged. In "search" mode the
 * seed_y wrapper keeps only w bits of the squeezed seed_y (a w-bit stand-in
 * for the kappa-bit seed); otherwise it only observes. The attempt counter is
 * evaluation data: it measures p1, the share of signing calls accepted at
 * their first attempt, and is compared with what the attack found.
 *
 * Usage: reproduce_seed_search rate <n>
 *        reproduce_seed_search search <w> <n>
 *        reproduce_seed_search control <w> <n>
 *
 * Attack (search/control), from pk, messages and signatures only:
 *  1. z_{1,0} = y_0 + (-1)^b c (sign.c, Fig. 5 line 14), with c public from
 *     the challenge, so each signature gives two candidates z_{1,0} -/+ c for
 *     y_0; both go into a table (2n entries; b is unknown).
 *  2. Enumerate seeds; expand y_0 with the submitted sampler at nonce 0
 *     (polyvecy_sample_y0) and look it up. A hit fixes the seed and b.
 *  3. Expand y = ExpandMask(seed, 0) (polyvecy_sample_triangular), set
 *     r_i = z_{1,1+i} - y_{1,i} = s0_i * (-1)^b c and solve for s0 mod q.
 *  4. Complete (e', b0') from pk, sign a fresh message with the equivalent
 *     key and check it with the unmodified verifier; a changed message must
 *     be rejected. The oracle key is read only afterwards, for comparison.
 */
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "packing.h"
#include "sample.h"
#include "symmetric.h"
#include "drng.h"
#include "SIG_AlgorithmInstance.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

DRNG_ctx drng_algorithm;
#define Q BIT_Q
#define N BIT_N
#define MSGLEN 32

/* ---- link-time wrappers (submitted functions called unchanged) ---- */
static unsigned g_bits;           /* 0: full width */
static unsigned g_attempts;       /* signing attempts in the current call */
static uint32_t g_seedval;        /* w-bit seed_y of the current call */

void __real_bit_xof256_3(uint8_t *out, size_t outlen, const uint8_t *in0, size_t inlen0,
                         const uint8_t *in1, size_t inlen1, const uint8_t *in2, size_t inlen2);
void __wrap_bit_xof256_3(uint8_t *out, size_t outlen, const uint8_t *in0, size_t inlen0,
                         const uint8_t *in1, size_t inlen1, const uint8_t *in2, size_t inlen2)
{
    __real_bit_xof256_3(out, outlen, in0, inlen0, in1, inlen1, in2, inlen2);
    if (g_bits && outlen == BIT_SEEDBYTES) { /* reduced-width stand-in only */
        unsigned kb = g_bits / 8, rb = g_bits % 8;
        if (rb) out[kb++] &= (uint8_t)((1u << rb) - 1);
        memset(out + kb, 0, BIT_SEEDBYTES - kb);
        g_seedval = 0;
        for (unsigned i = 0; i < kb && i < 4; ++i) g_seedval |= (uint32_t)out[i] << (8 * i);
    }
}
int __real_check_reject_sample_z0z1(const polyvecy *z, const polyvecl *c_s, const poly *c_poly,
                                    const sparse_challenge *c_sparse, const unsigned char *seed, uint16_t *nonce);
int __wrap_check_reject_sample_z0z1(const polyvecy *z, const polyvecl *c_s, const poly *c_poly,
                                    const sparse_challenge *c_sparse, const unsigned char *seed, uint16_t *nonce)
{
    g_attempts++;
    return __real_check_reject_sample_z0z1(z, c_s, c_poly, c_sparse, seed, nonce);
}

/* ---- arithmetic ---- */
static int64_t md(int64_t a) { a %= Q; return a < 0 ? a + Q : a; }
static int32_t ctr(int64_t a) { a = md(a); return (int32_t)(a > Q / 2 ? a - Q : a); }
static int64_t inv(int64_t a)
{
    int64_t r = 1, e = Q - 2; a = md(a);
    while (e) { if (e & 1) r = r * a % Q; a = a * a % Q; e >>= 1; }
    return r;
}
/* Solve cc * x_r = rhs_r in Z_q[X]/(X^N+1), r < BIT_L. */
static int solve(int32_t x[BIT_L][N], const int32_t cc[N], int32_t rhs[BIT_L][N])
{
    static int64_t M[N][N + BIT_L];
    for (int i = 0; i < N; ++i) {
        for (int j = 0; j < N; ++j) { int k = i - j; M[i][j] = k >= 0 ? md(cc[k]) : md(-cc[k + N]); }
        for (int r = 0; r < BIT_L; ++r) M[i][N + r] = md(rhs[r][i]);
    }
    for (int col = 0; col < N; ++col) {
        int p = -1;
        for (int r = col; r < N; ++r) if (M[r][col]) { p = r; break; }
        if (p < 0) return -1;
        if (p != col)
            for (int j = 0; j < N + BIT_L; ++j) { int64_t t = M[p][j]; M[p][j] = M[col][j]; M[col][j] = t; }
        int64_t iv = inv(M[col][col]);
        for (int j = col; j < N + BIT_L; ++j) M[col][j] = M[col][j] * iv % Q;
        for (int r = 0; r < N; ++r) {
            if (r == col || !M[r][col]) continue;
            int64_t f = M[r][col];
            for (int j = col; j < N + BIT_L; ++j) M[r][j] = md(M[r][j] - f * M[col][j]);
        }
    }
    for (int r = 0; r < BIT_L; ++r) for (int i = 0; i < N; ++i) x[r][i] = ctr(M[i][N + r]);
    return 0;
}
/* out = a * b in Z_q[X]/(X^N+1) */
static void negmul(int32_t out[N], const int32_t a[N], const int32_t b[N])
{
    static int64_t t[N];
    memset(t, 0, sizeof t);
    for (int i = 0; i < N; ++i) {
        if (!b[i]) continue;
        for (int j = 0; j < N; ++j) {
            int k = i + j;
            if (k < N) t[k] += (int64_t)a[j] * b[i]; else t[k - N] -= (int64_t)a[j] * b[i];
        }
    }
    for (int k = 0; k < N; ++k) out[k] = ctr(t[k]);
}

/* Public completion: A0 s0 - gamma_b b1 = b0 - e (mod q), b0 in [-gamma_b/2, gamma_b/2), e in {-1,0,1}. */
static int complete_key(uint8_t *sk_out, const uint8_t *pk, const polyvecl *s0)
{
    unsigned char seed_A[BIT_SEEDBYTES], ss[BIT_SEEDBYTES] = {0}, tr[BIT_TRBYTES];
    poly_matrix_ntt A; polyveck b1, bs, e, b0; polyvecl_ntt s0n;
    for (int i = 0; i < BIT_L; ++i)
        for (int j = 0; j < N; ++j)
            if (s0->vec[i].coeffs[j] < -1 || s0->vec[i].coeffs[j] > 1) return -2;
    unpack_pk(seed_A, &b1, pk);
    poly_matrix_expand_ntt(&A, seed_A);
    polyvecl_to_ntt(&s0n, s0);
    poly_matrix_mul_vector_ntt(&bs, &A, &s0n);
    const int lo = -(BIT_GAMMA_B / 2), hi = BIT_GAMMA_B / 2 - 1;
    for (int i = 0; i < BIT_K; ++i)
        for (int j = 0; j < N; ++j) {
            int64_t r = ctr((int64_t)bs.vec[i].coeffs[j] - (int64_t)BIT_GAMMA_B * b1.vec[i].coeffs[j]);
            if (r < lo - 1 || r > hi + 1) return -1;
            int ee = 0, bb = (int)r;
            if (r < lo) { bb = lo; ee = 1; }
            if (r > hi) { bb = hi; ee = -1; }
            e.vec[i].coeffs[j] = ee; b0.vec[i].coeffs[j] = bb;
        }
#if BIT_TRBYTES == 32
    bit_h256(tr, pk, BIT_PUBLICKEYBYTES);
#else
    bit_h512(tr, pk, BIT_PUBLICKEYBYTES);
#endif
    pack_sk(sk_out, seed_A, &b1, ss, tr, s0, &e, &b0);
    return 0;
}

static uint64_t fp(const int32_t v[N])
{
    uint64_t h = 1469598103934665603ULL;
    for (int i = 0; i < N; ++i) {
        uint32_t x = (uint32_t)md(v[i]);
        for (int k = 0; k < 4; ++k) { h ^= (x >> (8 * k)) & 0xff; h *= 1099511628211ULL; }
    }
    return h;
}
typedef struct { uint64_t h; unsigned idx, b; } entry;
static int cmp_entry(const void *a, const void *b)
{
    const entry *x = a, *y = b;
    if (x->h != y->h) return x->h < y->h ? -1 : 1;
    return x->idx != y->idx ? (x->idx < y->idx ? -1 : 1) : (int)x->b - (int)y->b;
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    const char *mode = argv[1];
    int rate = !strcmp(mode, "rate"), search = !strcmp(mode, "search"), control = !strcmp(mode, "control");
    if (!rate && !search && !control) return 2;
    unsigned w = rate ? 0 : (unsigned)strtoul(argv[2], 0, 10);
    unsigned n = (unsigned)strtoul(argv[rate ? 2 : 3], 0, 10);
    if (!rate && (w < 1 || w > 24 || argc < 4)) return 2;

    unsigned char seed[48];
    for (unsigned i = 0; i < sizeof seed; ++i) seed[i] = (unsigned char)(11 + 29 * i + BIT_N);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;
    size_t SL = (size_t)sig_get_sn_len_bytes();
    unsigned long long pkl = 0, skl = 0, sl = 0;
    uint8_t *pk = malloc(BIT_PUBLICKEYBYTES), *sk = malloc(BIT_SECRETKEYBYTES), *eq = malloc(BIT_SECRETKEYBYTES);
    uint8_t *sigs = malloc(SL * n), *fresh = malloc(SL);
    unsigned *att = malloc(sizeof(unsigned) * n);
    uint32_t *sv = malloc(sizeof(uint32_t) * n);
    if (!pk || !sk || !eq || !sigs || !fresh || !att || !sv) return 2;
    if (sig_keygen(pk, &pkl, sk, &skl) != 0) return 2;

    /* Oracle: ordinary signatures on distinct messages. */
    g_bits = search ? w : 0;
    unsigned first = 0, hist[5] = {0};
    for (unsigned q = 0; q < n; ++q) {
        uint8_t msg[MSGLEN] = {0};
        memcpy(msg, &q, sizeof q);
        g_attempts = 0; g_seedval = 0;
        if (sig_sign(sk, skl, msg, MSGLEN, sigs + SL * q, &sl) != 0 || sl != SL) return 3;
        if (sig_verify(pk, pkl, sigs + SL * q, sl, msg, MSGLEN) != 0) return 4;
        att[q] = g_attempts; sv[q] = g_seedval;
        first += g_attempts == 1;
        hist[g_attempts < 5 ? g_attempts : 4]++;
    }
    g_bits = 0;
    if (rate) {
        printf("RESULT level=BiT-%d signatures=%u first_attempt=%u p1=%.4f attempts1=%u attempts2=%u attempts3=%u attempts4plus=%u\n",
               BIT_SEEDBYTES * 8, n, first, (double)first / n, hist[1], hist[2], hist[3], hist[4]);
        return 0;
    }

    /* ---- attacker: public data only ---- */
    entry *E = malloc(sizeof(entry) * 2 * n);
    int32_t (*cand)[N] = malloc(sizeof(int32_t[N]) * 2 * n);
    if (!E || !cand) return 2;
    for (unsigned q = 0; q < n; ++q) {
        polyvecm1 z1; polyveck h; unsigned char ch[BIT_CHALLENGEBYTES]; poly c;
        if (unpack_sig(&z1, &h, ch, sigs + SL * q) != 0) return 5;
        poly_challenge(&c, ch);
        for (unsigned b = 0; b < 2; ++b) {
            int32_t *v = cand[2 * q + b];
            for (int j = 0; j < N; ++j) v[j] = ctr((int64_t)z1.vec[0].coeffs[j] - (b ? -1 : 1) * (int64_t)c.coeffs[j]);
            E[2 * q + b].h = fp(v); E[2 * q + b].idx = q; E[2 * q + b].b = b;
        }
    }
    qsort(E, 2 * (size_t)n, sizeof(entry), cmp_entry);

    unsigned hits = 0, true_seed = 0, from_first = 0, solved = 0, consistent = 0, ternary = 0;
    unsigned long long first_hit_trial = 0;
    int v1 = 99, v2 = 99, same = -1, done = 0;
    uint8_t *found = calloc(n, 1);
    static polyvecl s0;
    static int32_t cc[N], rhs[BIT_L][N], x[BIT_L][N], y0[N], tmp[N];
    unsigned keep = (w + 7) / 8;
    for (uint32_t s = 0; s < (1u << w); ++s) {
        uint8_t sd[BIT_SEEDBYTES] = {0};
        for (unsigned i = 0; i < keep; ++i) sd[i] = (uint8_t)(s >> (8 * i));
        polyvecy y; uint16_t nonce = 0;
        polyvecy_sample_y0(&y, sd, &nonce);
        for (int j = 0; j < N; ++j) y0[j] = ctr(y.vec[0].coeffs[j]);
        uint64_t hv = fp(y0);
        size_t lo = 0, hi = 2 * (size_t)n;
        while (lo < hi) { size_t m = (lo + hi) / 2; if (E[m].h < hv) lo = m + 1; else hi = m; }
        for (size_t t = lo; t < 2 * (size_t)n && E[t].h == hv; ++t) {
            unsigned q = E[t].idx, b = E[t].b;
            if (memcmp(cand[2 * q + b], y0, sizeof y0) != 0) continue;
            if (!hits) first_hit_trial = (unsigned long long)s + 1;
            hits++; found[q] = 1;
            /* evaluation only: was this the signature's seed and its first attempt? */
            true_seed += sv[q] == s; from_first += att[q] == 1;
            /* recover s0 from this single signature */
            polyvecm1 z1; polyveck h; unsigned char ch[BIT_CHALLENGEBYTES]; poly c;
            unpack_sig(&z1, &h, ch, sigs + SL * q);
            poly_challenge(&c, ch);
            nonce = 0;
            polyvecy_sample_triangular(&y, sd, &nonce);
            for (int j = 0; j < N; ++j) cc[j] = b ? -c.coeffs[j] : c.coeffs[j];
            for (int i = 0; i < BIT_L; ++i)
                for (int j = 0; j < N; ++j) rhs[i][j] = ctr((int64_t)z1.vec[1 + i].coeffs[j] - y.vec[1 + i].coeffs[j]);
            if (!done) {
                if (solve(x, cc, rhs) != 0) continue;
                int ok = 1;
                for (int i = 0; i < BIT_L; ++i)
                    for (int j = 0; j < N; ++j) { s0.vec[i].coeffs[j] = x[i][j]; ok &= x[i][j] >= -1 && x[i][j] <= 1; }
                solved++; ternary += ok;
                if (complete_key(eq, pk, &s0) != 0) continue;
                const uint8_t m[] = "sign-02-3: BiT offline seed-search forgery";
                unsigned long long fl = 0;
                if (sig_sign(eq, skl, (uint8_t *)m, sizeof m - 1, fresh, &fl) != 0) return 6;
                v1 = sig_verify(pk, pkl, fresh, fl, (uint8_t *)m, sizeof m - 1);
                uint8_t m2[sizeof m]; memcpy(m2, m, sizeof m); m2[0] ^= 1;
                v2 = sig_verify(pk, pkl, fresh, fl, m2, sizeof m - 1);
                done = 1; consistent++;
                continue;
            }
            /* every later hit: its response must equal s0 * (-1)^b c exactly */
            int ok = 1;
            for (int i = 0; i < BIT_L && ok; ++i) {
                int32_t sv0[N];
                for (int j = 0; j < N; ++j) sv0[j] = s0.vec[i].coeffs[j];
                negmul(tmp, sv0, cc);
                ok = memcmp(tmp, rhs[i], sizeof tmp) == 0;
            }
            consistent += ok;
        }
    }
    unsigned found_sigs = 0, missed_first = 0;
    for (unsigned q = 0; q < n; ++q) { found_sigs += found[q]; missed_first += att[q] == 1 && !found[q]; }
    if (done) {
        unsigned char sA[BIT_SEEDBYTES], ss[BIT_SEEDBYTES], tr[BIT_TRBYTES];
        polyveck b1, e, b0; polyvecl ts;
        unpack_sk(sA, &b1, ss, tr, &ts, &e, &b0, sk);
        same = 1;
        for (int i = 0; i < BIT_L; ++i)
            for (int j = 0; j < N; ++j) same &= ts.vec[i].coeffs[j] == s0.vec[i].coeffs[j];
    }
    printf("RESULT level=BiT-%d mode=%s bits=%u signatures=%u first_attempt=%u trials=%u hits=%u signatures_found=%u "
           "true_seed=%u from_first_attempt=%u missed_first_attempt=%u first_hit_trial=%llu solved=%u ternary=%u "
           "consistent=%u forgery=%d changed=%d s0_equal=%d\n",
           BIT_SEEDBYTES * 8, mode, w, n, first, 1u << w, hits, found_sigs, true_seed, from_first, missed_first,
           first_hit_trial, solved, ternary, consistent, v1, v2, same);
    return 0;
}
