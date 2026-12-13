/* kem-35-3: exact evaluation of the Scloud+ Eq. (9) ball-test failure probability.
 *
 * Block failure: ||eps||^2 > T for one block of d coordinates of Etotal = S'E + E2 - E1 S.
 * Coordinate (i,j) = sum_k S'_ik E_kj - sum_k E1_ik S_kj + E2_ij, all entries iid BD(rho):
 * P(+1) = P(-1) = rho(1-rho), p = 2 rho (1-rho).  The law of a sum of squares is tracked on
 * [0, T'] with the exact exceedance mass, using positive sums only:
 *   P(A+B > T') = P(A>T') + P(A<=T') P(B>T') + sum_{a<=T'} P(A=a) P(T'-a < B <= T').
 *
 * Models
 *   G  (Eq. 10 as specified): independent Gaussian coordinates, printed for comparison.
 *   I  independent coordinates with the exact marginal law (m+n products, each nonzero w.p. p^2,
 *      plus one BD step for E2); exact squares.
 *   R  group model: c coordinates per group share W ~ Bin(m+n, p) (c = 16: the coordinates of one
 *      row share S'_i and E1_i; c = 8: the coordinates of one column of a block share E_:j, S_:j);
 *      given W each coordinate is a sum of W+1 BD steps, independent within the group; groups
 *      independent.  Bracketed by
 *        squares: floor(s/BW) with threshold T/BW (lower) or ceil(s/BW) (upper), exact if BW = 1;
 *        W: bins of WS values up to mu + 10 sd and of max(WS, 10) above, evaluated at their
 *           smallest (lower) or largest (upper) W, which is valid because the law is
 *           stochastically increasing in W; W < Wlo = mu - 10 sd: group sum 0 (lower) or law at
 *           Wlo (upper); W > Whi (P < 2^-700): sum 0 (lower) or failure (upper).
 *
 * Usage: reproduce_dfr_ball m_plus_n rho_den d T c BW WS threads [skipI [lower_only]]
 */
#include <math.h>
#include <omp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__SSE__) || defined(__x86_64__)
#include <xmmintrin.h>
#define FTZ() _mm_setcsr(_mm_getcsr() | 0x8040)
#else
#define FTZ() ((void)0)
#endif

static long TT; /* threshold in bin units */
typedef struct { double *a; long top; double ex; } law;
static law law_new(void) { law L; L.a = calloc(TT + 1, sizeof(double)); L.top = 0; L.ex = 0; return L; }
static void law_free(law *L) { free(L->a); L->a = NULL; }
static void fix_top(law *L) { long t = TT; while (t > 0 && L->a[t] == 0) t--; L->top = t; }
static law law_copy(const law *A) { law C = law_new(); memcpy(C.a, A->a, (TT + 1) * sizeof(double)); C.top = A->top; C.ex = A->ex; return C; }

static void conv(const law *A, const law *B, law *C)
{
    memset(C->a, 0, (TT + 1) * sizeof(double));
    double mA = 0;
    for (long i = 0; i <= A->top; i++) mA += A->a[i];
    double *suf = malloc((TT + 2) * sizeof(double));
    suf[TT + 1] = 0;
    for (long s = TT; s >= 0; s--) suf[s] = suf[s + 1] + (s <= B->top ? B->a[s] : 0);
    double cross = 0;
    for (long i = 0; i <= A->top; i++) {
        double ai = A->a[i];
        if (ai == 0) continue;
        cross += ai * suf[TT - i + 1];
        long lim = TT - i;
        if (lim > B->top) lim = B->top;
        double *c = C->a + i;
        const double *b = B->a;
        for (long j = 0; j <= lim; j++) c[j] += ai * b[j];
    }
    free(suf);
    C->ex = A->ex + mA * B->ex + cross;
    fix_top(C);
}
static law power(const law *X, int k)
{
    law Y = law_new(), P = law_copy(X), tmp = law_new();
    int first = 1;
    while (k) {
        if (k & 1) {
            if (first) { law_free(&Y); Y = law_copy(&P); first = 0; }
            else { conv(&Y, &P, &tmp); law t = Y; Y = tmp; tmp = t; }
        }
        k >>= 1;
        if (k) { conv(&P, &P, &tmp); law t = P; P = tmp; tmp = t; }
    }
    law_free(&P); law_free(&tmp);
    return Y;
}
static long T, BW;
/* law of round(v^2 / BW) for a symmetric law D on [-R, R]; up = 0 floor, 1 ceil */
static law square_law(const double *D, int R, int up)
{
    law L = law_new();
    for (int v = -R; v <= R; v++) {
        long s = (long)v * v;
        long b = up ? (s + BW - 1) / BW : s / BW;
        if (b > TT) L.ex += D[v + R]; else L.a[b] += D[v + R];
    }
    fix_top(&L);
    return L;
}
static double lQ(int s, double x) /* ln of regularized upper incomplete gamma, integer s */
{
    double m = -1e300, *t = malloc(s * sizeof(double)), sum = 0;
    for (int k = 0; k < s; k++) { t[k] = k * log(x) - lgamma(k + 1.0); if (t[k] > m) m = t[k]; }
    for (int k = 0; k < s; k++) sum += exp(t[k] - m);
    free(t);
    return -x + m + log(sum);
}

int main(int argc, char **argv)
{
    if (argc < 9) { fprintf(stderr, "usage: m_plus_n rho_den d T c BW WS threads [skipI]\n"); return 2; }
    FTZ();
    int N = atoi(argv[1]);
    double rho = 1.0 / atof(argv[2]);
    int d = atoi(argv[3]);
    T = atol(argv[4]);
    int c = atoi(argv[5]);
    BW = atol(argv[6]);
    int WS = atoi(argv[7]);
    omp_set_num_threads(atoi(argv[8]));
    int skipI = argc > 9 ? atoi(argv[9]) : 0;
    int nmodes = (argc > 10 && atoi(argv[10])) ? 1 : 2;
    if (T % BW || d % c) { fprintf(stderr, "T must be a multiple of BW and d of c\n"); return 2; }
    double p = 2 * rho * (1 - rho);
    double var = N * p * p + p;
    printf("parameters: m+n=%d rho=1/%s d=%d T=%ld; coordinate variance %.4f\n", N, argv[2], d, T, var);
    printf("model G (Eq. 10, Gaussian, independent): block log2 P(fail) = %.2f\n", lQ(d / 2, T / (2 * var)) / log(2));
    fflush(stdout);

    if (!skipI) { /* model I, exact squares */
        TT = T;
        long saveBW = BW; BW = 1;
        int R = N + 1;
        double *cur = calloc(2 * R + 1, sizeof(double)), *nxt = calloc(2 * R + 1, sizeof(double));
        cur[R] = 1;
        for (int k = 0; k <= N; k++) {
            double pz = (k < N) ? p * p : p;
            for (int v = -R; v <= R; v++) {
                double x = cur[v + R] * (1 - pz);
                if (v > -R) x += cur[v - 1 + R] * pz / 2;
                if (v < R) x += cur[v + 1 + R] * pz / 2;
                nxt[v + R] = x;
            }
            double *t = cur; cur = nxt; nxt = t;
        }
        law Y = square_law(cur, R, 0);
        law S = power(&Y, d);
        printf("model I (exact marginal, independent): block log2 P(fail) = %.3f\n", log2(S.ex));
        fflush(stdout);
        law_free(&Y); law_free(&S); free(cur); free(nxt);
        BW = saveBW;
    }

    /* group model */
    TT = T / BW;
    double mu = N * p, sd = sqrt(N * p * (1 - p));
    int Wlo = (int)floor(mu - 10 * sd);
    if (Wlo < 0) Wlo = 0;
    double *lw = malloc((N + 1) * sizeof(double)), *tail = calloc(N + 2, sizeof(double));
    for (int w = 0; w <= N; w++)
        lw[w] = exp(lgamma(N + 1.0) - lgamma(w + 1.0) - lgamma(N - w + 1.0) + w * log(p) + (N - w) * log1p(-p));
    for (int w = N; w >= 0; w--) tail[w] = tail[w + 1] + lw[w];
    /* bins [blo[k], bhi[k]]: width WS up to Wmid = mu + 10 sd, width max(WS, 10) above, until the
       remaining upper tail is below 2^-700 */
    int Wmid = (int)ceil(mu + 10 * sd), WS2 = WS > 10 ? WS : 10;
    int *blo = malloc((N + 1) * sizeof(int)), *bhi = malloc((N + 1) * sizeof(int)), nb = 0, w0 = Wlo;
    while (w0 <= N && tail[w0] > pow(2, -700)) {
        int wd = (w0 <= Wmid) ? WS : WS2, w1 = w0 + wd - 1;
        if (w1 > N) w1 = N;
        blo[nb] = w0; bhi[nb] = w1; nb++; w0 = w1 + 1;
    }
    int Whi = bhi[nb - 1];
    double below = 0;
    for (int w = 0; w < Wlo; w++) below += lw[w];
    /* distinct (W, rounding) laws needed; with BW = 1 the two roundings coincide */
    int nmodes_r = (BW == 1) ? 1 : 2;
    int *need = calloc((size_t)(Whi + 1) * 2, sizeof(int)), nl = 0;
    for (int k = 0; k < nb; k++) for (int mode = 0; mode < nmodes; mode++) {
        int W = mode ? bhi[k] : blo[k], r = (nmodes_r == 1) ? 0 : mode;
        if (!need[2 * W + r]) need[2 * W + r] = ++nl;
    }
    int *lW = malloc(nl * sizeof(int)), *lR = malloc(nl * sizeof(int));
    for (int W = 0; W <= Whi; W++) for (int r = 0; r < 2; r++) if (need[2 * W + r]) { lW[need[2 * W + r] - 1] = W; lR[need[2 * W + r] - 1] = r; }
    int RR = Whi + 1, NV = 2 * RR + 1;
    /* D_{W+1} for every needed W */
    int *slot = calloc(Whi + 1, sizeof(int)), ns = 0;
    for (int i = 0; i < nl; i++) if (!slot[lW[i]]) slot[lW[i]] = ++ns;
    double *Dall = calloc((size_t)ns * NV, sizeof(double));
    {
        double *u = calloc(NV, sizeof(double)), *u2 = calloc(NV, sizeof(double));
        u[RR] = 1;
        for (int w = 1; w <= Whi + 1; w++) {
            for (int v = -RR; v <= RR; v++) {
                double x = u[v + RR] * (1 - p);
                if (v > -RR) x += u[v - 1 + RR] * p / 2;
                if (v < RR) x += u[v + 1 + RR] * p / 2;
                u2[v + RR] = x;
            }
            double *t = u; u = u2; u2 = t;
            if (slot[w - 1]) memcpy(&Dall[(size_t)(slot[w - 1] - 1) * NV], u, NV * sizeof(double));
        }
        free(u); free(u2);
    }
    double t0 = omp_get_wtime();
    law *G = malloc(nl * sizeof(law));
#pragma omp parallel for schedule(dynamic, 1)
    for (int i = nl - 1; i >= 0; i--) {
        law Y = square_law(&Dall[(size_t)(slot[lW[i]] - 1) * NV], RR, lR[i]);
        G[i] = power(&Y, c);
        law_free(&Y);
    }
    for (int mode = 0; mode < nmodes; mode++) {
        law M = law_new();
        for (int k = 0; k < nb; k++) {
            int W = mode ? bhi[k] : blo[k], r = (nmodes_r == 1) ? 0 : mode;
            const law *g = &G[need[2 * W + r] - 1];
            double wt = 0;
            for (int w = blo[k]; w <= bhi[k]; w++) wt += lw[w];
            if (mode == 1 && k == 0) wt += below;
            for (long s = 0; s <= g->top; s++) M.a[s] += wt * g->a[s];
            M.ex += wt * g->ex;
        }
        if (mode == 0) M.a[0] += below + tail[Whi + 1]; else M.ex += tail[Whi + 1];
        fix_top(&M);
        law SB = power(&M, d / c);
        printf("model R (c=%d coordinates share W, %d groups; squares/%ld, W bins of %d to %d and %d above): %s bound block log2 P(fail) = %.3f\n",
               c, d / c, BW, WS, Wmid, WS2, mode ? "upper" : "lower", log2(SB.ex));
        fflush(stdout);
        law_free(&SB); law_free(&M);
    }
    fprintf(stderr, "group model: W in [%d, %d], %.0f s\n", Wlo, Whi, omp_get_wtime() - t0);
    return 0;
}
