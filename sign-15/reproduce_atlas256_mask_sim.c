/* sign-15-7, ATLAS-256 and -512: simulation of the specified boundary leak.
 *
 * Specification (physical pp. 17-18, Table 2 p. 22): y uniform on [-(g1-1), g1-1],
 * z = y + c*s1, accept only |z| <= g1-b1-1.  One secret polynomial s (n coefficients
 * uniform on [-eta, eta]) is simulated; every row of c*s1 involves one polynomial,
 * so all l polynomials are covered by the same signatures.
 *
 * A row is one accepted response coefficient in the outer E values of the accepted
 * interval: z = -(g1-b1-1)+e (side=+1) or (g1-b1-1)-e (side=-1).  Such a z is possible
 * iff side*v <= b1+e, v = (c*s)_j; given that, P(z|v) = 1/(M-d(v)) with d/M < 3e-4
 * (ignored).  Rows are drawn as (c uniform in ChSet, every j, independent side and e)
 * and kept iff reachable: the attacker's view of these rows.  An accepted signature
 * has 2*n*E/M such rows per polynomial.  Public estimator: S = -sum w(e)*side*r, r the
 * coefficient vector of v in s, w(e) = E[u 1{u > b1+e}] from the exact law of u.
 * Controls: S scored against an unrelated key; mode nosel keeps every row.
 *
 * Decoding (public).  E[S_k/tot | s] = mu(s_k) is not slope*s_k: for one fixed s the
 * other kappa-1 terms of v are drawn from that polynomial's own coefficients, so the tail
 * at b1 scales the response by a per-polynomial factor, and the response is a mildly
 * non-linear curve in s_k.  The decoder fits one scale c per polynomial from S alone
 * (EM on the public curve al(m) of the iid law, known noise variance from the kept
 * weights), and rounds S_k/(c*tot) to the nearest al(m), i.e. at the curve midpoints.
 * Scoring and projection (secret used only here).  mu(m) is computed exactly for the
 * polynomial's coefficient counts: the other kappa-1 terms are a uniform subset of the
 * remaining n-1 coefficients with random signs.  plain_floor_wrong counts coefficients
 * that rounding S/(slope*tot) gets wrong with no noise at all, curve_floor_wrong the same
 * for the curve decoder.  The sampling noise is the measured residual S_k/tot - mu(s_k)
 * (compared with its public model).  The projection is the number of rows at which the
 * decoder rounds all n*l coefficients correctly with probability 1/2: per class the two
 * unequal half-gaps to the curve midpoints, the decoder's shape bias mu(m) - c*al(m),
 * and the fitted scale's own noise (variance noise^2 / sum al(s_k)^2, integrated) are
 * included.  The l polynomials of a key have different scales, so the projection is per
 * key: the simulated polynomial plus l-1 more from a seed-derived stream (this_key), and
 * NKEYS keys for the median (projected_signatures) and range.
 *
 * usage: reproduce_atlas256_mask_sim n kappa eta beta1 log2_gamma1 l E rows seed [nosel] */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#ifndef NKEYS
#define NKEYS 64
#endif
static uint64_t st[4];
static inline uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }
static inline uint64_t nx(void)
{
    uint64_t r = rotl(st[1] * 5, 7) * 9, t = st[1] << 17;
    st[2] ^= st[0]; st[3] ^= st[1]; st[1] ^= st[2]; st[0] ^= st[3]; st[2] ^= t; st[3] = rotl(st[3], 45);
    return r;
}
static inline uint32_t ub(uint32_t m) { return (uint32_t)(((nx() >> 32) * (uint64_t)m) >> 32); }
static void seedit(uint64_t seed)
{
    st[0] = seed * 0x9E3779B97F4A7C15ULL + 1; st[1] = seed ^ 0xD1B54A32D192ED03ULL; st[2] = 0x8CB92BA72F3D8DD7ULL; st[3] = seed + 77;
    for (int i = 0; i < 16; i++) nx();
}
static double corr(const double *S, const int *s, int n)
{
    double ma = 0, mb = 0, xy = 0, xx = 0, yy = 0;
    for (int k = 0; k < n; k++) { ma += S[k]; mb += s[k]; }
    ma /= n; mb /= n;
    for (int k = 0; k < n; k++) { xy += (S[k] - ma) * (s[k] - mb); xx += (S[k] - ma) * (S[k] - ma); yy += (s[k] - mb) * (s[k] - mb); }
    return xy / sqrt(xx * yy);
}
/* --- exact response curves ------------------------------------------------------------ */
static int n, kap, eta, b1, E, R, W;      /* W = 2R+1 */
static float *w;
static double *al, *mid;                  /* public curve al(0..eta), midpoints mid(0..eta-1) */
/* rows-normalised response to s_k = m when the other kappa-1 terms have law X */
static double resp(const double *X, int m)
{
    double a = 0;
    for (int e = 0; e < E; e++) {
        double t1 = 0, t2 = 0; int th = b1 + e;
        for (int x = -R; x <= R; x++) { if (x > th - m) t1 += X[x + R]; if (x > th + m) t2 += X[x + R]; }
        a += w[e] * (t1 - t2) / E;
    }
    return a * kap / (2.0 * n);
}
/* add one coefficient of absolute value v to the subset-sum table D[d][x] (d = subset size,
 * random sign); *have = items so far.  Unnormalised: D[d] sums to C(have, d). */
static void add_item(double *D, int v, int *have)
{
    int t = kap - 1, top = *have < t ? *have : t - 1;
    for (int d = top; d >= 0; d--) {
        const double *src = D + (size_t)d * W; double *dst = D + (size_t)(d + 1) * W; int sp = d * eta;
        if (v == 0) for (int x = -sp; x <= sp; x++) dst[x + R] += src[x + R];
        else for (int x = -sp; x <= sp; x++) { double h = 0.5 * src[x + R]; dst[x + v + R] += h; dst[x - v + R] += h; }
    }
    (*have)++;
}
/* exact mu(m), m = 0..eta, for a polynomial with |coefficient| counts cnt[0..eta] */
static void exact_mu(const int *cnt, double *mu, double *D, double *D2, double *X)
{
    int t = kap - 1, have = 0, nn = 0;
    memset(D, 0, sizeof(double) * (size_t)(t + 1) * W); D[R] = 1;
    for (int v = 0; v <= eta; v++) { nn += cnt[v]; for (int i = 0; i < cnt[v] - 1; i++) add_item(D, v, &have); }
    double lnorm = lgamma(nn) - lgamma(t + 1.0) - lgamma(nn - t + 0.0);   /* C(nn-1, t) */
    for (int v = 0; v <= eta; v++) {
        mu[v] = 0;
        if (!cnt[v]) continue;
        memcpy(D2, D, sizeof(double) * (size_t)(t + 1) * W);
        int h2 = have;
        for (int u = 0; u <= eta; u++) if (u != v && cnt[u]) add_item(D2, u, &h2);
        for (int x = 0; x < W; x++) X[x] = D2[(size_t)t * W + x] * exp(-lnorm);
        mu[v] = resp(X, v);
    }
}
/* log P(decoder rounds all coefficients of one polynomial correctly), absolute noise sd sig */
static double logp_poly(const int *N, const double *mu, double sig)
{
    double A2 = 0, cm = 0;
    for (int m = 0; m <= eta; m++) { A2 += N[m] * al[m] * al[m]; cm += N[m] * mu[m] * al[m]; }
    double c = cm / A2, sd = sig / sqrt(A2), best = -1e300, lp[121], wz[121];
    for (int i = 0; i <= 120; i++) {               /* fitted scale c + sd*z, z ~ N(0,1) */
        double z = -6 + 0.1 * i, ch = c + sd * z, l = 0;
        wz[i] = exp(-0.5 * z * z);
        for (int m = 0; m <= eta; m++) {
            if (!N[m]) continue;
            double q;
            if (m == 0) q = erfc(ch * mid[0] / (sig * M_SQRT2));
            else {
                q = 0.5 * erfc((mu[m] - ch * mid[m - 1]) / (sig * M_SQRT2));
                if (m < eta) q += 0.5 * erfc((ch * mid[m] - mu[m]) / (sig * M_SQRT2));
            }
            l += N[m] * (q < 1 ? log1p(-q) : -1e300);
        }
        lp[i] = l; if (l > best) best = l;
    }
    double a = 0, b = 0;
    for (int i = 0; i <= 120; i++) { a += wz[i] * exp(lp[i] - best); b += wz[i]; }
    return best + log(a / b);
}
/* log2 rows at which all polynomials (counts N[i], exact mu[i]) decode with probability 1/2,
 * given the per-row noise variance vr (absolute: Var(S_k/tot) = vr/tot) */
static double solve_rows(int np, int (*N)[16], double (*mu)[16], double vr)
{
    double lo = 10, hi = 120;
    for (int it = 0; it < 80; it++) {
        double t = 0.5 * (lo + hi), sig = sqrt(vr / exp2(t)), lp = 0;
        for (int i = 0; i < np; i++) lp += logp_poly(N[i], mu[i], sig);
        if (lp < log(0.5)) lo = t; else hi = t;
    }
    return 0.5 * (lo + hi);
}
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
int main(int argc, char **argv)
{
    if (argc < 10) { fprintf(stderr, "usage: n kappa eta beta1 log2_gamma1 l E rows seed [nosel]\n"); return 2; }
    n = atoi(argv[1]); kap = atoi(argv[2]); eta = atoi(argv[3]); b1 = atoi(argv[4]);
    int lg = atoi(argv[5]), l = atoi(argv[6]); E = atoi(argv[7]);
    double rows = atof(argv[8]);
    uint64_t seed = strtoull(argv[9], 0, 10);
    int nosel = argc > 10 && !strcmp(argv[10], "nosel");
    if (eta > 15 || l > 64) { fprintf(stderr, "eta <= 15, l <= 64\n"); return 2; }
    seedit(seed);
    int *s = malloc(n * sizeof(int)), *s2 = malloc(n * sizeof(int)), *pos = malloc(kap * sizeof(int)), *sg = malloc(kap * sizeof(int));
    unsigned char *used = calloc(n, 1);
    float *sx = malloc(2 * n * sizeof(float)), *v = malloc(n * sizeof(float)), *a = malloc(n * sizeof(float)), *Sxf = calloc(2 * n, sizeof(float));
    double *Sx = calloc(2 * n, sizeof(double)), *S = malloc(n * sizeof(double));
    for (int k = 0; k < n; k++) { s[k] = (int)ub(2 * eta + 1) - eta; s2[k] = (int)ub(2 * eta + 1) - eta; }
    for (int i = 0; i < 2 * n; i++) sx[i] = (i < n) ? -(float)s[i] : (float)s[i - n];   /* negacyclic wrap */
    /* exact laws of u (kappa terms) and of the other kappa-1 terms */
    R = kap * eta; W = 2 * R + 1;
    double *P = calloc(W, sizeof(double)), *Pr = calloc(W, sizeof(double)), *T = calloc(W, sizeof(double));
    P[R] = 1;
    for (int t = 0; t < kap; t++) {
        if (t == kap - 1) memcpy(Pr, P, W * sizeof(double));
        memset(T, 0, W * sizeof(double));
        for (int x = -R; x <= R; x++) if (P[x + R] != 0)
            for (int d = -eta; d <= eta; d++) if (x + d >= -R && x + d <= R) T[x + d + R] += P[x + R] / (2 * eta + 1);
        memcpy(P, T, W * sizeof(double));
    }
    w = calloc(E, sizeof(float));
    double w0 = 0;
    for (int e = 0; e < E; e++) { double q = 0; for (int u = b1 + e + 1; u <= R; u++) q += P[u + R] * u; if (e == 0) w0 = q; w[e] = (float)(q / w0); }
    /* key-independent response curve al(m) of the iid law, its slope, midpoints (no secret used) */
    al = calloc(eta + 1, sizeof(double)); mid = calloc(eta + 1, sizeof(double));
    double num = 0, den = 0;
    for (int m = 0; m <= eta; m++) al[m] = resp(Pr, m);
    for (int sk = -eta; sk <= eta; sk++) { num += (sk < 0 ? -al[-sk] : al[sk]) * sk; den += (double)sk * sk; }
    double slope = num / den, hg = 1e9;
    for (int m = 0; m < eta; m++) { mid[m] = 0.5 * (al[m] + al[m + 1]); if (0.5 * (al[m + 1] - al[m]) < hg) hg = 0.5 * (al[m + 1] - al[m]); }
    long long kept = 0, tot = 0, nc = (long long)(rows / n + 0.5);
    double w2k = 0;
    for (long long q = 0; q < nc; q++) {
        for (int t = 0; t < kap; t++) { int x; do x = (int)ub(n); while (used[x]); used[x] = 1; pos[t] = x; sg[t] = (nx() >> 63) ? 1 : -1; }
        for (int t = 0; t < kap; t++) used[pos[t]] = 0;
        memset(v, 0, n * sizeof(float));
        for (int t = 0; t < kap; t++) { const float *p = sx + n - pos[t]; float g = (float)sg[t]; for (int j = 0; j < n; j++) v[j] += g * p[j]; }
        float w2c = 0;
        for (int j = 0; j < n; j++) {
            uint64_t r = nx();
            int side = (r >> 63) ? 1 : -1, e = (int)(((r & 0xffffffffULL) * (uint64_t)E) >> 32);
            tot++;
            if (!nosel && side * (int)v[j] > b1 + e) { a[j] = 0; continue; }   /* impossible z: never observed */
            kept++; a[j] = -w[e] * side; w2c += w[e] * w[e];
        }
        w2k += w2c;
        for (int t = 0; t < kap; t++) { float *p = Sxf + n - pos[t]; float g = (float)sg[t]; for (int j = 0; j < n; j++) p[j] += g * a[j]; }
        if ((q & 1023) == 1023) for (int i = 0; i < 2 * n; i++) { Sx[i] += Sxf[i]; Sxf[i] = 0; }
    }
    for (int i = 0; i < 2 * n; i++) Sx[i] += Sxf[i];
    for (int k = 0; k < n; k++) S[k] = Sx[k + n] - Sx[k];
    double rho = corr(S, s, n), rhoc = corr(S, s2, n);
    double M = 2.0 * (ldexp(1.0, lg) - b1) - 1, rps = 2.0 * n * E / M;
    printf("RESULT n=%d mode=%s rows=%lld (= 2^%.1f signatures) kept=%.6f rho_true=%.4f rho_unrelated=%.4f noise=%.4f",
           n, nosel ? "nosel" : "edge", tot, log2(tot / rps), (double)kept / tot, rho, rhoc, 1 / sqrt((double)n));
    if (nosel) { printf("\n"); return 0; }

    /* public: per-row noise variance of S_k from the kept weights, EM fit of the scale */
    double vpub = (double)kap / n * w2k / tot, sx2 = vpub / tot, c = 1;
    double *x = malloc(n * sizeof(double));
    for (int k = 0; k < n; k++) x[k] = S[k] / tot;
    for (int it = 0; it < 2000; it++) {
        double nu = 0, de = 0;
        for (int k = 0; k < n; k++) {
            double lw[31], mx = -1e300, z = 0;
            for (int m = -eta; m <= eta; m++) { double mu_ = c * (m < 0 ? -al[-m] : al[m]); lw[m + eta] = -(x[k] - mu_) * (x[k] - mu_) / (2 * sx2); if (lw[m + eta] > mx) mx = lw[m + eta]; }
            for (int m = -eta; m <= eta; m++) { lw[m + eta] = exp(lw[m + eta] - mx); z += lw[m + eta]; }
            for (int m = -eta; m <= eta; m++) { double am = m < 0 ? -al[-m] : al[m], r = lw[m + eta] / z; nu += r * x[k] * am; de += r * am * am; }
        }
        double cn = nu / de;
        if (fabs(cn - c) < 1e-9 * fabs(c)) { c = cn; break; }
        c = cn;
    }
    int wrong = 0;
    for (int k = 0; k < n; k++) {
        double y = fabs(x[k]) / c; int m = 0;
        while (m < eta && y > mid[m]) m++;
        wrong += (x[k] < 0 ? -m : m) != s[k];
    }
    /* scoring (secret): exact mu for this polynomial, measured residual noise */
    int t1 = kap - 1;
    double *D = malloc(sizeof(double) * (size_t)(t1 + 1) * W), *D2 = malloc(sizeof(double) * (size_t)(t1 + 1) * W), *X = malloc(sizeof(double) * W);
    static int Nk[NKEYS][64][16]; static double Mk[NKEYS][64][16];
    for (int m = 0; m <= eta; m++) Nk[0][0][m] = 0;
    for (int k = 0; k < n; k++) Nk[0][0][abs(s[k])]++;
    exact_mu(Nk[0][0], Mk[0][0], D, D2, X);
    double e2 = 0, cx = 0, ax = 0;
    for (int k = 0; k < n; k++) {
        int m = abs(s[k]); double mu_ = s[k] < 0 ? -Mk[0][0][m] : Mk[0][0][m];
        e2 += (x[k] - mu_) * (x[k] - mu_); cx += Mk[0][0][m] * al[m]; ax += al[m] * al[m];
    }
    double vrow = e2 / n * tot;           /* measured per-row noise variance */
    int fplain = 0, fcurve = 0;           /* noiseless rounding errors */
    for (int k = 0; k < n; k++) {
        int m = abs(s[k]), d = 0; double mu_ = s[k] < 0 ? -Mk[0][0][m] : Mk[0][0][m], y = Mk[0][0][m] / (cx / ax);
        fplain += lround(mu_ / slope) != s[k];
        while (d < eta && y > mid[d]) d++;
        fcurve += d != m;
    }
    /* the key: simulated polynomial + l-1 more; then NKEYS-1 further keys (seed-derived stream) */
    seedit(seed ^ 0x6a09e667f3bcc909ULL);
    double proj[NKEYS];
    for (int key = 0; key < NKEYS; key++) {
        for (int i = (key == 0); i < l; i++) {
            for (int m = 0; m <= eta; m++) Nk[key][i][m] = 0;
            for (int k = 0; k < n; k++) Nk[key][i][abs((int)ub(2 * eta + 1) - eta)]++;
            exact_mu(Nk[key][i], Mk[key][i], D, D2, X);
        }
        proj[key] = solve_rows(l, Nk[key], Mk[key], vrow) - log2(rps);
    }
    double tk = proj[0], srt[NKEYS];
    memcpy(srt, proj, sizeof srt); qsort(srt, NKEYS, sizeof(double), cmpd);
    double med = (NKEYS & 1) ? srt[NKEYS / 2] : 0.5 * (srt[NKEYS / 2 - 1] + srt[NKEYS / 2]);
    printf(" plain_floor_wrong=%d/%d curve_floor_wrong=%d/%d scale=%.3f scale_exact=%.3f wrong=%d/%d resid_std=%.3f model_std=%.3f half_gap=%.4f sigma_star=%.4f this_key=2^%.1f key_range=2^%.1f..2^%.1f projected_signatures=2^%.1f\n",
           fplain, n, fcurve, n, c, cx / ax, wrong, n, sqrt(e2 / n) / slope, sqrt(sx2) / slope, hg / slope,
           sqrt(vrow / exp2(med + log2(rps))) / slope, tk, srt[0], srt[NKEYS - 1], med);
    return 0;
}
