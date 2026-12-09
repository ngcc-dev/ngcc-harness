/* kem-39 (WeaverKEM-512): polyvec_basemul_acc_montgomery adds the K = 4
 * degree-2 base products of each NTT slot in int16_t and reduces once, so a
 * coefficient is a sum of eight Montgomery products that can leave int16.
 *
 * Compiled against one WeaverKEM-512 tree and linked with
 * -Wl,--wrap=<namespace>_polyvec_basemul_acc_montgomery, so that the calls in
 * the unmodified indcpa.c pass through a recorder.  The recorder runs the
 * shipped function and an exact copy (int32 sum, residue taken before the
 * shipped barrett_reduce); with WV_EXACT=1 in the environment it returns the
 * exact copy's result instead, and with WV_INJECT=1/2/3 it applies the error
 * of one wrap in key generation, encryption or decryption (see below).
 *
 *   model [full]   exact wrap probabilities from the shipped montgomery_reduce
 *                  and zetas, operands uniform in the honest ranges; "full"
 *                  adds the tails at 16384..28672 for comparison with measure
 *   measure K E [P [S]]  K real keys (from key index S) with E encapsulations/decapsulations each:
 *                  sum statistics, wraps, failures; per-key exact wrap
 *                  probabilities given the key's s_hat and public matrix
 *                  for the first P keys
 *   witness        in-range inputs for which the shipped function returns a
 *                  value that is wrong mod q
 *   deccore SEED   real key; a chosen in-range u_hat that wraps s_hat^T u_hat;
 *                  the shipped decryption steps return a different message,
 *                  the exact copy returns the encoded one
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "reduce.h"
#include "ntt.h"
#include "msgenc.h"
#include "drng.h"

#if WEAVER_N != 512 || WEAVER_K != 4 || WEAVER_Q != 7681
#error "WeaverKEM-512 (WEAVER_MODE=5) expected"
#endif

#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
#define WRAP CAT(__wrap_, polyvec_basemul_acc_montgomery)
#define REAL CAT(__real_, polyvec_basemul_acc_montgomery)
void REAL(poly *r, const polyvec *a, const polyvec *b);
void WRAP(poly *r, const polyvec *a, const polyvec *b);

DRNG_ctx drng_algorithm;
unsigned long long kem_get_pk_len_bytes(void), kem_get_sk_len_bytes(void), kem_get_ct_len_bytes(void),
    kem_get_ss_len_bytes(void);
int kem_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kem_enc(unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *,
            unsigned long long *);
int kem_dec(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *,
            unsigned long long *);

#define N WEAVER_N
#define K WEAVER_K
#define Q WEAVER_Q
#define H ((Q - 1) / 2)
#define LO (-32768)
#define HI 32767
typedef long double ld;

/* ---------------- exact copy and recorder ---------------- */

static void exact_acc(poly *r, const polyvec *a, const polyvec *b, int32_t S[N])
{
    poly t;
    memset(S, 0, sizeof(int32_t) * N);
    for (int k = 0; k < K; k++) {
        poly_basemul_montgomery(&t, &a->vec[k], &b->vec[k]);
        for (int i = 0; i < N; i++) S[i] += t.coeffs[i];
    }
    for (int i = 0; i < N; i++) {
        int32_t s = S[i];
        while (s > HI) s -= Q;
        while (s < LO) s += Q;
        r->coeffs[i] = barrett_reduce((int16_t)s);
    }
}

enum { T_KG, T_AR, T_TR, T_SU, NT };
static const char *tname[NT] = {"keygen A*s", "enc A^T*r", "enc t^T*r", "dec s^T*u"};
#define NTH 4
static const int thr[NTH] = {16384, 20480, 24576, 28672};
typedef struct {
    double n, sum, sq;
    int32_t mn, mx;
    double ge[NTH];
    long wraps;
} st_t;
static st_t st[NT][2]; /* [type][parity] */
static int16_t amin[NT], amax[NT], bmin[NT], bmax[NT];
static int phase, ncall, use_exact, inject, inj_slot;
static polyvec inj_r;
static long reinj;
static long shipped_model_bad, shipped_exact_diff, total_wraps;
static polyvec cap_s, cap_at[K];

void WRAP(poly *r, const polyvec *a, const polyvec *b)
{
    int32_t S[N];
    poly ex;
    exact_acc(&ex, a, b, S);
    REAL(r, a, b);
    int type = -1, c = ncall++;
    if (phase == 1) type = T_KG;
    else if (phase == 2) type = c < K ? T_AR : T_TR;
    else if (phase == 3 && c == 0) type = T_SU;
    if (phase == 2 && c < K) cap_at[c] = *a;
    if (phase == 3 && c == 0) cap_s = *a;
    for (int i = 0; i < N; i++) {
        if (r->coeffs[i] != barrett_reduce((int16_t)S[i])) shipped_model_bad++;
        if (r->coeffs[i] != ex.coeffs[i]) shipped_exact_diff++;
        if (S[i] > HI || S[i] < LO) total_wraps++;
    }
    if (type >= 0) {
        for (int k = 0; k < K; k++)
            for (int i = 0; i < N; i++) {
                int16_t x = a->vec[k].coeffs[i], y = b->vec[k].coeffs[i];
                if (x < amin[type]) amin[type] = x;
                if (x > amax[type]) amax[type] = x;
                if (y < bmin[type]) bmin[type] = y;
                if (y > bmax[type]) bmax[type] = y;
            }
        for (int i = 0; i < N; i++) {
            st_t *p = &st[type][i & 1];
            int32_t s = S[i];
            p->n++; p->sum += s; p->sq += (double)s * s;
            if (s < p->mn) p->mn = s;
            if (s > p->mx) p->mx = s;
            for (int j = 0; j < NTH; j++) if (s >= thr[j] || s <= -thr[j]) p->ge[j]++;
            if (s > HI || s < LO) p->wraps++;
        }
    }
    if (use_exact) *r = ex;
    /* WV_INJECT: apply the error of one int16 wrap (-65536 = -4088 mod q) to
     * one coefficient of the first product of key generation (1), encryption
     * (2) or decryption (3); for (2) the re-encryption in decapsulation repeats
     * it when its coins, hence r_hat, are the same, as a real wrap would */
    int hit = c == 0 && phase == inject;
    if (inject == 2 && phase == 2 && c == 0) inj_r = *b;
    if (inject == 2 && phase == 3 && c == 1 && !memcmp(&inj_r, b, sizeof inj_r)) { hit = 1; reinj++; }
    if (hit) r->coeffs[inj_slot] = barrett_reduce((int16_t)(r->coeffs[inj_slot] - 4088));
}

/* ---------------- exact tail computation ---------------- */

/* a law on integers [lo, hi], p[v - lo] */
typedef struct { int lo, hi; ld *p; } law_t;

static law_t law_new(int lo, int hi)
{
    law_t L = {lo, hi, calloc((size_t)(hi - lo + 1), sizeof(ld))};
    if (!L.p) exit(2);
    return L;
}
static void law_trim(law_t *L)
{
    int a = 0, b = L->hi - L->lo;
    while (a < b && L->p[a] == 0) a++;
    while (b > a && L->p[b] == 0) b--;
    memmove(L->p, L->p + a, sizeof(ld) * (size_t)(b - a + 1));
    L->hi = L->lo + b;
    L->lo += a;
}
static ld law_mean(const law_t *L)
{
    ld m = 0;
    for (int v = L->lo; v <= L->hi; v++) m += L->p[v - L->lo] * v;
    return m;
}
static ld law_var(const law_t *L)
{
    ld m = law_mean(L), s = 0;
    for (int v = L->lo; v <= L->hi; v++) s += L->p[v - L->lo] * (v - m) * (v - m);
    return s;
}

/* P(sum of the n independent laws >= T), by convolving deficits below the
 * maximum, truncated at the largest useful deficit */
static ld tail_up(law_t *const *L, int n, long T)
{
    long top = 0;
    for (int j = 0; j < n; j++) top += L[j]->hi;
    long D = top - T;
    if (D < 0) return 0;
    ld *acc = calloc((size_t)D + 1, sizeof(ld)), *nx = calloc((size_t)D + 1, sizeof(ld));
    if (!acc || !nx) exit(2);
    acc[0] = 1;
    for (int j = 0; j < n; j++) {
        const law_t *P = L[j];
        long w = P->hi - P->lo;
        memset(nx, 0, sizeof(ld) * ((size_t)D + 1));
        for (long x = 0; x <= D; x++) {
            if (acc[x] == 0) continue;
            for (long d = 0; d <= w && x + d <= D; d++) nx[x + d] += acc[x] * P->p[w - d];
        }
        ld *t = acc; acc = nx; nx = t;
    }
    ld s = 0;
    for (long x = 0; x <= D; x++) s += acc[x];
    free(acc); free(nx);
    return s;
}
/* P(sum <= T) */
static ld tail_down(law_t *const *L, int n, long T)
{
    long bot = 0;
    for (int j = 0; j < n; j++) bot += L[j]->lo;
    long D = T - bot;
    if (D < 0) return 0;
    ld *acc = calloc((size_t)D + 1, sizeof(ld)), *nx = calloc((size_t)D + 1, sizeof(ld));
    if (!acc || !nx) exit(2);
    acc[0] = 1;
    for (int j = 0; j < n; j++) {
        const law_t *P = L[j];
        long w = P->hi - P->lo;
        memset(nx, 0, sizeof(ld) * ((size_t)D + 1));
        for (long x = 0; x <= D; x++) {
            if (acc[x] == 0) continue;
            for (long e = 0; e <= w && x + e <= D; e++) nx[x + e] += acc[x] * P->p[e];
        }
        ld *t = acc; acc = nx; nx = t;
    }
    ld s = 0;
    for (long x = 0; x <= D; x++) s += acc[x];
    free(acc); free(nx);
    return s;
}
static ld wrap_prob(law_t *const *L, int n) { return tail_up(L, n, HI + 1) + tail_down(L, n, LO - 1); }

static int16_t mont(int32_t x) { return montgomery_reduce(x); }

/* law of montgomery_reduce(a*b), a in [alo, ahi], b in [blo, bhi], uniform */
static law_t law_prod(int alo, int ahi, int blo, int bhi)
{
    law_t L = law_new(-Q, Q);
    ld w = 1.0L / ((ld)(ahi - alo + 1) * (bhi - blo + 1));
    for (int a = alo; a <= ahi; a++)
        for (int b = blo; b <= bhi; b++) L.p[mont((int32_t)a * b) - L.lo] += w;
    law_trim(&L);
    return L;
}
/* law of montgomery_reduce(x*z), x ~ X */
static law_t law_twist(const law_t *X, int16_t z)
{
    law_t L = law_new(-Q, Q);
    for (int x = X->lo; x <= X->hi; x++) L.p[mont((int32_t)x * z) - L.lo] += X->p[x - X->lo];
    law_trim(&L);
    return L;
}
/* law of montgomery_reduce(s*u) for fixed s, u uniform in [-H, H] */
static law_t law_fixed(int16_t s, int16_t z, int twist)
{
    law_t L = law_new(-Q, Q);
    ld w = 1.0L / (2 * H + 1);
    for (int u = -H; u <= H; u++) {
        int16_t v = mont((int32_t)s * u);
        if (twist) v = mont((int32_t)v * z);
        L.p[v - L.lo] += w;
    }
    law_trim(&L);
    return L;
}
/* basemul slot zeta for coefficient i: pairs (4j, 4j+1) use zetas[128+j], (4j+2, 4j+3) use -zetas[128+j] */
static int16_t slot_zeta(int i) { return (int16_t)((i & 2) ? -zetas[128 + i / 4] : zetas[128 + i / 4]); }

/* exact wrap probability of coefficient i of acc(a_fixed, b uniform):
 * odd i: sum_k mont(a_k[i-1] b_k[i]) + mont(a_k[i] b_k[i-1])
 * even i: sum_k mont(mont(a_k[i+1] b_k[i+1]) zeta) + mont(a_k[i] b_k[i]) */
static ld coeff_prob(const polyvec *a, int i, int *can_up, int *can_down)
{
    law_t L[2 * K];
    law_t *P[2 * K];
    for (int k = 0; k < K; k++) {
        const int16_t *c = a->vec[k].coeffs;
        if (i & 1) {
            L[2 * k] = law_fixed(c[i - 1], 0, 0);
            L[2 * k + 1] = law_fixed(c[i], 0, 0);
        } else {
            L[2 * k] = law_fixed(c[i + 1], slot_zeta(i), 1);
            L[2 * k + 1] = law_fixed(c[i], 0, 0);
        }
    }
    long top = 0, bot = 0;
    for (int j = 0; j < 2 * K; j++) { P[j] = &L[j]; top += L[j].hi; bot += L[j].lo; }
    *can_up = top > HI;
    *can_down = bot < LO;
    ld p = (*can_up || *can_down) ? wrap_prob(P, 2 * K) : 0;
    for (int j = 0; j < 2 * K; j++) free(L[j].p);
    return p;
}
static void key_prob(const polyvec *a, ld *odd, ld *even, int *up, int *down)
{
    *odd = *even = 0; *up = *down = 0;
    for (int i = 0; i < N; i++) {
        int u, d;
        ld p = coeff_prob(a, i, &u, &d);
        if (i & 1) { *odd += p; *up += u; *down += d; }
        else *even += p;
    }
}

/* ---------------- modes ---------------- */

static double lg(ld x) { return x > 0 ? (double)log2l(x) : -INFINITY; }

static int do_model(int full)
{
    law_t Lu = law_prod(0, Q - 1, -H, H);
    law_t Lc = law_prod(-H, H, -H, H);
    printf("MODEL term mont(a*b), a in [0,q), b in [-%d,%d]: support [%d,%d] sd %.1f\n", H, H, Lu.lo, Lu.hi,
           (double)sqrtl(law_var(&Lu)));
    printf("MODEL term mont(a*b), a,b in [-%d,%d]: support [%d,%d]\n", H, H, Lc.lo, Lc.hi);
    law_t *P[2 * K];
    for (int j = 0; j < 2 * K; j++) P[j] = &Lu;
    ld up = tail_up(P, 2 * K, HI + 1), dn = tail_down(P, 2 * K, LO - 1), podd = up + dn;
    printf("MODEL odd coefficient (8 terms): max %d, sd %.1f, P(>32767) %.4Le, P(<-32768) %.4Le, P(wrap) %.4Le = 2^%.2f\n",
           8 * Lu.hi, (double)sqrtl(8 * law_var(&Lu)), up, dn, podd, lg(podd));
    for (int j = 0; full && j < NTH; j++) {
        ld t = tail_up(P, 2 * K, thr[j]) + tail_down(P, 2 * K, -thr[j]);
        printf("MODEL odd P(|S| >= %d) = %.4Le\n", thr[j], t);
    }
    ld peven = 0, pmax = 0;
    int emax = 0, cmax = 0, ewrap = 0;
    double evar = 0;
    for (int i = 0; i < N; i += 2) {
        int16_t z = slot_zeta(i);
        law_t Zu = law_twist(&Lu, z), Zc = law_twist(&Lc, z);
        law_t *E[2 * K];
        for (int k = 0; k < K; k++) { E[2 * k] = &Zu; E[2 * k + 1] = &Lu; }
        ld p = wrap_prob(E, 2 * K);
        peven += p;
        if (p > pmax) pmax = p;
        if (p > 0) ewrap++;
        evar += (double)(4 * (law_var(&Zu) + law_var(&Lu)));
        int m = 4 * (Zu.hi + Lu.hi);
        if (m > emax) emax = m;
        int mc = 4 * ((Zc.hi > -Zc.lo ? Zc.hi : -Zc.lo) + (Lc.hi > -Lc.lo ? Lc.hi : -Lc.lo));
        if (mc > cmax) cmax = mc;
        free(Zu.p); free(Zc.p);
    }
    int omc = 8 * (Lc.hi > -Lc.lo ? Lc.hi : -Lc.lo);
    printf("MODEL even coefficients (4 twisted + 4 plain terms): max %d, rms sd %.1f, %d of 256 can wrap, sum P(wrap) %.4Le = 2^%.2f, largest %.4Le\n",
           emax, sqrt(evar / 256), ewrap, peven, lg(peven), pmax);
    ld call = 256 * podd + peven;
    printf("MODEL per call (256 odd + 256 even): %.4Le = 2^%.2f; odd only %.4Le = 2^%.2f\n", call, lg(call),
           256 * podd, lg(256 * podd));
    printf("MODEL per key generation (4 calls A*s) and per encapsulation (4 calls A^T*r): %.4Le = 2^%.2f\n",
           4 * call, lg(4 * call));
    printf("MODEL per honest decapsulation (1 call s^T*u, averaged over keys): %.4Le = 2^%.2f\n", call, lg(call));
    printf("MODEL t^T*r (both centred): largest possible |sum| odd %d, even %d (int16 limit 32767)\n", omc, cmax);
    printf("MODEL_SUMMARY podd=%.4Le call=%.4Le tr_max=%d\n", podd, call, omc > cmax ? omc : cmax);
    return 0;
}

static void seed_drng(const char *tag, unsigned long a, unsigned long b)
{
    unsigned char s[48] = {0};
    memcpy(s, tag, strlen(tag) < 32 ? strlen(tag) : 32);
    for (int j = 0; j < 8; j++) { s[32 + j] = (unsigned char)(a >> (8 * j)); s[40 + j] = (unsigned char)(b >> (8 * j)); }
    init_random_number(&drng_algorithm, s, 48);
}

static int do_measure(int nkeys, int nenc, int perkey, int start)
{
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes(), CT = kem_get_ct_len_bytes(),
                       SS = kem_get_ss_len_bytes(), l1, l2;
    unsigned char *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), *ss = malloc(SS), *s2 = malloc(SS);
    long fails = 0, rcbad = 0, trials = 0;
    unsigned long hash = 1469598103934665603UL;
    for (int t = 0; t < NT; t++) {
        amin[t] = bmin[t] = INT16_MAX; amax[t] = bmax[t] = INT16_MIN;
        for (int p = 0; p < 2; p++) { st[t][p].mn = INT32_MAX; st[t][p].mx = INT32_MIN; }
    }
    ld dsum = 0, dmin = 1, dmax = 0, esum = 0;
    int upmin = N, upmax = 0, dnmin = N, dnmax = 0;
    double upsum = 0, dnsum = 0;
    for (int key = start; key < start + nkeys; key++) {
        seed_drng("kem-39 acc keygen", (unsigned long)key, 0);
        inj_slot = (int)((hash >> 7) % N);
        phase = 1; ncall = 0;
        rcbad += kem_keygen(pk, &l1, sk, &l2) != 0;
        for (int e = 0; e < nenc; e++) {
            seed_drng("kem-39 acc encaps", (unsigned long)key, (unsigned long)e);
            if (inject != 1) inj_slot = (int)((hash >> 7) % N);
            phase = 2; ncall = 0;
            rcbad += kem_enc(pk, PK, ss, &l1, ct, &l2) != 0;
            phase = 3; ncall = 0;
            rcbad += kem_dec(sk, SK, ct, CT, s2, &l1) != 0;
            phase = 0;
            fails += memcmp(ss, s2, SS) != 0;
            trials++;
            for (unsigned long long j = 0; j < CT; j++) hash = (hash ^ ct[j]) * 1099511628211UL;
            for (unsigned long long j = 0; j < SS; j++) hash = (hash ^ s2[j]) * 1099511628211UL;
        }
        if (key < start + perkey) {
            ld od, ev, ao, ae;
            int up, dn, u2, d2;
            key_prob(&cap_s, &od, &ev, &up, &dn);
            key_prob(&cap_at[0], &ao, &ae, &u2, &d2);
            ld pe = ao + ae;
            for (int r = 1; r < K; r++) { key_prob(&cap_at[r], &ao, &ae, &u2, &d2); pe += ao + ae; }
            ld pd = od + ev;
            printf("KEY %d: dec P(wrap | s_hat) %.4Le = 2^%.2f (odd %.3Le, even %.3Le); odd coefficients that can wrap up %d, down %d of 256; enc P(wrap | A) %.4Le = 2^%.2f\n",
                   key, pd, lg(pd), od, ev, up, dn, pe, lg(pe));
            fflush(stdout);
            dsum += pd; esum += pe;
            if (pd < dmin) dmin = pd;
            if (pd > dmax) dmax = pd;
            upsum += up; dnsum += dn;
            if (up < upmin) upmin = up;
            if (up > upmax) upmax = up;
            if (dn < dnmin) dnmin = dn;
            if (dn > dnmax) dnmax = dn;
        }
    }
    for (int t = 0; t < NT; t++) {
        printf("OPERANDS %-12s a in [%d,%d], b in [%d,%d]\n", tname[t], amin[t], amax[t], bmin[t], bmax[t]);
        for (int p = 1; p >= 0; p--) {
            st_t *s = &st[t][p];
            if (s->n == 0) continue;
            double m = s->sum / s->n, sd = sqrt(s->sq / s->n - m * m);
            printf("SUMS %-12s %s n=%.0f mean %.1f sd %.1f min %d max %d", tname[t], p ? "odd " : "even", s->n, m, sd,
                   s->mn, s->mx);
            for (int j = 0; j < NTH; j++) printf(" P(|S|>=%d)=%.3e", thr[j], s->ge[j] / s->n);
            printf(" wraps=%ld\n", s->wraps);
        }
    }
    if (perkey > 0) {
        int nk = perkey < nkeys ? perkey : nkeys;
        printf("PERKEY %d keys: dec P(wrap | key) mean %.4Le min %.4Le max %.4Le (2^%.2f .. 2^%.2f); enc P(wrap | A) mean %.4Le; odd coefficients that can wrap: up %.1f (%d-%d), down %.1f (%d-%d) of 256\n",
               nk, dsum / nk, dmin, dmax, lg(dmin), lg(dmax), esum / nk, upsum / nk, upmin, upmax, dnsum / nk, dnmin,
               dnmax);
    }
    printf("RESULT keys=%d trials=%ld failures=%ld bad_rc=%ld wraps=%ld shipped_vs_model=%ld shipped_vs_exact=%ld out=%016lx%s\n",
           nkeys, trials, fails, rcbad, total_wraps, shipped_model_bad, shipped_exact_diff, hash,
           inject == 2 ? (reinj ? " reencryption_repeated" : " decryption_never_recovered_m") : "");
    return 0;
}

static int do_witness(void)
{
    int best = 0, ba = 0, bb = 0;
    for (int a = 0; a < Q; a++)
        for (int b = -H; b <= H; b++) {
            int v = mont((int32_t)a * b);
            if (v > best) { best = v; ba = a; bb = b; }
        }
    static polyvec A, B;
    poly r, ex;
    int32_t S[N];
    for (int k = 0; k < K; k++) {
        A.vec[k].coeffs[0] = A.vec[k].coeffs[1] = (int16_t)ba;
        B.vec[k].coeffs[0] = B.vec[k].coeffs[1] = (int16_t)bb;
    }
    REAL(&r, &A, &B);
    exact_acc(&ex, &A, &B, S);
    int sm = ((r.coeffs[1] % Q) + Q) % Q, em = ((ex.coeffs[1] % Q) + Q) % Q, xm = (int)(((S[1] % Q) + Q) % Q);
    printf("WITNESS max mont(a*b) = %d at a=%d b=%d; coefficient 1 = sum of 8 such terms = %d; shipped %d (%d mod q), exact %d (%d mod q, sum mod q %d)\n",
           best, ba, bb, S[1], r.coeffs[1], sm, ex.coeffs[1], em, xm);
    printf("WITNESS_RESULT wrong=%d\n", sm != xm && em == xm);
    return 0;
}

static int do_deccore(unsigned long seed)
{
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes(), CT = kem_get_ct_len_bytes(),
                       SS = kem_get_ss_len_bytes(), l1, l2;
    unsigned char *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), *ss = malloc(SS), *s2 = malloc(SS);
    seed_drng("kem-39 acc keygen", seed, 0);
    phase = 0;
    kem_keygen(pk, &l1, sk, &l2);
    seed_drng("kem-39 acc encaps", seed, 0);
    kem_enc(pk, PK, ss, &l1, ct, &l2);
    phase = 3; ncall = 0;
    kem_dec(sk, SK, ct, CT, s2, &l1); /* captures the unpacked s_hat */
    phase = 0;
    const polyvec *s = &cap_s;
    /* odd coefficient with the largest sum of per-term maxima over u */
    int bi = -1, bu[2 * K] = {0};
    long btop = 0;
    for (int i = 1; i < N; i += 2) {
        long top = 0;
        int us[2 * K];
        for (int k = 0; k < K; k++)
            for (int h = 0; h < 2; h++) {
                int16_t c = s->vec[k].coeffs[h ? i : i - 1];
                int m = INT32_MIN, mu = 0;
                for (int u = -H; u <= H; u++) {
                    int v = mont((int32_t)c * u);
                    if (v > m) { m = v; mu = u; }
                }
                top += m;
                us[2 * k + h] = mu;
            }
        if (top > btop) { btop = top; bi = i; memcpy(bu, us, sizeof us); }
    }
    static polyvec u;
    unsigned long z = seed * 0x9e3779b97f4a7c15UL + 1;
    for (int k = 0; k < K; k++)
        for (int i = 0; i < N; i++) {
            z ^= z << 13; z ^= z >> 7; z ^= z << 17;
            u.vec[k].coeffs[i] = (int16_t)((long)(z % Q) - H);
        }
    for (int k = 0; k < K; k++) {
        u.vec[k].coeffs[bi] = (int16_t)bu[2 * k];      /* pairs with s[bi-1] */
        u.vec[k].coeffs[bi - 1] = (int16_t)bu[2 * k + 1]; /* pairs with s[bi] */
    }
    uint8_t m[WEAVER_INDCPA_MSGBYTES], m1[WEAVER_INDCPA_MSGBYTES], m2[WEAVER_INDCPA_MSGBYTES];
    for (int j = 0; j < WEAVER_INDCPA_MSGBYTES; j++) { z ^= z << 13; z ^= z >> 7; z ^= z << 17; m[j] = (uint8_t)z; }
    poly ex, sh, v, enc, mp;
    int32_t S[N];
    exact_acc(&ex, s, &u, S);
    REAL(&sh, s, &u);
    int nd = 0;
    for (int i = 0; i < N; i++) nd += ex.coeffs[i] != sh.coeffs[i];
    /* v = invntt(exact s^T u) + Encode(m): the exact decryption steps return m with no noise */
    v = ex;
    poly_invntt_tomont(&v);
    poly_frommsg(&enc, m);
    poly_add(&v, &v, &enc);
    poly_reduce(&v);
    /* indcpa_dec after polyvec_ntt(&b): basemul_acc, invntt, sub, reduce, tomsg */
    mp = sh; poly_invntt_tomont(&mp); poly_sub(&mp, &v, &mp); poly_reduce(&mp); poly_tomsg(m1, &mp);
    mp = ex; poly_invntt_tomont(&mp); poly_sub(&mp, &v, &mp); poly_reduce(&mp); poly_tomsg(m2, &mp);
    int bits = 0;
    for (int j = 0; j < WEAVER_INDCPA_MSGBYTES; j++) bits += __builtin_popcount((unsigned)(m[j] ^ m1[j]));
    printf("DECCORE key %lu: odd coefficient %d, sum of per-term maxima %ld, chosen sum %d, shipped differs from exact in %d of %d NTT coefficients; shipped message differs in %d of %d bits; exact message %s\n",
           seed, bi, btop, S[bi], nd, N, bits, 8 * WEAVER_INDCPA_MSGBYTES, memcmp(m, m2, sizeof m) ? "WRONG" : "correct");
    printf("DECCORE_RESULT wrap=%d shipped_wrong=%d exact_ok=%d\n", S[bi] > HI, memcmp(m, m1, sizeof m) != 0,
           memcmp(m, m2, sizeof m) == 0);
    return 0;
}

int main(int argc, char **argv)
{
    const char *e = getenv("WV_EXACT");
    use_exact = e && *e == '1';
    e = getenv("WV_INJECT");
    inject = e ? atoi(e) : 0;
    if (argc >= 2 && !strcmp(argv[1], "model")) return do_model(argc >= 3 && !strcmp(argv[2], "full"));
    if (argc >= 4 && !strcmp(argv[1], "measure"))
        return do_measure(atoi(argv[2]), atoi(argv[3]), argc >= 5 ? atoi(argv[4]) : 0, argc >= 6 ? atoi(argv[5]) : 0);
    if (argc >= 2 && !strcmp(argv[1], "witness")) return do_witness();
    if (argc >= 3 && !strcmp(argv[1], "deccore")) return do_deccore(strtoul(argv[2], 0, 10));
    fprintf(stderr, "usage: %s model [full] | measure KEYS ENCS [PERKEY [START]] | witness | deccore SEED\n", argv[0]);
    return 2;
}
