/*
 * hash-07: one round of Dragon-p has linear approximations with correlation
 * exactly 1, against Table 8's certified one-round bound |C| <= 2^-1
 * (Section 4.2.3, physical p. 25).
 *
 * Own model of Dragon-p from Section 2.4 (physical pp. 6-7): state S[x][y],
 * R_i = phi o iota_i, phi = Col o Diag, Update(a,b,c,d,e) with
 * (ra,rb,rc,rd,re) = (1,10,24,33,49). Lane index l = x + 5y (Section 2.5.2).
 *
 * 1. The own 16-round model must equal the unmodified reference permutation()
 *    (linked from the Dragon-512 reference CryptHash_AlgorithmInstance.c).
 * 2. Exact proof: a given output mask beta is propagated backwards through the
 *    round as a linear mask. XOR and rotation are linear. At each modular
 *    addition z = x + y the mask on z must be 0 or exactly bit 0, where
 *    z_0 = x_0 ^ y_0 holds for every input (no carry enters bit 0, a Wallen
 *    weight-0 transition); otherwise the propagation stops. If it completes,
 *    <alpha, S> ^ <beta, R_0(S)> is a constant for every state S.
 * 3. Count: every output mask beta for which <beta, R(S)> is affine in S
 *    annihilates every second derivative D_u D_v R(x). The GF(2) kernel of
 *    K random second derivatives contains all such masks; each kernel basis
 *    vector is then proved exact with step 2, so the kernel is the full set.
 * 4. Sampled checks with the own model: the masks of step 2 (control: the
 *    same masks over two rounds), the printed one-round linear trail of
 *    Table 19, the one-round differential of Table 17 (layout control), and
 *    the two round transitions of Table 18.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

typedef uint64_t u64;
void permutation(u64 S[5][5]);              /* unmodified reference, 16 rounds */

static const u64 RC[16] = {0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78,
                           0x87, 0x96, 0xA5, 0xB4, 0xC3, 0xD2, 0xE1, 0xF0};
static const int RA = 1, RB = 10, RCr = 24, RD = 33, RE = 49;
static u64 rotl(u64 x, int r) { return (x << r) | (x >> (64 - r)); }
static u64 rotr(u64 x, int r) { return (x >> r) | (x << (64 - r)); }

static void update(u64 *a, u64 *b, u64 *c, u64 *d, u64 *e)
{
    *b += *e; *d = rotl(*d, RD) ^ *b;
    *a += *d; *c = rotl(*c, RCr) ^ *a;
    *e += *c; *b = rotl(*b, RB) ^ *e;
    *d += *b; *a = rotl(*a, RA) ^ *d;
    *c += *a; *e = rotl(*e, RE) ^ *c;
}
/* word j of Diag_k = S[j][(k + j) % 5]; word j of Col_x = S[x][j] */
static u64 *wd(u64 S[5][5], int col, int k, int j) { return col ? &S[k][j] : &S[j][(k + j) % 5]; }
static void round_own(u64 S[5][5], int i)
{
    S[0][0] ^= RC[i];
    for (int col = 0; col < 2; col++)
        for (int k = 0; k < 5; k++)
            update(wd(S, col, k, 0), wd(S, col, k, 1), wd(S, col, k, 2), wd(S, col, k, 3), wd(S, col, k, 4));
}
static void perm_own(u64 S[5][5], int R) { for (int i = 0; i < R; i++) round_own(S, i); }

/* ---- exact backward propagation of a linear mask through round 0 ---- */
/* Update forward, step s = 0..4: (sum, other, rot, r) with
 *   sum += other;  rot = rotl(rot, r) ^ sum
 * a=0 b=1 c=2 d=3 e=4: (b,e,d,33) (a,d,c,24) (e,c,b,10) (d,b,a,1) (c,a,e,49) */
static const int STEP[5][3] = {{1, 4, 3}, {0, 3, 2}, {4, 2, 1}, {3, 1, 0}, {2, 0, 4}};
static const int STEPR[5] = {33, 24, 10, 1, 49};
static int nadd_active, add_ok;
static char addlog[64][80];
/* masks m[0..4] on the Update outputs -> masks on its inputs; returns 0 if a
 * masked addition has a sum mask other than 0 or 1 */
static int update_back(u64 *m[5], int col, int k)
{
    for (int s = 4; s >= 0; s--) {
        int sm = STEP[s][0], ot = STEP[s][1], ro = STEP[s][2], r = STEPR[s];
        /* undo rot = rotl(rot, r) ^ sum: mask on new rot goes to old rot (rotated back) and to sum */
        u64 mr = *m[ro];
        *m[sm] ^= mr;
        *m[ro] = rotr(mr, r);
        /* undo sum += other: z = x + y with mask *m[sm] on z */
        u64 mz = *m[sm];
        if (mz == 0) continue;
        if (mz != 1) return 0;
        *m[ot] ^= 1;                    /* z_0 = x_0 ^ y_0: mask 1 on both operands */
        if (nadd_active < 64)
            snprintf(addlog[nadd_active], sizeof addlog[0], "%s_%d step %d: sum mask 0x1",
                     col ? "Col" : "Diag", k, s);
        nadd_active++;
    }
    return 1;
}
/* beta (lane-indexed) -> alpha; returns 1 and the constant sign if exact */
static int back_round0(const u64 beta[25], u64 alpha[25], int *sign)
{
    u64 M[5][5];
    for (int l = 0; l < 25; l++) M[l % 5][l / 5] = beta[l];
    nadd_active = 0;
    for (int col = 1; col >= 0; col--)
        for (int k = 4; k >= 0; k--) {
            u64 *m[5];
            for (int j = 0; j < 5; j++) m[j] = wd(M, col, k, j);
            if (!update_back(m, col, k)) return 0;
        }
    for (int l = 0; l < 25; l++) alpha[l] = M[l % 5][l / 5];
    *sign = __builtin_parityll(alpha[0] & RC[0]);   /* iota_0 adds RC_0 into lane 0 */
    return 1;
}

/* ---- helpers ---- */
static u64 sm_;
static u64 rnd(void)
{
    u64 z = (sm_ += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL; z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
static void F(int R, const u64 in[25], u64 out[25])
{
    u64 S[5][5];
    for (int l = 0; l < 25; l++) S[l % 5][l / 5] = in[l];
    perm_own(S, R);
    for (int l = 0; l < 25; l++) out[l] = S[l % 5][l / 5];
}
static int dot(const u64 a[25], const u64 b[25])
{
    u64 t = 0;
    for (int l = 0; l < 25; l++) t ^= a[l] & b[l];
    return __builtin_parityll(t);
}
static void pmask(const char *tag, const u64 m[25])
{
    printf("    %s:", tag);
    for (int l = 0; l < 25; l++) if (m[l]) printf(" l%d=0x%llx", l, (unsigned long long)m[l]);
    printf("\n");
}
static double corr(int R, const u64 a[25], const u64 b[25], long N, u64 seed)
{
    u64 x[25], y[25];
    long agree = 0;
    sm_ = seed;
    for (long n = 0; n < N; n++) {
        for (int l = 0; l < 25; l++) x[l] = rnd();
        F(R, x, y);
        agree += dot(x, a) == dot(y, b);
    }
    return (2.0 * agree - N) / N;
}
static long dcount(const u64 din[25], const u64 dout[25], long N, u64 seed)
{
    u64 x[25], x2[25], y[25], y2[25];
    long hit = 0;
    sm_ = seed;
    for (long n = 0; n < N; n++) {
        for (int l = 0; l < 25; l++) { x[l] = rnd(); x2[l] = x[l] ^ din[l]; }
        F(1, x, y); F(1, x2, y2);
        int ok = 1;
        for (int l = 0; l < 25; l++) if ((y[l] ^ y2[l]) != dout[l]) { ok = 0; break; }
        hit += ok;
    }
    return hit;
}

/* kernel of K random second derivatives of R rounds; returns its dimension */
#define NB 1600
static int kernel(int R, int K, u64 seed, u64 (*basis)[25], int maxb)
{
    u64 (*M)[25] = calloc((size_t)K, sizeof *M);
    int *piv = malloc(NB * sizeof *piv), r = 0, nb = 0;
    if (!M || !piv) { perror("alloc"); exit(2); }
    sm_ = seed;
    for (int k = 0; k < K; k++) {
        u64 x[25], u[25], v[25], t[25], y[25];
        for (int l = 0; l < 25; l++) { x[l] = rnd(); u[l] = rnd(); v[l] = rnd(); }
        for (int s = 0; s < 4; s++) {
            for (int l = 0; l < 25; l++) t[l] = x[l] ^ ((s & 1) ? u[l] : 0) ^ ((s & 2) ? v[l] : 0);
            F(R, t, y);
            for (int l = 0; l < 25; l++) M[k][l] ^= y[l];
        }
    }
    for (int c = 0; c < NB; c++) piv[c] = -1;
    for (int c = 0; c < NB && r < K; c++) {
        int w = c / 64, b = c % 64, p = -1;
        for (int i = r; i < K; i++) if ((M[i][w] >> b) & 1) { p = i; break; }
        if (p < 0) continue;
        if (p != r) { u64 t[25]; memcpy(t, M[p], sizeof t); memcpy(M[p], M[r], sizeof t); memcpy(M[r], t, sizeof t); }
        for (int i = 0; i < K; i++)
            if (i != r && ((M[i][w] >> b) & 1)) for (int q = 0; q < 25; q++) M[i][q] ^= M[r][q];
        piv[c] = r++;
    }
    for (int f = 0; f < NB && nb < maxb; f++) {
        if (piv[f] >= 0) continue;
        memset(basis[nb], 0, sizeof basis[nb]);
        basis[nb][f / 64] |= 1ULL << (f % 64);
        for (int c = 0; c < NB; c++)
            if (piv[c] >= 0 && ((M[piv[c]][f / 64] >> (f % 64)) & 1)) basis[nb][c / 64] |= 1ULL << (c % 64);
        nb++;
    }
    free(M); free(piv);
    printf("  R=%d: %d random second derivatives have rank %d; kernel dimension %d\n", R, K, r, NB - r);
    return NB - r;
}

#define SET(m, x, y, v) ((m)[(x) + 5 * (y)] = (v))

int main(int argc, char **argv)
{
    int quick = argc > 1 && !strcmp(argv[1], "quick");
    int fail = 0;

    /* 1. own model == reference permutation (16 rounds) */
    int eq = 0;
    sm_ = 77;
    for (int t = 0; t < 1000; t++) {
        u64 S[5][5], T[5][5];
        for (int x = 0; x < 5; x++) for (int y = 0; y < 5; y++) S[x][y] = rnd();
        memcpy(T, S, sizeof T);
        perm_own(S, 16); permutation(T);
        eq += !memcmp(S, T, sizeof S);
    }
    printf("[1] own Dragon-p model (Section 2.4) == reference permutation(), 16 rounds: %d/1000 random states\n", eq);
    if (eq != 1000) { printf("NOT CONFIRMED: own model differs from the reference\n"); return 1; }

    /* 2. exact proof for the reported output mask */
    u64 beta[25] = {0}, alpha[25], want[25] = {0};
    beta[0] = 1; beta[2] = 1; beta[7] = 0x400; beta[10] = 0x2000000000001ULL; beta[12] = 0x802000000000001ULL;
    beta[20] = 0x2000000000000ULL; beta[22] = 0x802000000000000ULL;
    want[1] = 1; want[7] = 0x10000000000ULL; want[13] = 0x80000000ULL; want[19] = 1; want[20] = 1;
    int sign;
    printf("[2] exact backward propagation of the output mask through R_0 = phi o iota_0\n");
    pmask("beta (output)", beta);
    if (!back_round0(beta, alpha, &sign)) { printf("NOT CONFIRMED: a masked addition has a sum mask other than 0x1\n"); return 1; }
    for (int i = 0; i < nadd_active && i < 64; i++) printf("      addition %d: %s\n", i + 1, addlog[i]);
    pmask("alpha (input) ", alpha);
    printf("    %d of 50 additions carry the mask, each only in bit 0 of the sum and both operands:\n"
           "    <alpha,S> ^ <beta,R_0(S)> = %d for every S, so |C| = 1 (alpha as reported: %s)\n",
           nadd_active, sign, memcmp(alpha, want, sizeof want) ? "no" : "yes");
    if (memcmp(alpha, want, sizeof want)) fail = 1;

    /* 3. all correlation +-1 output masks of one and two rounds */
    printf("[3] all output masks beta != 0 with <beta, R(S)> affine in S\n");
    static u64 B[NB][25];
    int dim1 = kernel(1, 1800, 1001, B, NB), proved = 0;
    for (int m = 1; dim1 <= 6 && m < (1 << dim1); m++) {
        u64 be[25] = {0}, al[25]; int sg;
        for (int i = 0; i < dim1; i++) if ((m >> i) & 1) for (int l = 0; l < 25; l++) be[l] ^= B[i][l];
        if (back_round0(be, al, &sg)) {
            proved++;
            printf("   approximation %d: exact (proved by step 2), %d masked additions, constant %d\n", m, nadd_active, sg);
            pmask("alpha", al); pmask("beta ", be);
        } else printf("   approximation %d: NOT exact\n", m);
    }
    printf("   one round: %d nonzero output masks, all proved exact -> exactly %d correlation +-1 approximations\n",
           (1 << dim1) - 1, proved);
    if (dim1 > 6 || proved != (1 << dim1) - 1 || proved < 1) fail = 1;
    int dim2 = kernel(2, 1800, 1002, B, NB);
    printf("   two rounds: %s\n", dim2 == 0 ? "none" : "some (check)");

    /* 4. sampled checks (own model) */
    long N = quick ? 1L << 18 : 1L << 22;
    printf("[4] sampled correlations and probabilities, own model, N = 2^%d\n", quick ? 18 : 22);
    double c1 = corr(1, want, beta, N, 1), c2 = corr(2, want, beta, N, 2);
    printf("    reported masks: 1 round C = %+.6f; same masks over 2 rounds C = %+.6f (1 sd = %.6f)\n", c1, c2, 1 / sqrt((double)N));
    if (c1 != 1.0) fail = 1;
    /* Appendix A layout: columns x = 0..4, rows y = 4..0 */
    u64 g0[25] = {0}, g1[25] = {0};
    SET(g0, 1, 4, 0x1); SET(g0, 0, 3, 0x80000000ULL); SET(g0, 4, 2, 0x10000000000ULL); SET(g0, 3, 1, 0x1); SET(g0, 2, 0, 0x1);
    SET(g1, 2, 3, 0x3); SET(g1, 4, 3, 0x2000000); SET(g1, 4, 2, 0x1800000); SET(g1, 2, 1, 0x1); SET(g1, 2, 0, 0x2); SET(g1, 4, 0, 0x3000000);
    double c19 = corr(1, g0, g1, N, 3);
    printf("    Table 19 one-round linear trail (printed |C| = 2^-1): C = %+.6f\n", c19);
    u64 d0[25] = {0}, d1[25] = {0};
    SET(d0, 4, 4, 0x8000000000000000ULL); SET(d0, 2, 2, 0x000000C000000000ULL); SET(d0, 1, 1, 0x8000000000000000ULL); SET(d0, 0, 0, 0x4000000000000000ULL);
    SET(d1, 0, 4, 0x0001000000000001ULL); SET(d1, 0, 3, 0x8000000000000000ULL); SET(d1, 0, 2, 0x1); SET(d1, 0, 1, 0x8000000000000000ULL); SET(d1, 0, 0, 0x8000000000000001ULL);
    long h17 = dcount(d0, d1, N, 4);
    printf("    Table 17 one-round differential (printed 2^-2): %ld/%ld = 2^%.3f (layout control)\n", h17, N, log2((double)h17 / N));
    if (!quick) {
        u64 e0[25] = {0}, e1[25] = {0}, e2[25] = {0};
        SET(e0, 1, 4, 0x4000000000000000ULL); SET(e0, 2, 4, 0x0000000000104020ULL); SET(e0, 4, 4, 0x0020004020000000ULL);
        SET(e0, 0, 3, 0x0000000030000000ULL); SET(e0, 1, 3, 0x0000020800000000ULL); SET(e0, 3, 3, 0x0000000000000C00ULL); SET(e0, 4, 3, 0x0000000040100000ULL);
        SET(e0, 0, 2, 0x0000200000000000ULL); SET(e0, 2, 2, 0x0000000000004030ULL); SET(e0, 4, 2, 0x0000003000000000ULL);
        SET(e0, 1, 1, 0x0020084020000000ULL); SET(e0, 2, 1, 0x0020000000000000ULL); SET(e0, 3, 1, 0xC000000000000000ULL); SET(e0, 4, 1, 0x0000000000104410ULL);
        SET(e0, 0, 0, 0x0000000010000000ULL); SET(e0, 1, 0, 0x8000000000000000ULL); SET(e0, 2, 0, 0xF000000000000000ULL);
        SET(e1, 0, 3, 0x0000000040000000ULL); SET(e1, 2, 0, 0x8000000000000000ULL);
        SET(e2, 0, 4, 0x0000000100020000ULL); SET(e2, 1, 4, 0x0000000000000201ULL); SET(e2, 2, 4, 0x0001000000000001ULL); SET(e2, 4, 4, 0x0000000000000100ULL);
        SET(e2, 1, 3, 0x8000000000000200ULL); SET(e2, 2, 3, 0x8000000000000000ULL); SET(e2, 4, 3, 0x0000000000800000ULL);
        SET(e2, 0, 2, 0x0000000100000000ULL); SET(e2, 1, 2, 0x0000000000000201ULL); SET(e2, 2, 2, 0x0000000000000001ULL);
        SET(e2, 0, 1, 0x0000000100000000ULL); SET(e2, 1, 1, 0x0000000000000200ULL); SET(e2, 2, 1, 0x8000000000000000ULL); SET(e2, 4, 1, 0x0000000000800000ULL);
        SET(e2, 0, 0, 0x0000000200000000ULL); SET(e2, 1, 0, 0x8000000000000201ULL); SET(e2, 2, 0, 0x8000000000000001ULL); SET(e2, 4, 0, 0x0000000000800000ULL);
        long N26 = 1L << 26;
        printf("    Table 18 two-round differential (printed 2^-45), each round transition, 2^26 samples:"
               " dS(0)->dS(1) %ld, dS(1)->dS(2) %ld\n", dcount(e0, e1, N26, 5), dcount(e1, e2, N26, 6));
    }
    return fail;
}
