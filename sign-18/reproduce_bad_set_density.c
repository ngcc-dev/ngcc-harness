/* sign-18: density of uniform signature vectors outside GoodSig (eq. 107, Assumption 9), which
 * Theorem 14 charges once per signing query as Qs * B_bad.
 *
 * sigma is in GoodSig iff every zone matrix A_j(X_j), read from Y = Pi_pub^-1(sigma), has full row rank
 * M_j. Pi_pub is a bijection, so uniform sigma is uniform Y. The candidate's build_zone_system (included
 * from origami_ref.c, where it is static) builds each A_j; the rank is computed with an independent
 * GF(16) elimination (x^4 + x + 1, the field of origami_gf.h) and cross-checked against the candidate's
 * solve_rect_random. Control: the Y of honest signatures from the same key are all in GoodSig.
 * Usage: reproduce_bad_set_density <samples>. Exit 0 if the lower 99% bound on B_bad exceeds 0.1, so that
 * Qs * B_bad > 1 at Qs = 10, and both controls hold. */
#include <stdio.h>
#include <math.h>
#include "origami_ref.c"
#include "drng.h"
DRNG_ctx drng_algorithm;

static uint64_t st = 0x0123456789abcdefULL;
static uint64_t sm64(void) {
    uint64_t z = (st += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL; z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static unsigned gmul(unsigned a, unsigned b) {
    unsigned r = 0;
    for (int i = 0; i < 4; i++) if (b >> i & 1) r ^= a << i;
    for (int i = 7; i >= 4; i--) if (r >> i & 1) r ^= 0x13u << (i - 4);
    return r & 15;
}
static unsigned ginv(unsigned a) { for (unsigned x = 1; x < 16; x++) if (gmul(a, x) == 1) return x; return 0; }
static int rank16(const gf_t *A, int rows, int cols) {
    static unsigned M[ORIGAMI_MAX_FLAT_M][ORIGAMI_MAX_FLAT_O];
    int rk = 0;
    for (int r = 0; r < rows; r++) for (int c = 0; c < cols; c++) M[r][c] = A[r * cols + c];
    for (int c = 0; c < cols && rk < rows; c++) {
        int p = -1;
        for (int r = rk; r < rows; r++) if (M[r][c]) { p = r; break; }
        if (p < 0) continue;
        for (int k = 0; k < cols; k++) { unsigned t = M[p][k]; M[p][k] = M[rk][k]; M[rk][k] = t; }
        unsigned iv = ginv(M[rk][c]);
        for (int k = 0; k < cols; k++) M[rk][k] = gmul(M[rk][k], iv);
        for (int r = 0; r < rows; r++) if (r != rk && M[r][c]) {
            unsigned f = M[r][c];
            for (int k = 0; k < cols; k++) M[r][k] ^= gmul(f, M[rk][k]);
        }
        rk++;
    }
    return rk;
}
static gf_t D[ORIGAMI_MAX_FLAT_M], A[ORIGAMI_MAX_FLAT_M * ORIGAMI_MAX_FLAT_O], rhs[ORIGAMI_MAX_FLAT_M], W[ORIGAMI_MAX_FLAT_O];
/* number of zones whose matrix is rank deficient for secret-ordered Y; counts own/candidate disagreements */
static int deficient_zones(const ph_expanded_SK *skx, const gf_t *y, long *zbad, long *disagree) {
    uint8_t dg[BYTES_DIGEST] = {0}, salt[BYTES_SALT] = {0};
    int bad = 0;
    for (int z = 0; z < ORIGAMI_TOTAL_ZONES; z++) {
        int known[ORIGAMI_MAX_KNOWN], wv[ORIGAMI_MAX_FLAT_O], uv[ORIGAMI_MAX_FLAT_O], kl;
        build_zone_lists(skx, z, known, &kl, wv, uv);
        build_zone_system(D, A, y, skx, z, known, kl, wv, uv);
        int def = rank16(A, g_zones[z].flat_m, g_zones[z].b) < g_zones[z].flat_m;
        memset(rhs, 0, sizeof rhs);
        int cand = solve_rect_random(W, A, rhs, g_zones[z].flat_m, g_zones[z].b, skx->sk_seed, SEED_LENGTH_PRIVATE,
                                     z, 0, dg, BYTES_DIGEST, salt) != 0;
        *disagree += cand != def;
        if (def) { bad++; if (zbad) zbad[z]++; }
    }
    return bad;
}
int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 1000, honest = 0, honest_bad = 0;
    uint8_t sk[SEED_LENGTH_PRIVATE], sig[BYTES_SIGNATURE], dg[BYTES_DIGEST], salt[BYTES_SALT];
    static ph_expanded_SK skx;
    static gf_t y[ORIGAMI_N], pub[ORIGAMI_N];
    long bad = 0, zbad[ORIGAMI_TOTAL_ZONES] = {0}, disagree = 0;
    for (int i = 0; i < SEED_LENGTH_PRIVATE; i++) sk[i] = (uint8_t)(0xA5 ^ (i * 77));
    if (ORIGAMI_NAMESPACE(sk_expand)(&skx, sk)) { puts("key setup failed"); return 2; }

    /* control: honest signatures (Y as the signer produced it) are in GoodSig */
    for (int t = 0; t < 20; t++) {
        for (int i = 0; i < BYTES_DIGEST; i++) dg[i] = (uint8_t)sm64();
        for (int i = 0; i < BYTES_SALT; i++) salt[i] = (uint8_t)sm64();
        if (ORIGAMI_NAMESPACE(sign)(&skx, sig, dg, BYTES_DIGEST, salt)) continue;
        expand_gf(pub, sig, ORIGAMI_N);
        for (int i = 0; i < ORIGAMI_N; i++) y[skx.public_to_secret[i]] = pub[i];
        honest++;
        honest_bad += deficient_zones(&skx, y, NULL, &disagree) != 0;
    }
    for (int t = 0; t < n; t++) {
        for (int i = 0; i < ORIGAMI_N; i++) y[i] = (gf_t)(sm64() & 15);
        bad += deficient_zones(&skx, y, zbad, &disagree) != 0;
    }
    double an = 1.0;   /* uniform square M_j x M_j matrices: singular w.p. 1 - prod_{i<=M_j} (1 - 16^-i) */
    for (int z = 0; z < ORIGAMI_TOTAL_ZONES; z++) {
        double p = 1.0;
        for (int i = 1; i <= g_zones[z].flat_m; i++) p *= 1.0 - pow(16.0, -i);
        an *= p;
    }
    double ph = (double)bad / n, lo = ph - 2.5758 * sqrt(ph * (1 - ph) / n);
    printf("Origami-%d: %d zones, matrices", ORIGAMI_SECURITY_BITS, ORIGAMI_TOTAL_ZONES);
    for (int z = 0; z < ORIGAMI_TOTAL_ZONES; z++) printf(" %dx%d", g_zones[z].flat_m, g_zones[z].b);
    printf("\n  control: %d honest signatures, %d outside GoodSig; own and candidate rank tests disagree %ld times\n",
           honest, honest_bad, disagree);
    printf("  %d uniform sigma: %ld outside GoodSig, B_bad >= %.4f (99%% lower bound %.4f; uniform-matrix model %.4f)\n",
           n, bad, ph, lo, 1.0 - an);
    printf("  per zone:");
    for (int z = 0; z < ORIGAMI_TOTAL_ZONES; z++) printf(" %.4f", (double)zbad[z] / n);
    printf("\n  Qs * B_bad: %.2f at Qs = 5, above 1 at Qs = 10 with 99%% confidence: %d\n", 5 * ph, lo > 0.1);
    ORIGAMI_NAMESPACE(sk_free)(&skx);
    return (honest >= 15 && honest_bad == 0 && disagree == 0 && lo > 0.1) ? 0 : 1;
}
