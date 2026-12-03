/* sign-08: the DARTS verifier's norm test cannot fail.
 *
 * Built by reproduce_verify_norm.sh against one unmodified reference tree, plus a copy of
 * that tree's sign.c whose signing function (renamed wide_signature) uses a sparse mask with
 * large spikes and keeps only responses with ||z|| >= B''.  Everything here uses the
 * unmodified submitted code: sig_keygen, sig_sign, sig_verify, and the verifier's own helpers
 * in measure(), which replays crypto_sign_verify's arithmetic to report (a) the value the
 * code compares with B11SQ*LN*LN and (b) the norm of Algorithm 8, step 12, with centred
 * representatives (t mod +-q), compared with B''^2.
 *
 * Exit 0 only if: every honest signature verifies and has ||z~|| < B''; every key-holder
 * signature verifies under the unmodified verifier but has ||z~|| >= B''; changing one
 * message byte is rejected; and (k+l) n (2q)^2 is below the code's threshold. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "sign.h"
#include "packing.h"
#include "poly.h"
#include "polyvec.h"
#include "polymat.h"
#include "drng.h"
#include "SIG_AlgorithmInstance.h"

extern DRNG_ctx drng_algorithm;
int wide_signature(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);

static int64_t cmod(int64_t a) {
    int64_t r = a % Q;
    if (r < 0) r += Q;
    if (r > (Q - 1) / 2) r -= Q;
    return r;
}

/* Replays crypto_sign_verify (sign.c, after the length check) with the same helpers. */
static int measure(const uint8_t *sig, const uint8_t *pk, uint64_t *code_lhs, uint64_t *alg8_sq) {
    uint8_t seedA1[SEEDBYTES];
    polyvecl A[K], z1, lo, hi, z1c;
    polyveck A0, h, w1, v, z2, vc;
    poly c, chq;
    unsigned i, j;

    unpack_pk(&A0, seedA1, pk);
    if (unpack_sig(&c, &lo, &hi, &h, sig)) return -1;
    polyvecl_compose(&z1, &lo, &hi);
    z1c = z1;
    polymatkl_expand(A, seedA1);
    for (i = 0; i < K; ++i) A[i].vec[0] = A0.vec[i];
    uint64_t s1 = polyvecl_sqnorm2(&z1);
    polyvecl_ntt(&z1);
    poly_mul_halfq(&chq, &c);
    polymatkl_pointwise_montgomery(&v, A, &z1);
    polyveck_invntt_tomont(&v);
    poly_add(&v.vec[0], &v.vec[0], &chq);
    polyveck_freeze(&v);
    polyveck_compress(&vc, &v);
    polyveck_add(&w1, &vc, &h);
    polyveck_decompress(&z2, &w1);
    polyveck_sub(&z2, &z2, &v);
    *code_lhs = s1 + polyveck_sqnorm2(&z2);
    uint64_t a = 0;
    for (i = 0; i < L; ++i) for (j = 0; j < N; ++j) { int64_t x = cmod(z1c.vec[i].coeffs[j]); a += (uint64_t)(x * x); }
    for (i = 0; i < K; ++i) for (j = 0; j < N; ++j) { int64_t x = cmod(z2.vec[i].coeffs[j]); a += (uint64_t)(x * x); }
    *alg8_sq = a;
    return 0;
}

int main(int argc, char **argv) {
    int trials = argc > 1 ? atoi(argv[1]) : 3;
    unsigned char seed[64];
    for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(0x5a ^ i);
    init_random_number(&drng_algorithm, seed, 64);

    static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_SIGNATUREBYTES];
    unsigned long long pkl, skl, sl;
    if (sig_keygen(pk, &pkl, sk, &skl)) { printf("keygen failed\n"); return 2; }

    const double thr = (double)B11SQ * LN * LN;
    const double bound = (double)(K + L) * N * 4.0 * Q * Q;   /* every coefficient below 2q */
    const uint64_t b2 = B11SQ;
    printf("DARTS%d: code rejects iff lhs >= B11SQ*LN*LN = %.3e; lhs <= (k+l)n(2q)^2 = %.3e for any decodable signature\n",
           DARTS_MODE, thr, bound);

    int ok = bound < thr, hon = 0, wid = 0;
    double hmax = 0, wmin = 1e300, wmax = 0, hlhs = 0;
    for (int t = 0; t < trials; t++) {
        unsigned char m[40];
        snprintf((char *)m, sizeof m, "DARTS verifier norm test %04d", t);
        size_t mlen = strlen((char *)m);
        uint64_t lhs, sq;

        if (sig_sign(sk, skl, m, mlen, sig, &sl)) { printf("honest sign failed\n"); return 2; }
        int r = sig_verify(pk, pkl, sig, sl, m, mlen);
        if (measure(sig, pk, &lhs, &sq)) { printf("unpack failed\n"); return 2; }
        printf("honest %d: sig_verify=%d ||z~||=%.1f (%.3f B'') lhs=%.3e\n", t, r, sqrt((double)sq), sqrt((double)sq) / B11, (double)lhs);
        if (r == 0 && sq < b2) hon++;
        if (sqrt((double)sq) > hmax) hmax = sqrt((double)sq);
        if ((double)lhs > hlhs) hlhs = (double)lhs;

        size_t wl = 0;
        if (wide_signature(sig, &wl, m, mlen, sk)) { printf("key-holder signer gave up\n"); return 1; }
        r = sig_verify(pk, pkl, sig, wl, m, mlen);
        if (measure(sig, pk, &lhs, &sq)) { printf("unpack failed\n"); return 2; }
        printf("key-holder %d: sig_verify=%d ||z~||=%.1f (%.3f B'') lhs=%.3e\n", t, r, sqrt((double)sq), sqrt((double)sq) / B11, (double)lhs);
        if (r == 0 && sq >= b2) wid++;
        if (sqrt((double)sq) < wmin) wmin = sqrt((double)sq);
        if (sqrt((double)sq) > wmax) wmax = sqrt((double)sq);
        m[0] ^= 1;
        if (sig_verify(pk, pkl, sig, wl, m, mlen) == 0) { printf("changed message accepted\n"); ok = 0; }
    }
    ok = ok && hon == trials && wid == trials;
    printf("RESULT %s DARTS%d honest %d/%d accepted with ||z~||<B'' (max %.3f B''); key-holder %d/%d accepted with ||z~|| %.3f-%.3f B''; lhs bound %.2e vs threshold %.2e\n",
           ok ? "OK" : "FAIL", DARTS_MODE, hon, trials, hmax / B11, wid, trials, wmin / B11, wmax / B11, bound, thr);
    return ok ? 0 : 1;
}
