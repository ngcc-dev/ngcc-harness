/* sign-08-2 at every DARTS set: Step 9 of Algorithm 7 restarts only b = 0
 * attempts, and the accepted public responses correlate with the secret.
 *
 * Built by reproduce_restart_bias_all_sets.sh against a temporary copy of the
 * reference sign.c with two counters added after the Step 9 comparison (and,
 * for the control, with the comparison term changed to (1-2b)c).
 *
 *   count NSIG : sign NSIG messages; print Step 9 attempts/aborts per b
 *   corr  NSIG : sign NSIG messages; T_j = sum z1_j * c(x^-1) from the decoded
 *                public signature; print corr(T, own secret) and
 *                corr(T, unrelated key's secret) over all L*N coefficients */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "sign.h"
#include "packing.h"
#include "polyvec.h"
#include "poly.h"
#include "reduce.h"
#include "drng.h"

extern DRNG_ctx drng_algorithm;
extern unsigned long ngcc_att[2], ngcc_rej[2];

static void keygen(unsigned id, uint8_t *pk, uint8_t *sk) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x3C + 7 * i + 251 * id);
    init_random_number(&drng_algorithm, seed, 48);
    if (crypto_sign_keypair(pk, sk)) { puts("keygen failed"); exit(2); }
}

static void secret(const uint8_t *sk, double *out) {
    static polyvecl A[K];
    poly s0; polyvecl_1 s1; polyveck e; uint8_t key[SEEDBYTES];
    unpack_sk(A, &s0, &s1, &e, key, sk);
    for (int k = 0; k < N; k++) out[k] = freeze_centered(s0.coeffs[k]);
    for (int j = 1; j < L; j++)
        for (int k = 0; k < N; k++) out[j * N + k] = freeze_centered(s1.vec[j - 1].coeffs[k]);
}

static double corr(const double *a, const double *b, int m) {
    double ma = 0, mb = 0, c = 0, va = 0, vb = 0;
    for (int i = 0; i < m; i++) { ma += a[i]; mb += b[i]; }
    ma /= m; mb /= m;
    for (int i = 0; i < m; i++) {
        c += (a[i] - ma) * (b[i] - mb); va += (a[i] - ma) * (a[i] - ma); vb += (b[i] - mb) * (b[i] - mb);
    }
    return c / sqrt(va * vb);
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s count|corr NSIG\n", argv[0]); return 2; }
    long nsig = atol(argv[2]);
    int do_corr = strcmp(argv[1], "corr") == 0;
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_SIGNATUREBYTES];
    static double s[L * N], s_ctrl[L * N], T[L * N];
    keygen(2, pk, sk); secret(sk, s_ctrl);             /* unrelated control key */
    keygen(1, pk, sk); secret(sk, s);                  /* signing key */
    memset(ngcc_att, 0, sizeof ngcc_att); memset(ngcc_rej, 0, sizeof ngcc_rej);
    long bad = 0;
    for (long t = 0; t < nsig; t++) {
        uint8_t m[24]; size_t siglen;
        memset(m, 0, sizeof m); memcpy(m, "sign-08-2", 9); memcpy(m + 12, &t, 8);
        if (crypto_sign_signature(sig, &siglen, m, sizeof m, sk)) { puts("sign failed"); return 2; }
        if ((!do_corr || (t & 255) == 0) && crypto_sign_verify(sig, siglen, m, sizeof m, pk)) bad++;
        if (!do_corr) continue;
        poly c; polyvecl lo, hi, z1; polyveck h;
        if (unpack_sig(&c, &lo, &hi, &h, sig)) { puts("unpack failed"); return 2; }
        polyvecl_compose(&z1, &lo, &hi);
        int pos[N], np = 0;
        for (int i = 0; i < N; i++) if (c.coeffs[i]) pos[np++] = i;
        for (int j = 0; j < L; j++) {
            int32_t zc[2 * N];
            for (int k = 0; k < N; k++) { zc[k] = freeze_centered(z1.vec[j].coeffs[k]); zc[k + N] = -zc[k]; }
            for (int a = 0; a < np; a++)
                for (int k = 0; k < N; k++) T[j * N + k] += zc[pos[a] + k];
        }
    }
    printf("set=%d tau=%d d=%d q=%d nsig=%ld verify_failures=%ld\n", DARTS_MODE, TAU, D, Q, nsig, bad);
    printf("step9 b0 %lu %lu b1 %lu %lu analytic %.4f\n", ngcc_att[0], ngcc_rej[0], ngcc_att[1], ngcc_rej[1],
           1.0 - pow(1.0 - (double)(1 << D) / Q, TAU));
    if (do_corr) {
        double r = corr(T, s, L * N), rc = corr(T, s_ctrl, L * N);
        printf("corr m %d own %.4f %.2f ctrl %.4f %.2f\n", L * N, r, r * sqrt(L * N), rc, rc * sqrt(L * N));
    }
    return bad ? 1 : 0;
}
