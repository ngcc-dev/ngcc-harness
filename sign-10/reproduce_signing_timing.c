/* sign-10 signing-time witness (Facto-DSA-128 reference).
 * Makes one key, signs N distinct messages through the unmodified sig_sign with a fresh
 * DRBG seed per call and times each call.  With the secret key it then evaluates the
 * secret linear form y = (S z)_(2n-1), where S is the inverse of the stored Sinv and z
 * the signature, and compares how often y == 1 among all signatures and among the
 * fastest 1% and 5%.  Every signature is verified.
 * Prints: R <n_ok> <inliers> <fast1_n> <fast1_inliers> <fast5_n> <fast5_inliers> <median_us> */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
#define Q 65519u
#define NN FACTO_N
#define V (2 * NN)

static void seed(uint64_t v)
{
    unsigned char s[64];
    for (int i = 0; i < 64; i++) s[i] = (unsigned char)(v >> (8 * (i & 7))) ^ (unsigned char)(5 * i + 3);
    init_random_number(&drng_algorithm, s, 64);
}
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
static uint32_t pw(uint32_t a, uint32_t e) { uint64_t r = 1, b = a; for (; e; e >>= 1, b = b * b % Q) if (e & 1) r = r * b % Q; return (uint32_t)r; }
struct obs { double t; int in; };
static int cmp(const void *a, const void *b) { double x = ((const struct obs *)a)->t, y = ((const struct obs *)b)->t; return (x > y) - (x < y); }

int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 20000, ok = 0, in = 0;
    unsigned long long pl = sig_get_pk_len_bytes(), sl = sig_get_sk_len_bytes(), nl = sig_get_sn_len_bytes(), a, b, l;
    unsigned char *pk = malloc(pl), *sk = malloc(sl), *sn = malloc(nl), m[32];
    uint32_t M[V][2 * V], row[V];
    struct obs *o = malloc(sizeof *o * (size_t)n);
    seed(123);
    if (sig_keygen(pk, &a, sk, &b)) return 2;
    /* S = Sinv^-1 mod q; Sinv is stored first in sk, 16-bit little-endian, row-major */
    for (int r = 0; r < V; r++)
        for (int c = 0; c < 2 * V; c++)
            M[r][c] = c < V ? (uint32_t)(sk[2 * (r * V + c)] | (sk[2 * (r * V + c) + 1] << 8)) : (uint32_t)(c - V == r);
    for (int c = 0; c < V; c++) {
        int p = c;
        while (p < V && M[p][c] == 0) p++;
        if (p == V) return 3;
        for (int k = 0; k < 2 * V; k++) { uint32_t t = M[c][k]; M[c][k] = M[p][k]; M[p][k] = t; }
        uint32_t iv = pw(M[c][c], Q - 2);
        for (int k = 0; k < 2 * V; k++) M[c][k] = (uint32_t)((uint64_t)M[c][k] * iv % Q);
        for (int r = 0; r < V; r++)
            if (r != c && M[r][c]) {
                uint32_t f = M[r][c];
                for (int k = 0; k < 2 * V; k++) M[r][k] = (uint32_t)((M[r][k] + (uint64_t)(Q - f) * M[c][k]) % Q);
            }
    }
    for (int k = 0; k < V; k++) row[k] = M[V - 1][V + k];
    for (int i = 0; i < n; i++) {
        double t0;
        int rc;
        memset(m, 0, sizeof m);
        snprintf((char *)m, sizeof m, "sign-10 timing %d", i);
        seed(1000000 + (uint64_t)i);
        t0 = now();
        rc = sig_sign(sk, sl, m, sizeof m, sn, &l);
        o[ok].t = now() - t0;
        if (rc || sig_verify(pk, pl, sn, l, m, sizeof m)) { printf("FAIL honest signature %d\n", i); return 1; }
        uint64_t y = 0;
        for (int k = 0; k < V; k++) y = (y + (uint64_t)row[k] * (uint32_t)(sn[2 * k] | (sn[2 * k + 1] << 8))) % Q;
        o[ok].in = y == 1;
        in += o[ok].in;
        ok++;
    }
    qsort(o, (size_t)ok, sizeof *o, cmp);
    int f1 = ok / 100, f5 = ok / 20, i1 = 0, i5 = 0;
    for (int i = 0; i < f5; i++) { i5 += o[i].in; if (i < f1) i1 += o[i].in; }
    printf("R %d %d %d %d %d %d %.0f\n", ok, in, f1, i1, f5, i5, o[ok / 2].t / 1e3);
    return 0;
}
