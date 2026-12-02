/* sign-08-9 driver: angular statistic of DARTS masks and of the public z1.
   Linked against the archived reference DARTS128 sources (sampler.c either the
   archived file or a copy whose table holds point masses).

   For a law uniform on a ball, the angle theta of any two coordinates is
   uniform, so E[cos 4theta] = 0.

   usage: drv mask T SALT   -> T masks from polyfixveclk_sample_hyperball
          drv sig  T SALT   -> one key, T signatures; statistic on public z1
   output: MODE pairs sum sumsq signed verified */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "sign.h"
#include "drng.h"
#include "packing.h"
#include "polyvec.h"
#include "polyfix.h"

extern DRNG_ctx drng_algorithm;

static double S, SS;
static long n;
static void pair(double a, double b)
{
    double r2 = a * a + b * b;
    if (r2 == 0) return;
    double c4 = (a * a * a * a - 6 * a * a * b * b + b * b * b * b) / (r2 * r2);
    S += c4; SS += c4 * c4; n++;
}

int main(int argc, char **argv)
{
    if (argc != 4) { fprintf(stderr, "usage: drv mask|sig T SALT\n"); return 2; }
    long T = atol(argv[2]);
    unsigned salt = (unsigned)atoi(argv[3]);
    if (!strcmp(argv[1], "mask")) {
        static polyfixvecl y1; static polyfixveck y2; static double v[N * (L + K)];
        uint8_t b, seed[CRHBYTES];
        for (long t = 0; t < T; t++) {
            memset(seed, 0, sizeof seed);
            memcpy(seed, &t, sizeof t); memcpy(seed + 8, &salt, sizeof salt); seed[CRHBYTES - 1] = 0xA5;
            polyfixveclk_sample_hyperball(&y1, &y2, &b, seed, 0);
            int m = 0;
            for (int i = 0; i < L; i++) for (int j = 0; j < N; j++) v[m++] = y1.vec[i].coeffs[j];
            for (int i = 0; i < K; i++) for (int j = 0; j < N; j++) v[m++] = y2.vec[i].coeffs[j];
            for (int i = 0; i + 1 < m; i += 2) pair(v[i], v[i + 1]);
        }
        printf("mask %ld %.17g %.17g %ld %ld\n", n, S, SS, T, T);
        return 0;
    }
    if (!strcmp(argv[1], "sig")) {
        static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_SIGNATUREBYTES];
        unsigned char ds[48];
        memset(ds, 0x33, sizeof ds); memcpy(ds, &salt, sizeof salt);
        init_random_number(&drng_algorithm, ds, sizeof ds);
        crypto_sign_keypair(pk, sk);
        long ok = 0;
        for (long t = 0; t < T; t++) {
            uint8_t m[16];
            size_t siglen;
            memcpy(m, &t, 8); memcpy(m + 8, &salt, 4); memset(m + 12, 0x5a, 4);
            crypto_sign_signature(sig, &siglen, m, sizeof m, sk);
            if (crypto_sign_verify(sig, siglen, m, sizeof m, pk) == 0) ok++;
            poly c; polyvecl lo, hi, z1; polyveck h;
            if (unpack_sig(&c, &lo, &hi, &h, sig)) continue;
            polyvecl_compose(&z1, &lo, &hi);
            for (int i = 0; i < L; i++)
                for (int j = 0; j + 1 < N; j += 2) {
                    double a = z1.vec[i].coeffs[j], b = z1.vec[i].coeffs[j + 1];
                    if (a > Q / 2) a -= Q; if (a < -Q / 2) a += Q;
                    if (b > Q / 2) b -= Q; if (b < -Q / 2) b += Q;
                    pair(a, b);
                }
        }
        printf("sig %ld %.17g %.17g %ld %ld\n", n, S, SS, T, ok);
        return 0;
    }
    return 2;
}
