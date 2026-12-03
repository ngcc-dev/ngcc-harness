/* kem-41: cross-test of the submitted ZEN reference against a build whose only change is
 * poly_compress computing the specified Round(256 a / 769) mod 256 (Section 2.3).
 *
 *   enc N : for t < N, seed the ICCS DRNG with a fixed 64-byte seed derived from t, run
 *           kem_keygen and kem_enc, print "sk ct ss" in hex, one line per t.
 *   dec   : read such lines, run kem_dec(sk, ct), print "same" or "diff" for each ss.
 * Compiled once with the unmodified poly.c and once with the specified rounding. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

static void hex(const unsigned char *b, unsigned long long n) {
    for (unsigned long long i = 0; i < n; i++) printf("%02x", b[i]);
}

static int unhex(unsigned char *b, unsigned long long n, const char *s) {
    for (unsigned long long i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1;
        b[i] = (unsigned char)v;
    }
    return 0;
}

int main(int argc, char **argv) {
    unsigned long long pkl = kem_get_pk_len_bytes(), skl = kem_get_sk_len_bytes();
    unsigned long long ssl = kem_get_ss_len_bytes(), ctl = kem_get_ct_len_bytes();
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *ct = malloc(ctl), *ss = malloc(ssl), *ss1 = malloc(ssl);
    if (!pk || !sk || !ct || !ss || !ss1 || argc < 2) return 2;

    if (!strcmp(argv[1], "enc")) {
        int n = argc > 2 ? atoi(argv[2]) : 100;
        for (int t = 0; t < n; t++) {
            unsigned char seed[64];
            for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(t * 131 + i * 7 + 1);
            init_random_number(&drng_algorithm, seed, 64);
            if (kem_keygen(pk, &pkl, sk, &skl) || kem_enc(pk, pkl, ss, &ssl, ct, &ctl)) return 2;
            hex(sk, skl); printf(" "); hex(ct, ctl); printf(" "); hex(ss, ssl); printf("\n");
        }
        return 0;
    }
    if (!strcmp(argv[1], "dec")) {
        size_t cap = 2 * (skl + ctl + ssl) + 16;
        char *line = malloc(cap);
        if (!line) return 2;
        while (fgets(line, (int)cap, stdin)) {
            if (unhex(sk, skl, line) || unhex(ct, ctl, line + 2 * skl + 1) ||
                unhex(ss, ssl, line + 2 * (skl + ctl) + 2)) return 2;
            int r = kem_dec(sk, skl, ct, ctl, ss1, &ssl);
            printf("%s %d\n", memcmp(ss, ss1, ssl) ? "diff" : "same", r);
        }
        return 0;
    }
    return 2;
}
