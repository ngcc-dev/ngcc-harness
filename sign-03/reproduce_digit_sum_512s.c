/* sign-03: cross-verification between the submitted CEDRUS+C-512s code and a build whose
 * WOTS+C digit-sum target follows Algorithm 5 (sum of digits = floor(sum(w_j - 1)/2) = 1565,
 * i.e. the code's complementary checksum = 1566).  Compiled once per build.
 *   sign N : for t < N, seed the ICCS DRNG from t, keygen, sign message t; print "pk sig" in hex.
 *   verify : read such lines and verify message t; print "accept" or "reject". */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "SIG_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

static void hex(const unsigned char *b, unsigned long long n) { for (unsigned long long i = 0; i < n; i++) printf("%02x", b[i]); }
static int unhex(unsigned char *b, unsigned long long n, const char *s) {
    for (unsigned long long i = 0; i < n; i++) { unsigned v; if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1; b[i] = (unsigned char)v; }
    return 0;
}

int main(int argc, char **argv) {
    unsigned long long pkl = sig_get_pk_len_bytes(), skl = sig_get_sk_len_bytes(), snl = sig_get_sn_len_bytes();
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *sn = malloc(snl), m[32];
    if (!pk || !sk || !sn || argc < 2) return 2;
    if (!strcmp(argv[1], "sign")) {
        int n = argc > 2 ? atoi(argv[2]) : 4;
        for (int t = 0; t < n; t++) {
            unsigned char seed[64];
            for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(t * 29 + i * 3 + 5);
            init_random_number(&drng_algorithm, seed, 64);
            memset(m, 0, sizeof m); snprintf((char *)m, sizeof m, "CEDRUS+C message %d", t);
            unsigned long long l = snl;
            if (sig_keygen(pk, &pkl, sk, &skl) || sig_sign(sk, skl, m, sizeof m, sn, &l)) return 2;
            hex(pk, pkl); printf(" "); hex(sn, l); printf("\n");
        }
        return 0;
    }
    if (!strcmp(argv[1], "verify")) {
        size_t cap = 2 * (pkl + snl) + 16; char *line = malloc(cap); int t = 0;
        if (!line) return 2;
        while (fgets(line, (int)cap, stdin)) {
            if (unhex(pk, pkl, line) || unhex(sn, snl, line + 2 * pkl + 1)) return 2;
            memset(m, 0, sizeof m); snprintf((char *)m, sizeof m, "CEDRUS+C message %d", t++);
            printf("%s\n", sig_verify(pk, pkl, sn, snl, m, sizeof m) == 0 ? "accept" : "reject");
        }
        return 0;
    }
    return 2;
}
