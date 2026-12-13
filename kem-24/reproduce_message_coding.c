/* kem-24 interoperability driver. Every build derives the same key pair from
 * the same DRBG seed (key generation does not use the message code).
 *   ./x enc N  : key pair, then N encapsulations; prints "pkhash ct ss" lines
 *   ./x dec    : key pair, reads those lines, decapsulates, prints the number
 *                of shared secrets equal to the encapsulator's and whether the
 *                public keys agreed */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
/* the API header KEM_scabbard<n>.h is passed with -include */

DRNG_ctx drng_algorithm;
static unsigned long fnv(const unsigned char *b, unsigned long long n)
{ unsigned long h = 1469598103934665603UL; while (n--) h = (h ^ *b++) * 1099511628211UL; return h; }

int main(int argc, char **argv)
{
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes();
    unsigned long long CT = kem_get_ct_len_bytes(), SS = kem_get_ss_len_bytes(), a, b;
    unsigned char *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), ss[256], ss2[256], seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(7 * i + 3);
    init_random_number(&drng_algorithm, seed, 48);
    a = PK; b = SK;
    if (!pk || !sk || !ct || SS > 256 || kem_keygen(pk, &a, sk, &b)) { puts("keygen failed"); return 2; }
    unsigned long ph = fnv(pk, PK);
    if (argc > 2 && !strcmp(argv[1], "enc")) {
        int n = atoi(argv[2]);
        for (int t = 0; t < n; t++) {
            a = SS; b = CT;
            if (kem_enc(pk, PK, ss, &a, ct, &b)) { puts("enc failed"); return 3; }
            printf("%016lx ", ph);
            for (unsigned long long i = 0; i < CT; i++) printf("%02x", ct[i]);
            putchar(' ');
            for (unsigned long long i = 0; i < SS; i++) printf("%02x", ss[i]);
            putchar('\n');
        }
        return 0;
    }
    size_t L = 2 * CT + 2 * SS + 64; char *line = malloc(L);
    int n = 0, eq = 0, pkeq = 1;
    while (fgets(line, (int)L, stdin)) {
        unsigned long h = strtoul(line, NULL, 16); pkeq &= h == ph;
        const char *p = line + 17; unsigned v;
        for (unsigned long long i = 0; i < CT; i++) { sscanf(p + 2 * i, "%2x", &v); ct[i] = (unsigned char)v; }
        p += 2 * CT + 1;
        for (unsigned long long i = 0; i < SS; i++) { sscanf(p + 2 * i, "%2x", &v); ss[i] = (unsigned char)v; }
        a = SS; kem_dec(sk, SK, ct, CT, ss2, &a);
        n++; eq += memcmp(ss, ss2, SS) == 0;
    }
    printf("agree=%d/%d same_pk=%d\n", eq, n, pkeq);
    return 0;
}
