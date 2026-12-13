/* sign-01-15: Aigis-Sig+ AVX2 signing and verification access past internal stack buffers.
 * Keys and signatures get 64 bytes of slack, so the key-buffer accesses of other entries stay in
 * bounds and only the internal stack buffers are exercised.
 *   sign <dir>   : key generation and one signature; writes pk and the signature to <dir>
 *   verify <dir> : verifies the stored signature (a fresh process, for AddressSanitizer) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
#define SLACK 64
static const unsigned char msg[32] = "sign-01 stack tail witness";

static int put(const char *dir, const char *name, const unsigned char *p, size_t n)
{
    char path[4096]; FILE *f;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    if (!(f = fopen(path, "wb"))) return -1;
    size_t w = fwrite(p, 1, n, f); fclose(f);
    return w == n ? 0 : -1;
}
static long get(const char *dir, const char *name, unsigned char *p, size_t cap)
{
    char path[4096]; FILE *f;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    if (!(f = fopen(path, "rb"))) return -1;
    size_t r = fread(p, 1, cap, f); fclose(f);
    return (long)r;
}

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 1);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    unsigned long long pkn = sig_get_pk_len_bytes(), skn = sig_get_sk_len_bytes(), snn = sig_get_sn_len_bytes();
    unsigned char *pk = calloc(1, pkn + SLACK), *sk = calloc(1, skn + SLACK), *sn = calloc(1, snn + SLACK);
    unsigned long long pl = 0, sl = 0, snl = 0;
    if (!pk || !sk || !sn) return 2;
    if (strcmp(argv[1], "sign") == 0) {
        int rc = sig_keygen(pk, &pl, sk, &sl);
        int s = sig_sign(sk, skn, msg, sizeof msg, sn, &snl);
        printf("sign: keygen=%d sign=%d siglen=%llu\n", rc, s, snl);
        if (rc || s || put(argv[2], "pk", pk, pkn) || put(argv[2], "sig", sn, snl)) return 1;
        return 0;
    }
    long a = get(argv[2], "pk", pk, pkn), b = get(argv[2], "sig", sn, snn);
    if (a != (long)pkn || b <= 0) return 2;
    int v = sig_verify(pk, pkn, sn, (unsigned long long)b, msg, sizeof msg);
    printf("verify: %d\n", v);
    return v == 0 ? 0 : 1;
}
