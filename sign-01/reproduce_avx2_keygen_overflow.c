/* sign-01-13: Aigis-Sig+ AVX2 key generation writes past exactly sized keys.
 *
 * "slack": pk and sk get 64 bytes of 0xA5 slack; the driver reports how many
 * slack bytes key generation changed, then signs and verifies once.
 * "exact": pk and sk are exactly sig_get_pk_len_bytes()/sig_get_sk_len_bytes()
 * bytes (for the AddressSanitizer build); prints the key-generation result.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
#define SLACK 64

int main(int argc, char **argv)
{
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)i;
    init_random_number(&drng_algorithm, seed, sizeof seed);
    unsigned long long pkn = sig_get_pk_len_bytes(), skn = sig_get_sk_len_bytes(), pl = 0, sl = 0;
    int exact = argc > 1 && strcmp(argv[1], "exact") == 0;
    size_t extra = exact ? 0 : SLACK;
    unsigned char *pk = malloc(pkn + extra), *sk = malloc(skn + extra);
    if (!pk || !sk) return 2;
    memset(pk, 0xA5, pkn + extra);
    memset(sk, 0xA5, skn + extra);
    int rc = sig_keygen(pk, &pl, sk, &sl);
    if (exact) {
        printf("exact: keygen rc=%d pk_len=%llu sk_len=%llu\n", rc, pl, sl);
        return rc;
    }
    int pko = 0, sko = 0;
    for (int i = 0; i < SLACK; i++) {
        if (pk[pkn + i] != 0xA5) pko = i + 1;
        if (sk[skn + i] != 0xA5) sko = i + 1;
    }
    unsigned char m[32] = "sign-01 keygen overflow control";
    unsigned char *sn = malloc(sig_get_sn_len_bytes() + 64);
    unsigned long long snl = 0;
    int s = sig_sign(sk, skn, m, sizeof m, sn, &snl);
    int v = sig_verify(pk, pkn, sn, snl, m, sizeof m);
    printf("slack: keygen rc=%d past_pk=%d past_sk=%d sign=%d verify=%d\n", rc, pko, sko, s, v);
    return 0;
}
