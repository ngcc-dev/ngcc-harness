/* Shuttle ApproxLog witness driver: own key pair; sign with the secret key marked undefined
 * for Valgrind memcheck ("secret") or unmarked ("public"); verify every signature. */
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "SIG_AlgorithmInstance.h"
DRNG_ctx drng_algorithm;
int main(int argc, char **argv)
{
    int secret = argc > 1 && strcmp(argv[1], "secret") == 0;
    int reps = argc > 2 ? atoi(argv[2]) : 1;
    unsigned char seed[64], msg[33] = "own test message for the driver";
    for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(i * 53 + 5);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;
    unsigned long long pkl = sig_get_pk_len_bytes(), skl = sig_get_sk_len_bytes(), snl = sig_get_sn_len_bytes();
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *sn = malloc(snl + 64);
    unsigned long long a = pkl, b = skl;
    if (sig_keygen(pk, &a, sk, &b)) { puts("keygen failed"); return 2; }
    int ok = 0;
    for (int t = 0; t < reps; t++) {
        unsigned long long l = snl;
        msg[0] = (unsigned char)t;
        if (secret) VALGRIND_MAKE_MEM_UNDEFINED(sk, skl);
        int r = sig_sign(sk, skl, msg, sizeof msg, sn, &l);
        VALGRIND_MAKE_MEM_DEFINED(sk, skl);
        VALGRIND_MAKE_MEM_DEFINED(sn, snl + 64);
        VALGRIND_MAKE_MEM_DEFINED(&l, sizeof l);
        VALGRIND_MAKE_MEM_DEFINED(&r, sizeof r);
        ok += r == 0 && sig_verify(pk, pkl, sn, l, msg, sizeof msg) == 0;
    }
    printf("sign+verify ok %d/%d\n", ok, reps);
    return 0;
}
