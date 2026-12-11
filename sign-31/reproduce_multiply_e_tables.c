/* Witness driver for TSUOV signing's secret-indexed GF(31) tables: valgrind memcheck as a
 * secret-flow oracle. usage: reproduce_multiply_e_tables none|sk|rng
 *   sk  : mark seed_sk (the first TSUOV_SEED_LEN bytes of sk) undefined, then sign once
 *   rng : mark the ICCS DRNG state (source of the per-signature seeds) undefined, then sign once
 *   none: mark nothing (control; memcheck must report nothing)
 * Every "Conditional jump ... depends on uninitialised value" is a secret-dependent branch and every
 * "Use of uninitialised value of size 8" a secret-dependent load address. */
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
int main(int argc, char **argv)
{
    static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sn[CRYPTO_BYTES];
    unsigned char seed[48], m[40];
    unsigned long long pl = sizeof pk, sl = sizeof sk, nl = sizeof sn;
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(11 * i + 1);
    for (int i = 0; i < 40; i++) m[i] = (unsigned char)(3 * i);
    init_random_number(&drng_algorithm, seed, 48);
    if (sig_keygen(pk, &pl, sk, &sl)) return 2;
    const char *mode = argc > 1 ? argv[1] : "none";
    if (!strcmp(mode, "sk")) VALGRIND_MAKE_MEM_UNDEFINED(sk, TSUOV_SEED_LEN);
    if (!strcmp(mode, "rng")) VALGRIND_MAKE_MEM_UNDEFINED(&drng_algorithm, sizeof drng_algorithm);
    int r = sig_sign(sk, sl, m, sizeof m, sn, &nl);
    VALGRIND_MAKE_MEM_DEFINED(sn, sizeof sn);
    VALGRIND_MAKE_MEM_DEFINED(sk, sizeof sk);
    VALGRIND_MAKE_MEM_DEFINED(&drng_algorithm, sizeof drng_algorithm);
    printf("sign=%d verify=%d\n", r, sig_verify(pk, pl, sn, nl, m, sizeof m));
    return 0;
}
