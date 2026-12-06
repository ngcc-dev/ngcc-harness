/* ZEN key-selection witness driver: own key pair; decapsulate a valid and a tampered
 * ciphertext with the secret key marked undefined for Valgrind memcheck ("secret"),
 * or unmarked ("public"); print whether each key matches the encapsulated one.
 * Buffers are 64-byte aligned because the AVX2 codec needs aligned caller buffers. */
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "drng.h"
#include "KEM_AlgorithmInstance.h"
DRNG_ctx drng_algorithm;
static unsigned char *al(unsigned long long n)
{
    void *p = NULL;
    if (posix_memalign(&p, 64, (size_t)((n + 63) / 64 * 64))) abort();
    return p;
}
int main(int argc, char **argv)
{
    int secret = argc > 1 && strcmp(argv[1], "secret") == 0;
    unsigned char seed[64];
    for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(i * 37 + 11);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;
    unsigned long long pkl = kem_get_pk_len_bytes(), skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes(), ssl = kem_get_ss_len_bytes(), a = pkl, b = skl, c = ssl, d = ctl, l;
    unsigned char *pk = al(pkl), *sk = al(skl), *ct = al(ctl), *se = al(ssl), *sd = al(ssl);
    if (kem_keygen(pk, &a, sk, &b) || kem_enc(pk, pkl, se, &c, ct, &d)) { puts("keygen/enc failed"); return 2; }
    for (int t = 0; t < 2; t++) {
        if (t) ct[ctl / 2] ^= 1;
        if (secret) VALGRIND_MAKE_MEM_UNDEFINED(sk, skl);
        l = ssl;
        int r = kem_dec(sk, skl, ct, ctl, sd, &l);
        VALGRIND_MAKE_MEM_DEFINED(sk, skl);
        VALGRIND_MAKE_MEM_DEFINED(sd, ssl);
        VALGRIND_MAKE_MEM_DEFINED(&r, sizeof r);
        printf("%s ret=%d match=%d\n", t ? "tampered" : "valid", r, memcmp(se, sd, ssl) == 0);
    }
    return 0;
}
