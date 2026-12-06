/* kem-20 E8 coset branch witness driver.
 *   "kem secret": own key pair; decapsulate a valid and a tampered ciphertext with the
 *                 secret key marked undefined for Valgrind memcheck; print whether keys match.
 *   "coset":      (build with -DCOSET_ONLY and Frost-128 parameters) decode 20000 noisy
 *                 encodings and count blocks whose chosen coset equals message bit 16b+13. */
#define _POSIX_C_SOURCE 200112L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef COSET_ONLY
#define PARAMS_NBAR 8
#define PARAMS_LOGQ 15
#define PARAMS_EXTRACTED_BITS 2
#define BYTES_MU ((PARAMS_EXTRACTED_BITS * PARAMS_NBAR * PARAMS_NBAR) / 8)
#include "frost_e8.h"
#define NV (PARAMS_NBAR * PARAMS_NBAR)
static uint64_t s = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }
int main(void)
{
    const uint32_t alpha = 1u << (PARAMS_LOGQ - PARAMS_EXTRACTED_BITS), ah = alpha >> 1;
    const int amp = (int)(alpha / 8);
    long agree = 0, blocks = 0, ok = 0;
    for (int t = 0; t < 20000; t++) {
        uint8_t m[BYTES_MU], o[BYTES_MU + 8];
        uint32_t v[NV];
        for (int i = 0; i < BYTES_MU; i++) m[i] = (uint8_t)rnd();
        frost_e8_encode_u32(v, m);
        for (int i = 0; i < NV; i++)
            v[i] = (v[i] + (uint32_t)((int)(rnd() % (uint64_t)(2 * amp + 1)) - amp)) & ((1u << PARAMS_LOGQ) - 1);
        frost_e8_decode_u32(o, v);
        ok += memcmp(o, m, BYTES_MU) == 0;
        for (int b = 0; b < NV / 8; b++) {
            uint32_t d[8], in8[8];
            memcpy(in8, v + 8 * b, sizeof in8);
            frost_e8_nn_decode(d, in8);
            int coset = (d[0] & (alpha - 1)) == ah, bit = 16 * b + 13;
            agree += coset == ((m[bit >> 3] >> (bit & 7)) & 1);
            blocks++;
        }
    }
    printf("roundtrips %ld/20000 coset-equals-bit %ld/%ld\n", ok, agree, blocks);
    return 0;
}
#else
#include <valgrind/memcheck.h>
#include "drng.h"
#include "KEM_AlgorithmInstance.h"
DRNG_ctx drng_algorithm;
int main(int argc, char **argv)
{
    int secret = argc > 1 && strcmp(argv[1], "secret") == 0;
    unsigned char seed[64];
    for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(i * 37 + 11);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;
    unsigned long long pkl = kem_get_pk_len_bytes(), skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes(), ssl = kem_get_ss_len_bytes(), a = pkl, b = skl, c = ssl, d = ctl, l;
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *ct = malloc(ctl), *se = malloc(ssl), *sd = malloc(ssl);
    if (!pk || !sk || !ct || !se || !sd) return 2;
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
#endif
