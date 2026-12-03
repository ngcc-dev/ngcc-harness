/* kem-25 AVX2 driver: one honest key generation, encapsulation and
 * decapsulation through the ICCS API; prints NTT_Y's offset from a 32-byte
 * boundary first, so that a crash can be matched to the table's placement. */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "kat_test/drng.h"
#include "kat_test/KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
extern int16_t NTT_Y[];

int main(void) {
    unsigned long long pkl = kem_get_pk_len_bytes(), skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes(), ssl = kem_get_ss_len_bytes(), n;
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *ct = malloc(ctl), *ss = malloc(ssl), *ss2 = malloc(ssl);
    unsigned char seed[48];
    printf("NTT_Y%%32=%u\n", (unsigned)((uintptr_t)NTT_Y % 32));
    fflush(stdout);
    memset(seed, 7, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    int a = kem_keygen(pk, &pkl, sk, &skl);
    int b = kem_enc(pk, pkl, ss, &n, ct, &ctl);
    int c = kem_dec(sk, skl, ct, ctl, ss2, &n);
    printf("keygen=%d enc=%d dec=%d agree=%d\n", a, b, c, memcmp(ss, ss2, ssl) == 0);
    return 0;
}
