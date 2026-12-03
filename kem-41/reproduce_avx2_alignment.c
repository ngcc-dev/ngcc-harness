/* kem-41 AVX2 driver: honest key generation, encapsulation and decapsulation
 * through the ICCS API. argv[1] = offset of the ciphertext buffer from a 32-byte
 * boundary; with argv[2] = "dec" the ciphertext is produced in an aligned buffer
 * and only kem_dec reads it at the offset. */
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static unsigned char *al(unsigned long long n) { void *p; if (posix_memalign(&p, 32, n + 64)) exit(2); return p; }

int main(int argc, char **argv) {
    int off = argc > 1 ? atoi(argv[1]) : 0, deconly = argc > 2;
    unsigned long long pkl = kem_get_pk_len_bytes(), skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes(), ssl = kem_get_ss_len_bytes();
    unsigned char *pk = al(pkl), *sk = al(skl), *raw = al(ctl), *ss1 = al(ssl), *ss2 = al(ssl), *ct = raw + off;
    unsigned char seed[48];
    memset(seed, 0x42, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    printf("ct%%32=%u ", (unsigned)((uintptr_t)ct % 32)); fflush(stdout);
    int a = kem_keygen(pk, &pkl, sk, &skl); printf("keygen=%d ", a); fflush(stdout);
    int b = deconly ? kem_enc(pk, pkl, ss1, &ssl, raw, &ctl) : kem_enc(pk, pkl, ss1, &ssl, ct, &ctl);
    if (deconly) memmove(ct, raw, ctl);
    printf("enc=%d ", b); fflush(stdout);
    int c = kem_dec(sk, skl, ct, ctl, ss2, &ssl);
    printf("dec=%d agree=%d\n", c, memcmp(ss1, ss2, ssl) == 0);
    return 0;
}
