/* kem-18 driver: LoongKEM's kem_enc and kem_dec ignore the declared input
 * lengths.
 *
 *   ct <len>   honest key pair and encapsulation; the ciphertext is copied
 *              into a heap buffer of exactly <len> bytes (or the full length
 *              for "full") and passed to kem_dec with that length
 *   pk <len>   honest key pair; the public key is copied into a heap buffer
 *              of exactly <len> bytes and passed to kem_enc with that length
 *   sk <len>   honest key pair and encapsulation; the secret key is copied
 *              into a heap buffer of exactly <len> bytes and passed to
 *              kem_dec with that length
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "KEM_Loong.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv) {
    unsigned long long pkl = kem_get_pk_len_bytes(), skl = kem_get_sk_len_bytes();
    unsigned long long ssl = kem_get_ss_len_bytes(), ctl = kem_get_ct_len_bytes();
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *ct = malloc(ctl);
    unsigned char *ss = malloc(ssl), *ss2 = malloc(ssl), *buf, *src;
    unsigned char seed[48];
    unsigned long long full, len, n;
    int rc;

    if (argc != 3 || !pk || !sk || !ct || !ss || !ss2) return 2;
    switch (argv[1][0]) {
    case 'c': full = ctl; src = ct; break;
    case 'p': full = pkl; src = pk; break;
    case 's': full = skl; src = sk; break;
    default: return 2;
    }
    len = strcmp(argv[2], "full") == 0 ? full : strtoull(argv[2], NULL, 10);
    if (len == 0 || len > full) return 2;

    memset(seed, 7, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 2;
    if (kem_enc(pk, pkl, ss, &ssl, ct, &ctl) != 0) return 2;

    buf = malloc((size_t)len);                  /* exactly the declared length */
    if (!buf) return 2;
    memcpy(buf, src, (size_t)len);
    printf("%s_len=%llu of %llu\n", argv[1], len, full);
    fflush(stdout);
    if (argv[1][0] == 'c') {
        rc = kem_dec(sk, skl, buf, len, ss2, &n);
        printf("dec=%d agrees=%d\n", rc, memcmp(ss, ss2, ssl) == 0);
    } else if (argv[1][0] == 's') {
        rc = kem_dec(buf, len, ct, ctl, ss2, &n);
        printf("dec=%d agrees=%d\n", rc, memcmp(ss, ss2, ssl) == 0);
    } else {
        rc = kem_enc(buf, len, ss2, &n, ct, &ctl);
        printf("enc=%d\n", rc);
    }
    free(buf); free(pk); free(sk); free(ct); free(ss); free(ss2);
    return 0;
}
