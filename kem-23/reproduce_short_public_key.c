/* kem-23-3 (extension): kem_enc ignores pk_len_bytes. The public key is
 * copied into a separate heap buffer of exactly PUBLIC_KEY_BYTES - drop bytes
 * and passed with that length. argv[1] = drop (0 = full-length control). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    unsigned long long drop = argc > 1 ? strtoull(argv[1], 0, 10) : 0;
    unsigned long long pl = kem_get_pk_len_bytes(), sl = kem_get_sk_len_bytes();
    unsigned long long cl = kem_get_ct_len_bytes(), kl = kem_get_ss_len_bytes(), kl2 = kl;
    unsigned char seed[64], *pk, *sk, *ct, *ss, *ss2, *in;
    int rc, rd;

    memset(seed, 0x23, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    pk = malloc(pl); sk = malloc(sl); ct = malloc(cl); ss = malloc(kl); ss2 = malloc(kl);
    if (!pk || !sk || !ct || !ss || !ss2 || drop > pl || kem_keygen(pk, &pl, sk, &sl))
        return 2;
    in = malloc(pl - drop);
    if (!in)
        return 2;
    memcpy(in, pk, pl - drop);
    printf("pk_len=%llu passed=%llu\n", pl, pl - drop);
    fflush(stdout);
    rc = kem_enc(in, pl - drop, ss, &kl, ct, &cl);
    rd = kem_dec(sk, sl, ct, cl, ss2, &kl2);
    printf("kem_enc=%d kem_dec=%d keys_agree=%d\n", rc, rd, !memcmp(ss, ss2, kl));
    return 0;
}
