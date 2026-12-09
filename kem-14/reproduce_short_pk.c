/* DTRU kem_enc ignores pk_len_bytes and unpacks a full-size public key.
 * usage: reproduce_short_pk full|short
 *   full:  an honest public key in a heap buffer of kem_get_pk_len_bytes()
 *          bytes, declared at that length; kem_enc must return 0 (control).
 *   short: the first PK-1 bytes of the same key in a heap buffer of exactly
 *          PK-1 bytes, declared as PK-1; AddressSanitizer reports the read. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    int is_short = argc > 1 && !strcmp(argv[1], "short");
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes(), l1, l2;
    unsigned long long decl = is_short ? PK - 1 : PK;
    unsigned char seed[48], ss[64];
    unsigned char *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(kem_get_ct_len_bytes()), *p = malloc(decl);

    if (!pk || !sk || !ct || !p) return 2;
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(3 * i + 1);
    init_random_number(&drng_algorithm, seed, 48);
    if (kem_keygen(pk, &l1, sk, &l2) != 0) return 2;
    memcpy(p, pk, decl);
    printf("pk_len_bytes=%llu declared=%llu buffer=%llu\n", PK, decl, decl);
    fflush(stdout);
    int rc = kem_enc(p, decl, ss, &l1, ct, &l2);
    printf("kem_enc rc=%d\n", rc);
    free(p); free(ct); free(sk); free(pk);
    return 0;
}
