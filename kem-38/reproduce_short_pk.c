/* kem-38-10: kem_enc ignores pk_len_bytes and unpacks a full-size public key.
 * usage: reproduce_short_pk full|short
 *   full:  a public key of kem_get_pk_len_bytes() bytes in a heap buffer of that
 *          size; kem_enc must return 0 (control; no sanitizer report).
 *   short: the first PK-1 bytes of the same key in a heap buffer of exactly PK-1
 *          bytes, declared as PK-1; AddressSanitizer reports the over-read.
 * The key bytes are a fixed pattern: kem_enc does not validate the key, and the
 * read past the buffer happens while it is unpacked, before any use of it. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

int main(int argc, char **argv)
{
    int is_short = argc > 1 && !strcmp(argv[1], "short");
    unsigned long long PK = kem_get_pk_len_bytes(), decl = is_short ? PK - 1 : PK, sl, cl;
    unsigned char seed[48], ss[64];
    unsigned char *ct = malloc(kem_get_ct_len_bytes()), *pk = malloc(decl);

    if (!ct || !pk) return 2;
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(3 * i + 1);
    init_random_number(&drng_algorithm, seed, 48);
    for (unsigned long long i = 0; i < decl; i++) pk[i] = (unsigned char)(i * 131 + (i >> 8));
    printf("pk_len_bytes=%llu declared=%llu buffer=%llu\n", PK, decl, decl);
    fflush(stdout);
    int rc = kem_enc(pk, decl, ss, &sl, ct, &cl);
    printf("kem_enc rc=%d\n", rc);
    free(pk); free(ct);
    return 0;
}
