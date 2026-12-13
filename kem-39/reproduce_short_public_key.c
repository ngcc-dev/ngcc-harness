/* kem-39-9 (extension): kem_enc discards pk_len_bytes, and encapsulation
 * hashes and unpacks the public key at its fixed size (kem_cca.c, indcpa.c). It is
 * copied into a heap buffer of exactly the declared length.
 * usage: ./t {full|short}
 *   full:  pk_len_bytes = PK, exactly sized buffer; then the owner decapsulates
 *   short: pk_len_bytes = PK - 1 in a PK - 1 byte buffer; kem_enc only (the
 *          owner's decoder is not run on a ciphertext made under another key) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"

DRNG_ctx drng_algorithm;
unsigned long long kem_get_pk_len_bytes(void), kem_get_sk_len_bytes(void), kem_get_ss_len_bytes(void), kem_get_ct_len_bytes(void);
int kem_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kem_enc(unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kem_dec(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);

int main(int argc, char **argv)
{
    int sh = argc > 1 && !strcmp(argv[1], "short");
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes();
    unsigned long long SS = kem_get_ss_len_bytes(), CT = kem_get_ct_len_bytes(), a, b, c, d;
    unsigned char seed[48], *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), *k1 = malloc(SS), *k2 = malloc(SS), *p;
    unsigned long long n = PK - sh;
    int re, rd;

    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)i;
    init_random_number(&drng_algorithm, seed, 48);
    if (kem_keygen(pk, &a, sk, &b)) { puts("keygen failed"); return 2; }
    p = malloc(n);
    memcpy(p, pk, n);
    re = kem_enc(p, n, k1, &c, ct, &d);
    if (sh) { printf("short: PK=%llu declared=%llu kem_enc=%d\n", PK, n, re); return 0; }
    rd = kem_dec(sk, SK, ct, CT, k2, &c);
    printf("full: PK=%llu declared=%llu kem_enc=%d kem_dec=%d agree=%d\n", PK, n, re, rd, !memcmp(k1, k2, SS));
    return 0;
}
