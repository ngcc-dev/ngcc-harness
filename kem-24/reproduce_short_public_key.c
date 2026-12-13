/* kem-24-2 (extension): kem_enc never checks pk_len_bytes. It hashes the
 * public key over the declared length (KEM_scabbard<n>.c:84/85) and then
 * indcpa_enc unpacks the fixed-size key (packing.c). The public key is copied
 * into a heap buffer of exactly the declared length (zero-padded if longer),
 * and the owner decapsulates with its own secret key.
 * usage: ./t {full|short|long}
 *   full:  pk_len_bytes = PK (control)
 *   short: pk_len_bytes = PK - 1
 *   long:  pk_len_bytes = PK + 16 */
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
    const char *mode = argc > 1 ? argv[1] : "full";
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes();
    unsigned long long SS = kem_get_ss_len_bytes(), CT = kem_get_ct_len_bytes(), a, b, c, d;
    unsigned char seed[48], *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), *k1 = malloc(SS), *k2 = malloc(SS), *p;
    unsigned long long n = !strcmp(mode, "short") ? PK - 1 : !strcmp(mode, "long") ? PK + 16 : PK;
    int re, rd;

    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)i;
    init_random_number(&drng_algorithm, seed, 48);
    if (kem_keygen(pk, &a, sk, &b)) { puts("keygen failed"); return 2; }
    p = calloc(1, n);
    memcpy(p, pk, n < PK ? n : PK);
    re = kem_enc(p, n, k1, &c, ct, &d);
    rd = kem_dec(sk, SK, ct, CT, k2, &c);
    printf("%s: PK=%llu declared=%llu kem_enc=%d kem_dec=%d agree=%d\n", mode, PK, n, re, rd, !memcmp(k1, k2, SS));
    return 0;
}
