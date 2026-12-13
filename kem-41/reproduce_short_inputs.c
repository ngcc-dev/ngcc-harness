/* kem-41-11: the Cortex-M4 package's kem_enc and kem_dec (crypto_kem/ZEN-<n>/
 * {m4,ref}/KEM_AlgorithmInstance.c), and the Cortex-M3 and FPGA-software
 * wrappers, never compare pk_len_bytes, sk_len_bytes or ct_len_bytes, and
 * read each input at its fixed size. The tested input is copied into a heap
 * buffer of exactly the declared length.
 * usage: ./t {full|pk|sk|ct}
 *   full: every input at its advertised length (control)
 *   pk:   kem_enc with pk_len_bytes = PK - 1
 *   sk:   kem_dec with sk_len_bytes = SK - 1
 *   ct:   kem_dec with ct_len_bytes = CT - 1 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
void hal_send_str(const char *s) { fputs(s, stderr); }   /* the package's auxfunc.c prints through the board HAL */

static unsigned char *dup(const unsigned char *x, unsigned long long n) { unsigned char *p = malloc(n); memcpy(p, x, n); return p; }

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "full";
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes();
    unsigned long long SS = kem_get_ss_len_bytes(), CT = kem_get_ct_len_bytes(), a, b, c, d;
    unsigned char seed[48], *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), *k1 = malloc(SS), *k2 = malloc(SS);
    unsigned long long pd = PK - !strcmp(mode, "pk"), sd = SK - !strcmp(mode, "sk"), cd = CT - !strcmp(mode, "ct");
    int re, rd;

    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)i;
    init_random_number(&drng_algorithm, seed, 48);
    kem_keygen(pk, &a, sk, &b);
    re = kem_enc(dup(pk, pd), pd, k1, &c, ct, &d);
    rd = kem_dec(dup(sk, sd), sd, dup(ct, cd), cd, k2, &c);
    printf("%s: PK=%llu SK=%llu CT=%llu declared pk=%llu sk=%llu ct=%llu enc=%d dec=%d agree=%d\n",
           mode, PK, SK, CT, pd, sd, cd, re, rd, !memcmp(k1, k2, SS));
    return 0;
}
