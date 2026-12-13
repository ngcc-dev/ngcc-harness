/* kem-30 (PolarLAC, SM3 backend): the PKE ignores every bit_xof / bit_xof128_stream_squeeze status
 * (pke.c:114, sample.c:39, :58) and PKE_Encrypt / PKE_Decrypt return void, so one failed allocation in
 * the contest pseudoXOF makes kem_keygen, kem_enc and kem_dec return 0 with wrong results.
 * Linked with -Wl,--wrap=malloc. Mode k: the first allocation of KEM_SEED_LEN_BYTES + 4 bytes in kem_keygen
 * (PKE_KeyGen's seed expansion) fails; mode e / d: the first allocation of the noise-sampler XOF input size
 * in kem_enc / kem_dec fails; mode n: no failure. One DRBG seed per run. Prints one line. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "drng.h"
#include "params.h"
#include "KEM_AlgorithmInstance.h"
DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static size_t fsz, noise_sz; static int nf;
void *__wrap_malloc(size_t n) { if (fsz && n == fsz) { fsz = 0; nf++; return NULL; } return __real_malloc(n); }
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    char m = argv[1][0]; int sd = atoi(argv[2]);
    uint8_t b[48];
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes(), CT = kem_get_ct_len_bytes(), SS = kem_get_ss_len_bytes(), a, c;
    unsigned char *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), *pk0 = malloc(PK), k1[128], k2[128];
    for (int i = 0; i < 48; i++) b[i] = (uint8_t)(sd * 37 + i);
    /* reference key pair from the same DRBG seed, for the key-generation comparison */
    init_random_number(&drng_algorithm, b, 48); kem_keygen(pk0, &a, sk, &c);
    init_random_number(&drng_algorithm, b, 48);
    /* XOF input of the ternary noise sampler: seed || nonce || 4-byte block counter (symmetric.c:109-114), plus 4 */
    noise_sz = KEM_SEED_LEN_BYTES + 5 + 4;
    nf = 0; fsz = m == 'k' ? KEM_SEED_LEN_BYTES + 4 : 0;
    int rk = kem_keygen(pk, &a, sk, &c); fsz = 0; int fk = nf;
    nf = 0; fsz = m == 'e' ? noise_sz : 0;
    memset(k1, 0xA5, sizeof k1);
    int re = kem_enc(pk, PK, k1, &a, ct, &c); fsz = 0; int fe = nf;
    nf = 0; fsz = m == 'd' ? noise_sz : 0;
    memset(k2, 0x5A, sizeof k2);
    int rd = kem_dec(sk, SK, ct, CT, k2, &a); fsz = 0; int fd = nf;
    printf("mode=%c faults=%d,%d,%d rc=%d,%d,%d pk_differs_from_unfaulted=%d keys_agree=%d\n", m, fk, fe, fd, rk, re, rd,
           !!memcmp(pk, pk0, PK), !memcmp(k1, k2, SS));
    return 0;
}
