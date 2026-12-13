/* sign-23-8: sign_internal and crypto_sign_verify stage tag || tr || M in
 * a fixed stack buffer and return -4 for any message longer than
 * MU_STAGE_CAP = 8192 bytes (sign.c:360, :418-419, :705-709).
 * usage: ./t sign <len> <sigfile>   sign a <len>-byte message, print the rc,
 *                                    write the signature to <sigfile> on success
 *        ./t verify <len> <sigfile> verify <sigfile> on the <len>-byte message
 * The key pair and the message bytes are fixed (ICCS DRBG seeded with a
 * constant), so separate builds of the same set share the key pair. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"

DRNG_ctx drng_algorithm;
unsigned long long sig_get_pk_len_bytes(void), sig_get_sk_len_bytes(void), sig_get_sn_len_bytes(void);
int sig_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int sig_sign(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
int sig_verify(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long);

int main(int argc, char **argv)
{
    if (argc != 4) return 2;
    unsigned long long PK = sig_get_pk_len_bytes(), SK = sig_get_sk_len_bytes(), SN = sig_get_sn_len_bytes(), a, b;
    unsigned long long len = strtoull(argv[2], NULL, 10), sl = SN;
    unsigned char seed[48], *pk = malloc(PK), *sk = malloc(SK), *sn = malloc(SN), *m = malloc(len + 1);
    FILE *f;
    int rc;

    for (int i = 0; i < 48; i++) seed[i] = 0x5A;
    init_random_number(&drng_algorithm, seed, 48);
    if (sig_keygen(pk, &a, sk, &b)) { puts("keygen failed"); return 2; }
    for (unsigned long long i = 0; i < len; i++) m[i] = (unsigned char)(i * 7 + 1);
    if (!strcmp(argv[1], "sign")) {
        rc = sig_sign(sk, SK, m, len, sn, &sl);
        printf("sign len=%llu rc=%d\n", len, rc);
        if (rc == 0 && (f = fopen(argv[3], "wb"))) { fwrite(sn, 1, sl, f); fclose(f); }
        return 0;
    }
    if (!(f = fopen(argv[3], "rb"))) return 2;
    sl = fread(sn, 1, SN, f);
    fclose(f);
    rc = sig_verify(pk, PK, sn, sl, m, len);
    printf("verify len=%llu rc=%d\n", len, rc);
    return 0;
}
