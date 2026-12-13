/* Rejection-status driver: decapsulate an honest ciphertext, a second honest
 * ciphertext (control) and the first with one bit flipped at three positions
 * (first byte, middle, last byte). For each it prints the kem_dec return code
 * of two calls, whether the key was written (differs from the 0xA5 fill),
 * whether it equals the encapsulated key and whether the repeat gives the same
 * key. Uses only the API_PKC entry points and the official ICCS DRBG. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"

DRNG_ctx drng_algorithm;
int kem_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kem_enc(unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *,
            unsigned long long *);
int kem_dec(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *,
            unsigned long long *);

#define BUF (1u << 20)
static unsigned char pk[BUF], sk[BUF], ct[BUF], ct2[BUF];
static unsigned long long pkl = BUF, skl = BUF, ctl = BUF, ssl = 64;

static void trial(const char *label, unsigned char *c, const unsigned char *ss)
{
    unsigned char a[64], b[64], fill[64];
    unsigned long long n = 64;
    memset(fill, 0xA5, sizeof fill); memcpy(a, fill, 64); memcpy(b, fill, 64);
    int r1 = kem_dec(sk, skl, c, ctl, a, &n);
    int r2 = kem_dec(sk, skl, c, ctl, b, &n);
    printf("%s: kem_dec=%d,%d key_written=%d equals_encapsulated=%d repeat_same=%d\n", label, r1, r2,
           memcmp(a, fill, ssl) != 0, memcmp(a, ss, ssl) == 0, memcmp(a, b, ssl) == 0);
}

int main(void)
{
    unsigned char seed[48], ss[64], ss2[64];
    unsigned long long ctl2 = BUF, ssl2 = 64;
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(5 * i + 1);
    init_random_number(&drng_algorithm, seed, 48);
    if (kem_keygen(pk, &pkl, sk, &skl) || kem_enc(pk, pkl, ss, &ssl, ct, &ctl) ||
        kem_enc(pk, pkl, ss2, &ssl2, ct2, &ctl2) || ssl > 64) { puts("setup failed"); return 1; }
    printf("sizes: pk=%llu sk=%llu ct=%llu ss=%llu\n", pkl, skl, ctl, ssl);
    trial("honest", ct, ss);
    trial("control", ct2, ss2);
    unsigned long long pos[3] = { 0, ctl / 2, ctl - 1 };
    for (int i = 0; i < 3; i++) {
        char lab[32];
        snprintf(lab, sizeof lab, "flipped@%llu", pos[i]);
        ct[pos[i]] ^= 1; trial(lab, ct, ss); ct[pos[i]] ^= 1;
    }
    return 0;
}
