/* kem-16 driver: HARE's API_PKC kem_dec returns -1 when the FO re-encryption
 * check fails, although decapsulation has already written the implicit-
 * rejection key K_bar.
 *
 * Honest key pair and encapsulation; then, for the honest ciphertext and for
 * the same ciphertext with one bit flipped, prints the kem_dec return code,
 * whether the output equals the encapsulated key, whether it was written
 * (differs from the 0xA5 fill), and whether a repeated call and the core's
 * crypto_kem_dec (always 0) give the same key. A second honest encapsulation
 * is a control. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
int kem_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kem_enc(unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *,
            unsigned long long *);
int kem_dec(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *,
            unsigned long long *);

static unsigned long long pkl = CRYPTO_PUBLICKEYBYTES, skl = CRYPTO_SECRETKEYBYTES;
static unsigned long long ctl = CRYPTO_CIPHERTEXTBYTES, ssl = CRYPTO_BYTES;
static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];

static void trial(const char *label, unsigned char *ct, const unsigned char *ss)
{
    unsigned char a[CRYPTO_BYTES], b[CRYPTO_BYTES], c[CRYPTO_BYTES], fill[CRYPTO_BYTES];
    unsigned long long n = 0;
    memset(fill, 0xA5, sizeof fill);
    memcpy(a, fill, sizeof a); memcpy(b, fill, sizeof b); memcpy(c, fill, sizeof c);
    int r1 = kem_dec(sk, skl, ct, ctl, a, &n);
    int r2 = kem_dec(sk, skl, ct, ctl, b, &n);
    int r3 = crypto_kem_dec(c, ct, sk);
    printf("%s: kem_dec=%d,%d crypto_kem_dec=%d key_written=%d equals_encapsulated=%d repeat_same=%d core_same=%d\n",
           label, r1, r2, r3, memcmp(a, fill, sizeof a) != 0, memcmp(a, ss, sizeof a) == 0,
           memcmp(a, b, sizeof a) == 0, memcmp(a, c, sizeof a) == 0);
}

int main(void)
{
    unsigned char seed[48], ct[CRYPTO_CIPHERTEXTBYTES], ct2[CRYPTO_CIPHERTEXTBYTES];
    unsigned char ss[CRYPTO_BYTES], ss2[CRYPTO_BYTES];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(5 * i + 1);
    init_random_number(&drng_algorithm, seed, 48);
    if (kem_keygen(pk, &pkl, sk, &skl) || kem_enc(pk, pkl, ss, &ssl, ct, &ctl) ||
        kem_enc(pk, pkl, ss2, &ssl, ct2, &ctl)) { puts("setup failed"); return 1; }
    trial("honest", ct, ss);
    trial("control", ct2, ss2);
    ct[0] ^= 1;
    trial("flipped", ct, ss);
    return 0;
}
