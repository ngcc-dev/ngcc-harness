/* kem-33-8 (decapsulation): crypto_kem_dec zero-initialises K_bar and, when
 * SHARED_SECRET_BYTES is 64, fills it with pseudohash(512, ...) without
 * checking its status. Linked with -Wl,--wrap=malloc; when armed, the wrapper
 * fails the first allocation of the size pseudohash_512 requests for the
 * rejection-key input (lambda/8 + 32 + ciphertext + 2 bytes).
 * Controls: an unfaulted decapsulation of the same invalid ciphertext, and a
 * faulted decapsulation of the honest ciphertext, which still agrees. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "parameters.h"
#include "symmetric.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static size_t fail_size;
static int failed;

void *__wrap_malloc(size_t n)
{
    if (fail_size && n == fail_size) {
        fail_size = 0;
        failed = 1;
        return NULL;
    }
    return __real_malloc(n);
}

static int zero(const uint8_t *a) { for (int i = 0; i < CRYPTO_BYTES; i++) if (a[i]) return 0; return 1; }

int main(void)
{
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], ct[CRYPTO_CIPHERTEXTBYTES];
    uint8_t ss[CRYPTO_BYTES], k_h[CRYPTO_BYTES], k_c[CRYPTO_BYTES], k_f[CRYPTO_BYTES], seed[48];
    size_t sz = PARAM_SECURITY_BYTES + 32 + (CRYPTO_CIPHERTEXTBYTES) + 2;
    int rc_h, f_h, rc_c, rc_f, f_f;

    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(5 * i + 7);
    prng_init(seed, NULL, 48, 0);       /* the API never seeds this PRNG itself (kem-33-3) */
    crypto_kem_keypair(pk, sk);
    crypto_kem_enc(ct, ss, pk);

    failed = 0; fail_size = sz;
    rc_h = crypto_kem_dec(k_h, ct, sk);
    f_h = failed; fail_size = 0;

    ct[0] ^= 1;                         /* invalid: a bit in the compared prefix of u */
    rc_c = crypto_kem_dec(k_c, ct, sk);
    failed = 0; fail_size = sz;
    rc_f = crypto_kem_dec(k_f, ct, sk);
    f_f = failed; fail_size = 0;

    printf("ss_bytes=%d honest_faulted: rc=%d failed=%d agrees=%d invalid_control: rc=%d zero=%d "
           "invalid_faulted: rc=%d failed=%d zero=%d\n", CRYPTO_BYTES, rc_h, f_h, !memcmp(k_h, ss, CRYPTO_BYTES),
           rc_c, zero(k_c), rc_f, f_f, zero(k_f));
    return 0;
}
