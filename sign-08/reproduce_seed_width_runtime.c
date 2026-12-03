/* sign-08-4: during sig_keygen and sig_sign, every call of the secret-polynomial
 * sampler poly_ternary_p and of the scalar hyperball sampler sample_gauss_N is
 * intercepted (-Wl,--wrap=<namespaced symbol>) and repeated with seed bytes
 * 32..63 changed; the driver counts calls whose output is unchanged. The
 * signatures are verified as a control. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "sampler.h"
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
#define __real_poly_ternary_p CAT(__real_, poly_ternary_p)
#define __wrap_poly_ternary_p CAT(__wrap_, poly_ternary_p)
#define __real_sample_gauss_N CAT(__real_, sample_gauss_N)
#define __wrap_sample_gauss_N CAT(__wrap_, sample_gauss_N)
void __real_poly_ternary_p(poly *, const uint8_t *, uint16_t);
void __real_sample_gauss_N(uint64_t *, uint8_t *, fp96_76 *, const uint8_t *, const uint16_t, const size_t);
static int tcalls, tsame, gcalls, gsame;
static void flip(uint8_t *d, const uint8_t *s) { memcpy(d, s, CRHBYTES); for (int i = 32; i < CRHBYTES; i++) d[i] ^= 0xa5; }
void __wrap_poly_ternary_p(poly *a, const uint8_t *seed, uint16_t nonce)
{
    uint8_t s2[CRHBYTES]; poly b;
    flip(s2, seed);
    __real_poly_ternary_p(&b, s2, nonce);
    __real_poly_ternary_p(a, seed, nonce);
    tcalls++; tsame += memcmp(a, &b, sizeof b) == 0;
}
void __wrap_sample_gauss_N(uint64_t *r, uint8_t *signs, fp96_76 *sqsum, const uint8_t *seed, const uint16_t nonce, const size_t len)
{
    static uint64_t r2[2 * N + 8]; static uint8_t g2[2 * N / 8 + 8];
    uint8_t s2[CRHBYTES]; fp96_76 q2 = *sqsum;
    flip(s2, seed);
    __real_sample_gauss_N(r2, g2, &q2, s2, nonce, len);
    __real_sample_gauss_N(r, signs, sqsum, seed, nonce, len);
    gcalls++; gsame += memcmp(r, r2, len * sizeof *r) == 0 && memcmp(signs, g2, len / 8) == 0 && memcmp(sqsum, &q2, sizeof q2) == 0;
}
int main(void)
{
    uint8_t seed[48];
    memset(seed, 0x42, sizeof seed);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    unsigned long long pkl = sig_get_pk_len_bytes(), skl = sig_get_sk_len_bytes(), snl;
    unsigned char *pk = malloc(pkl), *sk = malloc(skl), *sn = malloc(sig_get_sn_len_bytes() + 64), m[32] = "DARTS seed width";
    int kg = sig_keygen(pk, &pkl, sk, &skl);
    int kt = tcalls, ks = tsame;
    int ok = 0;
    for (int i = 0; i < 4; i++) { m[31] = (unsigned char)i; ok += sig_sign(sk, skl, m, sizeof m, sn, &snl) == 0 && sig_verify(pk, pkl, sn, snl, m, sizeof m) == 0; }
    printf("DARTS%d SEEDBYTES=%d: keygen rc=%d, secret-sampler calls %d, unchanged by seed[32..63] %d; "
           "4 signatures: %d verified, scalar mask-sampler calls %d, unchanged %d\n",
           DARTS_MODE, SEEDBYTES, kg, kt, ks, ok, gcalls, gsame);
    return 0;
}
