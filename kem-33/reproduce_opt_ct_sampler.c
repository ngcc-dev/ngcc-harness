/* kem-33-1 (optimized trees): count the XOF requests that the submitted
 * qube_dk_pke_from_string makes while re-expanding the private support from
 * the stored seed, as every decapsulation does (qube.c -> parsing.c ->
 * vect_generate_random_support1). Linked with -Wl,--wrap=xof_get_bytes, which
 * only counts the calls. Control: the same seed gives the same count twice. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <immintrin.h>
#include "parameters.h"
#include "parsing.h"
#include "symmetric.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
static unsigned calls;
void __real_xof_get_bytes(shake256_xof_ctx *c, uint8_t *o, uint32_t n);
void __wrap_xof_get_bytes(shake256_xof_ctx *c, uint8_t *o, uint32_t n)
{
    calls++;
    __real_xof_get_bytes(c, o, n);
}

int main(void)
{
    static __m256i y[VEC_N_256_NUM_WORDS];
    uint8_t dk[SEED_BYTES];
    unsigned hist[4] = {0}, repeat_ok = 1;

    for (unsigned i = 0; i < 256; i++) {
        unsigned c1;
        memset(dk, 0, sizeof dk);
        dk[0] = (uint8_t)i;
        calls = 0;
        qube_dk_pke_from_string((uint64_t *)y, dk);
        c1 = calls;
        calls = 0;
        qube_dk_pke_from_string((uint64_t *)y, dk);
        repeat_ok &= calls == c1;
        hist[c1 < 3 ? c1 : 3]++;
    }
    printf("w_y=%d one=%u two=%u more=%u repeat_ok=%u\n", PARAM_OMEGA_Y1, hist[1], hist[2], hist[3], repeat_ok);
    return 0;
}
