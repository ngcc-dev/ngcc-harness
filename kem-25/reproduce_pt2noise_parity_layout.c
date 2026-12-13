/* Probe of the submitted Pt2noise (poly_get_noisem) bit layout: KDF is
 * replaced by a buffer copy, single bits are set in the message (code block 0)
 * or in the KDF output (code blocks 1..B-1), and the coefficients that change
 * are recorded. Checks whether code block b feeds coefficient
 * (b / 2eta) * n/k + pi(p) with sign + for (b mod 2eta) < eta, as Fig. 4 does,
 * for one bit order pi shared by all blocks. Storage index s is read as the
 * x-degree (s / NTT_DIM) + (s % NTT_DIM) * (n / NTT_DIM), the partial-NTT
 * layout a(x) = sum_l x^l a_l(x^(n/NTT_DIM)) of the NTT code. */
#include "api.h"
#undef KDF
#define KDF probe_kdf
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static uint8_t probe_out[64 * 64];
static void probe_kdf(uint8_t *out, int outlen, const uint8_t *in, int inlen)
{ (void)in; (void)inlen; memcpy(out, probe_out, (size_t)outlen); }
#include "sample.c"

#define NK (8 * SEED_BYTES)
#define B (2 * (PARAM_N / NK) * ETA_E)
static int coef_of(poly *r, int *sign)
{ int c = -1, n = 0; for (int i = 0; i < PARAM_N; i++) if (r->coeffs[i]) { c = i / NTT_DIM + (i % NTT_DIM) * (PARAM_N / NTT_DIM); *sign = r->coeffs[i] > 0 ? 1 : -1; n++; }
  return n == 1 ? c : -1 - n; }
int main(void)
{
    static int pi[NK];
    uint8_t msg[SEED_BYTES], seed[SEED_BYTES] = {0};
    poly r;
    int bad = 0, sign;
    for (int b = 0; b < B; b++)
        for (int p = 0; p < NK; p++) {
            memset(msg, 0, sizeof msg); memset(probe_out, 0, sizeof probe_out);
            int c;
            if (b == 0) { msg[p / 8] = (uint8_t)(1 << (p % 8)); poly_get_noisem(&r, msg, seed, 1); c = coef_of(&r, &sign); }
            else {        /* bit in block b; the parity puts the same bit in block 0: set it in msg too to cancel */
                probe_out[(b - 1) * SEED_BYTES + p / 8] = (uint8_t)(1 << (p % 8));
                msg[p / 8] = (uint8_t)(1 << (p % 8));
                poly_get_noisem(&r, msg, seed, 1); c = coef_of(&r, &sign);
            }
            if (c < 0) { if (bad++ < 5) printf("block %d bit %d: %d coefficients changed\n", b, p, -1 - c); continue; }
            int want_sign = (b % (2 * ETA_E)) < ETA_E ? 1 : -1, grp = b / (2 * ETA_E);
            if (b == 0) pi[p] = c;
            if (c != grp * NK + pi[p] || sign != want_sign) {
                if (bad++ < 5) printf("block %d bit %d -> coefficient %d sign %d; Fig. 4 layout gives %d sign %d\n",
                                      b, p, c, sign, grp * NK + pi[p], want_sign);
            }
        }
    int perm = 1; static int seen[NK]; for (int p = 0; p < NK; p++) { if (pi[p] < 0 || pi[p] >= NK || seen[pi[p]]++) perm = 0; }
    printf("PARAMS=%d n=%d n/k=%d eta=%d blocks=%d: %s; block-0 bit map %s a permutation of [0, n/k)\n", PARAMS, PARAM_N, NK, ETA_E, B,
           bad ? "layout DIFFERS from Fig. 4" : "x-degree layout matches Fig. 4 (block b at its Fig. 4 place) up to the bit order within a block", perm ? "is" : "is NOT");
    return bad != 0;
}
