/* kem-24: message coding written from the specification, linked in place of
 * the submitted poly_frommsg/poly_tomsg (poly.c is compiled with those two
 * renamed). Physical pp. 7 and 9-11:
 *   eq. (1.5)  BytesToBits: b_i = floor(B[i/8] / 2^(i mod 8)) mod 2
 *   eq. (1.6)  BitsToBytes: B_i = sum_j b[8i+j] 2^j
 *   eq. (1.7)  G2 = [[q/2, 0, q/4, beta], [0, q/2, beta, q/4]]  (q = 2^eq)
 *   Alg. 5     c = G2 m mod q
 *   Alg. 6     Phase 1: minimum-distance decoding of (c mod q/2) to G1 v;
 *              Phase 2: delta = c - G1 (m2,m3) mod+- q, m0 = |dx| >= q/4,
 *              m1 = |dy| >= q/4 (lines 12-13, floor(|d|/(q/4)), read as a bit)
 *   Alg. 7/8   c[i], c[i+n/2] <-> (m[4i], m[4i+1], m[4i+2], m[4i+3])
 * Compile-time switches select the two points where the submitted code differs:
 *   SPEC_ORDER=1  m[4i+k] is bit (4i+k) mod 8 of byte 4i/8 (eq. 1.5);
 *   SPEC_ORDER=0  the submitted order, bit (4i mod 8) + 3 - k (poly.c:142-145);
 *   SPEC_CONST=1  q/2 and q/4 of eq. (1.7);
 *   SPEC_CONST=0  the submitted (q-1)/2 and (q-1)/4 (minal.c:6-12).
 * The decoder always uses Algorithm 6 with the encoder's constants. */
#include <stdint.h>
#include <stdlib.h>
#include "params.h"
#include "poly.h"

#ifndef MINAL_BETA_SPEC
#error "define MINAL_BETA_SPEC (Table 1 beta)"
#endif
#define QQ ((long)SCABBARD_Q + 1)                 /* q = 2^eq; SCABBARD_Q is the mask q-1 */
#if SPEC_CONST
#define HALF (QQ / 2)
#define QUART (QQ / 4)
#else
#define HALF ((QQ - 1) / 2)
#define QUART ((QQ - 1) / 4)
#endif

static long modq(long a, long m) { a %= m; return a < 0 ? a + m : a; }
static long cmod(long a, long m) { a = modq(a, m); return a >= m / 2 ? a - m : a; }   /* mod+- */

static int bitpos(int i)          /* position of message bit i inside its byte */
{
#if SPEC_ORDER
    return i % 8;
#else
    return (i / 4 % 2) * 4 + 3 - i % 4;
#endif
}

void poly_frommsg(poly *r, const uint8_t msg[SCABBARD_INDCPA_MSGBYTES])
{
    for (int i = 0; i < SCABBARD_N / 2; i++) {
        int m[4];
        for (int k = 0; k < 4; k++) m[k] = (msg[(4 * i + k) / 8] >> bitpos(4 * i + k)) & 1;
        r->coeffs[i] = (uint16_t)modq(HALF * m[0] + QUART * m[2] + MINAL_BETA_SPEC * m[3], QQ);
        r->coeffs[i + SCABBARD_N / 2] = (uint16_t)modq(HALF * m[1] + MINAL_BETA_SPEC * m[2] + QUART * m[3], QQ);
    }
}

void poly_tomsg(uint8_t msg[SCABBARD_INDCPA_MSGBYTES], const poly *v)
{
    for (int i = 0; i < SCABBARD_INDCPA_MSGBYTES; i++) msg[i] = 0;
    for (int i = 0; i < SCABBARD_N / 2; i++) {
        long c0 = v->coeffs[i], c1 = v->coeffs[i + SCABBARD_N / 2];
        long best = -1; int bv = 0;
        for (int w = 0; w < 4; w++) {           /* Phase 1 over (m2, m3) = (w>>1, w&1) */
            long g0 = QUART * (w >> 1) + MINAL_BETA_SPEC * (w & 1), g1 = MINAL_BETA_SPEC * (w >> 1) + QUART * (w & 1);
            long d0 = cmod(modq(c0, HALF) - g0, HALF), d1 = cmod(modq(c1, HALF) - g1, HALF);
            long d = d0 * d0 + d1 * d1;
            if (best < 0 || d < best) { best = d; bv = w; }
        }
        int m2 = bv >> 1, m3 = bv & 1;
        long dx = cmod(c0 - (QUART * m2 + MINAL_BETA_SPEC * m3), QQ);
        long dy = cmod(c1 - (MINAL_BETA_SPEC * m2 + QUART * m3), QQ);
        int m[4] = { labs(dx) >= QUART, labs(dy) >= QUART, m2, m3 };
        for (int k = 0; k < 4; k++) msg[(4 * i + k) / 8] |= (uint8_t)(m[k] << bitpos(4 * i + k));
    }
}
