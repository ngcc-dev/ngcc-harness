/* kem-24-1: per-coordinate possible-success range of the submitted Minal B2 decoder,
 * scanned at step 1 so the result is valid at every level.  (kem-24/reproduce_dfr_decoder.c
 * steps the grid by 4, which is only valid at Scabbard-256, where 2^(eq-ep) = 4.)
 *
 * Builds the full q x q decode table of the unmodified shipped minal.c and records, for
 * every row t0 and every column t1, which of the 16 symbol values the decoder can return
 * there.  A noise value e on coordinate 0 can possibly decode correctly iff some symbol v
 * and some t1 give decode(cw_v[0]+e, t1) == v, i.e. iff row (cw_v[0]+e) mod q contains v.
 * Outside the printed interval no symbol decodes on that coordinate, whatever the other
 * coordinate carries, so the message fails.
 *
 * Prints: SURE_FAILURE_OUTSIDE <lo> <hi> q <q> holes <n>
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include "params.h"
#include "minal.h"

#define QQ (SCABBARD_Q + 1)

static int16_t CW[16][2];

static unsigned dec2(int t0, int t1)
{
    int16_t t[2];
    t[0] = (int16_t)t0;
    t[1] = (int16_t)t1;
    return minal_b2_code_decode(t) & 15u;
}

int main(void)
{
    int i, v;

    for (v = 0; v < 16; v++) {
        uint8_t bits[4] = {(uint8_t)((v >> 3) & 1), (uint8_t)((v >> 2) & 1),
                           (uint8_t)((v >> 1) & 1), (uint8_t)(v & 1)};
        minal_b2_code_encode(CW[v], bits);
        CW[v][0] = (int16_t)(((int)CW[v][0]) & SCABBARD_Q);
        CW[v][1] = (int16_t)(((int)CW[v][1]) & SCABBARD_Q);
    }

    uint16_t *rowhas = calloc((size_t)QQ, sizeof(uint16_t));
    uint16_t *colhas = calloc((size_t)QQ, sizeof(uint16_t));
    if (!rowhas || !colhas)
        return 1;

#pragma omp parallel
    {
        uint16_t *lcol = calloc((size_t)QQ, sizeof(uint16_t));
        if (!lcol)
            abort();
#pragma omp for schedule(dynamic, 32)
        for (int t0 = 0; t0 < QQ; t0++) {
            uint16_t r = 0;
            for (int t1 = 0; t1 < QQ; t1++) {
                unsigned d = dec2(t0, t1);
                r |= (uint16_t)(1u << d);
                lcol[t1] |= (uint16_t)(1u << d);
            }
            rowhas[t0] = r;
        }
#pragma omp critical
        {
            for (int t1 = 0; t1 < QQ; t1++)
                colhas[t1] |= lcol[t1];
        }
        free(lcol);
    }

    unsigned char *ok0 = calloc((size_t)QQ, 1), *ok1 = calloc((size_t)QQ, 1);
    if (!ok0 || !ok1)
        return 1;
    for (i = 0; i < QQ; i++) {
        int e = i - QQ / 2;
        for (v = 0; v < 16; v++) {
            int r = ((CW[v][0] + e) % QQ + QQ) % QQ;
            int c = ((CW[v][1] + e) % QQ + QQ) % QQ;
            if (rowhas[r] & (1u << v))
                ok0[i] = 1;
            if (colhas[c] & (1u << v))
                ok1[i] = 1;
        }
    }
    int lo0 = QQ, hi0 = -1, lo1 = QQ, hi1 = -1, holes = 0;
    for (i = 0; i < QQ; i++) {
        if (ok0[i]) {
            if (i < lo0) lo0 = i;
            if (i > hi0) hi0 = i;
        }
        if (ok1[i]) {
            if (i < lo1) lo1 = i;
            if (i > hi1) hi1 = i;
        }
    }
    for (i = lo0; i <= hi0; i++)
        holes += !ok0[i];
    for (i = lo1; i <= hi1; i++)
        holes += !ok1[i];
    int lo = lo0 < lo1 ? lo0 : lo1, hi = hi0 > hi1 ? hi0 : hi1;
    printf("coord0 [%d, %d] coord1 [%d, %d]\n",
           lo0 - QQ / 2, hi0 - QQ / 2, lo1 - QQ / 2, hi1 - QQ / 2);
    printf("SURE_FAILURE_OUTSIDE %d %d q %d holes %d\n", lo - QQ / 2, hi - QQ / 2, QQ, holes);
    return 0;
}
