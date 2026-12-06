/*
 * Optimized (AVX2) Reed-Muller decoder of TriQ-128: peak-search width (M = 3).
 * Linked against one tree's unmodified optimized reed_muller.c, and (with
 * -DWITH_REF) the reference reed_muller.c with its symbols renamed ref_*.
 *
 *  rt     noiseless round trip of random messages (opt encode -> opt decode)
 *  width  block 0 at distance t from cw(a) and 64M - t from cw(b), t = 32M-1
 *  sweep  random (a,b,t) with 65 <= t <= 32M-1, error inside supp(cw(a)+cw(b))
 *  bsc    random messages with BSC(p) noise; opt vs reference decoder
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "parameters.h"
#include "reed_muller.h"

#define M ((PARAM_N2 + 127) / 128)
#ifdef WITH_REF
void ref_reed_muller_decode(uint64_t *msg, const uint64_t *cdw);
#endif

static uint64_t msg[VEC_N1_SIZE_64 + 4] __attribute__((aligned(32)));
static uint64_t out[VEC_N1_SIZE_64 + 4] __attribute__((aligned(32)));
static uint64_t out2[VEC_N1_SIZE_64 + 4] __attribute__((aligned(32)));
static uint64_t cdw[VEC_N1N2_SIZE_64 + 8] __attribute__((aligned(32)));
static uint64_t cdw2[VEC_N1N2_SIZE_64 + 8] __attribute__((aligned(32)));

static uint64_t rs = 0x9E3779B97F4A7C15ULL;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static int bit(const uint64_t *v, int i) { return (v[i / 64] >> (i % 64)) & 1; }
static void flip(uint64_t *v, int i) { v[i / 64] ^= 1ULL << (i % 64); }

static void enc_byte0(uint64_t *c, uint8_t a)
{
    memset(msg, 0, sizeof msg);
    ((uint8_t *)msg)[0] = a;
    memset(c, 0, sizeof cdw);
    reed_muller_encode(c, msg);
}

/* Decode block 0 holding cw(a) with t flips inside supp(cw(a)+cw(b)); returns opt byte, *r = ref byte. */
static int pair(uint8_t a, uint8_t b, int t, int random_positions, int *r)
{
    static int S[PARAM_N2];
    int ns = 0;
    enc_byte0(cdw2, b);
    enc_byte0(cdw, a);
    for (int i = 0; i < PARAM_N2; i++)
        if (bit(cdw, i) != bit(cdw2, i)) S[ns++] = i;
    if (random_positions)
        for (int i = ns - 1; i > 0; i--) { int j = (int)(rnd() % (uint64_t)(i + 1)); int x = S[i]; S[i] = S[j]; S[j] = x; }
    for (int i = 0; i < t && i < ns; i++) flip(cdw, S[i]);
    memset(out, 0, sizeof out);
    reed_muller_decode(out, cdw);
    *r = -1;
#ifdef WITH_REF
    memset(out2, 0, sizeof out2);
    ref_reed_muller_decode(out2, cdw);
    *r = ((uint8_t *)out2)[0];
#endif
    return ((uint8_t *)out)[0];
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "rt";
    if (!strcmp(mode, "rt")) {
        unsigned long wrong = 0, tot = 0, b7 = 0;
        for (int v = 0; v < 256; v++) {
            uint8_t *m = (uint8_t *)msg;
            memset(msg, 0, sizeof msg);
            for (int i = 0; i < VEC_N1_SIZE_BYTES; i++) m[i] = (uint8_t)rnd();
            memset(cdw, 0, sizeof cdw);
            reed_muller_encode(cdw, msg);
            memset(out, 0, sizeof out);
            reed_muller_decode(out, cdw);
            for (int i = 0; i < VEC_N1_SIZE_BYTES; i++) {
                uint8_t o = ((uint8_t *)out)[i];
                tot++;
                if (o != m[i]) { wrong++; b7 += (o ^ m[i]) == 0x80; }
            }
        }
        printf("rt M=%d: %lu/%lu bytes wrong, %lu differ only in bit 7\n", M, wrong, tot, b7);
        return wrong != 0;
    }
    if (!strcmp(mode, "width")) {
        int t = 32 * M - 1, r;
        int o = pair(0x62, 0x10, t, 0, &r);
        printf("width M=%d: block at distance %d from cw(0x62), %d from cw(0x10): optimized 0x%02x, reference %s%02x\n",
               M, t, 64 * M - t, o, r < 0 ? "n/a " : "0x", r < 0 ? 0 : r);
        return o != 0x62;
    }
    if (!strcmp(mode, "sweep")) {
        int N = argc > 2 ? atoi(argv[2]) : 20000, wrong = 0, refwrong = 0, tried = 0;
        int lo = 65, hi = 32 * M - 1;
        for (int k = 0; k < N; k++) {
            uint8_t a = (uint8_t)rnd(), b = (uint8_t)rnd();
            if (((a ^ b) & 0x7f) == 0) continue; /* need a weight-64M difference */
            int t = lo + (int)(rnd() % (uint64_t)(hi - lo + 1)), r;
            int o = pair(a, b, t, 1, &r);
            tried++;
            wrong += o != a;
            refwrong += r >= 0 && r != a;
        }
        printf("sweep M=%d: %d blocks with %d..%d errors (inside the radius): optimized wrong %d, reference wrong %d\n",
               M, tried, lo, hi, wrong, refwrong);
        return 0;
    }
    if (!strcmp(mode, "bsc")) {
        double p = argc > 2 ? atof(argv[2]) : 0.33746;
        long N = argc > 3 ? atol(argv[3]) : 20000;
        uint64_t thr = (uint64_t)(p * 18446744073709551616.0);
        long blocks = 0, dis = 0, ofail = 0, rfail = 0;
        for (long k = 0; k < N; k++) {
            uint8_t *m = (uint8_t *)msg;
            memset(msg, 0, sizeof msg);
            for (int i = 0; i < VEC_N1_SIZE_BYTES; i++) m[i] = (uint8_t)rnd();
            memset(cdw, 0, sizeof cdw);
            reed_muller_encode(cdw, msg);
            for (int i = 0; i < PARAM_N1 * PARAM_N2; i++)
                if (rnd() < thr) flip(cdw, i);
            memset(out, 0, sizeof out);
            reed_muller_decode(out, cdw);
#ifdef WITH_REF
            memset(out2, 0, sizeof out2);
            ref_reed_muller_decode(out2, cdw);
#endif
            for (int i = 0; i < VEC_N1_SIZE_BYTES; i++) {
                uint8_t o = ((uint8_t *)out)[i], r = ((uint8_t *)out2)[i];
                blocks++;
                ofail += o != m[i];
                rfail += r != m[i];
                dis += o != r;
            }
        }
        printf("bsc M=%d p=%.5f: %ld blocks; optimized failures %ld, reference failures %ld, disagreements %ld\n",
               M, p, blocks, ofail, rfail, dis);
        return 0;
    }
    return 2;
}
