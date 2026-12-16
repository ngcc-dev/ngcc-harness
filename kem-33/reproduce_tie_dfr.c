/* Driver for a copy of the submitted reference reed_muller.c and reed_solomon.c.
 * Build: gcc -I<flat copy of the set's headers and sources> reproduce_tie_dfr.c reed_solomon.c gf.c fft.c crypto_memset.c
 * Modes:
 *   tie              exact two-way ties: for every partner index j = 1..127 one error word e_j of weight
 *                    32*MULTIPLICITY inside the support of the codeword of byte j, so that the sent codeword
 *                    and the sent codeword + c_j are equally near; every byte B is sent in block 0 and
 *                    decoded by reed_muller_decode
 *   rs HEX ...       low 7 bits of every Reed-Solomon symbol of the given messages (reed_solomon_encode)
 *   mc w0 w1 N seed  per-weight decoding-failure counts for all 128 values of the low 7 bits of the sent
 *                    byte, uniform errors of weight w on one block; every sample with a tie or a failure is
 *                    also decoded for one random byte through the submitted per-block steps and compared
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "reed_muller.c"
#include "reed_solomon.h"

#define NB (128 * MULTIPLICITY)
static uint64_t s4[4];
static inline uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }
static uint64_t nxt(void) {
    uint64_t r = rotl(s4[1] * 5, 7) * 9, t = s4[1] << 17;
    s4[2] ^= s4[0]; s4[3] ^= s4[1]; s4[1] ^= s4[2]; s4[0] ^= s4[3]; s4[2] ^= t; s4[3] = rotl(s4[3], 45);
    return r;
}
static void seedrng(uint64_t seed) {
    for (int i = 0; i < 4; i++) {
        seed += 0x9e3779b97f4a7c15ULL; uint64_t z = seed;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL; z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL; s4[i] = z ^ (z >> 31);
    }
}
static uint32_t below(uint32_t n) { return (uint32_t)(((nxt() >> 32) * (uint64_t)n) >> 32); }

static uint64_t cdw[VEC_N1N2_SIZE_64 + 1], msgw[VEC_N1_SIZE_64 + 1], outw[VEC_N1_SIZE_64 + 1];

/* decode block 0 of the received word (byte B sent in block 0, zero bytes elsewhere) plus error e */
static int decode_block0(int B, const uint8_t *e) {
    memset(msgw, 0, sizeof msgw); memset(cdw, 0, sizeof cdw); memset(outw, 0, sizeof outw);
    ((uint8_t *)msgw)[0] = (uint8_t)B;
    reed_muller_encode(cdw, msgw);
    uint8_t *c = (uint8_t *)cdw;
    for (int p = 0; p < NB; p++)
        if (e[p]) c[p >> 3] ^= (uint8_t)(1u << (p & 7));
    reed_muller_decode(outw, cdw);
    return ((uint8_t *)outw)[0];
}

/* one block through the submitted per-block steps of reed_muller_decode (encode, expand_and_sum,
 * hadamard, first-entry fix, find_peaks) */
static int decode_one(int B, const uint8_t *e) {
    rm_codeword_t blk[MULTIPLICITY];
    for (int k = 0; k < MULTIPLICITY; k++) encode(&blk[k], B);
    for (int p = 0; p < NB; p++)
        if (e[p]) blk[p >> 7].u8[(p & 127) >> 3] ^= (uint8_t)(1u << (p & 7));
    rm_expanded_cdw ex, tf;
    expand_and_sum(&ex, blk);
    hadamard(&ex, &tf);
    tf[0] -= 64 * MULTIPLICITY;
    return find_peaks(&tf);
}

/* error-only transform F(k) = sum_x (MULT - 2 c_x) (-1)^{<k,x>} */
static void transform_of(const uint8_t *e, int32_t F[128]) {
    int c[128] = {0};
    for (int p = 0; p < NB; p++) c[p & 127] += e[p];
    for (int k = 0; k < 128; k++) F[k] = MULTIPLICITY - 2 * c[k];
    for (int h = 1; h < 128; h <<= 1)
        for (int i = 0; i < 128; i += 2 * h)
            for (int j = i; j < i + h; j++) { int32_t x = F[j], y = F[j + h]; F[j] = x + y; F[j + h] = x - y; }
}

static int mode_tie(void) {
    /* bit p of block 0 belongs to RM position p & 127 (copy p >> 7) */
    static uint8_t cj[NB], e[NB];
    long lost_by_a[128] = {0}, mism = 0, lost = 0, total = 0;
    for (int j = 1; j < 128; j++) {
        memset(e, 0, sizeof e);
        decode_block0(j, e);             /* fills cdw with the codeword of byte j */
        const uint8_t *c = (const uint8_t *)cdw;
        int sup[NB], ns = 0;
        for (int p = 0; p < NB; p++) { cj[p] = (uint8_t)(c[p >> 3] >> (p & 7) & 1); if (cj[p]) sup[ns++] = p; }
        if (ns != 64 * MULTIPLICITY) { printf("codeword weight %d\n", ns); return 1; }
        int ok = 0;
        for (int attempt = 0; attempt < 1000 && !ok; attempt++) {
            seedrng(1000 * (uint64_t)j + (uint64_t)attempt);
            for (int i = ns - 1; i > 0; i--) { int r = (int)below((uint32_t)(i + 1)); int t = sup[i]; sup[i] = sup[r]; sup[r] = t; }
            memset(e, 0, sizeof e);
            for (int i = 0; i < ns / 2; i++) e[sup[i]] = 1;
            int32_t F[128]; transform_of(e, F);
            int32_t M = 0; int nk = 0, kk[128];
            for (int k = 0; k < 128; k++) { int32_t v = F[k] < 0 ? -F[k] : F[k]; if (v > M) { M = v; nk = 0; } if (v == M) kk[nk++] = k; }
            ok = (nk == 2 && kk[0] == 0 && kk[1] == j && F[0] > 0);
        }
        if (!ok) { printf("no exact two-way tie found for j=%d\n", j); return 1; }
        for (int B = 0; B < 256; B++) {
            int got = decode_block0(B, e);
            int a = B & 127, pred_lost = ((a ^ j) < a);
            if (got != B && got != (B ^ j)) mism++;
            if ((got == (B ^ j)) != pred_lost) mism++;
            lost += (got != B); total++;
            if (B < 128) lost_by_a[a] += (got != B);
        }
    }
    printf("tie MULTIPLICITY=%d errors=%d partners=127 bytes=256 lost=%ld total=%ld rule_mismatches=%ld lost_00=%ld lost_40=%ld lost_7f=%ld\n",
           MULTIPLICITY, 32 * MULTIPLICITY, lost, total, mism, lost_by_a[0], lost_by_a[64], lost_by_a[127]);
    return mism != 0;
}

static int mode_rs(int argc, char **argv) {
    for (int i = 2; i < argc; i++) {
        uint64_t m64[(PARAM_K + 7) / 8 + 1], c64[(PARAM_N1 + 7) / 8 + 1];
        memset(m64, 0, sizeof m64); memset(c64, 0, sizeof c64);
        uint8_t *m = (uint8_t *)m64, *c = (uint8_t *)c64;
        if ((int)strlen(argv[i]) != 2 * PARAM_K) { printf("bad message length\n"); return 1; }
        for (int k = 0; k < PARAM_K; k++) { unsigned v; sscanf(argv[i] + 2 * k, "%2x", &v); m[k] = (uint8_t)v; }
        reed_solomon_encode((void *)c64, (void *)m64);
        int n127 = 0;
        printf("rs n1=%d k=%d low7=", PARAM_N1, PARAM_K);
        for (int k = 0; k < PARAM_N1; k++) { printf("%s%d", k ? "," : "", c[k] & 127); n127 += (c[k] & 127) == 127; }
        printf(" count127=%d systematic_match=%d\n", n127, memcmp(c + PARAM_N1 - PARAM_K, m, PARAM_K) == 0);
    }
    return 0;
}

static int mode_mc(char **argv) {
    int w0 = atoi(argv[2]), w1 = atoi(argv[3]); long N = atol(argv[4]);
    seedrng(strtoull(argv[5], 0, 10));
    static uint8_t e[NB]; int pos[NB]; int32_t F[128];
    long mism = 0, checked = 0;
    for (int w = w0; w <= w1; w++) {
        long cnt[128] = {0};
        for (long tr = 0; tr < N; tr++) {
            memset(e, 0, sizeof e);
            for (int i = 0; i < NB; i++) pos[i] = i;
            for (int i = 0; i < w; i++) { int j = i + (int)below((uint32_t)(NB - i)); int t = pos[i]; pos[i] = pos[j]; pos[j] = t; e[pos[i]] = 1; }
            transform_of(e, F);
            int32_t M = 0; int nk = 0, kk[128];
            for (int k = 0; k < 128; k++) { int32_t v = F[k] < 0 ? -F[k] : F[k]; if (v > M) { M = v; nk = 0; } if (v == M) kk[nk++] = k; }
            int zero_in = 0;
            for (int i = 0; i < nk; i++) zero_in |= kk[i] == 0;
            uint8_t fl[128];
            if (zero_in && F[0] > 0 && nk == 1) continue;           /* every byte decodes */
            if (!zero_in || F[0] <= 0) memset(fl, 1, sizeof fl);    /* every byte fails */
            else for (int a = 0; a < 128; a++) { fl[a] = 0; for (int i = 0; i < nk; i++) if (kk[i] && (kk[i] ^ a) < a) { fl[a] = 1; break; } }
            for (int a = 0; a < 128; a++) cnt[a] += fl[a];
            int B = (int)below(256);                                /* cross-check with the submitted decoder */
            mism += (decode_one(B, e) != B) != fl[B & 127]; checked++;
        }
        printf("%d %ld", w, N);
        for (int a = 0; a < 128; a++) printf(" %ld", cnt[a]);
        printf("\n"); fflush(stdout);
    }
    fprintf(stderr, "mccheck %ld %ld\n", checked, mism);
    return mism != 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "tie")) return mode_tie();
    if (argc >= 3 && !strcmp(argv[1], "rs")) return mode_rs(argc, argv);
    if (argc == 6 && !strcmp(argv[1], "mc")) return mode_mc(argv);
    fprintf(stderr, "usage: tie | rs HEX... | mc w0 w1 N seed\n");
    return 2;
}
