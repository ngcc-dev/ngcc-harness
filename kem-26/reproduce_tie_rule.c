/* kem-26: the inner decoder breaks exact ties by symbol index, so whether an error word decodes
 * depends on the message, although section 2.7.3 says the dither makes the failure analysis
 * hold uniformly over all messages.  Linked against the submitted code_layer.c, unchanged.
 *   ./w decode     : one error word E with (n1-k1)/2 strictly wrong blocks and one exactly tied
 *                    block (reliability 1/2 >= tau, not an erasure candidate) is added to the
 *                    codewords of m = 0, m = (0xFF,0,...,0) and 64 random messages, and decoded
 *                    by nss_hqc_code_decode.  Prediction: decodes iff bit 1 of the tied block's
 *                    RS symbol is 0.  Also checks that the quantiser round trip with the dither
 *                    removed does not depend on the code bit or the dither bit.
 *   ./w mc MODEL P TAU N SEED : N independent inner blocks; MODEL 1 = the specification's proxy
 *                    (RM(1,7), each of the 128 coordinates flipped with P, Theorem 9),
 *                    MODEL 0 = majority-quantiser residue (uniform over the 16 five-bit words of
 *                    weight <= 2) XOR Bernoulli(P) on each of the 5 copies.  Prints the block
 *                    statistics and Eq. (67) for the all-0x00, uniform and all-0xFF messages. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include "params.h"
#include "nss_hqc_core.h"
#include "code_layer.h"

#define BLKBITS (128u * NSS_HQC_MULT)
static void setbit(uint8_t *a, uint32_t pos) { a[pos >> 3] ^= (uint8_t)(1u << (pos & 7u)); }
static int par7(unsigned x) { return __builtin_parity(x & 127u); }

/* flip all copies of `cnt` coordinates among those where symbol 0x02 differs from 0x00
 * (odd points), chosen by an LCG from `seed`; returns 0 if the maximiser set relative to
 * symbol 0 is exactly {0x00, 0x02} (cnt = 32) or {0x02} (cnt = 33) */
static int make_block(uint8_t *E, uint32_t blk, int cnt, unsigned seed)
{
    int odd[64], sel[128] = {0}, n = 0;
    for (int p = 1; p < 128; p += 2) odd[n++] = p;
    for (int i = 63; i > 0; i--) { seed = seed * 1103515245u + 12345u; int j = (int)((seed >> 8) % (unsigned)(i + 1)); int t = odd[i]; odd[i] = odd[j]; odd[j] = t; }
    for (int i = 0; i < cnt; i++) sel[odd[i]] = 1;
    int best = -100000, nb = 0, bsym[256];
    for (int sy = 0; sy < 256; sy++) {
        int corr = 0;
        for (int p = 0; p < 128; p++) { int exp = (sy & 1) ^ par7((unsigned)(sy >> 1) & (unsigned)p); corr += (sel[p] == exp ? 1 : -1) * (int)NSS_HQC_MULT; }
        if (corr > best) { best = corr; nb = 0; }
        if (corr == best) bsym[nb++] = sy;
    }
    if (cnt == 32 && !(nb == 2 && bsym[0] == 0 && bsym[1] == 2 && best == 320)) return -1;
    if (cnt == 33 && !(nb == 1 && bsym[0] == 2 && best == 330)) return -1;
    for (int p = 0; p < 128; p++) if (sel[p]) for (unsigned r = 0; r < NSS_HQC_MULT; r++) setbit(E, blk * BLKBITS + (uint32_t)p * NSS_HQC_MULT + r);
    return 0;
}

static int decode_test(void)
{
    static uint8_t E[NSS_HQC_NC_BYTES], cw[NSS_HQC_NC_BYTES], m[NSS_HQC_MSG_BYTES], out[NSS_HQC_MSG_BYTES];
    unsigned radius = (NSS_HQC_N1 - NSS_HQC_K1) / 2u, seed = 1;
    if (100u * 320u < NSS_HQC_TAU_NUM * 640u) { printf("tied block would be an erasure candidate\n"); return 1; }
    memset(E, 0, sizeof E);
    while (make_block(E, 0, 32, seed)) seed++;
    for (unsigned b = 1; b <= radius; b++) while (make_block(E, b, 33, seed)) seed++;
    int bad = 0, okc = 0;
    for (int trial = -2; trial < 64; trial++) {
        memset(m, 0, sizeof m);
        if (trial == -1) m[0] = 0xFF;
        if (trial >= 0) { srand((unsigned)(trial + 7)); for (unsigned j = 0; j < NSS_HQC_MSG_BYTES; j++) m[j] = (uint8_t)rand(); }
        nss_hqc_code_encode(cw, m);                       /* also fills the field tables */
        /* RS symbol of block 0: decode the clean word's first block through the public decoder is
           not exposed; symbol 0 = M(alpha^0) = XOR of all message bytes */
        uint8_t s0 = 0; for (unsigned j = 0; j < NSS_HQC_MSG_BYTES; j++) s0 ^= m[j];
        for (unsigned j = 0; j < NSS_HQC_NC_BYTES; j++) cw[j] ^= E[j];
        int ret = nss_hqc_code_decode(out, cw);
        int ok = ret == 0 && memcmp(out, m, sizeof m) == 0;
        int pred = ((s0 >> 1) & 1u) == 0;
        if (trial == -2) printf("m=0: symbol 0x%02x, decode %s\n", s0, ok ? "ok" : "FAIL");
        if (trial == -1) printf("m=(0xFF,0,...,0): symbol 0x%02x, decode %s\n", s0, ok ? "ok" : "FAIL");
        if (trial == -2 && !ok) bad = 1;
        if (trial == -1 && ok) bad = 1;
        if (trial >= 0) { okc += ok; if (ok != pred) bad = 1; }
    }
    printf("random messages: %d of 64 decode, all as predicted by bit 1 of the tied symbol: %s\n", okc, bad ? "no" : "yes");
    /* quantiser: Decompress(Compress(c^x^d)) ^ d, with the code's formulas (nss_hqc_core.c:624,645) */
    int qbad = 0;
    for (unsigned x = 0; x < 32u; x++) {
        int ref = -1;
        for (unsigned c = 0; c < 2u; c++) for (unsigned d = 0; d < 2u; d++) {
            unsigned w = x ^ (c ? 31u : 0u) ^ (d ? 31u : 0u), sum = (unsigned)__builtin_popcount(w);
            unsigned code = (sum * (NSS_HQC_Q - 1u) + NSS_HQC_MULT / 2u) / NSS_HQC_MULT;
            unsigned fill = code >= (NSS_HQC_Q / 2u);
            int resid = (int)((fill ^ d ^ c) ? 31u : 0u) ^ (int)x;  /* error left after removing d and c */
            if (ref < 0) ref = resid; else if (resid != ref) qbad = 1;
        }
    }
    printf("quantiser residue independent of code bit and dither bit for all 32 groups: %s\n", qbad ? "no" : "yes");
    return bad || qbad;
}

/* ---- block Monte Carlo and Eq. (67) ---- */
static uint64_t S[4];
static inline uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }
static inline uint64_t nxt(void) { const uint64_t r = rotl(S[1] * 5, 7) * 9, t = S[1] << 17;
    S[2] ^= S[0]; S[3] ^= S[1]; S[1] ^= S[2]; S[0] ^= S[3]; S[2] ^= t; S[3] = rotl(S[3], 45); return r; }
static uint64_t sm(uint64_t *x) { uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL; z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL; return z ^ (z >> 31); }
static double eq67(int n1, int k1, double pe, double pa)
{
    double tot = 0, po = 1 - pe - pa;
    for (int t = 0; t <= n1; t++) for (int e = 0; e <= n1 - t; e++) {
        if (2 * t + e <= n1 - k1) continue;
        if (pa == 0 && e > 0) break;
        tot += exp(lgamma(n1 + 1) - lgamma(t + 1) - lgamma(e + 1) - lgamma(n1 - t - e + 1) + t * log(pe) + (e ? e * log(pa) : 0) + (n1 - t - e) * log(po));
    }
    return log2(tot);
}
static int mc(int model, double p, int tau, long long N, uint64_t seed)
{
    for (int i = 0; i < 4; i++) S[i] = sm(&seed);
    int mult = model == 0 ? 5 : 1;
    double pj[6] = {0};
    if (model == 0) {
        static const double gq[3] = {1.0 / 16, 5.0 / 16, 10.0 / 16};
        for (int k = 0; k <= 2; k++) for (int a = 0; a <= k; a++) for (int b = 0; b <= 5 - k; b++) {
            double c1 = (k == 2 && a == 1) ? 2 : 1, c2 = 1;
            for (int u = 0; u < b; u++) c2 = c2 * (5 - k - u) / (u + 1);
            pj[k - a + b] += gq[k] * c1 * pow(p, a) * pow(1 - p, k - a) * c2 * pow(p, b) * pow(1 - p, 5 - k - b);
        }
    } else { pj[0] = 1 - p; pj[1] = p; }
    uint64_t thr[6]; double acc = 0;
    for (int j = 0; j <= mult; j++) { acc += pj[j]; thr[j] = (uint64_t)(fmin(acc, 0.9999999999) * 18446744073709551616.0); }
    thr[mult] = UINT64_MAX;
    long long lim = (long long)tau * 128 * mult, era = 0, sk = 0, tk = 0, lk = 0, sa = 0, ta = 0, la = 0;
    int z[128];
    for (long long it = 0; it < N; it++) {
        for (int i = 0; i < 128; i++) { uint64_t r = nxt(); int j = 0; while (r >= thr[j]) j++; z[i] = mult - 2 * j; }
        for (int h = 1; h < 128; h <<= 1) for (int i = 0; i < 128; i += h << 1)
            for (int k = i; k < i + h; k++) { int a = z[k], b = z[k + h]; z[k] = a + b; z[k + h] = a - b; }
        int M = 0; for (int a = 0; a < 128; a++) { int v = abs(z[a]); if (v > M) M = v; }
        int T[256], nt = 0, h0 = 0;
        for (int a = 0; a < 128; a++) { if (z[a] == M) { T[nt++] = 2 * a; h0 |= a == 0; } else if (z[a] == -M) T[nt++] = 2 * a + 1; }
        int er = 100LL * M < lim; era += er;
        if (!h0) { sa++; sk += !er; continue; }
        if (nt == 1) continue;
        int lose = 0;
        for (int sy = 0; sy < 256; sy++) { int mn = 256; for (int q = 0; q < nt; q++) if ((sy ^ T[q]) < mn) mn = sy ^ T[q]; lose += mn != sy; }
        ta++; la += lose; if (!er) { tk++; lk += lose; }
    }
    double n = (double)N;
    printf("model=%d p=%.6f tau=%d N=%lld P_era=%.5f strict_all=%.5f tie_all=%.5f avgloss_all=%.5f strict_kept=%.5f tie_kept=%.5f avgloss_kept=%.5f\n",
           model, p, tau, N, era / n, sa / n, ta / n, la / 256.0 / n, sk / n, tk / n, lk / 256.0 / n);
    int n1 = (int)NSS_HQC_N1, k1 = (int)NSS_HQC_K1;
    if (model == 1)
        printf("eq67_tau best=%.2f uniform=%.2f worst=%.2f\n", eq67(n1, k1, sk / n, era / n),
               eq67(n1, k1, sk / n + lk / 256.0 / n, era / n), eq67(n1, k1, (sk + tk) / n, era / n));
    printf("eq67_errors best=%.2f uniform=%.2f worst=%.2f\n", eq67(n1, k1, sa / n, 0),
           eq67(n1, k1, sa / n + la / 256.0 / n, 0), eq67(n1, k1, (sa + ta) / n, 0));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "decode")) return decode_test();
    if (argc == 7 && !strcmp(argv[1], "mc")) return mc(atoi(argv[2]), atof(argv[3]), atoi(argv[4]), atoll(argv[5]), strtoull(argv[6], 0, 10));
    fprintf(stderr, "usage: %s decode | mc MODEL P TAU N SEED\n", argv[0]);
    return 2;
}
