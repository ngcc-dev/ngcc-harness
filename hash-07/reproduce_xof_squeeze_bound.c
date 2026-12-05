/*
 * hash-07: Theorem 2 (physical p. 21) against Dragon-XOF-256/-384/-512.
 *
 * Part 1 (implementation): links the unmodified reference
 * CryptHash_AlgorithmInstance.c of one XOF instance and checks that each
 * squeezed block Z[i+1] is fixed by Z[i] and the b - r' state bits that
 * Z[i] does not show.  The state after absorption is rebuilt here for
 * one-block byte messages (Fig. 1, lines 1-9) and must reproduce Z[1].
 * Control: one hidden bit flipped.
 *
 * Part 2 (arithmetic): log2 of the printed Theorem 2 bound against the
 * advantage of the distinguisher that makes one construction query and
 * p = Q - 1 permutation queries guessing the b - r' hidden bits.
 */
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "CryptHash_AlgorithmInstance.h"

void permutation(u64 S[5][5]);

#define B 1600
#define RP SQUEEZE_BIT_LENGTH
#define NV SQUEEZE_LANE_NUM
#define NC IV_LANE_NUM
#define T 16

static u64 ld(const unsigned char *b)
{
    u64 w = 0;
    for (int i = 0; i < 8; i++) w = (w << 8) | b[i];
    return w;
}
static u64 *lane(u64 X[5][5], int l) { return &X[l % 5][l / 5]; }

/* X <- P(X) xor (0^r || right_c(X)); capacity = lanes 0 .. NC-1 */
static void ffp(u64 X[5][5])
{
    u64 s[NC];
    for (int l = 0; l < NC; l++) s[l] = *lane(X, l);
    permutation(X);
    for (int l = 0; l < NC; l++) *lane(X, l) ^= s[l];
}
/* squeezed block = lanes NV-1 .. 0, big-endian (extract_squeeze_block) */
static int eqblk(u64 X[5][5], const unsigned char *z)
{
    for (int k = 0; k < NV; k++)
        if (*lane(X, NV - 1 - k) != ld(z + 8 * k)) return 0;
    return 1;
}
/* state from a published block z (lanes 0..NV-1) and hidden lanes h */
static void mkstate(u64 Y[5][5], const unsigned char *z, const u64 *h)
{
    for (int k = 0; k < NV; k++) *lane(Y, NV - 1 - k) = ld(z + 8 * k);
    for (int l = NV; l < 25; l++) *lane(Y, l) = h[l - NV];
}

/* log2(2^a + 2^b) */
static double lse(double a, double b)
{
    if (a < b) { double t = a; a = b; b = t; }
    return a + log2(1.0 + exp2(b - a));
}
/* log2 of 1/2^c + (4c+2)Q^2/2^b + (12Q+14Q^2)/2^c + 5 Q log2 Q / 2^(b-c) */
static double thm2(double c, double lq)
{
    double t = -c;
    t = lse(t, log2(4 * c + 2) + 2 * lq - B);
    t = lse(t, lse(log2(12.0) + lq, log2(14.0) + 2 * lq) - c);
    t = lse(t, log2(5.0) + lq + log2(lq) - (B - c));
    return t;
}

int main(void)
{
    const int c = CAPACITY_BITS, r = RATE_BITS, hid = B - RP;
    int z1 = 0, z2 = 0, z3 = 0, ctl = 0;
    u64 seed = 0x9E3779B97F4A7C15ULL;

    for (int t = 0; t < T; t++) {
        unsigned char msg[RATE_BYTES], blk[RATE_BYTES], out[3 * RP / 8];
        unsigned mlen = (unsigned)(t * 37) % (RATE_BYTES - 1); /* 0 .. r/8-2 bytes */
        for (unsigned i = 0; i < mlen; i++) {
            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            msg[i] = (unsigned char)(seed >> 32);
        }
        if (CryptHash(3 * RP, msg, 8ULL * mlen, out) != 0) return 2;

        /* own absorption: IV in the capacity, pd10* block, C = 0^(c-1)||1 */
        u64 X[5][5] = {{0}};
        for (int i = 0; i < NC; i++) *lane(X, i) = IV[NC - 1 - i];
        memset(blk, 0, sizeof blk);
        memcpy(blk, msg, mlen);
        blk[mlen] = 0x80;
        for (int i = 0; i < MSG_LANE_NUM; i++) *lane(X, 24 - i) ^= ld(blk + 8 * i);
        *lane(X, 0) ^= 1;
        ffp(X);
        z1 += eqblk(X, out);

        /* Z2 from (Z1 as published, hidden lanes of X); then Z3 likewise */
        u64 h[25], Y[5][5];
        for (int l = NV; l < 25; l++) h[l - NV] = *lane(X, l);
        mkstate(Y, out, h);
        ffp(Y);
        int ok2 = eqblk(Y, out + RP / 8);
        z2 += ok2;
        for (int l = NV; l < 25; l++) h[l - NV] = *lane(Y, l);
        mkstate(Y, out + RP / 8, h);
        ffp(Y);
        z3 += ok2 && eqblk(Y, out + 2 * RP / 8);

        /* control: flip one hidden bit (varies with t) */
        for (int l = NV; l < 25; l++) h[l - NV] = *lane(X, l);
        h[t % (25 - NV)] ^= 1ULL << (t % 64);
        mkstate(Y, out, h);
        ffp(Y);
        ctl += eqblk(Y, out + RP / 8);
    }

    printf("%s: b=%d r=%d c=%d r'=%d, capacity lanes inside each output block: %s, "
           "hidden b-r'=%d bits\n", ALGORITHM_INSTANCE, B, r, c, RP,
           NC <= NV ? "yes" : "no", hid);
    printf("  own one-block state reproduces Z1: %d/%d; Z2 from (Z1, hidden bits): %d/%d; "
           "Z3 from (Z2, hidden bits): %d/%d; one hidden bit flipped: %d/%d\n",
           z1, T, z2, T, z3, T, ctl, T);

    /* Part 2: distinguisher D, one one-block construction query (M, 2r')
     * with |M| = r - 8 bits and p = Q - 1 permutation queries on guesses
     * H || Z1.  Real world: Pr[D=1] >= p/2^(b-r') when r' >= c (the
     * feed-forward then touches only published bits).  Ideal world:
     * Pr[D=1] <= Q/2^|M| + p/2^r'. */
    double lq = 128.0;
    if (RP >= c) {
        /* log2(p/2^(b-r') - Q/2^|M| - p/2^r'), with p = Q - 1 */
        double adv = log2(exp2(lq) - 1) - hid
                     + log1p(-exp2(hid - (r - 8.0)) - exp2(hid - (double)RP)) / log(2.0);
        printf("  Q=2^128: printed Theorem 2 bound 2^%.1f; D's advantage >= 2^%.1f",
               thm2(c, lq), adv);
        double lo = 3.0, hi = 1000.0; /* largest log2 Q with Q/2^(b-r') > bound */
        for (int i = 0; i < 200; i++) {
            double m = (lo + hi) / 2;
            if (m - hid > thm2(c, m)) lo = m; else hi = m;
        }
        int bad = adv > thm2(c, lq);
        printf(" -> bound %s; Q/2^(b-r') exceeds the bound for 8 <= Q < 2^%.1f; "
               "D's advantage reaches 1/2 near Q = 2^%d\n",
               bad ? "VIOLATED" : "holds", lo, hid - 1);
        return (z1 == T && z2 == T && z3 == T && ctl == 0 && bad) ? 0 : 1;
    }
    {
        int below = 1;
        printf("  Q=2^128: printed Theorem 2 bound 2^%.1f; guessing term Q/2^(b-r') 2^%.1f",
               thm2(c, lq), lq - hid);
        for (double m = 3.0; m <= 1000.0; m += 0.25) if (m - hid > thm2(c, m)) below = 0;
        printf(" -> r' < c; Q/2^(b-r') stays below the bound for every Q: %s\n",
               below ? "yes" : "no");
        return (z1 == T && z2 == T && z3 == T && ctl == 0 && below) ? 10 : 1;
    }
}
