/* Evaluator E: Iphe final-block replay check. #includes the submitted CryptHash_AlgorithmInstance.c
 * (path in IPHE_SRC). Message M of L = k*r - 2 bits pads with "11" to exactly k blocks; the
 * internal state after it is computed with the submitted permutation and checked against
 * CryptHash's digest. M' = Pad(M) || R (R = rate words) must hash to G(z, u), computed from the
 * capacity words only: Sponge-F step on 0^r || z || u, then the fresh padding block 1 0^(r-2) 1.
 * Controls: wrong u (u ^ 1) and one flipped bit of R must not match. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include IPHE_SRC
#define D DIGEST_BIT_LENGTH
#define RB (2048 - D - 64)
#define RW (RB / 64)
static uint64_t rs = 0xD1B54A32D192ED03ULL;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static void setb(unsigned char *b, size_t i, int v) { if (v) b[i >> 3] |= 0x80 >> (i & 7); else b[i >> 3] &= ~(0x80 >> (i & 7)); }
static int getb(const unsigned char *b, size_t i) { return (b[i >> 3] >> (7 - (i & 7))) & 1; }
static void spf(word_t s[32]) { /* f with capacity feed-forward */
    word_t c[32]; memcpy(c, s, sizeof c);
    CryptHash_AlgorithmInstance_permutation(s);
    for (int i = RW; i < 32; i++) s[i] ^= c[i];
}
static void absorb_bits(word_t s[32], const unsigned char *m, size_t off) {
    for (int i = 0; i < RB; i++) if (getb(m, off + i)) s[i / 64] ^= (word_t)1 << (i % 64);
    spf(s);
}
int main(void) {
    static unsigned char m[8 * RB / 8], mp[8 * RB / 8], h[128], h2[128], g[128];
    int ok = 0, model = 0, cu = 0, cr = 0, n = 0;
    for (int k = 1; k <= 4; k++) for (int rep = 0; rep < 3; rep++, n++) {
        size_t L = (size_t)k * RB - 2;
        memset(m, 0, sizeof m);
        for (size_t i = 0; i < L; i++) setb(m, i, rnd() & 1);
        CryptHash(D, m, L, h);
        /* model: Pad(M) = M || 1 1 */
        memcpy(mp, m, sizeof m); setb(mp, L, 1); setb(mp, L + 1, 1);
        word_t s[32] = {0};
        for (int b = 0; b < k; b++) absorb_bits(s, mp, (size_t)b * RB);
        unsigned char z[128]; for (int i = 0; i < D / 64; i++) for (int j = 0; j < 8; j++) z[8 * i + j] = (unsigned char)(s[RW + i] >> (8 * j));
        model += memcmp(z, h, D / 8) == 0;
        /* M' = Pad(M) || R */
        for (int i = 0; i < RB; i++) setb(mp, (size_t)k * RB + i, (s[i / 64] >> (i % 64)) & 1);
        CryptHash(D, mp, (size_t)(k + 1) * RB, h2);
        for (int ctl = 0; ctl < 2; ctl++) {
            word_t t[32] = {0};
            for (int i = RW; i < 32; i++) t[i] = s[i]; /* z || u only */
            if (ctl) t[31] ^= 1;                         /* control: wrong u */
            spf(t);                                      /* block R: rate cancels to 0 */
            t[0] ^= 1; t[RW - 1] ^= (word_t)1 << 63;     /* padding block 1 0^(r-2) 1 */
            spf(t);
            for (int i = 0; i < D / 64; i++) for (int j = 0; j < 8; j++) g[8 * i + j] = (unsigned char)(t[RW + i] >> (8 * j));
            if (!ctl) ok += memcmp(g, h2, D / 8) == 0; else cu += memcmp(g, h2, D / 8) == 0;
            if (!ctl) { /* control: flip one bit of R in M' */
                size_t pos = (size_t)k * RB + (rnd() % RB);
                setb(mp, pos, !getb(mp, pos));
                unsigned char h3[128]; CryptHash(D, mp, (size_t)(k + 1) * RB, h3);
                cr += memcmp(g, h3, D / 8) == 0;
                setb(mp, pos, !getb(mp, pos));
            }
        }
    }
    printf("Iphe-%d r=%d: model digest==CryptHash %d/%d; H(Pad(M)||R)==G(z,u) %d/%d; control wrong-u %d/%d; control flipped-R %d/%d\n",
           D, RB, model, n, ok, n, cu, n, cr, n);
    return !(model == n && ok == n && cu == 0 && cr == 0);
}
