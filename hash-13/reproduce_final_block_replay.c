/* Evaluator E: JuziHash-1024 replay check. #includes the submitted reference source (REF_SRC) for
 * its static update helpers; the digests come from CryptHash (reference, or the optimized tree
 * when built with -DUSE_OPT and linked against it).
 * H(pad(M) || R) must equal G(D, l'), computed from the public digest D and the new length only:
 * f_DM on 0^1024 || D with a zero block, then f_DM with Len1024(l').
 * Controls: flipped bit of R in M'; flipped digest bit fed to G. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#ifdef USE_OPT
#define CryptHash CryptHash_ref_unused
#endif
#include REF_SRC
#ifdef USE_OPT
#undef CryptHash
int CryptHash(int, const unsigned char *, unsigned long long, unsigned char *);
#endif
static uint64_t rs = 0x2545F4914F6CDD1DULL;
static uint8_t r8(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint8_t)(rs >> 24); }
static void cap(const uint8_t s[256], uint8_t d[128]) { memcpy(d, s + 64, 64); memcpy(d + 64, s + 192, 64); }
static void G(const uint8_t D[128], uint64_t l2, uint8_t out[128]) {
    uint8_t s[256] = {0}, b[128] = {0};
    memcpy(s + 64, D, 64); memcpy(s + 192, D + 64, 64);
    juzi_update_dm(s, b);
    juzi_make_length_block(l2, b);
    juzi_update_dm(s, b);
    cap(s, out);
}
int main(void) {
    static const uint64_t lens[] = {0, 3, 8, 1000, 1023, 1024, 1025, 2048, 5000, 12289};
    static uint8_t M[2048], P[2048 + 512], D[128], D2[128], g[128], s[256];
    int n = 0, model = 0, ok = 0, c1 = 0, c2 = 0;
    for (int t = 0; t < 30; t++, n++) {
        uint64_t l = lens[t % 10];
        for (size_t i = 0; i < sizeof M; i++) M[i] = r8();
        CryptHash(1024, M, l, D);
        /* honest chain, recording pad(M) */
        uint8_t b[128]; uint64_t nb = juzi_data_block_count(l);
        memset(s, 0, 256); s[0] = 0x04;
        juzi_make_zero_block(b); juzi_update_dm(s, b);
        for (uint64_t i = 0; i < nb; i++) { juzi_make_data_block(M, l, i, b); memcpy(P + 128 * i, b, 128); juzi_update_dm(s, b); }
        juzi_make_length_block(l, b); memcpy(P + 128 * nb, b, 128); juzi_update_dm(s, b);
        uint8_t c[128]; cap(s, c); model += memcmp(c, D, 128) == 0;
        uint64_t pl = 128 * (nb + 1);
        memcpy(P + pl, s, 64); memcpy(P + pl + 64, s + 128, 64); /* R = S0 S1 S4 S5, injection order */
        uint64_t l2 = 8 * (pl + 128);
        CryptHash(1024, P, l2, D2);
        G(D, l2, g); ok += memcmp(g, D2, 128) == 0;
        size_t pos = pl + r8() % 128; uint8_t bit = (uint8_t)(1u << (r8() & 7));
        P[pos] ^= bit; uint8_t D3[128]; CryptHash(1024, P, l2, D3); c1 += memcmp(g, D3, 128) == 0; P[pos] ^= bit;
        uint8_t Dx[128]; memcpy(Dx, D, 128); Dx[r8() % 128] ^= 1; G(Dx, l2, g); c2 += memcmp(g, D2, 128) == 0;
    }
    printf("JuziHash-1024 (%s CryptHash): chain model==digest %d/%d; H(pad(M)||R)==G(D,l') %d/%d; control flipped-R %d/%d; control flipped-D %d/%d\n",
#ifdef USE_OPT
           "optimized",
#else
           "reference",
#endif
           model, n, ok, n, c1, n, c2, n);
    return !(model == n && ok == n && c1 == 0 && c2 == 0);
}
