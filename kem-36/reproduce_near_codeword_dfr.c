/* kem-36-12 probe: decoding failures caused by near codewords in the submitted
   TRIKE reference decoder. Links the archived sources unmodified; this file
   only defines drng_algorithm and drives keygen, the error sampler, the
   syndrome routine and the decoder.

   usage: probe MODE SEED TRIALS [ELL...]
     sanity : a full near codeword x^a*h_b has syndrome weight D
     e2e    : honest kem_enc/kem_dec round trips (shared secrets must agree)
     ctl    : honest error vectors from generate_error_vector, decoded directly
     ovl    : largest overlap of honest error vectors with the 3R near codewords
     nc     : weight-t error vectors with exactly ELL positions on one near
              codeword x^a*h_b and the rest uniform outside it
   output lines: MODE R ELL TRIALS COUNT  (COUNT = failures, or hits for ovl) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "trike_types.h"
#include "decoder.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
int kem_keygen(unsigned char *pk, unsigned long long *pkl, unsigned char *sk, unsigned long long *skl);
int kem_enc(unsigned char *pk, unsigned long long pkl, unsigned char *ss, unsigned long long *ssl,
            unsigned char *ct, unsigned long long *ctl);
int kem_dec(unsigned char *sk, unsigned long long skl, unsigned char *ct, unsigned long long ctl,
            unsigned char *ss, unsigned long long *ssl);
void generate_error_vector(uint8_t *e0, uint8_t *e1, uint8_t *e2, const uint8_t *msg, const uint8_t *r2);
void calculate_syndrome(uint8_t *s, const uint8_t *s_init, const uint8_t *e0, const uint8_t *e1,
                        const uint8_t *e2, const uint32_t *i0, const uint32_t *i1, const uint32_t *i2);

static uint64_t rs;
static uint64_t rnd(void)
{
    uint64_t z = (rs += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static uint32_t rndn(uint32_t n) { return (uint32_t)(((unsigned __int128)rnd() * n) >> 64); }
static void setb(uint8_t *v, uint32_t i) { v[i >> 3] |= (uint8_t)(1u << (i & 7)); }
static int getb(const uint8_t *v, uint32_t i) { return (v[i >> 3] >> (i & 7)) & 1; }

static secret_key_t sk;
static public_key_t pk;
static unsigned long long pkl, skl;
static uint8_t *E, *D, *S, *Z;
static const uint32_t *idx[3];
#define BLK(v, b) ((v) + (b) * R_ZMM_SIZE_BYTES)

static void clear(void)
{
    memset(E, 0, N_ZMM_SIZE_BYTES); memset(D, 0, N_ZMM_SIZE_BYTES);
    memset(S, 0, PADDED_R_SIZE_BYTES); memset(Z, 0, PADDED_R_SIZE_BYTES);
}
static void syndrome(void) { calculate_syndrome(S, Z, BLK(E, 0), BLK(E, 1), BLK(E, 2), idx[0], idx[1], idx[2]); }
static int decode_fails(void)
{
    syndrome();
    decode(BLK(D, 0), BLK(D, 1), BLK(D, 2), S, idx[0], idx[1], idx[2]);
    return memcmp(E, D, N_ZMM_SIZE_BYTES) != 0;
}
static void honest_error(void)
{
    uint8_t m[M_SIZE_BYTES];
    for (int i = 0; i < M_SIZE_BYTES; i++) m[i] = (uint8_t)rnd();
    generate_error_vector(BLK(E, 0), BLK(E, 1), BLK(E, 2), m, sk.r2);
}

int main(int argc, char **argv)
{
    if (argc < 4) { fprintf(stderr, "usage: probe MODE SEED TRIALS [ELL...]\n"); return 2; }
    const char *mode = argv[1];
    rs = strtoull(argv[2], 0, 10) * 0x2545F4914F6CDD1DULL + 1;
    long trials = atol(argv[3]);
    E = aligned_alloc(64, N_ZMM_SIZE_BYTES); D = aligned_alloc(64, N_ZMM_SIZE_BYTES);
    S = aligned_alloc(64, PADDED_R_SIZE_BYTES); Z = aligned_alloc(64, PADDED_R_SIZE_BYTES);

    uint8_t ks[48];
    for (int i = 0; i < 48; i++) ks[i] = (uint8_t)rnd();
    init_random_number(&drng_algorithm, ks, sizeof ks);
    kem_keygen((unsigned char *)&pk, &pkl, (unsigned char *)&sk, &skl);
    idx[0] = sk.h0_idx; idx[1] = sk.h1_idx; idx[2] = sk.h2_idx;

    if (!strcmp(mode, "sanity")) {
        clear();
        uint32_t a = rndn(PARAM_R), b = rndn(3);
        for (int j = 0; j < PARAM_D; j++) setb(BLK(E, b), (a + idx[b][j]) % PARAM_R);
        syndrome();
        int w = 0;
        for (int i = 0; i < PARAM_R; i++) w += getb(S, i);
        printf("sanity %d %d 1 %d\n", PARAM_R, PARAM_D, w);
        return 0;
    }
    if (!strcmp(mode, "e2e")) {
        static ciphertext_t ct; static shared_secret_t a, b;
        unsigned long long cl, al, bl; long f = 0;
        for (long t = 0; t < trials; t++) {
            kem_enc((unsigned char *)&pk, pkl, (unsigned char *)&a, &al, (unsigned char *)&ct, &cl);
            kem_dec((unsigned char *)&sk, skl, (unsigned char *)&ct, cl, (unsigned char *)&b, &bl);
            f += memcmp(&a, &b, sizeof a) != 0;
        }
        printf("e2e %d 0 %ld %ld\n", PARAM_R, trials, f);
        return 0;
    }
    if (!strcmp(mode, "ctl")) {
        long f = 0;
        for (long t = 0; t < trials; t++) { clear(); honest_error(); f += decode_fails(); }
        printf("ctl %d 0 %ld %ld\n", PARAM_R, trials, f);
        return 0;
    }
    if (!strcmp(mode, "ovl")) {
        static long hist[PARAM_D + 1];
        static uint8_t eb[PARAM_R];
        for (long t = 0; t < trials; t++) {
            clear(); honest_error();
            int best = 0;
            for (int b = 0; b < 3; b++) {
                for (int i = 0; i < PARAM_R; i++) eb[i] = (uint8_t)getb(BLK(E, b), i);
                for (uint32_t a = 0; a < PARAM_R; a++) {
                    int o = 0;
                    for (int j = 0; j < PARAM_D; j++) {
                        uint32_t q = a + idx[b][j];
                        o += eb[q >= PARAM_R ? q - PARAM_R : q];
                    }
                    if (o > best) best = o;
                }
            }
            hist[best]++;
        }
        for (int l = 0; l <= PARAM_D; l++)
            if (hist[l]) printf("ovl %d %d %ld %ld\n", PARAM_R, l, trials, hist[l]);
        return 0;
    }
    if (!strcmp(mode, "nc")) {
        static uint8_t onnc[3 * PADDED_R_SIZE_BYTES];
        for (int ai = 4; ai < argc; ai++) {
            int ell = atoi(argv[ai]);
            long f = 0;
            for (long t = 0; t < trials; t++) {
                clear(); memset(onnc, 0, sizeof onnc);
                uint32_t b = rndn(3), a = rndn(PARAM_R), sup[PARAM_D];
                for (int j = 0; j < PARAM_D; j++) { sup[j] = (a + idx[b][j]) % PARAM_R; setb(onnc, b * PARAM_R + sup[j]); }
                for (int j = 0; j < ell; j++) {
                    uint32_t r = j + rndn(PARAM_D - j), x = sup[r];
                    sup[r] = sup[j]; sup[j] = x;
                    setb(BLK(E, b), sup[j]);
                }
                for (int placed = ell; placed < PARAM_T;) {
                    uint32_t pos = rndn(PARAM_N), bb = pos / PARAM_R, pp = pos % PARAM_R;
                    if (getb(onnc, pos) || getb(BLK(E, bb), pp)) continue;
                    setb(BLK(E, bb), pp); placed++;
                }
                f += decode_fails();
            }
            printf("nc %d %d %ld %ld\n", PARAM_R, ell, trials, f);
        }
        return 0;
    }
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
}
