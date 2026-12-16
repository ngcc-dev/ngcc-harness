/*
 * kem-23-7 witness: the Mito-1 inner decoder resolves exact ties by index.
 *
 * Linked against an unmodified copy of a Mito-1 tree's reed_muller.c and driven through
 * its own reed_muller_encode()/reed_muller_decode() (block 0 of a full codeword).
 *
 *   reproduce_mito_tie_dfr tie            exact two-way ties: which of the 256 message bytes
 *                                         decode wrongly for one fixed error block
 *   reproduce_mito_tie_dfr check NS SEED  the error-only failure rule used by the .py
 *                                         equals the submitted decoder on NS random cases
 *   reproduce_mito_tie_dfr mc W0 W1 NS SEED
 *                                         Monte Carlo per error weight w in [W0,W1]: NS
 *                                         uniform weight-w blocks; prints "w NS f_0 .. f_127",
 *                                         f_a = failures when the byte's low 7 bits are a
 *
 * Build: cc -O2 -I <tree> reproduce_mito_tie_dfr.c <tree>/reed_muller.c
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "parameters.h"
#include "data_structures.h"
#include "reed_muller.h"

#define MULT ((PARAM_N2 + 127) / 128)
#define NBITS (128 * MULT)
#define NBLK VEC_N1_SIZE_BYTES
typedef int16_t rm_expanded_cdw[128];
void encode(rm_codeword_t *word, int32_t message);
void hadamard(rm_expanded_cdw *src, rm_expanded_cdw *dst);
void expand_and_sum(rm_expanded_cdw *dest, rm_codeword_t src[]);

static uint64_t s[4];
static inline uint64_t rotl(const uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }
static uint64_t next(void) {
    const uint64_t r = rotl(s[1] * 5, 7) * 9, t = s[1] << 17;
    s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = rotl(s[3], 45);
    return r;
}
static void seed(uint64_t x) {
    for (int i = 0; i < 4; i++) {
        x += 0x9e3779b97f4a7c15ULL;
        uint64_t z = x;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        s[i] = z ^ (z >> 31);
    }
}
static uint32_t below(uint32_t n) { return (uint32_t)(((next() >> 32) * (uint64_t)n) >> 32); }

static int getbit(const rm_codeword_t *b, int i) { return (b[i / 128].u32[(i % 128) / 32] >> (i % 32)) & 1; }
static void flipbit(rm_codeword_t *b, int i) { b[i / 128].u32[(i % 128) / 32] ^= 1u << (i % 32); }

/* half Hadamard transform of an error block, computed as reed_muller_decode() does */
static void transform_of(const rm_codeword_t *blk, rm_expanded_cdw *t) {
    rm_expanded_cdw ex;
    expand_and_sum(&ex, (rm_codeword_t *)blk);
    hadamard(&ex, t);
    (*t)[0] -= 64 * MULT;
}

/* decode block 0 of Encode(m) + e with the submitted reed_muller_decode() */
static int decode_block0(int m, const rm_codeword_t *e) {
    uint64_t msg[(NBLK + 7) / 8 + 1] = {0};
    uint64_t out[(NBLK + 7) / 8 + 1] = {0};
    uint64_t pos[(NBLK + 7) / 8 + 1] = {0};
    uint64_t cdw[VEC_N1N2_SIZE_64 + 2];
    memset(cdw, 0, sizeof cdw);
    ((uint8_t *)msg)[0] = (uint8_t)m;
    reed_muller_encode(cdw, msg);
    rm_codeword_t *blk = (rm_codeword_t *)cdw;
    for (int k = 0; k < MULT; k++)
        for (int j = 0; j < 4; j++) blk[k].u32[j] ^= e[k].u32[j];
    reed_muller_decode(out, pos, cdw);
    return ((uint8_t *)out)[0];
}

/* random e of weight k inside supp(c_v) (duplicated codeword of index v); with k = d/2 the
   received word is equidistant from Encode(m) and Encode(m ^ v); accept only if no other
   codeword is as close */
static int make_e(int v, int k, rm_codeword_t *e) {
    rm_codeword_t cv[MULT];
    int supp[NBITS], ns = 0;
    for (int c = 0; c < MULT; c++) encode(&cv[c], v);
    for (int i = 0; i < NBITS; i++)
        if (getbit(cv, i)) supp[ns++] = i;
    memset(e, 0, sizeof(rm_codeword_t) * MULT);
    for (int i = 0; i < k; i++) {
        int j = i + (int)below((uint32_t)(ns - i)), x = supp[i];
        supp[i] = supp[j];
        supp[j] = x;
        flipbit(e, supp[i]);
    }
    rm_expanded_cdw t;
    transform_of(e, &t);
    int a0 = abs(t[0]), av = abs(t[v]);
    for (int u = 1; u < 128; u++)
        if (u != v && abs(t[u]) >= av) return 0;
    return a0 >= av;
}

static int run_tie(void) {
    int d = NBITS / 2, ok = 1;
    int vs[4] = {1, 0x40, 0x2b, 0x7f};
    seed(12345);
    for (int iv = 0; iv < 4; iv++) {
        int v = vs[iv], tries = 0, fail = 0, pred_ok = 1;
        rm_codeword_t e[MULT];
        while (!make_e(v, d / 2, e))
            if (++tries > 100000) { printf("no isolated tie for v=%d\n", v); return 1; }
        for (int m = 0; m < 256; m++) {
            int a = m & 0x7f, lose = ((a ^ v) < a), out = decode_block0(m, e);
            if (out != m) fail++;
            if ((out != m) != lose || (lose && out != (m ^ v))) pred_ok = 0;
        }
        int o0 = decode_block0(0x00, e), o7 = decode_block0(0x7f, e);
        printf("  exact tie with index %3d: %3d/256 bytes decoded wrongly, each as a^v < a predicts: %s; "
               "0x00 -> 0x%02x, 0x7f -> 0x%02x\n", v, fail, pred_ok ? "yes" : "NO", o0, o7);
        if (!pred_ok || fail != 128 || o0 != 0x00 || o7 == 0x7f) ok = 0;
    }
    return ok ? 0 : 1;
}

/* error-only rule for the lowest-index argmax: the byte with low 7 bits a is recovered iff
   t_0 < 0, |t_0| is maximal, and every other maximal index u has u^a > a */
static void fail_mask(const rm_expanded_cdw *t, uint8_t fail[128]) {
    int mx = 0;
    for (int u = 0; u < 128; u++) {
        int x = abs((*t)[u]);
        if (x > mx) mx = x;
    }
    if (abs((*t)[0]) != mx || (*t)[0] >= 0) { memset(fail, 1, 128); return; }
    memset(fail, 0, 128);
    for (int u = 1; u < 128; u++)
        if (abs((*t)[u]) == mx)
            for (int a = 0; a < 128; a++)
                if ((u ^ a) < a) fail[a] = 1;
}

static void random_weight(rm_codeword_t *e, int w, int *idx) {
    memset(e, 0, sizeof(rm_codeword_t) * MULT);
    for (int i = 0; i < NBITS; i++) idx[i] = i;
    for (int i = 0; i < w; i++) {
        int j = i + (int)below((uint32_t)(NBITS - i)), x = idx[i];
        idx[i] = idx[j];
        idx[j] = x;
        flipbit(e, idx[i]);
    }
}

static int run_mc(int w0, int w1, long ns, uint64_t sd) {
    int idx[NBITS];
    rm_codeword_t e[MULT];
    seed(sd);
    for (int w = w0; w <= w1; w++) {
        long cnt[128] = {0};
        for (long r = 0; r < ns; r++) {
            rm_expanded_cdw t;
            uint8_t f[128];
            random_weight(e, w, idx);
            transform_of(e, &t);
            fail_mask(&t, f);
            for (int a = 0; a < 128; a++) cnt[a] += f[a];
        }
        printf("%d %ld", w, ns);
        for (int a = 0; a < 128; a++) printf(" %ld", cnt[a]);
        printf("\n");
        fflush(stdout);
    }
    return 0;
}

static int run_check(long ns, uint64_t sd) {
    int idx[NBITS], bad = 0, fails = 0, ties = 0;
    rm_codeword_t e[MULT];
    seed(sd);
    for (long r = 0; r < ns; r++) {
        if (r % 2 == 0) { /* half the cases: forced exact ties */
            int v = 1 + (int)below(127);
            while (!make_e(v, NBITS / 4, e)) ;
            ties++;
        } else {
            random_weight(e, NBITS / 2 - 1 - (int)below(NBITS / 6), idx);
        }
        rm_expanded_cdw t;
        uint8_t f[128];
        transform_of(e, &t);
        fail_mask(&t, f);
        int m = (int)below(256), out = decode_block0(m, e);
        if ((out != m) != f[m & 0x7f]) bad++;
        fails += (out != m);
    }
    printf("  check: %ld random (error, byte) cases, %d with exact ties: %d decoder failures, "
           "%d disagreements with the error-only rule\n", ns, ties, fails, bad);
    return bad ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "tie")) return run_tie();
    if (argc >= 4 && !strcmp(argv[1], "check")) return run_check(atol(argv[2]), strtoull(argv[3], 0, 10));
    if (argc >= 6 && !strcmp(argv[1], "mc"))
        return run_mc(atoi(argv[2]), atoi(argv[3]), atol(argv[4]), strtoull(argv[5], 0, 10));
    fprintf(stderr, "usage: %s tie | check NS SEED | mc W0 W1 NS SEED\n", argv[0]);
    return 2;
}
