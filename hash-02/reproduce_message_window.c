/* hash-02: the AXIS 33-beat message window (extends hash-02-3 and hash-02-4).
 *
 * Built with -I<Reference_Implementation/AXIS-768>; includes the submitted axis_core.c unchanged
 * (byte-identical in AXIS-512/768/1024) and uses its axis_step and axis_write_digest768_bitwise.
 *
 * Part 1, for each message schedule (AXIS-1024 one bit per beat, AXIS-512 two bits, AXIS-768
 * alternating 1/2 bits starting on either parity), window length K = 33:
 *   - L is built from one random base state; for N fresh random states and messages
 *     run(s, m) == run(s, 0) ^ L*m must hold (state-independent affine map);
 *   - every column of L must equal the "placement" of its message bit: the bit XORed into the six
 *     UpL taps of each register it feeds, shifted K - t positions down, i.e. no window bit is read
 *     by any later beat of the window;
 *   - rank L = number of message bits k, so the meet-in-the-middle matches on 1536 - k bits.
 *   Control: K = 34 must fail the affine test.
 * Part 2, AXIS-768 digest start: flipping state bits at register positions >= 66 never changes
 *   the 99 output bits of the first 66 digest beats, and choosing reg6[d], reg7[d] (d < 66) in
 *   sequence matches those 99 bits of any target; the other 669 agree at rate 1/2 (control).
 * Exit 0 only if every check passes. */
#include "axis_core.c"
#include <stdio.h>

#define W 24
typedef struct { uint64_t w[W]; } vec;
static uint64_t rs = 0x123456789ABCDEF1ULL;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static void randvec(vec* v) { for (int i = 0; i < W; i++) v->w[i] = rnd(); }
static void vxor(vec* a, const vec* b) { for (int i = 0; i < W; i++) a->w[i] ^= b->w[i]; }
static int veq(const vec* a, const vec* b) { return memcmp(a, b, sizeof(vec)) == 0; }
static axis_core_t ctx;

static int beat_bits(int sched, int t) {
    if (sched == 0) return 1;
    if (sched == 1) return 2;
    return (((t + (sched == 3)) & 1) == 0) ? 1 : 2;
}
static int nbits(int sched, int K) { int n = 0; for (int t = 0; t < K; t++) n += beat_bits(sched, t); return n; }
static void run(int sched, int K, const vec* s, const uint8_t* m, vec* out) {
    axis_core_init(&ctx, sched == 0 ? AXIS_VARIANT_1024 : sched == 1 ? AXIS_VARIANT_512 : AXIS_VARIANT_768);
    memcpy(ctx.regs, s->w, sizeof(vec));
    int idx = 0;
    for (int t = 0; t < K; t++) {
        uint8_t m0, m1;
        if (beat_bits(sched, t) == 1) { m0 = m1 = m[idx++]; } else { m0 = m[idx++]; m1 = m[idx++]; }
        axis_step(&ctx, m0, m1);
    }
    memcpy(out->w, ctx.regs, sizeof(vec));
}
static void setbit(vec* v, int reg, int pos) { int i = reg * 192 + pos; v->w[i >> 6] ^= 1ULL << (i & 63); }
#define MAXN 80
static vec L[MAXN];
static int rank_of(int n) {
    vec a[MAXN]; memcpy(a, L, sizeof(vec) * n);
    int r = 0;
    for (int b = 0; b < 1536 && r < n; b++) {
        int p = -1;
        for (int i = r; i < n; i++) if ((a[i].w[b >> 6] >> (b & 63)) & 1) { p = i; break; }
        if (p < 0) continue;
        vec t = a[p]; a[p] = a[r]; a[r] = t;
        for (int i = 0; i < n; i++) if (i != r && ((a[i].w[b >> 6] >> (b & 63)) & 1)) vxor(&a[i], &a[r]);
        r++;
    }
    return r;
}
static const int upl[6] = {66, 75, 90, 162, 178, 188};

/* returns number of affine failures; sets *placed, *rank */
static int window(int sched, int K, int N, int* placed, int* rank) {
    int n = nbits(sched, K);
    uint8_t m[MAXN], z[MAXN];
    vec s0, base;
    memset(z, 0, sizeof z);
    randvec(&s0);
    run(sched, K, &s0, z, &base);
    for (int i = 0; i < n; i++) { memset(m, 0, sizeof m); m[i] = 1; run(sched, K, &s0, m, &L[i]); vxor(&L[i], &base); }
    int idx = 0; *placed = 0;
    for (int t = 0; t < K; t++) {
        int nb = beat_bits(sched, t);
        for (int q = 0; q < nb; q++, idx++) {
            vec P; memset(&P, 0, sizeof P);
            for (int j = 0; j < 8; j++) {
                int feeds = (nb == 1) ? 1 : (((j & 1) == 0) ? (q == 0) : (q == 1));
                if (feeds) for (int u = 0; u < 6; u++) setbit(&P, j, upl[u] - (K - t));
            }
            *placed += veq(&P, &L[idx]);
        }
    }
    int bad = 0;
    for (int tr = 0; tr < N; tr++) {
        vec s, a, b;
        randvec(&s);
        for (int i = 0; i < n; i++) m[i] = rnd() & 1;
        run(sched, K, &s, m, &a);
        run(sched, K, &s, z, &b);
        for (int i = 0; i < n; i++) if (m[i]) vxor(&b, &L[i]);
        bad += !veq(&a, &b);
    }
    *rank = rank_of(n);
    return bad;
}

static void digest_of(const uint64_t regs[8][3], uint8_t D[96]) {
    axis_core_init(&ctx, AXIS_VARIANT_768);
    memcpy(ctx.regs, regs, sizeof(ctx.regs));
    ctx.padded_message_bits = 2048;
    memset(D, 0, 96);
    axis_write_digest768_bitwise(&ctx, D);
}
static int dbit(const uint8_t D[96], int idx) { return (D[idx >> 3] >> (7 - (idx & 7))) & 1; }

int main(int argc, char** argv) {
    int N = argc > 1 ? atoi(argv[1]) : 2000, fail = 0;
    const char* name[4] = {"AXIS-1024", "AXIS-512", "AXIS-768 (window on even beat)", "AXIS-768 (window on odd beat)"};
    for (int sched = 0; sched < 4; sched++) {
        int placed, rank, n = nbits(sched, 33);
        int bad = window(sched, 33, N, &placed, &rank);
        int placed34, rank34, bad34 = window(sched, 34, N, &placed34, &rank34);
        printf("%-31s K=33: k=%d message bits, rank %d, placement columns %d/%d, affine failures %d/%d; "
               "match dimension %d, per-side cost 2^%.1f | control K=34: affine failures %d/%d\n",
               name[sched], n, rank, placed, n, bad, N, 1536 - rank, (1536 - rank) / 2.0, bad34, N);
        if (bad || placed != n || rank != n || bad34 < N / 4) fail = 1;
    }
    /* Part 2 */
    int first[768] = {0}, nfirst = 0, bi = 0;
    for (int beat = 1024; beat < 1024 + 66; beat++) {
        if ((beat & 1) == 0) { first[767 - bi] = 1; bi += 1; }
        else { first[766 - bi] = 1; first[767 - bi] = 1; bi += 2; }
    }
    for (int i = 0; i < 768; i++) nfirst += first[i];
    int changed_first = 0, changed_rest = 0, T2 = 1000;
    for (int tr = 0; tr < T2; tr++) {
        uint64_t X[8][3], Y[8][3]; uint8_t A[96], B[96];
        for (int j = 0; j < 8; j++) for (int k = 0; k < 3; k++) X[j][k] = rnd();
        memcpy(Y, X, sizeof X);
        for (int f = 0; f < 8; f++) { int j = rnd() % 8, p = 66 + rnd() % 126; Y[j][p >> 6] ^= 1ULL << (p & 63); }
        digest_of(X, A); digest_of(Y, B);
        for (int i = 0; i < 768; i++) if (dbit(A, i) != dbit(B, i)) { if (first[i]) changed_first++; else changed_rest++; }
    }
    int full = 0, NT = 50; long agree = 0, tot = 0;
    for (int tr = 0; tr < NT; tr++) {
        uint64_t R[8][3], X[8][3]; uint8_t D[96], E[96];
        for (int j = 0; j < 8; j++) for (int k = 0; k < 3; k++) { R[j][k] = rnd(); X[j][k] = rnd(); }
        digest_of(R, D);
        for (int d = 0; d < 66; d++) {
            for (int which = 6; which <= 7; which++) {
                if (which == 7 && (((1024 + d) & 1) == 0)) continue;
                for (int v = 0; v < 2; v++) {
                    X[which][d >> 6] = (X[which][d >> 6] & ~(1ULL << (d & 63))) | ((uint64_t)v << (d & 63));
                    digest_of(X, E);
                    int ok = 1, b2 = 0;
                    for (int beat = 1024; beat <= 1024 + d; beat++) {
                        if ((beat & 1) == 0) { ok &= dbit(D, 767 - b2) == dbit(E, 767 - b2); b2 += 1; }
                        else {
                            ok &= dbit(D, 766 - b2) == dbit(E, 766 - b2);
                            if (beat < 1024 + d || which == 7) ok &= dbit(D, 767 - b2) == dbit(E, 767 - b2);
                            b2 += 2;
                        }
                    }
                    if (ok) break;
                }
            }
        }
        digest_of(X, E);
        int good = 1;
        for (int i = 0; i < 768; i++) { if (first[i]) good &= dbit(D, i) == dbit(E, i); else { agree += dbit(D, i) == dbit(E, i); tot++; } }
        full += good;
    }
    double rate = (double)agree / tot;
    printf("AXIS-768 digest start: %d output bits from the first 66 digest beats; changed by flips at positions >= 66: %d "
           "(other bits changed %d times, control); chosen reg6/reg7 bits match all %d in %d/%d targets; other %d bits agree %.4f\n",
           nfirst, changed_first, changed_rest, nfirst, full, NT, 768 - nfirst, rate);
    if (nfirst != 99 || changed_first != 0 || changed_rest == 0 || full != NT || rate < 0.47 || rate > 0.53) fail = 2 | fail;
    return fail;
}
