/* sign-02: one failed allocation inside pseudoXOF while a BiT sampler runs.
 *
 * bit_xof256 and bit_xof256_nonce (symmetric.c) cast the pseudoXOF status to
 * void, so a sampler whose XOF call fails builds its polynomial from the bytes
 * its stack buffer still holds: those of the previous polynomial.
 *
 * Linked with -Wl,--wrap=malloc. The wrapper fails the idx-th allocation of one
 * size during one API call; the size is pseudoXOF's output buffer (outlen + 31):
 *   sign:   the y1 sampler (found from a traced signing call); idx 1 or 2, i.e. y1[1]
 *           or y1[2] of the first attempt. Public test on the signature: solve
 *           c*d = z1[1+j] - z1[j] exactly over Z[x]/(x^N+1); a leak when |d| <= 2.
 *   keygen: the S1 sampler (BIT_SAMPLE_S1_BUFLEN + 31), idx 0..5; count equal
 *           polynomials among s0[0..2], e[0..2] and check that the key signs and verifies.
 *   none:   as sign, without the failure (control).
 * The secret key is read only to compare. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "packing.h"
#include "drng.h"
#include "SIG_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static size_t f_size; static int f_idx = -1, f_seen, f_hit;
static int tracing; static size_t trace[4096]; static int ntrace;
void *__wrap_malloc(size_t n)
{
    if (tracing && ntrace < 4096) trace[ntrace++] = n;
    if (f_size && n == f_size && f_seen++ == f_idx) { f_hit++; return NULL; }
    return __real_malloc(n);
}
static void arm(size_t sz, int idx) { f_size = sz; f_idx = idx; f_seen = 0; f_hit = 0; }
static void disarm(void) { f_size = 0; f_idx = -1; }

#define N BIT_N
static int64_t pm(int64_t a, int64_t p) { a %= p; return a < 0 ? a + p : a; }
static int64_t pp(int64_t b, int64_t e, int64_t p) { int64_t r = 1; b = pm(b, p); while (e) { if (e & 1) r = r * b % p; b = b * b % p; e >>= 1; } return r; }
/* exact division c*d = r over Z[x]/(x^N+1) with |d| <= bound, by evaluation at the odd
   powers of a primitive 2N-th root of unity mod 12289 or 40961 */
static int exact_div(const int64_t *c, const int64_t *r, int64_t *d, int bound)
{
    static const int64_t P[2] = {12289, 40961};
    static int64_t ch[N], rh[N], dh[N];
    for (int t = 0; t < 2; t++) {
        int64_t p = P[t], g;
        for (g = 2; g < p; g++)
            if (pp(g, (p - 1) / 2, p) != 1 && pp(g, (p - 1) / 3, p) != 1 && ((p - 1) % 5 || pp(g, (p - 1) / 5, p) != 1)) break;
        int64_t w = pp(g, (p - 1) / (2 * N), p); int ok = 1;
        for (int k = 0; k < N && ok; k++) {
            int64_t x = pp(w, 2 * k + 1, p), xp = 1, a = 0, b = 0;
            for (int j = 0; j < N; j++) { a = (a + pm(c[j], p) * xp) % p; b = (b + pm(r[j], p) * xp) % p; xp = xp * x % p; }
            ch[k] = a; rh[k] = b; if (!a) ok = 0;
        }
        if (!ok) continue;
        for (int k = 0; k < N; k++) dh[k] = rh[k] * pp(ch[k], p - 2, p) % p;
        int64_t ninv = pp(N, p - 2, p), wi = pp(w, p - 2, p);
        for (int j = 0; j < N; j++) {
            int64_t wj = pp(wi, j, p), wj2 = wj * wj % p, acc = 0, pw = 1;
            for (int k = 0; k < N; k++) { acc = (acc + dh[k] * pw) % p; pw = pw * wj2 % p; }
            int64_t s = acc * wj % p * ninv % p; d[j] = s > p / 2 ? s - p : s;
            if (d[j] < -bound || d[j] > bound) return 0;
        }
        return 1;
    }
    return 0;
}

static unsigned char pk[BIT_PUBLICKEYBYTES], sk[BIT_SECRETKEYBYTES], sig[BIT_SIGNBYTES];
static unsigned long long pkl, skl;
static polyvecl s0; static polyveck e, b1, b0;
static void load(void) { unsigned char a[BIT_SEEDBYTES], b[BIT_SEEDBYTES], tr[BIT_TRBYTES]; unpack_sk(a, &b1, b, tr, &s0, &e, &b0, sk); }

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "sign";
    int count = argc > 2 ? atoi(argv[2]) : 24;
    unsigned char seed[48]; for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(11 * i + 3);
    init_random_number(&drng_algorithm, seed, 48);
    if (sig_keygen(pk, &pkl, sk, &skl)) { printf("keygen failed\n"); return 1; }
    if (!strcmp(mode, "keygen")) {
        int weak = 0, ctrl_eq = 0;
        for (int i = -1; i < 6; i++) {
            if (i >= 0) arm(BIT_SAMPLE_S1_BUFLEN + 31, i);
            int r = sig_keygen(pk, &pkl, sk, &skl); int hit = f_hit; disarm(); load();
            const poly *P[6] = { &s0.vec[0], &s0.vec[1], &s0.vec[2], &e.vec[0], &e.vec[1], &e.vec[2] };
            int eq = 0; for (int a = 0; a < 6; a++) for (int b = a + 1; b < 6; b++) eq += !memcmp(P[a], P[b], sizeof(poly));
            unsigned char m[32] = {9}; unsigned long long sl = BIT_SIGNBYTES;
            int rs = sig_sign(sk, skl, m, 32, sig, &sl), rv = rs ? -9 : sig_verify(pk, pkl, sig, sl, m, 32);
            if (i < 0) ctrl_eq = eq; else weak += hit && r == 0 && rs == 0 && rv == 0 && eq > 0;
        }
        printf("mode=keygen faults=6 working_keys_with_equal_secret_polys=%d control_equal_pairs=%d\n", weak, ctrl_eq);
        return 0;
    }
    /* y1 sampler output size: after the first nonce-sampler copy (SEEDBYTES + 6 bytes, y0)
       come K(y0), copy(y1[0]), K(y1[0]) */
    size_t y1 = 0;
    { unsigned char m0[32] = {2}; unsigned long long sl0 = BIT_SIGNBYTES;
      tracing = 1; ntrace = 0; sig_sign(sk, skl, m0, 32, sig, &sl0); tracing = 0;
      for (int i = 0; i + 3 < ntrace; i++) if (trace[i] == BIT_SEEDBYTES + 6 && trace[i + 2] == BIT_SEEDBYTES + 6) { y1 = trace[i + 3]; break; } }
    if (!y1) { printf("y1 sampler allocation not found\n"); return 1; }
    load();
    int ctrl = !strcmp(mode, "none"), valid = 0, hits = 0, leak = 0, exact = 0;
    static int64_t c[N], r[N], d[N];
    for (int t = 0; t < count; t++) {
        unsigned char m[32]; memset(m, 0x40 + t, 32); unsigned long long sl = BIT_SIGNBYTES;
        if (!ctrl) arm(y1, 1 + (t & 1));
        int rs = sig_sign(sk, skl, m, 32, sig, &sl); hits += f_hit; disarm();
        if (rs || sig_verify(pk, pkl, sig, sl, m, 32)) continue;
        valid++;
        polyvecm1 z1; polyveck h; unsigned char ch[BIT_CHALLENGEBYTES]; poly cp;
        unpack_sig(&z1, &h, ch, sig); poly_challenge(&cp, ch);
        for (int i = 0; i < N; i++) c[i] = cp.coeffs[i];
        for (int j = 1; j < BIT_L; j++) {
            for (int i = 0; i < N; i++) r[i] = (int64_t)z1.vec[1 + j].coeffs[i] - z1.vec[j].coeffs[i];
            if (!exact_div(c, r, d, 2)) continue;
            int okp = 1, okn = 1;
            for (int i = 0; i < N; i++) { int64_t sd = (int64_t)s0.vec[j].coeffs[i] - s0.vec[j - 1].coeffs[i]; okp &= d[i] == sd; okn &= d[i] == -sd; }
            leak++; exact += okp || okn;
        }
    }
    printf("mode=%s y1_alloc=%zu signatures=%d failures=%d valid=%d public_differences=%d exact=%d\n",
           ctrl ? "none" : "sign", y1, count, hits, valid, leak, exact);
    return 0;
}
