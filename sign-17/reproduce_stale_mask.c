/* sign-17: xof_bytes (poly.c:12-15) drops the pseudoXOF status. When one
 * allocation inside pseudoXOF fails while the signer expands mask polynomial
 * y[i], poly_uniform_gamma1 unpacks the stack buffer left by y[i-1], so
 * y[i] == y[i-1], the signature verifies, and z[i] - z[i-1] = c*(s1[i] - s1[i-1]).
 *
 * Linked with -Wl,--wrap=malloc. The wrapper fails the idx-th allocation of
 * POLYZ_PACKEDBYTES + 31 bytes (pseudoXOF's output buffer for one mask
 * polynomial) in one sig_sign call; idx = i targets y[i] of the first attempt.
 *
 * modes
 *  recover  for i = 1..L-1, sign fresh messages with y[i] failing until a valid signature
 *           satisfies z[i]-z[i-1] = c*d with |d| <= 2*ETA (exact division over
 *           Z[x]/(x^N+1), public data only); accumulate s1[i] - s1[0].
 *  none C   C ordinary signatures; count those that pass the same public test (control).
 *  keygen   sig_keygen with the idx-th eta-sampler output buffer failing, idx = 0..L+K-1;
 *           count working keys with two equal polynomials among s1, s2.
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
static int tracing; static size_t trace[8192]; static int ntrace;
void *__wrap_malloc(size_t n)
{
    if (tracing && ntrace < 8192) trace[ntrace++] = n;
    if (f_size && n == f_size && f_seen++ == f_idx) { f_hit++; return NULL; }
    return __real_malloc(n);
}
static void arm(size_t sz, int idx) { f_size = sz; f_idx = idx; f_seen = 0; f_hit = 0; }
static void disarm(void) { f_size = 0; f_idx = -1; }
#define YALLOC (POLYZ_PACKEDBYTES + 31)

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

static unsigned char *pk, *sk, *sig;
static unsigned long long pkl, skl, snl, ol;
static polyvecl s1; static polyveck s2;
static void load(void)
{
    uint8_t rho[SEEDBYTES], tr[CRHBYTES]; polyveck t0; unpack_sk(rho, tr, &t0, &s1, &s2, sk);
}
/* public test: z[i] - z[i-1] = c*d with short d */
static int pub_diff(int i, int64_t *d)
{
    uint8_t ct[CTILDEBYTES]; polyvecl z; polyveck h; poly cp; static int64_t c[N], r[N];
    unpack_sig(ct, &z, &h, sig); poly_challenge(&cp, ct);
    for (int j = 0; j < N; j++) { c[j] = cp.coeffs[j]; r[j] = (int64_t)z.vec[i].coeffs[j] - z.vec[i - 1].coeffs[j]; }
    return exact_div(c, r, d, 2 * ETA);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "recover";
    int count = argc > 2 ? atoi(argv[2]) : 8;
    unsigned char seed[48]; for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(7 * i + 5);
    init_random_number(&drng_algorithm, seed, 48);
    pkl = sig_get_pk_len_bytes(); skl = sig_get_sk_len_bytes(); snl = sig_get_sn_len_bytes();
    pk = malloc(pkl); sk = malloc(skl); sig = calloc(1, snl);
    if (sig_keygen(pk, &pkl, sk, &skl)) { printf("keygen failed\n"); return 1; }
    static int64_t d[N];
    if (!strcmp(mode, "keygen")) {
        size_t ea = 0;
        tracing = 1; ntrace = 0; sig_keygen(pk, &pkl, sk, &skl); tracing = 0;
        for (int i = 0; i + 1 < ntrace; i++) if (trace[i] == CRHBYTES + 6 + 4) { ea = trace[i + 1]; break; }
        int weak = 0, ctrl = 0;
        for (int idx = -1; idx < L + K; idx++) {
            if (idx >= 0) arm(ea, idx);
            int r = sig_keygen(pk, &pkl, sk, &skl); int hit = f_hit; disarm(); load();
            const poly *P[L + K]; for (int i = 0; i < L; i++) P[i] = &s1.vec[i]; for (int i = 0; i < K; i++) P[L + i] = &s2.vec[i];
            int eq = 0; for (int a = 0; a < L + K; a++) for (int b = a + 1; b < L + K; b++) eq += !memcmp(P[a], P[b], sizeof(poly));
            unsigned char m[32] = {3}; ol = snl;
            int rs = sig_sign(sk, skl, m, 32, sig, &ol), rv = rs ? -9 : sig_verify(pk, pkl, sig, ol, m, 32);
            if (idx < 0) ctrl = eq; else weak += hit && !r && !rs && !rv && eq;
        }
        printf("mode=keygen faults=%d working_keys_with_equal_secret_polys=%d control_equal_pairs=%d\n", L + K, weak, ctrl);
        return 0;
    }
    load();
    if (!strcmp(mode, "none")) {
        int valid = 0, leak = 0;
        for (int t = 0; t < count; t++) {
            unsigned char m[32]; memset(m, 0x30 + t, 32); ol = snl;
            if (sig_sign(sk, skl, m, 32, sig, &ol) || sig_verify(pk, pkl, sig, ol, m, 32)) continue;
            valid++; for (int i = 1; i < L; i++) leak += pub_diff(i, d);
        }
        printf("mode=none signatures=%d valid=%d public_differences=%d\n", count, valid, leak);
        return 0;
    }
    static int64_t DIF[L][N]; int calls = 0, faulted = 0, got = 1;
    memset(DIF, 0, sizeof DIF);
    for (int i = 1; i < L; i++) {
        int found = 0;
        for (int tries = 0; tries < 40 && !found; tries++) {
            unsigned char m[32]; memset(m, 0x60 + calls, 32); ol = snl;
            arm(YALLOC, i); int rs = sig_sign(sk, skl, m, 32, sig, &ol); int hit = f_hit; disarm(); calls++;
            if (rs || !hit || sig_verify(pk, pkl, sig, ol, m, 32)) continue;
            faulted++;
            if (!pub_diff(i, d)) continue;
            for (int j = 0; j < N; j++) DIF[i][j] = DIF[i - 1][j] + d[j];
            found = 1;
        }
        got &= found;
    }
    int exact = got;
    for (int i = 1; i < L && exact; i++) for (int j = 0; j < N; j++) exact &= DIF[i][j] == (int64_t)s1.vec[i].coeffs[j] - s1.vec[0].coeffs[j];
    printf("mode=recover L=%d signing_calls=%d faulted_valid=%d used=%d s1_minus_s1_0_from_public_data_equal_key=%s\n",
           L, calls, faulted, L - 1, exact ? "yes" : "no");
    return 0;
}
