/* sign-07: when the allocation inside H(rhoprime, ...) fails (cs.c:95), CS_Sign
 * expands its masks from the unwritten stack array rhoprime and returns a valid
 * signature. Built per the README (gcc *.c -O2), the stale value is the same in
 * every faulted call, so faulted signatures accepted at the same attempt share the
 * mask y, and the secret follows from two of them.
 *
 * Linked with -Wl,--wrap=malloc; the wrapper fails the first allocation of
 * 2*HBYTES + SEEDBYTES + 4 bytes in one sig_sign call (pseudoXOF's copy of
 * K || rnd || mu; the 33-byte message keeps the mu copy at another size).
 *
 * Usage: driver rho|none ROUNDS. Each round signs A_t normally and B_t with the
 * failure ("none": without). For every pair of collected signatures, from public
 * data only: if D0 = z0 - z0' has all coefficients in [-2, 2] (same mask, so
 * D0 = c_eff - c_eff'), solve s[j] = (z_{j+1} - z'_{j+1}) / D0 exactly over
 * Z[x]/(x^n+1) for j < l. The secret key is decoded only to compare.
 * NB: params.h defines n, k, l, q, ... as macros. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "ntt.h"
#include "encodings.h"
#include "sampling.h"
#include "drng.h"
#include "SIG_AlgorithmInstance.h"

extern DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static size_t f_size; static int f_hit;
void *__wrap_malloc(size_t sz)
{
    if (f_size && sz == f_size) { f_size = 0; f_hit++; return NULL; }
    return __real_malloc(sz);
}
#define DEG n
#define RHO_ALLOC (2 * HBYTES + SEEDBYTES + 4)
#define MLEN 33

static int64_t pm(int64_t a, int64_t p) { a %= p; return a < 0 ? a + p : a; }
static int64_t pp(int64_t b, int64_t e, int64_t p) { int64_t r = 1; b = pm(b, p); while (e) { if (e & 1) r = r * b % p; b = b * b % p; e >>= 1; } return r; }
/* exact division c*dd = r over Z[x]/(x^DEG+1) with |dd| <= bound: evaluate at the odd
   powers of a primitive 2*DEG-th root of unity mod 12289 or 40961 */
static int exact_div(const int64_t *c, const int64_t *r, int64_t *dd, int bound)
{
    static const int64_t P[2] = {12289, 40961};
    static int64_t ch[DEG], rh[DEG], dh[DEG];
    for (int t = 0; t < 2; t++) {
        int64_t p = P[t], g;
        for (g = 2; g < p; g++)
            if (pp(g, (p - 1) / 2, p) != 1 && pp(g, (p - 1) / 3, p) != 1 && ((p - 1) % 5 || pp(g, (p - 1) / 5, p) != 1)) break;
        int64_t w = pp(g, (p - 1) / (2 * DEG), p); int ok = 1;
        for (int kk = 0; kk < DEG && ok; kk++) {
            int64_t x = pp(w, 2 * kk + 1, p), xp = 1, a = 0, b = 0;
            for (int j = 0; j < DEG; j++) { a = (a + pm(c[j], p) * xp) % p; b = (b + pm(r[j], p) * xp) % p; xp = xp * x % p; }
            ch[kk] = a; rh[kk] = b; if (!a) ok = 0;
        }
        if (!ok) continue;
        for (int kk = 0; kk < DEG; kk++) dh[kk] = rh[kk] * pp(ch[kk], p - 2, p) % p;
        int64_t ninv = pp(DEG, p - 2, p), wi = pp(w, p - 2, p);
        for (int j = 0; j < DEG; j++) {
            int64_t wj = pp(wi, j, p), wj2 = wj * wj % p, acc = 0, pw = 1;
            for (int kk = 0; kk < DEG; kk++) { acc = (acc + dh[kk] * pw) % p; pw = pw * wj2 % p; }
            int64_t s = acc * wj % p * ninv % p; dd[j] = s > p / 2 ? s - p : s;
            if (dd[j] < -bound || dd[j] > bound) return 0;
        }
        return 1;
    }
    return 0;
}

typedef struct { uint8_t cw[POLYC_PACKEDBYTES]; poly z[k + l + 1]; int faulted; } rec;
static unsigned char pkb[PUBLICKEYBYTES], skb[SECRETKEYBYTES], sgb[SIGNATUREBYTES];
static poly sec[k + l];
static rec R[64];

/* All signing goes through one non-inlined call, so CS_Sign's frame (and its
   rhoprime slot) sits at the same stack address each time. */
static unsigned char sigs[2][SIGNATUREBYTES]; static unsigned long long sls[2];
__attribute__((noinline)) static int sign_only(unsigned char *m, int which, int fault, int *hit)
{
    sls[which] = SIGNATUREBYTES;
    f_hit = 0; if (fault) f_size = RHO_ALLOC;
    int rc = sig_sign(skb, SECRETKEYBYTES, m, MLEN, sigs[which], &sls[which]); f_size = 0; *hit = f_hit;
    return rc;
}
/* verify and decode a signature made by sign_only; 0 on a valid signature */
static int check(unsigned char *m, int which, rec *r)
{
    if (sig_verify(pkb, PUBLICKEYBYTES, sigs[which], sls[which], m, MLEN)) return -2;
    return sigDecode(r->cw, r->z, sigs[which]) ? -3 : 0;
}

int main(int argc, char **argv)
{
    int ctrl = argc > 1 && !strcmp(argv[1], "none");
    int rounds = argc > 2 ? atoi(argv[2]) : 8, nr = 0, fv = 0, fc = 0, hit;
    if (rounds > 30) rounds = 30;
    unsigned char seed[48]; for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(13 * i + 1);
    init_random_number(&drng_algorithm, seed, 48);
    unsigned long long pl = PUBLICKEYBYTES, sl2 = SECRETKEYBYTES;
    if (sig_keygen(pkb, &pl, skb, &sl2)) { printf("keygen failed\n"); return 1; }
    { uint8_t r0[SEEDBYTES], kk0[SEEDBYTES], tr0[HBYTES]; static poly t0v[k], t1v[k];
      skDecode(r0, kk0, tr0, sec, t0v, t1v, skb); }
    for (int t = 0; t < rounds; t++) {
        unsigned char mA[MLEN], mB[MLEN]; memset(mA, 0x20 + t, MLEN); memset(mB, 0xa0 + t, MLEN);
        /* an ordinary signature on A_t, then at once the (faulted) signature on B_t */
        int ra = sign_only(mA, 0, 0, &hit);
        int rb = sign_only(mB, 1, !ctrl, &hit);
        if (ra == 0 && check(mA, 0, &R[nr]) == 0) { R[nr].faulted = 0; nr++; }
        if (!ctrl) { fc += hit; if (!hit) continue; }
        if (rb == 0 && check(mB, 1, &R[nr]) == 0) { R[nr].faulted = !ctrl; nr++; fv += !ctrl; }
    }
    static int64_t cc[DEG], rr[DEG], dd[DEG];
    int pairs = 0, recov = 0;
    for (int a = 0; a < nr; a++) for (int b = a + 1; b < nr; b++) {
        int sh = 1;
        for (int j = 0; j < DEG; j++) { cc[j] = (int64_t)R[b].z[0].coeffs[j] - R[a].z[0].coeffs[j]; if (cc[j] < -2 || cc[j] > 2) sh = 0; }
        if (!sh) continue;
        pairs++;
        int ok = 1;
        for (int jj = 0; jj < l && ok; jj++) {
            for (int j = 0; j < DEG; j++) rr[j] = (int64_t)R[b].z[jj + 1].coeffs[j] - R[a].z[jj + 1].coeffs[j];
            if (!exact_div(cc, rr, dd, eta)) { ok = 0; break; }
            for (int j = 0; j < DEG; j++) ok &= dd[j] == sec[jj].coeffs[j];
        }
        recov += ok;
        if (ok && recov <= 3) printf("same-mask pair: signatures %d (%s) and %d (%s); s solved from public data equals the key\n",
                                     a, R[a].faulted ? "faulted" : "ordinary", b, R[b].faulted ? "faulted" : "ordinary");
    }
    printf("mode=%s rounds=%d failures=%d faulted_valid=%d signatures=%d same_mask_pairs=%d key_recovered_pairs=%d\n",
           ctrl ? "none" : "rho", rounds, fc, fv, nr, pairs, recov);
    return 0;
}
