/* sign-07-6: CS_Sign derives a 2*lambda-bit mask seed rhoprime = H(K || rnd || mu)
 * (cs.c:91-95), but ExpandMask keeps only its first SEEDBYTES = lambda/8 bytes
 * (sampling.c:668-676). Two signing calls whose rhoprime agree in those lambda
 * bits, and that are accepted at the same attempt, return the same mask y.
 *
 * The driver is linked with -Wl,--wrap=pseudoXOF. The wrapper leaves every hash
 * call unchanged except the one that derives rhoprime inside CS_Sign (output
 * HBYTES, input 2*HBYTES+SEEDBYTES bytes), which it post-processes to simulate
 * the birthday event without a 2^64 search:
 *
 *   low   keep only the first 2 bytes of the lower half (bytes 2..SEEDBYTES-1
 *         zeroed): a 16-bit stand-in for the lambda-bit space ExpandMask sees;
 *         the upper half is left as computed.
 *   high  control: the lower half is left as computed and the upper half is
 *         reduced to 16 bits instead.
 *   none  control: no change.
 *   pairs signatures 2t and 2t+1 get the same lower half (the one computed for
 *         2t), each keeping its own upper half; measures how often such a pair
 *         is accepted at the same attempt.
 *   hpairs control: signatures 2t and 2t+1 get the same upper half instead,
 *         each keeping its own lower half.
 *   guess as low but with 12 bits kept; the attacker enumerates the 2^12 seeds offline,
 *         expands y with the submitted ExpandMask (counter 0, the first
 *         attempt), and looks up LSB(y0) among the public fingerprints; a hit
 *         gives c_eff = z0 - y0 and s1 = (z1 - y1)/c_eff from one signature.
 *
 * The attacker side uses public data only: for each signature it computes
 * LSB(z0 - c) (the verifier's second hash input, a function of the mask y0
 * alone), sorts, and for every match solves s1 from the two signatures by
 * exact division, builds an equivalent signing key from s1 and the public key,
 * and signs a fresh message with the unmodified CS_Sign; CS_Verify must accept
 * it and reject it for a changed message. The true key is decoded only to
 * report whether the recovered s1 equals it.
 * NB: params.h defines n, k, l, q, eta, beta ... as macros. */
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
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);

enum { M_NONE, M_LOW, M_HIGH, M_PAIRS, M_GUESS, M_HPAIRS };
static int mode, in_sign, rho_calls, attempts, pair_second;
static uint8_t last_rho[HBYTES], pair_lo[SEEDBYTES], pair_hi[HBYTES - SEEDBYTES];
#define KEEP 2 /* bytes kept in the reduced half: 16 bits */

int __wrap_pseudoXOF(unsigned long long ol, const unsigned char *m, unsigned long long ml, unsigned char *o)
{
    int r = __real_pseudoXOF(ol, m, ml, o);
    if (!in_sign) return r;
    if (ol == 8ULL * 2 * a0 * b0 * n / 8 && ml == 8ULL * (SEEDBYTES + 2)) attempts++; /* y0 of one attempt */
    if (ol == 8ULL * HBYTES && ml == 8ULL * (2 * HBYTES + SEEDBYTES)) {               /* rhoprime */
        rho_calls++;
        if (mode == M_LOW || mode == M_GUESS) memset(o + KEEP, 0, SEEDBYTES - KEEP);
        if (mode == M_GUESS) o[1] &= 0x0F; /* 12 bits */
        if (mode == M_HIGH) memset(o + SEEDBYTES + KEEP, 0, HBYTES - SEEDBYTES - KEEP);
        if (mode == M_PAIRS) {
            if (pair_second) memcpy(o, pair_lo, SEEDBYTES);
            else memcpy(pair_lo, o, SEEDBYTES);
        }
        if (mode == M_HPAIRS) {
            if (pair_second) memcpy(o + SEEDBYTES, pair_hi, HBYTES - SEEDBYTES);
            else memcpy(pair_hi, o + SEEDBYTES, HBYTES - SEEDBYTES);
        }
        memcpy(last_rho, o, HBYTES);
    }
    return r;
}

#define MLEN 40
#define FPB (n / 8)
typedef struct { uint8_t m[MLEN], fp[FPB], rho[HBYTES], sig[SIGNATUREBYTES]; poly z[k + l + 1]; int att; } rec;

static int64_t pm(int64_t a, int64_t p) { a %= p; return a < 0 ? a + p : a; }
static int64_t pw(int64_t b, int64_t e, int64_t p) { int64_t r = 1; b = pm(b, p); while (e) { if (e & 1) r = r * b % p; b = b * b % p; e >>= 1; } return r; }
/* exact division d*x = r in Z[x]/(x^n+1) with |x| <= bnd: solve modulo a prime
   p = 1 (mod 2n) at the odd powers of a primitive 2n-th root of unity */
static int exact_div(const int64_t *d, const int64_t *r, int64_t *x, int bnd)
{
    static const int64_t P[3] = {12289, 40961, 61441};
    static int64_t dh[n], rh[n], xh[n];
    for (int t = 0; t < 3; t++) {
        int64_t p = P[t], g, w = 0;
        for (g = 2; g < p; g++) { /* element of order exactly 2n */
            w = pw(g, (p - 1) / (2 * n), p);
            if (pw(w, n, p) == p - 1) break;
        }
        int ok = 1;
        for (int i = 0; i < n && ok; i++) {
            int64_t xx = pw(w, 2 * i + 1, p), xp = 1, a = 0, b = 0;
            for (int j = 0; j < n; j++) { a = (a + pm(d[j], p) * xp) % p; b = (b + pm(r[j], p) * xp) % p; xp = xp * xx % p; }
            if (!a) ok = 0;
            dh[i] = a; rh[i] = b;
        }
        if (!ok) continue;
        for (int i = 0; i < n; i++) xh[i] = rh[i] * pw(dh[i], p - 2, p) % p;
        int64_t ninv = pw(n, p - 2, p), wi = pw(w, p - 2, p);
        for (int j = 0; j < n; j++) { /* x_j = n^-1 sum_i xh_i * w^-(2i+1)j */
            int64_t base = pw(wi, j, p), bsq = base * base % p, acc = 0, e = 1;
            for (int i = 0; i < n; i++) { acc = (acc + xh[i] * e) % p; e = e * bsq % p; }
            int64_t v = acc * base % p * ninv % p;
            x[j] = v > p / 2 ? v - p : v;
            if (x[j] < -bnd || x[j] > bnd) return 0;
        }
        return 1;
    }
    return 0;
}

static unsigned char pk[PUBLICKEYBYTES], sk[SECRETKEYBYTES];
static rec *R;
static int *ord;
static int cmpfp(const void *a, const void *b) { return memcmp(R[*(const int *)a].fp, R[*(const int *)b].fp, FPB); }

static int do_sign(rec *r, const uint8_t *key)
{
    unsigned long long sl = SIGNATUREBYTES;
    rho_calls = 0; attempts = 0; in_sign = 1;
    int rc = sig_sign((unsigned char *)key, SECRETKEYBYTES, r->m, MLEN, r->sig, &sl);
    in_sign = 0;
    r->att = attempts;
    memcpy(r->rho, last_rho, HBYTES);
    return rc || rho_calls != 1;
}
/* public data only: decode z, recompute c, fingerprint LSB(z0 - c) */
static int public_fp(rec *r)
{
    uint8_t cw[POLYC_PACKEDBYTES];
    int32_t co[tau];
    poly c;
    if (sig_verify(pk, PUBLICKEYBYTES, r->sig, SIGNATUREBYTES, r->m, MLEN)) return 1;
    if (sigDecode(cw, r->z, r->sig)) return 1;
    SampleInBall(&c, co, cw);
    memset(r->fp, 0, FPB);
    for (int j = 0; j < n; j++) r->fp[j / 8] |= (uint8_t)(((r->z[0].coeffs[j] - c.coeffs[j]) & 1) << (j % 8));
    return 0;
}

/* s1 from two signatures with the same mask; returns 1 on success */
static int solve_s1(const rec *a, const rec *b, poly *s1)
{
    static int64_t dd[n], rr[n], xx[n];
    for (int j = 0; j < n; j++) {
        dd[j] = (int64_t)b->z[0].coeffs[j] - a->z[0].coeffs[j];
        if (dd[j] < -2 || dd[j] > 2) return 0; /* not c_eff - c_eff' */
    }
    for (int i = 0; i < l; i++) {
        for (int j = 0; j < n; j++) rr[j] = (int64_t)b->z[i + 1].coeffs[j] - a->z[i + 1].coeffs[j];
        if (!exact_div(dd, rr, xx, eta)) return 0;
        for (int j = 0; j < n; j++) s1[i].coeffs[j] = (int32_t)xx[j];
    }
    return 1;
}

/* s1 from one signature and its guessed mask y */
static int solve_one(const rec *a, const poly *y, poly *s1)
{
    static int64_t dd[n], rr[n], xx[n];
    for (int j = 0; j < n; j++) {
        dd[j] = (int64_t)a->z[0].coeffs[j] - y[0].coeffs[j];
        if (dd[j] < -1 || dd[j] > 1) return 0; /* not c_eff */
    }
    for (int i = 0; i < l; i++) {
        for (int j = 0; j < n; j++) rr[j] = (int64_t)a->z[i + 1].coeffs[j] - y[i + 1].coeffs[j];
        if (!exact_div(dd, rr, xx, eta)) return 0;
        for (int j = 0; j < n; j++) s1[i].coeffs[j] = (int32_t)xx[j];
    }
    return 1;
}

/* equivalent key from s1 and pk: t0' - e' = A s1 - 2^beta t1 (mod q), t0' in
   (-2^(beta-1), 2^(beta-1)], |e'| <= eta; then sign a fresh message with it */
static int forge(const poly *s1, int *ok_changed)
{
    uint8_t rho[SEEDBYTES], K[SEEDBYTES] = {0}, tr[HBYTES], skp[SECRETKEYBYTES];
    static poly A[k][l], t1[k], sh[l], t[k], e[k], t0[k], sv[l];
    pkDecode(rho, t1, pk);
    ExpandA(A, rho);
    for (int i = 0; i < l; i++) { sv[i] = s1[i]; sh[i] = NTT(&sv[i]); }
    MatrixVectorNTT(t, A, sh);
    for (int i = 0; i < k; i++) INTT(&t[i]);
    for (int i = 0; i < k; i++) for (int j = 0; j < n; j++) {
        int64_t u = pm((int64_t)t[i].coeffs[j] - ((int64_t)t1[i].coeffs[j] << beta), q);
        if (u > q / 2) u -= q;
        int64_t lo = -(1 << (beta - 1)) + 1, hi = 1 << (beta - 1), tz = u < lo ? lo : u > hi ? hi : u;
        if (tz - u < -eta || tz - u > eta) return 0;
        t0[i].coeffs[j] = (int32_t)tz; e[i].coeffs[j] = (int32_t)(tz - u);
    }
    pseudoXOF(8ULL * HBYTES, pk, 8ULL * PUBLICKEYBYTES, tr);
    skEncode(skp, rho, K, tr, s1, e, t0, t1);
    rec f; memset(&f, 0, sizeof f); memcpy(f.m, "fresh message never signed by the oracle", MLEN);
    int saved = mode; mode = M_NONE; pair_second = 0;
    int bad = do_sign(&f, skp);
    mode = saved;
    if (bad) return 0;
    int acc = !sig_verify(pk, PUBLICKEYBYTES, f.sig, SIGNATUREBYTES, f.m, MLEN);
    f.m[0] ^= 1;
    *ok_changed = sig_verify(pk, PUBLICKEYBYTES, f.sig, SIGNATUREBYTES, f.m, MLEN) != 0;
    return acc;
}

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: %s low|high|none|pairs|hpairs|guess COUNT\n", argv[0]); return 2; }
    mode = !strcmp(argv[1], "low") ? M_LOW : !strcmp(argv[1], "high") ? M_HIGH : !strcmp(argv[1], "pairs") ? M_PAIRS
         : !strcmp(argv[1], "guess") ? M_GUESS : !strcmp(argv[1], "hpairs") ? M_HPAIRS : M_NONE;
    int Q = atoi(argv[2]);
    if (mode == M_PAIRS || mode == M_HPAIRS) Q *= 2;
    R = calloc(Q, sizeof *R); ord = calloc(Q, sizeof *ord);
    if (!R || !ord) return 2;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(29 * i + 7);
    init_random_number(&drng_algorithm, seed, 48);
    unsigned long long pl = PUBLICKEYBYTES, sl = SECRETKEYBYTES;
    if (sig_keygen(pk, &pl, sk, &sl)) return 2;
    static poly strue[k + l], t0v[k], t1v[k];
    { uint8_t r0[SEEDBYTES], kk[SEEDBYTES], tr0[HBYTES]; skDecode(r0, kk, tr0, strue, t0v, t1v, sk); }

    long att_hist[8] = {0};
    for (int i = 0; i < Q; i++) {
        snprintf((char *)R[i].m, MLEN, "message %d", i);
        pair_second = (mode == M_PAIRS || mode == M_HPAIRS) && (i & 1);
        if (do_sign(&R[i], sk)) { printf("signing %d failed\n", i); return 1; }
        if (public_fp(&R[i])) { printf("signature %d does not verify\n", i); return 1; }
        att_hist[R[i].att < 7 ? R[i].att : 7]++;
    }
    /* oracle-side count of seed-half collisions (statistics only) */
    long lo_coll = 0, hi_coll = 0;
    if (mode == M_PAIRS) lo_coll = Q / 2;
    else if (mode == M_HPAIRS) hi_coll = Q / 2;
    else for (int i = 0; i < Q; i++) for (int j = i + 1; j < Q; j++) {
        lo_coll += !memcmp(R[i].rho, R[j].rho, SEEDBYTES);
        hi_coll += !memcmp(R[i].rho + SEEDBYTES, R[j].rho + SEEDBYTES, HBYTES - SEEDBYTES);
    }
    /* attacker: sort by the public fingerprint, solve every run of equal values */
    for (int i = 0; i < Q; i++) ord[i] = i;
    qsort(ord, Q, sizeof *ord, cmpfp);
    long matches = 0, solved = 0, equal_key = 0, false_match = 0, same_att = 0;
    int forged = -1, changed_rej = 0;
    static poly s1[l];
    for (int a = 0; a < Q; a++)
        for (int b = a + 1; b < Q && !memcmp(R[ord[a]].fp, R[ord[b]].fp, FPB); b++) {
            rec *x = &R[ord[a]], *y = &R[ord[b]];
            matches++;
            if (memcmp(x->rho, y->rho, SEEDBYTES)) false_match++;
            if (!solve_s1(x, y, s1)) continue;
            solved++;
            int eq = 1;
            for (int i = 0; i < l; i++) for (int j = 0; j < n; j++) eq &= s1[i].coeffs[j] == strue[i].coeffs[j];
            equal_key += eq;
            if (forged < 0) forged = forge(s1, &changed_rej);
        }
    if (mode == M_PAIRS || mode == M_HPAIRS)
        for (int i = 0; i + 1 < Q; i += 2) same_att += R[i].att == R[i + 1].att;
    long first_att = 0, hits = 0, true_hits = 0, g_solved = 0, g_equal = 0;
    if (mode == M_GUESS) {
        static poly yy[k + l + 1];
        rec key;
        for (int i = 0; i < Q; i++) first_att += R[i].att == 1;
        for (long g = 0; g < 4096; g++) {
            uint8_t sd[SEEDBYTES] = {0};
            sd[0] = (uint8_t)g; sd[1] = (uint8_t)(g >> 8);
            ExpandMask(yy, sd, 0);
            memset(key.fp, 0, FPB);
            for (int j = 0; j < n; j++) key.fp[j / 8] |= (uint8_t)((yy[0].coeffs[j] & 1) << (j % 8));
            int lo = 0, hi = Q - 1, at = -1;
            while (lo <= hi) { /* lower bound in the sorted fingerprints */
                int mid = (lo + hi) / 2, c = memcmp(R[ord[mid]].fp, key.fp, FPB);
                if (c >= 0) { if (!c) at = mid; hi = mid - 1; } else lo = mid + 1;
            }
            for (; at >= 0 && at < Q && !memcmp(R[ord[at]].fp, key.fp, FPB); at++) {
                rec *x = &R[ord[at]];
                hits++;
                true_hits += !memcmp(x->rho, sd, SEEDBYTES);
                if (g_solved >= 16 || !solve_one(x, yy, s1)) continue;
                g_solved++;
                int eq = 1;
                for (int i = 0; i < l; i++) for (int j = 0; j < n; j++) eq &= s1[i].coeffs[j] == strue[i].coeffs[j];
                g_equal += eq;
            }
        }
        printf("guess: seeds=4096 first_attempt_signatures=%ld fingerprint_hits=%ld true_seed_hits=%ld solved=%ld s1_equals_key=%ld\n",
               first_att, hits, true_hits, g_solved, g_equal);
    }
    printf("attempts per signature (1..6,7+):");
    for (int i = 1; i < 8; i++) printf(" %ld", att_hist[i]);
    printf("\n");
    printf("mode=%s signatures=%d lower_half_collisions=%ld upper_half_collisions=%ld public_matches=%ld false_matches=%ld "
           "s1_solved=%ld s1_equals_key=%ld same_attempt_pairs=%ld forgery_accepted=%d changed_message_rejected=%d\n",
           argv[1], Q, lo_coll, hi_coll, matches, false_match, solved, equal_key, same_att, forged < 0 ? 0 : forged, changed_rej);
    return 0;
}
