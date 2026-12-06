/* sign-08 witness: DARTS's SM3 XOF wrappers (symmetric.c) clear their state and return nothing when an
 * allocation fails, and signing and key generation still return 0.
 *
 * Linked with the unmodified DARTS sources and -Wl,--wrap=malloc. Each check fails exactly one chosen
 * malloc call; everything else runs normally.
 *  (1) signing: the candidate's own malloc(SEEDBYTES + CRHBYTES) in sm3_xof_absorb_twice(key, mu) fails.
 *      The mask seed becomes the public value pseudoXOF(0^68). From the public key and that one signature
 *      the attacker solves round(z1) - round(y1) = (-1)^b c s for s = (s0, s1), derives e from the public
 *      key, and signs a fresh message that the victim's public key accepts.
 *  (2) key generation: the first allocation (inside pseudohash, called from sm3_xof_absorb_once) fails.
 *      Two different DRBG seeds then give the same key pair.
 *  (3) message digest: the candidate's own malloc(|pk| + |m|) in sm3_xof_absorb_twice(pk, m) fails,
 *      so mu becomes the same public constant for every message. A signature made by a signer whose
 *      allocation failed for one long message verifies, at a verifier whose allocation fails, for another.
 * Controls: an honest signature gives no short solution; keys differ without the failure; the forged and
 * stale-digest signatures are rejected when nothing fails. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "sign.h"
#include "packing.h"
#include "poly.h"
#include "polyvec.h"
#include "polymat.h"
#include "polyfix.h"
#include "symmetric.h"
#include "drng.h"

extern DRNG_ctx drng_algorithm;

/* ---- allocation control ---- */
void *__real_malloc(size_t);
static int armed, fired;
static long call_no, fail_index = -1;
static size_t fail_size, fired_size;
void *__wrap_malloc(size_t n)
{
    if (armed && !fired) {
        long i = call_no++;
        if ((fail_size && n == fail_size) || (fail_index >= 0 && i == fail_index)) {
            fired = 1; fired_size = n; return NULL;
        }
    }
    return __real_malloc(n);
}
static void arm_size(size_t s) { armed = 1; fired = 0; call_no = 0; fail_index = -1; fail_size = s; }
static void arm_index(long k) { armed = 1; fired = 0; call_no = 0; fail_index = k; fail_size = 0; }
static void disarm(void) { armed = 0; }

static void seed_drbg(int tag)
{
    uint8_t s[48];
    for (int i = 0; i < 48; i++) s[i] = (uint8_t)(17 * tag + 5 * i + 1);
    init_random_number(&drng_algorithm, s, 48);
}

/* ---- arithmetic mod Q in Z_Q[x]/(x^N + 1), independent of the candidate's NTT ---- */
static int64_t md(int64_t a) { a %= Q; return a < 0 ? a + Q : a; }
static int32_t cen(int64_t a) { a = md(a); return (int32_t)(a > Q / 2 ? a - Q : a); }
static int64_t pw(int64_t b, int64_t e) { int64_t r = 1; b = md(b); while (e) { if (e & 1) r = r * b % Q; b = b * b % Q; e >>= 1; } return r; }

/* inverse of c by Gauss-Jordan on the negacyclic matrix; returns 0 if c is not invertible */
static int ring_inverse(int64_t *inv, const poly *c)
{
    const int W = N + 1;
    int64_t *A = __real_malloc(sizeof(int64_t) * (size_t)N * W);
    if (!A) return 0;
    for (int k = 0; k < N; k++) {
        for (int j = 0; j < N; j++)
            A[k * W + j] = (k >= j) ? md(c->coeffs[k - j]) : md(-(int64_t)c->coeffs[k - j + N]);
        A[k * W + N] = (k == 0);
    }
    for (int col = 0; col < N; col++) {
        int p = -1;
        for (int r = col; r < N; r++) if (A[r * W + col]) { p = r; break; }
        if (p < 0) { free(A); return 0; }
        if (p != col) for (int j = 0; j < W; j++) { int64_t t = A[p * W + j]; A[p * W + j] = A[col * W + j]; A[col * W + j] = t; }
        int64_t iv = pw(A[col * W + col], Q - 2);
        for (int j = col; j < W; j++) A[col * W + j] = A[col * W + j] * iv % Q;
        for (int r = 0; r < N; r++) {
            int64_t f = A[r * W + col];
            if (r == col || !f) continue;
            for (int j = col; j < W; j++) A[r * W + j] = md(A[r * W + j] - f * A[col * W + j]);
        }
    }
    for (int k = 0; k < N; k++) inv[k] = A[k * W + N];
    free(A);
    return 1;
}
static void ring_mul(int64_t *r, const int64_t *a, const int64_t *b)
{
    for (int i = 0; i < N; i++) r[i] = 0;
    for (int i = 0; i < N; i++) {
        if (!a[i]) continue;
        for (int j = 0; j < N; j++) {
            int k = i + j; int64_t t = a[i] * b[j] % Q;
            if (k >= N) { k -= N; t = Q - t; }
            r[k] += t; if (r[k] >= Q) r[k] -= Q;
        }
    }
}

/* ---- attacker: public key and one signature only ---- */
static int recover_key(poly *s0, polyvecl_1 *s1, polyveck *e, const uint8_t *pk, const uint8_t *sig, unsigned *nonce_out)
{
    poly c; polyvecl lo, hi, z1;
    polyveck h;
    if (unpack_sig(&c, &lo, &hi, &h, sig)) return 0;          /* argument order as in crypto_sign_verify */
    polyvecl_compose(&z1, &lo, &hi);

    /* the mask seed when sm3_xof_absorb_twice(key, mu) zeroes the state: pseudoXOF of 68 zero bytes */
    sm3_xof_state st; memset(&st, 0, sizeof st);
    uint8_t seedbuf[CRHBYTES]; sm3_xof_squeeze(seedbuf, CRHBYTES, &st);

    static int64_t cinv[N], diff[N], x[L][N];
    if (!ring_inverse(cinv, &c)) return 0;
    uint16_t ctr = 0;
    for (int attempt = 0; attempt < 2000; attempt++) {
        polyfixvecl y1; polyfixveck y2; uint8_t b; polyvecl y1r;
        uint16_t next = polyfixveclk_sample_hyperball(&y1, &y2, &b, seedbuf, ctr);
        polyfixvecl_round(&y1r, &y1);
        int ok = 1;
        for (int t = 0; t < L && ok; t++) {
            for (int k = 0; k < N; k++) diff[k] = md((int64_t)z1.vec[t].coeffs[k] - y1r.vec[t].coeffs[k]);
            ring_mul(x[t], cinv, diff);
            for (int k = 0; k < N && ok; k++) if (abs(cen(x[t][k])) > 1) ok = 0;
        }
        if (ok) {
            int sg = (b & 1) ? -1 : 1;                      /* z1 = y1 + (-1)^b c s */
            for (int k = 0; k < N; k++) s0->coeffs[k] = sg * cen(x[0][k]);
            for (int t = 1; t < L; t++) for (int k = 0; k < N; k++) s1->vec[t - 1].coeffs[k] = sg * cen(x[t][k]);
            /* e = (Q+1)/2 * alpha - (A0 | A1) s, computed as crypto_sign_verify computes A z1 */
            polyveck A0; uint8_t seedA1[SEEDBYTES]; polyvecl A[K], s; polyveck As, hq;
            unpack_pk(&A0, seedA1, pk);
            polymatkl_expand(A, seedA1);
            for (int i = 0; i < K; i++) A[i].vec[0] = A0.vec[i];
            s.vec[0] = *s0; for (int t = 1; t < L; t++) s.vec[t] = s1->vec[t - 1];
            polyvecl_ntt(&s);
            polymatkl_pointwise_montgomery(&As, A, &s);
            polyveck_invntt_tomont(&As);
            polyveck_halfq_beta(&hq);
            int emax = 0;
            for (int i = 0; i < K; i++) for (int k = 0; k < N; k++) {
                e->vec[i].coeffs[k] = cen((int64_t)hq.vec[i].coeffs[k] - As.vec[i].coeffs[k]);
                if (abs(e->vec[i].coeffs[k]) > emax) emax = abs(e->vec[i].coeffs[k]);
            }
            if (emax <= 1) { *nonce_out = attempt; return 1; }
        }
        ctr = next;
    }
    return 0;
}

int main(void)
{
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sk2[CRYPTO_SECRETKEYBYTES];
    static uint8_t pkA[CRYPTO_PUBLICKEYBYTES], skA[CRYPTO_SECRETKEYBYTES], pkB[CRYPTO_PUBLICKEYBYTES], skB[CRYPTO_SECRETKEYBYTES];
    static uint8_t sig[CRYPTO_SIGNATUREBYTES], sig2[CRYPTO_SIGNATUREBYTES], sig3[CRYPTO_SIGNATUREBYTES];
    size_t sl = 0, sl2 = 0, sl3 = 0;
    const char *set = DARTS_NAME;
    int okall = 1;
    uint8_t m[32]; memset(m, 0x4d, sizeof m);

    /* ---------- (1) signing: the key || mu allocation fails ---------- */
    seed_drbg(1);
    if (crypto_sign_keypair(pk, sk)) { printf("FAIL %s keygen\n", set); return 1; }
    poly s0r; polyvecl_1 s1r; polyveck er; unsigned nonce = 0;
    crypto_sign_signature(sig, &sl, m, sizeof m, sk);           /* control: honest signature */
    int ctl = recover_key(&s0r, &s1r, &er, pk, sig, &nonce);
    arm_size(SEEDBYTES + CRHBYTES);
    int rc = crypto_sign_signature(sig, &sl, m, sizeof m, sk);
    int f1 = fired; disarm();
    int v = crypto_sign_verify(sig, sl, m, sizeof m, pk);
    int got = recover_key(&s0r, &s1r, &er, pk, sig, &nonce);
    int eq = 0;
    if (got) {
        polyvecl At[K]; poly s0t; polyvecl_1 s1t; polyveck et; uint8_t keyt[SEEDBYTES];
        unpack_sk(At, &s0t, &s1t, &et, keyt, sk);                 /* ground truth, comparison only */
        eq = 1;
        for (int k = 0; k < N; k++) eq &= cen(s0t.coeffs[k]) == s0r.coeffs[k];
        for (int t = 0; t < L - 1; t++) for (int k = 0; k < N; k++) eq &= cen(s1t.vec[t].coeffs[k]) == s1r.vec[t].coeffs[k];
        for (int i = 0; i < K; i++) for (int k = 0; k < N; k++) eq &= cen(et.vec[i].coeffs[k]) == er.vec[i].coeffs[k];
    }
    int frc = -1, fv = -1, fv2 = 0;
    if (got) {
        uint8_t kf[SEEDBYTES]; memset(kf, 0x3c, sizeof kf);
        pack_sk(sk2, pk, &s0r, &s1r, &er, kf);
        uint8_t m2[] = "a fresh message the key owner never signed";
        frc = crypto_sign_signature(sig2, &sl2, m2, sizeof m2, sk2);
        fv = crypto_sign_verify(sig2, sl2, m2, sizeof m2, pk);
        m2[0] ^= 1;
        fv2 = crypto_sign_verify(sig2, sl2, m2, sizeof m2, pk);
    }
    printf("%s (1) signing, malloc(%d) in sm3_xof_absorb_twice(key, mu) failed: %s; sign rc=%d; verify=%d\n",
           set, SEEDBYTES + CRHBYTES, f1 ? "yes" : "no", rc, v);
    printf("%s     attacker (pk + 1 signature): key found=%s at mask attempt %u; equals the secret key: %s\n",
           set, got ? "yes" : "no", nonce, eq ? "yes" : "no");
    printf("%s     forgery with recovered key: sign rc=%d, verify under victim pk=%d, changed message=%d\n",
           set, frc, fv, fv2);
    printf("%s     control: same attack on an honest signature finds the key: %s\n", set, ctl ? "yes" : "no");
    int ok1 = f1 && rc == 0 && v == 0 && got && eq && frc == 0 && fv == 0 && fv2 != 0 && !ctl;

    /* ---------- (2) key generation: first allocation fails ---------- */
    seed_drbg(2); arm_index(0); int k1 = crypto_sign_keypair(pkA, skA); int fA = fired; size_t szA = fired_size; disarm();
    seed_drbg(3); arm_index(0); int k2 = crypto_sign_keypair(pkB, skB); int fB = fired; disarm();
    int same = !memcmp(pkA, pkB, sizeof pkA) && !memcmp(skA, skB, sizeof skA);
    int src = crypto_sign_signature(sig3, &sl3, m, sizeof m, skA);
    int sv = crypto_sign_verify(sig3, sl3, m, sizeof m, pkA);
    seed_drbg(2); crypto_sign_keypair(pkA, skA); seed_drbg(3); crypto_sign_keypair(pkB, skB);
    int differ = memcmp(pkA, pkB, sizeof pkA) != 0;
    printf("%s (2) keygen, first malloc (%zu bytes, inside pseudohash) failed: %s/%s; rc=%d,%d; same pk and sk for two DRBG seeds: %s; signs rc=%d, verifies=%d\n",
           set, szA, fA ? "yes" : "no", fB ? "yes" : "no", k1, k2, same ? "yes" : "no", src, sv);
    printf("%s     control: without the failure the two seeds give different keys: %s\n", set, differ ? "yes" : "no");
    int ok2 = fA && fB && k1 == 0 && k2 == 0 && same && src == 0 && sv == 0 && differ;

    /* ---------- (3) message digest: malloc(|pk| + |m|) fails in signer and verifier ---------- */
    size_t l1 = 3000, l2 = 5000;
    uint8_t *M1 = __real_malloc(l1), *M2 = __real_malloc(l2);
    memset(M1, 'a', l1); memset(M2, 'b', l2);
    arm_size(CRYPTO_PUBLICKEYBYTES + l1); int r3 = crypto_sign_signature(sig3, &sl3, M1, l1, sk); int g1 = fired; disarm();
    int h1 = crypto_sign_verify(sig3, sl3, M1, l1, pk);          /* honest verifier, signed message */
    int h2 = crypto_sign_verify(sig3, sl3, M2, l2, pk);          /* honest verifier, other message */
    arm_size(CRYPTO_PUBLICKEYBYTES + l2); int a2 = crypto_sign_verify(sig3, sl3, M2, l2, pk); int g2 = fired; disarm();
    printf("%s (3) digest malloc(|pk|+|m|) failed in signer (|M1|=%zu): %s, sign rc=%d; verify(sig, M1)=%d, verify(sig, M2)=%d without failure; verify(sig, M2), |M2|=%zu, with failure (%s)=%d\n",
           set, l1, g1 ? "yes" : "no", r3, h1, h2, l2, g2 ? "yes" : "no", a2);
    int ok3 = g1 && g2 && r3 == 0 && h1 != 0 && h2 != 0 && a2 == 0;
    free(M1); free(M2);

    okall = ok1 && ok2 && ok3;
    printf("RESULT %s %s: key recovery from one signature %s; constant key pair %s; stale digest %s\n", okall ? "OK" : "FAIL", set,
           ok1 ? "yes" : "no", ok2 ? "yes" : "no", ok3 ? "yes" : "no");
    return okall ? 0 : 1;
}
