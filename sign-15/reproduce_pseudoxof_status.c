/* sign-15 witness: MORNING-ATLAS discards the status of the contest pseudoXOF. When pseudoXOF cannot
 * allocate its copy of the input it returns an error without writing its output.
 *
 * Linked with the unmodified reference sources (KAT_SIG.c excepted) and -Wl,--wrap=malloc; the wrapper
 * fails chosen malloc calls by size. Only pseudoXOF's input copies have these sizes:
 *   CRHBYTES + |m| + 4             the copy of tr || m when sig_verify computes mu;
 *   SEEDBYTES + CRHBYTES + 2 + 4   the copy of key || mu || nonce in poly_uniform_gamma1m1.
 * Modes:
 *   verify  sig_verify(A, sigA), then sig_verify(B, sigA) with the mu copy failing: the stack slot of mu
 *           still holds mu(A). Controls: without the failure, and after verifying another message C.
 *   rlimit  the same with |B| = 200 MiB and RLIMIT_AS instead of an injected failure.
 *   sign    sig_sign(m1), then sig_sign(m2) with the first FAILS mask expansions failing: y keeps the
 *           previous call's mask. From the two public signatures, solve (c2 - c1) s1_i = z2_i - z1_i over
 *           the integers (mod a 31-bit prime), compare with the key, rebuild a signing key from s1 and the
 *           public key, and sign a fresh message. Control: two ordinary signatures give no short solution. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/resource.h>
#include "api.h"
#include "params.h"
#include "drng.h"
#include "auxfunc.h"
#include "poly.h"
#include "polyvec.h"
#include "packing.h"
#include "SIG_AlgorithmInstance.h"

#define ROUND_Q_TO_P(a) ((((a) & (Q - 1)) + (1U << (QBITS - PBITS - 1))) >> (QBITS - PBITS))

DRNG_ctx drng_algorithm;

void *__real_malloc(size_t);
static size_t fail_size; static int fail_left, fail_hits;
void *__wrap_malloc(size_t n)
{
    if (fail_left > 0 && n == fail_size) { fail_left--; fail_hits++; return NULL; }
    return __real_malloc(n);
}
static void arm(size_t size, int count) { fail_size = size; fail_left = count; fail_hits = 0; }
static void disarm(void) { fail_left = 0; }

static size_t vmsize(void)
{
    FILE *f = fopen("/proc/self/statm", "r"); size_t pages = 0;
    if (f) { if (fscanf(f, "%zu", &pages) != 1) pages = 0; fclose(f); }
    return pages * 4096;
}

static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
static unsigned long long pkl, skl;

/* Signed messages are passed in the layout signature || message, so that the verifier's copy of
 * sn[CRYPTO_BYTES..] back into m on success leaves the message unchanged. */
static unsigned char *blob(const unsigned char *sig, unsigned char fill, size_t mlen)
{
    unsigned char *p = __real_malloc(CRYPTO_BYTES + mlen);
    memcpy(p, sig, CRYPTO_BYTES); memset(p + CRYPTO_BYTES, fill, mlen);
    return p;
}
/* All verifications below are called from the same function, so sig_verify always runs at the same
 * stack depth, as successive calls from one caller do. */
#define VF(bl, mlen) sig_verify(pk, pkl, (bl), CRYPTO_BYTES, (unsigned char *)(bl) + CRYPTO_BYTES, (mlen))
/* The limit is computed beforehand: reading /proc between the priming and the faulted verification
 * would overwrite the stack slot of mu. Only setrlimit runs in between. */
static struct rlimit saved, limited;
static void fault_prepare(int rl, size_t mlen)
{
    if (!rl) return;
    getrlimit(RLIMIT_AS, &saved); limited = saved;
    limited.rlim_cur = vmsize() + mlen + ((size_t)100 << 20);    /* one more copy of B fits, two do not */
}
static void fault_on(int rl, size_t mlen)
{
    if (rl) setrlimit(RLIMIT_AS, &limited);
    else arm(CRHBYTES + mlen + 4, 1);
}
static int fault_off(int rl)
{
    if (rl) { setrlimit(RLIMIT_AS, &saved); return 1; }
    int h = fail_hits; disarm(); return h;
}
static int verify_mode(int rl)
{
    size_t lb = rl ? (size_t)200 << 20 : 1000;
    unsigned char A[32], C[32], sA[CRYPTO_BYTES + 64], sC[CRYPTO_BYTES + 64];
    unsigned long long l;
    memset(A, 'a', sizeof A); memset(C, 'c', sizeof C);
    sig_sign(sk, skl, A, sizeof A, sA, &l);
    sig_sign(sk, skl, C, sizeof C, sC, &l);
    unsigned char *bA = blob(sA, 'a', 32), *bC = blob(sC, 'c', 32), *bB = blob(sA, 'b', lb);
    fault_prepare(rl, lb);
    int v1 = VF(bA, 32);
    int v2 = VF(bB, lb);                                            /* control: rejected */
    int v3 = VF(bA, 32);                                            /* mu(A) now in the stack slot */
    fault_on(rl, lb);
    int v4 = VF(bB, lb);
    int h1 = fault_off(rl);
    int intact = bB[CRYPTO_BYTES] == 'b' && bB[CRYPTO_BYTES + lb - 1] == 'b';
    int v6 = VF(bC, 32);                                            /* control: C verified just before */
    fault_on(rl, lb);
    int v5 = VF(bB, lb);
    int h2 = fault_off(rl);
    printf("ATLAS-%s verify [%s, |B|=%zu]: verify(sigA,A)=%d verify(sigA,B)=%d verify(sigA,A)=%d; with failure verify(sigA,B)=%d (B unchanged: %s); after verify(sigC,C)=%d instead: %d\n",
           ATLAS_NAME, rl ? "RLIMIT_AS, no injection" : "one malloc of the tr||m copy fails", lb, v1, v2, v3, v4, intact ? "yes" : "no", v6, v5);
    return v1 == 0 && v2 != 0 && v3 == 0 && h1 == 1 && v4 == 0 && intact && v6 == 0 && h2 == 1 && v5 != 0;
}

/* ---- integer solve of (c2 - c1) x = d in Z[x]/(x^N + 1), modulo the prime 2^31 - 1 ---- */
#define PP 2147483647LL
static int64_t pm(int64_t a) { a %= PP; return a < 0 ? a + PP : a; }
static int64_t ppow(int64_t b, int64_t e) { int64_t r = 1; b = pm(b); while (e) { if (e & 1) r = (__int128)r * b % PP; b = (__int128)b * b % PP; e >>= 1; } return r; }
static int inverse_mod_pp(int64_t *inv, const int64_t *a)
{
    const int W = N + 1;
    int64_t *M = __real_malloc(sizeof(int64_t) * N * W);
    for (int k = 0; k < (int)N; k++) {
        for (int j = 0; j < (int)N; j++) M[k * W + j] = (k >= j) ? pm(a[k - j]) : pm(-a[k - j + N]);
        M[k * W + N] = (k == 0);
    }
    for (int col = 0; col < (int)N; col++) {
        int p = -1;
        for (int r = col; r < (int)N; r++) if (M[r * W + col]) { p = r; break; }
        if (p < 0) { free(M); return 0; }
        if (p != col) for (int j = 0; j < W; j++) { int64_t t = M[p * W + j]; M[p * W + j] = M[col * W + j]; M[col * W + j] = t; }
        int64_t iv = ppow(M[col * W + col], PP - 2);
        for (int j = col; j < W; j++) M[col * W + j] = (__int128)M[col * W + j] * iv % PP;
        for (int r = 0; r < (int)N; r++) {
            int64_t f = M[r * W + col];
            if (r == col || !f) continue;
            for (int j = col; j < W; j++) M[r * W + j] = pm(M[r * W + j] - (int64_t)((__int128)f * M[col * W + j] % PP));
        }
    }
    for (int k = 0; k < (int)N; k++) inv[k] = M[k * W + N];
    free(M);
    return 1;
}
static int64_t cq(uint32_t x) { x &= Q - 1; return x > Q / 2 ? (int64_t)x - Q : (int64_t)x; }

/* returns the number of polynomials i for which a short s1_i is found; writes them to s */
static int solve_pairs(polyvecl *s, int *which, const unsigned char *sig1, const unsigned char *sig2)
{
    polyvecl z1, z2; polyveck h; poly c1, c2;
    unpack_sig(&z1, &h, &c1, sig1); unpack_sig(&z2, &h, &c2, sig2);
    static int64_t dc[N], inv[N], d[N], x[N];
    for (unsigned j = 0; j < N; j++) dc[j] = cq(c2.coeffs[j]) - cq(c1.coeffs[j]);
    if (!inverse_mod_pp(inv, dc)) return 0;
    int found = 0;
    for (unsigned i = 0; i < L; i++) {
        for (unsigned j = 0; j < N; j++) d[j] = pm(cq(z2.vec[i].coeffs[j]) - cq(z1.vec[i].coeffs[j]));
        for (unsigned j = 0; j < N; j++) x[j] = 0;
        for (unsigned a = 0; a < N; a++) if (inv[a]) for (unsigned b = 0; b < N; b++) {
            unsigned k = a + b; int64_t t = (__int128)inv[a] * d[b] % PP;
            if (k >= N) { k -= N; t = PP - t; }
            x[k] = (x[k] + t) % PP;
        }
        int ok = 1;
        for (unsigned j = 0; j < N && ok; j++) { int64_t v = x[j] > PP / 2 ? x[j] - PP : x[j]; if (v < -(int64_t)ETA || v > (int64_t)ETA) ok = 0; else x[j] = v; }
        which[i] = ok;
        if (ok) { found++; for (unsigned j = 0; j < N; j++) s->vec[i].coeffs[j] = (uint32_t)(x[j] < 0 ? x[j] + Q : x[j]); }
    }
    return found;
}

/* rebuild a signing key from s1 and pk, sign a fresh message, verify under pk */
static int forge(const polyvecl *s1)
{
    unsigned char rho[SEEDBYTES], key[SEEDBYTES], tr[CRHBYTES], sk2[CRYPTO_SECRETKEYBYTES];
    unsigned char msg[24] = "fresh message, unsigned", sig[CRYPTO_BYTES + 64];
    unsigned long long l = 0;
    polyvecl mat[K], s = *s1; polyveck t, t1, t0, t1pk;
    unpack_pk(rho, &t1pk, pk);
    expand_mat(mat, rho);
    polyvec_l_mul(mat, &s, &t);
    for (unsigned i = 0; i < K; i++) for (unsigned j = 0; j < N; j++) t.vec[i].coeffs[j] = ROUND_Q_TO_P(t.vec[i].coeffs[j]);
    polyveck_power2round(&t1, &t0, &t);
    for (unsigned i = 0; i < K; i++) for (unsigned j = 0; j < N; j++) if (t1.vec[i].coeffs[j] != t1pk.vec[i].coeffs[j]) return -2;
    memset(key, 0x5a, sizeof key);
    pseudoXOF(CRHBYTES * 8, pk, CRYPTO_PUBLICKEYBYTES * 8, tr);
    pack_sk(sk2, rho, key, tr, &s, &t0);
    if (sig_sign(sk2, sizeof sk2, msg, sizeof msg, sig, &l)) return -3;
    int v = sig_verify(pk, pkl, sig, CRYPTO_BYTES, msg, sizeof msg);
    msg[0] ^= 1;
    int v2 = sig_verify(pk, pkl, sig, CRYPTO_BYTES, msg, sizeof msg);
    return v == 0 && v2 != 0 ? 0 : -4;
}

static int sign_mode(int fails)
{
    unsigned char rho[SEEDBYTES], key[SEEDBYTES], tr[CRHBYTES];
    polyvecl s1t, s; polyveck t0;
    unpack_sk(rho, key, tr, &s1t, &t0, sk);                         /* ground truth, comparison only */
    unsigned char *a = calloc(CRYPTO_BYTES + 64, 1), *b = calloc(CRYPTO_BYTES + 64, 1);
    int which[L], pairs = 0;
    for (int t = 0; t < 60; t++) {
        unsigned char m1[16] = "first message", m2[16] = "second message";
        unsigned long long l1, l2;
        m1[15] = m2[15] = (unsigned char)t;
        sig_sign(sk, skl, m1, 16, a, &l1);
        arm(SEEDBYTES + CRHBYTES + 2 + 4, fails);
        int rc = sig_sign(sk, skl, m2, 16, b, &l2);
        int hits = fail_hits; disarm();
        int v = sig_verify(pk, pkl, b, CRYPTO_BYTES, m2, 16);
        memset(&s, 0, sizeof s);
        int got = solve_pairs(&s, which, a, b);
        pairs++;
        if (got == 0) continue;                                     /* the faulted attempt was rejected */
        int eq = 1;
        for (unsigned i = 0; i < L; i++) if (which[i]) for (unsigned j = 0; j < N; j++) eq &= cq(s.vec[i].coeffs[j]) == cq(s1t.vec[i].coeffs[j]);
        printf("ATLAS-%s sign [%d mask expansions fail]: pair %d: sign rc=%d (allocations failed %d), verify(sig2)=%d; s1 polynomials recovered from the two public signatures: %d of %u, equal to the key: %s\n",
               ATLAS_NAME, fails, t, rc, hits, v, got, (unsigned)L, eq ? "yes" : "no");
        int fr = -1;
        if (got == (int)L) {
            fr = forge(&s);
            printf("ATLAS-%s     key rebuilt from s1 and pk signs a fresh message accepted under pk (changed message rejected): %s\n", ATLAS_NAME, fr == 0 ? "yes" : "no");
        }
        /* control: two ordinary signatures */
        m2[0] ^= 1; sig_sign(sk, skl, m1, 16, a, &l1); sig_sign(sk, skl, m2, 16, b, &l2);
        int ctl = solve_pairs(&s, which, a, b);
        printf("ATLAS-%s     control: two ordinary signatures give short s1 polynomials: %d\n", ATLAS_NAME, ctl);
        return rc == 0 && hits == fails && v == 0 && eq && ctl == 0 && (got == (int)L ? fr == 0 : got == fails);
    }
    printf("ATLAS-%s sign: no accepted faulted first attempt in %d pairs\n", ATLAS_NAME, pairs);
    return 0;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "verify";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(11 * i + 4);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    if (sig_keygen(pk, &pkl, sk, &skl)) { puts("keygen failed"); return 1; }
    int ok;
    if (!strcmp(mode, "verify")) ok = verify_mode(0);
    else if (!strcmp(mode, "rlimit")) ok = verify_mode(1);
    else if (!strcmp(mode, "sign")) ok = sign_mode(argc > 2 ? atoi(argv[2]) : (int)L);
    else return 2;
    printf("RESULT %s ATLAS-%s %s\n", ok ? "OK" : "FAIL", ATLAS_NAME, mode);
    return ok ? 0 : 1;
}
