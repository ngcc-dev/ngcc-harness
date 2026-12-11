/* sign-09: DOVE discards the status of the contest pseudoXOF, which returns MEMORY_ALLOCATION_FAILED
 * without writing its output when it cannot allocate its copy of the input (auxfunc.c:486-490).
 *
 * Linked with -Wl,--wrap=malloc -Wl,--wrap=pseudoXOF. The pseudoXOF wrapper recognises one call by its
 * (output bits, input bits) and fails the next malloc, which is that copy. Each mode returns 0 when the
 * expected outcome holds, for the controls too:
 *   keygen0  fresh process, no failure: P does not vanish on {(0, z)}; a key with T = 0 is rejected
 *   keygen   fresh process, the (seed_pk, T) derivation fails: T = 0, P vanishes on {(0, z)}, and
 *            (classic) a key built from pk with T = 0 signs a fresh message that the victim accepts
 *   sign     back-to-back signing, the first vinegar derivation of each call after the first fails:
 *            the signatures verify, s_i xor s_0 are oil vectors, o of them give T exactly, and
 *            (classic) a key built from pk and T signs a fresh message that the victim accepts
 *   signctl  the same without failures: no oil vectors, and the computed T is wrong
 *   verify   after verify(sig(A), A), a failed target copy makes verify(sig(A), B) accept; controls:
 *            without the failure, and with the failure after verifying (sig(C), C), B is rejected
 *   rlimit   no injection: under RLIMIT_AS a 128 MiB message makes pseudoXOF's copy fail after the
 *            candidate's own copy succeeded, and sig(A) verifies for it; nolimit is the control */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/resource.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "matrix.h"
#include "gf256.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
int pseudoXOFwithSeedAndCounter(unsigned long long, const unsigned char *, unsigned long long, uint32_t, unsigned char *);
static int fail_next = 0, failed = 0, arm_left = 0;
static unsigned long long arm_out = 0, arm_in = 0;

void *__wrap_malloc(size_t n) {
    if (fail_next) { fail_next = 0; failed++; return NULL; }
    return __real_malloc(n);
}
int __wrap_pseudoXOF(unsigned long long ob, const unsigned char *m, unsigned long long ib, unsigned char *o) {
    if (arm_left > 0 && ob == arm_out && ib == arm_in) { arm_left--; fail_next = 1; }
    int r = __real_pseudoXOF(ob, m, ib, o);
    fail_next = 0;
    return r;
}
static void arm(unsigned long long ob, unsigned long long ib) { arm_out = ob; arm_in = ib; arm_left = 1; }

#define AKB ((size_t)UPPER_SIZE(DOVE_V))
#define VO ((size_t)DOVE_V * DOVE_O)
static unsigned long long PKL, SKL, SNL;

/* public map at s = (x, z): A_k and P2 re-expanded from seed_pk, P3 read from the end of pk */
static void public_map(uint8_t *w, const uint8_t *pk, const uint8_t *s) {
    static uint8_t *Ak, *P2, xk[DOVE_L][DOVE_V], yk[DOVE_L][DOVE_V];
    static const uint8_t *seen;
    if (seen != pk) {
        free(Ak); free(P2); seen = pk;
        Ak = malloc(DOVE_L * AKB); P2 = malloc(DOVE_M * VO);
        for (int k = 0; k < DOVE_L; k++) pseudoXOFwithSeedAndCounter(AKB, pk, DOVE_PK_SEED_BYTES, k, Ak + k * AKB);
        for (int i = 0; i < DOVE_M; i++) pseudoXOFwithSeedAndCounter(VO, pk, DOVE_PK_SEED_BYTES, DOVE_L + i, P2 + i * VO);
    }
    const uint8_t *P3 = pk + PKL - (size_t)DOVE_M * UPPER_SIZE(DOVE_O), *x = s, *z = s + DOVE_V;
    uint8_t t2[DOVE_V];
    gf256_matrix_t *A = matrix_create(DOVE_V, DOVE_V), *Q2 = matrix_create(DOVE_V, DOVE_O), *Q3 = matrix_create(DOVE_O, DOVE_O);
    for (int k = 0; k < DOVE_L; k++) {
        matrix_fill_upper(A, Ak + k * AKB);
        row_vec_mul_matrix(xk[k], x, A); matrix_mul_col_vec(yk[k], A, x);
    }
    for (int i = 0; i < DOVE_M; i++) {
        matrix_fill(Q2, P2 + i * VO);
        matrix_fill_upper(Q3, P3 + (size_t)i * UPPER_SIZE(DOVE_O));
        matrix_mul_col_vec(t2, Q2, z);
        w[i] = gf256_dot(xk[i / DOVE_L], yk[i % DOVE_L], DOVE_V) ^ gf256_dot(x, t2, DOVE_V) ^ quadratic_form(z, Q3);
    }
    matrix_free(A); matrix_free(Q2); matrix_free(Q3);
}
static int is_zero(const uint8_t *a, size_t n) { for (size_t i = 0; i < n; i++) if (a[i]) return 0; return 1; }
static uint64_t rs = 88172645463325252ULL;
static uint8_t rb(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint8_t)(rs >> 32); }

/* from pk alone: P vanishes on (T z, z) for 8 random z */
static int oil_space(const uint8_t *pk, const uint8_t *T) {
    gf256_matrix_t *Tm = matrix_create(DOVE_V, DOVE_O);
    uint8_t s[DOVE_N], w[DOVE_M];
    int ok = 1;
    matrix_fill(Tm, T);
    for (int r = 0; r < 8; r++) {
        for (int j = 0; j < DOVE_O; j++) s[DOVE_V + j] = rb();
        matrix_mul_col_vec(s, Tm, s + DOVE_V);
        public_map(w, pk, s);
        ok &= is_zero(w, DOVE_M);
    }
    matrix_free(Tm);
    return ok;
}

#ifndef PKC
/* a classic signing key built from pk and T (seed_sk arbitrary); 0 if the victim accepts its signature */
static int forge(const uint8_t *pk, const uint8_t *T) {
    uint8_t *sk = calloc(1, SKL), *p = sk, *sn = malloc(SNL), m[48];
    unsigned long long l;
    gf256_matrix_t *Tm = matrix_create(DOVE_V, DOVE_O), *Tt = matrix_create(DOVE_O, DOVE_V), *A = matrix_create(DOVE_V, DOVE_V),
                   *B = matrix_create(DOVE_O, DOVE_V), *C = matrix_create(DOVE_V, DOVE_O);
    for (int i = 0; i < DOVE_SK_SEED_BYTES; i++) *p++ = (uint8_t)(0x5a + i);
    memcpy(p, pk, DOVE_PK_SEED_BYTES); p += DOVE_PK_SEED_BYTES;
    memcpy(p, T, VO); p += VO;
    memcpy(p, pk + DOVE_PK_SEED_BYTES, DOVE_L * AKB); p += DOVE_L * AKB;
    matrix_fill(Tm, T); matrix_transpose(Tt, Tm);
    for (int k = 0; k < DOVE_L; k++) { matrix_fill_upper(A, pk + DOVE_PK_SEED_BYTES + k * AKB); matrix_mul(B, Tt, A); matrix_dump(B, p); p += VO; }
    for (int k = 0; k < DOVE_L; k++) { matrix_fill_upper(A, pk + DOVE_PK_SEED_BYTES + k * AKB); matrix_mul(C, A, Tm); matrix_dump(C, p); p += VO; }
    memcpy(p, pk + DOVE_PK_SEED_BYTES + DOVE_L * AKB, DOVE_M * VO);
    memcpy(m, "a fresh message that the key owner never signed", 48);
    int r = sig_sign(sk, SKL, m, 48, sn, &l);
    int v = r ? -9 : sig_verify((uint8_t *)pk, PKL, sn, SNL, m, 48);
    matrix_free(Tm); matrix_free(Tt); matrix_free(A); matrix_free(B); matrix_free(C);
    free(sk); free(sn);
    return v;
}
#endif

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    unsigned long long l, a, b;
    PKL = sig_get_pk_len_bytes(); SKL = sig_get_sk_len_bytes(); SNL = sig_get_sn_len_bytes();
    /* pkc_skc signing reads past an exact-size key (sign-09-3); give it room */
    uint8_t *pk = calloc(1, PKL), *sk = calloc(1, SKL + VO + 64), seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(i * 31 + 7);
    init_random_number(&drng_algorithm, seed, 48);
    const unsigned long long KG_OUT = (DOVE_PK_SEED_BYTES + VO) * 8, KG_IN = DOVE_SK_SEED_BYTES * 8ULL;

    if (!strcmp(mode, "keygen") || !strcmp(mode, "keygen0")) {
        int fault = !strcmp(mode, "keygen");
        uint8_t *T = calloc(1, VO);
        if (fault) arm(KG_OUT, KG_IN);
        int kr = sig_keygen(pk, &a, sk, &b);
        int oil = oil_space(pk, T), fv = -9;
        printf("%s: sig_keygen ret=%d, helper allocation failures=%d, seed_pk zero=%d", mode, kr, failed, is_zero(pk, DOVE_PK_SEED_BYTES));
#ifndef PKC
        printf(", stored T zero=%d", is_zero(sk + DOVE_SK_SEED_BYTES + DOVE_PK_SEED_BYTES, VO));
        fv = forge(pk, T);
        printf("; P vanishes on {(0, z)}=%d; key from pk with T = 0: victim verify=%d\n", oil, fv);
        return fault ? !(kr == 0 && failed == 1 && oil && fv == 0) : !(kr == 0 && !oil && fv != 0);
#else
        printf("; P vanishes on {(0, z)}=%d\n", oil);
        (void)fv;
        return fault ? !(kr == 0 && failed == 1 && oil) : !(kr == 0 && !oil);
#endif
    }

    if (!strcmp(mode, "sign") || !strcmp(mode, "signctl")) {
        int fault = !strcmp(mode, "sign"), n = DOVE_O + 16, nver = 0, nfail = 0, nrc = 0, inoil = 0, r = 0, used = 0;
        uint8_t (*sig)[DOVE_N + DOVE_SALT_BYTES] = malloc((size_t)(n + 1) * sizeof *sig), m[64], w[DOVE_M], d[DOVE_N];
        int *rc = malloc((n + 1) * sizeof *rc);
        static uint8_t E[DOVE_O][DOVE_O];
        gf256_matrix_t *Dm = matrix_create(DOVE_O, DOVE_O), *Di = matrix_create(DOVE_O, DOVE_O), *Am = matrix_create(DOVE_V, DOVE_O), *Tm = matrix_create(DOVE_V, DOVE_O);
        sig_keygen(pk, &a, sk, &b);
        memset(m, 0, 64);
        for (int i = 0; i <= n; i++) {               /* back to back: nothing else runs between the calls */
            m[0] = (uint8_t)i; m[1] = 'M';
            if (i > 0 && fault) arm(DOVE_V * 8ULL, (DOVE_M + DOVE_SK_SEED_BYTES + 2ULL) * 8);
            rc[i] = sig_sign(sk, SKL, m, 64, sig[i], &l);
        }
        nfail = failed;
        for (int i = 0; i <= n; i++) {
            m[0] = (uint8_t)i; m[1] = 'M';
            nrc += rc[i] == 0;
            nver += rc[i] == 0 && sig_verify(pk, PKL, sig[i], SNL, m, 64) == 0;
        }
        /* oil vectors d = s_i xor s_0 satisfy P(d) = 0; collect o of them with independent z-parts */
        for (int i = 1; i <= n; i++) {
            for (int j = 0; j < DOVE_N; j++) d[j] = sig[i][j] ^ sig[0][j];
            public_map(w, pk, d);
            inoil += !is_zero(d, DOVE_N) && is_zero(w, DOVE_M);
            if (r == DOVE_O) continue;
            uint8_t e[DOVE_O];
            memcpy(e, d + DOVE_V, DOVE_O);
            for (int k = 0; k < r; k++) {
                int p = 0; while (!E[k][p]) p++;
                uint8_t f = e[p];
                if (f) for (int c = 0; c < DOVE_O; c++) e[c] ^= gf256_mul(f, E[k][c]);
            }
            int p = 0; while (p < DOVE_O && !e[p]) p++;
            used = i;
            if (p == DOVE_O) continue;
            uint8_t iv = gf256_inv(e[p]);
            for (int c = 0; c < DOVE_O; c++) e[c] = gf256_mul(e[c], iv);
            for (int k = 0; k < r; k++) { uint8_t f = E[k][p]; if (f) for (int c = 0; c < DOVE_O; c++) E[k][c] ^= gf256_mul(f, e[c]); }
            memcpy(E[r], e, DOVE_O);
            for (int j = 0; j < DOVE_O; j++) Dm->data[j * DOVE_O + r] = d[DOVE_V + j];   /* column r: z-part */
            for (int j = 0; j < DOVE_V; j++) Am->data[j * DOVE_O + r] = d[j];           /* column r: x-part */
            r++;
        }
        printf("%s: %d signatures, ret 0 for %d, verified %d, helper allocation failures %d; differences with P(d) = 0: %d of %d; "
               "independent z-parts: %d of %d from the first %d differences\n", mode, n + 1, nrc, nver, nfail, inoil, n, r, DOVE_O, used);
        int oil = 0, same = 0, fv = -9;
        if (r == DOVE_O && matrix_inv(Di, Dm) == 0) {
            matrix_mul(Tm, Am, Di);                    /* T delta_i = x_i for every oil vector (x_i, delta_i) */
            oil = oil_space(pk, Tm->data);
#ifndef PKC
            same = !memcmp(Tm->data, sk + DOVE_SK_SEED_BYTES + DOVE_PK_SEED_BYTES, VO);
            fv = forge(pk, Tm->data);
#else
            uint8_t *o = malloc(DOVE_PK_SEED_BYTES + VO);
            __real_pseudoXOF(KG_OUT, sk, KG_IN, o);    /* ground truth: T as key generation derives it */
            same = !memcmp(Tm->data, o + DOVE_PK_SEED_BYTES, VO);
            free(o);
            fv = 0;
#endif
        }
        printf("  computed T: P vanishes on {(T z, z)}=%d, equals the secret T=%d", oil, same);
#ifndef PKC
        printf(", key from pk and T: victim verify=%d", fv);
#endif
        printf("\n");
#ifndef PKC
        int ctl_forge_rejected = fv != 0;
#else
        int ctl_forge_rejected = 1;
#endif
        if (fault) return !(nrc == n + 1 && nver == n + 1 && nfail == n && inoil == n && oil && same && fv == 0);
        return !(nver == n + 1 && nfail == 0 && inoil == 0 && !oil && !same && ctl_forge_rejected);
    }

    if (!strcmp(mode, "verify")) {
        uint8_t s0[DOVE_N + DOVE_SALT_BYTES], s2[DOVE_N + DOVE_SALT_BYTES], m0[64], m1[64], m2[64];
        const unsigned long long TO = DOVE_M * 8ULL, TI = (64ULL + DOVE_PK_SEED_BYTES) * 8;
        memset(m0, 'A', 64); memset(m1, 'B', 64); memset(m2, 'C', 64);
        sig_keygen(pk, &a, sk, &b);
        sig_sign(sk, SKL, m0, 64, s0, &l); sig_sign(sk, SKL, m2, 64, s2, &l);
        int c0 = sig_verify(pk, PKL, s0, SNL, m1, 64);
        int h0 = sig_verify(pk, PKL, s0, SNL, m0, 64);
        failed = 0; arm(TO, TI);
        int f0 = sig_verify(pk, PKL, s0, SNL, m1, 64), nf = failed;
        int h2 = sig_verify(pk, PKL, s2, SNL, m2, 64);
        arm(TO, TI);
        int c1 = sig_verify(pk, PKL, s0, SNL, m1, 64);
        printf("verify: no failure: verify(sig(A), B)=%d; verify(sig(A), A)=%d, then failed copy: verify(sig(A), B)=%d (%d failure); "
               "verify(sig(C), C)=%d, then failed copy: verify(sig(A), B)=%d\n", c0, h0, f0, nf, h2, c1);
        return !(c0 != 0 && h0 == 0 && f0 == 0 && nf == 1 && h2 == 0 && c1 != 0);
    }

    if (!strcmp(mode, "rlimit") || !strcmp(mode, "nolimit")) {
        uint8_t s0[DOVE_N + DOVE_SALT_BYTES], m0[64];
        const size_t big = (size_t)128 << 20;
        int lim = !strcmp(mode, "rlimit");
        memset(m0, 'A', 64);
        sig_keygen(pk, &a, sk, &b); sig_sign(sk, SKL, m0, 64, s0, &l);
        uint8_t *m1 = malloc(big);
        if (!m1) return 2;
        memset(m1, 'X', big);
        if (lim) {
            unsigned long pages = 0;
            FILE *f = fopen("/proc/self/statm", "r");
            if (!f) return 2;
            if (fscanf(f, "%lu", &pages) != 1) { fclose(f); return 2; }
            fclose(f);
            /* room for the candidate's own copy of the message (m_len + 16), not for a second one */
            struct rlimit rl;
            rl.rlim_cur = rl.rlim_max = pages * 4096UL + big + ((size_t)64 << 20);
            if (setrlimit(RLIMIT_AS, &rl)) return 2;
        }
        int r0 = sig_verify(pk, PKL, s0, SNL, m0, 64);
        int r1 = sig_verify(pk, PKL, s0, SNL, m1, big);
        printf("%s: verify(sig(A), A)=%d, then verify(sig(A), a 128 MiB message never signed)=%d\n", mode, r0, r1);
        return lim ? !(r0 == 0 && r1 == 0) : !(r0 == 0 && r1 != 0);
    }
    return 2;
}
