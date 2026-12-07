/* sign-22 concurrent signing witness (Rhyme).
 * Links the unmodified Rhyme sources and calls the ICCS sig_keygen/sig_sign/
 * sig_verify.  The ICCS DRBG is serialised (-Wl,--wrap=get_random_number), so
 * the only state the threads share is the candidate's own.
 *
 *   race <rounds>    two threads sign at the same time in each round: thread 0
 *                    with key A, thread 1 with key B (their own messages)
 *   serial <rounds>  control: the same calls one after another
 *
 * Then the holder of key A, using only sk_A, pk_B and its own outputs, solves
 * for key B's short basis rows: for every output that fails under pk_A it
 * recomputes its own masks X', e, y1, v (from rhoprime_A and the published
 * c_tilde) and writes z_rest[r] - e[r] = 2 sum_c B[r][c] X'[c-1] + B[r][0] v
 * in Z[x]/(x^N+1), which it solves slot-wise modulo p = 12289.  The recovered
 * rows, with pk_B and an arbitrary PRF key, sign a new message under pk_B.
 *
 * Prints one line:
 * R <rounds> <same> <err> <diff> <diff_valid_own> <diff_valid_other> <eqs>
 *   <rows_recovered> <coeffs_equal>/<coeffs> <forgery_accepted>
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "api.h"
#include "poly.h"
#include "packing.h"
#include "sampler.h"
#include "symmetric.h"
#include "rhyme_xof.h"
#include "drng.h"

#ifndef E_SAMPLER
#error "define E_SAMPLER (SampleGaussE for SHAKE, SampleGauss for SM3)"
#endif

typedef unsigned long long ull;
int sig_keygen(unsigned char *, ull *, unsigned char *, ull *);
int sig_sign(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *);
int sig_verify(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull);

DRNG_ctx drng_algorithm;
int __real_get_random_number(DRNG_ctx *, unsigned char *, unsigned long long);
static pthread_mutex_t drbg_lock = PTHREAD_MUTEX_INITIALIZER;
int __wrap_get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long b)
{
    pthread_mutex_lock(&drbg_lock);
    int r = __real_get_random_number(d, o, b);
    pthread_mutex_unlock(&drbg_lock);
    return r;
}

#define PK CRYPTO_PUBLICKEYBYTES
#define SK CRYPTO_SECRETKEYBYTES
#define SN CRYPTO_BYTES
#define MAXR 4096
static int rounds;
static unsigned char pk[2][PK], sk[2][SK];
static unsigned char (*out[2])[SN], (*ref[2])[SN];
static ull outl[2][MAXR], refl[2][MAXR];
static int rc[2][MAXR];
static pthread_barrier_t bar;

static void msg(unsigned char m[32], int t, int i)
{
    memset(m, 0, 32);
    snprintf((char *)m, 32, "sign-22 key %c msg %d", 'A' + t, i);
}
static int sign1(const unsigned char *k, int t, int i, unsigned char *s, ull *l)
{
    unsigned char m[32];
    msg(m, t, i);
    *l = SN;
    return sig_sign((unsigned char *)k, SK, m, 32, s, l);
}
static void *thr(void *a)
{
    int t = (int)(long)a;
    for (int i = 0; i < rounds; i++) {
        pthread_barrier_wait(&bar);
        rc[t][i] = sign1(sk[t], t, i, out[t][i], &outl[t][i]);
    }
    return NULL;
}

/* ---- arithmetic in Z_p[x]/(x^N+1), evaluated at the N odd powers of psi ---- */
#define P 12289u
static uint32_t (*pw)[N];          /* pw[j][i] = omega_j^i, omega_j = psi^(2j+1) */
static uint32_t pmod(int64_t a) { a %= (int64_t)P; return (uint32_t)(a < 0 ? a + P : a); }
static uint32_t pexp(uint32_t a, uint32_t e)
{
    uint64_t r = 1, b = a;
    for (; e; e >>= 1, b = b * b % P) if (e & 1) r = r * b % P;
    return (uint32_t)r;
}
static void ev_init(void)
{
    uint32_t g = 2;
    while (pexp(g, (P - 1) / 2) == 1 || pexp(g, (P - 1) / 3) == 1) g++;
    uint32_t psi = pexp(g, (P - 1) / (2 * N));
    pw = malloc(sizeof(*pw) * N);
    for (int j = 0; j < N; j++) {
        uint32_t w = pexp(psi, 2 * j + 1);
        uint64_t x = 1;
        for (int i = 0; i < N; i++) { pw[j][i] = (uint32_t)x; x = x * w % P; }
    }
}
static void ev(uint32_t o[N], const poly *a)
{
    for (int j = 0; j < N; j++) {
        uint64_t s = 0;
        for (int i = 0; i < N; i++) s += (uint64_t)pw[j][i] * pmod(a->coeffs[i]);
        o[j] = (uint32_t)(s % P);
    }
}
static void unev(int32_t o[N], const uint32_t a[N])
{
    uint32_t ninv = pexp(N, P - 2);
    for (int i = 0; i < N; i++) {
        uint64_t s = 0;
        for (int j = 0; j < N; j++) {
            uint32_t winv = i == 0 ? 1 : P - pw[j][N - i];   /* omega_j^-i */
            s += (uint64_t)a[j] * winv % P;
        }
        uint32_t v = (uint32_t)(s % P * ninv % P);
        o[i] = v > P / 2 ? (int32_t)v - (int32_t)P : (int32_t)v;
    }
}
/* solve the D x D system M u = b mod P in place; returns 0 if singular */
static int gauss(uint32_t M[D_SOLVE][D_SOLVE + 1])
{
    for (int c = 0; c < D_SOLVE; c++) {
        int p = c;
        while (p < D_SOLVE && M[p][c] == 0) p++;
        if (p == D_SOLVE) return 0;
        if (p != c) for (int k = 0; k <= D_SOLVE; k++) { uint32_t t = M[p][k]; M[p][k] = M[c][k]; M[c][k] = t; }
        uint64_t inv = pexp(M[c][c], P - 2);
        for (int k = 0; k <= D_SOLVE; k++) M[c][k] = (uint32_t)(M[c][k] * inv % P);
        for (int r = 0; r < D_SOLVE; r++) if (r != c && M[r][c]) {
            uint64_t f = M[r][c];
            for (int k = 0; k <= D_SOLVE; k++) M[r][k] = (uint32_t)((M[r][k] + (uint64_t)(P - M[c][k]) * f) % P);
        }
    }
    return 1;
}

/* one equation per (output, row), slot-wise: coef[c][j] * u_c(j) = rhs[j] */
typedef struct { uint32_t coef[D_SOLVE][N]; uint32_t rhs[D_UNI][N]; int own[D_UNI]; } eqn;

/* attacker side: key A's holder recomputes its masks for an output on message (0, i) */
static int equation(eqn *E, const unsigned char *s, ull sl, int i)
{
    uint8_t pkA[PK], key[SEEDBYTES], mu[CRHBYTES], rho[CRHBYTES], ct[CTILDEBYTES], m[32];
    static secret_basis BA;
    static uint32_t (*uA)[D_SOLVE][N];   /* key A's own rows, evaluated once */
    poly z1, zr[D_REST], c, y1, z1x, v, X[D_SOLVE - 1], e[D_REST];
    keccak_state ks;
    unpack_sk(pkA, &BA, key, sk[0]);
    if (!uA) {
        uA = malloc(sizeof(*uA) * D_UNI);
        for (int r = 0; r < D_UNI; r++)
            for (int k = 0; k < D_SOLVE; k++) ev(uA[r][k], &BA.row_small[r][k]);
    }
    if (unpack_sig(ct, &z1, zr, s, (size_t)sl) != 0) return 0;
    msg(m, 0, i);
    rhyme_shake256_init(&ks); rhyme_shake256_absorb(&ks, pkA, PK); rhyme_shake256_absorb(&ks, m, 32);
    rhyme_shake256_finalize(&ks); rhyme_shake256_squeeze(mu, CRHBYTES, &ks);
    rhyme_shake256_init(&ks); rhyme_shake256_absorb(&ks, key, SEEDBYTES); rhyme_shake256_absorb(&ks, mu, CRHBYTES);
    rhyme_shake256_finalize(&ks); rhyme_shake256_squeeze(rho, CRHBYTES, &ks);
    SampleChallenge(&c, ct);
    int it;
    for (it = 0; it < MAX_SIGN_ITERATIONS; it++) {          /* find the iteration from z1 */
        uint16_t base = (uint16_t)(it * 64);
        stream256_state st;
        SampleY1(&y1, rho, base);
        stream256_init(&st, rho, (uint16_t)(base + 48));
        if (Sample_Z(&z1x, &v, &c, &y1, &st) && !memcmp(&z1x, &z1, sizeof z1)) break;
    }
    if (it == MAX_SIGN_ITERATIONS) return 0;
    uint16_t base = (uint16_t)(it * 64);
    for (int k = 0; k < D_SOLVE - 1; k++) SampleGauss(&X[k], rho, (uint16_t)(base + 1 + k));
    for (int k = 0; k < D_REST; k++) E_SAMPLER(&e[k], rho, (uint16_t)(base + 16 + k));
    ev(E->coef[0], &v);
    for (int k = 1; k < D_SOLVE; k++) {
        poly t;
        for (int j = 0; j < N; j++) t.coeffs[j] = 2 * X[k - 1].coeffs[j];
        ev(E->coef[k], &t);
    }
    for (int r = 0; r < D_UNI; r++) {
        poly t;
        for (int j = 0; j < N; j++) t.coeffs[j] = zr[r].coeffs[j] - e[r].coeffs[j];
        ev(E->rhs[r], &t);
        /* rows that still used key A's own basis carry no information on key B */
        int own = 1;
        for (int j = 0; j < N && own; j++) {
            uint64_t a = 0;
            for (int k = 0; k < D_SOLVE; k++) a += (uint64_t)E->coef[k][j] * uA[r][k][j] % P;
            own = a % P == E->rhs[r][j];
        }
        E->own[r] = own;
    }
    return 1;
}

/* solve row r from D_SOLVE equations starting at list position s; 1 if all coefficients fit int8 */
static int solve_row(eqn *const *EQ, int n, int r, int s, int32_t row[D_SOLVE][N])
{
    static uint32_t U[D_SOLVE][N];
    const eqn *pick[D_SOLVE];
    int got = 0;
    for (int k = s; k < n && got < D_SOLVE; k++) if (!EQ[k]->own[r]) pick[got++] = EQ[k];
    if (got < D_SOLVE) return -1;
    for (int j = 0; j < N; j++) {
        uint32_t M[D_SOLVE][D_SOLVE + 1];
        for (int q = 0; q < D_SOLVE; q++) {
            for (int k = 0; k < D_SOLVE; k++) M[q][k] = pick[q]->coef[k][j];
            M[q][D_SOLVE] = pick[q]->rhs[r][j];
        }
        if (!gauss(M)) return 0;
        for (int k = 0; k < D_SOLVE; k++) U[k][j] = M[k][D_SOLVE];
    }
    for (int k = 0; k < D_SOLVE; k++) {
        unev(row[k], U[k]);
        for (int j = 0; j < N; j++) if (row[k][j] < -128 || row[k][j] > 127) return 0;
    }
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int race = !strcmp(argv[1], "race");
    rounds = atoi(argv[2]);
    if (rounds < 1 || rounds > MAXR) return 2;
    unsigned char seed[48] = "sign-22 concurrent signing witness";
    init_random_number(&drng_algorithm, seed, sizeof seed);
    for (int t = 0; t < 2; t++) {
        ull a, b;
        if (sig_keygen(pk[t], &a, sk[t], &b)) { puts("keygen failed"); return 3; }
        out[t] = calloc(rounds, SN); ref[t] = calloc(rounds, SN);
    }
    for (int t = 0; t < 2; t++)          /* serial references; also builds the lazy tables */
        for (int i = 0; i < rounds; i++) sign1(sk[t], t, i, ref[t][i], &refl[t][i]);
    if (race) {
        pthread_t th[2];
        pthread_attr_t at;
        pthread_attr_init(&at);
        pthread_attr_setstacksize(&at, 64u << 20);
        pthread_barrier_init(&bar, NULL, 2);
        for (long t = 0; t < 2; t++) pthread_create(&th[t], &at, thr, (void *)t);
        for (int t = 0; t < 2; t++) pthread_join(th[t], NULL);
    } else {
        for (int i = 0; i < rounds; i++)
            for (int t = 0; t < 2; t++) rc[t][i] = sign1(sk[t], t, i, out[t][i], &outl[t][i]);
    }
    long same = 0, err = 0, diff = 0, vown = 0, voth = 0;
    for (int t = 0; t < 2; t++)
        for (int i = 0; i < rounds; i++) {
            unsigned char m[32];
            msg(m, t, i);
            if (rc[t][i]) { err++; continue; }
            if (outl[t][i] == refl[t][i] && !memcmp(out[t][i], ref[t][i], refl[t][i])) { same++; continue; }
            diff++;
            if (!sig_verify(pk[t], PK, out[t][i], outl[t][i], m, 32)) vown++;
            if (!sig_verify(pk[1 - t], PK, out[t][i], outl[t][i], m, 32)) voth++;
        }

    /* key A's holder: equations from its own outputs that fail under pk_A */
    ev_init();
    eqn **EQ = calloc(rounds, sizeof *EQ);
    int n = 0;
    for (int i = 0; i < rounds; i++) {
        unsigned char m[32];
        msg(m, 0, i);
        if (rc[0][i] || !sig_verify(pk[0], PK, out[0][i], outl[0][i], m, 32)) continue;
        EQ[n] = malloc(sizeof(eqn));
        if (equation(EQ[n], out[0][i], outl[0][i], i)) n++; else free(EQ[n]);
    }
    static secret_basis BB, BT;
    uint8_t pkB[PK], keyB[SEEDBYTES];
    unpack_sk(pkB, &BT, keyB, sk[1]);
    int rows_ok = 0;
    long eq_coef = 0, tot = (long)D_UNI * D_SOLVE * N;
    for (int r = 0; r < D_UNI; r++) {
        static int32_t row[D_SOLVE][N];
        for (int s = 0; s + D_SOLVE <= n; s++) {
            int k = solve_row(EQ, n, r, s, row);
            if (k < 0) break;
            if (k == 0) continue;
            for (int c = 0; c < D_SOLVE; c++)
                for (int j = 0; j < N; j++) BB.row_small[r][c].coeffs[j] = row[c][j];
            rows_ok++;
            break;
        }
    }
    for (int r = 0; r < D_UNI; r++)
        for (int c = 0; c < D_SOLVE; c++)
            for (int j = 0; j < N; j++) eq_coef += BB.row_small[r][c].coeffs[j] == BT.row_small[r][c].coeffs[j];
    int forged = 0;
    if (rows_ok == D_UNI) {
        /* sk' = pk_B || recovered rows || attacker's own PRF key; sign a message key B never signed */
        unsigned char skf[SK], key[SEEDBYTES], sig[SN], m[32] = "sign-22 forged under pk_B";
        ull l = SN;
        memset(key, 0x5a, sizeof key);
        pack_sk(skf, pkB, &BB, key);
        if (!sig_sign(skf, SK, m, 32, sig, &l) && !sig_verify(pk[1], PK, sig, l, m, 32)) forged = 1;
    }
    printf("R %d %ld %ld %ld %ld %ld %d %d %ld/%ld %d\n", rounds, same, err, diff, vown, voth, n, rows_ok,
           eq_coef, tot, forged);
    return 0;
}
