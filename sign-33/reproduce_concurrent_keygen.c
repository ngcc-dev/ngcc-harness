/* VDOO (sign-33): concurrent sig_keygen through the unmodified API, with the ICCS DRBG
   serialised (link with -Wl,--wrap=get_random_number). For every returned key pair:
   - does the owner's own signature verify under the returned public key?
   - is the public key all zero, or zero from some monomial onwards (row r of the i<=j order)?
   - for a zero-tail key: build a signature on a fresh message from the public key alone
     (fix x_0..x_r at random, solve the linear system in x_{r+1..n-1}) and check it with sig_verify.
   Controls: serial key generations; the same forged signature under an honest key and on a changed
   message must be rejected. */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#include "gf_config.h"
#include "rng.h"
#include "utils.h"
#include "vdoo_config.h"

static pthread_mutex_t drbg_mu = PTHREAD_MUTEX_INITIALIZER;
int __real_get_random_number(DRNG_ctx *c, unsigned char *r, unsigned long long bits);
int __wrap_get_random_number(DRNG_ctx *c, unsigned char *r, unsigned long long bits)
{
    pthread_mutex_lock(&drbg_mu);
    int x = __real_get_random_number(c, r, bits);
    pthread_mutex_unlock(&drbg_mu);
    return x;
}

#define TMAX 8
#define KMAX 64
static int NT = 4, K = 6;
static pthread_barrier_t bar;
static unsigned char *PKS[TMAX][KMAX], *SKS[TMAX][KMAX];
static unsigned long long PKL, SKL, SNL;

static void *run(void *a)
{
    int id = (int)(long)a;
    unsigned long long l1, l2;
    for (int k = 0; k < K; k++) {
        pthread_barrier_wait(&bar);
        if (sig_keygen(PKS[id][k], &l1, SKS[id][k], &l2) != 0) fprintf(stderr, "keygen error\n");
        pthread_barrier_wait(&bar);
    }
    return NULL;
}

static int mon(int i, int j) { return i * VDOO_N - i * (i - 1) / 2 + (j - i); }
static uint8_t coef(const unsigned char *p, int q, int c) { return gfv_get_ele(p, q * VDOO_M + c); }

/* Solve A x = b (rows x cols, augmented column at index cols) over GF(q); returns rank, -1 if inconsistent. */
static int solve(uint8_t *A, int rows, int cols, uint8_t *x)
{
    int w = cols + 1, r = 0, piv[VDOO_M];
    for (int c = 0; c < cols && r < rows; c++) {
        int p = -1;
        for (int i = r; i < rows; i++) if (A[i * w + c]) { p = i; break; }
        if (p < 0) continue;
        for (int j = 0; j < w; j++) { uint8_t t = A[r * w + j]; A[r * w + j] = A[p * w + j]; A[p * w + j] = t; }
        uint8_t inv = gfv_inv(A[r * w + c]);
        for (int j = 0; j < w; j++) A[r * w + j] = gfv_mul(A[r * w + j], inv);
        for (int i = 0; i < rows; i++) if (i != r && A[i * w + c]) {
            uint8_t f = A[i * w + c];
            for (int j = 0; j < w; j++) A[i * w + j] ^= gfv_mul(f, A[r * w + j]);
        }
        piv[r++] = c;
    }
    for (int i = r; i < rows; i++) if (A[i * w + cols]) return -1;
    memset(x, 0, cols);
    for (int i = 0; i < r; i++) x[piv[i]] = A[i * w + cols];
    return r;
}

/* Keyless signature on msg under a public key that is zero from monomial t0 onwards. */
static int forge(const unsigned char *pk, int t0, const unsigned char *msg, unsigned long long mlen,
                 unsigned char *sig, int *rank_out)
{
    const int n = VDOO_N, m = VDOO_M;
    int r = 0;
    while (t0 >= mon(r + 1, r + 1)) r++;
    int cols = n - r - 1;
    static uint8_t A[VDOO_M * (VDOO_N + 1)];
    uint8_t x[VDOO_N], o[VDOO_N], digest[HASH_LEN], ds[HASH_LEN + SALT_BYTES], tgt[VDOO_M_BYTE];
    hash_msg(digest, HASH_LEN, msg, mlen);
    for (int attempt = 0; attempt < 4; attempt++) {
        uint8_t salt[SALT_BYTES];
        for (int i = 0; i < SALT_BYTES; i++) salt[i] = (uint8_t)rand();
        memcpy(ds, digest, HASH_LEN); memcpy(ds + HASH_LEN, salt, SALT_BYTES);
        hash_msg(tgt, VDOO_M_BYTE, ds, HASH_LEN + SALT_BYTES);
        for (int i = 0; i <= r; i++) x[i] = (uint8_t)(1 + rand() % (VDOO_Q - 1));
        memset(A, 0, sizeof A);
        for (int c = 0; c < m; c++) {
            uint8_t pv = 0;                       /* P(v), v = (x_0..x_r, 0..0) */
            for (int i = 0; i <= r; i++) for (int j = i; j <= r; j++)
                pv ^= gfv_mul(coef(pk, mon(i, j), c), gfv_mul(x[i], x[j]));
            A[c * (cols + 1) + cols] = pv ^ gfv_get_ele(tgt, c);
            for (int i = 0; i <= r; i++) for (int j = r + 1; j < n; j++)
                A[c * (cols + 1) + (j - r - 1)] ^= gfv_mul(x[i], coef(pk, mon(i, j), c));
        }
        int rk = solve(A, m, cols, o);
        *rank_out = rk < 0 ? *rank_out : rk;
        if (rk < 0) continue;
        memset(sig, 0, SNL);
        for (int i = 0; i <= r; i++) gfv_set_ele(sig, i, x[i]);
        for (int j = r + 1; j < n; j++) gfv_set_ele(sig, j, o[j - r - 1]);
        memcpy(sig + VDOO_N_BYTE, salt, SALT_BYTES);
        return 0;
    }
    return -1;
}

int main(int argc, char **argv)
{
    NT = argc > 1 ? atoi(argv[1]) : 4;
    K = argc > 2 ? atoi(argv[2]) : 6;
    unsigned seed = argc > 3 ? (unsigned)strtoul(argv[3], NULL, 0) : 1;
    if (NT < 1 || NT > TMAX || K < 1 || K > KMAX) return 2;
    PKL = sig_get_pk_len_bytes(); SKL = sig_get_sk_len_bytes(); SNL = sig_get_sn_len_bytes();
    unsigned char s48[48];
    for (int i = 0; i < 48; i++) s48[i] = (unsigned char)(seed * 131 + i);
    init_randombytes(s48, 48);
    srand(seed);
    for (int t = 0; t < NT; t++) for (int k = 0; k < K; k++) { PKS[t][k] = malloc(PKL); SKS[t][k] = malloc(SKL); }
    pthread_t th[TMAX];
    pthread_barrier_init(&bar, NULL, NT);
    for (long i = 0; i < NT; i++) pthread_create(&th[i], NULL, run, (void *)i);
    for (int i = 0; i < NT; i++) pthread_join(th[i], NULL);

    /* honest key for the cross-key control, generated alone */
    unsigned char *hpk = malloc(PKL), *hsk = malloc(SKL), *sn = malloc(SNL), *fs = malloc(SNL);
    unsigned long long l1, l2, sl;
    sig_keygen(hpk, &l1, hsk, &l2);

    const int nm = SUM_K(VDOO_N);
    int rej = 0, allzero = 0, ztail = 0, forged = 0, ctl_bad = 0;
    unsigned char msg[32] = "owner message";
    unsigned char fmsg[] = "forged: never signed by the key owner";
    for (int k = 0; k < K; k++) for (int t = 0; t < NT; t++) {
        const unsigned char *p = PKS[t][k];
        msg[20] = (unsigned char)t; msg[21] = (unsigned char)k;
        int bad = sig_sign(SKS[t][k], SKL, msg, 32, sn, &sl) != 0 || sig_verify(PKS[t][k], PKL, sn, sl, msg, 32) != 0;
        rej += bad;
        int last = -1;
        for (int q = nm - 1; q >= 0 && last < 0; q--)
            for (int c = 0; c < VDOO_M; c++) if (coef(p, q, c)) { last = q; break; }
        if (last < 0) { allzero++; continue; }
        if (last == nm - 1) continue;
        ztail++;
        int rank = -1;
        if (forge(p, last + 1, fmsg, sizeof fmsg - 1, fs, &rank) == 0) {
            int ok = sig_verify(PKS[t][k], PKL, fs, SNL, fmsg, sizeof fmsg - 1) == 0;
            int c1 = sig_verify(hpk, PKL, fs, SNL, fmsg, sizeof fmsg - 1) == 0;      /* must reject */
            fmsg[0] ^= 1;
            int c2 = sig_verify(PKS[t][k], PKL, fs, SNL, fmsg, sizeof fmsg - 1) == 0; /* must reject */
            fmsg[0] ^= 1;
            forged += ok;
            ctl_bad += c1 + c2;
            printf("key t=%d k=%d owner-sig %s, zero from monomial %d, rank %d/%d, keyless signature %s\n",
                   t, k, bad ? "REJECTED" : "ok", last + 1, rank, VDOO_M, ok ? "VERIFIED" : "rejected");
        } else {
            printf("key t=%d k=%d owner-sig %s, zero from monomial %d, rank %d/%d, no solution\n",
                   t, k, bad ? "REJECTED" : "ok", last + 1, rank, VDOO_M);
        }
    }
    int hb = sig_sign(hsk, SKL, msg, 32, sn, &sl) != 0 || sig_verify(hpk, PKL, sn, sl, msg, 32) != 0;
    printf("SUMMARY n=%d m=%d threads=%d keys=%d owner_rejected=%d all_zero=%d zero_tail=%d keyless_forged=%d "
           "control_accepts=%d honest_key_bad=%d\n",
           VDOO_N, VDOO_M, NT, NT * K, rej, allzero, ztail, forged, ctl_bad, hb);
    return 0;
}
