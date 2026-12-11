/* VDOO (sign-33): do honest signatures avoid the d secret hyperplanes A_k(T s) = 0?
   Signs N messages through the API, recovers y = T s with the signer's own key and counts, for each
   diagonal equation k, how often A_k(y) = sum_{i<v+k} alpha_{i,k} y_i is zero.
   Controls: (a) uniform random s with the same secret forms; (b) the same signatures with a second,
   unrelated key's secret forms. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "gf_config.h"
#include "rng.h"
#include "vdoo_config.h"
#include "vdoo_keypair.h"

static void invert(uint8_t T[VDOO_N][VDOO_N], const unsigned char *invT)
{
    static uint8_t A[VDOO_N][2 * VDOO_N];
    for (int i = 0; i < VDOO_N; i++) for (int j = 0; j < VDOO_N; j++) {
        A[i][j] = gfv_get_ele(invT + j * VDOO_N_BYTE, i);       /* column-major, as apply_invT */
        A[i][VDOO_N + j] = (i == j);
    }
    for (int c = 0; c < VDOO_N; c++) {
        int p = c;
        while (!A[p][c]) p++;
        for (int k = 0; k < 2 * VDOO_N; k++) { uint8_t t = A[p][k]; A[p][k] = A[c][k]; A[c][k] = t; }
        uint8_t inv = gfv_inv(A[c][c]);
        for (int k = 0; k < 2 * VDOO_N; k++) A[c][k] = gfv_mul(A[c][k], inv);
        for (int i = 0; i < VDOO_N; i++) if (i != c && A[i][c]) {
            uint8_t f = A[i][c];
            for (int k = 0; k < 2 * VDOO_N; k++) A[i][k] ^= gfv_mul(f, A[c][k]);
        }
    }
    for (int i = 0; i < VDOO_N; i++) for (int j = 0; j < VDOO_N; j++) T[i][j] = A[i][VDOO_N + j];
}

static int zeros(const uint8_t T[VDOO_N][VDOO_N], const sk_t *K, const uint8_t *s, int *Z)
{
    uint8_t y[VDOO_N];
    int any = 0;
    for (int i = 0; i < VDOO_N; i++) {
        uint8_t a = 0;
        for (int j = 0; j < VDOO_N; j++) a ^= gfv_mul(T[i][j], s[j]);
        y[i] = a;
    }
    for (int k = 0; k < VDOO_D; k++) {
        int dv = VDOO_V1 + k;
        uint8_t A = 0;
        for (int j = 0; j < dv; j++)                     /* monomial index as in solve_diagonal_eq */
            A ^= gfv_mul(gfv_get_ele(K->F, (j * VDOO_N + dv - j * (j + 1) / 2) * VDOO_M + k), y[j]);
        Z[k] += (A == 0);
        any |= (A == 0);
    }
    return any;
}

static uint8_t T1[VDOO_N][VDOO_N], T2[VDOO_N][VDOO_N];

int main(int argc, char **argv)
{
    int NS = argc > 1 ? atoi(argv[1]) : 400;
    unsigned long long PK = sig_get_pk_len_bytes(), SK = sig_get_sk_len_bytes(), SN = sig_get_sn_len_bytes(), l1, l2, sl;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x5c ^ (i * 7));
    init_randombytes(seed, 48);
    unsigned char *pk = malloc(PK), *sk = malloc(SK), *pk2 = malloc(PK), *sk2 = malloc(SK), *sn = malloc(SN);
    sig_keygen(pk, &l1, sk, &l2);
    sig_keygen(pk2, &l1, sk2, &l2);
    invert(T1, ((const sk_t *)sk)->invT);
    invert(T2, ((const sk_t *)sk2)->invT);
    int Zs[VDOO_D] = {0}, Zu[VDOO_D] = {0}, Zc[VDOO_D] = {0}, fails = 0, anys = 0, anyu = 0, anyc = 0;
    srand(7);
    for (int n = 0; n < NS; n++) {
        unsigned char msg[16];
        memcpy(msg, &n, sizeof n);
        memset(msg + sizeof n, 0x33, sizeof msg - sizeof n);
        if (sig_sign(sk, SK, msg, sizeof msg, sn, &sl) || sig_verify(pk, PK, sn, sl, msg, sizeof msg)) { fails++; continue; }
        uint8_t s[VDOO_N], u[VDOO_N];
        for (int i = 0; i < VDOO_N; i++) { s[i] = gfv_get_ele(sn, i); u[i] = (uint8_t)(rand() % VDOO_Q); }
        anys += zeros(T1, (const sk_t *)sk, s, Zs);
        anyu += zeros(T1, (const sk_t *)sk, u, Zu);
        anyc += zeros(T2, (const sk_t *)sk2, s, Zc);
    }
    int ok = NS - fails, ts = 0, tu = 0, tc = 0;
    for (int k = 0; k < VDOO_D; k++) { ts += Zs[k]; tu += Zu[k]; tc += Zc[k]; }
    printf("q=%d d=%d signatures=%d failed=%d\n", VDOO_Q, VDOO_D, NS, fails);
    printf("per-equation zeros, signatures:     ");
    for (int k = 0; k < VDOO_D; k++) printf(" %d", Zs[k]);
    printf("\nper-equation zeros, uniform s:      ");
    for (int k = 0; k < VDOO_D; k++) printf(" %d", Zu[k]);
    printf("\nper-equation zeros, other key forms:");
    for (int k = 0; k < VDOO_D; k++) printf(" %d", Zc[k]);
    printf("\npooled zero rate: signatures %.5f (1/(1+q(q-1)) = %.5f), uniform %.5f, other key %.5f (1/q = %.5f)\n",
           ts / (double)(ok * VDOO_D), 1.0 / (1 + VDOO_Q * (VDOO_Q - 1)), tu / (double)(ok * VDOO_D),
           tc / (double)(ok * VDOO_D), 1.0 / VDOO_Q);
    printf("fraction with some A_k = 0: signatures %.4f, uniform %.4f, other key %.4f\n",
           anys / (double)ok, anyu / (double)ok, anyc / (double)ok);
    printf("SUMMARY samples=%d failed=%d sig_zero=%d uniform_zero=%d other_zero=%d\n",
           ok * VDOO_D, fails, ts, tu, tc);
    return 0;
}
