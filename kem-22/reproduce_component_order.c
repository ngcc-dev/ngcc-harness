/* kem-22 (component order) driver.
 * Mode "degrees": a PKE encryption with the submitted pke_encrypt; then b and
 * s' are recomputed with the submitted unpacking/sampling (whose maps are not
 * in question here), b*s' is multiplied out by schoolbook in
 * S = (Z[y]/(y^n+1))[x]/(x^k - y - 2) (eq. 7), and for every c_m slot j the
 * slot is re-packed from x-degree k-1-j (Section 4, "Message space":
 * v_i = g_{k-1-i}) and from x-degree k-l+j. Prints which degree each slot holds.
 * Modes "enc N" / "dec": KEM interoperability between builds (fixed DRBG seed,
 * so every build derives the same key pair). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "drng.h"
#include "kem.h"
#include "pke.h"
#include "ring.h"
#include "packing.h"
#include "uniform.h"

DRNG_ctx drng_algorithm;

static void negacyclic_mac(uint16_t *acc, const uint16_t *a, const uint16_t *b, int times_y_plus_2)
{
    uint16_t t[RRLWR_N] = {0};
    for (int i = 0; i < RRLWR_N; i++)
        for (int j = 0; j < RRLWR_N; j++) {
            uint16_t p = (uint16_t)(a[i] * b[j]);
            if (i + j < RRLWR_N) t[i + j] += p; else t[i + j - RRLWR_N] -= p;
        }
    if (times_y_plus_2) {            /* (y + 2) * t mod y^n + 1 */
        uint16_t u[RRLWR_N];
        for (int i = 0; i < RRLWR_N; i++) u[i] = (uint16_t)(2 * t[i] + (i ? t[i - 1] : (uint16_t)-t[RRLWR_N - 1]));
        memcpy(t, u, sizeof t);
    }
    for (int i = 0; i < RRLWR_N; i++) acc[i] += t[i];
}

static int degrees(void)
{
    static unsigned char seedA[64], seedS[64], seedSp[64], m[RRLWR_PKE_MESSAGE_LEN];
    static unsigned char pk[RRLWR_PKE_PK_LEN], sk[RRLWR_PKE_SK_LEN], ct[RRLWR_PKE_CT_LEN];
    static unsigned char blk[RRLWR_PKE_PACKED_POLYT_LEN];
    static uint16_t g[RRLWR_K][RRLWR_N];
    for (int i = 0; i < 64; i++) { seedA[i] = (unsigned char)(i + 1); seedS[i] = (unsigned char)(90 + i); seedSp[i] = (unsigned char)(200 - i); }
    for (int i = 0; i < RRLWR_PKE_MESSAGE_LEN; i++) m[i] = (unsigned char)(29 * i + 5);
    pke_keygen(pk, sk, seedA, seedS);
    pke_encrypt(ct, pk, m, seedSp);
    ring_element b, sp;
    ring_unpack(&b, pk + RRLWR_PKE_SEED_A_LEN, RRLWR_PKE_LOGP);
    ring_uniform(&sp, RRLWR_PKE_LOG_ETA + 1, seedSp, RRLWR_SEED_S_LEN);
    memset(g, 0, sizeof g);
    for (int i = 0; i < RRLWR_K; i++)
        for (int j = 0; j < RRLWR_K; j++) {
            int d = i + j;
            negacyclic_mac(g[d >= RRLWR_K ? d - RRLWR_K : d], b.x[i].coeffs, sp.x[j].coeffs, d >= RRLWR_K);
        }
    int spec = 1, asc = 1;
    for (int j = 0; j < RRLWR_PKE_ELL; j++) {
        const unsigned char *cj = ct + j * RRLWR_PKE_PACKED_POLYT_LEN;
        poly_pack_ciphertext_t_from_acc_msg(blk, g[RRLWR_K - 1 - j], m, (unsigned)j);
        int s = !memcmp(blk, cj, sizeof blk);
        poly_pack_ciphertext_t_from_acc_msg(blk, g[RRLWR_K - RRLWR_PKE_ELL + j], m, (unsigned)j);
        int a = !memcmp(blk, cj, sizeof blk);
        printf("slot %d: holds degree k-1-j=%d (spec): %s; holds degree k-l+j=%d: %s\n", j, RRLWR_K - 1 - j,
               s ? "yes" : "no", RRLWR_K - RRLWR_PKE_ELL + j, a ? "yes" : "no");
        spec &= s; asc &= a;
    }
    printf("k=%d l=%d order=%s\n", RRLWR_K, RRLWR_PKE_ELL, spec && asc ? "both" : spec ? "descending" : asc ? "ascending" : "neither");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "degrees")) return degrees();
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes();
    unsigned long long CT = kem_get_ct_len_bytes(), SS = kem_get_ss_len_bytes(), a, c;
    unsigned char *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), ss[256], ss2[256], seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(11 * i + 1);
    init_random_number(&drng_algorithm, seed, 48);
    a = PK; c = SK;
    if (!pk || !sk || !ct || SS > 256 || kem_keygen(pk, &a, sk, &c)) { puts("keygen failed"); return 2; }
    unsigned long h = 1469598103934665603UL;
    for (unsigned long long i = 0; i < PK; i++) h = (h ^ pk[i]) * 1099511628211UL;
    if (argc > 2 && !strcmp(argv[1], "enc")) {
        for (int t = atoi(argv[2]); t > 0; t--) {
            a = SS; c = CT;
            if (kem_enc(pk, PK, ss, &a, ct, &c)) { puts("enc failed"); return 3; }
            printf("%016lx ", h);
            for (unsigned long long i = 0; i < CT; i++) printf("%02x", ct[i]);
            putchar(' ');
            for (unsigned long long i = 0; i < SS; i++) printf("%02x", ss[i]);
            putchar('\n');
        }
        return 0;
    }
    size_t L = 2 * CT + 2 * SS + 64; char *line = malloc(L);
    int n = 0, eq = 0, pkeq = 1;
    while (fgets(line, (int)L, stdin)) {
        pkeq &= strtoul(line, NULL, 16) == h;
        const char *p = line + 17; unsigned v;
        for (unsigned long long i = 0; i < CT; i++) { sscanf(p + 2 * i, "%2x", &v); ct[i] = (unsigned char)v; }
        p += 2 * CT + 1;
        for (unsigned long long i = 0; i < SS; i++) { sscanf(p + 2 * i, "%2x", &v); ss[i] = (unsigned char)v; }
        a = SS; kem_dec(sk, SK, ct, CT, ss2, &a);
        n++; eq += memcmp(ss, ss2, SS) == 0;
    }
    printf("agree=%d/%d same_pk=%d\n", eq, n, pkeq);
    return 0;
}
