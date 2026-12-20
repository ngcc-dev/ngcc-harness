/* sign-26 SQIsign2D-push: concurrent calls share the file-scope kernel-point array K[500000]
 * (ec/ref/ecx/kps.c:6), which every odd-degree isogeny step writes (kps_t) and then reads
 * (xisog_t, xeval_t). Verification walks its 3^f challenge isogeny through it
 * (sqisigndim2/ref/sqisigndim2x/sign.c:1047-1048, ec/ref/ecx/isog_chains.c:241-246).
 * Driver for reproduce_concurrent_verify.sh; it calls only the public ICCS API.
 *   gen <file>                    keygen A and B, sign mA with A and mB with B, save both pk/sig to <file>
 *   run <file> <thr> <iters> <k>  <thr> threads each verify <iters> times, rotating over five fixed
 *                                 cases (two valid, three invalid); <thr> = 1 is the single-thread control
 *   sign <conc> <k>               keygen two keys, sign one message with each on two threads at once
 *                                 (conc = 1) or one after the other (conc = 0), then verify both
 * Result lines start with "R " (the library prints its own progress lines to stdout). */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
static unsigned long long PK, SK, SN;
static unsigned char mA[] = "sign-26 concurrent verify message A";
static unsigned char mB[] = "sign-26 concurrent verify message B";

#define NC 5
static const char *cname[NC] = {"validA", "validB", "A-sig-wrong-msg", "B-sig-under-pkA", "A-sig-byte0-flipped"};
static const int cvalid[NC] = {1, 1, 0, 0, 0};
static unsigned char *cpk[NC], *csn[NC], *cm[NC];
static unsigned long long cml[NC];

typedef struct {
    int t, iters;
    pthread_barrier_t *bar;
    int acc[NC], tot[NC];
} warg_t;

static void *worker(void *p)
{
    warg_t *w = p;
    unsigned char *pk = malloc(PK), *sn = malloc(SN), m[64];
    pthread_barrier_wait(w->bar);
    for (int i = 0; i < w->iters; i++) {
        int c = (w->t + i) % NC;
        memcpy(pk, cpk[c], PK);
        memcpy(sn, csn[c], SN);
        memcpy(m, cm[c], cml[c]);
        int r = sig_verify(pk, PK, sn, SN, m, cml[c]);
        w->tot[c]++;
        if (r == 0) w->acc[c]++;
    }
    free(pk); free(sn);
    return NULL;
}


typedef struct { unsigned char *sk, *sn, *m; unsigned long long ml, l; int r; pthread_barrier_t *bar; } sarg_t;
static void *signer(void *p)
{
    sarg_t *a = p;
    pthread_barrier_wait(a->bar);
    a->r = sig_sign(a->sk, SK, a->m, a->ml, a->sn, &a->l);
    return NULL;
}
static int signrace(int conc, int trial)
{
    unsigned char s[48] = {0};
    snprintf((char *)s, sizeof s, "sign-26 concurrent sign trial %d", trial);
    init_random_number(&drng_algorithm, s, sizeof s);
    unsigned char *pk[2], *sk[2];
    unsigned long long a, b;
    sarg_t g[2];
    pthread_t tid[2];
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, conc ? 2 : 1);
    for (int i = 0; i < 2; i++) {
        pk[i] = calloc(1, PK); sk[i] = calloc(1, SK);
        if (sig_keygen(pk[i], &a, sk[i], &b)) return 3;
        g[i].sk = sk[i]; g[i].sn = calloc(1, SN + 64); g[i].m = i ? mB : mA; g[i].ml = (i ? sizeof mB : sizeof mA) - 1;
        g[i].bar = &bar;
    }
    if (conc) {
        for (int i = 0; i < 2; i++) pthread_create(&tid[i], NULL, signer, &g[i]);
        for (int i = 0; i < 2; i++) pthread_join(tid[i], NULL);
    } else {
        for (int i = 0; i < 2; i++) { pthread_create(&tid[i], NULL, signer, &g[i]); pthread_join(tid[i], NULL); }
    }
    int v[2];
    for (int i = 0; i < 2; i++) v[i] = g[i].r == 0 ? sig_verify(pk[i], PK, g[i].sn, SN, g[i].m, g[i].ml) : 99;
    printf("R sign conc=%d trial=%d", conc, trial);
    for (int i = 0; i < 2; i++) printf(" %c:sign=%d,verify=%d", 'A' + i, g[i].r, v[i]);
    printf("\n");
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv)
{
    PK = sig_get_pk_len_bytes(); SK = sig_get_sk_len_bytes(); SN = sig_get_sn_len_bytes();
    if (argc >= 3 && strcmp(argv[1], "gen") == 0) {
        unsigned char s[48] = "sign-26 concurrent verify witness seed";
        unsigned char *pkA = calloc(1, PK), *skA = calloc(1, SK), *snA = calloc(1, SN);
        unsigned char *pkB = calloc(1, PK), *skB = calloc(1, SK), *snB = calloc(1, SN);
        unsigned long long a, b, l;
        init_random_number(&drng_algorithm, s, sizeof s);
        if (sig_keygen(pkA, &a, skA, &b) || sig_sign(skA, SK, mA, sizeof mA - 1, snA, &l) || l != SN) return 3;
        if (sig_keygen(pkB, &a, skB, &b) || sig_sign(skB, SK, mB, sizeof mB - 1, snB, &l) || l != SN) return 3;
        FILE *f = fopen(argv[2], "wb");
        if (!f) return 2;
        fwrite(pkA, 1, PK, f); fwrite(snA, 1, SN, f); fwrite(pkB, 1, PK, f); fwrite(snB, 1, SN, f);
        fclose(f);
        printf("R gen pk=%llu sig=%llu verifyA=%d verifyB=%d\n", PK, SN,
               sig_verify(pkA, PK, snA, SN, mA, sizeof mA - 1), sig_verify(pkB, PK, snB, SN, mB, sizeof mB - 1));
        return 0;
    }
    if (argc >= 4 && strcmp(argv[1], "sign") == 0) return signrace(atoi(argv[2]), atoi(argv[3]));
    if (argc < 6 || strcmp(argv[1], "run") != 0) return 2;
    int thr = atoi(argv[3]), iters = atoi(argv[4]), trial = atoi(argv[5]);
    unsigned char *pkA = malloc(PK), *snA = malloc(SN), *pkB = malloc(PK), *snB = malloc(SN), *snX = malloc(SN);
    FILE *f = fopen(argv[2], "rb");
    if (!f || fread(pkA, 1, PK, f) != PK || fread(snA, 1, SN, f) != SN || fread(pkB, 1, PK, f) != PK ||
        fread(snB, 1, SN, f) != SN) return 2;
    fclose(f);
    memcpy(snX, snA, SN); snX[0] ^= 1;
    cpk[0] = pkA; csn[0] = snA; cm[0] = mA; cml[0] = sizeof mA - 1;
    cpk[1] = pkB; csn[1] = snB; cm[1] = mB; cml[1] = sizeof mB - 1;
    cpk[2] = pkA; csn[2] = snA; cm[2] = mB; cml[2] = sizeof mB - 1;
    cpk[3] = pkA; csn[3] = snB; cm[3] = mB; cml[3] = sizeof mB - 1;
    cpk[4] = pkA; csn[4] = snX; cm[4] = mA; cml[4] = sizeof mA - 1;

    pthread_t tid[64];
    warg_t w[64];
    pthread_barrier_t bar;
    if (thr < 1 || thr > 64) return 2;
    pthread_barrier_init(&bar, NULL, (unsigned)thr);
    for (int t = 0; t < thr; t++) {
        memset(&w[t], 0, sizeof w[t]);
        w[t].t = t + trial; w[t].iters = iters; w[t].bar = &bar;
        pthread_create(&tid[t], NULL, worker, &w[t]);
    }
    int acc[NC] = {0}, tot[NC] = {0};
    for (int t = 0; t < thr; t++) {
        pthread_join(tid[t], NULL);
        for (int c = 0; c < NC; c++) { acc[c] += w[t].acc[c]; tot[c] += w[t].tot[c]; }
    }
    int vrej = 0, vtot = 0, iacc = 0, itot = 0;
    printf("R run thr=%d trial=%d", thr, trial);
    for (int c = 0; c < NC; c++) {
        printf(" %s=%d/%d", cname[c], acc[c], tot[c]);
        if (cvalid[c]) { vrej += tot[c] - acc[c]; vtot += tot[c]; } else { iacc += acc[c]; itot += tot[c]; }
    }
    printf(" | valid_rejected=%d/%d invalid_accepted=%d/%d\n", vrej, vtot, iacc, itot);
    fflush(stdout);
    return 0;
}
