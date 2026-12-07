/* Concurrency witness for the ReSolveD-alpha (sign-21) reference through the ICCS API.
 * The ICCS DRBG is serialised (-Wl,--wrap=get_random_number).
 *
 *   sv <n>     thread 0: n signatures with key A; thread 1: verifies an honest key-B signature until thread 0
 *              is done.  Afterwards every key-A signature is verified serially.
 *   kg <n>     thread 0: n key generations; thread 1 verifies as above.  Each new key then signs and verifies.
 *   acc <n>    threads 1..3 verify honest signatures (keys B, C, D) in a loop; thread 0 verifies n forged inputs
 *              under pk_A, cycling through: honest sig_A on a one-bit-altered message; sig_A with one flipped
 *              signature bit on its own message; sig_B (key B, message m_B) under pk_A.  Counts acceptances.
 *   each mode with suffix "1" (sv1, kg1, acc1) runs the same calls on one thread (control).
 * Output: one line "<failures> <calls> <background rejections> <background calls>"; for acc the first two
 * fields are accepted and tried forged inputs (all three kinds together). */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"

typedef unsigned long long ull;
unsigned long long sig_get_pk_len_bytes(void);
unsigned long long sig_get_sk_len_bytes(void);
unsigned long long sig_get_sn_len_bytes(void);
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

#define NK 4
static ull PK, SK, SN;
static unsigned char *pk[NK], *sk[NK], *sg[NK], msg[NK][32];
static volatile int done;
static long bg_calls, bg_rej;
static int n;
static char mode[8];
static unsigned char **opk, **osk, **osig;
static ull *osl;
static long acc_hits[3], acc_tries[3];
static pthread_barrier_t bar;

static void *background(void *a)
{
    int k = (int)(long)a;             /* key index used by this verifier */
    pthread_barrier_wait(&bar);
    while (!done) {
        if (sig_verify(pk[k], PK, sg[k], SN, msg[k], 32)) __atomic_fetch_add(&bg_rej, 1, __ATOMIC_RELAXED);
        __atomic_fetch_add(&bg_calls, 1, __ATOMIC_RELAXED);
    }
    return NULL;
}

static void forged(int i, unsigned char *s, unsigned char *m, int *pkidx)
{
    int kind = i % 3;
    memcpy(m, msg[0], 32);
    memcpy(s, sg[0], SN);
    *pkidx = 0;
    if (kind == 0) m[i % 32] ^= (unsigned char)(1u << (i % 8));                 /* altered message */
    else if (kind == 1) s[(size_t)(i * 7919u) % SN] ^= (unsigned char)(1u << (i % 8)); /* altered signature */
    else { memcpy(s, sg[1], SN); memcpy(m, msg[1], 32); }                        /* key B's signature under pk_A */
}

static void *worker(void *a)
{
    (void)a;
    pthread_barrier_wait(&bar);
    unsigned char *s = malloc(SN), m[32];
    for (int i = 0; i < n; i++) {
        if (!strncmp(mode, "sv", 2)) {
            osl[i] = SN;
            sig_sign(sk[0], SK, msg[0], 32, osig[i], &osl[i]);
        } else if (!strncmp(mode, "kg", 2)) {
            ull x = PK, y = SK;
            sig_keygen(opk[i], &x, osk[i], &y);
        } else {
            int p;
            forged(i, s, m, &p);
            acc_tries[i % 3]++;
            if (sig_verify(pk[p], PK, s, SN, m, 32) == 0) acc_hits[i % 3]++;
        }
    }
    free(s);
    done = 1;
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    snprintf(mode, sizeof mode, "%s", argv[1]);
    n = atoi(argv[2]);
    int single = mode[strlen(mode) - 1] == '1';
    PK = sig_get_pk_len_bytes(); SK = sig_get_sk_len_bytes(); SN = sig_get_sn_len_bytes();
    unsigned char seed[48] = "voleith concurrency witness";
    init_random_number(&drng_algorithm, seed, sizeof seed);
    for (int k = 0; k < NK; k++) {
        ull a = PK, b = SK, l = SN;
        pk[k] = calloc(1, PK); sk[k] = calloc(1, SK); sg[k] = calloc(1, SN);
        memset(msg[k], 'A' + k, 32);
        if (sig_keygen(pk[k], &a, sk[k], &b) || sig_sign(sk[k], SK, msg[k], 32, sg[k], &l) ||
            sig_verify(pk[k], PK, sg[k], SN, msg[k], 32)) { puts("setup failed"); return 3; }
    }
    opk = calloc(n, sizeof *opk); osk = calloc(n, sizeof *osk); osig = calloc(n, sizeof *osig);
    osl = calloc(n, sizeof *osl);
    for (int i = 0; i < n; i++) { opk[i] = calloc(1, PK); osk[i] = calloc(1, SK); osig[i] = calloc(1, SN); }
    int nbg = !strncmp(mode, "acc", 3) ? 3 : 1;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 64u << 20);
    if (single) {
        pthread_barrier_init(&bar, NULL, 1);
        pthread_t w;
        pthread_create(&w, &at, worker, NULL);
        pthread_join(w, NULL);
        /* the background calls, sequentially, as many as the worker made */
        for (int i = 0; i < n; i++) {
            int k = nbg == 1 ? 1 : 1 + i % 3;
            if (sig_verify(pk[k], PK, sg[k], SN, msg[k], 32)) bg_rej++;
            bg_calls++;
        }
    } else {
        pthread_t th[NK];
        pthread_barrier_init(&bar, NULL, 1 + nbg);
        for (long t = 1; t <= nbg; t++) pthread_create(&th[t], &at, background, (void *)t);
        pthread_create(&th[0], &at, worker, NULL);
        for (int t = 0; t <= nbg; t++) pthread_join(th[t], NULL);
    }
    long bad = 0;
    if (!strncmp(mode, "sv", 2)) {
        for (int i = 0; i < n; i++) bad += sig_verify(pk[0], PK, osig[i], osl[i], msg[0], 32) != 0;
        printf("%ld %d %ld %ld\n", bad, n, bg_rej, bg_calls);
    } else if (!strncmp(mode, "kg", 2)) {
        unsigned char *s = malloc(SN);
        for (int i = 0; i < n; i++) {
            ull l = SN;
            bad += sig_sign(osk[i], SK, msg[0], 32, s, &l) || sig_verify(opk[i], PK, s, l, msg[0], 32);
        }
        printf("%ld %d %ld %ld\n", bad, n, bg_rej, bg_calls);
    } else {
        printf("%ld %ld %ld %ld\n", acc_hits[0] + acc_hits[1] + acc_hits[2], acc_tries[0] + acc_tries[1] + acc_tries[2],
               bg_rej, bg_calls);
    }
    return 0;
}
