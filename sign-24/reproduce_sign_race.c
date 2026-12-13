/* sign-24: concurrent Sigurd signing through the ICCS API, with the ICCS DRBG serialised
 * (drng.c compiled with -Dget_random_number=ngcc_real_get_random_number; see below).
 * Usage: race <mode> <n>
 *   lock2  : two keys; per round both threads pass a barrier, thread 0 signs (A, mA[i]),
 *            thread 1 signs (B, mB[i])
 *   lock1  : one key A; per round thread 0 signs mA[i], thread 1 signs mB[i], both under A
 *   free2  : two keys; thread 0 signs (A, mA[i]) back to back (the caller whose key is cached);
 *            thread 1 signs (B, mB[j]) with a pseudo-random pause before each call, so that its
 *            cache refills land at varied points of thread 0's calls (PAUSE_US, default 2000)
 *   serial : the lock2 jobs in one thread (control)
 * Every output is then checked, each verification in a forked child (the optimized verifier
 * can crash after rejections, sign-24-7):
 *   own      valid under the signer's key for the caller's own message
 *   FORGED   valid under a key for a message nobody asked that key to sign
 *            (thread 0 output under pk_B for mA[i]; thread 1 output under pk_A for mB[j])
 *            (and thread t's output under its own key for a message only the other thread asked for)
 *   copy     byte-identical to a signature returned to the other thread
 *   otherreq valid for a request of the other thread
 * The other thread's calls that overlapped the output's call in time are the candidates. */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <time.h>
#include "drng.h"

unsigned long long sig_get_pk_len_bytes(void);
unsigned long long sig_get_sk_len_bytes(void);
unsigned long long sig_get_sn_len_bytes(void);
int sig_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int sig_sign(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long *);
int sig_verify(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *, unsigned long long);

DRNG_ctx drng_algorithm;
static pthread_mutex_t drng_mu = PTHREAD_MUTEX_INITIALIZER;
int ngcc_real_get_random_number(DRNG_ctx *, unsigned char *, unsigned long long);
int get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long bits)
{
    pthread_mutex_lock(&drng_mu);
    int r = ngcc_real_get_random_number(d, o, bits);
    pthread_mutex_unlock(&drng_mu);
    return r;
}

#define MLEN 48
static unsigned long long PK, SK, SN;
static unsigned char *pk[2], *sk[2], **msg[2], **out[2];
static unsigned long long *outl[2];
static int *rc[2];
static double *t0[2], *t1[2];   /* call start and end (CLOCK_MONOTONIC) */
static double now(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec + 1e-9 * ts.tv_nsec; }
static long N;
static int one_key, freerun;
static unsigned pause_us = 2000;
static pthread_barrier_t bar;

static void job(int t, long i)
{
    outl[t][i] = SN;
    t0[t][i] = now();
    rc[t][i] = sig_sign(sk[one_key ? 0 : t], SK, msg[t][i], MLEN, out[t][i], &outl[t][i]);
    t1[t][i] = now();
}
static void *thr(void *a)
{
    int t = (int)(long)a;
    unsigned s = 12345u + 77u * (unsigned)t;
    if (freerun) pthread_barrier_wait(&bar);
    for (long i = 0; i < N; i++) {
        if (!freerun) pthread_barrier_wait(&bar);
        else if (t == 1) {   /* pause 0..~2 ms */
            s = s * 1103515245u + 12345u;
            if (pause_us) {
                struct timespec ts = {0, (long)((s >> 8) % (1000u * pause_us))};
                nanosleep(&ts, NULL);
            }
        }
        job(t, i);
    }
    return NULL;
}
static int ver(int k, const unsigned char *s, unsigned long long sl, const unsigned char *m)
{
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        prctl(PR_SET_DUMPABLE, 0);
        FILE *nul = freopen("/dev/null", "w", stderr); (void)nul;
        unsigned char *pc = malloc(PK), *sc = malloc(SN), *mc = malloc(MLEN);
        memcpy(pc, pk[k], PK); memcpy(sc, s, SN); memcpy(mc, m, MLEN);
        _exit(sig_verify(pc, PK, sc, sl, mc, MLEN) == 0 ? 0 : 1);
    }
    int st;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 2;
}

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: %s lock2|lock1|free2|serial n\n", argv[0]); return 2; }
    const char *mode = argv[1];
    N = atol(argv[2]);
    one_key = !strcmp(mode, "lock1");
    freerun = !strcmp(mode, "free2");
    int serial = !strcmp(mode, "serial");
    if (getenv("PAUSE_US")) pause_us = (unsigned)atoi(getenv("PAUSE_US"));
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(7 * i + 3);
    init_random_number(&drng_algorithm, seed, 48);
    PK = sig_get_pk_len_bytes(); SK = sig_get_sk_len_bytes(); SN = sig_get_sn_len_bytes();
    for (int k = 0; k < 2; k++) {
        unsigned long long a = PK, b = SK;
        pk[k] = calloc(1, PK); sk[k] = calloc(1, SK);
        if (sig_keygen(pk[k], &a, sk[k], &b)) { puts("keygen failed"); return 1; }
    }
    for (int t = 0; t < 2; t++) {
        msg[t] = malloc(N * sizeof *msg[t]); out[t] = malloc(N * sizeof *out[t]);
        outl[t] = malloc(N * sizeof *outl[t]); rc[t] = malloc(N * sizeof *rc[t]);
        t0[t] = malloc(N * sizeof *t0[t]); t1[t] = malloc(N * sizeof *t1[t]);
        for (long i = 0; i < N; i++) {
            msg[t][i] = malloc(MLEN); out[t][i] = calloc(1, SN);
            for (int j = 0; j < MLEN; j++) msg[t][i][j] = (unsigned char)(t * 97 + i * 13 + j);
        }
    }
    if (serial) {
        for (long i = 0; i < N; i++) { job(0, i); job(1, i); }
    } else {
        pthread_t th[2]; pthread_attr_t at;
        pthread_attr_init(&at); pthread_attr_setstacksize(&at, 256u << 20);
        pthread_barrier_init(&bar, NULL, 2);
        for (long t = 0; t < 2; t++) pthread_create(&th[t], &at, thr, (void *)t);
        for (int t = 0; t < 2; t++) pthread_join(th[t], NULL);
    }
    /* For each invalid output, every call of the other thread that overlapped it in time is a
       candidate source: check the output under both keys for that call's message, and for a
       byte copy of that call's output. */
    long rcbad = 0, own = 0, forged = 0, copy = 0, otherreq = 0, invalid = 0, crashed = 0, ownkey_other = 0, overl = 0;
    for (int t = 0; t < 2; t++)
        for (long i = 0; i < N; i++) {
            int k = one_key ? 0 : t, o = 1 - t, ko = one_key ? 0 : o;
            if (rc[t][i]) { rcbad++; continue; }
            int r = ver(k, out[t][i], outl[t][i], msg[t][i]);
            crashed += r == 2;
            if (r == 0) { own++; continue; }
            invalid++;
            if (!one_key && ver(1 - k, out[t][i], outl[t][i], msg[t][i]) == 0) {
                forged++;
                printf("  FORGED: thread %d call %ld valid under pk_%c for its own message\n", t, i, "AB"[1 - k]);
            }
            int c = 0, req = 0, ok2 = 0;
            for (long j = 0; j < N; j++) {
                if (t1[o][j] < t0[t][i] || t0[o][j] > t1[t][i]) continue;   /* no overlap */
                overl++;
                if (!rc[o][j] && outl[o][j] == outl[t][i] && !memcmp(out[o][j], out[t][i], outl[t][i])) c = 1;
                if (!req && ver(ko, out[t][i], outl[t][i], msg[o][j]) == 0) req = 1;
                if (!one_key && !ok2 && ver(k, out[t][i], outl[t][i], msg[o][j]) == 0) {
                    ok2 = 1;
                    printf("  FORGED: thread %d call %ld valid under its own key pk_%c for the other caller's message\n", t, i, "AB"[k]);
                }
            }
            copy += c; otherreq += req; ownkey_other += ok2;
        }
    printf("RESULT mode=%s calls=%ld sign_rc_nonzero=%ld valid_own=%ld rc0_invalid=%ld "
           "FORGED_other_key_own_message=%ld FORGED_own_key_other_message=%ld copy_of_other_threads_output=%ld "
           "valid_for_other_request=%ld overlapping_calls_checked=%ld verifier_children_crashed=%ld\n",
           mode, 2 * N, rcbad, own, invalid, forged, ownkey_other, copy, otherreq, overl, crashed);
    return 0;
}
