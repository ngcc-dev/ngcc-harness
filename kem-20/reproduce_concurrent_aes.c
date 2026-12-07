/* MAMBA-Frost (kem-20) concurrent-call witness.  Calls the unmodified ICCS KEM API; the ICCS
 * DRBG is serialised (drng.c is compiled with -Dget_random_number=iccs_get_random_number
 * and this file supplies a locked get_random_number), so only the candidate's own
 * state is shared.
 * Usage: w <dec|enc|keygen> <rounds> <processes> <threads|serial|locked> [stack MiB]
 * Each process makes two key pairs and ciphertexts one after another and checks
 * them; then two threads run <rounds> rounds of the operation at once (a barrier
 * per round), or one thread makes both calls one after another (serial), or two
 * threads hold a caller-side mutex around each call (locked).  Every result is
 * checked with no other call running: dec must return the encapsulated key; enc
 * output must decapsulate to its key; keygen output must round-trip.
 * Prints: R <processes> <clean> <with_wrong_results> <killed_by_signal>
 *           <nonzero_exit> <wrong_results> <checked_results> [sigN=k] [exitN=k] */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "drng.h"
#include HDR

#ifndef NO_DRNG_DEF
DRNG_ctx drng_algorithm;
#else
extern DRNG_ctx drng_algorithm;
#endif
int iccs_get_random_number(DRNG_ctx *drng, unsigned char *out, unsigned long long bits);
static pthread_mutex_t drbg_lock = PTHREAD_MUTEX_INITIALIZER;
int get_random_number(DRNG_ctx *drng, unsigned char *out, unsigned long long bits)
{
    int r;
    pthread_mutex_lock(&drbg_lock);
    r = iccs_get_random_number(drng, out, bits);
    pthread_mutex_unlock(&drbg_lock);
    return r;
}

typedef unsigned long long ull;
static ull PK, SK, CT, SS;
static unsigned char *pk[2], *sk[2], *ct[2], *ss[2];
static unsigned char *opk[2], *osk[2], *oct[2], *oss[2];
static int mode, ctl, iters;
static long wrong, calls;
static pthread_barrier_t bar;
static pthread_mutex_t outer = PTHREAD_MUTEX_INITIALIZER;

static void op(int t)
{
    ull a = PK, b = SK, c = CT, s = SS;
    if (ctl == 2) pthread_mutex_lock(&outer);
    if (mode == 0) { memset(oss[t], 0, SS); kem_dec(sk[t], SK, ct[t], CT, oss[t], &s); }
    else if (mode == 1) kem_enc(pk[t], PK, oss[t], &s, oct[t], &c);
    else kem_keygen(opk[t], &a, osk[t], &b);
    if (ctl == 2) pthread_mutex_unlock(&outer);
}

static void check(int t)   /* serial: no other thread runs */
{
    ull s = SS, c = CT;
    unsigned char *k = calloc(1, SS), *k2 = calloc(1, SS), *cc = calloc(1, CT);
    calls++;
    if (mode == 0) { if (memcmp(oss[t], ss[t], SS)) wrong++; }
    else if (mode == 1) {
        kem_dec(sk[t], SK, oct[t], CT, k, &s);
        if (memcmp(k, oss[t], SS)) wrong++;
    } else {
        kem_enc(opk[t], PK, k, &s, cc, &c);
        s = SS;
        kem_dec(osk[t], SK, cc, CT, k2, &s);
        if (memcmp(k, k2, SS)) wrong++;
    }
    free(k); free(k2); free(cc);
}

static void *thr(void *arg)
{
    int t = (int)(long)arg;
    for (int i = 0; i < iters; i++) {
        pthread_barrier_wait(&bar);
        op(t);
        pthread_barrier_wait(&bar);
        if (t == 0) { check(0); check(1); }
        pthread_barrier_wait(&bar);
    }
    return NULL;
}

static void *thr_serial(void *arg)
{
    (void)arg;
    for (int i = 0; i < iters; i++) { op(0); op(1); check(0); check(1); }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 5) return 2;
    mode = !strcmp(argv[1], "dec") ? 0 : !strcmp(argv[1], "enc") ? 1 : 2;
    iters = atoi(argv[2]);
    int procs = atoi(argv[3]);
    ctl = !strcmp(argv[4], "threads") ? 0 : !strcmp(argv[4], "serial") ? 1 : 2;
    size_t stack = (size_t)(argc > 5 ? atoi(argv[5]) : 8) << 20;
    PK = kem_get_pk_len_bytes(); SK = kem_get_sk_len_bytes();
    CT = kem_get_ct_len_bytes(); SS = kem_get_ss_len_bytes();
    long *sh = mmap(NULL, 2 * sizeof(long) * (size_t)procs, PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) return 2;
    int clean = 0, wproc = 0, sig = 0, ex = 0, hist[65] = {0}, xh[256] = {0};
    long W = 0, C = 0;
    for (int p = 0; p < procs; p++) {
        fflush(stdout);
        sh[2 * p] = sh[2 * p + 1] = 0;
        pid_t pid = fork();
        if (pid == 0) {
            int fd = open("/dev/null", O_WRONLY);
            if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); }
            unsigned char seed[48] = {0};
            snprintf((char *)seed, sizeof seed, "batch A kemrace %d", p);
            init_random_number(&drng_algorithm, seed, sizeof seed);
            for (int t = 0; t < 2; t++) {
                ull a = PK, b = SK, c = CT, s = SS;
                pk[t] = calloc(1, PK); sk[t] = calloc(1, SK); ct[t] = calloc(1, CT); ss[t] = calloc(1, SS);
                opk[t] = calloc(1, PK); osk[t] = calloc(1, SK); oct[t] = calloc(1, CT); oss[t] = calloc(1, SS);
                if (kem_keygen(pk[t], &a, sk[t], &b) || kem_enc(pk[t], PK, ss[t], &s, ct[t], &c)) _exit(3);
                unsigned char *k = calloc(1, SS);
                s = SS;
                if (kem_dec(sk[t], SK, ct[t], CT, k, &s) || memcmp(k, ss[t], SS)) _exit(4);
                free(k);
            }
            pthread_t th[2];
            pthread_attr_t at;
            pthread_attr_init(&at);
            pthread_attr_setstacksize(&at, stack);
            if (ctl == 1) {
                pthread_create(&th[0], &at, thr_serial, NULL);
                pthread_join(th[0], NULL);
            } else {
                pthread_barrier_init(&bar, NULL, 2);
                for (long t = 0; t < 2; t++) pthread_create(&th[t], &at, thr, (void *)t);
                for (int t = 0; t < 2; t++) pthread_join(th[t], NULL);
            }
            sh[2 * p] = wrong; sh[2 * p + 1] = calls;
            _exit(0);
        }
        int st;
        waitpid(pid, &st, 0);
        W += sh[2 * p]; C += sh[2 * p + 1];
        if (WIFSIGNALED(st)) { sig++; hist[WTERMSIG(st) & 63]++; }
        else if (WEXITSTATUS(st)) { ex++; xh[WEXITSTATUS(st)]++; if (WEXITSTATUS(st) >= 3 && WEXITSTATUS(st) <= 4) fprintf(stderr, "setup failed rc=%d\n", WEXITSTATUS(st)); }
        else if (sh[2 * p]) wproc++;
        else clean++;
    }
    printf("R %d %d %d %d %d %ld %ld", procs, clean, wproc, sig, ex, W, C);
    for (int s = 1; s < 65; s++) if (hist[s]) printf(" sig%d=%d", s, hist[s]);
    for (int s = 1; s < 256; s++) if (xh[s]) printf(" exit%d=%d", s, xh[s]);
    printf("\n");
    return 0;
}
