/* sign-22: Rhyme builds its rANS decoding tables on first use behind a plain int flag
 * (src/encoding.c: tables_ready, build_one: t->lut = malloc(...), then filled).
 * Usage: race <threads> <trials> [signver]
 * Setup (parent, once): one key pair and one honest signature, made in a forked child so that
 * the parent never calls the library. For each trial the parent forks a fresh child (tables not
 * yet built); the child starts <threads> threads that meet at a barrier and each call
 * sig_verify once on the honest (pk, signature, message). threads = 1 is the control.
 * With "signver", thread 0 instead calls sig_sign (a first call that also runs the table
 * build) while the other threads verify.
 * The ICCS DRBG is serialised (drng.c compiled with -Dget_random_number=ngcc_real_get_random_number). */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/prctl.h>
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

#define MAXT 64
static unsigned char *pk, *sk, *sn, m[32] = "Rhyme first-call race message..";
static unsigned long long PL, SL, NL;
static pthread_barrier_t bar;
static int signver;
struct arg { int id, rc; };
static void *worker(void *p)
{
    struct arg *a = p;
    unsigned char *pc = malloc(PL), *sc = malloc(NL), *mc = malloc(sizeof m);
    memcpy(pc, pk, PL); memcpy(sc, sn, NL); memcpy(mc, m, sizeof m);
    pthread_barrier_wait(&bar);
    if (signver && a->id == 0) {
        unsigned char *s2 = malloc(sig_get_sn_len_bytes());
        unsigned long long l2 = sig_get_sn_len_bytes();
        a->rc = sig_sign(sk, SL, mc, sizeof m, s2, &l2) ? -1 : 0;
    } else {
        a->rc = sig_verify(pc, PL, sc, NL, mc, sizeof m);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: %s threads trials [signver]\n", argv[0]); return 2; }
    int T = atoi(argv[1]), N = atoi(argv[2]);
    signver = argc > 3 && !strcmp(argv[3], "signver");
    if (T < 1 || T > MAXT) return 2;
    PL = sig_get_pk_len_bytes(); SL = sig_get_sk_len_bytes(); NL = sig_get_sn_len_bytes();
    pk = malloc(PL); sk = malloc(SL); sn = malloc(NL);
    {   /* setup in a child: the parent's tables stay unbuilt */
        int fd[2];
        if (pipe(fd)) return 2;
        pid_t c = fork();
        if (c == 0) {
            unsigned char seed[48];
            for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(11 * i + 5);
            init_random_number(&drng_algorithm, seed, 48);
            unsigned long long pl = PL, sl = SL, nl = NL;
            int bad = sig_keygen(pk, &pl, sk, &sl) || sig_sign(sk, sl, m, sizeof m, sn, &nl) ||
                      sig_verify(pk, pl, sn, nl, m, sizeof m);
            if (bad) _exit(3);
            if (write(fd[1], &nl, 8) != 8 || write(fd[1], pk, PL) != (ssize_t)PL || write(fd[1], sk, SL) != (ssize_t)SL ||
                write(fd[1], sn, nl) != (ssize_t)nl) _exit(4);
            _exit(0);
        }
        close(fd[1]);
        if (read(fd[0], &NL, 8) != 8) { puts("setup failed"); return 3; }
        size_t got = 0; ssize_t r;
        unsigned char *all = malloc(PL + SL + NL);
        while (got < PL + SL + NL && (r = read(fd[0], all + got, PL + SL + NL - got)) > 0) got += (size_t)r;
        int st; waitpid(c, &st, 0);
        if (got != PL + SL + NL || !WIFEXITED(st) || WEXITSTATUS(st)) { puts("setup failed"); return 3; }
        memcpy(pk, all, PL); memcpy(sk, all + PL, SL); memcpy(sn, all + PL + SL, NL);
        close(fd[0]);
    }
    long calls = 0, rej = 0, bad_trials = 0, abnormal = 0, sign_fail = 0;
    for (int t = 0; t < N; t++) {
        int fd[2];
        if (pipe(fd)) return 2;
        pid_t c = fork();
        if (c == 0) {
            prctl(PR_SET_DUMPABLE, 0);
            unsigned char seed[48];
            for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(t + i);
            init_random_number(&drng_algorithm, seed, 48);
            pthread_t th[MAXT]; struct arg a[MAXT];
            pthread_barrier_init(&bar, NULL, (unsigned)T);
            for (int i = 0; i < T; i++) { a[i].id = i; a[i].rc = 0; pthread_create(&th[i], NULL, worker, &a[i]); }
            int res[2] = {0, 0};   /* rejected verifications, failed signing calls */
            for (int i = 0; i < T; i++) {
                pthread_join(th[i], NULL);
                if (signver && i == 0) res[1] += a[i].rc != 0; else res[0] += a[i].rc != 0;
            }
            if (write(fd[1], res, sizeof res) != sizeof res) _exit(1);
            _exit(0);
        }
        close(fd[1]);
        int res[2] = {-1, -1};
        ssize_t r = read(fd[0], res, sizeof res);
        close(fd[0]);
        int st; waitpid(c, &st, 0);
        if (r != sizeof res || !WIFEXITED(st) || WEXITSTATUS(st)) { abnormal++; continue; }
        calls += signver ? T - 1 : T;
        rej += res[0]; sign_fail += res[1]; bad_trials += res[0] > 0;
    }
    printf("RESULT threads=%d trials=%d%s: honest verifications rejected %ld of %ld, in %ld trials; "
           "failed signing calls %ld; abnormal children %ld\n", T, N, signver ? " (thread 0 signs)" : "",
           rej, calls, bad_trials, sign_fail, abnormal);
    return 0;
}
