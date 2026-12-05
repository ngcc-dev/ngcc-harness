/* sign-10 concurrent key generation witness (Facto-DSA).
 * Calls the unmodified submitted sig_keygen/sig_sign/sig_verify.  The ICCS DRBG
 * drng_algorithm is serialised by a mutex (drng.c is compiled with
 * -Dget_random_number=iccs_get_random_number), so the only state the threads
 * share is the candidate's own.
 *   race <n>  n trials, each in a fresh child process: 4 threads call sig_keygen
 *             at the same time; the main thread then compares the 6 pairs of
 *             returned keys and, for every ordered pair (i, j), signs a fresh
 *             message with caller j's sk and verifies it under caller i's pk
 *   seq <n>   control: the same 4 key generations one after another
 * Prints one line: R <pairs> <identical_key_pairs> <half_shared_pairs> <cross_accepts>
 *                    <max_equal_sk_words> <sk_words> <own_key_failures> <crashes> */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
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

#define NT 4
static unsigned long long PK, SK, SN;
static unsigned char *pk[NT], *sk[NT];
static int rc[NT];
static pthread_barrier_t bar;

static void *kg(void *arg)
{
    long i = (long)arg;
    unsigned long long a = 0, b = 0;
    pthread_barrier_wait(&bar);
    rc[i] = sig_keygen(pk[i], &a, sk[i], &b);
    return NULL;
}

struct res { int pairs, ident, half, cross, maxeq, ownfail; };

int main(int argc, char **argv)
{
    int n, threaded, crashes = 0;
    struct res *R, T = {0};
    if (argc != 3) return 2;
    threaded = strcmp(argv[1], "race") == 0;
    n = atoi(argv[2]);
    PK = sig_get_pk_len_bytes(); SK = sig_get_sk_len_bytes(); SN = sig_get_sn_len_bytes();
    R = mmap(NULL, sizeof *R * (size_t)n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (R == MAP_FAILED) return 2;
    for (int t = 0; t < n; t++) {
        pid_t p = fork();
        if (p == 0) {
            struct res x = {0};
            unsigned char seed[48] = {0}, msg[] = "sign-10 concurrent key generation witness", *sn = malloc(SN);
            unsigned long long l;
            snprintf((char *)seed, sizeof seed, "sign-10 keygen trial %d", t);
            init_random_number(&drng_algorithm, seed, sizeof seed);
            for (int i = 0; i < NT; i++) { pk[i] = calloc(1, PK); sk[i] = calloc(1, SK); }
            if (threaded) {
                pthread_t th[NT];
                pthread_barrier_init(&bar, NULL, NT);
                for (long i = 0; i < NT; i++) pthread_create(&th[i], NULL, kg, (void *)i);
                for (int i = 0; i < NT; i++) pthread_join(th[i], NULL);
            } else {
                unsigned long long a, b;
                for (int i = 0; i < NT; i++) rc[i] = sig_keygen(pk[i], &a, sk[i], &b);
            }
            for (int i = 0; i < NT; i++)
                if (rc[i] || sig_sign(sk[i], SK, msg, sizeof msg, sn, &l) || sig_verify(pk[i], PK, sn, l, msg, sizeof msg))
                    x.ownfail++;
            for (int i = 0; i < NT; i++)
                for (int j = 0; j < NT; j++) {
                    if (i == j || rc[i] || rc[j]) continue;
                    if (i < j) {
                        int eq = 0;
                        for (unsigned long long k = 0; k + 1 < SK; k += 2) eq += sk[i][k] == sk[j][k] && sk[i][k + 1] == sk[j][k + 1];
                        x.pairs++;
                        x.ident += memcmp(pk[i], pk[j], PK) == 0 && memcmp(sk[i], sk[j], SK) == 0;
                        x.half += 2 * eq > (int)(SK / 2);
                        if (eq > x.maxeq) x.maxeq = eq;
                    }
                    msg[0] ^= 0x20;                      /* a message caller i never signed */
                    if (sig_sign(sk[j], SK, msg, sizeof msg, sn, &l) == 0 && sig_verify(pk[i], PK, sn, l, msg, sizeof msg) == 0)
                        x.cross++;
                    msg[0] ^= 0x20;
                }
            R[t] = x;
            _exit(0);
        }
        int st;
        waitpid(p, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st)) { crashes++; continue; }
        T.pairs += R[t].pairs; T.ident += R[t].ident; T.half += R[t].half; T.cross += R[t].cross;
        T.ownfail += R[t].ownfail; if (R[t].maxeq > T.maxeq) T.maxeq = R[t].maxeq;
    }
    printf("R %d %d %d %d %d %llu %d %d\n", T.pairs, T.ident, T.half, T.cross, T.maxeq, SK / 2, T.ownfail, crashes);
    return 0;
}
