/* kem-38: two first decapsulations that overlap in one process race on the lazily built
 * COMB_TABLE.  The parent makes one key pair and honest ciphertexts but never decapsulates,
 * so every forked child starts with comb_initialized == 0 ("cold").  get_random_number is
 * serialised by a mutex (-Wl,--wrap), so only the candidate's state is shared.
 *   ./w cold TRIALS T : each child runs T threads (16 MiB stacks) that call kem_dec at once
 *   ./w warm TRIALS T : as cold, but the child decapsulates once before starting the threads
 * prints: <mode> trials=.. threads=.. calls=.. wrong_key=.. killed=.. */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
int __real_get_random_number(DRNG_ctx *, unsigned char *, unsigned long long);
int __wrap_get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long b)
{
    pthread_mutex_lock(&mu);
    int r = __real_get_random_number(d, o, b);
    pthread_mutex_unlock(&mu);
    return r;
}
#define MAXT 16
static unsigned long long PKB, SKB, CTB, SSB;
static unsigned char *pk, *sk, *ct[MAXT], *ss[MAXT];
static pthread_barrier_t bar;
static int bad[MAXT], use_barrier;
static void *thr(void *a)
{
    int t = (int)(long)a;
    unsigned char k[256];
    unsigned long long l = SSB;
    if (use_barrier) pthread_barrier_wait(&bar);
    int r = kem_dec(sk, SKB, ct[t], CTB, k, &l);
    bad[t] = r != 0 || memcmp(k, ss[t], SSB) != 0;
    return NULL;
}
static int run_threads(int T, size_t stack)
{
    pthread_t th[MAXT];
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, stack);
    use_barrier = T > 1;
    if (use_barrier) pthread_barrier_init(&bar, NULL, (unsigned)T);
    for (int t = 0; t < T; t++)
        if (pthread_create(&th[t], &at, thr, (void *)(long)t)) return -1;
    for (int t = 0; t < T; t++) pthread_join(th[t], NULL);
    int nb = 0;
    for (int t = 0; t < T; t++) nb += bad[t];
    return nb;
}
int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    PKB = kem_get_pk_len_bytes(); SKB = kem_get_sk_len_bytes(); CTB = kem_get_ct_len_bytes(); SSB = kem_get_ss_len_bytes();
    unsigned char seed[48];
    for (int j = 0; j < 48; j++) seed[j] = (unsigned char)(3 * j + 1);
    init_random_number(&drng_algorithm, seed, 48);
    pk = malloc(PKB); sk = malloc(SKB);
    unsigned long long a = PKB, b = SKB;
    if (kem_keygen(pk, &a, sk, &b)) return 2;
    int T = argc > 3 ? atoi(argv[3]) : 1;
    if (T < 1 || T > MAXT) return 2;
    for (int t = 0; t < MAXT; t++) {
        unsigned long long c = CTB, s = SSB;
        ct[t] = malloc(CTB); ss[t] = malloc(SSB);
        if (kem_enc(pk, PKB, ss[t], &s, ct[t], &c)) return 2;
    }
    int warm = !strcmp(argv[1], "warm");
    long trials = atol(argv[2]), wrong = 0, sig = 0, calls = 0;
    for (long i = 0; i < trials; i++) {
        int fd[2];
        if (pipe(fd)) return 2;
        pid_t p = fork();
        if (p == 0) {
            close(fd[0]);
            if (warm) { unsigned char k[256]; unsigned long long l = SSB; kem_dec(sk, SKB, ct[0], CTB, k, &l); }
            int nb = run_threads(T, 16u << 20);
            _exit(write(fd[1], &nb, sizeof nb) != sizeof nb);
        }
        close(fd[1]);
        int nb = -1;
        ssize_t r = read(fd[0], &nb, sizeof nb);
        close(fd[0]);
        int st;
        waitpid(p, &st, 0);
        calls += T;
        if (WIFSIGNALED(st) || r != sizeof nb || nb < 0) {
            sig++;
            fprintf(stderr, "trial %ld: %s %d, read=%zd nb=%d\n", i, WIFSIGNALED(st) ? "signal" : "exit",
                    WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st), r, nb);
        } else
            wrong += nb;
    }
    printf("%s trials=%ld threads=%d calls=%ld wrong_key=%ld killed=%ld\n", argv[1], trials, T, calls,
           wrong, sig);
    return 0;
}
