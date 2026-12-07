/* kem-32: the optimized QCTM tree keeps the encapsulation column cache, the
 * decryption Goppa cache and the root-finding scratch in unlocked
 * process-global storage.
 *
 * Built by kem-32/reproduce_opt_shared_state_race.sh against the unmodified
 * Optimized tree (KEM_AlgorithmInstance.c with -DAPI_PKC_KAT_DRNG_BRIDGE) and
 * the official api/drng.c; get_random_number is serialised with a mutex
 * (-Wl,--wrap=get_random_number). Two key pairs (pk1, sk1), (pk2, sk2) are
 * generated first; every process then decapsulates one honest ciphertext
 * under each key, so later low-weight decapsulations cannot regrow the
 * root-finding scratch.
 *
 * usage: driver enc ROUNDS threads|serial
 *   Thread V calls kem_enc(pk1) continuously. Thread M, ROUNDS times, waits
 *   0.4 s and calls kem_enc(pk2) once (a new key evicts pk1's column cache).
 *   Afterwards, single-threaded, each V encapsulation made in the last
 *   quarter of an M call is decapsulated with sk2: if that returns V's key,
 *   the holder of sk2 knows the session key of an encapsulation to pk1. Those
 *   are also decapsulated with sk1, and a sample of the other V
 *   encapsulations with sk1. "serial": in one thread, each kem_enc(pk2) is
 *   followed by five kem_enc(pk1), all checked with sk2 and sk1.
 * usage: driver dec ROUNDS threads|serial
 *   Two threads each decapsulate their own honest ciphertext under sk1,
 *   ROUNDS times, in a forked child; prints wrong keys or the signal.
 */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include "drng.h"
#include "scheme_api.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
static pthread_mutex_t rng_mx = PTHREAD_MUTEX_INITIALIZER;
int __real_get_random_number(DRNG_ctx *, unsigned char *, unsigned long long);
int __wrap_get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long b)
{
    pthread_mutex_lock(&rng_mx);
    int r = __real_get_random_number(d, o, b);
    pthread_mutex_unlock(&rng_mx);
    return r;
}

typedef unsigned long long U;
#define PKB CRYPTO_PUBLICKEYBYTES
#define SKB CRYPTO_SECRETKEYBYTES
#define CTB CRYPTO_CIPHERTEXTBYTES
#define SSB CRYPTO_BYTES
#define MAXV 20000
#define MAXR 64
static unsigned char *pk[2], *sk[2], *vct, *vss, hct[2][CTB], hss[2][SSB];
static double *vt0, *vt1, mt0[MAXR], mt1[MAXR];
static int nv, mrounds, rounds;
static volatile int stop;
static long wrong[2];
static pthread_barrier_t bar;

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}
static int enc(int t, unsigned char *ss, unsigned char *ct)
{
    U sl = SSB, cl = CTB;
    return kem_enc(pk[t], PKB, ss, &sl, ct, &cl);
}
static int dec_is(int t, const unsigned char *ct, const unsigned char *ss)
{
    unsigned char c[CTB], k[SSB];
    U l = SSB;
    memcpy(c, ct, CTB);
    return kem_dec(sk[t], SKB, c, CTB, k, &l) == 0 && !memcmp(k, ss, SSB);
}
static void v_one(void)
{
    if (nv >= MAXV) return;
    vt0[nv] = now();
    if (enc(0, vss + (size_t)nv * SSB, vct + (size_t)nv * CTB) == 0) { vt1[nv] = now(); nv++; }
}
static void m_one(int r)
{
    unsigned char c[CTB], s[SSB];
    mt0[r] = now();
    enc(1, s, c);
    mt1[r] = now();
}
static void *v_thr(void *a) { (void)a; while (!stop) v_one(); return NULL; }
static void *m_thr(void *a)
{
    (void)a;
    for (int r = 0; r < mrounds; r++) { usleep(400000); m_one(r); }
    usleep(200000);
    stop = 1;
    return NULL;
}
static void *d_thr(void *a)
{
    int t = (int)(long)a;
    for (int i = 0; i < rounds; i++) {
        pthread_barrier_wait(&bar);
        if (!dec_is(0, hct[t], hss[t])) wrong[t]++;
    }
    return NULL;
}

int main(int argc, char **argv)
{
    unsigned char seed[48];
    FILE *ur = fopen("/dev/urandom", "rb");
    if (argc < 4 || !ur || fread(seed, 1, sizeof seed, ur) != sizeof seed) return 2;
    fclose(ur);
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;
    int threads = !strcmp(argv[3], "threads");
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 64u << 20);
    for (int t = 0; t < 2; t++) {
        U a = PKB, b = SKB;
        pk[t] = malloc(PKB); sk[t] = malloc(SKB);
        if (!pk[t] || !sk[t] || kem_keygen(pk[t], &a, sk[t], &b) != 0) { puts("keygen failed"); return 2; }
    }
    for (int t = 0; t < 2; t++)   /* honest round trip under each key (sizes the root-finding scratch for w) */
        if (enc(t, hss[t], hct[t]) || !dec_is(t, hct[t], hss[t])) { puts("setup round trip failed"); return 2; }

    if (!strcmp(argv[1], "dec")) {
        rounds = atoi(argv[2]);
        for (int t = 0; t < 2; t++) if (enc(0, hss[t], hct[t]) || !dec_is(0, hct[t], hss[t])) return 2;
        fflush(stdout);
        pid_t p = fork();
        if (p == 0) {
            prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
            if (threads) {
                pthread_t th[2];
                pthread_barrier_init(&bar, NULL, 2);
                for (int t = 0; t < 2; t++) pthread_create(&th[t], &at, d_thr, (void *)(long)t);
                for (int t = 0; t < 2; t++) pthread_join(th[t], NULL);
            } else {
                for (int i = 0; i < rounds; i++)
                    for (int t = 0; t < 2; t++) if (!dec_is(0, hct[t], hss[t])) wrong[t]++;
            }
            printf("DEC %s: %d rounds of two decapsulations under sk1, wrong keys %ld\n",
                   threads ? "threads" : "serial", rounds, wrong[0] + wrong[1]);
            _exit(0);
        }
        int st = 0;
        waitpid(p, &st, 0);
        if (WIFSIGNALED(st)) printf("DEC %s: process killed by signal %d (%s)\n", threads ? "threads" : "serial", WTERMSIG(st), strsignal(WTERMSIG(st)));
        return 0;
    }

    mrounds = atoi(argv[2]);
    if (mrounds > MAXR) mrounds = MAXR;
    vct = malloc((size_t)MAXV * CTB); vss = malloc((size_t)MAXV * SSB);
    vt0 = malloc(MAXV * sizeof *vt0); vt1 = malloc(MAXV * sizeof *vt1);
    if (!vct || !vss || !vt0 || !vt1) return 2;
    if (threads) {
        pthread_t a, b;
        pthread_create(&a, &at, v_thr, NULL);
        pthread_create(&b, &at, m_thr, NULL);
        pthread_join(b, NULL);
        pthread_join(a, NULL);
    } else {
        for (int r = 0; r < mrounds; r++) { m_one(r); for (int i = 0; i < 5; i++) v_one(); }
    }
    int late = 0, exposed = 0, exposed_sk1 = 0, sample = 0, sample_ok = 0;
    for (int i = 0; i < nv; i++) {
        int in_late = !threads;
        for (int r = 0; r < mrounds && !in_late; r++) {
            double q = mt0[r] + 0.75 * (mt1[r] - mt0[r]);
            in_late = vt0[i] >= q && vt1[i] <= mt1[r];
        }
        const unsigned char *c = vct + (size_t)i * CTB, *s = vss + (size_t)i * SSB;
        if (in_late) {
            late++;
            if (dec_is(1, c, s)) { exposed++; exposed_sk1 += dec_is(0, c, s); }
            if (!threads) { sample++; sample_ok += dec_is(0, c, s); }
        } else if (i % 50 == 0) {
            int inside = 0;
            for (int r = 0; r < mrounds; r++) inside |= vt1[i] >= mt0[r] && vt0[i] <= mt1[r];
            if (!inside) { sample++; sample_ok += dec_is(0, c, s); }
        }
    }
    double ml = 0;
    for (int r = 0; r < mrounds; r++) ml += mt1[r] - mt0[r];
    printf("ENC %s: %d encapsulations to pk1, %d calls to pk2 (mean %.0f ms); %d %s; "
           "%d of these decapsulate under sk2 to the encapsulated key (%d also under sk1); sk1 recipient check on %d others: %d agree\n",
           threads ? "threads" : "serial", nv, mrounds, 1e3 * ml / (mrounds ? mrounds : 1), late,
           threads ? "made in the last quarter of a pk2 call" : "checked, each made right after a pk2 call",
           exposed, exposed_sk1, sample, sample_ok);
    printf("SUMMARY %s exposed=%d sample=%d sample_ok=%d\n", threads ? "threads" : "serial", exposed, sample, sample_ok);
    return 0;
}
