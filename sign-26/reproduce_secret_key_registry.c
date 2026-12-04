/* sign-26 SQIsign2D-push: signing looks the secret key up in a 16-entry process registry.
 * Driver for reproduce_secret_key_registry.sh; it calls only the public ICCS API
 * (sig_keygen, sig_sign, sig_verify) of the unmodified sources.
 *   evict <file>  keygen 16 keys, sign/verify with key 0 (control), save key 0 (sk || pk) to <file>,
 *                 keygen a 17th key, then sign with keys 0, 1 and 16
 *   load <file>   fresh process: sign with the saved key 0
 *   regen <file>  fresh process: keygen from key 0's seed first, then sign with the saved key 0 (control)
 *   race <t0> <n> trials t0..t0+n-1, each in a fresh child: callers A and B run sig_keygen at the same
 *                 time on two threads; the main thread then signs with each returned sk and verifies the
 *                 signature under both returned public keys
 *   seq <t0> <n>  single-thread control: the same two key generations one after the other
 * Result lines start with "R " (the library prints its own progress lines to stdout). */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "SIG_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
static unsigned long long PK, SK, SN;
static unsigned char msg[] = "sign-26 secret-key registry witness";

static void seed(int i)
{
    unsigned char s[48] = {0};
    snprintf((char *)s, sizeof s, "sign-26 registry key %d", i);
    init_random_number(&drng_algorithm, s, sizeof s);
}

static int keygen(int i, unsigned char *pk, unsigned char *sk)
{
    unsigned long long a = 0, b = 0;
    seed(i);
    return sig_keygen(pk, &a, sk, &b) == 0 && a == PK && b == SK ? 0 : -1;
}

static void sv(const char *label, unsigned char *sk, unsigned char *pk)
{
    unsigned char *sn = calloc(1, SN + 64);
    unsigned long long l = 0;
    int rs = sig_sign(sk, SK, msg, sizeof msg - 1, sn, &l);
    int rv = rs == 0 ? sig_verify(pk, PK, sn, l, msg, sizeof msg - 1) : 99;
    printf("R %s sign=%d verify=%d\n", label, rs, rv);
    fflush(stdout);
    free(sn);
}

static int readkey(const char *fn, unsigned char *sk, unsigned char *pk)
{
    FILE *f = fopen(fn, "rb");
    int ok = f && fread(sk, 1, SK, f) == SK && fread(pk, 1, PK, f) == PK;
    if (f) fclose(f);
    return ok ? 0 : -1;
}

static pthread_barrier_t bar;
static unsigned char rpk[2][4096], rsk[2][8192];
static int rkg[2];

static void *rkeygen(void *arg)
{
    long i = (long)arg;
    unsigned long long a = 0, b = 0;
    pthread_barrier_wait(&bar);
    rkg[i] = sig_keygen(rpk[i], &a, rsk[i], &b);
    return NULL;
}

static void pair(int t, int threaded)
{
    unsigned char s[48] = {0};
    char o[256];
    int n;
    snprintf((char *)s, sizeof s, "sign-26 registry race %d", t);
    init_random_number(&drng_algorithm, s, sizeof s);
    if (threaded) {
        pthread_t th[2];
        pthread_barrier_init(&bar, NULL, 2);
        for (long i = 0; i < 2; i++) pthread_create(&th[i], NULL, rkeygen, (void *)i);
        for (int i = 0; i < 2; i++) pthread_join(th[i], NULL);
    } else {
        unsigned long long a, b;
        for (int i = 0; i < 2; i++) rkg[i] = sig_keygen(rpk[i], &a, rsk[i], &b);
    }
    n = snprintf(o, sizeof o, "R %s %d keygen=%d,%d samepk=%d", threaded ? "race" : "seq", t, rkg[0], rkg[1],
                 !memcmp(rpk[0], rpk[1], PK));
    for (int i = 0; i < 2; i++) {
        unsigned char sn[4096];
        unsigned long long l = 0;
        int r = sig_sign(rsk[i], SK, msg, sizeof msg - 1, sn, &l);
        int own = r ? 99 : sig_verify(rpk[i], PK, sn, l, msg, sizeof msg - 1);
        int other = r ? 99 : sig_verify(rpk[1 - i], PK, sn, l, msg, sizeof msg - 1);
        n += snprintf(o + n, sizeof o - n, " %c:sign=%d,own=%d,other=%d", 'A' + i, r, own, other);
    }
    printf("\n%s\n", o);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    PK = sig_get_pk_len_bytes(); SK = sig_get_sk_len_bytes(); SN = sig_get_sn_len_bytes();
    if (argc < 3) return 2;
    unsigned char *pk = malloc(17 * PK), *sk = malloc(17 * SK);
    printf("R sizes pk=%llu sk=%llu sig=%llu\n", PK, SK, SN);
    if (!strcmp(argv[1], "evict")) {
        for (int i = 0; i < 16; i++)
            if (keygen(i, pk + i * PK, sk + i * SK)) return 3;
        sv("16keys key0", sk, pk);
        FILE *f = fopen(argv[2], "wb");
        if (!f || fwrite(sk, 1, SK, f) != SK || fwrite(pk, 1, PK, f) != PK) return 4;
        fclose(f);
        if (keygen(16, pk + 16 * PK, sk + 16 * SK)) return 3;
        sv("17keys key0", sk, pk);
        sv("17keys key1", sk + SK, pk + PK);
        sv("17keys key16", sk + 16 * SK, pk + 16 * PK);
    } else if (!strcmp(argv[1], "load")) {
        if (readkey(argv[2], sk, pk)) return 4;
        seed(99);
        sv("fresh saved-key0", sk, pk);
    } else if (!strcmp(argv[1], "regen")) {
        if (readkey(argv[2], sk + SK, pk + PK) || keygen(0, pk, sk)) return 4;
        printf("R regen same-bytes=%d\n", !memcmp(sk, sk + SK, SK) && !memcmp(pk, pk + PK, PK));
        sv("regen saved-key0", sk + SK, pk + PK);
    } else if (!strcmp(argv[1], "race") || !strcmp(argv[1], "seq")) {
        int t0 = atoi(argv[2]), cnt = argc > 3 ? atoi(argv[3]) : 1, threaded = !strcmp(argv[1], "race");
        for (int t = t0; t < t0 + cnt; t++) {
            fflush(stdout);
            pid_t c = fork();
            if (c == 0) { alarm(8); pair(t, threaded); _exit(0); }
            int st = 0;
            waitpid(c, &st, 0);
            if (!WIFEXITED(st)) printf("\nR %s %d hang-or-crash signal=%d\n", argv[1], t, WIFSIGNALED(st) ? WTERMSIG(st) : 0);
        }
    } else return 2;
    return 0;
}
