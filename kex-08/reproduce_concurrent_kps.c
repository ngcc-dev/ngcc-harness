/* kex-08 concurrent-derivation witness (NIIKE), unmodified ICCS API.
 *   keygen <label> <keyfile>        one key pair from a seed made from <label>; writes pk || sk
 *   derive <keyA> <keyB> <ssfile>   one 8 MiB thread computes kex_derive_ss_a(skA, pkB)
 *   race <key0> <key1>              two 8 MiB threads call kex_derive_ss_a(sk0, pk1) and
 *                                   kex_derive_ss_a(sk1, pk0) at once in one process
 * Derivations draw no randomness, so the ICCS DRBG is never shared.  NIIKE is
 * non-interactive, so the two derivations must give the same shared secret.
 * race prints "agree" (exit 0) or "differ" (exit 10); a crash kills the process. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "KEX_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
typedef unsigned long long ull;
static ull PK, SK, SS;
static unsigned char *pk[2], *sk[2], *ss[2];
static pthread_barrier_t bar;
static int racing;

static int load(const char *name, int t)
{
    FILE *f = fopen(name, "rb");
    int ok = f && fread(pk[t], 1, PK, f) == PK && fread(sk[t], 1, SK, f) == SK;
    if (f) fclose(f);
    return ok;
}

static void *derive(void *a)
{
    int t = (int)(long)a;
    ull l = SS;
    if (racing) pthread_barrier_wait(&bar);
    kex_derive_ss_a(sk[t], SK, pk[1 - t], PK, NULL, 0, NULL, 0, ss[t], &l);
    return NULL;
}

int main(int argc, char **argv)
{
    pthread_t th[2];
    pthread_attr_t at;
    FILE *f;
    PK = kex_get_pk_len_bytes(); SK = kex_get_sk_len_bytes(); SS = kex_get_ss_len_bytes();
    for (int t = 0; t < 2; t++) { pk[t] = calloc(1, PK); sk[t] = calloc(1, SK); ss[t] = calloc(1, SS); }
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 8u << 20);
    if (argc == 4 && !strcmp(argv[1], "keygen")) {
        unsigned char seed[48] = {0}, st[16];
        ull a = PK, b = SK, c = 0;
        snprintf((char *)seed, sizeof seed, "kex-08 concurrent KPS witness %s", argv[2]);
        init_random_number(&drng_algorithm, seed, sizeof seed);
        kex_init_a(pk[0], &a, sk[0], &b, st, &c);
        if (!(f = fopen(argv[3], "wb"))) return 2;
        fwrite(pk[0], 1, PK, f); fwrite(sk[0], 1, SK, f);
        return fclose(f) ? 2 : 0;
    }
    if (argc == 5 && !strcmp(argv[1], "derive")) {   /* control: one call, one thread */
        if (!load(argv[2], 0) || !load(argv[3], 1)) return 2;
        pthread_create(&th[0], &at, derive, (void *)0L);
        pthread_join(th[0], NULL);
        if (!(f = fopen(argv[4], "wb"))) return 2;
        fwrite(ss[0], 1, SS, f);
        return fclose(f) ? 2 : 0;
    }
    if (argc == 4 && !strcmp(argv[1], "race")) {
        if (!load(argv[2], 0) || !load(argv[3], 1)) return 2;
        racing = 1;
        pthread_barrier_init(&bar, NULL, 2);
        for (long t = 0; t < 2; t++) pthread_create(&th[t], &at, derive, (void *)t);
        for (int t = 0; t < 2; t++) pthread_join(th[t], NULL);
        int ok = !memcmp(ss[0], ss[1], SS);
        printf("%s\n", ok ? "agree" : "differ");
        return ok ? 0 : 10;
    }
    return 2;
}
