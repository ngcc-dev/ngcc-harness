/* kem-37: concurrent TriQ-KEM calls share the static PRNG context (all trees) and the
 * optimized PKE workspaces.  T threads call the unmodified ICCS API in lockstep (one barrier
 * per iteration); the ICCS get_random_number is serialised by a mutex (-Wl,--wrap), so only
 * the candidate's own state is shared.  All checks run single-threaded afterwards.
 *
 *   keygen: every thread calls kem_keygen.  Counts
 *     shared   pairs of callers in one iteration that received the same public and secret key,
 *              and for which an honest kem_enc to the first caller's pk is decapsulated to the
 *              same key by kem_dec with the second caller's sk;
 *     owner_bad   (full) key pairs whose owner does not decapsulate an honest kem_enc;
 *     other_sk    (full) key pairs for which another caller's PKE secret of that iteration
 *                 decrypts the honest ciphertext and gives its key K = G(H(pk), m, salt).
 *   enc: thread t encapsulates to its own recipient pk[t].  Counts
 *     own_m       ciphertexts ct_t whose key K_t another recipient u computes as
 *                 G(H(pk_t), Dec(sk_u, ct_u), salt_t) from its OWN ciphertext ct_u of the
 *                 same iteration, while recipient t's kem_dec also returns K_t;
 *     other_sk    (full) ciphertexts ct_t that another recipient's PKE secret decrypts to K_t;
 *     addr_bad    (full) ciphertexts that the addressed recipient's kem_dec gets wrong.
 * Usage: ./w keygen|enc N T threads|serial full|quick seed
 * Output: one line of counters. */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "parameters.h"
#include "data_structures.h"
#include "parsing.h"
#include "symmetric.h"
#include "triq_pke.h"
#define PK CRYPTO_PUBLICKEYBYTES
#define SK CRYPTO_SECRETKEYBYTES
#define CT CRYPTO_CIPHERTEXTBYTES
#define SS CRYPTO_BYTES
#define MB PARAM_SECURITY_BYTES
#define MAXT 8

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

static long N;
static int T, kg;
static pthread_barrier_t bar;
static unsigned char *pks[MAXT], *sks[MAXT], *cts[MAXT], *kss[MAXT];
static long rcs[MAXT];

static void call(int t, long i)
{
    unsigned long long a = PK, b = SK, c = CT, s = SS;
    int r;
    if (kg)
        r = kem_keygen(pks[t] + i * PK, &a, sks[t] + i * SK, &b);
    else
        r = kem_enc(pks[t], PK, kss[t] + i * SS, &s, cts[t] + i * CT, &c);
    if (r != 0)
        rcs[t]++;
}

static void *thr(void *a)
{
    int t = (int)(long)a;
    for (long i = 0; i < N; i++) {
        pthread_barrier_wait(&bar);
        call(t, i);
    }
    return NULL;
}

/* PKE decryption of ct with the PKE secret of sk */
static void pke_dec(unsigned char *m, const unsigned char *sk, const unsigned char *c)
{
    ciphertext_pke_t cp;
    uint8_t salt[SALT_BYTES];
    uint64_t mm[64] = {0};
    triq_c_kem_from_string(&cp, salt, c);
    triq_pke_decrypt(mm, sk + PK, &cp);
    memcpy(m, mm, MB);
}

/* does G(H(pk), m, salt of c) equal K? */
static int key_from_m(const unsigned char *pk, const unsigned char *m, const unsigned char *c, const unsigned char *K)
{
    ciphertext_pke_t cp;
    uint8_t salt[SALT_BYTES], h[SEED_BYTES], kt[SHARED_SECRET_BYTES + SEED_BYTES];
    triq_c_kem_from_string(&cp, salt, c);
    hash_h(h, pk);
    hash_g(kt, h, m, salt);
    return memcmp(kt, K, SS) == 0;
}

/* honest kem_enc to pk, kem_dec with sk; 1 if the keys agree */
static int decaps_ok(unsigned char *pk, unsigned char *sk, unsigned char *c, unsigned char *K)
{
    unsigned char k[SS];
    unsigned long long cl = CT, sl = SS;
    if (kem_enc(pk, PK, K, &sl, c, &cl) != 0)
        return 0;
    if (kem_dec(sk, SK, c, CT, k, &sl) != 0)
        return 0;
    return memcmp(k, K, SS) == 0;
}

int main(int argc, char **argv)
{
    if (argc != 7) {
        fprintf(stderr, "usage: %s keygen|enc N T threads|serial full|quick seed\n", argv[0]);
        return 2;
    }
    kg = !strcmp(argv[1], "keygen");
    N = atol(argv[2]);
    T = atoi(argv[3]);
    int serial = !strcmp(argv[4], "serial"), full = !strcmp(argv[5], "full");
    if (N < 1 || T < 2 || T > MAXT)
        return 2;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++)
        seed[i] = (unsigned char)(i + 31 * atoi(argv[6]));
    init_random_number(&drng_algorithm, seed, 48);
    long M = kg ? N : 1;
    for (int t = 0; t < T; t++) {
        pks[t] = calloc(M, PK);
        sks[t] = calloc(M, SK);
        cts[t] = calloc(N, CT);
        kss[t] = calloc(N, SS);
        if (!pks[t] || !sks[t] || !cts[t] || !kss[t])
            return 2;
    }
    if (!kg)
        for (int t = 0; t < T; t++) {
            unsigned long long a = PK, b = SK;
            if (kem_keygen(pks[t], &a, sks[t], &b) != 0)
                return 2;
        }
    if (serial) {
        for (long i = 0; i < N; i++)
            for (int t = 0; t < T; t++)
                call(t, i);
    } else {
        pthread_barrier_init(&bar, NULL, (unsigned)T);
        pthread_attr_t at;
        pthread_attr_init(&at);
        pthread_attr_setstacksize(&at, 16u << 20);
        pthread_t th[MAXT];
        for (int t = 0; t < T; t++)
            pthread_create(&th[t], &at, thr, (void *)(long)t);
        for (int t = 0; t < T; t++)
            pthread_join(th[t], NULL);
    }
    long calls = N * T, rc = 0, shared = 0, shared_ok = 0, owner_bad = 0, other_sk = 0, own_m = 0, addr_bad = 0;
    for (int t = 0; t < T; t++)
        rc += rcs[t];
    unsigned char c[CT], K[SS], m[MB], mown[MAXT][MB];
    for (long i = 0; i < N; i++) {
        if (kg) {
            for (int t = 0; t < T; t++)
                for (int u = t + 1; u < T; u++) {
                    unsigned char *pa = pks[t] + i * PK, *sa = sks[t] + i * SK, *sb = sks[u] + i * SK;
                    if (memcmp(pa, pks[u] + i * PK, PK) || memcmp(sa, sb, SK))
                        continue;
                    shared++;
                    shared_ok += decaps_ok(pa, sb, c, K); /* caller u's sk opens caller t's pk */
                }
            if (full)
                for (int t = 0; t < T; t++) {
                    unsigned char *pa = pks[t] + i * PK;
                    owner_bad += !decaps_ok(pa, sks[t] + i * SK, c, K);
                    int x = 0;
                    for (int u = 0; u < T; u++)
                        if (u != t) {
                            pke_dec(m, sks[u] + i * SK, c);
                            x |= key_from_m(pa, m, c, K);
                        }
                    other_sk += x;
                }
        } else {
            for (int t = 0; t < T; t++)
                pke_dec(mown[t], sks[t], cts[t] + i * CT);
            for (int t = 0; t < T; t++) {
                unsigned char *ct = cts[t] + i * CT, *Kt = kss[t] + i * SS, k[SS];
                unsigned long long sl = SS;
                int x = 0, ok = -1;
                for (int u = 0; u < T; u++)
                    if (u != t && key_from_m(pks[t], mown[u], ct, Kt))
                        x = 1;
                if (x || full) {
                    ok = kem_dec(sks[t], SK, ct, CT, k, &sl) == 0 && !memcmp(k, Kt, SS);
                    own_m += x && ok;
                }
                if (full) {
                    addr_bad += !ok;
                    int y = 0;
                    for (int u = 0; u < T; u++)
                        if (u != t) {
                            pke_dec(m, sks[u], ct);
                            y |= key_from_m(pks[t], m, ct, Kt);
                        }
                    other_sk += y;
                }
            }
        }
    }
    if (kg)
        printf("keygen %s T=%d calls=%ld rc_nonzero=%ld shared=%ld shared_other_sk_decaps=%ld owner_bad=%ld other_sk=%ld\n",
               serial ? "serial" : "threads", T, calls, rc, shared, shared_ok, owner_bad, other_sk);
    else
        printf("enc %s T=%d calls=%ld rc_nonzero=%ld own_m=%ld other_sk=%ld addr_bad=%ld\n",
               serial ? "serial" : "threads", T, calls, rc, own_m, other_sk, addr_bad);
    return 0;
}
