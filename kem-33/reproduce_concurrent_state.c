/* kem-33: concurrent calls to the optimized QUBE API share the global SHAKE PRNG context and
 * the function-static PKE workspaces.  T threads call the unmodified kem_keygen or kem_enc in
 * lockstep (one barrier per iteration).  The optimized API never calls the ICCS DRBG, so there
 * is nothing to serialise; the PRNG is seeded once through prng_init, as the functions'
 * documented precondition and the submitted tests/qube-test.c require.  All checks run
 * single-threaded afterwards.
 *
 *   keygen: every thread calls kem_keygen.  Counts
 *     shared      pairs of callers in one iteration that received the same public and secret key;
 *     shared_ok   of these, pairs where the second caller's kem_dec decapsulates an honest
 *                 kem_enc to the first caller's public key;
 *     owner_bad   (full) key pairs whose owner's kem_dec does not decapsulate an honest kem_enc;
 *     other_sk    (full) key pairs for which another caller's PKE secret of that iteration
 *                 decrypts the honest ciphertext to its key K;
 *     pub_key     (full) key pairs for which decoding v alone (no secret) gives K.
 *   enc: thread t encapsulates to its own recipient pk[t] (key pairs made serially).  Counts
 *     own_m       ciphertexts ct_t whose key K_t another recipient u computes from the message
 *                 it decrypts from its OWN ciphertext of the same iteration;
 *     other_sk    (full) ciphertexts ct_t that another recipient's PKE secret decrypts to K_t;
 *     pub         (full) ciphertexts ct_t whose v alone decodes to K_t (any eavesdropper);
 *     addr_bad    (full) ciphertexts that the addressed recipient's kem_dec gets wrong.
 * Usage: ./w keygen|enc N T threads|serial full|quick seed
 * Output: one line of counters. */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "kem_qube.h"
#include "drng.h"
#include "auxfunc.h"
#include "parameters.h"
#include "data_structures.h"
#include "parsing.h"
#include "symmetric.h"
#include "qube.h"
#include "code.h"
#define PK (CRYPTO_PUBLICKEYBYTES)
#define SK (CRYPTO_SECRETKEYBYTES)
#define CT (CRYPTO_CIPHERTEXTBYTES)
#define SS (CRYPTO_BYTES)
#define MB PARAM_SECURITY_BYTES
#define MAXT 8

DRNG_ctx drng_algorithm;

static long N;
static int T, kg;
static pthread_barrier_t bar;
static unsigned char *pks[MAXT], *sks[MAXT], *cts[MAXT], *kss[MAXT];
static long rcs[MAXT];

static void call(int t, long i)
{
    unsigned long long a, b, c, s;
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

/* message from ct: PKE decryption with the secret of sk, or (sk == NULL) decoding v alone */
static void msg_of(unsigned char *m, const unsigned char *sk, const unsigned char *c)
{
    static ciphertext_pke_t cp;
    uint8_t salt[SALT_BYTES];
    uint64_t mm[64] = {0};
    qube_c_kem_from_string(&cp, salt, c);
    if (sk)
        qube_pke_decrypt(mm, sk + PK, &cp);
    else
        code_decode(mm, cp.v);
    memcpy(m, mm, MB);
}

/* does the key that kem_enc derives from (m, pk, salt of c) equal K?  (kem.c:144-157) */
static int key_from_m(const unsigned char *pk, const unsigned char *m, const unsigned char *c, const unsigned char *K)
{
    static ciphertext_pke_t cp;
    uint8_t salt[SALT_BYTES], h[32], in[MB + 32 + SALT_BYTES], kt[SHARED_SECRET_BYTES + SEED_BYTES];
    qube_c_kem_from_string(&cp, salt, c);
    sm3hash(256, pk, 8ULL * PK, h);
    memcpy(in, m, MB);
    memcpy(in + MB, h, 32);
    memcpy(in + MB + 32, salt, SALT_BYTES);
    pseudohash((SHARED_SECRET_BYTES + SEED_BYTES) * 8, in, 8ULL * sizeof in, kt);
    return memcmp(kt, K, SS) == 0;
}

static int opens(const unsigned char *sk, const unsigned char *pk, const unsigned char *c, const unsigned char *K)
{
    unsigned char m[MB];
    msg_of(m, sk, c);
    return key_from_m(pk, m, c, K);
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
    prng_init(seed, NULL, sizeof seed, 0);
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
            unsigned long long a, b;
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
    seed[0] ^= 0x5a; /* the checks below draw from a freshly seeded context */
    prng_init(seed, NULL, sizeof seed, 0);
    long calls = N * T, rc = 0, shared = 0, shared_ok = 0, owner_bad = 0, other_sk = 0, pub = 0, own_m = 0, addr_bad = 0;
    for (int t = 0; t < T; t++)
        rc += rcs[t];
    static unsigned char c[CT];
    unsigned char K[SS], k[SS], mown[MAXT][MB];
    for (long i = 0; i < N; i++) {
        if (kg) {
            for (int t = 0; t < T; t++)
                for (int u = t + 1; u < T; u++) {
                    unsigned char *pk = pks[t] + i * PK;
                    unsigned long long cl, sl;
                    if (memcmp(pk, pks[u] + i * PK, PK) || memcmp(sks[t] + i * SK, sks[u] + i * SK, SK))
                        continue;
                    shared++;
                    kem_enc(pk, PK, K, &sl, c, &cl); /* caller u's sk decapsulates for caller t's pk */
                    kem_dec(sks[u] + i * SK, SK, c, CT, k, &sl);
                    shared_ok += !memcmp(k, K, SS);
                }
            if (full)
                for (int t = 0; t < T; t++) {
                    unsigned char *pk = pks[t] + i * PK;
                    unsigned long long cl, sl;
                    kem_enc(pk, PK, K, &sl, c, &cl);
                    kem_dec(sks[t] + i * SK, SK, c, CT, k, &sl);
                    owner_bad += memcmp(k, K, SS) != 0;
                    int x = 0;
                    for (int u = 0; u < T; u++)
                        if (u != t && memcmp(sks[u] + i * SK + PK, sks[t] + i * SK + PK, SEED_BYTES))
                            x |= opens(sks[u] + i * SK, pk, c, K);
                    other_sk += x;
                    pub += opens(NULL, pk, c, K);
                }
        } else {
            for (int t = 0; t < T; t++)
                msg_of(mown[t], sks[t], cts[t] + i * CT);
            for (int t = 0; t < T; t++) {
                unsigned char *ct = cts[t] + i * CT, *Kt = kss[t] + i * SS;
                int x = 0;
                for (int u = 0; u < T; u++)
                    if (u != t && key_from_m(pks[t], mown[u], ct, Kt))
                        x = 1;
                own_m += x;
                if (full) {
                    unsigned long long sl;
                    kem_dec(sks[t], SK, ct, CT, k, &sl);
                    addr_bad += memcmp(k, Kt, SS) != 0;
                    int y = 0;
                    for (int u = 0; u < T; u++)
                        if (u != t)
                            y |= opens(sks[u], pks[t], ct, Kt);
                    other_sk += y;
                    pub += opens(NULL, pks[t], ct, Kt);
                }
            }
        }
    }
    if (kg)
        printf("keygen %s T=%d calls=%ld rc_nonzero=%ld shared=%ld shared_ok=%ld owner_bad=%ld other_sk=%ld pub_key=%ld\n",
               serial ? "serial" : "threads", T, calls, rc, shared, shared_ok, owner_bad, other_sk, pub);
    else
        printf("enc %s T=%d calls=%ld rc_nonzero=%ld own_m=%ld other_sk=%ld pub=%ld addr_bad=%ld\n",
               serial ? "serial" : "threads", T, calls, rc, own_m, other_sk, pub, addr_bad);
    return 0;
}
