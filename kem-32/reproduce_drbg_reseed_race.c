/* kem-32: kem_keygen reseeds the bundled AES-256 CTR DRBG in place, starting
 * from Key = 0, while kem_enc reads the same unlocked state.
 *
 * Built by kem-32/reproduce_drbg_reseed_race.sh against one unmodified QCTM
 * tree (rng.c, KEM_AlgorithmInstance.c with -DAPI_PKC_KAT_DRNG_BRIDGE) and the
 * official api/drng.c. The ICCS get_random_number is serialised with a mutex
 * (-Wl,--wrap=get_random_number), so only the candidate's own state is shared.
 *
 * The reference value is computed without the candidate's DRBG: AES-256 CTR
 * DRBG (NIST KAT generator layout) reimplemented with OpenSSL from Key = 0,
 * V = v, the candidate's m2error() for the position mapping, encrypt_nied()
 * for C and OpenSSL SHAKE256(0x01 || e || C) for K. Anyone with pk can
 * compute it.
 *
 * Parts (one key pair, generated first):
 *   preempt S: the process is pinned to one CPU; one thread repeats the DRBG
 *     steps that kem_keygen performs (get_random_number of 48 bytes,
 *     randombytes_init, randombytes of the 64-byte key-generation seed) and a
 *     second thread calls kem_enc(pk) for S seconds. Ordinary preemption is
 *     the only scheduling control. Counts encapsulations equal to a
 *     public-state encapsulation; "serial" runs the same calls alternately.
 *   forced: kem_keygen runs in a thread that is paused at its first
 *     libcrypto call (-Wl,--wrap=EVP_CIPHER_CTX_new), i.e. inside
 *     randombytes_init after Key and V were zeroed, as a preemption there
 *     would; kem_enc(pk) runs meanwhile, then the recipient decapsulates.
 * usage: driver SECONDS
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <openssl/evp.h>
#include "drng.h"
#include "scheme_api.h"
#include "sizes.h"
#include "m2e.h"
#include "rng.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
extern AES256_CTR_DRBG_struct DRBG_ctx;
int encrypt_nied(unsigned char *syndrome, int *e, unsigned char *pk);

static pthread_mutex_t rng_mx = PTHREAD_MUTEX_INITIALIZER;
int __real_get_random_number(DRNG_ctx *, unsigned char *, unsigned long long);
int __wrap_get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long b)
{
    pthread_mutex_lock(&rng_mx);
    int r = __real_get_random_number(d, o, b);
    pthread_mutex_unlock(&rng_mx);
    return r;
}
EVP_CIPHER_CTX *__real_EVP_CIPHER_CTX_new(void);
static pthread_t kg_thread;
static volatile int armed, held, release_kg, stop;
EVP_CIPHER_CTX *__wrap_EVP_CIPHER_CTX_new(void)
{
    if (armed && pthread_equal(pthread_self(), kg_thread)) {
        armed = 0;
        held = 1;
        while (!release_kg) usleep(1000);
    }
    return __real_EVP_CIPHER_CTX_new();
}

typedef unsigned long long U;
#define CTB CRYPTO_CIPHERTEXTBYTES
#define SSB CRYPTO_BYTES
#define EB ((LENGTH + 7) / 8)
#define NREF 10
#define MAXE 100000
static unsigned char *pk, *sk, *pk2, *sk2, *ect, *ess;
static unsigned char rct[NREF][CTB], rss[NREF][SSB];
static long nenc, nres;

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}
static void aes(const unsigned char *k, const unsigned char *in, unsigned char *out)
{
    int l;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (!c || !EVP_EncryptInit_ex(c, EVP_aes_256_ecb(), NULL, k, NULL) ||
        !EVP_CIPHER_CTX_set_padding(c, 0) || !EVP_EncryptUpdate(c, out, &l, in, 16)) exit(2);
    EVP_CIPHER_CTX_free(c);
}
static void inc(unsigned char *v) { for (int j = 15; j >= 0; j--) if (++v[j]) break; }
static void drbg_bytes(unsigned char *K, unsigned char *V, unsigned char *x, size_t n)
{
    unsigned char b[16], t[48];
    for (size_t i = 0; i < n; i += 16) { inc(V); aes(K, V, b); memcpy(x + i, b, n - i < 16 ? n - i : 16); }
    for (int i = 0; i < 3; i++) { inc(V); aes(K, V, t + 16 * i); }
    memcpy(K, t, 32);
    memcpy(V, t + 32, 16);
}
static void public_encaps(int v, unsigned char *ct, unsigned char *ss)
{
    unsigned char K[32] = {0}, V[16] = {0}, bits[FIXED_WEIGHT_BYTES], e[EB], one = 1;
    int err[ERROR_WEIGHT];
    V[15] = (unsigned char)v;
    do drbg_bytes(K, V, bits, sizeof bits); while (m2error(bits, err) != SUCCESS);
    encrypt_nied(ct, err, pk);
    memset(e, 0, sizeof e);
    for (int i = 0; i < ERROR_WEIGHT; i++) e[err[i] / 8] ^= (unsigned char)(1u << (err[i] % 8));
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    if (!m || !EVP_DigestInit_ex(m, EVP_shake256(), NULL) || !EVP_DigestUpdate(m, &one, 1) ||
        !EVP_DigestUpdate(m, e, sizeof e) || !EVP_DigestUpdate(m, ct, CTB) ||
        !EVP_DigestFinalXOF(m, ss, SSB)) exit(2);
    EVP_MD_CTX_free(m);
}
static int public_index(const unsigned char *ct, const unsigned char *ss)
{
    for (int v = 0; v < NREF; v++)
        if (!memcmp(ct, rct[v], CTB) && !memcmp(ss, rss[v], SSB)) return v;
    return -1;
}
static void enc_one(void)
{
    U sl = SSB, cl = CTB;
    if (nenc < MAXE && kem_enc(pk, CRYPTO_PUBLICKEYBYTES, ess + nenc * SSB, &sl, ect + nenc * CTB, &cl) == 0) nenc++;
}
static void reseed_one(void)   /* kem_keygen's DRBG steps, candidate functions in the same order */
{
    unsigned char ent[48], ks[64];
    if (get_random_number(&drng_algorithm, ent, 384) != 0) exit(2);
    randombytes_init(ent, NULL, 256);
    randombytes(ks, sizeof ks);
    nres++;
}
static void *enc_thr(void *a) { (void)a; while (!stop) enc_one(); return NULL; }
static long preempt(double secs, int serial)
{
    long hits = 0;
    double t_end = now() + secs;
    nenc = nres = 0;
    stop = 0;
    pthread_t e;
    if (!serial) pthread_create(&e, NULL, enc_thr, NULL);
    while (now() < t_end && nenc < MAXE) { if (serial) enc_one(); reseed_one(); }
    stop = 1;
    if (!serial) pthread_join(e, NULL);
    for (long i = 0; i < nenc; i++) hits += public_index(ect + i * CTB, ess + i * SSB) >= 0;
    return hits;
}
static void *kg(void *a)
{
    (void)a;
    U x = CRYPTO_PUBLICKEYBYTES, y = CRYPTO_SECRETKEYBYTES;
    kem_keygen(pk2, &x, sk2, &y);
    return NULL;
}
static void hex(const char *t, const unsigned char *p, int n)
{
    printf("%s", t);
    for (int i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

int main(int argc, char **argv)
{
    unsigned char seed[48], ct[CTB], ss[SSB], kd[SSB];
    U a = CRYPTO_PUBLICKEYBYTES, b = CRYPTO_SECRETKEYBYTES, sl = SSB, cl = CTB, dl = SSB;
    FILE *ur = fopen("/dev/urandom", "rb");
    double secs = argc > 1 ? atof(argv[1]) : 10;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!ur || fread(seed, 1, sizeof seed, ur) != sizeof seed) return 2;
    fclose(ur);
    if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) return 2;
    pk = malloc(a); sk = malloc(b); pk2 = malloc(a); sk2 = malloc(b);
    ect = malloc((size_t)MAXE * CTB); ess = malloc((size_t)MAXE * SSB);
    if (!pk || !sk || !pk2 || !sk2 || !ect || !ess || kem_keygen(pk, &a, sk, &b) != 0) { puts("keygen failed"); return 2; }
    for (int v = 0; v < NREF; v++) public_encaps(v, rct[v], rss[v]);
    printf("PARAMS %s; reference: encapsulations to pk from the public DRBG states Key = 0, V = 0..%d\n", CRYPTO_ALGNAME, NREF - 1);

    cpu_set_t cs;
    CPU_ZERO(&cs);
    CPU_SET(sched_getcpu(), &cs);
    if (sched_setaffinity(0, sizeof cs, &cs) != 0) { puts("sched_setaffinity failed"); return 2; }
    long h = preempt(secs, 1);
    printf("PREEMPT serial: %ld reseeds, %ld encapsulations, %ld equal a public-state encapsulation\n", nres, nenc, h);
    long hs = h;
    h = preempt(secs, 0);
    printf("PREEMPT threads: %ld reseeds, %ld encapsulations, %ld equal a public-state encapsulation\n", nres, nenc, h);
    CPU_ZERO(&cs);
    for (int i = 0; i < CPU_SETSIZE && i < 1024; i++) CPU_SET(i, &cs);
    sched_setaffinity(0, sizeof cs, &cs);

    if (kem_enc(pk, CRYPTO_PUBLICKEYBYTES, ss, &sl, ct, &cl) != 0) return 2;
    int hit = public_index(ct, ss);
    printf("FORCED control: an encapsulation with no concurrent kem_keygen equals a public-state encapsulation: %s\n", hit < 0 ? "no" : "YES");
    armed = 1;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 256u << 20);
    pthread_create(&kg_thread, &at, kg, NULL);
    while (!held) usleep(1000);
    hex("FORCED DRBG Key while kem_keygen is paused in its reseed: ", DRBG_ctx.Key, 32);
    hex("FORCED DRBG V: ", DRBG_ctx.V, 16);
    sl = SSB; cl = CTB;
    int rc = kem_enc(pk, CRYPTO_PUBLICKEYBYTES, ss, &sl, ct, &cl);
    int fh = public_index(ct, ss);
    printf("FORCED concurrent kem_enc rc=%d: (C, K) equal the public-state encapsulation from Key = 0, V = %d: %s\n", rc, fh, fh < 0 ? "no" : "YES");
    hex("FORCED   K (kem_enc)      = ", ss, SSB);
    if (fh >= 0) hex("FORCED   K (public state) = ", rss[fh], SSB);
    kem_dec(sk, CRYPTO_SECRETKEYBYTES, ct, CTB, kd, &dl);
    printf("FORCED recipient's kem_dec returns the same K: %s\n", memcmp(kd, ss, SSB) ? "no" : "yes");
    printf("SUMMARY serial_public=%ld threads_public=%ld forced_control=%d forced_public=%d recipient_same=%d\n",
           hs, h, hit >= 0, fh >= 0, !memcmp(kd, ss, SSB));
    release_kg = 1;
    fflush(stdout);
    _exit(0);   /* the paused key generation is not waited for */
}
