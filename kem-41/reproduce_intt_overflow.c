/* kem-41: ZEN_256 inverse NTT wraps in int16_t.
 *
 * Built twice:
 *  - with -DZEN_SHIM into each ZEN_256 shared library (defines the DRNG
 *    context and a seeding entry point);
 *  - without it as the driver, which loads the libraries with dlopen and calls
 *    the unmodified kem_keygen / kem_enc / kem_dec API.
 *
 * driver fixtures REF EXACT [REF2]   pinned seeds: REF's own kem_dec returns 0
 *                                    with a different key; EXACT round-trips
 * driver sweep REF EXACT AVX2 N      N honest trials, all encapsulator/decapsulator pairs
 * driver rate REF EXACT KEY N        N encapsulations under one key: how often REF's
 *                                    ciphertext differs from EXACT, and how often REF
 *                                    then fails to decapsulate it
 */
#ifdef ZEN_SHIM
#include "drng.h"
DRNG_ctx drng_algorithm;
void zen_witness_seed(const unsigned char *s, unsigned long long n) { init_random_number(&drng_algorithm, s, n); }
#else
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PK 1229
#define SK 2605
#define CT 1024
#define SS 32
typedef unsigned long long ull;
typedef void (*seed_f)(const unsigned char *, ull);
typedef int (*kg_f)(unsigned char *, ull *, unsigned char *, ull *);
typedef int (*enc_f)(unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
typedef int (*dec_f)(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *);
typedef struct {
    seed_f seed; kg_f kg; enc_f enc; dec_f dec;
    _Alignas(32) unsigned char pk[PK + 32], sk[SK + 32], ct[CT + 32], ss[SS], sd[SS];
} lib_t;

static void load(lib_t *l, const char *path)
{
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); exit(2); }
    l->seed = (seed_f)dlsym(h, "zen_witness_seed");
    l->kg = (kg_f)dlsym(h, "kem_keygen");
    l->enc = (enc_f)dlsym(h, "kem_enc");
    l->dec = (dec_f)dlsym(h, "kem_dec");
    if (!l->seed || !l->kg || !l->enc || !l->dec) { fprintf(stderr, "dlsym failed in %s\n", path); exit(2); }
}

/* 48-byte DRNG seeds: tag, key index at [32..39], encapsulation index at [40..47] */
static void mkseed(unsigned char s[48], const char *tag, unsigned long k, unsigned long i)
{
    memset(s, 0, 48);
    memcpy(s, tag, strlen(tag));
    for (int j = 0; j < 8; j++) { s[32 + j] = (unsigned char)(k >> (8 * j)); s[40 + j] = (unsigned char)(i >> (8 * j)); }
}

static int bad_rc;
static void keygen(lib_t *l, unsigned long k)
{
    unsigned char s[48]; ull a, b;
    mkseed(s, "kem-41 keygen", k, 0);
    l->seed(s, 48);
    if (l->kg(l->pk, &a, l->sk, &b)) bad_rc++;
}
static void encaps(lib_t *l, unsigned long k, unsigned long i)
{
    unsigned char s[48]; ull a, b;
    mkseed(s, "kem-41 encaps", k, i);
    l->seed(s, 48);
    if (l->enc(l->pk, PK, l->ss, &a, l->ct, &b)) bad_rc++;
}
/* decapsulate e's ciphertext with d's key; 1 if the key differs */
static int decaps_fails(lib_t *d, lib_t *e)
{
    ull a;
    if (d->dec(d->sk, SK, e->ct, CT, d->sd, &a)) bad_rc++;
    return memcmp(d->sd, e->ss, SS) != 0;
}
static int ctdiff(lib_t *x, lib_t *y, int *first)
{
    int n = 0;
    *first = -1;
    for (int j = 0; j < CT; j++)
        if (x->ct[j] != y->ct[j]) { if (*first < 0) *first = j; n++; }
    return n;
}

static lib_t R, E, V, R2;

int main(int argc, char **argv)
{
    if (argc < 4) return 2;
    if (!strcmp(argv[1], "fixtures")) {
        static const unsigned long fx[][2] = {{2, 4645}, {2, 44136}, {13, 55722}};
        load(&R, argv[2]); load(&E, argv[3]);
        if (argc > 4) load(&R2, argv[4]);
        int ok = 0;
        for (unsigned c = 0; c < sizeof fx / sizeof fx[0]; c++) {
            unsigned long k = fx[c][0], i = fx[c][1]; int first;
            keygen(&R, k); keygen(&E, k);
            if (memcmp(R.pk, E.pk, PK) || memcmp(R.sk, E.sk, SK)) { printf("key %lu: key pairs differ\n", k); continue; }
            encaps(&R, k, i); encaps(&E, k, i);
            int rf = decaps_fails(&R, &R), ef = decaps_fails(&E, &E), nd = ctdiff(&R, &E, &first);
            int xf = decaps_fails(&E, &R); /* exact decapsulation of the reference ciphertext */
            int r2 = -1;
            if (argc > 4) { keygen(&R2, k); encaps(&R2, k, i); r2 = decaps_fails(&R2, &R2) && !memcmp(R2.ct, R.ct, CT) && !memcmp(R2.sd, R.sd, SS); }
            printf("key %lu encaps %lu: reference kem_dec %s; reference ciphertext differs from exact in %d byte(s)",
                   k, i, rf ? "returned 0 with a different key" : "agreed", nd);
            if (nd) printf(" (ct[%d] %02x vs %02x)", first, R.ct[first], E.ct[first]);
            printf("; exact round trip %s; exact decapsulation of the reference ciphertext %s",
                   ef ? "FAILED" : "ok", xf ? "also fails" : "succeeds");
            if (r2 >= 0) printf("; second reference build %s", r2 ? "identical" : "DIFFERENT");
            printf("\n");
            ok += rf && !ef && nd > 0 && (r2 != 0);
        }
        printf("FIXTURES confirmed=%d/3 bad_rc=%d\n", ok, bad_rc);
        return 0;
    }
    if (!strcmp(argv[1], "sweep") && argc == 6) {
        load(&R, argv[2]); load(&E, argv[3]); load(&V, argv[4]);
        unsigned long n = strtoul(argv[5], 0, 10), kdiff = 0, ssdiff = 0, dRE = 0, dVE = 0;
        lib_t *P[3] = {&R, &E, &V};
        unsigned long fail[3][3] = {{0}};
        for (unsigned long t = 0; t < n; t++) {
            int first;
            for (int p = 0; p < 3; p++) { keygen(P[p], 1000 + t); encaps(P[p], 1000 + t, 0); }
            for (int p = 1; p < 3; p++) {
                kdiff += memcmp(R.pk, P[p]->pk, PK) || memcmp(R.sk, P[p]->sk, SK);
                ssdiff += memcmp(R.ss, P[p]->ss, SS) != 0;
            }
            dRE += ctdiff(&R, &E, &first) > 0;
            dVE += ctdiff(&V, &E, &first) > 0;
            for (int e = 0; e < 3; e++)
                for (int d = 0; d < 3; d++) fail[e][d] += decaps_fails(P[d], P[e]);
        }
        printf("SWEEP n=%lu keypair_diff=%lu ss_diff=%lu bad_rc=%d ct_ref_ne_exact=%lu ct_avx2_ne_exact=%lu\n",
               n, kdiff, ssdiff, bad_rc, dRE, dVE);
        printf("FAILS(encapsulator>decapsulator) ref>ref=%lu exact>exact=%lu avx2>avx2=%lu ref>exact=%lu exact>ref=%lu ref>avx2=%lu avx2>ref=%lu avx2>exact=%lu exact>avx2=%lu\n",
               fail[0][0], fail[1][1], fail[2][2], fail[0][1], fail[1][0], fail[0][2], fail[2][0], fail[2][1], fail[1][2]);
        return 0;
    }
    if (!strcmp(argv[1], "rate") && argc == 6) {
        load(&R, argv[2]); load(&E, argv[3]);
        unsigned long k = strtoul(argv[4], 0, 10), n = strtoul(argv[5], 0, 10), diff = 0, selffail = 0, exfail = 0;
        keygen(&R, k); keygen(&E, k);
        for (unsigned long i = 0; i < n; i++) {
            int first;
            encaps(&R, k, i); encaps(&E, k, i);
            if (!ctdiff(&R, &E, &first)) continue;
            diff++;
            selffail += decaps_fails(&R, &R);
            exfail += decaps_fails(&E, &E);
        }
        printf("RATE key=%lu n=%lu ct_ref_ne_exact=%lu ref_self_fail=%lu exact_self_fail=%lu bad_rc=%d\n",
               k, n, diff, selffail, exfail, bad_rc);
        return 0;
    }
    return 2;
}
#endif
