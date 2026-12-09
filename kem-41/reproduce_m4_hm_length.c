/* kem-41: the Cortex-M4 ZEN-256 package derives (K, rho) with a 1024-bit
 * pseudohash where every other ZEN-256 tree requests 768 bits.
 *
 * Built twice:
 *  - with -DZEN_SHIM into each ZEN shared library (defines the DRNG context,
 *    a seeding entry point and the package's hal_send_str);
 *  - without it as the driver, which loads two libraries with dlopen and calls
 *    the unmodified kem_keygen / kem_enc / kem_dec API.
 *
 * driver A B N   one key generated in A and in B from the same DRNG seed, then
 *                N encapsulations from the same seeds in each library; each
 *                ciphertext is decapsulated by the other library and by its own.
 */
#ifdef ZEN_SHIM
#include <stdio.h>
#include "drng.h"
DRNG_ctx drng_algorithm;
void zen_witness_seed(const unsigned char *s, unsigned long long n) { init_random_number(&drng_algorithm, s, n); }
void hal_send_str(const char *s) { fprintf(stderr, "%s\n", s); }
#else
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long long ull;
typedef void (*seed_f)(const unsigned char *, ull);
typedef ull (*len_f)(void);
typedef int (*kg_f)(unsigned char *, ull *, unsigned char *, ull *);
typedef int (*enc_f)(unsigned char *, ull, unsigned char *, ull *, unsigned char *, ull *);
typedef int (*dec_f)(unsigned char *, ull, unsigned char *, ull, unsigned char *, ull *);
typedef struct {
    seed_f seed; kg_f kg; enc_f enc; dec_f dec;
    ull pkl, skl, ctl, ssl;
    unsigned char *pk, *sk, *ct, *ss, *sd;
} lib_t;

static void *sym(void *h, const char *n, const char *path)
{
    void *p = dlsym(h, n);
    if (!p) { fprintf(stderr, "dlsym %s failed in %s\n", n, path); exit(2); }
    return p;
}
static void load(lib_t *l, const char *path)
{
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); exit(2); }
    l->seed = (seed_f)sym(h, "zen_witness_seed", path);
    l->kg = (kg_f)sym(h, "kem_keygen", path);
    l->enc = (enc_f)sym(h, "kem_enc", path);
    l->dec = (dec_f)sym(h, "kem_dec", path);
    l->pkl = ((len_f)sym(h, "kem_get_pk_len_bytes", path))();
    l->skl = ((len_f)sym(h, "kem_get_sk_len_bytes", path))();
    l->ctl = ((len_f)sym(h, "kem_get_ct_len_bytes", path))();
    l->ssl = ((len_f)sym(h, "kem_get_ss_len_bytes", path))();
    l->pk = calloc(1, l->pkl + 64); l->sk = calloc(1, l->skl + 64); l->ct = calloc(1, l->ctl + 64);
    l->ss = calloc(1, l->ssl + 64); l->sd = calloc(1, l->ssl + 64);
    if (!l->pk || !l->sk || !l->ct || !l->ss || !l->sd) exit(2);
}

/* 48-byte DRNG seeds: tag, then the index at [40..47] */
static void mkseed(unsigned char s[48], const char *tag, unsigned long i)
{
    memset(s, 0, 48);
    memcpy(s, tag, strlen(tag));
    for (int j = 0; j < 8; j++) s[40 + j] = (unsigned char)(i >> (8 * j));
}

static int bad_rc;
static void keygen(lib_t *l)
{
    unsigned char s[48]; ull a = l->pkl, b = l->skl;
    mkseed(s, "kem-41 m4 keygen", 0);
    l->seed(s, 48);
    if (l->kg(l->pk, &a, l->sk, &b)) bad_rc++;
}
static void encaps(lib_t *l, unsigned long i)
{
    unsigned char s[48]; ull a = l->ssl, b = l->ctl;
    mkseed(s, "kem-41 m4 encaps", i);
    l->seed(s, 48);
    if (l->enc(l->pk, l->pkl, l->ss, &a, l->ct, &b)) bad_rc++;
}
/* d decapsulates e's ciphertext with d's key; 1 if it gets e's key */
static int agrees(lib_t *d, lib_t *e)
{
    ull a = d->ssl;
    if (d->dec(d->sk, d->skl, e->ct, e->ctl, d->sd, &a)) bad_rc++;
    return memcmp(d->sd, e->ss, e->ssl) == 0;
}

int main(int argc, char **argv)
{
    static lib_t A, B;
    if (argc != 4) { fprintf(stderr, "usage: %s A.so B.so N\n", argv[0]); return 2; }
    load(&A, argv[1]); load(&B, argv[2]);
    int n = atoi(argv[3]);
    if (A.pkl != B.pkl || A.skl != B.skl || A.ctl != B.ctl || A.ssl != B.ssl) { printf("sizes differ\n"); return 2; }
    keygen(&A); keygen(&B);
    int keys_equal = !memcmp(A.pk, B.pk, A.pkl) && !memcmp(A.sk, B.sk, A.skl);
    int ct_equal = 0, ss_equal = 0, a2b = 0, b2a = 0, selfA = 0, selfB = 0;
    for (int i = 0; i < n; i++) {
        encaps(&A, (unsigned long)i); encaps(&B, (unsigned long)i);
        ct_equal += !memcmp(A.ct, B.ct, A.ctl);
        ss_equal += !memcmp(A.ss, B.ss, A.ssl);
        b2a += agrees(&B, &A);   /* A encapsulates, B decapsulates */
        a2b += agrees(&A, &B);   /* B encapsulates, A decapsulates */
        selfA += agrees(&A, &A);
        selfB += agrees(&B, &B);
        if (i == 0) {
            printf("  trial 0: K(A)=");
            for (int j = 0; j < 8; j++) printf("%02x", A.ss[j]);
            printf(".. K(B)=");
            for (int j = 0; j < 8; j++) printf("%02x", B.ss[j]);
            printf("..\n");
        }
    }
    printf("RESULT n=%d keys_equal=%d ct_equal=%d ss_equal=%d A_enc_B_dec=%d B_enc_A_dec=%d self_A=%d self_B=%d bad_rc=%d\n",
           n, keys_equal, ct_equal, ss_equal, b2a, a2b, selfA, selfB, bad_rc);
    return 0;
}
#endif
