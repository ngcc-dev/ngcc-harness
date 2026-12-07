/* kem-05 concurrent-DRBG witness (BIKE-MLThre).  Calls the unmodified ICCS API
 * (kat/KEM_AlgorithmInstance.c); the ICCS DRBG is serialised (kat/drng.c is
 * compiled with -Dget_random_number=iccs_get_random_number and a locked
 * get_random_number is defined here), so every call receives its own 64-byte
 * seed and only the candidate's DRBG_ctx (FromNIST/rng.c) is shared.
 * Usage: w <enc|keygen> <pairs> <threads|serial|locked>
 *   enc:    thread t encapsulates to recipient t (two different public keys).
 *           zero-state: c1 equals that of an m drawn from the all-zero DRBG key,
 *           so anyone computes K(m || c0 || c1) from the ciphertext; counted when
 *           that key equals the encapsulator's key and the recipient's.
 *           same-m: both ciphertexts carry one m; counted when recipient 0,
 *           decoding its own ciphertext, computes recipient 1's key.
 *   keygen: two callers receive the same (pk, sk), or a key pair drawn from the
 *           all-zero DRBG key (precomputed, hence public).
 * The helpers below include the candidate's kem.c with its exported names
 * renamed, to reach its static H, L, K and syndrome functions. */
#define _GNU_SOURCE
#define crypto_kem_keypair w_keypair
#define crypto_kem_enc w_enc
#define crypto_kem_dec w_dec
#include "kem.c"
#undef crypto_kem_keypair
#undef crypto_kem_enc
#undef crypto_kem_dec
#include <pthread.h>
#include <stdlib.h>
#include "FromNIST/rng.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"

extern AES256_CTR_DRBG_struct DRBG_ctx;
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

/* recipient side: m from (sk, ct), as crypto_kem_dec steps 1-4 (kem.c:249-271) */
static int recover_m(uint8_t *m, const unsigned char *ct, const unsigned char *sk)
{
    const sk_t *l_sk = (const sk_t *)sk;
    const ct_t *l_ct = (const ct_t *)ct;
    static syndrome_t syn;
    static uint8_t e1[R_BITS * 2], e[N_SIZE], L[ELL_SIZE + 2 * R_SIZE], e2[N_SIZE];
    static uint32_t h0[DV], h1[DV];
    memset(e1, 0, sizeof e1); memset(e, 0, sizeof e); memset(L, 0, sizeof L); memset(e2, 0, sizeof e2);
    convert2compact(h0, l_sk->val0);
    convert2compact(h1, l_sk->val1);
    if (compute_syndrome(&syn, l_ct, l_sk) != SUCCESS) return -1;
    BGF_decoder(e1, syn.raw, h0, h1);
    convertBinaryToByte(e, e1, 2 * R_BITS);
    if (functionL(L, e) != SUCCESS) return -1;
    for (uint32_t i = 0; i < ELL_SIZE; i++) m[i] = l_ct->val1[i] ^ L[i];
    if (functionH(e2, m) != SUCCESS) return -1;
    return safe_cmp(e2, e, N_SIZE) ? 0 : -1;
}
static int key_of(unsigned char *ss, const uint8_t *m, const unsigned char *ct)
{
    const ct_t *l_ct = (const ct_t *)ct;
    return functionK(ss, m, l_ct->val0, l_ct->val1) == SUCCESS ? 0 : -1;
}
/* what a call drawing from Key = 0, V = v would produce (rng.c:164-165 zero them) */
static void zero_state(int v)
{
    memset(DRBG_ctx.Key, 0, 32); memset(DRBG_ctx.V, 0, 16); DRBG_ctx.V[15] = (unsigned char)v;
}

#define NZ 4
typedef unsigned long long ull;
static ull PK, SK, CT, SS;
static int mode, ctl;
static unsigned char *pk[2], *sk[2], *opk[2], *osk[2], *oct[2], *oss[2];
static uint8_t zm[NZ][ELL_SIZE], zc1[NZ][ELL_SIZE];
static unsigned char *zpk[NZ], *zsk[NZ];
static int rc[2];
static volatile int stop;
static pthread_barrier_t bar;
static pthread_mutex_t outer = PTHREAD_MUTEX_INITIALIZER;

static void op(int t)
{
    ull a = PK, b = SK, c = CT, s = SS;
    if (ctl == 2) pthread_mutex_lock(&outer);
    if (mode == 0) rc[t] = kem_keygen(opk[t], &a, osk[t], &b);
    else rc[t] = kem_enc(pk[t], PK, oss[t], &s, oct[t], &c);
    if (ctl == 2) pthread_mutex_unlock(&outer);
}
static void *thr(void *arg)
{
    for (int t = (int)(long)arg;;) {
        pthread_barrier_wait(&bar);
        if (stop) return NULL;
        op(t);
        pthread_barrier_wait(&bar);
    }
}
static int works(const unsigned char *p, const unsigned char *s)   /* p encapsulates to s */
{
    unsigned char *c = malloc(CT), k1[64], k2[64];
    ull a = SS, b = CT;
    int ok = !kem_enc((unsigned char *)p, PK, k1, &a, c, &b) && (a = SS, !kem_dec((unsigned char *)s, SK, c, CT, k2, &a)) &&
             !memcmp(k1, k2, SS);
    free(c);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 4) return 2;
    mode = !strcmp(argv[1], "keygen") ? 0 : 1;
    int n = atoi(argv[2]);
    ctl = !strcmp(argv[3], "threads") ? 0 : !strcmp(argv[3], "serial") ? 1 : 2;
    PK = kem_get_pk_len_bytes(); SK = kem_get_sk_len_bytes(); CT = kem_get_ct_len_bytes(); SS = kem_get_ss_len_bytes();
    if (SS > 64) return 2;
    /* public precomputation: outputs of a draw from the zeroed DRBG key */
    for (int v = 0; v < NZ; v++) {
        double_seed_t sd = {0};
        uint8_t e[N_SIZE] = {0}, l[ELL_SIZE] = {0};
        zpk[v] = calloc(1, PK); zsk[v] = calloc(1, SK);
        if (mode == 0) { zero_state(v); w_keypair(zpk[v], zsk[v]); continue; }
        zero_state(v);
        get_seeds(&sd, ENCAPS_SEEDS);
        memcpy(zm[v], sd.s1.raw, ELL_SIZE);
        functionH(e, zm[v]); functionL(l, e);
        for (uint32_t i = 0; i < ELL_SIZE; i++) zc1[v][i] = l[i] ^ zm[v][i];
    }
    unsigned char seed[48] = {0};
    snprintf((char *)seed, sizeof seed, "kem-05 concurrent DRBG witness %s", argv[3]);
    init_random_number(&drng_algorithm, seed, sizeof seed);
    for (int t = 0; t < 2; t++) {
        ull a = PK, b = SK;
        pk[t] = calloc(1, PK); sk[t] = calloc(1, SK); opk[t] = calloc(1, PK); osk[t] = calloc(1, SK);
        oct[t] = calloc(1, CT); oss[t] = calloc(1, SS);
        if (kem_keygen(pk[t], &a, sk[t], &b)) return 3;
    }
    if (!memcmp(pk[0], pk[1], PK)) return 3;
    pthread_t th[2];
    if (ctl != 1) {
        pthread_barrier_init(&bar, NULL, 3);
        for (long t = 0; t < 2; t++) pthread_create(&th[t], NULL, thr, (void *)t);
    }
    long zero = 0, zero_ok = 0, same = 0, same_ok = 0, errs = 0;
    unsigned char k[64];
    uint8_t m[ELL_SIZE];
    for (int i = 0; i < n; i++) {
        if (ctl == 1) { op(0); op(1); }
        else { pthread_barrier_wait(&bar); pthread_barrier_wait(&bar); }
        if (rc[0] || rc[1]) { errs++; continue; }
        if (mode == 0) {
            if (!memcmp(opk[0], opk[1], PK) && !memcmp(osk[0], osk[1], SK)) {
                same++;
                if (works(opk[0], osk[1]) && works(opk[1], osk[0])) same_ok++;
            }
            for (int t = 0; t < 2; t++) for (int v = 0; v < NZ; v++)
                if (!memcmp(opk[t], zpk[v], PK)) { zero++; if (works(opk[t], zsk[v])) zero_ok++; }
            continue;
        }
        for (int t = 0; t < 2; t++) for (int v = 0; v < NZ; v++)
            if (!memcmp(oct[t] + CT - ELL_SIZE, zc1[v], ELL_SIZE)) {
                ull s = SS;
                zero++;
                if (!key_of(k, zm[v], oct[t]) && !memcmp(k, oss[t], SS) &&
                    !kem_dec(sk[t], SK, oct[t], CT, k, &s) && !memcmp(k, oss[t], SS)) zero_ok++;
            }
        if (!memcmp(oct[0] + CT - ELL_SIZE, oct[1] + CT - ELL_SIZE, ELL_SIZE)) {
            same++;
            if (!recover_m(m, oct[0], sk[0]) && !key_of(k, m, oct[1]) && !memcmp(k, oss[1], SS)) same_ok++;
        }
    }
    if (ctl != 1) {
        stop = 1;
        pthread_barrier_wait(&bar);
        for (int t = 0; t < 2; t++) pthread_join(th[t], NULL);
    }
    printf("R %d %ld %ld %ld %ld %ld\n", n, zero, zero_ok, same, same_ok, errs);
    return 0;
}
