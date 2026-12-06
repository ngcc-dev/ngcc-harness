/* kem-16 witness driver: a failed allocation in HARE's own symmetric wrappers
 * (_shared/hare_core/common/symmetric_api_pkc.c) is reported as success.
 *
 * Linked with the unmodified HARE sources and -Wl,--wrap=malloc,--wrap=xof_get_bytes,
 * --wrap=hash_i,--wrap=hash_g. The wrappers only count calls; when armed, the k-th
 * malloc made inside the chosen call returns NULL (k = 1 is the wrapper's own framing
 * buffer, symmetric_api_pkc.c:118, :179 or :207; k = 3 is the first buffer of the
 * contest pseudoXOF, auxfunc.c:486).
 *
 * Checks, per fault point:
 *  keygen: kem_keygen return codes; whether two key generations from different DRBG
 *          seeds give the same public key; whether pk equals HARE-PKE.KeyGen(seed = 0)
 *          computed from public inputs; whether an attacker key built from public data
 *          only (pk || dk_pke || 0 || 0) decapsulates an honest sender's key.
 *  enc:    kem_enc return code; whether K is all zero; the receiver's kem_dec result.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "parameters.h"
#include "symmetric.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
int kem_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kem_enc(unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *,
            unsigned long long *);
int kem_dec(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *,
            unsigned long long *);
void hqc_pke_keygen(uint8_t *ek_pke, uint8_t *dk_pke, uint8_t *seed);

enum { F_NONE, F_XOF, F_HASH_I, F_HASH_G, F_N };
static int target_fn, target_call, target_k, in_target, mallocs_in_target, calls[F_N];
static size_t failed_size;
static int failed_count;

void *__real_malloc(size_t);
void *__wrap_malloc(size_t n) {
    if (in_target && ++mallocs_in_target == target_k) {
        failed_size = n;
        failed_count++;
        return NULL;
    }
    return __real_malloc(n);
}
static void arm(int fn, int call, int k) {
    target_fn = fn; target_call = call; target_k = k;
    memset(calls, 0, sizeof calls);
    failed_size = 0; failed_count = 0; in_target = 0;
}
static void enter(int fn) {
    if (fn == target_fn && ++calls[fn] == target_call) { in_target = 1; mallocs_in_target = 0; }
}
static void leave(void) { in_target = 0; }

void __real_xof_get_bytes(shake256_xof_ctx *, uint8_t *, uint32_t);
void __wrap_xof_get_bytes(shake256_xof_ctx *c, uint8_t *o, uint32_t n) {
    enter(F_XOF); __real_xof_get_bytes(c, o, n); leave();
}
void __real_hash_i(uint8_t *, const uint8_t *);
void __wrap_hash_i(uint8_t *o, const uint8_t *s) { enter(F_HASH_I); __real_hash_i(o, s); leave(); }
void __real_hash_g(uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *);
void __wrap_hash_g(uint8_t *o, const uint8_t *h, const uint8_t *m, const uint8_t *s) {
    enter(F_HASH_G); __real_hash_g(o, h, m, s); leave();
}

static void seed(int s) {
    unsigned char b[48];
    for (int i = 0; i < 48; i++) b[i] = (unsigned char)(s * 29 + 3 * i);
    init_random_number(&drng_algorithm, b, 48);
}
static int all_zero(const uint8_t *p, size_t n) { while (n--) if (*p++) return 0; return 1; }

static unsigned char pk[2][CRYPTO_PUBLICKEYBYTES], sk[2][CRYPTO_SECRETKEYBYTES], sk_att[CRYPTO_SECRETKEYBYTES];
static unsigned char ct[CRYPTO_CIPHERTEXTBYTES], K[CRYPTO_BYTES], Ko[CRYPTO_BYTES], Ka[CRYPTO_BYTES];

/* Honest sender encapsulates to pk[0]; returns 1 if the attacker key (pk[0] || dk || 0 || 0) gets its key. */
static int attacker_decapsulates(const uint8_t *dk, int *rc_att) {
    unsigned long long a, b;
    memset(sk_att, 0, sizeof sk_att);
    memcpy(sk_att, pk[0], PUBLIC_KEY_BYTES);
    memcpy(sk_att + PUBLIC_KEY_BYTES, dk, SEED_BYTES);
    seed(77);
    if (kem_enc(pk[0], CRYPTO_PUBLICKEYBYTES, K, &a, ct, &b) != 0) return 0;
    memset(Ka, 0xA5, sizeof Ka);
    *rc_att = kem_dec(sk_att, CRYPTO_SECRETKEYBYTES, ct, CRYPTO_CIPHERTEXTBYTES, Ka, &a);
    return *rc_att == 0 && memcmp(Ka, K, CRYPTO_BYTES) == 0;
}

int main(void) {
    unsigned long long pl, sl, a, b;
    uint8_t zero[SEED_BYTES] = {0}, ek0[PUBLIC_KEY_BYTES], dk0[SEED_BYTES];
    hqc_pke_keygen(ek0, dk0, zero); /* HARE-PKE.KeyGen(seed_PKE = 0): public inputs only */

    printf("%s SEED_BYTES=%d\n", CRYPTO_ALGNAME, SEED_BYTES);
    struct { const char *name; int fn, call, k; } kg[] = {
        {"none (control)", F_NONE, 0, 0},
        {"xof_get_bytes(seed_PKE) malloc#1", F_XOF, 1, 1},
        {"xof_get_bytes(seed_PKE) malloc#3", F_XOF, 1, 3},
        {"hash_i malloc#1", F_HASH_I, 1, 1},
    };
    for (unsigned i = 0; i < sizeof kg / sizeof kg[0]; i++) {
        int rc[2], nf[2]; size_t fs[2];
        for (int t = 0; t < 2; t++) {
            seed(10 + t);
            arm(kg[i].fn, kg[i].call, kg[i].k);
            rc[t] = kem_keygen(pk[t], &pl, sk[t], &sl);
            nf[t] = failed_count; fs[t] = failed_size;
            arm(F_NONE, 0, 0);
        }
        int ra = 1, rz = 1;
        int att_keygen0 = attacker_decapsulates(dk0, &ra);
        int att_zero = attacker_decapsulates(zero, &rz);
        int ro = kem_dec(sk[0], CRYPTO_SECRETKEYBYTES, ct, CRYPTO_CIPHERTEXTBYTES, Ko, &a);
        printf("keygen fault=%s failed=%d,%d size=%zu rc=%d,%d same_pk_two_seeds=%d pk==KeyGen_PKE(0)=%d "
               "owner_dec_ok=%d attacker(dk=KeyGen_PKE(0).dk)=%d attacker(dk=0)=%d\n",
               kg[i].name, nf[0], nf[1], fs[0], rc[0], rc[1], !memcmp(pk[0], pk[1], PUBLIC_KEY_BYTES),
               !memcmp(pk[0], ek0, PUBLIC_KEY_BYTES), ro == 0 && !memcmp(Ko, K, CRYPTO_BYTES), att_keygen0,
               att_zero);
    }

    /* Encapsulation fault against an honest key pair. */
    seed(1);
    kem_keygen(pk[0], &pl, sk[0], &sl);
    struct { const char *name; int fn, call, k; } en[] = {
        {"none (control)", F_NONE, 0, 0},
        {"hash_g malloc#1", F_HASH_G, 1, 1},
    };
    for (unsigned i = 0; i < sizeof en / sizeof en[0]; i++) {
        for (int s = 0; s < 2; s++) {
            seed(50 + s);
            memset(K, 0xA5, sizeof K);
            arm(en[i].fn, en[i].call, en[i].k);
            int re = kem_enc(pk[0], CRYPTO_PUBLICKEYBYTES, K, &a, ct, &b);
            int nf = failed_count; size_t fs = failed_size;
            arm(F_NONE, 0, 0);
            int rd = kem_dec(sk[0], CRYPTO_SECRETKEYBYTES, ct, CRYPTO_CIPHERTEXTBYTES, Ko, &a);
            printf("enc fault=%s seed=%d failed=%d size=%zu rc=%d K_all_zero=%d receiver_rc=%d receiver_same_K=%d\n",
                   en[i].name, 50 + s, nf, fs, re, all_zero(K, CRYPTO_BYTES), rd, !memcmp(K, Ko, CRYPTO_BYTES));
        }
    }
    return 0;
}
