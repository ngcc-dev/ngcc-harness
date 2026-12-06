/* kem-17 witness driver: HEP-QC's wrappers drop the status of the contest pseudoXOF/pseudohash.
 *
 * Linked with the unmodified reference sources and -Wl,--wrap=malloc,--wrap=pseudoXOF,--wrap=pseudohash.
 * The wraps only count calls and record the helper's return code; when armed, the first malloc made
 * inside the chosen helper call returns NULL (auxfunc.c:486 for pseudoXOF, :229 for pseudohash_512),
 * so the helper returns MEMORY_ALLOCATION_FAILED without writing its output.
 *
 * The global PRNG is never seeded here (prng_init is not called); successive key generations in one
 * process therefore start from different PRNG states, which is the control for seed independence.
 * Attacker keys are computed from public inputs only, with the scheme's own functions.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "parameters.h"
#include "api.h"
#include "data_structures.h"
#include "symmetric.h"
#include "parsing.h"
#include "PKE_HEP_QC.h"

DRNG_ctx drng_algorithm;
int kem_keygen(unsigned char *, unsigned long long *, unsigned char *, unsigned long long *);
int kem_enc(unsigned char *, unsigned long long, unsigned char *, unsigned long long *, unsigned char *,
            unsigned long long *);
int kem_dec(unsigned char *, unsigned long long, unsigned char *, unsigned long long, unsigned char *,
            unsigned long long *);

enum { H_XOF, H_HASH, H_N };
static int target_h, target_n, calls[H_N], fail_next, helper_rc;
static size_t failed_size;
void *__real_malloc(size_t);
void *__wrap_malloc(size_t n) {
    if (fail_next) { fail_next = 0; failed_size = n; return NULL; }
    return __real_malloc(n);
}
static void pre(int h) { if (++calls[h] == target_n && h == target_h) fail_next = 1; }
static int post(int rc) { fail_next = 0; if (rc) helper_rc = rc; return rc; }
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
int __real_pseudohash(int, const unsigned char *, unsigned long long, unsigned char *);
int __wrap_pseudoXOF(unsigned long long a, const unsigned char *b, unsigned long long c, unsigned char *d) {
    pre(H_XOF); return post(__real_pseudoXOF(a, b, c, d));
}
int __wrap_pseudohash(int a, const unsigned char *b, unsigned long long c, unsigned char *d) {
    pre(H_HASH); return post(__real_pseudohash(a, b, c, d));
}
static void arm(int h, int n) { memset(calls, 0, sizeof calls); target_h = h; target_n = n; helper_rc = 0; failed_size = 0; fail_next = 0; }

static unsigned char *pk[2], *sk[2], *sk_att, *att_seed0, *att_ctx0, ct[CRYPTO_CIPHERTEXTBYTES], K[64], Kr[64], Ka[64];

/* KeyGen from a given KEM XOF context (all inputs public): out = ek || dk_pke || sigma || 0. */
static void keygen_from_ctx(shake256_xof_ctx *ctx, unsigned char *out) {
    uint8_t seed_pke[SEED_BYTES], dk[SEED_BYTES], sigma[PARAM_SECURITY_BYTES];
    xof_get_bytes(ctx, seed_pke, SEED_BYTES);
    xof_get_bytes(ctx, sigma, PARAM_SECURITY_BYTES);
    memset(out, 0, CRYPTO_SECRETKEYBYTES);
    hep_qc_pke_keygen(out, dk, seed_pke);
    memcpy(out + PUBLIC_KEY_BYTES, dk, SEED_BYTES);
    memcpy(out + PUBLIC_KEY_BYTES + SEED_BYTES, sigma, PARAM_SECURITY_BYTES);
}
/* Honest sender encapsulates to pk[0] (no fault); does the attacker key a give the same key? */
static int attacker_decapsulates(const unsigned char *a_sk) {
    unsigned long long a, b;
    if (memcmp(a_sk, pk[0], PUBLIC_KEY_BYTES)) return 0;
    arm(-1, 0);
    kem_enc(pk[0], CRYPTO_PUBLICKEYBYTES, K, &a, ct, &b);
    kem_dec((unsigned char *)a_sk, CRYPTO_SECRETKEYBYTES, ct, CRYPTO_CIPHERTEXTBYTES, Ka, &a);
    return !memcmp(Ka, K, SHARED_SECRET_BYTES);
}
/* Public-data key for a ciphertext under a guessed m: K = G(H(pk) || m || salt), salt from ct. */
static void public_key_guess(const uint8_t *m, uint8_t *out) {
    uint8_t salt[SALT_BYTES], h[SEED_BYTES], st[SHARED_SECRET_BYTES + SEED_BYTES];
    memcpy(salt, ct + CRYPTO_CIPHERTEXTBYTES - SALT_BYTES, SALT_BYTES);
    hash_h(h, pk[0]);
    hash_g(st, h, m, salt);
    memcpy(out, st, SHARED_SECRET_BYTES);
}
static int all_zero(const uint8_t *p, size_t n) { while (n--) if (*p++) return 0; return 1; }

int main(void) {
    unsigned long long pl, sl, a, b;
    for (int i = 0; i < 2; i++) { pk[i] = malloc(CRYPTO_PUBLICKEYBYTES); sk[i] = malloc(CRYPTO_SECRETKEYBYTES); }
    sk_att = malloc(CRYPTO_SECRETKEYBYTES);
    att_seed0 = malloc(CRYPTO_SECRETKEYBYTES);
    att_ctx0 = malloc(CRYPTO_SECRETKEYBYTES);
    if (!pk[0] || !pk[1] || !sk[0] || !sk[1] || !sk_att || !att_seed0 || !att_ctx0) return 2;
    /* Public-data attacker keys: KeyGen(seed_kem = 0) and KeyGen(ctx_kem = 0). */
    {
        uint8_t zero[SEED_BYTES] = {0};
        shake256_xof_ctx ctx;
        memset(&ctx, 0, sizeof ctx); /* as kem_keygen: ctx_kem = {0}; xof_init writes only 26 bytes */
        xof_init(&ctx, zero, SEED_BYTES); keygen_from_ctx(&ctx, att_seed0);
        memset(&ctx, 0, sizeof ctx); keygen_from_ctx(&ctx, att_ctx0);
    }
    printf("%s m=%dB salt=%dB\n", CRYPTO_ALGNAME, PARAM_SECURITY_BYTES, SALT_BYTES);

    /* Key generation. Helper calls in kem_keygen: pseudoXOF #1 = output for seed_kem (symmetric.c:114),
     * #2 = PRNG state update (:115), #3 = xof_init(&ctx_kem) (:43); pseudohash #1 = I(seed_pke) in
     * hep_qc_pke_keygen (PKE_HEP_QC.c:44). */
    struct { const char *name; int h, n, att; } kg[] = {
        {"none (control)", -1, 0, 0},
        {"pseudoXOF#1 seed_kem output", H_XOF, 1, 1},
        {"pseudoXOF#3 xof_init(ctx_kem)", H_XOF, 3, 2},
        {"pseudohash#1 I(seed_pke)", H_HASH, 1, 3},
    };
    for (unsigned i = 0; i < sizeof kg / sizeof kg[0]; i++) {
        int rc[2], hr[2]; size_t fs[2];
        for (int t = 0; t < 2; t++) {
            arm(kg[i].h, kg[i].n);
            rc[t] = kem_keygen(pk[t], &pl, sk[t], &sl);
            hr[t] = helper_rc; fs[t] = failed_size;
            arm(-1, 0);
        }
        int same = !memcmp(pk[0], pk[1], CRYPTO_PUBLICKEYBYTES);
        /* Attacker keys: KeyGen(seed_kem = 0), KeyGen(ctx_kem = 0), and pk || 0^SEED_BYTES || 0. */
        int att[4] = {0, 0, 0, 0};
        att[1] = attacker_decapsulates(att_seed0);
        att[2] = attacker_decapsulates(att_ctx0);
        memset(sk_att, 0, CRYPTO_SECRETKEYBYTES); memcpy(sk_att, pk[0], PUBLIC_KEY_BYTES); att[3] = attacker_decapsulates(sk_att);
        kem_dec(sk[0], CRYPTO_SECRETKEYBYTES, ct, CRYPTO_CIPHERTEXTBYTES, Kr, &a);
        int owner = !memcmp(Kr, K, SHARED_SECRET_BYTES);
        printf("keygen fault=%s size=%zu,%zu rc=%d,%d helper_rc=%d,%d same_pk_two_calls=%d owner_dec_ok=%d "
               "attacker(seed_kem=0)=%d attacker(ctx_kem=0)=%d attacker(dk=0)=%d\n",
               kg[i].name, fs[0], fs[1], rc[0], rc[1], hr[0], hr[1], same, owner, att[1], att[2], att[3]);
    }

    /* Encapsulation against the last honest-looking key pair: make a fresh unfaulted one. */
    arm(-1, 0);
    kem_keygen(pk[0], &pl, sk[0], &sl);
    /* Helper calls in kem_enc: pseudoXOF #1 = output for m, #2 = PRNG state after m;
     * pseudohash #1 = G in hash_g (symmetric.c:69). */
    struct { const char *name; int h, n; } en[] = {
        {"none (control)", -1, 0},
        {"pseudoXOF#1 m output", H_XOF, 1},
        {"pseudoXOF#2 PRNG state after m", H_XOF, 2},
        {"pseudohash#1 G", H_HASH, 1},
    };
    for (unsigned i = 0; i < sizeof en / sizeof en[0]; i++) {
        memset(K, 0xA5, sizeof K);
        arm(en[i].h, en[i].n);
        int re = kem_enc(pk[0], CRYPTO_PUBLICKEYBYTES, K, &a, ct, &b);
        int hr = helper_rc; size_t fs = failed_size;
        arm(-1, 0);
        int rd = kem_dec(sk[0], CRYPTO_SECRETKEYBYTES, ct, CRYPTO_CIPHERTEXTBYTES, Kr, &a);
        uint8_t m0[PARAM_SECURITY_BYTES] = {0}, ms[PARAM_SECURITY_BYTES] = {0}, g0[64], gs[64];
        memcpy(ms, ct + CRYPTO_CIPHERTEXTBYTES - SALT_BYTES, PARAM_SECURITY_BYTES < SALT_BYTES ? PARAM_SECURITY_BYTES : SALT_BYTES);
        public_key_guess(m0, g0);
        public_key_guess(ms, gs);
        printf("enc fault=%s size=%zu rc=%d helper_rc=%d K_all_zero=%d receiver_rc=%d receiver_same_K=%d "
               "public_K(m=0)=%d public_K(m=salt)=%d\n",
               en[i].name, fs, re, hr, all_zero(K, SHARED_SECRET_BYTES), rd, !memcmp(K, Kr, SHARED_SECRET_BYTES),
               !memcmp(K, g0, SHARED_SECRET_BYTES), PARAM_SECURITY_BYTES <= SALT_BYTES && !memcmp(K, gs, SHARED_SECRET_BYTES));
    }
    return 0;
}
