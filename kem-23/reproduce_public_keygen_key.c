/* kem-23-5 (extension): Mito discards the status of its DRNG and hash helpers
 * in key generation and in the encryption-coin expansion.
 *
 * Linked with -Wl,--wrap=malloc against the unmodified sources. When armed,
 * the wrapper fails the first allocation of a given size inside one API call
 * and records its position. Three faults are tested, each with a control:
 *
 *   keygen-seed  first 64-byte allocation of kem_keygen: drng.c's seed buffer
 *                in xof_init(&ctx_kem, seed_kem, ...) (mito_kem.c:41). The
 *                context stays all-zero, so (seed_dk, sigma) and pk are fixed.
 *   keygen-hash  first 66-byte allocation of kem_keygen: auxfunc.c's
 *                pseudohash buffer inside hash_i (mito_pke.c:36). keypair_seed
 *                stays zero, so seed_dk is 64 zero bytes.
 *   enc-coins    first 64-byte allocation of kem_enc: drng.c's seed buffer in
 *                xof_init(&theta_xof_ctx, theta, ...) (mito_pke.c:87). The coins
 *                (r, t, e) come from the all-zero state.
 *
 * Attackers use public data only: the zero-state key is pk || seed_dk || sigma
 * computed from an all-zero DRNG_ctx; the zero-seed key is pk || 0^64 || 0;
 * the zero-coin attacker decodes v - Truncate(s.t + e) with the zero-state
 * coins and hashes the message as encapsulation does. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "parameters.h"
#include "drng.h"
#include "symmetric.h"
#include "parsing.h"
#include "code.h"
#include "gf2x.h"
#include "vector.h"
#include "KEM_AlgorithmInstance.h"

#define N_ENC 2

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
static size_t fail_size, n_alloc, fail_at;

void *__wrap_malloc(size_t n)
{
    n_alloc++;
    if (fail_size && n == fail_size) {
        fail_size = 0;
        fail_at = n_alloc;
        return NULL;
    }
    return __real_malloc(n);
}

static void rbg(int tag)
{
    unsigned char s[64];
    for (int i = 0; i < 64; i++) s[i] = (unsigned char)(i * 13 + tag * 101 + 1);
    init_random_number(&drng_algorithm, s, 64);
}

static unsigned long long L;
static unsigned char pk[PUBLIC_KEY_BYTES], sk[SECRET_KEY_BYTES], pk2[PUBLIC_KEY_BYTES], sk2[SECRET_KEY_BYTES];
static unsigned char ska[SECRET_KEY_BYTES], skz[SECRET_KEY_BYTES], ct[CIPHERTEXT_BYTES];
static unsigned char ss[SHARED_SECRET_BYTES], so[SHARED_SECRET_BYTES], sa[SHARED_SECRET_BYTES];

static int keygen(unsigned char *p, unsigned char *s, size_t fsize)
{
    n_alloc = 0; fail_at = 0; fail_size = fsize;
    int rc = kem_keygen(p, &L, s, &L);
    fail_size = 0;
    return rc;
}

static void zero_state_sk(unsigned char *out, const unsigned char *p)
{
    DRNG_ctx z;
    unsigned char sp[SEED_BYTES], sg[PARAM_K_BYTES], kp[2 * SEED_BYTES];
    memset(&z, 0, sizeof z);
    xof_get_bytes(&z, sp, SEED_BYTES);
    xof_get_bytes(&z, sg, PARAM_K_BYTES);
    hash_i(kp, sp);
    memset(out, 0, SECRET_KEY_BYTES);
    memcpy(out, p, PUBLIC_KEY_BYTES);
    memcpy(out + PUBLIC_KEY_BYTES, kp, SEED_BYTES);
    memcpy(out + PUBLIC_KEY_BYTES + SEED_BYTES, sg, PARAM_K_BYTES);
}

static void zero_coin_key(unsigned char *key, const unsigned char *p, const unsigned char *c)
{
    static uint64_t h[PARAM_L][VEC_N_SIZE_64], s[PARAM_L][VEC_N_SIZE_64];
    static uint64_t r[PARAM_L][VEC_N_SIZE_64], t[PARAM_L][VEC_N_SIZE_64];
    static uint64_t e[1][VEC_N_SIZE_64], tmp[2][VEC_N_SIZE_64], m[VEC_N_SIZE_64];
    static ciphertext_pke_t cp;
    uint8_t salt[SALT_BYTES], hek[SEED_BYTES], kt[SHARED_SECRET_BYTES + SEED_BYTES];
    int omega_e = PARAM_OMEGA_E;
    DRNG_ctx z;

    memset(&z, 0, sizeof z);
    memset(h, 0, sizeof h); memset(s, 0, sizeof s); memset(r, 0, sizeof r);
    memset(t, 0, sizeof t); memset(e, 0, sizeof e); memset(tmp, 0, sizeof tmp);
    memset(m, 0, sizeof m); memset(&cp, 0, sizeof cp);
    mito_ek_pke_from_string(h, s, p);
    /* same order as mito_pke_encrypt */
    vect_sample_fixed_weight(&z, r, &PARAM_OMEGA_R[0], PARAM_L);
    vect_sample_fixed_weight(&z, t, &PARAM_OMEGA_R[4 - PARAM_L], PARAM_L);
    vect_sample_fixed_weight(&z, e, &omega_e, 1);
    mito_c_kem_from_string(&cp, salt, c);
    for (int i = 0; i < PARAM_L; i++) {
        vect_mul_1(tmp[0], t[i], s[i]);
        vect_add(tmp[1], tmp[1], tmp[0], VEC_N_SIZE_64);
    }
    vect_add(tmp[1], tmp[1], e[0], VEC_N_SIZE_64);
    vect_truncate(tmp[1]);
    vect_add(tmp[1], cp.v, tmp[1], VEC_N1N2_SIZE_64);
    code_decode(m, tmp[1]);
    hash_h(hek, p);
    hash_g(kt, hek, (const uint8_t *)m, salt);
    memcpy(key, kt, SHARED_SECRET_BYTES);
}

/* encapsulate N_ENC times to pk without faults; count agreement of the owner
 * and of the two public-data attacker keys */
static void decaps_counts(int *own, int *a1, int *a2)
{
    static unsigned char s1[SHARED_SECRET_BYTES], s2[SHARED_SECRET_BYTES];
    *own = *a1 = *a2 = 0;
    for (int i = 0; i < N_ENC; i++) {
        rbg(20 + i);
        kem_enc(pk, PUBLIC_KEY_BYTES, ss, &L, ct, &L);
        kem_dec(sk, SECRET_KEY_BYTES, ct, CIPHERTEXT_BYTES, so, &L);
        kem_dec(ska, SECRET_KEY_BYTES, ct, CIPHERTEXT_BYTES, s1, &L);
        kem_dec(skz, SECRET_KEY_BYTES, ct, CIPHERTEXT_BYTES, s2, &L);
        *own += !memcmp(ss, so, SHARED_SECRET_BYTES);
        *a1 += !memcmp(ss, s1, SHARED_SECRET_BYTES);
        *a2 += !memcmp(ss, s2, SHARED_SECRET_BYTES);
    }
}

static void keygen_case(const char *label, size_t fsize)
{
    int rc, rc2, own, a1, a2, dkzero = 1;
    size_t at;

    rbg(1); rc = keygen(pk, sk, fsize); at = fail_at;
    rbg(2); rc2 = keygen(pk2, sk2, fsize);
    for (int i = 0; i < SEED_BYTES; i++) dkzero &= sk[PUBLIC_KEY_BYTES + i] == 0;
    zero_state_sk(ska, pk);
    memset(skz, 0, sizeof skz); memcpy(skz, pk, PUBLIC_KEY_BYTES);
    decaps_counts(&own, &a1, &a2);
    printf("%s: alloc=%zu size=%zu rc=%d,%d pk_fixed=%d seed_dk_zero=%d owner=%d/%d zero_state_key=%d/%d zero_seed_key=%d/%d\n",
           label, at, fsize, rc, rc2, !memcmp(pk, pk2, PUBLIC_KEY_BYTES), dkzero,
           own, N_ENC, a1, N_ENC, a2, N_ENC);
}

static void enc_case(const char *label, size_t fsize)
{
    int rc;
    size_t at;

    rbg(30);
    n_alloc = 0; fail_at = 0; fail_size = fsize;
    rc = kem_enc(pk, PUBLIC_KEY_BYTES, ss, &L, ct, &L);
    fail_size = 0; at = fail_at;
    kem_dec(sk, SECRET_KEY_BYTES, ct, CIPHERTEXT_BYTES, so, &L);
    zero_coin_key(sa, pk, ct);
    printf("%s: alloc=%zu size=%zu rc=%d receiver_agrees=%d zero_coin_key=%d\n",
           label, at, fsize, rc, !memcmp(ss, so, SHARED_SECRET_BYTES), !memcmp(ss, sa, SHARED_SECRET_BYTES));
}

int main(void)
{
    keygen_case("keygen control", 0);
    keygen_case("keygen-seed fault", 64);
    keygen_case("keygen-hash fault", SEED_BYTES + 2);
    rbg(1); keygen(pk, sk, 0);
    enc_case("enc control", 0);
    enc_case("enc-coins fault", 64);
    return 0;
}
