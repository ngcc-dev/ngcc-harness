/* TriQ-KEX: failed allocation during static key generation (driver for
 * reproduce_keygen_alloc_failure.sh). Link with
 *   -Wl,--wrap=malloc -Wl,--wrap=crypto_kem_keypair
 * No source is changed. Inside kex_init_a's call to crypto_kem_keypair() (A only;
 * B's key is generated normally) the N-th malloc returns NULL (FAILN=0: none,
 * the control). In crypto_kem_keypair
 * the first allocation is reached from prng_get_bytes(seed_kem) (kem.c:46).
 * The driver reports the size of the failed request, the kex_init_a return
 * value, whether two key generations from different DRBG seeds give the same
 * key, whether that key is KeyGen(seed_kem = 0) computed here from public
 * inputs, and whether an attacker holding only KeyGen(0)'s decapsulation key
 * completes a session as A with an honest B (B's key == attacker's key). */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "api.h"
#include "parameters.h"
#include "drng.h"
#include "symmetric.h"
#include "triq_pke.h"

DRNG_ctx drng_algorithm;
void *__real_malloc(size_t);
int __real_crypto_kem_keypair(uint8_t *, uint8_t *);
static int inject, armed, count, failn = FAILN;
static size_t failed_size;

void *__wrap_malloc(size_t n)
{
    if (armed && ++count == failn) { failed_size = n; return NULL; }
    return __real_malloc(n);
}

int __wrap_crypto_kem_keypair(uint8_t *ek, uint8_t *dk)
{
    armed = inject; count = 0;
    int r = __real_crypto_kem_keypair(ek, dk);
    armed = 0;
    return r;
}

#define PK CRYPTO_PUBLICKEYBYTES
#define KSK CRYPTO_SECRETKEYBYTES
static uint8_t zpk[PK], zsk[KSK];

static void keygen0(void) /* TriQ.KEM.KeyGen with seed_kem = 0 (kem.c:49-61) */
{
    uint8_t seed_kem[SEED_BYTES] = {0}, seed_pke[SEED_BYTES], sigma[PARAM_SECURITY_BYTES], dk[SEED_BYTES];
    triq_xof_ctx x;
    xof_init(&x, seed_kem, SEED_BYTES);
    xof_get_bytes(&x, seed_pke, SEED_BYTES);
    xof_get_bytes(&x, sigma, PARAM_SECURITY_BYTES);
    triq_pke_keygen(zpk, dk, seed_pke);
    memcpy(zsk, zpk, PUBLIC_KEY_BYTES);
    memcpy(zsk + PUBLIC_KEY_BYTES, dk, SEED_BYTES);
    memcpy(zsk + PUBLIC_KEY_BYTES + SEED_BYTES, sigma, PARAM_SECURITY_BYTES);
    memcpy(zsk + PUBLIC_KEY_BYTES + SEED_BYTES + PARAM_SECURITY_BYTES, seed_kem, SEED_BYTES);
}

int main(void)
{
    const unsigned long long skl = kex_get_sk_len_bytes();
    uint8_t *pkA[2] = {malloc(PK), malloc(PK)}, *skA[2] = {malloc(skl), malloc(skl)}, *pkB = malloc(PK),
            *skB = malloc(skl), *skE = malloc(skl), *sta = malloc(kex_get_sta_len_bytes()),
            *stb = malloc(kex_get_stb_len_bytes()), *m1 = malloc(kex_get_total_msg_len_bytes()),
            *m2 = malloc(kex_get_total_msg_len_bytes()), ssB[CRYPTO_BYTES], ssE[CRYPTO_BYTES], seed[48];
    unsigned long long a, b, c, l1, l2, l3, l4, l5;
    int rc[2];
    size_t fs[2] = {0, 0};

    keygen0();
    for (int i = 0; i < 2; i++) {
        for (int j = 0; j < 48; j++) seed[j] = (uint8_t)(17 * i + 5 * j + 3);
        init_random_number(&drng_algorithm, seed, 48);
        failed_size = 0; inject = 1;
        rc[i] = kex_init_a(pkA[i], &a, skA[i], &b, sta, &c);
        inject = 0;
        fs[i] = failed_size;
    }
    init_random_number(&drng_algorithm, (const uint8_t *)"responder B seed for this check!!!!!!!!!!!!!!!!", 48);
    if (kex_init_b(pkB, &a, skB, &b, stb, &c) != 0) { puts("init_b failed"); return 2; }
    /* attacker: KeyGen(0) decapsulation key; its own PRF keys sigma, sigma' */
    memcpy(skE, zsk, KSK); memset(skE + KSK, 0x5a, skl - KSK);
    int r1 = kex_generate_pass1_msg_a(skE, skl, pkB, PK, sta, &l1, m1, &l2);
    int r2 = kex_generate_pass2_msg_b(skB, skl, pkA[0], PK, m1, l2, stb, &l3, m2, &l4); /* B thinks peer = A */
    int r3 = kex_derive_ss_b(skB, skl, pkA[0], PK, m1, l2, stb, l3, ssB, &l5);
    int r4 = kex_derive_ss_a(skE, skl, pkB, PK, m2, l4, sta, l1, ssE, &l5);
    int distinct = memcmp(pkA[0], pkB, PK) != 0;
    int same = !memcmp(pkA[0], pkA[1], PK), z = !memcmp(pkA[0], zpk, PK),
        zs = !memcmp(skA[0], zsk, KSK) && !memcmp(skA[1], zsk, KSK), imp = !memcmp(ssB, ssE, CRYPTO_BYTES);
    printf("fail=%d failed_sizes=%zu,%zu init_a=%d,%d pk_seed1==pk_seed2:%d pk==KeyGen0.pk:%d sk_kem==KeyGen0.sk:%d "
           "pkA!=pkB:%d attacker_as_A_key==B_key:%d (rc %d,%d,%d,%d)\n",
           failn, fs[0], fs[1], rc[0], rc[1], same, z, zs, distinct, imp, r1, r2, r3, r4);
    return 0;
}
