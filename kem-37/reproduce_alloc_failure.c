/* kem-37-8, TriQ-KEM: a failed allocation in key generation or encapsulation returns
 * success with a key anyone can compute (driver for reproduce_alloc_failure.sh).
 * Link with
 *   -Wl,--wrap=malloc -Wl,--wrap=crypto_kem_keypair -Wl,--wrap=crypto_kem_enc
 *   -Wl,--wrap=hash_i -Wl,--wrap=hash_g -Wl,--wrap=hash_j
 * No source is changed. The wrappers only mark which function is running; the
 * malloc wrapper returns NULL for the N-th allocation requested inside the
 * selected scope (none, keypair, hash_i, enc, hash_g, hash_j) and passes all
 * others.
 *
 * usage: driver <none|keypair|hash_i|enc|hash_g|hash_j> <N>
 *
 * Key-generation scopes: two kem_keygen calls from different DRBG seeds.
 * The driver reports whether they return 0, whether they give one public key,
 * whether that key pair equals
 *   KG0: KeyGen with seed_kem = 0 (kem.c:43-67), computed here, and
 *   KG1: the PKE key pair with keypair_seed = I(seed) replaced by 0
 *        (triq_pke.c:31-61), computed with hash_i pinned to zero output,
 * and whether an attacker holding only a secret key built from public data
 * (KG0's, or pk || 0^SEED_BYTES || 0 || 0) decapsulates an honest
 * encapsulation to the victim's pk to the sender's key.
 *
 * Encapsulation scopes: one kem_enc under an honest key pair. The driver
 * reports whether the sender's key equals G(H(pk), 0, salt) with the salt read
 * from the ciphertext, or the all-zero key, and whether the recipient's
 * decapsulation agrees with the sender.
 *
 * Decapsulation scope (hash_j, the rejection key): kem_dec of an honest
 * ciphertext with one bit flipped, unfaulted and faulted, and of the honest
 * ciphertext faulted; reports whether the faulted rejection key is all zero
 * and whether the honest decapsulation still agrees. */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "KEM_AlgorithmInstance.h"
#include "api.h"
#include "parameters.h"
#include "drng.h"
#include "symmetric.h"
#include "triq_pke.h"

DRNG_ctx drng_algorithm;

void *__real_malloc(size_t);
int __real_crypto_kem_keypair(uint8_t *, uint8_t *);
int __real_crypto_kem_enc(uint8_t *, uint8_t *, const uint8_t *);
void __real_hash_i(uint8_t *, const uint8_t *);
void __real_hash_g(uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *);
void __real_hash_j(uint8_t *, const uint8_t *, const uint8_t *, const ciphertext_kem_t *);

enum { S_NONE, S_KEYPAIR, S_HASH_I, S_ENC, S_HASH_G, S_HASH_J };
static int scope, failn, armed, in_scope, count, fired, zero_hash_i;
static int in_hash_i, in_hash_g, in_hash_j, allocs_hash_i, allocs_hash_g, allocs_hash_j;
static size_t failed_size;

void *__wrap_malloc(size_t n)
{
    if (in_hash_i) allocs_hash_i++;
    if (in_hash_g) allocs_hash_g++;
    if (in_hash_j) allocs_hash_j++;
    if (armed && in_scope && ++count == failn) { fired++; failed_size = n; return NULL; }
    return __real_malloc(n);
}

#define SCOPED(s, call) do { int on = armed && scope == (s); if (on) in_scope = 1; call; if (on) in_scope = 0; } while (0)

int __wrap_crypto_kem_keypair(uint8_t *ek, uint8_t *dk)
{
    int r;
    SCOPED(S_KEYPAIR, r = __real_crypto_kem_keypair(ek, dk));
    return r;
}

int __wrap_crypto_kem_enc(uint8_t *c, uint8_t *k, const uint8_t *ek)
{
    int r;
    SCOPED(S_ENC, r = __real_crypto_kem_enc(c, k, ek));
    return r;
}

void __wrap_hash_i(uint8_t *out, const uint8_t *seed)
{
    if (zero_hash_i) { memset(out, 0, 2 * SEED_BYTES); return; } /* KG1 reference only */
    in_hash_i = 1;
    SCOPED(S_HASH_I, __real_hash_i(out, seed));
    in_hash_i = 0;
}

void __wrap_hash_g(uint8_t *out, const uint8_t *h, const uint8_t *m, const uint8_t *salt)
{
    in_hash_g = 1;
    SCOPED(S_HASH_G, __real_hash_g(out, h, m, salt));
    in_hash_g = 0;
}

void __wrap_hash_j(uint8_t *out, const uint8_t *h, const uint8_t *sigma, const ciphertext_kem_t *c)
{
    in_hash_j = 1;
    SCOPED(S_HASH_J, __real_hash_j(out, h, sigma, c));
    in_hash_j = 0;
}

#define PK CRYPTO_PUBLICKEYBYTES
#define SK CRYPTO_SECRETKEYBYTES
#define CT CRYPTO_CIPHERTEXTBYTES
#define SS CRYPTO_BYTES
static uint8_t kg0_pk[PK], kg0_sk[SK], kg1_pk[PK], kg1_sk[SK];

static void reference_keys(void)
{
    /* KG0: kem.c:43-67 with seed_kem = 0 */
    uint8_t seed_kem[SEED_BYTES] = {0}, seed_pke[SEED_BYTES], sigma[PARAM_SECURITY_BYTES], dk[SEED_BYTES];
    triq_xof_ctx x;
    xof_init(&x, seed_kem, SEED_BYTES);
    xof_get_bytes(&x, seed_pke, SEED_BYTES);
    xof_get_bytes(&x, sigma, PARAM_SECURITY_BYTES);
    triq_pke_keygen(kg0_pk, dk, seed_pke);
    memcpy(kg0_sk, kg0_pk, PUBLIC_KEY_BYTES);
    memcpy(kg0_sk + PUBLIC_KEY_BYTES, dk, SEED_BYTES);
    memcpy(kg0_sk + PUBLIC_KEY_BYTES + SEED_BYTES, sigma, PARAM_SECURITY_BYTES);
    memcpy(kg0_sk + PUBLIC_KEY_BYTES + SEED_BYTES + PARAM_SECURITY_BYTES, seed_kem, SEED_BYTES);
    /* KG1: triq_pke_keygen with keypair_seed = 0; dk_pke = seed_dk = 0 */
    zero_hash_i = 1;
    triq_pke_keygen(kg1_pk, dk, seed_pke);
    zero_hash_i = 0;
    memset(kg1_sk, 0, SK);
    memcpy(kg1_sk, kg1_pk, PUBLIC_KEY_BYTES);
}

static void seed_drbg(int i)
{
    uint8_t s[48];
    for (int j = 0; j < 48; j++) s[j] = (uint8_t)(29 * i + 7 * j + 1);
    init_random_number(&drng_algorithm, s, sizeof s);
}

int main(int argc, char **argv)
{
    const char *m = argc > 1 ? argv[1] : "none";
    scope = !strcmp(m, "keypair") ? S_KEYPAIR : !strcmp(m, "hash_i") ? S_HASH_I
          : !strcmp(m, "enc") ? S_ENC : !strcmp(m, "hash_g") ? S_HASH_G : !strcmp(m, "hash_j") ? S_HASH_J : S_NONE;
    failn = argc > 2 ? atoi(argv[2]) : 1;
    static uint8_t pk[2][PK], sk[2][SK], ct[CT], ss[SS], ss2[SS], ssE[SS], kz[SS + SEED_BYTES];
    unsigned long long a, b, c, d;
    reference_keys();

    if (scope == S_ENC || scope == S_HASH_G) {
        seed_drbg(1);
        if (kem_keygen(pk[0], &a, sk[0], &b) != 0) { puts("keygen failed"); return 2; }
        seed_drbg(2);
        armed = 1; count = 0; allocs_hash_g = 0;
        int rc = kem_enc(pk[0], PK, ss, &c, ct, &d);
        armed = 0;
        int ag = allocs_hash_g;
        uint8_t hpk[SEED_BYTES], zero_m[64] = {0}, zero_k[SS] = {0};
        hash_h(hpk, pk[0]);
        hash_g(kz, hpk, zero_m, ct + CT - SALT_BYTES); /* salt is the last field of ct */
        int dr = kem_dec(sk[0], SK, ct, CT, ss2, &a);
        printf("scope=%s n=%d fired=%d failed_size=%zu hash_g_allocs=%d enc_rc=%d "
               "key==G(H(pk),0,salt):%d key==0:%d recipient_agrees:%d dec_rc=%d\n",
               m, failn, fired, failed_size, ag, rc, !memcmp(ss, kz, SS), !memcmp(ss, zero_k, SS),
               !memcmp(ss, ss2, SS), dr);
        return 0;
    }

    if (scope == S_HASH_J) {
        static uint8_t ct2[CT], kr[SS], kf[SS], kh[SS], zero_k[SS];
        seed_drbg(1);
        if (kem_keygen(pk[0], &a, sk[0], &b) != 0) { puts("keygen failed"); return 2; }
        seed_drbg(2);
        if (kem_enc(pk[0], PK, ss, &c, ct, &d) != 0) { puts("enc failed"); return 2; }
        memcpy(ct2, ct, CT);
        ct2[0] ^= 1;                                  /* invalid ciphertext */
        kem_dec(sk[0], SK, ct2, CT, kr, &a);          /* unfaulted rejection key */
        armed = 1; count = 0; allocs_hash_j = 0;
        int rc = kem_dec(sk[0], SK, ct2, CT, kf, &a);
        armed = 0;
        int aj = allocs_hash_j, f1 = fired;
        armed = 1; count = 0;
        int rh = kem_dec(sk[0], SK, ct, CT, kh, &a);  /* honest ciphertext, faulted */
        armed = 0;
        printf("scope=%s n=%d fired=%d,%d failed_size=%zu hash_j_allocs=%d dec_rc=%d,%d rejection_key_unfaulted==0:%d "
               "rejection_key==0:%d honest_agrees:%d\n", m, failn, f1, fired - f1, failed_size, aj, rc, rh,
               !memcmp(kr, zero_k, SS), !memcmp(kf, zero_k, SS), !memcmp(kh, ss, SS));
        return 0;
    }

    int rc[2];
    size_t fs[2];
    int ahi = 0;
    for (int i = 0; i < 2; i++) {
        seed_drbg(10 + i);
        failed_size = 0; allocs_hash_i = 0;
        armed = 1; count = 0;
        rc[i] = kem_keygen(pk[i], &a, sk[i], &b);
        armed = 0;
        fs[i] = failed_size;
        if (i == 0) ahi = allocs_hash_i;
    }
    int same = !memcmp(pk[0], pk[1], PK);
    int is0 = !memcmp(pk[0], kg0_pk, PK) && !memcmp(sk[0], kg0_sk, SK);
    int is1 = !memcmp(pk[0], kg1_pk, PK) && !memcmp(sk[0] + PUBLIC_KEY_BYTES, kg1_sk + PUBLIC_KEY_BYTES, SEED_BYTES);
    /* an honest sender encapsulates to the victim's public key */
    seed_drbg(3);
    if (kem_enc(pk[0], PK, ss, &c, ct, &d) != 0) { puts("enc failed"); return 2; }
    kem_dec(sk[0], SK, ct, CT, ss2, &a);
    int owner = !memcmp(ss, ss2, SS);
    kem_dec(kg0_sk, SK, ct, CT, ssE, &a);
    int atk0 = !memcmp(ss, ssE, SS);
    kem_dec(kg1_sk, SK, ct, CT, ssE, &a);
    int atk1 = !memcmp(ss, ssE, SS);
    printf("scope=%s n=%d fired=%d failed_sizes=%zu,%zu hash_i_allocs=%d keygen_rc=%d,%d same_pk:%d "
           "==KG0(seed_kem=0):%d ==KG1(keypair_seed=0):%d owner_agrees:%d attacker_KG0_key==sender:%d "
           "attacker_KG1_key==sender:%d\n",
           m, failn, fired, fs[0], fs[1], ahi, rc[0], rc[1], same, is0, is1, owner, atk0, atk1);
    return 0;
}
