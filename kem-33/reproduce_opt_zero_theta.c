/* kem-33-8: optimized QUBE encapsulation ignores a failure of pseudohash.
 *
 * crypto_kem_enc (src/common/kem.c) zero-initialises K_theta, fills its first
 * 64 bytes with the SHA3-512 hash_g, then overwrites the whole buffer with the
 * contest's pseudohash and ignores its status. At QUBE-384 and -512,
 * SHARED_SECRET_BYTES is 64 and SEED_BYTES 32, so if pseudohash fails the
 * encryption seed theta = K_theta[64..95] stays zero.
 *
 * Linked with -Wl,--wrap=malloc. When armed, the wrapper fails the first
 * allocation of the size pseudohash requests for its 1-block input
 * (PARAM_SECURITY_BYTES + 32 + SALT_BYTES + 2 bytes) and records its position.
 * The attacker uses only pk and ct: it encrypts the zero message with theta = 0,
 * checks that u matches, XORs the two v components to obtain the codeword of
 * m, decodes it, and computes hash_g(hash_h(pk), m, salt). The control is an
 * unfaulted encapsulation, for which the same computation fails. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "code.h"
#include "parameters.h"
#include "parsing.h"
#include "qube.h"
#include "symmetric.h"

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

static int attacker(uint8_t *k_att, const uint8_t *pk, const uint8_t *ct)
{
    static ciphertext_pke_t c, c0;
    uint8_t salt[SALT_BYTES], theta[SEED_BYTES] = {0}, h[SEED_BYTES], kt[64];
    uint64_t m0[VEC_N1N2_256_SIZE_64] = {0}, cw[VEC_N1N2_256_SIZE_64], m[VEC_N1N2_256_SIZE_64] = {0};
    qube_c_kem_from_string(&c, salt, ct);
    qube_pke_encrypt(&c0, pk, m0, theta);
    if (memcmp(c.u, c0.u, sizeof c.u))
        return 0;                       /* theta was not zero */
    for (size_t i = 0; i < VEC_N1N2_256_SIZE_64; i++) cw[i] = c.v[i] ^ c0.v[i];
    code_decode(m, cw);
    hash_h(h, pk);
    hash_g(kt, h, (const uint8_t *)m, salt);
    memcpy(k_att, kt, CRYPTO_BYTES);
    return 1;
}

int main(void)
{
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], ct[CRYPTO_CIPHERTEXTBYTES];
    uint8_t ss[CRYPTO_BYTES], ss_dec[CRYPTO_BYTES], ss_att[CRYPTO_BYTES], seed[48];
    int rc, u_zero;

    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(3 * i + 1);
    prng_init(seed, NULL, 48, 0);       /* the API never seeds this PRNG itself (kem-33-3) */
    crypto_kem_keypair(pk, sk);

    rc = crypto_kem_enc(ct, ss, pk);
    crypto_kem_dec(ss_dec, ct, sk);
    u_zero = attacker(ss_att, pk, ct);
    printf("control: rc=%d theta_zero=%d attacker_matches=%d dec_agrees=%d\n", rc, u_zero,
           u_zero && !memcmp(ss, ss_att, CRYPTO_BYTES), !memcmp(ss, ss_dec, CRYPTO_BYTES));

    n_alloc = 0;
    fail_at = 0;
    fail_size = PARAM_SECURITY_BYTES + 32 + SALT_BYTES + 2;
    rc = crypto_kem_enc(ct, ss, pk);
    fail_size = 0;
    crypto_kem_dec(ss_dec, ct, sk);
    u_zero = attacker(ss_att, pk, ct);
    printf("faulted: alloc=%zu/%zu size=%d rc=%d theta_zero=%d attacker_matches=%d dec_agrees=%d\n",
           fail_at, n_alloc, (int)(PARAM_SECURITY_BYTES + 32 + SALT_BYTES + 2), rc, u_zero,
           u_zero && !memcmp(ss, ss_att, CRYPTO_BYTES), !memcmp(ss, ss_dec, CRYPTO_BYTES));
    return 0;
}
