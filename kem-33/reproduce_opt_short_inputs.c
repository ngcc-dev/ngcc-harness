/* kem-33-12: the optimized kem_enc and kem_dec (src/common/kem_qube.c:53-72)
 * never compare pk_len_bytes, sk_len_bytes or ct_len_bytes and read each
 * input at its fixed size; the reference wrapper returns -2 first. The tested
 * input is copied into a heap buffer of exactly the declared length.
 * usage: ./t {full|pk|sk|ct}
 *   full: every input at its advertised length (control)
 *   pk:   kem_enc with pk_len_bytes = PK - 1
 *   sk:   kem_dec with sk_len_bytes = SK - 1
 *   ct:   kem_dec with ct_len_bytes = CT - 1
 *   pkoob: (optimized build) kem_enc with pk_len_bytes = PK - 1 in a PK-byte
 *         buffer whose last byte stands for the memory after the caller's
 *         buffer (16 sessions, a different hidden byte each); the key owner,
 *         who supplied the short key, decrypts the ciphertext with its
 *         secret key and re-encrypts under the public key completed with each
 *         of the 256 byte values (kem.c:140-155 with its own m', SM3(pk_b)
 *         and the salt from the ciphertext), and reports which values match
 * With -DOPT_PRNG the optimized SHAKE PRNG is seeded through prng_init, which
 * the optimized API never calls (the documented precondition). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "kem_qube.h"
#include "drng.h"
#ifdef OPT_PRNG
#include "symmetric.h"
#include "parameters.h"
#include "parsing.h"
#include "qube.h"
#include "auxfunc.h"
#include "api.h"

/* The key owner re-encrypts m' under pk completed with byte b, as kem.c:140-155 does. */
static int owner_match(const unsigned char *pk, const unsigned char *ct, const uint64_t *m, unsigned char b)
{
    static unsigned char pkb[CRYPTO_PUBLICKEYBYTES], ctb[CRYPTO_CIPHERTEXTBYTES];
    uint8_t h[32], r[PARAM_SECURITY_BYTES + 32 + SALT_BYTES], kt[SHARED_SECRET_BYTES + SEED_BYTES];
    static ciphertext_kem_t c;
    memcpy(pkb, pk, CRYPTO_PUBLICKEYBYTES - 1);
    pkb[CRYPTO_PUBLICKEYBYTES - 1] = b;
    sm3hash(256, pkb, 8ULL * (CRYPTO_PUBLICKEYBYTES), h); /* the macro is unparenthesised */
    memcpy(r, m, PARAM_SECURITY_BYTES);
    memcpy(r + PARAM_SECURITY_BYTES, h, 32);
    memcpy(r + PARAM_SECURITY_BYTES + 32, ct + CRYPTO_CIPHERTEXTBYTES - SALT_BYTES, SALT_BYTES);
    pseudohash((SHARED_SECRET_BYTES + SEED_BYTES) * 8, r, 8 * sizeof r, kt);
    memset(&c, 0, sizeof c);
    qube_pke_encrypt(&c.c_pke, pkb, m, kt + SHARED_SECRET_BYTES);
    memcpy(c.salt, ct + CRYPTO_CIPHERTEXTBYTES - SALT_BYTES, SALT_BYTES);
    qube_c_kem_to_string(ctb, &c);
    return !memcmp(ctb, ct, CRYPTO_CIPHERTEXTBYTES);
}
#endif

DRNG_ctx drng_algorithm;

static unsigned char *dup(const unsigned char *x, unsigned long long n) { unsigned char *p = malloc(n); memcpy(p, x, n); return p; }

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "full";
    unsigned long long PK = kem_get_pk_len_bytes(), SK = kem_get_sk_len_bytes();
    unsigned long long SS = kem_get_ss_len_bytes(), CT = kem_get_ct_len_bytes(), a, b, c, d;
    unsigned char seed[64], *pk = malloc(PK), *sk = malloc(SK), *ct = malloc(CT), *k1 = calloc(1, SS), *k2 = calloc(1, SS);
    unsigned long long pd = PK - !strcmp(mode, "pk"), sd = SK - !strcmp(mode, "sk"), cd = CT - !strcmp(mode, "ct");
    int re, rd;

    for (int i = 0; i < 64; i++) seed[i] = (unsigned char)(3 * i + 1);
    init_random_number(&drng_algorithm, seed, 64);
#ifdef OPT_PRNG
    prng_init(seed, seed + 32, 32, 32);
#endif
    kem_keygen(pk, &a, sk, &b);
#ifdef OPT_PRNG
    if (!strcmp(mode, "pkoob")) {
        int found = 0, unique = 0, sessions = 16;
        unsigned char *buf = malloc(PK);
        static ciphertext_kem_t cp;
        static uint64_t m[(PARAM_SECURITY_BYTES + 7) / 8 + 4];
        memcpy(buf, pk, PK - 1);
        for (int t = 0; t < sessions; t++) {
            unsigned char hidden = (unsigned char)(37 * t + 101); /* the byte after the encapsulator's buffer */
            buf[PK - 1] = hidden;
            kem_enc(buf, PK - 1, k1, &c, ct, &d);
            memset(m, 0, sizeof m);
            qube_c_kem_from_string(&cp.c_pke, cp.salt, ct);
            qube_pke_decrypt(m, sk + CRYPTO_PUBLICKEYBYTES, &cp.c_pke);
            int n = 0, hit = 0;
            for (int v = 0; v < 256; v++)
                if (owner_match(pk, ct, m, (unsigned char)v)) { n++; hit |= (v == hidden); }
            found += hit; unique += (n == 1 && hit);
        }
        printf("pkoob: PK=%llu sessions=%d hidden_byte_matched=%d unique=%d\n", PK, sessions, found, unique);
        return 0;
    }
#endif
    re = kem_enc(dup(pk, pd), pd, k1, &c, ct, &d);
    rd = kem_dec(dup(sk, sd), sd, dup(ct, cd), cd, k2, &c);
    printf("%s: PK=%llu SK=%llu CT=%llu declared pk=%llu sk=%llu ct=%llu enc=%d dec=%d agree=%d\n",
           mode, PK, SK, CT, pd, sd, cd, re, rd, !memcmp(k1, k2, SS));
    return 0;
}
