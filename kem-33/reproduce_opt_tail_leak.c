/* kem-33-10: optimized QUBE-256/-384/-512 send the end of the message in clear.
 *
 * In qube-3/4/5 the concatenated code is longer than the ring (PARAM_N1N2 >
 * PARAM_N). The mask s1*r2_1 + s2*r2_2 + e is reduced mod X^PARAM_N - 1, so
 * v[PARAM_N .. PARAM_N1N2-1] is the codeword C.Encode(m) itself, and the
 * systematic Reed-Solomon encoder puts the message bytes in the last RS
 * symbols. Built against the unmodified sources and called through the
 * unmodified API (kem_keygen / kem_enc from kem_qube.c).
 *
 * The optimized API never seeds its SHAKE PRNG, so main() seeds it once with
 * getrandom() through prng_init, as tests/qube-test.c does. The true m is read
 * from a copy of the PRNG context taken before kem_enc (kem.c draws m first).
 *
 * Eavesdropper (ct only): nearest-codeword decoding of each of the last RS
 * symbols' duplicated RM(1,7) blocks, with a codebook from the public
 * reed_muller_encode. Checks per encapsulation:
 *   exposed    the symbols with a 128-bit copy wholly at or above PARAM_N all
 *              decode to the true last bytes of m;
 *   control    the next symbol (fully masked) decodes correctly only by chance;
 *   tail       every bit of v at or above PARAM_N equals C.Encode(m);
 *   k_from_m   ss = pseudohash(m || SM3(pk) || salt), so m is the only secret
 *              input of the key;
 *   reenc      re-encrypting the true m reproduces ct byte for byte, and m with
 *              bit 0 flipped does not: the test an exhaustive search over the
 *              unknown bits of m would use. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include "api.h"
#include "parameters.h"
#include "kem_qube.h"
#include "symmetric.h"
#include "qube.h"
#include "parsing.h"
#include "reed_muller.h"
#include "code.h"
#include "auxfunc.h"
#include "drng.h"

DRNG_ctx drng_algorithm;
extern shake256incctx shake256_prng_ctx;

static uint8_t book[256][16];

static int bit(const uint8_t *a, long i) { return (a[i >> 3] >> (i & 7)) & 1; }

static int rm_decode_sym(const uint8_t *v, int sym)
{
    int best = -1, bestd = 1 << 30;
    long base = (long)sym * PARAM_N2;
    for (int b = 0; b < 256; b++) {
        int d = 0;
        for (long j = 0; j < PARAM_N2; j++)
            d += bit(v, base + j) ^ bit(book[b], j & 127);
        if (d < bestd) { bestd = d; best = b; }
    }
    return best;
}

int main(int argc, char **argv)
{
    int trials = argc > 1 ? atoi(argv[1]) : 100;
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    static uint8_t ct[CRYPTO_CIPHERTEXTBYTES], ct2[CRYPTO_CIPHERTEXTBYTES], ss[CRYPTO_BYTES];
    static uint64_t msgv[VEC_N1_SIZE_64 + 4], em[VEC_N1N2_256_SIZE_64 + 4];
    static ciphertext_kem_t c;
    unsigned long long pkl, skl, ssl, ctl;
    long n = PARAM_N, l = PARAM_N1N2;
    int exposed = 0;
    long ok_exp = 0, ok_ctl = 0, ok_tail = 0, ok_k = 0, ok_re = 0, bad_re = 0;
    uint8_t seed[32];

    if (trials < 1 || getrandom(seed, sizeof seed, 0) != (ssize_t)sizeof seed) return 2;
    prng_init(seed, NULL, sizeof seed, 0);

    for (int b = 0; b < 256; b++) {
        memset(msgv, b, VEC_N1_SIZE_BYTES);
        reed_muller_encode(em, msgv);
        memcpy(book[b], em, 16);
    }
    for (int s = PARAM_N1 - 1; s >= 0; s--) {
        if ((long)(s + 1) * PARAM_N2 - 128 < n) break;  /* no whole copy above N */
        exposed++;
    }

    kem_keygen(pk, &pkl, sk, &skl);
    for (int t = 0; t < trials; t++) {
        uint8_t m[PARAM_SECURITY_BYTES], h[32], kt[CRYPTO_BYTES + SEED_BYTES];
        uint8_t in[PARAM_SECURITY_BYTES + 32 + SALT_BYTES];
        shake256incctx snap = shake256_prng_ctx;
        shake256_inc_squeeze(m, PARAM_SECURITY_BYTES, &snap);

        kem_enc(pk, pkl, ss, &ssl, ct, &ctl);
        const uint8_t *v = ct + VEC_N_SIZE_BYTES;
        const uint8_t *salt = ct + VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES;

        int all = 1;
        for (int i = 0; i < exposed; i++)
            all &= rm_decode_sym(v, PARAM_N1 - 1 - i) == m[PARAM_SECURITY_BYTES - 1 - i];
        ok_exp += all;
        ok_ctl += rm_decode_sym(v, PARAM_N1 - 1 - exposed) == m[PARAM_SECURITY_BYTES - 1 - exposed];

        memset(msgv, 0, sizeof msgv);
        memcpy(msgv, m, PARAM_SECURITY_BYTES);
        memset(em, 0, sizeof em);
        code_encode(em, msgv);
        long same = 0;
        for (long j = n; j < l; j++) same += bit(v, j) == bit((uint8_t *)em, j);
        ok_tail += l > n && same == l - n;

        sm3hash(256, pk, 8ULL * (CRYPTO_PUBLICKEYBYTES), h);
        memcpy(in + PARAM_SECURITY_BYTES, h, 32);
        memcpy(in + PARAM_SECURITY_BYTES + 32, salt, SALT_BYTES);
        for (int wrong = 0; wrong < 2; wrong++) {
            memset(msgv, 0, sizeof msgv);
            memcpy(msgv, m, PARAM_SECURITY_BYTES);
            ((uint8_t *)msgv)[0] ^= (uint8_t)wrong;
            memcpy(in, msgv, PARAM_SECURITY_BYTES);
            pseudohash((CRYPTO_BYTES + SEED_BYTES) * 8, in, 8ULL * sizeof in, kt);
            if (!wrong) ok_k += memcmp(kt, ss, CRYPTO_BYTES) == 0;
            memset(&c, 0, sizeof c);
            qube_pke_encrypt(&c.c_pke, pk, msgv, kt + CRYPTO_BYTES);
            memcpy(c.salt, salt, SALT_BYTES);
            qube_c_kem_to_string(ct2, &c);
            if (memcmp(ct2, ct, sizeof ct) == 0) { if (wrong) bad_re++; else ok_re++; }
        }
    }
    printf("r=%ld L=%ld tail=%ld m_bits=%d exposed_bits=%d trials=%d exposed_ok=%ld control_ok=%ld "
           "tail_exact=%ld k_from_m=%ld reenc_true=%ld reenc_flipped=%ld\n",
           n, l, l - n, 8 * PARAM_SECURITY_BYTES, 8 * exposed, trials, ok_exp, ok_ctl, ok_tail, ok_k, ok_re,
           bad_re);
    return 0;
}
