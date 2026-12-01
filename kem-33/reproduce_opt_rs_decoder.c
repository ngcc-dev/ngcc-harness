/* kem-33-7: optimized QUBE Reed-Solomon decoding overruns its stack arrays.
 *
 * Built against one Optimized_Implementation parameter directory:
 *   pos       decode each single-symbol error and count the positions that fail
 *   rs E T    T round trips with E random symbol errors; prints the successes
 *   kem N S   (with -DWITH_KEM) one key pair from seed S and N honest
 *             encapsulation/decapsulation round trips; prints the key mismatches */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "parameters.h"
#include "reed_solomon.h"
#ifdef WITH_KEM
#include "api.h"
#include "symmetric.h"
#endif

static uint64_t st = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return st; }

static int round_trip(int e, int fixed_pos, uint8_t val)
{
    uint64_t msg[64] = {0}, cdw[64] = {0}, out[64] = {0};
    uint8_t *mb = (uint8_t *)msg, *cb = (uint8_t *)cdw;
    int pos[256] = {0};
    for (int i = 0; i < PARAM_K; i++) mb[i] = (uint8_t)rnd();
    reed_solomon_encode(cdw, msg);
    if (fixed_pos >= 0) {
        cb[fixed_pos] ^= val;
    } else {
        for (int i = 0; i < e; i++) {          /* e distinct positions, nonzero values */
            int p, dup;
            do { p = (int)(rnd() % PARAM_N1); dup = 0; for (int j = 0; j < i; j++) dup |= pos[j] == p; } while (dup);
            pos[i] = p;
            uint8_t v; do { v = (uint8_t)rnd(); } while (!v);
            cb[p] ^= v;
        }
    }
    reed_solomon_decode(out, cdw);
    return !memcmp(out, msg, PARAM_K);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "pos")) {
        int bad = 0;
        for (int p = 0; p < PARAM_N1; p++) bad += !round_trip(1, p, 0x53);
        printf("n1=%d k=%d delta=%d sigma_len=%d single_error_failing_positions=%d/%d\n",
               PARAM_N1, PARAM_K, PARAM_DELTA, 1 << PARAM_FFT, bad, PARAM_N1);
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "rs")) {
        int e = argc > 2 ? atoi(argv[2]) : 0, trials = argc > 3 ? atoi(argv[3]) : 100, ok = 0;
        st ^= (uint64_t)(e + 1) * 0x2545F4914F6CDD1Dull;
        for (int t = 0; t < trials; t++) ok += round_trip(e, -1, 0);
        printf("errors=%d decoded=%d/%d\n", e, ok, trials);
        return 0;
    }
#ifdef WITH_KEM
    if (argc >= 2 && !strcmp(argv[1], "kem")) {
        static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], ct[CRYPTO_CIPHERTEXTBYTES];
        uint8_t ss1[CRYPTO_BYTES], ss2[CRYPTO_BYTES], seed[48];
        long n = argc > 2 ? atol(argv[2]) : 1000, fail = 0;
        unsigned s = argc > 3 ? (unsigned)atoi(argv[3]) : 1;
        for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(s * 131 + i * 7 + (s >> 3));
        prng_init(seed, NULL, 48, 0);       /* the API never seeds this PRNG itself (kem-33-3) */
        crypto_kem_keypair(pk, sk);
        for (long i = 0; i < n; i++) {
            crypto_kem_enc(ct, ss1, pk);
            crypto_kem_dec(ss2, ct, sk);
            fail += memcmp(ss1, ss2, CRYPTO_BYTES) != 0;
        }
        printf("seed=%u trials=%ld failures=%ld\n", s, n, fail);
        return 0;
    }
#endif
    return 2;
}
