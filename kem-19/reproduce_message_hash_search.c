/* Lore: a guess h of H(m) is tested on (pk, c) alone; the right guess gives K.
 * Built against one unmodified Lore reference tree (-DLORE_LEVEL=3|4),
 * SHAKE (default) or SM3 (-DUSE_SM3). Usage: reproduce_message_hash_search [T]  (search the low T
 * bits of H(m), the other 256-T bits given). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include "params.h"
#include "kem.h"
#include "indcpa.h"
#ifdef USE_SM3
#include "sm3.h"
static void H(uint8_t *o, const uint8_t *in, size_t n) { sm3(o, in, n); }
static void G(uint8_t *o, const uint8_t *in, size_t n) { sm3_kdf(o, 2 * LORE_SYMBYTES, in, n); }
static void KDF(uint8_t *o, const uint8_t *in, size_t n) { sm3_kdf(o, LORE_SYMBYTES, in, n); }
#else
#include "fips202.h"
static void H(uint8_t *o, const uint8_t *in, size_t n) { sha3_256(o, in, n); }
static void G(uint8_t *o, const uint8_t *in, size_t n) { shake256(o, 2 * LORE_SYMBYTES, in, n); }
static void KDF(uint8_t *o, const uint8_t *in, size_t n) { shake256(o, LORE_SYMBYTES, in, n); }
#endif
#ifdef LORE_USE_API_PKC_DRNG
#include "drng.h"
DRNG_ctx drng_algorithm;
#endif

#define UMAIN (LORE_K * LORE_N)   /* first bytes of c: packed C_u (q part) */

static uint8_t pk[LORE_PUBLICKEYBYTES], sk[LORE_KEM_SECRETKEYBYTES];
static uint8_t c[LORE_CIPHERTEXTBYTES], c1[LORE_CIPHERTEXTBYTES], c2[LORE_CIPHERTEXTBYTES];
static uint8_t hpk[LORE_SYMBYTES], hc[LORE_SYMBYTES];

/* test of one guess h: uses pk, c, H(pk), H(c) and h only */
static int test(const uint8_t *h, uint8_t *key)
{
    uint8_t buf[2 * LORE_SYMBYTES], kr[2 * LORE_SYMBYTES], zero[LORE_MSG_BYTES] = {0};
    memcpy(buf, h, LORE_SYMBYTES);
    memcpy(buf + LORE_SYMBYTES, hpk, LORE_SYMBYTES);
    G(kr, buf, sizeof buf);
    memset(c2, 0, sizeof c2);
    indcpa_enc(c2, zero, pk, kr + LORE_SYMBYTES);     /* any message: C_u ignores it */
    if (memcmp(c2, c, UMAIN) != 0) return 0;
    memcpy(buf, kr, LORE_SYMBYTES);
    memcpy(buf + LORE_SYMBYTES, hc, LORE_SYMBYTES);
    KDF(key, buf, sizeof buf);
    return 1;
}

int main(int argc, char **argv)
{
    unsigned t = argc > 1 ? (unsigned)atoi(argv[1]) : 12;
    uint8_t coins[2 * LORE_SYMBYTES], m[LORE_MSG_BYTES], m2[LORE_MSG_BYTES];
    uint8_t ss[LORE_SSBYTES], ss2[LORE_SSBYTES], key[LORE_SYMBYTES], hm[LORE_SYMBYTES], g[LORE_SYMBYTES];
    uint8_t kr[2 * LORE_SYMBYTES], buf[2 * LORE_SYMBYTES];
    uint32_t x = 0x13579bdfu;
    if (t > 24) return 2;
    for (size_t i = 0; i < sizeof coins; i++) { x = x * 1664525u + 1013904223u; coins[i] = x >> 24; }
    for (size_t i = 0; i < sizeof m; i++) { x = x * 1664525u + 1013904223u; m[i] = x >> 24; }
    for (size_t i = 0; i < sizeof m2; i++) { x = x * 1664525u + 1013904223u; m2[i] = x >> 24; }

    crypto_kem_keypair_derand(pk, sk, coins);
    crypto_kem_enc_derand(c, ss, pk, m);
    crypto_kem_dec(ss2, c, sk);
    int dec_ok = memcmp(ss, ss2, sizeof ss) == 0;
    H(hpk, pk, sizeof pk);
    H(hc, c, sizeof c);
    H(hm, m, sizeof m);

    /* C_u depends on pk and r only: same r, another message */
    memcpy(buf, hm, LORE_SYMBYTES); memcpy(buf + LORE_SYMBYTES, hpk, LORE_SYMBYTES);
    G(kr, buf, sizeof buf);
    memset(c1, 0, sizeof c1); indcpa_enc(c1, m, pk, kr + LORE_SYMBYTES);
    int same_ct = memcmp(c1, c, sizeof c) == 0;
    memset(c2, 0, sizeof c2); indcpa_enc(c2, m2, pk, kr + LORE_SYMBYTES);
    size_t pre = 0; while (pre < sizeof c && c2[pre] == c[pre]) pre++;

    /* right guess and the 256 one-bit-wrong guesses */
    int right = test(hm, key) && memcmp(key, ss, sizeof ss) == 0;
    int wrong = 0;
    for (int b = 0; b < 8 * LORE_SYMBYTES; b++) {
        memcpy(g, hm, sizeof g); g[b / 8] ^= 1 << (b % 8);
        wrong += test(g, key);
    }

    /* reduced search: low t bits of H(m) unknown */
    struct timespec a, e;
    unsigned long trials = 0; int found = 0, found_ok = 0;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (uint32_t v = 0; v < (1u << t); v++) {
        memcpy(g, hm, sizeof g);
        for (unsigned i = 0; i < t; i++) {
            uint8_t mk = 1u << (i % 8);
            if ((v >> i) & 1) g[31 - i / 8] |= mk; else g[31 - i / 8] &= (uint8_t)~mk;
        }
        trials++;
        if (test(g, key)) { found = 1; found_ok = memcmp(key, ss, sizeof ss) == 0 && memcmp(g, hm, sizeof g) == 0; break; }
    }
    clock_gettime(CLOCK_MONOTONIC, &e);
    double ms = 1e3 * ((e.tv_sec - a.tv_sec) + 1e-9 * (e.tv_nsec - a.tv_nsec)) / (double)trials;
    printf("level=%d kappa=%d msg_bits=%d hm_bits=%d r_bits=%d ss_bits=%d ct=%d umain=%d dec_ok=%d same_r_same_ct=%d "
           "same_r_other_msg_common_prefix=%zu right_guess_gives_K=%d onebit_wrong_matches=%d unknown_bits=%u trials=%lu "
           "found=%d key_ok=%d ms_per_trial=%.3f\n",
           LORE_LEVEL, LORE_KAPPA, 8 * LORE_MSG_BYTES, 8 * LORE_SYMBYTES, 8 * LORE_SYMBYTES, 8 * LORE_SSBYTES,
           LORE_CIPHERTEXTBYTES, UMAIN, dec_ok, same_ct, pre, right, wrong, t, trials, found, found_ok, ms);
    return !(dec_ok && same_ct && pre >= UMAIN && right && wrong == 0 && found && found_ok);
}
