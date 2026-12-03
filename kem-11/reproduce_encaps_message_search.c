/* COMPASS-KEM: the 32-byte message of a captured ciphertext, hence its key,
 * is found by re-encryption with crypto_kem_enc_derand alone.
 * Usage: reproduce_encaps_message_search [T]  (low T bits of m unknown, the other 256-T given). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include "params.h"
#include "kem.h"
#include "drng.h"

DRNG_ctx drng_algorithm;   /* referenced by kem.c's randomized wrappers; unused */

static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
static uint8_t ct[CRYPTO_CIPHERTEXTBYTES], ct2[CRYPTO_CIPHERTEXTBYTES];

int main(int argc, char **argv)
{
    unsigned t = argc > 1 ? (unsigned)atoi(argv[1]) : 12;
    uint8_t coins[2 * COMPASS_KEM_SYMBYTES], m[COMPASS_KEM_INDCPA_MSGBYTES], g[COMPASS_KEM_INDCPA_MSGBYTES];
    uint8_t ss[CRYPTO_BYTES], ss2[CRYPTO_BYTES];
    uint32_t x = 0x2468ace1u;
    if (t > 24) return 2;
    for (size_t i = 0; i < sizeof coins; i++) { x = x * 1664525u + 1013904223u; coins[i] = x >> 24; }
    for (size_t i = 0; i < sizeof m; i++) { x = x * 1664525u + 1013904223u; m[i] = x >> 24; }

    crypto_kem_keypair_derand(pk, sk, coins);
    crypto_kem_enc_derand(ct, ss, pk, m);
    crypto_kem_dec(ss2, ct, sk);
    int dec_ok = memcmp(ss, ss2, sizeof ss) == 0;
    crypto_kem_enc_derand(ct2, ss2, pk, m);
    int determ = memcmp(ct, ct2, sizeof ct) == 0 && memcmp(ss, ss2, sizeof ss) == 0;
    int wrong = 0;     /* the 256 one-bit-wrong messages give other ciphertexts */
    for (int b = 0; b < 8 * COMPASS_KEM_INDCPA_MSGBYTES; b++) {
        memcpy(g, m, sizeof g); g[b / 8] ^= 1 << (b % 8);
        crypto_kem_enc_derand(ct2, ss2, pk, g);
        wrong += memcmp(ct, ct2, sizeof ct) == 0;
    }

    struct timespec a, e;
    unsigned long trials = 0; int found = 0, key_ok = 0;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (uint32_t v = 0; v < (1u << t); v++) {
        memcpy(g, m, sizeof g);
        for (unsigned i = 0; i < t; i++) {
            uint8_t mk = 1u << (i % 8);
            if ((v >> i) & 1) g[31 - i / 8] |= mk; else g[31 - i / 8] &= (uint8_t)~mk;
        }
        trials++;
        crypto_kem_enc_derand(ct2, ss2, pk, g);
        if (memcmp(ct2, ct, sizeof ct) == 0) {
            found = 1; key_ok = memcmp(ss2, ss, sizeof ss) == 0 && memcmp(g, m, sizeof m) == 0; break;
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &e);
    double ms = 1e3 * ((e.tv_sec - a.tv_sec) + 1e-9 * (e.tv_nsec - a.tv_nsec)) / (double)trials;
    printf("level=%d n=%d k=%d msg_bits=%d ss_bits=%d ct=%d dec_ok=%d deterministic=%d onebit_wrong_same_ct=%d "
           "unknown_bits=%u trials=%lu found=%d key_ok=%d ms_per_trial=%.3f\n",
           SECURITY_LEVEL, COMPASS_KEM_N, COMPASS_KEM_K, 8 * COMPASS_KEM_INDCPA_MSGBYTES, 8 * CRYPTO_BYTES,
           CRYPTO_CIPHERTEXTBYTES, dec_ok, determ, wrong, t, trials, found, key_ok, ms);
    return !(dec_ok && determ && wrong == 0 && found && key_ok);
}
