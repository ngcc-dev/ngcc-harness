/*
 * kem-12-6: CTL-3329-2048 file-static kg_cw_max_v1_abs latch via public API.
 * Uses only public ctl.h and KEM_AlgorithmInstance.h interfaces.
 *
 * Modes:
 *   (no args)   - verify honest keygen/enc/dec (long and short), poison via
 *                 public kem_dec with a malformed TAG_PRIVKEY_SHORT blob
 *                 (tag 0x7B + random seed + random F), then verify valid short
 *                 private keys permanently fail while long keys still succeed.
 *   hang        - same, then call kem_keygen (expected to spin indefinitely).
 *   control_kg  - fresh-process control: run two back-to-back kem_keygen calls
 *                 without poisoning to confirm normal completion.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ctl.h"
#include "KEM_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static void init_seed(void)
{
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) {
        seed[i] = (unsigned char)(0x33 + i);
    }
    init_random_number(&drng_algorithm, seed, 48);
}

int main(int argc, char **argv)
{
    init_seed();

    unsigned long long pkl = kem_get_pk_len_bytes();
    unsigned long long skl = kem_get_sk_len_bytes();
    unsigned long long ctl = kem_get_ct_len_bytes();
    unsigned long long ssl = kem_get_ss_len_bytes();

    uint8_t *pk = calloc(1, (size_t)pkl);
    uint8_t *sk = calloc(1, (size_t)skl);
    uint8_t *ct = calloc(1, (size_t)ctl);
    uint8_t *ss1 = calloc(1, (size_t)ssl);
    uint8_t *ss2 = calloc(1, (size_t)ssl);
    uint8_t *tmp_dec = calloc(1, CTL_3329_2048_TMP_DECODE_PRIV);
    if (!pk || !sk || !ct || !ss1 || !ss2 || !tmp_dec) {
        return 2;
    }

    if (argc > 1 && strcmp(argv[1], "control_kg") == 0) {
        int r0 = kem_keygen(pk, &pkl, sk, &skl);
        int r1 = kem_keygen(pk, &pkl, sk, &skl);
        printf("CONTROL_KG: kg0=%d kg1=%d\n", r0, r1);
        return (r0 == 0 && r1 == 0) ? 0 : 1;
    }

    int rc_kg0 = kem_keygen(pk, &pkl, sk, &skl);
    int rc_enc0 = kem_enc(pk, pkl, ss1, &ssl, ct, &ctl);
    int rc_dec_long0 = kem_dec(sk, skl, ct, ctl, ss2, &ssl);
    int ss_long_ok0 = (rc_dec_long0 == 0 && memcmp(ss1, ss2, (size_t)ssl) == 0);

    ctl_3329_2048_private_key sk_s, sk_out;
    size_t d_long = ctl_3329_2048_decode_private_key(
        &sk_s, sk, (size_t)skl, tmp_dec, CTL_3329_2048_TMP_DECODE_PRIV);
    size_t slen = ctl_3329_2048_encode_private_key(NULL, 0, &sk_s, 1);
    uint8_t *good_short = calloc(1, slen);
    if (!good_short) {
        return 2;
    }
    size_t wlen = ctl_3329_2048_encode_private_key(good_short, slen, &sk_s, 1);

    memset(ss2, 0, (size_t)ssl);
    int rc_dec_short0 = kem_dec(good_short, wlen, ct, ctl, ss2, &ssl);
    int ss_short_ok0 = (rc_dec_short0 == 0 && memcmp(ss1, ss2, (size_t)ssl) == 0);
    size_t d_short0 = ctl_3329_2048_decode_private_key(
        &sk_out, good_short, wlen, tmp_dec, CTL_3329_2048_TMP_DECODE_PRIV);

    printf("BEFORE: kg=%d enc=%d dec_long=%d ss_long_ok=%d dec_short=%d ss_short_ok=%d d_short=%zu short_len=%zu d_long=%zu\n",
           rc_kg0, rc_enc0, rc_dec_long0, ss_long_ok0,
           rc_dec_short0, ss_short_ok0, d_short0, slen, d_long);

    /*
     * Construct a completely independent malformed short private key
     * (TAG_PRIVKEY_SHORT = 0x7B + pseudorandom 32-byte seed + pseudorandom F
     * in [-2047, 2047]), without using any secret material from sk_s.
     */
    ctl_3329_2048_private_key bad_s;
    memset(&bad_s, 0, sizeof bad_s);
    uint32_t x = 0xCAFEBABEu;
    for (int i = 0; i < 32; i++) {
        x = x * 1664525u + 1013904223u;
        bad_s.seed[i] = (uint8_t)(x >> 24);
    }
    for (int i = 0; i < 2048; i++) {
        x = x * 1664525u + 1013904223u;
        bad_s.F[i] = (int16_t)((int)(x % 4095u) - 2047);
    }
    uint8_t *bad_short = calloc(1, slen);
    if (!bad_short) {
        return 2;
    }
    size_t bad_wlen = ctl_3329_2048_encode_private_key(bad_short, slen, &bad_s, 1);

    /* Pass malformed short key through the public kem_dec API. */
    int rc_dec_bad = kem_dec(bad_short, bad_wlen, ct, ctl, ss2, &ssl);

    /* Verify valid short keys now permanently fail, while long keys still work. */
    size_t d_short1 = ctl_3329_2048_decode_private_key(
        &sk_out, good_short, wlen, tmp_dec, CTL_3329_2048_TMP_DECODE_PRIV);
    int rc_dec_short1 = kem_dec(good_short, wlen, ct, ctl, ss2, &ssl);
    memset(ss2, 0, (size_t)ssl);
    int rc_dec_long1 = kem_dec(sk, skl, ct, ctl, ss2, &ssl);
    int ss_long_ok1 = (rc_dec_long1 == 0 && memcmp(ss1, ss2, (size_t)ssl) == 0);

    printf("AFTER: bad_tag=0x%02x bad_len=%zu bad_kem_dec=%d valid_short_decode=%zu valid_short_kem_dec=%d valid_long_kem_dec=%d ss_long_ok=%d\n",
           bad_short[0], bad_wlen, rc_dec_bad, d_short1, rc_dec_short1,
           rc_dec_long1, ss_long_ok1);

    if (argc > 1 && strcmp(argv[1], "hang") == 0) {
        fflush(stdout);
        int rc_kg1 = kem_keygen(pk, &pkl, sk, &skl);
        printf("UNEXPECTED_KEYGEN_RETURN=%d\n", rc_kg1);
        return 1;
    }

    int ok = (rc_kg0 == 0 && rc_enc0 == 0 && ss_long_ok0 == 1 &&
              ss_short_ok0 == 1 && d_short0 == slen && bad_short[0] == 0x7B &&
              bad_wlen == slen && rc_dec_bad == -1 && d_short1 == 0 &&
              rc_dec_short1 == -1 && ss_long_ok1 == 1);
    return ok ? 0 : 1;
}
