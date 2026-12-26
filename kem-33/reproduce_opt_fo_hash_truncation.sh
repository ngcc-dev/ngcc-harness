#!/bin/sh
# kem-33-14 (GH #395): Optimized QUBE src/common/kem.c unconditionally hashes pk
# with untagged sm3hash(256) (32 B) instead of Table 3 SM3-512 (48/64 B) at
# QUBE-384/-512 (qube-4/5/7/8), omits §1.5 domain tags (0x02/0x03/0x04) and
# reorders G/J inputs across all seven optimized trees, and calls legacy SHA3
# hash_h/hash_g in crypto_kem_enc only to overwrite both outputs in-place.
#
# Verifies:
# 1. Source checks across all 7 Optimized trees and all 5 Reference trees.
# 2. Live runtime --wrap instrumentation of unmodified Opt qube-1/3/4/5 vs
#    Reference controls qube-128/256/384/512 (keypair, enc, honest dec,
#    1-bit-flipped dec).
set -eu
ROOT="${NGCC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT" || exit 2
ID=kem-33-14
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

OPT="kem-33/Implementations/Optimized_Implementation"
REF="kem-33/Implementations/Reference_Implementation"

grep -Fq 'hash_h(hash_ek_kem, ek_kem);' "$OPT/src/common/kem.c" &&
grep -Fq 'hash_g(K_theta, hash_ek_kem, m, c_kem_t.salt);' "$OPT/src/common/kem.c" &&
grep -Fq 'sm3hash(256,ek_kem,8*kem_get_pk_len_bytes(),hash_ek_kem);' "$OPT/src/common/kem.c" &&
grep -Fq 'memcpy(randomness+PARAM_SECURITY_BYTES, hash_ek_kem, 32);' "$OPT/src/common/kem.c" &&
grep -Fq 'sm3hash(256,ek_pke,8*kem_get_pk_len_bytes(),hash_ek_kem);' "$OPT/src/common/kem.c" &&
grep -Fq 'memcpy(Randomness+PARAM_SECURITY_BYTES, hash_ek_kem, 32);' "$OPT/src/common/kem.c" &&
grep -Fq 'else pseudohash(SHARED_SECRET_BYTES*8,Randomness,8*(PARAM_SECURITY_BYTES+32+CRYPTO_CIPHERTEXTBYTES),K_bar);' \
    "$OPT/src/common/kem.c" || bad "Optimized src/common/kem.c differs from archive"

for q in 1 3 4 5 6 7 8; do
    [ -f "$OPT/src/x86/qube-$q/parameters.h" ] || bad "missing Opt qube-$q"
done
for r in 128 192 256 384 512; do
    S="$REF/qube-$r/src/common/symmetric.c"
    grep -Fq '#define QUBE_DOMAIN_H   0x02' "$S" &&
    grep -Fq '#define QUBE_DOMAIN_G   0x03' "$S" &&
    grep -Fq '#define QUBE_DOMAIN_J   0x04' "$S" &&
    grep -Fq 'ret = pseudohash(512, tagged, (unsigned long long)tagged_len * 8, tmp);' "$S" ||
        bad "Ref qube-$r symmetric.c differs from archive"
done
echo "source: all 7 Opt trees share untagged sm3hash(256) H(pk), reordered G/J, and overwritten hash_h/hash_g; all 5 Ref trees use 0x02/0x03/0x04 tags and SM3-512 for H(pk) above 256 bits"

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $ID: optimized tree is x86-64 only"; exit 77 ;; esac
for f in avx2 bmi1 pclmulqdq; do
    grep -qw "$f" /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks $f"; exit 77; }
done

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc-kem33-14.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

cat >"$WORK/opt_drv.c" <<'EOF'
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "parameters.h"
#include "symmetric.h"
#include "kem_qube.h"
#include "auxfunc.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

extern int __real_sm3hash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *out);
extern int __real_pseudohash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *out);
extern void __real_hash_h(uint8_t *out, const uint8_t pk[PUBLIC_KEY_BYTES]);
extern void __real_hash_g(uint8_t *out, const uint8_t h_ek[SEED_BYTES], const uint8_t m[VEC_K_SIZE_BYTES],
                          const uint8_t salt[SALT_BYTES]);

enum { PH_NONE = 0, PH_KG, PH_ENC, PH_DEC_OK, PH_DEC_BAD };
static int g_phase = PH_NONE;
static int g_in_pseudo = 0;

static uint8_t g_pk[CRYPTO_PUBLICKEYBYTES];
static uint8_t g_ct[CRYPTO_CIPHERTEXTBYTES];
static uint8_t g_hpk[32];

static const void *g_hh_ptr = NULL;
static uint8_t g_hh_val[32];
static int g_hh_calls_enc = 0;

static const void *g_hg_ptr = NULL;
static uint8_t g_hg_val[64];
static int g_hg_calls_enc = 0;

static int g_ow_hh = 0, g_ow_hg = 0;
static int g_enc_h_ok = 0, g_enc_g_ok = 0;
static int g_dec_h_ok = 0, g_dec_g_ok = 0, g_dec_j_ok = 0;
static int g_enc_h_bits = 0, g_enc_g_bits = 0, g_dec_j_bits = 0;
static size_t g_enc_h_in = 0, g_enc_g_in = 0, g_dec_j_in = 0;
static int g_dec_hh_calls = 0, g_dec_hg_calls = 0;

void __wrap_hash_h(uint8_t *out, const uint8_t pk[PUBLIC_KEY_BYTES]) {
    __real_hash_h(out, pk);
    if (g_phase == PH_ENC) {
        g_hh_calls_enc++;
        g_hh_ptr = out;
        memcpy(g_hh_val, out, 32);
    } else if (g_phase == PH_DEC_OK || g_phase == PH_DEC_BAD) {
        g_dec_hh_calls++;
    }
}

void __wrap_hash_g(uint8_t *out, const uint8_t h_ek[SEED_BYTES], const uint8_t m[VEC_K_SIZE_BYTES],
                   const uint8_t salt[SALT_BYTES]) {
    __real_hash_g(out, h_ek, m, salt);
    if (g_phase == PH_ENC) {
        g_hg_calls_enc++;
        g_hg_ptr = out;
        memcpy(g_hg_val, out, 64);
    } else if (g_phase == PH_DEC_OK || g_phase == PH_DEC_BAD) {
        g_dec_hg_calls++;
    }
}

int __wrap_sm3hash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *out) {
    int rc = __real_sm3hash(bits, msg, msg_bits, out);
    if (g_in_pseudo > 0) return rc;
    size_t in_bytes = (size_t)(msg_bits / 8);
    if (g_phase == PH_ENC && in_bytes == CRYPTO_PUBLICKEYBYTES) {
        g_enc_h_bits = bits;
        g_enc_h_in = in_bytes;
        memcpy(g_hpk, out, 32);
        if (bits == 256 && memcmp(msg, g_pk, CRYPTO_PUBLICKEYBYTES) == 0)
            g_enc_h_ok = 1;
        if (out == g_hh_ptr && memcmp(out, g_hh_val, 32) != 0)
            g_ow_hh = 1;
    } else if (g_phase == PH_DEC_OK && in_bytes == CRYPTO_PUBLICKEYBYTES) {
        if (bits == 256 && memcmp(msg, g_pk, CRYPTO_PUBLICKEYBYTES) == 0 && memcmp(out, g_hpk, 32) == 0)
            g_dec_h_ok = 1;
    } else if (g_phase == PH_DEC_OK && in_bytes == (size_t)(PARAM_SECURITY_BYTES + 32 + CRYPTO_CIPHERTEXTBYTES)) {
        g_dec_j_bits = bits;
        g_dec_j_in = in_bytes;
        if (bits == 256 &&
            memcmp(msg + PARAM_SECURITY_BYTES, g_hpk, 32) == 0 &&
            memcmp(msg + PARAM_SECURITY_BYTES + 32, g_ct, CRYPTO_CIPHERTEXTBYTES) == 0)
            g_dec_j_ok = 1;
    }
    return rc;
}

int __wrap_pseudohash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *out) {
    g_in_pseudo++;
    int rc = __real_pseudohash(bits, msg, msg_bits, out);
    g_in_pseudo--;
    size_t in_bytes = (size_t)(msg_bits / 8);
    if (g_phase == PH_ENC && in_bytes == (size_t)(PARAM_SECURITY_BYTES + 32 + SALT_BYTES)) {
        g_enc_g_bits = bits;
        g_enc_g_in = in_bytes;
        if (memcmp(msg + PARAM_SECURITY_BYTES, g_hpk, 32) == 0)
            g_enc_g_ok = 1;
        if (out == g_hg_ptr && memcmp(out, g_hg_val, 32) != 0)
            g_ow_hg = 1;
    } else if (g_phase == PH_DEC_OK && in_bytes == (size_t)(PARAM_SECURITY_BYTES + 32 + SALT_BYTES)) {
        if (memcmp(msg + PARAM_SECURITY_BYTES, g_hpk, 32) == 0)
            g_dec_g_ok = 1;
    } else if (g_phase == PH_DEC_OK && in_bytes == (size_t)(PARAM_SECURITY_BYTES + 32 + CRYPTO_CIPHERTEXTBYTES)) {
        g_dec_j_bits = bits;
        g_dec_j_in = in_bytes;
        if (bits == 512 &&
            memcmp(msg + PARAM_SECURITY_BYTES, g_hpk, 32) == 0 &&
            memcmp(msg + PARAM_SECURITY_BYTES + 32, g_ct, CRYPTO_CIPHERTEXTBYTES) == 0)
            g_dec_j_ok = 1;
    }
    return rc;
}

int main(void) {
    uint8_t ent[48], pers[16];
    for (size_t i = 0; i < sizeof(ent); i++) ent[i] = (uint8_t)(0x11 + i * 7);
    for (size_t i = 0; i < sizeof(pers); i++) pers[i] = (uint8_t)(0x55 + i);
    prng_init(ent, pers, sizeof(ent), sizeof(pers));

    uint8_t *sk = calloc(1, CRYPTO_SECRETKEYBYTES);
    uint8_t ss1[CRYPTO_BYTES], ss2[CRYPTO_BYTES], ss_bad[CRYPTO_BYTES];
    uint8_t *ct_bad = calloc(1, CRYPTO_CIPHERTEXTBYTES);
    if (!sk || !ct_bad) return 2;

    g_phase = PH_KG;
    if (crypto_kem_keypair(g_pk, sk) != 0) return 3;

    g_phase = PH_ENC;
    if (crypto_kem_enc(g_ct, ss1, g_pk) != 0) return 4;

    g_phase = PH_DEC_OK;
    if (crypto_kem_dec(ss2, g_ct, sk) != 0) return 5;

    memcpy(ct_bad, g_ct, CRYPTO_CIPHERTEXTBYTES);
    ct_bad[0] ^= 0x01;
    g_phase = PH_DEC_BAD;
    if (crypto_kem_dec(ss_bad, ct_bad, sk) != 0) return 6;
    g_phase = PH_NONE;

    int rt_eq = (memcmp(ss1, ss2, CRYPTO_BYTES) == 0);
    int bad_diff = (memcmp(ss1, ss_bad, CRYPTO_BYTES) != 0);

    printf("sec=%d pk=%d ct=%d ss=%d rt_eq=%d bad_diff=%d "
           "dead_sha3(hh=%d,hg=%d,ow_hh=%d,ow_hg=%d,dec_sha3=%d) "
           "H(sm3_%d,in=%zu,untagged_pk=%d) G(ph_%d,in=%zu,hpk32_before_salt=%d) "
           "J(bits=%d,in=%zu,hpk32_before_ct=%d)\n",
           PARAM_SECURITY_BYTES, CRYPTO_PUBLICKEYBYTES, CRYPTO_CIPHERTEXTBYTES, CRYPTO_BYTES,
           rt_eq, bad_diff,
           g_hh_calls_enc, g_hg_calls_enc, g_ow_hh, g_ow_hg, g_dec_hh_calls + g_dec_hg_calls,
           g_enc_h_bits, g_enc_h_in, g_enc_h_ok & g_dec_h_ok,
           g_enc_g_bits, g_enc_g_in, g_enc_g_ok & g_dec_g_ok,
           g_dec_j_bits, g_dec_j_in, g_dec_j_ok);

    free(sk);
    free(ct_bad);
    if (!rt_eq || !bad_diff) return 10;
    if (g_hh_calls_enc != 1 || g_hg_calls_enc != 1 || !g_ow_hh || !g_ow_hg || g_dec_hh_calls || g_dec_hg_calls)
        return 11;
    if (!g_enc_h_ok || !g_dec_h_ok || !g_enc_g_ok || !g_dec_g_ok || !g_dec_j_ok)
        return 12;
    return 0;
}
EOF

cat >"$WORK/ref_drv.c" <<'EOF'
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "parameters.h"
#include "kem_qube.h"
#include "auxfunc.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

extern int __real_sm3hash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *out);
extern int __real_pseudohash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *out);

enum { PH_NONE = 0, PH_KG, PH_ENC, PH_DEC_OK, PH_DEC_BAD };
static int g_phase = PH_NONE;
static int g_in_pseudo = 0;

static uint8_t g_pk[PUBLIC_KEY_BYTES];
static uint8_t g_ct[CIPHERTEXT_BYTES];
static uint8_t g_hpk[SEED_BYTES];

static int g_h_bits = 0, g_g_bits = 0, g_j_bits = 0;
static int g_h_ok = 0, g_g_ok = 0, g_j_ok = 0;

static void check_call(int is_pseudo, int bits, const unsigned char *msg, size_t in_bytes, const unsigned char *out) {
    if (g_phase == PH_ENC && in_bytes == (size_t)(PUBLIC_KEY_BYTES + 1)) {
        g_h_bits = bits;
        memcpy(g_hpk, out, SEED_BYTES);
        int want_pseudo = (SEED_BYTES > 32);
        if (is_pseudo == want_pseudo &&
            bits == (want_pseudo ? 512 : 256) &&
            memcmp(msg, g_pk, PUBLIC_KEY_BYTES) == 0 &&
            msg[PUBLIC_KEY_BYTES] == 0x02)
            g_h_ok = 1;
    } else if (g_phase == PH_ENC && in_bytes == (size_t)(PARAM_SECURITY_BYTES + SALT_BYTES + SEED_BYTES + 1)) {
        g_g_bits = bits;
        if (memcmp(msg + PARAM_SECURITY_BYTES + SALT_BYTES, g_hpk, SEED_BYTES) == 0 &&
            msg[in_bytes - 1] == 0x03)
            g_g_ok = 1;
    } else if (g_phase == PH_DEC_OK && in_bytes == (size_t)(SEED_BYTES + CIPHERTEXT_BYTES + SEED_BYTES + 1)) {
        g_j_bits = bits;
        int want_pseudo = (SHARED_SECRET_BYTES > 32);
        if (is_pseudo == want_pseudo &&
            bits == (want_pseudo ? 512 : 256) &&
            memcmp(msg + SEED_BYTES, g_ct, CIPHERTEXT_BYTES) == 0 &&
            memcmp(msg + SEED_BYTES + CIPHERTEXT_BYTES, g_hpk, SEED_BYTES) == 0 &&
            msg[in_bytes - 1] == 0x04)
            g_j_ok = 1;
    }
}

int __wrap_sm3hash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *out) {
    int rc = __real_sm3hash(bits, msg, msg_bits, out);
    if (g_in_pseudo == 0)
        check_call(0, bits, msg, (size_t)(msg_bits / 8), out);
    return rc;
}

int __wrap_pseudohash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *out) {
    g_in_pseudo++;
    int rc = __real_pseudohash(bits, msg, msg_bits, out);
    g_in_pseudo--;
    check_call(1, bits, msg, (size_t)(msg_bits / 8), out);
    return rc;
}

int main(void) {
    unsigned char seed[48];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (unsigned char)(0x21 + i * 5);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    uint8_t *sk = calloc(1, SECRET_KEY_BYTES);
    uint8_t ss1[SHARED_SECRET_BYTES], ss2[SHARED_SECRET_BYTES], ss_bad[SHARED_SECRET_BYTES];
    uint8_t *ct_bad = calloc(1, CIPHERTEXT_BYTES);
    unsigned long long pk_l = PUBLIC_KEY_BYTES, sk_l = SECRET_KEY_BYTES;
    unsigned long long ct_l = CIPHERTEXT_BYTES, ss_l = SHARED_SECRET_BYTES;
    if (!sk || !ct_bad) return 2;

    g_phase = PH_KG;
    if (kem_keygen(g_pk, &pk_l, sk, &sk_l) != 0) return 3;

    g_phase = PH_ENC;
    if (kem_enc(g_pk, pk_l, ss1, &ss_l, g_ct, &ct_l) != 0) return 4;

    g_phase = PH_DEC_OK;
    if (kem_dec(sk, sk_l, g_ct, ct_l, ss2, &ss_l) != 0) return 5;

    memcpy(ct_bad, g_ct, CIPHERTEXT_BYTES);
    ct_bad[0] ^= 0x01;
    g_phase = PH_DEC_BAD;
    if (kem_dec(sk, sk_l, ct_bad, ct_l, ss_bad, &ss_l) != 0) return 6;
    g_phase = PH_NONE;

    int rt_eq = (memcmp(ss1, ss2, SHARED_SECRET_BYTES) == 0);
    int bad_diff = (memcmp(ss1, ss_bad, SHARED_SECRET_BYTES) != 0);

    printf("sec=%d pk=%d ct=%d ss=%d rt_eq=%d bad_diff=%d "
           "H(bits=%d,tag02_ok=%d) G(bits=%d,tag03_order_ok=%d) J(bits=%d,tag04_order_ok=%d)\n",
           PARAM_SECURITY_BYTES, PUBLIC_KEY_BYTES, CIPHERTEXT_BYTES, SHARED_SECRET_BYTES,
           rt_eq, bad_diff, g_h_bits, g_h_ok, g_g_bits, g_g_ok, g_j_bits, g_j_ok);

    free(sk);
    free(ct_bad);
    if (!rt_eq || !bad_diff || !g_h_ok || !g_g_ok || !g_j_ok) return 10;
    return 0;
}
EOF

X="$OPT/src/x86"
for q in 1 3 4 5; do
    P="$X/qube-$q"
    gcc -O3 -std=gnu99 -march=x86-64 -mavx -mavx2 -mbmi -mpclmul -fomit-frame-pointer \
        -Wno-incompatible-pointer-types -D_GNU_SOURCE -w \
        -Wl,--wrap=sm3hash,--wrap=pseudohash,--wrap=hash_h,--wrap=hash_g \
        -I"$P" -I"$OPT/src/common" -I"$X" -I"$OPT/lib/fips202" -I"$OPT/lib/api_pkc" \
        -I"$OPT/lib/bitpolymul_x86" -I"$OPT/benchmark" \
        "$WORK/opt_drv.c" "$OPT"/src/common/*.c "$X"/*.c "$OPT"/lib/api_pkc/*.c \
        "$OPT"/lib/bitpolymul_x86/*.c "$OPT/lib/fips202/fips202.c" "$P"/*.c \
        -o "$WORK/opt_$q" >"$WORK/opt_$q.log" 2>&1 &
done

REF_SRCS="src/common/code.c src/common/crypto_memset.c src/common/fft.c src/common/kem.c
          src/common/kem_qube.c src/common/symmetric.c src/ref/gf.c src/ref/gf2x.c
          src/ref/parsing.c src/ref/qube.c src/ref/reed_muller.c src/ref/reed_solomon.c
          src/ref/vector.c lib/api_pkc/auxfunc.c lib/api_pkc/drng.c"
for r in 128 256 384 512; do
    D="$REF/qube-$r"
    S=""
    for f in $REF_SRCS; do S="$S $D/$f"; done
    # shellcheck disable=SC2086
    gcc -O2 -std=c99 -w -Wl,--wrap=sm3hash,--wrap=pseudohash \
        -I"$D/src/common" -I"$D/src/ref" -I"$D/lib/api_pkc" \
        "$WORK/ref_drv.c" $S -o "$WORK/ref_$r" >"$WORK/ref_$r.log" 2>&1 &
done
wait

for q in 1 3 4 5; do
    [ -x "$WORK/opt_$q" ] || { cat "$WORK/opt_$q.log"; bad "Opt qube-$q build failed"; }
    out="$("$WORK/opt_$q")" || bad "Opt qube-$q check failed"
    echo "OPT qube-$q: $out"
done
for r in 128 256 384 512; do
    [ -x "$WORK/ref_$r" ] || { cat "$WORK/ref_$r.log"; bad "Ref qube-$r build failed"; }
    out="$("$WORK/ref_$r")" || bad "Ref qube-$r control failed"
    echo "REF qube-$r: $out"
done

echo "CONFIRMED $ID: Opt kem.c unconditionally computes H(pk) via untagged sm3hash(256) (32 B at QUBE-384/-512), omits 0x02/0x03/0x04 tags and reorders G/J inputs across all 7 Opt trees, and overwrites dead SHA3 hash_h/hash_g outputs in-place (all Ref controls match spec)"
exit 0
