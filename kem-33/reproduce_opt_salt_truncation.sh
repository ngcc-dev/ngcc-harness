#!/bin/sh
# kem-33-15 (GH #394): Optimized x86 QUBE parameters.h:64 hardcodes
# SALT_BYTES = 16 across all six >128-bit parameter sets (built qube-3/4/5 and
# unbuilt qube-6/7/8), truncating ciphertext_kem_t.salt, CRYPTO_CIPHERTEXTBYTES,
# kem_get_ct_len_bytes(), serialization, and G/J inputs by 16/32/48 bytes
# relative to the specification (§1.6, Fig. 6, Table 5) and all five Reference
# sets.
set -eu
ROOT="${NGCC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT" || exit 2
ID=kem-33-15
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

OPT="kem-33/Implementations/Optimized_Implementation"
REF="kem-33/Implementations/Reference_Implementation"

for q in 1 3 4 5 6 7 8; do
    P="$OPT/src/x86/qube-$q/parameters.h"
    A="$OPT/src/x86/qube-$q/api.h"
    grep -Eq '^#define SALT_BYTES[[:space:]]+16\b' "$P" || bad "Opt qube-$q parameters.h SALT_BYTES != 16"
    grep -Fq '#define CRYPTO_CIPHERTEXTBYTES VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES + SALT_BYTES' "$A" ||
        bad "Opt qube-$q api.h differs"
done
grep -Fq 'uint8_t salt[SALT_BYTES];' "$OPT/src/x86/data_structures.h" &&
grep -Fq 'memcpy(ct + VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES, c_kem->salt, SALT_BYTES);' "$OPT/src/x86/parsing.c" &&
grep -Fq 'memcpy(salt, ct + VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES, SALT_BYTES);' "$OPT/src/x86/parsing.c" ||
    bad "Opt data_structures.h or parsing.c differs"

for r in 128 192 256 384 512; do
    grep -Eq '^#define SALT_BYTES[[:space:]]+PARAM_SECURITY_BYTES\b' "$REF/qube-$r/src/ref/parameters.h" ||
        bad "Ref qube-$r parameters.h differs"
done
echo "source: all 7 Opt headers hardcode SALT_BYTES=16 (short by 16/32/48 B in qube-3/4/5/6/7/8); all 5 Ref headers set SALT_BYTES=PARAM_SECURITY_BYTES"

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc-kem33-15.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

cat >"$WORK/probe.c" <<'EOF'
#include <stdio.h>
#include <stdint.h>
#include "parameters.h"
#include "api.h"
#include "data_structures.h"
#include "kem_qube.h"

int main(void) {
    ciphertext_kem_t ct;
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();
    unsigned long long rB = VEC_N_SIZE_BYTES;
    unsigned long long LB = VEC_N1N2_SIZE_BYTES;
    unsigned long long ct_tail = ct_len - (rB + LB);
    int salt_delta = (int)SALT_BYTES - (int)PARAM_SECURITY_BYTES;

    printf("%-4s %-8s sec=%2d seed=%2d salt=%2d struct_salt=%2zu ct_tail=%2llu ss=%2llu "
           "pk=%5llu ct=%5llu (rB=%5llu,LB=%5llu) salt_delta=%+d\n",
           TREE_KIND, INST_NAME,
           (int)PARAM_SECURITY_BYTES, (int)SEED_BYTES, (int)SALT_BYTES,
           sizeof(ct.salt), ct_tail, ss_len, pk_len, ct_len, rB, LB, salt_delta);

    if ((int)sizeof(ct.salt) != (int)SALT_BYTES || (int)ct_tail != (int)SALT_BYTES)
        return 10;
    if (salt_delta != EXPECT_DELTA)
        return 11;
    return 0;
}
EOF

# Build and run all 5 Ref + 7 Opt probes against unmodified headers and kem_qube.c.
for r in 128 192 256 384 512; do
    D="$REF/qube-$r"
    gcc -std=c99 -O2 -ffunction-sections -fdata-sections -Wl,--gc-sections -w \
        -DTREE_KIND='"REF"' -DINST_NAME="\"qube-$r\"" -DEXPECT_DELTA=0 \
        -I"$D/src/common" -I"$D/src/ref" -I"$D/lib/api_pkc" \
        "$WORK/probe.c" "$D/src/common/kem_qube.c" -o "$WORK/p_ref_$r" >"$WORK/p_ref_$r.log" 2>&1 &
done

X="$OPT/src/x86"
for spec in 1:0 3:-16 4:-32 5:-48 6:-16 7:-32 8:-48; do
    q="${spec%%:*}"; d="${spec#*:}"
    P="$X/qube-$q"
    gcc -std=c99 -O2 -ffunction-sections -fdata-sections -Wl,--gc-sections -w \
        -DTREE_KIND='"OPT"' -DINST_NAME="\"qube-$q\"" -DEXPECT_DELTA="$d" \
        -I"$P" -I"$OPT/src/common" -I"$X" -I"$OPT/lib/api_pkc" \
        "$WORK/probe.c" "$OPT/src/common/kem_qube.c" -o "$WORK/p_opt_$q" >"$WORK/p_opt_$q.log" 2>&1 &
done
wait

for r in 128 192 256 384 512; do
    [ -x "$WORK/p_ref_$r" ] || { cat "$WORK/p_ref_$r.log"; bad "Ref qube-$r probe build failed"; }
    "$WORK/p_ref_$r" || bad "Ref qube-$r check failed"
done
for q in 1 3 4 5 6 7 8; do
    [ -x "$WORK/p_opt_$q" ] || { cat "$WORK/p_opt_$q.log"; bad "Opt qube-$q probe build failed"; }
    "$WORK/p_opt_$q" || bad "Opt qube-$q check failed"
done

# Live runtime check on x86_64/AVX2 verifying G/J absorb exactly 16 salt bytes.
case "$(uname -m)" in x86_64|amd64)
    if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi1 /proc/cpuinfo 2>/dev/null && grep -qw pclmulqdq /proc/cpuinfo 2>/dev/null; then
        cat >"$WORK/rt_drv.c" <<'EOF'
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
extern int __real_pseudohash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *out);
static size_t g_enc_g_len = 0;
static int g_in_enc = 0;

int __wrap_pseudohash(int bits, const unsigned char *msg, unsigned long long msg_bits, unsigned char *out) {
    if (g_in_enc && g_enc_g_len == 0)
        g_enc_g_len = (size_t)(msg_bits / 8);
    return __real_pseudohash(bits, msg, msg_bits, out);
}

int main(void) {
    uint8_t ent[48], pers[16];
    for (size_t i = 0; i < sizeof(ent); i++) ent[i] = (uint8_t)(0x33 + i * 3);
    for (size_t i = 0; i < sizeof(pers); i++) pers[i] = (uint8_t)(0x77 + i);
    prng_init(ent, pers, sizeof(ent), sizeof(pers));

    uint8_t *pk = calloc(1, CRYPTO_PUBLICKEYBYTES);
    uint8_t *sk = calloc(1, CRYPTO_SECRETKEYBYTES);
    uint8_t *ct = calloc(1, CRYPTO_CIPHERTEXTBYTES);
    uint8_t ss1[CRYPTO_BYTES], ss2[CRYPTO_BYTES];
    unsigned long long pk_l = 0, sk_l = 0, ct_l = 0, ss_l = 0;
    if (kem_keygen(pk, &pk_l, sk, &sk_l) != 0) return 2;
    g_in_enc = 1;
    if (kem_enc(pk, pk_l, ss1, &ss_l, ct, &ct_l) != 0) return 3;
    g_in_enc = 0;
    if (kem_dec(sk, sk_l, ct, ct_l, ss2, &ss_l) != 0) return 4;
    int rt_eq = (memcmp(ss1, ss2, CRYPTO_BYTES) == 0);
    size_t want_g = (size_t)(PARAM_SECURITY_BYTES + 32 + 16);
    printf("runtime qube-%d: rt_eq=%d ct_len=%llu G_in=%zu (sec=%d + hpk=32 + salt=16)\n",
           QUBE_NUM, rt_eq, ct_l, g_enc_g_len, PARAM_SECURITY_BYTES);
    free(pk); free(sk); free(ct);
    return (rt_eq && ct_l == CRYPTO_CIPHERTEXTBYTES && g_enc_g_len == want_g) ? 0 : 10;
}
EOF
        for q in 1 3 4 5; do
            P="$X/qube-$q"
            gcc -O3 -std=gnu99 -march=x86-64 -mavx -mavx2 -mbmi -mpclmul -fomit-frame-pointer \
                -Wno-incompatible-pointer-types -D_GNU_SOURCE -w -DQUBE_NUM="$q" \
                -Wl,--wrap=pseudohash \
                -I"$P" -I"$OPT/src/common" -I"$X" -I"$OPT/lib/fips202" -I"$OPT/lib/api_pkc" \
                -I"$OPT/lib/bitpolymul_x86" -I"$OPT/benchmark" \
                "$WORK/rt_drv.c" "$OPT"/src/common/*.c "$X"/*.c "$OPT"/lib/api_pkc/*.c \
                "$OPT"/lib/bitpolymul_x86/*.c "$OPT/lib/fips202/fips202.c" "$P"/*.c \
                -o "$WORK/rt_$q" >"$WORK/rt_$q.log" 2>&1 &
        done
        wait
        for q in 1 3 4 5; do
            [ -x "$WORK/rt_$q" ] || { cat "$WORK/rt_$q.log"; bad "runtime qube-$q build failed"; }
            "$WORK/rt_$q" || bad "runtime qube-$q check failed"
        done
    fi
    ;;
esac

echo "CONFIRMED $ID: Opt x86 headers hardcode SALT_BYTES=16 across qube-3/4/5/6/7/8 (-16/-32/-48 B vs spec and all 5 Reference sets)"
exit 0
