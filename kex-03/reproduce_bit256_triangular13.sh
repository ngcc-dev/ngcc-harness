#!/bin/sh
# kex-03 (CreTAKE): the embedded BiT-256 signer (Common/primitives/sig/BiT-256/sample.c,
# both Reference and Optimized AVX2 trees, used by all six CreTAKE-256 BiT instances)
# carries the same 13-bit triangular unpacking bug: bits 13..20 of each 13-byte half-chunk
# are skipped, lane 8*i+4 of y_2 is truncated to 12 bits ([-4095, 4095]), and lane 8*i+5
# overlaps 7 bits with lane 8*i+4.
#
# Checks:
#  1. Source lines in both embedded BiT-256 sample.c copies (note Optimized embeds
#     unpack13_shuf directly inside sample.c) and inclusion by all 6 BiT-256 instance pairs.
#  2. Direct sampler test on both embedded BiT-256 copies (REF & AVX2): 32,000 blocks,
#     bit-identical hash, 0/32000 >= 4096 at lane 4, 32000/32000 overlap vs control, and
#     clean contiguous 13-bit control.
#  3. 500 full agreeing handshakes of unmodified Reference CreTAKE-K2S-PLAC256-BiT256,
#     unpacking the responder's wire signature from m2 to verify the lane-4 hint distortion
#     directly on wire messages.
# Builds in a temporary directory; about 10 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-03-24
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks avx2"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }

I=kex-03/Implementations
REF_BIT=$I/Reference_Implementation/Common/primitives/sig/BiT-256
OPT_BIT=$I/Optimized_Implementation/Common/primitives/sig/BiT-256

grep -Fq 'uint32_t a1 = ((uint32_t)lo[2] >> 5) | ((uint32_t)lo[3] << 3) | ((uint32_t)lo[4] << 11);' "$REF_BIT/sample.c" &&
grep -Fq 'uint32_t a4 = ((uint32_t)lo[7] >> 4) | ((uint32_t)lo[8] << 4);' "$REF_BIT/sample.c" &&
grep -Fq 'uint32_t a5 = ((uint32_t)lo[8] >> 1) | ((uint32_t)lo[9] << 7);' "$REF_BIT/sample.c" &&
grep -Fq '0x0FFF,0x1FFF,0x1FFF,0x1FFF);' "$OPT_BIT/sample.c" &&
grep -Fq '7,8,9,10, 8,9,10,11, 9,10,11,12, 11,12,13,14' "$OPT_BIT/sample.c" ||
    bad "embedded BiT-256 source lines differ from archive"

for t in Reference_Implementation Optimized_Implementation; do
    for inst in CreTAKE-K2S-PLAC256-BiT256 CreTAKE-K2S-ZEN256-BiT256 \
                CreTAKE-S2K-BiT256-PLAC256 CreTAKE-S2K-BiT256-ZEN256 \
                CreTAKE-S2S-BiT256-ePLAC256 CreTAKE-S2S-BiT256-eZEN256; do
        grep -Fq 'Common/primitives/sig/BiT-256/SIG_AlgorithmInstance.h' "$I/$t/CreTAKE256/$inst/primitive_interfaces.h" ||
            bad "$t/$inst does not include Common/primitives/sig/BiT-256"
    done
done
echo "source: both embedded BiT-256 copies (Ref and Opt sample.c) have the 13-bit unpack bug and are included by all 6 CreTAKE-256 BiT instances in both trees"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

# Self-contained sampler test driver (for both embedded REF and OPT BiT-256 copies)
cat > "$tmp/bit_drv.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "symmetric.h"
#include "sample.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
void poly_sample_triangular_13bit(int32_t *out, const uint8_t *seed, uint16_t *nonce);
static void clean_unpack_13bit(int32_t *out, const uint8_t *buf) {
    const int half = 13 * BIT_N / 8;
    for (int i = 0; i < BIT_N / 8; i++) {
        const uint8_t *lo = buf + 13 * i, *hi = buf + half + 13 * i;
        for (int k = 0; k < 8; k++) {
            int bp = (13 * k) / 8, sh = (13 * k) % 8;
            uint32_t wl = (uint32_t)lo[bp] | ((uint32_t)lo[bp+1] << 8) | (bp+2<13 ? ((uint32_t)lo[bp+2] << 16) : 0);
            uint32_t wh = (uint32_t)hi[bp] | ((uint32_t)hi[bp+1] << 8) | (bp+2<13 ? ((uint32_t)hi[bp+2] << 16) : 0);
            out[8*i+k] = (int32_t)((wl >> sh) & 0x1FFFU) - (int32_t)((wh >> sh) & 0x1FFFU);
        }
    }
}
int main(void) {
    uint8_t seed[BIT_SEEDBYTES];
    for (int i = 0; i < BIT_SEEDBYTES; i++) seed[i] = (uint8_t)(0xA5 ^ (i * 7));
    int32_t c[BIT_N], cc[BIT_N];
    int32_t max4 = 0, max5 = 0, cmax4 = 0;
    long ge4 = 0, ge5 = 0, cge4 = 0, ov45 = 0, ov23 = 0, cov45 = 0, tot = 0;
    uint32_t fnv = 2166136261u;
    uint8_t raw[2 * 13 * BIT_N / 8];
    for (uint16_t k = 0; k < 500; k++) {
        uint16_t nonce = k;
        poly_sample_triangular_13bit(c, seed, &nonce);
        bit_xof256_nonce(raw, sizeof(raw), seed, BIT_SEEDBYTES, k);
        clean_unpack_13bit(cc, raw);
        for (int i = 0; i < BIT_N / 8; i++) {
            for (int l = 0; l < 8; l++) fnv = (fnv ^ (uint32_t)c[8*i+l]) * 16777619u;
            int32_t a4 = c[8*i+4] < 0 ? -c[8*i+4] : c[8*i+4];
            int32_t a5 = c[8*i+5] < 0 ? -c[8*i+5] : c[8*i+5];
            int32_t ca4 = cc[8*i+4] < 0 ? -cc[8*i+4] : cc[8*i+4];
            if (a4 > max4) max4 = a4; if (a4 >= 4096) ge4++;
            if (a5 > max5) max5 = a5; if (a5 >= 4096) ge5++;
            if (ca4 > cmax4) cmax4 = ca4; if (ca4 >= 4096) cge4++;
            int32_t r45 = ((c[8*i+4] - 32 * c[8*i+5]) % 4096 + 4096) % 4096;
            if (r45 <= 31 || r45 >= 4065) ov45++;
            int32_t r23 = ((c[8*i+2] - 32 * c[8*i+3]) % 4096 + 4096) % 4096;
            if (r23 <= 31 || r23 >= 4065) ov23++;
            int32_t cr45 = ((cc[8*i+4] - 32 * cc[8*i+5]) % 4096 + 4096) % 4096;
            if (cr45 <= 31 || cr45 >= 4065) cov45++;
            tot++;
        }
    }
    printf("SAMPLER %-12s hash=%08x ov45=%ld/%ld ctrl23=%ld/%ld L4(max=%d,ge4096=%ld) L5(max=%d,ge4096=%ld) cleanL4(max=%d,ge4096=%ld,ov45=%ld)\n",
           TAG, fnv, ov45, tot, ov23, tot, max4, ge4, max5, ge5, cmax4, cge4, cov45);
    return (max4 <= 4095 && ge4 == 0 && max5 > 7500 && ge5 > 7000 && ov45 == tot && ov23 < tot/20 && cmax4 > 7500 && cge4 > 7000 && cov45 < tot/20) ? 0 : 1;
}
EOF

csrcs=""
for f in "$OPT_BIT"/*.c; do
    bn=$(basename "$f")
    [ "$bn" = "KAT_SIG.c" ] && continue
    [ "$bn" = "packing.c" ] && continue
    csrcs="$csrcs $f"
done
csrcs="$csrcs $OPT_BIT/packing.c"

gcc -std=c99 -O2 -w -DTAG='"kex03-REF"' -I"$REF_BIT" "$tmp/bit_drv.c" \
    "$REF_BIT/auxfunc.c" "$REF_BIT/drng.c" "$REF_BIT/fips202.c" "$REF_BIT/ntt.c" "$REF_BIT/poly.c" \
    "$REF_BIT/polyvec.c" "$REF_BIT/sample.c" "$REF_BIT/sign.c" "$REF_BIT/symmetric.c" "$REF_BIT/packing.c" -o "$tmp/b_ref" &
# shellcheck disable=SC2086
gcc -std=c99 -O3 -march=x86-64 -mavx2 -mtune=native -w -DTAG='"kex03-AVX2"' -I"$OPT_BIT" "$tmp/bit_drv.c" \
    $csrcs "$OPT_BIT/f1600x4.S" "$OPT_BIT/ntt.S" "$OPT_BIT/intt.S" "$OPT_BIT/pointwise.S" -o "$tmp/b_opt" &

K3_INST=$I/Reference_Implementation/CreTAKE256/CreTAKE-K2S-PLAC256-BiT256
K3_PLAC=$I/Reference_Implementation/Common/primitives/kem/POLARLAC-256
gcc -std=c99 -O2 -w -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0 \
    -I"$K3_INST" -I"$K3_PLAC" -I"$REF_BIT" "$here/reproduce_bit256_triangular13_kex.c" \
    "$K3_INST/KEX_AlgorithmInstance.c" "$K3_INST/auxfunc.c" "$K3_INST/drng.c" "$K3_INST/secure_bzero.c" \
    "$K3_PLAC/fips202.c" "$K3_PLAC/symmetric.c" "$K3_PLAC/sample.c" "$K3_PLAC/poly.c" "$K3_PLAC/pke.c" \
    "$K3_PLAC/polar.c" "$K3_PLAC/ntt.c" "$K3_PLAC/fft.c" "$K3_PLAC/KEM_AlgorithmInstance.c" \
    "$REF_BIT/SIG_AlgorithmInstance.c" "$REF_BIT/ntt.c" "$REF_BIT/packing.c" "$REF_BIT/poly.c" \
    "$REF_BIT/polyvec.c" "$REF_BIT/sample.c" "$REF_BIT/sign.c" "$REF_BIT/symmetric.c" -o "$tmp/kex_wire" &
wait

o_ref=$("$tmp/b_ref") || bad "embedded BiT-256 REF sampler failed"
o_opt=$("$tmp/b_opt") || bad "embedded BiT-256 AVX2 sampler failed"
o_kex=$("$tmp/kex_wire") || bad "CreTAKE-K2S-PLAC256-BiT256 wire check failed"
printf '%s\n%s\n%s\n' "$o_ref" "$o_opt" "$o_kex"

h_ref=$(printf '%s\n' "$o_ref" | awk '{print $3}')
h_opt=$(printf '%s\n' "$o_opt" | awk '{print $3}')
[ "$h_ref" = "$h_opt" ] || bad "embedded REF and AVX2 hashes differed"

echo "CONFIRMED $id: embedded BiT-256 (REF and AVX2, all 6 CreTAKE-256 BiT instances) truncates y_2 lane 8*i+4 to 12 bits, overlaps 7 bits with lane 8*i+5, and visibly distorts wire signature hints in real CreTAKE-K2S-PLAC256-BiT256 handshakes"
exit 0
