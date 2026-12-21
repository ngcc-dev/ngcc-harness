#!/bin/sh
# sign-02 (BiT): BiT-256's 13-bit triangular mask sampler poly_sample_triangular_13bit
# skips bits 13..20 of each 13-byte half-chunk, truncates every 8*i+4 lane of y_2 to
# 12 bits ([-4095, 4095] instead of [-8191, 8191]), and overlaps 7 bits (lo[8] bits 1..7)
# with lane 8*i+5 in both Reference and AVX2 implementations.
#
# Checks:
#  1. Source lines in Reference_Implementation/BiT-256/sample.c and
#     Optimized_Implementation/BiT-256-avx2/{sample.c,consts.c}.
#  2. Direct sampler test (500 polynomials = 32,000 blocks): REF == AVX2 bit-for-bit,
#     lane-4 cap, 100% 7-bit overlap vs 1.54% control, skipped bits 13..20 invariance,
#     and clean contiguous 13-bit control on the same XOF bytes.
#  3. End-to-end public signature hint distortion over 500 signatures (BiT-256 REF & AVX2)
#     against uniform BiT-128 and BiT-512 controls.
#  4. Exact entropy loss (1397.89 bits/sig), target TVD (0.3333), and secret-dependent
#     RejectSample TVD (2.005e-4) via python3 -B.
# Builds in a temporary directory; about 8 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-02-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $id: python3 unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks avx2"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }

I=sign-02/Implementations
REF=$I/Reference_Implementation/BiT-256
OPT=$I/Optimized_Implementation/BiT-256-avx2

grep -Fq 'uint32_t a1 = ((uint32_t)lo[2] >> 5) | ((uint32_t)lo[3] << 3) | ((uint32_t)lo[4] << 11);' "$REF/sample.c" &&
grep -Fq 'uint32_t a4 = ((uint32_t)lo[7] >> 4) | ((uint32_t)lo[8] << 4);' "$REF/sample.c" &&
grep -Fq 'uint32_t a5 = ((uint32_t)lo[8] >> 1) | ((uint32_t)lo[9] << 7);' "$REF/sample.c" &&
grep -Fq '0x0FFF,0x1FFF,0x1FFF,0x1FFF);' "$OPT/sample.c" &&
grep -Fq '7,8,9,10, 8,9,10,11, 9,10,11,12, 11,12,13,14' "$OPT/consts.c" ||
    bad "BiT-256 source lines differ from archive"
echo "source: BiT-256 Reference (sample.c) and AVX2 (sample.c, consts.c) skip bits 13..20, truncate lane 4 to 12 bits, and overlap 7 bits with lane 5"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

build_ref() {
    dir=$1 tag=$2 ns=$3 extra=$4 out=$5
    gcc -std=c99 -O2 -w -DTAG="\"$tag\"" -DNSIGS=$ns $extra -I"$dir" "$here/reproduce_bit256_triangular13.c" \
        "$dir/auxfunc.c" "$dir/drng.c" "$dir/fips202.c" "$dir/ntt.c" "$dir/poly.c" \
        "$dir/polyvec.c" "$dir/sample.c" "$dir/sign.c" "$dir/symmetric.c" "$dir/packing.c" -o "$out"
}

csrcs=""
for f in "$OPT"/*.c; do
    bn=$(basename "$f")
    [ "$bn" = "KAT_SIG.c" ] && continue
    [ "$bn" = "packing.c" ] && continue
    csrcs="$csrcs $f"
done
csrcs="$csrcs $OPT/packing.c"

build_ref "$REF" "BiT-256-REF" 500 "-DTEST_BIT256" "$tmp/b256_ref" &
# shellcheck disable=SC2086
gcc -std=c99 -O3 -march=x86-64 -mavx2 -mtune=native -w -DASM_ALIASES -DTEST_BIT256 -DTAG='"BiT-256-AVX2"' -DNSIGS=500 \
    -I"$OPT" "$here/reproduce_bit256_triangular13.c" $csrcs \
    "$OPT/f1600x4.S" "$OPT/ntt.S" "$OPT/intt.S" "$OPT/pointwise.S" -o "$tmp/b256_opt" &
build_ref "$I/Reference_Implementation/BiT-128" "BiT-128-CTRL" 300 "" "$tmp/b128_ctrl" &
build_ref "$I/Reference_Implementation/BiT-512" "BiT-512-CTRL" 200 "" "$tmp/b512_ctrl" &
wait

o_ref=$("$tmp/b256_ref") || bad "BiT-256 Reference run failed"
o_opt=$("$tmp/b256_opt") || bad "BiT-256 AVX2 run failed"
o_128=$("$tmp/b128_ctrl") || bad "BiT-128 control failed"
o_512=$("$tmp/b512_ctrl") || bad "BiT-512 control failed"
printf '%s\n%s\n%s\n%s\n' "$o_ref" "$o_opt" "$o_128" "$o_512"

h_ref=$(printf '%s\n' "$o_ref" | awk '/^SAMPLER/{print $3}')
h_opt=$(printf '%s\n' "$o_opt" | awk '/^SAMPLER/{print $3}')
s_ref=$(printf '%s\n' "$o_ref" | awk '/^PUBSIG/{print $3}')
s_opt=$(printf '%s\n' "$o_opt" | awk '/^PUBSIG/{print $3}')
[ "$h_ref" = "$h_opt" ] && [ "$s_ref" = "$s_opt" ] || bad "REF and AVX2 outputs unexpectedly differed"

PYTHONDONTWRITEBYTECODE=1 python3 -B - << 'PY' || bad "analytic check failed"
import math
def H_tri(N):
    return -sum(((N - abs(k)) / (N * N)) * math.log2((N - abs(k)) / (N * N)) for k in range(-(N - 1), N))
H13, H12 = H_tri(8192), H_tri(4096)
H_joint = H_tri(128) + H_tri(32) + H_tri(64)
loss_sig = 192 * (2 * H13 - H_joint)
G, B2 = 8192, 58
def p_tri(N, x): return max(N - abs(x), 0) / (N * N)
def acc(z, b1):
    v = abs(z)
    if B2 <= v < G - B2: return 1.0
    if v >= G: return 0.0
    if v < B2: return min(1.0, (2 * (G - B2)) / (2 * G - 2 * max(v, b1)))
    F = max(G - abs(v - b1), 0) + max(G - (v + b1), 0)
    return 0.0 if F == 0 else min(1.0, (2 * max(G - max(v, B2), 0)) / F)
def dist(N, b1):
    u = {z: 0.5 * (p_tri(N, z - b1) + p_tri(N, z + b1)) * acc(z, b1) for z in range(-(N + b1), N + b1 + 1)}
    t = sum(u.values())
    return t, {z: p / t for z, p in u.items() if p > 0}
def tvd(a, b): return 0.5 * sum(abs(a.get(k, 0.0) - b.get(k, 0.0)) for k in set(a) | set(b))
_, ds0 = dist(8192, 0); _, ds58 = dist(8192, 58)
p0, di0 = dist(4096, 0); p58, di58 = dist(4096, 58)
print(f"analytic: y2 entropy loss={loss_sig:.2f} bits/sig (7.2807/block: 1.0000 trunc + 6.2807 MI); TVD(impl,target)={tvd(di0,ds0):.4f}; secret TVD(v=0,v=58)={tvd(di0,di58):.4e} (spec={tvd(ds0,ds58):.2e}); P_acc(v=0)={p0:.7f}, P_acc(v=58)={p58:.7f}")
assert abs(loss_sig - 1397.89) < 0.05 and abs(tvd(di0, ds0) - 0.333345) < 1e-4 and abs(tvd(di0, di58) - 2.0049e-4) < 1e-6
PY

echo "CONFIRMED $id BiT-256: REF and AVX2 both truncate lane 8*i+4 of y_2 to 12 bits, overlap 7 bits with lane 8*i+5, break RejectSample target independence, and distort public signature hints h"
exit 0
