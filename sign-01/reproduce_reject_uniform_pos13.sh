#!/bin/sh
# sign-01 (Aigis-Sig+): reject_uniform's tail loop duplicates the t[0] unpack with two
# pos++ increments before executing pos += 11, advancing pos by 13 instead of 11 bytes.
# Affects 9 of 12 trees under -DUSE_ICCS (Reference, AArch64, AVX2; NEON unaffected) and
# 6 of 12 under -DUSE_SHA3 (Reference and AArch64; AVX2 and NEON unaffected).
#
# Consequences verified:
#  1. Source check across all 12 trees (9 affected, 3 NEON + AVX2 USE_SHA3 unaffected).
#  2. Matrix divergence from Algorithm 22 Parse at all three sets (USE_ICCS and USE_SHA3)
#     and end-to-end REF vs AVX2 cross-verification failure under -DUSE_SHA3, with seed=0
#     controls where REF and AVX2 agree byte-for-byte and cross-verify.
#  3. Synthetic reject_uniform overrun returning pos > buflen (len - pos = -1, -2), plus
#     exact DP probabilities showing divergence at 4.103e-5/poly (1 in 6093 / 1524 / 436 keys)
#     and overrun at 2^-130.35/poly (USE_ICCS) / 2^-126.23/poly (USE_SHA3), with zero matrix bias.
# Builds in a temporary directory; about 8 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-01-16
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $id: python3 unavailable"; exit 77; }
for f in avx2 bmi2 popcnt; do
    grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks $f"; exit 77; }
done
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }

I=sign-01/Implementations/Implementations
# 1. Source check across all 12 trees
for n in I II III; do
    for d in "$I/Reference_Implementation/Aigis-Sig+-$n" "$I/Additional_Implementation/aarch64/Aigis-Sig+-$n"; do
        awk '
            /t\[3\] &= 0x3FFFFF;/ { seen=1; next }
            seen && /t\[0\] = buf\[pos\+\+\];/ { dup=1; seen=0; next }
            dup && /pos \+= 11;/ { ok=1 }
            END { exit(ok ? 0 : 1) }
        ' "$d/poly.c" || bad "$d/poly.c missing duplicate t[0] + pos += 11"
    done
    avx="$I/Optimized_Implementation/avx2/Aigis-Sig+-$n/sample.c"
    awk '
        /t\[3\] &= 0x3FFFFF;/ { seen=1; next }
        seen && /t\[0\] = buf\[pos\+\+\];/ { dup=1; seen=0; next }
        dup && /pos \+= 11;/ { ok=1 }
        END { exit(ok ? 0 : 1) }
    ' "$avx" || bad "$avx missing duplicate t[0] + pos += 11 in #else branch"
    neon="$I/Additional_Implementation/neon/Aigis-Sig+-$n/sample.c"
    if awk '
        /t\[3\] &= 0x3FFFFF;/ { seen=1; next }
        seen && /t\[0\] = buf\[pos\+\+\];/ { dup=1; seen=0; next }
        dup && /pos \+= 11;/ { ok=1 }
        END { exit(ok ? 0 : 1) }
    ' "$neon"; then
        bad "$neon unexpectedly has duplicate t[0] + pos += 11"
    fi
done
echo "source: duplicate t[0] unpack + pos += 11 confirmed in 9 trees (Ref, AArch64, AVX2 #else); absent in NEON (3 trees)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM

gcc -O2 "$here/reproduce_reject_uniform_pos13.c" -ldl -o "$tmp/driver" || bad "driver build failed"

REF_SRCS="sign.c polyvec.c packing.c poly.c reduce.c ntt.c rounding.c fips202.c hashkdf.c auxfunc.c SIG_AlgorithmInstance.c drng.c pspm.c rng.c"
AVX_SRCS="sign.c polyvec.c packing.c poly.c ntt.c fips202.c hashkdf.c pspm.c fips202x4.c keccak4x/KeccakP-1600-times4-SIMD256.c auxfunc.c SIG_AlgorithmInstance.c drng.c sample.c rng.c"

for spec in "1:I:1461:4359:14177" "2:II:83:1761:322" "3:III:334:899:495"; do
    IFS=: read -r p roman iccs_s sha3_ms sha3_ks <<EOF
$spec
EOF
    REF="$I/Reference_Implementation/Aigis-Sig+-$roman"
    AVX="$I/Optimized_Implementation/avx2/Aigis-Sig+-$roman"
    rsrcs=""; for s in $REF_SRCS; do rsrcs="$rsrcs $REF/$s"; done
    asrcs=""; for s in $AVX_SRCS; do asrcs="$asrcs $AVX/$s"; done
    # shellcheck disable=SC2086
    gcc -shared -fPIC -O3 -Wno-incompatible-pointer-types -w -DPARAMS=$p -DUSE_ICCS -I"$REF" "$here/reproduce_reject_uniform_pos13_wrap.c" $rsrcs -o "$tmp/ri$p.so" &
    # shellcheck disable=SC2086
    gcc -shared -fPIC -O3 -march=native -mpopcnt -Wno-incompatible-pointer-types -w -DIS_AVX2 -DPARAMS=$p -DUSE_ICCS -I"$AVX" -I"$AVX/keccak4x" "$here/reproduce_reject_uniform_pos13_wrap.c" $asrcs -o "$tmp/ai$p.so" &
    # shellcheck disable=SC2086
    gcc -shared -fPIC -O3 -Wno-incompatible-pointer-types -w -DPARAMS=$p -DUSE_SHA3 -I"$REF" "$here/reproduce_reject_uniform_pos13_wrap.c" $rsrcs -o "$tmp/rs$p.so" &
    # shellcheck disable=SC2086
    gcc -shared -fPIC -O3 -march=native -mpopcnt -Wno-incompatible-pointer-types -w -DIS_AVX2 -DPARAMS=$p -DUSE_SHA3 -I"$AVX" -I"$AVX/keccak4x" "$here/reproduce_reject_uniform_pos13_wrap.c" $asrcs -o "$tmp/as$p.so" &
    wait
    echo "Aigis-Sig+-$roman:"
    "$tmp/driver" "$tmp/ri$p.so" "$tmp/ai$p.so" "$tmp/rs$p.so" "$tmp/as$p.so" "$iccs_s" "$sha3_ms" "$sha3_ks" || bad "Set $roman runtime check failed"
done

# 3. Synthetic overrun check on unmodified Reference poly.c:reject_uniform
cat > "$tmp/ov.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "poly.c"
int main(void) {
    int32_t a[PARAM_N];
    uint8_t b38[38], b37[37];
    memset(b38, 0xFF, sizeof(b38));
    memset(b37, 0xFF, sizeof(b37));
    int32_t c1 = PARAM_N - 1, c2 = PARAM_N - 1;
    int32_t p1 = reject_uniform(a, &c1, PARAM_N, b38, 38);
    int32_t p2 = reject_uniform(a, &c2, PARAM_N, b37, 37);
    printf("synthetic reject_uniform overrun: buflen=38->pos=%d(len-pos=%d), buflen=37->pos=%d(len-pos=%d)\n",
           p1, 38 - p1, p2, 37 - p2);
    return (p1 == 39 && p2 == 39) ? 0 : 1;
}
EOF
REF1="$I/Reference_Implementation/Aigis-Sig+-I"
gcc -O2 -Wno-incompatible-pointer-types -w -DPARAMS=1 -DUSE_ICCS -I"$REF1" "$tmp/ov.c" \
    "$REF1/hashkdf.c" "$REF1/auxfunc.c" "$REF1/drng.c" "$REF1/fips202.c" "$REF1/ntt.c" "$REF1/reduce.c" "$REF1/rounding.c" \
    -o "$tmp/ov" || bad "overrun check build failed"
"$tmp/ov" || bad "synthetic overrun check failed"

# 4. Exact analytic probabilities (standard library python3 -B)
PYTHONDONTWRITEBYTECODE=1 python3 -B - << 'PY' || bad "analytic check failed"
from math import comb, log2
from collections import defaultdict
Q, M = 4171777, 1 << 22
p_acc, p_rej = Q / M, (M - Q) / M
p4 = [comb(4, a) * (p_acc**a) * (p_rej**(4 - a)) for a in range(5)]
def run_dp(rate, init_pos, init_buflen, init_cands):
    init = {k: comb(init_cands, k) * (p_rej**k) * (p_acc**(init_cands - k)) for k in range(80)}
    p_div = p_ov = 0.0
    states = defaultdict(float)
    if init_buflen == 0:
        for k, pr in init.items():
            if k >= 1: states[(0, k, False)] = pr
    else:
        inner = {(init_pos, (512 - init_cands) + k, False): pr for k, pr in init.items()}
        while inner:
            nxt = defaultdict(float)
            for (pos, dd, dv), pr in inner.items():
                if pr < 1e-120 or dd == 0:
                    if dd == 0 and dv: p_div += pr
                    continue
                if pos + 11 > init_buflen:
                    rem = init_buflen - pos
                    if rem < 0: p_ov += pr
                    else: states[(rem, dd, dv)] += pr
                    continue
                if dd >= 4:
                    for a in range(5): nxt[(pos + 11, dd - a, dv)] += pr * p4[a]
                else:
                    for a in range(5):
                        if a >= dd:
                            if dv: p_div += pr * p4[a]
                        else: nxt[(pos + 13, dd - a, True)] += pr * p4[a]
            inner = nxt
    for _ in range(12):
        nstates = defaultdict(float)
        for (rem, d, dv), pr0 in states.items():
            if pr0 < 1e-120: continue
            bl = rem + rate
            inner = {(0, d, dv): pr0}
            while inner:
                nxt = defaultdict(float)
                for (pos, dd, dv2), pr in inner.items():
                    if pr < 1e-120 or dd == 0:
                        if dd == 0 and dv2: p_div += pr
                        continue
                    if pos + 11 > bl:
                        r2 = bl - pos
                        if r2 < 0: p_ov += pr
                        else: nstates[(r2, dd, dv2)] += pr
                        continue
                    if dd >= 4:
                        for a in range(5): nxt[(pos + 11, dd - a, dv2)] += pr * p4[a]
                    else:
                        for a in range(5):
                            if a >= dd:
                                if dv2: p_div += pr * p4[a]
                            else: nxt[(pos + 13, dd - a, True)] += pr * p4[a]
                inner = nxt
        states = nstates
    return p_div, p_ov

d_iccs, ov_iccs = run_dp(32, 0, 0, 512)
d_sha3, ov_sha3 = run_dp(168, 127 * 11, 9 * 168, 508)
print(f"analytic rates: div={d_iccs:.4e}/poly (1 in {1/d_iccs:.1f}; keys I/II/III = 1 in {1/(1-(1-d_iccs)**4):.0f} / {1/(1-(1-d_iccs)**16):.0f} / {1/(1-(1-d_iccs)**56):.0f}); overrun USE_ICCS=2^{log2(ov_iccs):.2f}/poly, USE_SHA3=2^{log2(ov_sha3):.2f}/poly")
assert abs(d_iccs - d_sha3) < 1e-10 and abs(d_iccs - 4.103086e-5) < 1e-9
PY

echo "CONFIRMED $id: reject_uniform advances pos by 13 instead of 11 across 9 trees, breaking Algorithm 22 conformance and REF/AVX2 -DUSE_SHA3 interoperability at all three sets; matrix distribution stays uniform and negative-length overrun is ~2^-130 (USE_ICCS) / 2^-126 (USE_SHA3) per polynomial"
exit 0
