#!/bin/sh
# sign-08-11 (verification path): poly_challenge absorbs highbits || mu with
# sm3_xof_absorb_twice, whose own fixed-size malloc clears the state and returns
# nothing on failure (symmetric.c:19-23). The verifier's recomputed challenge
# is then one public constant c*, and a signature carrying c* verifies for any
# message under any public key.
#
# Checks the wrapper and the challenge call in the nine SM3 trees, then builds
# each reference set (and each AVX2 set on an AVX2 CPU) with malloc wrapped.
# Controls: the forged signature without the failure, an honest signature under
# the failure, and c* with one coefficient moved are rejected. About 20 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-08-11
cc=${CC:-cc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }

impl=sign-08/Implementations
n=0
for d in $impl/Reference_Implementation/DARTS128 $impl/Reference_Implementation/DARTS256 \
         $impl/Reference_Implementation/DARTS512 $impl/Optimized_Implementation/DARTS_AVX2/DARTS128 \
         $impl/Optimized_Implementation/DARTS_AVX2/DARTS256 $impl/Optimized_Implementation/DARTS_AVX2/DARTS512 \
         $impl/Optimized_Implementation/DARTS_neon/DARTS128 $impl/Optimized_Implementation/DARTS_neon/DARTS256 \
         $impl/Optimized_Implementation/DARTS_neon/DARTS512; do
    grep -qF 'uint8_t *combined = (uint8_t *)malloc(total);' "$d/symmetric.c" &&
    grep -qF 'poly_challenge(&c1, buf, mu);        // Regenerate challenge polynomial c1' "$d/sign.c" &&
    { grep -qF 'sm3_xof_absorb_twice(&state, highbits,' "$d/poly.c" || grep -qF 'xof256_absorbe_twice(&state, highbits,' "$d/poly.c"; } &&
    n=$((n + 1))
done
if [ "$n" -ne 9 ]; then
    echo "NOT CONFIRMED $id (verification): wrapper or challenge lines found in $n of 9 SM3 trees"; exit 1
fi
echo "source: the verifier's challenge recomputation absorbs highbits || mu through the allocating sm3_xof_absorb_twice in all 9 SM3 trees"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
ref="sign.c packing.c polyvec.c poly.c ntt.c reduce.c sampler.c encoding.c polyfix.c polymat.c fft.c fixpoint.c symmetric.c drng.c auxfunc.c"
avx="sign.c packing.c polyvec.c poly.c ntt.c consts.c sampler.c samplerx4.c encoding.c polyfix.c polymat.c fft.c fixpoint.c symmetric.c drng.c auxfunc.c f1600x4.S"
targets="ref:128 ref:256 ref:512"
if grep -qw avx2 /proc/cpuinfo 2>/dev/null; then
    targets="$targets avx2:128 avx2:256 avx2:512"
else
    echo "SKIP $id AVX2 trees: CPU lacks AVX2 (reference trees still tested)"
fi
build() {
    t=$1; s=$2
    if [ "$t" = ref ]; then d="$impl/Reference_Implementation/DARTS$s"; srcs=$ref; name="DARTS$s"
    else d="$impl/Optimized_Implementation/DARTS_AVX2/DARTS$s"; srcs=$avx; name="DARTS$s-AVX2"; fi
    files=""; for f in $srcs; do files="$files $d/$f"; done
    # shellcheck disable=SC2086
    "$cc" -O3 -march=native -mtune=native -std=gnu99 -fcommon -w -I"$d" "-DDARTS_NAME=\"$name\"" \
        -Wl,--wrap=malloc -o "$tmp/t_$t$s" "$here/reproduce_verify_challenge_fault.c" $files -lm \
        > "$tmp/build_$t$s.log" 2>&1
}
set -- $targets
while [ $# -gt 0 ]; do
    for k in 1 2; do
        [ $# -gt 0 ] || break
        build "${1%%:*}" "${1#*:}" &
        shift
    done
    wait
done
status=0
for x in $targets; do
    t=${x%%:*}; s=${x#*:}
    if [ "$t" = ref ]; then label="DARTS$s"; else label="DARTS$s-AVX2"; fi
    [ -x "$tmp/t_$t$s" ] || { cat "$tmp/build_$t$s.log"; echo "NOT CONFIRMED $id $label: build failed"; status=1; continue; }
    if "$tmp/t_$t$s" > "$tmp/out" 2>/dev/null; then
        cat "$tmp/out"
        echo "ATTACK $id $label CONFIRMED: with the verifier's fixed-size challenge allocation failed, a signature carrying the public c* verifies for any message and public key"
    else
        cat "$tmp/out"; echo "NOT CONFIRMED $id $label: see output above"; status=1
    fi
done
exit "$status"
