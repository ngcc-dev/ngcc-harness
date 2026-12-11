#!/bin/sh
# TSUOV-512 AVX2 verifier: VECTOR_mul_MATRIX accumulates final0 = acc00 +
# 3*acc11 in unsigned 16-bit lanes that reach 57,600 at N = 230, but
# hsum_avx2_epi16 adds them with _mm256_madd_epi16, which reads each lane as
# signed. A lane above 32,767 loses 65,536 = 2 mod 31, so a coefficient of
# s^T P_i is wrong and an honest signature is rejected.
#
# Checks the cited lines in all six optimized trees and the TSUOV-512
# parameters. Unit test: the shipped fast_matrix_opt.c, built with the CMake
# flags (-O3 -march=x86-64 -mavx2 -mtune=native -flto), must miscompute an
# all-30 product at N = 230 and compute it correctly at N = 119 and 64
# (TSUOV-256/128, controls); a copy with only the horizontal sum zero-extended
# must compute N = 230 correctly (control). End to end: one key from a fixed
# ICCS DRNG seed signs six messages. The optimized TSUOV-512 build must reject
# the sixth and accept the first five (control). The reference build (Makefile
# flags, -std=c99 -O2) must produce byte-identical public key and signatures
# and accept all six, and so must the optimized build with the zero-extended
# sum (controls). About one minute.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-31-11: gcc unavailable'; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo 'SKIP sign-31-11: no AVX2 on this CPU'; exit 77; }
bad() { echo "NOT CONFIRMED sign-31-11: $1"; exit 1; }

top=sign-31/Implementations
hs='    __m256i sum32_256 = _mm256_madd_epi16(x, v_one);'
f0='        __m256i final0 = _mm256_add_epi16(acc00, _mm256_mullo_epi16(acc11, v_const3));'
gd='    if(V_cols >= 291) {'
trees=0
for pkg in Reference_Implementation Performance_Optimized_Implementation; do
    for d in "$top/Digital_Signature-TSUOV-x86-$pkg/API_PKC/Implementations/Optimized_Implementation"/TSUOV_*; do
        grep -Fxq "$hs" "$d/fast_matrix_opt.c" && grep -Fxq "$f0" "$d/fast_matrix_opt.c" &&
            grep -Fxq "$gd" "$d/fast_matrix_opt.c" || bad "$d differs from the archive"
        trees=$((trees + 1))
    done
done
[ "$trees" = 6 ] || bad "expected 6 optimized trees, found $trees"
impl="$top/Digital_Signature-TSUOV-x86-Reference_Implementation/API_PKC/Implementations"
opt="$impl/Optimized_Implementation/TSUOV_512"
grep -Fq 'VECTOR_mul_MATRIX((uint8_t *)sig->s[k1], (uint8_t *)Pi, (uint8_t *)sk1_Pi, TSUOV_N, TSUOV_N,' "$opt/tsuov.c" &&
    grep -Fxq '#define TSUOV_V 218' "$opt/tsuov_params.h" && grep -Fxq '#define TSUOV_O 12' "$opt/tsuov_params.h" ||
    bad "$opt differs from the archive"
echo 'source: signed _mm256_madd_epi16 horizontal sum of 16-bit final0 lanes in all 6 optimized trees; TSUOV_Verify calls it with N = 230 at TSUOV-512'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
driver=$here/reproduce_avx2_hsum_sign.c
oflags='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99'
ulimit -s unlimited 2>/dev/null || ulimit -s 65536 2>/dev/null
mkdir "$scratch/opt" "$scratch/fix" "$scratch/ref" || exit 2
cp "$opt"/*.c "$opt"/*.h "$scratch/opt/" && cp "$opt"/*.c "$opt"/*.h "$scratch/fix/" &&
    cp "$impl/Reference_Implementation/TSUOV_512"/*.c "$impl/Reference_Implementation/TSUOV_512"/*.h "$scratch/ref/" ||
    bad "copy failed"
sed -i 's|_mm256_madd_epi16(x, v_one);|_mm256_add_epi32(_mm256_and_si256(x, _mm256_set1_epi32(0xFFFF)), _mm256_srli_epi32(x, 16)); (void)v_one;|' \
    "$scratch/fix/fast_matrix_opt.c"
grep -Fq '_mm256_srli_epi32(x, 16)' "$scratch/fix/fast_matrix_opt.c" || bad "patch failed"
osrcs=$(cd "$opt" && ls *.c | grep -v '^KAT_SIG\.c$')
# shellcheck disable=SC2086
{
    (cd "$scratch/opt" && gcc $oflags -w -I. -DUNIT -o unit fast_matrix_opt.c "$driver" &&
        gcc $oflags -w -I. -DTSUOV_VARIANT=512 -o api $osrcs "$driver" -lm) &&
    (cd "$scratch/fix" && gcc $oflags -w -I. -DUNIT -o unit fast_matrix_opt.c "$driver" &&
        gcc $oflags -w -I. -DTSUOV_VARIANT=512 -o api $osrcs "$driver" -lm) &&
    (cd "$scratch/ref" && gcc -std=c99 -O2 -w -I. -DTSUOV_VARIANT=512 -o api tsuov_core.c mgf.c Fql.c \
        SIG_AlgorithmInstance.c auxfunc.c drng.c "$driver" -lm)
} 2>"$scratch/cc" || { cat "$scratch/cc"; bad "build failed"; }

u=$("$scratch/opt/unit") || bad "unit test failed to run"
echo "$u" | sed 's/^/shipped unit: /'
uf=$("$scratch/fix/unit") || bad "patched unit test failed to run"
echo "$uf" | sed 's/^/patched unit: /'
echo "$u" | grep -q '^N=230 .* MISMATCH$' || bad "shipped VECTOR_mul_MATRIX is correct at N = 230"
[ "$(echo "$u" | grep -c ' match$')" = 2 ] || bad "control: shipped VECTOR_mul_MATRIX wrong at N = 119 or 64"
[ "$(echo "$uf" | grep -c ' match$')" = 3 ] || bad "control: patched VECTOR_mul_MATRIX still wrong"

o=$("$scratch/opt/api" 7 26 5) || bad "optimized run failed"
f=$("$scratch/fix/api" 7 26 5) || bad "patched run failed"
r=$("$scratch/ref/api" 7 26 5) || bad "reference run failed"
echo "$o" | sed 's/^/optimized: /'
echo "$f" | sed 's/^/patched:   /'
echo "$r" | sed 's/^/reference: /'
strip() { echo "$1" | sed 's/ verify -\{0,1\}[0-9]*$//'; }
[ "$(strip "$o")" = "$(strip "$r")" ] && [ "$(strip "$f")" = "$(strip "$r")" ] ||
    bad "public keys or signatures differ between builds"
[ "$(echo "$r" | grep -c ' verify 0$')" = 6 ] || bad "control: reference verifier rejected an honest signature"
[ "$(echo "$f" | grep -c ' verify 0$')" = 6 ] || bad "control: patched optimized verifier rejected an honest signature"
[ "$(echo "$o" | head -5 | grep -c ' verify 0$')" = 5 ] || bad "control: optimized verifier rejected messages 0-4"
echo "$o" | tail -1 | grep -q '^msg 5 .* verify -1$' || bad "optimized verifier accepted message 5"
echo 'ATTACK sign-31-11 TSUOV-512 CONFIRMED: the AVX2 verifier rejects an honest signature that the reference verifier and the zero-extended AVX2 sum accept'
exit 0
