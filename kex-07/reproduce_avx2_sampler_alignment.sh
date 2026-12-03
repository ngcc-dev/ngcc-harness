#!/bin/sh
# kex-07 (AVX2): poly_bias8_ternary reads up to 12 bytes past its stack buffer,
# and NTT_Y lacks the 32-byte alignment its _mm256_load_si256 loads require.
#
# 1. Source: in all 9 AVX2 trees, sample.c:352 loads 16 bytes at
#    buf + 2N/8 + 4i (i < N/32) from the 3N/8-byte buf, and poly.c defines
#    NTT_Y without ALIGN(32) and reads it with _mm256_load_si256.
# 2. AddressSanitizer (gcc): kex_init_a in NEV-AKE-C2, -C2-c, -C3 and -C3-c
#    must report a 16-byte READ in poly_bias8_ternary past 'buf'; AVX2
#    NEV-AKE-C1 must complete a clean exchange.
# 3. Alignment (x86 clang, the Makefile's CFLAGS): every build that places
#    NTT_Y at 16 mod 32 must die of SIGSEGV, every build at 0 mod 32 must
#    agree, and the same builds with only ALIGN(32) added to NTT_Y must all
#    agree. That part is skipped if no x86 clang is found (set CLANG).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-07-4
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo 2>/dev/null ||
    { echo "SKIP $id: CPU lacks AVX2/BMI2"; exit 77; }
avx="kex-07/Implementations and Test_Vectors/Implementations/Optimized_Implementation/avx2"
[ -d "$avx" ] || bad 'AVX2 tree not found'
driver="$here/reproduce_avx2_sampler_alignment.c"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ASAN_OPTIONS=detect_leaks=0
export ASAN_OPTIONS

sets='NEV-AKE-C1-c:1 NEV-AKE-C2-c:2 NEV-AKE-C3-c:3 NEV-AKE-R1:4 NEV-AKE-R2:5 NEV-AKE-R3:6 NEV-AKE-C1:7 NEV-AKE-C2:8 NEV-AKE-C3:9'
for sp in $sets; do
    d="$avx/${sp%:*}"
    [ ! -f "$d/Makefile" ] || grep -q "PARAMS=${sp#*:} " "$d/Makefile" || bad "$d/Makefile PARAMS mapping changed"
    [ "$(sed -n 332p "$d/sample.c" | tr -d '\r' | tr -s ' \t' ' ')" = ' ALIGN(32) uint8_t buf[3 * PARAM_N / 8];' ] || bad "$d/sample.c:332 changed"
    [ "$(sed -n 352p "$d/sample.c" | tr -d '\r' | tr -s ' \t' ' ')" = ' t = _mm_loadu_si128(buf + pos + 4 * i);' ] || bad "$d/sample.c:352 changed"
    [ "$(grep -c '^int16_t NTT_Y\[NTT_DIM\] = ' "$d/poly.c")" = 4 ] || bad "$d/poly.c NTT_Y definitions changed"
    grep -Fq '_mm256_load_si256((const __m256i *)&NTT_Y[16 * i]);' "$d/poly.c" || bad "$d/poly.c NTT_Y load changed"
done
echo 'source: 9 AVX2 trees load 16 bytes at buf+2N/8+4i from a 3N/8-byte buf, and load an unaligned NTT_Y with _mm256_load_si256'

src='poly.c ntt.c owpke.c verify.c sample.c pack.c cca.c cpa.c owkem.c ake.c symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c kat_test/rng.c kat_test/drng.c kat_test/KEX_AlgorithmInstance.c'
x='-mavx2 -mpopcnt -mbmi2 -msse2 -Wno-incompatible-pointer-types -std=gnu99 -w'
for sp in NEV-AKE-C1:7 NEV-AKE-C2-c:2 NEV-AKE-C3-c:3 NEV-AKE-C2:8 NEV-AKE-C3:9; do
    s=${sp%:*}; p=${sp#*:}
    (cd "$avx/$s" && gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer $x -DPARAMS=$p -DUSE_ICCS -I. -Isymmetrics -Ikat_test \
        -o "$scratch/asan-$s" "$driver" $src) >"$scratch/asan-$s.log" 2>&1 &
done
wait
for s in NEV-AKE-C1 NEV-AKE-C2-c NEV-AKE-C3-c NEV-AKE-C2 NEV-AKE-C3; do
    [ -x "$scratch/asan-$s" ] || { cat "$scratch/asan-$s.log"; bad "ASan build of $s failed"; }
    "$scratch/asan-$s" >"$scratch/out" 2>&1; rc=$?
    if [ $s = NEV-AKE-C1 ]; then
        [ $rc = 0 ] && grep -q 'agree=1' "$scratch/out" || { cat "$scratch/out"; bad 'AVX2 NEV-AKE-C1 control not clean'; }
        continue
    fi
    grep -q '^READ of size 16' "$scratch/out" && grep -Eq 'in poly_bias8_ternary .*sample.c:352' "$scratch/out" &&
        grep -q 'in kex_init_a ' "$scratch/out" &&
        grep -q "'buf' (line 332) <== Memory access at offset" "$scratch/out" || { cat "$scratch/out"; bad "$s: no sampler over-read"; }
    echo "ATTACK $id $s CONFIRMED: kex_init_a reads 16 bytes at sample.c:352 past the stack buffer 'buf'"
done
echo 'control: AVX2 NEV-AKE-C1 (no poly_bias8_ternary) completes an exchange cleanly under AddressSanitizer'

cl=
for c in ${CLANG:-} clang clang-22 clang-21 clang-20 clang-19 clang-18; do
    command -v "$c" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' >"$scratch/t.c"
    "$c" -mavx2 -march=x86-64 -o "$scratch/t" "$scratch/t.c" >/dev/null 2>&1 && "$scratch/t" && { cl=$c; break; }
done
[ -n "$cl" ] || { echo "SKIP $id alignment: no x86 clang found (set CLANG)"; exit 0; }
cf='-mavx2 -mpopcnt -mbmi2 -msse2 -march=native -mtune=native -O3 -fomit-frame-pointer -std=c99 -Wno-incompatible-pointer-types -w'
for sp in $sets; do
    s=${sp%:*}; p=${sp#*:}; d="$avx/$s"
    mkdir -p "$scratch/fix-$s"
    sed 's/^int16_t NTT_Y\[NTT_DIM\]/ALIGN(32) int16_t NTT_Y[NTT_DIM]/' "$d/poly.c" >"$scratch/fix-$s/poly.c"
    (cd "$d" && "$cl" $cf -DPARAMS=$p -DUSE_ICCS -I. -Isymmetrics -Ikat_test -o "$scratch/cl-$s" $src "$driver" &&
        "$cl" $cf -DPARAMS=$p -DUSE_ICCS -I. -Isymmetrics -Ikat_test -o "$scratch/clfix-$s" \
            "$scratch/fix-$s/poly.c" $(echo "$src" | sed 's/^poly.c //') "$driver") >"$scratch/cl-$s.log" 2>&1 &
done
wait
mis=0
for sp in $sets; do
    s=${sp%:*}
    [ -x "$scratch/cl-$s" ] && [ -x "$scratch/clfix-$s" ] || { cat "$scratch/cl-$s.log"; bad "clang build of $s failed"; }
    "$scratch/cl-$s" >"$scratch/out" 2>/dev/null; rc=$?
    m=$(sed -n 's/^NTT_Y%32=//p' "$scratch/out")
    "$scratch/clfix-$s" >"$scratch/outf" 2>/dev/null && grep -q 'agree=1' "$scratch/outf" &&
        grep -q '^NTT_Y%32=0$' "$scratch/outf" || bad "$s: aligned-NTT_Y control failed"
    case $m in
        16) [ $rc = 139 ] || [ $rc = 11 ] || bad "$s: NTT_Y at 16 mod 32 but exit $rc"
            mis=$((mis + 1)); echo "ATTACK $id $s CONFIRMED: $cl build places NTT_Y at 16 mod 32 and dies of SIGSEGV; ALIGN(32) copy agrees" ;;
        0)  grep -q 'agree=1' "$scratch/out" || bad "$s: NTT_Y aligned but exchange failed"
            echo "$s: $cl build places NTT_Y at 0 mod 32 and agrees" ;;
        *)  bad "$s: unexpected NTT_Y offset '$m'" ;;
    esac
done
[ $mis -gt 0 ] || bad "no $cl build placed NTT_Y at 16 mod 32 on this toolchain"
echo "ATTACK $id alignment CONFIRMED: $mis of 9 $cl builds crash on the aligned NTT_Y load"
exit 0
