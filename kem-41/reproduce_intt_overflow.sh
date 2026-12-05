#!/bin/sh
# kem-41 (ZEN_256): base_mul leaves products unreduced and poly_intt adds them
# through seven butterfly levels in int16_t, so honest sums wrap modulo 2^16.
#
# 1. Source: reference ntt.c:95-96 store the butterfly sum and difference in
#    int16_t without reduction, ntt.c:198 adds four unreduced products, and
#    pke.c:105-106 and :133-134 apply poly_intt right after poly_basemul_ntt in
#    encryption and decryption; the AVX2 pke.c:129-130 does the same.
# 2. Builds with the Makefile flags (plus -fPIC -shared, to load several builds
#    in one process): reference (GCC and Clang), x86AVX2, and an "exact" copy of
#    the reference whose ntt.c:95-96 replace an out-of-range sum by its residue
#    mod q, which changes nothing unless the original would wrap.
# 3. Pinned DRNG seeds: three honest encapsulations that the reference itself
#    decapsulates with kem_dec returning 0 and a different key; the exact copy
#    round-trips the same seeds.  A 3,000-trial sweep shows reference and AVX2
#    ciphertexts that differ from the exact ones and the resulting cross-build
#    failures.  NGCC_LONG=1 adds a 4 x 500,000-encapsulation rate run.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-41-8
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks AVX2"; exit 77; }
r='kem-41/Implementations/Reference_Implementation/ZEN_256'
o='kem-41/Implementations/Optimized_Implementation/x86AVX2/ZEN_256'
[ -d "$r" ] && [ -d "$o" ] || bad 'ZEN_256 trees not found'
driver="$here/reproduce_intt_overflow.c"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

line() { sed -n "$2p" "$1" | tr -d '\r' | sed 's/^[[:space:]]*//'; }
[ "$(line "$r/ntt.c" 95)" = 'a[j] = (t + a[j + len]);' ] || bad "$r/ntt.c:95 changed"
[ "$(line "$r/ntt.c" 96)" = 'a[j + len] = t - a[j + len];' ] || bad "$r/ntt.c:96 changed"
[ "$(line "$r/ntt.c" 198)" = 'r[7] = s07 + s16 + s25 + s34;' ] || bad "$r/ntt.c:198 changed"
[ "$(line "$r/pke.c" 105)" = 'poly_basemul_ntt(t0, h, s);' ] && [ "$(line "$r/pke.c" 106)" = 'poly_intt(t0);' ] || bad "$r/pke.c:105-106 changed"
[ "$(line "$r/pke.c" 133)" = 'poly_basemul_ntt(t1, t0, f);' ] && [ "$(line "$r/pke.c" 134)" = 'poly_intt(t1);' ] || bad "$r/pke.c:133-134 changed"
[ "$(line "$o/pke.c" 129)" = 'poly_basemul_ntt(t0, h, s, muldata);' ] && [ "$(line "$o/pke.c" 130)" = 'poly_intt(t0, inttdata);' ] || bad "$o/pke.c:129-130 changed"
grep -q '^#define ZEN_Q 769' "$r/params.h" && grep -q '^#define ZEN_N 1024' "$r/params.h" || bad 'ZEN_256 params changed'
echo 'source: base_mul sums unreduced products (ntt.c:198) and poly_intt adds them in int16_t for seven levels (ntt.c:95-96)'

# exact copy: replace an out-of-range butterfly value by its residue mod q
mkdir -p "$scratch/exact"
awk '{print} /^#include "ntt.h"/ {print "#define ZRED(v) ((int16_t)(((v) < -32768 || (v) > 32767) ? (v) % ZEN_Q : (v)))"}' "$r/ntt.c" | tr -d '\r' |
    sed -e 's/^\( *\)a\[j\] = (t + a\[j + len\]);/\1a[j] = ZRED((int32_t)t + a[j + len]);/' \
        -e 's/^\( *\)a\[j + len\] = t - a\[j + len\];/\1a[j + len] = ZRED((int32_t)t - a[j + len]);/' >"$scratch/exact/ntt.c"
[ "$(grep -c 'ZRED((int32_t)t' "$scratch/exact/ntt.c")" = 2 ] || bad 'could not build the exact copy'

rs='auxfunc.c drng.c sample.c poly.c symmetric.c pke.c KEM_AlgorithmInstance.c'
rf='-std=c99 -O2 -w -fPIC -shared'
of='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -w -fPIC -shared'
clang=''
for c in clang-21 clang; do
    command -v "$c" >/dev/null 2>&1 && "$c" -dumpmachine 2>/dev/null | grep -q '^x86_64' && { clang=$c; break; }
done
(cd "$r" && gcc $rf -I. -DZEN_SHIM -o "$scratch/ref.so" $rs ntt.c "$driver" &&
    gcc $rf -I. -DZEN_SHIM -o "$scratch/exact.so" $rs "$scratch/exact/ntt.c" "$driver" &&
    { [ -z "$clang" ] || "$clang" $rf -I. -DZEN_SHIM -o "$scratch/refclang.so" $rs ntt.c "$driver"; }) >"$scratch/b.log" 2>&1 || { cat "$scratch/b.log"; bad 'reference build failed'; }
(cd "$o" && gcc $of -I. -DZEN_SHIM -o "$scratch/avx2.so" auxfunc.c drng.c sample.c ntt.S poly.c symmetric.c pke.c KEM_AlgorithmInstance.c "$driver") >"$scratch/b.log" 2>&1 || { cat "$scratch/b.log"; bad 'AVX2 build failed'; }
gcc -O2 -w -o "$scratch/drv" "$driver" -ldl || bad 'driver build failed'

second=''; [ -n "$clang" ] && second="$scratch/refclang.so"
"$scratch/drv" fixtures "$scratch/ref.so" "$scratch/exact.so" $second >"$scratch/o" 2>&1 || { cat "$scratch/o"; bad 'fixture run failed'; }
cat "$scratch/o"
grep -q '^FIXTURES confirmed=3/3 bad_rc=0$' "$scratch/o" || bad 'pinned reference self-failures not reproduced'
echo "ATTACK $id ZEN_256 reference CONFIRMED: 3 pinned honest encapsulations decapsulate to a different key with kem_dec returning 0; the exact-arithmetic copy round-trips them${clang:+; $clang build identical}"

"$scratch/drv" sweep "$scratch/ref.so" "$scratch/exact.so" "$scratch/avx2.so" 3000 >"$scratch/o" 2>&1 || { cat "$scratch/o"; bad 'sweep failed'; }
cat "$scratch/o"
s=$(cat "$scratch/o")
num() { echo "$s" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
[ "$(num keypair_diff)" = 0 ] && [ "$(num ss_diff)" = 0 ] && [ "$(num bad_rc)" = 0 ] || bad 'builds disagree on keys or return codes'
[ "$(num 'exact>exact')" = 0 ] || bad 'exact copy failed an honest trial'
[ "$(num ct_ref_ne_exact)" -gt 0 ] && [ "$(num 'ref>exact')" -gt 0 ] && [ "$(num 'exact>ref')" -gt 0 ] || bad 'no reference/exact disagreement in the sweep'
echo "ATTACK $id ZEN_256 reference CONFIRMED: $(num ct_ref_ne_exact) of 3000 reference ciphertexts differ from exact arithmetic; exact>ref and ref>exact decapsulations fail silently in $(num 'exact>ref') and $(num 'ref>exact') trials"
[ "$(num ct_avx2_ne_exact)" -gt 0 ] && echo "ATTACK $id ZEN_256 x86AVX2 CONFIRMED: $(num ct_avx2_ne_exact) of 3000 AVX2 ciphertexts differ from exact arithmetic"

if [ "${NGCC_LONG:-0}" = 1 ]; then
    for k in 100 101 102 103; do "$scratch/drv" rate "$scratch/ref.so" "$scratch/exact.so" $k 500000 >"$scratch/rate$k" 2>&1 & done
    wait
    cat "$scratch"/rate*
    awk '{for (i = 2; i <= NF; i++) { split($i, a, "="); s[a[1]] += a[2] } }
         END { printf "LONG encapsulations=%d ct_ref_ne_exact=%d ref_self_fail=%d exact_self_fail=%d\n", s["n"], s["ct_ref_ne_exact"], s["ref_self_fail"], s["exact_self_fail"] }' "$scratch"/rate* | tee "$scratch/sum"
    grep -q 'ref_self_fail=0 ' "$scratch/sum" && bad 'no reference self-failure in the long run'
    grep -q 'exact_self_fail=0$' "$scratch/sum" || bad 'exact copy failed in the long run'
    echo "ATTACK $id ZEN_256 reference CONFIRMED: long run $(sed 's/^LONG //' "$scratch/sum")"
fi
exit 0
