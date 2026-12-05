#!/bin/sh
# kex-03 (CreTAKE-K2K-ZEN256): the embedded ZEN_256 primitive adds unreduced
# base_mul products through seven inverse-NTT levels in int16_t
# (Common/primitives/kem/ZEN_256/ntt.c:95-96, :198), so honest sums wrap.
#
# Builds CreTAKE-K2K-ZEN256 with the Makefile flags (plus -fPIC -shared) from the
# reference tree, the optimized tree, and an "exact" copy of the reference whose
# ntt.c:95-96 replace an out-of-range sum by its residue mod q.
# 1. Three pinned honest reference sessions derive different keys although every
#    call reports success: the responder's c2 (initiator's ephemeral key), c1
#    (initiator's long-term key) and the initiator's ct_j (responder's long-term
#    key) do not decrypt.  The exact copy agrees on all three.
# 2. 1,000 sessions per initiator/responder pair: reference-optimized and
#    reference-exact pairs disagree, the exact and optimized self-pairs do not.
# NGCC_LONG=1 runs 1.4 million reference self-sessions on 14 processes (about
# 3 minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-03-15
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks AVX2"; exit 77; }
X='kex-03/Implementations'
rk="$X/Reference_Implementation/Common/primitives/kem/ZEN_256"
ok="$X/Optimized_Implementation/Common/primitives/kem/ZEN_256"
rp="$X/Reference_Implementation/CreTAKE256/CreTAKE-K2K-ZEN256"
op="$X/Optimized_Implementation/CreTAKE256/CreTAKE-K2K-ZEN256"
for d in "$rk" "$ok" "$rp" "$op"; do [ -d "$d" ] || bad "$d not found"; done
driver="$here/reproduce_zen256_intt.c"
root=$(pwd)
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

line() { sed -n "$2p" "$1" | tr -d '\r' | sed 's/^[[:space:]]*//'; }
[ "$(line "$rk/ntt.c" 95)" = 'a[j] = (t + a[j + len]);' ] || bad "$rk/ntt.c:95 changed"
[ "$(line "$rk/ntt.c" 96)" = 'a[j + len] = t - a[j + len];' ] || bad "$rk/ntt.c:96 changed"
[ "$(line "$rk/ntt.c" 198)" = 'r[7] = s07 + s16 + s25 + s34;' ] || bad "$rk/ntt.c:198 changed"
[ "$(line "$rk/pke.c" 106)" = 'poly_intt(t0);' ] && [ "$(line "$rk/pke.c" 134)" = 'poly_intt(t1);' ] || bad "$rk/pke.c:106,134 changed"
[ "$(line "$ok/pke.c" 130)" = 'poly_intt(t0, inttdata);' ] || bad "$ok/pke.c:130 changed"
[ "$(line "$rp/twokem.c" 88)" = 'pke_enc(pk2, m, seed_enc, c2);' ] && [ "$(line "$rp/twokem.c" 122)" = 'pke_dec(sk2, c2, m);' ] || bad "$rp/twokem.c:88,122 changed"
echo 'source: ZEN_256 base_mul sums unreduced products (ntt.c:198) and poly_intt adds them in int16_t (ntt.c:95-96); K2K-ZEN256 calls them three times per session'

mkdir -p "$scratch/exact"
awk '{print} /^#include "ntt.h"/ {print "#define ZRED(v) ((int16_t)(((v) < -32768 || (v) > 32767) ? (v) % ZEN_Q : (v)))"}' "$rk/ntt.c" | tr -d '\r' |
    sed -e 's/^\( *\)a\[j\] = (t + a\[j + len\]);/\1a[j] = ZRED((int32_t)t + a[j + len]);/' \
        -e 's/^\( *\)a\[j + len\] = t - a\[j + len\];/\1a[j + len] = ZRED((int32_t)t - a[j + len]);/' >"$scratch/exact/ntt.c"
[ "$(grep -c 'ZRED((int32_t)t' "$scratch/exact/ntt.c")" = 2 ] || bad 'could not build the exact copy'

pf='-std=c99 -O2 -w -fPIC'
okf='-O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -std=c99 -w -fPIC'
# build NAME KEMDIR KEMFLAGS PROTODIR NTT
build() {
    o="$scratch/$1"; mkdir -p "$o"
    for f in sample.c poly.c symmetric.c pke.c KEM_AlgorithmInstance.c; do
        (cd "$2" && gcc $3 -I. -c "$f" -o "$o/k_${f%.c}.o") || return 1
    done
    (cd "$2" && gcc $3 -I. -c "$5" -o "$o/k_ntt.o") || return 1
    for f in KEX_AlgorithmInstance.c twokem.c auxfunc.c drng.c secure_bzero.c; do
        (cd "$4" && gcc $pf -I. -I"$root/$2" -c "$f" -o "$o/p_${f%.c}.o") || return 1
    done
    (cd "$4" && gcc $pf -I. -DZEN_SHIM -c "$driver" -o "$o/shim.o") || return 1
    gcc -shared -o "$scratch/$1.so" "$o"/*.o
}
{ build ref "$rk" "$pf" "$rp" ntt.c && build exact "$rk" "$pf" "$rp" "$scratch/exact/ntt.c" &&
  build avx2 "$ok" "$okf" "$op" ntt.S; } >"$scratch/b.log" 2>&1 || { cat "$scratch/b.log"; bad 'build failed'; }
gcc -O2 -w -o "$scratch/drv" "$driver" -ldl || bad 'driver build failed'

"$scratch/drv" fixtures "$scratch/ref.so" "$scratch/exact.so" 278235 446273 1201927 >"$scratch/o" 2>&1 || { cat "$scratch/o"; bad 'fixture run failed'; }
cat "$scratch/o"
grep -q '^FIXTURES confirmed=3/3 bad_rc=0$' "$scratch/o" || bad 'pinned reference session mismatches not reproduced'
echo "ATTACK $id CreTAKE-K2K-ZEN256 reference CONFIRMED: 3 pinned honest sessions derive different keys with every call reporting success; the exact-arithmetic copy agrees"

"$scratch/drv" sweep "$scratch/ref.so" "$scratch/exact.so" "$scratch/avx2.so" 1000 >"$scratch/o" 2>&1 || { cat "$scratch/o"; bad 'sweep failed'; }
cat "$scratch/o"
s=$(cat "$scratch/o")
num() { echo "$s" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
[ "$(num bad_rc)" = 0 ] && [ "$(num 'exact>exact')" = 0 ] && [ "$(num 'avx2>avx2')" = 0 ] || bad 'unexpected control failure'
x=$(( $(num 'ref>avx2') + $(num 'avx2>ref') + $(num 'ref>exact') + $(num 'exact>ref') ))
[ "$x" -gt 0 ] || bad 'no cross-build mismatch in the sweep'
echo "ATTACK $id CreTAKE-K2K-ZEN256 reference/optimized CONFIRMED: ref>avx2=$(num 'ref>avx2') avx2>ref=$(num 'avx2>ref') ref>exact=$(num 'ref>exact') exact>ref=$(num 'exact>ref') of 1000 sessions each; exact and AVX2 self-pairs agree"

if [ "${NGCC_LONG:-0}" = 1 ]; then
    i=0
    while [ $i -lt 14 ]; do "$scratch/drv" self "$scratch/ref.so" $((140000 + i * 100000)) 100000 >"$scratch/self$i" 2>&1 & i=$((i + 1)); done
    wait
    grep -h '^mismatch' "$scratch"/self*
    m=$(cat "$scratch"/self* | sed -n 's/^SELF .* mismatches=\([0-9]*\) .*/\1/p' | awk '{s += $1} END {print s + 0}')
    echo "LONG reference self-sessions=1400000 (sessions 140000-1539999) mismatches=$m"
    [ "$m" -gt 0 ] || bad 'no reference self-session mismatch in the long run'
fi
exit 0
