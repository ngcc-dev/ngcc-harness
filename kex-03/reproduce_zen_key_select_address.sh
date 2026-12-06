#!/bin/sh
# kex-03 (embedded ZEN key selection): with Clang, the masked selection between the
# re-derived key kr and the rejection key ssp at the end of kem_dec
# (KEM_AlgorithmInstance.c, mask and select lines below) becomes a cmov of the
# source pointer followed by a load from it, so the load address depends on the
# FO validity bit.
#
# 1. Source: the mask and select lines must match in the six CreTAKE ZEN copies
#    (Common/primitives/kem/ZEN_*), which CreTAKE links for kem_dec.
# 2. Taint: each copy is built with its Makefile flags (reference -O2;
#    optimized primitive -O3 -march=x86-64 -mavx2 ..., no LTO) under clang and gcc. A driver decapsulates a
#    valid and a tampered ciphertext with the secret key marked undefined.
#    Memcheck must report "Use of uninitialised value of size 8" at the select
#    line in the clang build of optimized ZEN_128 and reference ZEN_256, and
#    nothing at that line with gcc. The kem-41-3 decoder site in pke.c must be
#    reported in every build (taint control). A clang copy with a value barrier
#    on mask must be clean at the select line and derive the same keys.
# NGCC_LONG=1 checks all six trees.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-03-18
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=$(pwd)/kex-03/Implementations
[ -d "$impl/Reference_Implementation/Common/primitives/kem/ZEN_128" ] || bad 'tree not found'
for t in gcc valgrind; do command -v "$t" >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }; done
echo '#include <valgrind/memcheck.h>' | gcc -E -x c - >/dev/null 2>&1 || { echo "SKIP $id: valgrind/memcheck.h unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks AVX2"; exit 77; }
drv=$here/reproduce_zen_key_select_address.c
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

# tree mask-line select-line
trees="Reference_Implementation/Common/primitives/kem/ZEN_128 170 174
Reference_Implementation/Common/primitives/kem/ZEN_256 169 173
Reference_Implementation/Common/primitives/kem/ZEN_512 165 169
Optimized_Implementation/Common/primitives/kem/ZEN_128 161 165
Optimized_Implementation/Common/primitives/kem/ZEN_256 163 167
Optimized_Implementation/Common/primitives/kem/ZEN_512 162 166"
echo "$trees" | while read -r t m s; do
    f=$impl/$t/KEM_AlgorithmInstance.c
    sed -n "${m}p" "$f" | grep -qF 'mask = ((mask | (0u - mask)) >> 31);' || { echo "BADSRC $t:$m"; break; }
    sed -n "${s}p" "$f" | grep -qF 'ss[i] = (ssp[i] & (-mask)) | (kr[i] & (~(-mask)));' || { echo "BADSRC $t:$s"; break; }
done | grep -q BADSRC && bad 'cited source lines changed'
echo "source: kem_dec computes mask from the ciphertext comparison and selects ss[i] = (ssp[i] & -mask) | (kr[i] & ~-mask)"

cl=
for c in ${CLANG:-} clang clang-22 clang-21 clang-20 clang-19 clang-18; do
    command -v "$c" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' >"$scratch/t.c"
    "$c" -mavx2 -march=x86-64 -o "$scratch/t" "$scratch/t.c" >/dev/null 2>&1 && "$scratch/t" && { cl=$c; break; }
done
[ -n "$cl" ] || { echo "SKIP $id: no x86 clang found (set CLANG)"; exit 77; }
echo "clang: $("$cl" --version | head -1); gcc: $(gcc --version | head -1)"

build() {   # compiler tree-dir output
    case $2 in
        */Optimized_Implementation*) F='-O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -std=c99 -Wpedantic -Wall -Wextra'; n=ntt.S ;;
        *) F='-std=c99 -Wpedantic -Wall -Wextra -O2'; n=ntt.c ;;
    esac
    "$1" -I"$2" $F -g -w "$drv" "$2/auxfunc.c" "$2/drng.c" "$2/sample.c" "$2/$n" "$2/poly.c" "$2/symmetric.c" \
        "$2/pke.c" "$2/KEM_AlgorithmInstance.c" -o "$3" 2>"$3.log"
}
taint() {   # binary select-line -> "select=<n> pke=<n> run=..."
    valgrind --error-limit=no --num-callers=2 "$1" secret >"$1.out" 2>"$1.vg"
    awk '/Conditional jump or move|Use of uninitialised value/ { k = 1; next }
         k && /(at|by) 0x/ { s = $0; sub(/.*\(/, "", s); sub(/\).*/, "", s); sub(/.*\//, "", s); print s; k = 0 }' "$1.vg" >"$1.sites"
    echo "select=$(grep -c "^KEM_AlgorithmInstance\.c:$2\$" "$1.sites") pke=$(grep -c '^pke\.c:' "$1.sites") run=$(tr '\n' ' ' <"$1.out" | sed 's/ret=0 //g; s/ $//')"
}
sel="Optimized_Implementation/Common/primitives/kem/ZEN_128 Reference_Implementation/Common/primitives/kem/ZEN_256"
[ "${NGCC_LONG:-0}" = 1 ] && sel=$(echo "$trees" | awk '{print $1}')
ok=1; n=0
for t in $sel; do
    s=$(echo "$trees" | awk -v t="$t" '$1 == t {print $3}'); m=$(echo "$trees" | awk -v t="$t" '$1 == t {print $2}')
    o=$scratch/b$n; n=$((n + 1)); mkdir -p "$o"
    build "$cl" "$impl/$t" "$o/clang" & build gcc "$impl/$t" "$o/gcc" & wait
    for c in clang gcc; do [ -x "$o/$c" ] || { cat "$o/$c.log"; bad "$t $c build failed"; }; done
    tc=$(taint "$o/clang" "$s"); tg=$(taint "$o/gcc" "$s")
    echo "$t clang: $tc"; echo "$t gcc:   $tg"
    for r in "$tc" "$tg"; do
        case $r in *"pke=0 "*) bad "$t: kem-41-3 taint control missing" ;; esac
        case $r in *"valid match=1 tampered match=0") ;; *) bad "$t: round trip failed" ;; esac
    done
    case $tg in "select=0 "*) ;; *) ok=0; echo "  gcc build has a report at the select line" ;; esac
    case $tc in
        "select=0 "*) echo "  $t: no report at the select line with $cl"
                      case $t in */Optimized_Implementation/*/ZEN_128|*/Reference_Implementation/*/ZEN_256) ok=0 ;; esac ;;
        *) echo "ATTACK $id $t CONFIRMED: clang build loads the returned key from an address chosen by the validity bit (KEM_AlgorithmInstance.c:$s); gcc clean" ;;
    esac
done
# value-barrier control on the optimized ZEN_128 copy
cp -R "$impl/Optimized_Implementation/Common/primitives/kem/ZEN_128" "$scratch/Optimized_Implementation_fixed" || exit 2
sed -i '161s/$/ __asm__("" : "+r"(mask));/' "$scratch/Optimized_Implementation_fixed/KEM_AlgorithmInstance.c"
build "$cl" "$scratch/Optimized_Implementation_fixed" "$scratch/fixed.clang" || { cat "$scratch/fixed.clang.log"; bad 'barrier copy build failed'; }
tf=$(taint "$scratch/fixed.clang" 165); echo "optimized ZEN_128 copy, clang with value barrier: $tf"
case $tf in "select=0 "*"valid match=1 tampered match=0") ;; *) ok=0; echo "  barrier copy not clean" ;; esac
[ $ok = 1 ] || bad 'taint pattern not as expected (see above)'
echo "ATTACK $id CONFIRMED: masked key selection compiled to a validity-dependent load address by $cl; gcc and the barrier copy clean"
