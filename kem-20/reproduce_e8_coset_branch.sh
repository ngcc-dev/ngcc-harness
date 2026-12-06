#!/bin/sh
# kem-20 (E8 coset branch): with Clang and the optimized Makefile flags
# (-O3 ... -flto), the masked coset selection of the E8 message decoder
# (Frost/src/frost_e8.h:182-186) becomes a conditional jump on the sign of
# dist1 - dist0, and the masked best_idx update (:143-145, helper :56) becomes a
# jump as well. Decapsulation decodes W = C - B'S with it (kem.c:511-512).
#
# 1. Source: the cited lines must match.
# 2. Taint: optimized MAMBA-Frost-128 and MAMBA-Frost-CC-128 are built with
#    the Makefile flags under an x86 clang and gcc; a driver decapsulates a
#    valid and a tampered ciphertext with the secret key marked undefined.
#    Memcheck must report frost_e8.h (line 185) in the clang build and nothing
#    in frost_e8.h for gcc. The kem.c:493 sign branch (kem-20-2) must appear
#    in every build (taint control). A clang copy whose mask helper has a
#    value barrier must be clean and give the same keys.
# 3. Meaning: decoding 20,000 noisy Frost-128 encodings, the chosen coset
#    must equal message bit 16b+13 of block b in every block.
# MAMBA-Frost-256 is the default negative control. With Clang 21 the affected/unaffected
# matrix is asserted; NGCC_LONG=1 runs step 2 for all ten optimized sets.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-20-5
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
opt=$(pwd)/kem-20/Implementations/Optimized_Implementation
[ -d "$opt/MAMBA-Frost-128" ] || bad 'optimized tree not found'
for t in gcc valgrind; do command -v "$t" >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }; done
echo '#include <valgrind/memcheck.h>' | gcc -E -x c - >/dev/null 2>&1 || { echo "SKIP $id: valgrind/memcheck.h unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw aes /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks AVX2/AES-NI"; exit 77; }
drv=$here/reproduce_e8_coset_branch.c
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

h=$opt/MAMBA-Frost-128/Frost/src/frost_e8.h
chk() { sed -n "$2p" "$1" | grep -qF -- "$3" || bad "source line $(basename "$1"):$2 changed"; }
chk "$h" 44 'static uint64_t frost_e8_ct_mask_u64_lt(uint64_t a, uint64_t b)'
chk "$h" 46 'return (uint64_t)0 - ((a - b) >> 63);'
chk "$h" 143 'uint64_t update = frost_e8_ct_mask_u64_lt(best_abs, a);'
chk "$h" 145 'best_idx = frost_e8_ct_select_u32(best_idx, (uint32_t)i, update);'
chk "$h" 182 'uint64_t use_cand1 = frost_e8_ct_mask_u64_lt(dist1, dist0);'
chk "$h" 184 'int64_t selected = frost_e8_ct_select_i64(cand0[i], cand1[i], use_cand1);'
chk "$opt/MAMBA-Frost-128/Frost/src/kem.c" 512 'frost_key_decode((uint16_t*)muprime, W);'
echo "source: frost_e8.h:182-184 masked coset select, :143-145 masked best_idx update; kem.c:512 decodes W"

cl=
for c in ${CLANG:-} clang clang-22 clang-21 clang-20 clang-19 clang-18; do
    command -v "$c" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' >"$scratch/t.c"
    "$c" -mavx2 -maes -march=x86-64 -o "$scratch/t" "$scratch/t.c" >/dev/null 2>&1 && "$scratch/t" && { cl=$c; break; }
done
[ -n "$cl" ] || { echo "SKIP $id: no x86 clang found (set CLANG)"; exit 77; }
echo "clang: $("$cl" --version | head -1); gcc: $(gcc --version | head -1)"

# Makefile flags (common_optimized.mk / common_optimized_cc.mk), plus -g -w
F='-std=c99 -Wpedantic -Wall -Wextra -O3 -march=x86-64 -mavx2 -maes -mtune=native -flto -fomit-frame-pointer'
build() {   # compiler set-dir output [set-name]
    d=$2; n=${4:-$(basename "$2")}
    case $n in MAMBA-Frost-CC-*) fam=Frost-CC; core=frostcc${n##*-} ;; *) fam=Frost; core=frost${n##*-} ;; esac
    "$1" -I"$d" -DNIX -D_AMD64_ -D_FAST_ -D_AES128_FOR_A_ -DFROST_USE_E8_CODE $F -g -w "$drv" \
        "$d/KEM_AlgorithmInstance.c" "$d/randombytes_adapter.c" "$d/drng.c" "$d/auxfunc.c" "$d/$fam/src/$core.c" \
        "$d/$fam/src/util.c" "$d/common/sha3/fips202.c" "$d/common/aes/aes_ni.c" -lm -o "$3" 2>"$3.log"
}
taint() {   # binary -> "e8=<n> e8lines=<l,..> sign=<n> run=<valid/tampered match>"
    valgrind --error-limit=no --num-callers=2 "$1" secret >"$1.out" 2>"$1.vg"
    awk '/Conditional jump or move|Use of uninitialised value/ { k = 1; next }
         k && /(at|by) 0x/ { s = $0; sub(/.*\(/, "", s); sub(/\).*/, "", s); print s; k = 0 }' "$1.vg" >"$1.sites"
    e8=$(grep -c '^frost_e8\.h:' "$1.sites"); sg=$(grep -c '^kem\.c:49[0-9]' "$1.sites")
    lines=$(grep '^frost_e8\.h:' "$1.sites" | sort -u | sed 's/frost_e8\.h://' | tr '\n' ',' | sed 's/,$//')
    echo "e8=$e8 e8lines=${lines:-none} sign=$sg run=$(tr '\n' ' ' <"$1.out" | sed 's/ret=0 //g; s/ $//')"
}
sets="MAMBA-Frost-128 MAMBA-Frost-CC-128 MAMBA-Frost-256"
# Clang 21 matrix: the branch appears in these six optimized sets and not in the other four
affected=" MAMBA-Frost-128 MAMBA-Frost-192 MAMBA-Frost-CC-128 MAMBA-Frost-CC-192 MAMBA-Frost-CC-384 MAMBA-Frost-CC-512 "
matrix=0; "$cl" --version | head -1 | grep -q "version 21\." && matrix=1
[ "${NGCC_LONG:-0}" = 1 ] && sets="MAMBA-Frost-128 MAMBA-Frost-192 MAMBA-Frost-256 MAMBA-Frost-384 MAMBA-Frost-512 MAMBA-Frost-CC-128 MAMBA-Frost-CC-192 MAMBA-Frost-CC-256 MAMBA-Frost-CC-384 MAMBA-Frost-CC-512"
for s in $sets; do
    build "$cl" "$opt/$s" "$scratch/$s.clang" & build gcc "$opt/$s" "$scratch/$s.gcc" & wait
    [ -x "$scratch/$s.clang" ] || { cat "$scratch/$s.clang.log"; bad "$s clang build failed"; }
    [ -x "$scratch/$s.gcc" ] || { cat "$scratch/$s.gcc.log"; bad "$s gcc build failed"; }
done
# value-barrier control: copy of MAMBA-Frost-128 with the mask helper hidden from the optimiser
cp -R "$opt/MAMBA-Frost-128" "$scratch/fixed" || exit 2
sed -i '46s/.*/    uint64_t m = (uint64_t)0 - ((a - b) >> 63); __asm__("" : "+r"(m)); return m;/' "$scratch/fixed/Frost/src/frost_e8.h"
build "$cl" "$scratch/fixed" "$scratch/fixed.clang" MAMBA-Frost-128 || { cat "$scratch/fixed.clang.log"; bad 'barrier copy build failed'; }

ok=1
for s in $sets; do
    tc=$(taint "$scratch/$s.clang"); tg=$(taint "$scratch/$s.gcc")
    echo "$s clang: $tc"; echo "$s gcc:   $tg"
    case $tg in *"e8=0 "*) ;; *) ok=0; echo "  gcc build has a frost_e8.h report" ;; esac
    case "$tc $tg" in *"sign=0 "*) bad "$s: kem-20-2 taint control missing" ;; esac
    case $tc in *"valid match=1 tampered match=0"*) ;; *) bad "$s: clang round trip failed" ;; esac
    case $tg in *"valid match=1 tampered match=0"*) ;; *) echo "  note: the gcc -flto build of $s does not round-trip (not part of this check)" ;; esac
    case $affected in *" $s "*) exp=1 ;; *) exp=0 ;; esac
    case $tc in
        *"e8lines="*185*)
            if [ $exp = 1 ] || [ $matrix = 0 ]; then echo "ATTACK $id $s CONFIRMED: clang build branches on the E8 coset choice (frost_e8.h:185) during decapsulation; gcc clean"
            else ok=0; echo "  $s: unexpected frost_e8.h:185 report with $cl (expected clean)"; fi ;;
        *)
            if [ $exp = 1 ] && { [ $matrix = 1 ] || [ "$s" = MAMBA-Frost-128 ]; }; then ok=0; echo "  $s: no frost_e8.h:185 report with $cl (expected one)"
            else echo "control: $s clang build keeps the coset choice branch-free, as expected"; fi ;;
    esac
done
tf=$(taint "$scratch/fixed.clang"); echo "MAMBA-Frost-128 clang with value barrier: $tf"
case $tf in *"e8=0 "*"valid match=1 tampered match=0"*) ;; *) ok=0; echo "  barrier copy not clean" ;; esac
gcc -O2 -w -DCOSET_ONLY -I"$opt/MAMBA-Frost-128/Frost/src" "$drv" -o "$scratch/coset" 2>"$scratch/coset.log" || { cat "$scratch/coset.log"; bad 'coset build failed'; }
r=$("$scratch/coset"); echo "Frost-128 E8 code: $r"
case $r in "roundtrips 20000/20000 coset-equals-bit 160000/160000") ;; *) bad 'coset does not equal message bit 16b+13' ;; esac
[ $ok = 1 ] || bad 'taint pattern not as expected (see above)'
echo "ATTACK $id MAMBA-Frost-128 CONFIRMED: the branched coset choice is message bit 16b+13 of each block (8 of 128 bits); barrier copy clean"
