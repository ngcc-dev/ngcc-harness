#!/bin/sh
# kem-34 (rejection-key branch): built as the submitted CMakeLists.txt builds the
# optimized tree in Release mode (-O3, CMAKE_INTERPROCEDURAL_OPTIMIZATION, which
# CMake maps to -flto=thin for Clang), Clang inlines verify() and cmov() into
# kem_dec and turns the masked copy of the rejection key into a conditional
# branch on the FO validity bit `fail` (verify.c:24 / :45-47, KEM_lwekem128.c:126-133).
#
# 1. Source: the cited lines must match.
# 2. Taint: optimized lwekem128 is built with the CMake Release flags under an
#    x86 clang (-flto=thin) and gcc (-flto -fno-fat-lto-objects). A driver
#    decapsulates a valid and a tampered ciphertext with the secret key marked
#    undefined. Memcheck must report a conditional jump at verify.c:24 in the
#    clang build, inside kem_dec, and none in verify.c for gcc. Reports from
#    rej_uniform (matrix expansion from the public seed stored in sk) must
#    appear in both builds (taint propagation control). A clang copy with a
#    value barrier on b in cmov() must have no verify.c report and the same keys.
# NGCC_LONG=1 adds lwekem256 and lwekem512; Clang's integrated assembler rejects
# their ntt.S, so their assembly files are built with -fno-integrated-as.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-34-9
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
opt=$(pwd)/kem-34/Implementations/Optimized_Implementation
[ -d "$opt/lwekem128" ] || bad 'optimized tree not found'
for t in gcc valgrind; do command -v "$t" >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }; done
echo '#include <valgrind/memcheck.h>' | gcc -E -x c - >/dev/null 2>&1 || { echo "SKIP $id: valgrind/memcheck.h unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks AVX2"; exit 77; }
drv=$here/reproduce_reject_key_branch.c
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

chk() { sed -n "$2p" "$1" | grep -qF -- "$3" || bad "source line $(basename "$1"):$2 changed"; }
for L in 128 256 512; do
    v=$opt/lwekem$L/verify.c
    chk "$v" 24 'r = (-r) >> 63;'
    chk "$v" 45 'b = -b;'
    chk "$v" 47 'r[i] ^= b & (r[i] ^ x[i]);'
done
k=$opt/lwekem128/KEM_lwekem128.c
chk "$k" 126 'fail = verify (ct, cmp, KEM_CIPHERTEXTBYTES);'
chk "$k" 132 'cmov (kr, kr + KEM_SYMBYTES, KEM_SYMBYTES, fail);'
chk "$k" 133 'memcpy (ss, kr, KEM_SYMBYTES);'
echo "source: kem_dec computes fail = verify(ct, cmp) and cmov(kr, kr + 16, 16, fail) (KEM_lwekem128.c:126,132)"

cl=
for c in ${CLANG:-} clang clang-22 clang-21 clang-20 clang-19 clang-18; do
    command -v "$c" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' >"$scratch/t.c"
    "$c" -mavx2 -march=x86-64 -flto=thin -o "$scratch/t" "$scratch/t.c" >/dev/null 2>&1 && "$scratch/t" && { cl=$c; break; }
done
[ -n "$cl" ] || { echo "SKIP $id: no x86 clang with ThinLTO found (set CLANG)"; exit 77; }
echo "clang: $("$cl" --version | head -1); gcc: $(gcc --version | head -1)"

# CMakeLists.txt, AVX2_OPT=ON, CMAKE_BUILD_TYPE=Release
F='-std=c99 -Wpedantic -Wall -Wextra -mavx2 -march=x86-64 -mtune=native -fomit-frame-pointer -O3 -DNDEBUG'
build() {   # compiler level dir output
    case $1 in *clang*) lto=-flto=thin; ia=; [ "$2" = 128 ] || ia=-fno-integrated-as ;; *) lto='-flto -fno-fat-lto-objects'; ia= ;; esac
    o=$4.d; mkdir -p "$o"; objs=
    for f in auxfunc.c cbd.c drng.c indcpa.c ntt.c poly.c polyvec.c reduce.c verify.c minal.c api.c KEM_lwekem$2.c; do
        "$1" -I"$3" $F $lto -g -w -c "$3/$f" -o "$o/$f.o" 2>>"$4.log" || return 1; objs="$objs $o/$f.o"
    done
    for f in ntt.S invntt.S poly.S; do
        "$1" -I"$3" -O3 -DNDEBUG $ia -Wa,-I"$3" -c "$3/$f" -o "$o/$f.o" 2>>"$4.log" || return 1; objs="$objs $o/$f.o"
    done
    "$1" -I"$3" $F $lto -g -w -DKEMH="\"KEM_lwekem$2.h\"" -c "$drv" -o "$o/drv.o" 2>>"$4.log" &&
        "$1" $F $lto -g "$o/drv.o" $objs -o "$4" 2>>"$4.log"
}
taint() {   # binary -> "verify=<n> lines=<..> rej=<n> run=..."
    valgrind --error-limit=no --num-callers=2 "$1" secret >"$1.out" 2>"$1.vg"
    awk '/Conditional jump or move|Use of uninitialised value/ { k = 1; next }
         k && /(at|by) 0x/ { s = $0; sub(/.*: /, "", s); sub(/\(.*\//, "(", s); print s; k = 0 }' "$1.vg" >"$1.sites"
    ln=$(grep -o '(verify\.c:[0-9]*)' "$1.sites" | sort -u | tr -d '()' | tr '\n' ',' | sed 's/,$//')
    echo "verify=$(grep -c '(verify\.c:' "$1.sites") lines=${ln:-none} rej=$(grep -c '^rej_uniform' "$1.sites") run=$(tr '\n' ' ' <"$1.out" | sed 's/ret=0 //g; s/ $//')"
}
levels=128; [ "${NGCC_LONG:-0}" = 1 ] && levels="128 256 512"
ok=1
for L in $levels; do
    build "$cl" $L "$opt/lwekem$L" "$scratch/c$L" & build gcc $L "$opt/lwekem$L" "$scratch/g$L" & wait
    for b in c$L g$L; do [ -x "$scratch/$b" ] || { cat "$scratch/$b.log"; bad "lwekem$L build failed ($b)"; }; done
    tc=$(taint "$scratch/c$L"); tg=$(taint "$scratch/g$L")
    echo "lwekem$L clang: $tc"; echo "lwekem$L gcc:   $tg"
    for r in "$tc" "$tg"; do
        case $r in *"rej=0 "*) bad "lwekem$L: taint propagation control missing" ;; esac
        case $r in *"valid match=1 tampered match=0") ;; *) bad "lwekem$L: round trip failed" ;; esac
    done
    case $tg in "verify=0 "*) ;; *) ok=0; echo "  gcc build has a verify.c report" ;; esac
    case $tc in
        *"lines=verify.c:24"*) echo "ATTACK $id lwekem$L CONFIRMED: clang ThinLTO build of kem_dec branches on the validity bit before copying the rejection key; gcc clean" ;;
        *) [ $L = 128 ] && ok=0; echo "  lwekem$L: no verify.c:24 report with $cl" ;;
    esac
done
command -v objdump >/dev/null 2>&1 && objdump -d --no-show-raw-insn "$scratch/c128" |
    awk '/^[0-9a-f]+ <main>:/{p=1} p && /\ttest +%r[a-z0-9]+,%r[a-z0-9]+$/{t=$0; next} p && t != "" && /\tjle /{j=$0; next} p && j != "" && /vmovaps \(%r/{print "  " t; print "  " j; print "  " $0; exit} {t=""; j=""}'
cp -R "$opt/lwekem128" "$scratch/fixed" || exit 2
sed -i '45s/b = -b;/__asm__("" : "+r"(b)); b = -b;/' "$scratch/fixed/verify.c"
build "$cl" 128 "$scratch/fixed" "$scratch/f128" || { cat "$scratch/f128.log"; bad 'barrier copy build failed'; }
tf=$(taint "$scratch/f128"); echo "lwekem128 clang with value barrier: $tf"
case $tf in "verify=0 "*"valid match=1 tampered match=0") ;; *) ok=0; echo "  barrier copy not clean" ;; esac
[ $ok = 1 ] || bad 'taint pattern not as expected (see above)'
echo "ATTACK $id CONFIRMED: rejection-key cmov compiled to a branch on the FO validity bit by $cl (ThinLTO); gcc and the barrier copy clean"
