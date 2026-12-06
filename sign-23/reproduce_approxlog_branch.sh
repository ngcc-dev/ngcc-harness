#!/bin/sh
# sign-23 (ApproxLog segment branch): with Clang, the masked full-table scan in
# shuttle_log_fetch_row_ct (approx_log.h:186-204, mask from shuttle_log_eqmask,
# approx_log_poly.h:42-47) becomes one compare-and-branch per segment on the
# secret segment index j = top 2 mantissa bits of the IRS uniform
# (sampler_u.c:123-129, :157), which signing derives from seedY (sign.c:521-526).
#
# 1. Source: the cited lines must match in the nine trees.
# 2. Taint: Reference SHUTTLE-256 (Makefile -O2) and Optimized SHUTTLE-256
#    (Makefile -O3 ... -flto) are built under an x86 clang and gcc. A driver
#    signs with the secret key marked undefined and verifies. Memcheck must
#    report conditional jumps in shuttle_log_fetch_row_ct reached from
#    sampler_u_decode for clang and none for gcc. A clang copy that reads the
#    mask through a volatile local must be clean and still verify.
# NGCC_LONG=1 covers SHUTTLE-128, -256 and -512 in both trees.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-23-5
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl="$(pwd)/sign-23/Implementation codes and test vectors/Shuttle 算法实现源代码及测试向量/Implementations"
[ -d "$impl/Reference_Implementation/SHUTTLE-256" ] || bad 'tree not found'
for t in gcc valgrind; do command -v "$t" >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }; done
echo '#include <valgrind/memcheck.h>' | gcc -E -x c - >/dev/null 2>&1 || { echo "SKIP $id: valgrind/memcheck.h unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks AVX2/BMI2"; exit 77; }
drv=$here/reproduce_approxlog_branch.c
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

chk() { sed -n "$2p" "$1" | grep -qF -- "$3" || bad "source line $(basename "$1"):$2 changed"; }
for t in Reference Optimized Additional; do for L in 128 256 512; do
    d="$impl/${t}_Implementation/SHUTTLE-$L"
    chk "$d/approx_log.h" 196 'uint64_t m = shuttle_log_eqmask(j, sel); /* all-ones iff j==sel */'
    chk "$d/approx_log.h" 199 '(int64_t)(m &'
    chk "$d/approx_log.h" 215 'shuttle_log_fetch_row_ct(j, c);'
    chk "$d/approx_log_poly.h" 41 'arithmetically -- never by a conditional jump.)'
    chk "$d/approx_log_poly.h" 45 'uint64_t nz = (z | (~z + 1)) >> 63;'
    chk "$d/sampler_u.c" 125 '*j = (uint32_t)(m >>'
    chk "$d/sampler_u.c" 157 'r.frac_q62 = approx_log2_frac_q62(j, xq);'
    chk "$d/sign.c" 521 'irs_seed[0] = DS_IRS;'
    chk "$d/sign.c" 526 'reject_sample(&irs_ctx, z_tilde, y, &c, sk_tilde);'
done; done
echo "source: masked row fetch (approx_log.h:196-202) on j = top 2 mantissa bits (sampler_u.c:125); IRS seeded from seedY (sign.c:521-526)"

cl=
for c in ${CLANG:-} clang clang-22 clang-21 clang-20 clang-19 clang-18; do
    command -v "$c" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' >"$scratch/t.c"
    "$c" -mavx2 -mbmi2 -march=x86-64 -o "$scratch/t" "$scratch/t.c" >/dev/null 2>&1 && "$scratch/t" && { cl=$c; break; }
done
[ -n "$cl" ] || { echo "SKIP $id: no x86 clang found (set CLANG)"; exit 77; }
echo "clang: $("$cl" --version | head -1); gcc: $(gcc --version | head -1)"

build() {   # compiler tree-dir level output
    case $2 in
        *Optimized_Implementation*) F='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -Wpedantic -Wall -Wextra -mbmi2 -mpopcnt -mno-avx512f -DUSE_AVX2_NTT -DUSE_AVX2_SAMPLER -DUSE_AVX2_SHAKE4X -DUSE_AVX2_XOF_NWAY'
            x='q61441n512/ntt.S q61441n512/ntt_consts.c symmetric_avx2.c drng_avx2.c auxfunc_avx2.c' ;;
        *) F='-std=c99 -Wpedantic -Wall -Wextra -O2'; x= ;;
    esac
    case $3 in 128) q=q15361n256 ;; 256) q=q61441n512 ;; *) q=q59393n1024 ;; esac   # QSET of each Makefile
    x=$(echo "$x" | sed "s/q61441n512/$q/g")
    set -- "$1" "$2" "$3" "$4" "$F" "$q" $x
    c=$1; d=$2; l=$3; o=$4; F=$5; q=$6; shift 6
    (cd "$d" && "$c" $F -g -w -I. -I"ntt/$q" -DSHUTTLE_MODE="$l" "$drv" SIG_AlgorithmInstance.c sign.c polyvec.c \
        sampler.c sampler_u.c irs.c rounding.c packing.c poly.c poly_ntt.c reduce.c rans.c approx_exp.c approx_log.c \
        symmetric.c drng.c auxfunc.c "ntt/$q/ntt_ref.c" "$@" -o "$o") 2>"$o.log"
}
taint() {   # binary -> "log=<n> run=..."
    valgrind --error-limit=no --num-callers=4 "$1" secret 2 >"$1.out" 2>"$1.vg"
    awk '/Conditional jump or move|Use of uninitialised value/ { k = 1; t = ""; next }
         k && /(at|by) 0x/ { s = $0; sub(/.*: /, "", s); sub(/\(.*\//, "(", s); t = t " " s; if (/sampler_u/) { print t; k = 0 } }
         k && !/(at|by) 0x/ { k = 0 }' "$1.vg" >"$1.sites"
    echo "approxlog=$(grep -c 'shuttle_log' "$1.sites") run=$(cat "$1.out")"
}
sets="Reference_Implementation/SHUTTLE-256 Optimized_Implementation/SHUTTLE-256"
[ "${NGCC_LONG:-0}" = 1 ] && sets="Reference_Implementation/SHUTTLE-128 Reference_Implementation/SHUTTLE-256 Reference_Implementation/SHUTTLE-512 Optimized_Implementation/SHUTTLE-128 Optimized_Implementation/SHUTTLE-256 Optimized_Implementation/SHUTTLE-512"
ok=1; n=0
for s in $sets; do
    L=${s##*-}; o=$scratch/b$n; n=$((n + 1)); mkdir -p "$o"
    build "$cl" "$impl/$s" "$L" "$o/clang" & build gcc "$impl/$s" "$L" "$o/gcc" & wait
    for c in clang gcc; do [ -x "$o/$c" ] || { cat "$o/$c.log"; bad "$s $c build failed"; }; done
    tc=$(taint "$o/clang"); tg=$(taint "$o/gcc")
    echo "$s clang: $tc"; echo "$s gcc:   $tg"
    for r in "$tc" "$tg"; do case $r in *"sign+verify ok 2/2") ;; *) bad "$s: sign/verify failed" ;; esac; done
    case $tg in "approxlog=0 "*) ;; *) ok=0; echo "  gcc build has an ApproxLog report" ;; esac
    case $tc in
        "approxlog=0 "*) ok=0; echo "  $s: no ApproxLog report with $cl" ;;
        *) echo "ATTACK $id $s CONFIRMED: clang build branches on the secret segment index in sampler_u_decode during signing; gcc clean" ;;
    esac
done
grep -m1 'shuttle_log' "$scratch/b0/clang.sites" | sed 's/^ */  e.g. /'
mkdir -p "$scratch/Reference_Implementation" && cp -R "$impl/Reference_Implementation/SHUTTLE-256" "$scratch/Reference_Implementation/fixed" || exit 2
sed -i '196s|uint64_t m = shuttle_log_eqmask(j, sel);|volatile uint64_t mv = shuttle_log_eqmask(j, sel); uint64_t m = mv;|' "$scratch/Reference_Implementation/fixed/approx_log.h"
build "$cl" "$scratch/Reference_Implementation/fixed" 256 "$scratch/fixed" || { cat "$scratch/fixed.log"; bad 'volatile copy build failed'; }
tf=$(taint "$scratch/fixed"); echo "Reference SHUTTLE-256 clang with volatile mask: $tf"
case $tf in "approxlog=0 "*"sign+verify ok 2/2") ;; *) ok=0; echo "  volatile copy not clean" ;; esac
[ $ok = 1 ] || bad 'taint pattern not as expected (see above)'
echo "ATTACK $id CONFIRMED: masked ApproxLog row scan compiled to branches on j by $cl; gcc and the volatile-mask copy clean"
