#!/bin/sh
# TSUOV negation alias: the verification map is homogeneous quadratic in the
# signature vector s, so (salt, -s) verifies whenever (salt, s) does.
#
# Checks that TSUOV_Verify in all twelve trees (reference and optimized, both
# packages) sums only products U = phi(s_k1^T P_i) . phi(s_k2) before the final
# comparison. Then builds the three reference trees with the reference Makefile
# flags (-std=c99 -O2) and, on an AVX2 CPU, the three optimized trees with the
# CMake flags (-O3 -march=x86-64 -mavx2 -mtune=native -flto). The driver makes
# one key from a fixed ICCS DRNG seed, signs a few messages, replaces every
# coefficient c of s by (31 - c) mod 31 with the salt unchanged, and requires
# the result to be byte-distinct, canonical and accepted. Controls, which must
# all hold: the honest signature verifies and repacks byte-identically; the
# negated signature is rejected on a changed message; a*s for a in
# {2, 11, 20, 29} (a^2 != 1 mod 31) is rejected; negating block 0 alone is
# rejected. About 40 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-31-10: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-31-10: $1"; exit 1; }

top=sign-31/Implementations
trees=0
for pkg in Reference_Implementation Performance_Optimized_Implementation; do
    impl="$top/Digital_Signature-TSUOV-x86-$pkg/API_PKC/Implementations"
    for d in "$impl"/Reference_Implementation/TSUOV_*; do
        grep -Fq 'vector_dot((uint8_t *)phi_sk1_Pi, (uint8_t *)phi_s[k2],' "$d/tsuov_core.c" &&
            grep -Fq 'verify &= (acc[i] == msg[i]);' "$d/tsuov_core.c" || bad "$d differs from the archive"
        trees=$((trees + 1))
    done
    for d in "$impl"/Optimized_Implementation/TSUOV_*; do
        grep -Fq 'U[rowk_start_index+k2][i] = vector_dot((uint8_t *)phi_sk1_Pi, (uint8_t *)phi_s[k2],' "$d/tsuov.c" &&
            grep -Fq 'verify &= (acc[i] == msg[i]) ;' "$d/tsuov.c" || bad "$d differs from the archive"
        trees=$((trees + 1))
    done
done
[ "$trees" = 12 ] || bad "expected 12 trees, found $trees"
echo 'source: TSUOV_Verify accumulates only the products phi(s_k1^T P_i) . phi(s_k2) in all 12 trees'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
driver=$here/reproduce_negation_alias.c
impl="$top/Digital_Signature-TSUOV-x86-Reference_Implementation/API_PKC/Implementations"
avx2=0
grep -qw avx2 /proc/cpuinfo 2>/dev/null && avx2=1
ulimit -s unlimited 2>/dev/null || ulimit -s 65536 2>/dev/null
for t in ref opt; do
    if [ "$t" = opt ] && [ "$avx2" = 0 ]; then
        echo 'SKIP optimized trees: no AVX2 on this CPU'
        continue
    fi
    for spec in 128:4 256:3 512:2; do
        level=${spec%:*}
        n=${spec#*:}
        if [ "$t" = ref ]; then
            d="$impl/Reference_Implementation/TSUOV_$level"
            flags='-std=c99 -O2'
            srcs='tsuov_core.c mgf.c Fql.c SIG_AlgorithmInstance.c auxfunc.c drng.c'
        else
            d="$impl/Optimized_Implementation/TSUOV_$level"
            flags='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99'
            srcs=$(cd "$d" && ls *.c | grep -v '^KAT_SIG\.c$')
        fi
        b="$scratch/$t$level"
        mkdir "$b" && cp "$d"/*.c "$d"/*.h "$b/" || bad "copy failed"
        # shellcheck disable=SC2086
        (cd "$b" && gcc $flags -w -I. -DTSUOV_VARIANT=$level -o x $srcs "$driver" -lm) 2>"$scratch/cc" ||
            { cat "$scratch/cc"; bad "$t TSUOV-$level build failed"; }
        out=$("$b/x" "$n") || { echo "$out"; bad "$t TSUOV-$level: a check or control failed"; }
        echo "$t $out"
        echo "ATTACK sign-31-10 $t TSUOV-$level CONFIRMED: $n/$n negated signatures accepted, all controls hold"
    done
done
exit 0
