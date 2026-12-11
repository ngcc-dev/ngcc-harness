#!/bin/sh
# sign-09: DOVE discards every status of the contest pseudoXOF, which returns an error without writing
# its output when it cannot allocate its copy of the input (auxfunc.c:486-490).
#
# 1. Source check: the (seed_pk, T) derivation, the verification target and the vinegar derivation
#    ignore the pseudoXOF status, pseudoXOFwithSeedAndCounter always returns 0, and the reference,
#    AVX2 and performance-package copies of SIG_AlgorithmInstance.c are identical per variant.
# 2. A driver linked with the unmodified sources fails exactly that copy for one chosen call
#    (reproduce_pseudoxof_status.c), at DOVE128, in the classic and pkc_skc reference trees and the
#    classic AVX2 tree:
#      keygen   fresh process: T = 0, so the oil space {(0, z)} is public; classic: a key built from pk
#               with T = 0 signs a fresh message that the victim accepts (control keygen0: no failure)
#      sign     back-to-back signing with the first vinegar derivation failed: every signature verifies,
#               s_i xor s_0 is an oil vector, o of them give T exactly; classic: a key built from pk and
#               T signs a fresh message (control signctl: no failure, no oil vector, wrong T)
#      verify   after verify(sig(A), A), a failed target copy makes sig(A) verify for B (controls in the
#               driver: no failure, and a third verification in between)
#    NGCC_LONG=1 adds DOVE256 and DOVE512 (classic reference) and the RLIMIT_AS check with a 128 MiB
#    message and no injected failure.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-09-5
cc=${CC:-gcc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler"; exit 77; }

pkg=sign-09/Implementations/Digital_Signature-DOVE-x86-reference_implementation/API_PKC/Implementations
perf=sign-09/Implementations/Digital_Signature-DOVE-x86-performance_optimal_implementation/API_PKC/Implementations
ref=$pkg/Reference_Implementation
src() { tr -d '\r' <"$1" | grep -Fxq "$2"; }
tab=$(printf '\t')
n=0
for v in classic pkc_skc; do
    f=$ref/DOVE_${v}_ref/SIG_AlgorithmInstance.c
    src "$f" '    pseudoXOF(output_len_bytes*8, buf, (msg_len_bytes+2)*8, output);' &&
    src "$f" '    pseudoXOF(out_len*8, seed_sk, DOVE_SK_SEED_BYTES*8, out);' &&
    src "$f" "${tab}pseudoXOF(DOVE_M*8,input, input_len*8, t);" &&
    src "$f" '        pseudoXOFwithSeedAndCounter(DOVE_V,input, input_len,ctr,v);' &&
    src "$ref/DOVE_${v}_ref/auxfunc.c" "${tab}cascade_msg_ct = (unsigned char *)malloc((msg_len_bits + 7) / 8 + 4);" &&
    cmp -s "$f" "$pkg/Optimized_Implementation/DOVE_${v}_avx2/SIG_AlgorithmInstance.c" &&
    cmp -s "$f" "$perf/Reference_Implementation/DOVE_${v}_ref/SIG_AlgorithmInstance.c" &&
    cmp -s "$f" "$perf/Optimized_Implementation/DOVE_${v}_avx2/SIG_AlgorithmInstance.c" &&
    n=$((n + 1))
done
[ "$n" -eq 2 ] || { echo "NOT CONFIRMED $id: unchecked pseudoXOF calls or identical copies not found ($n of 2 variants)"; exit 1; }
echo "source: keygen, sign and verify ignore the pseudoXOF status; the four copies of each variant are identical"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# build <name> <dir> <param> <extra flags> <blas sources...>; flags of the tree's Makefile (-O2)
build() {
    name=$1; d=$2; p=$3; x=$4; shift 4
    blas=""; for s in "$@"; do blas="$blas $d/$s"; done
    # shellcheck disable=SC2086
    "$cc" -O2 -w $x -DDOVE_PARAM_SET=DOVE$p -I"$d" -I"$d/uov" -Wl,--wrap=malloc -Wl,--wrap=pseudoXOF \
        -o "$tmp/$name" "$here/reproduce_pseudoxof_status.c" "$d/SIG_AlgorithmInstance.c" "$d/matrix.c" \
        "$d/gf256.c" "$d/auxfunc.c" "$d/drng.c" $blas >"$tmp/$name.log" 2>&1
}
# The AVX2 matrix.c calls gf256mat_*_ref without a declaration (matrix.c:127,209,215); GCC 14 and later
# reject that by default, so the AVX2 build downgrades the diagnostic as older compilers did.
avx=$pkg/Optimized_Implementation/DOVE_classic_avx2
build classic128 "$ref/DOVE_classic_ref" 128 "" uov/blas_matrix_ref.c &
build pkc128 "$ref/DOVE_pkc_skc_ref" 128 -DPKC uov/blas_matrix_ref.c &
sets="classic128 pkc128"
if grep -qw avx2 /proc/cpuinfo 2>/dev/null; then
    build avx128 "$avx" 128 "-mavx2 -Wno-error=implicit-function-declaration" uov/blas_matrix_avx2.c uov/blas_matrix_ref.c uov/gf16_tabs.c uov/gf256_tabs.c &
    sets="$sets avx128"
else
    echo "NOTE $id: CPU lacks AVX2; the classic AVX2 tree is not run"
fi
wait
if [ "${NGCC_LONG:-0}" = 1 ]; then
    build classic256 "$ref/DOVE_classic_ref" 256 "" uov/blas_matrix_ref.c &
    build classic512 "$ref/DOVE_classic_ref" 512 "" uov/blas_matrix_ref.c &
    wait
    sets="$sets classic256 classic512"
fi

status=0
for s in $sets; do
    if [ ! -x "$tmp/$s" ]; then
        cat "$tmp/$s.log"; echo "NOT CONFIRMED $id $s: build failed"; status=1; continue
    fi
    modes="keygen0 keygen signctl sign verify"
    [ "${NGCC_LONG:-0}" = 1 ] && [ "$s" = classic128 ] && modes="$modes nolimit rlimit"
    for mode in $modes; do
        "$tmp/$s" "$mode" >"$tmp/out" 2>/dev/null
        rc=$?
        sed 's/^/  /' "$tmp/out"
        case $mode in
            keygen0|signctl|nolimit) what="control" ;;
            keygen)  what="a key generated while the trapdoor derivation fails has T = 0; anyone signs from pk" ;;
            sign)    what="signatures made while the vinegar derivation fails give oil vectors, and o of them give T" ;;
            verify)  what="a failed target copy makes an earlier signature verify for a new message" ;;
            rlimit)  what="the same acceptance under RLIMIT_AS with a 128 MiB message, no injected failure" ;;
        esac
        if [ "$rc" -ne 0 ]; then
            echo "NOT CONFIRMED $id $s $mode: see output above"; status=1
        elif [ "$what" != control ]; then
            echo "ATTACK $id DOVE-$s CONFIRMED: $what"
        fi
    done
done
exit "$status"
