#!/bin/sh
# TSUOV signing multiplies secret vectors by powers of E with a branch and a
# table lookup on each wrapped coefficient, "(u < 16) ? cX_T0_data[u] :
# cX_T1_data[u]", and the optimized tree's elimination loads the row
# gf31_mul_lut[scalar] for secret multipliers.
#
# Checks those source lines in all twelve trees. Builds TSUOV-128 from the
# reference tree with the reference Makefile flags (-std=c99 -O2) and from the
# optimized tree with the CMake flags (-O3 -march=x86-64 -mavx2 -mtune=native
# -flto), adding only -g, and requires a "cmp reg,0xf" followed by a
# conditional jump in the E-multiplication functions of both binaries. Then
# rebuilds both with -ftrivial-auto-var-init=zero (which removes an unrelated
# report about uninitialised stack padding) and runs valgrind memcheck on a
# driver that signs once with nothing marked secret (control: no report, and the
# signature verifies), with seed_sk marked secret, and with the DRNG state
# marked secret. Each marked run must report secret-dependent branches or load
# addresses at the E-multiplication lines, and the optimized seed_sk run also
# at gf31_mul_scalar_128. About one minute.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
for tool in gcc valgrind objdump nm; do
    command -v "$tool" >/dev/null 2>&1 || { echo "SKIP sign-31-12: $tool unavailable"; exit 77; }
done
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo 'SKIP sign-31-12: no AVX2 on this CPU'; exit 77; }
bad() { echo "NOT CONFIRMED sign-31-12: $1"; exit 1; }

top=sign-31/Implementations
sel='u_new[j] += (uint8_t)((u0 < 16) ? c0_T0_data[u0] : c0_T1_data[u0]);'
selo='u_new[j] += ((u0 < 16) ? c0_T0_data[u0] : c0_T1_data[u0]);'
lut='const uint8_t *lut = gf31_mul_lut[scalar];'
axpy='gf31_row_axpy(eqn[j]->col, eqn[i]->col, c + 1, TSUOV_m2, mul);'
trees=0
for pkg in Reference_Implementation Performance_Optimized_Implementation; do
    impl="$top/Digital_Signature-TSUOV-x86-$pkg/API_PKC/Implementations"
    for d in "$impl"/Reference_Implementation/TSUOV_*; do
        [ "$(grep -Fc "$sel" "$d/tsuov_core.c")" = 2 ] || bad "$d differs from the archive"
        trees=$((trees + 1))
    done
    for d in "$impl"/Optimized_Implementation/TSUOV_*; do
        [ "$(grep -Fc "$selo" "$d/multiply_E.c")" = 2 ] && grep -Fq "$lut" "$d/linear_algebra.c" &&
            grep -Fq "$axpy" "$d/linear_algebra.c" || bad "$d differs from the archive"
        trees=$((trees + 1))
    done
done
[ "$trees" = 12 ] || bad "expected 12 trees, found $trees"
echo 'source: the E-multiplication select is in all 12 trees; gf31_mul_lut[scalar] in all 6 optimized trees'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
driver=$here/reproduce_multiply_e_tables.c
impl="$top/Digital_Signature-TSUOV-x86-Reference_Implementation/API_PKC/Implementations"
ulimit -s unlimited 2>/dev/null || ulimit -s 65536 2>/dev/null
for t in ref opt; do
    if [ "$t" = ref ]; then
        d="$impl/Reference_Implementation/TSUOV_128"
        flags='-std=c99 -O2'
        srcs='tsuov_core.c mgf.c Fql.c SIG_AlgorithmInstance.c auxfunc.c drng.c'
        fn='multiply_E_mat_m2'
        mline='tsuov_core.c:(289|290|291)'
        vline='tsuov_core.c:(253|254|255)'
    else
        d="$impl/Optimized_Implementation/TSUOV_128"
        flags='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99'
        srcs=$(cd "$d" && ls *.c | grep -v '^KAT_SIG\.c$')
        fn='multiply_E_mat_m2_avx2'
        mline='multiply_E.c:(288|289|290)'
        vline='multiply_E.c:(197|198|199)'
    fi
    b="$scratch/$t"
    mkdir "$b" && cp "$d"/*.c "$d"/*.h "$b/" || bad "copy failed"
    # shellcheck disable=SC2086
    (cd "$b" && gcc $flags -g -w -I. -DTSUOV_VARIANT=128 -o shipped $srcs "$driver" -lm &&
        gcc $flags -g -w -ftrivial-auto-var-init=zero -I. -DTSUOV_VARIANT=128 -o zinit $srcs "$driver" -lm) \
        2>"$scratch/cc" || { cat "$scratch/cc"; bad "$t TSUOV-128 build failed"; }
    sym=$(nm "$b/shipped" | awk -v f="$fn" '$3 == f || index($3, f ".") == 1 { print $3; exit }')
    [ -n "$sym" ] || bad "$t: $fn not found in the binary"
    br=$(objdump -d --no-show-raw-insn -M intel "$b/shipped" --disassemble="$sym" |
        awk '/cmp +[a-z0-9]+,0xf$/ { c = 1; next } c && /\t(jbe|ja|jb|jae) / { n++ } { c = 0 } END { print n + 0 }')
    echo "$t machine code: $br x 'cmp reg,0xf; j(b)e/ja' in $sym"
    [ "$br" -gt 0 ] || bad "$t: no u < 16 branch in $sym"
    for mode in none sk rng; do
        out=$(valgrind -q --error-limit=no --num-callers=3 --log-file="$scratch/vg_${t}_$mode" "$b/zinit" "$mode") ||
            bad "$t $mode run failed"
        errs=$(grep -c -E 'Conditional jump|Use of uninitialised value' "$scratch/vg_${t}_$mode")
        msites=$(grep -A1 -E 'Conditional jump|Use of uninitialised value' "$scratch/vg_${t}_$mode" | grep -c -E "$mline")
        vsites=$(grep -A1 -E 'Conditional jump|Use of uninitialised value' "$scratch/vg_${t}_$mode" | grep -c -E "$vline")
        lsites=$(grep -A2 -E 'Use of uninitialised value of size 8' "$scratch/vg_${t}_$mode" | grep -c 'gf31_mul_scalar_128 (linear_algebra.c:')
        echo "$t mode=$mode: $out; memcheck reports $errs, at E-matrix select $msites, at E-vector select $vsites, at gf31_mul_lut row $lsites"
        [ "$out" = 'sign=0 verify=0' ] || bad "$t $mode: signature did not verify"
        case $mode in
            none) [ "$errs" = 0 ] || bad "$t control: memcheck reported $errs with nothing marked" ;;
            sk)
                [ "$msites" -gt 0 ] || bad "$t sk: no report at the E-matrix select"
                [ "$t" = ref ] || [ "$lsites" -gt 0 ] || bad "opt sk: no report at gf31_mul_lut"
                ;;
            rng) [ "$msites" -gt 0 ] && [ "$vsites" -gt 0 ] || bad "$t rng: no report at the E selects" ;;
        esac
    done
    echo "ATTACK sign-31-12 $t TSUOV-128 CONFIRMED: secret-dependent branch and table address in E-multiplication during signing"
done
exit 0
