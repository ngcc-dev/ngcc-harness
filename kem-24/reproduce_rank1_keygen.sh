#!/bin/sh
# kem-24 (new): MORNING-Scabbard's gen_s drops the pseudoXOF status and
# samples all L secret polynomials through one stack buffer, so a failed
# helper allocation gives s_i = s_(i-1) while kem_keygen returns 0.
#
# Checks the cited lines in the six x86 trees, then builds each reference and
# optimized set with the candidate Makefile flags and malloc wrapped. Per set:
# an unfaulted control, one failure (L-1 distinct polynomials), failures at
# calls 1..L-1 and 0..L-1 (one distinct polynomial, key pair still works).
# Then, for reference Scabbard-128 (and Scabbard-256 with NGCC_LONG=1), an
# attacker holding only pk builds the rank-1 LWR instance with the tree's own
# gen_a and matrix_vector_mul, solves it by lattice reduction (fpylll; set
# NGCC_ESTIMATOR_PYTHON to an interpreter that has it), and decapsulates honest
# encapsulations to pk. Control: the same steps on an unfaulted key.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-24: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-24: $1"; exit 1; }

impl=kem-24/Implementations
for tree in Reference Optimized; do
    for s in 128 256 512; do
        d=$impl/${tree}_Implementation/scabbard$s
        grep -Fq '    uint8_t buf[SCABBARD_CBD_POLYBYTES];' "$d/polyvec.c" &&
            grep -Fq 'pseudoXOF(SCABBARD_CBD_POLYBYTES * 8, extseed, (SCABBARD_SYMBYTES + 1) * 8, buf);' "$d/polyvec.c" &&
            grep -Fq '        cbd(&s->vec[i], buf);' "$d/polyvec.c" &&
            grep -Fq '    gen_s(&skpv, noiseseed);' "$d/indcpa.c" &&
            grep -Fq '	indcpa_keypair(pk, sk);' "$d/KEM_scabbard$s.c" &&
            grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" ||
            bad "$tree scabbard$s differs from the archive"
    done
done
echo 'source: all six x86 trees sample s through one buffer in gen_s and drop every pseudoXOF status'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
build() { # tree set output
    d=$impl/$1_Implementation/scabbard$2
    if [ "$1" = Reference ]; then
        x="minal.c"; f=
    else
        x="round.S $( [ -f "$d/minal.c" ] && echo minal.c )"; f="-D__AVX2 -mavx2"
    fi
    (cd "$d" && gcc -O3 -march=native -fomit-frame-pointer $f -w -I. -DKEM_HDR="\"KEM_scabbard$2.h\"" \
        -Wl,--wrap=malloc -o "$3" "$here/reproduce_rank1_keygen.c" auxfunc.c cbd.c drng.c indcpa.c \
        KEM_scabbard$2.c packing.c poly.c polyvec.c verify.c $x) 2>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "$1 scabbard$2 build failed"; }
}
for tree in Reference Optimized; do
    for s in 128 256 512; do
        build $tree $s "$scratch/t-$tree-$s"
        out=$("$scratch/t-$tree-$s" 2>/dev/null) || bad "$tree scabbard$s run failed"
        echo "$out" | sed "s/^/$tree scabbard$s /"
        echo "$out" | grep -Eq '^control: rc=0 gen_s_calls=([0-9]+) failed=0 distinct=\1/\1 owner=8/8$' || bad "$tree scabbard$s control differs"
        echo "$out" | grep -Eq '^fail call 1: rc=0 gen_s_calls=[0-9]+ failed=1 distinct=[0-9]+/[0-9]+ owner=8/8$' || bad "$tree scabbard$s single fault differs"
        echo "$out" | grep -Eq '^fail calls 1\.\.L-1: rc=0 gen_s_calls=[0-9]+ failed=[0-9]+ distinct=1/[0-9]+ owner=8/8$' || bad "$tree scabbard$s fault 1..L-1 differs"
        echo "$out" | grep -Eq '^fail calls 0\.\.L-1: rc=0 gen_s_calls=[0-9]+ failed=[0-9]+ distinct=1/[0-9]+ owner=8/8$' || bad "$tree scabbard$s fault 0..L-1 differs"
        echo "ATTACK kem-24-5 $tree scabbard$s CONFIRMED: failed gen_s allocations give rc=0 and a working key pair whose secret polynomials are all equal"
    done
done

py=
for c in "${NGCC_ESTIMATOR_PYTHON:-}" "${NGCC_SAGE_PYTHON:-}" "${NGCC_PYTHON:-}" python3; do
    [ -n "$c" ] && $c -B -c 'import fpylll' 2>/dev/null && { py=$c; break; }
done
if [ -z "$py" ] && command -v mamba >/dev/null 2>&1 &&
   mamba run -n sage python -B -c 'import fpylll' 2>/dev/null; then
    py='mamba run -n sage python'
fi
[ -n "$py" ] || { echo 'SKIP kem-24-5 recovery: fpylll unavailable (set NGCC_ESTIMATOR_PYTHON)'; exit 77; }
sets=128
[ "${NGCC_LONG:-0}" = 1 ] && sets='128 256'
for s in $sets; do
    t="$scratch/t-Reference-$s"
    for c in fault control; do
        w="$scratch/$c-$s"; mkdir -p "$w"
        if [ $c = control ]; then NGCC_CONTROL=1 "$t" gen "$w"; else "$t" gen "$w"; fi >"$w/gen" 2>/dev/null || bad "scabbard$s gen failed"
        args=$([ $s = 128 ] && echo '100 4 0' || echo '160 1 0')
        mb=$([ $c = control ] && echo 20 || { [ $s = 128 ] && echo 30 || echo 45; })
        PYTHONDONTWRITEBYTECODE=1 $py -B "$here/reproduce_rank1_solve.py" "$w/inst.txt" "$w/s0.txt" $args $mb >"$w/solve" 2>&1
        rs=$?
        "$t" check "$w" >"$w/check" 2>/dev/null
        echo "Reference scabbard$s $c: $(cat "$w/gen") | $(tail -n 1 "$w/solve") | $(cat "$w/check")"
        if [ $c = fault ]; then
            [ $rs = 0 ] && grep -Fqx 'check: attacker=8/8 same_as_owner=1' "$w/check" || bad "scabbard$s recovery failed"
        else
            [ $rs != 0 ] || bad "scabbard$s control unexpectedly solved"
        fi
    done
    echo "ATTACK kem-24-5 Reference scabbard$s CONFIRMED: the secret solved from pk alone decapsulates 8/8 honest encapsulations"
done
exit 0
