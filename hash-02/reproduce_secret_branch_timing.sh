#!/bin/sh
# hash-02-2: AXIS executes secret-dependent branches with measurable instruction
# count and timing dependence:
#   1. Non-byte-aligned AXIS-512 (501-bit message vs 504-bit byte-aligned control):
#      A. Taint (Valgrind memcheck): conditional jump in axis_flip_bit.
#      B. Instruction count (callgrind): varies across random 501-bit messages;
#         constant and taint-clean for 504-bit byte-aligned AXIS-512.
#      C. Timing: printed for information; depends on host and load.
#   2. Byte-aligned AXIS-768 and AXIS-1024 (1024-bit byte-aligned messages):
#      D. Source check across all 6 Reference & Optimized axis_core.c trees:
#         axis_write_digest_bit branches on `if (bit != 0U)` and is called by
#         axis_write_digest768_seq32 and axis_write_digest1024_seq32_scalar_order.
#      E. Taint (Valgrind memcheck): cj=3 at axis_write_digest_bit in AXIS-768
#         and cj=1 in AXIS-1024 (Ref and Opt portable); cj=0 on branchless-patched
#         controls.
#      F. Instruction count (callgrind): exact 8*HW(digest) law in Ref AXIS-1024
#         and nonzero digest-dependent variation in Ref AXIS-768; constant Ir and
#         identical digests on branchless-patched controls.
#      G. Byte-aligned timing: printed for information (unpatched vs patched).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-02-2
impl=hash-02/AXIS/Implementations
src512="$impl/Reference_Implementation/AXIS-512"
drv=$here/reproduce_secret_branch_timing.c
[ -f "$drv" ] || drv=$(pwd)/hash-02/reproduce_secret_branch_timing.c
[ -f "$drv" ] || { echo "SKIP $id: driver C source missing"; exit 77; }
for t in gcc valgrind awk sed grep; do
    command -v "$t" >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }
done
echo '#include <valgrind/memcheck.h>' | gcc -E -x c - >/dev/null 2>&1 ||
    { echo "SKIP $id: valgrind/memcheck.h unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

build_ref() {   # out_bin src_dir core_c
    out=$1; d=$2; core=$3
    gcc -std=c99 -O2 -g -w -I"$d" -c -o "$scratch/inst.o" "$d/CryptHash_AlgorithmInstance.c" 2>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "build of $d/CryptHash_AlgorithmInstance.c failed"; }
    gcc -std=c99 -O2 -g -w -I"$d" -c -o "$scratch/core.o" "$core" 2>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "build of $core failed"; }
    gcc -O2 -w -o "$out" "$drv" "$scratch/inst.o" "$scratch/core.o" -lm 2>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "driver link for $out failed"; }
}

# --- Part 1: Original AXIS-512 501-bit vs 504-bit byte-aligned control ---
build_ref "$scratch/t512" "$src512" "$src512/axis_core.c"

taint512() {   # message bits -> "branch", "clean" or "other"
    if valgrind -q --error-exitcode=9 "$scratch/t512" taint 512 "$1" >/dev/null 2>"$scratch/err"; then echo clean
    elif grep -q 'axis_flip_bit' "$scratch/err"; then echo branch
    else echo other; fi
}
counts512() {  # message bits -> six lines "weight instructions"
    for seed in 1 2 3 4 5 6; do
        hw=$("$scratch/t512" one 512 "$1" "$seed")
        ir=$(valgrind --tool=callgrind --toggle-collect=CryptHash --callgrind-out-file=/dev/null \
            "$scratch/t512" one 512 "$1" "$seed" 2>&1 >/dev/null | sed -n 's/.*Collected : \([0-9][0-9]*\).*/\1/p')
        echo "$hw $ir"
    done
}

a=$(taint512 501)
echo "A. taint, AXIS-512 501-bit message: $a"
[ "$a" = branch ] || bad 'no secret-dependent branch in axis_flip_bit'
counts512 501 | awk '{if(NR==1){lo=$2;hi=$2} if($2<lo)lo=$2; if($2>hi)hi=$2} END{printf "B. AXIS-512 501-bit messages: %d to %d instructions over six random messages\n",lo,hi; exit (lo==hi)}' ||
    bad 'AXIS-512 501-bit instruction count does not vary with the message'
c=$(taint512 504)
[ "$c" = clean ] || bad 'AXIS-512 504-bit control is not clean under taint'
counts512 504 | awk 'NR==1{k=$2} {if($2!=k) b=1} END{printf "Control, AXIS-512 504-bit messages: taint clean, %d instructions for all six\n",k; exit b}' ||
    bad 'AXIS-512 504-bit control instruction count varies'
echo "C. timing, AXIS-512 501-bit messages: $("$scratch/t512" time 512 501 10000)"
echo "C. timing, AXIS-512 504-bit control:  $("$scratch/t512" time 512 504 10000)"

# --- Part 2: Byte-aligned AXIS-768 and AXIS-1024 extension (#353) ---
n_trees=0
for tree in Reference Optimized; do
    for bits in 512 768 1024; do
        f="$impl/${tree}_Implementation/AXIS-$bits/axis_core.c"
        [ -f "$f" ] || bad "$f missing"
        grep -qF 'if (bit != 0U) {' "$f" &&
            grep -qF 'out[byte_index] |= (uint8_t)(1U << bit_offset);' "$f" &&
            grep -qF 'axis_write_digest_bit(digest, AXIS_768_RESULT_LENGTH - 1U - *bit_index,' "$f" &&
            grep -qF 'axis_write_digest_bit(out, AXIS_1024_RESULT_LENGTH - 1U - beat - k,' "$f" ||
            bad "$f does not match archived axis_write_digest_bit call sites"
        n_trees=$((n_trees + 1))
    done
done
echo "D. source check: branching axis_write_digest_bit verified in all $n_trees/6 Reference and Optimized trees"

patch_core() {  # in_c out_c
    awk '
        /static AXIS_MAYBE_UNUSED void axis_write_digest_bit\(/ { in_fn = 1 }
        in_fn && /if \(bit != 0U\) \{/ { next }
        in_fn && /out\[byte_index\] \|= \(uint8_t\)\(1U << bit_offset\);/ {
            print "    out[byte_index] |= (uint8_t)((bit & 1U) << bit_offset);"
            replaced++
            skip_brace = 1
            next
        }
        skip_brace && /^[[:space:]]*\}/ { skip_brace = 0; in_fn = 0; next }
        { print }
        END { if (replaced != 1) exit 1 }
    ' "$1" > "$2" || bad "failed to patch axis_write_digest_bit in $1"
}

check_taint_byte() {   # bin dbits want_cj want_sym
    bin=$1; db=$2; want_cj=$3; want_sym=$4
    valgrind -q "$bin" taint "$db" 1024 >/dev/null 2>"$scratch/err"
    cj=$(grep -c 'Conditional jump or move depends on uninitialised value' "$scratch/err" || true)
    if [ "$want_cj" = 0 ]; then
        [ "$cj" -eq 0 ] || { cat "$scratch/err"; bad "expected cj=0 for $bin, got cj=$cj"; }
    else
        [ "$cj" -eq "$want_cj" ] || { cat "$scratch/err"; bad "expected cj=$want_cj for $bin, got cj=$cj"; }
        grep -q "$want_sym" "$scratch/err" || { cat "$scratch/err"; bad "missing $want_sym in taint trace for $bin"; }
    fi
    echo "$cj"
}

for bits in 768 1024; do
    rdir="$impl/Reference_Implementation/AXIS-$bits"
    odir="$impl/Optimized_Implementation/AXIS-$bits"
    patch_core "$rdir/axis_core.c" "$scratch/axis_core_fixed_$bits.c"
    build_ref "$scratch/t$bits" "$rdir" "$rdir/axis_core.c"
    build_ref "$scratch/t${bits}_fix" "$rdir" "$scratch/axis_core_fixed_$bits.c"

    # Optimized portable build (no AVX2/BMI2 requirement, Valgrind-safe)
    gcc -std=c99 -O3 -g -w -mno-avx -mno-avx2 -mno-bmi -mno-bmi2 -DAXIS_OPT_LEVEL=1 \
        -I"$odir" -c -o "$scratch/oinst.o" "$odir/CryptHash_AlgorithmInstance.c" 2>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "opt build failed for AXIS-$bits"; }
    gcc -std=c99 -O3 -g -w -mno-avx -mno-avx2 -mno-bmi -mno-bmi2 -DAXIS_OPT_LEVEL=1 \
        -I"$odir" -c -o "$scratch/ocore.o" "$odir/axis_core.c" 2>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "opt core build failed for AXIS-$bits"; }
    gcc -O2 -w -o "$scratch/o$bits" "$drv" "$scratch/oinst.o" "$scratch/ocore.o" -lm 2>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "opt driver link failed for AXIS-$bits"; }

    want_cj=1; want_caller=axis_write_digest1024_seq32_scalar_order
    [ "$bits" = 768 ] && { want_cj=3; want_caller=axis_write_digest768_seq32; }

    cj_ref=$(check_taint_byte "$scratch/t$bits" "$bits" "$want_cj" "axis_write_digest_bit")
    grep -q "$want_caller" "$scratch/err" || bad "Ref AXIS-$bits taint missing $want_caller"
    cj_opt=$(check_taint_byte "$scratch/o$bits" "$bits" "$want_cj" "axis_write_digest_bit")
    cj_fix=$(check_taint_byte "$scratch/t${bits}_fix" "$bits" 0 "")
    echo "E. taint, byte-aligned AXIS-$bits (1024-bit msg): Ref cj=$cj_ref (axis_write_digest_bit), Opt portable cj=$cj_opt, patched control cj=$cj_fix"

    # Callgrind over 3 byte-aligned 1024-bit messages (seed 0 = all-zero, seeds 1..2 = random)
    : > "$scratch/cg_$bits"
    for seed in 0 1 2; do
        set -- $("$scratch/t$bits" one-digest "$bits" 1024 "$seed")
        hw=$1; dig=$2
        set -- $("$scratch/t${bits}_fix" one-digest "$bits" 1024 "$seed")
        hw_f=$1; dig_f=$2
        [ "$dig" = "$dig_f" ] || bad "AXIS-$bits seed $seed: patched digest differs from reference"
        ir=$(valgrind --tool=callgrind --toggle-collect=CryptHash --callgrind-out-file=/dev/null \
            "$scratch/t$bits" one-digest "$bits" 1024 "$seed" 2>&1 >/dev/null | sed -n 's/.*Collected : \([0-9][0-9]*\).*/\1/p')
        ir_f=$(valgrind --tool=callgrind --toggle-collect=CryptHash --callgrind-out-file=/dev/null \
            "$scratch/t${bits}_fix" one-digest "$bits" 1024 "$seed" 2>&1 >/dev/null | sed -n 's/.*Collected : \([0-9][0-9]*\).*/\1/p')
        [ -n "$ir" ] && [ -n "$ir_f" ] || bad "AXIS-$bits callgrind produced empty count"
        echo "$seed $hw $ir $ir_f" >> "$scratch/cg_$bits"
    done

    if [ "$bits" = 1024 ]; then
        awk '
            NR==1 { base = $3 - 8*$2; fconst = $4; lo = $3; hi = $3 }
            {
                if ($3 - 8*$2 != base) bad_law = 1
                if ($4 != fconst) bad_fix = 1
                if ($3 < lo) lo = $3
                if ($3 > hi) hi = $3
            }
            END {
                printf "F. callgrind, byte-aligned AXIS-1024 (3 x 1024-bit msgs): Ir = %d + 8*HW(digest) (range %d..%d, exact 0 residual); patched control constant %d\n", base, lo, hi, fconst
                if (bad_law || bad_fix || lo == hi) exit 1
            }
        ' "$scratch/cg_$bits" || bad "AXIS-1024 callgrind did not obey exact base + 8*HW(digest) or patched control varied"
    else
        awk '
            NR==1 { fconst = $4; lo = $3; hi = $3 }
            {
                if ($4 != fconst) bad_fix = 1
                if ($3 < lo) lo = $3
                if ($3 > hi) hi = $3
            }
            END {
                printf "F. callgrind, byte-aligned AXIS-768  (3 x 1024-bit msgs): Ir varies %d..%d (span %d); patched control constant %d\n", lo, hi, hi - lo, fconst
                if (bad_fix || lo == hi) exit 1
            }
        ' "$scratch/cg_$bits" || bad "AXIS-768 callgrind did not vary or patched control varied"
    fi

    echo "G. timing, byte-aligned Ref AXIS-$bits:     $("$scratch/t$bits" time-digest "$bits" 1024 2000)"
    echo "G. timing, byte-aligned patched AXIS-$bits: $("$scratch/t${bits}_fix" time-digest "$bits" 1024 2000)"
done

echo "ATTACK $id: AXIS branches on secret state for non-byte-aligned inputs (axis_flip_bit) and on every digest bit for byte-aligned AXIS-768/1024 (axis_write_digest_bit), with exact Callgrind dependence vs clean constant controls: CONFIRMED"
exit 0
