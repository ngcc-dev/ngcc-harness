#!/bin/sh
# kem-36-12: near codewords put the decoding failure rate (DFR) of the submitted
# TRIKE parameters far above the DFR stated in Table 1 of the specification.
#
# A near codeword is x^a*h_b in one block and zero elsewhere; its syndrome has
# weight d instead of about d*t. Error vectors that overlap one in many
# positions defeat the bit-flipping decoder. Following ePrint 2026/2935, the
# DFR is at least sum_l zeta(l)*eps(l), where zeta(l) is the probability that
# the largest overlap of an honest error with the 3r near codewords is l
# (computed, and checked against honest errors), and eps(l) is the measured
# failure rate of the submitted reference decoder at overlap l.
#
# Checks first that the reference and optimized trees share the decoder
# parameters and threshold rule. Controls: a full near codeword has syndrome
# weight d; honest error vectors from generate_error_vector decode; honest
# kem_enc/kem_dec round trips agree.
#
# Default: TRIKE-2 (about 30 s on 14 cores). NGCC_LONG=1 adds TRIKE-5, -7
# and -9 (a few more minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-36-12: gcc unavailable'; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo 'SKIP kem-36-12: python3 unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-36-12: $1"; exit 1; }

impl='kem-36/Implementations and Test_Vectors/Implementations'
ext() { sed -n '/get_threshold(uint32_t sum_init/,/^}/p' "$1" | tr -d '\r'; }
for S in 2 5 7 9; do
    r="$impl/Reference_Implementation/TRIKE-$S/src"
    o="$impl/Optimized_Implementation/TRIKE-$S/src"
    for k in PARAM_R PARAM_D PARAM_T PARAM_DELTA BIT_FLIP_ITER COA COB; do
        a=$(grep -E "^#define $k " "$r/trike_params.h" | tr -d '\r')
        b=$(grep -E "^#define $k " "$o/trike_params.h" | tr -d '\r')
        [ -n "$a" ] && [ "$a" = "$b" ] || bad "TRIKE-$S $k differs between the trees"
    done
    [ -n "$(ext "$r/decoder.c")" ] && [ "$(ext "$r/decoder.c")" = "$(ext "$o/decoder.c")" ] ||
        bad "TRIKE-$S threshold rule differs between the trees"
done
echo 'source: reference and optimized trees share the decoder parameters and threshold rule at all four sets'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
sets=2
[ "${NGCC_LONG:-0}" = 1 ] && sets='2 5 7 9'
for S in $sets; do
    d="$impl/Reference_Implementation/TRIKE-$S"
    gcc -O3 -march=native -w -I"$d/src" -I"$d/ICCS" "$here/reproduce_near_codeword_dfr.c" \
        "$d/src/KEM_AlgorithmInstance.c" "$d/src/decoder.c" "$d/src/gf2x.c" "$d/src/sample.c" \
        "$d/ICCS/drng.c" "$d/ICCS/auxfunc.c" -lm -o "$scratch/p$S" || bad "build of TRIKE-$S failed"
done

# Job list: set mode seed trials [overlaps]. Fourteen chunks per mode, fixed
# seeds, so the output does not depend on the number of cores.
jobs="$scratch/jobs"
: > "$jobs"
add() { # set mode trials overlaps...
    s=$1; m=$2; n=$3; shift 3
    case $m in e2e) c=1 ;; ctl) c=2 ;; ovl) c=3 ;; *) c=4 ;; esac
    j=10
    while [ $j -le 23 ]; do
        line="$s $m $s$c$j $n"
        [ $# -gt 0 ] && line="$line $*"
        echo "$line" >> "$jobs"  # no trailing blank: xargs -L would join lines
        j=$((j + 1))
    done
}
for S in $sets; do
    echo "$S sanity ${S}0 1" >> "$jobs"
    echo "$S sanity ${S}1 1" >> "$jobs"
    case $S in
        2) add 2 e2e 10; add 2 ctl 100; add 2 ovl 1000; add 2 nc 300 15 16 17 ;;
        5) add 5 e2e 2;  add 5 ctl 10;  add 5 ovl 200;  add 5 nc 40 24 26 ;;
        7) add 7 e2e 1;  add 7 ctl 5;   add 7 ovl 100;  add 7 nc 20 38 42 ;;
        9) add 9 e2e 1;  add 9 ctl 4;   add 9 ovl 60;   add 9 nc 20 45 50 ;;
    esac
done
cores=$(nproc 2>/dev/null || echo 4)
xargs -P "$cores" -L 1 sh -c 'p="$0"; S=$1; shift; "$p$S" "$@"' "$scratch/p" < "$jobs" > "$scratch/out" ||
    bad "a probe failed"
python3 -B "$here/reproduce_near_codeword_dfr.py" < "$scratch/out"
