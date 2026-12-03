#!/bin/sh
# sign-22-5: Rhyme-SHAKE's escape-free z1 rANS table is too short.
#   encode_z (src/encoding.c:138-142) indexes es1[(v + B0) >> RANS_L1] for
#   every z1 coefficient |v| <= B0, but es1 has RANS_NZ1 entries
#   (include/rans_freqs.h), fewer than ((2*B0) >> RANS_L1) + 1 at all four
#   Rhyme-SHAKE levels. Rhyme-SM3 uses the same tables with smaller B0 values
#   that fit.
# Checks: (1) the table arithmetic for both families, from the headers;
# (2) with the reference Makefile flags (-O3), 100 honest signatures per
# Rhyme-SHAKE level: some fail to verify or crash in signing;
# (3) an instrumented copy of encoding.c that counts past-table indices:
# every failing signature hit one and no verified signature did;
# (4) Rhyme-SM3-128 and -512: no failures.
# NGCC_LONG=1: 200 signatures, reference and optimized trees, all eight
# Rhyme-SM3 builds.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-22-5: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-22-5: $1"; exit 1; }
drv=$here/reproduce_honest_encoder_failures.c
impl="$PWD/sign-22/Implementations and Test_Vectors/Implementations"
long=${NGCC_LONG:-0}
T=100; trees=Reference; sm3='128 512'
[ "$long" = 1 ] && { T=200; trees='Reference Optimized'; sm3='128 256 384 512'; }
for t in Reference Optimized; do for fam in SHAKE SM3; do for L in 128 256 384 512; do
    d="$impl/${t}_Implementation/Rhyme-$fam/Rhyme-$fam-$L"
    grep -Fq 'hi = (uint32_t)(vp >> lbits);' "$d/src/encoding.c" &&
        grep -Fq 'RansEncPutSymbol(&rans, &ptr, &T->esyms[hi]);' "$d/src/encoding.c" &&
        grep -Fq 'static RansEncSymbol es1[RANS_NZ1], ess[RANS_NZS];' "$d/src/encoding.c" || bad "$d differs from the archive"
    v=$(cd "$d" && printf '#include "params.h"\n#include "rans_freqs.h"\nB0 RANS_L1 RANS_NZ1\n' | gcc -E -P -DRHYME_MODE=$L -I. -Iinclude - 2>/dev/null | tail -n 1)
    set -- $v; need=$(( (2 * $1 >> $2) + 1 ))
    [ $t = Reference ] && echo "Rhyme-$fam-$L: B0=$1 RANS_L1=$2 RANS_NZ1=$3, largest index needs $need entries$( [ $need -gt $3 ] && echo "; coefficients v >= $(( ($3 << $2) - $1 )) index past the table")"
    if [ $fam = SHAKE ]; then [ $need -gt $3 ] || bad "Rhyme-$fam-$L table fits"; else [ $need -le $3 ] || bad "Rhyme-$fam-$L table too short"; fi
done; done; done

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
core='src/poly.c src/ntt.c src/ntt_tables.c src/sampler.c src/packing.c src/sign.c src/zpntt.c src/symmetric-shake.c rhyme_xof.c src/keygen/kg_main.c src/keygen/kg_solver.c src/keygen/kg_zint.c src/keygen/kg_ntt.c src/keygen/kg_primes.c randombytes.c auxfunc.c drng.c SIG_AlgorithmInstance.c'
build() { # build <tree> <fam> <L> <out> [encoding.c replacement]
    d="$impl/$1_Implementation/Rhyme-$2/Rhyme-$2-$3"; x=src/fips202.c; [ $2 = SM3 ] && x='sm3.c sm3_xof.c'
    fl='-O3 -std=c99'; [ $1 = Optimized ] && fl='-O3 -march=native -std=c99 -DUSE_DP1_CHECK'
    (cd "$d" && gcc $fl -w -I. -Iinclude -Isrc -Isrc/keygen -DRHYME_NO_AES -DRHYME_MODE=$3 -DOUTPUT_BLANK_TEST_VECTORS=0 \
        "-DALGORITHM_INSTANCE=\"Rhyme-$2-$3\"" -o "$4" "$drv" $core $x "${5:-src/encoding.c}" -lm) >"$4.log" 2>&1
}
for L in 128 256 384 512; do
    e="$impl/Reference_Implementation/Rhyme-SHAKE/Rhyme-SHAKE-$L/src/encoding.c"
    sed 's|^static int tables_ready;|static int tables_ready;\nextern volatile int *ngcc_overrun;|; s|^\( *\)RansEncPutSymbol(&rans, &ptr, &T->esyms\[hi\]);|\1if (p == 0 \&\& hi >= (uint32_t)T->nsym) (*ngcc_overrun)++;\n\1RansEncPutSymbol(\&rans, \&ptr, \&T->esyms[hi]);|' "$e" >"$scratch/enc$L.c"
    grep -q 'ngcc_overrun)++' "$scratch/enc$L.c" || bad "instrumented copy not made"
    for t in $trees; do build $t SHAKE $L "$scratch/$t-SHAKE-$L" & done
    build Reference SHAKE $L "$scratch/count-$L" "$scratch/enc$L.c" &
done
for L in $sm3; do for t in $trees; do build $t SM3 $L "$scratch/$t-SM3-$L" & done; done
wait
for b in "$scratch"/*-SHAKE-* "$scratch"/count-* "$scratch"/*-SM3-*; do
    case $b in *.log) continue ;; esac
    [ -x "$b" ] || { cat "$b.log"; bad "$(basename "$b") build failed"; }
    "$b" $T >"$b.out" 2>/dev/null &
done
wait
for L in 128 256 384 512; do
    for t in $trees; do
        o=$(cat "$scratch/$t-SHAKE-$L.out"); echo "$t Rhyme-SHAKE-$L: $o"
        set -- $(echo "$o" | sed 's/[^0-9/ ]//g; s/  */ /g')
        f=$(( $3 + $4 )); [ "$f" -gt 0 ] && [ "$5" = 0 ] || bad "$t Rhyme-SHAKE-$L: no honest failure"
        [ $t = Reference ] && rf=$f
    done
    o=$(cat "$scratch/count-$L.out"); echo "instrumented Rhyme-SHAKE-$L: $o"
    set -- $(echo "$o" | sed 's/[^0-9/ ]//g; s/  */ /g; s|/| |g')
    [ $(( $3 + $4 )) = "$rf" ] || bad "instrumented build fails a different number of signatures"
    [ "$6" = 0 ] && [ "$7" = "$3" ] && [ "$8" = "$4" ] || bad "Rhyme-SHAKE-$L failures and past-table indices do not coincide"
done
for L in $sm3; do for t in $trees; do
    o=$(cat "$scratch/$t-SM3-$L.out"); echo "$t Rhyme-SM3-$L: $o"
    echo "$o" | grep -q "^$T signatures: $T verified, 0 rejected, 0 crashed" || bad "$t Rhyme-SM3-$L failed"
done; done
echo 'ATTACK sign-22-5 Rhyme-SHAKE-128/256/384/512 CONFIRMED: honest signatures whose z1 reaches the short table fail verification or crash signing; Rhyme-SM3 unaffected'
exit 0
