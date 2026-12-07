#!/bin/sh
# sign-22-11: concurrent Rhyme signing reads another key's secret basis from
# the static Bhat/shat caches; key A's holder recovers key B and forges.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-22-11
CC=${CC:-gcc}
ROUNDS=${ROUNDS:-100}
T="sign-22/Implementations and Test_Vectors/Implementations"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

# The cited source lines must still match in all 16 trees.
n=0
for f in "$T"/*/Rhyme-*/Rhyme-*/src/sign.c; do
  grep -Fq '    static uint32_t Bhat[D_UNI][D_SOLVE - 1][N];' "$f" &&
  grep -Fq '    static uint32_t shat[D_UNI][N];' "$f" &&
  grep -Fq '            zp_fwd(Bhat[r][cidx - 1], &two_b);' "$f" &&
  grep -Fq '        zp_fwd(shat[r], &s_tail[r]);' "$f" ||
    { echo "NOT CONFIRMED $ID: source changed in $f"; exit 1; }
  n=$((n + 1))
done
[ "$n" = 16 ] || { echo "NOT CONFIRMED $ID: expected 16 sign.c files, found $n"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
SRC="src/poly.c src/ntt.c src/ntt_tables.c src/sampler.c src/encoding.c src/packing.c src/sign.c
     src/zpntt.c src/symmetric-shake.c sm3.c sm3_xof.c rhyme_xof.c src/keygen/kg_main.c src/keygen/kg_solver.c
     src/keygen/kg_zint.c src/keygen/kg_ntt.c src/keygen/kg_primes.c randombytes.c auxfunc.c drng.c
     SIG_AlgorithmInstance.c"
build() { # <level> <outdir> <sign.c>; reference Makefile CFLAGS
  D="$T/Reference_Implementation/Rhyme-SM3/Rhyme-SM3-$1"; mkdir -p "$2"
  set -- "$1" "$2" "$3" -O3 -std=c99 -Wall -Wextra -I"$D" -I"$D/include" -I"$D/src/keygen" \
    -DRHYME_NO_AES -DRHYME_MODE="$1" -DOUTPUT_BLANK_TEST_VECTORS=0 -DALGORITHM_INSTANCE="\"Rhyme-SM3-$1\""
  lvl=$1 out=$2 sgn=$3; shift 3
  i=0
  for f in $SRC; do
    s="$D/$f"; [ "$f" = src/sign.c ] && s=$sgn
    $CC "$@" -w -c "$s" -o "$out/$(echo "$f" | tr / _).o" & i=$((i + 1))
    [ $((i % 3)) = 0 ] && wait
  done
  wait
  [ "$(ls "$out"/*.o | wc -l)" = 21 ] &&
  $CC -O2 -std=gnu11 -pthread -I"$D" -I"$D/include" -I"$D/src/keygen" -DRHYME_NO_AES -DRHYME_MODE="$lvl" \
    -DE_SAMPLER=SampleGauss -c "$here/reproduce_concurrent_signing.c" -o "$out/w.o" &&
  $CC -pthread -Wl,--wrap=get_random_number -o "$out/w" "$out"/*.o -lm
}

LEVELS=128
[ "${NGCC_LONG:-0}" = 1 ] && LEVELS="128 384"
fail=0
for lvl in $LEVELS; do
  D="$T/Reference_Implementation/Rhyme-SM3/Rhyme-SM3-$lvl"
  build "$lvl" "$tmp/o$lvl" "$D/src/sign.c" || { echo "NOT CONFIRMED $ID: build failed"; exit 1; }
  # Control copy: the same sign.c with the two caches made automatic (per call).
  sed -e 's/^    static uint32_t Bhat\[/    uint32_t Bhat[/' -e 's/^    static uint32_t shat\[/    uint32_t shat[/' \
    "$D/src/sign.c" > "$tmp/sign_auto.c"
  [ "$(grep -c '^    uint32_t [Bs]hat\[' "$tmp/sign_auto.c")" = 2 ] ||
    { echo "NOT CONFIRMED $ID: control patch failed"; exit 1; }
  build "$lvl" "$tmp/p$lvl" "$tmp/sign_auto.c" || { echo "NOT CONFIRMED $ID: control build failed"; exit 1; }

  # Fields: R rounds same err diff diff_valid_own diff_valid_other eqs rows coeffs forged
  set -- $("$tmp/o$lvl/w" serial "$ROUNDS")
  echo "Rhyme-SM3-$lvl one thread:          $(( $2 * 2 )) signatures, $3 equal to the serial reference, $5 different, $9 rows of key B recovered, forgery ${11}"
  c1=$(( $5 + $4 + $9 + ${11} ))
  set -- $("$tmp/p$lvl/w" race "$ROUNDS")
  echo "Rhyme-SM3-$lvl per-call caches:     $(( $2 * 2 )) concurrent signatures, $3 equal to the serial reference, $5 different, $4 errors, $9 rows of key B recovered, forgery ${11}"
  c2=$(( $5 + $4 + $9 + ${11} ))
  if [ $((c1 + c2)) -ne 0 ]; then echo "NOT CONFIRMED $ID: a control produced a different signature"; exit 1; fi
  ok=0 try=0
  while [ $ok = 0 ] && [ $try -lt 3 ]; do
    try=$((try + 1))
    set -- $("$tmp/o$lvl/w" race "$ROUNDS")
    echo "Rhyme-SM3-$lvl submitted code:      $(( $2 * 2 )) concurrent signatures, $3 equal to the serial reference, $4 errors, $5 different ($6 valid under the signer's key, $7 under the other key); key A's holder: $8 equations, $9 of key B's rows recovered, ${10} coefficients equal, forged signature under pk_B accepted: ${11}"
    [ "${11}" = 1 ] && [ "$6" = 0 ] && ok=1
  done
  if [ $ok = 1 ]; then
    echo "ATTACK $ID Rhyme-SM3-$lvl CONFIRMED: $5 of $(( $2 * 2 )) concurrent signatures differed (none valid); key A's holder recovered key B's short basis from $8 of its own outputs (${10} coefficients) and its signature on a new message verified under pk_B"
  else
    echo "NOT CONFIRMED $ID: Rhyme-SM3-$lvl no key recovery in $try concurrent runs"; fail=1
  fi
done
exit $fail
