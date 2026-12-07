#!/bin/sh
# kem-07-7: BRQC keeps the quotient-ring modulus and its inverse table in
# file-scope globals (rbc_qre.c:10-13) with an unlocked `static int` reference
# count. Every KEM call allocates them when the count is 0 and frees them when
# its own decrement brings the count back to 0, so concurrent calls free the
# modulus under each other, or find the count at 0 and call exit(1).
#
# Checks the cited lines in all six trees, then builds BRQC-128 reference and
# optimized with their Makefile flags (hard-coded; the harness has no Makefiles)
# and the ICCS DRBG serialised. For each tree and for kem_dec and kem_enc: a
# control process makes the two callers' calls one after another in one thread
# (every result must be correct and the process must exit normally); then four
# processes run two threads making the calls at once, which must die or exit.
# Default: about a minute. NGCC_LONG=1: ten processes per run and kem_keygen too.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-07-7
CAND=BRQC
SET=BRQC-128
CC=${CC:-gcc}
I=kem-07/Implementations
P=4; modes='dec enc'
if [ "${NGCC_LONG:-0}" = 1 ]; then P=10; modes='dec enc keygen'; fi
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw pclmulqdq /proc/cpuinfo 2>/dev/null ||
  { echo "SKIP $ID: the optimized tree needs AVX2 and PCLMUL"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

REF='-std=c99 -Wpedantic -Wall -Wextra -O2'
OPT='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -mpclmul -msse4.2 -maes -std=c99 -Wpedantic -Wall -Wextra'
for d in "$I"/Reference_Implementation/$CAND-* "$I"/Optimized_Implementation/$CAND-*; do
  q=$(ls "$d"/src/rbc-*/rbc_qre.c) || bad "no rbc_qre.c in $d"
  grep -Fqx 'static int rbc_init_qre_modulus = 0;' "$q" &&
  grep -Fqx '  rbc_init_qre_modulus++;' "$q" &&
  grep -Fqx '  rbc_init_qre_modulus--;' "$q" &&
  grep -Fqx '    rbc_poly_sparse_clear(rbc_qre_modulus);' "$q" &&
  grep -Fqx '    printf("Call to rbc_qre_mul with uninitialized modulus\n");' "$q" &&
  [ "$(grep -c 'rbc_qre_init_modulus(' "$d/src/kem.c")" = 3 ] ||
    bad "source changed in $d"
  case $d in *Optimized*) f=$OPT;; *) f=$REF;; esac
  [ ! -f "$d/Makefile" ] || grep -Fqx "C_FLAGS:=$f" "$d/Makefile" || bad "$d/Makefile flags differ from the hard-coded ones"
done
echo "source: all six $CAND trees reference-count the file-scope modulus without a lock (src/rbc-*/rbc_qre.c)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
build() { # <tree> <outdir> <flags>
  d=$1; o=$2; f=$3; rbc=$(basename "$(ls -d "$d"/src/rbc-*)"); mkdir -p "$o"
  if [ "$f" = "$OPT" ]; then K=avx2; KS="lib/XKCP/avx2/KeccakP-1600-times4-SIMD256.c"
  else K=opt64; KS="lib/XKCP/opt64/KeccakP-1600-opt64.c lib/XKCP/opt64/KeccakP-1600-times4-on1.c"; fi
  inc="-I$d -I$d/src -I$d/src/$rbc -I$d/lib/random_source -I$d/lib/XKCP -I$d/lib/XKCP/$K -I$d/lib/wrapper"
  k=0
  for s in src/$rbc/rbc_elt.c src/$rbc/rbc_vec.c src/$rbc/rbc_poly.c src/$rbc/rbc_qre.c src/$rbc/rbc_vspace.c \
           src/parsing.c src/qpoly.c src/gabidulin.c src/augmented_gabidulin.c src/brqc.c src/bra.c src/kem.c \
           $(cd "$d" && ls KEM_*.c) auxfunc.c lib/random_source/random_source.c lib/XKCP/KeccakHash.c \
           lib/XKCP/KeccakHashtimes4.c lib/XKCP/KeccakSponge.c lib/XKCP/KeccakSpongetimes4.c lib/XKCP/SimpleFIPS202.c $KS; do
    [ -f "$d/$s" ] || continue
    $CC $f -w $inc -c "$d/$s" -o "$o/o$k.o" || return 1
    k=$((k + 1))
  done
  if [ $K = avx2 ]; then $CC $f -x assembler-with-cpp -c "$d/lib/XKCP/avx2/KeccakP-1600-AVX2.s" -o "$o/kavx2.o" || return 1; fi
  $CC $f -w $inc -Dget_random_number=iccs_get_random_number -c "$d/drng.c" -o "$o/drng.o" &&
  $CC -O2 -std=gnu99 -w $inc -DHDR="\"$(cd "$d" && ls KEM_*.h)\"" -pthread \
      -c "$here/reproduce_concurrent_modulus.c" -o "$o/w.o" &&
  $CC $f -pthread -o "$o/w" "$o"/*.o
}
hit=0
for t in Reference Optimized; do
  d=$I/${t}_Implementation/$SET
  name="$SET ${t}"
  case $t in Optimized) f=$OPT;; *) f=$REF;; esac
  build "$d" "$tmp/$t" "$f" || bad "$name build failed"
  for m in $modes; do
    set -- $("$tmp/$t/w" $m 10 1 serial)
    [ "$1" = R ] && [ "$3" = 1 ] && [ "$7" = 0 ] || bad "$name $m one-thread control failed ($*)"
    c="$7 wrong of $8"
    set -- $("$tmp/$t/w" $m 50 $P threads)
    [ "${1:-}" = R ] || bad "$name $m concurrent run failed"
    h=$(echo "$*" | cut -d' ' -f9-)
    echo "$name $m: one thread (control) $c, clean exit; two threads at once: $5 of $P processes killed, $6 exited nonzero${h:+ ($h)}, $7 wrong results"
    hit=$((hit + $5 + $6))
  done
done
[ $hit -gt 0 ] || bad "no concurrent process died; rerun or set NGCC_LONG=1"
echo "ATTACK $ID $CAND CONFIRMED: $hit concurrent-call processes were killed or exited inside the library; every one-thread control was correct"
exit 0
