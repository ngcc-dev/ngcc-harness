#!/bin/sh
# SQIsign2D-push: concurrent calls share the file-scope kernel-point array K[500000]
# (ec/ref/ecx/kps.c:6). kps_t writes it and xisog_t/xeval_t read it at every odd-degree
# isogeny step, including the verifier's 3^f challenge isogeny (sign.c:1047-1048 ->
# isog_chains.c:241-246), so concurrent sig_verify and sig_sign calls corrupt each other.
#  1. Source: the global and its readers are byte-identical at Levels 1-4.
#  2. Level 1: two threads verify a rotation of two valid and three invalid (pk, sig, msg) cases;
#     valid signatures must be rejected, while one thread alone accepts exactly the valid cases.
#     Invalid cases accepted under concurrency are counted and reported.
#  3. Level 1: two sig_sign calls on two threads return success with signatures that do not
#     verify; the same calls one after the other give verifying signatures.
#  4. Control: a copy with K declared _Thread_local, nothing else changed, gives none of these.
# Builds the unmodified sources with the sign-26/Makefile flags in a temporary directory and drives
# the public ICCS API. The ICCS DRBG (drng.c) is itself not thread-safe; it stands in for a perfect
# DRBG, so get_random_number is serialised with a mutex and only the candidate's state is shared.
# About 1.5 minutes on 2 jobs (one two-thread process at a time); NGCC_JOBS sets the parallelism,
# NGCC_LONG=1 runs four times the verification trials.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-26
CC=${CC:-gcc}
JOBS=${NGCC_JOBS:-2}
LONG=${NGCC_LONG:-0}
TRIALS=4; [ "$LONG" = 1 ] && TRIALS=16
P=$((JOBS / 2)); [ "$P" -lt 1 ] && P=1   # each race process runs two threads
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
TO=""; command -v timeout >/dev/null 2>&1 && TO="timeout 60"

# Part 1: source
k1=sign-26/Implementations/sqisign2d_lvl1/src/ec/ref/ecx
grep -qxF 'ec_point_t K[500000]; // Finite subsets of the kernel' "$k1/kps.c" || { echo "NOT CONFIRMED $ID: global K not found in $k1/kps.c"; exit 1; }
grep -q 'fp2_sub(&K\[0\].x, &P.x, &P.z);' "$k1/kps.c" && grep -q 'fp2_copy(&By, &K\[0\].x);' "$k1/xisog.c" \
  && grep -q 'CrissCross(&R0, &R1, K\[0\].z, K\[0\].x, S0, S1);' "$k1/xeval.c" \
  || { echo "NOT CONFIRMED $ID: kps_t/xisog_t/xeval_t do not use the global K"; exit 1; }
grep -q 'ec_eval_three(&E_chl, &iso_chl_three, NULL, 0);' sign-26/Implementations/sqisign2d_lvl1/src/sqisigndim2/ref/sqisigndim2x/sign.c \
  || { echo "NOT CONFIRMED $ID: verifier challenge isogeny call not found"; exit 1; }
for L in 2 3 4; do
  for f in kps.c xisog.c xeval.c isog_chains.c; do
    cmp -s "$k1/$f" "sign-26/Implementations/sqisign2d_lvl$L/src/ec/ref/ecx/$f" \
      || { echo "NOT CONFIRMED $ID: $f differs at Level $L"; exit 1; }
  done
done
echo "CONFIRMED $ID source: kps.c declares the file-scope ec_point_t K[500000] that kps_t writes and xisog_t/xeval_t read; kps.c, xisog.c, xeval.c and isog_chains.c are byte-identical at Levels 1-4"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
printf '#include <gmp.h>\nint main(void){mpz_t x; mpz_init(x); mpz_clear(x); return 0;}\n' > "$tmp/g.c"
"$CC" -o "$tmp/g" "$tmp/g.c" -lgmp 2>/dev/null || { echo "SKIP $ID: GMP development files not found"; exit 77; }

CFLAGS="-O2 -fPIC -std=gnu11 -Wall -Wno-unused -Wno-unknown-pragmas -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -Wno-error=implicit-int -std=gnu99 -funroll-loops -w"
DEFS="-DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX -DSQISIGN_VARIANT=lvl1 -DNDEBUG -DOUTPUT_BLANK_TEST_VECTORS=0"
printf '#include <pthread.h>\n#include "drng.h"\nstatic pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;\nint __real_get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long b);\nint __wrap_get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long b) { pthread_mutex_lock(&m); int r = __real_get_random_number(d, o, b); pthread_mutex_unlock(&m); return r; }\n' > "$tmp/ser.c"
build() {  # $1 = Level-1 tree, $2 = output directory; the flags, defines and includes of sign-26/Makefile
  D=$1; O=$2; mkdir -p "$O"
  INC="-I$D/include -I$D/src/iccs -I$D/src/common/generic/include -I$D/src/intbig/ref/generic/include \
   -I$D/src/quaternion/ref/generic/include -I$D/src/quaternion/ref/generic -I$D/src/precomp/ref/lvl1/include \
   -I$D/src/klpt/ref/include -I$D/src/klpt/ref/klptx -I$D/src/gf/ref/include -I$D/src/ec/ref/include \
   -I$D/src/id2iso/ref/include -I$D/src/hd/ref/include -I$D/src/hd/ref/hdx -I$D/src/dim2id2iso/ref/include \
   -I$D/src/sqisigndim2/ref/include"
  ccl() {  # $1 = output object, $2 = source
    # shellcheck disable=SC2086
    $CC $CFLAGS -pthread $DEFS '-DALGORITHM_INSTANCE="SQIsign2D-lvl1"' $INC -c -o "$1" "$2"
  }
  n=0
  for s in sqisign.c iccs/SIG_AlgorithmInstance.c iccs/drng.c iccs/auxfunc.c iccs/randombytes_iccs.c iccs/xof_iccs.c \
      common/generic/mem.c common/generic/tools.c intbig/ref/generic/intbig.c \
      quaternion/ref/generic/algebra.c quaternion/ref/generic/ideal.c quaternion/ref/generic/dim4.c \
      quaternion/ref/generic/dim2.c quaternion/ref/generic/integers.c quaternion/ref/generic/lattice.c \
      quaternion/ref/generic/finit.c quaternion/ref/generic/printer.c quaternion/ref/generic/lll.c \
      quaternion/ref/generic/matkermod.c klpt/ref/klptx/tools.c gf/ref/gfx/fp2.c gf/ref/gfx/fp.c gf/ref/gfx/mp.c \
      ec/ref/ecx/ec.c ec/ref/ecx/kps.c ec/ref/ecx/xisog.c ec/ref/ecx/xeval.c ec/ref/ecx/isog_chains.c \
      ec/ref/ecx/basis.c ec/ref/ecx/biextension.c id2iso/ref/id2isox/id2iso.c hd/ref/hdx/hd.c \
      hd/ref/hdx/theta_structure.c hd/ref/hdx/theta_isogenies.c dim2id2iso/ref/dim2id2isox/dim2id2iso.c \
      sqisigndim2/ref/sqisigndim2x/sign.c sqisigndim2/ref/sqisigndim2x/keygen.c \
      sqisigndim2/ref/sqisigndim2x/doublepath.c gf/ref/lvl1/fp_13178.c precomp/ref/lvl1/gf_constants.c \
      precomp/ref/lvl1/torsion_constants.c precomp/ref/lvl1/quaternion_data.c \
      precomp/ref/lvl1/endomorphism_action.c precomp/ref/lvl1/klpt_constants.c; do
    ccl "$O/$(echo "$s" | tr / _).o" "$D/src/$s" > "$O/$(echo "$s" | tr / _).log" 2>&1 &
    n=$((n + 1)); [ $((n % JOBS)) = 0 ] && wait
  done
  wait
  ccl "$O/drv.o" "$here/reproduce_concurrent_verify.c" > "$O/drv.log" 2>&1
  ccl "$O/ser.o" "$tmp/ser.c" >> "$O/drv.log" 2>&1
  $CC -pthread -Wl,--wrap=get_random_number -o "$O/drv" "$O"/*.o -lgmp -lm >> "$O/drv.log" 2>&1
  [ -x "$O/drv" ] || { echo "NOT CONFIRMED $ID: build of $D failed"; cat "$O"/*.log | sed -n 1,20p; exit 1; }
}
build sign-26/Implementations/sqisign2d_lvl1 "$tmp/o"
mv "$tmp/o/drv" "$tmp/drv"
# control copy: the same tree with K thread-local (Level 1 needs at most (863 - 1) / 2 entries)
mkdir -p "$tmp/ctl"
cp -R sign-26/Implementations/sqisign2d_lvl1/include sign-26/Implementations/sqisign2d_lvl1/src "$tmp/ctl/"
sed -i 's/^ec_point_t K\[500000\];/_Thread_local ec_point_t K[1024];/' "$tmp/ctl/src/ec/ref/ecx/kps.c"
sed -i 's/^extern ec_point_t K\[500000\];/extern _Thread_local ec_point_t K[1024];/' "$tmp/ctl/src/ec/ref/include/isog.h"
[ "$(cat "$tmp/ctl/src/ec/ref/ecx/kps.c" "$tmp/ctl/src/ec/ref/include/isog.h" | grep -c '_Thread_local ec_point_t K\[1024\]')" = 2 ] \
  || { echo "NOT CONFIRMED $ID: control patch did not apply"; exit 1; }
build "$tmp/ctl" "$tmp/c"

# Part 2: concurrent verification at Level 1
"$tmp/drv" gen "$tmp/keys.bin" 2>&1 | grep '^R ' > "$tmp/gen"
grep -qF 'verifyA=0 verifyB=0' "$tmp/gen" || { echo "NOT CONFIRMED $ID: key generation or signing failed"; cat "$tmp/gen"; exit 1; }
"$tmp/drv" run "$tmp/keys.bin" 1 20 0 2>&1 | grep '^R ' > "$tmp/single"
sed 's/^R /  single thread: /' "$tmp/single"
ctlok=0; grep -qF 'valid_rejected=0/8 invalid_accepted=0/12' "$tmp/single" && ctlok=1
: > "$tmp/race"
t=0
while [ $t -lt "$TRIALS" ]; do
  j=0
  while [ $j -lt "$P" ] && [ $t -lt "$TRIALS" ]; do
    ( $TO "$tmp/drv" run "$tmp/keys.bin" 2 100 $t 2>&1 | grep '^R ' || echo "R run thr=2 trial=$t hang-or-crash" ) > "$tmp/race.$t" &
    j=$((j + 1)); t=$((t + 1))
  done
  wait
done
cat "$tmp"/race.* >> "$tmp/race"
sed 's/^R /  concurrent: /' "$tmp/race"
sum() { sed -n "s/.*$1=\([0-9]*\)\/\([0-9]*\).*/\1 \2/p" "$tmp/race" | awk '{a += $1; b += $2} END {printf "%d/%d", a, b}'; }
vr=$(sum valid_rejected); ia=$(sum invalid_accepted); hc=$(grep -c 'hang-or-crash' "$tmp/race")
fail=0
if [ $ctlok = 1 ] && [ "${vr%%/*}" -gt 0 ]; then
  echo "CONFIRMED $ID SQIsign2D-lvl1: two concurrent sig_verify threads rejected $vr valid signatures (single-thread control: 8/8 valid accepted, 0/12 invalid accepted); invalid signatures accepted under concurrency: $ia; hangs or crashes: $hc of $TRIALS processes"
else
  echo "NOT CONFIRMED $ID: concurrent valid rejections $vr, control ok=$ctlok"; fail=1
fi

# Part 3: concurrent signing at Level 1
: > "$tmp/sign"
for c in 1 0; do
  t=0
  while [ $t -lt 2 ]; do
    ( $TO "$tmp/drv" sign $c $t 2>&1 | grep '^R ' || echo "R sign conc=$c trial=$t hang-or-crash" ) > "$tmp/sign.$c.$t" &
    t=$((t + 1)); [ $((t % P)) = 0 ] && wait
  done
  wait
done
cat "$tmp"/sign.1.* "$tmp"/sign.0.* > "$tmp/sign"
sed 's/^R /  /' "$tmp/sign"
bad=$(grep 'conc=1' "$tmp/sign" | grep -o 'sign=0,verify=-1' | wc -l)
seqok=$(grep 'conc=0' "$tmp/sign" | grep -c 'A:sign=0,verify=0 B:sign=0,verify=0')
if [ "$bad" -gt 0 ] && [ "$seqok" = 2 ]; then
  echo "CONFIRMED $ID SQIsign2D-lvl1: concurrent sig_sign returned success with $bad signatures that do not verify; 2/2 sequential pairs verified"
else
  echo "NOT CONFIRMED $ID: concurrent signing gave $bad non-verifying signatures (sequential control $seqok/2)"; fail=1
fi

# Part 4: control copy with a thread-local K
"$tmp/c/drv" gen "$tmp/ckeys.bin" 2>&1 | grep '^R ' > "$tmp/cgen"
: > "$tmp/crace"
for t in 0 1; do ( $TO "$tmp/c/drv" run "$tmp/ckeys.bin" 2 100 $t 2>&1 | grep '^R ' || echo "R run hang-or-crash" ) >> "$tmp/crace"; done
( $TO "$tmp/c/drv" sign 1 0 2>&1 | grep '^R ' || echo "R sign hang-or-crash" ) >> "$tmp/crace"
sed 's/^R /  thread-local K: /' "$tmp/crace"
if grep -qF 'verifyA=0 verifyB=0' "$tmp/cgen" && [ "$(grep -c 'valid_rejected=0/80 invalid_accepted=0/120' "$tmp/crace")" = 2 ] \
   && grep -qF 'A:sign=0,verify=0 B:sign=0,verify=0' "$tmp/crace"; then
  echo "CONFIRMED $ID control: with K thread-local and nothing else changed, two concurrent threads accepted 160/160 valid and 0/240 invalid signatures, and concurrent signing gave 2/2 verifying signatures"
else
  echo "NOT CONFIRMED $ID: the thread-local control still misbehaves under concurrency"; fail=1
fi
exit $fail
