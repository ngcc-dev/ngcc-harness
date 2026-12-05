#!/bin/sh
# sign-26-5 SQIsign2D-push: sqisign_signature never decodes the caller's secret key.
# It looks the bytes up in a static 16-entry registry that key generation fills
# (sqisign.c:9,172-173,281-288,561-568,587-589).
#  1. Levels 1-3 (Level 4 with NGCC_LONG=1): a valid key stops signing (-3) after 16 later
#     key generations, and in every fresh process; regenerating the same key bytes restores it.
#  2. Level 1: two concurrent sig_keygen calls share one registry slot. Count the trials in which
#     both callers receive the same public key but only one caller's secret key signs for it.
#     Control: the same key generations one after the other. NGCC_LONG=1 also reruns the race
#     with a patched copy of sqisign.c that gives each call its own slot.
# Builds the unmodified sources with the sign-26/Makefile flags in a temporary directory and
# drives the public ICCS API. Default run about 90 seconds; NGCC_LONG=1 about 13 minutes.
# The ICCS DRBG (drng.c) is itself not thread-safe; it stands in for a perfect DRBG, so
# get_random_number is serialised with a mutex and only the candidate's own state is shared.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-26-5
CC=${CC:-gcc}
LONG=${NGCC_LONG:-0}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
LEVELS="1 2 3"; [ "$LONG" = 1 ] && LEVELS="1 2 3 4"

for L in 1 2 3 4; do
  f=sign-26/Implementations/sqisign2d_lvl$L/src/sqisign.c
  for s in '#define SECRET_KEY_REGISTRY_SIZE 16' \
           'static secret_key_registry_entry_t secret_key_registry[SECRET_KEY_REGISTRY_SIZE];' \
           'secret_key_registry_next = (secret_key_registry_next + 1) % SECRET_KEY_REGISTRY_SIZE;' \
           'entry = secret_key_registry_reserve();' \
           'secret_key_registry_set_key(entry, sk);' \
           'skt = secret_key_registry_find(sk);'; do
    grep -qF "$s" "$f" || { echo "NOT CONFIRMED $ID: '$s' not found in $f"; exit 1; }
  done
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
printf '#include <gmp.h>\nint main(void){mpz_t x; mpz_init(x); mpz_clear(x); return 0;}\n' > "$tmp/g.c"
"$CC" -o "$tmp/g" "$tmp/g.c" -lgmp 2>/dev/null || { echo "SKIP $ID: GMP development files not found"; exit 77; }

CFLAGS="-O2 -fPIC -std=gnu11 -Wall -Wno-unused -Wno-unknown-pragmas -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -Wno-error=implicit-int -std=gnu99 -funroll-loops -w"

ccl() {  # $1 = level, $2 = output object, $3 = source; flags, defines and includes of sign-26/Makefile
  D=sign-26/Implementations/sqisign2d_lvl$1
  # shellcheck disable=SC2086
  $CC $CFLAGS -pthread -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX -DSQISIGN_VARIANT=lvl$1 -DNDEBUG \
      -DOUTPUT_BLANK_TEST_VECTORS=0 "-DALGORITHM_INSTANCE=\"SQIsign2D-lvl$1\"" \
      -I$D/include -I$D/src/iccs -I$D/src/common/generic/include -I$D/src/intbig/ref/generic/include \
      -I$D/src/quaternion/ref/generic/include -I$D/src/quaternion/ref/generic -I$D/src/precomp/ref/lvl$1/include \
      -I$D/src/klpt/ref/include -I$D/src/klpt/ref/klptx -I$D/src/gf/ref/include -I$D/src/ec/ref/include \
      -I$D/src/id2iso/ref/include -I$D/src/hd/ref/include -I$D/src/hd/ref/hdx -I$D/src/dim2id2iso/ref/include \
      -I$D/src/sqisigndim2/ref/include -c -o "$2" "$3"
}

build() {  # $1 = level
  L=$1; D=sign-26/Implementations/sqisign2d_lvl$L/src; O=$tmp/l$L; mkdir -p "$O/lib"
  case $L in 1) FP=fp_13178.c;; 2) FP=fp_191118.c;; 3) FP=fp_263156.c;; 4) FP=fp_527324.c;; esac
  for s in iccs/SIG_AlgorithmInstance.c iccs/drng.c iccs/auxfunc.c iccs/randombytes_iccs.c iccs/xof_iccs.c \
      common/generic/mem.c common/generic/tools.c intbig/ref/generic/intbig.c \
      quaternion/ref/generic/algebra.c quaternion/ref/generic/ideal.c quaternion/ref/generic/dim4.c \
      quaternion/ref/generic/dim2.c quaternion/ref/generic/integers.c quaternion/ref/generic/lattice.c \
      quaternion/ref/generic/finit.c quaternion/ref/generic/printer.c quaternion/ref/generic/lll.c \
      quaternion/ref/generic/matkermod.c klpt/ref/klptx/tools.c gf/ref/gfx/fp2.c gf/ref/gfx/fp.c gf/ref/gfx/mp.c \
      ec/ref/ecx/ec.c ec/ref/ecx/kps.c ec/ref/ecx/xisog.c ec/ref/ecx/xeval.c ec/ref/ecx/isog_chains.c \
      ec/ref/ecx/basis.c ec/ref/ecx/biextension.c id2iso/ref/id2isox/id2iso.c hd/ref/hdx/hd.c \
      hd/ref/hdx/theta_structure.c hd/ref/hdx/theta_isogenies.c dim2id2iso/ref/dim2id2isox/dim2id2iso.c \
      sqisigndim2/ref/sqisigndim2x/sign.c sqisigndim2/ref/sqisigndim2x/keygen.c \
      sqisigndim2/ref/sqisigndim2x/doublepath.c gf/ref/lvl$L/$FP precomp/ref/lvl$L/gf_constants.c \
      precomp/ref/lvl$L/torsion_constants.c precomp/ref/lvl$L/quaternion_data.c \
      precomp/ref/lvl$L/endomorphism_action.c precomp/ref/lvl$L/klpt_constants.c; do
    ccl "$L" "$O/lib/$(echo "$s" | tr / _).o" "$D/$s" &
  done
  ccl "$L" "$O/sqisign.o" "$D/sqisign.c" &
  ccl "$L" "$O/driver.o" "$here/reproduce_secret_key_registry.c" &
  wait
  printf '#include <pthread.h>\n#include "drng.h"\nstatic pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;\nint __real_get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long b);\nint __wrap_get_random_number(DRNG_ctx *d, unsigned char *o, unsigned long long b) { pthread_mutex_lock(&m); int r = __real_get_random_number(d, o, b); pthread_mutex_unlock(&m); return r; }\n' > "$O/ser.c"
  ccl "$L" "$O/ser.o" "$O/ser.c"
  $CC -pthread -Wl,--wrap=get_random_number -o "$O/drv" "$O/driver.o" "$O/sqisign.o" "$O/ser.o" "$O"/lib/*.o -lgmp -lm
  if [ "$L" = 1 ] && [ "$LONG" = 1 ]; then   # control copy: one registry slot per call, nothing else changed
    { echo '#include <pthread.h>'; echo 'static pthread_mutex_t ngcc_ctl_mu = PTHREAD_MUTEX_INITIALIZER;'
      sed -e 's/^    size_t slot = SECRET_KEY_REGISTRY_SIZE;$/& pthread_mutex_lock(\&ngcc_ctl_mu);/' \
          -e 's/^    secret_key_registry\[slot\]\.occupied = 0;$/    secret_key_registry[slot].occupied = 2; pthread_mutex_unlock(\&ngcc_ctl_mu);/' \
          "$D/sqisign.c"; } > "$O/sqisign_ctl.c"
    [ "$(grep -c ngcc_ctl_mu "$O/sqisign_ctl.c")" = 3 ] || return 1
    ccl "$L" "$O/sqisign_ctl.o" "$O/sqisign_ctl.c" && \
      $CC -pthread -Wl,--wrap=get_random_number -o "$O/drv_ctl" "$O/driver.o" "$O/sqisign_ctl.o" "$O/ser.o" "$O"/lib/*.o -lgmp -lm
  fi
}

for L in $LEVELS; do build "$L" > "$tmp/build$L.log" 2>&1 & done; wait
for L in $LEVELS; do
  [ -x "$tmp/l$L/drv" ] || { echo "NOT CONFIRMED $ID: build of level $L failed"; sed -n 1,20p "$tmp/build$L.log"; exit 1; }
done

# Part 1: eviction and fresh processes
for L in $LEVELS; do
  ( O=$tmp/l$L; { "$O/drv" evict "$O/key0.bin"; "$O/drv" load "$O/key0.bin"; "$O/drv" regen "$O/key0.bin"; } 2>&1 \
      | grep '^R ' > "$O/out" ) &
done
wait
fail=0
for L in $LEVELS; do
  o=$tmp/l$L/out
  sed "s/^R /  lvl$L: /" "$o"
  ok=1
  for want in '16keys key0 sign=0 verify=0' '17keys key0 sign=-3 verify=99' '17keys key1 sign=0 verify=0' \
              '17keys key16 sign=0 verify=0' 'fresh saved-key0 sign=-3 verify=99' 'regen same-bytes=1' \
              'regen saved-key0 sign=0 verify=0'; do
    grep -qF "R $want" "$o" || ok=0
  done
  if [ $ok = 1 ]; then
    echo "ATTACK $ID SQIsign2D-lvl$L CONFIRMED: a valid key signs with 16 keys registered but returns -3 after a 17th key generation and in a fresh process; regenerating the same key bytes there restores signing ($(sed -n 's/^R sizes //p' "$o" | head -n 1))"
  else
    echo "NOT CONFIRMED $ID: SQIsign2D-lvl$L eviction/fresh-process results differ from the expected pattern"; fail=1
  fi
done

# Part 2: concurrent key generation at Level 1
cross() { grep -E 'samepk=1' "$1" | grep -cE 'A:sign=0,own=0,other=0 B:sign=-3|A:sign=-3,own=99,other=99 B:sign=0,own=0,other=0'; }
race() {  # $1 = driver, $2 = output, $3 = 1 to stop at the first cross-key outcome, $4 = maximum trials
  n=$(nproc 2>/dev/null || echo 4); b=0; : > "$2"
  while :; do
    k=0
    while [ $k -lt "$n" ]; do "$1" race $(( (b * n + k) * 5 )) 5 2>&1 | grep '^R race ' > "$2.$k" & k=$((k + 1)); done
    wait; cat "$2".* >> "$2"; rm -f "$2".*; b=$((b + 1))
    { [ "$3" = 1 ] && [ "$(cross "$2")" -gt 0 ]; } && break
    [ "$(wc -l < "$2")" -ge "$4" ] && break
  done
}
summary() {  # $1 = file
  echo "$(wc -l < "$1") trials: same public key for both callers $(grep -c 'samepk=1' "$1");" \
       "a caller's key refused (-3) $(grep -c 'sign=-3' "$1"); signature not verifying under its own key" \
       "$(grep -c 'sign=0,own=-1' "$1"); hang (>8 s) or crash $(grep -c 'hang-or-crash' "$1"); cross-key $(cross "$1")"
}
O=$tmp/l1
race "$O/drv" "$O/race" 1 840; echo "  lvl1 concurrent keygen: $(summary "$O/race")"
grep -E 'samepk=1' "$O/race" | grep -E 'A:sign=0,own=0,other=0 B:sign=-3|A:sign=-3,own=99,other=99 B:sign=0,own=0,other=0' \
  | head -3 | sed 's/^R /  lvl1 /'
"$O/drv" seq 0 4 2>&1 | grep '^R seq ' > "$O/seq"; echo "  lvl1 sequential control: $(summary "$O/seq")"
seqok=$(grep -c 'samepk=0 A:sign=0,own=0,other=-1 B:sign=0,own=0,other=-1' "$O/seq")
if [ "$LONG" = 1 ] && [ -x "$O/drv_ctl" ]; then
  race "$O/drv_ctl" "$O/ctl" 0 280; echo "  lvl1 control, one registry slot per call: $(summary "$O/ctl")"
fi
c=$(cross "$O/race"); t=$(wc -l < "$O/race")
if [ "$c" -gt 0 ] && [ "$seqok" = 4 ]; then
  echo "ATTACK $ID SQIsign2D-lvl1 CONFIRMED: in $c of $t concurrent key-generation pairs both callers received the same public key and only one caller's secret key signed for it; 4/4 sequential pairs gave distinct working keys"
else
  echo "NOT CONFIRMED $ID: no cross-key outcome in $t concurrent trials (sequential control $seqok/4)"; fail=1
fi
exit $fail
