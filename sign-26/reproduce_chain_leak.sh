#!/bin/sh
# sign-26 SQIsign2D-push: every sig_verify and every sig_sign leaks the (2^n,2^n)-chain step array.
# theta_chain_comput_balanced mallocs out->steps (hd/ref/hdx/theta_isogenies.c:1643); its callers
# protocols_verif (sign.c:1070,1124,1146) and push_rand_iso (sign.c:424,474) never free it, and no
# free of a chain's steps exists in the tree. Builds Levels 1-3 (Level 4 with NGCC_LONG=1) with the
# sign-26/Makefile flags into a temporary directory and counts live heap per call after a warm-up call,
# for signing, an accepted verification and a rejected one (changed message). Control: a Level-1 copy of
# sign.c with free(isog.steps) added before protocols_verif returns leaks nothing per verification.
# About 70 seconds; NGCC_LONG=1 adds Level 4 (a few minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-26-6
CC=${CC:-gcc}
LONG=${NGCC_LONG:-0}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
LEVELS="1 2 3"; [ "$LONG" = 1 ] && LEVELS="1 2 3 4"

for L in 1 2 3 4; do
  d=sign-26/Implementations/sqisign2d_lvl$L/src
  grep -qF 'out->steps = malloc((n - 1) * sizeof(theta_isogeny_t));' "$d/hd/ref/hdx/theta_isogenies.c" &&
  grep -qF 'theta_chain_comput_balanced(&isog,' "$d/sqisigndim2/ref/sqisigndim2x/sign.c" &&
  grep -qF '    return verif;' "$d/sqisigndim2/ref/sqisigndim2x/sign.c" ||
    { echo "NOT CONFIRMED $ID: $d differs from the archive"; exit 1; }
  if grep -rqE 'free\([^)]*steps' "$d"; then echo "NOT CONFIRMED $ID: $d frees a chain's steps"; exit 1; fi
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
printf '#include <gmp.h>\nint main(void){mpz_t x; mpz_init(x); mpz_clear(x); return 0;}\n' > "$tmp/g.c"
"$CC" -o "$tmp/g" "$tmp/g.c" -lgmp 2>/dev/null || { echo "SKIP $ID: GMP development files not found"; exit 77; }

CFLAGS="-O2 -fPIC -std=gnu11 -Wall -Wno-unused -Wno-unknown-pragmas -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -Wno-error=implicit-int -std=gnu99 -funroll-loops -w"
SRCS="sqisign.c iccs/SIG_AlgorithmInstance.c iccs/drng.c iccs/auxfunc.c iccs/randombytes_iccs.c iccs/xof_iccs.c
 common/generic/mem.c common/generic/tools.c intbig/ref/generic/intbig.c quaternion/ref/generic/algebra.c
 quaternion/ref/generic/ideal.c quaternion/ref/generic/dim4.c quaternion/ref/generic/dim2.c
 quaternion/ref/generic/integers.c quaternion/ref/generic/lattice.c quaternion/ref/generic/finit.c
 quaternion/ref/generic/printer.c quaternion/ref/generic/lll.c quaternion/ref/generic/matkermod.c
 klpt/ref/klptx/tools.c gf/ref/gfx/fp2.c gf/ref/gfx/fp.c gf/ref/gfx/mp.c ec/ref/ecx/ec.c ec/ref/ecx/kps.c
 ec/ref/ecx/xisog.c ec/ref/ecx/xeval.c ec/ref/ecx/isog_chains.c ec/ref/ecx/basis.c ec/ref/ecx/biextension.c
 id2iso/ref/id2isox/id2iso.c hd/ref/hdx/hd.c hd/ref/hdx/theta_structure.c hd/ref/hdx/theta_isogenies.c
 dim2id2iso/ref/dim2id2isox/dim2id2iso.c sqisigndim2/ref/sqisigndim2x/keygen.c
 sqisigndim2/ref/sqisigndim2x/doublepath.c"

ccl() {  # $1 = level, $2 = output object, $3 = source; flags, defines and includes of sign-26/Makefile
  D=sign-26/Implementations/sqisign2d_lvl$1
  # shellcheck disable=SC2086
  $CC $CFLAGS -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX -DSQISIGN_VARIANT=lvl$1 -DNDEBUG \
      -DOUTPUT_BLANK_TEST_VECTORS=0 "-DALGORITHM_INSTANCE=\"SQIsign2D-lvl$1\"" \
      -I$D/include -I$D/src/iccs -I$D/src/common/generic/include -I$D/src/intbig/ref/generic/include \
      -I$D/src/quaternion/ref/generic/include -I$D/src/quaternion/ref/generic -I$D/src/precomp/ref/lvl$1/include \
      -I$D/src/klpt/ref/include -I$D/src/klpt/ref/klptx -I$D/src/gf/ref/include -I$D/src/ec/ref/include \
      -I$D/src/id2iso/ref/include -I$D/src/hd/ref/include -I$D/src/hd/ref/hdx -I$D/src/dim2id2iso/ref/include \
      -I$D/src/sqisigndim2/ref/include -c -o "$2" "$3"
}

build() {  # $1 = level; at most three compiler jobs at a time
  L=$1; D=sign-26/Implementations/sqisign2d_lvl$L/src; O=$tmp/l$L; mkdir -p "$O/lib"
  case $L in 1) FP=fp_13178.c;; 2) FP=fp_191118.c;; 3) FP=fp_263156.c;; 4) FP=fp_527324.c;; esac
  n=0
  for s in $SRCS gf/ref/lvl$L/$FP precomp/ref/lvl$L/gf_constants.c precomp/ref/lvl$L/torsion_constants.c \
      precomp/ref/lvl$L/quaternion_data.c precomp/ref/lvl$L/endomorphism_action.c precomp/ref/lvl$L/klpt_constants.c; do
    ccl "$L" "$O/lib/$(echo "$s" | tr / _).o" "$D/$s" & n=$((n + 1)); [ $((n % 3)) = 0 ] && wait
  done
  ccl "$L" "$O/sign.o" "$D/sqisigndim2/ref/sqisigndim2x/sign.c" &
  ccl "$L" "$O/driver.o" "$here/reproduce_chain_leak.c" &
  if [ "$L" = 1 ]; then   # control copy: free the chain's steps before protocols_verif returns
    sed 's/^    return verif;$/    free(isog.steps);\n    return verif;/' "$D/sqisigndim2/ref/sqisigndim2x/sign.c" > "$O/sign_ctl.c"
    [ "$(grep -c 'free(isog.steps);' "$O/sign_ctl.c")" = 1 ] || return 1
    sed -i "1i #line 1 \"$D/sqisigndim2/ref/sqisigndim2x/sign.c\"" "$O/sign_ctl.c"
    ccl "$L" "$O/sign_ctl.o" "$O/sign_ctl.c" &
  fi
  wait
  W="-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free"
  $CC $W -o "$O/drv" "$O/driver.o" "$O/sign.o" "$O"/lib/*.o -lgmp -lm || return 1
  [ "$L" = 1 ] && { $CC $W -o "$O/drv_ctl" "$O/driver.o" "$O/sign_ctl.o" "$O"/lib/*.o -lgmp -lm || return 1; }
  return 0
}

for L in $LEVELS; do
  build "$L" > "$tmp/build$L.log" 2>&1 || { echo "NOT CONFIRMED $ID: build of level $L failed"; sed -n 1,20p "$tmp/build$L.log"; exit 1; }
done

for L in $LEVELS; do ( "$tmp/l$L/drv" 2>/dev/null | grep '^R ' > "$tmp/l$L/out" ) & done
( "$tmp/l1/drv_ctl" 2>/dev/null | grep '^R ' > "$tmp/l1/ctl" ) &
wait

per() {  # $1 = file, $2 = label -> candidate bytes per call
  grep -F "R $2:" "$1" | sed -n 's/.*blocks, +\([0-9-]*\)\/+[0-9-]* bytes.*/\1/p'
}
ok4() { grep -F "R $2:" "$1" | grep -qF '4/4 as expected'; }
fail=0
for L in $LEVELS; do
  o=$tmp/l$L/out
  sed "s/^R /  lvl$L: /" "$o"
  s=$(per "$o" sig_sign); a=$(per "$o" 'sig_verify accept'); r=$(per "$o" 'sig_verify reject (changed message)')
  if ok4 "$o" sig_sign && ok4 "$o" 'sig_verify accept' && ok4 "$o" 'sig_verify reject (changed message)' &&
     [ "${s:-0}" -gt 100000 ] && [ "${a:-0}" -gt 100000 ] && [ "${a:-0}" = "${r:-x}" ]; then
    echo "ATTACK $ID SQIsign2D-lvl$L CONFIRMED: each accepted and each rejected verification leaves $a bytes live, each signature about $s bytes"
  else
    echo "NOT CONFIRMED $ID: SQIsign2D-lvl$L per-call growth sign=$s accept=$a reject=$r"; fail=1
  fi
done
c=$tmp/l1/ctl
sed 's/^R /  lvl1 control (free(isog.steps) in protocols_verif): /' "$c"
ca=$(per "$c" 'sig_verify accept'); cr=$(per "$c" 'sig_verify reject (changed message)')
if [ "$ca" = 0 ] && [ "$cr" = 0 ] && ok4 "$c" 'sig_verify accept'; then
  echo "  control: with the chain's steps freed, verification leaves 0 bytes per call"
else
  echo "NOT CONFIRMED $ID: control still leaks (accept=$ca reject=$cr)"; fail=1
fi
exit $fail
