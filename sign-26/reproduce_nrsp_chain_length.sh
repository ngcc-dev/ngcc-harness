#!/bin/sh
# sign-26 SQIsign2D-push: the signature byte nrsp is not range-checked (sqisign.c:375-376) and sets the
# length n = size_d - nrsp of the verifier's (2^n,2^n)-isogeny chain (sign.c:1124-1125). For n <= 2,
# theta_chain_comput_balanced sizes stack1/stack2 with one element (theta_isogenies.c:1701-1704), and
# theta_chain_comput_rec, which stops only at len 0 or 1, writes P1[stacklen] past it (:1572-1597) and then
# calls itself with the same negative length forever; for n < 0, ibz_pow(2, n) makes GMP raise SIGFPE (:1683).
# One key and one honest signature per build, then copies with only the nrsp byte changed:
#  1. Level 1, sign-26/Makefile flags (gcc -O2): n = 2, 1, 0 give no verdict after 5 s; n = -1 is killed by
#     SIGFPE; n = 3, the honest signature and a changed message are the controls.
#  2. Level 2, the submitted CMake Release flags (-O3 -DNDEBUG): n = 2, 1, 0 kill the verifier with SIGSEGV.
#     With gdb present, the faulting frame shows the corrupted R1 and P1 pointers (built with -g, which
#     leaves the code of theta_isogenies.c unchanged; checked by comparing the two objects).
#  3. Level 1 with AddressSanitizer (-DNDEBUG kept): n = 2 gives a dynamic-stack-buffer-overflow WRITE of 256
#     bytes at theta_isogenies.c:1597 (skipped without ASan).
# About 90 seconds. NGCC_LONG=1 adds Level 2 with the Makefile flags and Level 1 with the CMake flags.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-26-7
CC=${CC:-gcc}
LONG=${NGCC_LONG:-0}
T=5
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

for L in 1 2 3 4; do
  d=sign-26/Implementations/sqisign2d_lvl$L/src
  for s in 'sig->nrsp = in[off++];' 'sig->size_d = SQISIGN_response_length + in[off++];'; do
    grep -qF "$s" "$d/sqisign.c" || { echo "NOT CONFIRMED $ID: '$s' not in $d/sqisign.c"; exit 1; }
  done
  grep -qF 'sig->size_d-sig->nrsp,' "$d/sqisigndim2/ref/sqisigndim2x/sign.c" ||
    { echo "NOT CONFIRMED $ID: chain length expression not in $d/sqisigndim2/ref/sqisigndim2x/sign.c"; exit 1; }
  for s in 'theta_isogeny_t steps[n - 1];' 'theta_point_t stack1[10 * log + 1];' 'P1[stacklen] = *R1;' \
           'ibz_pow(&a, &ibz_const_two, n);' 'theta_chain_comput_rec(out, &codomain, &R1, &R2, n - 3, 0, false, stack1, stack2, 1, n);'; do
    grep -qF "$s" "$d/hd/ref/hdx/theta_isogenies.c" || { echo "NOT CONFIRMED $ID: '$s' not in theta_isogenies.c"; exit 1; }
  done
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
printf '#include <gmp.h>\nint main(void){mpz_t x; mpz_init(x); mpz_clear(x); return 0;}\n' > "$tmp/g.c"
"$CC" -o "$tmp/g" "$tmp/g.c" -lgmp 2>/dev/null || { echo "SKIP $ID: GMP development files not found"; exit 77; }
asan=1
"$CC" -fsanitize=address -o "$tmp/g" "$tmp/g.c" -lgmp >/dev/null 2>&1 && "$tmp/g" || asan=0

PERM="-Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -Wno-error=implicit-int"
MK="-O2 -fPIC -std=gnu11 -Wall -Wno-unused -Wno-unknown-pragmas -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE $PERM -std=gnu99 -funroll-loops -w"
# .cmake/flags.cmake (non-Debug) plus CMAKE_C_FLAGS_RELEASE and CMAKE_C_STANDARD 99 with extensions
CM="-O3 -std=c99 -Wno-error=strict-prototypes -fvisibility=hidden -funroll-loops -Wno-error=implicit-function-declaration -Wno-error=attributes -O3 -DNDEBUG -std=gnu99 -Wno-error=incompatible-pointer-types -w"
SRCS="sqisign.c iccs/SIG_AlgorithmInstance.c iccs/drng.c iccs/auxfunc.c iccs/randombytes_iccs.c iccs/xof_iccs.c
 common/generic/mem.c common/generic/tools.c intbig/ref/generic/intbig.c quaternion/ref/generic/algebra.c
 quaternion/ref/generic/ideal.c quaternion/ref/generic/dim4.c quaternion/ref/generic/dim2.c
 quaternion/ref/generic/integers.c quaternion/ref/generic/lattice.c quaternion/ref/generic/finit.c
 quaternion/ref/generic/printer.c quaternion/ref/generic/lll.c quaternion/ref/generic/matkermod.c
 klpt/ref/klptx/tools.c gf/ref/gfx/fp2.c gf/ref/gfx/fp.c gf/ref/gfx/mp.c ec/ref/ecx/ec.c ec/ref/ecx/kps.c
 ec/ref/ecx/xisog.c ec/ref/ecx/xeval.c ec/ref/ecx/isog_chains.c ec/ref/ecx/basis.c ec/ref/ecx/biextension.c
 id2iso/ref/id2isox/id2iso.c hd/ref/hdx/hd.c hd/ref/hdx/theta_structure.c
 dim2id2iso/ref/dim2id2isox/dim2id2iso.c sqisigndim2/ref/sqisigndim2x/sign.c sqisigndim2/ref/sqisigndim2x/keygen.c
 sqisigndim2/ref/sqisigndim2x/doublepath.c"

ccl() {  # $1 = level, $2 = flags, $3 = output object, $4 = source
  D=sign-26/Implementations/sqisign2d_lvl$1
  # shellcheck disable=SC2086
  $CC $2 -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX -DSQISIGN_VARIANT=lvl$1 -DNDEBUG \
      -DOUTPUT_BLANK_TEST_VECTORS=0 "-DALGORITHM_INSTANCE=\"SQIsign2D-lvl$1\"" \
      -I$D/include -I$D/src/iccs -I$D/src/common/generic/include -I$D/src/intbig/ref/generic/include \
      -I$D/src/quaternion/ref/generic/include -I$D/src/quaternion/ref/generic -I$D/src/precomp/ref/lvl$1/include \
      -I$D/src/klpt/ref/include -I$D/src/klpt/ref/klptx -I$D/src/gf/ref/include -I$D/src/ec/ref/include \
      -I$D/src/id2iso/ref/include -I$D/src/hd/ref/include -I$D/src/hd/ref/hdx -I$D/src/dim2id2iso/ref/include \
      -I$D/src/sqisigndim2/ref/include -c -o "$3" "$4"
}

build() {  # $1 = name, $2 = level, $3 = flags, $4 = extra link flags; three compiler jobs at a time
  O=$tmp/$1; L=$2; D=sign-26/Implementations/sqisign2d_lvl$L/src; mkdir -p "$O/lib"
  case $L in 1) FP=fp_13178.c;; 2) FP=fp_191118.c;; 3) FP=fp_263156.c;; 4) FP=fp_527324.c;; esac
  n=0
  for s in $SRCS gf/ref/lvl$L/$FP precomp/ref/lvl$L/gf_constants.c precomp/ref/lvl$L/torsion_constants.c \
      precomp/ref/lvl$L/quaternion_data.c precomp/ref/lvl$L/endomorphism_action.c precomp/ref/lvl$L/klpt_constants.c; do
    ccl "$L" "$3" "$O/lib/$(echo "$s" | tr / _).o" "$D/$s" & n=$((n + 1)); [ $((n % 3)) = 0 ] && wait
  done
  ccl "$L" "$3" "$O/theta.o" "$D/hd/ref/hdx/theta_isogenies.c" &
  ccl "$L" "$3" "$O/driver.o" "$here/reproduce_nrsp_chain_length.c" &
  wait
  # shellcheck disable=SC2086
  $CC $4 -o "$O/drv" "$O/driver.o" "$O/theta.o" "$O"/lib/*.o -lgmp -lm
}

build mk1 1 "$MK" "" > "$tmp/b1.log" 2>&1 || { echo "NOT CONFIRMED $ID: Level-1 Makefile-flag build failed"; sed -n 1,20p "$tmp/b1.log"; exit 1; }
build cm2 2 "$CM -g" "" > "$tmp/b2.log" 2>&1 || { echo "NOT CONFIRMED $ID: Level-2 CMake-flag build failed"; sed -n 1,20p "$tmp/b2.log"; exit 1; }
ccl 2 "$CM" "$tmp/cm2/theta_nog.o" sign-26/Implementations/sqisign2d_lvl2/src/hd/ref/hdx/theta_isogenies.c
cmpobj() { objdump -d --no-show-raw-insn "$1" | sed -n '/<theta_chain_comput_balanced>:/,/^$/p' | sed 's/^ *[0-9a-f]*://' | md5sum; }
same_code=0; command -v objdump >/dev/null 2>&1 && [ "$(cmpobj "$tmp/cm2/theta.o")" = "$(cmpobj "$tmp/cm2/theta_nog.o")" ] && same_code=1
if [ "$asan" = 1 ]; then
  build as1 1 "$MK -O1 -g -fsanitize=address" "-fsanitize=address" > "$tmp/b3.log" 2>&1 || asan=0
fi
if [ "$LONG" = 1 ]; then
  build mk2 2 "$MK" "" > "$tmp/b4.log" 2>&1 && build cm1 1 "$CM" "" > "$tmp/b5.log" 2>&1 ||
    { echo "NOT CONFIRMED $ID: NGCC_LONG builds failed"; exit 1; }
fi

fail=0
run() {  # $1 = build, $2 = L, $3 = label
  "$tmp/$1/drv" "$2" $T 2>/dev/null | grep '^R ' > "$tmp/$1/out"
  sed "s/^R /  $3: /" "$tmp/$1/out"
}
has() { grep -qF "R $2" "$tmp/$1/out"; }
controls() {  # honest accepted, changed message and n = 3 rejected
  has "$1" 'honest verify=accept' && has "$1" 'honest-changed-message verify=reject' && grep -q '(n=3) verify=reject' "$tmp/$1/out"
}
hang() { [ "$(grep -cE '\(n=[012]\) no-verdict-after' "$tmp/$1/out")" = 3 ] && grep -q '(n=-1) killed-by-signal-8' "$tmp/$1/out"; }
segv() { [ "$(grep -cE '\(n=[012]\) killed-by-signal-11' "$tmp/$1/out")" = 3 ] && grep -q '(n=-1) killed-by-signal-8' "$tmp/$1/out"; }

run mk1 128 "lvl1 Makefile -O2"
if controls mk1 && hang mk1; then
  echo "ATTACK $ID SQIsign2D-lvl1 CONFIRMED: with only nrsp changed, chain lengths 2, 1 and 0 give no verdict after ${T} s and -1 is killed by SIGFPE (Makefile flags); honest, changed-message and n=3 controls behave"
else echo "NOT CONFIRMED $ID: Level-1 Makefile-flag results differ"; fail=1; fi

run cm2 188 "lvl2 CMake Release -O3"
if controls cm2 && segv cm2; then
  echo "ATTACK $ID SQIsign2D-lvl2 CONFIRMED: with the submitted CMake Release flags, chain lengths 2, 1 and 0 kill the verifier with SIGSEGV and -1 with SIGFPE; controls behave"
else echo "NOT CONFIRMED $ID: Level-2 CMake-flag results differ"; fail=1; fi
if command -v gdb >/dev/null 2>&1 && [ "$same_code" = 1 ]; then
  gdb -q -batch -ex 'set debuginfod enabled off' -ex run -ex bt --args "$tmp/cm2/drv" 188 $T 2 > "$tmp/gdb.txt" 2>&1
  f0=$(grep -m1 '^#0 ' "$tmp/gdb.txt")
  r1=$(echo "$f0" | sed -n 's/.* R1=\(0x[0-9a-f]*\).*/\1/p'); p1=$(echo "$f0" | sed -n 's/.* P1=\(0x[0-9a-f]*\).*/\1/p')
  echo "  lvl2 CMake gdb: SIGSEGV in $(echo "$f0" | sed -n 's/.* in \([a-z_]*\) (.*/\1/p') with R1=$r1 P1=$p1 at $(grep -m1 -o 'theta_isogenies.c:[0-9]*' "$tmp/gdb.txt")"
  grep -q 'SIGSEGV' "$tmp/gdb.txt" && [ -n "$r1" ] || { echo "NOT CONFIRMED $ID: gdb did not show the faulting frame"; fail=1; }
else
  echo "  lvl2 CMake gdb: skipped (gdb or objdump missing, or -g changed the code)"
fi

if [ "$asan" = 1 ]; then
  ASAN_OPTIONS=detect_leaks=0 "$tmp/as1/drv" 128 $T 2 > "$tmp/asan.txt" 2>&1
  w=$(grep -m1 -o 'WRITE of size [0-9]*' "$tmp/asan.txt"); at=$(grep -m1 -o 'theta_isogenies.c:[0-9]*' "$tmp/asan.txt")
  echo "  lvl1 AddressSanitizer, n=2: $(grep -m1 -o 'dynamic-stack-buffer-overflow' "$tmp/asan.txt") $w at $at"
  if grep -q 'dynamic-stack-buffer-overflow' "$tmp/asan.txt" && [ "$w" = 'WRITE of size 256' ] && [ "$at" = 'theta_isogenies.c:1597' ]; then
    echo "ATTACK $ID SQIsign2D-lvl1 CONFIRMED: AddressSanitizer reports a 256-byte stack write past stack1 at theta_isogenies.c:1597 from sig_verify"
  else echo "NOT CONFIRMED $ID: no AddressSanitizer stack write"; fail=1; fi
else
  echo "SKIP $ID: AddressSanitizer unavailable, stack-write check not run"
fi

if [ "$LONG" = 1 ]; then
  run mk2 188 "lvl2 Makefile -O2"
  { controls mk2 && hang mk2; } || { echo "NOT CONFIRMED $ID: Level-2 Makefile-flag results differ"; fail=1; }
  run cm1 128 "lvl1 CMake Release -O3"
  { controls cm1 && hang cm1; } || { echo "NOT CONFIRMED $ID: Level-1 CMake-flag results differ"; fail=1; }
fi
exit $fail
