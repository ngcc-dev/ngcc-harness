#!/bin/sh
# sign-26-10 SQIsign2D-push1/2: Algorithm 28 (physical p. 35) lines 11-14 take R from P_chl unless M_rsp[0][0] and
# M_rsp[0][1] are both odd. The verifier applies M_rsp as P_chl = M[0][0] P + M[1][0] Q (id2iso.c), so when
# M[0][0] and M[1][0] are both even P_chl does not have full order and line 15 computes the wrong 2^nrsp-isogeny.
# The submitted verifier instead takes Q_chl exactly when M[0][0] and M[1][0] are both even (sign.c:1092).
# The script checks those lines, writes a copy of sign.c in which only line 1092 follows Algorithm 28 lines 11-14,
# and links one driver against each. Honest signatures are made with the submitted code through the ICCS API
# (fixed seeds, one key per process) and each is verified through sig_verify in its own child process by both
# builds, with a one-bit-changed message as the control.
# Default: Level 1, 4 keys x 10 signatures, about 20 seconds with two jobs.
# NGCC_LONG=1 adds Levels 2, 3 and 4 (about 5 minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-26-10
CC=${CC:-gcc}
LONG=${NGCC_LONG:-0}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

RULE='        if(ibz_get(&sig->mat_sigma_phichall[0][0]) % 2 == 0 && ibz_get(&sig->mat_sigma_phichall[1][0]) % 2 == 0){'
ALG28='        if(ibz_get(&sig->mat_sigma_phichall[0][0]) % 2 == 1 && ibz_get(&sig->mat_sigma_phichall[0][1]) % 2 == 1){   /* Algorithm 28 lines 11-14: Q_chl only if M[0][0] and M[0][1] are odd */'
for L in 1 2 3 4; do
  d=sign-26/Implementations/sqisign2d_lvl$L/src
  s=$d/sqisigndim2/ref/sqisigndim2x/sign.c
  n=$(grep -nF "$RULE" "$s" | cut -d: -f1)
  [ "$n" = 1092 ] || { echo "NOT CONFIRMED $ID: generator rule not found once at $s:1092"; exit 1; }
  sed -n '1093,1100p' "$s" | grep -qF 'copy_point(&ker_chl, &bas2_EA.Q);' &&
  sed -n '1093,1100p' "$s" | grep -qF 'copy_point(&ker_chl, &bas2_EA.P);' &&
  grep -qF 'ec_dbl_iter(&ker_chl, sig->size_d+2-sig->nrsp, &E_chl, &ker_chl);' "$s" &&
  grep -qF 'ec_eval_small_chain(&E_chld, &ker_chl, sig->nrsp, list_points, 3);' "$s" ||
    { echo "NOT CONFIRMED $ID: kernel-generator code differs in $s"; exit 1; }
  i=$d/id2iso/ref/id2isox/id2iso.c
  grep -A2 -F 'ibz_to_digit_array(scalars[0], &(*mat)[0][0]);' "$i" | grep -qF 'ibz_to_digit_array(scalars[1], &(*mat)[1][0]);' &&
  grep -A4 -F 'ibz_to_digit_array(scalars[0], &(*mat)[0][0]);' "$i" | grep -qF 'ec_biscalar_mul_bounded(&bas->P, E, scalars[0], scalars[1], &tmp_bas, f);' ||
    { echo "NOT CONFIRMED $ID: matrix_application_even_basis differs in $i"; exit 1; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
printf '#include <gmp.h>\nint main(void){mpz_t x; mpz_init(x); mpz_clear(x); return 0;}\n' > "$tmp/g.c"
"$CC" -o "$tmp/g" "$tmp/g.c" -lgmp 2>/dev/null || { echo "SKIP $ID: GMP development files not found"; exit 77; }

PERM="-Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -Wno-error=implicit-int"
MK="-O2 -fPIC -std=gnu11 -Wall -Wno-unused -Wno-unknown-pragmas -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE $PERM -std=gnu99 -funroll-loops -w"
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

ccl() {  # $1 = level, $2 = output object, $3 = source (Makefile flags and defines)
  D=sign-26/Implementations/sqisign2d_lvl$1
  # shellcheck disable=SC2086
  $CC $MK -DTARGET_AMD64 -DRADIX_64 -DTARGET_OS_UNIX -DSQISIGN_VARIANT=lvl$1 -DNDEBUG \
      -DOUTPUT_BLANK_TEST_VECTORS=0 "-DALGORITHM_INSTANCE=\"SQIsign2D-lvl$1\"" \
      -I$D/include -I$D/src/iccs -I$D/src/common/generic/include -I$D/src/intbig/ref/generic/include \
      -I$D/src/quaternion/ref/generic/include -I$D/src/quaternion/ref/generic -I$D/src/precomp/ref/lvl$1/include \
      -I$D/src/klpt/ref/include -I$D/src/klpt/ref/klptx -I$D/src/gf/ref/include -I$D/src/ec/ref/include \
      -I$D/src/id2iso/ref/include -I$D/src/hd/ref/include -I$D/src/hd/ref/hdx -I$D/src/dim2id2iso/ref/include \
      -I$D/src/sqisigndim2/ref/include -c -o "$2" "$3"
}

build() {  # $1 = level; two compiler jobs at a time
  L=$1; O=$tmp/l$L; D=sign-26/Implementations/sqisign2d_lvl$L/src; mkdir -p "$O/lib"
  case $L in 1) FP=fp_13178.c;; 2) FP=fp_191118.c;; 3) FP=fp_263156.c;; 4) FP=fp_527324.c;; esac
  awk -v a="$RULE" -v b="$ALG28" '$0 == a { print b; n++; next } { print } END { exit n != 1 }' \
      "$D/sqisigndim2/ref/sqisigndim2x/sign.c" > "$O/sign_alg28.c" || return 1
  [ "$(diff "$D/sqisigndim2/ref/sqisigndim2x/sign.c" "$O/sign_alg28.c" | grep -c '^[<>]')" = 2 ] || return 1
  n=0
  for s in $SRCS gf/ref/lvl$L/$FP precomp/ref/lvl$L/gf_constants.c precomp/ref/lvl$L/torsion_constants.c \
      precomp/ref/lvl$L/quaternion_data.c precomp/ref/lvl$L/endomorphism_action.c precomp/ref/lvl$L/klpt_constants.c; do
    ccl "$L" "$O/lib/$(echo "$s" | tr / _).o" "$D/$s" & n=$((n + 1)); [ $((n % 2)) = 0 ] && wait
  done
  ccl "$L" "$O/sign.o" "$D/sqisigndim2/ref/sqisigndim2x/sign.c" &
  ccl "$L" "$O/sign_alg28.o" "$O/sign_alg28.c" &
  wait
  ccl "$L" "$O/driver.o" "$here/reproduce_kernel_rule.c" || return 1
  $CC -o "$O/drvS" "$O/driver.o" "$O/sign.o" "$O"/lib/*.o -lgmp -lm &&
  $CC -o "$O/drvP" "$O/driver.o" "$O/sign_alg28.o" "$O"/lib/*.o -lgmp -lm
}

fail=0
run() {  # $1 = level, $2 = seeds, $3 = signatures per key, $4 = time limit per call (s)
  L=$1; O=$tmp/l$L
  build "$L" > "$O.build.log" 2>&1 || { echo "NOT CONFIRMED $ID: Level-$L build failed"; sed -n 1,20p "$O.build.log"; fail=1; return; }
  seeds=$2; ns=$3; lim=$4
  k=0; dead=""
  for s in $seeds; do
    ( "$O/drvS" gen "$s" "$ns" "$O/rec_$s.bin" "$lim"; echo $? > "$O/gen_$s.rc" ) 2>/dev/null &
    k=$((k + 1)); [ $((k % 2)) = 0 ] && wait
  done
  wait
  : > "$O/all.bin"
  for s in $seeds; do
    [ -f "$O/rec_$s.bin" ] && cat "$O/rec_$s.bin" >> "$O/all.bin"
    rc=$(cat "$O/gen_$s.rc"); [ "$rc" = 0 ] || dead="$dead seed $s (exit $rc)"
  done
  "$O/drvS" ver "$O/all.bin" "$((4 * lim))" > "$O/S.txt" 2>/dev/null &
  "$O/drvP" ver "$O/all.bin" "$((4 * lim))" > "$O/P.txt" 2>/dev/null &
  wait
  [ "$(wc -l < "$O/S.txt")" = "$(wc -l < "$O/P.txt")" ] || { echo "NOT CONFIRMED $ID: Level-$L verifier outputs differ in length"; fail=1; return; }
  [ -n "$dead" ] && echo "  lvl$L: honest signing stopped early for$dead; the records made before that are used"
  res=$(awk '
    FNR == NR { code[$2] = $5; alg[$2] = $6; nr[$2] = $3; sv[$2] = $7; sc[$2] = $8; n++; next }
    { pv[$2] = $7; pc[$2] = $8 }
    END {
      for (i = 0; i < n; i++) {
        nz += nr[i] != "nrsp=0"; sacc += sv[i] == "verify=accept"
        ctl += sc[i] == "changed_message=reject" && pc[i] == "changed_message=reject"
        qp = code[i] == "generator_code=Q" && alg[i] == "generator_alg28=P"
        nqp += qp; prej += qp && pv[i] == "verify=reject"; pacc += !qp && pv[i] == "verify=accept"
        pq += code[i] == "generator_code=P" && alg[i] == "generator_alg28=Q"
      }
      printf "%d %d %d %d %d %d %d %d\n", n, nz, sacc, ctl, nqp, prej, pacc, pq
    }' "$O/S.txt" "$O/P.txt")
  set -- $res
  echo "  lvl$L: $1 honest signatures, $2 with nrsp != 0; submitted verifier accepts $3; Algorithm 28 rule: $5 signatures where it takes P_chl with M[0][0], M[1][0] even (rejected: $6), $(($1 - $5)) others (accepted: $7, including $8 where both rules give full-order points); changed message rejected by both builds: $4 of $1"
  if [ "$1" -gt 0 ] && [ "$3" = "$1" ] && [ "$4" = "$1" ] && [ "$5" -gt 0 ] && [ "$6" = "$5" ] && [ "$7" = $(($1 - $5)) ]; then
    echo "ATTACK $ID SQIsign2D-lvl$L CONFIRMED: a verifier following Algorithm 28 lines 11-14 rejects $6 of $1 honest signatures that the submitted verifier accepts, exactly those with nrsp != 0 and M_rsp[0][0], M_rsp[1][0] even; all changed-message controls are rejected"
  else
    echo "NOT CONFIRMED $ID: Level-$L results differ"; fail=1
  fi
}

run 1 "1 2 3 4" 10 60
if [ "$LONG" = 1 ]; then
  run 2 "102 105 106" 6 120
  run 3 "102 103" 8 300
  run 4 "100 101" 3 900
fi
exit $fail
