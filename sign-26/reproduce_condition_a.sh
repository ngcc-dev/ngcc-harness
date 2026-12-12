#!/bin/sh
# sign-26-9 SQIsign2D-push1/2: Section 4.5 condition (a) and Algorithm 28 (physical p. 35) lines 9, 15, 20 and 22
# require the verifier to push K3, a generator of E_chl[3] cap ker(dual phi_chl), through the response and to reject
# when its image K3' is O. The submitted protocols_verif evaluates the challenge isogeny on no points
# (sign.c:1048), feeds only 2-power torsion points to the 2^nrsp step and the (2,2)-chain (sign.c:1077-1114), and
# accepts on the challenge comparison alone (sign.c:1124-1133).
# The script checks those lines and writes a copy of sign.c whose protocols_verif adds lines 9, 15, 20 and 22
# ("spec-complete"); one driver is linked against each copy. It then checks:
#  1. honest signatures (ICCS API, fixed seeds): both verifiers accept; in the spec-complete verifier K3 has order 3
#     and K3' != O;
#  2. transcripts for the statement Epk = E0 with commitment E0 and response phi_chl o [m]: End(E0) is public, so
#     anyone can build them and they are no forgery under an honest key; the submitted verifier accepts them, the
#     spec-complete verifier rejects them with K3' = O;
#  3. every record with one message bit changed: both verifiers reject.
# Default: Level 1, 20 honest signatures and 4 E0 transcripts, about 15 seconds with two jobs.
# NGCC_LONG=1 adds Levels 2, 3 and 4 (about 5 minutes).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-26-9
CC=${CC:-gcc}
LONG=${NGCC_LONG:-0}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

A9='    ec_eval_three(&E_chl, &iso_chl_three, NULL, 0);'
A15='        ec_eval_small_chain(&E_chld, &ker_chl, sig->nrsp, list_points, 3);'
A21='    hash_to_challenge(&check_vec_chall, &isog.codomain.E1, m, pk, l);'
A22='    verif = (ibz_cmp(&vec_chall[1], &check_vec_chall[1]) == 0);'
AH='void hash_to_challenge(ibz_vec_2_t *scalars, const ec_curve_t *curve, const unsigned char *message, const public_key_t *pk, size_t length)'
for L in 1 2 3 4; do
  s=sign-26/Implementations/sqisign2d_lvl$L/src/sqisigndim2/ref/sqisigndim2x/sign.c
  [ "$(grep -nxF "$A9" "$s" | cut -d: -f1)" = 1048 ] && [ "$(grep -nxF "$A15" "$s" | cut -d: -f1)" = 1106 ] &&
  [ "$(grep -nxF "$A21" "$s" | cut -d: -f1)" = 1132 ] && [ "$(grep -nxF "$A22" "$s" | cut -d: -f1)" = 1133 ] &&
  [ "$(grep -cxF "$AH" "$s")" = 1 ] ||
    { echo "NOT CONFIRMED $ID: protocols_verif anchor lines differ in $s"; exit 1; }
  # sign.c:1077-1114 hands only the 2-power bases to the chains; 1124-1129 builds the (2,2)-chain from T1, T2, T1m2
  [ "$(sed -n '1077,1114p' "$s" | grep -c 'copy_point(&T[12m]*\.P[12], &bas2_E\(A\|aux\)\.\|copy_point(&T[12m]*\.P2, list_points\|copy_point(list_points + [012], &(bas2_EA\.')" = 12 ] &&
  sed -n '1124,1129p' "$s" | tr -d ' \n' | grep -qF 'theta_chain_comput_balanced(&isog,sig->size_d-sig->nrsp,&EauxXEchld,&T1,&T2,&T1m2);' &&
  ! sed -n '1010,1150p' "$s" | grep -q 'ker(\|K3\|bas3_EA\.Q\|E_chl\[3\]' ||
    { echo "NOT CONFIRMED $ID: protocols_verif chain inputs differ in $s"; exit 1; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
printf '#include <gmp.h>\nint main(void){mpz_t x; mpz_init(x); mpz_clear(x); return 0;}\n' > "$tmp/g.c"
"$CC" -o "$tmp/g" "$tmp/g.c" -lgmp 2>/dev/null || { echo "SKIP $ID: GMP development files not found"; exit 77; }

# the spec-complete copy: exact-line edits only (each anchor must match once)
cat > "$tmp/cond_a.awk" <<'EOF'
$0 == AH { print "extern int ngcc_k3_order3, ngcc_k3_image_zero;"; n0++ }
$0 == A9 {
  print "    /* Algorithm 28 line 9: K3 = [3^(e2-1)] phi_chl(Q3) generates E_chl[3] cap ker(dual phi_chl), since Q3 is"
  print "       independent of ker phi_chl = <P3 + [chl] Q3> */"
  print "    ec_point_t ngcc_K3; copy_point(&ngcc_K3, &bas3_EA.Q);"
  print "    ec_eval_three(&E_chl, &iso_chl_three, &ngcc_K3, 1);"
  print "    { ibz_t e; ec_point_t t3; ibz_init(&e); ibz_pow(&e, &ibz_const_three, EXPONENT_THREE - 1); ec_mul_ibz(&ngcc_K3, &E_chl, &e, &ngcc_K3);"
  print "      ibz_set(&e, 3); ec_mul_ibz(&t3, &E_chl, &e, &ngcc_K3); ngcc_k3_order3 = !ec_is_zero(&ngcc_K3) && ec_is_zero(&t3); ibz_finalize(&e); }"
  n1++; next
}
$0 == A15 {
  print "        { ec_point_t lp4[4];   /* Algorithm 28 line 15: K3 goes through the 2^nrsp step with P_chl, Q_chl */"
  print "          for (int i = 0; i < 3; i++) copy_point(&lp4[i], &list_points[i]);"
  print "          copy_point(&lp4[3], &ngcc_K3);"
  print "          ec_eval_small_chain(&E_chld, &ker_chl, sig->nrsp, lp4, 4);"
  print "          for (int i = 0; i < 3; i++) copy_point(&list_points[i], &lp4[i]);"
  print "          copy_point(&ngcc_K3, &lp4[3]); }"
  n2++; next
}
{ print }
$0 == A22 {
  print "    { theta_couple_point_t in, out;   /* Algorithm 28 line 20: (O, K3') through the (2,2)-chain */"
  print "      ec_set_zero(&in.P1); copy_point(&in.P2, &ngcc_K3);"
  print "      theta_chain_eval_special_case(&out, &isog, &in, &EauxXEchld);"
  print "      ngcc_k3_image_zero = ec_is_zero(&out.P1);"
  print "      verif = verif && !ngcc_k3_image_zero; }   /* Algorithm 28 line 22: chl = chl' and K3' != O */"
  n3++
}
END { exit !(n0 == 1 && n1 == 1 && n2 == 1 && n3 == 1) }
EOF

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
  awk -v AH="$AH" -v A9="$A9" -v A15="$A15" -v A22="$A22" -f "$tmp/cond_a.awk" \
      "$D/sqisigndim2/ref/sqisigndim2x/sign.c" > "$O/sign_a.c" || return 1
  n=0
  for s in $SRCS gf/ref/lvl$L/$FP precomp/ref/lvl$L/gf_constants.c precomp/ref/lvl$L/torsion_constants.c \
      precomp/ref/lvl$L/quaternion_data.c precomp/ref/lvl$L/endomorphism_action.c precomp/ref/lvl$L/klpt_constants.c; do
    ccl "$L" "$O/lib/$(echo "$s" | tr / _).o" "$D/$s" & n=$((n + 1)); [ $((n % 2)) = 0 ] && wait
  done
  ccl "$L" "$O/sign.o" "$D/sqisigndim2/ref/sqisigndim2x/sign.c" &
  ccl "$L" "$O/sign_a.o" "$O/sign_a.c" &
  wait
  ccl "$L" "$O/driver.o" "$here/reproduce_condition_a.c" || return 1
  $CC -o "$O/drvS" "$O/driver.o" "$O/sign.o" "$O"/lib/*.o -lgmp -lm &&
  $CC -o "$O/drvA" "$O/driver.o" "$O/sign_a.o" "$O"/lib/*.o -lgmp -lm
}

fail=0
run() {  # $1 = level, $2 = honest-key seeds, $3 = signatures per key, $4 = time limit per call (s), $5 = E0 scalars m
  L=$1; O=$tmp/l$L; lim=$4
  build "$L" > "$O.build.log" 2>&1 || { echo "NOT CONFIRMED $ID: Level-$L build failed"; sed -n 1,20p "$O.build.log"; fail=1; return; }
  : > "$O/honest.bin"; : > "$O/e0.bin"; dead=""
  k=0
  for s in $2; do
    ( "$O/drvS" gen "$s" "$3" "$O/h_$s.bin" "$lim"; echo $? > "$O/gen_$s.rc" ) 2>/dev/null &
    k=$((k + 1)); [ $((k % 2)) = 0 ] && wait
  done
  wait
  for s in $2; do
    [ -f "$O/h_$s.bin" ] && cat "$O/h_$s.bin" >> "$O/honest.bin"
    rc=$(cat "$O/gen_$s.rc"); [ "$rc" = 0 ] || dead="$dead seed $s (exit $rc)"
  done
  [ -n "$dead" ] && echo "  lvl$L: honest signing stopped early for$dead; the records made before that are used"
  i=0; ne=0
  for msc in $5; do
    i=$((i + 1)); v=$((i % 2))
    "$O/drvS" e0 "$i" "$msc" "$v" "$O/e0.bin" 2>> "$O/e0.log" && ne=$((ne + 1))
  done
  for x in honest e0; do
    "$O/drvS" ver "$O/$x.bin" "$((4 * lim))" > "$O/S_$x.txt" 2>/dev/null &
    "$O/drvA" ver "$O/$x.bin" "$((4 * lim))" > "$O/A_$x.txt" 2>/dev/null &
    wait
  done
  cnt() { grep -c -- "$2" "$O/$1.txt"; }
  nh=$(grep -c . "$O/S_honest.txt"); n0=$(grep -c . "$O/S_e0.txt"); nz=$(grep -vc 'nrsp=0 ' "$O/S_honest.txt")
  hS=$(cnt S_honest 'verify=accept'); hA=$(cnt A_honest 'verify=accept K3_order3=1 K3prime_is_O=0')
  hC=$(($(cnt S_honest 'changed_message=reject') + $(cnt A_honest 'changed_message=reject')))
  eS=$(cnt S_e0 'nrsp=0 verify=accept'); eA=$(cnt A_e0 'verify=reject K3_order3=1 K3prime_is_O=1')
  eC=$(($(cnt S_e0 'changed_message=reject') + $(cnt A_e0 'changed_message=reject')))
  echo "  lvl$L honest signatures: $nh ($nz with nrsp != 0); submitted verifier accepts $hS; spec-complete verifier accepts $hA with K3 of order 3 and K3' != O; changed message rejected in $hC of $((2 * nh)) checks"
  echo "  lvl$L E0 transcripts ($(sed -n 's/.*q_rsp = \(3^[0-9]* \* [0-9]*\).*/\1/p' "$O/e0.log" | sort -u | tr '\n' ',' | sed 's/,$//; s/,/, /g'); nrsp = 0): $n0 of $(echo $5 | wc -w) built; submitted verifier accepts $eS; spec-complete verifier rejects $eA with K3 of order 3 and K3' = O; changed message rejected in $eC of $((2 * n0)) checks"
  if [ "$nh" -gt 0 ] && [ "$hS" = "$nh" ] && [ "$hA" = "$nh" ] && [ "$hC" = $((2 * nh)) ] &&
     [ "$n0" -gt 0 ] && [ "$n0" = "$ne" ] && [ "$eS" = "$n0" ] && [ "$eA" = "$n0" ] && [ "$eC" = $((2 * n0)) ]; then
    echo "ATTACK $ID SQIsign2D-lvl$L CONFIRMED: the submitted verifier accepts $eS of $n0 transcripts for the public statement E0 that violate Algorithm 28 condition (a) (K3' = O), which a verifier with lines 9, 15, 20 and 22 rejects; that verifier accepts all $nh honest signatures, and all changed-message controls are rejected (End(E0) is public: no forgery under an honest key)"
  else
    echo "NOT CONFIRMED $ID: Level-$L results differ"; fail=1
  fi
}

run 1 "1 2" 10 60 "1 1 3 3"
if [ "$LONG" = 1 ]; then
  run 2 "102" 4 120 "1 1 1 1"
  run 3 "100" 4 300 "1 1 5 5"
  run 4 "100" 3 900 "1 1 5 5"
fi
exit $fail
