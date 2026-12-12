#!/bin/sh
# sign-26-11 SQIsign2D-push1/2: honest signing dies with SIGFPE, or never returns, for some signatures.
# protocols_sign sets q_aux = 2^(size_d - nrsp) - q_odd from the response degree (sign.c:863, 869) without checking
# its sign. sample_response keeps the LLL vector when 50 draws find no response of norm below 2^e_rsp
# (sign.c:714-717); at Level 2 (e_rsp = 188, sqrt(p) ~ 2^189) that vector can exceed the bound, q_aux is then
# negative, and composed_rand_isog_faster passes q_aux * q_odd * T to represent_integer (sign.c:312-316), whose
# mpz_sqrt of a negative number makes GMP raise SIGFPE (klpt/ref/klptx/tools.c:458-459).
# The same call can also fail when q_aux * q_odd * T is too close to p (large nrsp); its result is never checked
# (sign.c:316, only an assert at :318), alpha stays zero, and quat_to_isog_power_of_odd_minus (sign.c:337) searches
# a degenerate ideal for a generator up to norm 1024 (quaternion/ref/generic/ideal.c:207), which does not finish.
# When the target n = q_aux * q_odd * T is below p/4, represent_integer's first interval is empty and
# ibz_rand_interval never returns (intbig/ref/generic/intbig.c:452-466).
# The script builds Level 2 with the Makefile flags, and a copy whose sign.c only adds prints (no extra randomness,
# so the same seed follows the same path; it stops when represent_integer reports failure). One key per process
# (fixed seeds), honest messages, signing through the ICCS API:
#  1. seeds 118, 103, 27: the process is killed by SIGFPE in signature 0, 1, 2; the copy shows q_aux < 0 after a
#     sample_response fallback for that signature and also dies with SIGFPE; with gdb, the backtrace is printed;
#  2. seeds 121, 114: signature 1 gives no result within the limit (30 s; the slowest of 2,481 completed Level-2
#     signatures took 12.4 s); the copy shows represent_integer failing for that signature;
#  3. control: seed 102 makes 8 signatures that all verify.
# About 75 seconds with two jobs. NGCC_LONG=1 adds Level 1 (seed 121: signature 9 has nrsp = 13 and never returns),
# Level 3 (seed 306: signature 13 never returns), Level-2 seed 110 (signature 2: target below p/4) and a Level-2
# sample of 30 keys x up to 20 signatures (about 14 minutes in all).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-26-11
CC=${CC:-gcc}
LONG=${NGCC_LONG:-0}
T=30
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

chk() {  # $1 = file, $2 = line, $3 = text
  sed -n "$2p" "$1" | grep -qF -- "$3" || { echo "NOT CONFIRMED $ID: '$3' not at $1:$2"; exit 1; }
}
for L in 1 2 3 4; do
  d=sign-26/Implementations/sqisign2d_lvl$L/src
  s=$d/sqisigndim2/ref/sqisigndim2x/sign.c
  chk "$s" 312 'ibz_pow(&tmp, &ibz_const_two, size_d-nrsp);'
  chk "$s" 313 'ibz_sub(&deg_odd, &tmp, d);'
  chk "$s" 314 'ibz_mul(&remain, d, &deg_odd);'
  chk "$s" 315 'ibz_mul(&remain, &remain, &TORSION_ODD_MINUS);'
  chk "$s" 316 'int found = represent_integer(&alpha, &remain, &QUATALG_PINFTY);'
  chk "$s" 318 'assert(quat_alg_is_primitive(&alpha, &MAXORD_O0, &QUATALG_PINFTY));'
  chk "$s" 337 'quat_to_isog_power_of_odd_minus(&iso_odd, &deg_minus_ker_dlog, &alpha_conj);'
  sed -n '317,396p' "$s" | grep -q found && { echo "NOT CONFIRMED $ID: represent_integer's result is used in $s"; exit 1; }
  chk "$s" 671 'ibz_pow(&bound, &ibz_const_two, SQISIGN_response_length);'
  chk "$s" 714 '// if not found then we just use the smallest vector of the lattice'
  chk "$s" 715 'if (!found) {'
  chk "$s" 717 'ibz_copy(&x->coord[i], &lll[i][0]);'
  chk "$s" 863 'ibz_sub(&degree_aux, &remain, &degree_odd_resp);'
  chk "$s" 869 'ibz_sub(&degree_aux, &remain, &degree_odd_resp);'
  chk "$s" 931 'push_rand_iso(&E_aux, &basis_even_aux, &k0, &km, &E_mid, &E_com, &Bmid0,  &degree_aux, &a3, &b3, size_d, sig->nrsp);'
  grep -q 'ibz_cmp(&degree_aux' "$s" && { echo "NOT CONFIRMED $ID: q_aux is checked in $s"; exit 1; }
  chk $d/klpt/ref/klptx/tools.c 458 'ibz_div(&sq_bound, &bound, &adjusted_n_gamma, &Bpoo->p);'
  chk $d/klpt/ref/klptx/tools.c 459 'ibz_sqrt_floor(&bound, &sq_bound);'
  chk $d/quaternion/ref/generic/ideal.c 207 'for (int_norm = 1; int_norm < used_bound; int_norm++) {'
  grep -qF '#define QUATERNION_lideal_generator_search_bound 1024' $d/quaternion/ref/generic/include/quaternion.h ||
    { echo "NOT CONFIRMED $ID: generator search bound differs"; exit 1; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
printf '#include <gmp.h>\nint main(void){mpz_t x; mpz_init(x); mpz_clear(x); return 0;}\n' > "$tmp/g.c"
"$CC" -o "$tmp/g" "$tmp/g.c" -lgmp 2>/dev/null || { echo "SKIP $ID: GMP development files not found"; exit 77; }

# the printing copy of sign.c: exact-line insertions only (each anchor must match once)
cat > "$tmp/instr.awk" <<'EOF'
$0 == "void norm_from_2_times_gram(ibz_t *norm, ibz_mat_4x4_t *gram, ibz_vec_4_t *vec) {" {
  print "#include <math.h>"
  print "int ngcc_fb, ngcc_commits;"
  print "static double ngcc_l2(const ibz_t *x) { long e; double d = mpz_get_d_2exp(&e, *x); return d == 0 ? -1 : e + log2(fabs(d)); }"
  n1++
}
{ print }
$0 == "    if (!found) {" { print "        ngcc_fb++;"; n2++ }
$0 == "        count =0;" { print "        ngcc_commits++;"; n3++ }
$0 == "    size_d = SQISIGN_response_length+ verb;" {
  print "    fprintf(stderr, \"I nrsp=%d v=%d log2(q_rsp)=%.3f log2(q_odd)=%.3f bound=2^%d q_aux_sign=%d log2|q_aux|=%.3f log2(4n/p)=%.2f sample_response_fallbacks=%d commitments=%d\\n\", sig->nrsp, verb, ngcc_l2(&degree_full_resp), ngcc_l2(&degree_odd_resp), size_d - sig->nrsp, mpz_sgn(degree_aux), ngcc_l2(&degree_aux), 2 + ngcc_l2(&degree_aux) + ngcc_l2(&degree_odd_resp) + ngcc_l2(&TORSION_ODD_MINUS) - ngcc_l2(&QUATALG_PINFTY.p), ngcc_fb, ngcc_commits);"
  print "    ngcc_fb = 0; ngcc_commits = 0;"
  n4++
}
$0 == "        int found = represent_integer(&alpha, &remain, &QUATALG_PINFTY);" && prev ~ /TORSION_ODD_MINUS/ {
  print "        fprintf(stderr, \"R represent_integer found=%d\\n\", found);"
  print "        if (!found) _exit(97);   /* the submitted code continues with alpha = 0 */"
  n5++
}
{ prev = $0 }
END { exit !(n1 == 1 && n2 == 1 && n3 == 1 && n4 == 1 && n5 == 1) }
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
  awk -f "$tmp/instr.awk" "$D/sqisigndim2/ref/sqisigndim2x/sign.c" > "$O/sign_print.c" || return 1
  n=0
  for s in $SRCS gf/ref/lvl$L/$FP precomp/ref/lvl$L/gf_constants.c precomp/ref/lvl$L/torsion_constants.c \
      precomp/ref/lvl$L/quaternion_data.c precomp/ref/lvl$L/endomorphism_action.c precomp/ref/lvl$L/klpt_constants.c; do
    ccl "$L" "$O/lib/$(echo "$s" | tr / _).o" "$D/$s" & n=$((n + 1)); [ $((n % 2)) = 0 ] && wait
  done
  ccl "$L" "$O/sign.o" "$D/sqisigndim2/ref/sqisigndim2x/sign.c" &
  ccl "$L" "$O/sign_print.o" "$O/sign_print.c" &
  wait
  ccl "$L" "$O/driver.o" "$here/reproduce_signing_sigfpe.c" || return 1
  $CC -o "$O/drv" "$O/driver.o" "$O/sign.o" "$O"/lib/*.o -lgmp -lm &&
  $CC -o "$O/drvI" "$O/driver.o" "$O/sign_print.o" "$O"/lib/*.o -lgmp -lm
}

# $1 = level, $2 = binary, $3 = seed, $4 = signatures, $5 = verify; writes $tmp/<bin>_<L>_<seed>.{log,rc}
one() { f=$tmp/$2_$1_$3; "$tmp/l$1/$2" "$3" "$4" "$T" "$5" 2> "$f.log"; echo $? > "$f.rc"; }
rc() { cat "$tmp/$1.rc"; }
last() { grep '^B ' "$tmp/$1.log" | tail -1 | cut -d' ' -f2; }
ilast() { grep '^I ' "$tmp/$1.log" | tail -1; }

fail=0
build 2 > "$tmp/b2.log" 2>&1 || { echo "NOT CONFIRMED $ID: Level-2 build failed"; sed -n 1,20p "$tmp/b2.log"; exit 1; }
one 2 drv 118 2 0 & one 2 drv 103 3 0 & wait
one 2 drv 27 4 0 & one 2 drvI 118 2 0 & wait
one 2 drvI 103 3 0 & one 2 drvI 27 4 0 & wait
one 2 drv 121 3 0 & one 2 drv 114 3 0 & wait
one 2 drvI 121 3 0 & one 2 drvI 114 3 0 & wait
one 2 drv 102 8 1

ok=1
for x in "118 0" "103 1" "27 2"; do
  set -- $x
  i=$(ilast drvI_2_$1)
  echo "  lvl2 seed $1: submitted build exit $(rc drv_2_$1) in signature $(last drv_2_$1); printing copy exit $(rc drvI_2_$1) in signature $(last drvI_2_$1) after: $i"
  [ "$(rc drv_2_$1)" = 136 ] && [ "$(last drv_2_$1)" = "$2" ] && [ "$(rc drvI_2_$1)" = 136 ] && [ "$(last drvI_2_$1)" = "$2" ] &&
    echo "$i" | grep -q 'q_aux_sign=-1 .* sample_response_fallbacks=[1-9]' || ok=0
done
if [ "$ok" = 1 ]; then
  echo "ATTACK $ID SQIsign2D-lvl2 CONFIRMED: honest signing through the ICCS API is killed by SIGFPE for 3 fixed keys (in signatures 0, 1 and 2); each time sample_response had fallen back to a response of odd degree above 2^(size_d - nrsp), so a negative q_aux reached represent_integer"
else echo "NOT CONFIRMED $ID: Level-2 SIGFPE results differ"; fail=1; fi
if command -v gdb >/dev/null 2>&1; then
  gdb -q -batch -ex 'set debuginfod enabled off' -ex run -ex bt --args "$tmp/l2/drv" 118 2 $T 0 > "$tmp/gdb.txt" 2>&1
  echo "  lvl2 seed 118 gdb: $(grep -m1 -o 'SIGFPE' "$tmp/gdb.txt") in $(grep '^#[0-9]' "$tmp/gdb.txt" | sed -n 's/.* in \([a-z_]*\) .*/\1/p' | grep -v '^__pthread\|^__GI' | head -5 | tr '\n' ' ' | sed 's/ $//; s/ / <- /g')"
fi

ok=1
for x in "121 1" "114 1"; do
  set -- $x
  echo "  lvl2 seed $1: submitted build exit $(rc drv_2_$1) (142 = no result within ${T} s) in signature $(last drv_2_$1); printing copy: $(ilast drvI_2_$1 | cut -d' ' -f2,9), $(grep '^R ' "$tmp/drvI_2_$1.log" | tail -1 | cut -d' ' -f2-)"
  [ "$(rc drv_2_$1)" = 142 ] && [ "$(last drv_2_$1)" = "$2" ] && [ "$(rc drvI_2_$1)" = 97 ] && [ "$(last drvI_2_$1)" = "$2" ] || ok=0
done
if [ "$ok" = 1 ]; then
  echo "ATTACK $ID SQIsign2D-lvl2 CONFIRMED: honest signing through the ICCS API gives no result within ${T} s for 2 fixed keys (in signature 1); each time represent_integer had failed in composed_rand_isog_faster, whose result is not checked"
else echo "NOT CONFIRMED $ID: Level-2 non-termination results differ"; fail=1; fi

v=$(grep -c 'verify=accept' "$tmp/drv_2_102.log")
echo "  lvl2 control seed 102: exit $(rc drv_2_102), $v of 8 signatures made and verified"
[ "$(rc drv_2_102)" = 0 ] && [ "$v" = 8 ] || { echo "NOT CONFIRMED $ID: control signing failed"; fail=1; }

if [ "$LONG" = 1 ]; then
  build 1 > "$tmp/b1.log" 2>&1 || { echo "NOT CONFIRMED $ID: Level-1 build failed"; exit 1; }
  one 1 drv 121 10 0 & one 1 drvI 121 10 0 & wait
  echo "  lvl1 seed 121: submitted build exit $(rc drv_1_121) in signature $(last drv_1_121); printing copy: $(ilast drvI_1_121 | cut -d' ' -f2,9), $(grep '^R ' "$tmp/drvI_1_121.log" | tail -1 | cut -d' ' -f2-)"
  if [ "$(rc drv_1_121)" = 142 ] && [ "$(last drv_1_121)" = 9 ] && [ "$(rc drvI_1_121)" = 97 ]; then
    echo "ATTACK $ID SQIsign2D-lvl1 CONFIRMED: honest signature 9 of seed 121 (nrsp = 13) gives no result within ${T} s after represent_integer failed"
  else echo "NOT CONFIRMED $ID: Level-1 result differs"; fail=1; fi
  build 3 > "$tmp/b3.log" 2>&1 || { echo "NOT CONFIRMED $ID: Level-3 build failed"; exit 1; }
  one 3 drv 306 14 0 & one 3 drvI 306 14 0 & wait
  echo "  lvl3 seed 306: submitted build exit $(rc drv_3_306) in signature $(last drv_3_306); printing copy: $(ilast drvI_3_306 | cut -d' ' -f2,5,9), $(grep '^R ' "$tmp/drvI_3_306.log" | tail -1 | cut -d' ' -f2-)"
  if [ "$(rc drv_3_306)" = 142 ] && [ "$(last drv_3_306)" = 13 ] && [ "$(rc drvI_3_306)" = 97 ]; then
    echo "ATTACK $ID SQIsign2D-lvl3 CONFIRMED: honest signature 13 of seed 306 (nrsp = 8, q_odd just below the bound) gives no result within ${T} s after represent_integer failed"
  else echo "NOT CONFIRMED $ID: Level-3 result differs"; fail=1; fi
  one 2 drv 110 3 0 & one 2 drvI 110 3 0 & wait
  echo "  lvl2 seed 110: submitted build exit $(rc drv_2_110) in signature $(last drv_2_110); printing copy exit $(rc drvI_2_110) after: $(ilast drvI_2_110 | cut -d' ' -f2,9)"
  if [ "$(rc drv_2_110)" = 142 ] && [ "$(last drv_2_110)" = 2 ] && [ "$(rc drvI_2_110)" = 142 ] && ilast drvI_2_110 | grep -q 'log2(4n/p)=-'; then
    echo "ATTACK $ID SQIsign2D-lvl2 CONFIRMED: honest signature 2 of seed 110 gives no result within ${T} s; its target n = q_aux q_odd T is below p/4, so represent_integer samples from an empty interval"
  else echo "NOT CONFIRMED $ID: seed-110 result differs"; fail=1; fi
  : > "$tmp/rate.txt"
  for s in $(seq 300 329); do
    one 2 drv "$s" 20 0 & [ $((s % 2)) = 1 ] && wait
  done
  wait
  for s in $(seq 300 329); do echo "$(rc drv_2_$s) $(grep -c '^S ' "$tmp/drv_2_$s.log")" >> "$tmp/rate.txt"; done
  awk '{ n += $2 + ($1 != 0); fpe += $1 == 136; hang += $1 == 142; bad += $1 != 0 && $1 != 136 && $1 != 142; k += $1 != 0 }
       END { printf "  lvl2 rate sample: 30 keys, %d signature attempts: %d SIGFPE, %d no result within '"$T"' s, %d other; %d of 30 keys failed within 20 signatures\n", n, fpe, hang, bad, k }' "$tmp/rate.txt"
fi
exit $fail
