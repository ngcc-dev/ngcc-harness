#!/bin/sh
# sign-27-9: two more same-message aliases of a SQIsignTriangle signature, both with
# auxiliary-basis coefficients below 2^e_rsp: (1) r1, r2, s1, s2 negated modulo 2^e_rsp;
# (2) E_aux_A replaced by -A with the basis mapped by x -> -x and re-encoded by the submitted
# encoder. Builds each level's reference tree with the harness Makefile flags into a temporary
# directory and links reproduce_aux_basis_aliases.c (about 30 s for all four levels).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-27-9
for t in cc xargs; do command -v $t >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }; done
printf '#include <gmp.h>\nint main(void){return 0;}\n' | cc -x c - -o /dev/null -lgmp >/dev/null 2>&1 \
    || { echo "SKIP $ID: GMP development files not found"; exit 77; }
fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }

I=sign-27/Implementations
E=sqisigntriangle/src/verification/ref/lvlx/encode_verification.c
for fam in Reference Optimized; do for l in 1 2 5 6; do
    f=$I/${fam}_Implementation/SQIsignTriangle_lvl$l/$E
    for pat in 'ec_dlog_2_tate(r1, r2, s1, s2, &full_basis, &sig->B_aux, &E_aux, e_rsp);' \
               'int ok UNUSED = ec_biscalar_mul(&sig->B_aux.P, r1, r2, e_rsp, &full_basis, &E_aux);' \
               'ok = ec_biscalar_mul(&sig->B_aux.Q, s1, s2, e_rsp, &full_basis, &E_aux);' \
               'ok = ec_biscalar_mul(&sig->B_aux.PmQ, d1, d2, e_rsp, &full_basis, &E_aux);' \
               '(void)ec_curve_to_basis_2f_to_hint(&full_basis, &E_aux, TORSION_EVEN_POWER);' \
               'enc = fp2_to_bytes(enc, &sig->E_aux_A);'; do
        grep -qF "$pat" "$f" || fail "$f lacks: $pat"
    done
done; done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
CF="-O2 -fPIC -std=gnu11 -fno-strict-aliasing -fwrapv -fno-omit-frame-pointer -D_GNU_SOURCE -funroll-loops -w"

build() {  # $1 = level, $2 = gf file; prints the driver path
    T=$I/Reference_Implementation/SQIsignTriangle_lvl$1; S=$T/sqisigntriangle/src; L=lvl$1; O=$tmp/$L
    mkdir -p "$O"
    SRCS="$T/SIG_AlgorithmInstance.c $T/drng.c $T/auxfunc.c $S/sqisign.c
     $S/common/generic/fips202.c $S/common/generic/mem.c $S/common/generic/tools.c
     $S/quaternion/ref/generic/intbig.c $S/quaternion/ref/generic/algebra.c $S/quaternion/ref/generic/ideal.c
     $S/quaternion/ref/generic/dim4.c $S/quaternion/ref/generic/dim2.c $S/quaternion/ref/generic/integers.c
     $S/quaternion/ref/generic/lattice.c $S/quaternion/ref/generic/lat_ball.c $S/quaternion/ref/generic/finit.c
     $S/quaternion/ref/generic/printer.c $S/quaternion/ref/generic/lll/l2.c
     $S/quaternion/ref/generic/lll/lll_verification.c $S/quaternion/ref/generic/lll/lll_applications.c
     $S/quaternion/ref/generic/rationals.c $S/quaternion/ref/generic/normeq.c $S/quaternion/ref/generic/qlapoti.c
     $S/quaternion/ref/generic/hnf/ibz_division.c $S/quaternion/ref/generic/hnf/hnf_internal.c
     $S/quaternion/ref/generic/hnf/hnf.c $S/quaternion/ref/generic/test/random_input_generation.c
     $S/mp/ref/generic/mp.c $S/gf/ref/lvlx/fp.c $S/gf/ref/lvlx/fp2.c $S/ec/ref/lvlx/ec.c $S/ec/ref/lvlx/ec_jac.c
     $S/ec/ref/lvlx/xisog.c $S/ec/ref/lvlx/xeval.c $S/ec/ref/lvlx/isog_chains.c $S/ec/ref/lvlx/basis.c
     $S/ec/ref/lvlx/biextension.c $S/hd/ref/lvlx/hd.c $S/hd/ref/lvlx/theta_structure.c
     $S/hd/ref/lvlx/theta_isogenies.c $S/verification/ref/lvlx/common.c
     $S/verification/ref/lvlx/encode_verification.c $S/verification/ref/lvlx/verify.c
     $S/id2iso/ref/lvlx/id2iso.c $S/id2iso/ref/lvlx/dim2id2iso.c $S/signature/ref/lvlx/encode_signature.c
     $S/signature/ref/lvlx/keygen.c $S/signature/ref/lvlx/sign.c $S/nistapi/$L/api.c $S/gf/ref/$L/$2
     $S/precomp/ref/$L/ec_params.c $S/precomp/ref/$L/e0_basis.c $S/precomp/ref/$L/hd_splitting_transforms.c
     $S/precomp/ref/$L/torsion_constants.c $S/precomp/ref/$L/quaternion_data.c
     $S/precomp/ref/$L/endomorphism_action.c"
    INC="-I$T -I$T/sqisigntriangle/include -I$S/nistapi/$L -I$S/common/generic/include -I$S/common/generic
     -I$S/quaternion/ref/generic/include -I$S/quaternion/ref/generic/internal_quaternion_headers
     -I$S/quaternion/ref/generic -I$S/mp/ref/generic/include -I$S/gf/ref/include -I$S/precomp/ref/$L/include
     -I$S/ec/ref/include -I$S/hd/ref/include -I$S/hd/ref/lvlx -I$S/id2iso/ref/include
     -I$S/verification/ref/include -I$S/signature/ref/include"
    DEFS="-DSQISIGN_BUILD_TYPE_REF -DSQISIGN_GF_IMPL_REF -DENABLE_SIGN -DTARGET_AMD64 -DRADIX_64 -DHAVE_UINT128
     -DTARGET_OS_UNIX -DSQISIGN_TEST_REPS=10 -DSQISIGN_VARIANT=$L"
    INC=$(echo $INC); DEFS=$(echo $DEFS); objs=
    for f in $SRCS; do
        o=$O/$(echo "$f" | tr '/' '_' | sed 's/\.c$/.o/'); objs="$objs $o"
        echo "cc $CF $DEFS $INC -c $f -o $o"
    done > "$O/cmds"
    xargs -d '\n' -n1 -P"${NGCC_JOBS:-2}" sh -c < "$O/cmds" >"$O/log" 2>&1 || return 1
    cc $CF $DEFS $INC -c "$here/reproduce_aux_basis_aliases.c" -o "$O/drv.o" >>"$O/log" 2>&1 || return 1
    cc -o "$O/drv" "$O/drv.o" $objs -lgmp -lm >>"$O/log" 2>&1 || return 1
    echo "$O/drv"
}

sets="1:fp_p5248_64.c 2:fp_p9309_64.c 5:fp_p27500_64.c 6:fp_p1131016_64.c"
for s in $sets; do
    l=${s%%:*}
    drv=$(build $l ${s#*:}) || { cat "$tmp/lvl$l/log" | tail -20; fail "lvl$l build failed"; }
    out=$("$drv"); rc=$?
    echo "lvl$l $out"
    [ $rc -eq 0 ] || fail "lvl$l: unexpected verdicts"
    echo "ATTACK $ID lvl$l CONFIRMED: negating the four auxiliary-basis coefficients, and moving E_aux to the -A model with the basis transported, each give a byte-distinct signature that verifies for the same message; all coefficients stay below 2^e_rsp; controls reject"
done
