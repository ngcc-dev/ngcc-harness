#!/bin/sh
# sign-27-11: codomain reroute of the auxiliary isogeny (ePrint 2026/1305, Proposition 6.1).
# Builds the Level-1 reference tree with the harness Makefile flags into a temporary directory and
# links reproduce_aux_reroute.c. Signs until the auxiliary degree 2^e_rsp - q is divisible by 3,
# replaces the last 3-isogeny step of the auxiliary isogeny with reproduce_aux_reroute.py, re-encodes
# each of the 12 candidates with the submitted encoder and verifies it in a child process
# (about 5 s). NGCC_LONG=1 adds Levels 2, 5 and 6 and tallies the smallest odd prime factor of
# 2^e_rsp - q over 200 Level-1 signatures (about 75 s).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-27-11
for t in cc xargs python3; do command -v $t >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }; done
printf '#include <gmp.h>\nint main(void){return 0;}\n' | cc -x c - -o /dev/null -lgmp >/dev/null 2>&1 \
    || { echo "SKIP $ID: GMP development files not found"; exit 77; }
fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }

I=sign-27/Implementations
for fam in Reference Optimized; do for l in 1 2 5 6; do
    d=$I/${fam}_Implementation/SQIsignTriangle_lvl$l/sqisigntriangle/src
    f=$d/verification/ref/lvlx/verify.c
    for pat in 'if (!ec_curve_init_from_A(&E_aux, &sig->E_aux_A))' \
               'copy_bases_to_kernel(&dim_two_ker, &B_pk, &sig->B_aux);' \
               'if (!theta_chain_compute_and_eval_verify(e_rsp, &EpkxEaux, &dim_two_ker, false, &codomain, NULL, 0))' \
               'hash_to_challenge_prime_with_pk_j(&c1, &c2, &pk_j_inv, &codomain.E1, m, l);' \
               'hash_to_challenge_prime_with_pk_j(&c3, &c4, &pk_j_inv, &codomain.E2, m, l);'; do
        grep -qF "$pat" "$f" || fail "$f lacks: $pat"
    done
    f=$d/signature/ref/lvlx/sign.c
    for pat in 'ibz_pow(&pow_two, &ibz_const_two, e_rsp);' 'ibz_sub(&aux_norm, &pow_two, &lideal_com_rsp.norm);'; do
        grep -qF "$pat" "$f" || fail "$f lacks: $pat"
    done
done; done

if command -v pdftotext >/dev/null 2>&1; then
    pdftotext -f 60 -l 60 sign-27/sign-27-spec.pdf - 2>/dev/null | grep -qF 'achieves strong EUF-CMA' \
        || fail "specification p. 60 lacks the strong EUF-CMA claim"
    pdftotext -f 40 -l 40 sign-27/sign-27-spec.pdf - 2>/dev/null | grep -qF 'hash(Epk || msg || Ecom )' \
        || fail "specification p. 40 (Algorithm 4.3) lacks the challenge hash line"
fi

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
    cc $CF $DEFS $INC -c "$here/reproduce_aux_reroute.c" -o "$O/drv.o" >>"$O/log" 2>&1 || return 1
    cc -o "$O/drv" "$O/drv.o" $objs -lgmp -lm >>"$O/log" 2>&1 || return 1
    echo "$O/drv"
}

sets="1:fp_p5248_64.c"
[ "${NGCC_LONG:-0}" = 1 ] && sets="$sets 2:fp_p9309_64.c 5:fp_p27500_64.c 6:fp_p1131016_64.c"
for s in $sets; do
    l=${s%%:*}
    drv=$(build $l ${s#*:}) || { tail -20 "$tmp/lvl$l/log"; fail "lvl$l build failed"; }
    echo "lvl$l:"
    "$drv" gen "$tmp/lvl$l/sig.txt" 40 || fail "lvl$l: no signature with 3 | 2^e_rsp - q"
    PYTHONDONTWRITEBYTECODE=1 python3 -B "$here/reproduce_aux_reroute.py" "$tmp/lvl$l/sig.txt" "$tmp/lvl$l/cand.txt" \
        || fail "lvl$l: reroute computation failed"
    "$drv" enc "$tmp/lvl$l/sig.txt" "$tmp/lvl$l/cand.txt" >"$tmp/lvl$l/enc.txt"; rc=$?
    grep -v '^    accepted signature' "$tmp/lvl$l/enc.txt"
    [ $rc -eq 0 ] || fail "lvl$l: unexpected verdicts"
    echo "ATTACK $ID lvl$l CONFIRMED: replacing the last 3-isogeny step of the auxiliary isogeny gives byte-distinct signatures on a non-isomorphic auxiliary curve that verify for the same message; the other candidates and changed messages are rejected"
    if [ "${NGCC_LONG:-0}" = 1 ] && [ "$l" = 1 ]; then
        "$drv" stats "$tmp/lvl$l/stats.txt" 200 || fail "lvl$l: signing failed"
    fi
done
exit 0
