#!/bin/sh
# sign-27-1 extension: an auxiliary curve coefficient with Re(A^2) = 2 that is a square in Fp2
# (for example A = sqrt(2) in Fp) keeps the verifier in find_nqr_factor forever, with or without
# assertions; a public key with such a coefficient and hint byte 0x01 does the same; an honest
# public key whose hint byte is set to 0x00 aborts a verifier built with assertions.
# Builds the Level-1 reference tree twice into a temporary directory, with the Release flags
# (-O3 -DNDEBUG) and with the bundled project's default flags (-O3, assertions enabled), links
# reproduce_crafted_curve_hang.c, and runs each case in a child under a time limit.
# NGCC_HANG_SECS sets the limit (default 5 s). NGCC_LONG=1 adds Levels 2, 5 and 6.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-27-1
T=${NGCC_HANG_SECS:-5}
for t in cc xargs; do command -v $t >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }; done
printf '#include <gmp.h>\nint main(void){return 0;}\n' | cc -x c - -o /dev/null -lgmp >/dev/null 2>&1 \
    || { echo "SKIP $ID: GMP development files not found"; exit 77; }
fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }

I=sign-27/Implementations
B=sqisigntriangle/src/ec/ref/lvlx/basis.c
E=sqisigntriangle/src/ec/ref/lvlx/ec.c
V=sqisigntriangle/src/verification/ref/lvlx/verify.c
D=sqisigntriangle/src/verification/ref/lvlx/encode_verification.c
for fam in Reference Optimized; do for l in 1 2 5 6; do
    d=$I/${fam}_Implementation/SQIsignTriangle_lvl$l
    for pat in 'found = !fp2_is_square(&t0);' '} while (!found);' 'hint = find_nqr_factor(&P.x, curve, 1);' \
               'find_nqr_factor(&P.x, curve, 128);' 'if (!hint_P) {' \
               'assert(!fp2_is_square(&curve->A)); // Only to be called when A is a NQR'; do
        grep -qF "$pat" "$d/$B" || fail "$d/$B lacks: $pat"
    done
    grep -qF '{ // Verify the Montgomery coefficient A is valid (A^2-4 \ne 0)' "$d/$E" || fail "$d/$E changed"
    grep -qF 'if (!ec_curve_to_basis_2f_from_hint(&B_pk, &E_pk, TORSION_EVEN_POWER, pk->hint_pk))' "$d/$V" || fail "$d/$V changed"
    grep -qF '(void)ec_curve_to_basis_2f_to_hint(&full_basis, &E_aux, TORSION_EVEN_POWER);' "$d/$D" || fail "$d/$D changed"
done; done
# Submitted build configuration (only in the full candidate checkout): the wrapper defaults to
# Release; the bundled project's documented generic build keeps assertions enabled.
w=$I/Reference_Implementation/SQIsignTriangle_lvl1
if [ -f "$w/CMakeLists.txt" ]; then
    grep -qF 'set(CMAKE_BUILD_TYPE "Release" CACHE STRING "Build type")' "$w/CMakeLists.txt" || fail "wrapper CMakeLists changed"
    grep -qF 'assertions remain enabled in this configuration' "$w/sqisigntriangle/SQIsign_README.md" || fail "SQIsign_README changed"
    echo "build: wrapper CMakeLists.txt defaults to Release; SQIsign_README.md: generic build keeps assertions enabled"
fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

build() {  # $1 level, $2 gf file, $3 tag, $4 extra flags; prints the driver path
    T0=$I/Reference_Implementation/SQIsignTriangle_lvl$1; S=$T0/sqisigntriangle/src; L=lvl$1; O=$tmp/$L-$3
    mkdir -p "$O"
    SRCS="$T0/SIG_AlgorithmInstance.c $T0/drng.c $T0/auxfunc.c $S/sqisign.c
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
    INC="-I$T0 -I$T0/sqisigntriangle/include -I$S/nistapi/$L -I$S/common/generic/include -I$S/common/generic
     -I$S/quaternion/ref/generic/include -I$S/quaternion/ref/generic/internal_quaternion_headers
     -I$S/quaternion/ref/generic -I$S/mp/ref/generic/include -I$S/gf/ref/include -I$S/precomp/ref/$L/include
     -I$S/ec/ref/include -I$S/hd/ref/include -I$S/hd/ref/lvlx -I$S/id2iso/ref/include
     -I$S/verification/ref/include -I$S/signature/ref/include"
    DEFS="-DSQISIGN_BUILD_TYPE_REF -DSQISIGN_GF_IMPL_REF -DENABLE_SIGN -DTARGET_AMD64 -DRADIX_64 -DHAVE_UINT128
     -DTARGET_OS_UNIX -DSQISIGN_TEST_REPS=10 -DSQISIGN_VARIANT=$L"
    CF="-O3 -std=gnu11 -funroll-loops -fno-strict-aliasing -D_GNU_SOURCE -w $4"
    INC=$(echo $INC); DEFS=$(echo $DEFS); objs=
    for f in $SRCS; do
        o=$O/$(echo "$f" | tr '/' '_' | sed 's/\.c$/.o/'); objs="$objs $o"
        echo "cc $CF $DEFS $INC -c $f -o $o"
    done > "$O/cmds"
    xargs -d '\n' -n1 -P"${NGCC_JOBS:-2}" sh -c < "$O/cmds" >"$O/log" 2>&1 || return 1
    cc $CF $DEFS $INC -c "$here/reproduce_crafted_curve_hang.c" -o "$O/drv.o" >>"$O/log" 2>&1 || return 1
    cc -o "$O/drv" "$O/drv.o" $objs -lgmp -lm >>"$O/log" 2>&1 || return 1
    echo "$O/drv"
}

sets="1:fp_p5248_64.c"
[ "${NGCC_LONG:-0}" = 1 ] && sets="$sets 2:fp_p9309_64.c 5:fp_p27500_64.c 6:fp_p1131016_64.c"
for s in $sets; do
    l=${s%%:*}
    for v in release assert; do
        if [ $v = release ]; then x=-DNDEBUG; else x=; fi
        drv=$(build $l ${s#*:} $v "$x") || { tail -20 "$tmp/lvl$l-$v/log"; fail "lvl$l $v build failed"; }
        out=$("$drv" "$T" 2>"$tmp/err"); rc=$?
        echo "lvl$l $v build ($([ $v = release ] && echo '-O3 -DNDEBUG' || echo '-O3, assertions enabled')): $out" | grep -v '^RESULT'
        [ $rc -eq 0 ] || fail "lvl$l $v: unexpected verdicts"
        h=$(echo "$out" | sed -n 's/^RESULT hint00=//p')
        if [ $v = assert ]; then
            [ "$h" = "abort (SIGABRT)" ] && grep -q 'basis.c:239.*find_nA_x_coord' "$tmp/err" \
                || fail "lvl$l assertion build: hint 0x00 gave '$h'"
            echo "  assertion message: $(grep -m1 'basis.c:239' "$tmp/err")"
        else
            [ "$h" = "reject" ] || fail "lvl$l release build: hint 0x00 gave '$h'"
        fi
    done
    echo "ATTACK $ID lvl$l CONFIRMED: Re(A^2) = 2 auxiliary curves and an A = sqrt(2) public key with hint 0x01 keep both builds busy past ${T}s (Im(t0) = 0 for every counter value); hint 0x00 on an honest public key aborts the assertion build at basis.c:239 and is rejected by the Release build; controls return promptly"
done
