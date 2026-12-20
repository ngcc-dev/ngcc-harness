#!/bin/sh
# kex-08: NIIKE-lv512 public keys and shared secrets carry the never-written
# imaginary half of F_{p^2} values.
#   Source: the lv512 fp2_add/sub/neg/mul/sqr/inv write only ->re (their ->im
#   lines are commented out) while fp2_encode still encodes ->im as the
#   second FP_ENCODED_BYTES; encode_bundlevertex encodes the uninitialised
#   local `fp2_t result` and kex_derive_ss_a/b the uninitialised local
#   `fp2_t sharedkey`. The lv512 fp2.c is identical in the optimized tree;
#   lv128 computes ->im (control).
#   Runtime: lv512 (CMake flags, and -O2) and lv128 (control) are built from
#   the unmodified sources with reproduce_lv512_fp2_im.c, which replaces only
#   the day-long class-group walk of niike_SecretAgreement by its final
#   j-invariant step. Encoding one public vertex twice, and deriving the
#   same j-invariant with kex_derive_ss_a and kex_derive_ss_b, over
#   differently filled stacks: lv512 lower halves agree and upper halves
#   differ; lv128 agrees in full.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kex-08: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kex-08: $1"; exit 1; }
impl='kex-08/Implementations and Test_Vectors/Implementations'
ref="$impl/Reference_Implementation"
drv=$here/reproduce_lv512_fp2_im.c
[ -f "$drv" ] || drv=kex-08/reproduce_lv512_fp2_im.c
[ -d "$ref/NIIKE-lv512" ] || bad "tree not found"

body() { tr -d '\r' <"$1" | sed -n "/^\([a-z0-9_]* \)\{0,1\}$2(/,/^}/p" | grep -v '^ *//'; }
f2="$ref/NIIKE-lv512/gf/fp2.c"
for fn in fp2_add fp2_sub fp2_neg fp2_mul fp2_sqr fp2_inv; do
    b=$(body "$f2" "$fn")
    [ -n "$b" ] || bad "$fn not found"
    echo "$b" | grep -q -- '->re' || bad "$fn does not write re"
    echo "$b" | grep -q -- '->im' && bad "$fn computes im"
done
body "$f2" fp2_encode | grep -q 'fp_encode(buf + FP_ENCODED_BYTES, &(a->im));' || bad "fp2_encode does not encode im"
cmp -s "$f2" "$impl/Optimized_Implementation/NIIKE-lv512/gf/fp2.c" || bad "optimized lv512 fp2.c differs"
body "$ref/NIIKE-lv128/gf/fp2.c" fp2_mul | grep -q 'fp_sub(x->im' || bad "lv128 control: fp2_mul does not compute im"
grep -q 'FP_ENCODED_BYTES 2050' "$ref/NIIKE-lv512/precomp/include/encode_sizes.h" || bad "lv512 sizes changed"
eb=$(body "$ref/NIIKE-lv512/protocols/bundleprotocols_internal.c" encode_bundlevertex)
echo "$eb" | grep -q '^ *fp2_t result;$' && echo "$eb" | grep -q 'fp2_encode(dst+ 5 \* i \* FP2_ENCODED_BYTES, &result);' ||
    bad "encode_bundlevertex changed"
k=$(tr -d '\r' <"$ref/ngccapi/KEX_AlgorithmInstance.c")
[ "$(echo "$k" | grep -c '^	fp2_t sharedkey;$')" = 2 ] && echo "$k" | grep -q 'fp2_encode(ssa, &sharedkey);' &&
    echo "$k" | grep -q 'fp2_encode(ssb, &sharedkey);' || bad "kex_derive_ss_a/b changed"
echo "source: lv512 fp2 arithmetic writes only re (both trees); fp2_encode encodes im as bytes 2050..4099; encode_bundlevertex and kex_derive_ss_a/b encode uninitialised locals; lv128 computes im"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ln -s "$PWD/$ref" "$scratch/ref" || exit 2
R=$scratch/ref
build() { # level out flags...
    lv=$1 o=$2
    shift 2
    s=
    for f in common/drng.c gf/bundle_fp2.c ec/bundle_ec.c ec/bundle_kps.c ec/bundle_xisog.c ec/bundle_xeval.c \
        ec/bundle_poly-mul.c ec/bundle_poly-redc.c ec/ec.c protocols/bundleprotocols.c ngccapi/KEX_AlgorithmInstance.c \
        $lv/precomp/torsion_constants.c $lv/precomp/protocol_constants.c $lv/precomp/bundleprotocol_constants.c \
        $lv/gf/fp.c $lv/gf/fp2.c $lv/ec/bundle_dac.c $lv/protocols/bundleprotocols_internal.c; do
        s="$s $R/$f"
    done
    gcc "$@" -std=gnu99 -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -DRADIX_64 \
        -I$R/$lv/ngccapi/include -I$R/common/include -I$R/gf/include -I$R/$lv/precomp/include \
        -I$R/$lv/ec/include -I$R/ec/include -I$R/$lv/protocols/include -I$R/protocols/include \
        -Wl,--wrap=niike_SecretAgreement -o "$scratch/$o" "$drv" $s >"$scratch/$o.log" 2>&1
}
# CMake flags: C99 with GNU extensions, -DRADIX_64, no optimisation level
build NIIKE-lv512 lv512 &
build NIIKE-lv512 lv512-O2 -O2 &
build NIIKE-lv128 lv128 &
wait
ulimit -s 16384 2>/dev/null
for b in lv512 lv512-O2 lv128; do
    [ -x "$scratch/$b" ] || { tail -20 "$scratch/$b.log"; bad "$b build failed"; }
    out=$("$scratch/$b") || bad "$b driver failed"
    line=$(echo "$out" | grep '^RESULT ') || bad "$b: no result"
    echo "$b: $line"
    case $b in
        lv512*) echo "$line" | grep -q ' half=2050 pk_lower_equal=1 pk_upper_equal=0 ss_lower_equal=1 ss_upper_equal=0$' ||
            bad "$b: upper halves did not follow the stack" ;;
        lv128) echo "$line" | grep -q ' half=32 pk_lower_equal=1 pk_upper_equal=1 ss_lower_equal=1 ss_upper_equal=1$' ||
            bad "lv128 control differs" ;;
    esac
done
echo "NIIKE-lv512 (CMake flags and -O2): bytes 2050..4099 of each public-key element and of the shared secret change with the stack contents while the field values agree; lv128 is stable (control)"

if command -v objdump >/dev/null 2>&1; then
    gcc -O2 -std=gnu99 -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -DRADIX_64 \
        -I$R/NIIKE-lv512/ngccapi/include -I$R/common/include -I$R/gf/include -I$R/NIIKE-lv512/precomp/include \
        -I$R/NIIKE-lv512/ec/include -I$R/ec/include -I$R/NIIKE-lv512/protocols/include -I$R/protocols/include \
        -c "$R/protocols/bundleprotocols.c" -o "$scratch/bp.o" >/dev/null 2>&1 && {
        n=$(objdump -d "$scratch/bp.o" | sed -n '/<bundleeval_action_stra>:/,/^$/p' | grep -c 'ret')
        echo "note: with assertions enabled, GCC -O2 emits $n return instructions in the lv512 bundleeval_action_stra (M_LEN = 0 leaves top = 1 at the assert of bundleprotocols.c:191), so the API path reaches these encodings only in NDEBUG builds"
    }
fi
echo 'ATTACK kex-08: NIIKE-lv512 public keys and shared secrets encode uninitialised stack memory: CONFIRMED'
exit 0
