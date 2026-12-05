#!/bin/sh
# sign-16 (Octarine): the samplers apply Dec_b to the XOF fields, which the
# Section 4 sampling formulas do not.  Builds reproduce_sampler_map.c against
# the unmodified reference tree of each level, compares the coefficients, and
# exchanges signatures between the submitted build and a build whose D_A
# follows Section 4 as written.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=sign-16-7
cc=${CC:-gcc}
src="$here/reproduce_sampler_map.c"
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler ($cc)"; exit 77; }
[ -f "$src" ] || { echo "NOT CONFIRMED $id: driver $src missing"; exit 1; }

r0=sign-16/Implementations/Reference_Implementation/Octarine-128
grep -qF 'rc[i] = 0x7fffff-(int32_t)x;' "$r0/arith/packing.c" &&
grep -qF 'return (int32_t)(((uint32_t)1 << (bitlen-1))-1u-c);' "$r0/arith/packing.c" &&
grep -qF 'subpoly_unpack(&r->coeffs[0*(RRLWR_N>>2)], RRLWR_N>>2, xof_bytes_buffer0, bitlen);' "$r0/arith/uniform.c" ||
    { echo "NOT CONFIRMED $id: cited source lines changed"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
fail=0
for L in 128 256 512; do
    R=sign-16/Implementations/Reference_Implementation/Octarine-$L
    F="-O2 -w -DRRLWR_SECURITY_LEVEL=$L -I$R -I$R/arith -I$R/utils"
    S="$R/arith/fprime.c $R/arith/poly.c $R/arith/ring.c $R/arith/packing.c $R/arith/uniform.c $R/sign_ring.c $R/crt.c $R/utils/auxfunc.c $R/utils/drng.c"
    # shellcheck disable=SC2086
    $cc $F $S $R/sign.c "$src" -o "$tmp/sub" 2>"$tmp/err" &&
    $cc $F -Dring_uniform_public_x4=spec_ring_uniform_public_x4 -c $R/sign.c -o "$tmp/sign_spec.o" 2>>"$tmp/err" &&
    $cc $F $S "$tmp/sign_spec.o" "$src" -o "$tmp/spec" 2>>"$tmp/err" &&
    $cc $F -DSPEC_A=0 $S "$tmp/sign_spec.o" "$src" -o "$tmp/ctrl" 2>>"$tmp/err" ||
        { echo "NOT CONFIRMED $id: build failed for Octarine-$L"; head -5 "$tmp/err"; fail=1; continue; }
    echo "Octarine-$L"
    "$tmp/sub" cmp; c=$?
    "$tmp/sub" gen "$tmp/sub.bin" && "$tmp/spec" gen "$tmp/spec.bin" && "$tmp/ctrl" gen "$tmp/ctrl.bin" ||
        { echo "NOT CONFIRMED $id: signing failed at $L"; fail=1; continue; }
    set -- $("$tmp/sub" ver "$tmp/sub.bin");  ss=$1 ssb=$2 n=$3
    set -- $("$tmp/spec" ver "$tmp/spec.bin"); pp=$1
    set -- $("$tmp/spec" ver "$tmp/sub.bin");  sp=$1
    set -- $("$tmp/sub" ver "$tmp/spec.bin");  ps=$1
    set -- $("$tmp/sub" ver "$tmp/ctrl.bin");  cs=$1
    set -- $("$tmp/ctrl" ver "$tmp/sub.bin");  sc=$1
    echo "  submitted signatures, submitted verifier:        $ss/$n accepted (changed message: $ssb/$n)"
    echo "  Section 4 D_A signatures, Section 4 D_A verifier: $pp/$n accepted"
    echo "  submitted signatures, Section 4 D_A verifier:     $sp/$n accepted"
    echo "  Section 4 D_A signatures, submitted verifier:     $ps/$n accepted"
    echo "  control (same replacement, Dec_24 map): submitted verifier $cs/$n, control verifier on submitted signatures $sc/$n"
    if [ "$c" = 0 ] && [ "$ss" = "$n" ] && [ "$ssb" = 0 ] && [ "$pp" = "$n" ] && [ "$sp" = 0 ] && [ "$ps" = 0 ] && [ "$cs" = "$n" ] && [ "$sc" = "$n" ]; then
        echo "ATTACK $id Octarine-$L CONFIRMED: every A coefficient is Dec_24 of the Section 4 value; cross-build signatures accepted 0/$n and 0/$n, same-build $ss/$n and $pp/$n, control $cs/$n and $sc/$n"
    else
        echo "NOT CONFIRMED $id: Octarine-$L pattern differs from the expected one"; fail=1
    fi
done
exit $fail
