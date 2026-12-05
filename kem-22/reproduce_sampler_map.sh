#!/bin/sh
# kem-22 (Mithril): the samplers apply Dec_b to the XOF fields, which the
# Section 4 sampling formulas do not.  Builds reproduce_sampler_map.c against
# the unmodified reference tree of each level, compares the coefficients, and
# cross-decapsulates between the submitted build and builds whose D_A (or D_s)
# follows Section 4 as written; a build with the same replacement plumbing but
# the code's map is the control.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-22-2
cc=${CC:-gcc}
src="$here/reproduce_sampler_map.c"
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: no C compiler ($cc)"; exit 77; }
[ -f "$src" ] || { echo "NOT CONFIRMED $id: driver $src missing"; exit 1; }

r0=kem-22/Implementations/Reference_Implementation/Mithril-128
grep -qF 'r->coeffs[8 * i + 0] = (uint16_t)((4095 - c0) & 0x1fff);' "$r0/arith/packing.c" &&
grep -qF 'r->coeffs[4 * i + 0] = (uint16_t)((1 - (x & 0x3)) & qmask);' "$r0/arith/packing.c" &&
grep -qF 'poly_unpack(r[i], buf + i*outlen, bitlen);' "$r0/arith/uniform.c" ||
    { echo "NOT CONFIRMED $id: cited source lines changed"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
fail=0
for L in 128 256 512; do
    R=kem-22/Implementations/Reference_Implementation/Mithril-$L
    F="-O2 -w -DNDEBUG -DRRLWR_SECURITY_LEVEL=$L -I$R -I$R/arith -I$R/utils"
    S="$R/arith/poly.c $R/arith/packing.c $R/arith/uniform.c $R/kem.c $R/utils/auxfunc.c $R/utils/drng.c"
    ok=1
    # shellcheck disable=SC2086
    $cc $F $S $R/arith/ring.c $R/pke.c "$src" -o "$tmp/sub" 2>"$tmp/err" || ok=0
    for v in "specA 1 0" "specS 0 1" "ctrl 0 0"; do
        set -- $v
        # shellcheck disable=SC2086
        $cc $F -Dring_uniform_Awin_base=spec_Awin_base -c $R/arith/ring.c -o "$tmp/ring_$1.o" 2>>"$tmp/err" &&
        $cc $F -Dring_uniform=spec_ring_uniform -c $R/pke.c -o "$tmp/pke_$1.o" 2>>"$tmp/err" &&
        $cc $F -DSPEC_A=$2 -DSPEC_S=$3 $S "$tmp/ring_$1.o" "$tmp/pke_$1.o" "$src" -o "$tmp/$1" 2>>"$tmp/err" || ok=0
    done
    [ $ok = 1 ] || { echo "NOT CONFIRMED $id: build failed for Mithril-$L"; head -5 "$tmp/err"; fail=1; continue; }
    echo "Mithril-$L"
    "$tmp/sub" cmp; c=$?
    for b in sub specA specS ctrl; do "$tmp/$b" gen "$tmp/$b.bin" || { echo "NOT CONFIRMED $id: $b gen failed"; fail=1; continue 2; }; done
    set -- $("$tmp/sub" dec "$tmp/sub.bin"); base=$1 n=$3
    echo "  submitted keygen+encaps, submitted decaps: keys agree $base/$n"
    good=1
    [ "$c" = 0 ] && [ "$base" = "$n" ] || good=0
    for b in specA specS ctrl; do
        set -- $("$tmp/$b" dec "$tmp/$b.bin");  self=$1
        set -- $("$tmp/sub" dec "$tmp/$b.bin"); x1=$1 r1=$2
        set -- $("$tmp/$b" dec "$tmp/sub.bin"); x2=$1 r2=$2
        echo "  $b: own round trip $self/$n; $b encaps -> submitted decaps $x1/$n (kem_dec returned 0: $r1/$n); submitted encaps -> $b decaps $x2/$n (returned 0: $r2/$n)"
        [ "$self" = "$n" ] || good=0
        if [ "$b" = ctrl ]; then [ "$x1" = "$n" ] && [ "$x2" = "$n" ] || good=0
        else [ "$x1" = 0 ] && [ "$x2" = 0 ] && [ "$r1" = "$n" ] && [ "$r2" = "$n" ] || good=0
        fi
    done
    if [ $good = 1 ]; then
        echo "ATTACK $id Mithril-$L CONFIRMED: every A and s coefficient is Dec_b of the Section 4 field; Section 4 D_A or D_s builds agree with the submitted build 0/$n in either direction (implicit rejection), control $n/$n"
    else
        echo "NOT CONFIRMED $id: Mithril-$L pattern differs from the expected one"; fail=1
    fi
done
exit $fail
