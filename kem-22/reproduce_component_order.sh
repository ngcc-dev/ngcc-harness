#!/bin/sh
# kem-22 (component order): Section 4 ("Message space", physical p. 21) packs
# the l message and c_m components in descending x-degree order (v_i =
# g_{k-1-i}); the round-1 reference ring.c writes x-degree i to slot
# i - (k - l), i.e. ascending, in encryption and decryption.
#   1. "degrees": multiplies b*s' out by schoolbook in (Z[y]/(y^n+1))[x]/(x^k-y-2)
#      and reports which x-degree each c_m slot of the submitted pke_encrypt holds.
#   2. Interoperability: a build whose two ring.c loops use slot k-1-i (the
#      specified order; scratch copy of ring.c, two lines changed) against the
#      submitted build, 200 KEM sessions per direction (both derive one key pair).
# Mithril-128 (l = 1) is the control: the two orders coincide. About 10 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-22-3
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
drv=$here/reproduce_component_order.c
[ -f "$drv" ] || bad "driver $drv missing"
R=kem-22/Implementations/Reference_Implementation
for L in 128 256 512; do
    n=$(grep -cF 'unsigned int out = (unsigned int)(i - row_min);' "$R/Mithril-$L/arith/ring.c")
    [ "$n" = 2 ] || bad "Mithril-$L ring.c differs from the archive ($n)"
done
grep -Fq 'int out = i - row_min;' kem-22/Implementations/Optimized_Implementation/Mithril-256/arith/ring.c ||
    bad "optimized ring.c differs from the archive"
echo 'source: reference ring.c writes slot i - row_min in both message loops (all three sets)'
N=200
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
status=0
for L in 128 256 512; do
    D="$R/Mithril-$L"
    sed 's/unsigned int out = (unsigned int)(i - row_min);/unsigned int out = (unsigned int)(RRLWR_K - 1 - i);/' \
        "$D/arith/ring.c" >"$scratch/ring_spec$L.c"
    [ "$(grep -cF '(RRLWR_K - 1 - i);' "$scratch/ring_spec$L.c")" = 2 ] || bad "Mithril-$L: spec-order copy not made"
    F="-O2 -w -DRRLWR_SECURITY_LEVEL=$L -DNDEBUG -I$D -I$D/utils -I$D/arith"
    common="$D/arith/poly.c $D/arith/packing.c $D/arith/uniform.c $D/pke.c $D/kem.c $D/utils/auxfunc.c $D/utils/drng.c"
    gcc $F $common "$D/arith/ring.c" "$drv" -o "$scratch/ship$L" 2>"$scratch/cc" &&
        gcc $F $common "$scratch/ring_spec$L.c" "$drv" -o "$scratch/spec$L" 2>>"$scratch/cc" ||
        { cat "$scratch/cc"; bad "Mithril-$L build failed"; }
    d=$("$scratch/ship$L" degrees) || bad "Mithril-$L degrees run failed"
    echo "$d" | sed "s/^/Mithril-$L submitted: /"
    ds=$("$scratch/spec$L" degrees | tail -1)
    echo "Mithril-$L spec-order build: $ds"
    for e in ship spec; do "$scratch/$e$L" enc $N >"$scratch/ct_$e$L" || bad "Mithril-$L $e enc failed"; done
    for p in ship:ship spec:spec spec:ship ship:spec; do
        r=$("$scratch/${p#*:}$L" dec <"$scratch/ct_${p%:*}$L")
        case $r in *same_pk=1) ;; *) bad "Mithril-$L ${p}: key pairs differ ($r)" ;; esac
        a=${r#agree=}; a=${a%%/*}
        echo "  Mithril-$L enc=${p%:*} dec=${p#*:}: $a/$N"
        eval "a_$(echo $p | tr : _)=$a"
    done
    [ "$a_ship_ship" = $N ] && [ "$a_spec_spec" = $N ] || { echo "NOT CONFIRMED $ID Mithril-$L: self-agreement controls failed"; status=1; continue; }
    if [ "$L" = 128 ]; then
        case $d in *order=both*) ;; *) echo "NOT CONFIRMED $ID Mithril-128: control order"; status=1 ;; esac
        [ "$a_spec_ship" = $N ] && [ "$a_ship_spec" = $N ] && echo "  control Mithril-128: l = 1, orders coincide, $N/$N both ways" ||
            { echo "NOT CONFIRMED $ID Mithril-128: control interop"; status=1; }
    else
        case "$d|$ds" in *order=ascending*'|'*order=descending*) ;; *) echo "NOT CONFIRMED $ID Mithril-$L: order check"; status=1; continue ;; esac
        if [ "$a_spec_ship" = 0 ] && [ "$a_ship_spec" = 0 ]; then
            echo "ATTACK $ID Mithril-$L CONFIRMED: c_m slots hold ascending x-degrees; a build with the specified descending order agrees on 0 of $N shared secrets in each direction"
        else echo "NOT CONFIRMED $ID Mithril-$L: interop $a_spec_ship/$a_ship_spec"; status=1; fi
    fi
done
exit "$status"
