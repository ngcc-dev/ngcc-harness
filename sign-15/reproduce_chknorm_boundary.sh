#!/bin/sh
# sign-15-21: poly_chknorm negates with t ^= (t >> 31), a one's complement, so
# every negative centred coefficient is measured as |x| + 1. A coefficient
# equal to -(B - 1) fails ||.||_inf < B although +(B - 1) passes.
#   Source: one poly_chknorm in all eight trees; sig_verify and sig_sign check
#   z against GAMMA1 - BETA1 with it.
#   Runtime, all four sets (reference): exhaustive over [0, mod) for the three
#   bounds the code uses; exactly one value, -(B - 1), is wrongly rejected and
#   none is wrongly accepted.
#   Runtime, ATLAS-128 (optimized, Makefile flags): the submitted signer never
#   outputs z = -(B - 1), and its signatures all verify. A copy whose only
#   change is a two's-complement negation in poly.c stands for a signer that
#   follows Algorithm 2; the submitted reference and optimized verifiers reject
#   exactly its signatures that contain z = -(B - 1), which the corrected copy
#   accepts.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-15-21
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2 (optimized tree)"; exit 77; }
I=sign-15/Implementation
drv="$here/reproduce_chknorm_boundary.c"
[ -f "$drv" ] || bad "driver missing"
fn() { tr -d '\r' <"$1" | sed -n '/^int poly_chknorm(/,/^}/p'; }
want=$(fn $I/Reference_Implementation/lwrdsa128/poly.c)
echo "$want" | grep -q 't ^= (t >> 31);' || bad "one's-complement negation not found"
for tr in Reference Optimized; do
    for s in 128 192 256 512; do
        [ "$(fn $I/${tr}_Implementation/lwrdsa$s/poly.c)" = "$want" ] || bad "$tr lwrdsa$s poly_chknorm differs"
        grep -c 'polyvecl_chknorm(&z, GAMMA1 - BETA1, Q)' $I/${tr}_Implementation/lwrdsa$s/SIG_lwrdsa$s.c |
            grep -qx 2 || bad "$tr lwrdsa$s: z is not checked with poly_chknorm in both sig_sign and sig_verify"
    done
done
echo 'source: one poly_chknorm (t ^= (t >> 31)) in all eight trees; sig_sign and sig_verify check z against GAMMA1 - BETA1 with it'

t=$(mktemp -d) || exit 2
trap 'rm -rf -- "$t"' EXIT HUP INT TERM
src='polyvec.c packing.c rounding.c auxfunc.c drng.c'
for s in 128 192 256 512; do
    d=$I/Reference_Implementation/lwrdsa$s
    (cd $d && gcc -std=c99 -O2 -w -I. -DATLAS_LABEL="\"ATLAS-$s\"" -o "$t/u$s" "$drv" SIG_lwrdsa$s.c poly.c $src) \
        >"$t/cc" 2>&1 || { tail -20 "$t/cc"; bad "lwrdsa$s build failed"; }
    "$t/u$s" unit >"$t/o" || bad "lwrdsa$s unit run failed"
    cat "$t/o"
    [ "$(grep -c 'wrongly rejected 1 .*wrongly accepted 0$' "$t/o")" = 3 ] || bad "lwrdsa$s: not exactly -(B-1) rejected for each bound"
    grep 'z (verify' "$t/o" | grep -q "first $(( $(sed -n 's/.*z (verify, sign): B=\([0-9]*\) mod=\([0-9]*\).*/\2 - (\1 - 1)/p' "$t/o") ))" ||
        bad "lwrdsa$s: the wrongly rejected z value is not mod - (B - 1)"
done
echo 'unit: at every set and bound only -(B - 1) is wrongly rejected; no out-of-bound value is accepted'

o=$I/Optimized_Implementation/lwrdsa128
r=$I/Reference_Implementation/lwrdsa128
sed 's/t ^= (t >> 31);/t = (t ^ (t >> 31)) - (t >> 31);/' $o/poly.c >"$t/poly.c"
grep -q 't = (t ^ (t >> 31)) - (t >> 31);' "$t/poly.c" || bad "patch failed"
OF='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99'
(cd $o && gcc $OF -w -I. -DATLAS_LABEL='"submitted optimized ATLAS-128"' -o "$t/so" "$drv" SIG_lwrdsa128.c poly.c $src) >"$t/cc" 2>&1 &&
(cd $o && gcc $OF -w -I. -DATLAS_LABEL='"corrected optimized ATLAS-128"' -o "$t/fo" "$drv" SIG_lwrdsa128.c "$t/poly.c" $src) >>"$t/cc" 2>&1 &&
(cd $r && gcc -std=c99 -O2 -w -I. -DATLAS_LABEL='"submitted reference ATLAS-128"' -o "$t/sr" "$drv" SIG_lwrdsa128.c poly.c $src) >>"$t/cc" 2>&1 ||
    { tail -20 "$t/cc"; bad "ATLAS-128 builds failed"; }

"$t/so" sign "$t/s1" 129 5 1000 >"$t/l1" & "$t/so" sign "$t/s2" 130 5 1000 >"$t/l2" & wait
"$t/fo" sign "$t/f1" 129 5 1000 >"$t/l3" & "$t/fo" sign "$t/f2" 130 5 1000 >"$t/l4" & wait
cat "$t/l1" "$t/l2" "$t/l3" "$t/l4"
grep -q ' 0 equal -(B-1), 0 signatures' "$t/l1" && grep -q ' 0 equal -(B-1), 0 signatures' "$t/l2" ||
    bad "the submitted signer output z = -(B - 1)"
cat "$t/s1" "$t/s2" >"$t/s"; cat "$t/f1" "$t/f2" >"$t/f"
nf=$(cat "$t/l3" "$t/l4" | sed 's/.*, \([0-9]*\) signatures with.*/\1/' | awk '{n += $1} END {print n}')
[ "$nf" -gt 0 ] || bad "no corrected signature has z = -(B - 1) (choose other seeds)"
v=$("$t/so" verify "$t/s") && echo "$v" || bad "verify failed"
echo "$v" | grep -q 'accepted 10000/10000' || bad "the submitted verifier rejected a submitted signature"
for b in so sr; do
    v=$("$t/$b" verify "$t/f") && echo "$v" || bad "verify failed"
    echo "$v" | grep -q "accepted $((10000 - nf))/10000 (0 of them with a -(B-1) coefficient); rejected $nf with a -(B-1) coefficient, 0 others" ||
        bad "$b: rejections are not exactly the signatures with z = -(B - 1)"
done
v=$("$t/fo" verify "$t/f") && echo "$v" || bad "verify failed"
echo "$v" | grep -q 'accepted 10000/10000' || bad "the corrected verifier rejected a corrected signature"
echo "ATTACK $ID: the submitted ATLAS verifiers reject $nf of 10000 signatures whose ||z||_inf < GAMMA1 - BETA1, each with a coefficient -(B - 1); nothing out of bound is accepted: CONFIRMED"
exit 0
