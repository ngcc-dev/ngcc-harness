#!/bin/sh
# sign-15-2 extension: MORNING-ATLAS unpack_sig sets h->vec[i].coeffs[pos] = 1 for each listed
# position (packing.c, one file shared by the reference and optimized trees) and checks neither
# that positions increase nor that they are distinct. Swapping two used positions of one
# polynomial, or repeating the last position and raising the cumulative counts, gives a
# byte-distinct signature with the same hint vector, which the verifier accepts. The unused-slot
# trigger of sign-15-2 is checked as well, in both trees.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-15-2
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: CPU lacks AVX2 (optimized tree)"; exit 77; }
I=sign-15/Implementation
drv=$here/reproduce_hint_order.c
[ -f "$drv" ] || bad "driver missing"
for s in 128 192 256 512; do
    r=$I/Reference_Implementation/lwrdsa$s/packing.c o=$I/Optimized_Implementation/lwrdsa$s/packing.c
    cmp -s "$r" "$o" || bad "lwrdsa$s reference and optimized packing.c differ"
    if [ $s = 512 ]; then l='h->vec[i].coeffs[h_coeffs[j]] = 1;'; else l='h->vec[i].coeffs[sig[j]] = 1;'; fi
    grep -qF "$l" "$r" || bad "lwrdsa$s packing.c lacks: $l"
done
echo 'source: unpack_sig writes h->vec[i].coeffs[position] = 1 with no order or duplicate check; one packing.c per set in both trees'
t=$(mktemp -d) || exit 2
trap 'rm -rf -- "$t"' EXIT HUP INT TERM
src='polyvec.c packing.c poly.c rounding.c auxfunc.c drng.c'
for s in 128 192 256 512; do
    # Makefile CFLAGS: reference -std=c99 -O2; optimized -O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99
    (cd $I/Reference_Implementation/lwrdsa$s && gcc -std=c99 -O2 -w -DTREE='"reference"' -I. -o "$t/r$s" "$drv" SIG_lwrdsa$s.c $src) &
    (cd $I/Optimized_Implementation/lwrdsa$s && gcc -O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -w \
        -DTREE='"optimized"' -I. -o "$t/o$s" "$drv" SIG_lwrdsa$s.c $src) &
    wait
    [ -x "$t/r$s" ] && [ -x "$t/o$s" ] || bad "lwrdsa$s build failed"
    for x in r o; do
        "$t/$x$s" 20 >"$t/out" 2>&1; rc=$?
        cat "$t/out"
        [ $rc = 0 ] || bad "lwrdsa$s ($x): a variant was rejected, the control accepted, or a variant verified for another message"
    done
    echo "ATTACK $ID lwrdsa$s CONFIRMED: reordered and duplicated hint positions verify in the reference and optimized trees"
done
exit 0
