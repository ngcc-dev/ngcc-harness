#!/bin/sh
# sign-10-4: Facto-DSA signing time is correlated with a secret linear form.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-10-4
CC=${CC:-gcc}
N=${N:-20000}
[ "${NGCC_LONG:-0}" = 1 ] && N=60000
D="sign-10/Implementations and Test_Vectors/Implementations/Reference_Implementation/Facto-DSA-128"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
command -v awk >/dev/null 2>&1 || { echo "SKIP $ID: awk not found"; exit 77; }
f="$D/SIG_AlgorithmInstance.c"
for s in '    for (int trial = 0; trial < FACTO_RMAX; trial++) {' \
         '            fe_t scale = 1;' \
         '            if (sc != 0 && random_nonzero_fe(&scale) != 0) {' \
         '        Y[i] = f_mul(ainv, Y[i]);' \
         '    poly_one(b);'; do
  grep -Fxq -- "$s" "$f" || { echo "NOT CONFIRMED $ID: source line changed: $s"; exit 1; }
done
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
# Makefile flags: -std=c99 -O2 -Wall -Wextra -Wpedantic
for s in SIG_AlgorithmInstance auxfunc drng; do
  $CC -std=c99 -O2 -I"$D" -c "$D/$s.c" -o "$tmp/$s.o" || { echo "NOT CONFIRMED $ID: build failed"; exit 1; }
done
$CC -std=c99 -O2 -I"$D" -c "$here/reproduce_signing_timing.c" -o "$tmp/w.o" &&
$CC -o "$tmp/w" "$tmp/w.o" "$tmp/SIG_AlgorithmInstance.o" "$tmp/auxfunc.o" "$tmp/drng.o" ||
  { echo "NOT CONFIRMED $ID: build failed"; exit 1; }
out=$("$tmp/w" "$N") || { echo "NOT CONFIRMED $ID: $out"; exit 1; }
set -- $out
[ "$1" = R ] || { echo "NOT CONFIRMED $ID: unexpected output $out"; exit 1; }
echo "$2 honest signatures verified; median signing time $8 us"
echo "secret form (S z)_(2n-1) = 1: all $3/$2, fastest 1% $5/$4, fastest 5% $7/$6"
z=$(awk -v n="$2" -v k="$3" -v m="$4" -v j="$5" 'BEGIN { p = k / n; printf "%.1f", (j - m * p) / sqrt(m * p * (1 - p)) }')
echo "binomial z of the fastest 1% against the overall rate: $z"
if awk -v z="$z" 'BEGIN { exit !(z >= 4) }'; then
  echo "ATTACK $ID Facto-DSA-128 CONFIRMED: the fastest 1% of signatures satisfy the secret equation $5/$4 times against an overall rate of $3/$2 (z = $z)"
  exit 0
fi
echo "NOT CONFIRMED $ID: no timing enrichment (z = $z)"
exit 1
