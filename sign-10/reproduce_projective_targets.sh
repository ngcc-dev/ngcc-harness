#!/bin/sh
# sign-10-3: Facto-DSA hash targets only need to agree up to a scalar.
# The public map is homogeneous cubic, so P(l*z) = l^3*P(z), and l -> l^3 is a bijection of
# F_q^* (q - 1 = 65518 is prime to 3). A signature on target h gives one on every c*h.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-10-3
CC=${CC:-gcc}
I="sign-10/Implementations and Test_Vectors/Implementations"
W="$here/reproduce_projective_targets.c"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
command -v awk >/dev/null 2>&1 || { echo "SKIP $ID: awk not found"; exit 77; }
[ -f "$W" ] || { echo "SKIP $ID: $W not found"; exit 77; }
[ -d "$I" ] || { echo "SKIP $ID: $I not found"; exit 77; }

# Verifier predicate in all nine trees: P(z) from cubic monomials only, compared with the
# unsalted target xof_field(pkh, M).
for t in Reference Optimized Resource; do
  for L in 128 256 512; do
    f="$I/${t}_Implementation/Facto-DSA-$L/SIG_AlgorithmInstance.c"
    for s in 'static int eval_public_key(const unsigned char *pk, const fe_t *z, fe_t *out)' \
             '    if (xof_field(pkh, m, m_len_bytes, h) != 0) {' \
             '    if (eval_public_key(pk, zvec, pz) != 0) {' \
             '        if (pz[i] != h[i]) {'; do
      grep -Fq -- "$s" "$f" || { echo "NOT CONFIRMED $ID: source line changed in $f: $s"; exit 1; }
    done
    grep -Fxq '#define FACTO_Q 65519u' "$I/${t}_Implementation/Facto-DSA-$L/SIG_AlgorithmInstance.h" ||
      { echo "NOT CONFIRMED $ID: q changed in $t $L"; exit 1; }
  done
done
grep -Fq '                fe_t zijk = f_mul(zij, z[k]);' "$I/Reference_Implementation/Facto-DSA-128/SIG_AlgorithmInstance.c" ||
  { echo "NOT CONFIRMED $ID: reference cubic monomial line changed"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
simd=""
if [ "$(uname -m)" = x86_64 ] && grep -qw avx2 /proc/cpuinfo 2>/dev/null; then simd="-DFACTO_SIMD_AVX2=1 -march=x86-64 -mavx2"; fi

fail=0
# 1. Submitted parameter sets: one honest signature per key, then 64 target scalars c.
for t in Reference Optimized Resource; do
  case $t in Reference) fl="-O2";; Optimized) fl="-O3 $simd";; Resource) fl="-Os $simd";; esac
  for L in 128 256 512; do
    D="$I/${t}_Implementation/Facto-DSA-$L"
    # shellcheck disable=SC2086
    $CC -std=c99 $fl -w -I"$D" -DFACTO_SRC="\"$PWD/$D/SIG_AlgorithmInstance.c\"" "$W" "$D/auxfunc.c" "$D/drng.c" \
      -o "$tmp/s" || { echo "NOT CONFIRMED $ID: build failed ($t $L)"; exit 1; }
    out=$("$tmp/s" scale 1) || { echo "NOT CONFIRMED $ID: $t $L: $out"; exit 1; }
    set -- $out
    if [ "$1" = S ] && [ "$2" = 64 ] && [ "$3" = 64 ] && [ "$4" = 0 ] && [ "$5" = 64 ] && [ "$6" = 0 ] &&
       [ "$7" = 0 ] && [ "$8" != 0 ]; then
      echo "Facto-DSA-$L $t: P(c^(1/3) z) = c h(M) for $2/$3 scalars c; scaled z rejected on M $5/$3;" \
           "l -> l^3 bijective on F_q^*; honest rc $7, bit-flipped rc $8"
    else
      echo "Facto-DSA-$L $t: unexpected result: $out"; fail=1
    fi
  done
done

# 2. Reduced end-to-end transfer: the unmodified reference source with FACTO_N/FACTO_M forced
#    smaller through a header whose include guard pre-empts the shipped one.
if [ "${NGCC_LONG:-0}" = 1 ]; then n=3; m=4; k=33554432; else n=2; m=3; k=262144; fi
H="$I/Reference_Implementation/Facto-DSA-128/SIG_AlgorithmInstance.h"
D="$I/Reference_Implementation/Facto-DSA-128"
sed -e "s/^#define FACTO_N 10\$/#define FACTO_N $n/" -e "s/^#define FACTO_M 13\$/#define FACTO_M $m/" "$H" > "$tmp/reduced.h"
grep -Fxq "#define FACTO_N $n" "$tmp/reduced.h" && grep -Fxq "#define FACTO_M $m" "$tmp/reduced.h" ||
  { echo "NOT CONFIRMED $ID: reduced header not generated"; exit 1; }
$CC -std=c99 -O2 -w -include "$tmp/reduced.h" -I"$D" -DFACTO_SRC="\"$PWD/$D/SIG_AlgorithmInstance.c\"" "$W" \
  "$D/auxfunc.c" "$D/drng.c" -o "$tmp/r" || { echo "NOT CONFIRMED $ID: reduced build failed"; exit 1; }
out=$("$tmp/r" collide 1 "$k") || { echo "NOT CONFIRMED $ID: reduced run: $out"; exit 1; }
set -- $out
classes=$(awk -v m="$m" 'BEGIN { q = 65519; printf "%.1f", (m - 1) * log(q) / log(2) }')
echo "reduced n=$2 m=$3 (2^$classes target classes): $4 messages, $5 pairs with proportional targets, $6 with equal targets"
if [ "$1" = C ] && [ "$2" = "$n" ] && [ "$3" = "$m" ] && [ "$9" != "-" ] && [ "${10}" = 0 ] && [ "${11}" != 0 ] &&
   [ "${12}" != 0 ] && [ "${13}" = 0 ]; then
  echo "  signed message #$7 once (verifies, rc ${13}); its target times c = $9 is message #$8's target;"
  echo "  c^(1/3) * signature: sig_verify on #$8 rc ${10} (never signed); unscaled on #$8 rc ${11}; scaled on #$7 rc ${12}"
else
  echo "reduced transfer failed: $out"; fail=1
fi

# 3. Birthday cost at 50% success, in target evaluations: equal targets (q^m points) and
#    proportional targets ((q^m - 1)/(q - 1) classes).
below=""
for p in "128 13" "256 32" "512 62"; do
  set -- $p
  r=$(awk -v m="$2" -v lvl="$1" 'BEGIN { q = 65519; l = log(q) / log(2); c = log(2 * log(2)) / log(2);
        e = (c + m * l) / 2; pr = (c + m * l - log(q - 1) / log(2)) / 2;
        printf "%.2f %.2f %d", e, pr, (pr < lvl) }')
  set -- "$1" "$2" $r
  echo "Facto-DSA-$1 (m=$2): equal-target collision 2^$3, proportional-target collision 2^$4 target evaluations"
  [ "$5" = 1 ] && below="$below $1"
  eval "cost$1=$4"
done
[ "$below" = " 128 256 512" ] || { echo "NOT CONFIRMED $ID: expected all three sets below their level, got:$below"; exit 1; }
[ "$fail" = 0 ] || { echo "NOT CONFIRMED $ID: see above"; exit 1; }
echo "ATTACK $ID Facto-DSA-256 CONFIRMED: a signature transfers to any message whose target is a scalar multiple, so a 50% collision costs 2^$cost256 target evaluations, below 256 (2^$cost128 at -128, 2^$cost512 at -512)"
exit 0
