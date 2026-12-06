#!/bin/sh
# hash-07: one round of Dragon-p has linear approximations with correlation 1,
# against Table 8's certified one-round bound |C| <= 2^-1 (physical p. 25).
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-07-4
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
command -v pdftotext >/dev/null 2>&1 || { echo "SKIP $ID: pdftotext missing"; exit 77; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# Specification: the one-round linear claim (p. 25) and the round function (pp. 6-7).
pdftotext -layout -f 25 -l 25 hash-07/hash-07-spec.pdf "$tmp/p25.txt" &&
pdftotext -layout -f 6 -l 7 hash-07/hash-07-spec.pdf "$tmp/p6.txt" || exit 2
grep -qF "the best one-round trail has absolute corre-" "$tmp/p25.txt" &&
grep -Eq "^ +1 +2−1 +\|C\| ≤ 2−1$" "$tmp/p25.txt" &&
grep -qF "The UNSAT entries provide certiﬁed bounds within the exact model." "$tmp/p25.txt" ||
  { echo "NOT CONFIRMED $ID: p. 25 (Table 8) text changed"; exit 1; }
grep -qF "(ra , rb , rc , rd , re ) = (1, 10, 24, 33, 49)" "$tmp/p6.txt" &&
grep -qF "ϕ = Col ◦ Diag." "$tmp/p6.txt" ||
  { echo "NOT CONFIRMED $ID: Section 2.4 (pp. 6-7) text changed"; exit 1; }

D="hash-07/Dragon/Implementations and Test_vector/Dragon-x86/Implementations/Reference_Implementation/Dragon-512"
for s in "static const int ra = 1, rb = 10, rc = 24, rd = 33, re = 49;" \
         "Update(&S[0][4], &S[1][0], &S[2][1], &S[3][2], &S[4][3]);" \
         "Update(&S[4][0], &S[4][1], &S[4][2], &S[4][3], &S[4][4]);" \
         "#define TOTAL_ROUNDS 16"; do
  grep -qF "$s" "$D/CryptHash_AlgorithmInstance.c" ||
    { echo "NOT CONFIRMED $ID: reference line changed: $s"; exit 1; }
done
"$CC" -O2 -w -I"$D" -o "$tmp/chk" "$here/reproduce_one_round_linear.c" "$D/CryptHash_AlgorithmInstance.c" -lm ||
  { echo "NOT CONFIRMED $ID: build failed"; exit 1; }
"$tmp/chk" > "$tmp/out"; st=$?
cat "$tmp/out"
[ $st = 0 ] || { echo "NOT CONFIRMED $ID: checker exit $st"; exit 1; }
grep -q "alpha as reported: yes" "$tmp/out" &&
grep -q "exactly 3 correlation +-1 approximations" "$tmp/out" &&
grep -q "two rounds: none" "$tmp/out" &&
grep -q "1 round C = +1.000000" "$tmp/out" ||
  { echo "NOT CONFIRMED $ID: see output above"; exit 1; }
echo "ATTACK $ID Dragon-p CONFIRMED: R_0 has exactly three nonzero linear approximations with |C| = 1 (proved by exact mask propagation; all additions weight 0), against the certified one-round |C| <= 2^-1 of Table 8"
exit 0
