#!/bin/sh
# hash-33: Theorem 2's indifferentiability bound (physical p. 22) is false as
# printed for Thunder-XOF-256 and -384, whose squeezing rate r' exceeds c.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-33-3
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
command -v pdftotext >/dev/null 2>&1 || { echo "SKIP $ID: pdftotext missing"; exit 77; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# Specification: Theorem 2 hypotheses, Fig. 2 squeezing, Table 7 parameters.
pdftotext -layout -f 22 -l 22 hash-33/hash-33-spec.pdf "$tmp/p22.txt" &&
pdftotext -layout -f 12 -l 12 hash-33/hash-33-spec.pdf "$tmp/p12.txt" &&
pdftotext -layout -f 5 -l 5 hash-33/hash-33-spec.pdf "$tmp/p5.txt" || exit 2
grep -qF "Theorem 2. Assume c ≥ 3 and Q ≥ 8." "$tmp/p22.txt" ||
  { echo "NOT CONFIRMED $ID: p. 22 text changed"; exit 1; }
grep -Eq "Thunder-XOF-256 +256 +1024 +576 +1280" "$tmp/p12.txt" &&
grep -Eq "Thunder-XOF-384 +384 +768 +832 +1152" "$tmp/p12.txt" &&
grep -Eq "Thunder-XOF-512 +512 +512 +1088 +1024" "$tmp/p12.txt" ||
  { echo "NOT CONFIRMED $ID: Table 7 (p. 12) changed"; exit 1; }
grep -qF "Z[i] ← rightr0 (X)" "$tmp/p5.txt" ||
  { echo "NOT CONFIRMED $ID: Fig. 2 (p. 5) changed"; exit 1; }

rc=0
for tree in X86 ARM; do
  for n in 256 384 512; do
    D="hash-33/Thunder/Implementations and Test_vector/Thunder-$tree/Implementations/Reference_Implementation/Thunder-XOF-$n"
    for s in "store64_be(block + (i * 8), X[idx]);" \
             "extract_squeeze_block(X, squeeze_block);" \
             "X[i] ^= S[IV_LANE_NUM - 1 - i];" \
             "X[0] ^= !need_extra_zero_block;"; do
      grep -qF "$s" "$D/CryptHash_AlgorithmInstance.c" ||
        { echo "NOT CONFIRMED $ID: source line changed in $D: $s"; exit 1; }
    done
    "$CC" -O2 -w -I"$D" -o "$tmp/x$n" "$here/reproduce_xof_squeeze_bound.c" \
      "$D/CryptHash_AlgorithmInstance.c" -lm 2>"$tmp/err" ||
      { cat "$tmp/err"; echo "NOT CONFIRMED $ID: build failed ($tree XOF-$n)"; exit 1; }
    echo "[$tree reference]"
    "$tmp/x$n"; st=$?
    case "$n:$st" in
      256:0|384:0) echo "ATTACK $ID Thunder-XOF-$n ($tree) CONFIRMED: Z2 follows from Z1 and b-r' hidden bits; printed bound exceeded" ;;
      512:10) echo "control Thunder-XOF-512 ($tree): relation holds, but the guessing term stays below the printed bound" ;;
      *) echo "NOT CONFIRMED $ID: Thunder-XOF-$n ($tree) exit $st"; rc=1 ;;
    esac
  done
done
exit $rc
