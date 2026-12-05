#!/bin/sh
# hash-07: Theorem 2's indifferentiability bound (physical p. 21) is false as
# printed for Dragon-XOF-256 and -384, whose squeezing rate r' exceeds c.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-07-3
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
command -v pdftotext >/dev/null 2>&1 || { echo "SKIP $ID: pdftotext missing"; exit 77; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# Specification: Theorem 2 hypotheses, Fig. 1 squeezing, Table 6 parameters.
pdftotext -layout -f 21 -l 21 hash-07/hash-07-spec.pdf "$tmp/p21.txt" &&
pdftotext -layout -f 13 -l 13 hash-07/hash-07-spec.pdf "$tmp/p13.txt" &&
pdftotext -layout -f 5 -l 5 hash-07/hash-07-spec.pdf "$tmp/p5.txt" || exit 2
for s in "Theorem 2. Assume c ≥ 3 and Q ≥ 8." ; do
  grep -qF "$s" "$tmp/p21.txt" || { echo "NOT CONFIRMED $ID: p. 21 text changed: $s"; exit 1; }
done
grep -Eq "Dragon-XOF-256 +256 +1024 +576 +1280" "$tmp/p13.txt" &&
grep -Eq "Dragon-XOF-384 +384 +768 +832 +1152" "$tmp/p13.txt" &&
grep -Eq "Dragon-XOF-512 +512 +512 +1088 +1024" "$tmp/p13.txt" ||
  { echo "NOT CONFIRMED $ID: Table 6 (p. 13) changed"; exit 1; }
grep -qF "Z[i] ← rightr0 (X)" "$tmp/p5.txt" ||
  { echo "NOT CONFIRMED $ID: Fig. 1 (p. 5) changed"; exit 1; }

rc=0
for tree in x86 ARM; do
  for n in 256 384 512; do
    D="hash-07/Dragon/Implementations and Test_vector/Dragon-$tree/Implementations/Reference_Implementation/Dragon-XOF-$n"
    for s in "store64_be(block + (i * 8), X[idx % 5][idx / 5]);" \
             "extract_squeeze_block(X, squeeze_block);" \
             "X[i % 5][i / 5] ^= S[IV_LANE_NUM - 1 - i];"; do
      grep -qF "$s" "$D/CryptHash_AlgorithmInstance.c" ||
        { echo "NOT CONFIRMED $ID: source line changed in $D: $s"; exit 1; }
    done
    "$CC" -O2 -w -I"$D" -o "$tmp/x$n" "$here/reproduce_xof_squeeze_bound.c" \
      "$D/CryptHash_AlgorithmInstance.c" -lm 2>"$tmp/err" ||
      { cat "$tmp/err"; echo "NOT CONFIRMED $ID: build failed ($tree XOF-$n)"; exit 1; }
    echo "[$tree reference]"
    "$tmp/x$n"; st=$?
    case "$n:$st" in
      256:0|384:0) echo "ATTACK $ID Dragon-XOF-$n ($tree) CONFIRMED: Z2 follows from Z1 and b-r' hidden bits; printed bound exceeded" ;;
      512:10) echo "control Dragon-XOF-512 ($tree): relation holds, but the guessing term stays below the printed bound" ;;
      *) echo "NOT CONFIRMED $ID: Dragon-XOF-$n ($tree) exit $st"; rc=1 ;;
    esac
  done
done
exit $rc
