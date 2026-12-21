#!/bin/sh
# hash-19-9: all four MoFang XOF trees (Reference and Optimized, 256-XOF and
# 768-XOF) compute
#   int output_blocks = (output_len_bits + B - 1) / B;
# in int (B = 256 for MoFang-256-XOF, B = 768 for MoFang-768-XOF). For a
# positive output request above INT_MAX - (B - 1) bits the sum overflows,
# output_blocks is negative, the output loop does not run, and hash_MDP /
# hash_MDPH return 0 without writing digest. MoFang-256-XOF fails from
# INT_MAX - 254 (255 values), MoFang-768-XOF from INT_MAX - 766 (767 values).
# Built with the harness flags (-O2 -fwrapv -fno-strict-aliasing) and at -O0,
# each tree hashes "abc" into a 0xA5-filled buffer: at the first failing length
# and at INT_MAX the call must return 0 and change no byte; one bit shorter it
# must write the full ~256 MiB stream (harness build; NGCC_LONG=1 adds -O0);
# 4096 bits is the small control. Peak memory ~260 MB.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-19-9
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
B=hash-19/MoFang/Implementations
IMAX=2147483647
fail=0
for tree in Reference_Implementation Optimized_Implementation; do
  for v in 256:255:256 768:767:768; do
    x=${v%%:*}; rest=${v#*:}; bm1=${rest%:*}; bb=${rest#*:}
    D=$B/$tree/MoFang-$x-XOF; f=$D/CryptHash_AlgorithmInstance.c
    l=$(grep -nF "int output_blocks = (output_len_bits + $bm1) / $bb;" "$f" | cut -d: -f1)
    [ -n "$l" ] || { echo "NOT CONFIRMED $ID: $f source changed"; exit 1; }
    first=$((IMAX - bb + 2)); good=$((first - 1))
    for flags in "-O2 -fwrapv -fno-strict-aliasing" "-O0"; do
      rm -f "$tmp/x"
      "$CC" $flags -std=gnu11 -w -I"$D" -o "$tmp/x" "$here/reproduce_xof_int_overflow.c" "$f" ||
        { echo "NOT CONFIRMED $ID: $D build failed"; exit 1; }
      ok=1
      for ob in $first $IMAX; do
        "$tmp/x" $ob > "$tmp/o" 2>&1
        grep -q "^out_bits=$ob rc=0 .* changed=0 " "$tmp/o" || { ok=0; cat "$tmp/o"; }
      done
      "$tmp/x" 4096 > "$tmp/o" 2>&1
      ch4=$(sed -n 's/.* changed=\([0-9]*\) .*/\1/p' "$tmp/o")
      grep -q "^out_bits=4096 rc=0 bytes=512 " "$tmp/o" && [ -n "$ch4" ] && [ "$ch4" -gt 490 ] || { ok=0; cat "$tmp/o"; }
      msg="4096 bits writes $ch4 of 512 non-0xA5 bytes"
      if [ "$flags" != -O0 ] || [ "${NGCC_LONG:-0}" = 1 ]; then
        "$tmp/x" $good > "$tmp/o" 2>&1
        nb=$(( (good + 7) / 8 ))
        ch=$(sed -n 's/.* changed=\([0-9]*\) .*/\1/p' "$tmp/o")
        grep -q "^out_bits=$good rc=0 bytes=$nb " "$tmp/o" && [ -n "$ch" ] && [ $((ch * 100)) -gt $((nb * 99)) ] || { ok=0; cat "$tmp/o"; }
        msg="$good bits writes $ch of $nb bytes"
      fi
      if [ $ok = 1 ]; then
        echo "ATTACK $ID $tree/MoFang-$x-XOF ($flags) CONFIRMED: output requests of $first and $IMAX bits return 0 with no byte written (int sum at :$l overflows); $msg"
      else
        echo "NOT CONFIRMED $ID $tree/MoFang-$x-XOF ($flags)"; fail=1
      fi
    done
  done
done
exit $fail
