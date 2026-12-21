#!/bin/sh
# hash-18-7: the Megascon XOF squeeze computes
#   int output_blocks = (output_len_bits + rate*8 - 1) / (rate*8);
# in int. For a positive output request above INT_MAX - (8*rate - 1) bits the
# sum overflows, output_blocks is negative, the squeeze loop does not run, and
# hash_sponge returns 0. MEGASCON-512-XOF (rate 128 bytes) fails from
# INT_MAX - 1022 (1023 values), MEGASCON-384-XOF (rate 160 bytes) from
# INT_MAX - 1278 (1279 values). Built with the harness flags
# (-O2 -fwrapv -fno-strict-aliasing) and at the source default (no -O), each
# XOF hashes "abc" into a 0xA5-filled buffer: at the first failing length and
# at INT_MAX the call must return 0 and change no byte; one bit shorter it must
# write the whole stream (control, about 256 MiB, harness build; NGCC_LONG=1
# adds it for -O0); a 4096-bit request is the small control. Peak memory ~260 MB.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-18-7
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
B=hash-18/Megascon/Implementations/Reference_Implementation
IMAX=2147483647
fail=0
for v in 512:1024 384:1280; do
  x=${v%:*}; r8=${v#*:}; D=$B/MEGASCON-$x-XOF; f=$D/CryptHash_AlgorithmInstance.c
  l=$(grep -nF "int output_blocks = (output_len_bits + rate*8 - 1) / (rate*8);" "$f" | cut -d: -f1)
  [ -n "$l" ] || { echo "NOT CONFIRMED $ID: $f source changed"; exit 1; }
  first=$((IMAX - r8 + 2)); good=$((first - 1))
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
      echo "ATTACK $ID MEGASCON-$x-XOF ($flags) CONFIRMED: output requests of $first and $IMAX bits return 0 with no byte written (int sum at :$l overflows); $msg"
    else
      echo "NOT CONFIRMED $ID MEGASCON-$x-XOF ($flags)"; fail=1
    fi
  done
done
exit $fail
