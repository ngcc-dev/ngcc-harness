#!/bin/sh
# hash-25-3: the reference TaiChi_Hash sizes its padded buffer as
# (msg_len_bits + 2 + RATE_BITS - 1) / RATE_BITS * RATE_BYTES in unsigned long
# long without an overflow check, and TaiChi_Padding then copies
# msg_len_bits / 8 bytes into it. For declared lengths in
# [2^64 - RATE_BITS - 1, 2^64 - 1] the sum wraps: the block is 0 bytes, or one
# rate at 2^64 - 1, and the memcpy copies about 2^61 bytes into it. Each
# reference instance is built with AddressSanitizer and called on a 4 KiB
# buffer at 2^64 - RATE_BITS - 1, 2^64 - 8 and 2^64 - 1: ASan must report the
# memcpy at the cited line writing past a 1-byte (malloc(0)) or RATE_BYTES
# block. Controls: one length below the range (2^64 - RATE_BITS - 2) the size
# does not wrap and ASan reports nothing (the 2^61-byte malloc fails); a
# 32768-bit message hashes with rc=0 and no report.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-25-3
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
printf 'int main(void){return 0;}\n' > "$tmp/t.c"
"$CC" -fsanitize=address -o "$tmp/t" "$tmp/t.c" 2>/dev/null && "$tmp/t" ||
  { echo "SKIP $ID: AddressSanitizer unavailable"; exit 77; }
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:abort_on_error=0
B=hash-25/TaiChi/Implementations/Reference_Implementation
n_ok=0; n_all=0
for v in 512:1408 768:1152 1024:896; do
  b=${v%:*}; r=${v#*:}; rb=$((r / 8)); D=$B/TaiChi-$b; f=$D/CryptHash_AlgorithmInstance.c; n_all=$((n_all + 1))
  l1=$(grep -nF "padded_len = (msg_len_bits + 2 + RATE_BITS - 1) / RATE_BITS * RATE_BYTES;" "$f" | cut -d: -f1)
  l2=$(grep -nF "memcpy(out,msg,bytes);" "$f" | cut -d: -f1)
  [ -n "$l1" ] && [ -n "$l2" ] || { echo "NOT CONFIRMED $ID: $D source changed"; exit 1; }
  rm -f "$tmp/w"
  "$CC" -O0 -g -w -fsanitize=address -U_FORTIFY_SOURCE -I"$D" -o "$tmp/w" "$here/reproduce_length_wrap.c" "$f" ||
    { echo "NOT CONFIRMED $ID: $D build failed"; exit 1; }
  ok=1
  for L in $((r + 1)):1 8:1 1:$rb; do
    k=${L%:*}; sz=${L#*:}
    "$tmp/w" $b wrap $((0 - k)) > "$tmp/o" 2>&1
    grep -q "CryptHash_AlgorithmInstance.c:$l2" "$tmp/o" &&
      grep -q "is located 0 bytes after $sz-byte region" "$tmp/o" || { ok=0; sed -n 1,5p "$tmp/o"; }
  done
  "$tmp/w" $b wrap $((0 - r - 2)) > "$tmp/o" 2>&1
  grep -q "ERROR: AddressSanitizer" "$tmp/o" && ok=0
  "$tmp/w" $b ok 32768 > "$tmp/c" 2>&1
  grep -qx "rc=0" "$tmp/c" && ! grep -q "ERROR: AddressSanitizer" "$tmp/c" || ok=0
  if [ $ok = 1 ]; then
    echo "ATTACK $ID TaiChi-$b CONFIRMED: at 2^64-$((r + 1)) and 2^64-8 bits the size at :$l1 wraps to 0 and the memcpy at :$l2 writes past a malloc(0) block; at 2^64-1 past a $rb-byte block; 2^64-$((r + 2)) and a 32768-bit message give no report"
    n_ok=$((n_ok + 1))
  else
    echo "NOT CONFIRMED $ID TaiChi-$b"; sed -n 1,3p "$tmp/c"
  fi
done
[ $n_ok = $n_all ] || exit 1
exit 0
