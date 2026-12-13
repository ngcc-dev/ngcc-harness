#!/bin/sh
# hash-03-2: pad_message rounds msg_len_bits + 1 up to a multiple of 736
# bits in uint64_t without an overflow check. For declared lengths in
# [2^64 - 512, 2^64 - 1] the sum wraps to 224 bits, calloc gets 1 byte, and
# memcpy copies msg_len_bits / 8 (about 2^61) bytes into it. Each tree is built
# with AddressSanitizer and called on a 4 KiB buffer at both ends of the range:
# ASan must report the memcpy at the cited line with the destination "0 bytes
# after" a 1-byte block. One length below the range (2^64 - 513) the size does
# not wrap and the 2^61-byte calloc fails instead (no 1-byte block). Control: a
# 32768-bit message (the pad_message path) hashes with rc=0 and no report, with
# the same digest in every tree of one width. The alternative implementation
# under "C Hash/Others/" is checked the same way (28-byte or 1-byte block).
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-03-2
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
printf 'int main(void){return 0;}\n' > "$tmp/t.c"
"$CC" -fsanitize=address -o "$tmp/t" "$tmp/t.c" 2>/dev/null && "$tmp/t" ||
  { echo "SKIP $ID: AddressSanitizer unavailable"; exit 77; }
grep -q avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: AVX2 needed for the optimized trees"; exit 77; }
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:abort_on_error=0
TOP=0xffffffffffffffff; LOW=0xfffffffffffffe00; BELOW=0xfffffffffffffdff
B="hash-03/C Hash/Implementations"
n_ok=0; n_all=0; fail=0
# check NAME BITS BINARY MEMCPY_FILE:LINE KIND (main|others)
check() {
  name=$1; bits=$2; bin=$3; at=$4; kind=$5; n_all=$((n_all + 1))
  "$bin" "$bits" wrap $LOW > "$tmp/lo" 2>&1
  "$bin" "$bits" wrap $TOP > "$tmp/hi" 2>&1
  "$bin" "$bits" ok 32768 > "$tmp/ok" 2>&1
  ok=1
  for f in lo hi; do
    grep -qF "$at" "$tmp/$f" && grep -Eq "is located 0 bytes after (1|28)-byte region" "$tmp/$f" || ok=0
  done
  grep -qx "rc=0" "$tmp/ok" && ! grep -q "ERROR: AddressSanitizer" "$tmp/ok" || ok=0
  if [ "$kind" = main ]; then
    "$bin" "$bits" wrap $BELOW > "$tmp/be" 2>&1
    grep -Eq "is located 0 bytes after 1-byte region" "$tmp/be" && ok=0
  fi
  dg=$(sed -n 's/^digest=//p' "$tmp/ok")
  if [ $ok = 1 ]; then
    lo=$(sed -n 's/.*is located 0 bytes after \([0-9]*\)-byte region.*/\1/p' "$tmp/lo" | head -1)
    hi=$(sed -n 's/.*is located 0 bytes after \([0-9]*\)-byte region.*/\1/p' "$tmp/hi" | head -1)
    echo "ATTACK $ID $name CONFIRMED: at 2^64-512 and 2^64-1 bits the padding memcpy (ASan frame "$at") writes past a $lo-byte / $hi-byte block; 32768-bit control rc=0, digest $dg"
    n_ok=$((n_ok + 1))
    echo "$bits $dg" >> "$tmp/digests"
  else
    echo "NOT CONFIRMED $ID $name"; sed -n 1,6p "$tmp/lo"; sed -n 1,3p "$tmp/ok"; fail=1
  fi
}
for t in Reference Optimized; do
  for b in 512 1024; do
    D="$B/${t}_Implementation/CHash_$b"; f="$D/CryptHash_AlgorithmInstance.c"
    l1=$(grep -nF "uint64_t total_bits = msg_len_bits + 1 + K;" "$f" | cut -d: -f1)
    l2=$(grep -nF "if (full_bytes) memcpy(blocks, msg, (size_t)full_bytes);" "$f" | cut -d: -f1)
    [ -n "$l1" ] && [ -n "$l2" ] || { echo "NOT CONFIRMED $ID: $D source changed"; exit 1; }
    "$CC" -O0 -g -w -mavx2 -fsanitize=address -U_FORTIFY_SOURCE -I"$D" -o "$tmp/w" \
      "$here/reproduce_length_wrap.c" "$f" || { echo "NOT CONFIRMED $ID: $D build failed"; exit 1; }
    check "C-Hash-$b-$t" $b "$tmp/w" "CryptHash_AlgorithmInstance.c:$l2" main
  done
done
O=$(ls -d "hash-03/C Hash/Others/"*/Implementations 2>/dev/null | head -1)
if [ -n "$O" ]; then
  for t in Reference Optimized Additional; do
    for b in 512 1024; do
      D="$O/${t}_Implementation/C-HASH-$b"
      grep -qF "size_t tb=(size_t)(mlen_bits+1+pb);" "$D/c-hash.c" || { echo "NOT CONFIRMED $ID: $D source changed"; exit 1; }
      "$CC" -O0 -g -w -mavx2 -fsanitize=address -U_FORTIFY_SOURCE -I"$D" -o "$tmp/w" \
        "$here/reproduce_length_wrap.c" "$D/CryptHash_AlgorithmInstance.c" "$D/c-hash.c" -lm ||
        { echo "NOT CONFIRMED $ID: $D build failed"; exit 1; }
      check "C-Hash-$b-Others-$t" $b "$tmp/w" " in pad_" others
    done
  done
fi
# Every tree of one width must give the same control digest.
for b in 512 1024; do
  n=$(grep "^$b " "$tmp/digests" 2>/dev/null | sort -u | wc -l)
  [ "$n" = 1 ] || { echo "NOT CONFIRMED $ID: C-Hash-$b control digests differ across trees"; fail=1; }
done
[ $fail = 0 ] && [ $n_ok = $n_all ] || exit 1
exit 0
