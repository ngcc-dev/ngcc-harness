#!/bin/sh
# hash-27-2: the reference vedak_hash_bits rounds msg_len_bits + 2 up to a
# multiple of the rate r in size_t without an overflow check, callocs
# padded_bits / 8 bytes and copies msg_len_bits message bits into the block
# one at a time. For declared lengths within about one rate of 2^64
# (2^64 - 1025 .. 2^64 - 1 for Vedak-512 and -768, 2^64 - 513 .. 2^64 - 1 for
# Vedak-1024) padded_bits wraps: the block is 0, 64, 128 or 192 bytes and the
# loop writes past it. Each reference instance is built with AddressSanitizer
# and called on a 4 KiB buffer at the first length of the range, 2^64 - 2 and
# 2^64 - 1: ASan must report the read-modify-write of set_bit_msb_first past
# the block, called from the copy loop at the cited line. Controls: one length
# below the range the 2^61-byte calloc fails and CryptHash returns -3 with no
# report; a 32768-bit message hashes with rc=0. A plain -O2 build with a
# sentinel after the block (calloc wrapped) must show all 512 sentinel bytes
# overwritten with the message byte at 2^64 - 1 before the read of the
# caller's guard page faults.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-27-2
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
printf 'int main(void){return 0;}\n' > "$tmp/t.c"
"$CC" -fsanitize=address -o "$tmp/t" "$tmp/t.c" 2>/dev/null && "$tmp/t" ||
  { echo "SKIP $ID: AddressSanitizer unavailable"; exit 77; }
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:abort_on_error=0
B=hash-27/Vedak/Implementations/Reference_Implementation
n_ok=0; n_all=0
for v in 512:1025 768:1025 1024:513; do
  b=${v%:*}; first=${v#*:}; D=$B/Vedak-$b; f=$D/CryptHash_AlgorithmInstance.c; n_all=$((n_all + 1))
  l1=$(grep -nF "padded_bits = msg_len_bits + 2u + zero_bits;" "$f" | cut -d: -f1)
  l2=$(grep -nF "set_bit_msb_first(padded, i, get_bit_msb_first(msg, i));" "$f" | cut -d: -f1)
  [ -n "$l1" ] && [ -n "$l2" ] || { echo "NOT CONFIRMED $ID: $D source changed"; exit 1; }
  rm -f "$tmp/w" "$tmp/p"
  "$CC" -O0 -g -w -fsanitize=address -U_FORTIFY_SOURCE -I"$D" -o "$tmp/w" "$here/reproduce_length_wrap.c" "$f" &&
  "$CC" -O2 -fwrapv -fno-strict-aliasing -w -Wl,--wrap=calloc -I"$D" -o "$tmp/p" "$here/reproduce_length_wrap_plain.c" "$f" ||
    { echo "NOT CONFIRMED $ID: $D build failed"; exit 1; }
  ok=1; sizes=""
  for k in $first 2 1; do
    "$tmp/w" $b wrap -$k > "$tmp/o" 2>&1
    if grep -q "heap-buffer-overflow" "$tmp/o" && grep -q " in set_bit_msb_first " "$tmp/o" &&
       grep -q "CryptHash_AlgorithmInstance.c:$l2\$" "$tmp/o"; then
      sz=$(sed -n 's/.*is located 0 bytes \(after\|inside of\) \([0-9]*\)-byte region.*/\1 \2/p' "$tmp/o" | head -1)
      case $sz in "inside of 1") sizes="$sizes 0" ;; after*) sizes="$sizes ${sz#after }" ;; *) ok=0 ;; esac
    else ok=0; sed -n 1,5p "$tmp/o"; fi
  done
  "$tmp/w" $b wrap -$((first + 1)) > "$tmp/o" 2>&1
  grep -qx "rc=-3" "$tmp/o" && ! grep -q "ERROR: AddressSanitizer" "$tmp/o" || ok=0
  "$tmp/w" $b ok 32768 > "$tmp/c" 2>&1
  grep -qx "rc=0" "$tmp/c" && ! grep -q "ERROR: AddressSanitizer" "$tmp/c" || ok=0
  "$tmp/p" $b -1 > "$tmp/pl" 2>&1
  grep -q "512/512 sentinel bytes now 'X'" "$tmp/pl" || { ok=0; cat "$tmp/pl"; }
  if [ $ok = 1 ]; then
    set -- $sizes
    echo "ATTACK $ID Vedak-$b CONFIRMED: at 2^64-$first, 2^64-2 and 2^64-1 bits the size at :$l1 wraps (blocks of $1, $2 and $3 bytes) and the copy loop at :$l2 writes past them; plain -O2 build: 512/512 sentinel bytes after the block overwritten with message bytes; 2^64-$((first + 1)) returns -3"
    n_ok=$((n_ok + 1))
  else
    echo "NOT CONFIRMED $ID Vedak-$b"; sed -n 1,3p "$tmp/c"
  fi
done
[ $n_ok = $n_all ] || exit 1
exit 0
