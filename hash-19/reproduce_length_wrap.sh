#!/bin/sh
# hash-19-7: hash_MDP computes the padded size ((len + 1152) / 1152) * 1152
# without an overflow check. For declared lengths 2^64 - 1152 .. 2^64 - 1 bits
# it wraps to 0, malloc(0) passes the NULL check, and memcpy copies about 2^61
# bytes into the empty block. Every reference and optimized tree is built with
# AddressSanitizer and called with a 4 KiB buffer: at 2^64 - 1152 bits ASan
# must report the memcpy at the cited line writing past a 1-byte (malloc(0))
# region; the control 2^64 - 1153 bits must return -1 (the 2^61-byte malloc
# fails and is checked).
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-19-7
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
printf 'int main(void){return 0;}\n' > "$tmp/t.c"
"$CC" -fsanitize=address -o "$tmp/t" "$tmp/t.c" 2>/dev/null && "$tmp/t" ||
  { echo "SKIP $ID: AddressSanitizer unavailable"; exit 77; }
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:abort_on_error=0
B=hash-19/MoFang/Implementations
n_ok=0; n_all=0
for tree in Reference_Implementation Optimized_Implementation; do
  for v in 256 512 768 1024 256-XOF 768-XOF; do
    D=$B/$tree/MoFang-$v; n_all=$((n_all + 1))
    f=$D/CryptHash_AlgorithmInstance.c
    l1=$(grep -nF "uint64_t padded_input_len_bits = ((input_len_bits + 1152) / 1152) * 1152;" "$f" | cut -d: -f1)
    l2=$(grep -nF "memcpy(padded_input, input, full_bytes);" "$f" | cut -d: -f1)
    grep -qF "if (padded_input == NULL) {" "$f" && [ -n "$l1" ] && [ -n "$l2" ] ||
      { echo "NOT CONFIRMED $ID: $D source changed"; exit 1; }
    bits=$(awk '/#define DIGEST_BIT_LENGTH/ { print $3 }' "$D/CryptHash_AlgorithmInstance.h")
    "$CC" -O0 -g -w -fsanitize=address -U_FORTIFY_SOURCE -I"$D" -o "$tmp/w" "$here/reproduce_length_wrap.c" "$f" ||
      { echo "NOT CONFIRMED $ID: $D build failed"; exit 1; }
    "$tmp/w" "$bits" 1152 > "$tmp/a" 2>&1
    "$tmp/w" "$bits" 1153 > "$tmp/b" 2>&1
    if grep -q "CryptHash_AlgorithmInstance.c:$l2" "$tmp/a" && grep -q "0 bytes after 1-byte region" "$tmp/a" &&
       grep -qx "rc=-1" "$tmp/b"; then
      echo "ATTACK $ID $tree/MoFang-$v CONFIRMED: at 2^64 - 1152 bits (:$l1 wraps) the memcpy at :$l2 writes past a malloc(0) block; at 2^64 - 1153 bits rc=-1"
      n_ok=$((n_ok + 1))
    else
      echo "NOT CONFIRMED $ID $tree/MoFang-$v"; sed -n 1,6p "$tmp/a"
    fi
  done
done
[ $n_ok = $n_all ] || exit 1
exit 0
