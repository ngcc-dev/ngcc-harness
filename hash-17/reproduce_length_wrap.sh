#!/bin/sh
# hash-17-3: the sponge absorb helpers compute message_bytes =
# (message_bits + 7) / 8 in uint64_t. For the seven declared lengths
# 2^64 - 7 .. 2^64 - 1 bits the sum wraps and message_bytes is 0, so the
# last-block memcpy size message_bytes - last_index is about 2^64 - 2^61 and
# the copy targets the fixed stack array last_block. Each tree is built with
# AddressSanitizer and called on a 4 KiB buffer declared as 2^64 - 1 and
# 2^64 - 7 bits: ASan must report the memcpy into 'last_block' at a line that
# holds memcpy(last_block, ...). Controls: at 2^64 - 8 bits (byte-aligned, no
# wrap) the copy is at most one block and ASan reports no overflow of
# 'last_block'; "abc" hashes with rc=0, no report, and one digest per width
# across the trees.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-17-3
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
printf 'int main(void){return 0;}\n' > "$tmp/t.c"
"$CC" -fsanitize=address -o "$tmp/t" "$tmp/t.c" 2>/dev/null && "$tmp/t" ||
  { echo "SKIP $ID: AddressSanitizer unavailable"; exit 77; }
grep -q avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: AVX2 needed for the optimized trees"; exit 77; }
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:abort_on_error=0
I=hash-17/MasterCube/Implementations
n_ok=0; n_all=0; fail=0
for b in 512 768 1024; do
  for D in "$I/Reference_Implementation/MasterCube-$b" "$I/Optimized_Implementation/MasterCube-$b" \
           "$I/Additional_Implementation/MasterCube-$b/X86/Resource_Optimized_Implementation"; do
    n_all=$((n_all + 1)); f="$D/MasterCube-$b.c"
    # The reference header selects the plain code only without -mavx2.
    case $D in */Reference_*) t=Reference; X= ;; */Optimized_*) t=Optimized; X=-mavx2 ;;
      *) t=Additional-X86-Resource; X=-mavx2 ;; esac
    grep -qF "const uint64_t message_bytes = (message_bits + 7) / 8;" "$f" ||
      { echo "NOT CONFIRMED $ID: $f source changed"; exit 1; }
    "$CC" -O0 -g -w $X -fsanitize=address -U_FORTIFY_SOURCE -I"$D" -o "$tmp/w" \
      "$here/reproduce_length_wrap.c" "$D/CryptHash_AlgorithmInstance.c" "$f" ||
      { echo "NOT CONFIRMED $ID: $D build failed"; exit 1; }
    ok=1; lines=""
    for K in 1 7; do
      "$tmp/w" $b wrap $((0 - K)) > "$tmp/k$K" 2>&1
      l=$(sed -n "s/.*MasterCube-$b\.c:\([0-9]*\)\$/\1/p" "$tmp/k$K" | head -1)
      if [ -n "$l" ] && grep -q "'last_block'.*overflows this variable" "$tmp/k$K" &&
         sed -n "${l}p" "$f" | grep -qF "memcpy(last_block, message + last_index,"; then
        lines=$l
      else ok=0; fi
    done
    "$tmp/w" $b wrap -8 > "$tmp/k8" 2>&1
    grep -q "'last_block'.*overflows" "$tmp/k8" && ok=0
    "$tmp/w" $b abc > "$tmp/abc" 2>&1
    grep -qx "rc=0" "$tmp/abc" && ! grep -q "ERROR: AddressSanitizer" "$tmp/abc" || ok=0
    dg=$(sed -n 's/^digest=//p' "$tmp/abc")
    if [ $ok = 1 ]; then
      echo "ATTACK $ID MasterCube-$b-$t CONFIRMED: at 2^64-1 and 2^64-7 bits the memcpy at MasterCube-$b.c:$lines overflows the stack array last_block; 2^64-8 does not; \"abc\" rc=0, digest $dg"
      echo "$b $dg" >> "$tmp/digests"; n_ok=$((n_ok + 1))
    else
      echo "NOT CONFIRMED $ID MasterCube-$b-$t"; sed -n 1,6p "$tmp/k1"; sed -n 1,3p "$tmp/abc"; fail=1
    fi
  done
done
for b in 512 768 1024; do
  n=$(grep "^$b " "$tmp/digests" 2>/dev/null | sort -u | wc -l)
  [ "$n" = 1 ] || { echo "NOT CONFIRMED $ID: MasterCube-$b \"abc\" digests differ across trees"; fail=1; }
done
[ $fail = 0 ] && [ $n_ok = $n_all ] || exit 1
exit 0
