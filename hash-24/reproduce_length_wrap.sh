#!/bin/sh
# hash-24-4: CryptHash computes the padded length as
# tot_bits = L + 2m - (L % m) in unsigned long long without an overflow check
# (m = 1024 bits for QSH-512, 2048 for QSH-768 and -1024).
#  - L in [2^64 - m, 2^64 - 1]: tot_bits wraps to m, one block is hashed with
#    no padding, and CryptHash returns 0 with a digest of the first m/8 message
#    bytes only. The message is placed just before an inaccessible page, so a
#    read past the first block would fault. Three lengths in the range must
#    give one digest with rc=0; flipping the first or the last byte of the
#    block must change it; the honest m-bit message must hash differently.
#  - L in [2^64 - 2m, 2^64 - m - 1]: tot_bits wraps to 0, malloc(0) succeeds,
#    and tree() reads a chaining value from the zero-byte block (ASan: READ
#    "0 bytes after 1-byte region"); then largest_pow2_lt(2^64 - 1) never ends.
#  - Control below both ranges: L = 2^64 - 2m - 1 returns -2 (the huge malloc
#    fails and is reported).
# All nine trees (reference, optimized, additional; 512/768/1024) are built at
# -O2 -fwrapv (-mavx2 for the optimized tree) and with AddressSanitizer. The
# non-termination is checked for QSH-512 reference with a 5-second timeout;
# NGCC_LONG=1 checks it in all nine trees.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-24-4
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
printf 'int main(void){return 0;}\n' > "$tmp/t.c"
"$CC" -fsanitize=address -o "$tmp/t" "$tmp/t.c" 2>/dev/null && "$tmp/t" ||
  { echo "SKIP $ID: AddressSanitizer unavailable"; exit 77; }
grep -q avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: AVX2 needed for the optimized tree"; exit 77; }
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:abort_on_error=0
I=hash-24/QSH/Implementations/03_Implementations
n_ok=0; n_all=0; fail=0
for t in 1_Reference_Implementation 2_Optimized_Implementation 3_Additional_Implementation; do
  case $t in 2_*) X=-mavx2 ;; *) X= ;; esac
  for b in 512 768 1024; do
    D="$I/$t/QSH-$b"; f="$D/CryptHash_AlgorithmInstance.c"; n_all=$((n_all + 1)); name="QSH-$b-${t#?_}"
    grep -qF "unsigned long long tot_bits = L + 2ull * m - (L % m);" "$f" ||
      grep -qF "tot=L+2*m-(L%m)" "$f" || { echo "NOT CONFIRMED $ID: $f source changed"; exit 1; }
    rm -f "$tmp/p" "$tmp/a"
    "$CC" -O2 -fwrapv -std=gnu11 -w $X -I"$D" -o "$tmp/p" "$here/reproduce_length_wrap.c" "$f" &&
    "$CC" -O1 -g -std=gnu11 -w $X -fsanitize=address -I"$D" -o "$tmp/a" "$here/reproduce_length_wrap.c" "$f" ||
      { echo "NOT CONFIRMED $ID: $D build failed"; exit 1; }
    "$tmp/p" $b top > "$tmp/top" 2>&1
    "$tmp/a" $b zero > "$tmp/zero" 2>&1
    ok=1
    n_top=$(grep '^top .* rc=0 ' "$tmp/top" | sed 's/.*digest=//' | sort -u | wc -l)
    n_rc=$(grep -c '^top .* rc=0 ' "$tmp/top")
    dg=$(sed -n '/^top /{s/.*digest=//p;q}' "$tmp/top")
    [ "$n_rc" = 3 ] && [ "$n_top" = 1 ] || ok=0
    for k in flipfirst fliplast honest; do
      grep -q "^$k .* rc=0 digest=" "$tmp/top" && ! grep -q "^$k .*digest=$dg\$" "$tmp/top" || ok=0
    done
    grep -q '^below .* rc=-2$' "$tmp/top" || ok=0
    grep -q "READ of size" "$tmp/zero" && grep -q "is located 0 bytes after 1-byte region" "$tmp/zero" || ok=0
    if [ $ok = 1 ]; then
      echo "ATTACK $ID $name CONFIRMED: three lengths in [2^64-m, 2^64-1] return rc=0 and one digest ${dg%"${dg#????????????????}"}... of the first block only; 2^64-2m reads past a malloc(0) block; 2^64-2m-1 returns -2"
      echo "$b $dg" >> "$tmp/digests"; n_ok=$((n_ok + 1))
    else
      echo "NOT CONFIRMED $ID $name"; cat "$tmp/top"; sed -n 1,6p "$tmp/zero"; fail=1
    fi
    if command -v timeout >/dev/null 2>&1 && { [ "${NGCC_LONG:-0}" = 1 ] || [ "$name" = QSH-512-Reference_Implementation ]; }; then
      timeout 5 "$tmp/p" $b zero > /dev/null 2>&1
      if [ $? = 124 ]; then echo "ATTACK $ID $name CONFIRMED: at 2^64-2m the plain -O2 build is still running after 5 s"
      else echo "NOT CONFIRMED $ID $name: plain build at 2^64-2m terminated"; fail=1; fi
    fi
  done
done
for b in 512 768 1024; do
  n=$(grep "^$b " "$tmp/digests" 2>/dev/null | sort -u | wc -l)
  [ "$n" = 1 ] || { echo "NOT CONFIRMED $ID: QSH-$b range digests differ across trees"; fail=1; }
done
[ $fail = 0 ] && [ $n_ok = $n_all ] || exit 1
exit 0
