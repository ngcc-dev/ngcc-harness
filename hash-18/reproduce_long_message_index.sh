#!/bin/sh
# hash-18-4: the MEGASCON-768 and -1024 reference implementations index the
# padded message with int arithmetic (i * rate + j), which overflows for
# messages longer than 2^31 - 1 bytes. Built as the harness builds them
# (-O2 -fwrapv) or with the compiler default (no -O flag), a 2 GiB message
# crashes. Control: a message just below the boundary hashes normally with the
# same build. NGCC_LONG=1 adds MEGASCON-1024, a build without optimisation
# (source default, about 4 minutes) and a plain GCC -O2 build whose digest
# equals the optimized implementation's (the overflow happens to be widened).
# Each reference run copies the message: about 2.2 GB of free memory needed.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-18-4
CC=${CC:-gcc}; CXX=${CXX:-g++}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
avail=$(awk '/^MemAvailable:/ { print int($2 / 1048576) }' /proc/meminfo 2>/dev/null)
[ "${avail:-0}" -ge 3 ] || { echo "SKIP $ID: needs about 3 GiB of available memory (have ${avail:-?} GiB)"; exit 77; }

R=hash-18/Megascon/Implementations/Reference_Implementation
O=hash-18/Megascon/Implementations/Optimized_Implementation
for n in 768 1024; do
  for s in "int blocks = padded_input_len / rate;" "for (int i = 0; i < blocks; i++) {" \
           "state[j] ^= padded_input[i * rate + j];"; do
    grep -qF "$s" "$R/MEGASCON-$n/CryptHash_AlgorithmInstance.c" ||
      { echo "NOT CONFIRMED $ID: MEGASCON-$n source changed: $s"; exit 1; }
  done
done
for n in 384 512; do   # not affected: unsigned long long index
  grep -qF "for (ULL i = 0; i < blocks; i++) {" "$R/MEGASCON-$n/CryptHash_AlgorithmInstance.c" ||
    { echo "NOT CONFIRMED $ID: MEGASCON-$n source changed"; exit 1; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
ok=2147000000      # padded copy 2,147,000,152 bytes < 2^31
big=2147487744     # 2^31 + 4096 bytes
rc=0
# run LABEL BIN BITS N -> sets st, out
run() { out=$("$2" "$3" "$4" 2>/dev/null); st=$?; echo "  $1 n=$4: exit $st ${out:+($out)}" | cut -c1-140; }

sets=768; [ -n "${NGCC_LONG:-}" ] && sets="768 1024"
for n in $sets; do
  D=$R/MEGASCON-$n
  "$CC" -O2 -fwrapv -fno-strict-aliasing -w -I"$D" -o "$tmp/h$n" "$here/reproduce_long_message_index.c" \
    "$D/CryptHash_AlgorithmInstance.c" || { echo "NOT CONFIRMED $ID: build failed"; exit 1; }
  echo "MEGASCON-$n reference, $CC -O2 -fwrapv (harness flags):"
  run "control below 2^31 bytes" "$tmp/h$n" "$n" $ok; st_ok=$st
  run "2^31 + 4096 bytes       " "$tmp/h$n" "$n" $big; st_big=$st
  if [ $st_ok = 0 ] && [ $st_big -gt 128 ]; then
    echo "ATTACK $ID MEGASCON-$n CONFIRMED: a $big-byte message ends in signal $((st_big - 128)), a $ok-byte message hashes (exit 0)"
  else
    echo "NOT CONFIRMED $ID MEGASCON-$n: exits $st_ok and $st_big"; rc=1
  fi
done
if [ -n "${NGCC_LONG:-}" ]; then
  D=$R/MEGASCON-768
  "$CC" -w -I"$D" -o "$tmp/d768" "$here/reproduce_long_message_index.c" "$D/CryptHash_AlgorithmInstance.c" || exit 1
  "$CC" -O2 -w -I"$D" -o "$tmp/p768" "$here/reproduce_long_message_index.c" "$D/CryptHash_AlgorithmInstance.c" || exit 1
  echo "MEGASCON-768 reference, $CC without -O (source default):"
  run "2^31 + 4096 bytes" "$tmp/d768" 768 $big
  [ $st -gt 128 ] || { echo "NOT CONFIRMED $ID: default build did not crash"; rc=1; }
  echo "MEGASCON-768 reference, $CC -O2 without -fwrapv, against the optimized implementation:"
  run "reference -O2    " "$tmp/p768" 768 $big; ref=$out
  if command -v "$CXX" >/dev/null 2>&1; then
    "$CXX" -O2 -w -I"$O/MEGASCON-768" -x c "$here/reproduce_long_message_index.c" -x c++ \
      "$O/MEGASCON-768/CryptHash_AlgorithmInstance_fast.cpp" -o "$tmp/f768" || exit 1
    run "optimized fast.cpp" "$tmp/f768" 768 $big
    [ -n "$ref" ] && [ "$ref" = "$out" ] && echo "  equal digests: the overflow is what the harness and default builds hit" ||
      { echo "NOT CONFIRMED $ID: digests differ"; rc=1; }
  fi
fi
exit $rc
