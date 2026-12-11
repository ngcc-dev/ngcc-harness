#!/bin/sh
# sign-21-7: ReSolveD-alpha noise sampling reads a 1,536-byte table at indices
# derived from the secret seed (optimized trees) and writes each noise bit at an
# address derived from its secret position (both trees). Valgrind Memcheck taint
# check with the secret seed marked undefined; unmarked runs are the controls.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-21-7
NAME=ReSolveD-alpha
CC=${CC:-gcc}
CXX=${CXX:-g++}
O=sign-21/Implementations/Optimized_Implementation
R=sign-21/Implementations/Reference_Implementation
SETS="160f 256f 384f 512f"
[ "${NGCC_LONG:-0}" = 1 ] && SETS="$SETS 160s 256s 384s 512s"
for t in "$CC" "$CXX" valgrind; do
  command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done
grep -qw aes /proc/cpuinfo 2>/dev/null && grep -qw avx2 /proc/cpuinfo ||
  { echo "SKIP $ID: the optimized trees need AES-NI and AVX2"; exit 77; }

# The cited source lines must still match in all eight trees of each kind.
n=0
for d in "$O"/$NAME-*; do
  for l in '        r = table[r][bytes[i]];' '    dst[index / 8] =' \
           '        ptr_set_bit(e, i * OC::RSD_BLOCK_SIZE + pos, 1);'; do
    grep -Fq "$l" "$d/rsd_owf.hpp" || { echo "NOT CONFIRMED $ID: source changed in $d/rsd_owf.hpp"; exit 1; }
  done
  n=$((n + 1))
done
for d in "$R"/$NAME-*; do
  grep -Fq '    ptr_set_bit(e, i * RSD_BLOCK_SIZE + pos, 1);' "$d/rsd.c" &&
  grep -Fq '    (dst)[(index) / 8] = ((dst)[(index) / 8] & ~(1 << ptr_set_bit_index_mod_8)) |' "$d/utils.h" ||
    { echo "NOT CONFIRMED $ID: source changed in $d"; exit 1; }
  n=$((n + 1))
done
[ "$n" = 16 ] || { echo "NOT CONFIRMED $ID: expected 16 trees, found $n"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
# run <binary> <mode>: prints "<errors> <contexts> <top frame of the first error> <weight-or-blocks>"
run() {
  valgrind --error-limit=no --num-callers=3 "$1" "$2" > "$tmp/out" 2> "$tmp/vg"
  vs=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors from \([0-9]*\) contexts.*/\1 \2/p' "$tmp/vg")
  vf=$(sed -n 's/.*   at 0x[0-9A-F]*: .*(\([^()]*:[0-9]*\))$/\1/p' "$tmp/vg" | sort -u | tr '\n' ',')
  echo "$vs ${vf:-none} $(sed -n 's/^[a-z ]* \([0-9]*\)$/\1/p' "$tmp/out")"
}
bad=0 ok=""
# Optimized trees, Makefile flags (g++ -O3 -std=c++20 -march=native -mtune=native, pseudoXOF).
for s in $SETS; do
  d="$O/$NAME-$s"; b=${s%?}
  $CXX -O3 -std=c++20 -march=native -mtune=native -DXOF_PSEUDO -g -w -I"$d" -I"$d/sha3" \
       -DPSET=resolved_alpha_${b}_${s#$b} "$here/reproduce_noise_sampling_ct.cpp" "$d/avx2/aes_impl.cpp" \
       -o "$tmp/o$s" || { echo "NOT CONFIRMED $ID: build failed for $s"; exit 1; }
  set -- $(run "$tmp/o$s" control); cw=$4
  echo "$NAME-$s optimized, seed not marked: $1 errors, noise weight $cw"
  [ "$1" = 0 ] || bad=1
  set -- $(run "$tmp/o$s" taint)
  echo "$NAME-$s optimized, secret seed marked: $1 errors from $2 contexts at $3 noise weight $4"
  bytes=$((b / 8))
  if [ "$1" = $((cw * bytes)) ] && [ "$2" = 1 ] && [ "$3" = "rsd_owf.hpp:81," ] && [ "$4" = "$cw" ]; then
    ok="$ok $s"
  else
    bad=1
  fi
done
# Patched 160f copy: the table replaced by arithmetic modulo 6; the store remains.
s=160f; d="$O/$NAME-$s"; mkdir -p "$tmp/p"
sed 's|^        r = table\[r\]\[bytes\[i\]\];$|        r = static_cast<uint8_t>((4u * r + bytes[i]) % 6u);|' "$d/rsd_owf.hpp" > "$tmp/p/rsd_owf.hpp"
cp "$here/reproduce_noise_sampling_ct.cpp" "$tmp/p/t.cpp"
[ "$(grep -c '% 6u);' "$tmp/p/rsd_owf.hpp")" = 1 ] || { echo "NOT CONFIRMED $ID: patch failed"; exit 1; }
$CXX -O3 -std=c++20 -march=native -mtune=native -DXOF_PSEUDO -g -w -I"$tmp/p" -I"$d" -I"$d/sha3" \
     -DPSET=resolved_alpha_160_f "$tmp/p/t.cpp" "$d/avx2/aes_impl.cpp" -o "$tmp/p160f" ||
  { echo "NOT CONFIRMED $ID: patched build failed"; exit 1; }
set -- $(run "$tmp/p160f" taint)
echo "$NAME-$s optimized, table replaced by arithmetic, secret seed marked: $1 errors from $2 contexts at $3 noise weight $4"
pstore=$1
{ [ "$1" = "$4" ] && [ "$2" = 1 ] && [ "$3" = "rsd_owf.hpp:61," ]; } || bad=1
# Reference tree, Makefile flags (-O3 -march=native, pseudoXOF). The 512-bit PRG is SHACAL-2,
# so the only secret-dependent address is the noise store.
s=512f; d="$R/$NAME-$s"; i=0
for f in bavc.c drng.c enc.c prg.c fields.c instances.c quicksilver.c rsd.c random_oracle.c tccr.c \
         universal_hashing.c utils.c voleith_impl.c vole.c auxfunc.c; do
  $CC -O3 -march=native -std=c99 -DXOF_PSEUDO -g -I"$d" -w -Wno-psabi -c "$d/$f" -o "$tmp/r_${f%.c}.o" &
  i=$((i + 1)); [ $((i % 3)) = 0 ] && wait
done
wait
$CC -O2 -g -I"$d" -DPID=RESOLVED_ALPHA_512F -c "$here/reproduce_noise_sampling_ct.c" -o "$tmp/rt.o" &&
$CC -o "$tmp/r512f" "$tmp"/r_*.o "$tmp/rt.o" -lm || { echo "NOT CONFIRMED $ID: reference build failed"; exit 1; }
set -- $(run "$tmp/r512f" control)
echo "$NAME-$s reference, seed not marked: $1 errors"
[ "$1" = 0 ] || bad=1
set -- $(run "$tmp/r512f" taint)
echo "$NAME-$s reference, secret seed marked: $1 errors from $2 contexts at $3 noise blocks $4"
rstore=$1
{ [ "$1" = "$4" ] && [ "$2" = 1 ] && [ "$3" = "rsd.c:44," ]; } || bad=1

[ "$bad" = 0 ] || { echo "NOT CONFIRMED $ID: unexpected Valgrind result above"; exit 1; }
for s in $ok; do
  echo "ATTACK $ID $NAME-$s CONFIRMED: optimized sample_noise reads table[r][bytes[i]] at a secret-derived index for every PRG byte (rsd_owf.hpp:81)"
done
echo "ATTACK $ID $NAME-160f CONFIRMED: without the table, the optimized noise store ptr_set_bit uses a secret-derived address once per block ($pstore stores)"
echo "ATTACK $ID $NAME-512f CONFIRMED: the reference noise store ptr_set_bit uses a secret-derived address once per block ($rstore stores, rsd.c:44)"
exit 0
