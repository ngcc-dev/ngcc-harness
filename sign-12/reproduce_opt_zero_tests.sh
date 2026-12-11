#!/bin/sh
# sign-12-5 (optimized trees): Galas bytes_is_zero returns at the first nonzero
# byte, and witness generation applies it to field elements derived from the
# secret key in every signing call. Valgrind Memcheck taint check of the
# secret-key unpacking with k marked undefined; the unmarked run is the control.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-12-5
CXX=${CXX:-g++}
O=sign-12/Implementations/Optimized_Implementation
SETS="Galas-160S Galas-256F"
[ "${NGCC_LONG:-0}" = 1 ] && SETS="Galas-160S Galas-160F Galas-256S Galas-256F Galas-384S Galas-384F Galas-512S Galas-512F"
for t in "$CXX" valgrind; do
  command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done
for f in avx2 aes pclmulqdq; do
  grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP $ID: the optimized trees need $f"; exit 77; }
done

# The cited source lines must still match in all eight optimized trees.
n=0
for d in "$O"/Galas-*/; do
  g="$d/galas_qs_gadgets.hpp"
  for l in '    for (size_t i = 0; i < secpar_to_bytes(S); ++i) if (x[i] != 0) return false;' \
           '    if (bytes_is_zero<S>(in)) { std::memset(out, 0, nb); return; }' \
           '    if (bytes_is_zero<S>(in_full)) {' \
           '        (bytes_is_zero<S>(a0.data()) || bytes_is_zero<S>(a1.data()) || bytes_is_zero<S>(a2.data()))) {' \
           '    if (reject_zero_inputs && bytes_is_zero<S>(z.data())) {'; do
    grep -Fq "$l" "$g" || { echo "NOT CONFIRMED $ID: source changed in $g"; exit 1; }
  done
  for l in '        if (!gala_eval_from_wide_inputs<P::secpar_v>(' '        gala_invnorm<P::secpar_v>(u0.data(), a0.data());'; do
    grep -Fq "$l" "$d/faest_keys.inc" || { echo "NOT CONFIRMED $ID: source changed in $d/faest_keys.inc"; exit 1; }
  done
  grep -Fq '    if (!faest_unpack_sk_and_get_pubkey<P>(pk_packed, sk_packed, &sk))' "$d/faest.inc" ||
    { echo "NOT CONFIRMED $ID: source changed in $d/faest.inc"; exit 1; }
  n=$((n + 1))
done
[ "$n" = 8 ] || { echo "NOT CONFIRMED $ID: expected 8 optimized trees, found $n"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
# run <binary> <mode>: prints "<errors> <contexts> <errors at galas_qs_gadgets.hpp:70> <other top frames>"
run() {
  valgrind --error-limit=no --num-callers=3 "$1" "$2" > "$tmp/out" 2> "$tmp/vg"
  vs=$(sed -n 's/.*ERROR SUMMARY: \([0-9]*\) errors from \([0-9]*\) contexts.*/\1 \2/p' "$tmp/vg")
  sed -n 's/.*   at 0x[0-9A-F]*: .*(\([^()]*:[0-9]*\))$/\1/p' "$tmp/vg" > "$tmp/frames"
  vz=$(grep -c '^galas_qs_gadgets\.hpp:70$' "$tmp/frames")
  vo=$(grep -v -e '^galas_qs_gadgets\.hpp:70$' -e '^faest_keys\.inc:123$' "$tmp/frames" | sort -u | tr '\n' ',')
  echo "$vs $vz ${vo:-none} $(cat "$tmp/out" | tr ' ' '_')"
}
bad=0 ok=""
for s in $SETS; do   # meson.build options without LTO: -O3 -march=x86-64 -mavx2 -maes -mpclmul
  d="$O/$s"; p=galas_ngcc_$(echo "${s#Galas-}" | tr 'SF' 'sf')
  $CXX -O3 -std=c++23 -march=x86-64 -mavx2 -maes -mpclmul -mtune=native -fomit-frame-pointer -g -w -I"$d" \
       -DPSET=$p "$here/reproduce_opt_zero_tests.cpp" "$d/polynomials_constants.cpp" "$d/avx2/aes_impl.cpp" \
       -o "$tmp/$s" || { echo "NOT CONFIRMED $ID: build failed for $s"; exit 1; }
  set -- $(run "$tmp/$s" control)
  echo "$s optimized key unpacking, key not marked: $1 errors ($5)"
  { [ "$1" = 0 ] && [ "$5" = unpacked_1 ]; } || bad=1
  set -- $(run "$tmp/$s" taint)
  echo "$s optimized key unpacking, secret key marked: $1 errors from $2 contexts; $3 in bytes_is_zero (galas_qs_gadgets.hpp:70); other frames: $4 ($5)"
  if [ "$3" -gt 0 ] && [ "$4" = none ] && [ "$5" = unpacked_1 ]; then ok="$ok $s:$3"; else bad=1; fi
done
[ "$bad" = 0 ] || { echo "NOT CONFIRMED $ID: unexpected Valgrind result above"; exit 1; }
for x in $ok; do
  echo "ATTACK $ID ${x%%:*} CONFIRMED: ${x#*:} secret-dependent early-exit branches in bytes_is_zero while recomputing the witness from the secret key"
done
exit 0
