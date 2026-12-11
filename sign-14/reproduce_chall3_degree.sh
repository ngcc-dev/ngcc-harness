#!/bin/sh
# sign-14-9: Lynxer splits the lambda-bit chall3 into lambda - w decoded bits and
# w grinding bits, but the QuickSilver check has degree 2, so a prover without a
# witness plants two accepting Delta values and succeeds with probability
# 2^(1-lambda) per third-challenge hash call.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-14-9
NAME=Lynxer
CC=${CC:-gcc}
CXX=${CXX:-g++}
PY=${PYTHON:-python3}
R=sign-14/Implementations/Reference_Implementation
O=sign-14/Implementations/Optimized_Implementation
for t in "$CC" "$CXX" "$PY"; do
  command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done
T=4; [ "${NGCC_LONG:-0}" = 1 ] && T=32

# The cited source lines must still match in all eight trees of each kind.
n=0
for d in "$R"/$NAME-*; do
  s=${d##*-}; b=${s%?}
  sed -n '/quicksilver_degree(const sig_paramset_t\* params) {/,/^}/p' "$d/voleith_impl.c" | grep -Fqx '  return 2;' ||
    { echo "NOT CONFIRMED $ID: quicksilver_degree changed in $d"; exit 1; }
  for l in '  hash_update(ctx, a1_tilde, lambda_bytes);' '  hash_update(ctx, a0_tilde, lambda_bytes);' \
           '  hash_update_uint32_le(&ctx_copy, ctr);' '  hash_update(&ctx, ctr, sizeof(uint32_t));' \
           '    if (ptr_get_bit(chall_3, bit_i)) {' \
           '  if (!check_challenge_3(dsignature_chall_3(sig, params), lambda - params->POWLevel, lambda)) {' \
           '  if (memcmp(chall_3, dsignature_chall_3(sig, params), lambda_bytes) != 0) {'; do
    grep -Fq "$l" "$d/voleith_impl.c" || { echo "NOT CONFIRMED $ID: source changed in $d/voleith_impl.c"; exit 1; }
  done
  for l in "  bf${b}_t bf_delta = bf${b}_load(chall_3);" \
           "  bf${b}_t tmp1 = bf${b}_mul(bf${b}_load(a1_tilde), bf_delta);"; do
    grep -Fq "$l" "$d/quicksilver.c" || { echo "NOT CONFIRMED $ID: source changed in $d/quicksilver.c"; exit 1; }
  done
  grep -Fq '#define CALC_K(name) (((name##_CSP - name##_POW_LEVEL) / (name##_TAU)) + 1)' "$d/instances.c" ||
    { echo "NOT CONFIRMED $ID: source changed in $d/instances.c"; exit 1; }
  n=$((n + 1))
done
for d in "$O"/$NAME-*; do
  grep -Fq 'constexpr static std::size_t delta_bits_v = secpar_bits - zero_bits_in_delta_v;' "$d/parameters.hpp" &&
  grep -Fq 'constexpr static std::size_t QS_DEGREE = 2;' "$d/constants.hpp" &&
  grep -Fq '    for (size_t i = P::secpar_bits - 1; i >= P::delta_bits_v; --i)' "$d/voleith.inc" &&
  grep -Fq '    memcpy(&delta_block, chall_3_sig, sizeof(delta_block));' "$d/voleith.inc" &&
  grep -Fq '    hasher.update(a0_tilde_local, lambda_bytes);' "$d/voleith.inc" &&
  grep -Fq '        hasher.update(ctr_sig, P::grinding_counter_size);' "$d/voleith.inc" ||
    { echo "NOT CONFIRMED $ID: source changed in $d"; exit 1; }
  n=$((n + 1))
done
[ "$n" = 16 ] || { echo "NOT CONFIRMED $ID: expected 16 trees, found $n"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
cat > "$tmp/opt.cpp" <<'EOF'
#include <cstdio>
#include "parameters.hpp"
#include "constants.hpp"
int main() {
  using P = sig::lynx::LYNX_SET;
  using V = sig::VECTOR_COMMITMENT_CONSTANTS<P::tau_v, P::delta_bits_v>;
  std::printf("%zu %zu %zu %zu\n", (size_t)P::secpar_bits, (size_t)(V::NUM_MIN_K * V::MIN_K + V::NUM_MAX_K * V::MAX_K),
              (size_t)P::zero_bits_in_delta_v, (size_t)P::OWF_CONSTS::QS_DEGREE);
}
EOF
bad=0 ok=""
for s in 160s 160f 256s 256f 384s 384f 512s 512f; do
  d="$R/$NAME-$s"; b=${s%?}; up=$(echo "$s" | tr 'a-z' 'A-Z')
  # reference Makefile flags (-std=c99 -O3 -march=native, default pseudo-XOF)
  $CC -std=c99 -O3 -march=native -w -Wno-psabi -DXOF_PSEUDO -I"$d" -DPID=LYNXER_$up -DBITS=$b -DT=$T \
      "$here/reproduce_chall3_degree.c" "$d/quicksilver.c" "$d/universal_hashing.c" "$d/lynx_matrices.c" \
      "$d/owf.c" "$d/fields.c" "$d/instances.c" "$d/utils.c" "$d/auxfunc.c" "$d/drng.c" -o "$tmp/r$s" ||
    { echo "NOT CONFIRMED $ID: reference build failed for $s"; exit 1; }
  $CXX -std=c++20 -O1 -march=native -w -I"$O/$NAME-$s" -I"$O/$NAME-$s/sha3" -DLYNX_SET=lynx_${b}_${s#???} \
      "$tmp/opt.cpp" -o "$tmp/o$s" || { echo "NOT CONFIRMED $ID: optimized constants build failed for $s"; exit 1; }
  set -- $("$tmp/o$s")
  echo "$NAME-$s optimized: lambda $1, decoded chall3 bits $2 + grinding bits $3 = $(( $2 + $3 )); QS_DEGREE $4"
  { [ $(( $2 + $3 )) = "$1" ] && [ "$4" = 2 ]; } || bad=1
  set -- $("$tmp/r$s")
  [ $# = 16 ] || { echo "NOT CONFIRMED $ID: reference driver failed for $s"; exit 1; }
  echo "$NAME-$s reference: lambda $1, decoded chall3 bits $3 + grinding bits $4 (overlap $5) = $(( $3 + $4 )); shipped QuickSilver: honest proof accepted ${6}/${16}, false witness accepted ${7}/${16}, residual = E*Delta^2 ${8}/${16} (E != 0: $9); planted roots accepted ${10} ${11} (admissible ${12}), other admissible Delta ${13}/${16}; degree-1 control ${14} ${15}"
  { [ $(( $3 + $4 )) = "$1" ] && [ "$5" = 0 ] && [ "$6" = "${16}" ] && [ "$7" = 0 ] && [ "$8" = "${16}" ] &&
    [ "$9" = 1 ] && [ "${10}" = 1 ] && [ "${11}" = 1 ] && [ "${12}" = 1 ] && [ "${13}" = 0 ] &&
    [ "${14}" = 1 ] && [ "${15}" = 0 ]; } || bad=1
  case $1 in 160) tgt=128 ;; *) tgt=$1 ;; esac
  if [ $(( $1 - 1 )) -lt "$tgt" ]; then ok="$ok $s:$1:$tgt"
  else echo "$NAME-$s: about 2^$(( $1 - 1 )) hash calls, not below its $tgt-bit NGCC target"; fi
done
set -- $(PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$here/reproduce_chall3_degree.py")
echo "GF(2^14) model: accepting admissible Delta per planted residual min $1 max $2; mean trials to forge $3 (2^13 = 8192), 14-bit key search $4; success within 2^12 trials: forgery $5, key search $6"
{ [ "$1" = 2 ] && [ "$2" = 2 ] && [ "$3" -gt 7600 ] && [ "$3" -lt 8800 ] && [ "$4" -gt 7600 ] && [ "$4" -lt 8800 ] &&
  [ "$(echo "$5 $6" | awk '{print ($1 > $2 + 0.1)}')" = 1 ]; } || bad=1
[ "$bad" = 0 ] || { echo "NOT CONFIRMED $ID: unexpected result above"; exit 1; }
for x in $ok; do
  set -- $(echo "$x" | tr ':' ' ')
  echo "ATTACK $ID $NAME-$1 CONFIRMED: chall3 has $2 = (lambda - w) + w checked bits and the shipped verifier accepts two planted roots, so a key-free forgery succeeds with probability 2^-$(( $2 - 1 )) per hash call (2^$(( $2 - 1 )) expected), below the $3-bit level"
done
exit 0
