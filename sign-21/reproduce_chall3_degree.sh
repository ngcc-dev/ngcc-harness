#!/bin/sh
# sign-21-9: ReSolveD-alpha splits the lambda-bit chall3 into lambda - w decoded
# bits and w grinding bits, but the QuickSilver check has degree 2, so a prover
# without a witness plants two accepting Delta values and succeeds with probability
# 2^(1-lambda) per third-challenge hash call.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-21-9
NAME=ReSolveD-alpha
CC=${CC:-gcc}
PY=${PYTHON:-python3}
R=sign-21/Implementations/Reference_Implementation
O=sign-21/Implementations/Optimized_Implementation
for t in "$CC" "$PY"; do
  command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done

# The cited source lines must still match in all eight trees of each kind.
n=0
for d in "$R"/$NAME-*; do
  for l in '  return 2;' '  hash_update(ctx, a1_tilde, lambda_bytes);' '  hash_update(ctx, a0_tilde, lambda_bytes);' \
           '  hash_update_uint32_le(&ctx_copy, ctr);' '    if (ptr_get_bit(chall_3, bit_i)) {' \
           '  if (!check_challenge_3(dsignature_chall_3(sig, params), lambda - params->POWLevel, lambda)) {' \
           '  if (memcmp(chall_3, dsignature_chall_3(sig, params), lambda_bytes) != 0) {'; do
    grep -Fq "$l" "$d/voleith_impl.c" || { echo "NOT CONFIRMED $ID: source changed in $d/voleith_impl.c"; exit 1; }
  done
  for l in '    PFX##_t delta = PFX##_load(chall_3);' \
           '    PFX##_t ret = PFX##_add(PFX##_load(q_tilde), PFX##_mul(PFX##_load(a1_tilde), delta));'; do
    grep -Fq "$l" "$d/quicksilver.c" || { echo "NOT CONFIRMED $ID: source changed in $d/quicksilver.c"; exit 1; }
  done
  grep -Fq '#define CALC_K(name) (((name##_CSP - name##_POW_LEVEL) / (name##_TAU)) + 1)' "$d/instances.c" ||
    { echo "NOT CONFIRMED $ID: source changed in $d/instances.c"; exit 1; }
  n=$((n + 1))
done
for d in "$O"/$NAME-*; do
  grep -Fq 'constexpr static std::size_t delta_bits_v = secpar_bits - zero_bits_in_delta_v;' "$d/parameters.hpp" &&
  grep -Fq 'constexpr static std::size_t QS_DEGREE = 2;' "$d/constants.hpp" ||
    { echo "NOT CONFIRMED $ID: source changed in $d"; exit 1; }
  n=$((n + 1))
done
[ "$n" = 16 ] || { echo "NOT CONFIRMED $ID: expected 16 trees, found $n"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
bad=0 ok=""
for s in 160s 160f 256s 256f 384s 384f 512s 512f; do
  d="$R/$NAME-$s"; b=${s%?}; up=$(echo "$s" | tr 'a-z' 'A-Z')
  $CC -std=gnu11 -O2 -march=native -w -Wno-psabi -I"$d" -DPID=RESOLVED_ALPHA_$up -DBITS=$b \
      "$here/reproduce_chall3_degree.c" "$d/fields.c" "$d/instances.c" "$d/utils.c" -o "$tmp/b$s" ||
    { echo "NOT CONFIRMED $ID: build failed for $s"; exit 1; }
  set -- $("$tmp/b$s")
  echo "$NAME-$s: lambda $1, decoded chall3 bits $3 + grinding bits $4 (overlap $5) = $(( $3 + $4 )); planted roots accepted $6 $7; random admissible Delta accepted $8/100000; degree-1 control $9 ${10}"
  { [ $(( $3 + $4 )) = "$1" ] && [ "$5" = 0 ] && [ "$6" = 1 ] && [ "$7" = 1 ] && [ "$8" = 0 ] &&
    [ "$9" = 1 ] && [ "${10}" = 0 ]; } || bad=1
  case $1 in 160) tgt=128 ;; *) tgt=$1 ;; esac
  if [ $(( $1 - 1 )) -lt "$tgt" ]; then ok="$ok $s:$1:$tgt"
  else echo "$NAME-$s: about 2^$(( $1 - 1 )) hash calls, not below its $tgt-bit target"; fi
done
set -- $(PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$here/reproduce_chall3_degree.py")
echo "GF(2^14) model: accepting admissible Delta per planted residual min $1 max $2; mean trials to forge $3 (2^13 = 8192), 14-bit key search $4; success within 2^12 trials: forgery $5, key search $6"
{ [ "$1" = 2 ] && [ "$2" = 2 ] && [ "$3" -gt 7600 ] && [ "$3" -lt 8800 ] && [ "$4" -gt 7600 ] && [ "$4" -lt 8800 ] &&
  [ "$(echo "$5 $6" | awk '{print ($1 > $2 + 0.1)}')" = 1 ]; } || bad=1
[ "$bad" = 0 ] || { echo "NOT CONFIRMED $ID: unexpected result above"; exit 1; }
for x in $ok; do
  set -- $(echo "$x" | tr ':' ' ')
  echo "ATTACK $ID $NAME-$1 CONFIRMED: chall3 has $2 = (lambda - w) + w bits and two planted roots, so a key-free forgery succeeds with probability 2^-$(( $2 - 1 )) per hash call (2^$(( $2 - 1 )) expected), below the $3-bit level"
done
exit 0
