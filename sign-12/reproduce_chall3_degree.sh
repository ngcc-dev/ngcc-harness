#!/bin/sh
# sign-12-9: Galas splits the lambda-bit chall3 into lambda - w decoded bits and w
# grinding bits, but the QuickSilver check has degree 3, so a prover without a witness
# plants three accepting Delta values and succeeds with probability 3/2^lambda per
# third-challenge hash call (2^(lambda - 1.58) calls).
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-12-9
CC=${CC:-gcc}
CXX=${CXX:-g++}
PY=${PYTHON:-python3}
R=sign-12/Implementations/Reference_Implementation
O=sign-12/Implementations/Optimized_Implementation
SETS="160S 160F 256S 256F 384S 384F 512S 512F"
Q="160F 256F"   # sets that run the QuickSilver test (about 35 s at 256F, 6 min at 512F)
[ "${NGCC_LONG:-0}" = 1 ] && Q=$SETS
for t in "$CC" "$CXX" "$PY"; do
  command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done

# The cited source lines must still match in all sixteen trees.
n=0
for s in $SETS; do
  d="$R/Galas-$s"
  grep -Fq '#define K_OF(lambda, w_grind, tau)   (((lambda) - (w_grind)) / (tau) + 1)' "$d/galas/instances.c" &&
  grep -Fq '#define TAU1_OF(lambda, w_grind, tau) (((lambda) - (w_grind)) % (tau))' "$d/galas/instances.c" &&
  grep -Fq '    for (unsigned bit = lambda - w_grind; bit < lambda; ++bit) {' "$d/galas/challenge.c" &&
  grep -Fq '#define QS_DEGREE 3u' "$d/galas/qs_proof_ref.c" &&
  grep -Fq '        if (!gf_is_zero(st->ctx, xmax.c[QS_DEGREE])) return -1;' "$d/galas/qs_proof_ref.c" &&
  grep -Fq '        gf_from_bytes(ctx, st->delta_pows[0], delta);' "$d/galas/qs_proof_ref.c" &&
  grep -Fq '    gf_mul(ctx, term, p1, st->delta_pows[1]);' "$d/galas/qs_proof_ref.c" &&
  grep -Fq 'static unsigned qs_proof_bytes(unsigned lambda) { return 2u * (lambda / 8u); }' "$d/ngcc/SIG_AlgorithmInstance.c" &&
  grep -Fq '    galas_H2_update(&ctx, qs_check, lambda / 8u);' "$d/ngcc/SIG_AlgorithmInstance.c" &&
  grep -Fq '    galas_H2_update(&ctx, qs_proof, qs_proof_bytes(lambda));' "$d/ngcc/SIG_AlgorithmInstance.c" &&
  grep -Fq '    galas_H2_update(&ctx, ctrbuf, sizeof(ctrbuf));' "$d/ngcc/SIG_AlgorithmInstance.c" &&
  grep -Fq '    if (!galas_check_chall_3(delta, lambda, ps->p.w_grind)) return -3;' "$d/ngcc/SIG_AlgorithmInstance.c" &&
  grep -Fq '    hash_challenge_3(delta_check, chall_2, qs_check, qs_proof, ctr, lambda);' "$d/ngcc/SIG_AlgorithmInstance.c" &&
  grep -Fq '    int ok = (memcmp(delta, delta_check, lb) == 0);' "$d/ngcc/SIG_AlgorithmInstance.c" ||
    { echo "NOT CONFIRMED $ID: source changed in $d"; exit 1; }
  d="$O/Galas-$s"
  grep -Fq '    constexpr static std::size_t delta_bits_v = secpar_bits - zero_bits_in_delta_v;' "$d/parameters.hpp" &&
  grep -Fq '    constexpr static std::size_t QS_DEGREE = 3;' "$d/constants.hpp" &&
  grep -Fq '    for (size_t i = secpar_to_bits(S) - 1; i >= CP::VEC_COM::delta_bits_v; --i)' "$d/faest.inc" &&
  grep -Fq '    memcpy(&delta_block, delta, sizeof(delta_block));' "$d/faest.inc" &&
  grep -Fq '        grinding_hasher.update_1(qs_proof, CP::QS::PROOF_BYTES);' "$d/faest.inc" &&
  grep -Fq '        hasher.update(counter, P::grinding_counter_size);' "$d/faest.inc" &&
  grep -Fq '            mask += poly_secpar<S>::load_dup(proof) * this->delta_powers[max_degree - 2];' "$d/quicksilver.hpp" ||
    { echo "NOT CONFIRMED $ID: source changed in $d"; exit 1; }
  n=$((n + 2))
done
[ "$n" = 16 ] || { echo "NOT CONFIRMED $ID: expected 16 trees, found $n"; exit 1; }

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
cat > "$tmp/opt.cpp" <<'EOF'
#include <cstdio>
#include "parameters.hpp"
#include "constants.hpp"
int main() {
  using P = faest::galas::GSET;
  using V = P::CONSTS::VEC_COM;
  std::printf("%zu %zu %zu %zu %zu\n", (size_t)P::secpar_bits, (size_t)(V::NUM_MIN_K * V::MIN_K + V::NUM_MAX_K * V::MAX_K),
              (size_t)P::zero_bits_in_delta_v, (size_t)P::OWF_CONSTS::QS_DEGREE,
              (size_t)(P::CONSTS::QS::PROOF_BYTES / P::secpar_bytes));
}
EOF
SRCS="galas/gf2n.c galas/owf.c galas/bf.c galas/xof.c galas/bavc.c galas/vole.c galas/instances.c
      galas/universal_hashing.c galas/vole_check_ref.c galas/qs_proof_ref.c galas/quicksilver.c
      galas/qs_gadgets.c galas/random_oracle.c galas/sign_helpers.c galas/challenge.c
      galas/qs_constraint.c galas/qs_full_constraints.c ngcc/auxfunc.c ngcc/drng.c"
bad=0
for s in $SETS; do
  d="$R/Galas-$s"; i=0; mkdir -p "$tmp/$s"
  for f in $SRCS "$here/reproduce_chall3_degree.c"; do   # Makefile CFLAGS; the driver includes SIG_AlgorithmInstance.c
    $CC -std=c99 -O2 -D_POSIX_C_SOURCE=200809L -DGALAS_INSTANCE=GALAS_$s -DGALAS_INSTANCE_NAME="\"Galas-$s\"" \
        -I"$d/galas" -I"$d/ngcc" -w -c "$(case $f in /*) echo "$f" ;; *) echo "$d/$f" ;; esac)" \
        -o "$tmp/$s/$(basename "${f%.c}").o" &
    i=$((i + 1)); [ $((i % 2)) = 0 ] && wait
  done
  wait
  $CC -o "$tmp/r$s" "$tmp/$s"/*.o -lm || { echo "NOT CONFIRMED $ID: reference build failed for Galas-$s"; exit 1; }
  lc=$(echo "$s" | tr 'A-Z' 'a-z')
  $CXX -std=c++23 -O1 -march=x86-64 -w -I"$O/Galas-$s" -DGSET=galas_ngcc_$lc "$tmp/opt.cpp" -o "$tmp/o$s" ||
    { echo "NOT CONFIRMED $ID: optimized constants build failed for Galas-$s"; exit 1; }
done

# QuickSilver runs, two at a time
i=0
for s in $Q; do
  "$tmp/r$s" 1 > "$tmp/q$s.out" 2>&1 &
  i=$((i + 1)); [ $((i % 2)) = 0 ] && wait
done
wait

ok=""
for s in $SETS; do
  set -- $("$tmp/o$s")
  echo "Galas-$s optimized: lambda $1, decoded chall3 bits $2 + grinding bits $3 = $(( $2 + $3 )); QS_DEGREE $4, proof values $5"
  { [ $(( $2 + $3 )) = "$1" ] && [ "$4" = 3 ] && [ "$5" = 2 ]; } || bad=1
  set -- $("$tmp/r$s")
  [ $# = 5 ] || { echo "NOT CONFIRMED $ID: reference driver failed for Galas-$s"; exit 1; }
  lam=$1
  echo "Galas-$s reference: lambda $1, decoded chall3 bits $3 + grinding bits $4 (overlap $5) = $(( $3 + $4 ))"
  { [ $(( $3 + $4 )) = "$1" ] && [ "$5" = 0 ]; } || bad=1
  qs=0
  case " $Q " in *" $s "*)
    qs=1
    set -- $(cat "$tmp/q$s.out")
    [ $# = 24 ] || { echo "NOT CONFIRMED $ID: QuickSilver driver failed for Galas-$s: $*"; exit 1; }
    T=${24}
    echo "Galas-$s QuickSilver: witness valid (honest, false) $6 $7; shipped prover status (honest, false) $8 $9; honest proof accepted ${10}/$T; false witness: residual = E*Delta^3 ${13}/$T (E != 0: ${11}), accepted ${12}/$T; planted roots accepted ${14} ${15} ${16} (openings ${17}/3, chall3 hash input equal ${18}/3), other admissible Delta ${19}/$T; degree-2 control (honest witness) ${20} ${21} ${22}; reconstructions matching the commitment ${23}/$(( 2 * T ))"
    { [ "$6" = 1 ] && [ "$7" = 0 ] && [ "$8" = 0 ] && [ "$9" = -1 ] && [ "${10}" = "$T" ] && [ "${11}" = 1 ] &&
      [ "${12}" = 0 ] && [ "${13}" = "$T" ] && [ "${14}" = 1 ] && [ "${15}" = 1 ] && [ "${16}" = 1 ] &&
      [ "${17}" = 3 ] && [ "${18}" = 3 ] && [ "${19}" = 0 ] && [ "${20}" = 1 ] && [ "${21}" = 1 ] &&
      [ "${22}" = 0 ] && [ "${23}" = $(( 2 * T )) ]; } || bad=1 ;;
  esac
  case $lam in 160) tgt=128 ;; *) tgt=$lam ;; esac
  e=$(awk -v l="$lam" 'BEGIN { printf "%.2f", l - log(3) / log(2) }')
  if [ "$(awk -v e="$e" -v t="$tgt" 'BEGIN { print (e < t) }')" = 1 ]; then ok="$ok $s:$lam:$tgt:$e:$qs"
  else echo "Galas-$s: about 2^$e hash calls, not below its $tgt-bit NGCC target"; fi
done
set -- $(PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$here/reproduce_chall3_degree.py")
echo "GF(2^14) model: accepting admissible Delta per planted cubic residual min $1 max $2, per degree-2 control min $3 max $4; mean chall3 draws to hit a planted root: three roots $5 (2^14/3 = 5461), two roots $6 (2^14/2 = 8192)"
{ [ "$1" = 3 ] && [ "$2" = 3 ] && [ "$3" = 2 ] && [ "$4" = 2 ] && [ "$5" -gt 4640 ] && [ "$5" -lt 6280 ] &&
  [ "$6" -gt 6960 ] && [ "$6" -lt 9420 ]; } || bad=1
[ "$bad" = 0 ] || { echo "NOT CONFIRMED $ID: unexpected result above"; exit 1; }
for x in $ok; do
  set -- $(echo "$x" | tr ':' ' ')
  if [ "$5" = 1 ]; then v="the shipped verifier reproduces the forger's chall3 hash input at three planted roots"
  else v="the same degree-3 verifier code (planted roots tested at Galas-${Q##* }; NGCC_LONG=1 tests this set)"; fi
  echo "ATTACK $ID Galas-$1 CONFIRMED: chall3 has $2 = (lambda - w) + w checked bits and $v, so a key-free forgery succeeds with probability 3/2^$2 per hash call (2^$4 expected), below the $3-bit level"
done
exit 0
