#!/bin/sh
# sign-13-9: GreatWall splits the lambda-bit chall3 into lambda - w decoded bits and
# w zero-checked bits, but the QuickSilver check has degree 2, so a prover without the
# key plants two accepting Delta values and succeeds with probability 2^(1-lambda) per
# third-challenge hash call.
#   Source: the cited lines in all 16 trees; reference and optimized config.h agree.
#   Specification (if pdftotext is available): pp. 12, 14, 28, 31 and 54.
#   Runtime: each reference set is built from its Makefile sources (flags hard-coded,
#   since the harness has no Makefiles) with reproduce_chall3_degree.c, which counts the
#   chall3 bits that batch_vector_open decodes or rejects and runs the shipped QuickSilver
#   prover and verifier on explicit VOLE correlations. By default 128s-256f test 4 random
#   Delta per check, GreatWall512f 1, and GreatWall512s only the bit accounting (its
#   QuickSilver sources are checked to be identical to 512f). NGCC_LONG=1 tests 32 random
#   Delta (4 at 512) in every reference set and also runs all eight optimized trees.
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-13-9
CC=${CC:-gcc}
R=sign-13/Implementations/Reference_Implementation
O=sign-13/Implementations/Optimized_Implementation
SETS='128s 128f 192s 192f 256s 256f 512s 512f'
LONG=${NGCC_LONG:-0}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

# The cited source lines must still match in all 16 trees.
n=0
for d in "$R"/GreatWall* "$O"/GreatWall*; do
  while IFS='|' read -r f l; do
    grep -Fq "$l" "$d/$f" || bad "source changed in $d/$f"
  done <<'EOF'
vole_params.h|#define NONZERO_BITS_IN_CHALLENGE_3 (SECURITY_PARAM - ZERO_BITS_IN_CHALLENGE_3)
vole_params.h|#define VOLE_MIN_K (NONZERO_BITS_IN_CHALLENGE_3  / BITS_PER_WITNESS)
vole_params.h|#define VOLES_MAX_K (NONZERO_BITS_IN_CHALLENGE_3  % BITS_PER_WITNESS)
vector_com.c|if (last_bits >> (64 - ZERO_BITS_IN_CHALLENGE_3))
quicksilver.c|mac_mask = poly_2secpar_add(mac_mask, poly_secpar_mul(linear_term, state->delta));
quicksilver.h|#define QUICKSILVER_PROOF_BYTES (SECURITY_PARAM / 8)
quicksilver.h|out.mac0 = poly_secpar_mul(x.mac, y.mac);
quicksilver.h|out.mac0 = poly_2secpar_from_secpar(state->deltaSq);
faest.c|memcpy(&delta_block, delta, sizeof(delta_block));
faest.c|memcpy(hash_prefix + sizeof(chal2) + QUICKSILVER_PROOF_BYTES, qs_check, QUICKSILVER_CHECK_BYTES);
faest.c|hash_update(&hasher, qs_check, QUICKSILVER_CHECK_BYTES);
faest.c|hash_update(&hasher, counter, COUNTER_BYTES);
faest.c|return memcmp(delta, &delta_check, sizeof(delta_check)) == 0;
faest.h|#if USE_IMPROVED_VECTOR_COMMITMENTS == 0 && ZERO_BITS_IN_CHALLENGE_3 == 0
EOF
  [ "$(grep -cF 'for (size_t i = NONZERO_BITS_IN_CHALLENGE_3; i < SECURITY_PARAM; i++)' "$d/vector_com.c")" -ge 2 ] ||
    bad "zero-bit checks changed in $d/vector_com.c"
  n=$((n + 1))
done
[ "$n" = 16 ] || bad "expected 16 trees, found $n"
cfg() { grep -E '^#define (SECURITY_PARAM|BITS_PER_WITNESS|ZERO_BITS_IN_CHALLENGE_3|BATCH_VECTOR_OPENING_SEEDS_TRESHOLD) [0-9]' "$1/config.h"; }
for s in $SETS; do
  [ "$(cfg "$R/GreatWall$s")" = "$(cfg "$O/GreatWall$s")" ] || bad "reference and optimized config.h differ for $s"
done
for f in quicksilver.c quicksilver.h owf_proof.c owf_proof.h faest.c polynomials.h polynomials_impl.h universal_hash.h; do
  cmp -s "$R/GreatWall512s/$f" "$R/GreatWall512f/$f" || bad "$f differs between GreatWall512s and GreatWall512f"
done
echo "source: 16/16 trees match the cited lines; reference and optimized config.h agree per set"

if command -v pdftotext >/dev/null 2>&1; then
  pg() { pdftotext -layout -f "$1" -l "$1" sign-13/sign-13-spec.pdf - 2>/dev/null; }
  pg 12 | grep -Fq 'term vanishes and bi becomes an affine function' &&
  pg 14 | grep -Fq 'decoded into the index vector I, while the remaining wgrind bits are required' &&
  pg 28 | grep -Fq 'τ0 k0 + τ1 k1 = nch' &&
  pg 31 | grep -Eq 'GreatWall-192 +197 +Level 1 +192 +80' &&
  pg 54 | grep -Fq 'that analysis yields εks ≤ 2−λ' || bad "specification text changed"
  echo "spec: degree-2 check (p. 12), lambda - wgrind decoded bits (pp. 14, 28), GreatWall-192 at Level 1 (p. 31), eps_ks <= 2^-lambda (p. 54)"
else
  echo "spec: pdftotext unavailable, text check skipped"
fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
build() {   # $1 = r (reference) or o (optimized), $2 = set
  if [ "$1" = r ]; then
    d=$R/GreatWall$2; fl='-O2 -march=x86-64'; extra='aes.c aes_impl.c KeccakP-1600-reference.c'
  else
    d=$O/GreatWall$2; fl='-O3 -march=x86-64 -mavx2 -maes -mpclmul -fomit-frame-pointer'
    extra='KeccakHashtimes4.c KeccakP-1600-times2-SIMD128.c KeccakP-1600-times4-SIMD256.c KeccakP-1600-times8-on4.c KeccakSpongetimes4.c KeccakP-1600-AVX2.s'
    [ "${2%?}" = 512 ] || extra="$extra aes.c aes_impl.c"
  fi
  srcs=
  for f in SIG_AlgorithmInstance.c drng.c api.c block.c block_impl.c faest.c greatwall.c "greatwall-${2%?}-matrix.c" \
           greatwall_impl.c hash.c KeccakHash.c KeccakSponge.c owf_proof.c polynomials.c polynomials_impl.c prgs.c \
           quicksilver.c randomness_randombytes.c small_vole.c transpose.c universal_hash.c util.c vector_com.c \
           vole_check.c vole_commit.c $extra; do
    srcs="$srcs $d/$f"
  done
  # Makefile flags; GCC 14 and later also need implicit declarations downgraded
  $CC $fl -std=c11 -w -Wno-error=implicit-function-declaration -I"$d" "$here/reproduce_chall3_degree.c" $srcs \
      -o "$tmp/$1$2" >"$tmp/$1$2.log" 2>&1 || touch "$tmp/$1$2.fail"
}
builds() {  # two compiler jobs at a time
  k=$1; shift
  while [ $# -gt 0 ]; do
    build "$k" "$1" & p1=$!
    p2=
    if [ $# -gt 1 ]; then build "$k" "$2" & p2=$!; fi
    wait $p1; [ -n "$p2" ] && wait $p2
    shift; [ $# -gt 0 ] && shift
  done
  for s in $SETS; do
    [ -e "$tmp/$k$s.fail" ] && { tail -5 "$tmp/$k$s.log"; bad "build failed for $k $s"; }
  done
  return 0
}
run() {     # $1 = r or o, $2 = set, $3 = T
  out=$("$tmp/$1$2" "$3") || bad "driver failed for $1 $2"
  set -- $1 $2 $3 $(echo "$out" | sed -n 's/^ACCT //p') $(echo "$out" | sed -n 's/^QS //p')
  k=$1 s=$2 t=$3; shift 3
  [ $# -ge 9 ] || bad "no accounting output for $k $s"
  lam=$1 w=$2 ctr=$3 ok0=$4 dec=$5 zero=$6 ztop=$7 flow=$8 parsed=$9
  [ "$k" = r ] && tree=reference || tree=optimized
  line="GreatWall$s $tree: lambda $lam, decoded chall3 bits $dec + zero-checked bits $zero = $((dec + zero)) (parse width $parsed, counter $ctr bytes)"
  { [ "$ok0" = 1 ] && [ $((dec + zero)) = "$lam" ] && [ "$zero" = "$w" ] && [ "$ztop" = "$w" ] && [ "$flow" = 0 ] &&
    [ "$parsed" = $((lam - w)) ] && [ "$dec" = "$parsed" ] && [ "$ctr" = 4 ]; } || { echo "$line"; bad "bit accounting for $k $s"; }
  if [ "$t" = 0 ]; then echo "$line; QuickSilver not run by default (sources identical to GreatWall512f)"; return 0; fi
  [ "$k" = r ] && qs="$qs $s"
  shift 9
  [ $# = 11 ] || bad "no QuickSilver output for $k $s"
  echo "$line; shipped QuickSilver: honest proof accepted $1/${11}, false witness accepted $2/${11}, residual = E*Delta*(Delta+1) $3/${11} (vanishes at 0 and 1: $4, E != 0: $5); planted roots accepted $6 $7, other admissible Delta $8/${11}; degree-1 control $9 ${10}"
  { [ "$1" = "${11}" ] && [ "$2" = 0 ] && [ "$3" = "${11}" ] && [ "$4" = 1 ] && [ "$5" = 1 ] && [ "$6" = 1 ] &&
    [ "$7" = 1 ] && [ "$8" = 0 ] && [ "$9" = 1 ] && [ "${10}" = 0 ]; } || bad "QuickSilver result for $k $s"
}

qs=
builds r $SETS
for s in $SETS; do
  case $s in
    512s) [ "$LONG" = 1 ] && t=4 || t=0 ;;
    512f) [ "$LONG" = 1 ] && t=4 || t=1 ;;
    *) [ "$LONG" = 1 ] && t=32 || t=4 ;;
  esac
  run r "$s" "$t"
done
if [ "$LONG" = 1 ]; then
  if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw aes /proc/cpuinfo && grep -qw pclmulqdq /proc/cpuinfo; then
    builds o $SETS
    for s in $SETS; do run o "$s" 32; done
  else
    echo "NOTE $ID: CPU lacks AVX2, AES-NI or PCLMULQDQ; the optimized trees are not run"
  fi
fi
for s in $SETS; do
  lam=${s%?}
  case $lam in
    192) echo "GreatWall$s: about 2^191 hash calls, above its 128-bit NGCC target (Level 1, Table 3) and one bit below its own 192-bit claim" ;;
    *) case " $qs " in *" $s "*) by="the shipped verifier accepts" ;; *) by="the GreatWall512f run of the same QuickSilver sources accepts" ;; esac
       echo "ATTACK $ID GreatWall$s CONFIRMED: all $lam chall3 bits are decoded or zero-checked and $by two planted roots, so a key-free forgery succeeds with probability 2^-$((lam - 1)) per hash call (2^$((lam - 1)) expected), below the $lam-bit level" ;;
  esac
done
exit 0
