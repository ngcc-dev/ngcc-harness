#!/bin/sh
# sign-05: Chinith splits the lambda_F-bit chall3 into lambda_F - w decoded bits and w grinding
# bits, all of which form the QuickSilver challenge Delta, while the check has degree d = 3 (d = 2
# for SM4th-EM). A prover without a witness plants d accepting Delta values and succeeds with
# probability d/2^lambda_F per third-challenge hash call, about 2^(lambda_F - log2 d) calls.
#
# 1. Source check in all 28 trees: k from lambda_F - w_grind (params.c), the zero check over
#    [lambda_F - w, lambda_F) (sig_impl.c), Delta = the full chall3 and the a1/a2 terms of the
#    returned a0 (QuickSilver verifier), the a-tilde values hashed before ctr, and the degree.
# 2. For each of the 14 reference sets a driver linked with the unmodified sources (Makefile flags,
#    hard-coded because the harness copy has no Makefiles; LTO left out) counts the chall3 bits
#    that decode_all_chall_3 reads and that check_challenge_3 forces to zero. It runs the shipped
#    OWF prover and verifier on explicit VOLE correlations Q[i] = V[i] ^ Delta_i * u. The verifier
#    returns a0' = q~(Delta) + a1*Delta (+ a2*Delta^2), and q~ is computable by the prover at any
#    Delta. For another key's witness the prover picks d admissible Delta (zero grinding bits,
#    opening within T_open per bavc_open) and sends as (a0, a1, a2) the coefficients of the
#    polynomial of degree < d through (z_i, q~(z_i)); the verifier then returns that a0 at all d
#    values and at no random admissible Delta. The submitted code does not hash a0 (the
#    specification does); a0' = a0 is exactly what the specified hash comparison then checks.
#    Controls: the unshifted false proof is rejected; with one coefficient fewer only d - 1 values
#    are planted; in the SM4th-d3 and uBlockith-d3 sets an honest proof returns its a0 at every
#    Delta; and except in Vistrutith a0'(Delta) of the false witness is a degree-d polynomial with
#    nonzero leading coefficient. (In SM4th-EM, uBlockith-EM and Vistrutith the shipped prover and
#    verifier already disagree on a0 for honest witnesses, and the Vistrutith verifier's a0' is not
#    of degree 3; neither affects the planting, which uses only the a1, a2 terms.)
# 3. An exact GF(2^14) model compares the grind with key search for d = 2 and 3.
# About 70 seconds; NGCC_LONG=1 tests 32 random Delta per check instead of 4 (about 110 seconds).
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-05-9
CC=${CC:-gcc}
PY=${PYTHON:-python3}
for t in "$CC" "$PY"; do
  command -v "$t" >/dev/null 2>&1 || { echo "SKIP $ID: $t not found"; exit 77; }
done
T=4; [ "${NGCC_LONG:-0}" = 1 ] && T=32
top=sign-05/Implementations
ref=$top/Reference_Implementation
sets="sm4th_d3_128s_loose sm4th_d3_128f_loose sm4th_em_d2_128s_loose sm4th_em_d2_128f_loose
sm4th_d3_128s_tight sm4th_d3_128f_tight sm4th_em_d2_128s_tight sm4th_em_d2_128f_tight
ublockith_d3_256s ublockith_d3_256f ublockith_em_d3_256s ublockith_em_d3_256f vistrutith_d3_512s vistrutith_d3_512f"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# The cited source lines must still match in all 14 reference and 14 optimized trees.
n=0
for d in "$ref"/*/ "$top"/Optimized_Implementation/*/; do
  d=${d%/}
  case $d in
    *sm4th_d3_*) q=$d/sm4th_sm4_128.c; x=lambda_f; deg=3 ;;
    *sm4th_em_*) q=$d/sm4th_sm4_128.c; x=lambda_f; deg=2 ;;
    *ublockith_*) q=$d/utils_ublock/ublockith_ublock_256.c; x=lambda; deg=3 ;;
    *vistrutith_*) q=$d/utils_vistrutah/vistrutith_vistrutah_512.c; x=lambda; deg=3 ;;
    *) echo "NOT CONFIRMED $ID: unexpected tree $d"; exit 1 ;;
  esac
  v=$d/sig_impl.c
  [ -f "$d/utils_ublock/sig_impl_ublock.c" ] && v=$d/utils_ublock/sig_impl_ublock.c
  [ -f "$d/utils_vistrutah/sig_impl_vistrutith.c" ] && v=$d/utils_vistrutah/sig_impl_vistrutith.c
  { grep -Fq '    k = (total / tau) + 1;' "$d/params.c" || grep -Fq '    params->k = (total / tau) + 1;' "$d/params.c"; } &&
  { grep -Fq "  const unsigned int total = (lambda_f > w_grind) ? (lambda_f - w_grind) : 0;" "$d/params.c" ||
    grep -Fq "  unsigned int total = (lambda > w_grind) ? (lambda - w_grind) : 0;" "$d/params.c" ||
    grep -Fq "  if (lambda > w_grind) total = lambda - w_grind;" "$d/params.c"; } &&
  grep -Fq "    .deg = $deg," "$d/params.c" &&
  grep -Fq "  if (!check_challenge_3(dsignature_chall_3(params, sig), $x - params->w_grind" "$v" &&
  grep -Fq "      if (!check_challenge_3(chall_3, $x - w_grind, $x)) {" "$v" &&
  grep -Fq '  H2_update(h2_ctx, a_tilde, lambda_bytes * num_a_tilde);' "$d/sig_impl.c" &&
  grep -Fq '  H2_update(&h2_ctx, ctr, sizeof(uint32_t));' "$d/sig_impl.c" &&
  grep -Eq '  (const )?bfSSS_t bf_delta *= bfSSS_load\(chall_3\);' "$q" &&
  grep -Fq 'bfSSS_mul(bfSSS_load(a1_tilde), bf_delta)' "$q" ||
    { echo "NOT CONFIRMED $ID: source changed in $d"; exit 1; }
  if [ "$deg" = 3 ]; then
    grep -Eq 'bfSSS_mul\(bfSSS_load\(a2_tilde\), (g_sm4_current_delta_sq|bf_delta_sq)\)' "$q" ||
      { echo "NOT CONFIRMED $ID: a2 term changed in $q"; exit 1; }
  fi
  n=$((n + 1))
done
[ "$n" = 28 ] || { echo "NOT CONFIRMED $ID: expected 28 trees, found $n"; exit 1; }
# The optimized trees share the reference parameters, decoder and zero check, so the bit counts
# measured on the reference code below hold for both.
body() { sed -n "/^bool $1(/,/^}/p" "$2"; }
for s in $sets; do
  for t in "$ref/$s" "$top/Optimized_Implementation/$s"; do
    f=$t/vole.c; grep -q '^bool decode_all_chall_3(' "$f" 2>/dev/null || f=$t/utils.c
    { body decode_all_chall_3 "$f"; body check_challenge_3 "$t/sig_impl.c"
      grep -E '^ *\.(lambda|lambda_f|tau|w_grind|t_open|deg) = ' "$t/params.c"; } > "$tmp/${t##*/}.$([ "$t" = "$ref/$s" ] && echo r || echo o)"
  done
  [ -s "$tmp/$s.r" ] && cmp -s "$tmp/$s.r" "$tmp/$s.o" ||
    { echo "NOT CONFIRMED $ID: reference and optimized $s differ in decoder, zero check or parameters"; exit 1; }
done
echo "source: k = (lambda_F - w_grind)/tau + 1, zero check over [lambda_F - w_grind, lambda_F), Delta = all of chall3, a0' = q~ + a1*Delta (+ a2*Delta^2), a-tilde hashed before ctr, d = 3 (2 for SM4th-EM), in all 28 trees; decoder, zero check and parameters identical in each reference/optimized pair"

build() {
  s=$1; d="$ref/$s"
  common="auxfunc.c bavc.c compat.c drng.c fields.c params.c prg.c random_oracle.c sig_impl.c universal_hashing.c utils.c vole.c"
  sm4="owf.c sm4_witness.c sm4th_sm4_128.c utils_sm4/sm4_affine.c utils_sm4/sm4_core.c utils_sm4/sm4_ecb.c utils_sm4/sm4_sbox.c"
  ublock="owf.c utils_ublock/sig_impl_ublock.c utils_ublock/ublock_affine.c utils_ublock/ublock_constraints.c
          utils_ublock/ublock_core.c utils_ublock/ublock_ecb.c utils_ublock/ublock_witness.c utils_ublock/ublockith_ublock_256.c"
  vis="utils_vistrutah/sig_impl_vistrutith.c utils_vistrutah/vistrutah.c utils_vistrutah/vistrutith_constraints.c
       utils_vistrutah/vistrutith_vistrutah_512.c utils_vistrutah/vistrutith_witness.c"
  ballet="utils_ballet/Ballet256256_coreE.c"
  bdef="-DUSE_BALLET=1 -DHAVE_BALLET_CORE=1"
  case $s in
    sm4th_d3_*_loose) srcs="$sm4 sig_timing.c"; inc=utils_sm4; defs="-DSM4_SBOX_TABLE"; fam=1; deg=3; bits=128; nb=16 ;;
    sm4th_d3_*_tight) srcs="$sm4 sig_timing.c $ballet"; inc="utils_ballet utils_sm4"; defs="-DSM4_SBOX_TABLE $bdef"; fam=1; deg=3; bits=160; nb=16 ;;
    sm4th_em_*_loose) srcs=$sm4; inc=utils_sm4; defs="-DSM4_SBOX_TABLE"; fam=1; deg=2; bits=128; nb=16 ;;
    sm4th_em_*_tight) srcs="$sm4 $ballet"; inc="utils_ballet utils_sm4"; defs="-DSM4_SBOX_TABLE $bdef"; fam=1; deg=2; bits=160; nb=16 ;;
    ublockith_*) srcs="$ublock $ballet"; inc="utils_ballet utils_ublock"; defs=$bdef; fam=2; deg=3; bits=256; nb=32 ;;
    vistrutith_*) srcs=$vis; inc=utils_vistrutah; defs="-DSBOX_TABLE"; fam=3; deg=3; bits=512; nb=64 ;;
  esac
  case $s in sm4th_d3_*|ublockith_d3_*) defs="$defs -DCOMPLETE=1" ;; esac
  case $s in vistrutith_*) ;; *) defs="$defs -DPOLY=1" ;; esac
  pfn=$(sed -n 's/^const params_t\* \([a-z0-9_]*\)(void) {$/\1/p' "$d/params.c")
  files=""; for f in $common $srcs; do files="$files $d/$f"; done
  incs="-I$d"; for i in $inc; do incs="$incs -I$d/$i"; done
  # shellcheck disable=SC2086
  "$CC" -O2 -std=c11 -pedantic -w $incs -include "$d/fallbacks.h" $defs -DNDEBUG -O3 \
      -DPFN="$pfn" -DSET="$s" -DFAM=$fam -DDEG=$deg -DBITS=$bits -DNBLK=$nb -DT=$T \
      -o "$tmp/t$s" "$here/reproduce_chall3_degree.c" $files -lm > "$tmp/build$s.log" 2>&1
}
set -- $sets
while [ $# -gt 0 ]; do
  for k in 1 2; do
    [ $# -gt 0 ] || break
    build "$1" &
    shift
  done
  wait
done

bad=0 ok=""
for s in $sets; do
  [ -x "$tmp/t$s" ] || { cat "$tmp/build$s.log"; echo "NOT CONFIRMED $ID: build failed for $s"; exit 1; }
  set -- $("$tmp/t$s")
  [ $# = 16 ] || { echo "NOT CONFIRMED $ID: driver failed for $s"; exit 1; }
  lam=$1 w=$2 dg=$6 tt=${16}
  ctl="false proof accepted $8/$tt"
  [ "$7" = -1 ] || ctl="honest proof accepted $7/$tt, $ctl"
  [ "$9" = -1 ] || ctl="$ctl, a0'(Delta) of degree $dg matches the verifier ${9}/$tt (leading coefficient nonzero: ${10})"
  echo "$s: lambda_F $lam, decoded chall3 bits $3 + zero-checked bits $4 (overlap $5) = $(( $3 + $4 )); shipped QuickSilver (d = $dg): $ctl; planted values accepted ${11}/$dg (distinct and admissible: ${12}), random admissible Delta ${13}/$tt; with one coefficient fewer ${14}/$(( dg - 1 )) planted, last value ${15}"
  { [ $(( $3 + $4 )) = "$lam" ] && [ "$3" = $(( lam - w )) ] && [ "$5" = 0 ] && [ "$8" = 0 ] &&
    { [ "$7" = -1 ] || [ "$7" = "$tt" ]; } && { [ "$9" = -1 ] || { [ "$9" = "$tt" ] && [ "${10}" = 1 ]; }; } &&
    [ "${11}" = "$dg" ] && [ "${12}" = 1 ] && [ "${13}" = 0 ] && [ "${14}" = $(( dg - 1 )) ] && [ "${15}" = 0 ]; } || bad=1
  case $s in sm4th_d3_*|ublockith_d3_*) [ "$7" = -1 ] && bad=1 ;; esac
  case $s in vistrutith_*) ;; *) [ "$9" = -1 ] && bad=1 ;; esac
  case $s in sm4th_*) tgt=128 ;; ublockith_*) tgt=256 ;; *) tgt=512 ;; esac
  cost=$(awk -v l="$lam" -v d="$dg" 'BEGIN { printf "%.2f", l - log(d) / log(2) }')
  if awk -v c="$cost" -v t="$tgt" 'BEGIN { exit !(c < t) }'; then ok="$ok $s:$lam:$dg:$cost:$tgt"
  else echo "$s: about 2^$cost hash calls, not below its $tgt-bit level"; fi
done
set -- $(PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$here/reproduce_chall3_degree.py")
[ $# = 14 ] || { echo "NOT CONFIRMED $ID: GF(2^14) model failed"; exit 1; }
for d in 2 3; do
  echo "GF(2^14) model, d = $1: accepting admissible Delta per planted residual min $2 max $3; mean trials to forge $4 (2^14/$1 = $(( 16384 / $1 ))), 14-bit key search $5; success within 2^12 trials: forgery $6, key search $7"
  lo=$(( 16384 / $1 * 92 / 100 )) hi=$(( 16384 / $1 * 108 / 100 ))
  { [ "$1" = "$d" ] && [ "$2" = "$d" ] && [ "$3" = "$d" ] && [ "$4" -gt "$lo" ] && [ "$4" -lt "$hi" ] &&
    [ "$5" -gt 7500 ] && [ "$5" -lt 8900 ] && [ "$(echo "$6 $7" | awk '{print ($1 > $2 + 0.1)}')" = 1 ]; } || bad=1
  shift 7
done
[ "$bad" = 0 ] || { echo "NOT CONFIRMED $ID: unexpected result above"; exit 1; }
for x in $ok; do
  set -- $(echo "$x" | tr ':' ' ')
  echo "ATTACK $ID $1 CONFIRMED: chall3 has $2 = (lambda_F - w) + w checked bits, all in Delta, and the shipped verifier returns the sent a0 at $3 planted values, so a key-free forgery succeeds with probability $3/2^$2 per hash call (2^$4 expected), below the $5-bit level"
done
exit 0
