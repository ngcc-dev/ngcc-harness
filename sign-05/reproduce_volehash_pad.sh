#!/bin/sh
# sign-05: in the degree-3 sets the code's VOLEHash xors its one-time pad from u[ell + lambda_F, ...)
# instead of u[ell + 2 lambda_F, ...), so the pad's first lambda_F bits are the second QuickSilver
# mask u*_1 that already masks a2~, and the last lambda_F bits of u are never used. Every signature
# then publishes (a1~, a2~, u~) = 3 lambda_F + B masked bits with only 2 lambda_F + B mask bits.
#
# 1. Source check in all 28 trees: the pad offset ell + 1*lambda_F and the hashed length
#    ceil((ell + 2 lambda_F)/lambda_F) in universal_hashing.c, ell_hat = ell + d*lambda_F + B in
#    params.c, u~ = vole_hash(chall_1, u) at signing, and in the 20 degree-3 trees the prover's
#    masks u*_1 = u[ell + lambda_F, ell + 2 lambda_F) with a2~ masked by u*_1.
# 2. Per set, a driver linked with the unmodified sources (flags hard-coded, as the harness copy has
#    no Makefiles; LTO left out) signs with sig_sign and verifies with sig_verify, recording the
#    verifier's chall_1, Q, chall_2 and chall_3 through --wrap. From that public data it evaluates
#    the published values for any witness w' and mask m with the shipped prover and vole_hash, finds
#    the check vectors z with z . L = 0 for the linear mask map L, and compares z . published with
#    z . view(w', 0) for the true extended witness, another key's witness, and the true witness
#    with one bit flipped. Control: the same set built with the specified pad offset
#    ell + 2*lambda_F, whose signatures verify and leave no check (kernel 0).
# 3. NGCC_LONG=1 also solves two 18-bit windows of the SM4th-d3-128f-lo witness (three encryption
#    words; three key-schedule words) from the check bits, with every other witness bit given.
# About 90 seconds (SM4th-d3-128f-lo with its control, uBlockith-EM-d3-256f). NGCC_LONG=1 runs
# the eight SM4th-d3 and uBlockith reference sets with two signatures each, Vistrutith-d3-512f
# with one, a control per family, the degree test and the two windows on SM4th-d3-128f-lo (about
# 30 minutes; Vistrutith-d3-512s shares the checked source and is not run).
set -u; here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-05-10
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
top=sign-05/Implementations
ref=$top/Reference_Implementation
[ -d "$ref" ] || { echo "NOT CONFIRMED $ID: $ref not found"; exit 1; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

# The cited source lines must still match in all 14 reference and 14 optimized trees.
n=0
for d in "$ref"/*/ "$top"/Optimized_Implementation/*/; do
  d=${d%/}
  case $d in
    *sm4th_d3_*) q=$d/sm4th_sm4_128.c; s=$d/sig_impl.c; b=128; x=lambda_f; deg=3; m=SM4TH_LAMBDA; p=bf_ ;;
    *sm4th_em_*) q=; s=$d/sig_impl.c; b=128; x=lambda_f; deg=2 ;;
    *ublockith_*) q=$d/utils_ublock/ublockith_ublock_256.c; s=$d/utils_ublock/sig_impl_ublock.c; b=256; x=lambda; deg=3; m=UBLOCKITH_LAMBDA; p= ;;
    *vistrutith_*) q=$d/utils_vistrutah/vistrutith_vistrutah_512.c; s=$d/utils_vistrutah/sig_impl_vistrutith.c; b=512; x=lambda; deg=3; m=VISTRUTITH_LAMBDA; p= ;;
    *) echo "NOT CONFIRMED $ID: unexpected tree $d"; exit 1 ;;
  esac
  u=$d/universal_hashing.c
  grep -Fq "  const uint8_t* x1 = x + (ell + 1 * BF${b}_NUM_BYTES * 8) / 8;" "$u" &&
  grep -Fq "  const unsigned int length_lambda = (ell + 3 * lambda - 1) / lambda;" "$u" &&
  grep -Eq "  ctx->length_lambda = \(ell \+ 3u \* (ctx->lambda|vh_lambda_bits\(\)) - 1u\)" "$u" &&
  grep -Fq "_tail = x0 + (ctx->ell + 1 * BF" "$u" &&
  grep -Fq "  params->ell_hat_bits = params->ell + params->deg * params->$x + UNIVERSAL_HASH_B_BITS;" "$d/params.c" &&
  grep -Fq "    .deg = $deg," "$d/params.c" &&
  grep -Fq "  vole_hash(signature_u_tilde(params, sig), chall_1, u, ell, $x);" "$s" ||
    { echo "NOT CONFIRMED $ID: source changed in $d"; exit 1; }
  if [ "$deg" = 3 ]; then
    grep -Fq "${p}u_star_1 = bfSSS_sum_poly_bits(u + ($m / 8u));" "$q" &&
    grep -Fq "add(${p}v_star_1, ${p}u_star_0), ${p}u_star_1);" "$q" ||
      { echo "NOT CONFIRMED $ID: prover masks changed in $q"; exit 1; }
  fi
  n=$((n + 1))
done
[ "$n" = 28 ] || { echo "NOT CONFIRMED $ID: expected 28 trees, found $n"; exit 1; }
echo "source: VOLEHash pad from u[ell + lambda_F, ell + 2 lambda_F + B), hashed prefix u[0, ell + 2 lambda_F), ell_hat = ell + d lambda_F + B, u~ = vole_hash(chall_1, u), in all 28 trees; a2~ masked by u*_1 = u[ell + lambda_F, ell + 2 lambda_F) in the 20 degree-3 trees"

build() { # build <source tree> <set> <output>
  d=$1; s=$2
  common="auxfunc.c bavc.c compat.c drng.c fields.c params.c prg.c random_oracle.c sig_impl.c universal_hashing.c utils.c vole.c $s.c ${s}_AlgorithmInstance.c"
  sm4="owf.c sm4_witness.c sm4th_sm4_128.c utils_sm4/sm4_affine.c utils_sm4/sm4_core.c utils_sm4/sm4_ecb.c utils_sm4/sm4_sbox.c sig_timing.c"
  ublock="owf.c utils_ublock/sig_impl_ublock.c utils_ublock/ublock_affine.c utils_ublock/ublock_constraints.c
          utils_ublock/ublock_core.c utils_ublock/ublock_ecb.c utils_ublock/ublock_witness.c utils_ublock/ublockith_ublock_256.c"
  vis="utils_vistrutah/sig_impl_vistrutith.c utils_vistrutah/vistrutah.c utils_vistrutah/vistrutith_constraints.c
       utils_vistrutah/vistrutith_vistrutah_512.c utils_vistrutah/vistrutith_witness.c"
  ballet="utils_ballet/Ballet256256_coreE.c"
  bdef="-DUSE_BALLET=1 -DHAVE_BALLET_CORE=1"
  case $s in
    sm4th_d3_*_loose) srcs=$sm4; inc=utils_sm4; defs="-DSM4_SBOX_TABLE"; fam=1; vf=sm4_128_verifier ;;
    sm4th_d3_*_tight) srcs="$sm4 $ballet"; inc="utils_ballet utils_sm4"; defs="-DSM4_SBOX_TABLE $bdef"; fam=1; vf=sm4_128_verifier ;;
    ublockith_*) srcs="$ublock $ballet"; inc="utils_ballet utils_ublock"; defs=$bdef; fam=2; vf=ublock_256_verifier ;;
    vistrutith_*) srcs=$vis; inc=utils_vistrutah; defs="-DSBOX_TABLE"; fam=3; vf=vistrutith_512_verifier ;;
  esac
  files=""; for f in $common $srcs; do files="$files $d/$f"; done
  incs="-I$d"; for i in $inc; do incs="$incs -I$d/$i"; done
  # shellcheck disable=SC2086
  "$CC" -O2 -std=c11 -pedantic -w $incs -include "$d/fallbacks.h" $defs -DNDEBUG -O3 \
      -DSET="$s" -DSET_H="\"$s.h\"" -DAI_H="\"${s}_AlgorithmInstance.h\"" -DFAM=$fam -DDEG=3 \
      -Wl,--wrap=vole_hash_precompute_init -Wl,--wrap=$vf \
      -o "$3" "$here/reproduce_volehash_pad.c" $files -lm > "$3.log" 2>&1
}
control() { # copy a set and move the pad to the specified offset ell + 2*lambda_F
  mkdir -p "$tmp/ctl" && cp -R "$ref/$1" "$tmp/ctl/$1" || return 1
  f=$tmp/ctl/$1/universal_hashing.c
  k=$(grep -c 'ell + 1 \* BF[0-9]*_NUM_BYTES \* 8) / 8' "$f")
  sed 's/ell + 1 \* \(BF[0-9]*_NUM_BYTES\) \* 8) \/ 8/ell + 2 * \1 * 8) \/ 8/' "$f" > "$f.new" && mv "$f.new" "$f"
  [ "$k" -ge 11 ] && [ "$(grep -c 'ell + 2 \* BF[0-9]*_NUM_BYTES \* 8) / 8' "$f")" = "$k" ]
}

if [ "${NGCC_LONG:-0}" = 1 ]; then
  sets="sm4th_d3_128f_loose sm4th_d3_128s_loose sm4th_d3_128f_tight sm4th_d3_128s_tight ublockith_d3_256f
ublockith_d3_256s ublockith_em_d3_256f ublockith_em_d3_256s vistrutith_d3_512f"
  ctls="sm4th_d3_128f_loose ublockith_em_d3_256f vistrutith_d3_512f"; NS=2
else
  sets="sm4th_d3_128f_loose ublockith_em_d3_256f"; ctls="sm4th_d3_128f_loose"; NS=1
fi
jobs=""
for s in $sets; do jobs="$jobs $ref/$s:$s:$tmp/t_$s"; done
for s in $ctls; do
  control "$s" || { echo "NOT CONFIRMED $ID: could not patch the control copy of $s"; exit 1; }
  jobs="$jobs $tmp/ctl/$s:$s:$tmp/c_$s"
done
ns() { case $1 in vistrutith_*) echo 1 ;; *) echo "$NS" ;; esac; } # Vistrutith: about 7 minutes per signature
run() { # build and run one job: <tree>:<set>:<binary>
  IFS=: read -r d s o <<EOF
$1
EOF
  build "$d" "$s" "$o" || { echo "BUILDFAIL $o" > "$o.out"; return; }
  a=""; case $o in */t_sm4th_d3_128f_loose) [ "${NGCC_LONG:-0}" = 1 ] && a=deg ;; esac
  "$o" "$(ns "$s")" $a > "$o.out" 2>&1 || echo "RUNFAIL" >> "$o.out"
}
set -- $jobs
while [ $# -gt 0 ]; do
  for k in 1 2; do
    [ $# -gt 0 ] || break
    run "$1" &
    shift
  done
  wait
done

bad=0 ok=""
if [ "${NGCC_LONG:-0}" = 1 ]; then
  # Window recovery at SM4th-d3-128f-lo: 18 unknown bits, every other witness bit given.
  b=$tmp/t_sm4th_d3_128f_loose
  enc=1136,1137,1138,1139,1140,1141,1168,1169,1170,1171,1172,1173,1200,1201,1202,1203,1204,1205
  key=0,1,2,3,4,5,128,129,130,131,132,133,256,257,258,259,260,261
  [ -x "$b" ] && { "$b" win "$enc" > "$tmp/win_enc" 2>&1 & "$b" win "$key" > "$tmp/win_key" 2>&1 & wait; }
  for w in enc key; do
    set -- $(cat "$tmp/win_$w" 2>/dev/null)
    [ $# = 9 ] || { echo "NOT CONFIRMED $ID: window recovery failed ($w)"; exit 1; }
    echo "window recovery at $1 ($w words): $2 unknown bits, $4 signatures, $5 equations, rank $6 of $3 monomials, inconsistent $7, bits determined $8, correct $9"
    { [ "$7" = 0 ] && [ "$8" = "$2" ] && [ "$9" = "$2" ]; } || bad=1
  done
fi
for s in $sets; do
  o=$tmp/t_$s
  grep -q FAIL "$o.out" && { cat "$o.log" "$o.out"; echo "NOT CONFIRMED $ID: build or run failed for $s"; exit 1; }
  set -- $(cat "$o.out")
  [ $# -ge 10 ] || { cat "$o.out"; echo "NOT CONFIRMED $ID: driver failed for $s"; exit 1; }
  lf=$2 pub=$3 rk=$4 kd=$5 sg=$6 tm=$7 wm=$8 fm=$9 ft=${10} want=$(ns "$s")
  line="$s: $sg/$want signatures verified; published $pub masked bits, mask map rank $rk, $kd check bits; true witness matches $tm/$sg, another key's witness $wm/$sg, one-bit-flipped witness $fm/$ft"
  [ $# -ge 14 ] && line="$line; nonzero derivatives of order 2, 3, 4: ${11}, ${12}, ${13} of ${14}"
  echo "$line"
  if [ "$kd" = "$lf" ] && [ "$rk" = $(( pub - lf )) ] && [ "$sg" = "$want" ] && [ "$tm" = "$want" ] &&
     [ "$wm" = 0 ] && [ "$fm" = 0 ] && { [ $# -lt 14 ] || { [ "${13}" = 0 ] && [ "${12}" = "${14}" ]; }; }; then
    ok="$ok $s:$lf:$pub:$rk"
  else bad=1; fi
done
for s in $ctls; do
  o=$tmp/c_$s
  grep -q FAIL "$o.out" && { cat "$o.log" "$o.out"; echo "NOT CONFIRMED $ID: control build or run failed for $s"; exit 1; }
  set -- $(cat "$o.out")
  [ $# -ge 10 ] || { echo "NOT CONFIRMED $ID: control driver failed for $s"; exit 1; }
  echo "control $s with the pad at ell + 2 lambda_F: $6/$(ns "$s") signatures verified; mask map rank $4 of $3, $5 check bits"
  { [ "$5" = 0 ] && [ "$4" = "$3" ] && [ "$6" = "$(ns "$s")" ]; } || bad=1
done
[ "$bad" = 0 ] || { echo "NOT CONFIRMED $ID: unexpected result above"; exit 1; }
for x in $ok; do
  set -- $(echo "$x" | tr ':' ' ')
  echo "ATTACK $ID $1 CONFIRMED: each signature publishes $3 masked bits but its masks span only $4, so $2 bits of (a1~, a2~, u~) are a fixed function of the extended witness and public data; the true witness reproduces them, another key's witness and a one-bit change do not"
done
exit 0
