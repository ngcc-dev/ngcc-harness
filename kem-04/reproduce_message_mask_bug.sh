#!/bin/sh
# kem-04 (BAG-Piglet): message_random2 applies o[size - 1] &= 0x07 using
# size = PARAM_K (3 or 4) instead of CPAPKE_PT_SIZE (18, 40, 52, 66),
# deterministically zeroing 5 bits of every encapsulated plaintext across all
# 8 submitted trees (Reference and Optimized, 128/256/384/512).
#
# Checks:
#   1. Source lines in all 8 trees (ffi_vec.c, ccakem.c, parameters.h).
#   2. Specification text (if pdftotext is available).
#   3. Runtime across all 8 unmodified trees plus 4 patched Reference controls
#      (with `o[size - 1] &= 0x07;` removed in a temp copy).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v cc >/dev/null 2>&1 || { echo 'SKIP kem-04: cc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-04-9: $1"; exit 1; }

impl=kem-04/Implementations
drv=$here/reproduce_message_mask_bug.c
[ -f "$drv" ] || drv=kem-04/reproduce_message_mask_bug.c
[ -d "$impl/Reference_Implementation/bag_piglet128" ] || bad "tree not found under $(pwd)"
JOBS=${JOBS:-2}

# 1. Source check across all 8 trees
n=0
for t in Reference_Implementation Optimized_Implementation; do
  for l in 128 256 384 512; do
    d="$impl/$t/bag_piglet$l"
    grep -Fq 'o[size - 1] &= 0x07;' "$d/src/ffi/ffi_vec.c" || bad "$d/src/ffi/ffi_vec.c changed"
    grep -Fq 'message_random2(message, PARAM_K);' "$d/src/common/ccakem.c" || bad "$d/src/common/ccakem.c changed"
    grep -Fq 'memset(str, 0, compact_size(size));' "$d/src/ffi/ffi_vec.c" || bad "$d/src/ffi/ffi_vec.c compact changed"
    n=$((n + 1))
  done
done
[ "$n" = 8 ] || bad "expected 8 trees, found $n"
echo "source: 8/8 trees pass PARAM_K to message_random2 and apply o[size - 1] &= 0x07 after ffi_vec_to_string_compact"

# 2. Specification check
if command -v pdftotext >/dev/null 2>&1 && [ -f kem-04/kem-04-spec.pdf ]; then
  pg() { pdftotext -layout -f "$1" -l "$1" kem-04/kem-04-spec.pdf - 2>/dev/null; }
  pg 7 | grep -Fq 'uniformly at random' &&
  pg 10 | grep -Fq '2km' || bad "specification text changed"
  echo "spec: Algorithm 2 (physical p. 7) samples m uniformly from F_{q^m}^k; s. 2.2 (p. 10) requires 2^{km} >= 2^lambda"
fi

# 3. Runtime builds in mktemp -d
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

build_run() { # tree level mode
  t=$1 l=$2 mode=$3
  D="$impl/$t/bag_piglet$l"
  out="$scratch/$t-$l-$mode"
  flags="-O2"
  if [ "$t" = Optimized_Implementation ]; then
    flags="-O3"
    case $(uname -m) in x86_64 | amd64 | i?86) flags="-O3 -mpclmul" ;; esac
  fi
  vec="$D/src/ffi/ffi_vec.c"
  if [ "$mode" = patched ]; then
    sed '/o\[size - 1\] &= 0x07;/d' "$vec" > "$out-ffi_vec.c"
    if grep -Fq 'o[size - 1] &= 0x07;' "$out-ffi_vec.c"; then
      echo "patch failed" > "$out.log"; return 1
    fi
    vec="$out-ffi_vec.c"
  fi
  lbl="BAG-Piglet-$l"
  [ "$t" = Optimized_Implementation ] && lbl="$lbl-opt"
  [ "$mode" = patched ] && lbl="$lbl-patched"
  cc $flags -std=gnu11 -w -DBAG_PIGLET_KAT=1 -DPIGLET_LABEL="\"$lbl\"" \
    -I"$D/src/common" -I"$D/src/scheme" -I"$D/src/ffi" -I"$D/src/rbc" \
    -I"$D/src/kat" -I"$D/lib/api_pkc" -I"$D/lib/randombytes" \
    -o "$out" "$drv" \
    "$D/src/common/aes256ctr.c" "$D/src/common/augabidulin.c" "$D/src/common/ccakem.c" \
    "$D/src/common/ccapke.c" "$D/src/common/gabidulin.c" "$D/src/common/parsing.c" \
    "$D/src/common/q_polynomial.c" "$D/src/common/tools.c" \
    "$D/src/ffi/ffi_elt.c" "$D/src/ffi/ffi_field.c" "$vec" \
    "$D/src/rbc/rbc_elt.c" "$D/src/rbc/rbc_poly.c" "$D/src/rbc/rbc_qre.c" \
    "$D/src/rbc/rbc_vec.c" "$D/src/rbc/rbc_vspace.c" \
    "$D/src/scheme/bag_piglet.c" "$D/src/kat/KEM_AlgorithmInstance.c" \
    "$D/lib/api_pkc/auxfunc.c" "$D/lib/api_pkc/drng.c" \
    "$D/lib/randombytes/randombytes.c" > "$out.log" 2>&1 || return 1
  "$out" > "$out.res" 2>> "$out.log"
}

jobs=""
for t in Reference_Implementation Optimized_Implementation; do
  for l in 128 256 384 512; do
    jobs="$jobs $t:$l:orig"
    [ "$t" = Reference_Implementation ] && jobs="$jobs $t:$l:patched"
  done
done

running=0
for j in $jobs; do
  IFS=: read -r t l m <<EOF
$j
EOF
  ( build_run "$t" "$l" "$m" || echo "BUILDFAIL" > "$scratch/$t-$l-$m.res" ) &
  running=$((running + 1))
  if [ "$running" -ge "$JOBS" ]; then wait; running=0; fi
done
wait

ok_orig=0
ok_patched=0
for j in $jobs; do
  IFS=: read -r t l m <<EOF
$j
EOF
  res="$scratch/$t-$l-$m.res"
  line=$(grep '^RESULT ' "$res" 2>/dev/null) || { tail -20 "$scratch/$t-$l-$m.log" 2>/dev/null; bad "$t $l $m failed"; }
  echo "$line"
  echo "$line" | grep -q ' tail_pad_nz=0/256 ' || bad "$t $l $m: tail padding nonzero"
  echo "$line" | grep -q ' e2e_dec_ok=16/16 ' || bad "$t $l $m: KEM round-trip failed"
  if [ "$m" = orig ]; then
    echo "$line" | grep -q ' direct_nz=0/256 ' || bad "$t $l: masked bits unexpectedly nonzero in direct test"
    echo "$line" | grep -q ' zero_hi5=5 ' || bad "$t $l: did not observe all 5 masked bits stuck at 0"
    echo "$line" | grep -q ' e2e_nz=0/16 ' || bad "$t $l: masked bits unexpectedly nonzero in e2e KEM test"
    ok_orig=$((ok_orig + 1))
  else
    echo "$line" | grep -q ' zero_hi5=0 ' || bad "$t $l patched: bits still stuck at 0"
    echo "$line" | grep -qv ' direct_nz=0/256 ' || bad "$t $l patched: direct_nz still 0"
    echo "$line" | grep -qv ' e2e_nz=0/16 ' || bad "$t $l patched: e2e_nz still 0"
    ok_patched=$((ok_patched + 1))
  fi
done

[ "$ok_orig" = 8 ] || bad "only $ok_orig/8 unmodified trees confirmed"
[ "$ok_patched" = 4 ] || bad "only $ok_patched/4 patched controls confirmed"
echo "CONFIRMED kem-04-9: 8/8 unmodified trees zero 5 bits of byte PARAM_K-1 (reducing plaintext space to 136/311/407/519 bits, still above 128/256/384/512 classical targets); 4/4 patched controls restore all 141/316/412/524 bits with zero tail padding"
exit 0
