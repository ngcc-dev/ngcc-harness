#!/bin/sh
# kem-10-1 (extension to the optimized trees): the all-zero ciphertext
# (CMultiURAG-128, -512) and random full-length ciphertexts (CMultiURAG-256)
# crash the optimized kem_dec in rbc_qpoly_left_div2 / rbc_qpoly_mul2.
# Controls: honest decapsulation returns 0; a copy of qpoly.c whose division
# loop also stops when its step counter i goes negative returns normally.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-10-1
CAND=kem-10
EXTRA=-DAPI_ONLY
DRV="$here/reproduce_decoder_crash.c"
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: compiler $CC not found"; exit 77; }
[ -f "$DRV" ] || { echo "NOT CONFIRMED $ID: missing $DRV"; exit 1; }
avx2=0; grep -q avx2 /proc/cpuinfo 2>/dev/null && grep -q pclmulqdq /proc/cpuinfo && avx2=1
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

build() { # tree out qpoly-source
  D=$1; OUT=$2; QP=$3; NAME=$(basename "$D")
  RBC=$(ls -d "$D"/src/rbc-* | head -1)
  # The public harness omits the submitted Makefiles; the fallbacks below are their values.
  if [ -f "$D/Makefile" ]; then
    FL=$(sed -n 's/^C_FLAGS:=//p' "$D/Makefile"); OBJS=$(sed -n 's/^[A-Z]*_OBJS:=//p' "$D/Makefile" | head -1)
    grep -q 'XKCP/avx2' "$D/Makefile" && AVX=1 || AVX=0
  else
    case "$D" in *Optimized*) FL='-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -mpclmul -msse4.2 -maes -std=c99 -Wpedantic -Wall -Wextra'; AVX=1 ;; *) FL='-std=c99 -Wpedantic -Wall -Wextra -O2'; AVX=0 ;; esac
    OBJS='rbc_elt.o rbc_vec.o rbc_poly.o rbc_qre.o rbc_vspace.o rbc_mat.o parsing.o qpoly.o augmented_gabidulin.o cmultiurag.o kem.o'
  fi
  if [ "$AVX" = 1 ]; then
    KX="$D/lib/XKCP/avx2/KeccakP-1600-AVX2.s $D/lib/XKCP/avx2/KeccakP-1600-times4-SIMD256.c"; KI="-I$D/lib/XKCP/avx2"
  else
    KX="$D/lib/XKCP/opt64/KeccakP-1600-opt64.c $D/lib/XKCP/opt64/KeccakP-1600-times4-on1.c"; KI="-I$D/lib/XKCP/opt64"
  fi
  SRCS=
  for o in $OBJS; do
    b=${o%.o}
    if [ -f "$RBC/$b.c" ]; then SRCS="$SRCS $RBC/$b.c"
    elif [ "$b" = qpoly ]; then SRCS="$SRCS $QP"
    else SRCS="$SRCS $D/src/$b.c"; fi
  done
  for x in KeccakHash KeccakHashtimes4 KeccakSponge KeccakSpongetimes4 SimpleFIPS202; do SRCS="$SRCS $D/lib/XKCP/$x.c"; done
  # shellcheck disable=SC2086
  $CC $FL -w $EXTRA -DKEM_HEADER="\"KEM_$NAME.h\"" -I"$D" -I"$D/src" -I"$RBC" -I"$D/lib/random_source" \
    -I"$D/lib/XKCP" $KI -I"$D/lib/wrapper" "$DRV" $SRCS "$D/KEM_$NAME.c" "$D/drng.c" "$D/auxfunc.c" \
    "$D/lib/random_source/random_source.c" $KX -lm -o "$OUT" >"$OUT.log" 2>&1
}

fail=0; n=0; trees=
for kind in Optimized; do
  for D in "$CAND"/Implementations/${kind}_Implementation/*; do
    [ -d "$D" ] || continue
    name=$(basename "$D")
    if [ $kind = Optimized ] && [ $avx2 = 0 ]; then echo "SKIP $ID $name-$kind: CPU lacks AVX2/PCLMUL"; continue; fi
    q="$D/src/qpoly.c"
    for pat in 'int i = k - 1;' 'rbc_qpoly_mul2(t, b, s, capacity, i);' 'for(uint32_t j = 0 ; j <= p2_degree ; ++j) {' \
               'while(rtmp->degree >= b->degree) {' 'rbc_qpoly_left_div2(qtmp3, qtmp2, qtmp1, V1_result, t, gc.k);'; do
      grep -qF "$pat" "$q" "$D"/src/*gabidulin.c || { echo "NOT CONFIRMED $ID $name-$kind: source changed ($pat)"; fail=1; continue 2; }
    done
    key="${name}_$kind"; mkdir -p "$tmp/$key"
    awk '/int i = k - 1;/{f=1} f && /while\(rtmp->degree >= b->degree\) \{/{sub(/while\(rtmp->degree >= b->degree\) \{/, "while(rtmp->degree >= b->degree \\&\\& i >= 0) {"); f=0} {print}' \
      "$q" > "$tmp/$key/qpoly_bounded.c"
    ( build "$D" "$tmp/$key/orig" "$q"; echo $? > "$tmp/$key/orig.rc"
      build "$D" "$tmp/$key/patched" "$tmp/$key/qpoly_bounded.c"; echo $? > "$tmp/$key/patched.rc" ) &
    trees="$trees $D"
  done
done
wait

for D in $trees; do
  name=$(basename "$D"); kind=$(basename "$(dirname "$D")" | sed 's/_Implementation//'); key="${name}_$kind"
  n=$((n + 1))
  if [ "$(cat "$tmp/$key/orig.rc")" != 0 ] || [ "$(cat "$tmp/$key/patched.rc")" != 0 ]; then
    echo "NOT CONFIRMED $ID $name-$kind: build failed"; tail -3 "$tmp/$key/orig.log" "$tmp/$key/patched.log"; fail=1; continue
  fi
  case $name in *-256) args="random 5";; *) args=zero;; esac
  o=$("$tmp/$key/orig" $args 2>&1); p=$("$tmp/$key/patched" $args 2>&1)
  ctrl=$(printf '%s\n' "$o" | grep -c 'CONTROL ok=1'); hon=$(printf '%s\n' "$o" | grep -c '^HONEST rc=0$')
  if [ "$args" = zero ]; then
    hit=$(printf '%s\n' "$o" | sed -n 's/^ATTACKCT signal=\([0-9]*\).*/signal \1/p')
    ok2=$(printf '%s\n' "$p" | sed -n 's/^ATTACKCT rc=\(-*[0-9]*\)$/rc=\1/p'); what="the all-zero ciphertext kills"
  else
    hit=$(printf '%s\n' "$o" | sed -n 's/^RANDOM crashes=\([1-9][0-9]*\/[0-9]*\)$/\1 crashed/p')
    ok2=$(printf '%s\n' "$p" | sed -n 's/^RANDOM crashes=\(0\/[0-9]*\)$/\1 crashed/p'); what="random ciphertexts kill"
  fi
  if [ "$ctrl" = 1 ] && [ "$hon" = 1 ] && [ -n "$hit" ] && [ -n "$ok2" ]; then
    echo "ATTACK $ID $name-$kind CONFIRMED: $what kem_dec ($hit); honest ct returns 0; bounded-division copy: $ok2"
  else
    echo "NOT CONFIRMED $ID $name-$kind:"; printf '%s\n' "$o" "$p" | sed 's/^/  /'; fail=1
  fi
done
[ $n -gt 0 ] || { echo "SKIP $ID: no tree could be tested"; exit 77; }
exit $fail
