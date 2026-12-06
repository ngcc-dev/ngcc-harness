#!/bin/sh
# sign-29 Tins: Tins128 (K = 276) and Tins512 (K = 1044) pack v_{n-1} into ceil(K/8) bytes, so the low four
# bits of the last public-key byte are unused. sig_verify decodes v_{n-1} with fe_decompress(pk + PK_SEEDLEN,
# ..., 1) (SIG_TINS128.c:389, SIG_TINS512.c:400), whose odd tail reads only the high nibble of the last byte
# (ff_arith.c), and hashes the re-encoded value, so the 16 values of that nibble are accepted encodings of
# one public key.
#  1. Decode: the unmodified fe_decompress of all six Tins128 and Tins512 trees (reference, optimized,
#     additional) returns the same v_{n-1} for the 16 values; Tins256 (K = 528, no unused bits) is the control.
#  2. Tins128 reference, unmodified: one key and signature; sm3hash is wrapped at link time only to record the
#     Hash2 digest sig_verify recomputes. It equals the signature's h_piop for the honest key and all 15 other
#     encodings. (sig_verify itself compares with an uninitialized buffer and rejects, sign-29-4.)
#  3. Tins128 reference with only the sign-29-4 line fixed: sig_verify accepts under all 16 encodings.
#  4. Tins256 reference, unmodified (control): the honest key verifies and the 15 other values are rejected.
#  Controls throughout: the used bit 0x10 flipped, and an alias with a changed message, are rejected.
# About 50 seconds. NGCC_LONG=1 adds Tins512 reference with only the sign-29-5 line fixed (about 3 minutes).
# If sign-29/tins/Implementations (the hash-pinned ZIP tree, LAMBDA = 160) is present, step 3 also runs there.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-29-10
CC=${CC:-gcc}
LONG=${NGCC_LONG:-0}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
fail() { echo "NOT CONFIRMED $ID: $*"; exit 1; }
I=sign-29/Implementations
TREES128="Reference_Implementation/Tins128 Optimized_Implementation/Tins128_opt Additional_Implementation/Tins128_add"
TREES512="Reference_Implementation/Tins512 Optimized_Implementation/Tins512_opt Additional_Implementation/Tins512_add"
# the harness keeps only the reference trees under sign-29/Implementations; the others are in sign-29/tins
tree() { for r in sign-29/Implementations sign-29/tins/Implementations; do [ -d "$r/$1" ] && { echo "$r/$1"; return 0; }; done; return 1; }
for d in $TREES128 $TREES512; do
  s=$(echo "$d" | sed 's/.*Tins\([0-9]*\).*/\1/'); p=$(tree "$d") || fail "$d not found"
  grep -qF 'fe_decompress(pk + PK_SEEDLEN, v+N_TUPLE-1, 1);' "$p/SIG_TINS$s.c" || fail "$p: pk decode changed"
  grep -qE 'nonce\[i \* D_FE_BYTES \+ FE_BYTES ?- ?1\] >> 4\)' "$p/ff_arith.c" || fail "$p: fe_decompress changed"
  grep -qF "#define K $([ "$s" = 128 ] && echo 276 || echo 1044)" "$p/params.h" || fail "$p: parameters changed"
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
drv=$here/reproduce_pk_pad_bits.c

# 1. decode-only checks
rc=0
for d in $TREES128 Reference_Implementation/Tins256 $TREES512; do
  s=$(echo "$d" | sed 's/.*Tins\([0-9]*\).*/\1/'); p=$(tree "$d") || fail "$d not found"
  case $d in Optimized*) F="-O2 -march=native";; *) F="-O2";; esac
  # shellcheck disable=SC2086
  "$CC" $F -w -DDECODE_ONLY -I"$p" "-DSIGHDR=\"SIG_TINS$s.h\"" -o "$tmp/dec" "$drv" "$p/ff_arith.c" -lm || fail "decode build $p"
  out=$("$tmp/dec"); echo "  $p: ${out#R }"
  if [ "$s" = 256 ]; then
    echo "$out" | grep -q 'same v_{n-1} in 1000/16000; bit 0x10 changes it in 1000/1000' || { echo "NOT CONFIRMED $ID: Tins256 control"; rc=1; }
  else
    echo "$out" | grep -q 'same v_{n-1} in 16000/16000; bit 0x10 changes it in 1000/1000' || { echo "NOT CONFIRMED $ID: $d decode"; rc=1; }
  fi
done
[ $rc = 0 ] && echo "ATTACK $ID decode CONFIRMED: fe_decompress ignores the low nibble of the last public-key byte in all six Tins128 and Tins512 trees; Tins256 uses it"

# 2-4. key generation, signing and verification
build() {  # $1 = name, $2 = source dir, $3 = level
  "$CC" -O2 -w -I"$2" "-DSIGHDR=\"SIG_TINS$3.h\"" -o "$tmp/$1" "$drv" "$2/SIG_TINS$3.c" "$2/bavc_commit.c" "$2/ff_arith.c" \
      "$2/auxfunc.c" "$2/drng.c" -lm -Wl,--wrap=sm3hash
}
patched() {  # $1 = name, $2 = source dir, $3 = level, $4 = line, $5 = old text, $6 = new text
  mkdir -p "$tmp/$1.src"; cp "$2"/*.c "$2"/*.h "$tmp/$1.src/"; rm -f "$tmp/$1.src/KAT_SIG.c" "$tmp/$1.src/main.c"
  f=$tmp/$1.src/SIG_TINS$3.c
  [ "$(sed -n "$4p" "$f" | grep -cF "$5")" = 1 ] || return 1
  sed -i "$4s|$5|$6|" "$f"
  [ "$(diff "$2/SIG_TINS$3.c" "$f" | grep -c '^[<>]')" = 2 ] || return 1
  build "$1" "$tmp/$1.src" "$3"
}
FIX4_OLD='hash_t test_h_piop;'; FIX4_NEW='hash_t test_h_piop; memcpy(test_h_piop, h_piop, sizeof(hash_t));'
build t128 "$I/Reference_Implementation/Tins128" 128 || fail "build Tins128"
patched t128fix "$I/Reference_Implementation/Tins128" 128 414 "$FIX4_OLD" "$FIX4_NEW" || fail "sign-29-4 fix does not apply"
build t256 "$I/Reference_Implementation/Tins256" 256 || fail "build Tins256"
Z=sign-29/tins/Implementations/Reference_Implementation/Tins128
zip=0; [ -f "$Z/SIG_TINS128.c" ] && patched z128fix "$Z" 128 414 "$FIX4_OLD" "$FIX4_NEW" && zip=1
if [ "$LONG" = 1 ]; then
  patched t512fix "$I/Reference_Implementation/Tins512" 512 381 'memcpy(sn+pos, stmp,' 'memcpy(stmp, sn+pos,' || fail "sign-29-5 fix does not apply"
fi
for b in t128 t128fix t256 z128fix t512fix; do [ -x "$tmp/$b" ] && ( "$tmp/$b" 2>/dev/null | grep '^R ' > "$tmp/$b.out" ) & done
wait
show() { sed "s/^R /  $2: /" "$tmp/$1.out"; }
has() { grep -qF "$2" "$tmp/$1.out"; }
ctl() { has "$1" 'control used bit 0x10 flipped: same v_{n-1}=0 sig_verify=1' && has "$1" 'control alias + changed message: sig_verify=1'; }

show t128 "Tins128 unmodified"
if has t128 'honest sig_verify=' && has t128 'hash2_match=1' && has t128 'same v_{n-1} 15/15, hash2_match 15/15' && ctl t128 &&
   has t128 'control used bit 0x10 flipped: same v_{n-1}=0 sig_verify=1 hash2_match=0'; then
  echo "ATTACK $ID Tins128 CONFIRMED: unmodified verifier recomputes the signature's Hash2 digest under the honest public key and all 15 other encodings of its last byte; used-bit and changed-message controls do not match"
else echo "NOT CONFIRMED $ID: Tins128 unmodified"; rc=1; fi
show t128fix "Tins128 with the sign-29-4 line fixed"
if has t128fix 'honest sig_verify=0' && has t128fix 'sig_verify accepts 15/15' && ctl t128fix; then
  echo "ATTACK $ID Tins128 CONFIRMED: with only the sign-29-4 line fixed, sig_verify accepts the signature under all 16 public-key encodings"
else echo "NOT CONFIRMED $ID: Tins128 with the sign-29-4 fix"; rc=1; fi
if [ "$zip" = 1 ]; then
  show z128fix "Tins128 ZIP tree (LAMBDA=160) with the sign-29-4 line fixed"
  { has z128fix 'honest sig_verify=0' && has z128fix 'sig_verify accepts 15/15' && ctl z128fix; } ||
    { echo "NOT CONFIRMED $ID: Tins128 ZIP tree"; rc=1; }
fi
show t256 "Tins256 unmodified (control)"
{ has t256 'honest sig_verify=0' && has t256 'same v_{n-1} 0/15' && has t256 'sig_verify accepts 0/15' && ctl t256; } ||
  { echo "NOT CONFIRMED $ID: Tins256 control"; rc=1; }
if [ "$LONG" = 1 ]; then
  show t512fix "Tins512 with the sign-29-5 line fixed"
  if has t512fix 'honest sig_verify=0' && has t512fix 'sig_verify accepts 15/15' && ctl t512fix; then
    echo "ATTACK $ID Tins512 CONFIRMED: with only the sign-29-5 line fixed, sig_verify accepts the signature under all 16 public-key encodings"
  else echo "NOT CONFIRMED $ID: Tins512 with the sign-29-5 fix"; rc=1; fi
fi
exit $rc
