#!/bin/sh
# Garnet: the Additional_Implementation's CryptHash pads the caller's buffer and then reverses all of its
# bytes (hash_garnet_universal.c:1334-1344) before the forward-reading engine absorbs them (:1378).
#  1. The file does not compile as shipped (CryptHash at :1327 drops the const of CryptHash_Garnet.h:37);
#     the rest of the witness builds it with -DCRYPTHASH_GARNET_H, which skips that header.
#  2. Control: the engine called without the reversal, as the submitters' own demo and board programs call
#     it, matches the reference CryptHash at Garnet-512 and Garnet-768.
#  3. The additional CryptHash matches the reference only for messages of at most 7 bits.
#  4. For byte lengths 1..300, two messages that differ only in byte 0 collide exactly when the length is a
#     multiple of 16 bytes, at all three digest sizes; byte-1 pairs and the reference do not collide.
# Builds in a temporary directory; a few seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=hash-11
CC=${CC:-gcc}
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }
I=hash-11/Garnet/Implementations/API_CryptHash/Implementations
R=$I/Reference_Implementation/Garnet
A=$I/Additional_Implementation
grep -q 'garnet_port_reverse_buffer(msg, byte_len);' "$A/hash_garnet_universal.c" \
  || { echo "NOT CONFIRMED $ID: reversal call not found"; exit 1; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
if $CC -O2 -c -o "$tmp/shipped.o" "$A/hash_garnet_universal.c" > "$tmp/shipped.log" 2>&1; then
  echo "  note: hash_garnet_universal.c compiled against CryptHash_Garnet.h with $CC"
else
  grep -q "conflicting types for .CryptHash" "$tmp/shipped.log" \
    && echo "CONFIRMED $ID build: hash_garnet_universal.c does not compile as shipped ($(grep -m1 -o 'conflicting types for .CryptHash.' "$tmp/shipped.log")); built below with -DCRYPTHASH_GARNET_H"
fi
$CC -O2 -fPIC -shared -Wl,-Bsymbolic -w -I"$R" "$R/CryptHash_Garnet.c" "$R/Garnet_512.c" "$R/Garnet_768.c" \
    "$R/Garnet_1024.c" -o "$tmp/ref.so" > "$tmp/b.log" 2>&1 \
 && $CC -O2 -fPIC -shared -Wl,-Bsymbolic -w -DCRYPTHASH_GARNET_H -I"$A" "$A/hash_garnet_universal.c" -o "$tmp/add.so" >> "$tmp/b.log" 2>&1 \
 && $CC -O2 -w -o "$tmp/drv" "$here/reproduce_additional_reversal.c" -ldl >> "$tmp/b.log" 2>&1 \
 || { echo "NOT CONFIRMED $ID: build failed"; sed -n 1,10p "$tmp/b.log"; exit 1; }
"$tmp/drv" "$tmp/ref.so" "$tmp/add.so" 2>&1 | grep '^R ' > "$tmp/out"
sed 's/^R /  /' "$tmp/out"
fail=0
for d in 512 768; do
  grep -q "^R cmp d=$d lengths=16 core_equal_ref=16 wrapper_equal_ref=3 wrapper_equal_at_bits: 0 1 7\$" "$tmp/out" \
    && echo "CONFIRMED $ID Garnet-$d: the engine without the reversal matches the reference at 16/16 lengths; the additional CryptHash matches it only at 0, 1 and 7 bits" \
    || { echo "NOT CONFIRMED $ID Garnet-$d: comparison with the reference differs from the expected pattern"; fail=1; }
done
grep -q '^R cmp d=1024 .*wrapper_equal_ref=0 ' "$tmp/out" \
  && echo "CONFIRMED $ID Garnet-1024: the additional CryptHash matches the reference at none of the 16 lengths" \
  || { echo "NOT CONFIRMED $ID Garnet-1024: comparison differs from the expected pattern"; fail=1; }
for d in 512 768 1024; do
  grep -q "^R byte0 d=$d lengths=1..300 byte0_collisions=18 multiples_of_16=18 byte1_collisions=0 ref_byte0_collisions=0 exceptions: none\$" "$tmp/out" \
    && echo "ATTACK $ID Garnet-$d CONFIRMED: with the additional CryptHash, messages that differ only in byte 0 collide at every byte length that is a multiple of 16 (18 of lengths 1..300) and at no other; byte-1 pairs and the reference never collide" \
    || { echo "NOT CONFIRMED $ID Garnet-$d: byte-0 collision pattern differs"; fail=1; }
done
exit $fail
