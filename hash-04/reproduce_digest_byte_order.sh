#!/bin/sh
# hash-04-8: the C implementations serialise each digest entry
# little-endian; the Section 6 Julia listing writes it big-endian.
#
# Listing 1 (Section 6, physical p. 5) writes entry k as
# digest[32*(k-1)+j+1] = (vals[k] >> (8*(31-j))) & 0xff, most significant
# byte first, in the order h11, h21, h12, h22. CryptHash_AlgorithmInstance.c
# (reference CHAMP-512 :309-321 and CHAMP-1024 :338-350; optimized :593-605
# and :718-730) writes limb 0 first and the least significant byte of each
# limb first. The script builds both instances of both trees and compares
# their digests on ten messages (0 to 1031 bits, including partial bytes) with
# a Python model of the listing; the control is the same model with each
# entry written little-endian.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-04-8
for t in gcc python3; do
    command -v $t >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }
done
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl="hash-04/CHAMP/Implementations and Test_Vectors/API_CryptHash/Implementations"
for tree in Reference_Implementation Optimized_Implementation; do
    [ -d "$impl/$tree" ] || bad "$tree missing"
done
for f in "$here/reproduce_digest_byte_order.c" "$here/reproduce_digest_byte_order.py"; do
    [ -f "$f" ] || bad "$f missing"
done
for tree in Reference_Implementation Optimized_Implementation; do
    grep -qF 'digest[ci * 16 + limb * 8 + 0] = (unsigned char)(val);' "$impl/$tree/CHAMP-512/CryptHash_AlgorithmInstance.c" || bad "$tree CHAMP-512 store differs"
    grep -qF 'digest[ci * 32 + limb * 8 + 0] = (unsigned char)(val);' "$impl/$tree/CHAMP-1024/CryptHash_AlgorithmInstance.c" || bad "$tree CHAMP-1024 store differs"
done
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
cat > "$scratch/vec" <<'EOF'
0
1 80
7 fe
8 61
24 616263
29 a5a5a5a8
64 0123456789abcdef
255 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
512 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
1031 5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d9b5d
EOF
ok=0
for tree in Reference_Implementation Optimized_Implementation; do
    for n in 512 1024; do
        d=$impl/$tree/CHAMP-$n
        gcc -O2 -w -I"$d" -o "$scratch/c$n" "$d/CryptHash_AlgorithmInstance.c" "$d/drng.c" "$here/reproduce_digest_byte_order.c" \
            || bad "$tree CHAMP-$n build failed"
        "$scratch/c$n" $n < "$scratch/vec" > "$scratch/out$n" || bad "$tree CHAMP-$n run failed"
        res=$(PYTHONDONTWRITEBYTECODE=1 python3 -I -B "$here/reproduce_digest_byte_order.py" $n "$scratch/vec" "$scratch/out$n") || bad "model failed"
        echo "$tree: $(echo "$res" | tail -n 1)"
        echo "$res" | tail -n 1 | grep -qF "CHAMP-$n: 10 vectors, C equals Section 6 listing: 0, C equals listing with little-endian entries: 10" \
            || bad "$tree CHAMP-$n: unexpected comparison"
        ok=$((ok + 1))
    done
done
[ "$ok" -eq 4 ] || bad "only $ok of 4 builds checked"
echo "ATTACK $id all CONFIRMED: on 10 messages each, the reference and optimized CHAMP-512 and CHAMP-1024 digests differ from the Section 6 listing (0/10) and equal it with every entry byte-reversed (10/10)"
exit 0
