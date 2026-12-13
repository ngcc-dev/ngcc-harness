#!/bin/sh
# hash-19-8: MoFang-256-XOF compresses the last message block again for
# every output block after the first, where Algorithm 5 uses a zero block.
#
# Algorithm 5 (physical p. 17) line 16: I <- CF(I XOR 1^n, 0). The reference
# MoFang-256-XOF/CryptHash_AlgorithmInstance.c keeps the key array K of the
# absorbing loop (:221-241) and calls MoFang_BC_1_DM(state, K) for each
# further block (:249-253), so K still holds the last padded message block.
# The script builds the code as shipped and with K cleared before the output
# loop (the Algorithm 5 reading) and requests 768 bits; for l = 768 Algorithm 5
# keeps the XOF domain 0111 (lines 5-6) and appends MSB_256(I) after each of
# lines 16's compressions (lambda = 3, the last t = 0). A 512-bit request is
# not used: lines 3-4 would select the MoFang-512 domain instead.
# Expected: the first 256 bits agree (control); bits 256-767 differ.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-19-8
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
d=hash-19/MoFang/Implementations/Reference_Implementation/MoFang-256-XOF
f=$d/CryptHash_AlgorithmInstance.c
[ -f "$f" ] || bad "$f missing"
[ -f "$here/reproduce_xof256_continuation.c" ] || bad "helper C file missing"
grep -qF 'uint64_t K[2][3][3] = {0};' "$f" || bad "K declaration differs"
grep -qF 'int output_blocks = (output_len_bits + 255) / 256;' "$f" || bad "output block count differs"
[ "$(grep -cF 'MoFang_BC_1_DM(state, K);' "$f")" = 2 ] || bad "expected two MoFang_BC_1_DM(state, K) calls"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
cp -R "$d" "$scratch/shipped" && cp -R "$d" "$scratch/spec" || exit 2
sed 's|int output_blocks = (output_len_bits + 255) / 256;|memset(K, 0, sizeof K); int output_blocks = (output_len_bits + 255) / 256;|' \
    "$scratch/shipped/CryptHash_AlgorithmInstance.c" > "$scratch/spec/CryptHash_AlgorithmInstance.c"
[ "$(diff "$scratch/shipped/CryptHash_AlgorithmInstance.c" "$scratch/spec/CryptHash_AlgorithmInstance.c" | grep -c '^>')" = 1 ] || bad "patch did not apply"
for v in shipped spec; do
    gcc -O2 -w -include string.h -I"$scratch/$v" -o "$scratch/$v.bin" "$scratch/$v/CryptHash_AlgorithmInstance.c" "$scratch/$v/drng.c" \
        "$here/reproduce_xof256_continuation.c" || bad "$v build failed"
    "$scratch/$v.bin" > "$scratch/$v.out" || bad "$v run failed"
done
k=0
for i in 1 2; do
    a=$(sed -n ${i}p "$scratch/shipped.out"); b=$(sed -n ${i}p "$scratch/spec.out")
    m=abc; [ $i = 2 ] && m=empty
    echo "  $m: shipped bits 256-767 $(echo "$a" | cut -c65-96)...; zero-block continuation $(echo "$b" | cut -c65-96)..."
    [ "$(echo "$a" | cut -c1-64)" = "$(echo "$b" | cut -c1-64)" ] || bad "$m: first 256 bits differ (control)"
    [ "$(echo "$a" | cut -c65-128)" != "$(echo "$b" | cut -c65-128)" ] && [ "$(echo "$a" | cut -c129-192)" != "$(echo "$b" | cut -c129-192)" ] && k=$((k + 1))
done
[ $k = 2 ] || bad "continuation agrees with the zero-block reading"
echo "ATTACK $id MoFang-256-XOF CONFIRMED: a 768-bit request returns the specified first 256 bits but continuation blocks computed from the last message block instead of the zero block of Algorithm 5 line 16 (2/2 messages)"
exit 0
