#!/bin/sh
# hash-19-5 extension: MoFang-768-XOF requests shorter than 768 bits.
#
# Algorithm 6 (physical p. 18) selects the XOF domain 1111 for every
# l other than 768 and 1024 (line 10-11) and returns, for l < 768,
# T = MSB_{l/2}(L) || MSB_{l/2}(R) (line 16; lambda = floor(l/768) = 0, so the
# loop of lines 19-22 does not run). The reference code
# (MoFang-768-XOF/CryptHash_AlgorithmInstance.c:292-321) emits 48 bytes of L,
# then 48 bytes of R, and stops at ceil(l/8) bytes, so any l <= 384 is taken
# from L alone and 384 < l < 768 takes all of L and only l - 384 bits of R.
# For odd l the line-16 split l/2 is not defined.
#
# Control: KAT_2_12 is regenerated with the submission's own generator and
# accepted only if its canonical SHA-256 equals the strict entry in
# hash-19/kat.sha256; the witness binary must reproduce its first 64 vectors
# at 768 bits. The specified l-bit value is then formed from the 768-bit
# output, MSB_384(L) || MSB_384(R), as its first l/16 bytes and bytes
# 48 .. 48 + l/16 (domain 1111 in both cases).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-19-5
for t in gcc sha256sum awk; do
    command -v $t >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }
done
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
d0=hash-19/MoFang/Implementations/Reference_Implementation/MoFang-768-XOF
src=$d0/CryptHash_AlgorithmInstance.c
man=hash-19/kat.sha256
[ -f "$src" ] || bad "$src missing"
[ -f "$here/reproduce_xof_short_output.c" ] || bad "helper C file missing"
grep -qF 'int output_blocks = (output_len_bits + 767) / 768;' "$src" || bad "output block count line differs"
grep -qF 'for (int j = 0; j < 96 && i * 96 + j < output_len_bytes; j++) {' "$src" || bad "output byte loop differs"
grep -qF 'if(j < 48){' "$src" || bad "L/R split differs"
grep -qF 'return hash_MDPH(digest_len_bits, msg, msg_len_bits,  digest);' "$src" || bad "CryptHash wrapper differs"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
cp -R "$d0" "$scratch/x" || exit 2
cat > "$scratch/katgen.c" <<'EOF'
#define main ngcc_kat_main
#include "KAT_CryptHash.c"
#undef main
int main(void) { return gen_KAT_2_12(ALGORITHM_INSTANCE, DIGEST_BIT_LENGTH) != KAT_SUCCESS; }
EOF
gcc -O2 -w -I"$scratch/x" -o "$scratch/katgen" "$scratch/katgen.c" "$scratch/x/CryptHash_AlgorithmInstance.c" "$scratch/x/drng.c" \
    || bad "KAT generator build failed"
(cd "$scratch" && ./katgen >/dev/null) || bad "KAT_2_12 generation failed"
kat=$scratch/output/KAT_2_12_MoFang_768_XOF.txt
[ -s "$kat" ] || bad "KAT_2_12 not regenerated"
kwant=$(awk '$2 == "strict" && $3 == "MoFang-768-XOF/KAT_2_12_MoFang_768_XOF.txt" { c++; h = $1 } END { if (c == 1) print h }' "$man")
kgot=$(awk '{ sub(/[\r \t]+$/, ""); if ($0 != "") print }' "$kat" | sha256sum | cut -c1-64)
[ -n "$kwant" ] && [ "$kgot" = "$kwant" ] || bad "regenerated KAT_2_12 does not match $man"
echo "regenerated KAT_2_12 matches $man ($kwant)"
gcc -O2 -w -I"$scratch/x" -o "$scratch/w" "$scratch/x/CryptHash_AlgorithmInstance.c" "$scratch/x/drng.c" \
    "$here/reproduce_xof_short_output.c" || bad "build failed"
out=$("$scratch/w" "$kat") || bad "run failed: $out"
echo "$out" | cut -c1-200
n=$(echo "$out" | grep -c 'code_is_L_prefix=1 equal=0$')
[ "$n" = 3 ] || bad "expected all three short lengths to differ from line 16 (got $n)"
echo "ATTACK $id MoFang-768-XOF CONFIRMED: for l = 256, 512 and 640 the code returns the first l bits of its L-then-R stream, not MSB_{l/2}(L) || MSB_{l/2}(R) of Algorithm 6 line 16"
exit 0
