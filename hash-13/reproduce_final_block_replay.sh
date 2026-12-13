#!/bin/sh
# hash-13-2: JuziHash-1024 publishes the whole 1024-bit capacity and its length block goes
# through the ordinary full-state DM-like update, so with R the hidden rate after hashing M, the
# digest of M' = pad(M) || R is computable from H(M) and |M'| alone (two permutation calls).
# The script checks the cited update lines, then builds reproduce_final_block_replay.c, which
# includes the submitted reference source unchanged for its update helpers, against the reference
# CryptHash and against the optimized tree's CryptHash (Makefile flags -O3 -mavx2). An independent
# chain model must reproduce the digest; CryptHash(pad(M)||R) must equal G(H(M), |M'|).
# Controls: a flipped bit of R and a flipped digest bit must not match. Under a second.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-13-2
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
drv=$here/reproduce_final_block_replay.c
[ -f "$drv" ] || drv=$(pwd)/hash-13/reproduce_final_block_replay.c
[ -f "$drv" ] || { echo "SKIP $id: reproduce_final_block_replay.c missing"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
I=hash-13/Juzi/Implementations/Implementation
ref=$I/Reference_Implementation/JuziHash-1024
opt=$I/Optimized_Implementation/JuziHash-1024
grep -qF 'juzi_make_length_block(msg_bitlen, block);' "$ref/CryptHash_AlgorithmInstance.c" || bad "reference length-block line changed"
grep -qF 'memcpy(digest +  0u, state + 2u * 32u, 32u);' "$ref/CryptHash_AlgorithmInstance.c" || bad "reference capacity-output line changed"
grep -qF 'juzi_avx2_update_dm(s, block);' "$opt/CryptHash_AlgorithmInstance.c" || bad "optimized update line changed"
echo "reference: length block at :$(grep -nF 'juzi_make_length_block(msg_bitlen, block);' "$ref/CryptHash_AlgorithmInstance.c" | cut -d: -f1), ordinary juzi_update_dm at :$(grep -nF 'juzi_update_dm(state, block);' "$ref/CryptHash_AlgorithmInstance.c" | cut -d: -f1 | paste -sd, -), capacity output at :$(grep -nF 'memcpy(digest +  0u, state + 2u * 32u, 32u);' "$ref/CryptHash_AlgorithmInstance.c" | cut -d: -f1)"
tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
gcc -O2 -w -I"$ref" -DREF_SRC="\"$(pwd)/$ref/CryptHash_AlgorithmInstance.c\"" "$drv" -o "$tmp/ref" || bad "reference build failed"
gcc -O3 -mavx2 -w -I"$ref" -I"$opt" -DUSE_OPT -DREF_SRC="\"$(pwd)/$ref/CryptHash_AlgorithmInstance.c\"" "$drv" "$opt/CryptHash_AlgorithmInstance.c" -o "$tmp/opt" || bad "optimized build failed"
"$tmp/ref" || bad "reference relation or control failed"
if grep -q avx2 /proc/cpuinfo 2>/dev/null; then
    "$tmp/opt" || bad "optimized relation or control failed"
else
    echo "optimized tree: AVX2 unavailable, not run"
fi
echo "ATTACK $id JuziHash-1024 CONFIRMED: H(pad(M)||R) computed from the public digest and the new length alone (no hidden bit, two permutation calls)"
exit 0
