#!/bin/sh
# hash-12-3: Iphe's final padded block goes through the ordinary Sponge-F step (no capacity
# constant or final flag), so for any M, with R the rate after absorbing Pad(M), the digest of
# M' = Pad(M) || R depends only on the public digest z = H(M) and the hidden 64-bit capacity word u.
# The script checks the cited final-block lines, then builds each of the nine trees (Reference,
# Optimized, Additional x Iphe-512/768/1024) with reproduce_final_block_replay.c, which includes
# the submitted CryptHash_AlgorithmInstance.c unchanged and uses its CryptHash and permutation:
# an independent Sponge-F model must reproduce CryptHash, and CryptHash(Pad(M) || R) must equal
# G(z, u), computed from the capacity words alone. Controls: a wrong u and a flipped bit of R must
# not match. The 2^64 enumeration of u is not run. A few seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-12-3
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
drv=$here/reproduce_final_block_replay.c
[ -f "$drv" ] || drv=$(pwd)/hash-12/reproduce_final_block_replay.c
[ -f "$drv" ] || { echo "SKIP $id: reproduce_final_block_replay.c missing"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
B=hash-12/Iphe/Implementations
n=0
for tree in Reference Optimized Additional; do
    for d in 512 768 1024; do
        dir=$B/${tree}_Implementation/Iphe-$d
        f=$dir/CryptHash_AlgorithmInstance.c
        [ -f "$f" ] || bad "$f missing"
        # the final padded blocks use the same absorb / permutation / feed-forward as every block
        c=$(grep -cF 'CryptHash_AlgorithmInstance_permutation(state);' "$f")
        [ "$c" = 2 ] || bad "$f: expected 2 permutation calls (message and final blocks), found $c"
        lines=$(grep -nF 'CryptHash_AlgorithmInstance_permutation(state);' "$f" | cut -d: -f1 | paste -sd, -)
        gcc -O2 -w -DIPHE_SRC="\"$(pwd)/$f\"" -I"$dir" "$drv" -o "$tmp/chk" || bad "build of $tree Iphe-$d failed"
        out=$("$tmp/chk") || { echo "$out"; bad "$tree Iphe-$d relation or control failed"; }
        printf '%-10s permutation calls at :%s  %s\n' "$tree" "$lines" "$out"
        n=$((n + 1))
    done
done
echo "ATTACK $id Iphe-512/768/1024 CONFIRMED: in all $n trees H(Pad(M)||R) is a function of the public digest and the hidden 64-bit capacity word only; distinguisher about 2^65 permutation evaluations"
exit 0
