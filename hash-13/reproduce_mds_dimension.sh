#!/bin/sh
# hash-13-3: Section 3.3 applies the MDS layer of round i along dimension (3 - i) mod 4 of the
# 4-D state T[a][b][c][d] = X_(64a+16b+4c+d) (Appendix A.1); Appendix A.3 and both reference files
# mix S0..S3 and S4..S7 at equal byte offsets, i.e. bytes j, j+32, j+64, j+96, which vary in a and b
# and lie on no line of T.  The script checks the cited lines, then builds
# reproduce_mds_dimension.c twice per instance: with the submitted reference source unchanged, and
# with a copy whose juzi_ref_mds(s) call is replaced by the Section 3.3 reading.  The submitted
# code must reproduce Appendix B's initial state; the Section 3.3 reading must not, and must give a
# different digest of "abc".  Under a second.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-13-3
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
drv=$here/reproduce_mds_dimension.c
[ -f "$drv" ] || drv=$(pwd)/hash-13/reproduce_mds_dimension.c
[ -f "$drv" ] || { echo "SKIP $id: reproduce_mds_dimension.c missing"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
R=hash-13/Juzi/Implementations/Implementation/Reference_Implementation
for v in 512 1024; do
    f=$R/JuziHash-$v/CryptHash_AlgorithmInstance.c
    [ -f "$f" ] || bad "$f not found"
    grep -qF 'juzi_ref_mds_group(s + 0u * 32u, s + 1u * 32u, s + 2u * 32u, s + 3u * 32u);' "$f" &&
    grep -qF 'juzi_ref_mds_group(s + 4u * 32u, s + 5u * 32u, s + 6u * 32u, s + 7u * 32u);' "$f" &&
    [ "$(grep -c '^ *juzi_ref_mds(s);$' "$f")" = 1 ] || bad "JuziHash-$v MDS lines differ from the archive"
done
echo "source: juzi_ref_mds mixes S0..S3 and S4..S7 at equal byte offsets ($R/JuziHash-512/CryptHash_AlgorithmInstance.c:$(grep -nF 'juzi_ref_mds_group(s + 0u * 32u' "$R/JuziHash-512/CryptHash_AlgorithmInstance.c" | cut -d: -f1)-$(grep -nF 'juzi_ref_mds_group(s + 4u * 32u' "$R/JuziHash-512/CryptHash_AlgorithmInstance.c" | cut -d: -f1), called once per round at :$(grep -n '^ *juzi_ref_mds(s);$' "$R/JuziHash-512/CryptHash_AlgorithmInstance.c" | cut -d: -f1))"
tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
for v in 512 1024; do
    d=$(pwd)/$R/JuziHash-$v
    sed 's/^\( *\)juzi_ref_mds(s);$/\1juzi_text_mds(s, round);/' "$d/CryptHash_AlgorithmInstance.c" >"$tmp/text$v.c"
    grep -q 'juzi_text_mds(s, round);' "$tmp/text$v.c" || bad "JuziHash-$v: Section 3.3 copy not made"
    gcc -O2 -w -I"$d" -DREF_SRC="\"$d/CryptHash_AlgorithmInstance.c\"" "$drv" -o "$tmp/code$v" || bad "JuziHash-$v build failed"
    gcc -O2 -w -I"$d" -DREF_SRC="\"$tmp/text$v.c\"" "$drv" -o "$tmp/spec$v" || bad "JuziHash-$v Section 3.3 build failed"
    c=$("$tmp/code$v") || bad "JuziHash-$v run failed"
    s=$("$tmp/spec$v") || bad "JuziHash-$v Section 3.3 run failed"
    echo "JuziHash-$v submitted code:"; echo "$c" | sed 's/^/  /'
    echo "JuziHash-$v Section 3.3 reading:"; echo "$s" | sed '1d; s/^/  /'
    echo "$c" | grep -qx 'code MDS of X_0=1: nonzero at 0(2) 32(1) 64(1) 96(3)' || bad "code MDS response differs"
    echo "$c" | grep -q '^H(0) matches Appendix B' || bad "JuziHash-$v code does not reproduce Appendix B (control)"
    echo "$s" | grep -q '^H(0) differs from Appendix B' || bad "JuziHash-$v Section 3.3 reading reproduces Appendix B"
    [ "$(echo "$c" | grep '^abc:')" != "$(echo "$s" | grep '^abc:')" ] || bad "JuziHash-$v digests agree"
done
echo "lines of T through byte 0: {0,1,2,3} (d), {0,4,8,12} (c), {0,16,32,48} (b), {0,64,128,192} (a); none is {0,32,64,96}"
echo "ATTACK $id JuziHash-512,JuziHash-1024 CONFIRMED: an MDS layer applied along one dimension per round as in Section 3.3 gives a different permutation; the code and Appendix B follow Appendix A.3"
exit 0
