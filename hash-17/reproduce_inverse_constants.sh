#!/bin/sh
# hash-17-5: Algorithm 4 gives the inverse branch of Cube-f the constants
# RC[0..8] in ascending order; the code and the specification's own test
# vectors use RC[17..9].
#
# Algorithm 4 (Sect. 2.2, physical p. 9) runs "for i <- 0 to 8:
# A' <- Cube-p-ir(A', RC[i])". _core_inverse (MasterCube-NNN.c:245-277) runs
# i = 8 down to 0 with AddConstant(state, i + 9) (:248-249), i.e. RC[17], ..., RC[9], the
# constants of the second half of the 18-round Cube-p that the ZIP
# construction inverts. The script builds the three reference instances as
# shipped and with AddConstant(state, n_rounds - 1 - i) in _core_inverse
# (RC[0], ..., RC[8] in the loop's order, as printed). The shipped KAT_2_12
# files are regenerated and accepted only if their canonical SHA-256 equals
# the "strict" entry in hash-17/kat.sha256. Expected: shipped code reproduces
# all 4097 vectors and both Appendix A vectors of each instance; Algorithm 4
# as printed reproduces none.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-17-5
cand=hash-17
for t in gcc sha256sum awk sed; do
    command -v $t >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }
done
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
ref=$cand/MasterCube/Implementations/Reference_Implementation
man=$cand/kat.sha256
[ -d "$ref" ] || bad "$ref missing"
[ -f "$man" ] || bad "$man missing"
[ -f "$here/reproduce_round_constant_order.c" ] || bad "helper C file missing"

for n in 512 768 1024; do
    f=$ref/MasterCube-$n/MasterCube-$n.c
    grep -qF 'for (int i = n_rounds - 1; i >= 0; --i) {' "$f" || bad "$f: inverse loop differs"
    grep -qF 'AddConstant(state, i + 9); // for 18 rounds mcube' "$f" || bad "$f: inverse constant index differs"
    grep -qF '_core_inverse(&state_copy, N_ROUNDS / 2);' "$f" || bad "$f: zip_prf differs"
done
[ "$(printf '\001\000' | od -An -tu2 | tr -d ' ')" = 1 ] || { echo "SKIP $id: needs a little-endian host (the code reads bytes through uint16_t)"; exit 77; }

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM

canon_sha() { awk '{ sub(/[\r \t]+$/, ""); if ($0 != "") print }' "$1" | sha256sum | cut -c1-64; }
cat > "$scratch/katgen.c" <<'EOF'
#define main ngcc_kat_main
#include "KAT_CryptHash.c"
#undef main
int main(void) { return gen_KAT_2_12(ALGORITHM_INSTANCE, DIGEST_BIT_LENGTH) != KAT_SUCCESS; }
EOF

cp -R "$ref" "$scratch/shipped" || exit 2
cp -R "$ref" "$scratch/spec" || exit 2
for n in 512 768 1024; do
    f=$scratch/spec/MasterCube-$n/MasterCube-$n.c
    sed -e 's|AddConstant(state, i + 9); // for 18 rounds mcube|AddConstant(state, n_rounds - 1 - i);|' \
        "$scratch/shipped/MasterCube-$n/MasterCube-$n.c" > "$f"
    c=$(diff "$scratch/shipped/MasterCube-$n/MasterCube-$n.c" "$f" | grep -c '^>')
    [ "$c" = 1 ] || bad "MasterCube-$n: expected 1 changed line, got $c"
done
echo "Algorithm 4 inverse branch: RC[0], RC[1], ..., RC[8]; shipped _core_inverse: RC[17], RC[16], ..., RC[9]"

appA_512="C6ADAAFAC38E7BDAA6EAF589376AACCE00D7DCA0B5AC9F6282C6082637B0196B42AB3C3C6D8F2DA9D43E7B81FC17C3715CE5DDB7B0EA988AAC782925336B3FF7
CAE91F74FAFE967DFA4796DF6A51231189BA1DFC71A03FF19F32DBDDE2CE0679D66030DC0C1810FE48F5F5B8331D555A4DFCB7A849CC39F81944156E3AEDBD63"
appA_768="D0CBAAA4A32BC0D7C9CC9823AF87D257BF95FBBB024F6F8DFD74046B6A0B02C527FBB0304AA6B8306E965D1413708AB466F96156E81B53F9C7C0B502AD5B777B9F06C6EE3E66091F5B10867D022C95A50E569FA184D05D2BC8AD55281AA2DA87
49F363B73F1221D05BE0FD575C2D588C67856A0A6CC5D35FA70B5712BEA84F6ED58D1FA696F68686EAFF716FE80387841D6016408D7884664325CDDB3F453CC08C3B164CF30F9B713A99C3D5E381C6904E48CD65D13A457CB31C28C9D70EAD6F"
appA_1024="1AA7173582BAB6838D0A4FA47CF6056D365D40ECF31EB8015E7CA0E14C0C5E606738934727667AF0475E670D027D8915D4362693C69A43D72555255DE8BA4FD864DE95C3362711C2D319834FB73860A904C1AF836DAB21D1D7B36A1849B5C4913B39B6284632246072AAA999F402A6D66C9CB984E73FAA3BE1136E2F45859EA0
8AAE420D49F4C8B2538A3BBBF7A9768EA27701524D8BB124F1BF360F1243E6E8DD3E74342C3CE5587EFD60565A26AF7DC156D020F9B51E5902932814C93EFED4C7423A88941E0248642FE48F9CA5C6748775FB20A37050EFB9B3E983DFB48AB1E79D88D690F326D475B241452EFBFF4F7A565204535447E859B72275B03F4740"

for n in 512 768 1024; do
    inst=MasterCube-$n
    d=$scratch/shipped/$inst
    g=$scratch/gen/$inst
    mkdir -p "$g" || exit 2
    gcc -std=c99 -O2 -w -I"$d" -o "$g/katgen" "$scratch/katgen.c" "$d/CryptHash_AlgorithmInstance.c" "$d/drng.c" "$d/$inst.c" \
        || bad "$inst KAT generator build failed"
    (cd "$g" && ./katgen >/dev/null) || bad "$inst KAT_2_12 generation failed"
    kat=$g/output/KAT_2_12_$inst.txt
    [ -s "$kat" ] || bad "$inst KAT_2_12 not regenerated"
    kwant=$(awk -v n="$inst/KAT_2_12_$inst.txt" '$2 == "strict" && $3 == n { c++; h = $1 } END { if (c == 1) print h }' "$man")
    [ -n "$kwant" ] || bad "no unique strict entry for $inst/KAT_2_12_$inst.txt in $man"
    [ "$(canon_sha "$kat")" = "$kwant" ] || bad "$inst regenerated KAT_2_12 does not match $man"
    echo "  $inst: regenerated KAT_2_12 matches $man ($kwant)"
    eval "want_app=\$appA_$n"
    for v in shipped spec; do
        d=$scratch/$v/$inst
        gcc -std=c99 -O2 -w -DDIGEST_BITS=$n -I"$d" -o "$scratch/$v.bin" "$d/CryptHash_AlgorithmInstance.c" "$d/drng.c" "$d/$inst.c" \
            "$here/reproduce_round_constant_order.c" || bad "$inst $v build failed"
        out=$("$scratch/$v.bin" "$kat") || bad "$inst $v run failed"
        app=$("$scratch/$v.bin" appendix) || bad "$inst $v appendix run failed"
        a=0
        for k in 1 2; do
            [ "$(echo "$app" | sed -n ${k}p)" = "$(echo "$want_app" | sed -n ${k}p)" ] && a=$((a + 1))
        done
        echo "  $inst $v: KAT_2_12 $out; Appendix A $a/2; 5D9B -> $(echo "$app" | sed -n 1p | cut -c1-16)..."
        if [ $v = shipped ]; then
            [ "$out" = "match=4097 total=4097 first_fail=-1 fails=none" ] && [ $a = 2 ] || bad "$inst shipped control failed"
        else
            [ "$out" = "match=0 total=4097 first_fail=0 fails=4097(list omitted)" ] && [ $a = 0 ] || bad "$inst Algorithm 4 build matched some vectors"
        fi
    done
done
echo "ATTACK $id all CONFIRMED: with the inverse-branch constants of Algorithm 4 as printed, MasterCube-512/768/1024 reproduce 0 of 4097 KAT_2_12 vectors and 0 of 2 Appendix A vectors each; the shipped code reproduces all"
exit 0
