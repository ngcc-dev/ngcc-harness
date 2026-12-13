#!/bin/sh
# hash-27-3: psi rotates each 32-bit block right; Section 2.4.3 writes the
# rotation with the left-shift symbol of Section 2.1.
#
# Section 2.1 (physical p. 4) defines "<<<m" as a left cyclic shift and its
# subscript-32 form as a "blockwise 32-bit cyclic shift by m bits"; Section
# 2.4.3 (p. 9) builds P^(i) from P_w^(i) and "<<<_32 m_i" (Table 2). Section
# 3.2.3 (p. 16) describes "a unified nibble cyclic right shift amount" per row,
# and apply_P rotates right: L = rotr32(L, shift); R = rotr32(R, shift);
# (Vedak-512 :227-228, Vedak-768 and -1024 :225-226), shift = 4 * RHO[i] with
# RHO = {4, 1, 3, 0, 7, 0, 5, 3, 5, 1}. Left and right agree only for m = 0
# and 16 (rows 0, 3 and 5).
#
# The KAT_2_12 files are regenerated with the shipped generator and accepted
# only if their canonical SHA-256 equals the "strict" entry of
# hash-27/kat.sha256. Each instance is built as shipped (control: all 4097
# vectors) and with left rotations, rotr32(x, (32 - shift) & 31) (expected:
# none). The Section 8 example for the empty Vedak-512 message (pp. 36 and 38,
# 3C1C2861280A7089...) is the first KAT vector.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-27-3
for t in gcc sha256sum awk sed; do
    command -v $t >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }
done
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
ref=hash-27/Vedak/Implementations/Reference_Implementation
man=hash-27/kat.sha256
[ -d "$ref" ] || bad "$ref missing"
[ -f "$man" ] || bad "$man missing"
[ -f "$here/reproduce_psi_direction.c" ] || bad "helper C file missing"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
cat > "$scratch/katgen.c" <<'EOT'
#define main ngcc_kat_main
#include "KAT_CryptHash.c"
#undef main
int main(void) { return gen_KAT_2_12(ALGORITHM_INSTANCE, DIGEST_BIT_LENGTH) != KAT_SUCCESS; }
EOT
canon_sha() { awk '{ sub(/[\r \t]+$/, ""); if ($0 != "") print }' "$1" | sha256sum | cut -c1-64; }
ok=0
for n in 512 768 1024; do
    inst=Vedak-$n
    d=$ref/$inst
    f=$d/CryptHash_AlgorithmInstance.c
    grep -qF 'static const int RHO[10] = { 4, 1, 3, 0, 7, 0, 5, 3, 5, 1 };' "$f" || bad "$inst: RHO differs"
    grep -qF 'unsigned shift = (unsigned)(RHO[i] * 4);' "$f" || bad "$inst: shift differs"
    grep -qF 'L = rotr32(L, shift);' "$f" && grep -qF 'R = rotr32(R, shift);' "$f" || bad "$inst: psi rotation differs"
    mkdir -p "$scratch/$inst/shipped" "$scratch/$inst/spec" "$scratch/$inst/gen" || exit 2
    cp "$d"/*.c "$d"/*.h "$scratch/$inst/shipped/" && cp "$d"/*.c "$d"/*.h "$scratch/$inst/spec/" || exit 2
    sed -e 's/L = rotr32(L, shift);/L = rotr32(L, (32u - shift) \& 31u);/' \
        -e 's/R = rotr32(R, shift);/R = rotr32(R, (32u - shift) \& 31u);/' \
        "$scratch/$inst/shipped/CryptHash_AlgorithmInstance.c" > "$scratch/$inst/spec/CryptHash_AlgorithmInstance.c"
    [ "$(diff "$scratch/$inst/shipped/CryptHash_AlgorithmInstance.c" "$scratch/$inst/spec/CryptHash_AlgorithmInstance.c" | grep -c '^>')" = 2 ] \
        || bad "$inst: patch did not apply"
    g=$scratch/$inst/gen
    gcc -O2 -w -I"$scratch/$inst/shipped" -o "$g/katgen" "$scratch/katgen.c" "$scratch/$inst/shipped/CryptHash_AlgorithmInstance.c" \
        "$scratch/$inst/shipped/drng.c" || bad "$inst KAT generator build failed"
    (cd "$g" && ./katgen >/dev/null) || bad "$inst KAT_2_12 generation failed"
    kat=$g/output/KAT_2_12_$inst.txt
    [ -s "$kat" ] || bad "$inst KAT_2_12 not regenerated"
    kwant=$(awk -v n="$inst/KAT_2_12_$inst.txt" '$2 == "strict" && $3 == n { c++; h = $1 } END { if (c == 1) print h }' "$man")
    [ -n "$kwant" ] && [ "$(canon_sha "$kat")" = "$kwant" ] || bad "$inst regenerated KAT_2_12 does not match $man"
    echo "  $inst: regenerated KAT_2_12 matches $man ($kwant)"
    if [ $n = 512 ]; then
        first=$(awk '/^Dst = /{ print substr($3, 1, 16); exit }' "$kat")
        [ "$first" = 3C1C2861280A7089 ] || bad "first Vedak-512 vector is not the Section 8 example ($first)"
    fi
    for v in shipped spec; do
        gcc -O2 -w -I"$scratch/$inst/$v" -o "$scratch/$v.bin" "$scratch/$inst/$v/CryptHash_AlgorithmInstance.c" \
            "$scratch/$inst/$v/drng.c" "$here/reproduce_psi_direction.c" || bad "$inst $v build failed"
        out=$("$scratch/$v.bin" "$kat") || bad "$inst $v run failed"
        dir=right; [ $v = spec ] && dir=left
        echo "  $inst $dir rotation: $out"
        if [ $v = shipped ]; then want="match=4097 total=4097 first_fail=-1 fails=none"; else want="match=0 total=4097 first_fail=0 fails=4097(list omitted)"; fi
        [ "$out" = "$want" ] || bad "$inst $v: expected '$want'"
    done
    ok=$((ok + 1))
done
echo "ATTACK $id all CONFIRMED: with left rotations in psi, as Section 2.4.3 writes them, $ok of 3 Vedak instances reproduce 0 of 4097 KAT_2_12 vectors; the shipped right rotations reproduce all"
exit 0
