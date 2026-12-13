#!/bin/sh
# hash-05-7: the final-iteration key counters are j+14, not the specified j+15.
#
# Algorithm 1 line 14 (physical p. 4) and Sect. 1.2.5 (p. 6) key branch
# j = 1..b of the final iteration with K_l XOR (j+15): 16, 17, ..., 15+b.
# The single source file shared by the three reference directories XORs 15,
# 16, ..., 14+b into the last key byte: uHash-512 :578 (^0x0f) and :586
# (^0x1f, giving 16); uHash-768 :749, :761, :763 (15, 16, 17); uHash-1024
# :962-969 (15, 16, 17, 18). The plaintext counters j-1 (0..b-1) agree.
#
# The KAT_2_12 files are regenerated with the shipped generator and accepted
# only if their canonical SHA-256 equals the "strict" entry of
# hash-05/kat.sha256. Each instance is then built as shipped (control: all
# 4097 vectors) and with only those counters raised by one (expected: none).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-05-7
for t in gcc sha256sum awk sed; do
    command -v $t >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }
done
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
man=hash-05/kat.sha256
[ -f "$man" ] || bad "$man missing"
[ -f "$here/reproduce_final_tweak.c" ] || bad "helper C file missing"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
cat > "$scratch/katgen.c" <<'EOF'
#define main ngcc_kat_main
#include "KAT_CryptHash.c"
#undef main
int main(void) { return gen_KAT_2_12(ALGORITHM_INSTANCE, DIGEST_BIT_LENGTH) != KAT_SUCCESS; }
EOF
canon_sha() { awk '{ sub(/[\r \t]+$/, ""); if ($0 != "") print }' "$1" | sha256sum | cut -c1-64; }
# line:shipped-text:specified-text (each line is checked before it is changed)
edits='578:K[4 * BlockSize - 1] ^ 0x0f;:K[4 * BlockSize - 1] ^ 0x10;
586:K[4 * BlockSize - 1] ^ 0x1f;:K[4 * BlockSize - 1] ^ 0x01;
749:K[4 * BlockSize - 1] ^ 0xf;:K[4 * BlockSize - 1] ^ 0x10;
761:K[4 * BlockSize - 1] ^ 0x1f;:K[4 * BlockSize - 1] ^ 0x01;
763:K[4 * BlockSize - 1] ^ 0x1;:K[4 * BlockSize - 1] ^ 0x03;
962:K[4 * BlockSize - 1] ^ 0xf;:K[4 * BlockSize - 1] ^ 0x10;
965:K0[4 * BlockSize - 1] ^ 0x10;:K0[4 * BlockSize - 1] ^ 0x11;
967:K1[4 * BlockSize - 1] ^ 0x11;:K1[4 * BlockSize - 1] ^ 0x12;
969:K2[4 * BlockSize - 1] ^ 0x12;:K2[4 * BlockSize - 1] ^ 0x13;'
ok=0
for bits in 512 768 1024; do
    inst=uHash-$bits
    d=$(find hash-05/uHash/Implementations -type d -path "*Reference_Implementation/$inst" | head -n 1)
    [ -n "$d" ] || bad "reference $inst not found"
    mkdir -p "$scratch/$inst/shipped" "$scratch/$inst/spec" || exit 2
    cp "$d"/*.c "$d"/*.h "$scratch/$inst/shipped/" || exit 2
    cp "$d"/*.c "$d"/*.h "$scratch/$inst/spec/" || exit 2
    f=$scratch/$inst/spec/CryptHash_AlgorithmInstance.c
    echo "$edits" | while IFS=: read -r ln old new; do
        sed -n "${ln}p" "$f" | tr -d '\r' | grep -qF "$old" || { echo "line $ln differs" > "$scratch/err"; break; }
        sed -i "${ln}s/\\^ 0x[0-9a-f]*;/^ ${new##*^ }/" "$f"
    done
    [ -f "$scratch/err" ] && bad "$inst: $(cat "$scratch/err")"
    c=$(diff "$scratch/$inst/shipped/CryptHash_AlgorithmInstance.c" "$f" | grep -c '^>')
    [ "$c" = 9 ] || bad "$inst: expected 9 changed lines, got $c"
    g=$scratch/$inst/gen
    mkdir -p "$g" || exit 2
    gcc -O2 -w -I"$scratch/$inst/shipped" -o "$g/katgen" "$scratch/katgen.c" "$scratch/$inst/shipped/CryptHash_AlgorithmInstance.c" \
        "$scratch/$inst/shipped/drng.c" || bad "$inst KAT generator build failed"
    (cd "$g" && ./katgen >/dev/null) || bad "$inst KAT_2_12 generation failed"
    kat=$g/output/KAT_2_12_$inst.txt
    [ -s "$kat" ] || bad "$inst KAT_2_12 not regenerated"
    kwant=$(awk -v n="$inst/KAT_2_12_$inst.txt" '$2 == "strict" && $3 == n { c++; h = $1 } END { if (c == 1) print h }' "$man")
    [ -n "$kwant" ] && [ "$(canon_sha "$kat")" = "$kwant" ] || bad "$inst regenerated KAT_2_12 does not match $man"
    echo "  $inst: regenerated KAT_2_12 matches $man ($kwant)"
    for v in shipped spec; do
        gcc -O2 -w -I"$scratch/$inst/$v" -o "$scratch/$v.bin" "$scratch/$inst/$v/CryptHash_AlgorithmInstance.c" \
            "$scratch/$inst/$v/drng.c" "$here/reproduce_final_tweak.c" || bad "$inst $v build failed"
        out=$("$scratch/$v.bin" "$kat") || bad "$inst $v run failed"
        echo "  $inst $v: $out"
        if [ $v = shipped ]; then want="match=4097 total=4097 first_fail=-1 fails=none"; else want="match=0 total=4097 first_fail=0 fails=4097(list omitted)"; fi
        [ "$out" = "$want" ] || bad "$inst $v: expected '$want'"
    done
    ok=$((ok + 1))
done
echo "ATTACK $id all CONFIRMED: with the final-iteration key counters j+15 of Algorithm 1, $ok of 3 instances reproduce 0 of 4097 KAT_2_12 vectors; the shipped j+14 reproduces all"
exit 0
