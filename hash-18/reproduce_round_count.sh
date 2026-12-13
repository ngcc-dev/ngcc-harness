#!/bin/sh
# hash-18-6: Section 2.1 and the Algorithm column of Table 1 give the
# permutation 20 rounds (sponge) and 24 rounds (F-sponge); the Rounds column
# of Table 1 and the code use 15 and 16.
#
# Section 2.1 (physical p. 3) sets "a = 20 and b = 24", and Table 1 (p. 4)
# names the instances SPONGE_{h,r,20} and F-SPONGE_{h,r,24} but lists 15 and
# 16 in its Rounds column. Every reference instance calls permutation(state, 15)
# (MEGASCON-384 and -512 :167, both XOFs :163 and :170) or
# permutation(state, 16) (MEGASCON-768 :179, -1024 :172). The constants of
# rounds 16 to 23 follow from round_constant(), the generator of Listing 5
# (Section 7.1.3, p. 16), which the code uses for every round.
#
# The KAT_2_12 files of the four fixed-output instances and of the two
# 2048-bit XOF instances named in the headers are regenerated with the shipped
# generator and accepted only if their canonical SHA-256 equals the "strict"
# entry in hash-18/kat.sha256. Each instance is then built as shipped (control:
# all 4097 vectors) and with 20 and 24 rounds (expected: none).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-18-6
for t in gcc sha256sum awk sed; do
    command -v $t >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }
done
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
ref=hash-18/Megascon/Implementations/Reference_Implementation
man=hash-18/kat.sha256
[ -d "$ref" ] || bad "$ref missing"
[ -f "$man" ] || bad "$man missing"
[ -f "$here/reproduce_round_count.c" ] || bad "helper C file missing"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
cat > "$scratch/katgen.c" <<'EOF'
#define main ngcc_kat_main
#include "KAT_CryptHash.c"
#undef main
int main(void) { return gen_KAT_2_12(ALGORITHM_INSTANCE, DIGEST_BIT_LENGTH) != KAT_SUCCESS; }
EOF
canon_sha() { awk '{ sub(/[\r \t]+$/, ""); if ($0 != "") print }' "$1" | sha256sum | cut -c1-64; }
# directory:instance name:shipped rounds:specified rounds:number of calls
list='MEGASCON-384:MEGASCON-384:15:20:1
MEGASCON-512:MEGASCON-512:15:20:1
MEGASCON-768:MEGASCON-768:16:24:1
MEGASCON-1024:MEGASCON-1024:16:24:1
MEGASCON-384-XOF:MEGASCON-384-XOF-2048:15:20:2
MEGASCON-512-XOF:MEGASCON-512-XOF-2048:15:20:2'
echo "$list" > "$scratch/list"
ok=0
while IFS=: read -r dir inst nr ns calls; do
    d=$ref/$dir
    f=$d/CryptHash_AlgorithmInstance.c
    [ -f "$f" ] || bad "$f missing"
    grep -qF 'uint64_t x = 0x9e3779b97f4a7c15ULL ^ (uint64_t)round;' "$f" || bad "$dir: round_constant differs from Listing 5"
    [ "$(grep -cF "permutation(state, $nr);" "$f")" = "$calls" ] || bad "$dir: expected $calls call(s) with $nr rounds"
    mkdir -p "$scratch/$dir/shipped" "$scratch/$dir/spec" "$scratch/$dir/gen" || exit 2
    cp "$d"/*.c "$d"/*.h "$scratch/$dir/shipped/" && cp "$d"/*.c "$d"/*.h "$scratch/$dir/spec/" || exit 2
    sed "s/permutation(state, $nr);/permutation(state, $ns);/" "$scratch/$dir/shipped/CryptHash_AlgorithmInstance.c" \
        > "$scratch/$dir/spec/CryptHash_AlgorithmInstance.c"
    [ "$(diff "$scratch/$dir/shipped/CryptHash_AlgorithmInstance.c" "$scratch/$dir/spec/CryptHash_AlgorithmInstance.c" | grep -c '^>')" = "$calls" ] \
        || bad "$dir: patch did not apply"
    g=$scratch/$dir/gen
    gcc -O2 -w -I"$scratch/$dir/shipped" -o "$g/katgen" "$scratch/katgen.c" "$scratch/$dir/shipped/CryptHash_AlgorithmInstance.c" \
        "$scratch/$dir/shipped/drng.c" || bad "$inst KAT generator build failed"
    (cd "$g" && ./katgen >/dev/null) || bad "$inst KAT_2_12 generation failed"
    kat=$g/output/KAT_2_12_$inst.txt
    [ -s "$kat" ] || bad "$inst KAT_2_12 not regenerated"
    kwant=$(awk -v n="$inst/KAT_2_12_$inst.txt" '$2 == "strict" && $3 == n { c++; h = $1 } END { if (c == 1) print h }' "$man")
    [ -n "$kwant" ] && [ "$(canon_sha "$kat")" = "$kwant" ] || bad "$inst regenerated KAT_2_12 does not match $man"
    echo "  $inst: regenerated KAT_2_12 matches $man ($kwant)"
    for v in shipped spec; do
        gcc -O2 -w -I"$scratch/$dir/$v" -o "$scratch/$v.bin" "$scratch/$dir/$v/CryptHash_AlgorithmInstance.c" \
            "$scratch/$dir/$v/drng.c" "$here/reproduce_round_count.c" || bad "$inst $v build failed"
        out=$("$scratch/$v.bin" "$kat") || bad "$inst $v run failed"
        r=$nr; [ $v = spec ] && r=$ns
        echo "  $inst $r rounds: $out"
        if [ $v = shipped ]; then want="match=4097 total=4097 first_fail=-1 fails=none"; else want="match=0 total=4097 first_fail=0 fails=4097(list omitted)"; fi
        [ "$out" = "$want" ] || bad "$inst $v: expected '$want'"
    done
    ok=$((ok + 1))
done < "$scratch/list"
[ $ok = 6 ] || bad "only $ok of 6 instances checked"
echo "ATTACK $id all CONFIRMED: with the 20 and 24 rounds of Section 2.1, $ok of 6 Megascon instances reproduce 0 of 4097 KAT_2_12 vectors; the shipped 15 and 16 rounds reproduce all"
exit 0
