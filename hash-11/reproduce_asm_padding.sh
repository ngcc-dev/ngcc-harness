#!/bin/sh
# hash-11-6: the optimized x86-64 assembly of Garnet-512 at rates 512, 640,
# 768 and 896 bits drops the padding byte of byte-aligned messages.
#
# Eq. (1) (section 2.2, physical p. 4) appends a single 1 bit. For a
# byte-aligned message, pad_message writes 0x80 at msg[byte_num], and the
# reference garnet_512 copies the last partial 16-byte word together with that
# byte: memcpy(lastblock, message + i, (byte_num & 0xf) + 1). In the four
# assembly files the copy loop .L_copy_last_bytes copies only byte_num & 0xf
# bytes (no "inc rcx" after "and rcx, 0xf"), so the 0x80 byte is lost whenever
# mlength % 8 == 0 and byte_num % 16 != 0. The rate-1024 file Garnet_512.S
# keeps "inc rcx" and is the control.
#
# For each rate the shipped generator gen_KAT_2_12() of KAT_CryptHash.c is
# linked three times: against the reference C file (control: its output must
# have the canonical SHA-256 recorded as "strict" in hash-11/kat.sha256),
# against the unmodified assembly through a CryptHash_512 adapter with the
# reference adapter's steps, and against a copy of the assembly with one
# "inc rcx" inserted (must match the manifest again). The differing vectors
# must be exactly the byte-aligned lengths with byte_num % 16 != 0.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=hash-11-6
for t in gcc sha256sum awk paste; do
    command -v $t >/dev/null 2>&1 || { echo "SKIP $id: $t unavailable"; exit 77; }
done
[ "$(uname -m)" = x86_64 ] || { echo "SKIP $id: the assembly is x86-64 only"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
man=hash-11/kat.sha256
G=hash-11/Garnet/Implementations/API_CryptHash/Implementations
R=$G/Reference_Implementation/Garnet
O=$G/Optimized_Implementation
[ -f "$man" ] || bad "$man missing"

# cited source lines
for r in 512 640 768 896; do
    grep -qF 'memcpy(lastblock, message + i, (byte_num & 0xf) + 1);' "$R/Garnet_512_$r.c" || bad "Garnet_512_$r.c: reference copy line changed"
    # the instruction after "and rcx, 0xf" (skipping comments and blank lines) must not be "inc rcx"
    nxt=$(awk '/^[ \t]*and[ \t]+rcx, 0xf/ {f = 1; next} f && /^[ \t]*($|#)/ {next} f {print; exit}' "$O/Garnet_512_$r/Garnet_512_$r.S")
    case $nxt in *"inc"*"rcx"*) bad "Garnet_512_$r.S already copies the padding byte" ;; esac
    [ -n "$nxt" ] || bad "Garnet_512_$r.S: 'and rcx, 0xf' not found"
done
grep -qF 'memcpy(lastblock, message + i, (byte_num & 0xf) + 1);' "$R/Garnet_512.c" || bad "Garnet_512.c: reference copy line changed"
nxt=$(awk '/^[ \t]*and[ \t]+rcx, 0xf/ {f = 1; next} f && /^[ \t]*($|#)/ {next} f {print; exit}' "$O/Garnet_512/Garnet_512.S")
case $nxt in *"inc"*"rcx"*) ;; *) bad "Garnet_512.S (control) no longer has inc rcx" ;; esac

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
cp "$R"/*.c "$R"/*.h "$scratch/" || bad "reference sources missing"
S=$scratch
cat > "$S/katgen_main.c" <<'EOF'
#define main ngcc_kat_main
#include "KAT_CryptHash.c"
#undef main
int main(int argc, char **argv) { return argc != 3 || gen_KAT_2_12(argv[1], atoi(argv[2])) != KAT_SUCCESS; }
EOF
cat > "$S/asm_adapter.c" <<'EOF'
/* CryptHash_512 for the optimized assembly, with the steps of the reference
 * CryptHash_512 (calloc(len + 256), copy, pad_message, garnet_512 on a zeroed
 * state); garnet_512 and pad_message come from the linked .S file. */
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
typedef struct { uint64_t v[2]; } garnet_u128_t;
extern void garnet_512(const uint8_t *, uint64_t, uint8_t *, garnet_u128_t st[16]);
extern void pad_message(unsigned char *, uint64_t);
int CryptHash_512(const unsigned char *msg, unsigned long long msg_len_bits, unsigned char *digest) {
    size_t nb = (msg_len_bits + 7) / 8;
    uint8_t *t = calloc(nb + 256, 1);
    garnet_u128_t st[16];
    if (!t) return -1;
    if (nb) memcpy(t, msg, nb);
    pad_message(t, msg_len_bits);
    memset(st, 0, sizeof st);
    garnet_512(t, msg_len_bits, digest, st);
    free(t);
    return 0;
}
EOF
canon() { awk '{ sub(/[\r \t]+$/, ""); if ($0 != "") print }' "$1" | sha256sum | cut -c1-64; }
# gen DIR KAT SOURCES...: build the generator in DIR, write DIR/output/KAT_2_12_KAT.txt
gen() {
    d=$1; k=$2; shift 2
    mkdir -p "$d" || exit 2
    gcc -O2 -w -I"$S" -o "$d/katgen" "$S/katgen_main.c" "$S/CryptHash_Garnet.c" "$@" "$S/Garnet_768.c" "$S/Garnet_1024.c" \
        "$S/drng.c" -Wl,-z,noexecstack || bad "$k: build failed ($*)"
    (cd "$d" && ./katgen "$k" 512 >/dev/null 2>&1) || bad "$k: KAT generation failed"
    [ -s "$d/output/KAT_2_12_$k.txt" ] || bad "$k: no KAT output"
}
nconf=0
for r in 512 640 768 896 1024; do
    if [ $r = 1024 ]; then cfile=Garnet_512.c; sfile=$O/Garnet_512/Garnet_512.S; else cfile=Garnet_512_$r.c; sfile=$O/Garnet_512_$r/Garnet_512_$r.S; fi
    k=Garnet_512_Cap$r
    want=$(awk -v n="$k/KAT_2_12_$k.txt" '$2 == "strict" && $3 == n { c++; h = $1 } END { if (c == 1) print h }' "$man")
    [ -n "$want" ] || bad "no unique strict manifest entry for $k"
    gen "$S/$r/ref" "$k" "$S/$cfile"
    gen "$S/$r/asm" "$k" "$S/asm_adapter.c" "$sfile"
    href=$(canon "$S/$r/ref/output/KAT_2_12_$k.txt"); hasm=$(canon "$S/$r/asm/output/KAT_2_12_$k.txt")
    [ "$href" = "$want" ] || bad "$k: reference KAT_2_12 does not match $man"
    # differing Msg_Len values between the reference and the assembly
    diffl=$(paste -d'|' "$S/$r/ref/output/KAT_2_12_$k.txt" "$S/$r/asm/output/KAT_2_12_$k.txt" |
        awk -F'|' '$1 ~ /^Msg_Len = / { split($1, a, " = "); L = a[2] } $1 ~ /^Dst = / && $1 != $2 { print L }')
    ndiff=$(printf '%s\n' "$diffl" | grep -c .)
    outside=$(printf '%s\n' "$diffl" | awk 'NF && !($1 % 8 == 0 && ($1 / 8) % 16 != 0)' | wc -l | tr -d ' ')
    pred=$(awk 'BEGIN { for (L = 0; L <= 4096; L++) if (L % 8 == 0 && (L / 8) % 16 != 0) c++; print c }')
    if [ $r = 1024 ]; then
        [ "$hasm" = "$want" ] && [ "$ndiff" = 0 ] || bad "control: rate-1024 assembly does not reproduce its KAT_2_12"
        echo "  control rate 1024: Garnet_512.S (keeps inc rcx) reproduces all 4097 KAT_2_12 vectors ($want)"
        continue
    fi
    awk '{ print } /^[ \t]*and[ \t]+rcx, 0xf/ && !d { print "    inc     rcx"; d = 1 }' "$sfile" > "$S/fix_$r.S"
    gen "$S/$r/fix" "$k" "$S/asm_adapter.c" "$S/fix_$r.S"
    hfix=$(canon "$S/$r/fix/output/KAT_2_12_$k.txt")
    echo "  rate $r: reference KAT_2_12 sha256 $href = manifest; assembly $hasm; assembly + inc rcx $hfix"
    echo "  rate $r: $ndiff of 4097 vectors differ (byte-aligned lengths with byte count not divisible by 16: $pred; others differing: $outside)"
    [ "$hasm" != "$want" ] && [ "$ndiff" = "$pred" ] && [ "$outside" = 0 ] && [ "$hfix" = "$want" ] ||
        { echo "NOT CONFIRMED $id $k: unexpected result"; continue; }
    echo "ATTACK $id $k CONFIRMED: Garnet_512_$r.S fails KAT_2_12 at the $ndiff byte-aligned lengths with byte_num % 16 != 0; inserting inc rcx restores the manifest digest"
    nconf=$((nconf + 1))
done
[ $nconf = 4 ] || { echo "NOT CONFIRMED $id: $nconf of 4 rates confirmed"; exit 1; }
exit 0
