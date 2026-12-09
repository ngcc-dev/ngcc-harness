#!/bin/sh
# kem-14-8: DTRU kem_enc ignores pk_len_bytes and unpacks a full-size public
# key, so a heap buffer of the declared length is read past its end.
#
# Checks that no kem_enc in the reference, optimized or Cortex-M4 trees tests
# the declared length, then builds the seven reference sets (and the five with
# PK_PACK_OPT=1) with AddressSanitizer and the Makefile's -std=c99. A full-length
# key must encapsulate cleanly; the same key one byte short, in a heap buffer of
# exactly that length and declared at that length, must give a
# heap-buffer-overflow READ under pke_enc and kem_enc. About 30 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-14-8
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
ASAN_OPTIONS=detect_leaks=0; export ASAN_OPTIONS
impl="kem-14/Implementations and Test_Vectors/Implementations"
ref="$impl/Reference_Implementation"
[ -d "$ref/DTRU-1024" ] || bad "reference tree not found"

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }

sets='DTRU-648 DTRU-768 DTRU-1024 DTRU-1536 DTRU-2048 DTRU-Light DTRU-Prime'
for s in $sets; do
    f="$ref/$s/KEM_AlgorithmInstance.c"
    grep -Fq '  for (i = 0; i < DTRU_PREFIXHASHBYTES && i < pk_len_bytes; ++i)' "$f" &&
        grep -Fq '  pke_enc(ct, pk, m, buf + DTRU_SHAREDKEYBYTES);' "$f" &&
        grep -Fq '  unpack_pk(&hhat, pk);' "$ref/$s/dtru.c" || bad "reference $s differs from the archive"
done
n=0
find "$impl" -name KEM_AlgorithmInstance.c >"$scratch/files"
while IFS= read -r f; do
    awk '/^int kem_enc\(/,/^}/' "$f" >"$scratch/enc"
    [ "$(grep -c pk_len_bytes "$scratch/enc")" = 2 ] && ! grep -Eq 'if *\(.*pk_len_bytes' "$scratch/enc" ||
        bad "$f checks pk_len_bytes"
    n=$((n + 1))
done <"$scratch/files"
[ "$n" = 42 ] || bad "expected 42 kem_enc files, found $n"
echo "source: none of the 42 kem_enc functions (7 reference, 14 optimized, 21 Cortex-M4) tests pk_len_bytes"

for s in $sets; do
    ntt=ntt.c
    [ "$s" = DTRU-Prime ] && ntt=radix_ntt_n1087.c
    opts=0
    case $s in DTRU-Light|DTRU-Prime) ;; *) opts='0 1' ;; esac
    for o in $opts; do
        b="$scratch/$s-$o"
        (cd "$ref/$s" && gcc -std=c99 -O1 -g -fsanitize=address -fno-omit-frame-pointer -w -DPK_PACK_OPT=$o -I. \
            "$here/reproduce_short_pk.c" dtru.c poly.c reduce.c coding.c cbd.c $ntt inverse.c pack.c \
            KEM_AlgorithmInstance.c auxfunc.c drng.c -o "$b" -lm) >"$b.cc" 2>&1 || { cat "$b.cc"; bad "$s PK_PACK_OPT=$o build failed"; }
        "$b" full >"$b.full" 2>&1 && grep -q 'kem_enc rc=0' "$b.full" && ! grep -q AddressSanitizer "$b.full" ||
            { cat "$b.full"; bad "$s PK_PACK_OPT=$o full-length control differs"; }
        "$b" short >"$b.short" 2>&1 && { cat "$b.short"; bad "$s PK_PACK_OPT=$o short key read cleanly"; }
        pk=$(sed -n 's/^pk_len_bytes=\([0-9]*\) .*/\1/p' "$b.short")
        grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' "$b.short" && grep -q '^READ of size' "$b.short" &&
            grep -q ' in pke_enc ' "$b.short" && grep -q ' in kem_enc ' "$b.short" &&
            grep -q "located 0 bytes after $((pk - 1))-byte region" "$b.short" ||
            { cat "$b.short"; bad "$s PK_PACK_OPT=$o report differs"; }
        echo "ATTACK $id $s PK_PACK_OPT=$o CONFIRMED: full $pk-byte key clean; $((pk - 1)) bytes -> heap-buffer-overflow READ in $(grep -m1 '#0 ' "$b.short" | sed 's/.* in \([a-zA-Z_0-9]*\) .*/\1/') under pke_enc, kem_enc"
    done
done
exit 0
