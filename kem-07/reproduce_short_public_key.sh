#!/bin/sh
# kem-07-4 (extension): every kem_enc wrapper casts pk_len_bytes to void and
# brqc_encaps copies the public key at its fixed size into the hash input
# (src/kem.c:124), then parses it at fixed offsets. Builds the three reference
# and three optimized trees with recoverable AddressSanitizer (honest reference
# operations may already trip the separately filed field-multiplication stack
# report). A full-length public key in an exactly sized heap buffer must
# encapsulate and decapsulate cleanly to equal keys; a key one byte short,
# declared at that length, must be read past its end by brqc_encaps, and
# kem_enc must still return 0. About 30 seconds; never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-07-4
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kem-07/Implementations
for d in "$impl"/Reference_Implementation/BRQC-* "$impl"/Optimized_Implementation/BRQC-*; do
    grep -Fq '(void)pk_len_bytes;' "$d"/KEM_BRQC-*.c &&
        grep -Fq 'int ret = brqc_encaps(ct, ss, pk);' "$d"/KEM_BRQC-*.c &&
        grep -Fq 'memcpy(G_in, pk, BRQC_PUBLIC_KEY_BYTES);' "$d/src/kem.c" || bad "$d differs from the archive"
done
echo 'source: all six kem_enc wrappers discard pk_len_bytes; encapsulation copies the fixed-size key'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
build() {
    d=$1; rbc=$(basename "$(ls -d "$d"/src/rbc-*)")
    (cd "$d" && gcc -O1 -g -std=gnu99 -w -mavx2 -mpclmul -msse4.2 -fsanitize=address -fsanitize-recover=address \
        -fno-omit-frame-pointer -I. -Isrc -I"src/$rbc" -Ilib/random_source -Ilib/XKCP -Ilib/XKCP/opt64 -Ilib/wrapper \
        -o "$scratch/$2" "$here/reproduce_short_public_key.c" "src/$rbc/rbc_elt.c" "src/$rbc/rbc_vec.c" \
        "src/$rbc/rbc_poly.c" "src/$rbc/rbc_qre.c" "src/$rbc/rbc_vspace.c" src/parsing.c src/qpoly.c \
        src/gabidulin.c src/brqc.c src/kem.c KEM_BRQC-*.c auxfunc.c drng.c lib/random_source/random_source.c lib/XKCP/KeccakHash.c \
        lib/XKCP/KeccakSponge.c lib/XKCP/SimpleFIPS202.c lib/XKCP/opt64/KeccakP-1600-opt64.c) 2>"$scratch/$2.cc"
}
names=''
for T in Reference Optimized; do
    pids=''
    for d in "$impl"/${T}_Implementation/BRQC-*; do
        n=$(echo $T | cut -c1-3)-$(basename "$d"); names="$names $n"
        build "$d" "$n" & pids="$pids $!:$n"
        [ "$(echo $pids | wc -w)" -ge 2 ] && { for q in $pids; do wait "${q%%:*}" || { cat "$scratch/${q#*:}.cc"; bad "${q#*:} build failed"; }; done; pids=''; }
    done
    for q in $pids; do wait "${q%%:*}" || { cat "$scratch/${q#*:}.cc"; bad "${q#*:} build failed"; }; done
done
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0; export ASAN_OPTIONS
for n in $names; do
    "$scratch/$n" full >"$scratch/full" 2>&1
    grep -q '^full: .* kem_enc=0 kem_dec=0 agree=1$' "$scratch/full" && ! grep -q 'heap-buffer-overflow' "$scratch/full" ||
        { cat "$scratch/full"; bad "$n full-length control failed"; }
    pk=$(sed -n 's/^full: PK=\([0-9]*\) .*/\1/p' "$scratch/full")
    "$scratch/$n" short >"$scratch/short" 2>&1
    grep -q '^short: .* kem_enc=0$' "$scratch/short" &&
        grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' "$scratch/short" &&
        grep -q "in brqc_encaps .*src/kem.c:124" "$scratch/short" &&
        grep -q "located 0 bytes after $((pk - 1))-byte region" "$scratch/short" ||
        { cat "$scratch/short"; bad "$n short public key not read past its end"; }
    echo "$n: full-length key clean, keys agree; $((pk - 1))-byte key: $(grep -m1 -o 'READ of size [0-9]*' "$scratch/short") in brqc_encaps (src/kem.c:124), 0 bytes after the buffer; kem_enc returned 0"
done
echo "ATTACK $id kem_enc CONFIRMED: in all six BRQC trees a public key one byte short, in a heap buffer of the declared length, is read past its end and kem_enc returns 0"
exit 0
