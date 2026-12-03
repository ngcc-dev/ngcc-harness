#!/bin/sh
# kex-09-5: optimized TriQ-KEX-256 hash_j passes the u and v lengths in the
# wrong order (src/common/symmetric.c:121-122): it hashes 6144 bytes of u and
# 6296 bytes starting at v, i.e. v, the 32-byte salt and 120 bytes past the
# decapsulator's stack ciphertext struct (kem.c:143,168).
# Checks: source order in all eight trees; reference and optimized builds
# with the Makefile flags agree on the honest key; with one ciphertext byte
# flipped (implicit rejection) their keys differ; a copy of the optimized
# symmetric.c with the two lengths swapped back matches the reference;
# AddressSanitizer reports the stack over-read in hash_j.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kex-09-5: gcc unavailable'; exit 77; }
for f in avx2 bmi2 pclmulqdq; do
    grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP kex-09-5: CPU lacks $f"; exit 77; }
done
bad() { echo "NOT CONFIRMED kex-09-5: $1"; exit 1; }
drv=$here/reproduce_hash_j_lengths.c
impl=kex-09/TriQ-KEX/Implementations
order() { sed -n '/^void hash_j/,/^}/p' "$1" | grep -o 'c_pke\.[uv], VEC_[A-Z0-9_]*' | tr '\n' ' '; }
good='c_pke.u, VEC_N_SIZE_BYTES c_pke.v, VEC_N1N2_SIZE_BYTES '
for t in Reference Optimized; do for L in 128 256 384 512; do
    f=$impl/${t}_Implementation/TriQ-KEX-$L/src/common/symmetric.c
    [ -f "$f" ] || bad "$f not found"
    o=$(order "$f")
    if [ $t$L = Optimized256 ]; then
        [ "$o" = 'c_pke.u, VEC_N1N2_SIZE_BYTES c_pke.v, VEC_N_SIZE_BYTES ' ] || bad "$f differs from the archive"
    else
        [ "$o" = "$good" ] || bad "$f differs from the archive"
    fi
done; done
opt=$impl/Optimized_Implementation/TriQ-KEX-256
ref=$impl/Reference_Implementation/TriQ-KEX-256
grep -Fq 'hash_j(K_bar, hash_ek_kem, sigma, &c_kem_t);' "$opt/src/common/kem.c" || bad "kem.c differs"
echo 'source: only optimized TriQ-KEX-256 hash_j passes u with VEC_N1N2_SIZE_BYTES (6144) and v with VEC_N_SIZE_BYTES (6296)'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
OS='KEX_AlgorithmInstance.c drng.c auxfunc.c src/common/code.c src/common/crypto_memset.c src/common/fft.c src/common/kem.c src/opt/gf.c src/opt/triq-256/gf2x.c src/opt/triq_pke.c src/opt/parsing.c src/opt/reed_muller.c src/opt/triq-256/reed_solomon.c src/opt/vector.c'
RS='KEX_AlgorithmInstance.c drng.c auxfunc.c src/common/code.c src/common/crypto_memset.c src/common/fft.c src/common/kem.c src/common/symmetric.c src/ref/gf.c src/ref/gf2x.c src/ref/triq_pke.c src/ref/parsing.c src/ref/reed_muller.c src/ref/reed_solomon.c src/ref/vector.c'
OI='-I. -Isrc/common -Isrc/common/triq-256 -Isrc/opt -Isrc/opt/triq-256'
sed '/^void hash_j/,/^}/{s/c_pke\.u, VEC_N1N2_SIZE_BYTES/c_pke.u, VEC_N_SIZE_BYTES_X/; s/c_pke\.v, VEC_N_SIZE_BYTES/c_pke.v, VEC_N1N2_SIZE_BYTES/; s/VEC_N_SIZE_BYTES_X/VEC_N_SIZE_BYTES/}' \
    "$opt/src/common/symmetric.c" >"$scratch/symmetric.c"
[ "$(order "$scratch/symmetric.c")" = "$good" ] || bad "control copy not made"
(cd "$ref" && gcc -std=c99 -O3 -w -I. -Isrc/common -Isrc/common/triq-256 -Isrc/ref -Isrc/ref/triq-256 -o "$scratch/ref" "$drv" $RS) >"$scratch/c1" 2>&1 &
(cd "$opt" && gcc -std=c99 -O3 -w -mavx2 -mpclmul -mbmi2 $OI -o "$scratch/opt" "$drv" $OS src/common/symmetric.c) >"$scratch/c2" 2>&1 &
(cd "$opt" && gcc -std=c99 -O3 -w -mavx2 -mpclmul -mbmi2 $OI -o "$scratch/fix" "$drv" $OS "$scratch/symmetric.c") >"$scratch/c3" 2>&1 &
(cd "$opt" && gcc -std=c99 -O1 -g -fsanitize=address -fno-omit-frame-pointer -w -mavx2 -mpclmul -mbmi2 $OI -o "$scratch/asan" "$drv" $OS src/common/symmetric.c) >"$scratch/c4" 2>&1 &
wait
for b in ref opt fix; do [ -x "$scratch/$b" ] || { cat "$scratch"/c?; bad "$b build failed"; }; done
"$scratch/ref" >"$scratch/r" && "$scratch/opt" >"$scratch/o" && "$scratch/fix" >"$scratch/f" || bad "run failed"
paste -d'|' "$scratch/r" "$scratch/o" "$scratch/f" | while IFS='|' read -r a b c; do
    echo "reference: $a | optimized: $(echo "$b" | sed 's/.*ssb=/ssb=/') | optimized, lengths swapped back: $(echo "$c" | sed 's/.*ssb=/ssb=/')"
done
grep -q 'rc=0' "$scratch/r" && [ "$(grep -c 'rc=0' "$scratch/r")" = 4 ] && [ "$(grep -c 'rc=0' "$scratch/o")" = 4 ] || bad "handshake errors"
[ "$(sed -n 1p "$scratch/r")" = "$(sed -n 1p "$scratch/o")" ] && sed -n 1p "$scratch/o" | grep -q 'agree=1' || bad "honest keys differ"
for i in 2 3 4; do
    [ "$(sed -n ${i}p "$scratch/r")" != "$(sed -n ${i}p "$scratch/o")" ] || bad "rejection key $i matches the reference"
    [ "$(sed -n ${i}p "$scratch/r")" = "$(sed -n ${i}p "$scratch/f")" ] || bad "control $i differs from the reference"
done
if [ -x "$scratch/asan" ]; then
    ASAN_OPTIONS=detect_leaks=0 "$scratch/asan" >"$scratch/a" 2>&1
    grep -q 'stack-buffer-overflow\|unknown-crash' "$scratch/a" && grep -q 'READ of size 6296' "$scratch/a" && grep -q 'in hash_j' "$scratch/a" &&
        grep -q "'c_kem_t'" "$scratch/a" || { tail -20 "$scratch/a"; bad "no ASan read in hash_j"; }
    echo "ASan: READ of size 6296 in hash_j, $(grep -m1 "'c_kem_t'" "$scratch/a" | sed 's/^ *//')"
fi
echo 'ATTACK kex-09-5 TriQ-KEX-256 optimized CONFIRMED: hash_j reads 120 bytes past the stack ciphertext on every decapsulation, and implicit-rejection keys differ from the reference'
exit 0
