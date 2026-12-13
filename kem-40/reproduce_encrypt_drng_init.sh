#!/bin/sh
# kem-40-10: yy_encrypt drops the status of init_random_number (kem.c:111).
# One failed 55-byte seed allocation in SM3_DRNG_Instantiate leaves an all-zero
# DRBG, kem_enc returns 0, and anyone recovers msg from the ciphertext alone
# and the returned shared secret from pk and ct.
#
# Checks the unchecked call in all six trees, then builds each one with malloc
# and init_random_number wrapped so that exactly the seed allocation of the
# encryption DRBG fails, in two of four encapsulations under each of two keys.
# Controls: the attacker cannot reproduce an unfaulted ciphertext, which
# decapsulates correctly. About 10 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-40-10: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-40-10: $1"; exit 1; }
ulimit -s unlimited 2>/dev/null || ulimit -s "$(ulimit -H -s)" 2>/dev/null

for tree in Reference Optimized; do
    for s in 512 1024 2048; do
        d=kem-40/Implementations/${tree}_Implementation/yuanyang-$s
        grep -Fq '	init_random_number(&drng,seed,1+YY_SEC/8<SEEDLEN ? 1+YY_SEC/8 : SEEDLEN);' "$d/kem.c" &&
            grep -Fq '	yy_encrypt(output,seed,message,h);' "$d/kem.c" &&
            grep -Fq 'return DRNG_MEMORY_ALLOCATION_FAILED;' "$d/drng.c" ||
            bad "$tree yuanyang-$s differs from the archive"
    done
done
echo 'source: all six trees discard the init_random_number status in yy_encrypt and the yy_encrypt status in yy_encode_message'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for tree in Reference Optimized; do
    for s in 512 1024 2048; do
        d=kem-40/Implementations/${tree}_Implementation/yuanyang-$s
        (cd "$d" && gcc -O2 -w -I. -Wl,--wrap=malloc,--wrap=init_random_number -o "$scratch/t" \
            "$here/reproduce_encrypt_drng_init.c" prng.c auxfunc.c drng.c ntt.c codec.c poly_inv_ntt.c \
            KEM_AlgorithmInstance.c kem-keygen.c -lm) 2>"$scratch/cc" || { cat "$scratch/cc"; bad "$tree yuanyang-$s build failed"; }
        out=$("$scratch/t" 2>/dev/null) || { echo "$out"; bad "$tree yuanyang-$s: faulted or control run differs"; }
        echo "== $tree yuanyang-$s"
        echo "$out"
    done
done
echo 'ATTACK kem-40-10 all sets CONFIRMED: one failed DRBG seed allocation in yy_encrypt makes kem_enc return 0 under all-zero coins; msg is recovered from ct alone and ss from pk and ct, in all six trees'
exit 0
