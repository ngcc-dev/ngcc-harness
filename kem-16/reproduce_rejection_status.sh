#!/bin/sh
# kem-16 (rejection status): HARE specifies FO with implicit rejection
# (HARE-KEM.Decaps returns K_bar on a failed re-encryption check), and the
# shared decapsulation core writes K_bar in constant time. The API_PKC kem_dec
# of all twelve trees returns crypto_kem_dec_status, which ends with
# "return compare_fail ? -1 : 0;", so the return code tells a caller whether a
# ciphertext passed the check.
#
# Checks the return statement in the shared core and the call in all twelve
# KEM_AlgorithmInstance.c files, then builds HARE-128/256/384/512 reference
# (flags -std=c99 -O2, as the CMake reference build; official api/auxfunc.c
# and api/drng.c) and decapsulates an honest ciphertext, a second honest
# ciphertext (control) and the first with one bit flipped. The flipped one
# must return -1 after writing a deterministic key that differs from the
# encapsulated one and equals the core crypto_kem_dec output (which returns 0);
# the honest ones must return 0 with the encapsulated key. About 5 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-16-4
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
drv=$here/reproduce_rejection_status.c
[ -f "$drv" ] || bad "driver $drv missing"
R="kem-16/Implementations and Test_Vectors/Implementations"
C="$R/_shared/hare_core"
grep -Fq 'return compare_fail ? -1 : 0;' "$C/common/kem.c" &&
    grep -Fq 'K_prime[i] = (K_prime[i] & result) ^ (K_bar[i] & ~result);' "$C/common/kem.c" ||
    bad "$C/common/kem.c differs from the archive"
n=0
for f in "$R"/*_Implementation/HARE-*/*/KEM_AlgorithmInstance.c; do
    sed -n '/^int kem_dec(/,/^}/p' "$f" | grep -Fq 'return crypto_kem_dec_status(ss, ct, sk);' || bad "$f differs"
    n=$((n + 1))
done
[ "$n" = 12 ] || bad "expected 12 KEM_AlgorithmInstance.c files, found $n"
echo 'source: kem_dec returns crypto_kem_dec_status (kem.c "return compare_fail ? -1 : 0;") in all 12 trees'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for L in 128 256 384 512; do
    I="$R/Reference_Implementation/HARE-$L/kr"
    gcc -std=c99 -O2 -w -DHARE_SYMMETRIC_MODE_B -DHARE_BACKEND_KR=1 -I"$I" -I"$C/common" -I"$C/ref" -Iapi \
        "$drv" "$C"/common/*.c "$C"/ref/*.c "$I/KEM_AlgorithmInstance.c" api/auxfunc.c api/drng.c \
        -o "$scratch/t$L" >"$scratch/cc$L" 2>&1 &
done
wait
status=0
for L in 128 256 384 512; do
    [ -x "$scratch/t$L" ] || { cat "$scratch/cc$L"; bad "HARE-$L build failed"; }
    out=$("$scratch/t$L") || bad "HARE-$L run failed"
    echo "$out" | sed "s/^/HARE-$L: /"
    case "$out" in *'honest: kem_dec=0,0 crypto_kem_dec=0 key_written=1 equals_encapsulated=1 repeat_same=1 core_same=1'*) ;;
        *) echo "NOT CONFIRMED $ID HARE-$L: honest control differs"; status=1; continue ;; esac
    case "$out" in *'control: kem_dec=0,0 crypto_kem_dec=0 key_written=1 equals_encapsulated=1 repeat_same=1 core_same=1'*) ;;
        *) echo "NOT CONFIRMED $ID HARE-$L: second honest control differs"; status=1; continue ;; esac
    case "$out" in *'flipped: kem_dec=-1,-1 crypto_kem_dec=0 key_written=1 equals_encapsulated=0 repeat_same=1 core_same=1'*)
        echo "ATTACK $ID HARE-$L CONFIRMED: a one-bit-flipped ciphertext gets the implicit-rejection key and kem_dec returns -1; honest ciphertexts return 0" ;;
        *) echo "NOT CONFIRMED $ID HARE-$L: flipped ciphertext result differs"; status=1 ;; esac
done
exit "$status"
