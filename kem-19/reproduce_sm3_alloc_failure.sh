#!/bin/sh
# kem-19 (Lore, SM3 backend): ignored allocation failures in the SM3 symmetric layer.
#   kem-19-8: Lore's own 33-byte malloc in tagged_xof fails in key generation; sm3_xof256 zeroes
#     seedA and the noise seed and kem_keygen returns 0 with one fixed key pair per level.
#   kem-19-9: sm3_kdf discards the status of the contest pseudoXOF; a failed allocation leaves
#     the encapsulated key unwritten or returns a stale-stack rejection key, with return code 0.
# Builds the four reference Lore-SM3 trees with the candidate Makefile flags and the API_PKC DRNG,
# with malloc wrapped (-Wl,--wrap); no candidate file is changed.
# Usage: sh kem-19/reproduce_sm3_alloc_failure.sh [xof|kdf|all]   (default all; about 20 s)
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
mode=${1:-all}
drv=$here/reproduce_sm3_alloc_failure.c
I="kem-19/Implementations and Test_Vectors/Implementations"
[ -f "$drv" ] || { echo "NOT CONFIRMED kem-19-8: missing $drv"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP kem-19-8: gcc not found"; exit 77; }

fail=0
need() { grep -qF -- "$2" "$1" || { echo "NOT CONFIRMED kem-19-8: source changed: $1: $2"; fail=1; }; }
for T in Reference_Implementation/Lore-SM3 Optimized_Implementation/AVX/Lore-SM3-AVX \
         Optimized_Implementation/NEON/Lore-SM3-NEON; do
for L in 1 2 3 4; do
    d=$I/$T/Lore-L$L
    need "$d/sm3_xof.c" 'uint8_t *buf = (uint8_t *)malloc(tagged_len);'
    need "$d/sm3_xof.c" 'if (tagged_xof(out, outlen, LORE_MODE_SM3_XOF256, in, inlen) != 0) {'
    need "$d/sm3.c" '(void)pseudoXOF((unsigned long long)outlen * 8ULL,'
    need "$d/indcpa.c" 'sm3_xof256(buf, 2 * LORE_SYMBYTES, coins, LORE_SYMBYTES);'
    need "$d/kem.c" 'sm3_kdf(ss, LORE_SYMBYTES, kdf_buf, 2 * LORE_SYMBYTES);'
    need "$d/kem.c" 'sm3_kdf(ss_invalid, LORE_SYMBYTES, fail_kdf, 2 * LORE_SYMBYTES);'
done
done
[ $fail -eq 0 ] || exit 1

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
SRC="kem.c pke.c indcpa.c polyvec.c poly.c ntt.c sampler.c reduce.c symmetric-sm3.c sm3_xof.c sm3.c toomcook.c
     verify.c bch_codec.c randombytes.c auxfunc.c KEM_AlgorithmInstance.c drng.c"
for L in 1 2 3 4; do
    case $L in 1) set=Lore-128 ;; 2) set=Lore-256 ;; 3) set=Lore-384 ;; 4) set=Lore-512 ;; esac
    # candidate Makefile CFLAGS_BASE plus the API_PKC KAT defines (CFLAGS_KAT_$L)
    (cd "$I/Reference_Implementation/Lore-SM3/Lore-L$L" && gcc -O3 -fomit-frame-pointer -w -I. -DLORE_LEVEL=$L \
        -DLORE_USE_API_PKC_DRNG -o "$tmp/w$L" "$drv" $SRC -Wl,--wrap=malloc,--wrap=pseudoXOF) >"$tmp/log" 2>&1 ||
        { cat "$tmp/log"; echo "NOT CONFIRMED kem-19-8: $set build failed"; fail=1; continue; }
    if [ "$mode" = xof ] || [ "$mode" = all ]; then
        if out=$("$tmp/w$L" xof 2>/dev/null); then
            echo "$set: $out"
            echo "ATTACK kem-19-8 $set CONFIRMED: with Lore's 33-byte tagged_xof buffer failing, kem_keygen returned 0 with the same key pair for every DRBG seed (seedA = 0), and a third party's own faulted key generation decapsulated an honest sender's key in 5 of 5 sessions; control 0 of 5"
        else
            echo "$set: $out"; echo "NOT CONFIRMED kem-19-8: $set"; fail=1
        fi
    fi
    if [ "$mode" = kdf ] || [ "$mode" = all ]; then
        if out=$("$tmp/w$L" kdf 2>/dev/null); then
            echo "$out" | sed "s/^/$set: /"
            echo "ATTACK kem-19-9 $set CONFIRMED: with the pseudoXOF allocation in one sm3_kdf call failing, kem_enc returned 0 with ss unwritten and kem_dec returned 0 with a rejection key that is not KDF(z || H(c)) and with a wrong key for the honest ciphertext"
        else
            echo "$out" | sed "s/^/$set: /"; echo "NOT CONFIRMED kem-19-9: $set"; fail=1
        fi
    fi
done
[ $fail -eq 0 ] || exit 1
exit 0
