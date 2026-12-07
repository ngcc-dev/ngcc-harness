#!/bin/sh
# kem-19: when the allocation in Lore's lazy BCH initialisation fails, kem_enc returns success
# with a ciphertext that its recipient decapsulates to a different key (Lore-256, -384, -512).
# Builds the reference Lore-SM3 trees with the Makefile flags; the first calloc inside
# init_bch is made to fail through -Wl,--wrap; a control run injects nothing.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-19-4
drv=$here/reproduce_bch_init_failure.c
B="kem-19/Implementations and Test_Vectors/Implementations/Reference_Implementation/Lore-SM3"
[ -f "$drv" ] || { echo "NOT CONFIRMED $id: missing $drv"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc not found"; exit 77; }

fail=0
need() { grep -qF "$2" "$1" || { echo "NOT CONFIRMED $id: source changed: $1: $2"; fail=1; }; }
I="kem-19/Implementations and Test_Vectors/Implementations"
for T in Reference_Implementation/Lore-SM3 Reference_Implementation/Lore-SHAKE \
         Optimized_Implementation/AVX/Lore-SM3-AVX Optimized_Implementation/AVX/Lore-SHAKE-AVX \
         Optimized_Implementation/NEON/Lore-SM3-NEON Optimized_Implementation/NEON/Lore-SHAKE-NEON; do
for L in 2 3 4; do
    d=$I/$T/Lore-L$L
    need "$d/poly.c" 'lore_bch_ctx = init_bch(LORE_BCH_M, LORE_BCH_T, 0);'
    need "$d/poly.c" 'encode_bch(lore_bch_ctx, msg, LORE_MSG_BYTES, ecc);'
    need "$d/bch_codec.c" 'bch = (struct bch_control *)calloc(1, sizeof(*bch));'
    need "$d/bch_codec.c" 'if (ecc != NULL && bch != NULL) {'
done
done
[ $fail -eq 0 ] || exit 1

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM
SRC="kem.c pke.c indcpa.c polyvec.c poly.c ntt.c sampler.c reduce.c symmetric-sm3.c sm3_xof.c sm3.c toomcook.c
     verify.c bch_codec.c randombytes.c auxfunc.c KEM_AlgorithmInstance.c drng.c"
for L in 2 3 4; do
    case $L in 2) set=Lore-256 ;; 3) set=Lore-384 ;; 4) set=Lore-512 ;; esac
    # Makefile CFLAGS_BASE plus the API_PKC KAT defines (CFLAGS_KAT_$L)
    (cd "$B/Lore-L$L" && gcc -O3 -Wall -Wextra -Wpedantic -fomit-frame-pointer -I. -DLORE_LEVEL=$L \
        -DLORE_USE_API_PKC_DRNG -o "$tmp/w$L" "$drv" $SRC -Wl,--wrap=calloc -Wl,--wrap=init_bch) >"$tmp/log" 2>&1 ||
        { cat "$tmp/log"; echo "NOT CONFIRMED $id: $set build failed"; fail=1; continue; }
    c=$("$tmp/w$L" 0 5)
    r=$("$tmp/w$L" 1 5)
    echo "$set control: $c | failed init_bch allocation: $r"
    case "$c" in "enc_rc0=5 recipient_wrong=0 warm_recipient_wrong=0 trials=5") ;; *) echo "NOT CONFIRMED $id: $set control failed"; fail=1; continue ;; esac
    case "$r" in
        "enc_rc0=5 recipient_wrong=5 warm_recipient_wrong=5 trials=5")
            echo "ATTACK $id $set CONFIRMED: kem_enc returned 0 in 5 of 5 runs with a failed init_bch allocation, and the recipient's kem_dec gave a different key each time; control 0 of 5" ;;
        *) echo "NOT CONFIRMED $id: $set: $r"; fail=1 ;;
    esac
done
[ $fail -eq 0 ] || exit 1
exit 0
