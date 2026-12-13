#!/bin/sh
# kem-03 (rejection status): BAG-Loong specifies implicit rejection
# (Algorithm 2 Decap returns K(xi, ct') when ct' != ct). loong_kem_decapsulate
# selects xi in constant time and derives the rejection key, then sets
# "status = LOONG_ERR_CRYPTO_REJECT;" (-1), which kem_dec returns unchanged, so
# the return code tells a caller whether a ciphertext passed the check.
#
# Checks the cited lines in all four trees, builds BAG-Loong-128/256/384/512
# with the submitted flags (-std=c99 -O2; official auxfunc.c/drng.c) and
# decapsulates an honest ciphertext, a second honest ciphertext (control) and
# the first with one bit flipped at three positions. About 10 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-03-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
drv=$here/reproduce_rejection_status.c
[ -f "$drv" ] || bad "driver $drv missing"
R=kem-03/Implementations/Reference_Implementation
for L in 128 256 384 512; do
    S="$R/Loong-Block-ms-$L/src"
    grep -Fq 'if (status == LOONG_SUCCESS && !valid) {' "$S/loong_kem.c" &&
        grep -Fq 'status = LOONG_ERR_CRYPTO_REJECT;' "$S/loong_kem.c" &&
        grep -Fq 'loong_ct_select(selected_secret, g, sk_view.xi, LOONG_KEM_G_SECRET_BYTES,' "$S/loong_kem.c" &&
        grep -Fq '#define LOONG_ERR_CRYPTO_REJECT -1' "$S/loong_status.h" &&
        grep -Fq 'return loong_kem_decapsulate(sk, sk_len_bytes, ct, ct_len_bytes, ss,' "$S/KEM_AlgorithmInstance.c" ||
        bad "$S differs from the archive"
done
echo 'source: loong_kem_decapsulate sets LOONG_ERR_CRYPTO_REJECT (-1) after selecting xi; kem_dec returns it (4 trees)'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
m() { case $1 in 128) echo 47 ;; 256) echo 67 ;; 384) echo 83 ;; 512) echo 97 ;; esac; }
for L in 128 256 384 512; do
    D="$R/Loong-Block-ms-$L"; B="$D/lib/rbc-$(m $L)"
    gcc -std=c99 -O2 -w -I"$D/src" -I"$D/lib/api_pkc" -I"$B" "$drv" "$D"/src/*.c "$B/rbc_elt.c" "$B/rbc_vec.c" \
        "$D/lib/api_pkc/auxfunc.c" "$D/lib/api_pkc/drng.c" -o "$scratch/t$L" >"$scratch/cc$L" 2>&1 &
    case $L in 256|512) wait ;; esac
done
status=0
for L in 128 256 384 512; do
    [ -x "$scratch/t$L" ] || { cat "$scratch/cc$L"; bad "BAG-Loong-$L build failed"; }
    out=$("$scratch/t$L") || { echo "$out"; bad "BAG-Loong-$L run failed"; }
    echo "$out" | sed "s/^/BAG-Loong-$L: /"
    ok=1
    for lab in honest control; do
        echo "$out" | grep -Fq "$lab: kem_dec=0,0 key_written=1 equals_encapsulated=1 repeat_same=1" ||
            { echo "NOT CONFIRMED $ID BAG-Loong-$L: $lab ciphertext result differs"; ok=0; }
    done
    nf=$(echo "$out" | grep -c 'flipped@[0-9]*: kem_dec=-1,-1 key_written=1 equals_encapsulated=0 repeat_same=1')
    [ "$nf" = 3 ] || { echo "NOT CONFIRMED $ID BAG-Loong-$L: $nf of 3 flipped ciphertexts returned -1 with a rejection key"; ok=0; }
    if [ "$ok" = 1 ]; then
        echo "ATTACK $ID BAG-Loong-$L CONFIRMED: one-bit-flipped ciphertexts get a deterministic rejection key and kem_dec returns -1; honest ciphertexts return 0"
    else status=1; fi
done
exit "$status"
