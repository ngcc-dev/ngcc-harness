#!/bin/sh
# kem-26 (rejection status): NSS-HQC specifies implicit rejection (Algorithm 6
# returns only K' = CTSelect(b_ok, K_acc, K_rej); sigma exists so that
# rejections cannot be told from valid decapsulations). nss_hqc_dec selects
# the key in constant time and then executes
# "return ok ? NSS_OK : NSS_ERR_DECAP;" (-1), which kem_dec returns unchanged.
#
# Checks the cited lines in all eight trees, builds the four reference sets
# with the submitted flags (-std=c99 -O2) and decapsulates an honest
# ciphertext, a second honest ciphertext (control) and the first with one bit
# flipped at three positions. NGCC_LONG=1 also runs the four optimized trees
# (whose nss_hqc_core.c is byte-identical). About 15 seconds (30 with NGCC_LONG=1).
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-26-11
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
drv=$here/reproduce_rejection_status.c
[ -f "$drv" ] || bad "driver $drv missing"
R="kem-26/Implementations and Test_Vectors/Implementations"
n=0
for D in "$R"/*_Implementation/HQC-*; do
    grep -Fq 'ct_select(ss, accept, reject, NSS_HQC_SS_BYTES, ok);' "$D/nss_hqc_core.c" &&
        grep -Fq 'return ok ? NSS_OK : NSS_ERR_DECAP;' "$D/nss_hqc_core.c" &&
        grep -Fq '#define NSS_ERR_DECAP -1' "$D/nss_hqc_core.c" &&
        grep -Fq 'return nss_hqc_dec(sk, sk_len_bytes, ct, ct_len_bytes, ss, ss_len_bytes);' "$D/KEM_AlgorithmInstance.c" ||
        bad "$D differs from the archive"
    n=$((n + 1))
done
[ "$n" = 8 ] || bad "expected 8 trees, found $n"
echo 'source: nss_hqc_dec returns NSS_ERR_DECAP (-1) after ct_select of the rejection key; kem_dec returns it (8 trees)'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
trees="Reference"
[ "${NGCC_LONG:-0}" = 1 ] && trees="Reference Optimized"
status=0
for T in $trees; do
    for L in 128 256 384 512; do
        D="$R/${T}_Implementation/HQC-$L"
        gcc -std=c99 -O2 -w -I"$D" "$drv" "$D/KEM_AlgorithmInstance.c" "$D/nss_hqc_core.c" "$D/code_layer.c" \
            "$D/auxfunc.c" "$D/drng.c" -o "$scratch/$T$L" >"$scratch/cc$T$L" 2>&1 &
        case $L in 256|512) wait ;; esac
    done
    for L in 128 256 384 512; do
        set="NSS-HQC-$L ($T)"
        [ -x "$scratch/$T$L" ] || { cat "$scratch/cc$T$L"; bad "$set build failed"; }
        out=$("$scratch/$T$L") || { echo "$out"; bad "$set run failed"; }
        echo "$out" | sed "s/^/$set: /"
        ok=1
        for lab in honest control; do
            echo "$out" | grep -Fq "$lab: kem_dec=0,0 key_written=1 equals_encapsulated=1 repeat_same=1" ||
                { echo "NOT CONFIRMED $ID $set: $lab ciphertext result differs"; ok=0; }
        done
        nf=$(echo "$out" | grep -c 'flipped@[0-9]*: kem_dec=-1,-1 key_written=1 equals_encapsulated=0 repeat_same=1')
        [ "$nf" = 3 ] || { echo "NOT CONFIRMED $ID $set: $nf of 3 flipped ciphertexts returned -1 with a rejection key"; ok=0; }
        if [ "$ok" = 1 ]; then
            echo "ATTACK $ID $set CONFIRMED: one-bit-flipped ciphertexts get a deterministic rejection key and kem_dec returns -1; honest ciphertexts return 0"
        else status=1; fi
    done
done
exit "$status"
