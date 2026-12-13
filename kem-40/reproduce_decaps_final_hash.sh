#!/bin/sh
# kem-40: YuanYang's decapsulation ignores a failure of its final in-place hash (kem.c:272). On that
# path ss is the selection of kem.c:265-269: the per-key rejection secret K' for an invalid ciphertext
# and the unhashed pre-key for a valid one; kem_dec returns 0. Checks the call in all six trees, then
# builds every reference and optimized instance with malloc wrapped so that exactly one allocation of
# the size that hash requests fails. Controls: unfaulted honest and invalid decapsulations; after the
# faulted call, the rejection key of another invalid ciphertext equals H(returned || ct || 43).
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-40-6
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id (decapsulation): $1"; exit 1; }
ulimit -s unlimited 2>/dev/null || ulimit -s "$(ulimit -H -s)" 2>/dev/null
for tree in Reference Optimized; do for s in 512 1024 2048; do
    d=kem-40/Implementations/${tree}_Implementation/yuanyang-$s
    grep -Fq '		tmphash[i]=ok*Kbar+(1-ok)*Kp;' "$d/kem.c" &&
    grep -Fq '	pseudohash(512,tmphash,YY_SEC+(ct_len_bytes)*8+8,tmphash);' "$d/kem.c" &&
    grep -Fq '	memcpy(ss,tmphash,YY_SEC/8);' "$d/kem.c" || bad "$tree yuanyang-$s differs from the archive"
done; done
echo 'source: all six trees discard the status of the final hash in yy_decapsulate_API'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for tree in Reference Optimized; do for s in 512 1024 2048; do
    d=kem-40/Implementations/${tree}_Implementation/yuanyang-$s
    (cd "$d" && gcc -O2 -w -I. -Wl,--wrap=malloc -o "$scratch/t" "$here/reproduce_decaps_final_hash.c" \
        prng.c auxfunc.c drng.c ntt.c codec.c poly_inv_ntt.c KEM_AlgorithmInstance.c kem-keygen.c -lm) \
        2>"$scratch/cc" || { cat "$scratch/cc"; bad "$tree yuanyang-$s build failed"; }
    out=$("$scratch/t" 2>/dev/null) || bad "$tree yuanyang-$s run failed"
    echo "$tree yuanyang-$s: $(echo "$out" | tr '\n' ' ')"
    for want in 'control honest: rc_enc=0 rc_dec=0 agrees=1' 'control invalid: rc_dec=0 ss==K'"'"'=0' \
                'faulted invalid: failed=1 rc_dec=0 ss==K'"'"'=1' 'later invalid: rc_dec=0 rejection_key==H(returned||ct||43)=1' \
                'faulted honest: failed=1 rc_dec=0 agrees=0 ss==K'"'"'=0'; do
        printf '%s\n' "$out" | grep -Fqx "$want" || bad "$tree yuanyang-$s: missing '$want'"
    done
    echo "ATTACK $id $tree-yuanyang-$s decapsulation CONFIRMED: with the final hash's allocation failing, kem_dec returned 0 with the rejection secret K' as the key of an invalid ciphertext, and with an unhashed key the sender does not hold for a valid one"
done; done
exit 0
