#!/bin/sh
# kem-34 (constant rejection key): the Cortex-M4 kem_dec hashes the received
# ciphertext into ss and then overwrites ss with H(z) (KEM_lwekem128.c:127-128,
# KEM_lwekem256.c and KEM_lwekem512.c:126-127, api.c:99-100), so every rejected
# ciphertext decapsulates to the same key instead of the H(c, z) of
# Algorithm 15, step 5 (physical p. 10).
#
# 1. Source: the two hash_h calls and the cmov in the three Cortex-M4 trees,
#    and the reference tree's hash of ct || z.
# 2. Each Cortex-M4 tree, its reference tree and a Cortex-M4 copy with the
#    reference derivation are built on x86 with the same driver. It makes one
#    key pair, checks 50 honest round trips, and decapsulates six different
#    invalid ciphertexts. Cortex-M4 must return one key, equal to H(z), for all
#    six; the reference tree and the patched copy must return six distinct
#    keys, each equal to H(c || z).
# The Cortex-M4 indcpa.c calls montgomery_reduce and barrett_reduce without a
# prototype, which GCC 14 and later reject unless the error is downgraded.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-34-10
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
cc=${CC:-gcc}
command -v "$cc" >/dev/null 2>&1 || { echo "SKIP $id: $cc unavailable"; exit 77; }
impl=$(pwd)/kem-34/Implementations
[ -d "$impl/Additional_Implementations/Cortex_M4" ] || bad 'Cortex-M4 tree not found'
drv=$here/reproduce_reject_key_constant.c

chk() { sed -n "$2p" "$1" | grep -qF -- "$3" || bad "source line $1:$2 changed"; }
for L in 128 256 512; do
    m=$impl/Additional_Implementations/Cortex_M4/lwekem$L/crypto_kem/Rudraksh2/Rudraksh2
    r=$impl/Reference_Implementation/lwekem$L
    if [ $L = 128 ]; then a=127; c=131; else a=126; c=130; fi
    b=$((a + 1))
    chk "$m/KEM_lwekem$L.c" $a 'hash_h(ss, ct, KEM_CIPHERTEXTBYTES);'
    chk "$m/KEM_lwekem$L.c" $b 'hash_h(ss, sk+KEM_SECRETKEYBYTES-KEM_SYMBYTES, KEM_SYMBYTES);'
    chk "$m/KEM_lwekem$L.c" $((a + 3)) 'cmov (ss, kr, KEM_SYMBYTES, (uint8_t) (1-fail));'
    chk "$m/api.c" 99 'hash_h(ss, ct, KEM_CIPHERTEXTBYTES);'
    chk "$m/api.c" 100 'hash_h(ss, sk+KEM_SECRETKEYBYTES-KEM_SYMBYTES, KEM_SYMBYTES);'
    chk "$m/symmetric.h" 13 'pseudoXOF (KEM_SSBYTES * 8, IN, INBYTES * 8, OUT)'
    chk "$r/KEM_lwekem$L.c" $c 'hash_h (kr + KEM_SYMBYTES, ct1, (KEM_CIPHERTEXTBYTES + KEM_SYMBYTES));'
    chk "$r/KEM_lwekem$L.c" $((c + 1)) 'cmov (kr, kr + KEM_SYMBYTES, KEM_SYMBYTES, fail);'
done
echo 'source: Cortex-M4 kem_dec writes H(ct) to ss, overwrites it with H(z) and keeps it on rejection (lwekem128/256/512); the reference hashes ct || z'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
build() {   # dir level output
    s=
    for f in KEM_lwekem$2.c auxfunc.c cbd.c drng.c indcpa.c minal.c ntt.c poly.c polyvec.c reduce.c verify.c; do
        s="$s $1/$f"
    done
    "$cc" -O3 -w -Wno-error=implicit-function-declaration -I"$1" -DKEMH="\"KEM_lwekem$2.h\"" \
        "$drv" $s -o "$3" 2>"$3.log"
}
want_m4='roundtrip=50/50 invalid=6 distinct=1 eqHz=6 eqHcz=0 eqK=0'
want_spec='roundtrip=50/50 invalid=6 distinct=6 eqHz=0 eqHcz=6 eqK=0'
for L in 128 256 512; do
    m=$impl/Additional_Implementations/Cortex_M4/lwekem$L/crypto_kem/Rudraksh2/Rudraksh2
    if [ $L = 128 ]; then a=127; else a=126; fi
    p=$scratch/p$L; mkdir -p "$p" && cp "$m"/*.c "$m"/*.h "$p"/ || exit 2
    sed "${a}s|.*| { uint8_t ct1[KEM_CIPHERTEXTBYTES + KEM_SYMBYTES]; memcpy(ct1, ct, KEM_CIPHERTEXTBYTES); memcpy(ct1 + KEM_CIPHERTEXTBYTES, sk + KEM_SECRETKEYBYTES - KEM_SYMBYTES, KEM_SYMBYTES); hash_h(ss, ct1, (KEM_CIPHERTEXTBYTES + KEM_SYMBYTES)); }|; $((a + 1))d" \
        "$m/KEM_lwekem$L.c" >"$p/KEM_lwekem$L.c" || exit 2
    build "$m" $L "$scratch/m4" & build "$impl/Reference_Implementation/lwekem$L" $L "$scratch/ref" &
    build "$p" $L "$scratch/fix" & wait
    for b in m4 ref fix; do [ -x "$scratch/$b" ] || { cat "$scratch/$b.log"; bad "lwekem$L build failed ($b)"; }; done
    o_m4=$("$scratch/m4" 50) || bad "lwekem$L Cortex-M4 run failed"
    o_ref=$("$scratch/ref" 50) || bad "lwekem$L reference run failed"
    o_fix=$("$scratch/fix" 50) || bad "lwekem$L patched run failed"
    echo "lwekem$L Cortex-M4:      $o_m4"
    echo "lwekem$L reference:      $o_ref"
    echo "lwekem$L patched copy:   $o_fix"
    case "$o_ref" in "$want_spec"*) ;; *) bad "lwekem$L reference control differs" ;; esac
    case "$o_fix" in "$want_spec"*) ;; *) bad "lwekem$L patched control differs" ;; esac
    case "$o_m4" in "$want_m4"*) ;; *) bad "lwekem$L Cortex-M4 rejection keys are not all H(z)" ;; esac
    echo "ATTACK $id lwekem$L CONFIRMED: six different invalid ciphertexts all decapsulate to H(z) = ${o_m4##*Hz=}..; reference and patched copy give six distinct H(c || z)"
done
exit 0
