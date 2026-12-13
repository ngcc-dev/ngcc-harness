#!/bin/sh
# kem-41-11: the KEM wrappers of the Cortex-M4 package (m4/ and ref/), the
# Cortex-M3 and ARMv8 trees and the FPGA software never compare pk_len_bytes,
# sk_len_bytes or ct_len_bytes, and read each input at its fixed size; the
# reference, x86AVX2 and ARMv7 wrappers return an error first.
# Checks all 24 wrappers by source, then builds the package's portable ref/
# copies (with the package's common/auxfunc.c and drng.c) and the FPGA
# software for ZEN-128/256/512 on the host with AddressSanitizer (the m4/,
# Cortex-M3 and ARMv8 builds need ARM assembly and are covered by source).
# A full-length round trip must be clean; a public key, secret key or
# ciphertext one byte short, in a heap buffer of exactly the declared length,
# must be read past its end. ASan names wide memcpy reads that cross the end
# "unknown-crash"; both names count. About 15 seconds; never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-41-11
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
O=kem-41/Implementations/Optimized_Implementation
M="$O/ARM CortexM-4"
for s in 128 256 512; do
    for f in "$M/ZEN_$s/crypto_kem/ZEN-$s/m4/KEM_AlgorithmInstance.c" "$M/ZEN_$s/crypto_kem/ZEN-$s/ref/KEM_AlgorithmInstance.c" \
             "$O/ARM CortexM-3/ZEN_$s/KEM_AlgorithmInstance.c" "$O/ARMv8/ZEN_$s/KEM_AlgorithmInstance.c" \
             "$O/FPGA/ZEN_$s/software/ZEN_swift_$s/KEM_AlgorithmInstance.c"; do
        grep -Fq 'pke_dec(sk, ct, buf);' "$f" && grep -Eq 'memcpy\(zc, ?sk ?\+' "$f" &&
            ! grep -Eq '_len_bytes *(!=|==) *(kem_get|ZEN)' "$f" || bad "$f differs from the archive"
    done
    for f in kem-41/Implementations/Reference_Implementation/ZEN_$s "$O/x86AVX2/ZEN_$s" "$O/ARMv7/ZEN_$s"; do
        grep -Fq 'pk_len_bytes != kem_get_pk_len_bytes()' "$f/KEM_AlgorithmInstance.c" &&
            grep -Fq 'ct_len_bytes != kem_get_ct_len_bytes()' "$f/KEM_AlgorithmInstance.c" || bad "$f lost its length checks"
    done
done
echo 'source: 15 wrappers (Cortex-M4 m4/ and ref/, Cortex-M3, ARMv8, FPGA software) compare no declared length; the 9 reference, x86AVX2 and ARMv7 wrappers do'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
cf='-std=c99 -O1 -g -w -fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer -I.'
for s in 128 256 512; do
    (cd "$M/ZEN_$s/crypto_kem/ZEN-$s/ref" && gcc $cf -I../../../common -o "$scratch/m4ref$s" "$here/reproduce_short_inputs.c" \
        sample.c ntt.c poly.c symmetric.c pke.c KEM_AlgorithmInstance.c ../../../common/auxfunc.c ../../../common/drng.c) \
        2>"$scratch/ccm$s" & a=$!
    (cd "$O/FPGA/ZEN_$s/software/ZEN_swift_$s" && gcc $cf -o "$scratch/fpga$s" "$here/reproduce_short_inputs.c" \
        auxfunc.c drng.c sample.c ntt.c poly.c symmetric.c pke.c KEM_AlgorithmInstance.c) 2>"$scratch/ccf$s" & b=$!
    wait $a || { cat "$scratch/ccm$s"; bad "Cortex-M4 ref ZEN-$s build failed"; }
    wait $b || { cat "$scratch/ccf$s"; bad "FPGA software ZEN-$s build failed"; }
done
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0; export ASAN_OPTIONS
for t in m4ref fpga; do for s in 128 256 512; do
    x=$scratch/$t$s; case $t in m4ref) name="Cortex-M4 ref ZEN-$s" ;; *) name="FPGA software ZEN-$s" ;; esac
    "$x" full >"$scratch/full" 2>&1
    grep -q '^full: .* enc=0 dec=0 agree=1$' "$scratch/full" && ! grep -q 'ERROR: AddressSanitizer' "$scratch/full" ||
        { cat "$scratch/full"; bad "$name full-length control failed"; }
    line=$(grep '^full: ' "$scratch/full")
    res=''
    for m in pk sk ct; do
        n=$(echo "$line" | sed -n "s/.* $(echo $m | tr a-z A-Z)=\([0-9]*\) .*/\1/p")
        fn=kem_dec; [ $m = pk ] && fn=kem_enc
        "$x" $m >"$scratch/$m" 2>&1
        grep -Eq 'ERROR: AddressSanitizer: (heap-buffer-overflow|unknown-crash)' "$scratch/$m" &&
            grep -q "located 0 bytes after $((n - 1))-byte region" "$scratch/$m" && grep -q "in $fn " "$scratch/$m" &&
            grep -q "^$m: .* enc=0 dec=0 " "$scratch/$m" ||
            { cat "$scratch/$m"; bad "$name: $m one byte short not read past its end"; }
        res="$res $m $((n - 1))/$n read past its end in $fn;"
    done
    echo "$name: full-length round trip clean;$res calls return 0"
done; done
echo "ATTACK $id all-three-sets CONFIRMED: a public key, secret key or ciphertext one byte short, in a heap buffer of the declared length, is read past its end by the Cortex-M4 ref and FPGA-software kem_enc/kem_dec"
exit 0
