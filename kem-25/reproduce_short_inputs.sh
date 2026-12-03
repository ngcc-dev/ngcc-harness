#!/bin/sh
# kem-25 (short inputs): kem_enc and kem_dec discard pk_len_bytes, sk_len_bytes
# and ct_len_bytes, so short public keys and ciphertexts are read out of bounds.
#
# Checks the two wrapper variants in all 48 trees, then builds the 12 reference
# and 12 AVX2 trees with AddressSanitizer. For each, a ciphertext one byte short
# must give a heap-buffer-overflow READ in the ciphertext parser under kem_dec,
# and a public key one byte short an out-of-bounds read under kem_enc (the hash
# of pk in kem_cca_enc). Controls: full-length inputs run cleanly and
# decapsulate to the encapsulated key. The AArch64 and NEON trees share the
# wrapper source and are covered by the source check only. In the four AVX2
# sets whose key generation uses poly_bias8_ternary (C2, C2-c, C3, C3-c),
# sample.c is built uninstrumented, because its separate stack over-read
# would stop the run in key generation first.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-25-6
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl='kem-25/Implementations'
[ -d "$impl" ] || bad 'implementation tree not found'
driver="$here/reproduce_short_inputs.c"
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ASAN_OPTIONS=detect_leaks=0
export ASAN_OPTIONS
printf 'int main(void){return 0;}\n' >"$scratch/t.c"
gcc -fsanitize=address -o "$scratch/t" "$scratch/t.c" >/dev/null 2>&1 && "$scratch/t" ||
    { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }

n=0
for w in $(find "$impl" -path '*kat_test/KEM_AlgorithmInstance.c' | sort); do
    t=$(tr -d '\r' <"$w")
    echo "$t" | grep -Fq 'return kem_cca_enc(ss,ct,pk);' || bad "$w: kem_enc body changed"
    echo "$t" | grep -Fq 'return kem_cca_dec(ss,ct,sk);' || bad "$w: kem_dec body changed"
    echo "$t" | grep -Eq '(pk|sk|ct)_len_bytes *(!=|==|<|>)' && bad "$w compares a length"
    n=$((n + 1))
done
[ $n = 48 ] || bad "expected 48 wrappers, found $n"
echo 'source: all 48 kem_enc/kem_dec wrappers pass pk, sk and ct on without using their lengths'

set -- NEV-C1-c:1 NEV-C2-c:2 NEV-C3-c:3 NEV-R1:4 NEV-R2:5 NEV-R3:6 NEV-D1:7 NEV-D2:8 NEV-D3:9 NEV-C1:10 NEV-C2:11 NEV-C3:12
avx2=0
grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo 2>/dev/null && avx2=1
src='poly.c ntt.c owpke.c verify.c pack.c cca.c cpa.c symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c kat_test/rng.c kat_test/drng.c kat_test/KEM_AlgorithmInstance.c'
asan='-O1 -g -fsanitize=address -fno-omit-frame-pointer -std=gnu99 -w'
x='-mavx2 -mpopcnt -mbmi2 -msse2 -Wno-incompatible-pointer-types'
for sp in "$@"; do
    s=${sp%:*}; p=${sp#*:}
    d="$impl/Reference_Implementation/$s"
    (cd "$d" && gcc $asan -DPARAMS=$p -DUSE_ICCS -I. -Isymmetrics -Ikat_test -o "$scratch/ref-$s" "$driver" $src sample.c) >"$scratch/ref-$s.log" 2>&1 &
    [ $avx2 = 1 ] || continue
    d="$impl/Optimized_Implementation/avx2/$s"
    case $s in
        NEV-C2*|NEV-C3*)
            (cd "$d" && gcc -O1 -g -std=gnu99 -w $x -DPARAMS=$p -DUSE_ICCS -I. -Isymmetrics -Ikat_test -c -o "$scratch/avx2-$s-sample.o" sample.c &&
                gcc $asan $x -DPARAMS=$p -DUSE_ICCS -I. -Isymmetrics -Ikat_test -o "$scratch/avx2-$s" "$driver" $src "$scratch/avx2-$s-sample.o") >"$scratch/avx2-$s.log" 2>&1 & ;;
        *)
            (cd "$d" && gcc $asan $x -DPARAMS=$p -DUSE_ICCS -I. -Isymmetrics -Ikat_test -o "$scratch/avx2-$s" "$driver" $src sample.c) >"$scratch/avx2-$s.log" 2>&1 & ;;
    esac
done
wait

overread() { # binary mode len function-pattern
    "$1" "$2" "$3" >"$scratch/out" 2>&1 && return 1
    grep -Eq 'ERROR: AddressSanitizer: (heap-buffer-overflow|unknown-crash)' "$scratch/out" &&
        grep -q "is located 0 bytes after $3-byte region" "$scratch/out" &&
        grep -Eq "in ($4) " "$scratch/out"
}
fams=ref
[ $avx2 = 1 ] && fams='ref avx2'
k=0
for f in $fams; do
    for sp in "$@"; do
        s=${sp%:*}; b="$scratch/$f-$s"
        [ -x "$b" ] || { cat "$b.log"; bad "$f $s build failed"; }
        out=$("$b" ct full 2>&1) && ctl=$(echo "$out" | sed -n 's/^ct_len=[0-9]* of \([0-9]*\)$/\1/p') &&
            case "$out" in *'dec=0 agrees=1') ;; *) false ;; esac || bad "$f $s ciphertext control: $out"
        out=$("$b" pk full 2>&1) && pkl=$(echo "$out" | sed -n 's/^pk_len=[0-9]* of \([0-9]*\)$/\1/p') &&
            case "$out" in *'enc=0') ;; *) false ;; esac || bad "$f $s public-key control: $out"
        overread "$b" ct $((ctl - 1)) 'poly_frombytes|poly_decompress|decode2|decode16|decode5' && grep -q 'kem_cca_dec' "$scratch/out" ||
            { cat "$scratch/out"; bad "$f $s: no over-read for a $((ctl - 1))-byte ciphertext"; }
        overread "$b" pk $((pkl - 1)) 'hash128|hash256|hash512|sm3_bit|sm3_bit_compress|pseudohash_512|pseudohash|pseudoXOF|__asan_memcpy' && grep -q 'kem_cca_enc' "$scratch/out" ||
            { cat "$scratch/out"; bad "$f $s: no over-read for a $((pkl - 1))-byte public key"; }
        k=$((k + 1))
    done
    echo "$f: 12 sets; full-length controls clean, ciphertexts and public keys one byte short read out of bounds"
done
[ $avx2 = 1 ] || echo 'AVX2 trees not run: CPU lacks AVX2/BMI2 (source check above still covers them)'
echo "ATTACK $id all-sets CONFIRMED: $k builds over-read a one-byte-short ciphertext in kem_dec and public key in kem_enc"
exit 0
