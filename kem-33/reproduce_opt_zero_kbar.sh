#!/bin/sh
# kem-33-8 (decapsulation): at optimized QUBE-384 and -512 a failed pseudohash
# allocation while decapsulating an invalid ciphertext makes crypto_kem_dec
# return 0 with an all-zero 64-byte rejection key. Builds qube-3/4/5 with the
# CMake flags and malloc wrapped to fail exactly one allocation of the size the
# rejection-key pseudohash requests. qube-3, whose rejection key uses
# sm3hash(256, ...), makes no such allocation and is the control set.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-33-8
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }

command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: optimized tree is x86-64/AVX2 only"; exit 77 ;; esac
grep -q '\bavx2\b' /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: AVX2 unavailable"; exit 77; }

opt=kem-33/Implementations/Optimized_Implementation
x=$opt/src/x86
grep -Fq 'uint8_t K_bar[SHARED_SECRET_BYTES] = {0};' "$opt/src/common/kem.c" &&
    grep -Fq 'else pseudohash(SHARED_SECRET_BYTES*8,Randomness,8*(PARAM_SECURITY_BYTES+32+CRYPTO_CIPHERTEXTBYTES),K_bar);' \
        "$opt/src/common/kem.c" &&
    grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$opt/lib/api_pkc/auxfunc.c" ||
    bad 'kem.c or auxfunc.c differs from the archive'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
for p in 3 4 5; do
    P=$x/qube-$p
    gcc -O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -mavx -mbmi -mpclmul \
        -Wno-incompatible-pointer-types -D_GNU_SOURCE -w -Wl,--wrap=malloc \
        -I"$P" -I"$opt/src/common" -I"$x" -I"$opt/lib/fips202" -I"$opt/lib/api_pkc" \
        -I"$opt/lib/bitpolymul_x86" -I"$opt/benchmark" \
        "$here/reproduce_opt_zero_kbar.c" "$opt"/src/common/*.c "$x"/*.c "$opt"/lib/api_pkc/*.c \
        "$opt"/lib/bitpolymul_x86/*.c "$opt/lib/fips202/fips202.c" "$P"/*.c -o "$scratch/kb-$p" ||
        bad "qube-$p failed to build"
    out=$("$scratch/kb-$p" 2>/dev/null) || bad "qube-$p run failed"
    echo "qube-$p: $out"
    case "$out" in *'honest_faulted: rc=0 failed='[01]' agrees=1 invalid_control: rc=0 zero=0 '*) ;;
        *) bad "qube-$p controls differ" ;; esac
    case "$p:$out" in
        [45]:*'invalid_faulted: rc=0 failed=1 zero=1'*)
            echo "ATTACK $id qube-$p CONFIRMED: one failed allocation gives rc=0 and an all-zero 64-byte key for an invalid ciphertext" ;;
        3:*'invalid_faulted: rc=0 failed=0 zero=0'*) ;;
        *) bad "qube-$p faulted decapsulation differs" ;;
    esac
done
exit 0
