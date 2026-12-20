#!/bin/sh
# kem-33-12: the optimized kem_enc and kem_dec (Optimized_Implementation/src/
# common/kem_qube.c:53-72, shared by qube-1..8) never compare pk_len_bytes,
# sk_len_bytes or ct_len_bytes and return 0; the five reference wrappers
# return -2 first. Checks the wrappers by source, then builds optimized
# qube-1/3/4/5 (CMake flags without -flto and -mtune=native) and reference
# qube-128 with AddressSanitizer in a temporary directory. Stack
# instrumentation is off (--param asan-stack=0) so that the decoder's stack
# overruns at qube-3/4/5, a separate defect, do not stop the run; the inputs
# under test are heap buffers of exactly the declared length.
# Optimized: a full-length round trip must be clean; a public key or
# ciphertext one byte short must be read past its end with the call
# returning 0. A secret key one byte short is reported (not read here).
# Then, in 16 sessions per set, the encapsulator's PK-1-byte key sits in a
# PK-byte buffer whose last byte stands for the memory after it; the key
# owner, who supplied the short key, must recover that byte uniquely from the
# ciphertext by decrypting and re-encrypting under each of the 256 completions.
# Reference: all three short inputs must return -2 with no report.
# About 60 seconds on two jobs; never writes into the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kem-33-12
jobs=${NGCC_JOBS:-2}
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
drv=$here/reproduce_opt_short_inputs.c
[ -f "$drv" ] || bad "driver $drv missing"
O=kem-33/Implementations/Optimized_Implementation
R=kem-33/Implementations/Reference_Implementation
w=$O/src/common/kem_qube.c
grep -Fq 'crypto_kem_enc(ct, ss, pk);' "$w" && grep -Fq 'crypto_kem_dec(ss, ct, sk);' "$w" &&
    ! grep -Eq '_len_bytes *(!=|==)' "$w" || bad "$w differs from the archive"
for s in 1 3 4 5 6 7 8; do [ -d "$O/src/x86/qube-$s" ] || bad "$O/src/x86/qube-$s missing"; done
for s in 128 192 256 384 512; do
    f=$R/qube-$s/src/common/kem_qube.c
    grep -Fq 'pk_len_bytes != kem_get_pk_len_bytes()' "$f" &&
        grep -Fq 'ct_len_bytes != kem_get_ct_len_bytes()' "$f" || bad "$f lost its length checks"
done
echo "source: the optimized wrapper (one file for qube-1..8) compares no declared length; the five reference wrappers do"
case "$(uname -m)" in x86_64|amd64) ;; *) echo "SKIP $id: optimized tree is x86-64 only"; exit 77 ;; esac
for f in avx2 bmi1 pclmulqdq; do grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP $id: CPU lacks $f"; exit 77; }; done

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo "SKIP $id: AddressSanitizer unavailable"; exit 77; }
asan='-g -fsanitize=address -fsanitize-recover=address --param asan-stack=0'
build() { # opt <n> | ref <level>
    if [ $1 = opt ]; then
        (cd "$O" && gcc -O3 -march=x86-64 -mavx2 -mavx -mbmi -mpclmul -fomit-frame-pointer -std=c99 -D_GNU_SOURCE -w \
            -Wno-error=incompatible-pointer-types -DOPT_PRNG $asan \
            -Isrc/x86/qube-$2 -Isrc/common -Isrc/x86 -Ilib/fips202 -Ilib/api_pkc -Ilib/bitpolymul_x86 -Ibenchmark \
            -o "$scratch/opt$2" "$drv" src/common/*.c src/x86/*.c src/x86/qube-$2/*.c lib/bitpolymul_x86/*.c \
            lib/fips202/fips202.c lib/api_pkc/*.c) >"$scratch/cc_opt$2" 2>&1
    else
        (cd "$R/qube-$2" && gcc -O2 -std=c99 -D_GNU_SOURCE -w $asan -Isrc/common -Isrc/ref -Ilib/api_pkc \
            -o "$scratch/ref$2" "$drv" src/common/*.c src/ref/*.c lib/api_pkc/*.c) >"$scratch/cc_ref$2" 2>&1
    fi
}
n=0
for t in "opt 1" "opt 3" "opt 4" "opt 5" "ref 128"; do
    build $t &
    n=$((n + 1)); [ $((n % jobs)) = 0 ] && wait
done
wait
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0; export ASAN_OPTIONS
for b in opt1 opt3 opt4 opt5 ref128; do
    [ -x "$scratch/$b" ] || { cat "$scratch/cc_$b"; bad "$b build failed"; }
    case $b in opt1) name="optimized QUBE-128 (qube-1)";; opt3) name="optimized QUBE-256 (qube-3)";;
               opt4) name="optimized QUBE-384 (qube-4)";; opt5) name="optimized QUBE-512 (qube-5)";;
               *) name="reference QUBE-128 (control)";; esac
    "$scratch/$b" full >"$scratch/full" 2>&1
    grep -q '^full: .* enc=0 dec=0 agree=1$' "$scratch/full" && ! grep -q 'ERROR: AddressSanitizer' "$scratch/full" ||
        { cat "$scratch/full"; bad "$name full-length control failed"; }
    line=$(grep '^full: ' "$scratch/full")
    res=''
    for m in pk ct sk; do
        nb=$(echo "$line" | sed -n "s/.* $(echo $m | tr a-z A-Z)=\([0-9]*\) .*/\1/p")
        fn=kem_dec; rc=dec; [ $m = pk ] && { fn=kem_enc; rc=enc; }
        "$scratch/$b" $m >"$scratch/$m" 2>&1
        if [ $b = ref128 ]; then
            grep -q "^$m: .* $rc=-2 " "$scratch/$m" && ! grep -q 'ERROR: AddressSanitizer' "$scratch/$m" ||
                { cat "$scratch/$m"; bad "$name: short $m not rejected"; }
            res="$res $m $((nb - 1))/$nb returns -2;"
        elif [ $m = sk ]; then
            grep -q "^$m: .* $rc=0 " "$scratch/$m" || { cat "$scratch/$m"; bad "$name: short sk run failed"; }
            if grep -q "located 0 bytes after $((nb - 1))-byte region" "$scratch/$m"; then
                res="$res sk $((nb - 1))/$nb read past its end;"
            else
                res="$res sk $((nb - 1))/$nb accepted with $rc=0, no read past its end;"
            fi
        else
            grep -Eq 'ERROR: AddressSanitizer: (heap-buffer-overflow|unknown-crash)' "$scratch/$m" &&
                grep -q "located 0 bytes after $((nb - 1))-byte region" "$scratch/$m" && grep -q "in $fn " "$scratch/$m" &&
                grep -q "^$m: .* $rc=0 " "$scratch/$m" ||
                { cat "$scratch/$m"; bad "$name: $m one byte short not read past its end"; }
            at=$(grep -m1 -A3 'READ of size' "$scratch/$m" | sed -n 's/.* in \([a-z_]*\) .*\/\([a-z_0-9]*\.c:[0-9]*\).*/\1 \2/p' | head -1)
            res="$res $m $((nb - 1))/$nb read past its end ($at), $rc=0;"
        fi
    done
    echo "$name: full-length round trip clean;$res"
done
n=0
for b in opt1 opt3 opt4 opt5; do
    "$scratch/$b" pkoob >"$scratch/oob_$b" 2>&1 &
    n=$((n + 1)); [ $((n % jobs)) = 0 ] && wait
done
wait
for b in opt1 opt3 opt4 opt5; do
    grep -q '^pkoob: .* sessions=16 hidden_byte_matched=16 unique=16$' "$scratch/oob_$b" &&
        ! grep -q 'ERROR: AddressSanitizer' "$scratch/oob_$b" || { cat "$scratch/oob_$b"; bad "$b: byte after the short public key not recovered"; }
    echo "optimized qube-${b#opt}: the key owner recovered the byte after the encapsulator's buffer uniquely in 16 of 16 sessions (256 re-encryptions each)"
done
echo "ATTACK $id optimized QUBE-128/256/384/512 CONFIRMED: kem_enc with a public key and kem_dec with a ciphertext one byte short, in heap buffers of the declared length, read past their end and return 0, and the supplier of the short public key learns the byte after the encapsulator's buffer from the ciphertext; the reference wrapper returns -2"
exit 0
