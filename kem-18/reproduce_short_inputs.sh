#!/bin/sh
# kem-18 (short inputs): LoongKEM's kem_enc and kem_dec discard the declared
# public-key, secret-key and ciphertext lengths and read their inputs at
# compile-time sizes, so short buffers are read out of bounds.
#
# Checks the wrappers in all twelve trees, then builds each with
# AddressSanitizer. An honest ciphertext copied into a heap buffer of exactly
# 16 bytes, or one byte short, must give a heap-buffer-overflow under kem_dec;
# an honest public key one byte short must give one under kem_enc, and an
# honest secret key one byte short one under kem_dec. Controls: full-length
# inputs run cleanly and decapsulate to the encapsulated key. In the
# additional trees, poly.c is built uninstrumented with the makefile's flags,
# so that the separate one-byte public-key read of Loong384 and Loong512 does
# not stop the controls; the over-reads are then caught in the instrumented
# wrapper and hash code.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-18-9
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

impl=kem-18/Implementations
[ -d "$impl" ] || bad "implementation tree not found"
driver="$here/reproduce_short_inputs.c"
[ -f "$driver" ] || bad "driver $driver not found"
for t in Reference Optimized Additional; do
    for l in 128 256 384 512; do
        f="$impl/${t}_Implementation/Loong$l/KEM_Loong.c"
        grep -Fq 'sm3hash(HASH_BYTES*8, pk, PUBLICKEY_BYTES*8, buf+MSG_BYTES);' "$f" &&
            grep -Fq 'indcpa_decrypt(ct, sk, buf);' "$f" &&
            grep -Fq 'salt_ct[i] = sk[i+NOISE_POLY_BYTES+PUBLICKEY_BYTES+HASH_BYTES];' "$f" &&
            grep -Fq 'fail |= ct[i] ^ salt_ct[i+SEED_BYTES];' "$f" || bad "$t Loong$l differs from the archive"
        # each length appears only in its parameter declaration inside kem_enc / kem_dec
        e=$(awk '/^int kem_enc\(/{p=1} p&&/pk_len_bytes/{n++} p&&/^}/{print n+0; exit}' "$f")
        d=$(awk '/^int kem_dec\(/{p=1} p&&/(sk|ct)_len_bytes/{n++} p&&/^}/{print n+0; exit}' "$f")
        [ "$e" = 1 ] && [ "$d" = 2 ] || bad "$t Loong$l uses a declared input length"
    done
done
echo 'source: all twelve kem_enc/kem_dec wrappers ignore pk_len_bytes, sk_len_bytes and ct_len_bytes'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
ASAN_OPTIONS=detect_leaks=0
export ASAN_OPTIONS
printf 'int main(void){return 0;}\n' >"$scratch/t.c"
gcc -fsanitize=address -o "$scratch/t" "$scratch/t.c" >/dev/null 2>&1 && "$scratch/t" ||
    { echo "SKIP $ID: AddressSanitizer unavailable"; exit 77; }

asan='-O1 -g -fsanitize=address -fno-omit-frame-pointer -w'
build() { # tree level
    d="$impl/${1}_Implementation/Loong$2"; o="$scratch/$1-$2"
    if [ "$1" = Additional ]; then
        gcc -O3 -march=native -fomit-frame-pointer -w -I"$d" -c -o "$o-poly.o" "$d/poly.c" &&
            gcc $asan -I"$d" -o "$o" "$driver" "$d/auxfunc.c" "$d/drng.c" "$o-poly.o" "$d/KEM_Loong.c"
    else
        gcc $asan -I"$d" -o "$o" "$driver" "$d/auxfunc.c" "$d/drng.c" "$d/poly.c" "$d/KEM_Loong.c"
    fi >"$o.log" 2>&1
}
for t in Reference Optimized Additional; do
    for l in 128 256 384 512; do build $t $l & done
    wait
done

overflow() { # binary mode len api
    "$1" "$2" "$3" >"$scratch/out" 2>&1 && return 1
    grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' "$scratch/out" &&
        grep -q "is located 0 bytes after $3-byte region" "$scratch/out" &&
        grep -q "in $4 .*KEM_Loong.c" "$scratch/out"
}
where() { # first stack frame of the report outside the sanitizer runtime
    grep '^ *#[0-9]' "$scratch/out" | grep -v sanitizer_common | head -n 1 | sed 's/.* in \([^ ]*\) .*\/\([^/ ]*:[0-9]*\).*/\1 \2/'
}
n=0
for t in Reference Optimized Additional; do
    for l in 128 256 384 512; do
        b="$scratch/$t-$l"
        [ -x "$b" ] || { cat "$b.log"; bad "$t Loong$l build failed"; }
        out=$("$b" ct full 2>&1) && ctl=$(echo "$out" | sed -n 's/^ct_len=\([0-9]*\) of .*/\1/p') &&
            case "$out" in *"dec=0 agrees=1") ;; *) false ;; esac || bad "$t Loong$l ciphertext control: $out"
        out=$("$b" pk full 2>&1) && pkl=$(echo "$out" | sed -n 's/^pk_len=\([0-9]*\) of .*/\1/p') &&
            case "$out" in *"enc=0") ;; *) false ;; esac || bad "$t Loong$l public-key control: $out"
        out=$("$b" sk full 2>&1) && skl=$(echo "$out" | sed -n 's/^sk_len=\([0-9]*\) of .*/\1/p') &&
            case "$out" in *"dec=0 agrees=1") ;; *) false ;; esac || bad "$t Loong$l secret-key control: $out"
        for len in 16 $((ctl - 1)); do
            overflow "$b" ct $len kem_dec ||
                { cat "$scratch/out"; bad "$t Loong$l: no overflow for a $len-byte ciphertext"; }
            [ $len = 16 ] || cw=$(where)
        done
        overflow "$b" pk $((pkl - 1)) kem_enc ||
            { cat "$scratch/out"; bad "$t Loong$l: no overflow for a $((pkl - 1))-byte public key"; }
        pw=$(where)
        overflow "$b" sk $((skl - 1)) kem_dec ||
            { cat "$scratch/out"; bad "$t Loong$l: no overflow for a $((skl - 1))-byte secret key"; }
        sw=$(where)
        echo "$t Loong$l: ct $ctl, pk $pkl and sk $skl bytes clean; 16- and $((ctl - 1))-byte ciphertexts read out of bounds (first at $cw), $((pkl - 1))-byte public key (first at $pw), $((skl - 1))-byte secret key (first at $sw)"
        n=$((n + 1))
    done
done
echo "ATTACK $ID LoongKEM CONFIRMED: in $n builds kem_enc and kem_dec ignore the declared lengths and read short public keys, secret keys and ciphertexts out of bounds; full-length controls are clean"
exit 0
