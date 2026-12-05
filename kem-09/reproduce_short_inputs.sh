#!/bin/sh
# kem-09 (short inputs): CheetahKEM's kem_enc and kem_dec discard the declared
# public-key, secret-key and ciphertext lengths and read their inputs at
# compile-time sizes, so short buffers are read out of bounds.
#
# Checks the wrappers in all twelve trees, then builds each with
# AddressSanitizer. An honest ciphertext copied into a heap buffer of exactly
# 16 bytes, or one byte short, must give a heap-buffer-overflow under kem_dec;
# an honest public key one byte short must give one under kem_enc. Controls:
# full-length inputs run cleanly and decapsulate to the encapsulated key. In
# the additional (AVX2) trees, poly.c is built uninstrumented with the
# makefile's -O3 -mavx2, so that its separate stack overrun and aligned loads
# do not stop key generation first; the over-reads are then caught in the
# instrumented wrapper and hash code.
set -u
here=$(cd "$(dirname "$0")" && pwd); cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kem-09-7
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

impl=kem-09/Implementations
[ -d "$impl" ] || bad "implementation tree not found"
driver="$here/reproduce_short_inputs.c"
[ -f "$driver" ] || bad "driver $driver not found"
for t in Reference Optimized Additional; do
    for l in 128 256 384 512; do
        f="$impl/${t}_Implementation/Cheetah$l/KEM_Cheetah.c"
        grep -Fq 'sm3hash(HASH_BYTES*8, pk, PUBLICKEY_BYTES*8, buf+MSG_BYTES);' "$f" &&
            grep -Fq 'indcpa_decrypt(ct, sk, buf);' "$f" &&
            grep -Fq 'fail |= ct[i] ^ salt_ct[i+SEED_BYTES];' "$f" || bad "$t Cheetah$l differs from the archive"
        # each length appears only in its parameter declaration inside kem_enc / kem_dec
        e=$(awk '/^int kem_enc\(/{p=1} p&&/pk_len_bytes/{n++} p&&/^}/{print n+0; exit}' "$f")
        d=$(awk '/^int kem_dec\(/{p=1} p&&/(sk|ct)_len_bytes/{n++} p&&/^}/{print n+0; exit}' "$f")
        [ "$e" = 1 ] && [ "$d" = 2 ] || bad "$t Cheetah$l uses a declared input length"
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
avx2=0
grep -qw avx2 /proc/cpuinfo 2>/dev/null && avx2=1
trees='Reference Optimized'
[ $avx2 = 1 ] && trees='Reference Optimized Additional'

asan='-O1 -g -fsanitize=address -fno-omit-frame-pointer -w'
for t in $trees; do
    for l in 128 256 384 512; do
        d="$impl/${t}_Implementation/Cheetah$l"; o="$scratch/$t-$l"
        x=''; [ $t = Additional ] && x='-mavx2'
        if [ $t = Additional ]; then
            (gcc -O3 -w $x -I"$d" -c -o "$o-poly.o" "$d/poly.c" &&
                gcc $asan $x -I"$d" -o "$o" "$driver" "$d/auxfunc.c" "$d/drng.c" "$d/mod.c" "$d/ntt.c" \
                    "$o-poly.o" "$d/KEM_Cheetah.c") >"$o.log" 2>&1 &
        else
            gcc $asan $x -I"$d" -o "$o" "$driver" "$d/auxfunc.c" "$d/drng.c" "$d/mod.c" "$d/ntt.c" \
                "$d/poly.c" "$d/KEM_Cheetah.c" >"$o.log" 2>&1 &
        fi
    done
done
wait

overflow() { # binary mode len api
    "$1" "$2" "$3" >"$scratch/out" 2>&1 && return 1
    grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' "$scratch/out" &&
        grep -q "is located 0 bytes after $3-byte region" "$scratch/out" &&
        grep -q "in $4 .*KEM_Cheetah.c" "$scratch/out"
}
where() { # first stack frame of the report
    grep -m1 '^ *#0 ' "$scratch/out" | sed 's/.* in \([^ ]*\) .*\/\([^/ ]*:[0-9]*\).*/\1 \2/'
}
n=0
for t in $trees; do
    for l in 128 256 384 512; do
        b="$scratch/$t-$l"
        [ -x "$b" ] || { cat "$b.log"; bad "$t Cheetah$l build failed"; }
        out=$("$b" ct full 2>&1) && ctl=$(echo "$out" | sed -n 's/^ct_len=\([0-9]*\) of .*/\1/p') &&
            case "$out" in *"dec=0 agrees=1") ;; *) false ;; esac || bad "$t Cheetah$l ciphertext control: $out"
        out=$("$b" pk full 2>&1) && pkl=$(echo "$out" | sed -n 's/^pk_len=\([0-9]*\) of .*/\1/p') &&
            case "$out" in *"enc=0") ;; *) false ;; esac || bad "$t Cheetah$l public-key control: $out"
        for len in 16 $((ctl - 1)); do
            overflow "$b" ct $len kem_dec ||
                { cat "$scratch/out"; bad "$t Cheetah$l: no overflow for a $len-byte ciphertext"; }
            [ $len = 16 ] || cw=$(where)
        done
        overflow "$b" pk $((pkl - 1)) kem_enc ||
            { cat "$scratch/out"; bad "$t Cheetah$l: no overflow for a $((pkl - 1))-byte public key"; }
        pw=$(where)
        echo "$t Cheetah$l: ct $ctl and pk $pkl bytes clean; 16- and $((ctl - 1))-byte ciphertexts read out of bounds (first at $cw), $((pkl - 1))-byte public key (first at $pw)"
        n=$((n + 1))
    done
done
[ $avx2 = 1 ] || echo 'additional trees not run: CPU lacks AVX2 (source checks above still cover them)'
echo "ATTACK $ID CheetahKEM CONFIRMED: in $n builds kem_enc and kem_dec ignore the declared lengths and read short public keys and ciphertexts out of bounds; full-length controls are clean"
exit 0
