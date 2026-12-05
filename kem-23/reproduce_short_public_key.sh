#!/bin/sh
# kem-23-3 (extension): all 18 Mito kem_enc wrappers discard pk_len_bytes, so
# encapsulation hashes and parses PUBLIC_KEY_BYTES bytes of any public key.
#
# Checks the cited lines in all 18 trees, then builds every reference and
# optimized set with AddressSanitizer (in parallel). Control: a full-length
# heap copy of the public key encapsulates without a report and the owner's
# decapsulation agrees. Test: a copy one byte short, passed with its true
# length, must give an AddressSanitizer read of PUBLIC_KEY_BYTES bytes in
# hash_h ending 0 bytes after the (PUBLIC_KEY_BYTES - 1)-byte region.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-23-3: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-23-3: $1"; exit 1; }

sets='1-128 1-256 1-512 1-E-128 1-E-256 1-E-512 2-E-128 2-E-256 2-E-512'
for tree in Reference Optimized; do
    for s in $sets; do
        d=kem-23/Implementations/${tree}_Implementation/Mito-$s
        [ "$(sed -n '/^int kem_enc/,/^}/p' "$d/KEM_AlgorithmInstance.c" | grep -c pk_len_bytes)" = 1 ] &&
            grep -Fq 'return crypto_kem_enc(ct, ss, pk);' "$d/KEM_AlgorithmInstance.c" &&
            grep -Fq 'hash_h(hash_ek_kem, pk);' "$d/mito_kem.c" &&
            grep -Fq 'pseudohash(SEED_BYTES * 8, ek_kem, PUBLIC_KEY_BYTES * 8, output);' "$d/symmetric.c" ||
            bad "$tree Mito-$s differs from the archive"
    done
done
echo 'source: in all 18 trees kem_enc names pk_len_bytes only in its signature and hash_h reads PUBLIC_KEY_BYTES bytes of pk'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
printf 'int main(void) { return 0; }\n' >"$scratch/probe.c"
gcc -fsanitize=address -o "$scratch/probe" "$scratch/probe.c" 2>/dev/null ||
    { echo 'SKIP kem-23-3: gcc cannot build with AddressSanitizer'; exit 77; }

export ASAN_OPTIONS=detect_leaks=0:halt_on_error=1
for tree in Reference Optimized; do
    for s in $sets; do
        (
            d=kem-23/Implementations/${tree}_Implementation/Mito-$s
            o="$scratch/$tree-$s"
            gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer -w -I"$d" -o "$o.bin" \
                "$here/reproduce_short_public_key.c" $(ls "$d"/*.c | grep -v KAT_KEM.c) 2>"$o.cc" ||
                { echo build >"$o.st"; exit 0; }
            "$o.bin" 0 >"$o.ctl" 2>&1
            "$o.bin" 1 >"$o.short" 2>&1
            echo ok >"$o.st"
        ) &
    done
done
wait

for tree in Reference Optimized; do
    for s in $sets; do
        o="$scratch/$tree-$s"
        st=$(cat "$o.st" 2>/dev/null)
        [ "$st" = ok ] || { cat "$o.cc" 2>/dev/null; bad "$tree Mito-$s ${st:-job} failed"; }
        grep -q AddressSanitizer "$o.ctl" && { cat "$o.ctl"; bad "$tree Mito-$s control raised a report"; }
        grep -Fqx 'kem_enc=0 kem_dec=0 keys_agree=1' "$o.ctl" || bad "$tree Mito-$s control round trip failed"
        pl=$(sed -n 's/^pk_len=\([0-9]*\) passed=.*/\1/p' "$o.ctl")
        [ -n "$pl" ] || bad "$tree Mito-$s no public-key length"
        short=$((pl - 1))
        grep -q 'ERROR: AddressSanitizer' "$o.short" &&
            grep -Eq "READ of size $pl at " "$o.short" &&
            grep -Eq ' in hash_h .*symmetric\.c:' "$o.short" &&
            grep -Eq ' in kem_enc .*KEM_AlgorithmInstance\.c:' "$o.short" &&
            grep -Fq "is located 0 bytes after $short-byte region" "$o.short" ||
            { cat "$o.short"; bad "$tree Mito-$s short public key not over-read as expected"; }
        echo "ATTACK kem-23-3 $tree Mito-$s CONFIRMED: kem_enc given a $short-byte public key reads $pl bytes in hash_h; full-length control clean"
    done
done
exit 0
