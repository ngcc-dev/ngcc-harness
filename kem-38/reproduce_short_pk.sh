#!/bin/sh
# kem-38-10: UVW kem_enc ignores pk_len_bytes and unpacks a full-size public
# key, so a heap buffer of the declared length is read past its end.
#
# Builds every reference and optimized set with AddressSanitizer. A full-length
# key must encapsulate cleanly; the same key one byte short, in a heap buffer
# of exactly that length and declared at that length, must give a
# heap-buffer-overflow read in decompress_gf_array called from uvw_unpack_pk,
# uvw_pke_enc_deterministic and kem_enc. About 40 seconds.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-38-10: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-38-10: $1"; exit 1; }
ASAN_OPTIONS=detect_leaks=0; export ASAN_OPTIONS

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
echo 'int main(void){return 0;}' >"$scratch/p.c"
gcc -fsanitize=address -o "$scratch/p" "$scratch/p.c" 2>/dev/null && "$scratch/p" ||
    { echo 'SKIP kem-38-10: AddressSanitizer unavailable'; exit 77; }

for tree in Reference Optimized; do
    for s in 128 256 512; do
        d=kem-38/Implementations/${tree}_Implementation/UVW-KEM-$s/src
        grep -Fq '    uvw_pke_enc_deterministic(pk, m, r, e, &pke_ct);' "$d/KEM_AlgorithmInstance.c" &&
            grep -Fq '    uvw_unpack_pk(temp_pk, pk_bytes);' "$d/KEM_AlgorithmInstance.c" &&
            grep -Fq '    if (sk_len_bytes != kem_get_sk_len_bytes() ||' "$d/KEM_AlgorithmInstance.c" &&
            [ "$(awk '/^int kem_enc\(/,/^}/' "$d/KEM_AlgorithmInstance.c" | grep -c pk_len_bytes)" = 1 ] ||
            bad "$tree UVW-KEM-$s differs from the archive"
    done
done
echo 'source: in all six trees kem_enc names pk_len_bytes only in its signature; kem_dec checks its lengths'

for tree in Reference Optimized; do
    for s in 128 256 512; do
        (
            d=kem-38/Implementations/${tree}_Implementation/UVW-KEM-$s
            o="$scratch/$tree-$s"
            gcc -std=gnu99 -O1 -g -fsanitize=address -fno-omit-frame-pointer -w -I"$d/include" -o "$o.bin" \
                "$here/reproduce_short_pk.c" "$d/src/KEM_AlgorithmInstance.c" "$d/src/drng.c" "$d/src/auxfunc.c" \
                "$d/src/gf_math.c" "$d/src/list_decoding.c" "$d/src/uvw_constants.c" -lm 2>"$o.cc" ||
                { echo build >"$o.st"; exit 0; }
            "$o.bin" full >"$o.full" 2>&1 || { echo control >"$o.st"; exit 0; }
            "$o.bin" short >"$o.short" 2>&1 && { echo clean >"$o.st"; exit 0; }
            echo ok >"$o.st"
        ) &
    done
    wait
done

for tree in Reference Optimized; do
    for s in 128 256 512; do
        o="$scratch/$tree-$s"
        st=$(cat "$o.st" 2>/dev/null)
        [ "$st" = ok ] || { cat "$o.cc" "$o.full" "$o.short" 2>/dev/null; bad "$tree UVW-KEM-$s: ${st:-job} failed"; }
        grep -q 'kem_enc rc=0' "$o.full" && ! grep -q AddressSanitizer "$o.full" ||
            { cat "$o.full"; bad "$tree UVW-KEM-$s full-length control differs"; }
        grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' "$o.short" &&
            grep -q ' in decompress_gf_array ' "$o.short" && grep -q ' in uvw_unpack_pk ' "$o.short" &&
            grep -q ' in kem_enc ' "$o.short" && grep -q 'located 0 bytes after [0-9]*-byte region' "$o.short" ||
            { cat "$o.short"; bad "$tree UVW-KEM-$s report differs"; }
        echo "ATTACK kem-38-10 $tree UVW-KEM-$s CONFIRMED: full key clean; one byte short -> heap-buffer-overflow READ in decompress_gf_array, $(grep -o 'located 0 bytes after [0-9]*-byte region' "$o.short")"
    done
done
exit 0
