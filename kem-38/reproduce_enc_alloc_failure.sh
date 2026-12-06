#!/bin/sh
# kem-38-9: UVW kem_enc discards the status of init_random_number(&drng_h1, ...).
#
# Checks the cited lines in all six trees, then builds each reference and
# optimized set with malloc wrapped (submitted flags without -flto) and fails
# the first 55-byte (SEEDLEN) allocation inside kem_enc: drng.c's seed buffer
# in SM3_DRNG_Instantiate for drng_h1. Two faulted encapsulations must return 0
# with a key that an attacker recomputes from the ciphertext alone, using coins
# expanded from an all-zero DRNG_ctx; two unfaulted controls must defeat the
# attacker. The receiver's kem_dec must agree on the controls and reject the
# faulted ciphertexts. UVW-KEM-512 skips kem_dec unless NGCC_LONG=1 (adds about
# three minutes per tree). Default runtime about one minute.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-38-9: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-38-9: $1"; exit 1; }

for tree in Reference Optimized; do
    for s in 128 256 512; do
        d=kem-38/Implementations/${tree}_Implementation/UVW-KEM-$s/src
        grep -Fq 'get_random_bytes_from(&drng_algorithm, m, sizeof(m));' "$d/KEM_AlgorithmInstance.c" &&
            grep -Fq '    init_random_number(&drng_h1, seed_h1, 32);' "$d/KEM_AlgorithmInstance.c" &&
            grep -Fq 'kct->c2[i] = m[i] ^ mask[i];' "$d/KEM_AlgorithmInstance.c" &&
            grep -Fq 'memset(drng, 0, sizeof(*drng));' "$d/drng.c" &&
            grep -Fq 'return DRNG_MEMORY_ALLOCATION_FAILED;' "$d/drng.c" ||
            bad "$tree UVW-KEM-$s differs from the archive"
    done
done
echo 'source: all six kem_enc bodies call init_random_number(&drng_h1, seed_h1, 32) without checking its status'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for tree in Reference Optimized; do
    flags='-O3 -funroll-all-loops'
    [ "$tree" = Optimized ] && flags="$flags -march=native"
    for s in 128 256 512; do
        (
            d=kem-38/Implementations/${tree}_Implementation/UVW-KEM-$s
            o="$scratch/$tree-$s"
            arg=
            [ "$s" = 512 ] && [ "${NGCC_LONG:-0}" != 1 ] && arg=nodec
            gcc -std=gnu99 $flags -w -I"$d/include" -I"$d/src" -Wl,--wrap=malloc -o "$o.bin" \
                "$here/reproduce_enc_alloc_failure.c" "$d/src/drng.c" "$d/src/auxfunc.c" "$d/src/gf_math.c" \
                "$d/src/list_decoding.c" "$d/src/uvw_constants.c" -lm 2>"$o.cc" || { echo build >"$o.st"; exit 0; }
            "$o.bin" $arg >"$o.out" 2>/dev/null || { echo run >"$o.st"; exit 0; }
            echo ok >"$o.st"
        ) &
    done
    wait
done

for tree in Reference Optimized; do
    for s in 128 256 512; do
        o="$scratch/$tree-$s"
        st=$(cat "$o.st" 2>/dev/null)
        [ "$st" = ok ] || { cat "$o.cc" 2>/dev/null; bad "$tree UVW-KEM-$s ${st:-job} failed"; }
        dec=' dec_rc=0 receiver_agrees=1'; fdec=' dec_rc=-1 receiver_agrees=0'
        [ "$s" = 512 ] && [ "${NGCC_LONG:-0}" != 1 ] && { dec=; fdec=; }
        for t in 0 1; do
            grep -Fqx "control trial=$t enc_rc=0 failed_alloc=0 attacker_key=0 m_recovered=0$dec" "$o.out" ||
                { cat "$o.out"; bad "$tree UVW-KEM-$s control $t differs"; }
            grep -Eqx "fault   trial=$t enc_rc=0 failed_alloc=[1-9][0-9]* attacker_key=1 m_recovered=1$fdec" "$o.out" ||
                { cat "$o.out"; bad "$tree UVW-KEM-$s fault $t differs"; }
        done
        echo "ATTACK kem-38-9 $tree UVW-KEM-$s CONFIRMED: with the drng_h1 seed allocation failed, kem_enc returns 0 and the key is recomputed from the ciphertext with all-zero-state coins (2/2; controls 0/2)${fdec:+; receiver rejects}"
    done
done
exit 0
