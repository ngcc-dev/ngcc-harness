#!/bin/sh
# kem-23-5 (extension): Mito discards the status of its DRNG and hash helpers
# in key generation and in the encryption-coin expansion.
#
# Checks the cited lines in all 18 trees, then builds every reference and
# optimized set with malloc wrapped and fails one helper allocation per case:
#   keygen-seed: drng.c's seed buffer in xof_init(&ctx_kem, ...); the key pair
#     must work for its owner and an attacker key built from an all-zero
#     DRNG_ctx must decapsulate the same keys; pk is the same for two RBG seeds;
#   keygen-hash: auxfunc.c's first pseudohash buffer in hash_i; seed_dk must be
#     zero and the key pk || 0^64 || 0 must decapsulate the same keys;
#   enc-coins: drng.c's seed buffer in xof_init(&theta_xof_ctx, ...); the
#     encapsulated key must be recomputable from (pk, ct) with zero-state coins.
# Unfaulted controls must fail every attacker check. Builds run in parallel.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-23-5: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-23-5: $1"; exit 1; }

sets='1-128 1-256 1-512 1-E-128 1-E-256 1-E-512 2-E-128 2-E-256 2-E-512'
for tree in Reference Optimized; do
    for s in $sets; do
        d=kem-23/Implementations/${tree}_Implementation/Mito-$s
        grep -Fq 'xof_init(&ctx_kem, seed_kem, SEED_BYTES);' "$d/mito_kem.c" &&
            grep -Fq 'init_random_number(xof_ctx, seed, seed_size);' "$d/symmetric.c" &&
            grep -Fq 'pseudohash(SEED_BYTES * 16, seed, SEED_BYTES * 8, output);' "$d/symmetric.c" &&
            grep -Fq 'uint8_t keypair_seed[2 * SEED_BYTES] = { 0 };' "$d/mito_pke.c" &&
            grep -Fq 'hash_i(keypair_seed, seed);' "$d/mito_pke.c" &&
            grep -Fq 'xof_init(&theta_xof_ctx, theta, SEED_BYTES);' "$d/mito_pke.c" &&
            grep -Fq 'memset(drng, 0, sizeof(*drng));' "$d/drng.c" &&
            grep -Fq 'return DRNG_MEMORY_ALLOCATION_FAILED;' "$d/drng.c" &&
            grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" ||
            bad "$tree Mito-$s differs from the archive"
    done
done
echo 'source: all 18 trees call xof_init and hash_i through void wrappers that drop the helper status'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for tree in Reference Optimized; do
    for s in $sets; do
        (
            d=kem-23/Implementations/${tree}_Implementation/Mito-$s
            o="$scratch/$tree-$s"
            gcc -O2 -w -I"$d" -Wl,--wrap=malloc -o "$o.bin" "$here/reproduce_public_keygen_key.c" \
                $(ls "$d"/*.c | grep -v KAT_KEM.c) 2>"$o.cc" || { echo build >"$o.st"; exit 0; }
            "$o.bin" >"$o.out" 2>/dev/null || { echo run >"$o.st"; exit 0; }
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
        out=$(cat "$o.out")
        echo "$out" | grep -Fqx 'keygen control: alloc=0 size=0 rc=0,0 pk_fixed=0 seed_dk_zero=0 owner=2/2 zero_state_key=0/2 zero_seed_key=0/2' ||
            bad "$tree Mito-$s keygen control differs: $out"
        echo "$out" | grep -Fqx 'keygen-seed fault: alloc=1 size=64 rc=0,0 pk_fixed=1 seed_dk_zero=0 owner=2/2 zero_state_key=2/2 zero_seed_key=0/2' ||
            bad "$tree Mito-$s keygen-seed fault differs: $out"
        echo "$out" | grep -Eq '^keygen-hash fault: alloc=[0-9]+ size=66 rc=0,0 pk_fixed=1 seed_dk_zero=1 owner=2/2 zero_state_key=0/2 zero_seed_key=2/2$' ||
            bad "$tree Mito-$s keygen-hash fault differs: $out"
        echo "$out" | grep -Fqx 'enc control: alloc=0 size=0 rc=0 receiver_agrees=1 zero_coin_key=0' ||
            bad "$tree Mito-$s enc control differs: $out"
        echo "$out" | grep -Eq '^enc-coins fault: alloc=[0-9]+ size=64 rc=0 receiver_agrees=0 zero_coin_key=1$' ||
            bad "$tree Mito-$s enc-coins fault differs: $out"
        echo "ATTACK kem-23-5 $tree Mito-$s CONFIRMED: failed keygen seeding or hash_i gives a working key pair decapsulated from public data; failed coin seeding gives a key recomputed from (pk, ct)"
    done
done
exit 0
