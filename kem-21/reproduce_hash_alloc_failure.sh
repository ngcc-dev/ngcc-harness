#!/bin/sh
# kem-21 (new): MAMBA-Viper's hash wrappers drop the pseudoXOF status and
# crypto_kem_enc / crypto_kem_dec return 0.
#
# Checks the cited lines in all ten x86 trees, then builds each reference and
# optimized level with malloc wrapped (the optimized trees with their
# Makefile's -O3 -mavx2 -flto). Per level: a failed final-KDF allocation leaves
# the caller's ss unwritten in kem_enc and kem_dec with rc 0; a failed first
# hash in kem_enc (hbytes(mh, m)) reuses the previous call's message, Bob
# accepts, and Mallory, the previous recipient, computes the Alice-Bob key.
# Controls: no failure; the failure after the stack is overwritten.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP kem-21: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED kem-21-6: $1"; exit 1; }

impl=kem-21/Implementations
for tree in Reference Optimized; do
    for L in 128 192 256 384 512; do
        d=$impl/${tree}_Implementation/MAMBA-Viper-$L
        grep -Fq 'static void ds_xof(unsigned char *out,' "$d/viper_api_hash.c" &&
            grep -Fq '  pseudoXOF(outlen * 8ULL, buf, total * 8ULL, out);' "$d/viper_api_hash.c" &&
            grep -Fq '  hbytes(mh, VIPER_MSGBYTES, m, VIPER_MSGBYTES);' "$d/kem.c" &&
            grep -Fq '  memcpy(m, mh, VIPER_MSGBYTES);' "$d/kem.c" &&
            [ "$(grep -Fc '  hbytes(ss, VIPER_SSBYTES, kdfin, sizeof(kdfin));' "$d/kem.c")" = 2 ] &&
            [ "$(grep -c '^  return 0;$' "$d/kem.c")" = 3 ] &&
            grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" ||
            bad "$tree MAMBA-Viper-$L differs from the archive"
    done
done
echo 'source: all ten trees drop the pseudoXOF status in viper_api_hash.c and return 0 from crypto_kem_enc and crypto_kem_dec'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
srcs='KEM_AlgorithmInstance.c kem.c viper.c viper_arith.c viper_e8.c viper_message_codec.c verify.c drng.c auxfunc.c viper_api_rng.c viper_api_hash.c'
for tree in Reference Optimized; do
    for L in 128 192 256 384 512; do
        d=$impl/${tree}_Implementation/MAMBA-Viper-$L
        if [ $tree = Reference ]; then
            flags="-O2 -std=c99"; extra=
        else
            flags="-O3 -march=x86-64 -mavx2 -flto -fomit-frame-pointer -std=c99 -DVIPER_ARITH_AVX"; extra=polymul/toom-cook_4way.c
        fi
        (cd "$d" && gcc $flags -w -DVIPER_LEVEL=$L -DVIPER_USE_E8_CODEC=1 -I. -Wl,--wrap=malloc -o "$scratch/t" \
            "$here/reproduce_hash_alloc_failure.c" $srcs $extra) 2>"$scratch/cc" ||
            { cat "$scratch/cc"; bad "$tree MAMBA-Viper-$L build failed"; }
        out=$("$scratch/t" 2>/dev/null) || bad "$tree MAMBA-Viper-$L run failed"
        echo "$out" | sed "s/^/$tree Viper-$L /"
        echo "$out" | grep -Fqx 'enc KDF fault: rc=0 failed=1 ss_unwritten=1 receiver_agrees=0' || bad "$tree Viper-$L enc KDF case differs"
        echo "$out" | grep -Fqx 'dec KDF fault: rc=0 failed=1 ss_unwritten=1' || bad "$tree Viper-$L dec KDF case differs"
        echo "$out" | grep -Eq '^first-hash control: rc=0,0 first_alloc_size=([0-9]+) expected=\1 failed=0 bob_agrees=1 mallory_has_key=0$' || bad "$tree Viper-$L control differs"
        echo "$out" | grep -Eq '^first-hash fault: rc=0,0 first_alloc_size=([0-9]+) expected=\1 failed=1 bob_agrees=1 mallory_has_key=1$' || bad "$tree Viper-$L first-hash case differs"
        echo "$out" | grep -Eq '^first-hash scrubbed: rc=0,0 first_alloc_size=([0-9]+) expected=\1 failed=1 bob_agrees=1 mallory_has_key=0$' || bad "$tree Viper-$L scrubbed control differs"
        echo "ATTACK kem-21-6 $tree MAMBA-Viper-$L CONFIRMED: a failed KDF allocation returns rc=0 with ss unwritten; a failed first hash gives Bob's session key to the previous recipient"
    done
done
exit 0
