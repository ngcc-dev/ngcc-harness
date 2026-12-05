#!/bin/sh
# kex-01-6: at ADKEX-512 the session-key KDF is the contest pseudoXOF,
# whose status ADKEX_derive_ss_a/_b discard; kex_derive_ss_a/_b then report
# a 64-byte key and return 0. One failed allocation inside the KDF leaves
# the caller's output buffer as it was. Builds the reference ADKEX-512 with
# the Makefile's sources and defines and malloc wrapped; ADKEX-128 is the
# control (SM3-256 KDF, no allocation in kex_derive_ss_b). Never writes into
# the tree.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
id=kex-01-6
command -v gcc >/dev/null 2>&1 || { echo "SKIP $id: gcc unavailable"; exit 77; }
bad() { echo "NOT CONFIRMED $id: $1"; exit 1; }
impl=kex-01/Implementations
for d in "$impl"/Reference_Implementation/ADKEX-512 "$impl"/Optimized_Implementation/ADKEX-512 \
         "$impl"/Additional_Implementation/AArch64_NEON/ADKEX-512; do
    grep -Fq '#  define ADKEX_KDF(ob, in, inb, out)  pseudoXOF((unsigned long long)(ob), (in), (inb), (out))' "$d/ADKEX_parameters.h" &&
    grep -Fq '    ADKEX_KDF(ADKEX_KDF_OUTBITS, kdf_in, 3 * ADKEX_SSBITS, ss);' "$d/adkex_derand.c" &&
    grep -Fq '    ADKEX_KDF(ADKEX_KDF_OUTBITS, stb, 3 * ADKEX_SSBITS, ss);' "$d/adkex_derand.c" &&
    grep -Fq '    ADKEX_derive_ss_b(ssb, stb);' "$d/KEX_AlgorithmInstance.c" &&
    grep -Fq '		return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" || bad "$d differs from the archive"
done
echo 'source: three ADKEX-512 trees call pseudoXOF for the session key through void derive functions'
scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
for N in 128 512; do
    D="$impl/Reference_Implementation/ADKEX-$N"; S=
    for f in sm3 dke_sm3 dke_hash reduce ntt poly polyvec random_sampling dke_utils packing verify dkecpa dkecca \
             drng auxfunc adkex_derand KEX_AlgorithmInstance; do S="$S $D/$f.c"; done
    # shellcheck disable=SC2086
    gcc -O2 -std=gnu11 -w -fcommon -fno-strict-aliasing -fwrapv -D_GNU_SOURCE -DADKEX_MODE=$N -DDKE_MODE=$N \
        -DDKE_HASH=0 -DDKE_RANDOM=0 -DDKE_FORCE_SCALAR -I"$D" -Wl,--wrap=malloc -o "$scratch/kdf$N" \
        "$here/reproduce_kdf_alloc_failure.c" $S -lm 2>"$scratch/cc" || { cat "$scratch/cc"; bad "ADKEX-$N build failed"; }
done
c=$("$scratch/kdf128" 2>/dev/null) || bad 'ADKEX-128 run failed'
printf '%s\n' "$c" | sed 's/^/ADKEX-128: /'
printf '%s\n' "$c" | grep -Fqx 'ADKEX-KEMTLS-128: SS=32 bytes, allocations in derive_ss_a=2 derive_ss_b=0' || bad 'ADKEX-128 control changed'
out=$("$scratch/kdf512" 2>/dev/null) || bad 'ADKEX-512 run failed'
printf '%s\n' "$out" | sed 's/^/ADKEX-512: /'
for w in \
    'control: rc_a=0 rc_b=0 ss_a==ss_b:1 ss==prefill:0' \
    'B KDF message buffer fails, prefill A5: hits=1 rc=0 len=64 ss==prefill:1 ss==control:0' \
    'A KDF message buffer fails, prefill A5: hits=1 rc=0 len=64 ss==prefill:1 ss==control:0' \
    'B KDF message buffer fails, prefill 00: hits=1 rc=0 len=64 ss==prefill:1 ss==control:0' \
    'A KDF message buffer fails, prefill 00: hits=1 rc=0 len=64 ss==prefill:1 ss==control:0' \
    'B KDF output buffer fails, prefill 00: hits=1 rc=0 ss==prefill:1' \
    'A KDF output buffer fails, prefill 00: hits=1 rc=0 ss==prefill:1' \
    'unfaulted again: rc=0 ss==control:1'; do
    printf '%s\n' "$out" | grep -Fqx -- "$w" || bad "missing '$w'"
done
echo "ATTACK $id ADKEX-512 CONFIRMED: one failed KDF allocation makes kex_derive_ss_a and kex_derive_ss_b return 0 with a 64-byte key equal to the caller's prior buffer (0xA5.. or 0x00..)"
exit 0
