#!/bin/sh
# sign-02-6 (extension): a failed allocation inside the BiT samplers' XOF calls
# leaves the sampler buffer holding the previous polynomial. Signing returns a
# valid signature whose y1[j] equals y1[j-1], so z1 gives s0[j] - s0[j-1] from
# public data; key generation returns a working key with two equal secret
# polynomials.
#
# Checks the void XOF helpers in all six trees and the sampler calls in the three
# reference trees, then builds each reference level with the Makefile flags
# (gcc -std=c99 -O2, one object per source) and malloc wrapped. Signing: 24
# messages, each with one y1-sampler allocation failing; controls: the same
# messages without the failure, and an unfaulted key generation.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-02-6: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-02-6: $1"; exit 1; }
impl=sign-02/Implementations
for d in "$impl"/Reference_Implementation/BiT-* "$impl"/Optimized_Implementation/BiT-*-avx2; do
    [ "$(grep -c '(void)pseudoXOF((unsigned long long)outlen \* 8,' "$d/symmetric.c")" = 3 ] &&
        grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" || bad "$(basename "$d") XOF helpers differ from the archive"
done
for d in "$impl"/Reference_Implementation/BiT-*; do
    grep -Fq 'bit_xof256_nonce(buf, sizeof(buf), seed, BIT_SEEDBYTES, *nonce);' "$d/sample.c" &&
        grep -Fq 'bit_xof256_squeeze(&st, buf, sizeof(buf));' "$d/poly.c" &&
        grep -Fq '(void)bit_xof256(out, outlen, extseed' "$d/symmetric.c" &&
        grep -Fq 'polyvecl_sample_S1(&s_0, secret_seed, &nonce);' "$d/sign.c" || bad "$(basename "$d") samplers differ from the archive"
done
echo 'source: bit_xof256, bit_xof256_nonce and bit_xof256_3 drop the pseudoXOF status in all six trees; the reference samplers fill a stack buffer through them'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
get() { printf '%s\n' "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }
for level in 128 256 512; do
    d=$impl/Reference_Implementation/BiT-$level
    mkdir "$scratch/o$level"
    for f in $(cd "$d" && ls *.c | grep -v '^KAT_SIG.c$'); do
        gcc -std=c99 -O2 -w -I"$d" -c "$d/$f" -o "$scratch/o$level/$f.o" 2>>"$scratch/cc" || { cat "$scratch/cc"; bad "BiT-$level: $f"; }
    done
    gcc -std=c99 -O2 -w -I"$d" -c "$here/reproduce_stale_sampler.c" -o "$scratch/o$level/drv.o" 2>>"$scratch/cc" &&
        gcc -o "$scratch/b$level" "$scratch/o$level"/*.o -Wl,--wrap=malloc 2>>"$scratch/cc" || { cat "$scratch/cc"; bad "BiT-$level link failed"; }
    s=$("$scratch/b$level" sign 24 2>/dev/null) || bad "BiT-$level sign run failed"
    c=$("$scratch/b$level" none 24 2>/dev/null) || bad "BiT-$level control failed"
    k=$("$scratch/b$level" keygen 2>/dev/null) || bad "BiT-$level keygen run failed"
    printf 'BiT-%s: %s\nBiT-%s control: %s\nBiT-%s: %s\n' "$level" "$s" "$level" "$c" "$level" "$k"
    [ "$(get "$s" failures)" = 24 ] && [ "$(get "$s" valid)" = 24 ] || bad "BiT-$level faulted signing did not return 24 valid signatures"
    [ "$(get "$s" exact)" -ge 1 ] && [ "$(get "$s" exact)" = "$(get "$s" public_differences)" ] || bad "BiT-$level no exact public difference"
    [ "$(get "$c" public_differences)" = 0 ] && [ "$(get "$k" control_equal_pairs)" = 0 ] || bad "BiT-$level control differs"
    [ "$(get "$k" working_keys_with_equal_secret_polys)" -ge 1 ] || bad "BiT-$level keygen gave no weak working key"
    echo "ATTACK sign-02-6 BiT-$level CONFIRMED: $(get "$s" exact)/24 faulted signatures give an exact s0 difference from public data; $(get "$k" working_keys_with_equal_secret_polys)/6 faulted key generations return working keys with two equal secret polynomials"
done
exit 0
