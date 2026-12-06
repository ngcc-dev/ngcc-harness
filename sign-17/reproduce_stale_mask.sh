#!/bin/sh
# sign-17-5: xof_bytes drops the pseudoXOF status, so a failed allocation
# while the signer expands mask polynomial y[i] leaves y[i] == y[i-1]; the
# signature verifies and gives s1[i] - s1[i-1] from public data.
#
# Checks the void wrapper and the mask sampler in the three reference trees and
# the discarded pseudoXOF calls in the three AVX2 trees, then builds each
# reference set with the Makefile flags (gcc -O2 -std=c99) and malloc wrapped.
# For i = 1..L-1 it signs fresh messages with the y[i] output buffer failing
# until a valid signature yields a short d with z[i] - z[i-1] = c*d, and checks
# that the accumulated differences equal s1[i] - s1[0]. Controls: ordinary
# signatures pass no such test; unfaulted key generation has no equal secret
# polynomials. Faulted key generation is reported, not required.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-17-5: gcc unavailable'; exit 77; }
bad() { echo "NOT CONFIRMED sign-17-5: $1"; exit 1; }
impl="sign-17/Implementations and Test_Vectors/Implementations"
for v in 128 256 512; do
    d="$impl/Reference_Implementation/OPSsig-$v"
    grep -Fq 'static void xof_bytes(uint8_t *out, unsigned long long outlen, const uint8_t *in, unsigned long long inlen)' "$d/poly.c" &&
        grep -Fq '  pseudoXOF(outlen * 8ULL, in, inlen * 8ULL, out);' "$d/poly.c" &&
        grep -Fq '  uint8_t buf[POLYZ_PACKEDBYTES];' "$d/poly.c" &&
        grep -Fq '  polyvecl_uniform_gamma1(&y, rhoprime, nonce++);' "$d/sign.c" &&
        grep -Fq 'return MEMORY_ALLOCATION_FAILED;' "$d/auxfunc.c" || bad "OPSsig-$v reference differs from the archive"
    a="$impl/Optimized_Implementation/OPSsig-$v-avx2/poly.c"
    [ "$(grep -c '^ *pseudoXOF_4x(' "$a")" -ge 5 ] && ! grep -q '= *pseudoXOF' "$a" || bad "OPSsig-$v-avx2 differs from the archive"
done
echo 'source: the reference xof_bytes and every AVX2 pseudoXOF/pseudoXOF_4x call discard the status; poly_uniform_gamma1 unpacks a stack buffer'

scratch=$(mktemp -d) || exit 2
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
get() { printf '%s\n' "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }
src='sign.c mult.c packing.c polyvec.c poly.c ntt.c reduce.c rounding.c auxfunc.c drng.c SIG_AlgorithmInstance.c'
for v in 128 256 512; do
    d="$impl/Reference_Implementation/OPSsig-$v"
    (cd "$d" && TMPDIR=$scratch gcc -O2 -std=c99 -w -I. -Wl,--wrap=malloc -o "$scratch/ops$v" "$here/reproduce_stale_mask.c" $src) \
        >"$scratch/cc" 2>&1 || { cat "$scratch/cc"; bad "OPSsig-$v build failed"; }
    r=$("$scratch/ops$v" recover 2>/dev/null) || bad "OPSsig-$v run failed"
    c=$("$scratch/ops$v" none 8 2>/dev/null) || bad "OPSsig-$v control failed"
    k=$("$scratch/ops$v" keygen 2>/dev/null) || bad "OPSsig-$v keygen run failed"
    printf 'OPSsig-%s: %s\nOPSsig-%s control: %s\nOPSsig-%s: %s\n' "$v" "$r" "$v" "$c" "$v" "$k"
    [ "$(get "$r" s1_minus_s1_0_from_public_data_equal_key)" = yes ] || bad "OPSsig-$v differences not recovered"
    [ "$(get "$c" valid)" = 8 ] && [ "$(get "$c" public_differences)" = 0 ] && [ "$(get "$k" control_equal_pairs)" = 0 ] ||
        bad "OPSsig-$v control differs"
    echo "ATTACK sign-17-5 OPSsig-$v CONFIRMED: $(get "$r" used) valid faulted signatures ($(get "$r" signing_calls) signing calls) give s1 up to s1[0] from public data"
done
exit 0
