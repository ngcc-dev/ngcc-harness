#!/bin/sh
# sign-08-5 extension (source witness): the DARTS NEON tree derives the (b, b') byte of a signing
# attempt from seed || ni with the not-yet-used nonce, returns ni unchanged, and retries with it,
# exactly as the reference does. For DARTS128/256/512 it checks that the NEON sign.c,
# symmetric.c, sample_gauss_N (sampler.c, blank lines ignored) and polyfixveclk_sample_hyperball
# equal the reference text, and prints the cited lines of the NEON tree. Nothing is built: the
# NEON tree needs an AArch64 compiler.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=sign-08-5
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }
I=sign-08/Implementations
fn() { tr -d '\r' < "$1" | sed -n "/^$2/,/^}/p"; }
for n in 128 256 512; do
    r=$I/Reference_Implementation/DARTS$n v=$I/Optimized_Implementation/DARTS_neon/DARTS$n
    [ -d "$v" ] || bad "NEON DARTS$n tree missing"
    for f in sign.c symmetric.c; do
        [ "$(tr -d '\r' < "$r/$f")" = "$(tr -d '\r' < "$v/$f")" ] || bad "DARTS$n NEON $f differs from the reference"
    done
    [ "$(fn "$r/sampler.c" 'void sample_gauss_N' | grep -v '^$')" = "$(fn "$v/sampler.c" 'void sample_gauss_N' | grep -v '^$')" ] ||
        bad "DARTS$n NEON sample_gauss_N differs"
    a=$(fn "$r/polyfix.c" 'uint16_t polyfixveclk_sample_hyperball')
    [ -n "$a" ] && [ "$a" = "$(fn "$v/polyfix.c" 'uint16_t polyfixveclk_sample_hyperball')" ] ||
        bad "DARTS$n NEON polyfixveclk_sample_hyperball differs"
    sed -n '288,299p' "$v/polyfix.c" | tr -d '\r' | grep -qF '      sm3_shake256(b, 1, tmp, CRHBYTES+2);' &&
        sed -n '299p' "$v/polyfix.c" | tr -d '\r' | grep -qF '    return ni;' &&
        sed -n '169p' "$v/sign.c" | tr -d '\r' | grep -qF 'counter = polyfixveclk_sample_hyperball(&y1, &y2, &b, seedbuf, counter);' ||
        bad "DARTS$n NEON cited lines moved"
    echo "== $v"
    sed -n '256,261p' "$v/polyfix.c"; sed -n '288,299p' "$v/polyfix.c"; sed -n '169p' "$v/sign.c"
done
echo "SOURCE $ID CONFIRMED: the NEON DARTS128/256/512 signers share the reference sign.c, sample_gauss_N, SM3 XOF and polyfixveclk_sample_hyperball, so a retry reuses the previous (b, b') byte as mask sign bits"
exit 0
