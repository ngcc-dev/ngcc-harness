#!/bin/sh
# sign-01-1 and sign-01-2 in the AVX2, NEON and AArch64 trees.
#   sign-01-1: unpack4bits/unpack6bits (and the AVX2 unpack4bits_avx2/unpack6bits_avx2) decode
#   max 4-bit counts and k 6-bit positions but never check the unused high nibble of the last
#   count byte (max odd) or the bits above 6k in the last position byte. Flipping such a bit
#   gives a byte-distinct signature that verifies.
#   sign-01-2: unpack_h trusts the count byte max; the AVX2 unpack4bits_avx2 then copies max
#   bytes into the 64-byte stack array t (memcpy(t,tmp,k)), before unpack6bits_avx2 and the
#   coefficient writes.
# The AVX2 tree is built with its Makefile flags and run next to the reference. The NEON tree
# compiles the AVX2 hint decoder unchanged through neon_compat.h and the AArch64 tree's
# packing.c and sign.c equal the reference files; both are checked by source only (no AArch64
# toolchain needed).
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
bad() { echo "NOT CONFIRMED sign-01-1: $1"; exit 1; }
command -v gcc >/dev/null 2>&1 || { echo 'SKIP sign-01-1: gcc unavailable'; exit 77; }
for f in avx2 bmi2 popcnt; do
    grep -qw $f /proc/cpuinfo 2>/dev/null || { echo "SKIP sign-01-1: CPU lacks $f"; exit 77; }
done
impl=sign-01/Implementations/Implementations
drv=$here/reproduce_hint_trees.c
[ -f "$drv" ] || bad "driver $drv missing"

# Source checks: cited lines, NEON decoder = AVX2 decoder, AArch64 packing.c/sign.c = reference.
for n in I II III; do
    a=$impl/Optimized_Implementation/avx2/Aigis-Sig+-$n
    nn=$impl/Additional_Implementation/neon/Aigis-Sig+-$n
    r=$impl/Reference_Implementation/Aigis-Sig+-$n
    x=$impl/Additional_Implementation/aarch64/Aigis-Sig+-$n
    for l in 'memcpy(t,tmp,k);' 'int len = (k * 6 + 7) / 8;' 'ALIGN(32) uint8_t t[64] = {0};' 'int max = sm[0];' \
             'sm += unpack4bits_avx2(t, sm, max);' 'unpack6bits_avx2(pos, sm, k);'; do
        grep -qF "$l" "$a/packing.c" || bad "$a/packing.c lacks: $l"
    done
    grep -qF 'if(smlen < SIG_MIN_SIZE_PACKED || smlen > SIG_MAX_SIZE_PACKED)' "$a/sign.c" || bad "$a/sign.c length check differs"
    dec() { tr -d '\r' < "$1" | sed -n '/^int unpack4bits_avx2/,$p' | sed -n '1,/^uint8_t unpack_sig/p'; }
    [ -n "$(dec "$a/packing.c")" ] && [ "$(dec "$a/packing.c")" = "$(dec "$nn/packing.c")" ] ||
        bad "NEON Aigis-Sig+-$n hint decoder differs from AVX2"
    grep -q '#include "neon_compat.h"' "$nn/packing.c" || bad "NEON packing.c does not use neon_compat.h"
    for f in packing.c sign.c; do
        [ "$(tr -d '\r' < "$x/$f" | md5sum)" = "$(tr -d '\r' < "$r/$f" | md5sum)" ] || bad "AArch64 $f differs from reference ($n)"
    done
done
echo 'source: NEON unpack4bits_avx2..unpack_h equal AVX2 text (via neon_compat.h); AArch64 packing.c and sign.c equal the reference; sets I-III'

t=$(mktemp -d) || exit 2
trap 'rm -rf -- "$t"' EXIT HUP INT TERM
ulimit -c 0 2>/dev/null
W='-std=gnu99 -w -Wno-incompatible-pointer-types'
sopt='sign.c polyvec.c packing.c poly.c ntt.c fips202.c hashkdf.c pspm.c fips202x4.c keccak4x/KeccakP-1600-times4-SIMD256.c auxfunc.c SIG_AlgorithmInstance.c drng.c sample.c rng.c'
sref='sign.c polyvec.c packing.c poly.c reduce.c ntt.c rounding.c fips202.c hashkdf.c auxfunc.c SIG_AlgorithmInstance.c drng.c pspm.c rng.c'
for s in 1:I 2:II 3:III; do
    p=${s%%:*}; n=${s#*:}
    (cd "$impl/Optimized_Implementation/avx2/Aigis-Sig+-$n" &&
        gcc -O3 -march=native -mtune=native -fomit-frame-pointer -mpopcnt $W -DPARAMS=$p -DUSE_ICCS -I. -o "$t/a$n" "$drv" $sopt) \
        >"$t/cca" 2>&1 &
    (cd "$impl/Reference_Implementation/Aigis-Sig+-$n" &&
        gcc -O3 -march=native -mtune=native -fomit-frame-pointer $W -DPARAMS=$p -DUSE_ICCS -I. -o "$t/r$n" "$drv" $sref) \
        >"$t/ccr" 2>&1 &
    wait
    [ -x "$t/a$n" ] || { cat "$t/cca"; bad "AVX2 Aigis-Sig+-$n build failed"; }
    [ -x "$t/r$n" ] || { cat "$t/ccr"; bad "reference Aigis-Sig+-$n build failed"; }

    # sign-01-1: flip every hint bit of honest signatures from four DRNG seeds, in both trees.
    "$t/a$n" flip 4 >"$t/fa" 2>&1 || { cat "$t/fa"; bad "AVX2 Aigis-Sig+-$n: accepted flips differ from the padding prediction"; }
    "$t/r$n" flip 4 >"$t/fr" 2>&1 || { cat "$t/fr"; bad "reference Aigis-Sig+-$n flip run failed"; }
    acc=$(grep -c 'ACCEPTED byte' "$t/fa")
    [ "$acc" -gt 0 ] || bad "AVX2 Aigis-Sig+-$n accepted no flipped signature"
    grep -q 'on another message: ACCEPTED' "$t/fa" && bad "AVX2 Aigis-Sig+-$n mutant verified for another message"
    [ "$(grep -E 'ACCEPTED byte|^seed' "$t/fa")" = "$(grep -E 'ACCEPTED byte|^seed' "$t/fr")" ] ||
        bad "AVX2 and reference Aigis-Sig+-$n differ in signatures or accepted flips"
    flips=$(sed -n 's/^TOTAL [^:]*: \([0-9]*\) hint-bit flips.*/\1/p' "$t/fa")
    echo "Aigis-Sig+-$n AVX2: $acc of $flips hint-bit flips verified (4 signatures), all in the predicted padding bits, none for another message; same signatures and accepted bits as the reference"
    grep -E '^seed|ACCEPTED byte' "$t/fa" | sed 's/^/  /'
    echo "ATTACK sign-01-1 Aigis-Sig+-$n AVX2 CONFIRMED: $acc byte-distinct signatures verified"

    # sign-01-2: hint count byte set to 255 in an honest signature.
    "$t/a$n" max >"$t/ma" 2>&1; rc=$?
    grep -q 'honest verify rc=0' "$t/ma" && grep -q 'verifying the malformed signature' "$t/ma" || { cat "$t/ma"; bad "max setup failed"; }
    grep -q 'malformed verify returned' "$t/ma" && bad "AVX2 Aigis-Sig+-$n verifier returned on max=255"
    [ $rc -ge 128 ] || bad "AVX2 Aigis-Sig+-$n did not terminate abnormally (rc=$rc)"
    why=$(grep -o -m1 -E '\*\*\* (buffer overflow|stack smashing) detected \*\*\*' "$t/ma")
    echo "ATTACK sign-01-2 Aigis-Sig+-$n AVX2 CONFIRMED: hint count byte 255 kills the verifier (signal $((rc - 128))${why:+, $why})"
done

# sign-01-2 under AddressSanitizer: the 255-byte write into unpack_h's t[64] (set I; the AVX2
# set-III ASan build already fails in honest signing, sign-01-12/-13 and sign-01-4).
(cd "$impl/Optimized_Implementation/avx2/Aigis-Sig+-I" &&
    gcc -O1 -g -march=native -fno-omit-frame-pointer -fsanitize=address -fsanitize-recover=address $W \
        -DPARAMS=1 -DUSE_ICCS -I. -o "$t/asan" "$drv" $sopt) >"$t/cc" 2>&1 || { cat "$t/cc"; bad "ASan build failed"; }
ASAN_OPTIONS=detect_leaks=0:halt_on_error=0 "$t/asan" max >"$t/as" 2>&1
sed -n '/verifying the malformed signature/,$p' "$t/as" >"$t/as2"
grep -q 'WRITE of size 255' "$t/as2" && grep -q 'in unpack4bits_avx2 .*packing.c:387' "$t/as2" &&
    grep -q "'t' (line 495) <== Memory access at offset" "$t/as2" || { sed -n '1,40p' "$t/as2"; bad "no ASan write into t"; }
grep -m1 -A3 'WRITE of size 255' "$t/as2" | sed 's/^/  /'
echo "ATTACK sign-01-2 Aigis-Sig+-I AVX2 CONFIRMED: ASan stack-buffer-overflow WRITE of size 255 into unpack_h's t[64] (packing.c:387)"
exit 0
