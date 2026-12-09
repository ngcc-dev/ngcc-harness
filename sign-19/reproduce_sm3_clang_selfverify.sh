#!/bin/sh
# sign-19-6: under Clang the reference SM3-384/512 hashes copy saved registers
# into every node, so the builds reject their own signatures. GCC is the control.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2

REF="sign-19/Implementations and Test_Vectors/Implementations/Reference_Implementation"
GCC=${NGCC_GCC:-gcc}
CLANG=${NGCC_CLANG:-/usr/bin/clang-21}
SETS="384f 384s 512f 512s"

command -v "$GCC" >/dev/null 2>&1 || { echo "SKIP sign-19-6: $GCC not found"; exit 77; }
command -v "$CLANG" >/dev/null 2>&1 || { echo "SKIP sign-19-6: $CLANG not found"; exit 77; }
case $("$CLANG" -dumpmachine 2>/dev/null) in
    x86_64*) ;;
    *) echo "SKIP sign-19-6: $CLANG does not target x86_64"; exit 77 ;;
esac

for l in $SETS; do
    d="$REF/Phoenix-SM3-$l"
    grep -qF 'unsigned char outbuf[SPX_SM3_OUTPUT_BYTES];' "$d/thash_sm3_simple.c" &&
    grep -qF 'memcpy(out, outbuf, SPX_N);' "$d/thash_sm3_simple.c" &&
    grep -qF 'memcpy(out, outbuf, SPX_N);' "$d/hash_sm3.c" || {
        echo "NOT CONFIRMED sign-19-6: cited lines changed in $d"; exit 1; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

cat > "$tmp/sv.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
DRNG_ctx drng_algorithm;
int main(void)
{
    unsigned char seed[64], msg[56];
    unsigned char *pk = calloc(1, CRYPTO_PUBLICKEYBYTES);
    unsigned char *sk = calloc(1, CRYPTO_SECRETKEYBYTES);
    unsigned char *sn = calloc(1, CRYPTO_BYTES);
    unsigned long long pkl, skl, snl;
    volatile int local = 0;
    uint64_t sp = (uint64_t)(uintptr_t)&local, v;
    size_t i, stackwords = 0;
    for (i = 0; i < 64; i++) seed[i] = (unsigned char)i;
    for (i = 0; i < 56; i++) msg[i] = (unsigned char)(0xa0 + i);
    init_random_number(&drng_algorithm, seed, 64);
    if (sig_keygen(pk, &pkl, sk, &skl) || sig_sign(sk, skl, msg, 56, sn, &snl))
        return 3;
    for (i = 0; i + 8 <= snl; i++) {      /* qwords in the caller's 4 GiB stack region */
        memcpy(&v, sn + i, 8);
        stackwords += (v >> 32) == (sp >> 32);
    }
    printf("verify=%d stackwords=%zu\n", sig_verify(pk, pkl, sn, snl, msg, 56), stackwords);
    return 0;
}
EOF

FILES="address.c auxfunc.c counter.c hash_sm3.c sm3_drng.c merkle.c octopus.c
randombytes.c sign.c tfors.c thash_sm3_simple.c utils.c utilsx1.c gwots.c
gwotsx1.c SIG_AlgorithmInstance.c drng.c"

fail=0
for l in $SETS; do
    d="$REF/Phoenix-SM3-$l"
    set --
    for f in $FILES; do set -- "$@" "$d/$f"; done
    for c in gcc clang; do
        if [ $c = gcc ]; then cc=$GCC; else cc=$CLANG; fi
        # Submitted Makefile flags: -O3 -std=c99 plus the instance defines.
        "$cc" -O3 -std=c99 -DPARAMS=phoenix-sm3-$l -I"$d" -DALLOW_DEEP_TREES \
            -DSUBMISSION_DRNG -DPARAMNAME="\"Phoenix-SM3-$l\"" -w \
            -o "$tmp/$c-$l" "$tmp/sv.c" "$@" || {
            echo "NOT CONFIRMED sign-19-6: $c build of Phoenix-SM3-$l failed"; exit 1; }
    done
    g=$("$tmp/gcc-$l") || g="error"
    k=$("$tmp/clang-$l") || k="error"
    echo "Phoenix-SM3-$l gcc: $g; clang: $k"
    case $g in
        "verify=0 stackwords=0") ;;
        *) echo "NOT CONFIRMED sign-19-6: GCC control did not self-verify at Phoenix-SM3-$l"; fail=1; continue ;;
    esac
    case $k in
        "verify=-1 stackwords="[1-9]*)
            echo "ATTACK sign-19-6 Phoenix-SM3-$l CONFIRMED: Clang build rejects its own signature, which holds ${k#*stackwords=} stack-address words" ;;
        *) echo "NOT CONFIRMED sign-19-6: Clang build of Phoenix-SM3-$l did not fail as expected"; fail=1 ;;
    esac
done
exit $fail
