#!/bin/sh
# sign-19-3: the AVX2 SM3 address PRF and tweakable hash, scalar and 4-way,
# ignore PK.seed, so AVX2 and reference SM3 derive different keys and reject
# each other's signatures. The reference is the control.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "${NGCC_ROOT:-$here/..}" || exit 2

IMPL="sign-19/Implementations and Test_Vectors/Implementations"
REF="$IMPL/Reference_Implementation"
AVX="$IMPL/Optimized_Implementation/avx2"
CC=${CC:-gcc}
SETS="128f 128s 192f 192s 256f 256s 384f 384s 512f 512s"

grep -q avx2 /proc/cpuinfo 2>/dev/null || { echo "SKIP sign-19-3: no AVX2 CPU"; exit 77; }
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP sign-19-3: $CC not found"; exit 77; }

for l in $SETS; do
    a="$AVX/Phoenix-SM3-$l-avx2"
    grep -qF 'memcpy(buf + SPX_SM3_ADDR_BYTES, ctx->sk_seed, SPX_N);' "$a/hash_sm3.c" &&
    grep -qF 'sm3_xof(out, SPX_N, buf, SPX_SM3_ADDR_BYTES + inblocks*SPX_N);' "$a/thash_sm3_simple.c" &&
    grep -qF 'memcpy(buf0 + SPX_SM3_ADDR_BYTES, ctx->sk_seed, SPX_N);' "$a/hash_sm3x4.c" &&
    grep -qF 'pseudoXOFx4_avx2_aligned(' "$a/thash_sm3_simplex4.c" &&
    grep -qF 'treehashx4(root, auth_path, ctx,' "$a/merkle.c" || {
        echo "NOT CONFIRMED sign-19-3: cited lines changed in $a"; exit 1; }
done

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM

cat > "$tmp/t.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "params.h"
#include "context.h"
#include "hash.h"
#include "thash.h"
#include "SIG_AlgorithmInstance.h"
#include "drng.h"
#ifdef X4
#include "hashx4.h"
#include "thashx4.h"
#endif
DRNG_ctx drng_algorithm;
static void setup(spx_ctx *c, unsigned char ps)
{
    memset(c, 0, sizeof *c);
    memset(c->pub_seed, ps, SPX_N);
    memset(c->sk_seed, 0x5a, SPX_N);
    initialize_hash_function(c);
}
static void io(FILE *f, int wr, unsigned char *b, unsigned long long *n, size_t max)
{
    if (wr) { fwrite(n, sizeof *n, 1, f); fwrite(b, 1, (size_t)*n, f); }
    else if (fread(n, sizeof *n, 1, f) != 1 || *n > max || fread(b, 1, (size_t)*n, f) != *n) exit(4);
}
int main(int argc, char **argv)
{
    unsigned char seed[64], msg[56];
    unsigned char *pk = calloc(1, CRYPTO_PUBLICKEYBYTES), *sk = calloc(1, CRYPTO_SECRETKEYBYTES);
    unsigned char *sn = calloc(1, CRYPTO_BYTES + 64);
    unsigned long long pkl = CRYPTO_PUBLICKEYBYTES, skl, snl;
    size_t i;
    FILE *f;
    for (i = 0; i < 64; i++) seed[i] = (unsigned char)(3 * i + 1);
    for (i = 0; i < 56; i++) msg[i] = (unsigned char)i;
    if (argc > 1 && !strcmp(argv[1], "seed")) {
        /* Same SK.seed, two PK.seed values: equal outputs mean PK.seed is unused. */
        spx_ctx a, b;
        uint32_t addr[8] = {0x01000000u, 0, 0x02000000u, 0x03000000u, 0x04000000u, 0, 0, 0};
        unsigned char in[SPX_N], pa[SPX_N], pb[SPX_N], ta[SPX_N], tb[SPX_N];
        memset(in, 0x33, SPX_N);
        setup(&a, 0x11); setup(&b, 0x22);
        prf_addr(pa, &a, addr); prf_addr(pb, &b, addr);
        thash(ta, in, 1, &a, addr); thash(tb, in, 1, &b, addr);
        printf("prf=%d thash=%d", !memcmp(pa, pb, SPX_N), !memcmp(ta, tb, SPX_N));
#ifdef X4
        {
            uint32_t ax4[32];
            unsigned char o[8][SPX_N];
            for (i = 0; i < 4; i++) memcpy(ax4 + 8 * i, addr, 32);
            prf_addrx4(o[0], o[1], o[2], o[3], &a, ax4);
            prf_addrx4(o[4], o[5], o[6], o[7], &b, ax4);
            printf(" prfx4=%d", !memcmp(o[0], o[4], SPX_N) && !memcmp(o[0], pa, SPX_N));
            thashx4(o[0], o[1], o[2], o[3], in, in, in, in, 1, &a, ax4);
            thashx4(o[4], o[5], o[6], o[7], in, in, in, in, 1, &b, ax4);
            printf(" thashx4=%d", !memcmp(o[0], o[4], SPX_N) && !memcmp(o[0], ta, SPX_N));
        }
#endif
        printf("\n");
        return 0;
    }
    init_random_number(&drng_algorithm, seed, 64);
    if (sig_keygen(pk, &pkl, sk, &skl)) return 3;
    if (argc > 1 && !strcmp(argv[1], "kg")) {
        for (i = 0; i < pkl; i++) printf("%02x", pk[i]);
        printf("\n");
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "sign")) {
        if (sig_sign(sk, skl, msg, 56, sn, &snl)) return 3;
        if (!(f = fopen(argv[2], "wb"))) return 4;
        io(f, 1, pk, &pkl, 0); io(f, 1, sn, &snl, 0); fclose(f);
        printf("self=%d\n", sig_verify(pk, pkl, sn, snl, msg, 56));
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "verify")) {
        if (!(f = fopen(argv[2], "rb"))) return 4;
        io(f, 0, pk, &pkl, CRYPTO_PUBLICKEYBYTES); io(f, 0, sn, &snl, CRYPTO_BYTES + 64); fclose(f);
        printf("verify=%d\n", sig_verify(pk, pkl, sn, snl, msg, 56));
        return 0;
    }
    return 2;
}
EOF

RFILES="address.c auxfunc.c counter.c hash_sm3.c sm3_drng.c merkle.c octopus.c
randombytes.c sign.c tfors.c thash_sm3_simple.c utils.c utilsx1.c gwots.c
gwotsx1.c SIG_AlgorithmInstance.c drng.c"
# Sources and flags of the submitted AVX2 SM3 Makefiles (hard-coded: the harness omits them).
AFILES="address.c auxfunc.c counter.c hash_sm3.c sm3_drng.c hash_sm3x4.c
hash_sm3x8.c merkle.c octopus.c pseudoXOF_avx2.c randombytes.c sign.c tfors.c
thash_sm3_simple.c thash_sm3_simplex8.c thash_sm3_simplex4.c utils.c utilsx1.c
utilsx4.c utilsx8.c gwots.c gwotsx1.c sm3_avx2.c sm3_x4.c sm3_x8.c
SIG_AlgorithmInstance.c drng.c"

build() { # build <ref|avx2> <set>
    if [ "$1" = ref ]; then d="$REF/Phoenix-SM3-$2"; files=$RFILES; extra=""
    else d="$AVX/Phoenix-SM3-$2-avx2"; files=$AFILES; extra="-march=native -DAVX2_OPTIMIZED -DX4"; fi
    set -- "$1" "$2"
    for f in $files; do set -- "$@" "$d/$f"; done
    t="$tmp/$1-$2"; shift 2
    # shellcheck disable=SC2086
    "$CC" -O3 -std=c99 $extra -DPARAMS=phoenix-sm3-${t##*-} -I"$d" -DALLOW_DEEP_TREES \
        -DSUBMISSION_DRNG -DPARAMNAME="\"Phoenix-SM3-${t##*-}\"" -w -o "$t" "$tmp/t.c" "$@"
}

fail=0
for l in $SETS; do
    build ref $l && build avx2 $l || { echo "NOT CONFIRMED sign-19-3: build of Phoenix-SM3-$l failed"; exit 1; }
    rs=$("$tmp/ref-$l" seed); as=$("$tmp/avx2-$l" seed)
    rk=$("$tmp/ref-$l" kg); ak=$("$tmp/avx2-$l" kg)
    n=$(( ${#rk} / 2 ))
    echo "Phoenix-SM3-$l ref: $rs; avx2: $as; same PK.seed: $([ "$(printf %.${n}s "$rk")" = "$(printf %.${n}s "$ak")" ] && echo yes || echo no); same PK.root: $([ "$rk" = "$ak" ] && echo yes || echo no)"
    if [ "$rs" != "prf=0 thash=0" ]; then
        echo "NOT CONFIRMED sign-19-3: reference control at Phoenix-SM3-$l does not use PK.seed"; fail=1; continue
    fi
    if [ "$as" = "prf=1 thash=1 prfx4=1 thashx4=1" ] &&
       [ "$(printf %.${n}s "$rk")" = "$(printf %.${n}s "$ak")" ] && [ "$rk" != "$ak" ]; then
        echo "ATTACK sign-19-3 Phoenix-SM3-$l CONFIRMED: scalar and 4-way AVX2 hashes ignore PK.seed; same seed gives another PK.root"
    else
        echo "NOT CONFIRMED sign-19-3: Phoenix-SM3-$l AVX2 did not behave as cited"; fail=1
    fi
done

# Cross-verification at 128f, with self-verification as the control.
r=$("$tmp/ref-128f" sign "$tmp/r.sig"); a=$("$tmp/avx2-128f" sign "$tmp/a.sig")
x=$("$tmp/avx2-128f" verify "$tmp/r.sig"); y=$("$tmp/ref-128f" verify "$tmp/a.sig")
echo "Phoenix-SM3-128f ref $r, avx2 $a; avx2 on ref signature: $x; ref on avx2 signature: $y"
if [ "$r" = "self=0" ] && [ "$a" = "self=0" ] && [ "$x" = "verify=-1" ] && [ "$y" = "verify=-1" ]; then
    echo "ATTACK sign-19-3 Phoenix-SM3-128f CONFIRMED: each implementation rejects the other's signature"
else
    echo "NOT CONFIRMED sign-19-3: cross-verification at Phoenix-SM3-128f"; fail=1
fi
exit $fail
