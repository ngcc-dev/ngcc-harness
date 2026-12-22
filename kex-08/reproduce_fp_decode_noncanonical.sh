#!/bin/sh
# kex-08-9: Reference and Optimized fp_decode diverge on non-canonical field
# inputs x >= p in NIIKE-lv128 and NIIKE-lv256 (and Additional_Implementation/
# NIIKE-lv128). Reference masks x >= p to 0 (returning 0, which callers
# discard), whereas Optimized calls fp_tomont -> fp_mul3(..., R^2 mod p),
# silently reducing x mod p. NIIKE-lv512 uses modarith in both trees and is
# unaffected.
#   1. Source audit across Ref, Opt, Add, and lv512.
#   2. fp_decode differential on BOTH NIIKE-lv128 and NIIKE-lv256 (canonical
#      controls match; non-multiples p+1, 2p-1, 2^k-1 diverge).
#   3. Full kex_derive_ss_a API test on NIIKE-lv128 across all 4 builds
#      (Ref/Opt x assert/-DNDEBUG) for honest_pkb, pkb_coord0+p, and pkb_all+p.
# Needs gcc and x86-64 BMI2+ADX (for Optimized fp255.S/fp511.S); takes ~10s.
set -u
here=$(cd "$(dirname "$0")" && pwd) || exit 2
cd "${NGCC_ROOT:-$here/..}" || exit 2
ID=kex-08-9
command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
grep -qw bmi2 /proc/cpuinfo 2>/dev/null && grep -qw adx /proc/cpuinfo 2>/dev/null || {
    echo "SKIP $ID: CPU lacks BMI2/ADX for Optimized fp255.S/fp511.S"; exit 77;
}
bad() { echo "NOT CONFIRMED $ID: $1"; exit 1; }

IMPL="kex-08/Implementations and Test_Vectors/Implementations"
REF="$IMPL/Reference_Implementation"
OPT="$IMPL/Optimized_Implementation"
ADD="$IMPL/Additional_Implementation"

# 1. Source verification across Ref, Opt, Add, and lv512
check_ref_fp_decode() {
    f=$1 ln=$2
    [ -f "$f" ] || bad "$f missing"
    tr -d '\r' <"$f" | awk -v ln="$ln" '
        NR == ln && /^fp_decode\(fp_t \*d, const void \*src\)$/ { ok1 = 1 }
        NR > ln && NR <= ln + 20 && /res = \(spint\)-modfsb\(\*d\);/ { ok2 = 1 }
        NR > ln && NR <= ln + 20 && /\(\*d\)\[i\] &= res;/ { ok3 = 1 }
        END { exit (ok1 && ok2 && ok3) ? 0 : 1 }
    ' || bad "$f:$ln missing modfsb/mask fp_decode"
}
check_opt_fp_decode() {
    f=$1
    [ -f "$f" ] || bad "$f missing"
    tr -d '\r' <"$f" | awk '
        NR == 214 && /^void fp_decode\(fp_t \*d, const void \*src\)$/ { ok1 = 1 }
        NR == 216 && /fp_tomont\(d, src\);/ { ok2 = 1 }
        END { exit (ok1 && ok2) ? 0 : 1 }
    ' || bad "$f:214-217 missing void fp_decode -> fp_tomont"
}

check_ref_fp_decode "$REF/NIIKE-lv128/gf/fp.c" 865
check_ref_fp_decode "$REF/NIIKE-lv256/gf/fp.c" 1268
check_ref_fp_decode "$ADD/NIIKE-lv128/gf/fp.c" 865
cmp -s "$REF/NIIKE-lv128/gf/fp.c" "$ADD/NIIKE-lv128/gf/fp.c" || bad "Additional lv128 fp.c differs from Ref"
check_opt_fp_decode "$OPT/NIIKE-lv128/gf/fp.c"
check_opt_fp_decode "$OPT/NIIKE-lv256/gf/fp.c"
check_ref_fp_decode "$REF/NIIKE-lv512/gf/fp.c" 9085
check_ref_fp_decode "$OPT/NIIKE-lv512/gf/fp.c" 9085
grep -q "fp2_decode(&(out->A24.x.list\[i\])," "$REF/NIIKE-lv128/protocols/bundleprotocols_internal.c" ||
    bad "bundleprotocols_internal.c changed"
grep -q "decode_bundlevertex(&pubkey, pkb);" "$REF/ngccapi/KEX_AlgorithmInstance.c" ||
    bad "KEX_AlgorithmInstance.c changed"
echo "source: Ref lv128/lv256 and Add lv128 fp_decode mask x>=p to 0 (return value ignored by decode_bundlevertex/kex_derive_ss_{a,b}); Opt lv128/lv256 fp_decode calls fp_tomont (reduces mod p); lv512 uses modfsb masking in both trees (unaffected)"

tmp=$(mktemp -d) || exit 2
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
ln -s "$PWD/$REF" "$tmp/ref" || exit 2
ln -s "$PWD/$OPT" "$tmp/opt" || exit 2
R="$tmp/ref"
O="$tmp/opt"

# 2. Part A: fp_decode differential on BOTH NIIKE-lv128 and NIIKE-lv256
cat <<'EOF' >"$tmp/fp_diff.c"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "fp.h"

#if BITS == 256
#define BYTES 32
static const uint64_t P_WORDS[4] = {
    0x995C4D86FC6EFFF7ULL, 0x8008F642A9F26F65ULL,
    0x3EDD760148D21A07ULL, 0x53D1C0DEBDC0C1BAULL
};
#define NW 4
#else
#define BYTES 64
static const uint64_t P_WORDS[8] = {
    0x47c166dc811b8e3fULL, 0x4581c51d2a089960ULL,
    0x939ce1b31b9aebfeULL, 0x44ca4184f9080721ULL,
    0x9be1b2613d6d03b7ULL, 0x7efbb63a67acbd8fULL,
    0xa1c444dc3495ee85ULL, 0x62af377936addf63ULL
};
#define NW 8
#endif

static void words_to_le(uint8_t out[BYTES], const uint64_t w[NW])
{
    for (int i = 0; i < NW; i++) {
        for (int b = 0; b < 8; b++) {
            out[8 * i + b] = (uint8_t)(w[i] >> (8 * b));
        }
    }
}

static void add_u64(uint64_t d[NW], const uint64_t a[NW], const uint64_t b[NW])
{
    unsigned __int128 c = 0;
    for (int i = 0; i < NW; i++) {
        c += (unsigned __int128)a[i] + b[i];
        d[i] = (uint64_t)c;
        c >>= 64;
    }
}

static void sub_one(uint64_t d[NW], const uint64_t a[NW])
{
    uint64_t borrow = 1;
    for (int i = 0; i < NW; i++) {
        uint64_t v = a[i];
        d[i] = v - borrow;
        borrow = (v < borrow) ? 1 : 0;
    }
}

static void add_one(uint64_t d[NW], const uint64_t a[NW])
{
    uint64_t carry = 1;
    for (int i = 0; i < NW; i++) {
        uint64_t v = a[i] + carry;
        carry = (v < a[i]) ? 1 : 0;
        d[i] = v;
    }
}

static void print_hex(const uint8_t b[BYTES])
{
    for (int i = BYTES - 1; i >= 0; i--) {
        printf("%02x", b[i]);
    }
}

int main(void)
{
    uint64_t zero[NW] = {0};
    uint64_t one[NW] = {1};
    uint64_t pm1[NW], pp1[NW], two_p[NW], two_pm1[NW], allff[NW];
    sub_one(pm1, P_WORDS);
    add_one(pp1, P_WORDS);
    add_u64(two_p, P_WORDS, P_WORDS);
    sub_one(two_pm1, two_p);
    memset(allff, 0xFF, sizeof allff);

    const char *names[7] = {"0", "1", "p-1", "p", "p+1", "2p-1", "2^k-1"};
    const uint64_t *vecs[7] = {zero, one, pm1, P_WORDS, pp1, two_pm1, allff};

    for (int t = 0; t < 7; t++) {
        uint8_t in[BYTES], out[BYTES];
        words_to_le(in, vecs[t]);
        fp_t x;
        memset(&x, 0xA5, sizeof x);
        memset(out, 0x5A, sizeof out);
#ifdef IS_REF
        uint32_t ret = fp_decode(&x, in);
        fp_encode(out, &x);
        printf("%s ret=0x%08x out=", names[t], ret);
#else
        fp_decode(&x, in);
        fp_encode(out, &x);
        printf("%s ret=void out=", names[t]);
#endif
        print_hex(out);
        printf("\n");
    }
    return 0;
}
EOF

FP_CFLAGS="-O2 -std=gnu99 -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -DRADIX_64"
# shellcheck disable=SC2086
gcc $FP_CFLAGS -DBITS=256 -DIS_REF -I"$R/common/include" -I"$R/gf/include" -I"$R/NIIKE-lv128/precomp/include" \
    "$tmp/fp_diff.c" "$R/NIIKE-lv128/gf/fp.c" -o "$tmp/fp_ref128" >"$tmp/cc_fp1.log" 2>&1 &
# shellcheck disable=SC2086
gcc $FP_CFLAGS -DBITS=256 -I"$O/common/include" -I"$O/NIIKE-lv128/gf/include" -I"$O/NIIKE-lv128/precomp/include" \
    "$tmp/fp_diff.c" "$O/NIIKE-lv128/gf/fp.c" "$O/NIIKE-lv128/gf/fp255.c" "$O/NIIKE-lv128/gf/fp255.S" -o "$tmp/fp_opt128" >"$tmp/cc_fp2.log" 2>&1 &
# shellcheck disable=SC2086
gcc $FP_CFLAGS -DBITS=512 -DIS_REF -I"$R/common/include" -I"$R/gf/include" -I"$R/NIIKE-lv256/precomp/include" \
    "$tmp/fp_diff.c" "$R/NIIKE-lv256/gf/fp.c" -o "$tmp/fp_ref256" >"$tmp/cc_fp3.log" 2>&1 &
# shellcheck disable=SC2086
gcc $FP_CFLAGS -DBITS=512 -I"$O/common/include" -I"$O/NIIKE-lv256/gf/include" -I"$O/NIIKE-lv256/precomp/include" \
    "$tmp/fp_diff.c" "$O/NIIKE-lv256/gf/fp.c" "$O/NIIKE-lv256/gf/fp511.c" "$O/NIIKE-lv256/gf/fp511.S" -o "$tmp/fp_opt256" >"$tmp/cc_fp4.log" 2>&1 &
wait

for b in fp_ref128 fp_opt128 fp_ref256 fp_opt256; do
    [ -x "$tmp/$b" ] || { cat "$tmp/cc_fp"*.log; bad "$b build failed"; }
done

"$tmp/fp_ref128" >"$tmp/out_ref128" || bad "fp_ref128 failed"
"$tmp/fp_opt128" >"$tmp/out_opt128" || bad "fp_opt128 failed"
"$tmp/fp_ref256" >"$tmp/out_ref256" || bad "fp_ref256 failed"
"$tmp/fp_opt256" >"$tmp/out_opt256" || bad "fp_opt256 failed"

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$tmp/out_ref128" "$tmp/out_opt128" "$tmp/out_ref256" "$tmp/out_opt256" <<'PY' || bad "fp_decode differential assertions failed"
import sys

P128 = 0x53d1c0debdc0c1ba3edd760148d21a078008f642a9f26f65995c4d86fc6efff7
P256 = 0x62af377936addf63a1c444dc3495ee857efbb63a67acbd8f9be1b2613d6d03b744ca4184f9080721939ce1b31b9aebfe4581c51d2a08996047c166dc811b8e3f

def parse(fn):
    d = {}
    for line in open(fn):
        name, ret, out = line.strip().split()
        d[name] = (ret.split("=")[1], int(out.split("=")[1], 16))
    return d

for lvl, rfn, ofn, p, bits in [
    ("NIIKE-lv128", sys.argv[1], sys.argv[2], P128, 256),
    ("NIIKE-lv256", sys.argv[3], sys.argv[4], P256, 512),
]:
    rd, od = parse(rfn), parse(ofn)
    inputs = {
        "0": 0, "1": 1, "p-1": p - 1,
        "p": p, "p+1": p + 1, "2p-1": 2 * p - 1, "2^k-1": (1 << bits) - 1,
    }
    for name, val in inputs.items():
        rret, rout = rd[name]
        _, oout = od[name]
        if val < p:
            assert rret == "0xffffffff", f"{lvl} {name}: ref ret={rret}"
            assert rout == val and oout == val, f"{lvl} {name}: canonical mismatch"
        else:
            assert rret == "0x00000000", f"{lvl} {name}: ref ret={rret}"
            assert rout == 0, f"{lvl} {name}: ref did not mask to 0"
            assert oout == (val % p), f"{lvl} {name}: opt did not reduce mod p"
            if val % p != 0:
                assert rout != oout, f"{lvl} {name}: expected divergence"
    print(f"fp_decode {lvl}: canonical (0, 1, p-1) match; p->0 both; non-multiples (p+1, 2p-1, 2^{bits}-1) diverge (Ref=0/ret=0 vs Opt=x mod p)")
PY

# 3. Part B: Full kex_derive_ss_a API test on NIIKE-lv128 across all 4 builds
cat <<'EOF' >"$tmp/kex_drv.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"

DRNG_ctx drng_algorithm;

static const uint64_t P128[4] = {
    0x995C4D86FC6EFFF7ULL, 0x8008F642A9F26F65ULL,
    0x3EDD760148D21A07ULL, 0x53D1C0DEBDC0C1BAULL
};

static void add_p_coord(uint8_t *coord)
{
    unsigned __int128 c = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t v = 0;
        for (int b = 0; b < 8; b++) {
            v |= (uint64_t)coord[8 * i + b] << (8 * b);
        }
        c += (unsigned __int128)v + P128[i];
        uint64_t out = (uint64_t)c;
        c >>= 64;
        for (int b = 0; b < 8; b++) {
            coord[8 * i + b] = (uint8_t)(out >> (8 * b));
        }
    }
    if (c != 0) {
        fprintf(stderr, "unexpected carry adding p\n");
        exit(2);
    }
}

static void write_bin(const char *path, const uint8_t *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(buf, 1, len, f) != len) {
        exit(2);
    }
    fclose(f);
}

static void read_bin(const char *path, uint8_t *buf, size_t len)
{
    FILE *f = fopen(path, "rb");
    if (!f || fread(buf, 1, len, f) != len) {
        exit(2);
    }
    fclose(f);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        return 2;
    }
    unsigned long long pkl = kex_get_pk_len_bytes();
    unsigned long long skl = kex_get_sk_len_bytes();
    unsigned long long ssl = kex_get_ss_len_bytes();
    const char *dir = argv[2];
    char p[512];

    if (strcmp(argv[1], "gen_a") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x42 + i);
        init_random_number(&drng_algorithm, seed, 48);
        uint8_t *pka = calloc(1, pkl), *ska = calloc(1, skl);
        unsigned char st[64]; unsigned long long stl = sizeof st;
        if (kex_init_a(pka, &pkl, ska, &skl, st, &stl) != 0) return 2;
        snprintf(p, sizeof p, "%s/pka.bin", dir); write_bin(p, pka, pkl);
        snprintf(p, sizeof p, "%s/ska.bin", dir); write_bin(p, ska, skl);
        return 0;
    }

    if (strcmp(argv[1], "gen_b") == 0) {
        unsigned char seed[48];
        for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x82 + i);
        init_random_number(&drng_algorithm, seed, 48);
        uint8_t *pkb = calloc(1, pkl), *skb = calloc(1, skl);
        unsigned char st[64]; unsigned long long stl = sizeof st;
        if (kex_init_b(pkb, &pkl, skb, &skl, st, &stl) != 0) return 2;
        uint8_t *pkb_c0 = malloc(pkl), *pkb_all = malloc(pkl);
        memcpy(pkb_c0, pkb, pkl);
        memcpy(pkb_all, pkb, pkl);
        add_p_coord(pkb_c0);
        for (unsigned long long off = 0; off < pkl; off += 32) {
            add_p_coord(pkb_all + off);
        }
        snprintf(p, sizeof p, "%s/skb.bin", dir); write_bin(p, skb, skl);
        snprintf(p, sizeof p, "%s/pkb_honest.bin", dir); write_bin(p, pkb, pkl);
        snprintf(p, sizeof p, "%s/pkb_c0.bin", dir); write_bin(p, pkb_c0, pkl);
        snprintf(p, sizeof p, "%s/pkb_all.bin", dir); write_bin(p, pkb_all, pkl);
        printf("GEN pkl=%llu skl=%llu ssl=%llu\n", pkl, skl, ssl);
        return 0;
    }

    if (strcmp(argv[1], "ssb") == 0) {
        uint8_t *pka = calloc(1, pkl), *skb = calloc(1, skl), *ssb = calloc(1, ssl);
        snprintf(p, sizeof p, "%s/pka.bin", dir); read_bin(p, pka, pkl);
        snprintf(p, sizeof p, "%s/skb.bin", dir); read_bin(p, skb, skl);
        if (kex_derive_ss_b(skb, skl, pka, pkl, NULL, 0, NULL, 0, ssb, &ssl) != 0) return 2;
        snprintf(p, sizeof p, "%s/ssb.bin", dir); write_bin(p, ssb, ssl);
        return 0;
    }

    if (strcmp(argv[1], "derive") == 0 && argc == 4) {
        const char *mode = argv[3];
        uint8_t *ska = calloc(1, skl), *pkb = calloc(1, pkl);
        uint8_t *ssb = calloc(1, ssl), *ssa = calloc(1, ssl);
        snprintf(p, sizeof p, "%s/ska.bin", dir); read_bin(p, ska, skl);
        snprintf(p, sizeof p, "%s/pkb_%s.bin", dir, mode); read_bin(p, pkb, pkl);
        snprintf(p, sizeof p, "%s/ssb.bin", dir); read_bin(p, ssb, ssl);
        int rc = kex_derive_ss_a(ska, skl, pkb, pkl, NULL, 0, NULL, 0, ssa, &ssl);
        int eq_honest = (memcmp(ssa, ssb, ssl) == 0);
        int all_zero = 1;
        for (unsigned long long i = 0; i < ssl; i++) {
            if (ssa[i] != 0) {
                all_zero = 0;
                break;
            }
        }
        printf("rc=%d eq_honest=%d all_zero=%d\n", rc, eq_honest, all_zero);
        return 0;
    }
    return 2;
}
EOF

build_ref_kex() {
    out=$1 extra=$2
    s=""
    for f in common/drng.c gf/bundle_fp2.c ec/bundle_ec.c ec/bundle_kps.c ec/bundle_xisog.c ec/bundle_xeval.c \
        ec/bundle_poly-mul.c ec/bundle_poly-redc.c ec/ec.c protocols/bundleprotocols.c ngccapi/KEX_AlgorithmInstance.c \
        NIIKE-lv128/precomp/torsion_constants.c NIIKE-lv128/precomp/protocol_constants.c \
        NIIKE-lv128/precomp/bundleprotocol_constants.c NIIKE-lv128/gf/fp.c NIIKE-lv128/gf/fp2.c \
        NIIKE-lv128/ec/bundle_dac.c NIIKE-lv128/protocols/bundleprotocols_internal.c; do
        s="$s $R/$f"
    done
    # shellcheck disable=SC2086
    gcc -O3 $extra -std=gnu99 -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -DRADIX_64 \
        -I"$R/NIIKE-lv128/ngccapi/include" -I"$R/common/include" -I"$R/gf/include" -I"$R/NIIKE-lv128/precomp/include" \
        -I"$R/NIIKE-lv128/ec/include" -I"$R/ec/include" -I"$R/NIIKE-lv128/protocols/include" -I"$R/protocols/include" \
        -o "$tmp/$out" "$tmp/kex_drv.c" $s >"$tmp/cc_$out.log" 2>&1
}

build_opt_kex() {
    out=$1 extra=$2
    s=""
    for f in common/drng.c ec/bundle_ec.c ec/bundle_kps.c ec/bundle_xisog.c ec/bundle_xeval.c \
        ec/bundle_poly-mul.c ec/bundle_poly-redc.c ec/ec.c protocols/bundleprotocols.c ngccapi/KEX_AlgorithmInstance.c \
        NIIKE-lv128/precomp/torsion_constants.c NIIKE-lv128/precomp/protocol_constants.c \
        NIIKE-lv128/precomp/bundleprotocol_constants.c NIIKE-lv128/gf/fp.c NIIKE-lv128/gf/fp2.c \
        NIIKE-lv128/gf/bundle_fp2.c NIIKE-lv128/gf/fp255.c NIIKE-lv128/gf/fp255.S \
        NIIKE-lv128/ec/bundle_dac.c NIIKE-lv128/protocols/bundleprotocols_internal.c; do
        s="$s $O/$f"
    done
    # shellcheck disable=SC2086
    gcc -O3 $extra -std=gnu99 -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types -DRADIX_64 \
        -I"$O/NIIKE-lv128/ngccapi/include" -I"$O/common/include" -I"$O/NIIKE-lv128/gf/include" -I"$O/NIIKE-lv128/precomp/include" \
        -I"$O/NIIKE-lv128/ec/include" -I"$O/ec/include" -I"$O/NIIKE-lv128/protocols/include" -I"$O/protocols/include" \
        -o "$tmp/$out" "$tmp/kex_drv.c" $s >"$tmp/cc_$out.log" 2>&1
}

build_ref_kex kex_ref_assert "" &
build_ref_kex kex_ref_ndebug "-DNDEBUG" &
build_opt_kex kex_opt_assert "" &
build_opt_kex kex_opt_ndebug "-DNDEBUG" &
wait

for b in kex_ref_assert kex_ref_ndebug kex_opt_assert kex_opt_ndebug; do
    [ -x "$tmp/$b" ] || { cat "$tmp/cc_$b.log"; bad "$b build failed"; }
done

ulimit -s 16384 2>/dev/null
ulimit -c 0 2>/dev/null
"$tmp/kex_opt_ndebug" gen_a "$tmp" &
"$tmp/kex_opt_ndebug" gen_b "$tmp" &
wait
[ -f "$tmp/pka.bin" ] && [ -f "$tmp/pkb_honest.bin" ] || bad "lv128 keygen failed"
"$tmp/kex_opt_ndebug" ssb "$tmp" || bad "lv128 ssb derivation failed"

run_case() {
    bin=$1 mode=$2 tag=$3
    out=$( (ulimit -c 0 2>/dev/null; exec "$tmp/$bin" derive "$tmp" "$mode") 2>"$tmp/err_$tag" )
    rc=$?
    if [ -n "$out" ]; then
        echo "$tag exit=$rc $out" >"$tmp/res_$tag"
    else
        echo "$tag exit=$rc" >"$tmp/res_$tag"
    fi
}

for b in kex_ref_assert kex_ref_ndebug kex_opt_assert kex_opt_ndebug; do
    for m in honest c0 all; do
        run_case "$b" "$m" "${b}_${m}" &
    done
done
wait

for b in kex_ref_assert kex_ref_ndebug kex_opt_assert kex_opt_ndebug; do
    for m in honest c0 all; do
        line=$(cat "$tmp/res_${b}_${m}")
        echo "kex_lv128: $line"
        case "${b}_${m}" in
            *_honest)
                echo "$line" | grep -q "exit=0 rc=0 eq_honest=1 all_zero=0$" || bad "${b}_${m}: $line" ;;
            kex_opt_*_c0|kex_opt_*_all)
                echo "$line" | grep -q "exit=0 rc=0 eq_honest=1 all_zero=0$" || bad "${b}_${m}: $line" ;;
            kex_ref_assert_c0)
                echo "$line" | grep -q "exit=134$" || bad "${b}_${m}: expected SIGABRT (exit=134), got $line" ;;
            kex_ref_ndebug_c0)
                echo "$line" | grep -q "exit=0 rc=0 eq_honest=0 all_zero=0$" || bad "${b}_${m}: $line" ;;
            kex_ref_*_all)
                echo "$line" | grep -q "exit=0 rc=0 eq_honest=0 all_zero=1$" || bad "${b}_${m}: $line" ;;
        esac
    done
done

echo "ATTACK $ID NIIKE fp_decode non-canonical divergence CONFIRMED: lv128 & lv256 Ref masks x>=p to 0 while Opt reduces mod p; lv128 kex_derive_ss_a diverges on pkb_coord0+p (Opt=honest ss_b vs Ref assert=SIGABRT / NDEBUG=different ss) and pkb_all+p (Opt=honest ss_b vs Ref assert & NDEBUG=00..00 with rc=0)"
exit 0
