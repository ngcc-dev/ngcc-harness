#!/usr/bin/env sh
# hash-34-3 (GH #361): Optimized WChain-V1 AVX2 (wchain_v1_compress4_avx2) and
# AVX-512 (wchain_v1_compress8_avx512) compression functions in byte-identical
# Optimized_Implementation/WChain-V1-512/wchain_c.c and
# Optimized_Implementation/WChain-V2-1024/wchain_c.c execute 20 rounds (0..19)
# with B_hat_20 feed-forward instead of the specified 18 rounds (0..17) with
# B_hat_18 feed-forward.
#
# Verifies:
#   1. Source and provenance audit across all 5 WChain trees:
#      - Optimized WChain-V1-512 == Optimized WChain-V2-1024 (byte-identical);
#      - Optimized WChain-V1-512-avxopt differs by ONLY those 6 lines;
#      - Reference WChain-V1-512 == Reference WChain-V2-1024 (loops 1..18);
#      - Public exports in wchain_c.h; CryptHash() calls scalar only and
#        build_kat.sh compiles with -flto.
#   2. Built-in selftest_simd(): fails on Optimized WChain-V1-512 and
#      WChain-V2-1024, passes on WChain-V1-512-avxopt and Reference.
#   3. 64-lane differential checks (AVX2 always; AVX-512F when CPU supports it):
#      - Optimized WChain-V1-512 & WChain-V2-1024 V1 SIMD diverge from 18-round
#        scalar on 64/64 lanes and match 20-round scalar (B_hat_20) on 64/64;
#      - V2 SIMD matches 24-round scalar on 64/64 lanes;
#      - WChain-V1-512-avxopt and Reference V1 SIMD match 18-round scalar on
#        64/64 lanes;
#      - Single-message CryptHash() matches across all trees and -flto dead-
#        strips the SIMD symbols.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=hash-34-3
bad() { printf 'NOT CONFIRMED %s: %s\n' "$ID" "$1"; exit 1; }

command -v gcc >/dev/null 2>&1 || { printf 'SKIP %s: gcc unavailable\n' "$ID"; exit 77; }
command -v python3 >/dev/null 2>&1 || { printf 'SKIP %s: python3 unavailable\n' "$ID"; exit 77; }
case "$(uname -m)" in x86_64|amd64) ;; *) printf 'SKIP %s: x86-64 only\n' "$ID"; exit 77 ;; esac
grep -qw avx2 /proc/cpuinfo 2>/dev/null || { printf 'SKIP %s: AVX2 CPU required\n' "$ID"; exit 77; }
HAS_AVX512=0
if grep -qw avx512f /proc/cpuinfo 2>/dev/null; then
    HAS_AVX512=1
fi

IMPL="$ROOT/hash-34/WChain/Implementations and Test_Vectors/Implementations"
OPT_V1="$IMPL/Optimized_Implementation/WChain-V1-512"
OPT_V2="$IMPL/Optimized_Implementation/WChain-V2-1024"
AVXOPT="$IMPL/Optimized_Implementation/WChain-V1-512-avxopt"
REF_V1="$IMPL/Reference_Implementation/WChain-V1-512"
REF_V2="$IMPL/Reference_Implementation/WChain-V2-1024"

for d in "$OPT_V1" "$OPT_V2" "$AVXOPT" "$REF_V1" "$REF_V2"; do
    [ -f "$d/wchain_c.c" ] && [ -f "$d/wchain_c.h" ] || bad "missing wchain_c.{c,h} in $d"
done

# 1. Source and provenance audit across all 5 trees
cmp -s "$OPT_V1/wchain_c.c" "$OPT_V2/wchain_c.c" || bad "Optimized WChain-V1-512 and WChain-V2-1024 wchain_c.c differ"
cmp -s "$REF_V1/wchain_c.c" "$REF_V2/wchain_c.c" || bad "Reference WChain-V1-512 and WChain-V2-1024 wchain_c.c differ"
cmp -s "$OPT_V1/wchain_c.h" "$OPT_V2/wchain_c.h" || bad "Optimized V1/V2 wchain_c.h differ"
cmp -s "$OPT_V1/wchain_c.h" "$AVXOPT/wchain_c.h" || bad "Optimized V1 and avxopt wchain_c.h differ"

grep -qF 'void wchain_v1_compress4_avx2(' "$OPT_V1/wchain_c.h" &&
grep -qF 'void wchain_v1_compress8_avx512(' "$OPT_V1/wchain_c.h" &&
grep -qF '#define WCHAIN_V1_ROUNDS 18' "$OPT_V1/wchain_c.c" &&
grep -qF 'return wchain_crypt_hash_c(' "$OPT_V1/CryptHash_AlgorithmInstance.c" &&
{ [ ! -f "$OPT_V1/build_kat.sh" ] || grep -qF -- '-flto' "$OPT_V1/build_kat.sh"; } &&
grep -qF 'for (int j = 1; j <= WCHAIN_V1_ROUNDS; ++j)' "$REF_V1/wchain_c.c" ||
    bad "expected source structure in WChain trees differs"

# Confirm WChain-V1-512/wchain_c.c vs WChain-V1-512-avxopt/wchain_c.c differs by ONLY the 6 extra-round/feed-forward lines
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$OPT_V1/wchain_c.c" "$AVXOPT/wchain_c.c" <<'PY'
import difflib, sys

a = open(sys.argv[1], encoding="utf-8").read().splitlines()
b = open(sys.argv[2], encoding="utf-8").read().splitlines()
sm = difflib.SequenceMatcher(None, a, b)
diffs = [op for op in sm.get_opcodes() if op[0] != "equal"]
assert len(diffs) == 4, f"expected 4 edit spans (2 per SIMD function), got {len(diffs)}: {diffs}"

expected_removed = [
    [
        "    mef_v1_xor_256(b0, b2, b1); round_v1_inject_256(x, b0, 18);",
        "    mef_v1_xor_256(b1, b0, b2); round_v1_inject_256(x, b1, 19);",
        "    mef_v1_xor_256(b2, b1, b0);",
    ],
    [
        "        __m256i h = _mm256_xor_si256(_mm256_xor_si256(x[i], b2[i]), vv[i]);",
    ],
    [
        "    mef_v1_xor_512(b0, b2, b1); round_v1_inject_512(x, b0, 18);",
        "    mef_v1_xor_512(b1, b0, b2); round_v1_inject_512(x, b1, 19);",
        "    mef_v1_xor_512(b2, b1, b0);",
    ],
    [
        "        __m512i h = _mm512_xor_si512(_mm512_xor_si512(x[i], b2[i]), vv[i]);",
    ],
]
expected_added = [
    ["    mef_v1_xor_256(b0, b2, b1);"],
    ["        __m256i h = _mm256_xor_si256(_mm256_xor_si256(x[i], b0[i]), vv[i]);"],
    ["    mef_v1_xor_512(b0, b2, b1);"],
    ["        __m512i h = _mm512_xor_si512(_mm512_xor_si512(x[i], b0[i]), vv[i]);"],
]
for idx, (tag, i1, i2, j1, j2) in enumerate(diffs):
    assert a[i1:i2] == expected_removed[idx], f"span {idx} removed mismatch: {a[i1:i2]}"
    assert b[j1:j2] == expected_added[idx], f"span {idx} added mismatch: {b[j1:j2]}"
PY

printf 'source_audit: OK (Opt V1==V2 byte-identical; Opt V1 vs V1-avxopt differs by ONLY the 6 round-18/19 + b2->b0 lines; Ref V1==V2 clean; CryptHash scalar-only)\n'

tmp=$(mktemp -d "${TMPDIR:-/tmp}/hash34_3.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

# 2. Built-in selftest_simd() check via thin wrapper (skips long run_bench)
cat >"$tmp/selftest_wrap.c" <<'C'
#include <stdio.h>
#define main wchain_orig_main
#include "wchain_c.c"
#undef main

int main(void) {
    int ok = selftest_simd();
    printf("selftest_simd=%s (avx2=%d avx512f=%d)\n",
           ok ? "PASS" : "FAIL", cpu_has_avx2(), cpu_has_avx512f());
    return ok ? 0 : 1;
}
C

run_selftest() {
    label=$1 dir=$2 expect=$3
    gcc -O2 -w -I"$dir" "$tmp/selftest_wrap.c" -o "$tmp/st_$label"
    set +e
    out=$("$tmp/st_$label")
    rc=$?
    set -e
    printf 'selftest[%s]: %s\n' "$label" "$out"
    if [ "$expect" = "fail" ]; then
        [ "$rc" -ne 0 ] || bad "expected selftest_simd() to FAIL on $label"
    else
        [ "$rc" -eq 0 ] || bad "expected selftest_simd() to PASS on $label"
    fi
}

run_selftest opt_v1 "$OPT_V1" fail
run_selftest opt_v2 "$OPT_V2" fail
run_selftest avxopt "$AVXOPT" pass
run_selftest ref_v1 "$REF_V1" pass

# 3. 64-lane differential driver (18-round scalar vs 20-round scalar vs AVX2/AVX-512 + V2 + CryptHash)
cat >"$tmp/diff_drv.c" <<'C'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "wchain_c.h"

#define LANES 64

static const uint16_t REF_PI16[24] = {
    0x243f, 0x6a88, 0x85a3, 0x08d3, 0x1319, 0x8a2e,
    0x0370, 0x7344, 0xa409, 0x3822, 0x299f, 0x31d0,
    0x082e, 0xfa98, 0xec4e, 0x6c89, 0x4528, 0x21e6,
    0x38d0, 0x1377, 0xbe54, 0x66cf, 0x34e9, 0x0c6c,
};

static inline uint64_t rotl64_ref(uint64_t x, int n) {
    n &= 63;
    return n == 0 ? x : ((x << n) | (x >> (64 - n)));
}

static uint64_t load64_be_ref(const uint8_t *p) {
    uint64_t x = 0;
    for (int i = 0; i < 8; ++i) x = (x << 8) | (uint64_t)p[i];
    return x;
}

static void sbox9_ref(uint64_t x[9]) {
    uint64_t a[9];
    memcpy(a, x, sizeof(a));
    for (int i = 0; i < 9; ++i) x[i] = a[i] ^ (a[(i + 1) % 9] | ~a[(i + 2) % 9]);
}

static void pi_mix_v1_ref(uint64_t x[9]) {
    const uint64_t a0 = x[0], a1 = x[1], a2 = x[2], a3 = x[3], a4 = x[4];
    const uint64_t a5 = x[5], a6 = x[6], a7 = x[7], a8 = x[8];
    x[0] = rotl64_ref(a0, 5)  ^ rotl64_ref(a4, 22) ^ rotl64_ref(a8, 3)  ^ rotl64_ref(a3, 28) ^ rotl64_ref(a1, 27);
    x[1] = rotl64_ref(a4, 39) ^ rotl64_ref(a8, 59) ^ rotl64_ref(a3, 45) ^ rotl64_ref(a7, 3)  ^ rotl64_ref(a5, 9);
    x[2] = rotl64_ref(a8, 54) ^ rotl64_ref(a3, 6)  ^ rotl64_ref(a7, 20) ^ rotl64_ref(a2, 8)  ^ rotl64_ref(a0, 48);
    x[3] = a3                 ^ rotl64_ref(a7, 57) ^ rotl64_ref(a2, 55) ^ rotl64_ref(a6, 46) ^ rotl64_ref(a4, 28);
    x[4] = rotl64_ref(a7, 61) ^ rotl64_ref(a2, 38) ^ a6                 ^ rotl64_ref(a1, 44) ^ rotl64_ref(a8, 52);
    x[5] = rotl64_ref(a2, 29) ^ rotl64_ref(a6, 10) ^ rotl64_ref(a1, 37) ^ rotl64_ref(a5, 19) ^ rotl64_ref(a3, 7);
    x[6] = rotl64_ref(a6, 56) ^ rotl64_ref(a1, 5)  ^ rotl64_ref(a5, 50) ^ rotl64_ref(a0, 27) ^ rotl64_ref(a7, 13);
    x[7] = rotl64_ref(a1, 40) ^ rotl64_ref(a5, 10) ^ rotl64_ref(a0, 11) ^ rotl64_ref(a4, 54) ^ rotl64_ref(a2, 14);
    x[8] = rotl64_ref(a5, 3)  ^ rotl64_ref(a0, 38) ^ rotl64_ref(a4, 36) ^ rotl64_ref(a8, 17) ^ rotl64_ref(a6, 13);
}

static void mef_v1_xor_ref(uint64_t out[9], const uint64_t prev1[9], const uint64_t prev2[9]) {
    static const int rot[9] = {0, 1, 10, 20, 25, 32, 41, 46, 50};
    uint64_t a[9];
    for (int i = 0; i < 9; ++i) a[i] = rotl64_ref(prev1[i], rot[i]);
    for (int i = 0; i < 9; ++i) out[i] = (a[i] ^ (a[(i + 1) % 9] | ~a[(i + 2) % 9])) ^ prev2[i];
}

static void v1_compress_nrounds_ref(uint64_t out[9], const uint64_t v[9], const uint8_t block[144], int rounds) {
    uint64_t b[25][9], x[9];
    for (int i = 0; i < 9; ++i) {
        b[0][i] = load64_be_ref(block + 8 * i);
        b[1][i] = load64_be_ref(block + 72 + 8 * i);
        x[i] = v[i];
    }
    for (int r = 2; r <= rounds; ++r) mef_v1_xor_ref(b[r], b[r - 1], b[r - 2]);
    for (int r = 0; r < rounds; ++r) {
        for (int i = 0; i < 9; ++i) x[i] ^= b[r][i] ^ ((uint64_t)REF_PI16[r] << i);
        sbox9_ref(x);
        pi_mix_v1_ref(x);
    }
    for (int i = 0; i < 9; ++i) out[i] = x[i] ^ b[rounds][i] ^ v[i];
}

static uint64_t splitmix64(uint64_t *st) {
    uint64_t z = (*st += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const char *label = argv[1];
    int expect_bug = (strcmp(argv[2], "bug") == 0);

    __builtin_cpu_init();
    int has_avx2 = __builtin_cpu_supports("avx2") != 0;
    int has_avx512 = __builtin_cpu_supports("avx512f") != 0;
    if (!has_avx2) return 77;

    uint64_t st = 0x2026122200000361ULL;
    static uint64_t v1[LANES][9], v2[LANES][18];
    static uint8_t b1[LANES][144], b2[LANES][288];
    static uint64_t sc1_18[LANES][9], ref1_18[LANES][9], ref1_20[LANES][9], sc2_24[LANES][18];

    int scalar_18_ok = 0;
    for (int lane = 0; lane < LANES; ++lane) {
        for (int i = 0; i < 9; ++i) v1[lane][i] = splitmix64(&st);
        for (int i = 0; i < 18; ++i) v2[lane][i] = splitmix64(&st);
        for (int i = 0; i < 144; ++i) b1[lane][i] = (uint8_t)splitmix64(&st);
        for (int i = 0; i < 288; ++i) b2[lane][i] = (uint8_t)splitmix64(&st);

        wchain_v1_compress_c(sc1_18[lane], v1[lane], b1[lane]);
        v1_compress_nrounds_ref(ref1_18[lane], v1[lane], b1[lane], 18);
        v1_compress_nrounds_ref(ref1_20[lane], v1[lane], b1[lane], 20);
        wchain_v2_compress_c(sc2_24[lane], v2[lane], b2[lane]);
        if (memcmp(sc1_18[lane], ref1_18[lane], sizeof(sc1_18[lane])) == 0) scalar_18_ok++;
    }

    int avx2_v1_eq18 = 0, avx2_v1_eq20 = 0, avx2_v2_eq24 = 0;
    for (int base = 0; base < LANES; base += 4) {
        uint64_t out1[4][9], out2[4][18];
        wchain_v1_compress4_avx2(out1, &v1[base], &b1[base]);
        wchain_v2_compress4_avx2(out2, &v2[base], &b2[base]);
        for (int k = 0; k < 4; ++k) {
            if (memcmp(out1[k], sc1_18[base + k], sizeof(out1[k])) == 0) avx2_v1_eq18++;
            if (memcmp(out1[k], ref1_20[base + k], sizeof(out1[k])) == 0) avx2_v1_eq20++;
            if (memcmp(out2[k], sc2_24[base + k], sizeof(out2[k])) == 0) avx2_v2_eq24++;
        }
    }

    int avx512_v1_eq18 = -1, avx512_v1_eq20 = -1, avx512_v2_eq24 = -1;
    if (has_avx512) {
        avx512_v1_eq18 = 0;
        avx512_v1_eq20 = 0;
        avx512_v2_eq24 = 0;
        for (int base = 0; base < LANES; base += 8) {
            uint64_t out1[8][9], out2[8][18];
            wchain_v1_compress8_avx512(out1, &v1[base], &b1[base]);
            wchain_v2_compress8_avx512(out2, &v2[base], &b2[base]);
            for (int k = 0; k < 8; ++k) {
                if (memcmp(out1[k], sc1_18[base + k], sizeof(out1[k])) == 0) avx512_v1_eq18++;
                if (memcmp(out1[k], ref1_20[base + k], sizeof(out1[k])) == 0) avx512_v1_eq20++;
                if (memcmp(out2[k], sc2_24[base + k], sizeof(out2[k])) == 0) avx512_v2_eq24++;
            }
        }
    }

    /* Hash digest check (V1 & V2 single-message API) */
    uint8_t msg[300], d1[64], d2[128];
    for (int i = 0; i < 300; ++i) msg[i] = (uint8_t)(i * 37 + 11);
    if (wchain_crypt_hash_c(512, msg, 300ull * 8ull, d1) != 0) return 3;
    if (wchain_crypt_hash_c(1024, msg, 300ull * 8ull, d2) != 0) return 4;

    printf("diff[%s]: scalar_v1_eq18=%d/%d avx2(v1_eq18=%d/%d v1_eq20=%d/%d v2_eq24=%d/%d)",
           label, scalar_18_ok, LANES,
           avx2_v1_eq18, LANES, avx2_v1_eq20, LANES, avx2_v2_eq24, LANES);
    if (has_avx512) {
        printf(" avx512(v1_eq18=%d/%d v1_eq20=%d/%d v2_eq24=%d/%d)",
               avx512_v1_eq18, LANES, avx512_v1_eq20, LANES, avx512_v2_eq24, LANES);
    } else {
        printf(" avx512=SKIP(no_avx512f)");
    }
    printf(" hash_v1_head=%02x%02x%02x%02x hash_v2_head=%02x%02x%02x%02x\n",
           d1[0], d1[1], d1[2], d1[3], d2[0], d2[1], d2[2], d2[3]);

    if (scalar_18_ok != LANES || avx2_v2_eq24 != LANES) return 1;
    if (has_avx512 && avx512_v2_eq24 != LANES) return 1;

    if (expect_bug) {
        if (avx2_v1_eq18 != 0 || avx2_v1_eq20 != LANES) return 1;
        if (has_avx512 && (avx512_v1_eq18 != 0 || avx512_v1_eq20 != LANES)) return 1;
    } else {
        if (avx2_v1_eq18 != LANES || avx2_v1_eq20 != 0) return 1;
        if (has_avx512 && (avx512_v1_eq18 != LANES || avx512_v1_eq20 != 0)) return 1;
    }
    return 0;
}
C

CFLAGS_SIMD="-O2 -mavx2 -DWCHAIN_NO_MAIN -w"
if [ "$HAS_AVX512" -eq 1 ]; then
    CFLAGS_SIMD="-O2 -mavx2 -mavx512f -DWCHAIN_NO_MAIN -w"
fi

run_diff() {
    label=$1 dir=$2 mode=$3
    # shellcheck disable=SC2086
    gcc $CFLAGS_SIMD -I"$dir" "$tmp/diff_drv.c" "$dir/wchain_c.c" -o "$tmp/diff_$label"
    out=$("$tmp/diff_$label" "$label" "$mode") || bad "differential check failed for $label ($mode)"
    printf '%s\n' "$out"
    printf '%s\n' "$out" | sed -n 's/.*\(hash_v1_head=.*\)/\1/p' >"$tmp/hash_$label"
}

run_diff opt_v1 "$OPT_V1" bug
run_diff opt_v2 "$OPT_V2" bug
run_diff avxopt "$AVXOPT" clean
run_diff ref_v1 "$REF_V1" clean

# Confirm single-message CryptHash digests match across all four builds
for lbl in opt_v2 avxopt ref_v1; do
    cmp -s "$tmp/hash_opt_v1" "$tmp/hash_$lbl" || bad "single-message CryptHash digest mismatch between opt_v1 and $lbl"
done

# 4. Verify -flto dead-stripping of SIMD symbols in CryptHash build (as in build_kat.sh)
cat >"$tmp/crypthash_check.c" <<'C'
#include <stdio.h>
#include <stdint.h>
#include "CryptHash_AlgorithmInstance.h"

int main(void) {
    uint8_t msg[3] = {'a', 'b', 'c'};
    uint8_t out[64];
    if (CryptHash(512, msg, 24, out) != 0) return 1;
    printf("%02x%02x%02x%02x\n", out[0], out[1], out[2], out[3]);
    return 0;
}
C
gcc -O3 -march=x86-64 -mavx2 -flto -DWCHAIN_NO_MAIN -w -I"$OPT_V1" \
    "$tmp/crypthash_check.c" "$OPT_V1/CryptHash_AlgorithmInstance.c" "$OPT_V1/wchain_c.c" \
    -o "$tmp/ch_opt_v1"
gcc -O3 -march=x86-64 -mavx2 -flto -DWCHAIN_NO_MAIN -w -I"$AVXOPT" \
    "$tmp/crypthash_check.c" "$AVXOPT/CryptHash_AlgorithmInstance.c" "$AVXOPT/wchain_c.c" \
    -o "$tmp/ch_avxopt"
h_opt=$("$tmp/ch_opt_v1")
h_fix=$("$tmp/ch_avxopt")
[ "$h_opt" = "$h_fix" ] || bad "CryptHash('abc') mismatch: opt=$h_opt avxopt=$h_fix"
if command -v nm >/dev/null 2>&1; then
    if nm "$tmp/ch_opt_v1" 2>/dev/null | grep -q 'wchain_v1_compress[48]_avx'; then
        bad "expected -flto CryptHash binary to dead-strip SIMD compression symbols"
    fi
fi
printf 'crypthash_lto_control: OK (CryptHash("abc") head=%s identical; SIMD symbols dead-stripped under -flto)\n' "$h_opt"

if [ "$HAS_AVX512" -eq 1 ]; then
    simd_desc="AVX2 and AVX-512F"
else
    simd_desc="AVX2 (AVX-512F skipped on non-AVX-512F CPU)"
fi
printf 'CONFIRMED %s: Optimized WChain-V1-512 and WChain-V2-1024 %s V1 SIMD fail selftest_simd() and diverge from 18-round scalar on 64/64 lanes (matching 20-round scalar with B_hat_20 on 64/64); WChain-V1-512-avxopt, Reference, V2 SIMD, and CryptHash controls all pass\n' \
    "$ID" "$simd_desc"
exit 0
