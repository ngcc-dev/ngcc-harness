#!/bin/sh
# kem-38-12: UVW-KEM decapsulation leaks unzeroed expanded secret keys
# (temp_sk, sizeof(private_key_t)) and kem_ciphertext_t buffers (kct) on
# rejected ciphertexts across all six Reference and Optimized trees
# (UVW-KEM-128, -256, -512), with 0 retries / 0 GU_I1 allocations.
# Also verifies src/ and include/ are byte-identical between Reference and
# Optimized while CMakeLists.txt differs (-march=native), and tests a patched
# UVW-KEM-128 control leaking 0 B on honest, bad_c2, and rand_ct paths.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-38-12
bad() { printf 'FAIL %s: %s\n' "$ID" "$1" >&2; exit 1; }

command -v gcc >/dev/null 2>&1 || { printf 'SKIP %s: gcc unavailable\n' "$ID"; exit 77; }

# 1. Static source and Ref/Opt provenance checks across all 6 trees
for L in 128 256 512; do
    ref="$ROOT/kem-38/Implementations/Reference_Implementation/UVW-KEM-$L"
    opt="$ROOT/kem-38/Implementations/Optimized_Implementation/UVW-KEM-$L"
    [ -d "$ref" ] && [ -d "$opt" ] || bad "UVW-KEM-$L directories missing"
    diff -rq "$ref/src" "$opt/src" >/dev/null 2>&1 || bad "UVW-KEM-$L Ref/Opt src/ differ"
    diff -rq "$ref/include" "$opt/include" >/dev/null 2>&1 || bad "UVW-KEM-$L Ref/Opt include/ differ"
    if diff -q "$ref/CMakeLists.txt" "$opt/CMakeLists.txt" >/dev/null 2>&1; then
        bad "UVW-KEM-$L Ref/Opt CMakeLists.txt unexpectedly identical"
    fi
    grep -Fq -- '-march=native' "$opt/CMakeLists.txt" || bad "UVW-KEM-$L Opt CMakeLists.txt lacks -march=native"

    src="$ref/src/KEM_AlgorithmInstance.c"
    grep -Fq 'kem_ciphertext_t *kct = (kem_ciphertext_t *)malloc(sizeof(kem_ciphertext_t));' "$src" ||
        bad "UVW-KEM-$L missing kct malloc in kem_dec"
    grep -Fq 'private_key_t *temp_sk = (private_key_t *)malloc(sizeof(private_key_t));' "$src" ||
        bad "UVW-KEM-$L missing temp_sk malloc in uvw_pke_dec"
    grep -Fq 'if (num_I < k1)' "$src" || bad "UVW-KEM-$L missing num_I < k1 early return"
done
printf 'source: all 6 UVW-KEM trees have byte-identical src/ and include/ (CMakeLists.txt differs: Opt adds -march=native), unchecked temp_sk malloc, and leaked temp_sk/kct on rejection paths\n'

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ngcc-kem38-leak.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT INT TERM

cat > "$tmp/driver.c" << 'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "drng.h"
#include "KEM_AlgorithmInstance.h"
#include "uvw_constants.h"

DRNG_ctx drng_algorithm;

extern void *__real_malloc(size_t size);
extern void *__real_calloc(size_t nmemb, size_t size);
extern void *__real_realloc(void *ptr, size_t size);
extern void __real_free(void *ptr);

typedef struct {
    void *ptr;
    size_t size;
    int active;
} rec_t;

#define MAX_RECS 65536
static rec_t g_recs[MAX_RECS];
static int g_nrecs = 0;
static int g_track = 0;
static size_t g_alloc_bytes = 0;
static size_t g_free_bytes = 0;
static int g_sk_net = 0;
static int g_kct_net = 0;
static int g_gu_allocs = 0;
static int g_gu_net = 0;
static void *g_leaked_sk[4];
static int g_leaked_sk_n = 0;

static size_t gu_mat_size(void) {
    return (size_t)UVW_K1 * (size_t)UVW_K1 * sizeof(gf_elem_t);
}

static void track_reset(void) {
    g_nrecs = 0;
    g_alloc_bytes = 0;
    g_free_bytes = 0;
    g_sk_net = 0;
    g_kct_net = 0;
    g_gu_allocs = 0;
    g_gu_net = 0;
    g_leaked_sk_n = 0;
}

static void record_alloc(void *p, size_t sz) {
    if (!g_track || !p) return;
    g_alloc_bytes += sz;
    if (g_nrecs < MAX_RECS) {
        g_recs[g_nrecs].ptr = p;
        g_recs[g_nrecs].size = sz;
        g_recs[g_nrecs].active = 1;
        g_nrecs++;
    }
    if (sz == sizeof(private_key_t)) {
        g_sk_net++;
        if (g_leaked_sk_n < 4) g_leaked_sk[g_leaked_sk_n++] = p;
    } else if (sz == sizeof(kem_ciphertext_t)) {
        g_kct_net++;
    } else if (sz == gu_mat_size()) {
        g_gu_allocs++;
        g_gu_net++;
    }
}

static void record_free(void *p) {
    if (!g_track || !p) return;
    for (int i = g_nrecs - 1; i >= 0; i--) {
        if (g_recs[i].active && g_recs[i].ptr == p) {
            size_t sz = g_recs[i].size;
            g_recs[i].active = 0;
            g_free_bytes += sz;
            if (sz == sizeof(private_key_t)) g_sk_net--;
            else if (sz == sizeof(kem_ciphertext_t)) g_kct_net--;
            else if (sz == gu_mat_size()) g_gu_net--;
            return;
        }
    }
}

void *__wrap_malloc(size_t size) {
    void *p = __real_malloc(size);
    record_alloc(p, size);
    return p;
}

void *__wrap_calloc(size_t nmemb, size_t size) {
    void *p = __real_calloc(nmemb, size);
    record_alloc(p, nmemb * size);
    return p;
}

void *__wrap_realloc(void *ptr, size_t size) {
    record_free(ptr);
    void *p = __real_realloc(ptr, size);
    record_alloc(p, size);
    return p;
}

void __wrap_free(void *ptr) {
    record_free(ptr);
    __real_free(ptr);
}

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x31 + 7 * i);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();

    unsigned char *pk = (unsigned char *)__real_malloc(pk_len);
    unsigned char *sk = (unsigned char *)__real_malloc(sk_len);
    unsigned char *ct = (unsigned char *)__real_malloc(ct_len);
    unsigned char *ss1 = (unsigned char *)__real_malloc(ss_len);
    unsigned char *ss2 = (unsigned char *)__real_malloc(ss_len);
    unsigned char *bad_c2 = (unsigned char *)__real_malloc(ct_len);
    unsigned char *rand_ct = (unsigned char *)__real_malloc(ct_len);
    if (!pk || !sk || !ct || !ss1 || !ss2 || !bad_c2 || !rand_ct) return 2;

    unsigned long long pkl = pk_len, skl = sk_len, ctl = ct_len, ssl1 = ss_len, ssl2 = ss_len;
    if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 3;
    if (kem_enc(pk, pkl, ss1, &ssl1, ct, &ctl) != 0) return 4;

    /* Warm COMB_TABLE before measuring */
    if (kem_dec(sk, skl, ct, ctl, ss2, &ssl2) != 0 || memcmp(ss1, ss2, ss_len) != 0) return 5;

    printf("SIZES private_key_t=%zu kem_ciphertext_t=%zu gu_mat=%zu\n",
           sizeof(private_key_t), sizeof(kem_ciphertext_t), gu_mat_size());

    /* 1. Honest decapsulation */
    track_reset();
    g_track = 1;
    int rc_honest = kem_dec(sk, skl, ct, ctl, ss2, &ssl2);
    g_track = 0;
    int match_honest = (rc_honest == 0 && memcmp(ss1, ss2, ss_len) == 0);
    printf("HONEST rc=%d match=%d leaked=%zu sk_net=%d kct_net=%d gu_net=%d gu_allocs=%d\n",
           rc_honest, match_honest, g_alloc_bytes - g_free_bytes,
           g_sk_net, g_kct_net, g_gu_net, g_gu_allocs);

    /* 2. Tampered c2 (PKE succeeds, FO d-check fails with -1) */
    memcpy(bad_c2, ct, ct_len);
    size_t c1_bytes = ((size_t)UVW_N * UVW_Q_BITS + 7) / 8;
    bad_c2[c1_bytes] ^= 0x01;
    track_reset();
    g_track = 1;
    int rc_bad = kem_dec(sk, skl, bad_c2, ctl, ss2, &ssl2);
    g_track = 0;
    printf("BAD_C2 rc=%d leaked=%zu sk_net=%d kct_net=%d gu_net=%d gu_allocs=%d\n",
           rc_bad, g_alloc_bytes - g_free_bytes,
           g_sk_net, g_kct_net, g_gu_net, g_gu_allocs);

    /* 3. Two random ciphertexts (RS list decoding fails immediately with -2, 0 retries) */
    for (unsigned long long i = 0; i < ct_len; i++) {
        rand_ct[i] = (unsigned char)((i * 131u + 0x5au) & 0xffu);
    }
    track_reset();
    g_track = 1;
    int rc_r1 = kem_dec(sk, skl, rand_ct, ctl, ss2, &ssl2);
    for (unsigned long long i = 0; i < ct_len; i++) {
        rand_ct[i] ^= 0x3cu;
    }
    int rc_r2 = kem_dec(sk, skl, rand_ct, ctl, ss2, &ssl2);
    g_track = 0;
    size_t rand_total = g_alloc_bytes - g_free_bytes;

    size_t nonzero = 0;
    int g_rs_match = 0;
    int repeat_eq = 0;
    if (g_sk_net == 2 && g_leaked_sk_n >= 2) {
        const unsigned char *b1 = (const unsigned char *)g_leaked_sk[0];
        const unsigned char *b2 = (const unsigned char *)g_leaked_sk[1];
        for (size_t i = 0; i < sizeof(private_key_t); i++) {
            if (b1[i] != 0) nonzero++;
        }
        const private_key_t *sk1 = (const private_key_t *)g_leaked_sk[0];
        g_rs_match = (memcmp(sk1->G_RS, FIXED_G_RS, sizeof(sk1->G_RS)) == 0);
        repeat_eq = (memcmp(b1, b2, sizeof(private_key_t)) == 0);
    }
    printf("RAND_CT_X2 rc1=%d rc2=%d leaked_total=%zu leaked_per_call=%zu sk_net=%d kct_net=%d gu_allocs=%d sk_nonzero=%zu g_rs_match=%d repeat_eq=%d\n",
           rc_r1, rc_r2, rand_total, rand_total / 2,
           g_sk_net, g_kct_net, g_gu_allocs, nonzero, g_rs_match, repeat_eq);

    return 0;
}
EOF

build_and_run() {
    tag=$1
    src_dir=$2
    inc_dir=$3
    gcc -std=c99 -O3 -funroll-all-loops -w -I"$inc_dir" \
        "$tmp/driver.c" \
        "$src_dir/KEM_AlgorithmInstance.c" \
        "$src_dir/drng.c" \
        "$src_dir/auxfunc.c" \
        "$src_dir/gf_math.c" \
        "$src_dir/list_decoding.c" \
        "$src_dir/uvw_constants.c" \
        -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free \
        -o "$tmp/$tag" -lm || bad "$tag build failed"
    "$tmp/$tag" > "$tmp/$tag.out" || bad "$tag run failed"
}

# 2. Live verification on UVW-KEM-128
ref128="$ROOT/kem-38/Implementations/Reference_Implementation/UVW-KEM-128"
build_and_run uvw128 "$ref128/src" "$ref128/include"
grep -Fq 'HONEST rc=0 match=1 leaked=0 sk_net=0 kct_net=0' "$tmp/uvw128.out" ||
    { cat "$tmp/uvw128.out"; bad "UVW-KEM-128 HONEST unexpected"; }
grep -Fq 'BAD_C2 rc=-1 leaked=1784 sk_net=0 kct_net=1' "$tmp/uvw128.out" ||
    { cat "$tmp/uvw128.out"; bad "UVW-KEM-128 BAD_C2 unexpected"; }
grep -Fq 'RAND_CT_X2 rc1=-2 rc2=-2 leaked_total=1859448 leaked_per_call=929724 sk_net=2 kct_net=2 gu_allocs=0 ' "$tmp/uvw128.out" &&
    grep -Fq 'g_rs_match=1 repeat_eq=1' "$tmp/uvw128.out" ||
    { cat "$tmp/uvw128.out"; bad "UVW-KEM-128 RAND_CT_X2 unexpected"; }
nz128=$(sed -n 's/.*sk_nonzero=\([0-9]*\).*/\1/p' "$tmp/uvw128.out")
[ "$nz128" -gt 500000 ] || bad "UVW-KEM-128 leaked temp_sk unexpectedly sparse ($nz128)"
printf 'UVW-KEM-128: HONEST=0 B, BAD_C2(rc=-1)=1784 B (kct), RAND_CT x2(rc=-2, gu_allocs=0)=929724 B/call (927940 temp_sk + 1784 kct; nonzero=%s/927940, FIXED_G_RS=1, repeat_identical=1)\n' "$nz128"

# 3. Live verification on UVW-KEM-256
ref256="$ROOT/kem-38/Implementations/Reference_Implementation/UVW-KEM-256"
build_and_run uvw256 "$ref256/src" "$ref256/include"
grep -Fq 'HONEST rc=0 match=1 leaked=729316 sk_net=0 kct_net=0 gu_net=2' "$tmp/uvw256.out" ||
    { cat "$tmp/uvw256.out"; bad "UVW-KEM-256 HONEST unexpected"; }
grep -Fq 'BAD_C2 rc=-1 leaked=732796 sk_net=0 kct_net=1 gu_net=2' "$tmp/uvw256.out" ||
    { cat "$tmp/uvw256.out"; bad "UVW-KEM-256 BAD_C2 unexpected"; }
grep -Fq 'RAND_CT_X2 rc1=-2 rc2=-2 leaked_total=7313784 leaked_per_call=3656892 sk_net=2 kct_net=2 gu_allocs=0 ' "$tmp/uvw256.out" &&
    grep -Fq 'g_rs_match=1 repeat_eq=1' "$tmp/uvw256.out" ||
    { cat "$tmp/uvw256.out"; bad "UVW-KEM-256 RAND_CT_X2 unexpected"; }
nz256=$(sed -n 's/.*sk_nonzero=\([0-9]*\).*/\1/p' "$tmp/uvw256.out")
[ "$nz256" -gt 2000000 ] || bad "UVW-KEM-256 leaked temp_sk unexpectedly sparse ($nz256)"
printf 'UVW-KEM-256: HONEST=729316 B (kem-38-6 GU_I1 only), BAD_C2(rc=-1)=732796 B (+3480 kct), RAND_CT x2(rc=-2, gu_allocs=0)=3656892 B/call (3653412 temp_sk + 3480 kct; nonzero=%s/3653412, FIXED_G_RS=1, repeat_identical=1)\n' "$nz256"

# 4. Optional NGCC_LONG=1 live verification on UVW-KEM-512
if [ "${NGCC_LONG:-0}" = 1 ]; then
    ref512="$ROOT/kem-38/Implementations/Reference_Implementation/UVW-KEM-512"
    build_and_run uvw512 "$ref512/src" "$ref512/include"
    grep -Fq 'RAND_CT_X2 rc1=-2 rc2=-2 leaked_total=29145560 leaked_per_call=14572780 sk_net=2 kct_net=2 gu_allocs=0 ' "$tmp/uvw512.out" &&
        grep -Fq 'g_rs_match=1 repeat_eq=1' "$tmp/uvw512.out" ||
        { cat "$tmp/uvw512.out"; bad "UVW-KEM-512 RAND_CT_X2 unexpected"; }
    nz512=$(sed -n 's/.*sk_nonzero=\([0-9]*\).*/\1/p' "$tmp/uvw512.out")
    printf 'UVW-KEM-512: RAND_CT x2(rc=-2, gu_allocs=0)=14572780 B/call (14565828 temp_sk + 6952 kct; nonzero=%s/14565828, FIXED_G_RS=1, repeat_identical=1)\n' "$nz512"
fi

# 5. Patched UVW-KEM-128 negative control (zero and free temp_sk on all paths; free kct on all early returns)
mkdir -p "$tmp/patched128/src"
cp "$ref128/src"/*.c "$tmp/patched128/src/"
python3 -B - "$tmp/patched128/src/KEM_AlgorithmInstance.c" << 'PYEOF'
import sys
from pathlib import Path

p = Path(sys.argv[1])
s = p.read_text(encoding="utf-8")

# Patch 1: NULL check on temp_sk in uvw_pke_dec
old_alloc = "    private_key_t *temp_sk = (private_key_t *)malloc(sizeof(private_key_t));\n"
new_alloc = (
    "    private_key_t *temp_sk = (private_key_t *)malloc(sizeof(private_key_t));\n"
    "    if (!temp_sk) return -1;\n"
)
# Only patch the second occurrence (inside uvw_pke_dec)
idx = s.find("int uvw_pke_dec(")
assert idx != -1
pos = s.find(old_alloc, idx)
assert pos != -1
s = s[:pos] + new_alloc + s[pos + len(old_alloc):]

# Patch 2: free and wipe temp_sk before early returns in uvw_pke_dec
for old, repl in [
    (
        "    if (uvw_rs_list_decode(y_diff, support_set, r2) <= 0)\n        return -1; // RS 译码失败",
        "    if (uvw_rs_list_decode(y_diff, support_set, r2) <= 0) {\n        memset(temp_sk, 0, sizeof(*temp_sk)); free(temp_sk); return -1;\n    }",
    ),
    (
        "    if (num_I < k1)\n        return -2;",
        "    if (num_I < k1) {\n        memset(temp_sk, 0, sizeof(*temp_sk)); free(temp_sk); return -2;\n    }",
    ),
    (
        "    free(temp_sk);\n\n    if (!success)",
        "    memset(temp_sk, 0, sizeof(*temp_sk));\n    free(temp_sk);\n\n    if (!success)",
    ),
]:
    assert old in s, f"missing pattern: {old!r}"
    s = s.replace(old, repl, 1)

# Patch 3: free kct on early returns in kem_dec
kd_start = s.find("int kem_dec(")
kd_end = s.find("int get_random_bytes(", kd_start)
assert kd_start != -1 and kd_end != -1
kd = s[kd_start:kd_end]
for old, repl in [
    ("    if (ret != 0)\n        return -2; // 解密失败", "    if (ret != 0) { free(kct); return -2; }"),
    ("    if (!T)\n        return -3;", "    if (!T) { free(kct); return -3; }"),
    ("        free(T);\n        return -4;", "        free(T); free(kct); return -4;"),
    ("        free(T);\n        return -5;", "        free(T); free(kct); return -5;"),
    ("        free(T);\n        return -1; // 验证失败", "        free(T); free(kct); return -1;"),
    ("        free(T);\n        return -3;", "        free(T); free(kct); return -3;"),
    ("        free(T);\n        return -1; // 密文不匹配", "        free(T); free(kct); return -1;"),
    ("        free(T);\n        return -6;", "        free(T); free(kct); return -6;"),
]:
    assert old in kd, f"missing kem_dec pattern: {old!r}"
    kd = kd.replace(old, repl)
s = s[:kd_start] + kd + s[kd_end:]
p.write_text(s, encoding="utf-8")
PYEOF

build_and_run uvw128_patched "$tmp/patched128/src" "$ref128/include"
grep -Fq 'HONEST rc=0 match=1 leaked=0 sk_net=0 kct_net=0' "$tmp/uvw128_patched.out" ||
    { cat "$tmp/uvw128_patched.out"; bad "patched UVW-KEM-128 HONEST leaked"; }
grep -Fq 'BAD_C2 rc=-1 leaked=0 sk_net=0 kct_net=0' "$tmp/uvw128_patched.out" ||
    { cat "$tmp/uvw128_patched.out"; bad "patched UVW-KEM-128 BAD_C2 leaked"; }
grep -Fq 'RAND_CT_X2 rc1=-2 rc2=-2 leaked_total=0 leaked_per_call=0 sk_net=0 kct_net=0 gu_allocs=0' "$tmp/uvw128_patched.out" ||
    { cat "$tmp/uvw128_patched.out"; bad "patched UVW-KEM-128 RAND_CT_X2 leaked"; }
printf 'control patched UVW-KEM-128: HONEST=0 B, BAD_C2(rc=-1)=0 B, RAND_CT x2(rc=-2)=0 B\n'
printf 'PASS %s: rejected ciphertexts leak unzeroed temp_sk and kct across UVW-KEM (0 B in patched control)\n' "$ID"
exit 0
