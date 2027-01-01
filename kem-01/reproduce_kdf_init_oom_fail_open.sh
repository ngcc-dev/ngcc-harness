#!/bin/sh
# kem-01-10 (#600): Across all 12/12 submitted Aigis-Enc+ trees (Reference,
# AVX2, NEON, and AArch64 across Aigis-Enc+-I, -II, and -III, all building
# KAT_KEM under -DUSE_NICCS_API), hashkdf.c:kdf_init() is void and discards the
# error return of init_random_number(), causing kem_keygen, kem_enc, and
# kem_dec to fail open on a zeroed DRNG_ctx during public matrix A expansion.
# Runtime injection covers only the first propagating seed_material allocation;
# separate SM3_df allocation statuses are ignored by the candidate and are not tested.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}" || exit 2

ID="kem-01-10"
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc_kem01_10.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

ln -s "$PWD/kem-01/Implementations" "$WORK/impl"

# 1. Source audit across all 12/12 submitted trees
tree_cnt=0
mk_cnt=0
for lvl in I II III; do
    for pair in \
        "Reference_Implementation:gen_a.c" \
        "Optimized_Implementation/avx2:genmatrix.c" \
        "Additional_Implementation/neon:genmatrix.c" \
        "Additional_Implementation/aarch64:gen_a.c"; do
        arch="${pair%%:*}"
        genf="${pair#*:}"
        dir="$WORK/impl/$arch/Aigis-Enc+-$lvl"
        mk="$dir/Makefile"
        hk="$dir/hashkdf.c"
        gf="$dir/$genf"
        [ -f "$hk" ] && [ -f "$gf" ] ||
            { echo "NOT CONFIRMED $ID: missing files in $dir"; exit 1; }
        if [ -f "$mk" ]; then
            grep -q -- '-DUSE_NICCS_API' "$mk" ||
                { echo "NOT CONFIRMED $ID: $mk lacks -DUSE_NICCS_API"; exit 1; }
            mk_cnt=$((mk_cnt + 1))
        fi
        grep -q '#ifdef USE_NICCS_API' "$hk" ||
            { echo "NOT CONFIRMED $ID: $hk lacks #ifdef USE_NICCS_API"; exit 1; }
        grep -q 'void kdf_init(kdfstate\* state, const uint8_t\* input, int inlen)' "$hk" ||
            { echo "NOT CONFIRMED $ID: $hk lacks void kdf_init"; exit 1; }
        grep -q 'init_random_number(state, input, inlen);' "$hk" ||
            { echo "NOT CONFIRMED $ID: $hk lacks unchecked init_random_number"; exit 1; }
        grep -q 'kdf_init(&ctx, seed, seedbytes);' "$gf" ||
            { echo "NOT CONFIRMED $ID: $gf lacks kdf_init(&ctx, ...)"; exit 1; }
        tree_cnt=$((tree_cnt + 1))
    done
done
[ "$tree_cnt" -eq 12 ] || { echo "NOT CONFIRMED $ID: audited $tree_cnt != 12 trees"; exit 1; }
echo "[1] Source audit: 12/12 Reference, AVX2, NEON, and AArch64 trees guard void kdf_init() under USE_NICCS_API (Makefile checked in $mk_cnt/12 trees) and discard init_random_number() OOM"

# 2. Runtime fault-injection driver on representative x86-64 builds
cat <<'EOF' > "$WORK/driver.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "hashkdf.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

void *__real_malloc(size_t sz);
int __real_init_random_number(DRNG_ctx *ctx, const unsigned char *seed, unsigned long long seed_len);
void __real_kdf_init(kdfstate *state, const uint8_t *input, int inlen);

static int g_target_kdf_call = 0;
static int g_kdf_calls = 0;
static int g_in_target_kdf = 0;
static int g_oom_fired = 0;
static int g_last_irn_rc = 0;

void *__wrap_malloc(size_t sz) {
    if (g_in_target_kdf && !g_oom_fired) {
        g_oom_fired = 1;
        return NULL;
    }
    return __real_malloc(sz);
}

int __wrap_init_random_number(DRNG_ctx *ctx, const unsigned char *seed, unsigned long long seed_len) {
    int rc = __real_init_random_number(ctx, seed, seed_len);
    if (g_in_target_kdf) {
        g_last_irn_rc = rc;
    }
    return rc;
}

void __wrap_kdf_init(kdfstate *state, const uint8_t *input, int inlen) {
    g_kdf_calls++;
    if (g_target_kdf_call > 0 && g_kdf_calls == g_target_kdf_call) {
        g_in_target_kdf = 1;
        __real_kdf_init(state, input, inlen);
        g_in_target_kdf = 0;
        return;
    }
    __real_kdf_init(state, input, inlen);
}

static void arm_kdf_fault(int which) {
    g_target_kdf_call = which;
    g_kdf_calls = 0;
    g_in_target_kdf = 0;
    g_oom_fired = 0;
    g_last_irn_rc = 0;
}

int main(int argc, char **argv) {
    const char *label = (argc > 1) ? argv[1] : "Aigis-Enc+-I";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x31u + (unsigned)i * 7u);

    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();

    unsigned char *pk = __real_malloc((size_t)pk_len);
    unsigned char *sk = __real_malloc((size_t)sk_len);
    unsigned char *ct = __real_malloc((size_t)ct_len);
    unsigned char *ss1 = __real_malloc((size_t)ss_len);
    unsigned char *ss2 = __real_malloc((size_t)ss_len);
    if (!pk || !sk || !ct || !ss1 || !ss2) return 2;

    unsigned long long pkl = 0, skl = 0, ctl = 0, ssl1 = 0, ssl2 = 0;

    /* Control: unfaulted round-trip */
    arm_kdf_fault(0);
    if (__real_init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;
    int rck = kem_keygen(pk, &pkl, sk, &skl);
    int rce = kem_enc(pk, pkl, ss1, &ssl1, ct, &ctl);
    int rcd = kem_dec(sk, skl, ct, ctl, ss2, &ssl2);
    if (rck != 0 || rce != 0 || rcd != 0 || memcmp(ss1, ss2, (size_t)ss_len) != 0 || g_kdf_calls == 0) {
        fprintf(stderr, "control failed (%s): rc=(%d,%d,%d) kdf_calls=%d\n", label, rck, rce, rcd, g_kdf_calls);
        return 1;
    }

    /* Case A: kdf_init #1 OOM in kem_keygen -> returns 0 with inconsistent pk/sk */
    if (__real_init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;
    arm_kdf_fault(1);
    int rck_oom = kem_keygen(pk, &pkl, sk, &skl);
    int kg_fired = g_oom_fired, kg_irn = g_last_irn_rc;
    arm_kdf_fault(0);
    int rce_after_kg = kem_enc(pk, pkl, ss1, &ssl1, ct, &ctl);
    int rcd_after_kg = kem_dec(sk, skl, ct, ctl, ss2, &ssl2);
    int kg_agree = (memcmp(ss1, ss2, (size_t)ss_len) == 0);
    if (!kg_fired || kg_irn == 0 || rck_oom != 0 || rce_after_kg != 0 || rcd_after_kg != 0 || kg_agree != 0) {
        fprintf(stderr, "keygen OOM check failed (%s): fired=%d irn=%d rc=(%d,%d,%d) agree=%d\n",
                label, kg_fired, kg_irn, rck_oom, rce_after_kg, rcd_after_kg, kg_agree);
        return 1;
    }

    /* Case B & C: honest keypair, then kdf_init #1 OOM in kem_enc and in kem_dec */
    arm_kdf_fault(0);
    if (__real_init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;
    if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 1;

    memset(ss1, 0xA5, (size_t)ss_len);
    memset(ss2, 0x5A, (size_t)ss_len);
    arm_kdf_fault(1);
    int rce_oom = kem_enc(pk, pkl, ss1, &ssl1, ct, &ctl);
    int enc_fired = g_oom_fired, enc_irn = g_last_irn_rc;
    arm_kdf_fault(0);
    int rcd_hon = kem_dec(sk, skl, ct, ctl, ss2, &ssl2);
    int enc_agree = (memcmp(ss1, ss2, (size_t)ss_len) == 0);
    if (!enc_fired || enc_irn == 0 || rce_oom != 0 || rcd_hon != 0 || enc_agree != 0) {
        fprintf(stderr, "enc OOM check failed (%s): fired=%d irn=%d rc=(%d,%d) agree=%d\n",
                label, enc_fired, enc_irn, rce_oom, rcd_hon, enc_agree);
        return 1;
    }

    /* Case C: kdf_init #1 OOM in kem_dec FO re-encryption -> returns 0 without reporting OOM
     * (note: kem_dec re-encrypts under faulted A so cmp != ct and fail == 1, while kem-01-1's
     * cmov(buf, buf2, ...) bug leaves ss untouched instead of writing the rejection key) */
    arm_kdf_fault(0);
    if (kem_enc(pk, pkl, ss1, &ssl1, ct, &ctl) != 0) return 1;
    arm_kdf_fault(1);
    int rcd_oom = kem_dec(sk, skl, ct, ctl, ss2, &ssl2);
    int dec_fired = g_oom_fired, dec_irn = g_last_irn_rc;
    if (!dec_fired || dec_irn == 0 || rcd_oom != 0) {
        fprintf(stderr, "dec OOM check failed (%s): fired=%d irn=%d rc=%d\n",
                label, dec_fired, dec_irn, rcd_oom);
        return 1;
    }

    printf("[runtime] %s: ctrl_agree=1 | keygen_oom=(irn=%d,rc=%d,agree=%d) | enc_oom=(irn=%d,rc=%d,agree=%d) | dec_oom=(irn=%d,rc=%d)\n",
           label, kg_irn, rck_oom, kg_agree, enc_irn, rce_oom, enc_agree, dec_irn, rcd_oom);
    free(pk); free(sk); free(ct); free(ss1); free(ss2);
    return 0;
}
EOF

RDIR="$WORK/impl/Reference_Implementation/Aigis-Enc+-I"
"$CC" -O2 -std=c99 -DPARAMS=1 -DUSE_NICCS_API \
    -I"$RDIR" -I"$RDIR/kat_test" \
    "$WORK/driver.c" \
    "$RDIR/cbd.c" "$RDIR/fips202.c" "$RDIR/poly.c" "$RDIR/reduce.c" \
    "$RDIR/precomp.c" "$RDIR/ntt.c" "$RDIR/polyvec.c" "$RDIR/owcpa.c" \
    "$RDIR/kem.c" "$RDIR/verify.c" "$RDIR/hashkdf.c" "$RDIR/gen_a.c" \
    "$RDIR/pack.c" "$RDIR/kat_test/auxfunc.c" "$RDIR/kat_test/KEM_AlgorithmInstance.c" \
    "$RDIR/kat_test/drng.c" "$RDIR/kat_test/rng.c" \
    -Wl,--wrap=malloc,--wrap=init_random_number,--wrap=kdf_init \
    -o "$WORK/test_ref"
"$WORK/test_ref" "Reference/Aigis-Enc+-I"
RUNTIME_SCOPE="Reference level-I only"

if [ -f /proc/cpuinfo ] &&
   grep -q '\bavx2\b' /proc/cpuinfo &&
   grep -q '\bbmi2\b' /proc/cpuinfo &&
   grep -q '\bpopcnt\b' /proc/cpuinfo &&
   grep -q '\baes\b' /proc/cpuinfo; then
    ADIR="$WORK/impl/Optimized_Implementation/avx2/Aigis-Enc+-I"
    "$CC" -O3 -std=c99 -mavx2 -mbmi2 -mpopcnt -maes -Wno-incompatible-pointer-types \
        -DPARAMS=1 -DUSE_NICCS_API -I"$ADIR" \
        "$WORK/driver.c" \
        "$ADIR/cbd.c" "$ADIR/fips202.c" "$ADIR/fips202x4.c" "$ADIR/poly.c" \
        "$ADIR/precomp.c" "$ADIR/ntt.c" "$ADIR/polyvec.c" "$ADIR/owcpa.c" \
        "$ADIR/kem.c" "$ADIR/verify.c" "$ADIR/keccak4x/KeccakP-1600-times4-SIMD256.c" \
        "$ADIR/hashkdf.c" "$ADIR/genmatrix.c" "$ADIR/pack.c" \
        "$ADIR/auxfunc.c" "$ADIR/KEM_AlgorithmInstance.c" "$ADIR/drng.c" "$ADIR/rng.c" \
        -Wl,--wrap=malloc,--wrap=init_random_number,--wrap=kdf_init \
        -o "$WORK/test_avx2"
    "$WORK/test_avx2" "Optimized-AVX2/Aigis-Enc+-I"
    RUNTIME_SCOPE="Reference + AVX2 level-I"
else
    echo "[runtime] Optimized-AVX2 skipped: host CPU lacks avx2/bmi2/popcnt/aes"
fi

echo "CONFIRMED $ID: source audit covers 12/12 trees; runtime scope = $RUNTIME_SCOPE; kdf_init() drops the propagating seed_material OOM and fails open (rc=0, agree=0); SM3_df failures not tested"
