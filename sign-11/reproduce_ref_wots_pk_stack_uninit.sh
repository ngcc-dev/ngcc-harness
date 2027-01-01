#!/bin/sh
# sign-11-14 (#584): Across all 8 Reference_Implementation FlexTree trees
# (wots.c:100; all 8 Optimized_Implementation trees at wots.c:135 use
# SPX_WOTS_BYTES and are unaffected), wots_pk_from_sig() zeroes only
# SPX_PK_BYTES (40..128 B) instead of SPX_WOTS_BYTES (520..6,528 B) on an
# invalid WOTS+C checksum/zero-bit counter, causing sig_verify() on malformed
# signatures to hash 480..6,400 uninitialized stack bytes into thash() before
# rejecting (-1).
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}" || exit 2

ID="sign-11-14"
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc_sign11_14.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

ln -s "$PWD/sign-11/Implementations" "$WORK/impl"

# 1. Source audit across all 8 Reference trees and all 8 Optimized trees
ref_cnt=0
opt_cnt=0
for name in Flextree-160f Flextree-160s Flextree-256f Flextree-256s Flextree-384f Flextree-384s Flextree-512f Flextree-512s; do
    rf="$WORK/impl/Reference_Implementation/$name/wots.c"
    of="$WORK/impl/Optimized_Implementation/$name/wots.c"
    [ -f "$rf" ] && [ -f "$of" ] || { echo "NOT CONFIRMED $ID: missing $rf or $of"; exit 1; }
    grep -Eq 'memset[[:space:]]*\([[:space:]]*pk[[:space:]]*,[[:space:]]*0[[:space:]]*,[[:space:]]*SPX_PK_BYTES[[:space:]]*\)' "$rf" ||
        { echo "NOT CONFIRMED $ID: $rf lacks memset(pk, 0, SPX_PK_BYTES)"; exit 1; }
    grep -Eq 'memset[[:space:]]*\([[:space:]]*pk[[:space:]]*,[[:space:]]*0[[:space:]]*,[[:space:]]*SPX_WOTS_BYTES[[:space:]]*\)' "$of" ||
        { echo "NOT CONFIRMED $ID: $of lacks memset(pk, 0, SPX_WOTS_BYTES)"; exit 1; }
    ref_cnt=$((ref_cnt + 1))
    opt_cnt=$((opt_cnt + 1))
done
[ "$ref_cnt" -eq 8 ] && [ "$opt_cnt" -eq 8 ] ||
    { echo "NOT CONFIRMED $ID: counts ref=$ref_cnt opt=$opt_cnt"; exit 1; }
echo "[1] Source audit: 8/8 Reference wots.c:100 files zero SPX_PK_BYTES (leaving 480..6,400 stack bytes uninitialized); 8/8 Optimized wots.c:135 files zero SPX_WOTS_BYTES"

# 2. Runtime stack-poisoning + optional Valgrind Memcheck witness on Flextree-160f (SPX_PK_BYTES=40, SPX_WOTS_BYTES=800 -> 760 uninit bytes)
cat <<'EOF' > "$WORK/driver.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "params.h"
#include "context.h"
#include "SIG_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

void __real_thash(unsigned char *out, const unsigned char *in, unsigned int inblocks,
                  const spx_ctx *ctx, uint32_t addr[8]);

static int g_capture_wots_thash = 0;
static int g_captured = 0;
static unsigned char g_last_wots_pk[SPX_WOTS_BYTES];
static volatile unsigned char g_sink = 0;
static int g_branch_on_wots_pk = 0;

void __wrap_thash(unsigned char *out, const unsigned char *in, unsigned int inblocks,
                  const spx_ctx *ctx, uint32_t addr[8]) {
    if (g_capture_wots_thash && !g_captured && inblocks == SPX_WOTS_LEN) {
        memcpy(g_last_wots_pk, in, SPX_WOTS_BYTES);
        if (g_branch_on_wots_pk) {
            /* Force Memcheck condition evaluation on every byte passed into thash */
            for (size_t i = 0; i < SPX_WOTS_BYTES; i++) {
                if (in[i] == 0xAAu) g_sink ^= 1u;
            }
        }
        g_captured = 1;
    }
    __real_thash(out, in, inblocks, ctx, addr);
}

static void __attribute__((noinline)) poison_stack(unsigned char fill) {
    volatile unsigned char buf[16384];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = fill;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "ref";
    int expect_uninit = (strcmp(mode, "ref") == 0);
    int vg_mode = (argc > 2 && strcmp(argv[2], "vg") == 0);
    const char *fixture_path = (argc > 3) ? argv[3] : NULL;

    unsigned char pk[SPX_PK_BYTES], sk[SPX_SK_BYTES], sn[SPX_BYTES], sn_bad[SPX_BYTES];
    unsigned long long pkl = SPX_PK_BYTES, skl = SPX_SK_BYTES, snl = SPX_BYTES;
    const unsigned char msg[] = "FlexTree WOTS+C malformed counter test";

    if (vg_mode && fixture_path != NULL) {
        FILE *fp = fopen(fixture_path, "rb");
        if (!fp) return 2;
        if (fread(pk, 1, SPX_PK_BYTES, fp) != SPX_PK_BYTES ||
            fread(sn_bad, 1, SPX_BYTES, fp) != SPX_BYTES) { fclose(fp); return 2; }
        fclose(fp);
        g_branch_on_wots_pk = 1;
        g_capture_wots_thash = 1; g_captured = 0;
        int rc_bad = sig_verify(pk, pkl, sn_bad, snl, (unsigned char *)msg, sizeof(msg) - 1);
        return (rc_bad == -1) ? 0 : 1;
    }

    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x71u + (unsigned)i * 3u);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    if (sig_keygen(pk, &pkl, sk, &skl) != 0) return 1;
    if (sig_sign(sk, skl, (unsigned char *)msg, sizeof(msg) - 1, sn, &snl) != 0) return 1;

    /* Layer-0 WOTS+C counter offset: SPX_N + SPX_PORS_FP_BYTES + SPX_WOTS_BYTES + h0 * SPX_N */
    uint32_t num_k = SPX_FULL_HEIGHT - (SPX_FULL_HEIGHT / SPX_D) * SPX_D;
    uint32_t h0 = (SPX_FULL_HEIGHT / SPX_D) + (num_k > 0 ? 1u : 0u);
    size_t ctr0_off = (size_t)SPX_N + SPX_PORS_FP_BYTES + SPX_WOTS_BYTES + (size_t)h0 * SPX_N;

    memcpy(sn_bad, sn, sizeof(sn));
    /* Perturb layer-0 WOTS+C counter to a nonzero value failing WANTED_CHECKSUM / zero-bits */
    sn_bad[ctr0_off] ^= 0xFFu;
    if (sn_bad[ctr0_off] == 0 && sn_bad[ctr0_off + 1] == 0 &&
        sn_bad[ctr0_off + 2] == 0 && sn_bad[ctr0_off + 3] == 0) {
        sn_bad[ctr0_off] = 1u;
    }

    if (fixture_path != NULL) {
        FILE *fp = fopen(fixture_path, "wb");
        if (!fp) return 2;
        if (fwrite(pk, 1, SPX_PK_BYTES, fp) != SPX_PK_BYTES ||
            fwrite(sn_bad, 1, SPX_BYTES, fp) != SPX_BYTES) { fclose(fp); return 2; }
        fclose(fp);
    }

    /* Honest signature never enters !valid_ctr branch under either stack poison */
    unsigned char hon_aa[SPX_WOTS_BYTES], hon_55[SPX_WOTS_BYTES];
    g_capture_wots_thash = 1; g_captured = 0;
    poison_stack(0xAA);
    int v_hon_aa = sig_verify(pk, pkl, sn, snl, (unsigned char *)msg, sizeof(msg) - 1);
    memcpy(hon_aa, g_last_wots_pk, SPX_WOTS_BYTES);

    g_captured = 0;
    poison_stack(0x55);
    int v_hon_55 = sig_verify(pk, pkl, sn, snl, (unsigned char *)msg, sizeof(msg) - 1);
    memcpy(hon_55, g_last_wots_pk, SPX_WOTS_BYTES);

    if (v_hon_aa != 0 || v_hon_55 != 0 || memcmp(hon_aa, hon_55, SPX_WOTS_BYTES) != 0) return 1;

    /* Malformed counter signature */
    unsigned char bad_aa[SPX_WOTS_BYTES], bad_55[SPX_WOTS_BYTES];
    g_captured = 0;
    poison_stack(0xAA);
    int v_bad_aa = sig_verify(pk, pkl, sn_bad, snl, (unsigned char *)msg, sizeof(msg) - 1);
    memcpy(bad_aa, g_last_wots_pk, SPX_WOTS_BYTES);

    g_captured = 0;
    poison_stack(0x55);
    int v_bad_55 = sig_verify(pk, pkl, sn_bad, snl, (unsigned char *)msg, sizeof(msg) - 1);
    memcpy(bad_55, g_last_wots_pk, SPX_WOTS_BYTES);

    if (v_bad_aa != -1 || v_bad_55 != -1) return 1;

    size_t zero_prefix = 0, stack_diff_tail = 0;
    for (size_t i = 0; i < SPX_PK_BYTES; i++) {
        if (bad_aa[i] == 0 && bad_55[i] == 0) zero_prefix++;
    }
    for (size_t i = SPX_PK_BYTES; i < SPX_WOTS_BYTES; i++) {
        if (bad_aa[i] != bad_55[i]) stack_diff_tail++;
    }

    if (zero_prefix != SPX_PK_BYTES) return 1;
    if (expect_uninit && stack_diff_tail != (SPX_WOTS_BYTES - SPX_PK_BYTES)) {
        fprintf(stderr, "ref expected %d stack-dependent tail bytes, got %zu\n",
                SPX_WOTS_BYTES - SPX_PK_BYTES, stack_diff_tail);
        return 1;
    }
    if (!expect_uninit && stack_diff_tail != 0) {
        fprintf(stderr, "opt expected 0 stack-dependent tail bytes, got %zu\n", stack_diff_tail);
        return 1;
    }

    printf("[runtime] %s/Flextree-160f: honest_verify=(0,0) | bad_ctr_verify=(-1,-1) | zeroed_prefix=%zu/%d | uninit_stack_bytes_hashed=%zu/%d\n",
           expect_uninit ? "Reference" : "Optimized-AVX2",
           zero_prefix, SPX_PK_BYTES, stack_diff_tail, SPX_WOTS_BYTES - SPX_PK_BYTES);
    return 0;
}
EOF

RDIR="$WORK/impl/Reference_Implementation/Flextree-160f"
"$CC" -O2 -g -std=c99 -I"$RDIR" "$WORK/driver.c" \
    "$RDIR/address.c" "$RDIR/auxfunc.c" "$RDIR/counters.c" "$RDIR/drng.c" \
    "$RDIR/hash_sm3.c" "$RDIR/merkle.c" "$RDIR/pors_fp.c" "$RDIR/randombytes.c" \
    "$RDIR/SIG_AlgorithmInstance.c" "$RDIR/sign.c" "$RDIR/thash_sm3_simple.c" \
    "$RDIR/utils.c" "$RDIR/utilsx1.c" "$RDIR/wots.c" "$RDIR/wotsx1.c" \
    -Wl,--wrap=thash -o "$WORK/test_ref"
"$WORK/test_ref" "ref" "native" "$WORK/fixture.bin"

HAS_OPT=0
if [ -f /proc/cpuinfo ] && grep -q '\bavx2\b' /proc/cpuinfo; then
    HAS_OPT=1
    ODIR="$WORK/impl/Optimized_Implementation/Flextree-160f"
    "$CC" -O2 -g -std=c99 -mavx2 -DPARAMS=flextree-160f \
        -DSPX_ENABLE_X8_WOTS -DSPX_ENABLE_X8_PORS \
        -I"$ODIR" "$WORK/driver.c" \
        "$ODIR/address.c" "$ODIR/auxfunc.c" "$ODIR/counters.c" "$ODIR/drng.c" \
        "$ODIR/hash_sm3.c" "$ODIR/hash_sm3x8.c" "$ODIR/merkle.c" "$ODIR/pors_fp.c" \
        "$ODIR/randombytes.c" "$ODIR/SIG_AlgorithmInstance.c" "$ODIR/sign.c" \
        "$ODIR/sm3x8.c" "$ODIR/thash_sm3_simple.c" "$ODIR/thash_sm3_simplex8.c" \
        "$ODIR/utils.c" "$ODIR/utils_avx2.c" "$ODIR/utilsx1.c" "$ODIR/wots.c" "$ODIR/wotsx1.c" \
        -Wl,--wrap=thash -o "$WORK/test_opt"
    "$WORK/test_opt" "opt"
fi

if command -v valgrind >/dev/null 2>&1; then
    set +e
    vg_ref="$(valgrind --tool=memcheck --track-origins=yes --error-exitcode=99 "$WORK/test_ref" ref vg "$WORK/fixture.bin" 2>&1)"
    rc_ref=$?
    set -e
    [ "$rc_ref" -eq 99 ] || { echo "NOT CONFIRMED $ID: Valgrind Memcheck did not flag Reference uninit wots_pk"; exit 1; }
    printf '%s\n' "$vg_ref" | grep -q 'Uninitialised value was created by a stack allocation' ||
        { echo "NOT CONFIRMED $ID: Valgrind missing stack-origin message"; exit 1; }
    if [ "$HAS_OPT" -eq 1 ]; then
        valgrind --tool=memcheck --error-exitcode=99 "$WORK/test_opt" opt vg "$WORK/fixture.bin" >/dev/null 2>&1 ||
            { echo "NOT CONFIRMED $ID: Valgrind flagged clean Optimized control"; exit 1; }
        echo "[valgrind] Memcheck confirmed uninitialized stack wots_pk[40..799] read in Reference (rc=99) vs 0 errors in Optimized control"
    else
        echo "[valgrind] Memcheck confirmed uninitialized stack wots_pk[40..799] read in Reference (rc=99)"
    fi
fi

echo "CONFIRMED $ID: Reference wots_pk_from_sig() (8/8 Reference trees) zeroes SPX_PK_BYTES instead of SPX_WOTS_BYTES, hashing 480..6,400 uninitialized stack bytes on malformed WOTS+C counters"
