#!/bin/sh
# kem-13-9 (#613): Across all 12/12 submitted DKEM trees (Reference, Optimized,
# Additional AArch64_NEON, and Additional Cortex-M4 across DKEM-128, -256, and
# -512), dkecca.c:63 (DKE_CCA_enc_derand) discards the integer error status of
# dke_xof() -> pseudoXOF() on OOM, causing kem_enc and kem_dec FO re-encryption
# to proceed on uninitialized stack noise coins r and return 0 with mismatched
# session keys.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}" || exit 2

ID="kem-13-9"
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc_kem13_9.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

ln -s "$PWD/kem-13/Implementations" "$WORK/impl"

# 1. Source audit across all 12/12 submitted trees
REF_CCA="$WORK/impl/Reference_Implementation/DKEM-128/dkecca.c"
[ -f "$REF_CCA" ] || { echo "NOT CONFIRMED $ID: missing $REF_CCA"; exit 1; }

tree_cnt=0
for arch in \
    "Reference_Implementation" \
    "Optimized_Implementation" \
    "Additional_Implementation/AArch64_NEON" \
    "Additional_Implementation/Cortex-M4"; do
    for lvl in 128 256 512; do
        f="$WORK/impl/$arch/DKEM-$lvl/dkecca.c"
        h="$WORK/impl/$arch/DKEM-$lvl/dke_hash.c"
        [ -f "$f" ] && [ -f "$h" ] ||
            { echo "NOT CONFIRMED $ID: missing files in $arch/DKEM-$lvl"; exit 1; }
        cmp -s "$REF_CCA" "$f" ||
            { echo "NOT CONFIRMED $ID: $f differs from $REF_CCA"; exit 1; }
        sed -n '63p' "$f" | grep -q '^[[:space:]]*dke_xof(' ||
            { echo "NOT CONFIRMED $ID: $f:63 is not unchecked dke_xof("; exit 1; }
        grep -q '^int dke_xof(' "$h" ||
            { echo "NOT CONFIRMED $ID: $h lacks int dke_xof("; exit 1; }
        tree_cnt=$((tree_cnt + 1))
    done
done
[ "$tree_cnt" -eq 12 ] || { echo "NOT CONFIRMED $ID: audited $tree_cnt != 12 trees"; exit 1; }
echo "[1] Source audit: 12/12 Reference, Optimized, AArch64_NEON, and Cortex-M4 trees share byte-identical dkecca.c discarding int dke_xof() return value at line 63"

# 2. Runtime fault-injection driver on representative Reference DKEM-128 and DKEM-512 builds
cat <<'EOF' > "$WORK/driver.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "parameters.h"
#include "KEM_AlgorithmInstance.h"

extern DRNG_ctx drng_algorithm;

void *__real_malloc(size_t sz);
int __real_dke_xof(unsigned long long out_bits, const unsigned char *msg,
                   unsigned long long msg_bits, unsigned char *out);

static int g_arm_xof_oom = 0;
static int g_in_xof = 0;
static int g_oom_fired = 0;
static int g_last_xof_rc = 0;

void *__wrap_malloc(size_t sz) {
    if (g_in_xof && g_arm_xof_oom && !g_oom_fired) {
        g_oom_fired = 1;
        return NULL;
    }
    return __real_malloc(sz);
}

int __wrap_dke_xof(unsigned long long out_bits, const unsigned char *msg,
                   unsigned long long msg_bits, unsigned char *out) {
    g_in_xof = 1;
    int rc = __real_dke_xof(out_bits, msg, msg_bits, out);
    if (g_arm_xof_oom) {
        g_last_xof_rc = rc;
        g_arm_xof_oom = 0;
    }
    g_in_xof = 0;
    return rc;
}

static void __attribute__((noinline)) scrub_stack(unsigned char fill) {
    volatile unsigned char pad[4096];
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = fill;
}

int main(int argc, char **argv) {
    const char *label = (argc > 1) ? argv[1] : "DKEM";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x17u + (unsigned)i * 5u);

    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();

    unsigned char *pk = __real_malloc((size_t)pk_len);
    unsigned char *sk = __real_malloc((size_t)sk_len);
    unsigned char *ct = __real_malloc((size_t)ct_len);
    unsigned char *ct_b = __real_malloc((size_t)ct_len);
    unsigned char *ss_enc = __real_malloc((size_t)ss_len);
    unsigned char *ss_dec = __real_malloc((size_t)ss_len);
    if (!pk || !sk || !ct || !ct_b || !ss_enc || !ss_dec) return 2;

    unsigned long long pkl = 0, skl = 0, ctl = 0, ssl1 = 0, ssl2 = 0;

    /* Control */
    g_arm_xof_oom = 0;
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;
    int rck = kem_keygen(pk, &pkl, sk, &skl);
    int rce = kem_enc(pk, pkl, ss_enc, &ssl1, ct, &ctl);
    int rcd = kem_dec(sk, skl, ct, ctl, ss_dec, &ssl2);
    if (rck != 0 || rce != 0 || rcd != 0 || memcmp(ss_enc, ss_dec, (size_t)ss_len) != 0) {
        fprintf(stderr, "control failed (%s)\n", label);
        return 1;
    }

    /* Case A: dke_xof OOM in kem_enc (DKE_CCA_enc_derand) with zeroed vs poisoned stack */
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;
    if (kem_keygen(pk, &pkl, sk, &skl) != 0) return 1;
    DRNG_ctx saved = drng_algorithm;

    g_oom_fired = 0; g_last_xof_rc = 0; g_arm_xof_oom = 1;
    scrub_stack(0x00);
    int rce_oom0 = kem_enc(pk, pkl, ss_enc, &ssl1, ct, &ctl);
    int enc_fired = g_oom_fired, enc_xof_rc = g_last_xof_rc;
    int rcd_hon = kem_dec(sk, skl, ct, ctl, ss_dec, &ssl2);
    int enc_agree = (memcmp(ss_enc, ss_dec, (size_t)ss_len) == 0);

    drng_algorithm = saved;
    g_oom_fired = 0; g_last_xof_rc = 0; g_arm_xof_oom = 1;
    scrub_stack(0xA5);
    int rce_oomA5 = kem_enc(pk, pkl, ss_enc, &ssl1, ct_b, &ctl);
    int ct_stack_dep = (memcmp(ct, ct_b, (size_t)ct_len) != 0);

    if (!enc_fired || enc_xof_rc == 0 || rce_oom0 != 0 || rce_oomA5 != 0 ||
        rcd_hon != 0 || enc_agree != 0 || !ct_stack_dep) {
        fprintf(stderr, "enc OOM failed (%s): fired=%d xof_rc=%d rce=(%d,%d) rcd=%d agree=%d stack_dep=%d\n",
                label, enc_fired, enc_xof_rc, rce_oom0, rce_oomA5, rcd_hon, enc_agree, ct_stack_dep);
        return 1;
    }

    /* Case B: honest ct, then dke_xof OOM during kem_dec FO re-encryption */
    g_arm_xof_oom = 0;
    if (kem_enc(pk, pkl, ss_enc, &ssl1, ct, &ctl) != 0) return 1;
    g_oom_fired = 0; g_last_xof_rc = 0; g_arm_xof_oom = 1;
    scrub_stack(0x00);
    int rcd_oom = kem_dec(sk, skl, ct, ctl, ss_dec, &ssl2);
    int dec_fired = g_oom_fired, dec_xof_rc = g_last_xof_rc;
    int dec_agree = (memcmp(ss_enc, ss_dec, (size_t)ss_len) == 0);
    if (!dec_fired || dec_xof_rc == 0 || rcd_oom != 0 || dec_agree != 0) {
        fprintf(stderr, "dec OOM failed (%s): fired=%d xof_rc=%d rcd=%d agree=%d\n",
                label, dec_fired, dec_xof_rc, rcd_oom, dec_agree);
        return 1;
    }

    printf("[runtime] %s: ctrl_agree=1 | enc_oom=(dke_xof_rc=%d,rce=%d,rcd=%d,agree=%d,stack_dep=%d) | dec_oom=(dke_xof_rc=%d,rcd=%d,agree=%d)\n",
           label, enc_xof_rc, rce_oom0, rcd_hon, enc_agree, ct_stack_dep, dec_xof_rc, rcd_oom, dec_agree);
    free(pk); free(sk); free(ct); free(ct_b); free(ss_enc); free(ss_dec);
    return 0;
}
EOF

for lvl in 128 512; do
    DDIR="$WORK/impl/Reference_Implementation/DKEM-$lvl"
    "$CC" -O2 -std=c99 -fcommon \
        -DDKE_FORCE_SCALAR -DDKE_MODE="$lvl" -DDKE_HASH=0 -DDKE_RANDOM=0 \
        -I"$DDIR" "$WORK/driver.c" \
        "$DDIR/sm3.c" "$DDIR/dke_sm3.c" "$DDIR/dke_hash.c" "$DDIR/reduce.c" \
        "$DDIR/ntt.c" "$DDIR/poly.c" "$DDIR/polyvec.c" "$DDIR/random_sampling.c" \
        "$DDIR/dke_utils.c" "$DDIR/packing.c" "$DDIR/verify.c" "$DDIR/dkecpa.c" \
        "$DDIR/dkecca.c" "$DDIR/KEM_AlgorithmInstance.c" "$DDIR/drng.c" "$DDIR/auxfunc.c" \
        -Wl,--wrap=malloc,--wrap=dke_xof \
        -o "$WORK/test_$lvl"
    "$WORK/test_$lvl" "Reference/DKEM-$lvl"
done

echo "CONFIRMED $ID: DKE_CCA_enc_derand (dkecca.c:63) discards dke_xof() OOM across 12/12 trees and fails open (rc=0, agree=0)"
