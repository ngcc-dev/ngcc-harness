#!/bin/sh
# kem-41-14 (#591): Across all 24/24 submitted ZEN KEM_AlgorithmInstance.c trees
# (3 Reference + 21 Optimized across x86AVX2, ARMv7, ARMv8, ARM CortexM-3,
# ARM CortexM-4 m4/ & ref/, and FPGA ZEN_swift_*), the candidate-owned FO
# wrapper discards the integer error return codes of pseudohash() and
# pseudoXOF() (80 unchecked sites total), returning 0 with stale/uninitialized
# stack buffers (distinct from kem-41-2's symmetric.c keygen sampling defect).
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "${NGCC_ROOT:-$ROOT}" || exit 2

ID="kem-41-14"
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: $CC not found"; exit 77; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/ngcc_kem41_14.XXXXXX")" || exit 2
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

ln -s "$PWD/kem-41/Implementations" "$WORK/impl"

# 1. Source audit across all 24/24 KEM_AlgorithmInstance.c files
file_cnt=0
site_cnt=0
for rel in \
    "Reference_Implementation/ZEN_128/KEM_AlgorithmInstance.c:2:0" \
    "Reference_Implementation/ZEN_256/KEM_AlgorithmInstance.c:2:0" \
    "Reference_Implementation/ZEN_512/KEM_AlgorithmInstance.c:5:1" \
    "Optimized_Implementation/x86AVX2/ZEN_128/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/x86AVX2/ZEN_256/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/x86AVX2/ZEN_512/KEM_AlgorithmInstance.c:5:1" \
    "Optimized_Implementation/ARMv7/ZEN_128/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/ARMv7/ZEN_256/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/ARMv7/ZEN_512/KEM_AlgorithmInstance.c:5:1" \
    "Optimized_Implementation/ARMv8/ZEN_128/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/ARMv8/ZEN_256/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/ARMv8/ZEN_512/KEM_AlgorithmInstance.c:5:1" \
    "Optimized_Implementation/ARM CortexM-3/ZEN_128/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/ARM CortexM-3/ZEN_256/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/ARM CortexM-3/ZEN_512/KEM_AlgorithmInstance.c:5:1" \
    "Optimized_Implementation/ARM CortexM-4/ZEN_128/crypto_kem/ZEN-128/m4/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/ARM CortexM-4/ZEN_128/crypto_kem/ZEN-128/ref/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/ARM CortexM-4/ZEN_256/crypto_kem/ZEN-256/m4/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/ARM CortexM-4/ZEN_256/crypto_kem/ZEN-256/ref/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/ARM CortexM-4/ZEN_512/crypto_kem/ZEN-512/m4/KEM_AlgorithmInstance.c:5:1" \
    "Optimized_Implementation/ARM CortexM-4/ZEN_512/crypto_kem/ZEN-512/ref/KEM_AlgorithmInstance.c:5:1" \
    "Optimized_Implementation/FPGA/ZEN_128/software/ZEN_swift_128/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/FPGA/ZEN_256/software/ZEN_swift_256/KEM_AlgorithmInstance.c:2:0" \
    "Optimized_Implementation/FPGA/ZEN_512/software/ZEN_swift_512/KEM_AlgorithmInstance.c:5:1"; do
    rem="${rel#*:}"
    fpath="$WORK/impl/${rel%%:*}"
    exp_ph="${rem%%:*}"
    exp_px="${rem#*:}"
    [ -f "$fpath" ] || { echo "NOT CONFIRMED $ID: missing $fpath"; exit 1; }
    got_ph="$(grep -c 'pseudohash(' "$fpath" || true)"
    got_px="$(grep -c 'pseudoXOF(' "$fpath" || true)"
    got_chk="$(grep -Ec 'if[[:space:]]*\([^)]*pseudo(hash|XOF)' "$fpath" || true)"
    [ "$got_ph" -eq "$exp_ph" ] && [ "$got_px" -eq "$exp_px" ] && [ "$got_chk" -eq 0 ] ||
        { echo "NOT CONFIRMED $ID: $fpath expected ($exp_ph,$exp_px,0) got ($got_ph,$got_px,$got_chk)"; exit 1; }
    file_cnt=$((file_cnt + 1))
    site_cnt=$((site_cnt + got_ph + got_px))
done
[ "$file_cnt" -eq 24 ] && [ "$site_cnt" -eq 80 ] ||
    { echo "NOT CONFIRMED $ID: expected 24 files / 80 sites, got $file_cnt / $site_cnt"; exit 1; }
echo "[1] Source audit: 24/24 KEM_AlgorithmInstance.c trees contain 80 unchecked pseudohash/pseudoXOF calls (0 return-code checks)"

# 2. Runtime witness on Reference ZEN_128, Reference ZEN_512, and x86AVX2 ZEN_128
cat <<'EOF' > "$WORK/driver.c"
#define _POSIX_C_SOURCE 200112L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "drng.h"
#include "params.h"
#include "KEM_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

void *__real_malloc(size_t sz);
int __real_pseudohash(int dlen, const unsigned char *msg, unsigned long long mlen, unsigned char *out);
int __real_pseudoXOF(unsigned long long olen, const unsigned char *msg, unsigned long long mlen, unsigned char *out);
void __real_zen_pseudoXOF(uint8_t *out, size_t out_bytes, const uint8_t *in, size_t in_bytes);

static int g_target_ph = 0, g_ph_cnt = 0;
static int g_target_wrapper_px = 0, g_wrapper_px_cnt = 0;
static int g_in_zen_sym_xof = 0;
static int g_in_target_helper = 0;
static int g_oom_fired = 0;
static int g_helper_rc = 0;

void *__wrap_malloc(size_t sz) {
    if (g_in_target_helper && !g_oom_fired) {
        g_oom_fired = 1;
        return NULL;
    }
    return __real_malloc(sz);
}

void __wrap_zen_pseudoXOF(uint8_t *out, size_t out_bytes, const uint8_t *in, size_t in_bytes) {
    g_in_zen_sym_xof++;
    __real_zen_pseudoXOF(out, out_bytes, in, in_bytes);
    g_in_zen_sym_xof--;
}

int __wrap_pseudohash(int dlen, const unsigned char *msg, unsigned long long mlen, unsigned char *out) {
    g_ph_cnt++;
    if (g_target_ph > 0 && g_ph_cnt == g_target_ph) {
        g_in_target_helper = 1;
        int rc = __real_pseudohash(dlen, msg, mlen, out);
        g_helper_rc = rc;
        g_in_target_helper = 0;
        return rc;
    }
    return __real_pseudohash(dlen, msg, mlen, out);
}

int __wrap_pseudoXOF(unsigned long long olen, const unsigned char *msg, unsigned long long mlen, unsigned char *out) {
    if (g_in_zen_sym_xof == 0) {
        g_wrapper_px_cnt++;
        if (g_target_wrapper_px > 0 && g_wrapper_px_cnt == g_target_wrapper_px) {
            g_in_target_helper = 1;
            int rc = __real_pseudoXOF(olen, msg, mlen, out);
            g_helper_rc = rc;
            g_in_target_helper = 0;
            return rc;
        }
    }
    return __real_pseudoXOF(olen, msg, mlen, out);
}

static void reset_faults(int ph, int wpx) {
    g_target_ph = ph; g_ph_cnt = 0;
    g_target_wrapper_px = wpx; g_wrapper_px_cnt = 0;
    g_in_target_helper = 0; g_oom_fired = 0; g_helper_rc = 0;
}

static void __attribute__((noinline)) scrub_stack(unsigned char v) {
    volatile unsigned char buf[8192];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = v;
}

static int run_back_to_back_enc(const unsigned char *pk1, const unsigned char *pk2,
                                unsigned long long pk_len,
                                unsigned char *ss_mal, unsigned char *ss_bob_enc,
                                unsigned char *ct1, unsigned char *ct2) {
    unsigned long long ssl1 = 0, ssl2 = 0, ctl1 = 0, ctl2 = 0;
    reset_faults(0, 0);
    if (kem_enc((unsigned char *)pk1, pk_len, ss_mal, &ssl1, ct1, &ctl1) != 0) return -10;
    /* Fail the kr pseudohash in Bob's kem_enc (#1 at 128/256, #2 at 512) */
    int kr_idx = (ZEN_SYM_LEN_BYTES == 64) ? 2 : 1;
    reset_faults(kr_idx, 0);
    return kem_enc((unsigned char *)pk2, pk_len, ss_bob_enc, &ssl2, ct2, &ctl2);
}

static unsigned char *alloc_aligned32(size_t n) {
    void *p = NULL;
    size_t cap = ((n + 63u) & ~(size_t)31u);
    if (posix_memalign(&p, 32u, cap) != 0) return NULL;
    return (unsigned char *)p;
}

int main(int argc, char **argv) {
    const char *label = (argc > 1) ? argv[1] : "ZEN";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x41u + (unsigned)i * 3u);
    if (init_random_number(&drng_algorithm, seed, sizeof(seed)) != 0) return 2;

    unsigned long long pk_len = kem_get_pk_len_bytes();
    unsigned long long sk_len = kem_get_sk_len_bytes();
    unsigned long long ct_len = kem_get_ct_len_bytes();
    unsigned long long ss_len = kem_get_ss_len_bytes();

    unsigned char *pk1 = alloc_aligned32((size_t)pk_len);
    unsigned char *sk1 = alloc_aligned32((size_t)sk_len);
    unsigned char *pk2 = alloc_aligned32((size_t)pk_len);
    unsigned char *sk2 = alloc_aligned32((size_t)sk_len);
    unsigned char *ct1 = alloc_aligned32((size_t)ct_len);
    unsigned char *ct2 = alloc_aligned32((size_t)ct_len);
    unsigned char *ss_mal = alloc_aligned32((size_t)ss_len);
    unsigned char *ss_bob_enc = alloc_aligned32((size_t)ss_len);
    unsigned char *ss_bob_dec = alloc_aligned32((size_t)ss_len);
    if (!pk1 || !sk1 || !pk2 || !sk2 || !ct1 || !ct2 || !ss_mal || !ss_bob_enc || !ss_bob_dec) return 2;

    unsigned long long pkl = 0, skl = 0, ctl = 0, ssl = 0;
    reset_faults(0, 0);
    if (kem_keygen(pk1, &pkl, sk1, &skl) != 0) return 1;
    if (kem_keygen(pk2, &pkl, sk2, &skl) != 0) return 1;

    /* Control round-trip */
    if (kem_enc(pk2, pkl, ss_bob_enc, &ssl, ct2, &ctl) != 0) return 1;
    if (kem_dec(sk2, skl, ct2, ctl, ss_bob_dec, &ssl) != 0) return 1;
    if (memcmp(ss_bob_enc, ss_bob_dec, (size_t)ss_len) != 0) return 1;

    /* Back-to-back kem_enc failing pseudohash(..., kr) on Bob's call */
    int rce_oom = run_back_to_back_enc(pk1, pk2, pkl, ss_mal, ss_bob_enc, ct1, ct2);
    int enc_fired = g_oom_fired, enc_hrc = g_helper_rc;
    reset_faults(0, 0);
    int rcd_hon = kem_dec(sk2, skl, ct2, ctl, ss_bob_dec, &ssl);
    int stale_prev = (memcmp(ss_bob_enc, ss_mal, (size_t)ss_len) == 0);
    int bob_agree = (memcmp(ss_bob_enc, ss_bob_dec, (size_t)ss_len) == 0);
    if (!enc_fired || enc_hrc == 0 || rce_oom != 0 || rcd_hon != 0 || bob_agree != 0) {
        fprintf(stderr, "enc kr OOM check failed (%s): fired=%d hrc=%d rce=%d rcd=%d agree=%d\n",
                label, enc_fired, enc_hrc, rce_oom, rcd_hon, bob_agree);
        return 1;
    }

    int z512_kg_ok = -1, z512_ssp_ok = -1;
#if ZEN_SYM_LEN_BYTES == 64
    /* ZEN_512 extra wrapper calls: pseudohash(pk) in kem_keygen and pseudoXOF(ssp) in kem_dec */
    reset_faults(1, 0);
    int rck512 = kem_keygen(pk1, &pkl, sk1, &skl);
    int kg_fired = g_oom_fired, kg_hrc = g_helper_rc;
    reset_faults(0, 0);
    if (kem_enc(pk1, pkl, ss_mal, &ssl, ct1, &ctl) != 0) return 1;
    if (kem_dec(sk1, skl, ct1, ctl, ss_bob_dec, &ssl) != 0) return 1;
    int kg_agree = (memcmp(ss_mal, ss_bob_dec, (size_t)ss_len) == 0);
    if (!kg_fired || kg_hrc == 0 || rck512 != 0 || kg_agree != 0) return 1;
    z512_kg_ok = 1;

    /* Invalid ciphertext decapsulation with pseudoXOF(..., ssp) OOM */
    ct2[0] ^= 0xFFu;
    reset_faults(0, 0);
    unsigned char ss_rej_hon[64];
    if (kem_dec(sk2, skl, ct2, ctl, ss_rej_hon, &ssl) != 0) return 1;
    reset_faults(0, 1);
    scrub_stack(0xA5);
    int rcd_ssp = kem_dec(sk2, skl, ct2, ctl, ss_bob_dec, &ssl);
    if (!g_oom_fired || g_helper_rc == 0 || rcd_ssp != 0 ||
        memcmp(ss_bob_dec, ss_rej_hon, (size_t)ss_len) == 0) return 1;
    z512_ssp_ok = 1;
#endif

    printf("[runtime] %s: ctrl_agree=1 | enc_kr_oom=(helper_rc=%d,rce=%d,prev_match=%d,honest_dec_agree=%d) | z512_extra=(kg=%d,dec_ssp=%d)\n",
           label, enc_hrc, rce_oom, stale_prev, bob_agree, z512_kg_ok, z512_ssp_ok);

    free(pk1); free(sk1); free(pk2); free(sk2); free(ct1); free(ct2);
    free(ss_mal); free(ss_bob_enc); free(ss_bob_dec);
    return 0;
}
EOF

for lvl in ZEN_128 ZEN_512; do
    ZDIR="$WORK/impl/Reference_Implementation/$lvl"
    "$CC" -O2 -std=c99 -I"$ZDIR" "$WORK/driver.c" \
        "$ZDIR/auxfunc.c" "$ZDIR/drng.c" "$ZDIR/sample.c" "$ZDIR/ntt.c" \
        "$ZDIR/poly.c" "$ZDIR/symmetric.c" "$ZDIR/pke.c" "$ZDIR/KEM_AlgorithmInstance.c" \
        -Wl,--wrap=malloc,--wrap=pseudohash,--wrap=pseudoXOF,--wrap=zen_pseudoXOF \
        -o "$WORK/test_ref_$lvl"
    "$WORK/test_ref_$lvl" "Reference/$lvl"
done

if [ -f /proc/cpuinfo ] && grep -q '\bavx2\b' /proc/cpuinfo; then
    ADIR="$WORK/impl/Optimized_Implementation/x86AVX2/ZEN_128"
    "$CC" -O3 -std=c99 -mavx2 -I"$ADIR" "$WORK/driver.c" \
        "$ADIR/auxfunc.c" "$ADIR/drng.c" "$ADIR/sample.c" "$ADIR/ntt.S" \
        "$ADIR/poly.c" "$ADIR/symmetric.c" "$ADIR/pke.c" "$ADIR/KEM_AlgorithmInstance.c" \
        -Wl,--wrap=malloc,--wrap=pseudohash,--wrap=pseudoXOF,--wrap=zen_pseudoXOF \
        -o "$WORK/test_avx2_128"
    "$WORK/test_avx2_128" "Optimized-x86AVX2/ZEN_128"
else
    echo "[runtime] Optimized-x86AVX2 skipped: host CPU lacks avx2"
fi

echo "CONFIRMED $ID: KEM_AlgorithmInstance.c discards pseudohash/pseudoXOF OOM across 24/24 trees (rc=0, agree=0)"
