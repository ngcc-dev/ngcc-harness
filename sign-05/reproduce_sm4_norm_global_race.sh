#!/bin/sh
# sign-05-16 standalone witness:
# All 8 sm4th_d3_128* trees (4 Reference, 4 Optimized; sm4th_em_d2* unaffected)
# store per-call prover/verifier mode and challenge values in three unsynchronized
# file-scope globals (g_sm4_current_delta, g_sm4_current_delta_sq,
# g_sm4_norm_verifier_mode) in sm4th_sm4_128.c.
#
# 1. Source audit across all 28 Reference and Optimized trees (8 affected, 20 unaffected,
#    plus sign-05-1 a0_tilde omission in sig_impl.c).
# 2. Isolated concurrent sm4_128_prover / sm4_128_verifier runs at shipped flags
#    (-O3 -flto=auto -DNDEBUG, no sanitizer, zero bavc.c/vole.c calls) on unmodified
#    Reference (and Optimized when CPU supports AVX2+PCLMUL) sm4th_d3_128f_loose,
#    with single-threaded controls.
# 3. Public-API isolation on Reference sm4th_d3_128f_loose (g_bavc_scratch and
#    g_vole_scratch made _Thread_local, DRBG mutex-serialized, sm4th_sm4_128.c
#    unmodified):
#    - Unmodified sig_impl.c: confirms sign-05-1 masks sm4th_sm4_128.c corruption
#      from unmodified sig_verify.
#    - Spec-faithful sig_impl.c (a0_tilde bound into chall_3): confirms sm4th_sm4_128.c
#      alone corrupts concurrent sig_sign and fails honest sig_verify with 0 forged
#      acceptances.
#    - TLS control (3 sm4th_sm4_128.c globals also _Thread_local): confirms 0 failures.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID="sign-05-16"
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: no python3"; exit 77; }

TOP="$ROOT/sign-05/Implementations"
REF="$TOP/Reference_Implementation"
OPT="$TOP/Optimized_Implementation"
[ -d "$REF" ] && [ -d "$OPT" ] || { echo "NOT CONFIRMED $ID: Implementations missing under $ROOT/sign-05"; exit 1; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/repro_sign05_16.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

# ---------------------------------------------------------------------------
# Step 1: Source audit across all 28 trees
# ---------------------------------------------------------------------------
python3 -B - "$REF" "$OPT" <<'PYEOF'
import pathlib, sys

ref = pathlib.Path(sys.argv[1])
opt = pathlib.Path(sys.argv[2])
trees = sorted([p for p in ref.iterdir() if p.is_dir()] + [p for p in opt.iterdir() if p.is_dir()])
assert len(trees) == 28, f"expected 28 trees, got {len(trees)}"

affected = []
em_unaffected = 0
other_no_file = 0
for t in trees:
    p = t / "sm4th_sm4_128.c"
    if not p.is_file():
        other_no_file += 1
        continue
    txt = p.read_text(encoding="utf-8", errors="replace")
    has_mode = "static int g_sm4_norm_verifier_mode = 0;" in txt
    has_d = "static bfSSS_t g_sm4_current_delta;" in txt
    has_d2 = "static bfSSS_t g_sm4_current_delta_sq;" in txt
    if t.name.startswith("sm4th_d3_128"):
        assert has_mode and has_d and has_d2, f"{t}: missing expected globals"
        sig_txt = (t / "sig_impl.c").read_text(encoding="utf-8", errors="replace")
        assert "const unsigned int num_a_tilde = deg - 1;" in sig_txt, f"{t}: expected sign-05-1 omission"
        affected.append(f"{t.parent.name}/{t.name}")
    else:
        assert not (has_mode or has_d or has_d2), f"{t}: unexpected globals"
        em_unaffected += 1

assert len(affected) == 8, f"expected 8 affected sm4th_d3_128* trees, got {len(affected)}"
assert em_unaffected == 8, f"expected 8 unaffected sm4th_em_d2* trees, got {em_unaffected}"
assert other_no_file == 12, f"expected 12 non-SM4 trees, got {other_no_file}"
print(f"source: verified 8/28 affected sm4th_d3_128* trees (4 Ref, 4 Opt), "
      f"8 unaffected sm4th_em_d2* trees, 12 non-SM4 trees; sign-05-1 a0_tilde omission confirmed")
PYEOF

# ---------------------------------------------------------------------------
# Step 2: Isolated sm4_128_prover / sm4_128_verifier concurrency (no sanitizer)
# ---------------------------------------------------------------------------
cat <<'CEOF' > "$WORK/iso_pv.c"
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "sm4th_sm4_128.h"

static const params_t* g_params;
static uint8_t* g_w;
static uint8_t* g_u;
static uint8_t** g_V;
static uint8_t** g_Q0;
static uint8_t** g_Q1;
static uint8_t* g_d0;
static uint8_t* g_d1;
static uint8_t g_in0[16], g_out0[16], g_in1[16], g_out1[16];
static uint8_t g_c2_0[56], g_c2_1[56];
static uint8_t g_c3_0[16], g_c3_1[16];
static uint8_t g_a1_0[16], g_a2_0[16], g_a1_1[16], g_a2_1[16];
static uint8_t g_ref_p_a0[16], g_ref_p_a1[16], g_ref_p_a2[16];
static uint8_t g_ref_v0_a0[16], g_ref_v1_a0[16];

static pthread_barrier_t g_bar;
static int g_iters;
static int g_pv_p_bad, g_pv_v_bad;
static int g_vv_v0_bad, g_vv_v1_bad;

static void fill_det(uint8_t* buf, size_t len, uint32_t seed) {
    uint32_t x = seed ? seed : 1u;
    for (size_t i = 0; i < len; ++i) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        buf[i] = (uint8_t)x;
    }
}

static uint8_t** alloc_rows(unsigned int rows, size_t row_bytes, uint32_t seed) {
    uint8_t** arr = calloc(rows, sizeof(uint8_t*));
    for (unsigned int i = 0; i < rows; ++i) {
        arr[i] = malloc(row_bytes);
        fill_det(arr[i], row_bytes, seed + 131u * (i + 1u));
    }
    return arr;
}

static void* thr_prover(void* arg) {
    (void)arg;
    uint8_t a0[16], a1[16], a2[16];
    int bad = 0;
    for (int i = 0; i < g_iters; ++i) {
        pthread_barrier_wait(&g_bar);
        sm4_128_prover(g_params, a0, a1, a2, g_w, g_u, g_V, g_in0, g_out0, g_c2_0);
        if (memcmp(a0, g_ref_p_a0, 16) != 0 ||
            memcmp(a1, g_ref_p_a1, 16) != 0 ||
            memcmp(a2, g_ref_p_a2, 16) != 0) {
            bad++;
        }
    }
    g_pv_p_bad = bad;
    return NULL;
}

static void* thr_ver_for_pv(void* arg) {
    (void)arg;
    uint8_t a0[16];
    int bad = 0;
    for (int i = 0; i < g_iters; ++i) {
        pthread_barrier_wait(&g_bar);
        sm4_128_verifier(g_params, a0, g_d0, g_Q0, g_in0, g_out0, g_c2_0, g_c3_0, g_a1_0, g_a2_0);
        if (memcmp(a0, g_ref_v0_a0, 16) != 0) bad++;
    }
    g_pv_v_bad = bad;
    return NULL;
}

static void* thr_ver0(void* arg) {
    (void)arg;
    uint8_t a0[16];
    int bad = 0;
    for (int i = 0; i < g_iters; ++i) {
        pthread_barrier_wait(&g_bar);
        sm4_128_verifier(g_params, a0, g_d0, g_Q0, g_in0, g_out0, g_c2_0, g_c3_0, g_a1_0, g_a2_0);
        if (memcmp(a0, g_ref_v0_a0, 16) != 0) bad++;
    }
    g_vv_v0_bad = bad;
    return NULL;
}

static void* thr_ver1(void* arg) {
    (void)arg;
    uint8_t a0[16];
    int bad = 0;
    for (int i = 0; i < g_iters; ++i) {
        pthread_barrier_wait(&g_bar);
        sm4_128_verifier(g_params, a0, g_d1, g_Q1, g_in1, g_out1, g_c2_1, g_c3_1, g_a1_1, g_a2_1);
        if (memcmp(a0, g_ref_v1_a0, 16) != 0) bad++;
    }
    g_vv_v1_bad = bad;
    return NULL;
}

int main(int argc, char** argv) {
    g_iters = (argc > 1) ? atoi(argv[1]) : 250;
    g_params = sm4th_params_d3_f();
    g_w = malloc(g_params->ell_bytes);
    g_u = malloc(g_params->ell_hat_bytes);
    g_d0 = malloc(g_params->ell_bytes);
    g_d1 = malloc(g_params->ell_bytes);
    fill_det(g_w, g_params->ell_bytes, 101u);
    fill_det(g_u, g_params->ell_hat_bytes, 202u);
    fill_det(g_d0, g_params->ell_bytes, 303u);
    fill_det(g_d1, g_params->ell_bytes, 404u);
    g_V = alloc_rows(g_params->lambda_f, g_params->ell_hat_bytes, 505u);
    g_Q0 = alloc_rows(g_params->lambda_f, g_params->ell_hat_bytes, 606u);
    g_Q1 = alloc_rows(g_params->lambda_f, g_params->ell_hat_bytes, 707u);
    fill_det(g_in0, 16, 11u); fill_det(g_out0, 16, 12u);
    fill_det(g_in1, 16, 13u); fill_det(g_out1, 16, 14u);
    fill_det(g_c2_0, 56, 15u); fill_det(g_c2_1, 56, 16u);
    fill_det(g_c3_0, 16, 17u); fill_det(g_c3_1, 16, 18u);
    fill_det(g_a1_0, 16, 19u); fill_det(g_a2_0, 16, 20u);
    fill_det(g_a1_1, 16, 21u); fill_det(g_a2_1, 16, 22u);

    /* Golden single-threaded outputs */
    sm4_128_prover(g_params, g_ref_p_a0, g_ref_p_a1, g_ref_p_a2,
                   g_w, g_u, g_V, g_in0, g_out0, g_c2_0);
    sm4_128_verifier(g_params, g_ref_v0_a0, g_d0, g_Q0,
                     g_in0, g_out0, g_c2_0, g_c3_0, g_a1_0, g_a2_0);
    sm4_128_verifier(g_params, g_ref_v1_a0, g_d1, g_Q1,
                     g_in1, g_out1, g_c2_1, g_c3_1, g_a1_1, g_a2_1);

    /* Single-thread control: 20 x 3 = 60 calls */
    int st_bad = 0;
    for (int i = 0; i < 20; ++i) {
        uint8_t a0[16], a1[16], a2[16];
        sm4_128_prover(g_params, a0, a1, a2, g_w, g_u, g_V, g_in0, g_out0, g_c2_0);
        if (memcmp(a0, g_ref_p_a0, 16) || memcmp(a1, g_ref_p_a1, 16) || memcmp(a2, g_ref_p_a2, 16))
            st_bad++;
        sm4_128_verifier(g_params, a0, g_d0, g_Q0, g_in0, g_out0, g_c2_0, g_c3_0, g_a1_0, g_a2_0);
        if (memcmp(a0, g_ref_v0_a0, 16)) st_bad++;
        sm4_128_verifier(g_params, a0, g_d1, g_Q1, g_in1, g_out1, g_c2_1, g_c3_1, g_a1_1, g_a2_1);
        if (memcmp(a0, g_ref_v1_a0, 16)) st_bad++;
    }

    pthread_barrier_init(&g_bar, NULL, 2);
    pthread_t t0, t1;
    pthread_create(&t0, NULL, thr_prover, NULL);
    pthread_create(&t1, NULL, thr_ver_for_pv, NULL);
    pthread_join(t0, NULL);
    pthread_join(t1, NULL);

    pthread_create(&t0, NULL, thr_ver0, NULL);
    pthread_create(&t1, NULL, thr_ver1, NULL);
    pthread_join(t0, NULL);
    pthread_join(t1, NULL);
    pthread_barrier_destroy(&g_bar);

    printf("st_bad=%d/60 pv_prover_bad=%d/%d pv_ver_bad=%d/%d vv_bad=(%d+%d)/%d\n",
           st_bad, g_pv_p_bad, g_iters, g_pv_v_bad, g_iters,
           g_vv_v0_bad, g_vv_v1_bad, 2 * g_iters);
    if (st_bad != 0 || g_pv_p_bad == 0 || (g_vv_v0_bad + g_vv_v1_bad) == 0) {
        return 1;
    }
    return 0;
}
CEOF

build_iso_pv() {
    tree=$1; label=$2
    d="$TOP/$tree/sm4th_d3_128f_loose"
    b="$WORK/iso_pv_$label"
    mkdir -p "$b"
    if [ "$tree" = "Reference_Implementation" ]; then
        cf="-O2 -std=c11 -pedantic -w -I$d -I$d/utils_sm4 -include $d/fallbacks.h -DSM4_SBOX_TABLE -DNDEBUG -O3 -flto=auto"
        asm=""
    else
        cf="-O3 -std=c11 -pedantic -w -I$d -I$d/utils_sm4 -include $d/fallbacks.h -DNDEBUG -march=native -flto=auto -mpclmul -DSM4TH_FIELD_PCLMUL -DSBOX_TABLE -DSM4_SBOX_TABLE -DPRG_ACCE=1 -DSM4TH_ENABLE_SM4_ACCE=1 -DSM4TH_ENABLE_HYGON_CIS=0"
        "$CC" -c -x assembler-with-cpp -o "$b/sm4_asm.o" "$d/utils_sm4/sm4_asm.S"
        asm="$b/sm4_asm.o"
    fi
    srcs="$d/sm4th_sm4_128.c $d/sm4_witness.c $d/params.c $d/fields.c $d/universal_hashing.c $d/utils.c $d/compat.c $d/utils_sm4/sm4_affine.c $d/utils_sm4/sm4_core.c $d/utils_sm4/sm4_ecb.c $d/utils_sm4/sm4_sbox.c"
    # shellcheck disable=SC2086
    "$CC" -O2 -std=gnu11 -w -I"$d" -I"$d/utils_sm4" -pthread -c -o "$b/drv.o" "$WORK/iso_pv.c"
    # shellcheck disable=SC2086
    "$CC" $cf -pthread -o "$b/bin" "$b/drv.o" $srcs $asm -lm
}

build_iso_pv Reference_Implementation ref
ref_pv_out="$("$WORK/iso_pv_ref/bin" 150)"
echo "isolated Ref sm4th_d3_128f_loose (-O3 -flto=auto -DNDEBUG): $ref_pv_out"

if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw pclmulqdq /proc/cpuinfo 2>/dev/null; then
    build_iso_pv Optimized_Implementation opt
    opt_pv_out="$("$WORK/iso_pv_opt/bin" 150)"
    echo "isolated Opt sm4th_d3_128f_loose (-O3 -march=native -flto=auto -DNDEBUG): $opt_pv_out"
fi

# ---------------------------------------------------------------------------
# Step 3: Public-API isolation (bavc/vole TLS, DRBG serialized, sm4th_sm4_128.c unmodified)
# ---------------------------------------------------------------------------
cat <<'CEOF' > "$WORK/api_iso.c"
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "drng.h"
#include "sm4th_d3_128f_loose_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;
static pthread_mutex_t g_drng_mu = PTHREAD_MUTEX_INITIALIZER;
extern int ngcc_real_get_random_number(DRNG_ctx *drng, unsigned char *buf, unsigned long long bits);

int get_random_number(DRNG_ctx *drng, unsigned char *buf, unsigned long long bits) {
    pthread_mutex_lock(&g_drng_mu);
    int r = ngcc_real_get_random_number(drng, buf, bits);
    pthread_mutex_unlock(&g_drng_mu);
    return r;
}

static unsigned char *g_pk1, *g_sk1, *g_pk2, *g_sk2, *g_sig1, *g_sig2;
static unsigned long long g_pklen, g_sklen, g_snlen;
static unsigned char g_m1[] = "message one for sm4_norm race";
static unsigned char g_m2[] = "message two for sm4_norm race";
static unsigned char g_mevil[] = "unsigned evil message for race";

static pthread_barrier_t g_bar;
static int g_iters;
static int g_sv_sign_bad, g_sv_ver_fail;
static int g_vv_v1_fail, g_vv_v2_fail;
static int g_evil_acc;

static void* thr_sv_sign(void* arg) {
    (void)arg;
    unsigned char* sn = malloc(g_snlen);
    unsigned char* all_sn = malloc((size_t)g_iters * g_snlen);
    int* rcs = calloc((size_t)g_iters, sizeof(int));
    for (int i = 0; i < g_iters; ++i) {
        unsigned long long sl = g_snlen;
        pthread_barrier_wait(&g_bar);
        rcs[i] = sig_sign(g_sk1, g_sklen, g_m1, sizeof(g_m1) - 1, sn, &sl);
        memcpy(all_sn + (size_t)i * g_snlen, sn, g_snlen);
    }
    pthread_barrier_wait(&g_bar); /* wait until verifier thread finishes */
    int bad = 0;
    for (int i = 0; i < g_iters; ++i) {
        if (rcs[i] == 0 && sig_verify(g_pk1, g_pklen, all_sn + (size_t)i * g_snlen, g_snlen, g_m1, sizeof(g_m1) - 1) != 0)
            bad++;
    }
    g_sv_sign_bad = bad;
    free(rcs); free(all_sn); free(sn);
    return NULL;
}

static void* thr_sv_ver(void* arg) {
    (void)arg;
    int fail = 0;
    for (int i = 0; i < g_iters; ++i) {
        pthread_barrier_wait(&g_bar);
        if (sig_verify(g_pk2, g_pklen, g_sig2, g_snlen, g_m2, sizeof(g_m2) - 1) != 0)
            fail++;
    }
    pthread_barrier_wait(&g_bar);
    g_sv_ver_fail = fail;
    return NULL;
}

static void* thr_vv1(void* arg) {
    (void)arg;
    int fail = 0;
    for (int i = 0; i < g_iters; ++i) {
        pthread_barrier_wait(&g_bar);
        if (sig_verify(g_pk1, g_pklen, g_sig1, g_snlen, g_m1, sizeof(g_m1) - 1) != 0)
            fail++;
    }
    g_vv_v1_fail = fail;
    return NULL;
}

static void* thr_vv2(void* arg) {
    (void)arg;
    int fail = 0;
    for (int i = 0; i < g_iters; ++i) {
        pthread_barrier_wait(&g_bar);
        if (sig_verify(g_pk2, g_pklen, g_sig2, g_snlen, g_m2, sizeof(g_m2) - 1) != 0)
            fail++;
    }
    g_vv_v2_fail = fail;
    return NULL;
}

static void* thr_evil(void* arg) {
    (void)arg;
    int acc = 0;
    for (int i = 0; i < g_iters; ++i) {
        pthread_barrier_wait(&g_bar);
        if (sig_verify(g_pk2, g_pklen, g_sig2, g_snlen, g_mevil, sizeof(g_mevil) - 1) == 0)
            acc++;
    }
    g_evil_acc = acc;
    return NULL;
}

int main(int argc, char** argv) {
    g_iters = (argc > 1) ? atoi(argv[1]) : 40;
    unsigned char seed[55];
    for (int i = 0; i < 55; ++i) seed[i] = (unsigned char)(i * 7 + 3);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    g_pklen = sig_get_pk_len_bytes();
    g_sklen = sig_get_sk_len_bytes();
    g_snlen = sig_get_sn_len_bytes();
    g_pk1 = malloc(g_pklen); g_sk1 = malloc(g_sklen); g_sig1 = malloc(g_snlen);
    g_pk2 = malloc(g_pklen); g_sk2 = malloc(g_sklen); g_sig2 = malloc(g_snlen);
    int c_v1 = -1, c_v2 = -1;
    for (int tries = 0; tries < 32; ++tries) {
        unsigned long long pl1 = g_pklen, sl1 = g_sklen, sn1 = g_snlen;
        if (sig_keygen(g_pk1, &pl1, g_sk1, &sl1) != 0) return 2;
        if (sig_sign(g_sk1, g_sklen, g_m1, sizeof(g_m1) - 1, g_sig1, &sn1) != 0) return 2;
        c_v1 = sig_verify(g_pk1, g_pklen, g_sig1, g_snlen, g_m1, sizeof(g_m1) - 1);
        if (c_v1 == 0) break;
    }
    for (int tries = 0; tries < 32; ++tries) {
        unsigned long long pl2 = g_pklen, sl2 = g_sklen, sn2 = g_snlen;
        if (sig_keygen(g_pk2, &pl2, g_sk2, &sl2) != 0) return 2;
        if (sig_sign(g_sk2, g_sklen, g_m2, sizeof(g_m2) - 1, g_sig2, &sn2) != 0) return 2;
        c_v2 = sig_verify(g_pk2, g_pklen, g_sig2, g_snlen, g_m2, sizeof(g_m2) - 1);
        if (c_v2 == 0) break;
    }
    int c_ev = sig_verify(g_pk2, g_pklen, g_sig2, g_snlen, g_mevil, sizeof(g_mevil) - 1);
    if (c_v1 != 0 || c_v2 != 0 || c_ev == 0) {
        fprintf(stderr, "control failed: v1=%d v2=%d evil=%d\n", c_v1, c_v2, c_ev);
        return 3;
    }

    pthread_barrier_init(&g_bar, NULL, 2);
    pthread_t t0, t1;
    pthread_create(&t0, NULL, thr_sv_sign, NULL);
    pthread_create(&t1, NULL, thr_sv_ver, NULL);
    pthread_join(t0, NULL); pthread_join(t1, NULL);

    pthread_create(&t0, NULL, thr_vv1, NULL);
    pthread_create(&t1, NULL, thr_vv2, NULL);
    pthread_join(t0, NULL); pthread_join(t1, NULL);

    pthread_create(&t0, NULL, thr_vv1, NULL);
    pthread_create(&t1, NULL, thr_evil, NULL);
    pthread_join(t0, NULL); pthread_join(t1, NULL);
    pthread_barrier_destroy(&g_bar);

    printf("ctrl=(v1=%d,v2=%d,evil=%d) SV(sign_bad=%d/%d,ver_fail=%d/%d) VV(fail=%d+%d/%d) EVIL(acc=%d/%d)\n",
           c_v1, c_v2, c_ev, g_sv_sign_bad, g_iters, g_sv_ver_fail, g_iters,
           g_vv_v1_fail, g_vv_v2_fail, 2 * g_iters, g_evil_acc, g_iters);
    return 0;
}
CEOF

build_api_iso() {
    mode=$1
    d="$WORK/api_$mode"
    cp -R "$REF/sm4th_d3_128f_loose" "$d"
    python3 -B - "$d" "$mode" <<'PYEOF'
import pathlib, sys
d = pathlib.Path(sys.argv[1])
mode = sys.argv[2]

# Always make bavc/vole scratch TLS so only sm4th_sm4_128.c globals can race
bavc = (d / "bavc.c").read_text()
assert "static bavc_scratch_cache_t g_bavc_scratch = {0};" in bavc
(d / "bavc.c").write_text(bavc.replace(
    "static bavc_scratch_cache_t g_bavc_scratch = {0};",
    "static _Thread_local bavc_scratch_cache_t g_bavc_scratch = {0};", 1))

vole = (d / "vole.c").read_text()
assert "static vole_scratch_cache_t g_vole_scratch = {0};" in vole
(d / "vole.c").write_text(vole.replace(
    "static vole_scratch_cache_t g_vole_scratch = {0};",
    "static _Thread_local vole_scratch_cache_t g_vole_scratch = {0};", 1))

if mode in ("spec_a0", "tls_ctrl"):
    # Bind a0_tilde into hash_challenge_3_init / hash_challenge_3 per spec (fixes sign-05-1)
    hdr = (d / "sig_impl_internal.h").read_text()
    old_h1 = "void hash_challenge_3_init(H2_context_t* h2_ctx, const uint8_t* chall_2,\n                           const uint8_t* a_tilde, unsigned int lambda,\n                           unsigned int deg);"
    new_h1 = "void hash_challenge_3_init(H2_context_t* h2_ctx, const uint8_t* chall_2,\n                           const uint8_t* a0_tilde, const uint8_t* a_tilde, unsigned int lambda,\n                           unsigned int deg);"
    assert old_h1 in hdr
    hdr = hdr.replace(old_h1, new_h1, 1)
    old_h2 = "void hash_challenge_3(const params_t* params, uint8_t* chall_3,\n                      const uint8_t* chall_2, const uint8_t* a_tilde,\n                      const uint8_t* ctr, unsigned int lambda);"
    new_h2 = "void hash_challenge_3(const params_t* params, uint8_t* chall_3,\n                      const uint8_t* chall_2, const uint8_t* a0_tilde, const uint8_t* a_tilde,\n                      const uint8_t* ctr, unsigned int lambda);"
    assert old_h2 in hdr
    hdr = hdr.replace(old_h2, new_h2, 1)
    (d / "sig_impl_internal.h").write_text(hdr)

    sc = (d / "sig_impl.c").read_text()
    old_f1 = """void hash_challenge_3_init(H2_context_t* h2_ctx, const uint8_t* chall_2,
                           const uint8_t* a_tilde, unsigned int lambda,
                           unsigned int deg) {
  const unsigned int lambda_bytes = lambda / 8;
  const unsigned int num_a_tilde = deg - 1;

  H2_init(h2_ctx);
  H2_update(h2_ctx, chall_2, 3 * lambda_bytes + 8);
  H2_update(h2_ctx, a_tilde, lambda_bytes * num_a_tilde);
}"""
    new_f1 = """void hash_challenge_3_init(H2_context_t* h2_ctx, const uint8_t* chall_2,
                           const uint8_t* a0_tilde, const uint8_t* a_tilde, unsigned int lambda,
                           unsigned int deg) {
  const unsigned int lambda_bytes = lambda / 8;
  const unsigned int num_a_tilde = deg - 1;

  H2_init(h2_ctx);
  H2_update(h2_ctx, chall_2, 3 * lambda_bytes + 8);
  H2_update(h2_ctx, a0_tilde, lambda_bytes);
  H2_update(h2_ctx, a_tilde, lambda_bytes * num_a_tilde);
}"""
    assert old_f1 in sc
    sc = sc.replace(old_f1, new_f1, 1)
    old_f2 = """void hash_challenge_3(const params_t* params, uint8_t* chall_3,
                      const uint8_t* chall_2, const uint8_t* a_tilde,
                      const uint8_t* ctr, unsigned int lambda) {
  H2_context_t h2_ctx;
  hash_challenge_3_init(&h2_ctx, chall_2, a_tilde, lambda, params->deg);"""
    new_f2 = """void hash_challenge_3(const params_t* params, uint8_t* chall_3,
                      const uint8_t* chall_2, const uint8_t* a0_tilde, const uint8_t* a_tilde,
                      const uint8_t* ctr, unsigned int lambda) {
  H2_context_t h2_ctx;
  hash_challenge_3_init(&h2_ctx, chall_2, a0_tilde, a_tilde, lambda, params->deg);"""
    assert old_f2 in sc
    sc = sc.replace(old_f2, new_f2, 1)
    sc = sc.replace(
        "hash_challenge_3_init(&chall_3_ctx, chall_2, signature_a1_tilde(params, sig), lambda_f,",
        "hash_challenge_3_init(&chall_3_ctx, chall_2, a0_tilde, signature_a1_tilde(params, sig), lambda_f,", 1)
    sc = sc.replace(
        "hash_challenge_3(params, chall_3, chall_2, dsignature_a1_tilde(params, sig),",
        "hash_challenge_3(params, chall_3, chall_2, a0_tilde, dsignature_a1_tilde(params, sig),", 1)
    (d / "sig_impl.c").write_text(sc)

if mode == "tls_ctrl":
    sm = (d / "sm4th_sm4_128.c").read_text()
    sm = sm.replace("static bfSSS_t g_sm4_current_delta;", "static _Thread_local bfSSS_t g_sm4_current_delta;", 1)
    sm = sm.replace("static bfSSS_t g_sm4_current_delta_sq;", "static _Thread_local bfSSS_t g_sm4_current_delta_sq;", 1)
    sm = sm.replace("static int g_sm4_norm_verifier_mode = 0;", "static _Thread_local int g_sm4_norm_verifier_mode = 0;", 1)
    (d / "sm4th_sm4_128.c").write_text(sm)
PYEOF
    cf="-O2 -std=c11 -pedantic -w -I$d -I$d/utils_sm4 -include $d/fallbacks.h -DSM4_SBOX_TABLE -DNDEBUG -O3 -flto=auto"
    srcs="$d/auxfunc.c $d/bavc.c $d/compat.c $d/fields.c $d/owf.c $d/params.c $d/prg.c $d/random_oracle.c $d/sig_impl.c $d/sig_timing.c $d/sm4_witness.c $d/sm4th_d3_128f_loose.c $d/sm4th_d3_128f_loose_AlgorithmInstance.c $d/sm4th_sm4_128.c $d/universal_hashing.c $d/utils.c $d/vole.c $d/utils_sm4/sm4_affine.c $d/utils_sm4/sm4_core.c $d/utils_sm4/sm4_ecb.c $d/utils_sm4/sm4_sbox.c"
    # shellcheck disable=SC2086
    "$CC" $cf -Dget_random_number=ngcc_real_get_random_number -c -o "$d/drng_w.o" "$d/drng.c"
    # shellcheck disable=SC2086
    "$CC" -O2 -std=gnu11 -w -I"$d" -I"$d/utils_sm4" -pthread -c -o "$d/drv.o" "$WORK/api_iso.c"
    # shellcheck disable=SC2086
    "$CC" $cf -pthread -o "$d/bin" "$d/drv.o" "$d/drng_w.o" $srcs -lm
}

build_api_iso unmod_sig_impl &
build_api_iso spec_a0 &
build_api_iso tls_ctrl &
wait
for b in api_unmod_sig_impl api_spec_a0 api_tls_ctrl; do
    [ -x "$WORK/$b/bin" ] || { echo "NOT CONFIRMED $ID: build failed for $b"; exit 1; }
done

out_unmod="$("$WORK/api_unmod_sig_impl/bin" 24)"
echo "public-API Ref (bavc/vole TLS, unmodified sig_impl [sign-05-1 masks]): $out_unmod"
out_spec="$("$WORK/api_spec_a0/bin" 24)"
echo "public-API Ref (bavc/vole TLS, a0_tilde bound, ONLY sm4th_sm4_128.c racing): $out_spec"
out_tls="$("$WORK/api_tls_ctrl/bin" 24)"
echo "public-API Ref (full TLS control incl. sm4th_sm4_128.c): $out_tls"

python3 -B - "$out_unmod" "$out_spec" "$out_tls" <<'PYEOF'
import re, sys

def parse(s):
    m = re.search(r"SV\(sign_bad=(\d+)/(\d+),ver_fail=(\d+)/(\d+)\) VV\(fail=(\d+)\+(\d+)/(\d+)\) EVIL\(acc=(\d+)/(\d+)\)", s)
    assert m, f"failed to parse: {s}"
    return tuple(int(x) for x in m.groups())

u_sb, _, u_vf, _, u_v1, u_v2, _, u_ev, _ = parse(sys.argv[1])
s_sb, _, s_vf, _, s_v1, s_v2, _, s_ev, _ = parse(sys.argv[2])
t_sb, _, t_vf, _, t_v1, t_v2, _, t_ev, _ = parse(sys.argv[3])

assert (u_sb, u_vf, u_v1, u_v2, u_ev) == (0, 0, 0, 0, 0), f"unexpected unmod_sig_impl result: {sys.argv[1]}"
assert (s_sb + s_vf) > 0 and (s_v1 + s_v2) > 0, f"expected sm4th_sm4_128.c race failures in spec_a0: {sys.argv[2]}"
assert s_ev == 0, f"unexpected evil accept: {s_ev}"
assert (t_sb, t_vf, t_v1, t_v2, t_ev) == (0, 0, 0, 0, 0), f"TLS control failed: {sys.argv[3]}"
PYEOF

echo "VERIFIED $ID (Info / Withdrawn): unsynchronized sm4th_sm4_128.c globals corrupt internal prover/verifier outputs across 8/28 sm4th_d3_128* trees, but unmodified public API shows 0 failures due to sign-05-1 masking (failures appear only after patching sig_impl.c to bind a0_tilde; 0 forged accepts; 0 failures in TLS control)"
exit 0
