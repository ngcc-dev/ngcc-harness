#!/bin/sh
# sign-05-17 standalone witness:
# Unsynchronized file-scope g_h1_batch_scratch / g_h1_batch_scratch_cap in bavc.c
# across 10/28 active trees (5 Ref + 5 Opt ublockith/vistrutith; Ref ublockith_d3_256s
# guards it under undefined #ifdef SM3_ACCE), plus -DNDEBUG stripping assert(h1_rc == 0)
# on auxfunc.c:pseudohash OOM.
#
# 1. Source audit across all 28 Reference and Optimized trees (10 active, 1 #ifdef SM3_ACCE,
#    17 absent).
# 2. Direct bavc_commit() concurrency at shipped -O3 -DNDEBUG (no sanitizer; bavc_commit_em
#    never touches g_bavc_scratch/g_vole_scratch):
#    - Ref ublockith_d3_256f, Opt ublockith_d3_256f (when x86-64 AVX2+PCLMUL), Ref vistrutith_d3_512f
#    - Unaffected control: Ref ublockith_d3_256s (no SM3_ACCE -> 0 mismatches)
#    - TLS control: Ref ublockith_d3_256f with g_h1_batch_scratch* _Thread_local -> 0 mismatches
# 3. Public-API sig_sign / sig_verify isolation on Ref ublockith_d3_256f (-O3 -DNDEBUG,
#    no sanitizer, DRBG mutex-serialized, g_bavc_scratch & g_vole_scratch made _Thread_local
#    so ONLY g_h1_batch_scratch races), plus full TLS control.
# 4. Secondary -DNDEBUG assert(h1_rc == 0) OOM check on Ref ublockith_d3_256f:
#    failing one pseudohash allocation makes sig_sign return 0 with an invalid signature
#    (verify == -1), while faulted sig_verify fails closed (-1).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID="sign-05-17"
CC="${CC:-gcc}"
command -v "$CC" >/dev/null 2>&1 || { echo "SKIP $ID: no C compiler"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: no python3"; exit 77; }

TOP="$ROOT/sign-05/Implementations"
REF="$TOP/Reference_Implementation"
OPT="$TOP/Optimized_Implementation"
[ -d "$REF" ] && [ -d "$OPT" ] || { echo "NOT CONFIRMED $ID: Implementations missing under $ROOT/sign-05"; exit 1; }

TMPDIR="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "$TMPDIR/repro_sign05_17.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM

# ---------------------------------------------------------------------------
# Step 1: Source audit across all 28 trees
# ---------------------------------------------------------------------------
python3 -B - "$REF" "$OPT" <<'PYEOF'
import pathlib, re, sys

ref = pathlib.Path(sys.argv[1])
opt = pathlib.Path(sys.argv[2])
trees = sorted([p for p in ref.iterdir() if p.is_dir()] + [p for p in opt.iterdir() if p.is_dir()])
assert len(trees) == 28, f"expected 28 trees, got {len(trees)}"

expected_active = {
    f"{fam}/{name}"
    for fam in ("Reference_Implementation", "Optimized_Implementation")
    for name in (
        "ublockith_d3_256f",
        "ublockith_em_d3_256f",
        "ublockith_em_d3_256s",
        "vistrutith_d3_512f",
        "vistrutith_d3_512s",
    )
}

active = set()
guarded = []
absent = 0
for t in trees:
    key = f"{t.parent.name}/{t.name}"
    txt = (t / "bavc.c").read_text(encoding="utf-8", errors="replace")
    if "g_h1_batch_scratch" not in txt:
        absent += 1
        continue
    if re.search(r"#ifdef\s+SM3_ACCE\s*\nstatic uint8_t\*\s+g_h1_batch_scratch\s*=\s*NULL;", txt):
        assert not (t / "auxfunc_acce.h").exists(), f"{key}: unexpected auxfunc_acce.h"
        guarded.append(key)
    else:
        assert "static uint8_t* g_h1_batch_scratch = NULL;" in txt, f"{key}: unexpected decl"
        assert "static size_t g_h1_batch_scratch_cap = 0;" in txt, f"{key}: missing cap decl"
        assert "assert(h1_rc == 0);" in txt, f"{key}: missing assert(h1_rc == 0)"
        active.add(key)

assert active == expected_active, f"active set mismatch: {active ^ expected_active}"
assert guarded == ["Reference_Implementation/ublockith_d3_256s"], f"unexpected guarded: {guarded}"
assert absent == 17, f"expected 17 absent trees, got {absent}"
print("source: verified 10/28 active unconditional g_h1_batch_scratch trees (5 Ref + 5 Opt), "
      "1/28 #ifdef SM3_ACCE-guarded (Ref ublockith_d3_256s), 17/28 absent")
PYEOF

# ---------------------------------------------------------------------------
# Step 2: Direct bavc_commit() two-thread concurrency (shipped -O3 -DNDEBUG)
# ---------------------------------------------------------------------------
cat <<'CEOF' > "$WORK/bavc_race.c"
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bavc.h"
#include "params.h"

static const params_t* g_params;
static uint8_t g_rk0[64], g_rk1[64], g_iv0[64], g_iv1[64];
static uint8_t g_ref_h0[128], g_ref_h1[128];
static pthread_barrier_t g_bar;
static int g_iters;
static int g_bad0, g_bad1;

static void fill_det(uint8_t* p, size_t n, uint8_t base) {
    for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)(base + i * 17u);
}

static void* worker(void* arg) {
    int tid = *(int*)arg;
    const uint8_t* rk = tid ? g_rk1 : g_rk0;
    const uint8_t* iv = tid ? g_iv1 : g_iv0;
    const uint8_t* ref_h = tid ? g_ref_h1 : g_ref_h0;
    size_t hlen = 2u * g_params->lambda_bytes;
    int bad = 0;
    for (int i = 0; i < g_iters; ++i) {
        bavc_t b;
        memset(&b, 0, sizeof(b));
        pthread_barrier_wait(&g_bar);
        bavc_commit(g_params, &b, rk, iv);
        if (memcmp(b.h, ref_h, hlen) != 0) bad++;
        bavc_clear(&b);
    }
    if (tid) g_bad1 = bad; else g_bad0 = bad;
    return NULL;
}

int main(int argc, char** argv) {
    g_iters = (argc > 1) ? atoi(argv[1]) : 100;
    int expect_race = (argc > 2) ? atoi(argv[2]) : 1;
    g_params = PARAMS_FN();
    size_t hlen = 2u * g_params->lambda_bytes;
    fill_det(g_rk0, sizeof(g_rk0), 0x11);
    fill_det(g_rk1, sizeof(g_rk1), 0x55);
    fill_det(g_iv0, sizeof(g_iv0), 0x22);
    fill_det(g_iv1, sizeof(g_iv1), 0x66);

    bavc_t b0, b1;
    memset(&b0, 0, sizeof(b0)); memset(&b1, 0, sizeof(b1));
    bavc_commit(g_params, &b0, g_rk0, g_iv0);
    memcpy(g_ref_h0, b0.h, hlen);
    bavc_clear(&b0);
    bavc_commit(g_params, &b1, g_rk1, g_iv1);
    memcpy(g_ref_h1, b1.h, hlen);
    bavc_clear(&b1);

    int st_bad = 0;
    for (int i = 0; i < 6; ++i) {
        bavc_t b;
        memset(&b, 0, sizeof(b));
        bavc_commit(g_params, &b, (i & 1) ? g_rk1 : g_rk0, (i & 1) ? g_iv1 : g_iv0);
        if (memcmp(b.h, (i & 1) ? g_ref_h1 : g_ref_h0, hlen) != 0) st_bad++;
        bavc_clear(&b);
    }

    pthread_barrier_init(&g_bar, NULL, 2);
    pthread_t t0, t1;
    int id0 = 0, id1 = 1;
    pthread_create(&t0, NULL, worker, &id0);
    pthread_create(&t1, NULL, worker, &id1);
    pthread_join(t0, NULL);
    pthread_join(t1, NULL);
    pthread_barrier_destroy(&g_bar);

    int total_bad = g_bad0 + g_bad1;
    printf("st_bad=%d/6 conc_bad=%d/%d (tid0=%d,tid1=%d)\n",
           st_bad, total_bad, 2 * g_iters, g_bad0, g_bad1);
    if (st_bad != 0) return 1;
    if (expect_race && total_bad == 0) return 1;
    if (!expect_race && total_bad != 0) return 1;
    return 0;
}
CEOF

build_bavc_test() {
    tree=$1; setname=$2; pfn=$3; label=$4; tls=$5
    d="$WORK/bavc_$label"
    cp -R "$TOP/$tree/$setname" "$d"
    if [ "$tls" = 1 ]; then
        python3 -B - "$d/bavc.c" <<'PYEOF'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
t = p.read_text()
t = t.replace("static uint8_t* g_h1_batch_scratch = NULL;", "static _Thread_local uint8_t* g_h1_batch_scratch = NULL;", 1)
t = t.replace("static size_t g_h1_batch_scratch_cap = 0;", "static _Thread_local size_t g_h1_batch_scratch_cap = 0;", 1)
p.write_text(t)
PYEOF
    fi
    common="$d/auxfunc.c $d/bavc.c $d/compat.c $d/params.c $d/prg.c $d/random_oracle.c $d/utils.c"
    extra=""
    defs=""
    inc="-I$d"
    case "$setname" in
        ublockith_*)
            extra="$d/utils_ballet/Ballet256256_coreE.c"
            inc="$inc -I$d/utils_ballet -I$d/utils_ublock"
            defs="-DUSE_BALLET=1 -DHAVE_BALLET_CORE=1"
            if [ "$tree" = "Optimized_Implementation" ]; then
                defs="$defs -march=native -mavx2 -mpclmul -DUBLOCKITH_FIELD_PCLMUL -DPRG_ACCE=1 -DUBLOCKITH_ENABLE_SM4_ACCE=0"
            fi
            ;;
        vistrutith_*)
            extra="$d/utils_vistrutah/vistrutah.c"
            inc="$inc -I$d/utils_vistrutah"
            defs="-DSBOX_TABLE"
            ;;
    esac
    # shellcheck disable=SC2086
    "$CC" -O2 -std=gnu11 -w $inc -DPARAMS_FN="$pfn" -pthread -c -o "$d/drv.o" "$WORK/bavc_race.c"
    # shellcheck disable=SC2086
    "$CC" -O3 -std=c11 -pedantic -w $inc -include "$d/fallbacks.h" $defs -DNDEBUG \
        -pthread -o "$d/bin" "$d/drv.o" $common $extra -lm
}

build_bavc_test Reference_Implementation ublockith_d3_256f ublockith_params_d3_256f ref_u256f 0 &
build_bavc_test Reference_Implementation ublockith_d3_256f ublockith_params_d3_256f ref_u256f_tls 1 &
build_bavc_test Reference_Implementation ublockith_d3_256s ublockith_params_d3_256s ref_u256s 0 &
build_bavc_test Reference_Implementation vistrutith_d3_512f vistrutith_params_d3_512f ref_v512f 0 &
has_opt=0
if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw pclmulqdq /proc/cpuinfo 2>/dev/null; then
    has_opt=1
    build_bavc_test Optimized_Implementation ublockith_d3_256f ublockith_params_d3_256f opt_u256f 0 &
fi
wait

for b in bavc_ref_u256f bavc_ref_u256f_tls bavc_ref_u256s bavc_ref_v512f; do
    [ -x "$WORK/$b/bin" ] || { echo "NOT CONFIRMED $ID: build failed for $b"; exit 1; }
done
if [ "$has_opt" = 1 ]; then
    [ -x "$WORK/bavc_opt_u256f/bin" ] || { echo "NOT CONFIRMED $ID: build failed for bavc_opt_u256f"; exit 1; }
fi

out="$("$WORK/bavc_ref_u256f/bin" 30 1)"
echo "direct bavc_commit Ref ublockith_d3_256f: $out"
if [ "$has_opt" = 1 ]; then
    out="$("$WORK/bavc_opt_u256f/bin" 30 1)"
    echo "direct bavc_commit Opt ublockith_d3_256f: $out"
fi
out="$("$WORK/bavc_ref_v512f/bin" 8 1)"
echo "direct bavc_commit Ref vistrutith_d3_512f: $out"
out="$("$WORK/bavc_ref_u256s/bin" 4 0)"
echo "direct bavc_commit Ref ublockith_d3_256s (SM3_ACCE undef control): $out"
out="$("$WORK/bavc_ref_u256f_tls/bin" 30 0)"
echo "direct bavc_commit Ref ublockith_d3_256f (TLS control): $out"

# ---------------------------------------------------------------------------
# Step 3: Public-API isolation on Ref ublockith_d3_256f (ONLY g_h1_batch_scratch races)
# ---------------------------------------------------------------------------
cat <<'CEOF' > "$WORK/api_u256.c"
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "drng.h"
#include "ublockith_d3_256f_AlgorithmInstance.h"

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
static unsigned char g_m1[] = "ublockith h1 scratch race msg 1";
static unsigned char g_m2[] = "ublockith h1 scratch race msg 2";
static unsigned char g_mevil[] = "ublockith unsigned evil message";

static pthread_barrier_t g_bar;
static int g_iters;
static int g_ss_bad0, g_ss_bad1;
static int g_vv_fail0, g_vv_fail1;
static int g_evil_acc;

static void* thr_sign(void* arg) {
    int tid = *(int*)arg;
    unsigned char* sk = tid ? g_sk2 : g_sk1;
    unsigned char* pk = tid ? g_pk2 : g_pk1;
    unsigned char* m = tid ? g_m2 : g_m1;
    size_t ml = tid ? sizeof(g_m2) - 1 : sizeof(g_m1) - 1;
    unsigned char* all = malloc((size_t)g_iters * g_snlen);
    int* rcs = calloc((size_t)g_iters, sizeof(int));
    for (int i = 0; i < g_iters; ++i) {
        unsigned long long sl = g_snlen;
        pthread_barrier_wait(&g_bar);
        rcs[i] = sig_sign(sk, g_sklen, m, ml, all + (size_t)i * g_snlen, &sl);
    }
    pthread_barrier_wait(&g_bar);
    int bad = 0;
    for (int i = 0; i < g_iters; ++i) {
        if (rcs[i] == 0 && sig_verify(pk, g_pklen, all + (size_t)i * g_snlen, g_snlen, m, ml) != 0)
            bad++;
    }
    if (tid) g_ss_bad1 = bad; else g_ss_bad0 = bad;
    free(rcs); free(all);
    return NULL;
}

static void* thr_ver(void* arg) {
    int tid = *(int*)arg;
    unsigned char* pk = tid ? g_pk2 : g_pk1;
    unsigned char* sig = tid ? g_sig2 : g_sig1;
    unsigned char* m = tid ? g_m2 : g_m1;
    size_t ml = tid ? sizeof(g_m2) - 1 : sizeof(g_m1) - 1;
    int fail = 0;
    for (int i = 0; i < g_iters; ++i) {
        pthread_barrier_wait(&g_bar);
        if (sig_verify(pk, g_pklen, sig, g_snlen, m, ml) != 0) fail++;
    }
    if (tid) g_vv_fail1 = fail; else g_vv_fail0 = fail;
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
    g_iters = (argc > 1) ? atoi(argv[1]) : 20;
    int expect_race = (argc > 2) ? atoi(argv[2]) : 1;
    unsigned char seed[55];
    for (int i = 0; i < 55; ++i) seed[i] = (unsigned char)(i * 11 + 5);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    g_pklen = sig_get_pk_len_bytes();
    g_sklen = sig_get_sk_len_bytes();
    g_snlen = sig_get_sn_len_bytes();
    g_pk1 = malloc(g_pklen); g_sk1 = malloc(g_sklen); g_sig1 = malloc(g_snlen);
    g_pk2 = malloc(g_pklen); g_sk2 = malloc(g_sklen); g_sig2 = malloc(g_snlen);
    unsigned long long pl1 = g_pklen, sl1 = g_sklen, sn1 = g_snlen;
    unsigned long long pl2 = g_pklen, sl2 = g_sklen, sn2 = g_snlen;
    if (sig_keygen(g_pk1, &pl1, g_sk1, &sl1) != 0) return 2;
    if (sig_keygen(g_pk2, &pl2, g_sk2, &sl2) != 0) return 2;
    if (sig_sign(g_sk1, g_sklen, g_m1, sizeof(g_m1) - 1, g_sig1, &sn1) != 0) return 2;
    if (sig_sign(g_sk2, g_sklen, g_m2, sizeof(g_m2) - 1, g_sig2, &sn2) != 0) return 2;

    int c_v1 = sig_verify(g_pk1, g_pklen, g_sig1, g_snlen, g_m1, sizeof(g_m1) - 1);
    int c_v2 = sig_verify(g_pk2, g_pklen, g_sig2, g_snlen, g_m2, sizeof(g_m2) - 1);
    int c_ev = sig_verify(g_pk2, g_pklen, g_sig2, g_snlen, g_mevil, sizeof(g_mevil) - 1);
    if (c_v1 != 0 || c_v2 != 0 || c_ev == 0) return 3;

    pthread_barrier_init(&g_bar, NULL, 2);
    pthread_t t0, t1;
    int id0 = 0, id1 = 1;
    pthread_create(&t0, NULL, thr_sign, &id0);
    pthread_create(&t1, NULL, thr_sign, &id1);
    pthread_join(t0, NULL); pthread_join(t1, NULL);

    pthread_create(&t0, NULL, thr_ver, &id0);
    pthread_create(&t1, NULL, thr_ver, &id1);
    pthread_join(t0, NULL); pthread_join(t1, NULL);

    pthread_create(&t0, NULL, thr_ver, &id0);
    pthread_create(&t1, NULL, thr_evil, NULL);
    pthread_join(t0, NULL); pthread_join(t1, NULL);
    pthread_barrier_destroy(&g_bar);

    int ss_bad = g_ss_bad0 + g_ss_bad1;
    int vv_fail = g_vv_fail0 + g_vv_fail1;
    printf("ctrl=(v1=%d,v2=%d,evil=%d) SS_bad=%d/%d VV_fail=%d/%d EVIL_acc=%d/%d\n",
           c_v1, c_v2, c_ev, ss_bad, 2 * g_iters, vv_fail, 2 * g_iters, g_evil_acc, g_iters);
    if (g_evil_acc != 0) return 1;
    if (expect_race && (ss_bad == 0 || vv_fail == 0)) return 1;
    if (!expect_race && (ss_bad != 0 || vv_fail != 0)) return 1;
    return 0;
}
CEOF

build_api_u256() {
    label=$1; full_tls=$2
    d="$WORK/api_$label"
    cp -R "$REF/ublockith_d3_256f" "$d"
    python3 -B - "$d" "$full_tls" <<'PYEOF'
import pathlib, sys
d = pathlib.Path(sys.argv[1])
full_tls = sys.argv[2] == "1"
b = (d / "bavc.c").read_text()
b = b.replace("static bavc_scratch_cache_t g_bavc_scratch = {0};",
              "static _Thread_local bavc_scratch_cache_t g_bavc_scratch = {0};", 1)
if full_tls:
    b = b.replace("static uint8_t* g_h1_batch_scratch = NULL;",
                  "static _Thread_local uint8_t* g_h1_batch_scratch = NULL;", 1)
    b = b.replace("static size_t g_h1_batch_scratch_cap = 0;",
                  "static _Thread_local size_t g_h1_batch_scratch_cap = 0;", 1)
(d / "bavc.c").write_text(b)
v = (d / "vole.c").read_text()
v = v.replace("static vole_scratch_cache_t g_vole_scratch = {0};",
              "static _Thread_local vole_scratch_cache_t g_vole_scratch = {0};", 1)
(d / "vole.c").write_text(v)
PYEOF
    cf="-O3 -std=c11 -pedantic -w -I$d -I$d/utils_ublock -I$d/utils_ballet -include $d/fallbacks.h -DUSE_BALLET=1 -DHAVE_BALLET_CORE=1 -DNDEBUG"
    srcs="$d/auxfunc.c $d/bavc.c $d/compat.c $d/fields.c $d/owf.c $d/params.c $d/prg.c $d/random_oracle.c $d/sig_impl.c $d/universal_hashing.c $d/utils.c $d/vole.c $d/utils_ballet/Ballet256256_coreE.c $d/utils_ublock/sig_impl_ublock.c $d/utils_ublock/ublock_affine.c $d/utils_ublock/ublock_constraints.c $d/utils_ublock/ublock_core.c $d/utils_ublock/ublock_ecb.c $d/utils_ublock/ublock_witness.c $d/utils_ublock/ublockith_ublock_256.c $d/ublockith_d3_256f.c $d/ublockith_d3_256f_AlgorithmInstance.c"
    # shellcheck disable=SC2086
    "$CC" $cf -Dget_random_number=ngcc_real_get_random_number -c -o "$d/drng_w.o" "$d/drng.c"
    # shellcheck disable=SC2086
    "$CC" -O2 -std=gnu11 -w -I"$d" -pthread -c -o "$d/drv.o" "$WORK/api_u256.c"
    # shellcheck disable=SC2086
    "$CC" $cf -pthread -o "$d/bin" "$d/drv.o" "$d/drng_w.o" $srcs -lm
}

build_api_u256 race 0 &
build_api_u256 tls 1 &
wait
for b in api_race api_tls; do
    [ -x "$WORK/$b/bin" ] || { echo "NOT CONFIRMED $ID: build failed for $b"; exit 1; }
done

out="$("$WORK/api_race/bin" 10 1)"
echo "public-API Ref ublockith_d3_256f (ONLY g_h1_batch_scratch racing): $out"
out="$("$WORK/api_tls/bin" 10 0)"
echo "public-API Ref ublockith_d3_256f (full TLS control): $out"

# ---------------------------------------------------------------------------
# Step 4: Secondary -DNDEBUG assert(h1_rc == 0) OOM check on Ref ublockith_d3_256f
# ---------------------------------------------------------------------------
cat <<'CEOF' > "$WORK/oom_h1.c"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "drng.h"
#include "ublockith_d3_256f_AlgorithmInstance.h"

DRNG_ctx drng_algorithm;

extern void* __real_malloc(size_t sz);
static int g_arm = 0;
static int g_failed = 0;

void* __wrap_malloc(size_t sz) {
    if (g_arm && !g_failed && sz >= 16384 && sz <= 17000) {
        g_failed = 1;
        return NULL;
    }
    return __real_malloc(sz);
}

int main(void) {
    unsigned char seed[55];
    for (int i = 0; i < 55; ++i) seed[i] = (unsigned char)(i * 3 + 1);
    init_random_number(&drng_algorithm, seed, sizeof(seed));

    unsigned long long pklen = sig_get_pk_len_bytes();
    unsigned long long sklen = sig_get_sk_len_bytes();
    unsigned long long snlen = sig_get_sn_len_bytes();
    unsigned char* pk = malloc(pklen);
    unsigned char* sk = malloc(sklen);
    unsigned char* sig_ok = malloc(snlen);
    unsigned char* sig_bad = malloc(snlen);
    unsigned char msg[] = "h1 oom assert ndebug test";

    if (sig_keygen(pk, &pklen, sk, &sklen) != 0) return 2;

    unsigned long long sl = snlen;
    int c_sign = sig_sign(sk, sklen, msg, sizeof(msg) - 1, sig_ok, &sl);
    int c_ver = sig_verify(pk, pklen, sig_ok, sl, msg, sizeof(msg) - 1);

    g_arm = 1; g_failed = 0;
    unsigned long long sl_bad = snlen;
    int f_sign = sig_sign(sk, sklen, msg, sizeof(msg) - 1, sig_bad, &sl_bad);
    int hit_sign = g_failed;
    g_arm = 0;
    int f_sign_ver = sig_verify(pk, pklen, sig_bad, sl_bad, msg, sizeof(msg) - 1);

    g_arm = 1; g_failed = 0;
    int f_ver = sig_verify(pk, pklen, sig_ok, sl, msg, sizeof(msg) - 1);
    int hit_ver = g_failed;
    g_arm = 0;

    printf("ctrl=(sign=%d,ver=%d) fault_sign=(hit=%d,rc=%d,unfaulted_ver=%d) fault_ver=(hit=%d,rc=%d)\n",
           c_sign, c_ver, hit_sign, f_sign, f_sign_ver, hit_ver, f_ver);
    free(pk); free(sk); free(sig_ok); free(sig_bad);
    if (c_sign != 0 || c_ver != 0 || !hit_sign || f_sign != 0 || f_sign_ver != -1 || !hit_ver || f_ver != -1)
        return 1;
    return 0;
}
CEOF

d="$REF/ublockith_d3_256f"
cf="-O3 -std=c11 -pedantic -w -I$d -I$d/utils_ublock -I$d/utils_ballet -include $d/fallbacks.h -DUSE_BALLET=1 -DHAVE_BALLET_CORE=1 -DNDEBUG"
srcs="$d/auxfunc.c $d/bavc.c $d/compat.c $d/drng.c $d/fields.c $d/owf.c $d/params.c $d/prg.c $d/random_oracle.c $d/sig_impl.c $d/universal_hashing.c $d/utils.c $d/vole.c $d/utils_ballet/Ballet256256_coreE.c $d/utils_ublock/sig_impl_ublock.c $d/utils_ublock/ublock_affine.c $d/utils_ublock/ublock_constraints.c $d/utils_ublock/ublock_core.c $d/utils_ublock/ublock_ecb.c $d/utils_ublock/ublock_witness.c $d/utils_ublock/ublockith_ublock_256.c $d/ublockith_d3_256f.c $d/ublockith_d3_256f_AlgorithmInstance.c"
# shellcheck disable=SC2086
"$CC" $cf -Wl,--wrap=malloc -o "$WORK/oom_h1" "$WORK/oom_h1.c" $srcs -lm
oom_out="$("$WORK/oom_h1" 2>/dev/null)"
echo "ndebug assert(h1_rc==0) OOM Ref ublockith_d3_256f: $oom_out"

echo "CONFIRMED $ID: unsynchronized g_h1_batch_scratch corrupts concurrent bavc_commit, sig_sign, and sig_verify across 10/28 active trees (0 forged accepts; 0 failures in TLS and SM3_ACCE-undef controls), and -DNDEBUG strips assert(h1_rc == 0) on pseudohash OOM"
exit 0
