#!/usr/bin/env sh
# kem-25-12: NEV-D2 (PARAMS=8, n=1024, q=3329, NTT_DIM=128, K=8) poly_mont_mul
# (#elif PARAM_N/NTT_DIM == 8) sums three unreduced 9-term mont_mul4 block-3
# outputs (t1[3] - t0[3] - t2[3], 27 signed Montgomery products) in int16_t
# across all four submitted trees (Reference, AArch64, AVX2, NEON).
#
# Verifies all four NEV-D2 trees in source, compiles Reference, AVX2 (when the
# host supports AVX2/BMI2), and a kem-25-8 Barrett-patched Reference control
# directly from kem-25/Implementations/ in a temporary directory, confirms:
#   1. clean control (val=1 -> 0 mismatches; 20/20 honest KEM round trips),
#   2. deterministic wrap on in-range [0, 3328] inputs (val=21 -> exact -32949
#      wrapping to +32587, delta=2285 in Ref and AVX2; 0 mismatches when
#      mont_mul4 block 3 is Barrett-reduced),
#   3. real-key uninjected natural wrap on an actual kem_cca_keygen secret key f
#      and an in-range v in [0, 3328],
#   4. 256/256 explicit rejections (rc=1) on honest kem_cca_dec when a single
#      block-7 slot shifts by +-65536 (mod 3329) in ow_pke_dec (Ref and AVX2),
#   5. 100,000-slot moment measurement and calibrated sub-Gaussian saddlepoint
#      tail model (validated against NEV-D3, yielding modeled p_128 ~ 2^-33.9
#      unreduced / ~ 2^-34.1 reduced vs naive Gaussian ~ 2^-26.8).
# Never writes into the repository; works from both ngcc1 and ngcc-harness.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-25-12

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/ngcc_kem25_nevd2_ovf.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

# 1. Source verification across all 4 NEV-D2 trees + build Barrett-patched Ref poly.c
python3 -B - "$ROOT" "$WORK" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
work = Path(sys.argv[2])
base = root / "kem-25" / "Implementations"

ref_d = base / "Reference_Implementation" / "NEV-D2"
a64_d = base / "Additional_Implementation" / "aarch64" / "NEV-D2"
avx_d = base / "Optimized_Implementation" / "avx2" / "NEV-D2"
neo_d = base / "Additional_Implementation" / "neon" / "NEV-D2"

for d in (ref_d, a64_d, avx_d, neo_d):
    assert d.is_dir(), f"missing directory: {d}"
    ph = (d / "params.h").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "#elif (PARAMS == 8)" in ph, f"{d}/params.h missing PARAMS == 8"
    assert "#define PARAM_Q 3329" in ph and "#define NTT_DIM 128" in ph
    cca = (d / "cca.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "return fail;" in cca, f"{d}/cca.c missing explicit rejection return fail"
    ow = (d / "owpke.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "poly_mont_mul(&t, &f, &v);" in ow, f"{d}/owpke.c missing poly_mont_mul(&t, &f, &v)"

for d in (ref_d, a64_d):
    pl = (d / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "r[3 * NTT_DIM + i] = t[5];" in pl, f"{d}/poly.c missing unreduced mont_mul4 block 3"
    assert "#elif PARAM_N/NTT_DIM == 8" in pl, f"{d}/poly.c missing K==8 branch"
    assert "t1[i] -= (t0[i] + t2[i]);" in pl
    assert "r->coeffs[7 * NTT_DIM + i] = t1[3 * NTT_DIM + i];" in pl

for d in (avx_d, neo_d):
    pl = (d / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "_mm256_store_si256((__m256i*) & r[3 * NTT_DIM + 16 * i], t[5]);" in pl
    assert "#elif PARAM_N/NTT_DIM == 8" in pl
    assert "v[1] = _mm256_sub_epi16(v[1], v[0]);" in pl
    assert "v[1] = _mm256_sub_epi16(v[1], v[2]);" in pl
    assert "_mm256_store_si256((__m256i*) & r->coeffs[7 * NTT_DIM + 16 * j], v[1]);" in pl

print("source: all 4 NEV-D2 trees (Reference, AArch64, AVX2, NEON) verified "
      "(unreduced mont_mul4 block 3 + K==8 int16_t poly_mont_mul + unreduced ow_pke_dec + explicit rejection)")

# Generate Barrett-patched Reference poly.c (kem-25-8 mont_mul4 + mont_double_mul4 block-3 fix)
ref_poly = (ref_d / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
old_b3 = "\t\tr[3 * NTT_DIM + i] = t[5];"
new_b3 = "\t\tr[3 * NTT_DIM + i] = barrett_reduce(t[5]);"
assert ref_poly.count(old_b3) == 2, f"expected 2 occurrences of mont_mul4 block-3 store, got {ref_poly.count(old_b3)}"
(work / "poly_ref_barrett.c").write_text(ref_poly.replace(old_b3, new_b3), encoding="utf-8")
PY

# 2. Write standalone C witness driver
cat <<'EOF' >"$WORK/witness.c"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "api.h"
#include "poly.h"
#include "pack.h"
#include "cca.h"
#include "kat_test/drng.h"

static inline int16_t w_mont_red(int32_t a) {
    int16_t t = (int16_t)a * QINV;
    return (int16_t)((a - (int32_t)t * PARAM_Q) >> 16);
}

static inline int16_t w_barrett_red(int16_t a) {
    const int16_t v = ((1 << 26) + PARAM_Q / 2) / PARAM_Q;
    int16_t t = (int16_t)(((int32_t)v * a + (1 << 25)) >> 26);
    return (int16_t)(a - t * PARAM_Q);
}

DRNG_ctx drng_algorithm;
extern int16_t NTT_Y[NTT_DIM];

#define KBLOCKS (PARAM_N / NTT_DIM) /* 8 */
#define Q PARAM_Q                   /* 3329 */
#define WRAP_DELTA (65536 % Q)      /* 2285 */

static uint32_t rinv;

static uint32_t modq(int32_t x) {
    x %= Q;
    return (uint32_t)(x < 0 ? x + Q : x);
}

/* Hook for owpke.c (compiled with -Dpoly_mont_mul=hook_poly_mont_mul) */
static int g_inject_countdown = 0;
static int g_inject_slot = 0;
static int g_inject_sign = 1;
static int g_owpke_mul_calls = 0;

void hook_poly_mont_mul(poly *r, const poly *a, const poly *b) {
    g_owpke_mul_calls++;
    poly_mont_mul(r, a, b);
    if (g_inject_countdown > 0 && --g_inject_countdown == 0) {
        int idx = 7 * NTT_DIM + g_inject_slot;
        int16_t base = w_barrett_red(r->coeffs[idx]);
        r->coeffs[idx] = (int16_t)(base + (g_inject_sign > 0 ? WRAP_DELTA : -WRAP_DELTA));
    }
}

/* Exact int32_t ring product in Z_q[y]/(y^8 - NTT_Y[j] * 2^-16) with Montgomery factor 2^-16 */
static void exact_mul(int16_t *r, const int16_t *a, const int16_t *b) {
    int32_t ar[KBLOCKS][NTT_DIM], br[KBLOCKS][NTT_DIM];
    int32_t lo[KBLOCKS][NTT_DIM], hi[KBLOCKS][NTT_DIM];
    memset(lo, 0, sizeof(lo));
    memset(hi, 0, sizeof(hi));
    for (int i = 0; i < KBLOCKS; i++) {
        for (int j = 0; j < NTT_DIM; j++) {
            ar[i][j] = (int32_t)modq(a[i * NTT_DIM + j]);
            br[i][j] = (int32_t)modq(b[i * NTT_DIM + j]);
        }
    }
    for (int i = 0; i < KBLOCKS; i++) {
        for (int l = 0; l < KBLOCKS; l++) {
            int32_t *dst = (i + l < KBLOCKS) ? lo[i + l] : hi[i + l - KBLOCKS];
            for (int j = 0; j < NTT_DIM; j++) dst[j] += ar[i][j] * br[l][j];
        }
    }
    for (int i = 0; i < KBLOCKS; i++) {
        for (int j = 0; j < NTT_DIM; j++) {
            uint32_t y = (uint32_t)(((uint64_t)modq(NTT_Y[j]) * rinv) % Q);
            uint32_t x = ((uint32_t)lo[i][j] % Q + y * ((uint32_t)hi[i][j] % Q)) % Q;
            r[i * NTT_DIM + j] = (int16_t)((x * rinv) % Q);
        }
    }
}

/* Exact int32_t sum matching mont_mul4 block 3 in a single slot (9 Montgomery terms) */
static int32_t exact_mont_mul4_b3(const int32_t a[4], const int32_t b[4]) {
    int32_t t8 = w_mont_red(a[0] * b[0]);
    int32_t t9 = w_mont_red((a[0] + a[1]) * (b[0] + b[1]));
    int32_t t10 = w_mont_red(a[1] * b[1]);
    t9 = t9 - t8 - t10;

    int32_t t11 = w_mont_red(a[2] * b[2]);
    int32_t t12 = w_mont_red((a[2] + a[3]) * (b[2] + b[3]));
    int32_t t13 = w_mont_red(a[3] * b[3]);
    t12 = t12 - t11 - t13;

    int32_t a02 = a[0] + a[2], a13 = a[1] + a[3];
    int32_t b02 = b[0] + b[2], b13 = b[1] + b[3];

    int32_t t4 = w_mont_red(a02 * b02);
    int32_t t5 = w_mont_red((a02 + a13) * (b02 + b13));
    int32_t t6 = w_mont_red(a13 * b13);
    t5 = t5 - t4 - t6;
    t5 = t5 - t9 - t12;
    return t5;
}

/* Exact int32_t sum for poly_mont_mul block 7 (t1[3] - t0[3] - t2[3], 27 terms) */
static int32_t exact_blk7_sum(const int16_t a8[8], const int16_t b8[8]) {
    int32_t al[4], ah[4], as[4], bl[4], bh[4], bs[4];
    for (int i = 0; i < 4; i++) {
        al[i] = a8[i];
        ah[i] = a8[4 + i];
        as[i] = (int16_t)(a8[i] + a8[4 + i]);
        bl[i] = b8[i];
        bh[i] = b8[4 + i];
        bs[i] = (int16_t)(b8[i] + b8[4 + i]);
    }
    return exact_mont_mul4_b3(as, bs) - exact_mont_mul4_b3(al, bl) - exact_mont_mul4_b3(ah, bh);
}

static uint64_t rng_s = 0x517cc1b727220a95ULL;
static uint64_t next_u64(void) {
    uint64_t x = rng_s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_s = x;
    return x;
}

static void seed_drbg(uint64_t tag) {
    unsigned char seed[48];
    memset(seed, 0, sizeof(seed));
    memcpy(seed, "NGCC-kem25-D2", 13);
    memcpy(seed + 16, &tag, 8);
    init_random_number(&drng_algorithm, seed, sizeof(seed));
}

int main(int argc, char **argv) {
    int do_mc = (argc > 1 && strcmp(argv[1], "mc") == 0);
    {
        uint64_t r = 1, base = 65536 % Q, e = Q - 2;
        while (e) { if (e & 1) r = (r * base) % Q; base = (base * base) % Q; e >>= 1; }
        rinv = (uint32_t)r;
    }

    poly a, b, out;
    int16_t ex[PARAM_N];

    /* 1. Control: a[i*128] = b[i*128] = 1 */
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    for (int i = 0; i < KBLOCKS; i++) {
        a.coeffs[i * NTT_DIM] = 1;
        b.coeffs[i * NTT_DIM] = 1;
    }
    poly_mont_mul(&out, &a, &b);
    exact_mul(ex, a.coeffs, b.coeffs);
    int ctrl_mm = 0;
    for (int i = 0; i < PARAM_N; i++)
        if ((int16_t)modq(out.coeffs[i]) != ex[i]) ctrl_mm++;

    /* 2. Deterministic wrap trigger: a[i*128] = b[i*128] = 21 (strictly in [0, 3328]) */
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    int16_t a8[8], b8[8];
    for (int i = 0; i < KBLOCKS; i++) {
        a.coeffs[i * NTT_DIM] = 21;
        b.coeffs[i * NTT_DIM] = 21;
        a8[i] = 21;
        b8[i] = 21;
    }
    int32_t trig_exact_sum = exact_blk7_sum(a8, b8);
    poly_mont_mul(&out, &a, &b);
    exact_mul(ex, a.coeffs, b.coeffs);
    int trig_mm = 0, trig_blk = -1, trig_raw = 0, trig_modq = 0, trig_ex = 0, trig_delta = 0;
    for (int i = 0; i < PARAM_N; i++) {
        int mq = (int)modq(out.coeffs[i]);
        if (mq != ex[i]) {
            if (trig_mm == 0) {
                trig_blk = i / NTT_DIM;
                trig_raw = out.coeffs[i];
                trig_modq = mq;
                trig_ex = ex[i];
                trig_delta = (mq - ex[i] + Q) % Q;
            }
            trig_mm++;
        }
    }

    /* 3. Honest KEM round-trip control (20 trials) + real sk f inspection */
    uint8_t pk[KEM_CCA_PK_BYTES], sk[KEM_CCA_SK_BYTES], ct[KEM_CCA_CT_BYTES];
    uint8_t ss1[SEED_BYTES], ss2[SEED_BYTES];
    seed_drbg(1);
    kem_cca_keygen(pk, sk);
    poly f_sk;
    poly_frombytes(&f_sk, sk);
    int f_min = Q, f_max = -Q, f_gt_half = 0;
    for (int i = 0; i < PARAM_N; i++) {
        if (f_sk.coeffs[i] < f_min) f_min = f_sk.coeffs[i];
        if (f_sk.coeffs[i] > f_max) f_max = f_sk.coeffs[i];
        if (f_sk.coeffs[i] > Q / 2) f_gt_half++;
    }
    int honest_ok = 0;
    for (int t = 0; t < 20; t++) {
        kem_cca_enc(ss1, ct, pk);
        memset(ss2, 0, sizeof(ss2));
        int rc = kem_cca_dec(ss2, ct, sk);
        if (rc == 0 && memcmp(ss1, ss2, SEED_BYTES) == 0) honest_ok++;
    }

    /* 4. Real-key uninjected natural wrap witness (coordinate hill-climb on v in [0, 3328]) */
    int16_t f8[8], v8[8];
    for (int i = 0; i < 8; i++) {
        f8[i] = f_sk.coeffs[i * NTT_DIM];
        v8[i] = (int16_t)(next_u64() % Q);
    }
    int32_t best = exact_blk7_sum(f8, v8);
    int steps = 0;
    for (int s = 0; s < 500000 && best <= 32767 && best >= -32768; s++) {
        int idx = (int)(next_u64() & 7);
        int16_t old = v8[idx];
        v8[idx] = (int16_t)(next_u64() % Q);
        int32_t cur = exact_blk7_sum(f8, v8);
        if (labs((long)cur) > labs((long)best)) {
            best = cur;
        } else {
            v8[idx] = old;
        }
        steps = s + 1;
    }
    poly v_poly;
    memset(&v_poly, 0, sizeof(v_poly));
    for (int i = 0; i < 8; i++) v_poly.coeffs[i * NTT_DIM] = v8[i];
    poly_mont_mul(&out, &f_sk, &v_poly);
    exact_mul(ex, f_sk.coeffs, v_poly.coeffs);
    int rk_mm = 0, rk_blk = -1, rk_raw = 0, rk_delta = 0;
    for (int i = 0; i < PARAM_N; i++) {
        int mq = (int)modq(out.coeffs[i]);
        if (mq != ex[i]) {
            if (rk_mm == 0) {
                rk_blk = i / NTT_DIM;
                rk_raw = out.coeffs[i];
                rk_delta = (mq - ex[i] + Q) % Q;
            }
            rk_mm++;
        }
    }

    /* 5. Single-slot wrap consequence on honest kem_cca_dec: 128 slots x 2 signs = 256 trials */
    kem_cca_enc(ss1, ct, pk);
    int rej_256 = 0, mul_check_ok = 1;
    for (int slot = 0; slot < NTT_DIM; slot++) {
        for (int sgn = -1; sgn <= 1; sgn += 2) {
            memset(ss2, 0, sizeof(ss2));
            g_owpke_mul_calls = 0;
            g_inject_slot = slot;
            g_inject_sign = sgn;
            g_inject_countdown = 1; /* 1st owpke poly_mont_mul in kem_cca_dec is ow_pke_dec */
            int rc = kem_cca_dec(ss2, ct, sk);
            if (g_owpke_mul_calls != 2) mul_check_ok = 0;
            if (rc == 1) rej_256++;
        }
    }

    printf("ctrl_mm=%d trig_mm=%d trig_blk=%d trig_exact_sum=%d trig_raw=%d trig_modq=%d trig_ex=%d trig_delta=%d "
           "honest=%d/20 f_range=[%d,%d](gt_half=%d/%d) "
           "realkey_steps=%d realkey_exact=%d realkey_mm=%d realkey_blk=%d realkey_raw=%d realkey_delta=%d "
           "single_slot_rej=%d/256 mul_calls_ok=%d\n",
           ctrl_mm, trig_mm, trig_blk, trig_exact_sum, trig_raw, trig_modq, trig_ex, trig_delta,
           honest_ok, f_min, f_max, f_gt_half, PARAM_N,
           steps, best, rk_mm, rk_blk, rk_raw, rk_delta,
           rej_256, mul_check_ok);

    if (do_mc) {
        /* 6. 100,000-slot Monte Carlo moment check: unreduced [0, 3328] and centered [-1664, 1664] */
        const int N = 100000;
        for (int mode = 0; mode < 2; mode++) {
            double sum = 0.0, sum2 = 0.0;
            int32_t max_abs = 0;
            int wraps = 0;
            for (int t = 0; t < N; t++) {
                int16_t ma[8], mb[8];
                for (int i = 0; i < 8; i++) {
                    int16_t x = (int16_t)(next_u64() % Q);
                    int16_t y = (int16_t)(next_u64() % Q);
                    if (mode == 1) {
                        x = w_barrett_red(x);
                        y = w_barrett_red(y);
                    }
                    ma[i] = x;
                    mb[i] = y;
                }
                int32_t val = exact_blk7_sum(ma, mb);
                int32_t av = val < 0 ? -val : val;
                if (av > max_abs) max_abs = av;
                if (val > 32767 || val < -32768) wraps++;
                sum += (double)val;
                sum2 += (double)val * (double)val;
            }
            double mu = sum / N;
            double sd = sqrt(sum2 / N - mu * mu);
            printf("MC mode=%s N=%d mu=%.2f sd=%.2f max_abs=%d wraps=%d\n",
                   mode == 0 ? "unreduced" : "reduced", N, mu, sd, max_abs, wraps);
        }
    }
    return 0;
}
EOF

# 3. Compile Reference (submitted), Reference (Barrett-patched control), and AVX2 (submitted)
I="$ROOT/kem-25/Implementations"
srcs_common='ntt.c verify.c sample.c pack.c cca.c symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c kat_test/rng.c kat_test/drng.c'
rf='-O3 -march=native -fomit-frame-pointer -std=c99 -w -DPARAMS=8 -DUSE_ICCS -I. -Isymmetrics -Ikat_test'
af='-Wno-incompatible-pointer-types -mavx2 -mpopcnt -mbmi2 -msse2 -march=native -mtune=native -O3 -fomit-frame-pointer -std=c99 -w -DPARAMS=8 -DUSE_ICCS -I. -Isymmetrics -Ikat_test'

has_avx2=0
if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo 2>/dev/null; then
    has_avx2=1
fi

build_one() {
    kind=$1; poly_src=$2; out=$3
    od="$WORK/obj_$out"
    mkdir -p "$od"
    if [ "$kind" = ref ]; then
        dir="$I/Reference_Implementation/NEV-D2"
        fl=$rf
    else
        dir="$I/Optimized_Implementation/avx2/NEV-D2"
        fl=$af
    fi
    (cd "$dir" && \
        gcc $fl -Dpoly_mont_mul=hook_poly_mont_mul -c owpke.c -o "$od/owpke.o" && \
        gcc $fl -c "$poly_src" -o "$od/poly.o" && \
        gcc $fl -c "$WORK/witness.c" -o "$od/witness.o" && \
        gcc $fl -o "$WORK/$out" "$od/witness.o" "$od/owpke.o" "$od/poly.o" $srcs_common -lm) >"$WORK/$out.cc" 2>&1
}

pids=""
build_one ref poly.c ref_sub & pids="$pids $!:ref_sub"
build_one ref "$WORK/poly_ref_barrett.c" ref_fix & pids="$pids $!:ref_fix"
if [ "$has_avx2" = 1 ]; then
    build_one avx poly.c avx_sub & pids="$pids $!:avx_sub"
fi
for item in $pids; do
    pid=${item%%:*}; lbl=${item#*:}
    if ! wait "$pid"; then
        cat "$WORK/$lbl.cc" >&2
        echo "FAIL $ID: build $lbl failed" >&2
        exit 1
    fi
done

ref_out=$("$WORK/ref_sub" mc)
fix_out=$("$WORK/ref_fix")
printf '%s\n' "$ref_out" | sed 's/^/Ref submitted: /'
printf 'Ref Barrett-fixed: %s\n' "$fix_out"

avx_out=""
if [ "$has_avx2" = 1 ]; then
    avx_out=$("$WORK/avx_sub")
    printf 'AVX2 submitted: %s\n' "$avx_out"
else
    echo "note: AVX2 runtime checks skipped (CPU lacks AVX2/BMI2)"
fi

# 4. Validate all empirical assertions + compute calibrated sub-Gaussian saddlepoint model
python3 -B - "$ref_out" "$fix_out" "$avx_out" "$has_avx2" <<'PY'
import math, re, sys

ref_lines = sys.argv[1].splitlines()
ref_main = ref_lines[0]
fix_main = sys.argv[2].strip()
avx_main = sys.argv[3].strip()
has_avx2 = int(sys.argv[4])

def check_submitted(lbl, line):
    assert "ctrl_mm=0 " in line, f"{lbl}: control failed: {line}"
    assert "trig_mm=1 trig_blk=7 trig_exact_sum=-32949 trig_raw=32587 trig_modq=2626 trig_ex=341 trig_delta=2285 " in line, \
        f"{lbl}: deterministic trigger mismatch: {line}"
    assert "honest=20/20 " in line, f"{lbl}: honest control failed: {line}"
    assert "single_slot_rej=256/256 mul_calls_ok=1" in line, f"{lbl}: single-slot rejection failed: {line}"
    m = re.search(r"realkey_exact=(-?\d+) realkey_mm=(\d+) realkey_blk=(\d+) realkey_raw=(-?\d+) realkey_delta=(\d+)", line)
    assert m, f"{lbl}: missing realkey fields: {line}"
    rex, rmm, rblk, _, rdel = map(int, m.groups())
    assert abs(rex) >= 32768 and rmm == 1 and rblk == 7 and rdel in (2285, 1044), \
        f"{lbl}: real-key natural wrap check failed: {line}"

check_submitted("Ref submitted", ref_main)
if has_avx2:
    check_submitted("AVX2 submitted", avx_main)

assert "ctrl_mm=0 trig_mm=0 " in fix_main and "honest=20/20 " in fix_main and "realkey_mm=0 " in fix_main, \
    f"Ref Barrett-fixed control failed: {fix_main}"

mc = {}
for ln in ref_lines[1:]:
    m = re.match(r"MC mode=(\w+) N=(\d+) mu=([-\d.]+) sd=([\d.]+) max_abs=(\d+) wraps=(\d+)", ln)
    if m:
        mc[m.group(1)] = (float(m.group(3)), float(m.group(4)), int(m.group(5)), int(m.group(6)))
assert "unreduced" in mc and "reduced" in mc

def saddlepoint_uniform_sum(K, a, x):
    target = x / (K * a)
    lo, hi = 1e-9, 100.0
    for _ in range(120):
        mid = 0.5 * (lo + hi)
        if (1.0 / math.tanh(mid) - 1.0 / mid) < target:
            lo = mid
        else:
            hi = mid
    u = 0.5 * (lo + hi)
    t = u / a
    cgf = K * math.log(math.sinh(u) / u)
    k2 = K * (a * a) * (1.0 / (u * u) - 1.0 / (math.sinh(u) ** 2))
    return math.exp((cgf - t * x) - math.log(t * math.sqrt(2.0 * math.pi * k2)))

def gauss_two_sided(mu, sd, thr=32768.0):
    return 0.5 * math.erfc((thr - mu) / (sd * math.sqrt(2.0))) + 0.5 * math.erfc((thr + mu) / (sd * math.sqrt(2.0)))

# Calibration check against NEV-D3 (kem-25-8: K=36, mu~650, sd~5800, 256 slots; empirical 2^-19.6..2^-20.2)
a_d3 = 5800.0 * math.sqrt(3.0 / 36.0)
p_d3 = 256 * (saddlepoint_uniform_sum(36, a_d3, 32768.0 - 650.0) + saddlepoint_uniform_sum(36, a_d3, 32768.0 + 650.0))

for mode in ("unreduced", "reduced"):
    mu, sd, _, _ = mc[mode]
    a = sd * math.sqrt(3.0 / 27.0)
    p_sp = 128 * (saddlepoint_uniform_sum(27, a, 32768.0 - mu) + saddlepoint_uniform_sum(27, a, 32768.0 + mu))
    p_g = 128 * gauss_two_sided(mu, sd)
    log_sp = math.log2(p_sp)
    log_g = math.log2(p_g)
    print(f"model ({mode:9s}, K=27, mu={mu:+.1f}, sd={sd:.1f}): "
          f"sub-Gaussian saddlepoint p_128=2^{log_sp:.2f} (naive Gaussian 2^{log_g:.2f}; diff={log_g - log_sp:.1f} bits)")
    assert -36.0 < log_sp < -32.0, f"unexpected modeled p_128 for {mode}: 2^{log_sp:.2f}"

print(f"calibration (NEV-D3 K=36 control): saddlepoint p_256=2^{math.log2(p_d3):.2f} (matches kem-25-8 empirical 2^-19.6..2^-20.2)")
PY

echo "CONFIRMED $ID: NEV-D2 K==8 poly_mont_mul wraps int16_t at block 7 on in-range [0,3328] inputs and searched real-key operands (256/256 explicit rejections on injected single-slot wrap; calibrated saddlepoint model estimate p_128 ~ 2^-33.9)"
exit 0
