#!/usr/bin/env sh
# kem-25-13: NEV-R3 (PARAMS=6, n=2048, q=1409, NTT_DIM=64, K=32) poly_mont_mul
# (#elif PARAM_N/NTT_DIM == 32) and zero-Barrett mont_mul16 recombine 117
# unreduced Montgomery products in int16_t at r[27] (i=11) and r[3] (i=19),
# overflowing +-32768 even on centered post-poly_reduce [-704, 704] inputs
# across all four submitted trees (Reference, AArch64, AVX2, NEON).
#
# Verifies all four NEV-R3 trees in source, compiles submitted Reference,
# submitted AVX2 (when CPU supports AVX2/BMI2), a mont_mul4-only patched Ref
# build (kem-25-8 fix alone), and a full Barrett-reduced Ref control directly
# from kem-25/Implementations/ in a temporary directory, and confirms:
#   1. clean control (val=1 -> 0 mismatches; 20/20 honest KEM round trips),
#   2. deterministic post-poly_reduce wrap (val=180 strictly in [-704, 704] ->
#      mismatches at blk=3 delta=1072 and blk=27 delta=722, exact -34109
#      wrapping to +31427 identically in Ref and AVX2; 0 mismatches on full fix),
#   3. real-key uninjected natural wrap on an actual kem_cca_keygen secret key f
#      AFTER poly_reduce (&f in [-704, 704]) and v strictly in [-704, 704],
#   4. 128/128 explicit rejections (rc=1) on honest kem_cca_dec when a single
#      block-27 slot shifts by +-65536 (mod 1409) in ow_pke_dec (Ref and AVX2),
#   5. kem-25-8's mont_mul4-only fix lowers val=180 from -34109 to +3934 (0
#      mismatches at r[27]), yet mont_mul16 still omits all Barrett reductions,
#      leaving r[4] (i=4) and r[26] (i=10) as unreduced 40-term sums (sd ~ 2590,
#      theoretical worst case > 32767), so mont_mul16 also needs reduction,
#   6. 40,000-slot moment measurement (reduced [-704, 704] and Ref unreduced
#      [0, 1408]) and calibrated sub-Gaussian saddlepoint model (~2^-38.9 per
#      block, ~2^-37.9 combined; ~2^-38.3 unreduced Ref).
# Never writes into the repository; works from both ngcc1 and ngcc-harness.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kem-25-13

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/ngcc_kem25_nevr3_ovf.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

# 1. Source verification across all 4 NEV-R3 trees + build mont_mul4-only and full-fix Ref poly.c
python3 -B - "$ROOT" "$WORK" <<'PY'
import re, sys
from pathlib import Path

root = Path(sys.argv[1])
work = Path(sys.argv[2])
base = root / "kem-25" / "Implementations"

ref_d = base / "Reference_Implementation" / "NEV-R3"
a64_d = base / "Additional_Implementation" / "aarch64" / "NEV-R3"
avx_d = base / "Optimized_Implementation" / "avx2" / "NEV-R3"
neo_d = base / "Additional_Implementation" / "neon" / "NEV-R3"

for d in (ref_d, a64_d, avx_d, neo_d):
    assert d.is_dir(), f"missing directory: {d}"
    ph = (d / "params.h").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "#elif (PARAMS == 6)" in ph, f"{d}/params.h missing PARAMS == 6"
    assert "#define PARAM_Q 1409" in ph and "#define NTT_DIM 64" in ph
    cca = (d / "cca.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "return fail;" in cca, f"{d}/cca.c missing explicit rejection"

for d in (ref_d, a64_d):
    pl = (d / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    m = re.search(r"static inline void mont_mul16\(.*?\n\}", pl, re.S)
    assert m and "barrett_reduce" not in m.group(0), f"{d}/poly.c mont_mul16 unexpectedly calls barrett_reduce"
    assert "#elif PARAM_N/NTT_DIM == 32" in pl
    assert "t0[16 * NTT_DIM + i] = (t0[16 * NTT_DIM + i] + t1[i]);" in pl
    ow = (d / "owpke.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "PARAM_Q == 1409 && PARAM_N / NTT_DIM == 32" not in ow, f"{d}/owpke.c unexpectedly has poly_reduce guard"

for d in (avx_d, neo_d):
    pl = (d / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    m = re.search(r"static inline void mont_mul16\(.*?\n\}", pl, re.S)
    assert m and "mulhi_epi16" not in m.group(0), f"{d}/poly.c AVX2/NEON mont_mul16 unexpectedly reduces"
    assert "#elif PARAM_N/NTT_DIM == 32" in pl
    ow = (d / "owpke.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "#if PARAM_Q == 1409 && PARAM_N / NTT_DIM == 32" in ow

print("source: all 4 NEV-R3 trees (Reference, AArch64, AVX2, NEON) verified "
      "(zero-Barrett mont_mul16 + K==32 int16_t poly_mont_mul; Ref owpke.c omits poly_reduce, AVX2/NEON has it)")

# Patch 1: kem-25-8 mont_mul4/mont_double_mul4 block-3 Barrett fix only (mont_mul16 still unreduced)
ref_poly = (ref_d / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
old_b3 = "\t\tr[3 * NTT_DIM + i] = t[5];"
new_b3 = "\t\tr[3 * NTT_DIM + i] = barrett_reduce(t[5]);"
assert ref_poly.count(old_b3) == 2
mul4_only = ref_poly.replace(old_b3, new_b3)
(work / "poly_ref_mul4only.c").write_text(mul4_only, encoding="utf-8")

# Patch 2: full fix (mont_mul4 block 3 + mont_mul16 outputs + K==32 recombination Barrett-reduced)
old_m16 = (
    "\tfor (i = 0; i < NTT_DIM; i++)\n"
    "\t\tr[15 * NTT_DIM + i] = t1[7 * NTT_DIM + i] - r[7 * NTT_DIM + i] - r[23 * NTT_DIM + i];\n"
    "\tfor (i = 0; i < 7 * NTT_DIM; i++)\n"
    "\t{\n"
    "\t\tt1[i] = (r[8 * NTT_DIM + i] + t1[i] - r[i] - r[16 * NTT_DIM + i]);\n"
    "\t\tr[16 * NTT_DIM + i] = t1[8 * NTT_DIM + i] - r[8 * NTT_DIM + i] - r[24 * NTT_DIM + i] + r[16 * NTT_DIM + i];\n"
    "\t\tr[8 * NTT_DIM + i] = t1[i];\n"
    "\t}"
)
new_m16 = (
    "\tfor (i = 0; i < NTT_DIM; i++)\n"
    "\t\tr[15 * NTT_DIM + i] = barrett_reduce(t1[7 * NTT_DIM + i] - r[7 * NTT_DIM + i] - r[23 * NTT_DIM + i]);\n"
    "\tfor (i = 0; i < 7 * NTT_DIM; i++)\n"
    "\t{\n"
    "\t\tt1[i] = barrett_reduce((int16_t)(r[8 * NTT_DIM + i] + t1[i] - r[i] - r[16 * NTT_DIM + i]));\n"
    "\t\tr[16 * NTT_DIM + i] = barrett_reduce((int16_t)(t1[8 * NTT_DIM + i] - r[8 * NTT_DIM + i] - r[24 * NTT_DIM + i] + r[16 * NTT_DIM + i]));\n"
    "\t\tr[8 * NTT_DIM + i] = t1[i];\n"
    "\t}\n"
    "\tfor (i = 0; i < 31 * NTT_DIM; i++) r[i] = barrett_reduce(r[i]);"
)
assert mul4_only.count(old_m16) == 1
full_fix = mul4_only.replace(old_m16, new_m16)
old_k32 = "\tfor (i = 0; i < 31 * NTT_DIM; i++)\n\t\tt1[i] -= (t0[i] + t2[i]);"
new_k32 = "\tfor (i = 0; i < 31 * NTT_DIM; i++)\n\t\tt1[i] = barrett_reduce(t1[i] - t0[i] - t2[i]);"
assert full_fix.count(old_k32) == 1
full_fix = full_fix.replace(old_k32, new_k32)
(work / "poly_ref_fullfix.c").write_text(full_fix, encoding="utf-8")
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
    const int16_t v = ((1 << 25) + PARAM_Q / 2) / PARAM_Q;
    int16_t t = (int16_t)(((int32_t)v * a + (1 << 24)) >> 25);
    return (int16_t)(a - t * PARAM_Q);
}

DRNG_ctx drng_algorithm;
extern int16_t NTT_Y[NTT_DIM];

#define KBLOCKS (PARAM_N / NTT_DIM) /* 32 */
#define Q PARAM_Q                   /* 1409 */
#define WRAP_DELTA (65536 % Q)      /* 722 */

static uint32_t rinv;

static uint32_t modq(int32_t x) {
    x %= Q;
    return (uint32_t)(x < 0 ? x + Q : x);
}

/* Hook for owpke.c (-Dpoly_mont_mul=hook_poly_mont_mul) */
static int g_inject_countdown = 0;
static int g_inject_slot = 0;
static int g_inject_sign = 1;
static int g_owpke_mul_calls = 0;

void hook_poly_mont_mul(poly *r, const poly *a, const poly *b) {
    g_owpke_mul_calls++;
    poly_mont_mul(r, a, b);
    if (g_inject_countdown > 0 && --g_inject_countdown == 0) {
        int idx = 27 * NTT_DIM + g_inject_slot;
        int16_t base = w_barrett_red(r->coeffs[idx]);
        r->coeffs[idx] = (int16_t)(base + (g_inject_sign > 0 ? WRAP_DELTA : -WRAP_DELTA));
    }
}

/* Exact int32_t ring product in Z_q[y]/(y^32 - NTT_Y[j] * 2^-16) */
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

/* Exact int32_t mirror of single-slot mont_mul4 -> mont_mul8 -> mont_mul16 -> poly_mont_mul
 * (with optional barrett_b3=1 to track kem-25-8's mont_mul4-only fix) */
static void emul_m4(int32_t r[7], const int32_t a[4], const int32_t b[4], int barrett_b3) {
    int32_t t8 = w_mont_red(a[0] * b[0]);
    int32_t t9 = w_mont_red((a[0] + a[1]) * (b[0] + b[1]));
    int32_t t10 = w_mont_red(a[1] * b[1]);
    t9 = t9 - t8 - t10;
    int32_t t11 = w_mont_red(a[2] * b[2]);
    int32_t t12 = w_mont_red((a[2] + a[3]) * (b[2] + b[3]));
    int32_t t13 = w_mont_red(a[3] * b[3]);
    t12 = t12 - t11 - t13;
    int32_t a02 = a[0] + a[2], a13 = a[1] + a[3], b02 = b[0] + b[2], b13 = b[1] + b[3];
    int32_t t4 = w_mont_red(a02 * b02);
    int32_t t5 = w_mont_red((a02 + a13) * (b02 + b13));
    int32_t t6 = w_mont_red(a13 * b13);
    t5 = t5 - t4 - t6;
    t4 = t4 - t8 - t11;
    t5 = t5 - t9 - t12;
    t6 = t6 - t10 - t13;
    r[0] = t8; r[1] = t9; r[2] = t4 + t10;
    r[3] = barrett_b3 ? w_barrett_red((int16_t)t5) : t5;
    r[4] = t6 + t11; r[5] = t12; r[6] = t13;
}

static void emul_m8(int32_t r[15], const int32_t a[8], const int32_t b[8], int barrett_b3) {
    int32_t t1[7], s1[4], s2[4];
    for (int i = 0; i < 4; i++) { s1[i] = (int16_t)(a[i] + a[4 + i]); s2[i] = (int16_t)(b[i] + b[4 + i]); }
    emul_m4(t1, s1, s2, barrett_b3);
    emul_m4(&r[8], &a[4], &b[4], barrett_b3);
    emul_m4(r, a, b, barrett_b3);
    r[7] = w_barrett_red((int16_t)(t1[3] - r[3] - r[11]));
    for (int i = 0; i < 3; i++) {
        int32_t v = w_barrett_red((int16_t)(r[4 + i] + t1[i] - r[i] - r[8 + i]));
        r[8 + i] = w_barrett_red((int16_t)(t1[4 + i] - r[4 + i] - r[12 + i] + r[8 + i]));
        r[4 + i] = v;
    }
}

static void emul_m16(int32_t r[31], const int32_t a[16], const int32_t b[16], int barrett_b3) {
    int32_t t1[15], s1[8], s2[8];
    for (int i = 0; i < 8; i++) { s1[i] = (int16_t)(a[i] + a[8 + i]); s2[i] = (int16_t)(b[i] + b[8 + i]); }
    emul_m8(t1, s1, s2, barrett_b3);
    emul_m8(&r[16], &a[8], &b[8], barrett_b3);
    emul_m8(r, a, b, barrett_b3);
    r[15] = t1[7] - r[7] - r[23];
    for (int i = 0; i < 7; i++) {
        int32_t v = r[8 + i] + t1[i] - r[i] - r[16 + i];
        r[16 + i] = t1[8 + i] - r[8 + i] - r[24 + i] + r[16 + i];
        r[8 + i] = v;
    }
}

/* Returns exact int32_t pre-twist recombination sums at t0[16+idx]+t1[idx] and t2[idx]+t1[16+idx] */
static void exact_k32_recomb(const int16_t a32[32], const int16_t b32[32], int barrett_b3,
                             int32_t *out_r27, int32_t *out_r3, int32_t *out_r4, int32_t *out_r26) {
    int32_t al[16], ah[16], as[16], bl[16], bh[16], bs[16];
    int32_t t0[31], t1[31], t2[31];
    for (int i = 0; i < 16; i++) {
        al[i] = a32[i]; ah[i] = a32[16 + i]; as[i] = (int16_t)(a32[i] + a32[16 + i]);
        bl[i] = b32[i]; bh[i] = b32[16 + i]; bs[i] = (int16_t)(b32[i] + b32[16 + i]);
    }
    emul_m16(t1, as, bs, barrett_b3);
    emul_m16(t0, al, bl, barrett_b3);
    emul_m16(t2, ah, bh, barrett_b3);
    for (int i = 0; i < 31; i++) t1[i] = t1[i] - (t0[i] + t2[i]);
    if (out_r27) *out_r27 = t0[27] + t1[11]; /* i=11 -> r[27] */
    if (out_r3)  *out_r3  = t2[3]  + t1[19]; /* i=3  -> t2[3] -> r[3] */
    if (out_r4)  *out_r4  = t2[4]  + t1[20]; /* i=4  -> t2[4] -> r[4] (unreduced in mul4-only!) */
    if (out_r26) *out_r26 = t0[26] + t1[10]; /* i=10 -> r[26] (unreduced in mul4-only!) */
}

static uint64_t rng_s = 0x243f6a8885a308d3ULL;
static uint64_t next_u64(void) {
    uint64_t x = rng_s;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng_s = x;
    return x;
}

static void seed_drbg(uint64_t tag) {
    unsigned char seed[48];
    memset(seed, 0, sizeof(seed));
    memcpy(seed, "NGCC-kem25-R3", 13);
    memcpy(seed + 16, &tag, 8);
    init_random_number(&drng_algorithm, seed, sizeof(seed));
}

int main(int argc, char **argv) {
    int mode_mc = (argc > 1 && strcmp(argv[1], "mc") == 0);
    int mode_mul4only = (argc > 1 && strcmp(argv[1], "mul4only") == 0);
    {
        uint64_t r = 1, base = 65536 % Q, e = Q - 2;
        while (e) { if (e & 1) r = (r * base) % Q; base = (base * base) % Q; e >>= 1; }
        rinv = (uint32_t)r;
    }

    poly a, b, out;
    int16_t ex[PARAM_N];

    /* 1. Control: val=1 */
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    for (int i = 0; i < KBLOCKS; i++) { a.coeffs[i * NTT_DIM] = 1; b.coeffs[i * NTT_DIM] = 1; }
    poly_mont_mul(&out, &a, &b);
    exact_mul(ex, a.coeffs, b.coeffs);
    int ctrl_mm = 0;
    for (int i = 0; i < PARAM_N; i++)
        if ((int16_t)modq(out.coeffs[i]) != ex[i]) ctrl_mm++;

    /* 2. Deterministic post-poly_reduce wrap trigger: val=180 in [-704, 704] */
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    int16_t a32[32], b32[32];
    for (int i = 0; i < KBLOCKS; i++) {
        a.coeffs[i * NTT_DIM] = 180;
        b.coeffs[i * NTT_DIM] = 180;
        a32[i] = 180; b32[i] = 180;
    }
    poly_reduce(&a);
    poly_reduce(&b);
    int in_red_range = 1;
    for (int i = 0; i < KBLOCKS; i++) {
        if (a.coeffs[i * NTT_DIM] != 180 || b.coeffs[i * NTT_DIM] != 180) in_red_range = 0;
    }
    int32_t trig_r27_sum = 0, trig_r3_sum = 0;
    exact_k32_recomb(a32, b32, mode_mul4only, &trig_r27_sum, &trig_r3_sum, NULL, NULL);
    poly_mont_mul(&out, &a, &b);
    exact_mul(ex, a.coeffs, b.coeffs);
    int trig_mm = 0;
    int b3_raw = 0, b3_mq = 0, b3_ex = 0, b3_del = 0;
    int b27_raw = 0, b27_mq = 0, b27_ex = 0, b27_del = 0;
    for (int i = 0; i < PARAM_N; i++) {
        int mq = (int)modq(out.coeffs[i]);
        if (mq != ex[i]) {
            trig_mm++;
            int blk = i / NTT_DIM;
            int del = (mq - ex[i] + Q) % Q;
            if (blk == 3) { b3_raw = out.coeffs[i]; b3_mq = mq; b3_ex = ex[i]; b3_del = del; }
            if (blk == 27) { b27_raw = out.coeffs[i]; b27_mq = mq; b27_ex = ex[i]; b27_del = del; }
        }
    }

    /* 3. Honest KEM round-trip control (20 trials) + real reduced sk f */
    uint8_t pk[KEM_CCA_PK_BYTES], sk[KEM_CCA_SK_BYTES], ct[KEM_CCA_CT_BYTES];
    uint8_t ss1[SEED_BYTES], ss2[SEED_BYTES];
    seed_drbg(1);
    kem_cca_keygen(pk, sk);
    poly f_sk;
    poly_frombytes(&f_sk, sk);
    poly_reduce(&f_sk); /* strictly centered in [-704, 704] */
    int f_min = Q, f_max = -Q;
    for (int i = 0; i < PARAM_N; i++) {
        if (f_sk.coeffs[i] < f_min) f_min = f_sk.coeffs[i];
        if (f_sk.coeffs[i] > f_max) f_max = f_sk.coeffs[i];
    }
    int honest_ok = 0;
    for (int t = 0; t < 20; t++) {
        kem_cca_enc(ss1, ct, pk);
        memset(ss2, 0, sizeof(ss2));
        int rc = kem_cca_dec(ss2, ct, sk);
        if (rc == 0 && memcmp(ss1, ss2, SEED_BYTES) == 0) honest_ok++;
    }

    /* 4. Real-key uninjected natural wrap witness POST-poly_reduce (f, v in [-704, 704]) */
    int16_t f32[32], v32[32];
    for (int i = 0; i < 32; i++) {
        f32[i] = f_sk.coeffs[i * NTT_DIM];
        v32[i] = (int16_t)((int)(next_u64() % Q) - Q / 2);
    }
    int32_t best_r27 = 0;
    exact_k32_recomb(f32, v32, 0, &best_r27, NULL, NULL, NULL);
    int steps = 0;
    for (int s = 0; s < 200000 && best_r27 <= 32767 && best_r27 >= -32768; s++) {
        int idx = (int)(next_u64() & 31);
        int16_t old = v32[idx];
        v32[idx] = (int16_t)((int)(next_u64() % Q) - Q / 2);
        int32_t cur = 0;
        exact_k32_recomb(f32, v32, 0, &cur, NULL, NULL, NULL);
        if (labs((long)cur) > labs((long)best_r27)) {
            best_r27 = cur;
        } else {
            v32[idx] = old;
        }
        steps = s + 1;
    }
    poly v_poly;
    memset(&v_poly, 0, sizeof(v_poly));
    for (int i = 0; i < 32; i++) v_poly.coeffs[i * NTT_DIM] = v32[i];
    poly_mont_mul(&out, &f_sk, &v_poly);
    exact_mul(ex, f_sk.coeffs, v_poly.coeffs);
    int rk_mm = 0, rk_blk = -1, rk_raw = 0, rk_del = 0;
    for (int i = 0; i < PARAM_N; i++) {
        int mq = (int)modq(out.coeffs[i]);
        if (mq != ex[i]) {
            if (rk_mm == 0) {
                rk_blk = i / NTT_DIM;
                rk_raw = out.coeffs[i];
                rk_del = (mq - ex[i] + Q) % Q;
            }
            rk_mm++;
        }
    }

    /* 5. Single-slot wrap consequence on honest kem_cca_dec: 64 slots x 2 signs = 128 trials */
    kem_cca_enc(ss1, ct, pk);
    int rej_128 = 0, mul_check_ok = 1;
    for (int slot = 0; slot < NTT_DIM; slot++) {
        for (int sgn = -1; sgn <= 1; sgn += 2) {
            memset(ss2, 0, sizeof(ss2));
            g_owpke_mul_calls = 0;
            g_inject_slot = slot;
            g_inject_sign = sgn;
            g_inject_countdown = 1;
            int rc = kem_cca_dec(ss2, ct, sk);
            if (g_owpke_mul_calls != 2) mul_check_ok = 0;
            if (rc == 1) rej_128++;
        }
    }

    printf("ctrl_mm=%d in_red=%d trig_mm=%d trig_r27_sum=%d trig_r3_sum=%d "
           "b3=(raw=%d,mq=%d,ex=%d,del=%d) b27=(raw=%d,mq=%d,ex=%d,del=%d) "
           "honest=%d/20 f_red=[%d,%d] "
           "realkey_steps=%d realkey_exact=%d realkey_mm=%d realkey_blk=%d realkey_raw=%d realkey_del=%d "
           "single_slot_rej=%d/128 mul_calls_ok=%d\n",
           ctrl_mm, in_red_range, trig_mm, trig_r27_sum, trig_r3_sum,
           b3_raw, b3_mq, b3_ex, b3_del, b27_raw, b27_mq, b27_ex, b27_del,
           honest_ok, f_min, f_max,
           steps, best_r27, rk_mm, rk_blk, rk_raw, rk_del,
           rej_128, mul_check_ok);

    if (mode_mul4only) {
        /* Measure residual unreduced 40-term r[4] (i=4) and r[26] (i=10) under mont_mul4-only fix */
        double s4 = 0, s4_2 = 0, s26 = 0, s26_2 = 0;
        int32_t mx4 = 0, mx26 = 0;
        const int M = 20000;
        for (int t = 0; t < M; t++) {
            int16_t ma[32], mb[32];
            for (int i = 0; i < 32; i++) {
                ma[i] = (int16_t)((int)(next_u64() % Q) - Q / 2);
                mb[i] = (int16_t)((int)(next_u64() % Q) - Q / 2);
            }
            int32_t v4 = 0, v26 = 0;
            exact_k32_recomb(ma, mb, 1, NULL, NULL, &v4, &v26);
            if (labs((long)v4) > mx4) mx4 = (int32_t)labs((long)v4);
            if (labs((long)v26) > mx26) mx26 = (int32_t)labs((long)v26);
            s4 += v4; s4_2 += (double)v4 * v4;
            s26 += v26; s26_2 += (double)v26 * v26;
        }
        double sd4 = sqrt(s4_2 / M - (s4 / M) * (s4 / M));
        double sd26 = sqrt(s26_2 / M - (s26 / M) * (s26 / M));
        int32_t const_max = 0;
        for (int c = 1; c <= Q / 2; c++) {
            int16_t ca[32];
            for (int i = 0; i < 32; i++) ca[i] = (int16_t)c;
            int32_t v4 = 0, v26 = 0;
            exact_k32_recomb(ca, ca, 1, NULL, NULL, &v4, &v26);
            if (labs((long)v4) > const_max) const_max = (int32_t)labs((long)v4);
            if (labs((long)v26) > const_max) const_max = (int32_t)labs((long)v26);
        }
        printf("MUL4ONLY_RESIDUAL N=%d r4_sd=%.2f r4_max=%d r26_sd=%.2f r26_max=%d const_r4_r26_max=%d\n",
               M, sd4, mx4, sd26, mx26, const_max);
    }

    if (mode_mc) {
        /* 6. 40,000-slot MC moments for reduced [-704, 704] and Ref unreduced [0, 1408] */
        const int N = 40000;
        for (int mode = 0; mode < 2; mode++) {
            double s27 = 0, s27_2 = 0, s3 = 0, s3_2 = 0;
            int32_t mx27 = 0, mx3 = 0;
            int w27 = 0, w3 = 0;
            for (int t = 0; t < N; t++) {
                int16_t ma[32], mb[32];
                for (int i = 0; i < 32; i++) {
                    int16_t x = (int16_t)(next_u64() % Q);
                    int16_t y = (int16_t)(next_u64() % Q);
                    if (mode == 0) { x = w_barrett_red(x); y = w_barrett_red(y); }
                    ma[i] = x; mb[i] = y;
                }
                int32_t v27 = 0, v3 = 0;
                exact_k32_recomb(ma, mb, 0, &v27, &v3, NULL, NULL);
                if (labs((long)v27) > mx27) mx27 = (int32_t)labs((long)v27);
                if (labs((long)v3) > mx3) mx3 = (int32_t)labs((long)v3);
                if (v27 > 32767 || v27 < -32768) w27++;
                if (v3 > 32767 || v3 < -32768) w3++;
                s27 += v27; s27_2 += (double)v27 * v27;
                s3 += v3; s3_2 += (double)v3 * v3;
            }
            double mu27 = s27 / N, sd27 = sqrt(s27_2 / N - mu27 * mu27);
            double mu3 = s3 / N, sd3 = sqrt(s3_2 / N - mu3 * mu3);
            printf("MC mode=%s N=%d r27=(mu=%.2f,sd=%.2f,max=%d,wraps=%d) r3=(mu=%.2f,sd=%.2f,max=%d,wraps=%d)\n",
                   mode == 0 ? "reduced" : "unreduced", N, mu27, sd27, mx27, w27, mu3, sd3, mx3, w3);
        }
    }
    return 0;
}
EOF

# 3. Compile Reference (submitted, mul4-only, full-fix) and AVX2 (submitted)
I="$ROOT/kem-25/Implementations"
srcs_common='ntt.c verify.c sample.c pack.c cca.c symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c kat_test/rng.c kat_test/drng.c'
rf='-O3 -march=native -fomit-frame-pointer -std=c99 -w -DPARAMS=6 -DUSE_ICCS -I. -Isymmetrics -Ikat_test'
af='-Wno-incompatible-pointer-types -mavx2 -mpopcnt -mbmi2 -msse2 -march=native -mtune=native -O3 -fomit-frame-pointer -std=c99 -w -DPARAMS=6 -DUSE_ICCS -I. -Isymmetrics -Ikat_test'

has_avx2=0
if grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo 2>/dev/null; then
    has_avx2=1
fi

build_one() {
    kind=$1; poly_src=$2; out=$3
    od="$WORK/obj_$out"
    mkdir -p "$od"
    if [ "$kind" = ref ]; then
        dir="$I/Reference_Implementation/NEV-R3"
        fl=$rf
    else
        dir="$I/Optimized_Implementation/avx2/NEV-R3"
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
build_one ref "$WORK/poly_ref_mul4only.c" ref_m4 & pids="$pids $!:ref_m4"
build_one ref "$WORK/poly_ref_fullfix.c" ref_fix & pids="$pids $!:ref_fix"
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
m4_out=$("$WORK/ref_m4" mul4only)
fix_out=$("$WORK/ref_fix")
printf '%s\n' "$ref_out" | sed 's/^/Ref submitted: /'
printf '%s\n' "$m4_out" | sed 's/^/Ref mont_mul4-only: /'
printf 'Ref full-Barrett control: %s\n' "$fix_out"

avx_out=""
if [ "$has_avx2" = 1 ]; then
    avx_out=$("$WORK/avx_sub")
    printf 'AVX2 submitted: %s\n' "$avx_out"
else
    echo "note: AVX2 runtime checks skipped (CPU lacks AVX2/BMI2)"
fi

# 4. Validate assertions + calibrated sub-Gaussian saddlepoint model
python3 -B - "$ref_out" "$m4_out" "$fix_out" "$avx_out" "$has_avx2" <<'PY'
import math, re, sys

ref_lines = sys.argv[1].splitlines()
m4_lines = sys.argv[2].splitlines()
fix_main = sys.argv[3].strip()
avx_main = sys.argv[4].strip()
has_avx2 = int(sys.argv[5])

def check_submitted(lbl, line):
    assert "ctrl_mm=0 in_red=1 trig_mm=2 trig_r27_sum=-34109 trig_r3_sum=-34109 " in line, \
        f"{lbl}: deterministic post-poly_reduce trigger mismatch: {line}"
    assert "b3=(raw=-5928,mq=1117,ex=45,del=1072) b27=(raw=31957,mq=959,ex=237,del=722) " in line, \
        f"{lbl}: block 3/27 wrap values mismatch: {line}"
    assert "honest=20/20 " in line, f"{lbl}: honest control failed: {line}"
    assert "single_slot_rej=128/128 mul_calls_ok=1" in line, f"{lbl}: single-slot rejection failed: {line}"
    m = re.search(r"realkey_exact=(-?\d+) realkey_mm=(\d+) realkey_blk=(\d+) realkey_raw=(-?\d+) realkey_del=(\d+)", line)
    assert m, f"{lbl}: missing realkey fields"
    rex, rmm, rblk, _, rdel = map(int, m.groups())
    assert abs(rex) >= 32768 and rmm >= 1 and rblk == 27 and rdel in (722, 687), \
        f"{lbl}: real-key post-poly_reduce wrap check failed: {line}"

check_submitted("Ref submitted", ref_lines[0])
if has_avx2:
    check_submitted("AVX2 submitted", avx_main)

# Check mont_mul4-only lowers val=180 to +3934 yet leaves r[4]/r[26] unreduced (sd ~ 2590)
assert "ctrl_mm=0 in_red=1 trig_mm=0 trig_r27_sum=3934 trig_r3_sum=3934 " in m4_lines[0], \
    f"mul4only unexpected val=180 result: {m4_lines[0]}"
m_res = re.search(r"MUL4ONLY_RESIDUAL N=\d+ r4_sd=([\d.]+) r4_max=(\d+) r26_sd=([\d.]+) r26_max=(\d+)", m4_lines[1])
assert m_res, f"missing MUL4ONLY_RESIDUAL line: {m4_lines}"
sd4, mx4, sd26, mx26 = float(m_res.group(1)), int(m_res.group(2)), float(m_res.group(3)), int(m_res.group(4))
assert 2400.0 < sd4 < 2800.0 and 2400.0 < sd26 < 2800.0 and mx4 > 8000 and mx26 > 8000, \
    f"unexpected mont_mul4-only residual spread: {m4_lines[1]}"

# Check full Barrett fix control
assert "ctrl_mm=0 in_red=1 trig_mm=0 " in fix_main and "honest=20/20 " in fix_main and "realkey_mm=0 " in fix_main, \
    f"Ref full-Barrett control failed: {fix_main}"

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

for ln in ref_lines[1:]:
    m = re.match(r"MC mode=(\w+) N=(\d+) r27=\(mu=([-\d.]+),sd=([\d.]+),max=\d+,wraps=\d+\) r3=\(mu=([-\d.]+),sd=([\d.]+),", ln)
    if not m:
        continue
    mode = m.group(1)
    mu27, sd27, mu3, sd3 = map(float, (m.group(3), m.group(4), m.group(5), m.group(6)))
    p_sp_tot = 0.0
    p_g_tot = 0.0
    for mu, sd in ((mu27, sd27), (mu3, sd3)):
        a = sd * math.sqrt(3.0 / 117.0)
        p_sp_tot += 64 * (saddlepoint_uniform_sum(117, a, 32768.0 - mu) + saddlepoint_uniform_sum(117, a, 32768.0 + mu))
        p_g_tot += 64 * gauss_two_sided(mu, sd)
    log_sp = math.log2(p_sp_tot)
    log_g = math.log2(p_g_tot)
    print(f"model ({mode:9s}, K=117, sd~{(sd27+sd3)/2:.1f}): "
          f"sub-Gaussian saddlepoint p_64_combined=2^{log_sp:.2f} (per-block ~2^{log_sp-1:.2f}; naive Gaussian 2^{log_g:.2f})")
    assert -40.5 < log_sp < -36.0, f"unexpected modeled p_64_combined for {mode}: 2^{log_sp:.2f}"
PY

echo "CONFIRMED $ID: NEV-R3 K==32 poly_mont_mul + zero-Barrett mont_mul16 wraps int16_t even on post-poly_reduce [-704,704] inputs and searched real reduced-key operands in Ref and AVX2 (128/128 explicit rejections on injected single-slot wrap; calibrated saddlepoint model estimate p_64 combined ~ 2^-37.9)"
exit 0
