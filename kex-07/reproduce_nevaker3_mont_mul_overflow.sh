#!/usr/bin/env sh
# kex-07-10: Sibling NEV-AKE-R3 (PARAMS=6, n=2048, q=1409, NTT_DIM=64, K=32)
# shares the exact same zero-Barrett mont_mul16 and #elif PARAM_N/NTT_DIM == 32
# poly_mont_mul int16_t overflow as kem-25-13 across both submitted Reference
# and AVX2 trees, overflowing even on post-poly_reduce [-704, 704] inputs in
# long-term static-key ow_pke_dec (disproving kex-07-6's assumption that
# Reference and poly_reduce-guarded owpke.c paths were unaffected).
#
# Verifies both NEV-AKE-R3 trees in source, compiles Reference, AVX2 (when CPU
# supports AVX2/BMI2), and a full Barrett-reduced Reference control directly
# from kex-07/Implementations and Test_Vectors/Implementations/ in a temporary
# directory, and confirms:
#   1. clean control (val=1 -> 0 mismatches; 20/20 honest AKE sessions agree),
#   2. deterministic post-poly_reduce wrap (val=180 strictly in [-704, 704] ->
#      mismatches at blk=3 delta=1072 and blk=27 delta=722, exact -34109
#      wrapping to +31427 identically in kex-07 Ref and AVX2; 0 on patched control),
#   3. real static-key uninjected natural wrap on an actual ake_party_keygen
#      secret key f AFTER poly_reduce (&f in [-704, 704]) and v in [-704, 704],
#   4. 128/128 responder-side AND 128/128 initiator-side honest AKE sessions
#      derive mismatched session keys (K != K') when a single block-27 slot
#      shifts by +-65536 (mod 1409) in static-key ow_pke_dec (Ref and AVX2),
#   5. calibrated sub-Gaussian saddlepoint model (~2^-38.9 per block, ~2^-37.9
#      combined vs kex-07-spec.pdf Table 2's 2^-147 and < 2^-128 / 2^80 bound).
# Never writes into the repository; works from both ngcc1 and ngcc-harness.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kex-07-10

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/ngcc_kex07_nevaker3_ovf.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

# 1. Source verification across both kex-07 NEV-AKE-R3 trees + full-Barrett Ref poly.c
python3 -B - "$ROOT" "$WORK" <<'PY'
import re, sys
from pathlib import Path

root = Path(sys.argv[1])
work = Path(sys.argv[2])
base = root / "kex-07" / "Implementations and Test_Vectors" / "Implementations"

ref_d = base / "Reference_Implementation" / "NEV-AKE-R3"
avx_d = base / "Optimized_Implementation" / "avx2" / "NEV-AKE-R3"

for d in (ref_d, avx_d):
    assert d.is_dir(), f"missing directory: {d}"
    ph = (d / "params.h").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "#elif (PARAMS == 6)" in ph and "#define PARAM_Q 1409" in ph and "#define NTT_DIM 64" in ph
    ake = (d / "ake.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "ow_pke_dec(m, c, sk);" in ake
    assert "fail_j = ake_pke_decrypt_verify(mj_prime, cj, skj_pke, pkj);" in ake
    assert "fail_i = ake_pke_decrypt_verify(mi_prime, ci, ski_pke, pki);" in ake

ref_poly = (ref_d / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
m_ref = re.search(r"static inline void mont_mul16\(.*?\n\}", ref_poly, re.S)
assert m_ref and "barrett_reduce" not in m_ref.group(0)
assert "#elif PARAM_N/NTT_DIM == 32" in ref_poly
ref_ow = (ref_d / "owpke.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
assert "PARAM_Q == 1409 && PARAM_N / NTT_DIM == 32" not in ref_ow

avx_poly = (avx_d / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
m_avx = re.search(r"static inline void mont_mul16\(.*?\n\}", avx_poly, re.S)
assert m_avx and "mulhi_epi16" not in m_avx.group(0)
assert "#elif PARAM_N/NTT_DIM == 32" in avx_poly
avx_ow = (avx_d / "owpke.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
assert "#if PARAM_Q == 1409 && PARAM_N / NTT_DIM == 32" in avx_ow

print("source: both kex-07 NEV-AKE-R3 trees (Reference and AVX2) verified "
      "(zero-Barrett mont_mul16 + K==32 int16_t poly_mont_mul in static-key ow_pke_dec; "
      "AVX2 owpke.c has poly_reduce guards, Ref omits them)")

# Build full-Barrett Ref control
old_b3 = "\t\tr[3 * NTT_DIM + i] = t[5];"
new_b3 = "\t\tr[3 * NTT_DIM + i] = barrett_reduce(t[5]);"
assert ref_poly.count(old_b3) == 2
fixed = ref_poly.replace(old_b3, new_b3)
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
assert fixed.count(old_m16) == 1
fixed = fixed.replace(old_m16, new_m16)
old_k32 = "\tfor (i = 0; i < 31 * NTT_DIM; i++)\n\t\tt1[i] -= (t0[i] + t2[i]);"
new_k32 = "\tfor (i = 0; i < 31 * NTT_DIM; i++)\n\t\tt1[i] = barrett_reduce(t1[i] - t0[i] - t2[i]);"
assert fixed.count(old_k32) == 1
fixed = fixed.replace(old_k32, new_k32)
(work / "poly_ref_fullfix.c").write_text(fixed, encoding="utf-8")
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
#include "ake.h"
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

/* Hook for owpke.c (-Dpoly_mont_mul=hook_poly_mont_mul) only (owkem.c untouched) */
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

static void emul_m4(int32_t r[7], const int32_t a[4], const int32_t b[4]) {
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
    r[0] = t8; r[1] = t9; r[2] = t4 + t10; r[3] = t5; r[4] = t6 + t11; r[5] = t12; r[6] = t13;
}

static void emul_m8(int32_t r[15], const int32_t a[8], const int32_t b[8]) {
    int32_t t1[7], s1[4], s2[4];
    for (int i = 0; i < 4; i++) { s1[i] = (int16_t)(a[i] + a[4 + i]); s2[i] = (int16_t)(b[i] + b[4 + i]); }
    emul_m4(t1, s1, s2);
    emul_m4(&r[8], &a[4], &b[4]);
    emul_m4(r, a, b);
    r[7] = w_barrett_red((int16_t)(t1[3] - r[3] - r[11]));
    for (int i = 0; i < 3; i++) {
        int32_t v = w_barrett_red((int16_t)(r[4 + i] + t1[i] - r[i] - r[8 + i]));
        r[8 + i] = w_barrett_red((int16_t)(t1[4 + i] - r[4 + i] - r[12 + i] + r[8 + i]));
        r[4 + i] = v;
    }
}

static void emul_m16(int32_t r[31], const int32_t a[16], const int32_t b[16]) {
    int32_t t1[15], s1[8], s2[8];
    for (int i = 0; i < 8; i++) { s1[i] = (int16_t)(a[i] + a[8 + i]); s2[i] = (int16_t)(b[i] + b[8 + i]); }
    emul_m8(t1, s1, s2);
    emul_m8(&r[16], &a[8], &b[8]);
    emul_m8(r, a, b);
    r[15] = t1[7] - r[7] - r[23];
    for (int i = 0; i < 7; i++) {
        int32_t v = r[8 + i] + t1[i] - r[i] - r[16 + i];
        r[16 + i] = t1[8 + i] - r[8 + i] - r[24 + i] + r[16 + i];
        r[8 + i] = v;
    }
}

static void exact_k32_recomb(const int16_t a32[32], const int16_t b32[32],
                             int32_t *out_r27, int32_t *out_r3) {
    int32_t al[16], ah[16], as[16], bl[16], bh[16], bs[16];
    int32_t t0[31], t1[31], t2[31];
    for (int i = 0; i < 16; i++) {
        al[i] = a32[i]; ah[i] = a32[16 + i]; as[i] = (int16_t)(a32[i] + a32[16 + i]);
        bl[i] = b32[i]; bh[i] = b32[16 + i]; bs[i] = (int16_t)(b32[i] + b32[16 + i]);
    }
    emul_m16(t1, as, bs);
    emul_m16(t0, al, bl);
    emul_m16(t2, ah, bh);
    for (int i = 0; i < 31; i++) t1[i] = t1[i] - (t0[i] + t2[i]);
    if (out_r27) *out_r27 = t0[27] + t1[11];
    if (out_r3)  *out_r3  = t2[3]  + t1[19];
}

static uint64_t rng_s = 0x13198a2e03707344ULL;
static uint64_t next_u64(void) {
    uint64_t x = rng_s;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng_s = x;
    return x;
}

static void seed_drbg(uint64_t tag) {
    unsigned char seed[48];
    memset(seed, 0, sizeof(seed));
    memcpy(seed, "NGCC-kex07-R3", 13);
    memcpy(seed + 16, &tag, 8);
    init_random_number(&drng_algorithm, seed, sizeof(seed));
}

int main(void) {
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

    /* 2. Deterministic post-poly_reduce wrap: val=180 in [-704, 704] */
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    int16_t a32[32], b32[32];
    for (int i = 0; i < KBLOCKS; i++) {
        a.coeffs[i * NTT_DIM] = 180; b.coeffs[i * NTT_DIM] = 180;
        a32[i] = 180; b32[i] = 180;
    }
    poly_reduce(&a);
    poly_reduce(&b);
    int in_red = 1;
    for (int i = 0; i < KBLOCKS; i++)
        if (a.coeffs[i * NTT_DIM] != 180 || b.coeffs[i * NTT_DIM] != 180) in_red = 0;
    int32_t trig_r27_sum = 0, trig_r3_sum = 0;
    exact_k32_recomb(a32, b32, &trig_r27_sum, &trig_r3_sum);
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

    /* 3. Honest AKE session controls (20 sessions) + real long-term static key f */
    static uint8_t pki[AKE_PK_BYTES], ski[AKE_SK_BYTES], pkj[AKE_PK_BYTES], skj[AKE_SK_BYTES];
    static uint8_t M[AKE_M1_BYTES], st[AKE_ST_BYTES], Mp[AKE_M2_BYTES];
    uint8_t idi[AKE_MSG_BYTES], idj[AKE_MSG_BYTES], ki[AKE_KEY_BYTES], kj[AKE_KEY_BYTES];
    memset(idi, 0x11, sizeof(idi));
    memset(idj, 0x22, sizeof(idj));
    seed_drbg(1);
    ake_party_keygen(pki, ski);
    ake_party_keygen(pkj, skj);

    poly f_sk;
    poly_frombytes(&f_sk, skj + AKE_SK_PKE_OFFSET);
    poly_reduce(&f_sk);
    int f_min = Q, f_max = -Q;
    for (int i = 0; i < PARAM_N; i++) {
        if (f_sk.coeffs[i] < f_min) f_min = f_sk.coeffs[i];
        if (f_sk.coeffs[i] > f_max) f_max = f_sk.coeffs[i];
    }

    int honest_ok = 0;
    for (int t = 0; t < 20; t++) {
        ake_init(M, st, ski, pkj);
        ake_der_response(Mp, kj, idi, idj, skj, pki, M);
        ake_der_init(ki, idi, idj, ski, pkj, st, Mp);
        if (memcmp(ki, kj, AKE_KEY_BYTES) == 0) honest_ok++;
    }

    /* 4. Real static-key uninjected natural wrap witness POST-poly_reduce */
    int16_t f32[32], v32[32];
    for (int i = 0; i < 32; i++) {
        f32[i] = f_sk.coeffs[i * NTT_DIM];
        v32[i] = (int16_t)((int)(next_u64() % Q) - Q / 2);
    }
    int32_t best_r27 = 0;
    exact_k32_recomb(f32, v32, &best_r27, NULL);
    int steps = 0;
    for (int s = 0; s < 200000 && best_r27 <= 32767 && best_r27 >= -32768; s++) {
        int idx = (int)(next_u64() & 31);
        int16_t old = v32[idx];
        v32[idx] = (int16_t)((int)(next_u64() % Q) - Q / 2);
        int32_t cur = 0;
        exact_k32_recomb(f32, v32, &cur, NULL);
        if (labs((long)cur) > labs((long)best_r27)) best_r27 = cur; else v32[idx] = old;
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

    /* 5. Single-slot static-key ow_pke_dec wrap consequence on honest AKE sessions (64x2=128 each role) */
    ake_init(M, st, ski, pkj);
    int resp_mismatch = 0, init_mismatch = 0, call_counts_ok = 1;
    for (int slot = 0; slot < NTT_DIM; slot++) {
        for (int sgn = -1; sgn <= 1; sgn += 2) {
            /* Responder static-key ow_pke_dec is 2nd owpke.c poly_mont_mul inside ake_der_response */
            seed_drbg(1000 + (uint64_t)slot * 2 + (sgn > 0));
            g_owpke_mul_calls = 0;
            g_inject_slot = slot;
            g_inject_sign = sgn;
            g_inject_countdown = 2;
            ake_der_response(Mp, kj, idi, idj, skj, pki, M);
            if (g_owpke_mul_calls != 3) call_counts_ok = 0;
            g_inject_countdown = 0;
            ake_der_init(ki, idi, idj, ski, pkj, st, Mp);
            if (memcmp(ki, kj, AKE_KEY_BYTES) != 0) resp_mismatch++;

            /* Initiator static-key ow_pke_dec is 1st owpke.c poly_mont_mul inside ake_der_init */
            seed_drbg(2000 + (uint64_t)slot * 2 + (sgn > 0));
            g_inject_countdown = 0;
            ake_der_response(Mp, kj, idi, idj, skj, pki, M);
            g_owpke_mul_calls = 0;
            g_inject_slot = slot;
            g_inject_sign = sgn;
            g_inject_countdown = 1;
            ake_der_init(ki, idi, idj, ski, pkj, st, Mp);
            if (g_owpke_mul_calls != 2) call_counts_ok = 0;
            if (memcmp(ki, kj, AKE_KEY_BYTES) != 0) init_mismatch++;
        }
    }

    printf("ctrl_mm=%d in_red=%d trig_mm=%d trig_r27_sum=%d trig_r3_sum=%d "
           "b3=(raw=%d,mq=%d,ex=%d,del=%d) b27=(raw=%d,mq=%d,ex=%d,del=%d) "
           "honest=%d/20 f_red=[%d,%d] "
           "realkey_steps=%d realkey_exact=%d realkey_mm=%d realkey_blk=%d realkey_raw=%d realkey_del=%d "
           "resp_mismatch=%d/128 init_mismatch=%d/128 call_counts_ok=%d\n",
           ctrl_mm, in_red, trig_mm, trig_r27_sum, trig_r3_sum,
           b3_raw, b3_mq, b3_ex, b3_del, b27_raw, b27_mq, b27_ex, b27_del,
           honest_ok, f_min, f_max,
           steps, best_r27, rk_mm, rk_blk, rk_raw, rk_del,
           resp_mismatch, init_mismatch, call_counts_ok);
    return 0;
}
EOF

# 3. Compile Reference (submitted, full-Barrett control) and AVX2 (submitted)
I="$ROOT/kex-07/Implementations and Test_Vectors/Implementations"
srcs_common='ntt.c owkem.c verify.c sample.c pack.c ake.c symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c kat_test/rng.c kat_test/drng.c'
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
        dir="$I/Reference_Implementation/NEV-AKE-R3"
        fl=$rf
    else
        dir="$I/Optimized_Implementation/avx2/NEV-AKE-R3"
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

ref_out=$("$WORK/ref_sub")
fix_out=$("$WORK/ref_fix")
printf 'Ref submitted: %s\n' "$ref_out"
printf 'Ref full-Barrett control: %s\n' "$fix_out"

avx_out=""
if [ "$has_avx2" = 1 ]; then
    avx_out=$("$WORK/avx_sub")
    printf 'AVX2 submitted: %s\n' "$avx_out"
else
    echo "note: AVX2 runtime checks skipped (CPU lacks AVX2/BMI2)"
fi

# 4. Validate assertions + calibrated sub-Gaussian saddlepoint model
python3 -B - "$ref_out" "$fix_out" "$avx_out" "$has_avx2" <<'PY'
import math, re, sys

ref_main = sys.argv[1].strip()
fix_main = sys.argv[2].strip()
avx_main = sys.argv[3].strip()
has_avx2 = int(sys.argv[4])

def check_submitted(lbl, line):
    assert "ctrl_mm=0 in_red=1 trig_mm=2 trig_r27_sum=-34109 trig_r3_sum=-34109 " in line, \
        f"{lbl}: deterministic post-poly_reduce trigger mismatch: {line}"
    assert "b3=(raw=-5928,mq=1117,ex=45,del=1072) b27=(raw=31957,mq=959,ex=237,del=722) " in line, \
        f"{lbl}: block 3/27 wrap values mismatch: {line}"
    assert "honest=20/20 " in line, f"{lbl}: honest control failed: {line}"
    assert "resp_mismatch=128/128 init_mismatch=128/128 call_counts_ok=1" in line, \
        f"{lbl}: single-slot static-key AKE failure mismatch: {line}"
    m = re.search(r"realkey_exact=(-?\d+) realkey_mm=(\d+) realkey_blk=(\d+) realkey_raw=(-?\d+) realkey_del=(\d+)", line)
    assert m, f"{lbl}: missing realkey fields"
    rex, rmm, rblk, _, rdel = map(int, m.groups())
    assert abs(rex) >= 32768 and rmm >= 1 and rblk == 27 and rdel in (722, 687), \
        f"{lbl}: real static-key post-poly_reduce wrap check failed: {line}"

check_submitted("Ref submitted", ref_main)
if has_avx2:
    check_submitted("AVX2 submitted", avx_main)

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

# Modeled K=117 sub-Gaussian saddlepoint (calibrated sd=4420, a=707.8 for reduced [-704,704])
a_red = 4420.0 * math.sqrt(3.0 / 117.0)
p_blk = 64 * 2 * saddlepoint_uniform_sum(117, a_red, 32768.0)
p_comb = 2 * p_blk
print(f"model (reduced [-704,704], K=117): sub-Gaussian saddlepoint p_64=2^{math.log2(p_blk):.2f}/block "
      f"(combined ~2^{math.log2(p_comb):.2f} vs kex-07-spec.pdf Table 2 DFR 2^-147 and < 2^-128 / 2^80 bound)")
PY

echo "CONFIRMED $ID: kex-07 NEV-AKE-R3 shares the K==32 poly_mont_mul + zero-Barrett mont_mul16 int16_t overflow even on post-poly_reduce [-704,704] inputs and searched real static-key operands in both Ref and AVX2 (128/128 responder and 128/128 initiator AKE session mismatches on injected single-slot static-key ow_pke_dec wrap; calibrated saddlepoint model estimate p_64 combined ~ 2^-37.9)"
exit 0
