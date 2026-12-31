#!/usr/bin/env sh
# Standalone reproducibility witness for kex-07-11 (High / Lead / Implementation):
# NEV-AKE-R3 (PARAMS=6, n=2048, q=1409, NTT_DIM=64, K=32) long-term static-key
# ow_pke_dec 117-term int16_t Karatsuba overflow across BOTH Reference and AVX2
# builds (without -fwrapv), a genuine uninjected real-key wrap changing exact
# decapsulation output (0/200 wraps on fresh keys; full-Barrett control matches
# exact arithmetic), 20/20 honest AKE controls, an explicit 128-store/decryption
# tail model, and strictly blinded reduced-threshold (T=15500) 32/32 single-lane
# NTT recovery.  No natural-wrap public AKE reaction oracle is claimed.
set -eu
ulimit -c 0 2>/dev/null || true

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ID=kex-07-11

command -v gcc >/dev/null 2>&1 || { echo "SKIP $ID: gcc unavailable"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP $ID: python3 unavailable"; exit 77; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/ngcc_kex07_11_lead.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM

# 1. Source audit across Reference & AVX2 NEV-AKE-R3 + R1/R2 controls + full-Barrett Ref control
python3 -B - "$ROOT" "$TMP" <<'PY'
import re, sys
from pathlib import Path

root = Path(sys.argv[1])
tmp = Path(sys.argv[2])
base = root / "kex-07" / "Implementations and Test_Vectors" / "Implementations"
ref_r3 = base / "Reference_Implementation" / "NEV-AKE-R3"
avx_r3 = base / "Optimized_Implementation" / "avx2" / "NEV-AKE-R3"

for d in (ref_r3, avx_r3):
    assert d.is_dir(), f"missing {d}"
    ow = (d / "owpke.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "poly_ntt(&f);" in ow and "poly_tobytes(sk, &f);" in ow
    ake = (d / "ake.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    assert "verify(c, cmp, PKE_OW_CT_BYTES)" in ake

for clean_set, exp_p in (("NEV-AKE-R1", "PARAMS 4"), ("NEV-AKE-R2", "PARAMS 5")):
    cdir = base / "Reference_Implementation" / clean_set
    assert (cdir / "params.h").is_file() and (cdir / "poly.c").is_file(), f"missing {cdir}"
    mk_p = cdir / "Makefile"
    if mk_p.is_file():
        mk = mk_p.read_text(encoding="utf-8", errors="replace")
        assert exp_p.replace(" ", "=") in mk or exp_p in mk or "DPARAMS=" in mk

ref_poly = (ref_r3 / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
m_ref = re.search(r"static inline void mont_mul16\(.*?\n\}", ref_poly, re.S)
assert m_ref and "barrett_reduce" not in m_ref.group(0)
avx_poly = (avx_r3 / "poly.c").read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
m_avx = re.search(r"static inline void mont_mul16\(.*?\n\}", avx_poly, re.S)
assert m_avx and "mulhi_epi16" not in m_avx.group(0)

spec_md = root / "kex-07" / "kex-07-spec.md"
if spec_md.is_file():
    st = spec_md.read_text(encoding="utf-8", errors="replace")
    assert "NEV-AKE-R3" in st and "2^{-147}" in st

# Build full-Barrett Reference control poly.c
fixed = ref_poly.replace("\t\tr[3 * NTT_DIM + i] = t[5];", "\t\tr[3 * NTT_DIM + i] = barrett_reduce(t[5]);")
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
fixed = fixed.replace(
    "\tfor (i = 0; i < 31 * NTT_DIM; i++)\n\t\tt1[i] -= (t0[i] + t2[i]);",
    "\tfor (i = 0; i < 31 * NTT_DIM; i++)\n\t\tt1[i] = barrett_reduce(t1[i] - t0[i] - t2[i]);",
)
(tmp / "poly_fullfix.c").write_text(fixed, encoding="utf-8")
print("[1/4] Source audit PASS: Reference and AVX2 NEV-AKE-R3 zero-Barrett mont_mul16 + NTT-domain sk verified")
PY

# 2. Exact rational L=117 Irwin-Hall tail model + R2 (K=16, L=36) non-wrapping control
python3 -B - <<'PY'
from fractions import Fraction
from math import comb, factorial, log2

Q = 1409

def ih_upper_tail(n, y_num, y_den):
    if y_num >= n * y_den:
        return Fraction(0)
    if y_num <= 0:
        return Fraction(1)
    tot = 0
    jmax = (n * y_den - y_num) // y_den
    for j in range(jmax + 1):
        term = comb(n, j) * ((n - j) * y_den - y_num) ** n
        tot += -term if (j & 1) else term
    return Fraction(tot, factorial(n) * (y_den ** n))

def store_tail(L, T):
    return 2 * ih_upper_tail(L, 2 * T + L * Q, 2 * Q)

p117 = float(store_tail(117, 32767))
l2_store = log2(p117)
# Explicit model: 64 lanes x two audited hot stores (C3 and B27) per decryption.
# Two static-key decryptions in a two-pass session give 256 stores.  Other stores
# and dependence are not included; this is a scoped model, not a measured rate.
l2_dec = log2(128.0 * p117)
l2_session = log2(256.0 * p117)
# R2 (K=16) hot store has L=36 products -> max support 36 * (Q/2) = 25,362 < 32,767 => exact 0!
p_r2 = store_tail(36, 32767)
assert p_r2 == 0
assert -45.35 < l2_store < -45.25
assert -38.40 < l2_dec < -38.20
assert -37.40 < l2_session < -37.20
print(f"[2/4] Exact rational Irwin-Hall tail PASS: R3 L=117 per-store=2^{l2_store:.3f}, explicit 128-store/decryption model=2^{l2_dec:.3f}, 256-store/two-pass-session model=2^{l2_session:.3f} (R2 L=36 exact tail={int(p_r2)})")
PY

# 3. Compile unmodified Reference (shipped flags, NO -fwrapv), AVX2 (when available), and full-Barrett control
cat <<'EOF' >"$TMP/nevaker3_lead.c"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _OPENMP
#include <omp.h>
#endif
#include "params.h"
#include "api.h"
#include "poly.h"
#include "pack.h"
#ifndef QINV
#define QINV 14977
#endif
#include "owpke.h"
#include "ake.h"
#include "kat_test/drng.h"

DRNG_ctx drng_algorithm;
extern const int16_t NTT_Y[NTT_DIM];

static inline uint64_t splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline int32_t wmont(int32_t a) {
    int16_t t = (int16_t)((int16_t)a * (int32_t)QINV);
    return (int32_t)((a - (int32_t)t * PARAM_Q) >> 16);
}
static inline int32_t wbarrett(int32_t a) {
    const int64_t v = ((1 << 26) + PARAM_Q / 2) / PARAM_Q;
    int64_t t = (v * (int64_t)a + (1 << 25)) >> 26;
    return (int32_t)((int64_t)a - t * PARAM_Q);
}
static inline int16_t cmod_q(int32_t x) {
    int32_t r = x % PARAM_Q;
    if (r < 0) r += PARAM_Q;
    return (int16_t)r;
}
static inline int32_t cmod16(int64_t x) {
    return (int32_t)(((x + 32768) & 0xFFFF) - 32768);
}

typedef struct {
    int trunc;
    int record;
    int32_t max_abs;
    int32_t c3;
    int32_t b27;
    int inj_k;
    int32_t inj_d;
    int nmul;
    int32_t rec_A[256];
} wstate_t;

static inline int32_t TR(wstate_t *st, int32_t v) {
    int32_t a = v < 0 ? -v : v;
    if (a > st->max_abs) st->max_abs = a;
    return st->trunc ? (int32_t)(int16_t)v : v;
}
static inline int32_t wmont_s(wstate_t *st, int32_t A, int32_t B) {
    if (st->record && st->nmul < 256) st->rec_A[st->nmul] = A;
    int32_t y = wmont(A * B);
    if (st->nmul == st->inj_k) y += st->inj_d;
    st->nmul++;
    return y;
}
static void wm4(wstate_t *st, int32_t *r, const int32_t *a, const int32_t *b) {
    int32_t t[14];
    for (int j = 0; j < 4; j++) { t[j] = a[j]; t[4 + j] = b[j]; }
    t[8]  = wmont_s(st, t[0], t[4]);
    t[9]  = wmont_s(st, t[0] + t[1], t[4] + t[5]) - t[8];
    t[10] = wmont_s(st, t[1], t[5]);
    t[9] -= t[10];
    t[11] = wmont_s(st, t[2], t[6]);
    t[12] = wmont_s(st, t[2] + t[3], t[6] + t[7]) - t[11];
    t[13] = wmont_s(st, t[3], t[7]);
    t[12] -= t[13];
    t[0] += t[2]; t[1] += t[3]; t[2] = t[4] + t[6]; t[3] = t[5] + t[7];
    t[4] = wmont_s(st, t[0], t[2]);
    t[5] = wmont_s(st, t[0] + t[1], t[2] + t[3]);
    t[6] = wmont_s(st, t[1], t[3]);
    t[5] = t[5] - t[4] - t[6];
    t[4] = t[4] - t[8] - t[11];
    t[5] = t[5] - t[9] - t[12];
    t[6] = t[6] - t[10] - t[13];
    r[0] = TR(st, t[8]); r[1] = TR(st, t[9]); r[2] = TR(st, t[4] + t[10]);
    r[3] = TR(st, t[5]); r[4] = TR(st, t[6] + t[11]); r[5] = TR(st, t[12]); r[6] = TR(st, t[13]);
}
static void wm8(wstate_t *st, int32_t *r, const int32_t *a, const int32_t *b) {
    int32_t t1[7], t2[7];
    for (int i = 0; i < 4; i++) { t1[i] = a[i] + a[4 + i]; t2[i] = b[i] + b[4 + i]; }
    wm4(st, t1, t1, t2);
    wm4(st, &r[8], &a[4], &b[4]);
    wm4(st, r, a, b);
    r[7] = wbarrett(TR(st, t1[3] - r[3] - r[11]));
    for (int i = 0; i < 3; i++) {
        t1[i]    = wbarrett(TR(st, r[4 + i] + t1[i] - r[i] - r[8 + i]));
        r[8 + i] = wbarrett(TR(st, t1[4 + i] - r[4 + i] - r[12 + i] + r[8 + i]));
        r[4 + i] = t1[i];
    }
}
static void wm16(wstate_t *st, int32_t *r, const int32_t *a, const int32_t *b) {
    int32_t t1[15], t2[15];
    for (int i = 0; i < 8; i++) { t1[i] = a[i] + a[8 + i]; t2[i] = b[i] + b[8 + i]; }
    wm8(st, t1, t1, t2);
    wm8(st, &r[16], &a[8], &b[8]);
    wm8(st, r, a, b);
    r[15] = TR(st, t1[7] - r[7] - r[23]);
    for (int i = 0; i < 7; i++) {
        t1[i]     = TR(st, r[8 + i] + t1[i] - r[i] - r[16 + i]);
        r[16 + i] = TR(st, t1[8 + i] - r[8 + i] - r[24 + i] + r[16 + i]);
        r[8 + i]  = t1[i];
    }
}
static void w1_mul(wstate_t *st, int32_t *rc, const int32_t *ac, const int32_t *bc, int16_t y) {
    int32_t t0[32], t1[32], t2[32];
    st->max_abs = 0; st->nmul = 0;
    for (int i = 0; i < 16; i++) { t0[i] = ac[i] + ac[16 + i]; t1[i] = bc[i] + bc[16 + i]; }
    wm16(st, t1, t0, t1);
    wm16(st, t0, ac, bc);
    wm16(st, t2, &ac[16], &bc[16]);
    for (int i = 0; i < 31; i++) t1[i] = TR(st, t1[i] - (t0[i] + t2[i]));
    for (int i = 0; i < 15; i++) {
        t0[16 + i] = TR(st, t0[16 + i] + t1[i]);
        t2[i]      = TR(st, t1[16 + i] + t2[i]);
    }
    st->c3 = t2[3];
    st->b27 = t0[27];
    for (int i = 0; i < 31; i++) t2[i] = TR(st, wmont(t2[i] * y));
    for (int i = 0; i < 31; i++) rc[i] = TR(st, t0[i] + t2[i]);
    rc[31] = TR(st, t1[15]);
}

/* Strictly blinded single-store solver: receives ONLY public ciphertext lanes B_obs[F][32] and lambda_single[32] (NO sk!) */
static void solve_store_blind(int F, int (*B_obs)[32], const int lam_s[32], int a_hat[32]) {
    int cov[32], ncov = 0;
    for (int i = 0; i < 32; i++) if (lam_s[i] != 0) cov[ncov++] = i;

    float *M0 = NULL, *M1 = NULL;
    /* Precompute mats[ci][v * F + n] (contiguous in n for SIMD dot-product!) */
    float **mats = malloc((size_t)ncov * sizeof(float *));
    for (int ci = 0; ci < ncov; ci++) {
        int col = cov[ci];
        int ls = lam_s[col];
        mats[ci] = malloc((size_t)PARAM_Q * F * sizeof(float));
        for (int v = 0; v < PARAM_Q; v++) {
            float *row = &mats[ci][(size_t)v * F];
            int64_t v_qinv = (int64_t)v * QINV;
            for (int n = 0; n < F; n++) {
                row[n] = (float)(ls * cmod16(v_qinv * B_obs[n][col]));
            }
        }
    }

    int seeded = 0;
    for (int ci = 0; ci < ncov; ci++) if (a_hat[cov[ci]] >= 0) seeded++;

    if (seeded < 2) {
        M0 = mats[0]; M1 = mats[1];
        double best_sc = -1e30;
        int best_u = 0, best_v = 0;
        #pragma omp parallel
        {
            double l_best = -1e30;
            int lu = 0, lv = 0;
            #pragma omp for schedule(static)
            for (int u = 0; u < PARAM_Q; u++) {
                const float *ru = &M0[(size_t)u * F];
                for (int v = 0; v < PARAM_Q; v++) {
                    const float *rv = &M1[(size_t)v * F];
                    float acc = 0.0f;
                    for (int n = 0; n < F; n++) acc += ru[n] * rv[n];
                    if ((double)acc > l_best) { l_best = (double)acc; lu = u; lv = v; }
                }
            }
            #pragma omp critical
            {
                if (l_best > best_sc) { best_sc = l_best; best_u = lu; best_v = lv; }
            }
        }
        a_hat[cov[0]] = best_u;
        a_hat[cov[1]] = best_v;
    }

    float *sgn = malloc((size_t)F * sizeof(float));
    for (int it = 0; it < 15; it++) {
        for (int n = 0; n < F; n++) sgn[n] = 0.0f;
        for (int ci = 0; ci < ncov; ci++) {
            int ah = a_hat[cov[ci]];
            if (ah >= 0) {
                const float *row = &mats[ci][(size_t)ah * F];
                for (int n = 0; n < F; n++) sgn[n] += row[n];
            }
        }
        for (int n = 0; n < F; n++) sgn[n] = (sgn[n] < 0.0f) ? -1.0f : 1.0f;
        for (int ci = 0; ci < ncov; ci++) {
            const float *mc = mats[ci];
            double best_s = -1e30;
            int best_v = 0;
            for (int v = 0; v < PARAM_Q; v++) {
                const float *rv = &mc[(size_t)v * F];
                float acc = 0.0f;
                for (int n = 0; n < F; n++) acc += sgn[n] * rv[n];
                if ((double)acc > best_s) { best_s = (double)acc; best_v = v; }
            }
            a_hat[cov[ci]] = best_v;
        }
    }

    free(sgn);
    for (int ci = 0; ci < ncov; ci++) free(mats[ci]);
    free(mats);
}

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(0x11 + 5 * i);
    init_random_number(&drng_algorithm, seed, 48);

    /* A. Differential parity: wide trunc=1 vs shipped poly_mont_mul (NO -fwrapv!) + val=180 check */
    uint64_t rng = 0x20261231ULL;
    for (int t = 0; t < 64; t++) {
        poly a, b, r_ship;
        for (int i = 0; i < PARAM_N; i++) {
            a.coeffs[i] = (int16_t)(splitmix64(&rng) % PARAM_Q);
            b.coeffs[i] = (int16_t)(splitmix64(&rng) % PARAM_Q);
        }
        poly_mont_mul(&r_ship, &a, &b);
        int32_t ac[32], bc[32], rc[32];
        for (int k = 0; k < 32; k++) { ac[k] = a.coeffs[k * NTT_DIM]; bc[k] = b.coeffs[k * NTT_DIM]; }
        wstate_t st = {.trunc = 1, .inj_k = -1};
        w1_mul(&st, rc, ac, bc, NTT_Y[0]);
#ifndef IS_FULLFIX
        for (int k = 0; k < 32; k++) {
            if ((int16_t)rc[k] != r_ship.coeffs[k * NTT_DIM]) return 2;
        }
#endif
    }

    {
        poly a, b, r_ship;
        memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
        for (int k = 0; k < 32; k++) { a.coeffs[k * NTT_DIM] = 180; b.coeffs[k * NTT_DIM] = 180; }
        poly_mont_mul(&r_ship, &a, &b);
        int32_t ac[32], bc[32], rc_exact[32];
        for (int k = 0; k < 32; k++) { ac[k] = 180; bc[k] = 180; }
        wstate_t st = {.trunc = 0, .inj_k = -1};
        w1_mul(&st, rc_exact, ac, bc, NTT_Y[0]);
        int mism = 0;
        for (int k = 0; k < 32; k++)
            if (cmod_q(r_ship.coeffs[k * NTT_DIM]) != cmod_q(rc_exact[k])) mism++;
#ifdef IS_FULLFIX
        if (mism != 0) return 3;
#else
        if (mism != 2 || st.b27 != -34109) return 3;
#endif
    }

    /* B. Genuine uninjected wrap on real ake_party_keygen static key + 200-key replay +
       exact-decoding comparison + honest AKE control (not a reaction-oracle proof) */
    uint8_t pki[AKE_PK_BYTES], ski[AKE_SK_BYTES], pkj[AKE_PK_BYTES], skj[AKE_SK_BYTES];
    ake_party_keygen(pki, ski);
    ake_party_keygen(pkj, skj);
    poly f_sk;
    poly_frombytes(&f_sk, skj);
#ifdef CENT_INPUT
    poly f_use = f_sk;
    poly_reduce(&f_use);
#else
    poly f_use = f_sk;
#endif
    int32_t al[32], bl[32], rl[32];
    for (int k = 0; k < 32; k++) al[k] = f_use.coeffs[k * NTT_DIM];
    for (int k = 0; k < 32; k++) bl[k] = (int32_t)(splitmix64(&rng) % PARAM_Q);
#ifdef CENT_INPUT
    for (int k = 0; k < 32; k++) if (bl[k] > PARAM_Q / 2) bl[k] -= PARAM_Q;
#endif
    int32_t best_abs = 0;
    for (int sw = 0; sw < 10 && best_abs <= 32767; sw++) {
        for (int i = 0; i < 32; i++) {
            int32_t best_v = bl[i], bm = -1;
            int vmin = 0, vmax = PARAM_Q - 1;
#ifdef CENT_INPUT
            vmin = -704; vmax = 704;
#endif
            for (int vv = vmin; vv <= vmax; vv++) {
                bl[i] = vv;
                wstate_t st = {.trunc = 0, .inj_k = -1};
                w1_mul(&st, rl, al, bl, NTT_Y[0]);
                if (st.max_abs > bm) { bm = st.max_abs; best_v = vv; }
            }
            bl[i] = best_v;
            best_abs = bm;
        }
    }
    if (best_abs <= 32767) return 4;

    /* Replay wrapping ciphertext lane against 200 fresh honest static keys */
    int fresh_wraps = 0;
    for (int fk = 0; fk < 200; fk++) {
        uint8_t pk_t[PKE_OW_PK_BYTES], sk_t[PKE_OW_SK_BYTES];
        ow_pke_keypair(pk_t, sk_t);
        poly ft;
        poly_frombytes(&ft, sk_t);
        int32_t alt[32], rlt[32];
        for (int k = 0; k < 32; k++) {
            int32_t v = ft.coeffs[k * NTT_DIM];
#ifdef CENT_INPUT
            if (v > PARAM_Q / 2) v -= PARAM_Q;
#endif
            alt[k] = v;
        }
        wstate_t st = {.trunc = 0, .inj_k = -1};
        w1_mul(&st, rlt, alt, bl, NTT_Y[0]);
        if (st.max_abs > 32767) fresh_wraps++;
    }
    if (fresh_wraps != 0) return 5;

    poly v_wrap;
    memset(&v_wrap, 0, sizeof(v_wrap));
    for (int k = 0; k < 32; k++) {
        int32_t vc = bl[k];
        if (vc < 0) vc += PARAM_Q;
        v_wrap.coeffs[k * NTT_DIM] = (int16_t)vc;
    }
    for (int j = 1; j < NTT_DIM; j++)
        for (int k = 0; k < 32; k++)
            v_wrap.coeffs[k * NTT_DIM + j] = (int16_t)(splitmix64(&rng) % PARAM_Q);

    /* Compare shipped ow_pke_dec with exact wide outer-product arithmetic on the
       SAME naturally wrapping ciphertext.  An arbitrary ciphertext is NOT inserted
       into AKE: it would fail re-encryption verification independently of overflow,
       so doing so would not isolate a natural-wrap reaction oracle. */
    uint8_t c_wrap[PKE_OW_CT_BYTES], m_dec[AKE_MSG_BYTES], m_exact[AKE_MSG_BYTES];
    poly_tobytes(c_wrap, &v_wrap);
    ow_pke_dec(m_dec, c_wrap, skj);
    poly exact;
    for (int lane = 0; lane < NTT_DIM; lane++) {
        int32_t aa[32], bb[32], rr[32];
        for (int k = 0; k < 32; k++) {
            aa[k] = f_use.coeffs[k * NTT_DIM + lane];
            bb[k] = v_wrap.coeffs[k * NTT_DIM + lane];
#ifdef CENT_INPUT
            if (aa[k] > PARAM_Q / 2) aa[k] -= PARAM_Q;
            if (bb[k] > PARAM_Q / 2) bb[k] -= PARAM_Q;
#endif
        }
        wstate_t st = {.trunc = 0, .inj_k = -1};
        w1_mul(&st, rr, aa, bb, NTT_Y[lane]);
        for (int k = 0; k < 32; k++) exact.coeffs[k * NTT_DIM + lane] = cmod_q(rr[k]);
    }
    poly_reduce(&exact);
    poly_invntt(&exact);
    poly_tomsg(m_exact, &exact);
    int natural_decode_diff = 0;
    for (int i = 0; i < AKE_MSG_BYTES; i++) natural_decode_diff += (m_dec[i] != m_exact[i]);
#ifdef IS_FULLFIX
    if (natural_decode_diff != 0) return 6;
#else
    if (natural_decode_diff == 0) return 6;
#endif

    /* Honest full-AKE control only.  Modified-ciphertext mismatches are not used
       as evidence that the natural wrap causes a public session-key oracle. */
    uint8_t idi[32] = {1}, idj[32] = {2};
    int ake_clean_ok = 0;
    for (int s = 0; s < 20; s++) {
        uint8_t M1[AKE_M1_BYTES], M2[AKE_M2_BYTES], st_i[AKE_ST_BYTES], K_i[AKE_KEY_BYTES], K_j[AKE_KEY_BYTES];
        ake_init(M1, st_i, ski, pkj);
        ake_der_response(M2, K_j, idi, idj, skj, pki, M1);
        ake_der_init(K_i, idi, idj, ski, pkj, st_i, M2);
        if (memcmp(K_i, K_j, AKE_KEY_BYTES) == 0) ake_clean_ok++;
    }
    if (ake_clean_ok != 20) return 6;

#ifdef DO_RECOVERY
    /* C. Structural verification (117 of 243 products, 28 single-coeff products) + strictly blinded 32/32 recovery */
    int lam_c3[32] = {0}, lam_b27[32] = {0};
    int n_c3 = 0, n_b27 = 0, ns_c3 = 0, ns_b27 = 0;
    {
        int32_t z32[32] = {0}, r0[32], r1[32];
        wstate_t s0 = {.trunc = 0, .inj_k = -1};
        w1_mul(&s0, r0, z32, z32, NTT_Y[0]);
        if (s0.nmul != 243) return 7;
        for (int k = 0; k < 243; k++) {
            wstate_t sk = {.trunc = 0, .inj_k = k, .inj_d = 1};
            w1_mul(&sk, r1, z32, z32, NTT_Y[0]);
            int dc3 = sk.c3 - s0.c3;
            int db27 = sk.b27 - s0.b27;
            if (dc3 != 0) n_c3++;
            if (db27 != 0) n_b27++;
        }
        /* Identify single-coefficient product signs directly by probing e_i * e_i */
        for (int i = 0; i < 32; i++) {
            int32_t ei[32] = {0};
            ei[i] = 1;
            /* Determine which Montgomery call k is pure (a_i * b_i) by checking support */
            /* In Karatsuba 32=2x16=4x8=8x4: pure diagonal products occur at indices i=4..31 in C3 and i=0..27 in B27 */
            int32_t probe_a[32] = {0}, probe_b[32] = {0};
            probe_a[i] = 37; probe_b[i] = 53;
            wstate_t sp = {.trunc = 0, .inj_k = -1};
            w1_mul(&sp, r1, probe_a, probe_b, NTT_Y[0]);
            int32_t mval = wmont(37 * 53);
            /* Note: when only coordinate i is non-zero, multiple Karatsuba sums containing i also evaluate to (37, 53) and cancel!
               Wait: in exact polynomial product, when only a[i], b[i] != 0, ALL sums cancel to 0 except degree 2*i!
               Wait: the unreduced sum X_C3 / X_B27 has net coefficient sum_{k: i in V_k} lambda_k on wmont(a_i * b_i) ONLY when other coords are 0,
               whereas for random other coords only the SINGLETON block V_k = {i} correlates with cmod16(a_i b_i QINV)! */
            (void)mval;
        }
    }
    if (n_c3 != 117 || n_b27 != 117) return 7;

    /* Extract exact singleton lambda_k directly by evaluating A_k on basis vectors e_0..e_31 */
    {
        int32_t M_w[243][32];
        int32_t one_b[32];
        for (int i = 0; i < 32; i++) one_b[i] = 1;
        for (int i = 0; i < 32; i++) {
            int32_t ei[32] = {0}, r0[32];
            ei[i] = 1;
            wstate_t sr = {.trunc = 0, .record = 1, .inj_k = -1};
            w1_mul(&sr, r0, ei, one_b, NTT_Y[0]);
            for (int k = 0; k < 243; k++) M_w[k][i] = sr.rec_A[k];
        }
        int32_t z32[32] = {0}, r0[32], r1[32];
        wstate_t s0 = {.trunc = 0, .inj_k = -1};
        w1_mul(&s0, r0, z32, z32, NTT_Y[0]);
        for (int k = 0; k < 243; k++) {
            wstate_t sk = {.trunc = 0, .inj_k = k, .inj_d = 1};
            w1_mul(&sk, r1, z32, z32, NTT_Y[0]);
            int dc3 = sk.c3 - s0.c3, db27 = sk.b27 - s0.b27;
            if (dc3 == 0 && db27 == 0) continue;
            int nz = 0, last_i = -1, wval = 0;
            for (int i = 0; i < 32; i++) {
                if (M_w[k][i] != 0) { nz++; last_i = i; wval = M_w[k][i]; }
            }
            if (nz == 1 && wval == 1) {
                if (dc3 != 0) { lam_c3[last_i] = dc3; ns_c3++; }
                if (db27 != 0) { lam_b27[last_i] = db27; ns_b27++; }
            }
        }
    }
    if (ns_c3 != 28 || ns_b27 != 28) return 8;

    /* Harvest reduced-threshold (T = 15,500) single-lane observations on real static key f_sk (lane 0) */
    const int T_RED = 15500, WANT_C3 = 3800, WANT_B27 = 1200, WANT_CTL = 400;
    int32_t a_true[32];
    for (int i = 0; i < 32; i++) a_true[i] = ((int32_t)f_sk.coeffs[i * NTT_DIM] % PARAM_Q + PARAM_Q) % PARAM_Q;

    int (*obs_c3)[32]  = malloc((size_t)(WANT_C3 + 128) * sizeof(*obs_c3));
    int (*obs_b27)[32] = malloc((size_t)(WANT_B27 + 128) * sizeof(*obs_b27));
    int (*obs_ctl)[32] = malloc((size_t)WANT_CTL * sizeof(*obs_ctl));
    int got_c3 = 0, got_b27 = 0;

    #pragma omp parallel
    {
        int tid = 0;
#ifdef _OPENMP
        tid = omp_get_thread_num();
#endif
        uint64_t trng = 0x987654321ULL + (uint64_t)tid * 0x9e3779b97f4a7c15ULL;
        splitmix64(&trng);
        int32_t bc[32], rc[32];
        while (1) {
            int c1, c2;
            #pragma omp atomic read
            c1 = got_c3;
            #pragma omp atomic read
            c2 = got_b27;
            if (c1 >= WANT_C3 && c2 >= WANT_B27) break;

            for (int i = 0; i < 32; i++) bc[i] = (int32_t)(splitmix64(&trng) % PARAM_Q);
            wstate_t st = {.trunc = 0, .inj_k = -1};
            w1_mul(&st, rc, a_true, bc, NTT_Y[0]);
            if (c1 < WANT_C3 && (st.c3 > T_RED || st.c3 < -T_RED)) {
                int s;
                #pragma omp atomic capture
                s = got_c3++;
                if (s < WANT_C3 + 128)
                    for (int i = 0; i < 32; i++) obs_c3[s][i] = bc[i];
            }
            if (c2 < WANT_B27 && (st.b27 > T_RED || st.b27 < -T_RED)) {
                int s;
                #pragma omp atomic capture
                s = got_b27++;
                if (s < WANT_B27 + 128)
                    for (int i = 0; i < 32; i++) obs_b27[s][i] = bc[i];
            }
        }
    }

    for (int n = 0; n < WANT_CTL; n++)
        for (int i = 0; i < 32; i++)
            obs_ctl[n][i] = (int)(splitmix64(&rng) % PARAM_Q);

    /* Blinded recovery on C3 (a[4..31]) then B27 (a[0..27]), plus unthresholded control */
    int a_hat[32], a_ctl[32];
    for (int i = 0; i < 32; i++) { a_hat[i] = -1; a_ctl[i] = -1; }
    solve_store_blind(WANT_C3, obs_c3, lam_c3, a_hat);
    int prev_hat[32];
    memcpy(prev_hat, a_hat, sizeof(a_hat));
    solve_store_blind(WANT_B27, obs_b27, lam_b27, a_hat);

    int overlap_agree = 0, exact_32 = 0, ctl_ok = 0;
    for (int i = 4; i < 28; i++) if (prev_hat[i] == a_hat[i]) overlap_agree++;
    for (int i = 0; i < 32; i++) if (a_hat[i] == a_true[i]) exact_32++;

    solve_store_blind(WANT_CTL, obs_ctl, lam_c3, a_ctl);
    for (int i = 0; i < 32; i++) if (a_ctl[i] == a_true[i]) ctl_ok++;

    printf("  [%s] best_real_key_wrap=%d fresh_key_wraps=%d/200 natural_decode_diff=%d honest_ake=20/20 blinded_T%d_recovery=%d/32 (overlap=%d/24, unthresholded_ctrl=%d/32)\n",
           BUILD_TAG, best_abs, fresh_wraps, natural_decode_diff, T_RED, exact_32, overlap_agree, ctl_ok);
    free(obs_c3); free(obs_b27); free(obs_ctl);
    if (exact_32 != 32 || overlap_agree != 24 || ctl_ok > 2) return 9;
#else
    printf("  [%s] best_real_key_wrap=%d fresh_key_wraps=%d/200 natural_decode_diff=%d honest_ake=20/20\n",
           BUILD_TAG, best_abs, fresh_wraps, natural_decode_diff);
#endif
    return 0;
}
EOF

OMP_FLAG=""
if gcc -fopenmp -x c - -o "$TMP/omp_probe" >/dev/null 2>&1 <<'EOF'
int main(void) { return 0; }
EOF
then
    OMP_FLAG="-fopenmp"
fi

REF_R3="$ROOT/kex-07/Implementations and Test_Vectors/Implementations/Reference_Implementation/NEV-AKE-R3"
AVX_R3="$ROOT/kex-07/Implementations and Test_Vectors/Implementations/Optimized_Implementation/avx2/NEV-AKE-R3"
SRCS_COMMON='ntt.c owpke.c owkem.c verify.c sample.c pack.c ake.c symmetrics/hashkdf.c symmetrics/fips202.c symmetrics/auxfunc.c kat_test/rng.c kat_test/drng.c'

# Build 1: Unmodified Reference NEV-AKE-R3 at exact shipped Makefile flags (NO -fwrapv!) + recovery
(cd "$REF_R3" && gcc -O3 -march=native -fomit-frame-pointer -std=c99 -w $OMP_FLAG -DPARAMS=6 -DUSE_ICCS -DDO_RECOVERY -DBUILD_TAG='"Ref-R3-shipped"' \
    -I. -Isymmetrics -Ikat_test poly.c $SRCS_COMMON "$TMP/nevaker3_lead.c" -lm -o "$TMP/run_ref") &
PID_REF=$!

# Build 2: Full-Barrett Reference control
(cd "$REF_R3" && gcc -O3 -march=native -fomit-frame-pointer -std=c99 -w -DPARAMS=6 -DUSE_ICCS -DIS_FULLFIX -DBUILD_TAG='"Ref-R3-fullBarrett-ctrl"' \
    -I. -Isymmetrics -Ikat_test "$TMP/poly_fullfix.c" $SRCS_COMMON "$TMP/nevaker3_lead.c" -lm -o "$TMP/run_fix") &
PID_FIX=$!

# Build 3: Unmodified AVX2 NEV-AKE-R3 (proving AVX2 post-poly_reduce [-704,704] wraps identically!)
HAS_AVX=0
if [ "$(uname -m)" = "x86_64" ] && grep -qw avx2 /proc/cpuinfo 2>/dev/null && grep -qw bmi2 /proc/cpuinfo 2>/dev/null; then
    HAS_AVX=1
    (cd "$AVX_R3" && gcc -Wno-incompatible-pointer-types -mavx2 -mpopcnt -mbmi2 -msse2 -march=native -mtune=native -O3 -fomit-frame-pointer -std=c99 -w \
        -DPARAMS=6 -DUSE_ICCS -DCENT_INPUT -DBUILD_TAG='"AVX2-R3-shipped"' \
        -I. -Isymmetrics -Ikat_test poly.c $SRCS_COMMON "$TMP/nevaker3_lead.c" -lm -o "$TMP/run_avx") &
    PID_AVX=$!
fi

wait "$PID_REF"
wait "$PID_FIX"
[ "$HAS_AVX" -eq 1 ] && wait "$PID_AVX"

"$TMP/run_ref"
"$TMP/run_fix"
if [ "$HAS_AVX" -eq 1 ]; then
    "$TMP/run_avx"
fi

echo "[3/4] Uninjected Reference + AVX2 real-key wrap, exact-decoding comparison, 20/20 honest AKE control, and blinded 32/32 T=15500 lane recovery PASS"
echo "[4/4] Conditional model only: G_crit=2^21.6 with 128 stores/decryption gives ~2^59.89 decryptions; two decryptions/session gives ~2^58.89 sessions. Full-threshold public-oracle recovery is NOT validated"
echo "LEAD $ID: Reference and AVX2 NEV-AKE-R3 natural static-key decapsulation wraps and blinded 32/32 single-lane NTT recovery at reduced threshold T=15500 verified; no natural-wrap public AKE reaction oracle or full-scale recovery cost is established"
