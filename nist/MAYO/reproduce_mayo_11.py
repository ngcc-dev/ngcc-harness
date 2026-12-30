#!/usr/bin/env python3
"""MAYO-11: Unhashed public key and Round 3 linear term allow multi-message
malicious-key collisions and m/2-byte key substitution; ko < 2m overdetermines
direct fixed-vinegar two-message linear systems without proving honest-key BUFF
security.

Standalone clean-checkout reproducer (requires only official MAYO sources, GCC,
and pdftotext; zero dependency on prebuilt harness .so libraries):
  1. Pins MAYO-spec.pdf (SHA-256 and pdftotext checks on Ch. 1 linear term
     rationale, Section 2.1.1 parameter inequalities, Section 2.1.4.7 Alg. 3
     EncodeMatrices, Algs. 4, 7, 8, Ch. 5 EUF-CMA scope, and all 34 rows of
     Tables 2.1 and 2.2) plus 5-tree SHA-256 hashes of src/mayo.c,
     src/arithmetic.c, and include/mayo_constants.h, and
     Additional_Implementations/sage/{mayo.sage,parameter_check.sage}.
  2. Compiles unmodified Reference_Implementation in a TemporaryDirectory and
     verifies live against unmodified mayo_verify and mayo_open across all four
     main parameter sets (MAYO_1, MAYO_2, MAYO_3, MAYO_5):
       - Full-kn multi-message MBS collision: one (cpk, sig) per set accepted on
         11/11 (MAYO_1), 7/7 (MAYO_2), 13/13 (MAYO_3), and 14/14 (MAYO_5)
         distinct chosen messages (N = floor((kn - 1) / m) + 1) while rejecting
         16/16 distinct control messages.
       - Closed-form P_3 key substitution on genuine honest (cpk, csk, sig, M_0):
           (a) S-DEO (M_1 != M_0) modifying ONLY the first m/2 bytes of P_3
               (cpk[16 .. 16 + m/2 - 1]: <= 40/1456, 32/2928, 54/2986, 71/5554 B;
               seed_pk and all remaining P_3 bytes untouched) via one
               F_16[z]/(f_m(z)) inversion;
           (b) S-CEO (M_1 == M_0, cpk' != cpk) proving and verifying that
               P_3[0,0]-only perturbation has trivial kernel when W_{0,0}(s) != 0
               (16/16 nonzero P_3[0,0]-only perturbations rejected), while
               perturbing 1 byte of P_3[1,1] compensated by m/2 bytes of
               P_3[0,0] modifies <= m/2 + 1 bytes (<= 41, 33, 55, 72 B,
               message-oblivious) and verifies across all 4 sets;
           (c) Repaired SHAKE256(M_digest || salt || cpk) key-bound challenge
               control rejecting S-DEO, S-CEO, and post-solve P_3[0,0] MBS
               collisions across all 4 sets.
  3. Fixed-vinegar honest-key ko < 2m threshold verification:
       - All 34 / 34 Table 2.2 parameter sets satisfy ko < 2m (max ko/m = 81/76
         = 1.0658, min(2m - ko) = 58 GF(16) equations).
       - Live honest-key fixed-vinegar 2m x ko linear-system check across
         MAYO_1..5 confirming full column rank ko (80, 65, 110, 144) and 0 / 32
         consistent random vinegar draws.
       - Deterministic toy MAYO fixed-vinegar threshold check (m = 6, k = 2,
         v = 7, irreducible f_6(z), MDS Z_2, WITH cpk bound into
         SHAKE256(M_digest || salt || cpk)) comparing o = 5 (ko = 10 < 12 = 2m)
         vs o = 6 (ko = 12 == 2m, satisfying every normative Section 2.1.1
         inequality), recording 0/32 consistent sampled draws at ko < 2m and
         30/32 at ko == 2m; these samples are not a proof over arbitrary vinegars.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing gcc or pdftotext).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import random
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC_PDF = HERE / "MAYO-spec.pdf"
PKG = HERE / "submission/MAYO"
REF_TREE = PKG / "Reference_Implementation"

CANDIDATE = "MAYO-11"

PINNED_SPEC_SHA256 = (
    "1fc7561dc8ffdbe36c101b985266e4d3c8aa88fa580e18ead215a80ac7bb371f"
)
PINNED_C_FILES = {
    "src/mayo.c": "d57c77dff3bafad3e063e000544eedb4390197e56762cb8b10d5758cede54645",
    "src/arithmetic.c": "5823524f2d75d2f7dc29b403547748f2b27d03dc503a9a76d1d1acba716f07b7",
    "include/mayo_constants.h": "489f2d2f07287b27719332b311dea454e8d42b57dce5cd9be9222c889b7854fe",
}
PINNED_SAGE_FILES = {
    "Additional_Implementations/sage/mayo.sage": (
        "6395928c7721bdaeafbd65482381bb87c3175c5727f88a7bc50e9b24acf422b6"
    ),
    "Additional_Implementations/sage/parameter_check.sage": (
        "a662f100e8d1148af1c6c84edfbe768a956b04c07664a32d1f335eab0e82ec1e"
    ),
}
C_TREES = (
    "Reference_Implementation",
    "Optimized_Implementation",
    "Additional_Implementations/AVX2",
    "Additional_Implementations/GFNI",
    "Additional_Implementations/NEON",
)

EXPECTED_MBS_TARGETS = {
    "MAYO_1": 11,
    "MAYO_2": 7,
    "MAYO_3": 13,
    "MAYO_5": 14,
}

C_SOLVER_AND_VERIFIER = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdalign.h>
#include <mayo.h>
#include <arithmetic.h>
#include <simple_arithmetic.h>
#include <fips202.h>
#include <aes_ctr.h>
#include <randombytes.h>

/* Prototypes for key-bound control (defined in patched_keybound.c) */
int keybound_sign_signature(const mayo_params_t *p, unsigned char *sig,
                            size_t *siglen, const unsigned char *m,
                            size_t mlen, const unsigned char *csk,
                            const unsigned char *cpk);
int keybound_verify(const mayo_params_t *p, const unsigned char *m,
                    size_t mlen, const unsigned char *sig,
                    const unsigned char *cpk);

static uint8_t GF_MUL[16][16];
static uint8_t GF_INV[16];

static inline uint8_t gf16_mul_raw(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 4; i++) if ((b >> i) & 1) r ^= (uint8_t)(a << i);
    for (int i = 7; i >= 4; i--) if ((r >> i) & 1) r ^= (uint8_t)(0x13u << (i - 4));
    return r & 0xf;
}

static void gf16_init(void) {
    GF_INV[0] = 0;
    for (int a = 0; a < 16; a++) {
        for (int b = 0; b < 16; b++) {
            GF_MUL[a][b] = gf16_mul_raw((uint8_t)a, (uint8_t)b);
            if (a > 0 && GF_MUL[a][b] == 1) GF_INV[a] = (uint8_t)b;
        }
    }
}

static void nib_decode(const uint8_t *in, uint8_t *out, int cnt) {
    for (int i = 0; i < cnt / 2; i++) {
        out[2 * i]     = in[i] & 0xf;
        out[2 * i + 1] = in[i] >> 4;
    }
    if (cnt & 1) out[cnt - 1] = in[cnt / 2] & 0xf;
}

static void nib_encode(const uint8_t *in, uint8_t *out, int cnt) {
    for (int i = 0; i < cnt / 2; i++) {
        out[i] = (uint8_t)((in[2 * i] & 0xf) | ((in[2 * i + 1] & 0xf) << 4));
    }
    if (cnt & 1) out[cnt / 2] = in[cnt - 1] & 0xf;
}

static void kmul_zpow(const uint8_t *in, int m, int e, const uint8_t *ftail, uint8_t *out) {
    uint8_t cur[M_MAX];
    memcpy(cur, in, (size_t)m);
    for (int step = 0; step < e; step++) {
        uint8_t top = cur[m - 1];
        memmove(cur + 1, cur, (size_t)(m - 1));
        cur[0] = 0;
        if (top) {
            for (int j = 0; j < F_TAIL_LEN; j++) {
                cur[j] ^= GF_MUL[top][ftail[j]];
            }
        }
    }
    memcpy(out, cur, (size_t)m);
}

static void derive_t_and_lambda_ex(const mayo_params_t *p, const uint8_t *msg, size_t mlen,
                                   const uint8_t *salt, const uint8_t *opt_cpk,
                                   uint8_t *t_out, uint8_t *lam_out, uint64_t *lam_limbs_out) {
    const int m = PARAM_m(p), n = PARAM_n(p);
    const int m_bytes = PARAM_m_bytes(p);
    const int digest_bytes = PARAM_digest_bytes(p);
    const int salt_bytes = PARAM_salt_bytes(p);
    const int cpk_bytes = PARAM_cpk_bytes(p);
    const int mvl = PARAM_m_vec_limbs(p);
    uint8_t tmp[DIGEST_BYTES_MAX + SALT_BYTES_MAX + CPK_BYTES_MAX];
    uint8_t tenc[M_BYTES_MAX + 32];

    shake256(tmp, (size_t)digest_bytes, msg, mlen);
    memcpy(tmp + digest_bytes, salt, (size_t)salt_bytes);
    size_t hlen = (size_t)(digest_bytes + salt_bytes);
    if (opt_cpk) {
        memcpy(tmp + hlen, opt_cpk, (size_t)cpk_bytes);
        hlen += (size_t)cpk_bytes;
    }
    shake256(tenc, (size_t)(m_bytes + 32), tmp, hlen);
    nib_decode(tenc, t_out, m);

    const uint8_t *key = tenc + m_bytes;
    const uint8_t *iv = key + 16;
    const size_t nbytes = (size_t)n * (size_t)m / 2;
    uint8_t ks[N_MAX * M_BYTES_MAX];
    uint8_t in[16 * 64], out[16 * 64];
    uint32_t ctr = 0;
    for (size_t done = 0; done < nbytes; ) {
        size_t nb = (nbytes - done + 15) / 16;
        if (nb > 64) nb = 64;
        for (size_t b = 0; b < nb; b++, ctr++) {
            memcpy(in + 16 * b, iv, 16);
            in[16 * b + 12] ^= (uint8_t)(ctr >> 24);
            in[16 * b + 13] ^= (uint8_t)(ctr >> 16);
            in[16 * b + 14] ^= (uint8_t)(ctr >> 8);
            in[16 * b + 15] ^= (uint8_t)ctr;
        }
        AES_128_ECB(out, in, nb, key);
        size_t take = (nbytes - done < nb * 16) ? (nbytes - done) : nb * 16;
        memcpy(ks + done, out, take);
        done += take;
    }
    if (lam_out) {
        for (int c = 0; c < n; c++) {
            nib_decode(ks + c * (m / 2), lam_out + c * m, m);
        }
    }
    if (lam_limbs_out) {
        memset(lam_limbs_out, 0, ((size_t)n * mvl + MAYO_MVEC_SLACK) * sizeof(uint64_t));
        for (int c = 0; c < n; c++) {
            memcpy(lam_limbs_out + (size_t)c * mvl, ks + c * (m / 2), (size_t)(m / 2));
        }
    }
}

static void build_Z_table(const mayo_params_t *p, int Z[K_MAX][K_MAX]) {
    const int k = PARAM_k(p);
    const unsigned char *wp = PARAM_whip_pos(p);
    for (int l = 0; l < k * (k + 1) / 2; l++) {
        int r = wp[2 * l], c = wp[2 * l + 1];
        Z[r][c] = l;
        Z[c][r] = l;
    }
}

static int solve_gf16_packed(const uint8_t *mat, const uint8_t *rhs, int nrows, int ncols,
                             uint8_t *sol, int *consistent, int *aug_rank_out) {
    const int tot_cols = ncols + 1;
    const int nwords = (tot_cols + 15) / 16;
    uint64_t *A = calloc((size_t)nrows * (size_t)nwords, sizeof(uint64_t));
    int *piv_col = malloc((size_t)nrows * sizeof(int));

    for (int r = 0; r < nrows; r++) {
        uint64_t *roww = A + (size_t)r * nwords;
        const uint8_t *rowb = mat + (size_t)r * ncols;
        for (int c = 0; c < ncols; c++) {
            roww[c >> 4] |= ((uint64_t)(rowb[c] & 0xf)) << ((c & 15) * 4);
        }
        roww[ncols >> 4] |= ((uint64_t)(rhs[r] & 0xf)) << ((ncols & 15) * 4);
    }

    int rank = 0;
    for (int c = 0; c < ncols && rank < nrows; c++) {
        const int w = c >> 4, sh = (c & 15) * 4;
        int piv = -1;
        for (int r = rank; r < nrows; r++) {
            if ((A[(size_t)r * nwords + w] >> sh) & 0xf) {
                piv = r;
                break;
            }
        }
        if (piv < 0) continue;
        if (piv != rank) {
            for (int j = w; j < nwords; j++) {
                uint64_t tmp = A[(size_t)rank * nwords + j];
                A[(size_t)rank * nwords + j] = A[(size_t)piv * nwords + j];
                A[(size_t)piv * nwords + j] = tmp;
            }
        }
        uint8_t pv = (uint8_t)((A[(size_t)rank * nwords + w] >> sh) & 0xf);
        uint8_t inv = GF_INV[pv];
        if (inv != 1) {
            uint64_t tmp_row[160];
            memcpy(tmp_row, A + (size_t)rank * nwords + w, (size_t)(nwords - w) * sizeof(uint64_t));
            memset(A + (size_t)rank * nwords + w, 0, (size_t)(nwords - w) * sizeof(uint64_t));
            vec_mul_add_u64(nwords - w, tmp_row, inv, A + (size_t)rank * nwords + w);
        }
        const uint64_t *prow = A + (size_t)rank * nwords + w;
        for (int r = 0; r < nrows; r++) {
            if (r == rank) continue;
            uint8_t f = (uint8_t)((A[(size_t)r * nwords + w] >> sh) & 0xf);
            if (f) {
                vec_mul_add_u64(nwords - w, prow, f, A + (size_t)r * nwords + w);
            }
        }
        piv_col[rank] = c;
        rank++;
    }

    int ok = 1;
    const int rw = ncols >> 4, rsh = (ncols & 15) * 4;
    for (int r = rank; r < nrows; r++) {
        if ((A[(size_t)r * nwords + rw] >> rsh) & 0xf) {
            ok = 0;
            break;
        }
    }
    *consistent = ok;
    if (aug_rank_out) *aug_rank_out = ok ? rank : (rank + 1);
    if (ok && sol) {
        memset(sol, 0, (size_t)ncols);
        for (int r = 0; r < rank; r++) {
            sol[piv_col[r]] = (uint8_t)((A[(size_t)r * nwords + rw] >> rsh) & 0xf);
        }
    }
    free(A);
    free(piv_col);
    return rank;
}

static void compute_W_diag(const mayo_params_t *p, const int Z[K_MAX][K_MAX],
                           const uint8_t *s, int d, uint8_t *W_out) {
    const int m = PARAM_m(p), n = PARAM_n(p), v = PARAM_v(p), k = PARAM_k(p);
    memset(W_out, 0, (size_t)m);
    for (int i = 0; i < k; i++) {
        uint8_t x = s[i * n + v + d];
        uint8_t x2 = GF_MUL[x][x];
        if (x2) W_out[Z[i][i]] ^= x2;
    }
}

static int kdiv_and_rank(const mayo_params_t *p, const uint8_t *T, const uint8_t *W,
                         uint8_t *delta_out, int *rank_out) {
    const int m = PARAM_m(p);
    const uint8_t *ftail = PARAM_f_tail(p);
    uint8_t *M = calloc((size_t)m * (size_t)m, 1);
    uint8_t col[M_MAX];
    memcpy(col, W, (size_t)m);
    for (int c = 0; c < m; c++) {
        for (int r = 0; r < m; r++) M[r * m + c] = col[r];
        kmul_zpow(col, m, 1, ftail, col);
    }
    int consistent = 0;
    int rk = solve_gf16_packed(M, T, m, m, delta_out, &consistent, NULL);
    if (rank_out) *rank_out = rk;
    free(M);
    return (rk == m && consistent) ? 1 : 0;
}

static void eval_L(const mayo_params_t *p, const int Z[K_MAX][K_MAX],
                   const uint8_t *lam, const uint8_t *s, uint8_t *out) {
    const int m = PARAM_m(p), n = PARAM_n(p), k = PARAM_k(p);
    const uint8_t *ftail = PARAM_f_tail(p);
    memset(out, 0, (size_t)m);
    for (int i = 0; i < k; i++) {
        uint8_t acc[M_MAX] = {0};
        for (int c = 0; c < n; c++) {
            uint8_t sc = s[i * n + c];
            if (sc) {
                const uint8_t *lcol = lam + c * m;
                for (int r = 0; r < m; r++) acc[r] ^= GF_MUL[sc][lcol[r]];
            }
        }
        kmul_zpow(acc, m, Z[i][0], ftail, acc);
        for (int r = 0; r < m; r++) out[r] ^= acc[r];
    }
}

static void extract_mvec(const uint64_t *limb_ptr, int m, uint8_t *out) {
    nib_decode((const uint8_t *)limb_ptr, out, m);
}

static void eval_Pstar_from_cpk(const mayo_params_t *p, const int Z[K_MAX][K_MAX],
                                const uint8_t *cpk, const uint8_t *s, uint8_t *y_out) {
    const int m = PARAM_m(p), n = PARAM_n(p), o = PARAM_o(p), v = PARAM_v(p), k = PARAM_k(p);
    const int mvl = PARAM_m_vec_limbs(p);
    const uint8_t *ftail = PARAM_f_tail(p);
    uint64_t *epk = calloc((size_t)(P1_LIMBS_MAX + P2_LIMBS_MAX + P3_LIMBS_MAX + MAYO_MVEC_SLACK), sizeof(uint64_t));
    mayo_expand_pk(p, cpk, epk);
    const uint64_t *P1 = epk;
    const uint64_t *P2 = P1 + PARAM_P1_limbs(p);
    const uint64_t *P3 = P2 + PARAM_P2_limbs(p);

    memset(y_out, 0, (size_t)m);
    uint8_t mv[M_MAX];
    uint8_t u[K_MAX][K_MAX][M_MAX];
    memset(u, 0, sizeof(u));

    size_t idx = 0;
    for (int r = 0; r < v; r++) {
        for (int c = r; c < v; c++, idx++) {
            extract_mvec(P1 + idx * mvl, m, mv);
            for (int i = 0; i < k; i++) {
                uint8_t sir = s[i * n + r], sic = s[i * n + c];
                uint8_t wii = GF_MUL[sir][sic];
                if (wii) for (int a = 0; a < m; a++) u[i][i][a] ^= GF_MUL[wii][mv[a]];
                for (int j = i + 1; j < k; j++) {
                    uint8_t wij = GF_MUL[sir][s[j * n + c]] ^ GF_MUL[s[j * n + r]][sic];
                    if (wij) for (int a = 0; a < m; a++) u[i][j][a] ^= GF_MUL[wij][mv[a]];
                }
            }
        }
    }
    idx = 0;
    for (int r = 0; r < v; r++) {
        for (int c = 0; c < o; c++, idx++) {
            extract_mvec(P2 + idx * mvl, m, mv);
            for (int i = 0; i < k; i++) {
                uint8_t sir = s[i * n + r], sic = s[i * n + v + c];
                uint8_t wii = GF_MUL[sir][sic];
                if (wii) for (int a = 0; a < m; a++) u[i][i][a] ^= GF_MUL[wii][mv[a]];
                for (int j = i + 1; j < k; j++) {
                    uint8_t wij = GF_MUL[sir][s[j * n + v + c]] ^ GF_MUL[s[j * n + r]][sic];
                    if (wij) for (int a = 0; a < m; a++) u[i][j][a] ^= GF_MUL[wij][mv[a]];
                }
            }
        }
    }
    idx = 0;
    for (int r = 0; r < o; r++) {
        for (int c = r; c < o; c++, idx++) {
            extract_mvec(P3 + idx * mvl, m, mv);
            for (int i = 0; i < k; i++) {
                uint8_t sir = s[i * n + v + r], sic = s[i * n + v + c];
                uint8_t wii = GF_MUL[sir][sic];
                if (wii) for (int a = 0; a < m; a++) u[i][i][a] ^= GF_MUL[wii][mv[a]];
                for (int j = i + 1; j < k; j++) {
                    uint8_t wij = GF_MUL[sir][s[j * n + v + c]] ^ GF_MUL[s[j * n + v + r]][sic];
                    if (wij) for (int a = 0; a < m; a++) u[i][j][a] ^= GF_MUL[wij][mv[a]];
                }
            }
        }
    }
    for (int i = 0; i < k; i++) {
        for (int j = i; j < k; j++) {
            uint8_t shifted[M_MAX];
            kmul_zpow(u[i][j], m, Z[i][j], ftail, shifted);
            for (int a = 0; a < m; a++) y_out[a] ^= shifted[a];
        }
    }
    free(epk);
}

/* Build honest-signer m x ko linear system (A_mat, y_rhs) from expanded sk_t *esk,
   vinegar vector Vdec[k * v], t[m], and lambda_limbs[n * m_vec_limbs] using
   src/arithmetic.h's m_calculate_M_and_VPV directly! */
static void build_honest_signer_system(const mayo_params_t *p, const int Z[K_MAX][K_MAX],
                                       const sk_t *esk, const uint8_t *Vdec,
                                       const uint8_t *t, const uint64_t *lambda_limbs,
                                       uint8_t *A_ko, uint8_t *y_rhs) {
    const int m = PARAM_m(p), o = PARAM_o(p), k = PARAM_k(p), ko = k * o;
    const int mvl = PARAM_m_vec_limbs(p);
    const uint8_t *ftail = PARAM_f_tail(p);
    const uint64_t *P1 = esk->p;
    const uint64_t *L = P1 + PARAM_P1_limbs(p);

    uint64_t Mtmp[K_MAX * O_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK] = {0};
    uint64_t VPV[K_MAX * K_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK] = {0};
    m_calculate_M_and_VPV(p, P1, L, esk->O, Vdec, lambda_limbs, 1, Mtmp, VPV);

    /* Compute y_rhs = t + sum_{i <= j} z^{Z[i,j]} * (VPV[i,j] + (i!=j)*VPV[j,i]) */
    memcpy(y_rhs, t, (size_t)m);
    for (int i = 0; i < k; i++) {
        for (int j = i; j < k; j++) {
            uint8_t v_ij[M_MAX], v_ji[M_MAX], sum_v[M_MAX], sh[M_MAX];
            extract_mvec(VPV + (size_t)(i * k + j) * mvl, m, v_ij);
            if (i != j) {
                extract_mvec(VPV + (size_t)(j * k + i) * mvl, m, v_ji);
                for (int a = 0; a < m; a++) sum_v[a] = v_ij[a] ^ v_ji[a];
            } else {
                memcpy(sum_v, v_ij, (size_t)m);
            }
            kmul_zpow(sum_v, m, Z[i][j], ftail, sh);
            for (int a = 0; a < m; a++) y_rhs[a] ^= sh[a];
        }
    }

    /* Compute A_ko (m x ko): block-column (row_blk, c) gets z^{Z[row_blk, col_blk]} * Mtmp[col_blk, c] */
    memset(A_ko, 0, (size_t)m * (size_t)ko);
    for (int i = 0; i < k; i++) {
        for (int j = i; j < k; j++) {
            int e = Z[i][j];
            for (int c = 0; c < o; c++) {
                uint8_t mj[M_MAX], shj[M_MAX];
                extract_mvec(Mtmp + (size_t)(j * o + c) * mvl, m, mj);
                kmul_zpow(mj, m, e, ftail, shj);
                for (int a = 0; a < m; a++) {
                    A_ko[(size_t)a * ko + (i * o + c)] ^= shj[a];
                }
                if (i != j) {
                    uint8_t mi[M_MAX], shi[M_MAX];
                    extract_mvec(Mtmp + (size_t)(i * o + c) * mvl, m, mi);
                    kmul_zpow(mi, m, e, ftail, shi);
                    for (int a = 0; a < m; a++) {
                        A_ko[(size_t)a * ko + (j * o + c)] ^= shi[a];
                    }
                }
            }
        }
    }
}

int main(void) {
    gf16_init();
    uint8_t seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(0x31 + i);
    randombytes_init(seed, NULL, 256);

    const mayo_params_t *sets[4] = { &MAYO_1, &MAYO_2, &MAYO_3, &MAYO_5 };
    printf("{\n  \"sets\": {\n");
    for (int si = 0; si < 4; si++) {
        const mayo_params_t *p = sets[si];
        const int m = PARAM_m(p), n = PARAM_n(p), o = PARAM_o(p), v = PARAM_v(p), k = PARAM_k(p);
        const int kn = k * n, ko = k * o, m_bytes = PARAM_m_bytes(p);
        const int cpk_bytes = PARAM_cpk_bytes(p), sig_bytes = PARAM_sig_bytes(p), salt_bytes = PARAM_salt_bytes(p);
        const uint8_t *ftail = PARAM_f_tail(p);
        int Z[K_MAX][K_MAX];
        build_Z_table(p, Z);

        /* --- A. Full-kn N-message MBS collision --- */
        const int N = (kn - 1) / m + 1;
        const int eqs = (N - 1) * m;
        const int pin_col = v; /* s[0*n + v] = 1 -> W_{0,0}(s) != 0 */
        const int free_cols = kn - 1;

        uint8_t salt[SALT_BYTES_MAX];
        memset(salt, 0x5A, (size_t)salt_bytes);
        uint8_t *t_all = calloc((size_t)N * (size_t)m, 1);
        uint8_t *lam_all = calloc((size_t)N * (size_t)n * (size_t)m, 1);
        uint8_t *mat = calloc((size_t)eqs * (size_t)free_cols, 1);
        uint8_t *rhs = calloc((size_t)eqs, 1);
        uint8_t *sol_free = calloc((size_t)free_cols, 1);
        uint8_t s_vec[K_MAX * N_MAX];

        int salt_try = 0, sys_rank = 0;
        for (salt_try = 0; salt_try < 32; salt_try++) {
            salt[0] = (uint8_t)(0x5A + salt_try);
            for (int r = 0; r < N; r++) {
                char msg_buf[64];
                int mlen = snprintf(msg_buf, sizeof(msg_buf), "MAYO-11-%s-MBS-target-%02d", PARAM_name(p), r);
                derive_t_and_lambda_ex(p, (const uint8_t *)msg_buf, (size_t)mlen, salt, NULL,
                                       t_all + r * m, lam_all + (size_t)r * n * m, NULL);
            }
            memset(mat, 0, (size_t)eqs * (size_t)free_cols);
            for (int r = 1; r < N; r++) {
                uint8_t *rhs_blk = rhs + (r - 1) * m;
                for (int a = 0; a < m; a++) rhs_blk[a] = t_all[r * m + a] ^ t_all[a];
                for (int c = 0; c < n; c++) {
                    uint8_t dlam_col[M_MAX];
                    for (int a = 0; a < m; a++) {
                        dlam_col[a] = lam_all[((size_t)r * n + c) * m + a] ^ lam_all[(size_t)c * m + a];
                    }
                    for (int i = 0; i < k; i++) {
                        uint8_t col_vec[M_MAX];
                        kmul_zpow(dlam_col, m, Z[i][0], ftail, col_vec);
                        int full_j = i * n + c;
                        if (full_j == pin_col) {
                            for (int a = 0; a < m; a++) rhs_blk[a] ^= col_vec[a];
                        } else {
                            int fc = (full_j < pin_col) ? full_j : (full_j - 1);
                            for (int a = 0; a < m; a++) {
                                mat[(size_t)((r - 1) * m + a) * free_cols + fc] = col_vec[a];
                            }
                        }
                    }
                }
            }
            int consistent = 0;
            sys_rank = solve_gf16_packed(mat, rhs, eqs, free_cols, sol_free, &consistent, NULL);
            if (consistent) {
                for (int j = 0; j < kn; j++) {
                    s_vec[j] = (j == pin_col) ? 1 : sol_free[(j < pin_col) ? j : (j - 1)];
                }
                break;
            }
        }

        uint8_t cpk_mbs[CPK_BYTES_MAX] = {0};
        for (int i = 0; i < 16; i++) cpk_mbs[i] = (uint8_t)(0xA0 + si * 16 + i);
        uint8_t pstar0[M_MAX], L0[M_MAX], target_P3[M_MAX], delta00[M_MAX], W00[M_MAX];
        eval_Pstar_from_cpk(p, Z, cpk_mbs, s_vec, pstar0);
        eval_L(p, Z, lam_all, s_vec, L0);
        for (int a = 0; a < m; a++) target_P3[a] = t_all[a] ^ pstar0[a] ^ L0[a];
        compute_W_diag(p, Z, s_vec, 0, W00);
        kdiv_and_rank(p, target_P3, W00, delta00, NULL);
        nib_encode(delta00, cpk_mbs + 16, m);

        uint8_t sig_mbs[SIG_BYTES_MAX];
        nib_encode(s_vec, sig_mbs, kn);
        memcpy(sig_mbs + sig_bytes - salt_bytes, salt, (size_t)salt_bytes);

        int ver_ok = 0, open_ok = 0, ctrl_rej = 0;
        for (int r = 0; r < N; r++) {
            char msg_buf[64];
            int mlen = snprintf(msg_buf, sizeof(msg_buf), "MAYO-11-%s-MBS-target-%02d", PARAM_name(p), r);
            if (mayo_verify(p, (const uint8_t *)msg_buf, (size_t)mlen, sig_mbs, cpk_mbs) == MAYO_OK) ver_ok++;
            uint8_t sm[SIG_BYTES_MAX + 64], mout[SIG_BYTES_MAX + 64];
            size_t mout_len = 0;
            memcpy(sm, sig_mbs, (size_t)sig_bytes);
            memcpy(sm + sig_bytes, msg_buf, (size_t)mlen);
            if (mayo_open(p, mout, &mout_len, sm, (size_t)(sig_bytes + mlen), cpk_mbs) == MAYO_OK
                && mout_len == (size_t)mlen && memcmp(mout, msg_buf, (size_t)mlen) == 0) open_ok++;
        }
        for (int r = 0; r < 16; r++) {
            char msg_buf[64];
            int mlen = snprintf(msg_buf, sizeof(msg_buf), "MAYO-11-%s-control-%02d", PARAM_name(p), r);
            if (mayo_verify(p, (const uint8_t *)msg_buf, (size_t)mlen, sig_mbs, cpk_mbs) != MAYO_OK) ctrl_rej++;
        }

        /* --- B. Honest key S-DEO (m/2 B), S-CEO (<= m/2 + 1 B), and key-bound controls --- */
        uint8_t cpk_h[CPK_BYTES_MAX], csk_h[CSK_BYTES_MAX], sig_h[SIG_BYTES_MAX];
        size_t sig_hlen = 0;
        const uint8_t M0[] = "MAYO-11-honest-message-0";
        const uint8_t M1[] = "MAYO-11-substituted-message-1";
        mayo_keypair(p, cpk_h, csk_h);
        mayo_sign_signature(p, sig_h, &sig_hlen, M0, sizeof(M0) - 1, csk_h);

        uint8_t s_h[K_MAX * N_MAX];
        nib_decode(sig_h, s_h, kn);
        const uint8_t *salt_h = sig_h + sig_bytes - salt_bytes;
        uint8_t th0[M_MAX], th1[M_MAX];
        uint8_t *lh0 = calloc((size_t)n * (size_t)m, 1);
        uint8_t *lh1 = calloc((size_t)n * (size_t)m, 1);
        derive_t_and_lambda_ex(p, M0, sizeof(M0) - 1, salt_h, NULL, th0, lh0, NULL);
        derive_t_and_lambda_ex(p, M1, sizeof(M1) - 1, salt_h, NULL, th1, lh1, NULL);

        uint8_t Lh0[M_MAX], Lh1[M_MAX], g_sdeo[M_MAX], Wh00[M_MAX], Wh11[M_MAX], d_sdeo[M_MAX];
        eval_L(p, Z, lh0, s_h, Lh0);
        eval_L(p, Z, lh1, s_h, Lh1);
        for (int a = 0; a < m; a++) g_sdeo[a] = th0[a] ^ Lh0[a] ^ th1[a] ^ Lh1[a];
        compute_W_diag(p, Z, s_h, 0, Wh00);
        compute_W_diag(p, Z, s_h, 1, Wh11);
        int w00_mul_rank = 0;
        kdiv_and_rank(p, g_sdeo, Wh00, d_sdeo, &w00_mul_rank);

        uint8_t cpk_sdeo[CPK_BYTES_MAX];
        memcpy(cpk_sdeo, cpk_h, (size_t)cpk_bytes);
        uint8_t d_sdeo_bytes[M_BYTES_MAX];
        nib_encode(d_sdeo, d_sdeo_bytes, m);
        for (int b = 0; b < m_bytes; b++) cpk_sdeo[16 + b] ^= d_sdeo_bytes[b];

        int sdeo_diff_total = 0, sdeo_diff_outside_p3_00 = 0;
        for (int b = 0; b < cpk_bytes; b++) {
            if (cpk_sdeo[b] != cpk_h[b]) {
                sdeo_diff_total++;
                if (b < 16 || b >= 16 + m_bytes) sdeo_diff_outside_p3_00++;
            }
        }
        uint8_t sm_sdeo[SIG_BYTES_MAX + 64], mout_sdeo[SIG_BYTES_MAX + 64];
        size_t mlen_sdeo = 0;
        memcpy(sm_sdeo, sig_h, (size_t)sig_bytes);
        memcpy(sm_sdeo + sig_bytes, M1, sizeof(M1) - 1);
        int sdeo_ver_m1 = (mayo_verify(p, M1, sizeof(M1) - 1, sig_h, cpk_sdeo) == MAYO_OK);
        int sdeo_open_m1 = (mayo_open(p, mout_sdeo, &mlen_sdeo, sm_sdeo, sig_bytes + sizeof(M1) - 1, cpk_sdeo) == MAYO_OK);
        int sdeo_orig_rej_m1 = (mayo_verify(p, M1, sizeof(M1) - 1, sig_h, cpk_h) != MAYO_OK);
        int sdeo_sub_rej_m0 = (mayo_verify(p, M0, sizeof(M0) - 1, sig_h, cpk_sdeo) != MAYO_OK);

        /* Verify P3[0,0]-only S-CEO impossibility when W_{0,0}(s) != 0: 16/16 nonzero P3[0,0]-only deltas rejected on M0 */
        int p3_00_only_rej = 0;
        for (int t = 0; t < 16; t++) {
            uint8_t cpk_try[CPK_BYTES_MAX];
            memcpy(cpk_try, cpk_h, (size_t)cpk_bytes);
            cpk_try[16 + (t % m_bytes)] ^= (uint8_t)(1u << (t & 3));
            if (mayo_verify(p, M0, sizeof(M0) - 1, sig_h, cpk_try) != MAYO_OK) p3_00_only_rej++;
        }

        /* 2-entry S-CEO: 1 byte in P3[1,1] + m/2 bytes in P3[0,0] -> <= m/2 + 1 modified bytes */
        uint8_t d_sceo00[M_MAX], d_sceo00_bytes[M_BYTES_MAX];
        kdiv_and_rank(p, Wh11, Wh00, d_sceo00, NULL);
        nib_encode(d_sceo00, d_sceo00_bytes, m);
        uint8_t cpk_sceo[CPK_BYTES_MAX];
        memcpy(cpk_sceo, cpk_h, (size_t)cpk_bytes);
        for (int b = 0; b < m_bytes; b++) cpk_sceo[16 + b] ^= d_sceo00_bytes[b];
        cpk_sceo[16 + o * m_bytes] ^= 0x01;
        int sceo_diff_total = 0;
        for (int b = 0; b < cpk_bytes; b++) if (cpk_sceo[b] != cpk_h[b]) sceo_diff_total++;
        uint8_t sm_sceo[SIG_BYTES_MAX + 64], mout_sceo[SIG_BYTES_MAX + 64];
        size_t mlen_sceo = 0;
        memcpy(sm_sceo, sig_h, (size_t)sig_bytes);
        memcpy(sm_sceo + sig_bytes, M0, sizeof(M0) - 1);
        int sceo_ver_m0 = (mayo_verify(p, M0, sizeof(M0) - 1, sig_h, cpk_sceo) == MAYO_OK);
        int sceo_open_m0 = (mayo_open(p, mout_sceo, &mlen_sceo, sm_sceo, sig_bytes + sizeof(M0) - 1, cpk_sceo) == MAYO_OK);

        /* Key-bound SHAKE256(M_digest || salt || cpk) control */
        uint8_t sig_kb[SIG_BYTES_MAX];
        size_t sig_kblen = 0;
        keybound_sign_signature(p, sig_kb, &sig_kblen, M0, sizeof(M0) - 1, csk_h, cpk_h);
        int kb_honest_ok = (keybound_verify(p, M0, sizeof(M0) - 1, sig_kb, cpk_h) == MAYO_OK);

        /* Attempt S-DEO and S-CEO on key-bound signature sig_kb */
        uint8_t s_kb[K_MAX * N_MAX];
        nib_decode(sig_kb, s_kb, kn);
        const uint8_t *salt_kb = sig_kb + sig_bytes - salt_bytes;
        uint8_t tkb0[M_MAX], tkb1[M_MAX], Lkb0[M_MAX], Lkb1[M_MAX], g_kb[M_MAX], Wkb00[M_MAX], Wkb11[M_MAX], d_kb[M_MAX];
        uint8_t *lkb0 = calloc((size_t)n * (size_t)m, 1);
        uint8_t *lkb1 = calloc((size_t)n * (size_t)m, 1);
        derive_t_and_lambda_ex(p, M0, sizeof(M0) - 1, salt_kb, cpk_h, tkb0, lkb0, NULL);
        derive_t_and_lambda_ex(p, M1, sizeof(M1) - 1, salt_kb, cpk_h, tkb1, lkb1, NULL);
        eval_L(p, Z, lkb0, s_kb, Lkb0);
        eval_L(p, Z, lkb1, s_kb, Lkb1);
        for (int a = 0; a < m; a++) g_kb[a] = tkb0[a] ^ Lkb0[a] ^ tkb1[a] ^ Lkb1[a];
        compute_W_diag(p, Z, s_kb, 0, Wkb00);
        compute_W_diag(p, Z, s_kb, 1, Wkb11);
        kdiv_and_rank(p, g_kb, Wkb00, d_kb, NULL);
        uint8_t cpk_kb_sdeo[CPK_BYTES_MAX], d_kb_bytes[M_BYTES_MAX];
        memcpy(cpk_kb_sdeo, cpk_h, (size_t)cpk_bytes);
        nib_encode(d_kb, d_kb_bytes, m);
        for (int b = 0; b < m_bytes; b++) cpk_kb_sdeo[16 + b] ^= d_kb_bytes[b];
        int kb_sdeo_rej = (keybound_verify(p, M1, sizeof(M1) - 1, sig_kb, cpk_kb_sdeo) != MAYO_OK);

        uint8_t d_kb_sceo[M_MAX], d_kb_sceo_bytes[M_BYTES_MAX], cpk_kb_sceo[CPK_BYTES_MAX];
        kdiv_and_rank(p, Wkb11, Wkb00, d_kb_sceo, NULL);
        nib_encode(d_kb_sceo, d_kb_sceo_bytes, m);
        memcpy(cpk_kb_sceo, cpk_h, (size_t)cpk_bytes);
        for (int b = 0; b < m_bytes; b++) cpk_kb_sceo[16 + b] ^= d_kb_sceo_bytes[b];
        cpk_kb_sceo[16 + o * m_bytes] ^= 0x01;
        int kb_sceo_rej = (keybound_verify(p, M0, sizeof(M0) - 1, sig_kb, cpk_kb_sceo) != MAYO_OK);

        /* Post-solve P3[0,0]-adjusted MBS attempt under key-bound verifier:
           solving against cpk_base and writing P3[0,0] changes cpk_mbs_kb != cpk_base,
           invalidating all N challenges! */
        uint8_t cpk_base_kb[CPK_BYTES_MAX] = {0};
        for (int i = 0; i < 16; i++) cpk_base_kb[i] = (uint8_t)(0xE0 + i);
        for (int r = 0; r < N; r++) {
            char msg_buf[64];
            int mlen = snprintf(msg_buf, sizeof(msg_buf), "MAYO-11-%s-MBS-target-%02d", PARAM_name(p), r);
            derive_t_and_lambda_ex(p, (const uint8_t *)msg_buf, (size_t)mlen, salt, cpk_base_kb,
                                   t_all + r * m, lam_all + (size_t)r * n * m, NULL);
        }
        memset(mat, 0, (size_t)eqs * (size_t)free_cols);
        for (int r = 1; r < N; r++) {
            uint8_t *rhs_blk = rhs + (r - 1) * m;
            for (int a = 0; a < m; a++) rhs_blk[a] = t_all[r * m + a] ^ t_all[a];
            for (int c = 0; c < n; c++) {
                uint8_t dlam_col[M_MAX];
                for (int a = 0; a < m; a++) dlam_col[a] = lam_all[((size_t)r * n + c) * m + a] ^ lam_all[(size_t)c * m + a];
                for (int i = 0; i < k; i++) {
                    uint8_t col_vec[M_MAX];
                    kmul_zpow(dlam_col, m, Z[i][0], ftail, col_vec);
                    int full_j = i * n + c;
                    if (full_j == pin_col) {
                        for (int a = 0; a < m; a++) rhs_blk[a] ^= col_vec[a];
                    } else {
                        int fc = (full_j < pin_col) ? full_j : (full_j - 1);
                        for (int a = 0; a < m; a++) mat[(size_t)((r - 1) * m + a) * free_cols + fc] = col_vec[a];
                    }
                }
            }
        }
        int cons_kb = 0;
        uint8_t s_kb_mbs[K_MAX * N_MAX];
        solve_gf16_packed(mat, rhs, eqs, free_cols, sol_free, &cons_kb, NULL);
        for (int j = 0; j < kn; j++) s_kb_mbs[j] = (j == pin_col) ? 1 : sol_free[(j < pin_col) ? j : (j - 1)];
        uint8_t cpk_mbs_kb[CPK_BYTES_MAX];
        memcpy(cpk_mbs_kb, cpk_base_kb, (size_t)cpk_bytes);
        eval_Pstar_from_cpk(p, Z, cpk_mbs_kb, s_kb_mbs, pstar0);
        eval_L(p, Z, lam_all, s_kb_mbs, L0);
        for (int a = 0; a < m; a++) target_P3[a] = t_all[a] ^ pstar0[a] ^ L0[a];
        compute_W_diag(p, Z, s_kb_mbs, 0, W00);
        kdiv_and_rank(p, target_P3, W00, delta00, NULL);
        nib_encode(delta00, cpk_mbs_kb + 16, m);
        uint8_t sig_mbs_kb[SIG_BYTES_MAX];
        nib_encode(s_kb_mbs, sig_mbs_kb, kn);
        memcpy(sig_mbs_kb + sig_bytes - salt_bytes, salt, (size_t)salt_bytes);
        int kb_mbs_accepted = 0;
        for (int r = 0; r < N; r++) {
            char msg_buf[64];
            int mlen = snprintf(msg_buf, sizeof(msg_buf), "MAYO-11-%s-MBS-target-%02d", PARAM_name(p), r);
            if (keybound_verify(p, (const uint8_t *)msg_buf, (size_t)mlen, sig_mbs_kb, cpk_mbs_kb) == MAYO_OK) {
                kb_mbs_accepted++;
            }
        }

        /* --- C. Honest-key 2m x ko full column rank & 0/32 consistency check --- */
        sk_t *esk_h = calloc(1, sizeof(sk_t));
        mayo_expand_sk(p, csk_h, esk_h);
        alignas(32) uint64_t lam0_limbs[N_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK];
        alignas(32) uint64_t lam1_limbs[N_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK];
        derive_t_and_lambda_ex(p, M0, sizeof(M0) - 1, salt_h, NULL, th0, NULL, lam0_limbs);
        derive_t_and_lambda_ex(p, M1, sizeof(M1) - 1, salt_h, NULL, th1, NULL, lam1_limbs);

        /* Sanity check: extract Vdec and x from honest sig_h (v_i = s_i[0..v-1] + O * x_i) and verify A_0 * x == y_0! */
        uint8_t Vdec_sig[K_MAX * V_MAX], x_sig[K_MAX * O_MAX];
        for (int i = 0; i < k; i++) {
            memcpy(x_sig + i * o, s_h + i * n + v, (size_t)o);
            for (int r = 0; r < v; r++) {
                uint8_t vr = s_h[i * n + r];
                for (int c = 0; c < o; c++) vr ^= GF_MUL[esk_h->O[r * o + c]][x_sig[i * o + c]];
                Vdec_sig[i * v + r] = vr;
            }
        }
        uint8_t *A2m = calloc((size_t)(2 * m) * (size_t)ko, 1);
        uint8_t y2m[2 * M_MAX];
        build_honest_signer_system(p, Z, esk_h, Vdec_sig, th0, lam0_limbs, A2m, y2m);
        int sanity_ax_eq_y = 1;
        for (int a = 0; a < m; a++) {
            uint8_t acc = 0;
            for (int c = 0; c < ko; c++) acc ^= GF_MUL[A2m[(size_t)a * ko + c]][x_sig[c]];
            if (acc != y2m[a]) sanity_ax_eq_y = 0;
        }

        int full_col_rank_cnt = 0, consistent_cnt = 0;
        uint8_t V_rand[K_MAX * V_MAX];
        uint8_t vseed[32] = {0};
        vseed[0] = (uint8_t)(0x70 + si);
        for (int tr = 0; tr < 32; tr++) {
            vseed[1] = (uint8_t)tr;
            shake256(V_rand, (size_t)(k * v), vseed, sizeof(vseed));
            for (int i = 0; i < k * v; i++) V_rand[i] &= 0xf;
            build_honest_signer_system(p, Z, esk_h, V_rand, th0, lam0_limbs, A2m, y2m);
            build_honest_signer_system(p, Z, esk_h, V_rand, th1, lam1_limbs, A2m + (size_t)m * ko, y2m + m);
            int cons2 = 0, aug_rk = 0;
            int col_rk = solve_gf16_packed(A2m, y2m, 2 * m, ko, NULL, &cons2, &aug_rk);
            if (col_rk == ko && aug_rk == ko + 1) full_col_rank_cnt++;
            if (cons2) consistent_cnt++;
        }

        printf("    \"%s\": {\n", PARAM_name(p));
        printf("      \"kn\": %d, \"m\": %d, \"ko\": %d, \"two_m\": %d,\n", kn, m, ko, 2 * m);
        printf("      \"mbs_targets\": %d, \"mbs_verify_ok\": %d, \"mbs_open_ok\": %d, \"mbs_ctrl_rejected\": %d, \"mbs_salt_try\": %d, \"mbs_sys_rank\": %d,\n",
               N, ver_ok, open_ok, ctrl_rej, salt_try, sys_rank);
        printf("      \"sdeo_verify_ok\": %d, \"sdeo_open_ok\": %d, \"sdeo_orig_rejected\": %d, \"sdeo_sub_m0_rejected\": %d, \"sdeo_modified_bytes\": %d, \"sdeo_max_budget_bytes\": %d, \"sdeo_outside_p3_00_bytes\": %d,\n",
               sdeo_ver_m1, sdeo_open_m1, sdeo_orig_rej_m1, sdeo_sub_rej_m0, sdeo_diff_total, m_bytes, sdeo_diff_outside_p3_00);
        printf("      \"sceo_w00_mul_rank\": %d, \"sceo_p3_00_only_rejected\": %d, \"sceo_verify_ok\": %d, \"sceo_open_ok\": %d, \"sceo_modified_bytes\": %d, \"sceo_max_budget_bytes\": %d,\n",
               w00_mul_rank, p3_00_only_rej, sceo_ver_m0, sceo_open_m0, sceo_diff_total, m_bytes + 1);
        printf("      \"keybound_honest_ok\": %d, \"keybound_sdeo_rejected\": %d, \"keybound_sceo_rejected\": %d, \"keybound_mbs_accepted\": %d,\n",
               kb_honest_ok, kb_sdeo_rej, kb_sceo_rej, kb_mbs_accepted);
        printf("      \"honest_2m_x_ko_sanity_ax_eq_y\": %d, \"honest_2m_x_ko_full_rank_trials\": %d, \"honest_2m_x_ko_consistent_trials\": %d\n",
               sanity_ax_eq_y, full_col_rank_cnt, consistent_cnt);
        printf("    }%s\n", (si < 3) ? "," : "");

        free(A2m); free(esk_h);
        free(lkb0); free(lkb1);
        free(lh0); free(lh1);
        free(t_all); free(lam_all); free(mat); free(rhs); free(sol_free);
    }
    printf("  }\n}\n");
    return 0;
}
"""

KEYBOUND_WRAPPER_C = r"""
/* Self-contained key-bound control signer & verifier implementing
   SHAKE256(M_digest || salt || cpk) on top of unmodified MAYO primitives. */
#include <mayo.h>
#include <randombytes.h>
#include <aes_ctr.h>
#include <arithmetic.h>
#include <simple_arithmetic.h>
#include <fips202.h>
#include <stdlib.h>
#include <string.h>
#include <stdalign.h>

#define MAYO_MIN_KB(x, y) (((x) < (y)) ? (x) : (y))
#define MAYO_LAMBDA_SEED_BYTES_KB 32

static void kb_decode(const unsigned char *m, unsigned char *mdec, int mdeclen) {
    int i;
    for (i = 0; i < mdeclen / 2; ++i) {
        *mdec++ = m[i] & 0xf;
        *mdec++ = m[i] >> 4;
    }
    if (mdeclen % 2 == 1) *mdec++ = m[i] & 0x0f;
}

static void kb_encode(const unsigned char *m, unsigned char *menc, int mlen) {
    int i;
    for (i = 0; i < mlen / 2; ++i, m += 2) menc[i] = (*m) | (*(m + 1) << 4);
    if (mlen % 2 == 1) menc[i] = (*m);
}

static void kb_unpack_m_vecs(const unsigned char *in, uint64_t *out, int vecs, int m) {
    const int m_vec_limbs = (m + 15) / 16;
    unsigned char *_out = (unsigned char *)out;
    uint64_t tmp[(M_MAX + 15) / 16] = {0};
    for (int i = vecs - 1; i >= 0; i--) {
        memcpy(tmp, in + i * m / 2, (size_t)(m / 2));
        memcpy(_out + (size_t)i * m_vec_limbs * sizeof(uint64_t), tmp, (size_t)m_vec_limbs * sizeof(uint64_t));
    }
}

static void kb_derive_lambda(const mayo_params_t *p, const unsigned char *seed, uint64_t *lambda) {
    const int param_n = PARAM_n(p), param_m = PARAM_m(p);
    const size_t nbytes = (size_t)param_n * (size_t)param_m / 2;
    unsigned char *ks = (unsigned char *)lambda;
    unsigned char in[16 * 64], out[16 * 64];
    const unsigned char *iv = seed + 16;
    uint32_t ctr = 0;
    for (size_t done = 0; done < nbytes; ) {
        size_t nb = (nbytes - done + 15) / 16;
        if (nb > 64) nb = 64;
        for (size_t b = 0; b < nb; b++, ctr++) {
            memcpy(in + 16 * b, iv, 16);
            in[16 * b + 12] ^= (unsigned char)(ctr >> 24);
            in[16 * b + 13] ^= (unsigned char)(ctr >> 16);
            in[16 * b + 14] ^= (unsigned char)(ctr >> 8);
            in[16 * b + 15] ^= (unsigned char)ctr;
        }
        AES_128_ECB(out, in, nb, seed);
        const size_t take = (nbytes - done < nb * 16) ? (nbytes - done) : nb * 16;
        memcpy(ks + done, out, take);
        done += take;
    }
    kb_unpack_m_vecs(ks, lambda, param_n, param_m);
    MAYO_ZERO_SLACK(lambda, (size_t)param_n * PARAM_m_vec_limbs(p));
}

static void kb_compute_rhs(const mayo_params_t *p, uint64_t *vPv, const unsigned char *t, unsigned char *y) {
    const size_t top_pos = ((PARAM_m(p) - 1) % 16) * 4;
    const size_t m_vec_limbs = PARAM_m_vec_limbs(p);
    if (PARAM_m(p) % 16 != 0) {
        uint64_t mask = (1ULL << ((PARAM_m(p) % 16) * 4)) - 1;
        for (int i = 0; i < PARAM_k(p) * PARAM_k(p); i++) vPv[i * m_vec_limbs + m_vec_limbs - 1] &= mask;
    }
    uint64_t temp[M_VEC_LIMBS_MAX] = {0};
    unsigned char *temp_bytes = (unsigned char *)temp;
    const unsigned char *whip_positions = PARAM_whip_pos(p);
    for (int l = PARAM_k(p) * (PARAM_k(p) + 1) / 2 - 1; l >= 0; l--) {
        const int row = whip_positions[2 * l], col = whip_positions[2 * l + 1];
        unsigned char top = (temp[m_vec_limbs - 1] >> top_pos) % 16;
        temp[m_vec_limbs - 1] <<= 4;
        for (int k = (int)m_vec_limbs - 2; k >= 0; k--) {
            temp[k + 1] ^= temp[k] >> 60;
            temp[k] <<= 4;
        }
        for (int jj = 0; jj < F_TAIL_LEN; jj++) {
            temp_bytes[MAYO_LIMB_BYTE(jj / 2)] ^= mul_f(top, PARAM_f_tail(p)[jj]) << (4 * (jj % 2));
        }
        for (size_t k = 0; k < m_vec_limbs; k++) {
            temp[k] ^= vPv[(row * PARAM_k(p) + col) * m_vec_limbs + k]
                    ^ ((row != col) * vPv[(col * PARAM_k(p) + row) * m_vec_limbs + k]);
        }
    }
    for (int i = 0; i < PARAM_m(p); i += 2) {
        y[i]     = t[i]     ^ (temp_bytes[MAYO_LIMB_BYTE(i / 2)] & 0xF);
        y[i + 1] = t[i + 1] ^ (temp_bytes[MAYO_LIMB_BYTE(i / 2)] >> 4);
    }
}

static void kb_transpose_16x16(uint64_t *M) {
    static const uint64_t even_nibbles = 0x0f0f0f0f0f0f0f0fULL;
    static const uint64_t even_bytes   = 0x00ff00ff00ff00ffULL;
    static const uint64_t even_2bytes  = 0x0000ffff0000ffffULL;
    static const uint64_t even_half    = 0x00000000ffffffffULL;
    for (size_t i = 0; i < 16; i += 2) { uint64_t t = ((M[i] >> 4) ^ M[i + 1]) & even_nibbles; M[i] ^= t << 4; M[i + 1] ^= t; }
    for (size_t i = 0; i < 16; i += 4) {
        uint64_t t0 = ((M[i] >> 8) ^ M[i + 2]) & even_bytes, t1 = ((M[i + 1] >> 8) ^ M[i + 3]) & even_bytes;
        M[i] ^= t0 << 8; M[i + 1] ^= t1 << 8; M[i + 2] ^= t0; M[i + 3] ^= t1;
    }
    for (size_t i = 0; i < 4; i++) {
        uint64_t t0 = ((M[i] >> 16) ^ M[i + 4]) & even_2bytes, t1 = ((M[i + 8] >> 16) ^ M[i + 12]) & even_2bytes;
        M[i] ^= t0 << 16; M[i + 8] ^= t1 << 16; M[i + 4] ^= t0; M[i + 12] ^= t1;
    }
    for (size_t i = 0; i < 8; i++) { uint64_t t = ((M[i] >> 32) ^ M[i + 8]) & even_half; M[i] ^= t << 32; M[i + 8] ^= t; }
}

static void kb_compute_A(const mayo_params_t *p, uint64_t *VtL, unsigned char *A_out) {
    const int m_vec_limbs = PARAM_m_vec_limbs(p);
    uint64_t A[(((O_MAX * K_MAX + 15) / 16) * 16) * ((M_MAX + 7) / 8)] = {0};
    size_t A_width = ((PARAM_o(p) * PARAM_k(p) + 15) / 16) * 16;
    if (PARAM_m(p) % 16 != 0) {
        uint64_t mask = (1ULL << ((PARAM_m(p) % 16) * 4)) - 1;
        for (int i = 0; i < PARAM_o(p) * PARAM_k(p); i++) VtL[i * m_vec_limbs + m_vec_limbs - 1] &= mask;
    }
    const unsigned char *whip_positions = PARAM_whip_pos(p);
    for (int l = 0; l < PARAM_k(p) * (PARAM_k(p) + 1) / 2; l++) {
        const int row = whip_positions[2 * l], col = whip_positions[2 * l + 1];
        m_compute_A_acc(A, A_width, l / 16, PARAM_o(p) * row, VtL + (size_t)col * m_vec_limbs * PARAM_o(p), PARAM_o(p), m_vec_limbs, 4 * (l % 16));
        if (row != col) {
            m_compute_A_acc(A, A_width, l / 16, PARAM_o(p) * col, VtL + (size_t)row * m_vec_limbs * PARAM_o(p), PARAM_o(p), m_vec_limbs, 4 * (l % 16));
        }
    }
    for (size_t c = 0; c < A_width * ((PARAM_m(p) + (PARAM_k(p) + 1) * PARAM_k(p) / 2 + 15) / 16); c += 16) kb_transpose_16x16(A + c);
    uint64_t ft_src[(K_MAX + 1) * K_MAX / 2], ft_dst[(K_MAX + 1) * K_MAX / 2 + F_TAIL_LEN];
    const int ftail_rows = (PARAM_k(p) + 1) * PARAM_k(p) / 2;
    unsigned char ftab[F_TAIL_LEN][16] = {{0}};
    for (int t = 0; t < F_TAIL_LEN; t++) for (int j = 0; j < 16; j++) ftab[t][j] = mul_f(PARAM_f_tail(p)[t], (unsigned char)j);
    for (size_t c = 0; c < A_width; c += 16) {
        for (int i = 0; i < ftail_rows; i++) { const int r = PARAM_m(p) + i; ft_src[i] = A[(r / 16) * A_width + c + (r % 16)]; }
        memset(ft_dst, 0, sizeof(ft_dst));
        for (int t = 0; t < F_TAIL_LEN; t++) m_gf16_mulc_xor(ft_dst + t, ft_src, ftail_rows, PARAM_f_tail(p)[t], ftab[t]);
        for (int i = 0; i < ftail_rows + F_TAIL_LEN - 1; i++) A[(i / 16) * A_width + c + (i % 16)] ^= ft_dst[i];
    }
    for (int row = 0; row < PARAM_m(p); row++) {
        const size_t base = (size_t)(row & ~15) * A_width / 16 + (size_t)(row & 15);
        for (int c = 0; c < PARAM_A_cols(p) - 1; c += 16) {
            kb_decode((unsigned char *)&A[base + c], A_out + PARAM_A_cols(p) * row + c, MAYO_MIN_KB(16, PARAM_A_cols(p) - 1 - c));
        }
    }
}

int keybound_sign_signature(const mayo_params_t *p, unsigned char *sig,
                            size_t *siglen, const unsigned char *m,
                            size_t mlen, const unsigned char *csk,
                            const unsigned char *cpk) {
    sk_t *sk = calloc(1, sizeof(sk_t));
    mayo_expand_sk(p, csk, sk);
    unsigned char tenc[M_BYTES_MAX + MAYO_LAMBDA_SEED_BYTES_KB], t[M_MAX];
    alignas(32) uint64_t lambda[N_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK];
    unsigned char y[M_MAX], salt[SALT_BYTES_MAX];
    unsigned char V[K_MAX * V_BYTES_MAX + R_BYTES_MAX], Vdec[V_MAX * K_MAX];
    unsigned char A[((M_MAX + 7) / 8 * 8) * (K_MAX * O_MAX + 1) + 32] = {0};
    unsigned char x[K_MAX * N_MAX], r[K_MAX * O_MAX + 1] = {0}, s[K_MAX * N_MAX];
    unsigned char tmp[DIGEST_BYTES_MAX + SALT_BYTES_MAX + SK_SEED_BYTES_MAX + 1];
    unsigned char hbuf[DIGEST_BYTES_MAX + SALT_BYTES_MAX + CPK_BYTES_MAX];

    const int pm = PARAM_m(p), pn = PARAM_n(p), po = PARAM_o(p), pk_k = PARAM_k(p), pv = PARAM_v(p);
    const int pmb = PARAM_m_bytes(p), pvb = PARAM_v_bytes(p), prb = PARAM_r_bytes(p);
    const int psb = PARAM_sig_bytes(p), pac = PARAM_A_cols(p), pdb = PARAM_digest_bytes(p);
    const int pskb = PARAM_sk_seed_bytes(p), psaltb = PARAM_salt_bytes(p), pcpkb = PARAM_cpk_bytes(p);

    shake256(tmp, (size_t)pdb, m, mlen);
    randombytes(tmp + pdb, (size_t)psaltb);
    memcpy(tmp + pdb + psaltb, sk->sk_seed, (size_t)pskb);
    shake256(salt, (size_t)psaltb, tmp, (size_t)(pdb + psaltb + pskb));

    memcpy(hbuf, tmp, (size_t)pdb);
    memcpy(hbuf + pdb, salt, (size_t)psaltb);
    memcpy(hbuf + pdb + psaltb, cpk, (size_t)pcpkb);
    shake256(tenc, (size_t)(pmb + MAYO_LAMBDA_SEED_BYTES_KB), hbuf, (size_t)(pdb + psaltb + pcpkb));
    kb_decode(tenc, t, pm);
    kb_derive_lambda(p, tenc + pmb, lambda);

    memcpy(tmp + pdb, salt, (size_t)psaltb);
    unsigned char *ctrbyte = tmp + pdb + psaltb + pskb;
    uint64_t *P1 = sk->p, *L = P1 + PARAM_P1_limbs(p);
    uint64_t Mtmp[K_MAX * O_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK] = {0};

    for (int ctr = 0; ctr <= 255; ctr++) {
        *ctrbyte = (unsigned char)ctr;
        shake256(V, (size_t)(pk_k * pvb + prb), tmp, (size_t)(pdb + psaltb + pskb + 1));
        for (int i = 0; i < pk_k; i++) kb_decode(V + i * pvb, Vdec + i * pv, pv);
        m_calculate_M_and_VPV(p, P1, L, sk->O, Vdec, lambda, 1, Mtmp, (uint64_t *)A);
        kb_compute_rhs(p, (uint64_t *)A, t, y);
        kb_compute_A(p, Mtmp, A);
        for (int i = 0; i < pm; i++) A[(1 + i) * (pk_k * po + 1) - 1] = 0;
        kb_decode(V + pk_k * pvb, r, pk_k * po);
        if (sample_solution(p, A, y, r, x, pk_k, po, pm, pac)) break;
        memset(Mtmp, 0, sizeof(Mtmp));
        memset(A, 0, sizeof(A));
    }
    m_compute_s(p, sk->O, Vdec, x, s);
    kb_encode(s, sig, pn * pk_k);
    memcpy(sig + psb - psaltb, salt, (size_t)psaltb);
    *siglen = (size_t)psb;
    free(sk);
    return MAYO_OK;
}

int keybound_verify(const mayo_params_t *p, const unsigned char *m,
                    size_t mlen, const unsigned char *sig,
                    const unsigned char *cpk) {
    alignas(64) uint64_t epk[P1_LIMBS_MAX + P2_LIMBS_MAX + P3_LIMBS_MAX + MAYO_MVEC_SLACK];
    mayo_expand_pk(p, cpk, epk);
    const uint64_t *P1 = epk;
    const uint64_t *P2 = P1 + PARAM_P1_limbs(p);
    const uint64_t *P3 = P2 + PARAM_P2_limbs(p);

    const int pm = PARAM_m(p), pn = PARAM_n(p), pk_k = PARAM_k(p);
    const int pmb = PARAM_m_bytes(p), psb = PARAM_sig_bytes(p);
    const int pdb = PARAM_digest_bytes(p), psaltb = PARAM_salt_bytes(p), pcpkb = PARAM_cpk_bytes(p);

    unsigned char hbuf[DIGEST_BYTES_MAX + SALT_BYTES_MAX + CPK_BYTES_MAX];
    unsigned char tenc[M_BYTES_MAX + MAYO_LAMBDA_SEED_BYTES_KB], t[M_MAX], y[2 * M_MAX] = {0}, s[K_MAX * N_MAX];
    alignas(32) uint64_t lambda[N_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK];

    shake256(hbuf, (size_t)pdb, m, mlen);
    memcpy(hbuf + pdb, sig + psb - psaltb, (size_t)psaltb);
    memcpy(hbuf + pdb + psaltb, cpk, (size_t)pcpkb);
    shake256(tenc, (size_t)(pmb + MAYO_LAMBDA_SEED_BYTES_KB), hbuf, (size_t)(pdb + psaltb + pcpkb));
    kb_decode(tenc, t, pm);
    kb_derive_lambda(p, tenc + pmb, lambda);
    kb_decode(sig, s, pk_k * pn);

    alignas(64) uint64_t SPS[K_MAX * K_MAX * M_VEC_LIMBS_MAX + MAYO_MVEC_SLACK];
    MAYO_ZERO_SLACK(SPS, pk_k * pk_k * PARAM_m_vec_limbs(p));
    MAYO_ACC_INIT(SPS);
    m_calculate_PS_SPS(p, P1, P2, P3, s, lambda, SPS);
    unsigned char zero[M_MAX] = {0};
    kb_compute_rhs(p, SPS, zero, y);

    return (memcmp(y, t, (size_t)pm) == 0) ? MAYO_OK : MAYO_ERR;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_spec_sources_and_tables(pdftotext_bin: str) -> dict:
    spec_sha = sha256_file(SPEC_PDF)
    pdf_text = subprocess.check_output([pdftotext_bin, str(SPEC_PDF), "-"], text=True)
    pages = pdf_text.split("\f")
    p3_5 = " ".join(" ".join(pages[2:5]).split()) if len(pages) >= 5 else ""
    p7_8 = " ".join(" ".join(pages[6:8]).split()) if len(pages) >= 8 else ""
    p11_12 = " ".join(" ".join(pages[10:12]).split()) if len(pages) >= 12 else ""
    p13 = " ".join(pages[12].split()) if len(pages) >= 13 else ""
    p15 = " ".join(pages[14].split()) if len(pages) >= 15 else ""
    p16 = " ".join(pages[15].split()) if len(pages) >= 16 else ""
    p27 = " ".join(pages[26].split()) if len(pages) >= 27 else ""

    spec_anchors = {
        "spec_sha256_match": spec_sha == PINNED_SPEC_SHA256,
        "ch1_linear_term_rationale": (
            "Adding linear terms." in p3_5 and "prevent claw-finding attacks" in p3_5
        ),
        "sec211_param_inequalities": (
            "n − o ≥ m" in p7_8
            and "k < n − o" in p7_8
            and "ko ≥ m" in p7_8
            and "k(k + 1)/2 ≤ m" in p7_8
            and "cpk bytes = pk seed bytes + P3 bytes" in p7_8
        ),
        "sec2147_alg3_encode_matrices_topleft": (
            "Algorithm 3 EncodeMatrices" in p11_12
            and "top-left entries of the matrices" in p11_12
        ),
        "alg4_compact_keygen": "Algorithm 4 MAYO.CompactKeyGen()" in p13,
        "alg7_sign_unhashed_cpk": (
            "Algorithm 7 MAYO.Sign(esk, M)" in p15
            and "hash ← SHAKE256(M digest ∥ salt, m/2 + 32)" in p15
        ),
        "alg8_verify_unhashed_cpk": (
            "Algorithm 8 MAYO.Verify(epk, M, sig)" in p16
            and "hash ← SHAKE256(M digest ∥ salt, m/2 + 32)" in p16
        ),
        "ch5_euf_cma_scope_no_buff_claim": (
            "prove the MAYO signature scheme to be EUF-CMA secure in the random oracle model"
            in p27
            and "BUFF" not in pdf_text
        ),
    }

    # Parse Table 2.1 (physical page 19) and all 34 rows of Table 2.2 (physical page 20)
    t21_layout = subprocess.check_output(
        [pdftotext_bin, "-layout", "-f", "19", "-l", "19", str(SPEC_PDF), "-"], text=True
    )
    t21_ok = all(tok in t21_layout for tok in ("1456 B", "2928 B", "2986 B", "5554 B"))

    t22_layout = subprocess.check_output(
        [pdftotext_bin, "-layout", "-f", "20", "-l", "20", str(SPEC_PDF), "-"], text=True
    )
    parsed_t22 = []
    for line in t22_layout.splitlines():
        m = re.search(
            r"\(\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+)\)\S*\s+"
            r"(\d+)\s+B\s+(\d+)\s+B\s+(\d+)\s+KB\s+(\d+)\s+KB",
            line,
        )
        if m:
            parsed_t22.append(tuple(map(int, m.groups())))

    all_34_ko_lt_2m = len(parsed_t22) == 34
    all_34_sec211_ok = len(parsed_t22) == 34
    max_ratio_num, max_ratio_den = 0, 1
    max_ratio_params = None
    min_gap = 10**9
    min_gap_params = None

    for (n, m, o, k, q, pk_b, _sig_b, _esk_kb, _epk_kb) in parsed_t22:
        ko = k * o
        p3_bytes = m * (o * (o + 1) // 2) // 2
        if not (
            q == 16
            and m % 2 == 0
            and n - o >= m
            and k < n - o
            and ko >= m
            and k * (k + 1) // 2 <= m
            and 16 + p3_bytes == pk_b
        ):
            all_34_sec211_ok = False
        if not (ko < 2 * m):
            all_34_ko_lt_2m = False
        if ko * max_ratio_den > max_ratio_num * m:
            max_ratio_num, max_ratio_den = ko, m
            max_ratio_params = [n, m, o, k]
        gap = 2 * m - ko
        if gap < min_gap:
            min_gap = gap
            min_gap_params = [n, m, o, k]

    table_checks = {
        "table_2_1_4_main_sets_parsed": t21_ok,
        "table_2_2_rows_parsed": len(parsed_t22),
        "all_34_satisfy_sec211_inequalities": all_34_sec211_ok,
        "all_34_satisfy_ko_lt_2m": all_34_ko_lt_2m,
        "max_ko_over_m": f"{max_ratio_num}/{max_ratio_den}",
        "max_ko_over_m_float": round(max_ratio_num / max_ratio_den, 6),
        "max_ko_over_m_set": max_ratio_params,
        "min_2m_minus_ko": min_gap,
        "min_2m_minus_ko_set": min_gap_params,
        "ok": (
            t21_ok
            and len(parsed_t22) == 34
            and all_34_sec211_ok
            and all_34_ko_lt_2m
            and (max_ratio_num, max_ratio_den) == (81, 76)
            and min_gap == 58
        ),
    }

    c_hashes_ok = {
        rel: all(
            (PKG / tree / rel).is_file() and sha256_file(PKG / tree / rel) == expected
            for tree in C_TREES
        )
        for rel, expected in PINNED_C_FILES.items()
    }
    sage_hashes_ok = {
        rel: (PKG / rel).is_file() and sha256_file(PKG / rel) == expected
        for rel, expected in PINNED_SAGE_FILES.items()
    }

    mayo_c_lines = (REF_TREE / "src/mayo.c").read_text().splitlines()
    mayo_sage_text = (PKG / "Additional_Implementations/sage/mayo.sage").read_text()
    pcheck_sage_text = (PKG / "Additional_Implementations/sage/parameter_check.sage").read_text()

    source_anchors = {
        "mayo_c_sign_unhashed_cpk_lines_487_488": (
            "shake256(tenc, param_m_bytes + MAYO_LAMBDA_SEED_BYTES, tmp," in mayo_c_lines[486]
            and "param_digest_bytes + param_salt_bytes);" in mayo_c_lines[487]
        ),
        "mayo_c_verify_unhashed_cpk_lines_779_780": (
            "shake256(tEnc, param_m_bytes + MAYO_LAMBDA_SEED_BYTES, tmp," in mayo_c_lines[778]
            and "param_digest_bytes + param_salt_bytes);" in mayo_c_lines[779]
        ),
        "mayo_sage_unhashed_cpk": (
            "shake_256(h_msg + salt).digest(int(self.m_bytes + self.lambda_seed_bytes))"
            in mayo_sage_text
        ),
        "parameter_check_sage_no_ko_upper_bound": (
            "assert k < n - o" in pcheck_sage_text
            and "assert k*o >= m" in pcheck_sage_text
            and "assert k*(k+1)//2 <= m" in pcheck_sage_text
            and "2*m" not in pcheck_sage_text
        ),
    }

    return {
        "spec_sha256": spec_sha,
        "spec_anchors": spec_anchors,
        "tables_2_1_and_2_2": table_checks,
        "pinned_c_files_all5": c_hashes_ok,
        "pinned_sage_files": sage_hashes_ok,
        "source_anchors": source_anchors,
        "all_ok": (
            all(spec_anchors.values())
            and table_checks["ok"]
            and all(c_hashes_ok.values())
            and all(sage_hashes_ok.values())
            and all(source_anchors.values())
        ),
    }


def run_c_witnesses(gcc_bin: str, work: Path) -> dict:
    incs = [
        f"-I{REF_TREE}/include",
        f"-I{REF_TREE}/src",
        f"-I{REF_TREE}/src/common",
        f"-I{REF_TREE}/src/generic",
    ]
    solver_c = work / "mayo11_solver.c"
    kb_c = work / "patched_keybound.c"
    solver_c.write_text(C_SOLVER_AND_VERIFIER)
    kb_c.write_text(KEYBOUND_WRAPPER_C)

    tus = [
        REF_TREE / "src/mayo.c",
        REF_TREE / "src/arithmetic.c",
        REF_TREE / "src/params.c",
        REF_TREE / "src/common/mem.c",
        REF_TREE / "src/common/fips202.c",
        REF_TREE / "src/common/aes_c.c",
        REF_TREE / "src/common/randombytes_ctrdrbg.c",
        kb_c,
        solver_c,
    ]

    def _compile_tu(src: Path) -> Path:
        obj = work / (src.stem + ".o")
        subprocess.run(
            [
                gcc_bin, "-O3", "-std=c99", "-DENABLE_PARAMS_DYNAMIC", "-DMAYO_BUILD_TYPE_REF",
                *incs, "-c", str(src), "-o", str(obj),
            ],
            check=True,
            capture_output=True,
        )
        return obj

    with ThreadPoolExecutor(max_workers=6) as pool:
        objs = list(pool.map(_compile_tu, tus))

    exe = work / "mayo11_witness"
    subprocess.run([gcc_bin, "-O3", *[str(o) for o in objs], "-o", str(exe)], check=True, capture_output=True)
    out = subprocess.check_output([str(exe)], text=True)
    data = json.loads(out)

    sets_ok = True
    for name, exp_n in EXPECTED_MBS_TARGETS.items():
        s = data["sets"].get(name, {})
        ok = (
            s.get("mbs_targets") == exp_n
            and s.get("mbs_verify_ok") == exp_n
            and s.get("mbs_open_ok") == exp_n
            and s.get("mbs_ctrl_rejected") == 16
            and s.get("sdeo_verify_ok") == 1
            and s.get("sdeo_open_ok") == 1
            and s.get("sdeo_orig_rejected") == 1
            and s.get("sdeo_sub_m0_rejected") == 1
            and 1 <= s.get("sdeo_modified_bytes", 0) <= s.get("sdeo_max_budget_bytes", -1)
            and s.get("sdeo_outside_p3_00_bytes") == 0
            and s.get("sceo_w00_mul_rank") == s.get("m")
            and s.get("sceo_p3_00_only_rejected") == 16
            and s.get("sceo_verify_ok") == 1
            and s.get("sceo_open_ok") == 1
            and 1 <= s.get("sceo_modified_bytes", 0) <= s.get("sceo_max_budget_bytes", -1)
            and s.get("keybound_honest_ok") == 1
            and s.get("keybound_sdeo_rejected") == 1
            and s.get("keybound_sceo_rejected") == 1
            and s.get("keybound_mbs_accepted") == 0
            and s.get("honest_2m_x_ko_sanity_ax_eq_y") == 1
            and s.get("honest_2m_x_ko_full_rank_trials") == 32
            and s.get("honest_2m_x_ko_consistent_trials") == 0
        )
        sets_ok = sets_ok and ok

    data["ok"] = sets_ok
    return data


def run_toy_mayo_ko_threshold() -> dict:
    """Deterministic toy MAYO threshold test over GF(16) with m = 6, k = 2, v = 7:
    Compare o = 5 (ko = 10 < 12 = 2m) vs o = 6 (ko = 12 == 2m, satisfying every
    normative Section 2.1.1 parameter rule) WITH cpk bound into SHAKE256!"""
    def gmul(a: int, b: int) -> int:
        r = 0
        for i in range(4):
            if (b >> i) & 1:
                r ^= a << i
        for i in (7, 6, 5, 4):
            if (r >> i) & 1:
                r ^= 0x13 << (i - 4)
        return r & 0xF

    mul = [[gmul(a, b) for b in range(16)] for a in range(16)]
    inv = [0] + [next(b for b in range(1, 16) if mul[a][b] == 1) for a in range(1, 16)]

    # f_6(z) = z^6 + (x^3 + 1)z^2 + z + 1 over GF(16) -> tail [1, 1, 9, 0, 0, 0]
    tail = [1, 1, 9, 0, 0, 0]
    m = 6

    def zmul1(vec: list[int]) -> list[int]:
        top = vec[-1]
        out = [0] + vec[:-1]
        if top:
            for j, tj in enumerate(tail):
                out[j] ^= mul[top][tj]
        return out

    def zmul_pow(vec: list[int], e: int) -> list[int]:
        cur = list(vec)
        for _ in range(e):
            cur = zmul1(cur)
        return cur

    def poly_mul(a: list[int], b: list[int]) -> list[int]:
        res = [0] * m
        cur = list(a)
        for bj in b:
            if bj:
                res = [r ^ mul[bj][c] for r, c in zip(res, cur)]
            cur = zmul1(cur)
        return res

    def poly_pow(a: list[int], exp: int) -> list[int]:
        res = [0] * m
        res[0] = 1
        base = list(a)
        while exp > 0:
            if exp & 1:
                res = poly_mul(res, base)
            base = poly_mul(base, base)
            exp >>= 1
        return res

    def mat_rank_solve(rows: list[list[int]], rhs: list[int], ncols: int) -> tuple[int, list[int] | None]:
        A = [list(r) + [b] for r, b in zip(rows, rhs)]
        piv = []
        r = 0
        for c in range(ncols):
            p = next((i for i in range(r, len(A)) if A[i][c]), None)
            if p is None:
                continue
            A[r], A[p] = A[p], A[r]
            iv = inv[A[r][c]]
            A[r] = [mul[iv][v] for v in A[r]]
            for i in range(len(A)):
                if i != r and A[i][c]:
                    f = A[i][c]
                    A[i] = [v ^ mul[f][w] for v, w in zip(A[i], A[r])]
            piv.append(c)
            r += 1
        if any(A[i][ncols] for i in range(r, len(A))):
            return r, None
        sol = [0] * ncols
        for i, c in enumerate(piv):
            sol[c] = A[i][ncols]
        return r, sol

    # Verify f_6(z) irreducibility over GF(16): z^(16^6) == z and gcd(z^(16^d) - z, f_6) == 1 for d in {1, 2, 3}
    z_el = [0, 1, 0, 0, 0, 0]
    f6_irred = poly_pow(z_el, 16**6) == z_el
    for d in (1, 2, 3):
        diff = poly_pow(z_el, 16**d)
        diff[1] ^= 1
        cols = []
        cur = list(diff)
        for _ in range(m):
            cols.append(cur)
            cur = zmul1(cur)
        rk, _ = mat_rank_solve([[cols[c][r] for c in range(m)] for r in range(m)], [0] * m, m)
        if rk != m:
            f6_irred = False

    # MDS schedule Z_2 = [[0, 2], [2, 1]] (all 1x1 minors z^0, z^1, z^2 != 0; det = z^1 + z^4 != 0 in K)
    Z2 = [[0, 2], [2, 1]]
    det_z2 = [0] * m
    det_z2[1] ^= 1
    det_z2[4] ^= 1
    z2_mds = any(det_z2)

    cases = {}
    for label, o, seed_val in (("below_2m_ko_10", 5, 101), ("at_2m_ko_12", 6, 102)):
        k, v = 2, 7
        n = v + o
        ko = k * o
        sec211_ok = (n - o >= m) and (k < n - o) and (ko >= m) and (k * (k + 1) // 2 <= m)

        rng = random.Random(seed_val)
        O = [[rng.randrange(16) for _ in range(o)] for _ in range(v)]
        P1 = [[[rng.randrange(16) if r <= c else 0 for c in range(v)] for r in range(v)] for _ in range(m)]
        P2 = [[[rng.randrange(16) for _ in range(o)] for _ in range(v)] for _ in range(m)]
        P3 = [[[0] * o for _ in range(o)] for _ in range(m)]
        for a in range(m):
            for r in range(o):
                for c in range(o):
                    val = 0
                    for p_idx in range(v):
                        if O[p_idx][r]:
                            t = P2[a][p_idx][c]
                            for q_idx in range(v):
                                if P1[a][p_idx][q_idx] and O[q_idx][c]:
                                    t ^= mul[P1[a][p_idx][q_idx]][O[q_idx][c]]
                            val ^= mul[O[p_idx][r]][t]
                    if r <= c:
                        P3[a][r][c] ^= val
                    else:
                        P3[a][c][r] ^= val

        # Serialize honest cpk and derive key-bound challenges SHAKE256(M || salt || cpk)!
        cpk_nibbles = [P3[a][r][c] for r in range(o) for c in range(r, o) for a in range(m)]
        cpk_bytes = bytes([seed_val]) + bytes(cpk_nibbles)
        salt = b"toy-mayo-salt-00"

        def keybound_challenge(msg: bytes) -> tuple[list[int], list[list[int]]]:
            stream = hashlib.shake_256(msg + salt + cpk_bytes).digest(m + m * n)
            t_vec = [b & 0xF for b in stream[:m]]
            lam_mat = [[stream[m + a * n + c] & 0xF for c in range(n)] for a in range(m)]
            return t_vec, lam_mat

        M0 = b"toy-honest-equiv-msg-0"
        M1 = b"toy-honest-equiv-msg-1"
        t0, Lam0 = keybound_challenge(M0)
        t1, Lam1 = keybound_challenge(M1)

        def verify_toy(s_blocks: list[list[int]], msg: bytes) -> bool:
            t_exp, Lam = keybound_challenge(msg)
            acc = [0] * m
            for i in range(k):
                lv = [0] * m
                for a in range(m):
                    val = 0
                    for c in range(n):
                        if Lam[a][c] and s_blocks[i][c]:
                            val ^= mul[Lam[a][c]][s_blocks[i][c]]
                    lv[a] = val
                acc = [p ^ q for p, q in zip(acc, zmul_pow(lv, Z2[i][0]))]
                for j in range(i, k):
                    u = [0] * m
                    for a in range(m):
                        def quad(sa: list[int], sb: list[int]) -> int:
                            tot = 0
                            for r in range(v):
                                if sa[r]:
                                    for c in range(r, v):
                                        if P1[a][r][c] and sb[c]:
                                            tot ^= mul[sa[r]][mul[P1[a][r][c]][sb[c]]]
                                    for c in range(o):
                                        if P2[a][r][c] and sb[v + c]:
                                            tot ^= mul[sa[r]][mul[P2[a][r][c]][sb[v + c]]]
                            for r in range(o):
                                if sa[v + r]:
                                    for c in range(r, o):
                                        if P3[a][r][c] and sb[v + c]:
                                            tot ^= mul[sa[v + r]][mul[P3[a][r][c]][sb[v + c]]]
                            return tot
                        val = quad(s_blocks[i], s_blocks[j]) ^ (quad(s_blocks[j], s_blocks[i]) if i != j else 0)
                        u[a] = val
                    acc = [p ^ q for p, q in zip(acc, zmul_pow(u, Z2[i][j]))]
            return acc == t_exp

        def build_sys(vin: list[list[int]], t_vec: list[int], Lam: list[list[int]]) -> tuple[list[list[int]], list[int]]:
            def eval_x(xvec: list[int]) -> list[int]:
                s_blocks = []
                for i in range(k):
                    xi = xvec[i * o : (i + 1) * o]
                    si_v = list(vin[i])
                    for r in range(v):
                        for c in range(o):
                            if O[r][c] and xi[c]:
                                si_v[r] ^= mul[O[r][c]][xi[c]]
                    s_blocks.append(si_v + xi)
                acc = [0] * m
                for i in range(k):
                    lv = [0] * m
                    for a in range(m):
                        val = 0
                        for c in range(n):
                            if Lam[a][c] and s_blocks[i][c]:
                                val ^= mul[Lam[a][c]][s_blocks[i][c]]
                        lv[a] = val
                    acc = [p ^ q for p, q in zip(acc, zmul_pow(lv, Z2[i][0]))]
                    for j in range(i, k):
                        u = [0] * m
                        for a in range(m):
                            def quad(sa: list[int], sb: list[int]) -> int:
                                tot = 0
                                for r in range(v):
                                    if sa[r]:
                                        for c in range(r, v):
                                            if P1[a][r][c] and sb[c]:
                                                tot ^= mul[sa[r]][mul[P1[a][r][c]][sb[c]]]
                                        for c in range(o):
                                            if P2[a][r][c] and sb[v + c]:
                                                tot ^= mul[sa[r]][mul[P2[a][r][c]][sb[v + c]]]
                                for r in range(o):
                                    if sa[v + r]:
                                        for c in range(r, o):
                                            if P3[a][r][c] and sb[v + c]:
                                                tot ^= mul[sa[v + r]][mul[P3[a][r][c]][sb[v + c]]]
                                return tot
                            val = quad(s_blocks[i], s_blocks[j]) ^ (quad(s_blocks[j], s_blocks[i]) if i != j else 0)
                            u[a] = val
                        acc = [p ^ q for p, q in zip(acc, zmul_pow(u, Z2[i][j]))]
                return acc

            y0 = eval_x([0] * ko)
            rhs = [ti ^ yi for ti, yi in zip(t_vec, y0)]
            cols = []
            for idx in range(ko):
                e = [0] * ko
                e[idx] = 1
                cols.append([a ^ b for a, b in zip(eval_x(e), y0)])
            return [[cols[c][r] for c in range(ko)] for r in range(m)], rhs

        succ = 0
        max_rk = 0
        verified_both = 0
        for _ in range(32):
            vin = [[rng.randrange(16) for _ in range(v)] for _ in range(k)]
            r0, y0 = build_sys(vin, t0, Lam0)
            r1, y1 = build_sys(vin, t1, Lam1)
            rk, sol = mat_rank_solve(r0 + r1, y0 + y1, ko)
            if rk > max_rk:
                max_rk = rk
            if sol is not None:
                succ += 1
                s_blocks = []
                for i in range(k):
                    xi = sol[i * o : (i + 1) * o]
                    si_v = list(vin[i])
                    for r in range(v):
                        for c in range(o):
                            if O[r][c] and xi[c]:
                                si_v[r] ^= mul[O[r][c]][xi[c]]
                    s_blocks.append(si_v + xi)
                if verify_toy(s_blocks, M0) and verify_toy(s_blocks, M1):
                    verified_both += 1

        cases[label] = {
            "params_n_m_o_k": [n, m, o, k],
            "ko": ko,
            "two_m": 2 * m,
            "satisfies_sec211_inequalities": sec211_ok,
            "cpk_bound_into_challenge": True,
            "trials": 32,
            "max_col_rank": max_rk,
            "consistent_trials": succ,
            "verified_both_messages_trials": verified_both,
        }

    below = cases["below_2m_ko_10"]
    at_2m = cases["at_2m_ko_12"]
    ok = (
        f6_irred
        and z2_mds
        and below["satisfies_sec211_inequalities"]
        and below["max_col_rank"] == 10
        and below["consistent_trials"] == 0
        and at_2m["satisfies_sec211_inequalities"]
        and at_2m["max_col_rank"] == 12
        and at_2m["consistent_trials"] >= 24
        and at_2m["verified_both_messages_trials"] == at_2m["consistent_trials"]
    )
    return {
        "f6_irreducible_verified": f6_irred,
        "z2_mds_verified": z2_mds,
        "cases": cases,
        "ok": ok,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce MAYO-11 MBS collisions, m/2-byte key substitution, and ko < 2m threshold")
    ap.add_argument("--json", action="store_true", help="Print JSON summary")
    ap.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    t0 = time.monotonic()
    gcc_bin = shutil.which("gcc")
    pdftotext_bin = shutil.which("pdftotext")
    if not gcc_bin or not pdftotext_bin:
        reason = "missing gcc" if not gcc_bin else "missing pdftotext"
        summary = {"candidate": CANDIDATE, "status": "SKIP", "reason": reason}
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(summary, indent=2) + "\n")
        print(f"SKIP {CANDIDATE}: {reason}")
        return 77

    with tempfile.TemporaryDirectory(prefix="mayo11_") as td:
        work = Path(td)
        pins = check_spec_sources_and_tables(pdftotext_bin)
        c_res = run_c_witnesses(gcc_bin, work)
        toy_res = run_toy_mayo_ko_threshold()

    all_ok = pins["all_ok"] and c_res["ok"] and toy_res["ok"]
    summary = {
        "candidate": CANDIDATE,
        "status": "PASS" if all_ok else "FAIL",
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "spec_sources_and_tables": pins,
        "live_c_witnesses": c_res,
        "toy_ko_threshold": toy_res,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        mbs_str = ", ".join(
            f"{k}:{c_res['sets'][k]['mbs_verify_ok']}/{c_res['sets'][k]['mbs_targets']}"
            for k in EXPECTED_MBS_TARGETS
        )
        sdeo_str = "/".join(str(c_res["sets"][k]["sdeo_modified_bytes"]) for k in EXPECTED_MBS_TARGETS)
        sceo_str = "/".join(str(c_res["sets"][k]["sceo_modified_bytes"]) for k in EXPECTED_MBS_TARGETS)
        t_below = toy_res["cases"]["below_2m_ko_10"]["consistent_trials"]
        t_at = toy_res["cases"]["at_2m_ko_12"]["verified_both_messages_trials"]
        print(
            f"{summary['status']} {CANDIDATE}: 5/5 C trees + Sage + spec + 34/34 Table 2.2 ko<2m "
            f"(max ko/m=81/76, min 2m-ko=58) pinned; full-kn MBS ({mbs_str}) + 16/16 controls rejected; "
            f"S-DEO ({sdeo_str} B in P3[0,0]) & S-CEO ({sceo_str} B) verified + key-bound controls rejected; "
            f"honest 2m x ko 0/32 consistent across MAYO_1..5 & toy m=6 ko=10 ({t_below}/32) vs ko=12 ({t_at}/32) "
            f"({summary['elapsed_seconds']}s)"
        )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
