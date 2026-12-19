#!/usr/bin/env python3
"""Reproduce SNOVA-15: 16-bit verifier accumulator overflow on odd-q Alternatives E and F.

For Table 6 odd-characteristic Alternatives E (v=40, o=5, n=45, q=19, l=5, r=6, m1=6)
and F (v=47, o=6, n=53, q=19, l=4, r=6, m1=9), an unreduced row dot product of n*l
products in [0, (q-1)^2] reaches 45*5*324 = 72,900 on E and 53*4*324 = 68,688 on F,
both exceeding UINT16_MAX = 65,535 (and 65,536 mod 19 = 7 != 0):

1. ``Additional_Implementations/generic/snova_opt_q_r.c:1439-1501,1557`` accumulates
   ``sum_t0``, ``sum_t1``, and ``hash_in_GF`` in ``uint16_t`` before reducing ``% 19``,
   and under ``USE_AVX2`` (``:1458, 1485``) applies C ``+=`` to ``__m256i`` (64-bit
   ``vpaddq``), carrying +1 into the adjacent 16-bit lane whenever a lane wraps 65,535.
2. ``Additional_Implementations/{AVX2,GFNI}/.../snova_rect_verify.h:159-163`` wraps its
   ``_Static_assert(n * l * (q-1)^2 < 65536u)`` inside ``#if (SNOVA_r == SNOVA_l)``,
   leaving rectangular Alternative F (``l=4, r=6``) unguarded in ``rct_verify_oddq.h``.

This script checks pinned SHA-256 digests and verifies TWO complementary triggers:

A. **Verdict split on valid high-weight ``expanded_PK`` tuples (Alternatives E and F):**
   Constructs valid ``(pkx, sig, digest)`` F_19 tuples by solving for ``P22`` over F_19
   and verifies that ``snova_ref.c`` accepts (0) while ``snova_opt_q_r.c`` rejects (-1)
   in both scalar and AVX2 modes (with ``vpaddq`` confirmed), ``Additional_Implementations/
   AVX2`` on Alternative F accepts (0) under ``ARCH=ref`` and rejects (-1) under
   ``ARCH=x86_avx2``, and a ``uint32_t``-widened control restores acceptance (0).
B. **Deterministic keyless overflow on honest ``pk_seed``-expanded keys (Alternatives E and F):**
   For an honest key generated from a 48-byte seed and expanded through unmodified
   ``pk_expand`` / ``snova_pk_expand`` (no modified ``expanded_PK``), solves
   ``P_{mi} x = (q-1, ..., q-1)^T`` over F_19 for signature column 0 and sets column 1
   to ``q-1 = 18``, deterministically driving stage-2 ``sum_t1`` to ``72,900`` (E) and
   ``68,688`` (F) (crossing ``65,535`` at the 203rd term, ``203 * 324 = 65,772``).
   Confirms: (i) all backends still reject (-1, verdict unchanged on the invalid crafted
   signature); (ii) ``snova_opt_q_r.c`` (scalar and AVX2) and ``Additional_Implementations/
   AVX2`` ``ARCH=x86_avx2`` compute wrapped internal ``hash_in_GF`` diverging from
   ``snova_ref.c`` / ``ARCH=ref`` on the crafted signature while matching identically on
   random signatures; (iii) the ``uint32_t``-widened control matches ``snova_ref.c``
   identically; and (iv) when host clang is present, UBSan ``implicit-integer-truncation``
   fires at ``snova_opt_q_r.c:1492`` (``65772 -> 236``) on the crafted signature only, and
   is silent on honest/random signatures and on the ``uint32_t``-widened control.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C11 compiler).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
ROUND3 = HERE / "submission/SNOVA_Round3"
GEN = ROUND3 / "Additional_Implementations/generic"
AVX2_BASE = ROUND3 / "Additional_Implementations/AVX2/SNOVA_I_K"
GFNI_BASE = ROUND3 / "Additional_Implementations/GFNI/SNOVA_I_K"

CANDIDATE = "SNOVA-15"
EVIDENCE = (
    "On Table 6 odd-characteristic Alternatives E (n=45, l=5, q=19, max sum 72,900) "
    "and F (n=53, l=4, q=19, max sum 68,688): (1) valid F_19 (pkx, sig, digest) tuples "
    "accepted (0) by snova_ref.c SNOVA_NAMESPACE(verify) are rejected (-1) by "
    "snova_opt_q_r.c in both scalar and AVX2 modes (where __m256i += compiles to "
    "64-bit vpaddq and carries +1 across 16-bit lanes), and Alternative F is likewise "
    "accepted by Additional_Implementations/AVX2 ARCH=ref snova_verify_digest_pkx (0) "
    "but rejected by ARCH=x86_avx2 (-1) because snova_rect_verify.h:159 guards its "
    "65,536 _Static_assert with #if (SNOVA_r == SNOVA_l); and (2) on unmodified honest "
    "pk_seed-expanded keys, a keyless crafted signature solving P_{mi} x = 18 for "
    "column 0 with column 1 = 18 deterministically drives stage-2 sum_t1 to 72,900 (E) "
    "and 68,688 (F), triggering UBSan implicit-integer-truncation (65772 -> 236 at "
    "snova_opt_q_r.c:1492) and diverging internal hash_in_GF from reference in both "
    "generic and Additional_Implementations/AVX2 while every backend still returns "
    "Reject (-1); a uint32_t-widened control restores both acceptance and exact hashes."
)

PINNED = {
    "generic/snova.h": "91b38ca19ec6f12d34fb87a1cf5e299c5e71d4c96199f47e8714472579e5274c",
    "generic/snova_ref.c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
    "generic/snova_opt_q_r.c": "c5992f77a79ba0474a5d3b553f369165c1660810a6b72a43652409bd4aa0bffc",
    "generic/sign.c": "d79c85f77529a7f9d3787ca909c931c76dce14ba09ccf75e6b956bb1b7be8ddc",
    "generic/symmetric.c": "4d970520416d66d291a1a4b12bc324ce6a1ba5b6810c9c149d4167b390fdf7cc",
    "generic/symmetric_ref.c": "88af5829f0bd9dfbff74b58abda0fa18abc5835c45be304bb26d2edab02e204e",
    "generic/aes.c": "42936e69655a11a6443c65e21e05f32a4861c9aa7c949a4674995f12c651ae64",
    "generic/rng.c": "919b953692022f10b87ba9e28fba14c31e2d75d3d3986b72516b13e5094aef04",
    "avx2/snova_rect.h": "c4aadde75c026b58973b83f5aae3059f4335b62705083ab44ac65d557f4a71d4",
    "avx2/snova_rect_verify.h": "d0dc7d0066da3f953b517cc48b682fc82f7cc6a1077c4bde970e102ef247b9d8",
    "avx2/rct_verify_oddq.h": "f3183f75cf518e72424325b2f5753eea0aeaa1f8cb007e390a677b374fc60b77",
    "avx2/rct_oddq_avx2.h": "f0603c9eb6a1952614b20f78d6a947f2eeac9e7c29818a12c0f652ee5ab8f297",
}

ODD_Q_BOUNDS = (
    ("A", 27, 4, 19, 4, 6, 5),
    ("B", 27, 5, 13, 4, 4, 5),
    ("C", 39, 5, 11, 4, 6, 7),
    ("D", 38, 5, 19, 4, 6, 7),
    ("E", 40, 5, 19, 5, 6, 6),
    ("F", 47, 6, 19, 4, 6, 9),
)

SOLVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "rng.h"
#include "symmetric.h"

extern uint8_t g_probe_hash_gf[GF16_HASH];

static int mod19_inv(int a) {
    a %= 19;
    if (a < 0) a += 19;
    for (int x = 1; x < 19; x++) {
        if ((a * x) % 19 == 1) return x;
    }
    return 0;
}

static void compress_sig_19(uint8_t *byte_array, const uint8_t *gf_array, size_t num) {
    size_t idx = 0, out_idx = 0;
    size_t num_bytes = BYTES_GF(num);
    memset(byte_array, 0, num_bytes);
    do {
        uint64_t val = 0, fact = 1;
        int i1 = 0;
        while (i1 < PACK_GF && idx < num) {
            val += fact * (gf_array[idx] % SNOVA_q);
            idx++;
            i1++;
            fact *= SNOVA_q;
        }
        int j1 = 0;
        while (j1 < PACK_BYTES && out_idx < num_bytes) {
            byte_array[out_idx++] = (uint8_t)(val & 0xff);
            val >>= 8;
            j1++;
        }
    } while (idx < num);
}

static void expand_gf_19(uint8_t *gf_array, const uint8_t *byte_array, size_t num) {
    size_t num_bytes = BYTES_GF(num);
    size_t idx = 0, out_idx = 0;
    do {
        uint64_t val = 0;
        int i1 = 0;
        while (i1 < PACK_BYTES && idx < num_bytes) {
            val ^= ((uint64_t)byte_array[idx]) << (8 * i1);
            idx++;
            i1++;
        }
        int j1 = 0;
        while (j1 < PACK_GF && out_idx < num) {
            gf_array[out_idx++] = (uint8_t)(val % SNOVA_q);
            val /= SNOVA_q;
            j1++;
        }
    } while (out_idx < num);
}

static void write_file_exact(const char *path, const void *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(buf, 1, len, f) != len) exit(3);
    fclose(f);
}

/* Solve NL x NL linear system P_{mi} * x = (q-1, ..., q-1)^T over F_19. */
static int solve_honest_stage2_col0(const expanded_PK *pkx, int *out_mi, uint8_t *col0_out) {
    const int NL = SNOVA_n * SNOVA_l;
    int *mat = (int *)calloc((size_t)NL * (size_t)(NL + 1), sizeof(int));
    if (!mat) return -1;
    for (int mi = 0; mi < SNOVA_m1; mi++) {
        for (int ni = 0; ni < SNOVA_n; ni++) {
            for (int i1 = 0; i1 < SNOVA_l; i1++) {
                int row = ni * SNOVA_l + i1;
                for (int nj = 0; nj < SNOVA_n; nj++) {
                    for (int k1 = 0; k1 < SNOVA_l; k1++) {
                        int col = nj * SNOVA_l + k1;
                        mat[row * (NL + 1) + col] =
                            pkx->P[((mi * SNOVA_n + ni) * SNOVA_n + nj) * SNOVA_l2 + i1 * SNOVA_l + k1];
                    }
                }
                mat[row * (NL + 1) + NL] = SNOVA_q - 1;
            }
        }
        int ok = 1;
        for (int c = 0; c < NL; c++) {
            int p = c;
            while (p < NL && mat[p * (NL + 1) + c] == 0) p++;
            if (p == NL) { ok = 0; break; }
            if (p != c) {
                for (int k = c; k <= NL; k++) {
                    int t = mat[c * (NL + 1) + k];
                    mat[c * (NL + 1) + k] = mat[p * (NL + 1) + k];
                    mat[p * (NL + 1) + k] = t;
                }
            }
            int inv = mod19_inv(mat[c * (NL + 1) + c]);
            for (int k = c; k <= NL; k++) mat[c * (NL + 1) + k] = (mat[c * (NL + 1) + k] * inv) % 19;
            for (int r = 0; r < NL; r++) {
                if (r != c && mat[r * (NL + 1) + c] != 0) {
                    int f = mat[r * (NL + 1) + c];
                    for (int k = c; k <= NL; k++) {
                        int v = (mat[r * (NL + 1) + k] - f * mat[c * (NL + 1) + k]) % 19;
                        if (v < 0) v += 19;
                        mat[r * (NL + 1) + k] = v;
                    }
                }
            }
        }
        if (ok) {
            for (int i = 0; i < NL; i++) col0_out[i] = (uint8_t)mat[i * (NL + 1) + NL];
            *out_mi = mi;
            free(mat);
            return 0;
        }
    }
    free(mat);
    return -1;
}

static uint32_t exact_stage2_target(const expanded_PK *pkx, int mi, const uint8_t *sig_gf) {
    uint32_t ex = 0;
    for (int ni = 0; ni < SNOVA_n; ni++) {
        for (int k1 = 0; k1 < SNOVA_l; k1++) {
            uint32_t t0 = 0;
            for (int nj = 0; nj < SNOVA_n; nj++) {
                for (int kk = 0; kk < SNOVA_l; kk++) {
                    t0 += (uint32_t)pkx->P[((mi * SNOVA_n + ni) * SNOVA_n + nj) * SNOVA_l2 + k1 * SNOVA_l + kk]
                        * (uint32_t)sig_gf[nj * SNOVA_lr + kk * SNOVA_r + 0];
                }
            }
            ex += (uint32_t)sig_gf[ni * SNOVA_lr + k1 * SNOVA_r + 1] * (t0 % SNOVA_q);
        }
    }
    return ex;
}

int main(int argc, char **argv) {
    if (argc < 9) return 2;
    const char *out_pk = argv[1];
    const char *out_pfull = argv[2];
    const char *out_sig = argv[3];
    const char *out_digest = argv[4];
    const char *out_honest_sm = argv[5];
    const char *out_crafted_sig = argv[6];
    const char *out_rand_sig = argv[7];
    const char *seed_hex = argv[8];

    uint8_t ent[48];
    for (int i = 0; i < 48; i++) {
        unsigned int v = 0;
        sscanf(seed_hex + 2 * i, "%02x", &v);
        ent[i] = (uint8_t)v;
    }
    randombytes_init(ent, NULL, 256);

    uint8_t pk_base[CRYPTO_PUBLICKEYBYTES], sk_base[CRYPTO_SECRETKEYBYTES];
    if (crypto_sign_keypair(pk_base, sk_base) != 0) return 4;
    const uint8_t msg[28] = "SNOVA-15 honest seed control";
    uint8_t honest_sm[CRYPTO_BYTES + sizeof(msg)];
    unsigned long long honest_smlen = 0;
    if (crypto_sign(honest_sm, &honest_smlen, msg, sizeof(msg), sk_base) != 0) return 5;

    /* Warm snova_init() before pk_expand (SNOVA-6). */
    uint8_t tmp_m[CRYPTO_BYTES + sizeof(msg)];
    unsigned long long tmp_mlen = 0;
    (void)crypto_sign_open(tmp_m, &tmp_mlen, honest_sm, honest_smlen, pk_base);
    if (crypto_sign_open(tmp_m, &tmp_mlen, honest_sm, honest_smlen, pk_base) != 0) return 6;

    expanded_PK pkx_honest;
    if (SNOVA_NAMESPACE(pk_expand)(&pkx_honest, pk_base) != 0) return 7;

    /* Part B (#291): build a keyless crafted signature for the UNMODIFIED honest pk_seed-expanded
     * key pkx_honest that drives stage-2 sum_t1[(mi, a1=0), i1=1][b1=0] to n*l*(q-1)^2. */
    uint8_t honest_sig_gf[NUMGF_SIGNATURE];
    expand_gf_19(honest_sig_gf, honest_sm, NUMGF_SIGNATURE);
    uint8_t roundtrip_sig[BYTES_SIGNATURE];
    memcpy(roundtrip_sig, honest_sm, BYTES_SIGNATURE);
    compress_sig_19(roundtrip_sig, honest_sig_gf, NUMGF_SIGNATURE);
    int pack_roundtrip_ok = (memcmp(roundtrip_sig, honest_sm, BYTES_SIGNATURE) == 0);

    uint8_t col0[SNOVA_n * SNOVA_l];
    int crafted_mi = -1;
    if (solve_honest_stage2_col0(&pkx_honest, &crafted_mi, col0) != 0) return 10;

    uint8_t crafted_gf[NUMGF_SIGNATURE];
    memcpy(crafted_gf, honest_sig_gf, sizeof(crafted_gf));
    for (int nj = 0; nj < SNOVA_n; nj++) {
        for (int k1 = 0; k1 < SNOVA_l; k1++) {
            crafted_gf[nj * SNOVA_lr + k1 * SNOVA_r + 0] = col0[nj * SNOVA_l + k1];
            crafted_gf[nj * SNOVA_lr + k1 * SNOVA_r + 1] = SNOVA_q - 1;
        }
    }
    uint8_t crafted_sig[BYTES_SIGNATURE];
    memcpy(crafted_sig, honest_sm, BYTES_SIGNATURE);
    compress_sig_19(crafted_sig, crafted_gf, NUMGF_SIGNATURE);

    uint8_t rand_gf[NUMGF_SIGNATURE], rand_bytes[NUMGF_SIGNATURE];
    shake256(rand_bytes, sizeof(rand_bytes), (const uint8_t *)"SNOVA-15 random sig control", 27);
    for (int i = 0; i < NUMGF_SIGNATURE; i++) rand_gf[i] = (uint8_t)(rand_bytes[i] % SNOVA_q);
    uint8_t rand_sig[BYTES_SIGNATURE];
    memcpy(rand_sig, honest_sm, BYTES_SIGNATURE);
    compress_sig_19(rand_sig, rand_gf, NUMGF_SIGNATURE);

    uint32_t honest_stage2_sum = exact_stage2_target(&pkx_honest, crafted_mi, honest_sig_gf);
    uint32_t rand_stage2_sum = exact_stage2_target(&pkx_honest, crafted_mi, rand_gf);
    uint32_t crafted_stage2_sum = exact_stage2_target(&pkx_honest, crafted_mi, crafted_gf);

    /* Part A (original SNOVA-15): high-weight valid (pkx, sig, digest) tuple solving P22 over F_19. */
    expanded_PK pkx = pkx_honest;
    uint8_t sig_gf[NUMGF_SIGNATURE];
    for (int idx = 0; idx < SNOVA_v * SNOVA_lr; idx++) sig_gf[idx] = 18;
    uint8_t oil_rng[SNOVA_o * SNOVA_lr];
    shake256(oil_rng, sizeof(oil_rng), ent, sizeof(ent));
    for (int idx = 0; idx < SNOVA_o * SNOVA_lr; idx++) {
        sig_gf[SNOVA_v * SNOVA_lr + idx] = (uint8_t)(15 + (oil_rng[idx] & 3));
    }

    uint8_t sig[BYTES_SIGNATURE];
    compress_sig_19(sig, sig_gf, NUMGF_SIGNATURE);
    for (int i = 0; i < BYTES_SALT; i++) sig[BYTES_SIGNATURE - BYTES_SALT + i] = (uint8_t)(0x40 + i);

    uint8_t digest[BYTES_DIGEST];
    shake256(digest, BYTES_DIGEST, (const uint8_t *)"SNOVA-15 high-weight witness", 28);

    uint8_t signed_bytes[BYTES_HASH];
    uint8_t target_gf[GF16_HASH];
    shake_t st;
    shake256_init(&st);
    shake_absorb(&st, pkx.pk_hash, BYTES_PK_HASH);
    shake_absorb(&st, digest, BYTES_DIGEST);
    shake_absorb(&st, sig + BYTES_SIGNATURE - BYTES_SALT, BYTES_SALT);
    shake_finalize(&st);
    shake_squeeze(signed_bytes, BYTES_HASH, &st);
    expand_gf_19(target_gf, signed_bytes, GF16_HASH);

    const size_t total_p = (size_t)SNOVA_m1 * SNOVA_n * SNOVA_n * SNOVA_l2;
    uint8_t *P_full = (uint8_t *)calloc(total_p, 1);
    size_t *p22_pos = (size_t *)calloc((size_t)SNOVA_m1 * SNOVA_o * SNOVA_o * SNOVA_l2, sizeof(size_t));
    size_t num_p22 = 0;
    for (int mi = 0; mi < SNOVA_m1; mi++) {
        for (int ni = 0; ni < SNOVA_n; ni++) {
            for (int nj = 0; nj < SNOVA_n; nj++) {
                size_t base = (((size_t)mi * SNOVA_n + ni) * SNOVA_n + nj) * SNOVA_l2;
                if (ni < SNOVA_v || nj < SNOVA_v) {
                    for (int k = 0; k < SNOVA_l2; k++) P_full[base + k] = 18;
                } else {
                    for (int k = 0; k < SNOVA_l2; k++) {
                        P_full[base + k] = 0;
                        p22_pos[num_p22++] = base + k;
                    }
                }
            }
        }
    }

    uint32_t max_row0_sum = 0;
    for (int b1 = 0; b1 < SNOVA_r; b1++) {
        uint32_t s = 0;
        for (int nj = 0; nj < SNOVA_n; nj++) {
            for (int k1 = 0; k1 < SNOVA_l; k1++) {
                uint32_t pval = P_full[nj * SNOVA_l2 + k1];
                uint32_t wval = sig_gf[nj * SNOVA_lr + k1 * SNOVA_r + b1];
                s += pval * wval;
            }
        }
        if (s > max_row0_sum) max_row0_sum = s;
    }

    for (size_t i = 0; i < total_p; i++) pkx.P[i] = P_full[i];
    (void)SNOVA_NAMESPACE(verify)(&pkx, sig, digest, BYTES_DIGEST);
    uint8_t base_gf[GF16_HASH];
    memcpy(base_gf, g_probe_hash_gf, GF16_HASH);

    enum { NCOLS = 260 };
    size_t chosen[NCOLS];
    int mat[GF16_HASH][NCOLS + 1];
    memset(mat, 0, sizeof(mat));
    for (int r = 0; r < GF16_HASH; r++) {
        mat[r][NCOLS] = (target_gf[r] - base_gf[r] + 19) % 19;
    }
    for (int col = 0; col < NCOLS; col++) {
        size_t pos = p22_pos[((size_t)col * 17 + 3) % num_p22];
        chosen[col] = pos;
        pkx.P[pos] = 1;
        (void)SNOVA_NAMESPACE(verify)(&pkx, sig, digest, BYTES_DIGEST);
        pkx.P[pos] = 0;
        for (int r = 0; r < GF16_HASH; r++) {
            mat[r][col] = (g_probe_hash_gf[r] - base_gf[r] + 19) % 19;
        }
    }

    int piv_col[GF16_HASH];
    int rank = 0;
    for (int col = 0; col < NCOLS && rank < GF16_HASH; col++) {
        int piv = -1;
        for (int r = rank; r < GF16_HASH; r++) {
            if (mat[r][col] != 0) { piv = r; break; }
        }
        if (piv < 0) continue;
        if (piv != rank) {
            for (int j = col; j <= NCOLS; j++) {
                int tmp = mat[rank][j];
                mat[rank][j] = mat[piv][j];
                mat[piv][j] = tmp;
            }
        }
        int inv = mod19_inv(mat[rank][col]);
        for (int j = col; j <= NCOLS; j++) mat[rank][j] = (mat[rank][j] * inv) % 19;
        for (int r = 0; r < GF16_HASH; r++) {
            if (r != rank && mat[r][col] != 0) {
                int f = mat[r][col];
                for (int j = col; j <= NCOLS; j++) {
                    mat[r][j] = (mat[r][j] - f * mat[rank][j]) % 19;
                    if (mat[r][j] < 0) mat[r][j] += 19;
                }
            }
        }
        piv_col[rank++] = col;
    }
    if (rank != GF16_HASH) {
        fprintf(stderr, "rank %d != %d\n", rank, GF16_HASH);
        return 8;
    }

    for (int r = 0; r < GF16_HASH; r++) {
        P_full[chosen[piv_col[r]]] = (uint8_t)mat[r][NCOLS];
    }
    for (size_t i = 0; i < total_p; i++) pkx.P[i] = P_full[i];
    int check_rc = SNOVA_NAMESPACE(verify)(&pkx, sig, digest, BYTES_DIGEST);

    write_file_exact(out_pk, pk_base, CRYPTO_PUBLICKEYBYTES);
    write_file_exact(out_pfull, P_full, total_p);
    write_file_exact(out_sig, sig, BYTES_SIGNATURE);
    write_file_exact(out_digest, digest, BYTES_DIGEST);
    write_file_exact(out_honest_sm, honest_sm, (size_t)honest_smlen);
    write_file_exact(out_crafted_sig, crafted_sig, BYTES_SIGNATURE);
    write_file_exact(out_rand_sig, rand_sig, BYTES_SIGNATURE);

    printf("rank=%d\n", rank);
    printf("equations=%d\n", GF16_HASH);
    printf("max_row0_sum=%u\n", max_row0_sum);
    printf("solver_ref_verify_rc=%d\n", check_rc);
    printf("pack_roundtrip_ok=%d\n", pack_roundtrip_ok);
    printf("crafted_mi=%d\n", crafted_mi);
    printf("honest_stage2_sum=%u\n", honest_stage2_sum);
    printf("rand_stage2_sum=%u\n", rand_stage2_sum);
    printf("crafted_stage2_sum=%u\n", crafted_stage2_sum);
    printf("crafted_exact_mod_q=%u\n", crafted_stage2_sum % SNOVA_q);
    printf("crafted_wrapped_mod_q=%u\n", (crafted_stage2_sum & 0xffffu) % SNOVA_q);
    free(P_full);
    free(p22_pos);
    return check_rc == 0 ? 0 : 9;
}
"""

GENERIC_CHECK_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

#ifdef EXPORT_HASH_PROBE
extern uint32_t g_opt_hash_gf[GF16_HASH];
#endif
#ifdef EXPORT_REF_HASH_PROBE
extern uint8_t g_probe_hash_gf[GF16_HASH];
#endif

static void read_exact(const char *path, void *buf, size_t len) {
    FILE *f = fopen(path, "rb");
    if (!f || fread(buf, 1, len, f) != len) exit(3);
    fclose(f);
}

static void print_probe_hash(const char *label) {
#ifdef EXPORT_HASH_PROBE
    printf("%s=", label);
    for (int i = 0; i < GF16_HASH; i++) printf("%02x", (unsigned)(g_opt_hash_gf[i] & 0xffu));
    printf("\n");
#elif defined(EXPORT_REF_HASH_PROBE)
    printf("%s=", label);
    for (int i = 0; i < GF16_HASH; i++) printf("%02x", (unsigned)g_probe_hash_gf[i]);
    printf("\n");
#else
    (void)label;
#endif
}

int main(int argc, char **argv) {
    if (argc < 8) return 2;
    const size_t total_p = (size_t)SNOVA_m1 * SNOVA_n * SNOVA_n * SNOVA_l2;
    uint8_t pk_base[CRYPTO_PUBLICKEYBYTES];
    uint8_t *P_full = (uint8_t *)malloc(total_p);
    uint8_t sig[BYTES_SIGNATURE];
    uint8_t digest[BYTES_DIGEST];
    uint8_t honest_sm[CRYPTO_BYTES + 28];
    uint8_t crafted_sig[BYTES_SIGNATURE];
    uint8_t rand_sig[BYTES_SIGNATURE];

    read_exact(argv[1], pk_base, sizeof(pk_base));
    read_exact(argv[2], P_full, total_p);
    read_exact(argv[3], sig, sizeof(sig));
    read_exact(argv[4], digest, sizeof(digest));
    read_exact(argv[5], honest_sm, sizeof(honest_sm));
    read_exact(argv[6], crafted_sig, sizeof(crafted_sig));
    read_exact(argv[7], rand_sig, sizeof(rand_sig));

    const char *ubsan_mode = argc > 8 ? argv[8] : "all";

    /* Warm snova_init() first (SNOVA-6). */
    uint8_t out_m[CRYPTO_BYTES + 28];
    unsigned long long out_mlen = 0;
    (void)crypto_sign_open(out_m, &out_mlen, honest_sm, sizeof(honest_sm), pk_base);

    if (strcmp(ubsan_mode, "all") != 0) {
        expanded_PK pkx_h;
        if (SNOVA_NAMESPACE(pk_expand)(&pkx_h, pk_base) != 0) return 4;
        if (strcmp(ubsan_mode, "h") == 0) {
            int rc = crypto_sign_open(out_m, &out_mlen, honest_sm, sizeof(honest_sm), pk_base);
            printf("rc=%d\n", rc);
        } else if (strcmp(ubsan_mode, "r") == 0) {
            int rc = SNOVA_NAMESPACE(verify)(&pkx_h, rand_sig, digest, BYTES_DIGEST);
            printf("rc=%d\n", rc);
        } else if (strcmp(ubsan_mode, "c") == 0) {
            int rc = SNOVA_NAMESPACE(verify)(&pkx_h, crafted_sig, digest, BYTES_DIGEST);
            printf("rc=%d\n", rc);
        }
        free(P_full);
        return 0;
    }

    int honest_rc = crypto_sign_open(out_m, &out_mlen, honest_sm, sizeof(honest_sm), pk_base);

    /* Unmodified honest pk_seed-expanded key checks (#291). */
    expanded_PK pkx_honest;
    if (SNOVA_NAMESPACE(pk_expand)(&pkx_honest, pk_base) != 0) return 4;
    int honest_key_rand_sig_rc = SNOVA_NAMESPACE(verify)(&pkx_honest, rand_sig, digest, BYTES_DIGEST);
    print_probe_hash("rand_sig_hash_gf");
    int honest_key_crafted_sig_rc = SNOVA_NAMESPACE(verify)(&pkx_honest, crafted_sig, digest, BYTES_DIGEST);
    print_probe_hash("crafted_sig_hash_gf");

    /* High-weight modified expanded_PK checks (original SNOVA-15). */
    expanded_PK pkx = pkx_honest;
    for (size_t i = 0; i < total_p; i++) pkx.P[i] = P_full[i];
    int high_weight_rc = SNOVA_NAMESPACE(verify)(&pkx, sig, digest, BYTES_DIGEST);
    print_probe_hash("opt_hash_gf");

    uint8_t bad_digest[BYTES_DIGEST];
    memcpy(bad_digest, digest, sizeof(digest));
    bad_digest[0] ^= 0x01;
    int bad_digest_rc = SNOVA_NAMESPACE(verify)(&pkx, sig, bad_digest, BYTES_DIGEST);

    printf("honest_open_rc=%d\n", honest_rc);
    printf("high_weight_verify_rc=%d\n", high_weight_rc);
    printf("bad_digest_verify_rc=%d\n", bad_digest_rc);
    printf("honest_key_rand_sig_rc=%d\n", honest_key_rand_sig_rc);
    printf("honest_key_crafted_sig_rc=%d\n", honest_key_crafted_sig_rc);
    free(P_full);
    return 0;
}
"""

AVX2_TREE_CHECK_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

#ifdef EXPORT_RCT_HASH_PROBE
extern uint8_t g_rct_hash_gf[SNOVA_O * SNOVA_L * SNOVA_R];
#endif

static void read_exact(const char *path, void *buf, size_t len) {
    FILE *f = fopen(path, "rb");
    if (!f || fread(buf, 1, len, f) != len) exit(3);
    fclose(f);
}

static void print_rct_hash(const char *label) {
#ifdef EXPORT_RCT_HASH_PROBE
    printf("%s=", label);
    for (int i = 0; i < SNOVA_O * SNOVA_L * SNOVA_R; i++) printf("%02x", (unsigned)g_rct_hash_gf[i]);
    printf("\n");
#else
    (void)label;
#endif
}

static int avx_mod19_inv(int a) {
    a %= 19;
    if (a < 0) a += 19;
    for (int x = 1; x < 19; x++) if ((a * x) % 19 == 1) return x;
    return 0;
}

static void avx_pack_19(uint8_t *byte_array, const uint8_t *gf_array, size_t num) {
    size_t idx = 0, out_idx = 0;
    size_t num_bytes = (num + 1) / 2; /* overridden below using SNOVA_Q=19 packing */
    (void)num_bytes;
    /* Alternative F: q=19, PACK_GF=15, PACK_BYTES=8, BYTES_GF(1272)=679. */
    size_t nb = ((num + 14) / 15) * 8;
    if (nb > CRYPTO_BYTES - 16) nb = CRYPTO_BYTES - 16;
    memset(byte_array, 0, nb);
    while (idx < num) {
        uint64_t val = 0, fact = 1;
        for (int i1 = 0; i1 < 15 && idx < num; i1++, idx++) {
            val += fact * (gf_array[idx] % 19);
            fact *= 19;
        }
        for (int j1 = 0; j1 < 8 && out_idx < nb; j1++) {
            byte_array[out_idx++] = (uint8_t)(val & 0xff);
            val >>= 8;
        }
    }
}

static int avx_craft_sig_for_pkx(const uint8_t *P, uint8_t *crafted_sig_out) {
    enum { NL = SNOVA_N * SNOVA_L };
    static int mat[NL][NL + 1];
    int found_mi = -1;
    for (int mi = 0; mi < SNOVA_M1; mi++) {
        for (int ni = 0; ni < SNOVA_N; ni++) {
            for (int i1 = 0; i1 < SNOVA_L; i1++) {
                int row = ni * SNOVA_L + i1;
                for (int nj = 0; nj < SNOVA_N; nj++) {
                    for (int k1 = 0; k1 < SNOVA_L; k1++) {
                        int col = nj * SNOVA_L + k1;
                        mat[row][col] = P[((mi * SNOVA_N + ni) * SNOVA_N + nj) * SNOVA_L2 + i1 * SNOVA_L + k1];
                    }
                }
                mat[row][NL] = 18;
            }
        }
        int ok = 1;
        for (int c = 0; c < NL; c++) {
            int p = c;
            while (p < NL && mat[p][c] == 0) p++;
            if (p == NL) { ok = 0; break; }
            if (p != c) {
                for (int k = c; k <= NL; k++) { int t = mat[c][k]; mat[c][k] = mat[p][k]; mat[p][k] = t; }
            }
            int inv = avx_mod19_inv(mat[c][c]);
            for (int k = c; k <= NL; k++) mat[c][k] = (mat[c][k] * inv) % 19;
            for (int r = 0; r < NL; r++) {
                if (r != c && mat[r][c] != 0) {
                    int f = mat[r][c];
                    for (int k = c; k <= NL; k++) {
                        int v = (mat[r][k] - f * mat[c][k]) % 19;
                        if (v < 0) v += 19;
                        mat[r][k] = v;
                    }
                }
            }
        }
        if (ok) { found_mi = mi; break; }
    }
    if (found_mi < 0) return -1;
    uint8_t gf[SNOVA_N * SNOVA_L * SNOVA_R];
    memset(gf, 0, sizeof(gf));
    for (int nj = 0; nj < SNOVA_N; nj++) {
        for (int k1 = 0; k1 < SNOVA_L; k1++) {
            gf[nj * SNOVA_L * SNOVA_R + k1 * SNOVA_R + 0] = (uint8_t)mat[nj * SNOVA_L + k1][NL];
            gf[nj * SNOVA_L * SNOVA_R + k1 * SNOVA_R + 1] = 18;
        }
    }
    avx_pack_19(crafted_sig_out, gf, sizeof(gf));
    for (int i = 0; i < 16; i++) crafted_sig_out[CRYPTO_BYTES - 16 + i] = (uint8_t)(0x21 + i);
    return found_mi;
}

int main(int argc, char **argv) {
    if (argc < 7) return 2;
    const size_t total_p = (size_t)SNOVA_M1 * SNOVA_N * SNOVA_N * SNOVA_L2;
    uint8_t pk_base[CRYPTO_PUBLICKEYBYTES];
    uint8_t *P_full = (uint8_t *)malloc(total_p);
    uint8_t sig[CRYPTO_BYTES];
    uint8_t digest[64];
    uint8_t crafted_sig[CRYPTO_BYTES];
    uint8_t rand_sig[CRYPTO_BYTES];

    read_exact(argv[1], pk_base, sizeof(pk_base));
    read_exact(argv[2], P_full, total_p);
    read_exact(argv[3], sig, sizeof(sig));
    read_exact(argv[4], digest, sizeof(digest));
    read_exact(argv[5], crafted_sig, sizeof(crafted_sig));
    read_exact(argv[6], rand_sig, sizeof(rand_sig));

    /* Honest sign + open control inside the same AVX2/ref tree configuration. */
    uint8_t pk_h[CRYPTO_PUBLICKEYBYTES], sk_h[CRYPTO_SECRETKEYBYTES];
    const uint8_t hmsg[28] = "SNOVA-15 honest seed control";
    uint8_t hsm[CRYPTO_BYTES + sizeof(hmsg)], out_m[CRYPTO_BYTES + sizeof(hmsg)];
    unsigned long long hsmlen = 0, out_mlen = 0;
    if (crypto_sign_keypair(pk_h, sk_h) != 0) return 4;
    if (crypto_sign(hsm, &hsmlen, hmsg, sizeof(hmsg), sk_h) != 0) return 5;
    int honest_rc = crypto_sign_open(out_m, &out_mlen, hsm, hsmlen, pk_h);

    size_t pkx_sz = (snova_pkx_bytes() + 63u) & ~(size_t)63u;
    uint8_t *pkx_buf = (uint8_t *)aligned_alloc(64, pkx_sz);
    if (!pkx_buf || snova_pk_expand(pkx_buf, pk_base) != 0) return 4;

    /* Solve P_{mi} x = 18 directly on this tree's unmodified SHAKE-expanded pkx_buf (#291). */
    uint8_t avx_crafted_sig[CRYPTO_BYTES];
    if (avx_craft_sig_for_pkx(pkx_buf, avx_crafted_sig) < 0) return 6;

    /* Unmodified honest pk_seed-expanded key checks (#291). */
    int honest_key_rand_sig_rc = snova_verify_digest_pkx(digest, 64, rand_sig, pkx_buf);
    print_rct_hash("rand_sig_hash_gf");
    int honest_key_crafted_sig_rc = snova_verify_digest_pkx(digest, 64, avx_crafted_sig, pkx_buf);
    print_rct_hash("crafted_sig_hash_gf");

    /* High-weight modified expanded_PK checks (original SNOVA-15). */
    memcpy(pkx_buf, P_full, total_p);
    int high_weight_rc = snova_verify_digest_pkx(digest, 64, sig, pkx_buf);
    uint8_t bad_digest[64];
    memcpy(bad_digest, digest, 64);
    bad_digest[0] ^= 0x01;
    int bad_digest_rc = snova_verify_digest_pkx(bad_digest, 64, sig, pkx_buf);

    printf("honest_open_rc=%d\n", honest_rc);
    printf("high_weight_verify_rc=%d\n", high_weight_rc);
    printf("bad_digest_verify_rc=%d\n", bad_digest_rc);
    printf("honest_key_rand_sig_rc=%d\n", honest_key_rand_sig_rc);
    printf("honest_key_crafted_sig_rc=%d\n", honest_key_crafted_sig_rc);
    free(pkx_buf);
    free(P_full);
    return 0;
}
"""


class Skip(Exception):
    """Raised when no C11 compiler is available."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lines_at(path: Path, first: int, count: int) -> str:
    all_lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(all_lines[first - 1 : first - 1 + count])


def resolve_pinned_path(key: str) -> Path:
    if key.startswith("generic/"):
        return GEN / key.removeprefix("generic/")
    rel = key.removeprefix("avx2/")
    if rel in {"snova_rect.h", "snova_rect_verify.h"}:
        return AVX2_BASE / "src/snova_core" / rel
    return AVX2_BASE / "src/platforms/x86_avx2" / rel


def source_checks() -> tuple[dict[str, bool], dict[str, str], list[str]]:
    checks: dict[str, bool] = {}
    pinned: dict[str, str] = {}
    problems: list[str] = []

    hash_ok = True
    for key, expected in PINNED.items():
        p = resolve_pinned_path(key)
        if not p.is_file():
            problems.append(f"missing {p}")
            hash_ok = False
            continue
        actual = sha256_file(p)
        pinned[key] = actual
        if actual != expected:
            problems.append(f"{key}: {actual} != {expected}")
            hash_ok = False
    gfni_match = (
        sha256_file(GFNI_BASE / "src/snova_core/snova_rect_verify.h") == PINNED["avx2/snova_rect_verify.h"]
        and sha256_file(GFNI_BASE / "src/platforms/x86_avx2/rct_verify_oddq.h") == PINNED["avx2/rct_verify_oddq.h"]
    )
    checks["pinned_sha256_match"] = hash_ok and gfni_match

    bounds = {name: (v + o) * l * (q - 1) ** 2 for name, v, o, q, l, _r, _m1 in ODD_Q_BOUNDS}
    checks["alternatives_a_to_d_fit_u16_while_e_and_f_exceed_65535"] = (
        all(bounds[k] <= 65535 for k in ("A", "B", "C", "D"))
        and bounds["E"] == 72900 > 65535
        and bounds["F"] == 68688 > 65535
    )

    blocks_ok = (
        "sum0_256[b1] += _mm256_mullo_epi16(q1_256, wip_256[b1]);"
        in lines_at(GEN / "snova_opt_q_r.c", 1457, 3)
        and "sum1_256[b1] += _mm256_mullo_epi16(wip_256, sum0_256[b1]);"
        in lines_at(GEN / "snova_opt_q_r.c", 1484, 3)
        and lines_at(AVX2_BASE / "src/snova_core/snova_rect_verify.h", 159, 5)
        == (
            "#if (SNOVA_r == SNOVA_l)\n"
            "    _Static_assert((uint32_t)SNOVA_n * SNOVA_l * (SNOVA_q - 1) * (SNOVA_q - 1) < 65536u,\n"
            '                   "u16 accumulation overflow guard");\n'
            "#else\n"
            "#endif\n"
        )
    )
    if not blocks_ok:
        problems.append("cited overflow and static-assert lines did not match")
    checks["cited_overflow_and_static_assert_lines_match"] = blocks_ok
    return checks, pinned, problems


def make_probe_ref(text: str) -> str:
    marker = "\t/**\n\t * Check hashes\n\t */\n"
    hdr = '#include "symmetric.h"\n'
    if text.count(marker) != 1 or text.count(hdr) != 1:
        raise RuntimeError("unexpected snova_ref.c structure")
    text = text.replace(hdr, hdr + "uint8_t g_probe_hash_gf[GF16_HASH];\n", 1)
    return text.replace(marker, "\tmemcpy(g_probe_hash_gf, hash_in_GF, GF16_HASH);\n" + marker, 1)


def make_probe_opt_qr(text: str) -> str:
    marker = "\t/**\n\t * Check hashes\n\t */\n"
    hdr = '#include "symmetric.h"\n'
    if text.count(marker) != 1 or text.count(hdr) != 1:
        raise RuntimeError("unexpected snova_opt_q_r.c structure")
    text = text.replace(hdr, hdr + "uint32_t g_opt_hash_gf[GF16_HASH];\n", 1)
    copy = "\tfor (int _pi = 0; _pi < GF16_HASH; _pi++) g_opt_hash_gf[_pi] = (uint32_t)hash_in_GF[_pi];\n"
    return text.replace(marker, copy + marker, 1)


def make_widened_opt_qr(text: str) -> str:
    replacements = [
        (
            "\tuint16_t hash_in_GF[SNOVA_o * SNOVA_lr] = {0};\n"
            "\talignas(32) uint16_t sum_t1[SNOVA_m1 * SNOVA_l * SNOVA_r * SNOVA_lr32] = {0};\n"
            "\talignas(32) uint16_t sum_t1s[SNOVA_m1 * SNOVA_l2 * SNOVA_r2] = {0};\n",
            "\tuint32_t hash_in_GF[SNOVA_o * SNOVA_lr] = {0};\n"
            "\talignas(32) uint32_t sum_t1[SNOVA_m1 * SNOVA_l * SNOVA_r * SNOVA_lr32] = {0};\n"
            "\talignas(32) uint32_t sum_t1s[SNOVA_m1 * SNOVA_l2 * SNOVA_r2] = {0};\n",
        ),
        (
            "\t\t\talignas(32) uint16_t sum_t0[SNOVA_l * SNOVA_lr32] = {0};\n",
            "\t\t\talignas(32) uint32_t sum_t0[SNOVA_l * SNOVA_lr32] = {0};\n",
        ),
        (
            "\t\t\tuint16_t gfm_temp1[SNOVA_r2] = {0};\n"
            "\t\t\tuint16_t gfm_temp2[SNOVA_lr] = {0};\n",
            "\t\t\tuint32_t gfm_temp1[SNOVA_r2] = {0};\n"
            "\t\t\tuint32_t gfm_temp2[SNOVA_lr] = {0};\n",
        ),
        (
            "\t\t\t\tuint16_t gfm_temp0[SNOVA_r2] = {0};\n",
            "\t\t\t\tuint32_t gfm_temp0[SNOVA_r2] = {0};\n",
        ),
    ]
    for old, new in replacements:
        if text.count(old) != 1:
            raise RuntimeError("unexpected accumulator declaration in snova_opt_q_r.c")
        text = text.replace(old, new, 1)
    return text


def make_probe_avx2_src(src_dir: Path, dst_dir: Path) -> None:
    shutil.copytree(src_dir, dst_dir)
    vf_h = dst_dir / "snova_core/snova_rect_verify.h"
    txt = vf_h.read_text(encoding="utf-8")
    old = "    int result = 0;\n    for (int i = 0; i < GF16_HASH; ++i)\n"
    decl = "uint8_t g_rct_hash_gf[SNOVA_o * SNOVA_l * SNOVA_r];\n\nstatic int rct_pk_expand("
    if txt.count(old) != 1 or txt.count("static int rct_pk_expand(") != 1:
        raise RuntimeError("unexpected snova_rect_verify.h structure")
    txt = txt.replace("static int rct_pk_expand(", decl, 1)
    txt = txt.replace(old, "    memcpy(g_rct_hash_gf, hash_in_GF, GF16_HASH);\n" + old, 1)
    vf_h.write_text(txt, encoding="utf-8")


def parse_kv(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def hex_byte_diffs(a: str, b: str) -> int:
    ba, bb = bytes.fromhex(a), bytes.fromhex(b)
    return sum(x != y for x, y in zip(ba, bb))


def host_has_avx2(cc: str, work: Path) -> bool:
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        return False
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        low = cpuinfo.read_text(encoding="utf-8", errors="replace").lower()
        if not all(k in low for k in ("avx2", "aes", "pclmulqdq")):
            return False
    t_c = work / "avx2_probe.c"
    t_b = work / "avx2_probe"
    t_c.write_text("#include <immintrin.h>\nint main(void){__m256i z=_mm256_setzero_si256();return _mm256_movemask_epi8(z);}\n", encoding="utf-8")
    r = subprocess.run([cc, "-std=c11", "-mavx2", "-maes", "-mpclmul", str(t_c), "-o", str(t_b)], capture_output=True, text=True)
    return r.returncode == 0 and subprocess.run([str(t_b)], capture_output=True).returncode == 0


def find_host_clang(work: Path) -> str | None:
    probe_c = work / "clang_ubsan_probe.c"
    probe_b = work / "clang_ubsan_probe"
    probe_c.write_text("#include <stdint.h>\nint main(void){uint16_t x=1; return (int)(x-1);}\n", encoding="utf-8")
    for version in range(21, 14, -1):
        cand = shutil.which(f"clang-{version}")
        if not cand:
            continue
        r = subprocess.run(
            [cand, "-std=c11", "-O2", "-fsanitize=undefined,implicit-integer-truncation",
             "-fno-sanitize=implicit-integer-sign-change", str(probe_c), "-o", str(probe_b)],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            continue
        try:
            rr = subprocess.run([str(probe_b)], capture_output=True, text=True, timeout=10)
            if rr.returncode == 0:
                return cand
        except OSError:
            continue
    return None


def run_experiments(cc: str, work: Path) -> dict:
    has_avx2 = host_has_avx2(cc, work)
    host_clang = find_host_clang(work)
    workers = min(os.cpu_count() or 4, 24)

    solver_c = work / "solver.c"
    gcheck_c = work / "generic_check.c"
    acheck_c = work / "avx2_tree_check.c"
    probe_ref_c = work / "probe_snova_ref.c"
    probe_opt_c = work / "probe_snova_opt_q_r.c"
    widen_opt_c = work / "widened_snova_opt_q_r.c"
    probe_widen_c = work / "probe_widened_snova_opt_q_r.c"

    solver_c.write_text(SOLVER_C, encoding="utf-8")
    gcheck_c.write_text(GENERIC_CHECK_C, encoding="utf-8")
    acheck_c.write_text(AVX2_TREE_CHECK_C, encoding="utf-8")
    ref_txt = (GEN / "snova_ref.c").read_text(encoding="utf-8")
    opt_txt = (GEN / "snova_opt_q_r.c").read_text(encoding="utf-8")
    widen_txt = make_widened_opt_qr(opt_txt)
    probe_ref_c.write_text(make_probe_ref(ref_txt), encoding="utf-8")
    probe_opt_c.write_text(make_probe_opt_qr(opt_txt), encoding="utf-8")
    widen_opt_c.write_text(widen_txt, encoding="utf-8")
    probe_widen_c.write_text(make_probe_opt_qr(widen_txt), encoding="utf-8")

    # Precompile generic common objects + AVX2 shared objects in parallel.
    pre_jobs: list[tuple[str, list[str]]] = [
        ("sym_ref.o", [cc, "-std=c11", "-O3", f"-I{GEN}", "-c", str(GEN / "symmetric_ref.c"), "-o", str(work / "sym_ref.o")]),
        ("sym_opt.o", [cc, "-std=c11", "-O3", f"-I{GEN}", "-c", str(GEN / "symmetric.c"), "-o", str(work / "sym_opt.o")]),
        ("aes.o", [cc, "-std=c11", "-O3", f"-I{GEN}", "-c", str(GEN / "aes.c"), "-o", str(work / "aes.o")]),
        ("rng.o", [cc, "-std=c11", "-O3", f"-I{GEN}", "-c", str(GEN / "rng.c"), "-o", str(work / "rng.o")]),
    ]
    if host_clang:
        pre_jobs.extend([
            ("cl_sym.o", [host_clang, "-std=c11", "-O3", f"-I{GEN}", "-c", str(GEN / "symmetric.c"), "-o", str(work / "cl_sym.o")]),
            ("cl_aes.o", [host_clang, "-std=c11", "-O3", f"-I{GEN}", "-c", str(GEN / "aes.c"), "-o", str(work / "cl_aes.o")]),
            ("cl_rng.o", [host_clang, "-std=c11", "-O3", f"-I{GEN}", "-c", str(GEN / "rng.c"), "-o", str(work / "cl_rng.o")]),
        ])

    inc_a = [f"-I{AVX2_BASE / 'src'}", f"-I{AVX2_BASE / 'src/third_party/shake_xkcp'}"]
    f_param_flags = [
        "-std=c11", "-O3",
        "-DSNOVA_V=47", "-DSNOVA_O=6", "-DSNOVA_Q=19", "-DSNOVA_L=4", "-DSNOVA_R=6",
        "-DSNOVA_M1=9", "-DSNOVA_PK_EXPAND_SHAKE=1", "-DSNOVA_WRAPPER_STACK=1",
        "-DRCT_OQ_WHIPVEC=1", "-DRCT_OQ_DEVFLOW=1",
    ]
    shared_objs: list[str] = []
    if has_avx2:
        shared_c_files = [
            AVX2_BASE / "src/gf16_core/gf16.c",
            AVX2_BASE / "src/gf16_core/gf16m.c",
            AVX2_BASE / "src/gf16_core/gf16m_mul.c",
            AVX2_BASE / "src/third_party/shake_xkcp/KeccakHash.c",
            AVX2_BASE / "src/third_party/shake_xkcp/SimpleFIPS202.c",
            AVX2_BASE / "src/third_party/shake_xkcp/KeccakP-1600-opt64.c",
            AVX2_BASE / "src/third_party/shake_xkcp/KeccakSponge.c",
            AVX2_BASE / "src/third_party/keccak_legacy/keccak.c",
        ]
        for src_path in shared_c_files:
            obj = work / f"avx2shared_{src_path.stem}.o"
            shared_objs.append(str(obj))
            pre_jobs.append((obj.name, [cc, *f_param_flags, *inc_a, "-c", str(src_path), "-o", str(obj)]))

    def run_cmd_job(item):
        tag, cmd = item
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"compile {tag} failed: {r.stderr[-800:]}")
        return tag

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(run_cmd_job, pre_jobs))

    # Build ALL E, F, UBSan, and Additional_Implementations/AVX2 binaries in one parallel batch.
    sets_ef = (
        ("E", 40, 5, 19, 5, 6, 6),
        ("F", 47, 6, 19, 4, 6, 9),
    )
    all_jobs: list[tuple[str, list[str]]] = []
    for name, v, o, q, l, r, m1 in sets_ef:
        pdefs = [
            f"-DSNOVA_v={v}", f"-DSNOVA_o={o}", f"-DSNOVA_q={q}",
            f"-DSNOVA_l={l}", f"-DSNOVA_r={r}", f"-DSNOVA_m1={m1}",
            f"-DSNOVA_NAME=snova_15_{name}",
        ]
        all_jobs.extend([
            (
                f"{name}/solver",
                [
                    cc, "-std=c11", "-O3", f"-I{GEN}", "-DSNOVA_REF=1", "-DSNOVA_OPT=ref", *pdefs,
                    str(probe_ref_c), str(GEN / "sign.c"), str(solver_c),
                    str(work / "sym_ref.o"), str(work / "aes.o"), str(work / "rng.o"),
                    "-o", str(work / f"solver_{name}"),
                ],
            ),
            (
                f"{name}/unmod_ref",
                [
                    cc, "-std=c11", "-O3", f"-I{GEN}", "-DSNOVA_REF=1", "-DSNOVA_OPT=ref", *pdefs,
                    str(GEN / "snova_ref.c"), str(GEN / "sign.c"), str(gcheck_c),
                    str(work / "sym_ref.o"), str(work / "aes.o"), str(work / "rng.o"),
                    "-o", str(work / f"ref_{name}"),
                ],
            ),
            (
                f"{name}/probe_ref",
                [
                    cc, "-std=c11", "-O3", "-DEXPORT_REF_HASH_PROBE=1",
                    f"-I{GEN}", "-DSNOVA_REF=1", "-DSNOVA_OPT=ref", *pdefs,
                    str(probe_ref_c), str(GEN / "sign.c"), str(gcheck_c),
                    str(work / "sym_ref.o"), str(work / "aes.o"), str(work / "rng.o"),
                    "-o", str(work / f"probe_ref_{name}"),
                ],
            ),
            (
                f"{name}/unmod_opt_scalar",
                [
                    cc, "-std=c11", "-O3", "-DUSE_AVX2=0", f"-I{GEN}", "-DSNOVA_OPT=opt", *pdefs,
                    str(GEN / "snova_opt_q_r.c"), str(GEN / "sign.c"), str(gcheck_c),
                    str(work / "sym_opt.o"), str(work / "aes.o"), str(work / "rng.o"),
                    "-o", str(work / f"opt_scalar_{name}"),
                ],
            ),
            (
                f"{name}/probe_opt_scalar",
                [
                    cc, "-std=c11", "-O3", "-DUSE_AVX2=0", "-DEXPORT_HASH_PROBE=1",
                    f"-I{GEN}", "-DSNOVA_OPT=opt", *pdefs,
                    str(probe_opt_c), str(GEN / "sign.c"), str(gcheck_c),
                    str(work / "sym_opt.o"), str(work / "aes.o"), str(work / "rng.o"),
                    "-o", str(work / f"probe_scalar_{name}"),
                ],
            ),
            (
                f"{name}/widened_u32_control",
                [
                    cc, "-std=c11", "-O3", "-DUSE_AVX2=0", "-DEXPORT_HASH_PROBE=1",
                    f"-I{GEN}", "-DSNOVA_OPT=opt", *pdefs,
                    str(probe_widen_c), str(GEN / "sign.c"), str(gcheck_c),
                    str(work / "sym_opt.o"), str(work / "aes.o"), str(work / "rng.o"),
                    "-o", str(work / f"opt_u32_{name}"),
                ],
            ),
        ])
        if has_avx2:
            all_jobs.extend([
                (
                    f"{name}/unmod_opt_avx2",
                    [
                        cc, "-std=c11", "-O3", "-mavx2", "-DUSE_AVX2=1",
                        f"-I{GEN}", "-DSNOVA_OPT=opt", *pdefs,
                        str(GEN / "snova_opt_q_r.c"), str(GEN / "sign.c"), str(gcheck_c),
                        str(work / "sym_opt.o"), str(work / "aes.o"), str(work / "rng.o"),
                        "-o", str(work / f"opt_avx2_{name}"),
                    ],
                ),
                (
                    f"{name}/probe_opt_avx2",
                    [
                        cc, "-std=c11", "-O3", "-mavx2", "-DUSE_AVX2=1", "-DEXPORT_HASH_PROBE=1",
                        f"-I{GEN}", "-DSNOVA_OPT=opt", *pdefs,
                        str(probe_opt_c), str(GEN / "sign.c"), str(gcheck_c),
                        str(work / "sym_opt.o"), str(work / "aes.o"), str(work / "rng.o"),
                        "-o", str(work / f"probe_avx2_{name}"),
                    ],
                ),
            ])
        if host_clang:
            ubsan_flags = [
                host_clang, "-std=c11", "-O2", "-march=x86-64", "-DUSE_AVX2=0",
                "-fsanitize=undefined,implicit-integer-truncation",
                "-fno-sanitize=implicit-integer-sign-change",
                f"-I{GEN}", "-DSNOVA_OPT=opt", *pdefs,
            ]
            all_jobs.extend([
                (
                    f"{name}/ubsan_unmod",
                    [
                        *ubsan_flags, str(GEN / "snova_opt_q_r.c"), str(GEN / "sign.c"), str(gcheck_c),
                        str(work / "cl_sym.o"), str(work / "cl_aes.o"), str(work / "cl_rng.o"),
                        "-o", str(work / f"ubsan_unmod_{name}"),
                    ],
                ),
                (
                    f"{name}/ubsan_u32",
                    [
                        *ubsan_flags, str(widen_opt_c), str(GEN / "sign.c"), str(gcheck_c),
                        str(work / "cl_sym.o"), str(work / "cl_aes.o"), str(work / "cl_rng.o"),
                        "-o", str(work / f"ubsan_u32_{name}"),
                    ],
                ),
            ])

    if has_avx2:
        probe_avx2_src = work / "probe_avx2_src"
        make_probe_avx2_src(AVX2_BASE / "src", probe_avx2_src)
        inc_ap = [f"-I{probe_avx2_src}", f"-I{probe_avx2_src / 'third_party/shake_xkcp'}"]
        all_jobs.extend([
            (
                "avx2tree/F_ref",
                [
                    cc, *f_param_flags, "-DSNOVA_ARCH_REF=1", *inc_a,
                    str(AVX2_BASE / "src/snova_core/snova.c"),
                    str(AVX2_BASE / "src/snova_core/drbg.c"),
                    str(AVX2_BASE / "src/primitives/snova_aes.c"),
                    str(AVX2_BASE / "src/platforms/ref/xgf16_ref.c"),
                    str(AVX2_BASE / "src/platforms/ref/aes_ref.c"),
                    str(AVX2_BASE / "src/third_party/shake_xkcp/snova_shake_ref.c"),
                    str(acheck_c), *shared_objs, "-o", str(work / "avx2tree_F_ref"),
                ],
            ),
            (
                "avx2tree/F_x86_avx2",
                [
                    cc, *f_param_flags, "-DSNOVA_ARCH_X86_AVX2=1", "-mavx2", "-maes", "-mpclmul", *inc_a,
                    str(AVX2_BASE / "src/snova_core/snova.c"),
                    str(AVX2_BASE / "src/snova_core/drbg.c"),
                    str(AVX2_BASE / "src/primitives/snova_aes.c"),
                    str(AVX2_BASE / "src/platforms/x86_avx2/xgf16_avx.c"),
                    str(AVX2_BASE / "src/platforms/x86_avx2/aes_ni.c"),
                    str(AVX2_BASE / "src/third_party/shake_xkcp/snova_shake_opt.c"),
                    str(AVX2_BASE / "src/third_party/shake_xkcp/KeccakP-1600-times4-SIMD256.c"),
                    str(acheck_c), *shared_objs, "-o", str(work / "avx2tree_F_x86_avx2"),
                ],
            ),
            (
                "avx2tree/F_ref_probe",
                [
                    cc, *f_param_flags, "-DSNOVA_ARCH_REF=1", "-DEXPORT_RCT_HASH_PROBE=1", *inc_ap,
                    str(probe_avx2_src / "snova_core/snova.c"),
                    str(AVX2_BASE / "src/snova_core/drbg.c"),
                    str(AVX2_BASE / "src/primitives/snova_aes.c"),
                    str(AVX2_BASE / "src/platforms/ref/xgf16_ref.c"),
                    str(AVX2_BASE / "src/platforms/ref/aes_ref.c"),
                    str(AVX2_BASE / "src/third_party/shake_xkcp/snova_shake_ref.c"),
                    str(acheck_c), *shared_objs, "-o", str(work / "avx2tree_F_ref_probe"),
                ],
            ),
            (
                "avx2tree/F_x86_avx2_probe",
                [
                    cc, *f_param_flags, "-DSNOVA_ARCH_X86_AVX2=1", "-DEXPORT_RCT_HASH_PROBE=1",
                    "-mavx2", "-maes", "-mpclmul", *inc_ap,
                    str(probe_avx2_src / "snova_core/snova.c"),
                    str(AVX2_BASE / "src/snova_core/drbg.c"),
                    str(AVX2_BASE / "src/primitives/snova_aes.c"),
                    str(AVX2_BASE / "src/platforms/x86_avx2/xgf16_avx.c"),
                    str(AVX2_BASE / "src/platforms/x86_avx2/aes_ni.c"),
                    str(AVX2_BASE / "src/third_party/shake_xkcp/snova_shake_opt.c"),
                    str(AVX2_BASE / "src/third_party/shake_xkcp/KeccakP-1600-times4-SIMD256.c"),
                    str(acheck_c), *shared_objs, "-o", str(work / "avx2tree_F_x86_avx2_probe"),
                ],
            ),
        ])

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(run_cmd_job, all_jobs))

    out_sets: dict[str, dict] = {}
    for name, v, o, q, l, r, m1 in sets_ef:
        f_pk = work / f"{name}_pk.bin"
        f_pfull = work / f"{name}_pfull.bin"
        f_sig = work / f"{name}_sig.bin"
        f_dig = work / f"{name}_dig.bin"
        f_hsm = work / f"{name}_hsm.bin"
        f_csig = work / f"{name}_csig.bin"
        f_rsig = work / f"{name}_rsig.bin"
        file_args = [str(f_pk), str(f_pfull), str(f_sig), str(f_dig), str(f_hsm), str(f_csig), str(f_rsig)]

        seed_hex = os.urandom(48).hex()
        sol_out = subprocess.run(
            [str(work / f"solver_{name}"), *file_args, seed_hex],
            capture_output=True, text=True, check=True, timeout=30,
        ).stdout
        sol_kv = parse_kv(sol_out)

        def run_chk(bin_name: str) -> dict[str, str]:
            out = subprocess.run(
                [str(work / bin_name), *file_args],
                capture_output=True, text=True, check=True, timeout=30,
            ).stdout
            return parse_kv(out)

        ref_kv = run_chk(f"ref_{name}")
        pref_kv = run_chk(f"probe_ref_{name}")
        sc_kv = run_chk(f"opt_scalar_{name}")
        psc_kv = run_chk(f"probe_scalar_{name}")
        u32_kv = run_chk(f"opt_u32_{name}")

        def int_fields(kv: dict[str, str]) -> dict[str, int]:
            return {k: int(val) for k, val in kv.items() if not k.endswith("_hash_gf")}

        honest_trigger: dict = {
            "pack_roundtrip_ok": int(sol_kv["pack_roundtrip_ok"]),
            "crafted_mi": int(sol_kv["crafted_mi"]),
            "honest_stage2_sum": int(sol_kv["honest_stage2_sum"]),
            "rand_stage2_sum": int(sol_kv["rand_stage2_sum"]),
            "crafted_stage2_sum": int(sol_kv["crafted_stage2_sum"]),
            "crafted_exact_mod_q": int(sol_kv["crafted_exact_mod_q"]),
            "crafted_wrapped_mod_q": int(sol_kv["crafted_wrapped_mod_q"]),
            "scalar_rand_sig_hash_diffs_vs_ref": hex_byte_diffs(psc_kv["rand_sig_hash_gf"], pref_kv["rand_sig_hash_gf"]),
            "scalar_crafted_sig_hash_diffs_vs_ref": hex_byte_diffs(psc_kv["crafted_sig_hash_gf"], pref_kv["crafted_sig_hash_gf"]),
            "u32_crafted_sig_hash_diffs_vs_ref": hex_byte_diffs(u32_kv["crafted_sig_hash_gf"], pref_kv["crafted_sig_hash_gf"]),
            "hash_gf_len": len(bytes.fromhex(pref_kv["crafted_sig_hash_gf"])),
        }

        entry: dict = {
            "worst_case_nl_q1_sq": (v + o) * l * (q - 1) ** 2,
            "solver": {k: int(sol_kv[k]) for k in ("rank", "equations", "max_row0_sum", "solver_ref_verify_rc")},
            "generic_snova_ref": int_fields(ref_kv),
            "generic_snova_opt_q_r_scalar": int_fields(sc_kv),
            "generic_snova_opt_q_r_u32_control": int_fields(u32_kv),
            "honest_pk_seed_crafted_sig": honest_trigger,
        }
        if has_avx2:
            av_kv = run_chk(f"opt_avx2_{name}")
            pav_kv = run_chk(f"probe_avx2_{name}")
            vpaddq_seen = False
            objdump = shutil.which("objdump")
            if objdump:
                dis = subprocess.run(
                    [objdump, "-d", str(work / f"opt_avx2_{name}")],
                    capture_output=True, text=True,
                ).stdout
                vpaddq_seen = "vpaddq" in dis
            entry["generic_snova_opt_q_r_avx2"] = int_fields(av_kv)
            entry["avx2_uses_vpaddq_and_differs_from_scalar_wrap"] = {
                "objdump_contains_vpaddq": vpaddq_seen,
                "avx2_wrapped_hash_differs_from_scalar_wrapped_hash": (
                    pav_kv["opt_hash_gf"] != psc_kv["opt_hash_gf"]
                ),
            }
            honest_trigger["avx2_rand_sig_hash_diffs_vs_ref"] = hex_byte_diffs(
                pav_kv["rand_sig_hash_gf"], pref_kv["rand_sig_hash_gf"]
            )
            honest_trigger["avx2_crafted_sig_hash_diffs_vs_ref"] = hex_byte_diffs(
                pav_kv["crafted_sig_hash_gf"], pref_kv["crafted_sig_hash_gf"]
            )

        if host_clang:
            ubsan_res: dict = {}
            for tag, bin_name in (("unmod", f"ubsan_unmod_{name}"), ("u32_control", f"ubsan_u32_{name}")):
                for mode in ("h", "r", "c"):
                    rr = subprocess.run(
                        [str(work / bin_name), *file_args, mode],
                        capture_output=True, text=True, check=True, timeout=30,
                    )
                    kv = parse_kv(rr.stdout)
                    ubsan_res[f"{tag}_{mode}"] = {
                        "rc": int(kv["rc"]),
                        "runtime_error": "runtime error:" in rr.stderr,
                        "hit_line_1492_65772": (
                            "snova_opt_q_r.c:1492" in rr.stderr
                            and "value 65772" in rr.stderr
                            and "to 236" in rr.stderr
                        ),
                    }
            honest_trigger["clang_ubsan"] = ubsan_res

        out_sets[name] = entry

    avx2_tree_f: dict = {"tested": False}
    if has_avx2:
        f_args = [
            str(work / "F_pk.bin"), str(work / "F_pfull.bin"),
            str(work / "F_sig.bin"), str(work / "F_dig.bin"),
            str(work / "F_csig.bin"), str(work / "F_rsig.bin"),
        ]
        kv_aref = parse_kv(subprocess.run([str(work / "avx2tree_F_ref"), *f_args], capture_output=True, text=True, check=True, timeout=30).stdout)
        kv_asimd = parse_kv(subprocess.run([str(work / "avx2tree_F_x86_avx2"), *f_args], capture_output=True, text=True, check=True, timeout=30).stdout)
        kv_aref_p = parse_kv(subprocess.run([str(work / "avx2tree_F_ref_probe"), *f_args], capture_output=True, text=True, check=True, timeout=30).stdout)
        kv_asimd_p = parse_kv(subprocess.run([str(work / "avx2tree_F_x86_avx2_probe"), *f_args], capture_output=True, text=True, check=True, timeout=30).stdout)
        avx2_tree_f = {
            "tested": True,
            "arch_ref": {k: int(v) for k, v in kv_aref.items()},
            "arch_x86_avx2": {k: int(v) for k, v in kv_asimd.items()},
            "honest_pk_seed_rand_sig_hash_diffs": hex_byte_diffs(
                kv_asimd_p["rand_sig_hash_gf"], kv_aref_p["rand_sig_hash_gf"]
            ),
            "honest_pk_seed_crafted_sig_hash_diffs": hex_byte_diffs(
                kv_asimd_p["crafted_sig_hash_gf"], kv_aref_p["crafted_sig_hash_gf"]
            ),
        }

    clang_ver = None
    if host_clang:
        cv = subprocess.run([host_clang, "--version"], capture_output=True, text=True)
        clang_ver = (cv.stdout.splitlines() or [host_clang])[0]

    return {
        "has_avx2": has_avx2,
        "host_clang_ubsan": clang_ver,
        "sets": out_sets,
        "additional_avx2_set_F": avx2_tree_f,
    }


def render(value, depth: int = 0) -> str:
    if isinstance(value, dict) and value and depth < 3:
        pad = "  " * (depth + 1)
        rows = [f"{pad}{json.dumps(k)}: {render(v, depth + 1)}" for k, v in value.items()]
        return "{\n" + ",\n".join(rows) + "\n" + "  " * depth + "}"
    return json.dumps(value)


def emit(result: dict, output: Path | None) -> int:
    result["status"] = result.pop("status")
    rendered = render(result) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    sys.stdout.flush()
    print(f"{result['status']} {CANDIDATE}", file=sys.stderr)
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write the JSON result to this file")
    args = parser.parse_args()
    started = time.monotonic()

    result: dict = {
        "candidate": CANDIDATE,
        "evidence": EVIDENCE,
        "checks": {},
        "measurements": {},
        "source_sha256": {},
        "status": "FAIL",
    }
    checks, pinned, problems = source_checks()
    result["checks"].update(checks)
    result["source_sha256"] = pinned
    if problems:
        result["problems"] = problems
    if not all(checks.values()):
        return emit(result, args.output)

    cc = shutil.which(os.environ.get("CC", "gcc")) or shutil.which("cc")
    if not cc:
        result["status"] = "SKIP"
        result["skip_reason"] = "no C compiler found"
        return emit(result, args.output)

    with tempfile.TemporaryDirectory(prefix="snova-15-") as tmp:
        work = Path(tmp)
        try:
            ver = subprocess.run([cc, "--version"], capture_output=True, text=True)
            compiler_line = (ver.stdout.splitlines() or [cc])[0]
            exp = run_experiments(cc, work)
        except (RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as error:
            result.setdefault("problems", []).append(str(error))
            return emit(result, args.output)

    result["measurements"]["compiler"] = compiler_line
    result["measurements"].update(exp)

    c = result["checks"]
    for sname, expected_max in (("E", 72900), ("F", 68688)):
        e = exp["sets"][sname]
        # Original SNOVA-15 checks (all preserved intact).
        c[f"set_{sname}_row0_sum_exceeds_65535_and_ref_accepts"] = (
            e["solver"]["max_row0_sum"] > 65535
            and e["generic_snova_ref"]["high_weight_verify_rc"] == 0
            and e["generic_snova_ref"]["honest_open_rc"] == 0
            and e["generic_snova_ref"]["bad_digest_verify_rc"] == -1
        )
        c[f"set_{sname}_opt_scalar_rejects_valid_high_weight_input"] = (
            e["generic_snova_opt_q_r_scalar"]["honest_open_rc"] == 0
            and e["generic_snova_opt_q_r_scalar"]["high_weight_verify_rc"] == -1
        )
        c[f"set_{sname}_widened_u32_control_restores_acceptance"] = (
            e["generic_snova_opt_q_r_u32_control"]["honest_open_rc"] == 0
            and e["generic_snova_opt_q_r_u32_control"]["high_weight_verify_rc"] == 0
            and e["generic_snova_opt_q_r_u32_control"]["bad_digest_verify_rc"] == -1
        )
        if exp["has_avx2"]:
            c[f"set_{sname}_opt_avx2_rejects_and_exhibits_vpaddq_lane_carry"] = (
                e["generic_snova_opt_q_r_avx2"]["honest_open_rc"] == 0
                and e["generic_snova_opt_q_r_avx2"]["high_weight_verify_rc"] == -1
                and e["avx2_uses_vpaddq_and_differs_from_scalar_wrap"]["avx2_wrapped_hash_differs_from_scalar_wrapped_hash"] is True
            )

        # Extended checks (#291): honest pk_seed-expanded key + keyless crafted signature.
        ht = e["honest_pk_seed_crafted_sig"]
        avx2_ht_ok = (
            (not exp["has_avx2"])
            or (
                e["generic_snova_opt_q_r_avx2"]["honest_key_crafted_sig_rc"] == -1
                and ht["avx2_rand_sig_hash_diffs_vs_ref"] == 0
                and ht["avx2_crafted_sig_hash_diffs_vs_ref"] > 0
            )
        )
        c[f"set_{sname}_honest_pk_seed_crafted_sig_overflows_stage2_and_diverges_hash"] = (
            ht["pack_roundtrip_ok"] == 1
            and ht["honest_stage2_sum"] < 65536
            and ht["rand_stage2_sum"] < 65536
            and ht["crafted_stage2_sum"] == expected_max
            and ht["crafted_exact_mod_q"] != ht["crafted_wrapped_mod_q"]
            and e["generic_snova_ref"]["honest_key_crafted_sig_rc"] == -1
            and e["generic_snova_opt_q_r_scalar"]["honest_key_crafted_sig_rc"] == -1
            and e["generic_snova_opt_q_r_u32_control"]["honest_key_crafted_sig_rc"] == -1
            and ht["scalar_rand_sig_hash_diffs_vs_ref"] == 0
            and ht["scalar_crafted_sig_hash_diffs_vs_ref"] > 0
            and ht["u32_crafted_sig_hash_diffs_vs_ref"] == 0
            and avx2_ht_ok
        )

    if exp["host_clang_ubsan"]:
        ubsan_ok = True
        for sname in ("E", "F"):
            ub = exp["sets"][sname]["honest_pk_seed_crafted_sig"]["clang_ubsan"]
            ubsan_ok &= (
                ub["unmod_h"]["rc"] == 0 and not ub["unmod_h"]["runtime_error"]
                and ub["unmod_r"]["rc"] == -1 and not ub["unmod_r"]["runtime_error"]
                and ub["unmod_c"]["rc"] == -1 and ub["unmod_c"]["hit_line_1492_65772"]
                and ub["u32_control_c"]["rc"] == -1 and not ub["u32_control_c"]["runtime_error"]
            )
        c["ubsan_implicit_truncation_catches_65772_on_honest_pk_seed_crafted_sig"] = ubsan_ok

    if exp["has_avx2"]:
        af = exp["additional_avx2_set_F"]
        c["additional_avx2_set_F_ref_accepts_while_x86_avx2_rejects"] = (
            af["tested"] is True
            and af["arch_ref"]["honest_open_rc"] == 0
            and af["arch_ref"]["high_weight_verify_rc"] == 0
            and af["arch_ref"]["bad_digest_verify_rc"] == -1
            and af["arch_x86_avx2"]["honest_open_rc"] == 0
            and af["arch_x86_avx2"]["high_weight_verify_rc"] == -1
        )
        c["additional_avx2_set_F_honest_pk_seed_crafted_sig_diverges_internal_hash_with_same_reject_verdict"] = (
            af["tested"] is True
            and af["arch_ref"]["honest_key_crafted_sig_rc"] == -1
            and af["arch_x86_avx2"]["honest_key_crafted_sig_rc"] == -1
            and af["honest_pk_seed_rand_sig_hash_diffs"] == 0
            and af["honest_pk_seed_crafted_sig_hash_diffs"] > 0
        )

    result["status"] = "PASS" if all(c.values()) and not problems else "FAIL"
    print(f"elapsed {time.monotonic() - started:.1f} s", file=sys.stderr)
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
