#!/usr/bin/env python3
"""Reproduce SNOVA-17: related-key matched-salt T12 recovery across K/B, _S polar, and odd-q.

In SNOVA's specification (Algorithms 4 and 14, printed pp. 18 and 23) and all five submitted
C trees (Reference_Implementation, Optimized_Implementation, Additional_Implementations/generic,
AVX2, and GFNI), both secret derivations from ``s_secret`` omit any parameter-set identifier,
domain tag, ``s_public``, or ``pkd``:

1. ``expand_T12`` expands ``Q = T12coef`` (``v * o * l`` elements of ``F_q``) directly from
   ``SHAKE256(s_secret)``.
2. ``sign`` expands the ``v * l * r`` per-attempt vinegar elements ``V`` from
   ``SHAKE256(s_secret || digest[0..63] || salt[0..15] || uint8(num_sign))``.

When two distinct keys share ``s_secret`` and field size ``q`` (cross-profile, SHAKE vs. AES,
cross-category, or same-profile with distinct ``s_public``) and sign the same message with the
same 16-byte ``salt`` on matching attempt ``num_sign = 1``, subtracting the vinegar coordinates
cancels the common ``V`` prefix and yields linear equations over ``F_q`` in ``Q``.  On ``r < o``
(``_S``) profiles where signature-difference equations have rank ``v * l * r < v * o * l``,
whipping the single signature difference ``Delta X`` into the secret oil space and applying the
public-key left/right annihilators ``P_k^T z`` and ``P_k z`` linearly completes full ``Q``
recovery from that single signature pair across two keys (no third key required).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C11 compiler).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
ROUND3 = HERE / "submission/SNOVA_Round3"
REF_TREE = ROUND3 / "Reference_Implementation"
OPT_TREE = ROUND3 / "Optimized_Implementation"
GEN_TREE = ROUND3 / "Additional_Implementations/generic"
AVX2_TREE = ROUND3 / "Additional_Implementations/AVX2"
GFNI_TREE = ROUND3 / "Additional_Implementations/GFNI"

CANDIDATE = "SNOVA-17"
EVIDENCE = (
    "Across all five SNOVA trees, expand_T12 absorbs s_secret alone into SHAKE256(s_secret) "
    "and sign absorbs SHAKE256(s_secret || digest || salt || num_sign) with no profile ID, "
    "s_public, or pkd. One matched-salt signature pair across two keys sharing s_secret "
    "linearly recovers the full Q stream and signs fresh messages accepted by unmodified "
    "crypto_sign_open across SNOVA_I_K/SNOVA_I_B (432/432), distinct-s_public SNOVA_I_K "
    "(348/348), SNOVA_III_K/SNOVA_III_B (760/760), SNOVA_V_K/SNOVA_V_B (1000/1000), all "
    "three r < o _S sets from 1 pair across 2 keys via polar oil-space completion (SNOVA_I_S "
    "432->540/540, SNOVA_III_S 760->912/912, SNOVA_V_S 1000->1200/1200), and odd-q GF(19) "
    "Alternatives A/D (540/540); distinct-salt, distinct-s_secret, perturbed-Q, and "
    "domain-separated controls reject."
)

PINNED = {
    "SNOVA-spec.pdf": "67bf2e5414001d4562f76fff77cbc72b6c997ff2cffef3b5180a886359892898",
    "snova_ref.c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
    "snova.h": "91b38ca19ec6f12d34fb87a1cf5e299c5e71d4c96199f47e8714472579e5274c",
    "sign.c": "d79c85f77529a7f9d3787ca909c931c76dce14ba09ccf75e6b956bb1b7be8ddc",
    "avx2/snova_rect.h": "c4aadde75c026b58973b83f5aae3059f4335b62705083ab44ac65d557f4a71d4",
    "avx2/snova_rect_sign.h": "0d21025a4e105b9b54639d9cc93889182e9817efd876cc1e916f1652b61dfdac",
}

# --- GF(16) arithmetic matching snova_ref.c:155 ---
F_STAR = [1, 2, 4, 8, 3, 6, 12, 11, 5, 10, 7, 14, 15, 13, 9]
MULT16 = [[0] * 16 for _ in range(16)]
INV16 = [0] * 16
for _i in range(15):
    INV16[F_STAR[_i]] = F_STAR[(15 - _i) % 15]
    for _j in range(15):
        MULT16[F_STAR[_i]][F_STAR[_j]] = F_STAR[(_i + _j) % 15]

PACK_PARAMS = {11: (16, 7), 13: (15, 7), 19: (15, 8)}

# Helper C source linked with unmodified snova_ref.c.
# Note: helper_forge_from_q takes ONLY (pk, q_coef, msg, mlen, salt) — it never receives sk or s_secret!
HELPER_C = r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "api.h"
#include "snova.h"
#include "symmetric.h"

/* Access reference tables/helpers initialized in snova_ref.c via public entry points,
 * and implement key-free signing from (pk, recovered Q = T12coef) alone. */
extern uint8_t gf_multtab[SNOVA_q * SNOVA_q];
extern uint8_t gf_invtab[SNOVA_q];
extern uint8_t gf_addtab[SNOVA_q * SNOVA_q];
extern uint8_t gf_S[SNOVA_l * SNOVA_l2];
extern void expand_public(uint8_t *P_matrix, const uint8_t *seed);
#if FIXED_ABQ
extern uint8_t fixed_abq[SNOVA_o * SNOVA_alpha * (SNOVA_r2 + SNOVA_lr + 2 * SNOVA_l)];
#endif

static inline uint8_t h_add(uint8_t a, uint8_t b) { return gf_addtab[a * SNOVA_q + b]; }
static inline uint8_t h_sub(uint8_t a, uint8_t b) {
#if SNOVA_q != 16
    return gf_addtab[a * SNOVA_q + (SNOVA_q - b) % SNOVA_q];
#else
    return gf_addtab[a * SNOVA_q + b];
#endif
}
static inline uint8_t h_mul(uint8_t a, uint8_t b) { return gf_multtab[a * SNOVA_q + b]; }

static void h_mul_add_lr(uint8_t *a, const uint8_t *b, const uint8_t *c, int ad, int bd, int cd) {
    for (int i1 = 0; i1 < ad; i1++)
        for (int j1 = 0; j1 < cd; j1++) {
            uint8_t sum = 0;
            for (int k1 = 0; k1 < bd; k1++)
                sum = h_add(sum, h_mul(b[i1 * bd + k1], c[k1 * cd + j1]));
            a[i1 * cd + j1] = h_add(a[i1 * cd + j1], sum);
        }
}

static void h_gen_FqS(uint8_t *Qm, const uint8_t *q) {
    for (int i1 = 0; i1 < SNOVA_l2; i1++) {
        uint8_t sum = 0;
        for (int j1 = 0; j1 < SNOVA_l; j1++)
            sum = h_add(sum, h_mul(q[j1], gf_S[j1 * SNOVA_l2 + i1]));
        Qm[i1] = sum;
    }
}

static void h_compress_gf(uint8_t *byte_array, const uint8_t *gf_array, size_t num) {
    size_t idx = 0, out_idx = 0, num_bytes = BYTES_GF(num);
    do {
        uint64_t val = 0, fact = 1;
        int i1 = 0;
        while (i1 < PACK_GF && idx < num) {
            val += fact * (gf_array[idx] % SNOVA_q);
            idx++; i1++; fact *= SNOVA_q;
        }
        int j1 = 0;
        while (j1 < PACK_BYTES && out_idx < num_bytes) {
            byte_array[out_idx++] = (uint8_t)(val & 0xff);
            val >>= 8; j1++;
        }
    } while (idx < num);
}

static void h_expand_gf(uint8_t *gf_array, const uint8_t *byte_array, size_t num) {
    size_t num_bytes = BYTES_GF(num), idx = 0, out_idx = 0;
    do {
        uint64_t val = 0;
        int i1 = 0;
        while (i1 < PACK_BYTES && idx < num_bytes) {
            val ^= ((uint64_t)byte_array[idx++]) << (8 * i1);
            i1++;
        }
        int j1 = 0;
        while (j1 < PACK_GF && out_idx < num) {
            gf_array[out_idx++] = (uint8_t)(val % SNOVA_q);
            val /= SNOVA_q; j1++;
        }
    } while (out_idx < num);
}

int helper_sizes(size_t *pk_len, size_t *sk_len, size_t *sig_len) {
    *pk_len = CRYPTO_PUBLICKEYBYTES;
    *sk_len = CRYPTO_SECRETKEYBYTES;
    *sig_len = CRYPTO_BYTES;
    return 0;
}

int helper_genkeys(uint8_t *pk, uint8_t *sk, const uint8_t *seed) {
    return SNOVA_NAMESPACE(genkeys)(pk, sk, seed);
}

int helper_sign_salted(const uint8_t *sk, uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *salt) {
    uint8_t digest[64];
    expanded_SK skx;
    shake256(digest, 64, m, mlen);
    SNOVA_NAMESPACE(sk_expand)(&skx, sk);
    return SNOVA_NAMESPACE(sign)(&skx, sig, digest, 64, salt);
}

int helper_pk_P(const uint8_t *pk, uint8_t *P_out) {
    expanded_PK pkx;
    uint8_t dummy_sig[CRYPTO_BYTES] = {0};
    uint8_t dummy_dig[64] = {0};
    if (SNOVA_NAMESPACE(pk_expand)(&pkx, pk)) return -1;
    (void)SNOVA_NAMESPACE(verify)(&pkx, dummy_sig, dummy_dig, 64);
    if (SNOVA_NAMESPACE(pk_expand)(&pkx, pk)) return -1;
    for (size_t i = 0; i < (size_t)SNOVA_m1 * SNOVA_n * SNOVA_n * SNOVA_l2; ++i)
        P_out[i] = (uint8_t)pkx.P[i];
    return 0;
}

int helper_verify_sm(const uint8_t *pk, const uint8_t *sm, size_t smlen, const uint8_t *expect_m, size_t expect_mlen) {
    uint8_t out[CRYPTO_BYTES + 256];
    unsigned long long outlen = 0;
    if (smlen > sizeof(out)) return -2;
    /* Warm snova_init() first (avoiding SNOVA-6 cold-start failure) before real check. */
    (void)crypto_sign_open(out, &outlen, sm, (unsigned long long)smlen, pk);
    outlen = 0;
    int rc = crypto_sign_open(out, &outlen, sm, (unsigned long long)smlen, pk);
    if (rc != 0) return rc;
    if (outlen != (unsigned long long)expect_mlen) return -3;
    if (memcmp(out, expect_m, expect_mlen) != 0) return -4;
    return 0;
}

/* Sign a fresh message using ONLY public key pk and recovered Q = T12coef (no s_secret or sk). */
int helper_sign_from_recovered_q(const uint8_t *pk, const uint8_t *q_coef,
                                 const uint8_t *m, size_t mlen, const uint8_t *salt,
                                 uint8_t *sm_out, size_t *smlen_out) {
    expanded_PK pkx;
    uint8_t dummy_sig[CRYPTO_BYTES] = {0}, digest[64];
    if (SNOVA_NAMESPACE(pk_expand)(&pkx, pk)) return -1;
    (void)SNOVA_NAMESPACE(verify)(&pkx, dummy_sig, digest, 64);
    if (SNOVA_NAMESPACE(pk_expand)(&pkx, pk)) return -1;

    shake256(digest, 64, m, mlen);

    uint8_t T12[SNOVA_o * SNOVA_v * SNOVA_l2];
    for (size_t i1 = 0; i1 < (size_t)SNOVA_o * SNOVA_v; i1++)
        h_gen_FqS(&T12[i1 * SNOVA_l2], &q_coef[i1 * SNOVA_l]);

    uint8_t P_matrix[NUM_PUB_GF];
    expand_public(P_matrix, pk);
    uint8_t *P11 = P_matrix;
    uint8_t *P12 = P_matrix + SNOVA_m1 * SNOVA_v * SNOVA_v * SNOVA_l2;
    uint8_t *P21 = P_matrix + SNOVA_m1 * SNOVA_v * SNOVA_n * SNOVA_l2;

    uint8_t F21[SNOVA_m1 * SNOVA_o * SNOVA_v * SNOVA_l2];
    uint8_t F12[SNOVA_m1 * SNOVA_v * SNOVA_o * SNOVA_l2];
    memset(F21, 0, sizeof(F21));
    memset(F12, 0, sizeof(F12));

    for (int i1 = 0; i1 < SNOVA_m1; i1++)
        for (int j1 = 0; j1 < SNOVA_v; j1++)
            for (int j2 = 0; j2 < SNOVA_v; j2++)
                for (int k1 = 0; k1 < SNOVA_o; k1++) {
                    h_mul_add_lr(&F21[((i1 * SNOVA_o + k1) * SNOVA_v + j1) * SNOVA_l2],
                                 &T12[(j2 * SNOVA_o + k1) * SNOVA_l2],
                                 &P11[((i1 * SNOVA_v + j2) * SNOVA_v + j1) * SNOVA_l2],
                                 SNOVA_l, SNOVA_l, SNOVA_l);
                    h_mul_add_lr(&F12[((i1 * SNOVA_v + j1) * SNOVA_o + k1) * SNOVA_l2],
                                 &P11[((i1 * SNOVA_v + j1) * SNOVA_v + j2) * SNOVA_l2],
                                 &T12[(j2 * SNOVA_o + k1) * SNOVA_l2],
                                 SNOVA_l, SNOVA_l, SNOVA_l);
                }
    for (int i1 = 0; i1 < SNOVA_m1 * SNOVA_v * SNOVA_o * SNOVA_l2; i1++) {
        F12[i1] = h_add(F12[i1], P12[i1]);
        F21[i1] = h_add(F21[i1], P21[i1]);
    }

    uint8_t Q1[SNOVA_o * SNOVA_alpha * SNOVA_l2];
    uint8_t Q2[SNOVA_o * SNOVA_alpha * SNOVA_l2];
    for (size_t idx = 0; idx < (size_t)SNOVA_o * SNOVA_alpha; idx++) {
        h_gen_FqS(&Q1[idx * SNOVA_l2], &pkx.q1[idx * SNOVA_l]);
        h_gen_FqS(&Q2[idx * SNOVA_l2], &pkx.q2[idx * SNOVA_l]);
    }

    uint8_t sign_hashb[BYTES_HASH], hash_in_GF[GF16_HASH];
    shake_t hst;
    shake256_init(&hst);
#if HASH_PK
    uint8_t pkd[BYTES_PK_HASH];
    shake256(pkd, BYTES_PK_HASH, pk, BYTES_PK);
    shake_absorb(&hst, pkd, BYTES_PK_HASH);
#else
    shake_absorb(&hst, pk, SEED_LENGTH_PUBLIC);
#endif
    shake_absorb(&hst, digest, 64);
    shake_absorb(&hst, salt, BYTES_SALT);
    shake_finalize(&hst);
    shake_squeeze(sign_hashb, BYTES_HASH, &hst);
    h_expand_gf(hash_in_GF, sign_hashb, GF16_HASH);

    uint8_t gauss[SNOVA_o * SNOVA_lr][SNOVA_o * SNOVA_lr + 1];
    uint8_t solution[SNOVA_o * SNOVA_lr];
    uint8_t signature_in_GF[SNOVA_n * SNOVA_lr];
    uint8_t num_sign = 0;
    int flag_redo = 1;

    do {
        memset(gauss, 0, sizeof(gauss));
        memset(signature_in_GF, 0, sizeof(signature_in_GF));
        num_sign++;
        if (num_sign == 255) return -1;
        flag_redo = 0;

        /* Sample arbitrary public-derived vinegar without s_secret. */
        uint8_t vbytes[NUM_GEN_SEC_BYTES];
        shake_t vst;
        const char *tag = "SNOVA-17-PUBLIC-VINEGAR";
        shake256_init(&vst);
        shake_absorb(&vst, (const uint8_t *)tag, strlen(tag));
        shake_absorb(&vst, pk, SEED_LENGTH_PUBLIC);
        shake_absorb(&vst, digest, BYTES_DIGEST);
        shake_absorb(&vst, salt, BYTES_SALT);
        shake_absorb(&vst, &num_sign, 1);
        shake_finalize(&vst);
        shake_squeeze(vbytes, NUM_GEN_SEC_BYTES, &vst);
        h_expand_gf(signature_in_GF, vbytes, SNOVA_v * SNOVA_lr);

        uint8_t Fvv[SNOVA_o * SNOVA_lr];
        uint8_t sum_t0[SNOVA_m1 * SNOVA_l * SNOVA_v * SNOVA_lr];
        uint8_t sum_t1[SNOVA_m1 * SNOVA_l2 * SNOVA_r2];
        uint8_t whipped_sig[SNOVA_l * SNOVA_v * SNOVA_lr];
        memset(Fvv, 0, sizeof(Fvv));
        memset(sum_t0, 0, sizeof(sum_t0));
        memset(sum_t1, 0, sizeof(sum_t1));
        memset(whipped_sig, 0, sizeof(whipped_sig));

        for (int ab = 0; ab < SNOVA_l; ++ab)
            for (int ni = 0; ni < SNOVA_v; ++ni)
                for (int i1 = 0; i1 < SNOVA_l; i1++)
                    for (int j1 = 0; j1 < SNOVA_r; j1++)
                        for (int k1 = 0; k1 < SNOVA_l; k1++)
                            whipped_sig[(ab * SNOVA_v + ni) * SNOVA_lr + i1 * SNOVA_r + j1] =
                                h_add(whipped_sig[(ab * SNOVA_v + ni) * SNOVA_lr + i1 * SNOVA_r + j1],
                                      h_mul(gf_S[ab * SNOVA_l2 + i1 * SNOVA_l + k1],
                                            signature_in_GF[ni * SNOVA_lr + k1 * SNOVA_r + j1]));

        for (int mi = 0; mi < SNOVA_m1; ++mi) {
            for (int ni = 0; ni < SNOVA_v; ++ni)
                for (int b1 = 0; b1 < SNOVA_l; ++b1)
                    for (int nj = 0; nj < SNOVA_v; ++nj)
                        h_mul_add_lr(&sum_t0[((mi * SNOVA_l + b1) * SNOVA_v + ni) * SNOVA_lr],
                                     &P11[((mi * SNOVA_v + ni) * SNOVA_v + nj) * SNOVA_l2],
                                     &whipped_sig[(b1 * SNOVA_v + nj) * SNOVA_lr], SNOVA_l, SNOVA_l, SNOVA_r);
            for (int a1 = 0; a1 < SNOVA_l; ++a1)
                for (int b1 = 0; b1 < SNOVA_l; ++b1)
                    for (int ni = 0; ni < SNOVA_v; ++ni)
                        for (int i1 = 0; i1 < SNOVA_r; i1++)
                            for (int j1 = 0; j1 < SNOVA_r; j1++)
                                for (int k1 = 0; k1 < SNOVA_l; k1++)
                                    sum_t1[(mi * SNOVA_l2 + a1 * SNOVA_l + b1) * SNOVA_r2 + i1 * SNOVA_r + j1] =
                                        h_add(sum_t1[(mi * SNOVA_l2 + a1 * SNOVA_l + b1) * SNOVA_r2 + i1 * SNOVA_r + j1],
                                              h_mul(whipped_sig[(a1 * SNOVA_v + ni) * SNOVA_lr + k1 * SNOVA_r + i1],
                                                    sum_t0[((mi * SNOVA_l + b1) * SNOVA_v + ni) * SNOVA_lr + k1 * SNOVA_r + j1]));
        }

        for (int mi = 0; mi < SNOVA_o; ++mi)
            for (int alpha = 0; alpha < SNOVA_alpha; ++alpha) {
                int mi_p = i_prime(mi, alpha);
                uint8_t t1[SNOVA_r2] = {0}, t2[SNOVA_lr] = {0};
                for (int a1 = 0; a1 < SNOVA_l; ++a1) {
                    uint8_t sumb[SNOVA_r2] = {0};
                    for (int b1 = 0; b1 < SNOVA_l; ++b1)
                        for (int i1 = 0; i1 < SNOVA_r; i1++)
                            for (int j1 = 0; j1 < SNOVA_r; j1++)
                                sumb[i1 * SNOVA_r + j1] =
                                    h_add(sumb[i1 * SNOVA_r + j1],
                                          h_mul(sum_t1[(mi_p * SNOVA_l2 + a1 * SNOVA_l + b1) * SNOVA_r2 + i1 * SNOVA_r + j1],
                                                pkx.q2[(mi * SNOVA_alpha + alpha) * SNOVA_l + b1]));
                    for (int i1 = 0; i1 < SNOVA_r; i1++)
                        for (int j1 = 0; j1 < SNOVA_r; j1++)
                            t1[i1 * SNOVA_r + j1] =
                                h_add(t1[i1 * SNOVA_r + j1],
                                      h_mul(sumb[i1 * SNOVA_r + j1], pkx.q1[(mi * SNOVA_alpha + alpha) * SNOVA_l + a1]));
                }
                h_mul_add_lr(t2, t1, &pkx.Bm[(mi * SNOVA_alpha + alpha) * SNOVA_lr], SNOVA_r, SNOVA_r, SNOVA_l);
                h_mul_add_lr(&Fvv[mi * SNOVA_lr], &pkx.Am[(mi * SNOVA_alpha + alpha) * SNOVA_r2], t2, SNOVA_r, SNOVA_r, SNOVA_l);
            }

        for (int mi = 0; mi < SNOVA_o; ++mi)
            for (int i1 = 0; i1 < SNOVA_lr; i1++)
                gauss[mi * SNOVA_lr + i1][SNOVA_o * SNOVA_lr] = h_sub(hash_in_GF[mi * SNOVA_lr + i1], Fvv[mi * SNOVA_lr + i1]);

        uint8_t wF21[SNOVA_m1 * SNOVA_l * SNOVA_o * SNOVA_lr] = {0};
        uint8_t wF12[SNOVA_m1 * SNOVA_l * SNOVA_o * SNOVA_lr] = {0};
        for (int mi = 0; mi < SNOVA_m1; mi++) {
            for (int idx = 0; idx < SNOVA_o; idx++)
                for (int b1 = 0; b1 < SNOVA_l; ++b1)
                    for (int nj = 0; nj < SNOVA_v; ++nj)
                        h_mul_add_lr(&wF21[((mi * SNOVA_l + b1) * SNOVA_o + idx) * SNOVA_lr],
                                     &F21[((mi * SNOVA_o + idx) * SNOVA_v + nj) * SNOVA_l2],
                                     &whipped_sig[(b1 * SNOVA_v + nj) * SNOVA_lr], SNOVA_l, SNOVA_l, SNOVA_r);
            for (int idx = 0; idx < SNOVA_o; idx++)
                for (int b1 = 0; b1 < SNOVA_l; ++b1)
                    for (int nj = 0; nj < SNOVA_v; ++nj)
                        for (int i1 = 0; i1 < SNOVA_l; i1++)
                            for (int j1 = 0; j1 < SNOVA_r; j1++)
                                for (int k1 = 0; k1 < SNOVA_l; k1++)
                                    wF12[((mi * SNOVA_l + b1) * SNOVA_o + idx) * SNOVA_lr + i1 * SNOVA_r + j1] =
                                        h_add(wF12[((mi * SNOVA_l + b1) * SNOVA_o + idx) * SNOVA_lr + i1 * SNOVA_r + j1],
                                              h_mul(F12[((mi * SNOVA_v + nj) * SNOVA_o + idx) * SNOVA_l2 + k1 * SNOVA_l + i1],
                                                    whipped_sig[(b1 * SNOVA_v + nj) * SNOVA_lr + k1 * SNOVA_r + j1]));
        }

        for (int mi = 0; mi < SNOVA_o; mi++)
            for (int idx = 0; idx < SNOVA_o; idx++)
                for (int alpha = 0; alpha < SNOVA_alpha; alpha++) {
                    uint8_t t0[SNOVA_l2] = {0}, t1[SNOVA_lr] = {0}, X_tmp[SNOVA_l2] = {0};
                    int mi_p = i_prime(mi, alpha);
                    for (int b1 = 0; b1 < SNOVA_l; ++b1)
                        for (int i1 = 0; i1 < SNOVA_lr; i1++)
                            t1[i1] = h_add(t1[i1], h_mul(wF21[((mi_p * SNOVA_l + b1) * SNOVA_o + idx) * SNOVA_lr + i1],
                                                         pkx.q2[(mi * SNOVA_alpha + alpha) * SNOVA_l + b1]));
                    h_mul_add_lr(t0, t1, &pkx.Bm[(mi * SNOVA_alpha + alpha) * SNOVA_lr], SNOVA_l, SNOVA_r, SNOVA_l);
                    h_mul_add_lr(X_tmp, &Q1[(mi * SNOVA_alpha + alpha) * SNOVA_l2], t0, SNOVA_l, SNOVA_l, SNOVA_l);
                    for (int ti1 = 0; ti1 < SNOVA_r; ti1++)
                        for (int ti2 = 0; ti2 < SNOVA_l; ti2++)
                            for (int tj1 = 0; tj1 < SNOVA_l; tj1++)
                                for (int tj2 = 0; tj2 < SNOVA_r; tj2++) {
                                    int ti = ti1 * SNOVA_l + ti2, tj = tj1 * SNOVA_r + tj2;
                                    gauss[mi * SNOVA_lr + ti][idx * SNOVA_lr + tj] =
                                        h_add(gauss[mi * SNOVA_lr + ti][idx * SNOVA_lr + tj],
                                              h_mul(X_tmp[tj1 * SNOVA_l + ti2],
                                                    pkx.Am[(mi * SNOVA_alpha + alpha) * SNOVA_r2 + ti1 * SNOVA_r + tj2]));
                                }

                    uint8_t u0[SNOVA_lr] = {0}, u1[SNOVA_lr] = {0}, Y_tmp[SNOVA_lr] = {0};
                    for (int b1 = 0; b1 < SNOVA_l; ++b1)
                        for (int i1 = 0; i1 < SNOVA_l; i1++)
                            for (int j1 = 0; j1 < SNOVA_r; j1++)
                                u1[j1 * SNOVA_l + i1] =
                                    h_add(u1[j1 * SNOVA_l + i1],
                                          h_mul(wF12[((mi_p * SNOVA_l + b1) * SNOVA_o + idx) * SNOVA_lr + i1 * SNOVA_r + j1],
                                                pkx.q1[(mi * SNOVA_alpha + alpha) * SNOVA_l + b1]));
                    h_mul_add_lr(u0, &pkx.Am[(mi * SNOVA_alpha + alpha) * SNOVA_r2], u1, SNOVA_r, SNOVA_r, SNOVA_l);
                    h_mul_add_lr(Y_tmp, u0, &Q2[(mi * SNOVA_alpha + alpha) * SNOVA_l2], SNOVA_r, SNOVA_l, SNOVA_l);
                    for (int ti1 = 0; ti1 < SNOVA_r; ti1++)
                        for (int ti2 = 0; ti2 < SNOVA_l; ti2++)
                            for (int tj1 = 0; tj1 < SNOVA_l; tj1++)
                                for (int tj2 = 0; tj2 < SNOVA_r; tj2++) {
                                    int ti = ti1 * SNOVA_l + ti2, tj = tj1 * SNOVA_r + tj2;
                                    gauss[mi * SNOVA_lr + ti][idx * SNOVA_lr + tj] =
                                        h_add(gauss[mi * SNOVA_lr + ti][idx * SNOVA_lr + tj],
                                              h_mul(Y_tmp[ti1 * SNOVA_l + tj1],
                                                    pkx.Bm[(mi * SNOVA_alpha + alpha) * SNOVA_lr + tj2 * SNOVA_l + ti2]));
                                }
                }

        for (int i = 0; i < SNOVA_o * SNOVA_lr; ++i) {
            if (gauss[i][i] == 0) {
                for (int j = i + 1; j < SNOVA_o * SNOVA_lr; ++j)
                    if (gauss[j][i] != 0) {
                        for (int k = i; k < SNOVA_o * SNOVA_lr + 1; ++k) {
                            uint8_t t = gauss[i][k]; gauss[i][k] = gauss[j][k]; gauss[j][k] = t;
                        }
                        break;
                    }
            }
            if (gauss[i][i] == 0) { flag_redo = 1; break; }
            uint8_t inv = gf_invtab[gauss[i][i]];
            for (int k = i; k < SNOVA_o * SNOVA_lr + 1; ++k) gauss[i][k] = h_mul(gauss[i][k], inv);
            for (int j = i + 1; j < SNOVA_o * SNOVA_lr; ++j)
                if (gauss[j][i] != 0) {
                    uint8_t gji = gauss[j][i];
                    for (int k = i; k < SNOVA_o * SNOVA_lr + 1; ++k)
                        gauss[j][k] = h_sub(gauss[j][k], h_mul(gauss[i][k], gji));
                }
        }
        if (!flag_redo) {
            memset(solution, 0, sizeof(solution));
            for (int i = SNOVA_o * SNOVA_lr - 1; i >= 0; --i) {
                uint8_t sum = 0;
                for (int k = i + 1; k < SNOVA_o * SNOVA_lr; ++k)
                    sum = h_add(sum, h_mul(gauss[i][k], solution[k]));
                solution[i] = h_sub(gauss[i][SNOVA_o * SNOVA_lr], sum);
            }
            memcpy(signature_in_GF + SNOVA_v * SNOVA_lr, solution, SNOVA_o * SNOVA_lr);
            for (int index = 0; index < SNOVA_v; ++index)
                for (int mi = 0; mi < SNOVA_o; ++mi)
                    h_mul_add_lr(&signature_in_GF[index * SNOVA_lr], &T12[(index * SNOVA_o + mi) * SNOVA_l2],
                                 &solution[mi * SNOVA_lr], SNOVA_l, SNOVA_l, SNOVA_r);
        }
    } while (flag_redo);

    h_compress_gf(sm_out, signature_in_GF, SNOVA_n * SNOVA_lr);
    memcpy(sm_out + CRYPTO_BYTES - BYTES_SALT, salt, BYTES_SALT);
    memcpy(sm_out + CRYPTO_BYTES, m, mlen);
    *smlen_out = CRYPTO_BYTES + mlen;
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_cc() -> str | None:
    for cand in (os.environ.get("CC"), "cc", "gcc", "clang"):
        if cand and shutil.which(cand):
            return cand
    return None


def gen_S_powers_16(l: int) -> list[list[list[int]]]:
    def mm(A: list[list[int]], B: list[list[int]]) -> list[list[int]]:
        C = [[0] * l for _ in range(l)]
        for i in range(l):
            for k in range(l):
                for j in range(l):
                    C[i][j] ^= MULT16[A[i][k]][B[k][j]]
        return C

    I = [[1 if i == j else 0 for j in range(l)] for i in range(l)]
    S1 = [[8 - (i + j) for j in range(l)] for i in range(l)]
    if l == 5:
        S1[l - 1][l - 1] = 9
    pows = [I, S1]
    while len(pows) < l:
        pows.append(mm(S1, pows[-1]))
    return pows


def gen_S_powers_oddq(q: int, l: int) -> list[list[list[int]]]:
    q_params = {11: (0, 3, 6), 13: (2, 11, 3), 19: (1, 3, 15)}
    qa, qb, qc = q_params[q]

    def mm(A: list[list[int]], B: list[list[int]]) -> list[list[int]]:
        return [[sum(A[i][k] * B[k][j] for k in range(l)) % q for j in range(l)] for i in range(l)]

    I = [[1 if i == j else 0 for j in range(l)] for i in range(l)]
    S1 = [[(qa + i + j) & qb for j in range(l)] for i in range(l)]
    S1[l - 1][l - 1] = qc
    pows = [I, S1]
    while len(pows) < l:
        pows.append(mm(S1, pows[-1]))
    return pows


def gf16_rref(rows: list[bytearray], ncols: int) -> tuple[list[bytearray], list[int]]:
    M = [bytearray(r) for r in rows]
    nrows = len(M)
    tcols = len(M[0])
    piv_row = 0
    piv_cols: list[int] = []
    for col in range(ncols):
        sel = -1
        for r in range(piv_row, nrows):
            if M[r][col]:
                sel = r
                break
        if sel == -1:
            continue
        M[piv_row], M[sel] = M[sel], M[piv_row]
        rp = M[piv_row]
        inv_p = INV16[rp[col]]
        nz = []
        for c in range(col, tcols):
            val = rp[c]
            if val:
                if inv_p != 1:
                    val = MULT16[val][inv_p]
                    rp[c] = val
                nz.append((c, val))
        for r in range(nrows):
            if r != piv_row:
                f = M[r][col]
                if f:
                    rr = M[r]
                    mf = MULT16[f]
                    for c, vp in nz:
                        rr[c] ^= mf[vp]
        piv_cols.append(col)
        piv_row += 1
        if piv_row == ncols:
            break
    return M, piv_cols


def gfq_rref(rows: list[list[int]], ncols: int, q: int) -> tuple[list[list[int]], list[int]]:
    inv = [0] * q
    for x in range(1, q):
        inv[x] = pow(x, q - 2, q)
    M = [list(r) for r in rows]
    nrows = len(M)
    tcols = len(M[0])
    piv_row = 0
    piv_cols: list[int] = []
    for col in range(ncols):
        sel = -1
        for r in range(piv_row, nrows):
            if M[r][col] % q != 0:
                sel = r
                break
        if sel == -1:
            continue
        M[piv_row], M[sel] = M[sel], M[piv_row]
        rp = M[piv_row]
        ip = inv[rp[col] % q]
        nz = []
        for c in range(col, tcols):
            val = (rp[c] * ip) % q
            rp[c] = val
            if val:
                nz.append((c, val))
        for r in range(nrows):
            if r != piv_row:
                f = M[r][col] % q
                if f:
                    rr = M[r]
                    for c, vp in nz:
                        rr[c] = (rr[c] - f * vp) % q
        piv_cols.append(col)
        piv_row += 1
        if piv_row == ncols:
            break
    return M, piv_cols


def unpack_nibbles(buf: bytes, count: int) -> list[int]:
    out: list[int] = []
    for i in range(count // 2):
        b = buf[i]
        out.append(b & 0xF)
        out.append(b >> 4)
    if count & 1:
        out.append(buf[count // 2] & 0xF)
    return out


def unpack_oddq(data: bytes, q: int, num: int) -> list[int]:
    pack_gf, pack_bytes = PACK_PARAMS[q]
    num_bytes = (pack_bytes * num + pack_gf - 1) // pack_gf
    out: list[int] = []
    idx = 0
    while len(out) < num:
        val = 0
        i1 = 0
        while i1 < pack_bytes and idx < num_bytes:
            val ^= data[idx] << (8 * i1)
            idx += 1
            i1 += 1
        j1 = 0
        while j1 < pack_gf and len(out) < num:
            out.append(val % q)
            val //= q
            j1 += 1
    return out


def expand_t12coef_oddq(s_secret: bytes, q: int, count: int) -> list[int]:
    lim = (256 // q) * q
    xof = hashlib.shake_256(s_secret).digest(count * 3)
    out: list[int] = []
    for b in xof:
        if b < lim:
            out.append(b % q)
            if len(out) == count:
                return out
    raise RuntimeError("insufficient SHAKE256 output for rejection sampling")


def read_ref_params(name: str) -> tuple[int, int, int, int, int]:
    d: dict[str, int] = {}
    for line in (REF_TREE / name / "snova_params.h").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "#define" and parts[2].isdigit():
            d[parts[1]] = int(parts[2])
    return d["SNOVA_v"], d["SNOVA_o"], d["SNOVA_l"], d["SNOVA_r"], d["SNOVA_m1"]


def solve_cross_stream_gf16(
    v1: int, o1: int, r1: int, v2: int, o2: int, r2: int, l: int,
    u1: list[int], u2: list[int], same_profile_same_spub: bool = False,
) -> tuple[int, list[int]]:
    n_unk = max(v1 * o1 * l, v2 * o2 * l)
    S_pows = gen_S_powers_16(l)
    O1 = [u1[(v1 + mi) * l * r1 : (v1 + mi + 1) * l * r1] for mi in range(o1)]
    O2 = [u2[(v2 + mi) * l * r2 : (v2 + mi + 1) * l * r2] for mi in range(o2)]
    overlap = min(v1 * l * r1, v2 * l * r2)
    rows: list[bytearray] = []
    for pos in range(overlap):
        row = bytearray(n_unk + 1)
        idx1, rem1 = divmod(pos, l * r1)
        i1_1, j1_1 = divmod(rem1, r1)
        for mi in range(o1):
            base = (idx1 * o1 + mi) * l
            for a in range(l):
                Sa = S_pows[a]
                acc = 0
                for k1 in range(l):
                    acc ^= MULT16[Sa[i1_1][k1]][O1[mi][k1 * r1 + j1_1]]
                row[base + a] ^= acc
        idx2, rem2 = divmod(pos, l * r2)
        i1_2, j1_2 = divmod(rem2, r2)
        for mi in range(o2):
            base = (idx2 * o2 + mi) * l
            for a in range(l):
                Sa = S_pows[a]
                acc = 0
                for k1 in range(l):
                    acc ^= MULT16[Sa[i1_2][k1]][O2[mi][k1 * r2 + j1_2]]
                row[base + a] ^= acc
        row[n_unk] = u1[pos] ^ u2[pos]
        rows.append(row)
    M, piv = gf16_rref(rows, n_unk)
    sol = [0] * n_unk
    if len(piv) == n_unk:
        for i, col in enumerate(piv):
            sol[col] = M[i][n_unk]
    return len(piv), sol


def solve_s_pair_polar_gf16(
    v: int, o: int, l: int, r: int, m1: int, du: list[int], P_bytes: bytes,
) -> tuple[int, int, list[int]]:
    S_pows = gen_S_powers_16(l)
    n, lr, ol, l2 = v + o, l * r, o * l, l * l
    dO = [du[(v + mi) * lr : (v + mi + 1) * lr] for mi in range(o)]
    stage1_rows: list[bytearray] = []
    for i1 in range(l):
        for j1 in range(r):
            row = bytearray(ol + v)
            for mi in range(o):
                for a in range(l):
                    Sa = S_pows[a]
                    acc = 0
                    for k1 in range(l):
                        acc ^= MULT16[Sa[i1][k1]][dO[mi][k1 * r + j1]]
                    row[mi * l + a] = acc
            for idx in range(v):
                row[ol + idx] = du[idx * lr + i1 * r + j1]
            stage1_rows.append(row)

    M1, piv1 = gf16_rref(stage1_rows, ol)
    rank_sig = v * len(piv1)
    piv_set = set(piv1)
    free_cols = [c for c in range(ol) if c not in piv_set]
    k_free = len(free_cols)
    if k_free == 0:
        q_out = [0] * (v * ol)
        for idx in range(v):
            for r_i, p_c in enumerate(piv1):
                q_out[idx * ol + p_c] = M1[r_i][ol + idx]
        return rank_sig, v * ol, q_out

    q0 = [[0] * ol for _ in range(v)]
    for idx in range(v):
        for r_i, p_c in enumerate(piv1):
            q0[idx][p_c] = M1[r_i][ol + idx]
    B_null = [[0] * ol for _ in range(k_free)]
    for f_i, f_c in enumerate(free_cols):
        B_null[f_i][f_c] = 1
        for r_i, p_c in enumerate(piv1):
            B_null[f_i][p_c] = M1[r_i][f_c]

    T0 = [[[[0] * l for _ in range(l)] for _ in range(o)] for _ in range(v)]
    for idx in range(v):
        for mi in range(o):
            for a in range(l):
                qv = q0[idx][mi * l + a]
                if qv:
                    Sa = S_pows[a]
                    for i1 in range(l):
                        for c in range(l):
                            T0[idx][mi][i1][c] ^= MULT16[qv][Sa[i1][c]]
    Tnull = [[[[0] * l for _ in range(l)] for _ in range(o)] for _ in range(k_free)]
    for f_i in range(k_free):
        for mi in range(o):
            for a in range(l):
                bv = B_null[f_i][mi * l + a]
                if bv:
                    Sa = S_pows[a]
                    for i1 in range(l):
                        for c in range(l):
                            Tnull[f_i][mi][i1][c] ^= MULT16[bv][Sa[i1][c]]

    z_vecs: list[list[int]] = []
    for a in range(l):
        Sa = S_pows[a]
        for col in range(r):
            z = [0] * (n * l)
            for ni in range(n):
                blk = du[ni * lr : (ni + 1) * lr]
                for i1 in range(l):
                    acc = 0
                    for k1 in range(l):
                        acc ^= MULT16[Sa[i1][k1]][blk[k1 * r + col]]
                    z[ni * l + i1] = acc
            z_vecs.append(z)
            if len(z_vecs) >= 6:
                break
        if len(z_vecs) >= 6:
            break

    w_list: list[list[int]] = []
    for mi_p in range(m1):
        p_off_m = mi_p * n * n * l2
        for z in z_vecs:
            wL = [0] * (n * l)
            wR = [0] * (n * l)
            for ni in range(n):
                for nj in range(n):
                    blk_off = p_off_m + (ni * n + nj) * l2
                    for i1 in range(l):
                        zni = z[ni * l + i1]
                        for j1 in range(l):
                            pij = P_bytes[blk_off + i1 * l + j1]
                            if pij:
                                if zni:
                                    wL[nj * l + j1] ^= MULT16[zni][pij]
                                znj = z[nj * l + j1]
                                if znj:
                                    wR[ni * l + i1] ^= MULT16[pij][znj]
            w_list.append(wL)
            w_list.append(wR)

    n_alpha = v * k_free
    stage2_rows: list[bytearray] = []
    best_mi = max(
        range(o),
        key=lambda mi: sum(1 for f_i in range(k_free) for a in range(l) if B_null[f_i][mi * l + a]),
    )
    for w in w_list:
        for c in range(l):
            row = bytearray(n_alpha + 1)
            rhs = w[(v + best_mi) * l + c]
            for idx in range(v):
                for i1 in range(l):
                    wi = w[idx * l + i1]
                    if wi:
                        rhs ^= MULT16[wi][T0[idx][best_mi][i1][c]]
                        for f_i in range(k_free):
                            tn = Tnull[f_i][best_mi][i1][c]
                            if tn:
                                row[idx * k_free + f_i] ^= MULT16[wi][tn]
            row[n_alpha] = rhs
            stage2_rows.append(row)

    M2, piv2 = gf16_rref(stage2_rows, n_alpha)
    if len(piv2) < n_alpha:
        for w in w_list:
            for mi_o in range(o):
                if mi_o == best_mi:
                    continue
                for c in range(l):
                    row = bytearray(n_alpha + 1)
                    rhs = w[(v + mi_o) * l + c]
                    for idx in range(v):
                        for i1 in range(l):
                            wi = w[idx * l + i1]
                            if wi:
                                rhs ^= MULT16[wi][T0[idx][mi_o][i1][c]]
                                for f_i in range(k_free):
                                    tn = Tnull[f_i][mi_o][i1][c]
                                    if tn:
                                        row[idx * k_free + f_i] ^= MULT16[wi][tn]
                    row[n_alpha] = rhs
                    stage2_rows.append(row)
        M2, piv2 = gf16_rref(stage2_rows, n_alpha)

    alpha = [0] * n_alpha
    if len(piv2) == n_alpha:
        for i, col in enumerate(piv2):
            alpha[col] = M2[i][n_alpha]
    q_out = [0] * (v * ol)
    for idx in range(v):
        for j in range(ol):
            val = q0[idx][j]
            for f_i in range(k_free):
                val ^= MULT16[alpha[idx * k_free + f_i]][B_null[f_i][j]]
            q_out[idx * ol + j] = val
    return rank_sig, rank_sig + len(piv2), q_out


def make_domain_separated_snova_ref(src: str, tag: str) -> str:
    old_t12 = (
        "\tshake256_init(&state);\n"
        "\tshake_absorb(&state, seed, SEED_LENGTH_PRIVATE);\n"
        "\tshake_finalize(&state);"
    )
    new_t12 = (
        "\tshake256_init(&state);\n"
        f'\t{{ const char *ds_t12 = "SNOVA-T12:{tag}:"; shake_absorb(&state, (const uint8_t *)ds_t12, strlen(ds_t12)); }}\n'
        "\tshake_absorb(&state, seed - SEED_LENGTH_PUBLIC, SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE);\n"
        "\tshake_finalize(&state);"
    )
    old_vin = (
        "\t\tshake256_init(&v_instance);\n"
        "\t\tshake_absorb(&v_instance, seed + SEED_LENGTH_PUBLIC, SEED_LENGTH_PRIVATE);"
    )
    new_vin = (
        "\t\tshake256_init(&v_instance);\n"
        f'\t\t{{ const char *ds_v = "SNOVA-VIN:{tag}:"; shake_absorb(&v_instance, (const uint8_t *)ds_v, strlen(ds_v)); }}\n'
        "\t\tshake_absorb(&v_instance, seed, SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE);"
    )
    if src.count(old_t12) != 1 or src.count(old_vin) != 1:
        raise RuntimeError("unexpected expand_T12/vinegar block in snova_ref.c")
    return src.replace(old_t12, new_t12, 1).replace(old_vin, new_vin, 1)


def source_checks() -> tuple[dict[str, bool], dict[str, str], list[str]]:
    checks: dict[str, bool] = {}
    pinned: dict[str, str] = {}
    problems: list[str] = []

    ref_dirs = sorted(p for p in REF_TREE.iterdir() if p.is_dir())
    opt_dirs = sorted(p for p in OPT_TREE.iterdir() if p.is_dir())
    avx2_dirs = sorted(p for p in AVX2_TREE.iterdir() if p.is_dir())
    gfni_dirs = sorted(p for p in GFNI_TREE.iterdir() if p.is_dir())

    spec_hash = sha256_file(HERE / "SNOVA-spec.pdf")
    pinned["SNOVA-spec.pdf"] = spec_hash
    checks["pinned_spec_sha256"] = spec_hash == PINNED["SNOVA-spec.pdf"]

    all_snova_ref = {sha256_file(d / "snova_ref.c") for d in [*ref_dirs, GEN_TREE]}
    all_snova_h = {sha256_file(d / "snova.h") for d in [*ref_dirs, *opt_dirs, GEN_TREE]}
    all_sign_c = {sha256_file(d / "sign.c") for d in [*ref_dirs, *opt_dirs, GEN_TREE]}
    all_rect_h = {sha256_file(d / "src/snova_core/snova_rect.h") for d in [*avx2_dirs, *gfni_dirs]}
    all_rect_sign = {sha256_file(d / "src/snova_core/snova_rect_sign.h") for d in [*avx2_dirs, *gfni_dirs]}

    pinned["snova_ref.c"] = next(iter(all_snova_ref))
    pinned["snova.h"] = next(iter(all_snova_h))
    pinned["sign.c"] = next(iter(all_sign_c))
    pinned["avx2/snova_rect.h"] = next(iter(all_rect_h))
    pinned["avx2/snova_rect_sign.h"] = next(iter(all_rect_sign))

    checks["all_73_dirs_share_unseparated_derivations"] = (
        len(ref_dirs) == 18
        and len(opt_dirs) == 18
        and len(avx2_dirs) == 18
        and len(gfni_dirs) == 18
        and all_snova_ref == {PINNED["snova_ref.c"]}
        and all_snova_h == {PINNED["snova.h"]}
        and all_sign_c == {PINNED["sign.c"]}
        and all_rect_h == {PINNED["avx2/snova_rect.h"]}
        and all_rect_sign == {PINNED["avx2/snova_rect_sign.h"]}
    )
    if not checks["all_73_dirs_share_unseparated_derivations"] or not checks["pinned_spec_sha256"]:
        problems.append("pinned source/specification digest mismatch across the 73 SNOVA directories")
    return checks, pinned, problems


def run_experiments(cc: str, work: Path) -> tuple[dict[str, bool], dict[str, object], list[str]]:
    checks: dict[str, bool] = {}
    details: dict[str, object] = {}
    problems: list[str] = []

    helper_c = work / "helper.c"
    helper_c.write_text(HELPER_C, encoding="utf-8")

    ref_names = [
        "SNOVA_I_K", "SNOVA_I_B",
        "SNOVA_III_K", "SNOVA_III_B",
        "SNOVA_V_K", "SNOVA_V_B",
        "SNOVA_I_S", "SNOVA_I_S_AES",
        "SNOVA_III_S", "SNOVA_III_S_AES",
        "SNOVA_V_S", "SNOVA_V_S_AES",
    ]
    odd_specs = [
        ("A", 27, 4, 19, 4, 6, 5),
        ("D", 38, 5, 19, 4, 6, 7),
    ]

    # Domain-separated patched copies of SNOVA_I_K and SNOVA_I_B for remediation control
    ds_ik_c = work / "ds_snova_ref_ik.c"
    ds_ib_c = work / "ds_snova_ref_ib.c"
    ds_ik_c.write_text(
        make_domain_separated_snova_ref((REF_TREE / "SNOVA_I_K/snova_ref.c").read_text(encoding="utf-8"), "SNOVA_I_K"),
        encoding="utf-8",
    )
    ds_ib_c.write_text(
        make_domain_separated_snova_ref((REF_TREE / "SNOVA_I_B/snova_ref.c").read_text(encoding="utf-8"), "SNOVA_I_B"),
        encoding="utf-8",
    )

    compile_jobs: list[tuple[str, list[str], Path]] = []
    for name in ref_names:
        sdir = REF_TREE / name
        so_path = work / f"lib_{name}.so"
        srcs = [sdir / s for s in ("snova_ref.c", "symmetric_ref.c", "rng.c", "sign.c", "aes.c")]
        compile_jobs.append((
            name,
            [cc, "-O2", "-std=c11", "-fPIC", "-shared", "-Wl,-Bsymbolic", "-DSNOVA_REF=1",
             f"-I{sdir}", *[str(s) for s in srcs], str(helper_c), "-o", str(so_path)],
            so_path,
        ))
    for oname, v, o, q, l, r, m1 in odd_specs:
        so_path = work / f"lib_odd_{oname}.so"
        pdefs = [f"-DSNOVA_v={v}", f"-DSNOVA_o={o}", f"-DSNOVA_q={q}", f"-DSNOVA_l={l}",
                 f"-DSNOVA_r={r}", f"-DSNOVA_m1={m1}", f"-DSNOVA_NAME=snova_alt_{oname}"]
        srcs = [GEN_TREE / s for s in ("snova_ref.c", "symmetric_ref.c", "rng.c", "sign.c", "aes.c")]
        compile_jobs.append((
            f"ODD_{oname}",
            [cc, "-O2", "-std=c11", "-fPIC", "-shared", "-Wl,-Bsymbolic", "-DSNOVA_REF=1",
             "-DSNOVA_OPT=ref", f"-I{GEN_TREE}", *pdefs, *[str(s) for s in srcs], str(helper_c), "-o", str(so_path)],
            so_path,
        ))
    for ds_label, name, patched_c in [("DS_I_K", "SNOVA_I_K", ds_ik_c), ("DS_I_B", "SNOVA_I_B", ds_ib_c)]:
        sdir = REF_TREE / name
        so_path = work / f"lib_{ds_label}.so"
        srcs = [patched_c, *(sdir / s for s in ("symmetric_ref.c", "rng.c", "sign.c", "aes.c"))]
        compile_jobs.append((
            ds_label,
            [cc, "-O2", "-std=c11", "-fPIC", "-shared", "-Wl,-Bsymbolic", "-DSNOVA_REF=1",
             f"-I{sdir}", *[str(s) for s in srcs], str(helper_c), "-o", str(so_path)],
            so_path,
        ))

    def _compile(job: tuple[str, list[str], Path]) -> tuple[str, Path]:
        label, cmd, out = job
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"compile {label} failed: {res.stderr}")
        return label, out

    libs: dict[str, ctypes.CDLL] = {}
    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as pool:
        for label, out in pool.map(_compile, compile_jobs):
            libs[label] = ctypes.CDLL(str(out))

    def lib_sizes(lib: ctypes.CDLL) -> tuple[int, int, int]:
        pk_l, sk_l, sig_l = ctypes.c_size_t(), ctypes.c_size_t(), ctypes.c_size_t()
        lib.helper_sizes(ctypes.byref(pk_l), ctypes.byref(sk_l), ctypes.byref(sig_l))
        return pk_l.value, sk_l.value, sig_l.value

    def verify_fresh_with_q(lib: ctypes.CDLL, pk_buf: ctypes.Array, q_vec: list[int], tag: str) -> int:
        _, _, sig_l = lib_sizes(lib)
        fresh_m = f"fresh-unseen-message-for-{tag}".encode()
        fresh_salt = hashlib.shake_256(f"fresh-salt-{tag}".encode()).digest(16)
        q_arr = (ctypes.c_uint8 * len(q_vec))(*q_vec)
        sm_buf = (ctypes.c_uint8 * (sig_l + len(fresh_m)))()
        smlen = ctypes.c_size_t()
        rc_s = lib.helper_sign_from_recovered_q(pk_buf, q_arr, fresh_m, len(fresh_m), fresh_salt, sm_buf, ctypes.byref(smlen))
        if rc_s != 0:
            return rc_s
        return lib.helper_verify_sm(pk_buf, sm_buf, smlen.value, fresh_m, len(fresh_m))

    # 1. Cross-profile K/B at Categories I, III, V + distinct-s_public SNOVA_I_K/SNOVA_I_K
    stream_cases = [
        ("I_K_vs_I_B", "SNOVA_I_K", "SNOVA_I_B", False),
        ("I_K_distinct_spub", "SNOVA_I_K", "SNOVA_I_K", True),
        ("III_K_vs_III_B", "SNOVA_III_K", "SNOVA_III_B", False),
        ("V_K_vs_V_B", "SNOVA_V_K", "SNOVA_V_B", False),
    ]
    for case_id, n1, n2, distinct_spub in stream_cases:
        v1, o1, l1, r1, _ = read_ref_params(n1)
        v2, o2, l2, r2, _ = read_ref_params(n2)
        lib1, lib2 = libs[n1], libs[n2]
        pk1_l, sk1_l, sig1_l = lib_sizes(lib1)
        pk2_l, sk2_l, sig2_l = lib_sizes(lib2)
        s_sec = hashlib.shake_256(f"snova17-sec-{case_id}".encode()).digest(32)
        sp1 = hashlib.shake_256(f"snova17-pub1-{case_id}".encode()).digest(16)
        sp2 = hashlib.shake_256(f"snova17-pub2-{case_id}".encode()).digest(16) if distinct_spub else sp1
        pk1, sk1 = (ctypes.c_uint8 * pk1_l)(), (ctypes.c_uint8 * sk1_l)()
        pk2, sk2 = (ctypes.c_uint8 * pk2_l)(), (ctypes.c_uint8 * sk2_l)()
        lib1.helper_genkeys(pk1, sk1, sp1 + s_sec)
        lib2.helper_genkeys(pk2, sk2, sp2 + s_sec)

        n_unk = max(v1 * o1 * l1, v2 * o2 * l2)
        q_true = unpack_nibbles(hashlib.shake_256(s_sec).digest((n_unk + 1) // 2), n_unk)
        msg = f"matched-salt-msg-{case_id}".encode()
        recovered = False
        for s_try in range(12):
            salt = hashlib.shake_256(f"salt-{case_id}-{s_try}".encode()).digest(16)
            sig1, sig2 = (ctypes.c_uint8 * sig1_l)(), (ctypes.c_uint8 * sig2_l)()
            lib1.helper_sign_salted(sk1, sig1, msg, len(msg), salt)
            lib2.helper_sign_salted(sk2, sig2, msg, len(msg), salt)
            u1 = unpack_nibbles(bytes(sig1), (v1 + o1) * l1 * r1)
            u2 = unpack_nibbles(bytes(sig2), (v2 + o2) * l2 * r2)
            rank_c, q_rec = solve_cross_stream_gf16(v1, o1, r1, v2, o2, r2, l1, u1, u2)
            if q_rec == q_true:
                vrc1 = verify_fresh_with_q(lib1, pk1, q_rec[: v1 * o1 * l1], f"{case_id}-k1")
                vrc2 = verify_fresh_with_q(lib2, pk2, q_rec[: v2 * o2 * l2], f"{case_id}-k2")
                recovered = (vrc1 == 0 and vrc2 == 0)
                details[case_id] = {
                    "unknowns": n_unk, "rank": rank_c, "salt_try": s_try,
                    "exact_q_match": True, "fresh_verify_rc": [vrc1, vrc2],
                }
                break
        checks[f"recover_{case_id}"] = recovered
        if not recovered:
            problems.append(f"failed stream recovery on {case_id}")

    # 2. Polar oil-space single-pair 2-key completion across all three r < o _S levels
    polar_cases = [
        ("I_S_vs_I_S_AES", "SNOVA_I_S", "SNOVA_I_S_AES", False),
        ("I_S_distinct_spub", "SNOVA_I_S", "SNOVA_I_S", True),
        ("III_S_vs_III_S_AES", "SNOVA_III_S", "SNOVA_III_S_AES", False),
        ("V_S_vs_V_S_AES", "SNOVA_V_S", "SNOVA_V_S_AES", False),
    ]
    for case_id, n1, n2, distinct_spub in polar_cases:
        v, o, l, r, m1 = read_ref_params(n1)
        lib1, lib2 = libs[n1], libs[n2]
        pk_l, sk_l, sig_l = lib_sizes(lib1)
        s_sec = hashlib.shake_256(f"snova17-polar-{case_id}".encode()).digest(32)
        sp1 = hashlib.shake_256(f"snova17-ppub1-{case_id}".encode()).digest(16)
        sp2 = hashlib.shake_256(f"snova17-ppub2-{case_id}".encode()).digest(16) if distinct_spub else sp1
        pk1, sk1 = (ctypes.c_uint8 * pk_l)(), (ctypes.c_uint8 * sk_l)()
        pk2, sk2 = (ctypes.c_uint8 * pk_l)(), (ctypes.c_uint8 * sk_l)()
        lib1.helper_genkeys(pk1, sk1, sp1 + s_sec)
        lib2.helper_genkeys(pk2, sk2, sp2 + s_sec)

        n, lr, l2 = v + o, l * r, l * l
        n_unk = v * o * l
        q_true = unpack_nibbles(hashlib.shake_256(s_sec).digest((n_unk + 1) // 2), n_unk)
        P_raw = (ctypes.c_uint8 * (m1 * n * n * l2))()
        lib1.helper_pk_P(pk1, P_raw)
        P_bytes = bytes(P_raw)
        msg = f"polar-single-pair-msg-{case_id}".encode()

        recovered = False
        for s_try in range(12):
            salt = hashlib.shake_256(f"psalt-{case_id}-{s_try}".encode()).digest(16)
            sig1, sig2 = (ctypes.c_uint8 * sig_l)(), (ctypes.c_uint8 * sig_l)()
            lib1.helper_sign_salted(sk1, sig1, msg, len(msg), salt)
            lib2.helper_sign_salted(sk2, sig2, msg, len(msg), salt)
            u1 = unpack_nibbles(bytes(sig1), n * lr)
            u2 = unpack_nibbles(bytes(sig2), n * lr)
            du = [a ^ b for a, b in zip(u1, u2)]
            r_sig, r_full, q_rec = solve_s_pair_polar_gf16(v, o, l, r, m1, du, P_bytes)
            if q_rec == q_true:
                vrc1 = verify_fresh_with_q(lib1, pk1, q_rec, f"{case_id}-k1")
                vrc2 = verify_fresh_with_q(lib2, pk2, q_rec, f"{case_id}-k2")
                recovered = (r_sig == v * l * r and r_full == n_unk and vrc1 == 0 and vrc2 == 0)
                details[case_id] = {
                    "unknowns": n_unk, "rank_sig_only": r_sig, "rank_with_polar": r_full,
                    "salt_try": s_try, "exact_q_match": True, "fresh_verify_rc": [vrc1, vrc2],
                }
                break
        checks[f"polar_single_pair_{case_id}"] = recovered
        if not recovered:
            problems.append(f"failed polar single-pair recovery on {case_id}")

    # 3. Odd-characteristic Table 6 GF(19) Alternatives A (v=27,o=4) + D (v=38,o=5)
    libA, libD = libs["ODD_A"], libs["ODD_D"]
    pkA_l, skA_l, sigA_l = lib_sizes(libA)
    pkD_l, skD_l, sigD_l = lib_sizes(libD)
    s_sec_odd = hashlib.shake_256(b"snova17-oddq-A-D").digest(32)
    sp_odd = hashlib.shake_256(b"snova17-oddq-pub").digest(16)
    pkA, skA = (ctypes.c_uint8 * pkA_l)(), (ctypes.c_uint8 * skA_l)()
    pkD, skD = (ctypes.c_uint8 * pkD_l)(), (ctypes.c_uint8 * skD_l)()
    libA.helper_genkeys(pkA, skA, sp_odd + s_sec_odd)
    libD.helper_genkeys(pkD, skD, sp_odd + s_sec_odd)
    q_odd = 19
    n_unk_odd = 27 * 5 * 4  # 540 >= 432
    q_true_odd = expand_t12coef_oddq(s_sec_odd, q_odd, n_unk_odd)
    S_odd = gen_S_powers_oddq(q_odd, 4)
    odd_ok = False
    for s_try in range(12):
        salt = hashlib.shake_256(f"odd-salt-{s_try}".encode()).digest(16)
        sigA, sigD = (ctypes.c_uint8 * sigA_l)(), (ctypes.c_uint8 * sigD_l)()
        msg_odd = b"odd-q-A-D-related-key-message"
        libA.helper_sign_salted(skA, sigA, msg_odd, len(msg_odd), salt)
        libD.helper_sign_salted(skD, sigD, msg_odd, len(msg_odd), salt)
        uA = unpack_oddq(bytes(sigA), q_odd, (27 + 4) * 24)
        uD = unpack_oddq(bytes(sigD), q_odd, (38 + 5) * 24)
        OA = [uA[(27 + mi) * 24 : (27 + mi + 1) * 24] for mi in range(4)]
        OD = [uD[(38 + mi) * 24 : (38 + mi + 1) * 24] for mi in range(5)]
        rows_odd: list[list[int]] = []
        for pos in range(27 * 24):
            row_o = [0] * (n_unk_odd + 1)
            idx, rem = divmod(pos, 24)
            i1, j1 = divmod(rem, 6)
            for mi in range(4):
                base = (idx * 4 + mi) * 4
                for a in range(4):
                    Sa = S_odd[a]
                    acc = sum(Sa[i1][k1] * OA[mi][k1 * 6 + j1] for k1 in range(4)) % q_odd
                    row_o[base + a] = (row_o[base + a] + acc) % q_odd
            for mi in range(5):
                base = (idx * 5 + mi) * 4
                for a in range(4):
                    Sa = S_odd[a]
                    acc = sum(Sa[i1][k1] * OD[mi][k1 * 6 + j1] for k1 in range(4)) % q_odd
                    row_o[base + a] = (row_o[base + a] - acc) % q_odd
            row_o[n_unk_odd] = (uA[pos] - uD[pos]) % q_odd
            rows_odd.append(row_o)
        Mo, pivo = gfq_rref(rows_odd, n_unk_odd, q_odd)
        sol_o = [Mo[i][n_unk_odd] for i in range(len(pivo))] if len(pivo) == n_unk_odd else []
        if sol_o == q_true_odd:
            vrcA = verify_fresh_with_q(libA, pkA, sol_o[: 27 * 4 * 4], "oddq-A")
            odd_ok = (vrcA == 0)
            details["oddq_A_vs_D"] = {
                "field_q": 19, "unknowns": n_unk_odd, "rank": len(pivo),
                "salt_try": s_try, "exact_q_match": True, "fresh_verify_A_rc": vrcA,
            }
            break
    checks["oddq_gf19_A_vs_D_recovery"] = odd_ok
    if not odd_ok:
        problems.append("failed odd-q GF(19) A/D recovery")

    # 4. Controls on SNOVA_I_K / SNOVA_I_B
    libK, libB = libs["SNOVA_I_K"], libs["SNOVA_I_B"]
    pkK_l, skK_l, sigK_l = lib_sizes(libK)
    pkB_l, skB_l, sigB_l = lib_sizes(libB)
    sec1 = hashlib.shake_256(b"ctrl-sec-1").digest(32)
    sec2 = hashlib.shake_256(b"ctrl-sec-2").digest(32)
    pubc = hashlib.shake_256(b"ctrl-pub").digest(16)
    pkK, skK = (ctypes.c_uint8 * pkK_l)(), (ctypes.c_uint8 * skK_l)()
    pkB, skB = (ctypes.c_uint8 * pkB_l)(), (ctypes.c_uint8 * skB_l)()
    pkB_indep, skB_indep = (ctypes.c_uint8 * pkB_l)(), (ctypes.c_uint8 * skB_l)()
    libK.helper_genkeys(pkK, skK, pubc + sec1)
    libB.helper_genkeys(pkB, skB, pubc + sec1)
    libB.helper_genkeys(pkB_indep, skB_indep, pubc + sec2)
    q_ctrl_true = unpack_nibbles(hashlib.shake_256(sec1).digest(432 // 2), 432)

    msg_c = b"control-message"
    salt_a = hashlib.shake_256(b"ctrl-salt-a").digest(16)
    salt_b = hashlib.shake_256(b"ctrl-salt-b").digest(16)
    sigK_a, sigB_b, sigB_ind = (ctypes.c_uint8 * sigK_l)(), (ctypes.c_uint8 * sigB_l)(), (ctypes.c_uint8 * sigB_l)()
    libK.helper_sign_salted(skK, sigK_a, msg_c, len(msg_c), salt_a)
    libB.helper_sign_salted(skB, sigB_b, msg_c, len(msg_c), salt_b)
    libB.helper_sign_salted(skB_indep, sigB_ind, msg_c, len(msg_c), salt_a)

    # Control A: distinct salts
    _, q_bad_salt = solve_cross_stream_gf16(
        29, 3, 8, 27, 4, 6, 4,
        unpack_nibbles(bytes(sigK_a), 32 * 32),
        unpack_nibbles(bytes(sigB_b), 31 * 24),
    )
    rc_bad_salt = verify_fresh_with_q(libK, pkK, q_bad_salt[:348], "ctrl-bad-salt")
    checks["control_distinct_salts_fail"] = (q_bad_salt != q_ctrl_true and rc_bad_salt != 0)

    # Control B: independent s_secret
    _, q_bad_sec = solve_cross_stream_gf16(
        29, 3, 8, 27, 4, 6, 4,
        unpack_nibbles(bytes(sigK_a), 32 * 32),
        unpack_nibbles(bytes(sigB_ind), 31 * 24),
    )
    rc_bad_sec = verify_fresh_with_q(libK, pkK, q_bad_sec[:348], "ctrl-bad-sec")
    checks["control_distinct_s_secret_fail"] = (q_bad_sec != q_ctrl_true and rc_bad_sec != 0)

    # Control C: 1-nibble perturbed Q rejected by verifier
    q_pert = list(q_ctrl_true[:348])
    q_pert[0] ^= 0x1
    rc_pert = verify_fresh_with_q(libK, pkK, q_pert, "ctrl-perturbed-q")
    checks["control_perturbed_q_rejected"] = (rc_pert != 0)

    # Control D: domain-separated expand_T12 & vinegar prevent recovery under identical (s_secret, msg, salt)
    dsK, dsB = libs["DS_I_K"], libs["DS_I_B"]
    ds_pkK, ds_skK = (ctypes.c_uint8 * pkK_l)(), (ctypes.c_uint8 * skK_l)()
    ds_pkB, ds_skB = (ctypes.c_uint8 * pkB_l)(), (ctypes.c_uint8 * skB_l)()
    dsK.helper_genkeys(ds_pkK, ds_skK, pubc + sec1)
    dsB.helper_genkeys(ds_pkB, ds_skB, pubc + sec1)
    ds_sigK, ds_sigB = (ctypes.c_uint8 * sigK_l)(), (ctypes.c_uint8 * sigB_l)()
    dsK.helper_sign_salted(ds_skK, ds_sigK, msg_c, len(msg_c), salt_a)
    dsB.helper_sign_salted(ds_skB, ds_sigB, msg_c, len(msg_c), salt_a)
    _, q_ds = solve_cross_stream_gf16(
        29, 3, 8, 27, 4, 6, 4,
        unpack_nibbles(bytes(ds_sigK), 32 * 32),
        unpack_nibbles(bytes(ds_sigB), 31 * 24),
    )
    rc_ds = verify_fresh_with_q(dsK, ds_pkK, q_ds[:348], "ctrl-domain-sep")
    checks["control_domain_separated_derivation_prevents_recovery"] = (rc_ds != 0)

    for k in (
        "control_distinct_salts_fail",
        "control_distinct_s_secret_fail",
        "control_perturbed_q_rejected",
        "control_domain_separated_derivation_prevents_recovery",
    ):
        if not checks[k]:
            problems.append(f"control check failed: {k}")

    details["controls"] = {
        "distinct_salts_verify_rc": rc_bad_salt,
        "distinct_s_secret_verify_rc": rc_bad_sec,
        "perturbed_q_verify_rc": rc_pert,
        "domain_separated_verify_rc": rc_ds,
    }
    return checks, details, problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="optional JSON output path")
    args = parser.parse_args()

    cc = find_cc()
    if cc is None:
        print(f"SKIP {CANDIDATE}: no C11 compiler available")
        return 77

    t0 = time.monotonic()
    src_checks, pinned, problems = source_checks()
    with tempfile.TemporaryDirectory(prefix="snova17_") as tmp:
        exp_checks, details, exp_problems = run_experiments(cc, Path(tmp))
    problems.extend(exp_problems)
    all_checks = {**src_checks, **exp_checks}
    passed = all(all_checks.values()) and not problems

    report = {
        "id": CANDIDATE,
        "status": "PASS" if passed else "FAIL",
        "evidence": EVIDENCE,
        "compiler": cc,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "pinned_sha256": pinned,
        "checks": all_checks,
        "details": details,
        "problems": problems,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
