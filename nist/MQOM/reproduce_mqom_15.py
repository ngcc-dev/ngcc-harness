#!/usr/bin/env python3
"""Reproduce MQOM-15: specification Section 4.3's mseed-only presignature
masking remark permits offline birthday forgery 50 to 120 bits below target.

Checks:
  1. Pins MQOM-spec.pdf SHA-256 and verifies via pdftotext the verbatim §4.3
     mseed-only masking recommendation on physical p. 67 (printed p. 63) and
     Algorithm 44 masking all of data = Serialize(presig_id, salt, alpha_1, ckey)
     on physical p. 68 (printed p. 64).
  2. Pins sign_pre.c, sign_pre.h, sign.c, sample_challenge_sign.h,
     sample_challenge_verify.h, and all 18 mqom3_parameters_*.h headers across
     all 36 C directories (18 Reference_Implementation + 18 Optimized_Implementation),
     confirming shipped code masks presig_id (all MQOM3_PRESIG_DATA_SIZE bytes
     past rnd) and reading exact (lambda, tau, N, w, T_open, OT, w_tot) from
     every parameter header.
  3. Computes OT admissible-opening shares s = p_adm (s = 1 for all 9 CT sets):
       (a) Exact big-integer column-major inclusion-exclusion (Ryser orbits +
           CRT) for all 3 Category 1 OT parameter sets, cross-checked against
           the exact rational counts in anthropics/crypto-notes (000008).
       (b) Exact BAVC tree dynamic programming (uniform tau-subset distribution
           over the MQOM complete binary heap tree of tau*N leaves) across all
           9 OT sets (Categories 1, 3, and 5).
       (c) Deterministic 2,000,000-trial parallel C Monte Carlo running MQOM's
           exact column-major LargeGGMIsValidOpeningSet (idx[e] = tau*i*[e]+e)
           across all 9 OT sets, cross-checked against (a), (b), and each
           header's MQOM3_PARAM_GRIND_WTOT.
     Evaluates expected birthday forgery costs across all 18 parameter sets:
       M_exp = sqrt((pi/2) * N^tau * s),
       H_exp = M_exp * (3 + 1/s),
       A_exp = M_exp * 2^w / s.
  4. Live C runtime verification in a temporary directory:
       (a) Unmodified Reference_Implementation/mqom3_cat1_gf16_fast_ct and
           mqom3_cat1_gf16_fast_ot: confirms shipped Sign_Prepare masks
           presig_id (presig[32:64] != plaintext presig_id, unmasking with
           XOF(sk || rnd) recovers exact presig_id) and confirms splicing
           (sig_id_2, nonce_2) from a distinct non-colliding M_2 fails
           unmodified crypto_sign_verify (-1).
       (b) Reduced-challenge-space (256-state i* projection in temporary copies
           of sample_challenge_sign.h and sample_challenge_verify.h, leaving
           Sign_Prepare, Sign_Finalize, BLC_Commit_compact, BLC_Open_compact,
           BLC_Eval, Verify_default, Verify_memopt, Hash_1..Hash_4, XOF_5,
           XOF_6, and AES grinding w=9 completely unmodified) on both
           mqom3_cat1_gf16_fast_ct and mqom3_cat1_gf16_fast_ot: an offline
           attacker reading ONLY unmasked 32-byte presig_id finds distinct
           M_1 != M_2 with identical i* and distinct (sig_id, nonce), requests
           ONE honest crypto_sign_finalize on M_1 (wiping presig with zero
           reuse), replaces only (sig_id, nonce) with (sig_id_2, nonce_2), and
           produces a forged signature on M_2 accepted by BOTH Verify_default
           and Verify_memopt (0), while a non-colliding M_3 fails (-1).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler, make, or pdftotext).
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package_v3"
REF = PKG / "Reference_Implementation"
OPT = PKG / "Optimized_Implementation"
SPEC = HERE / "MQOM-spec.pdf"

CANDIDATE = "MQOM-15"
SPEC_SHA256 = "489942de99a8001b77f8abc46bf93524aeb4719c46f23f8f6cb139d9eaeaac45"

PINNED_SHARED = {
    "sign_pre.c": "17d74fc6fcb043f2807b80eebf1e9daf437df3aaeb96a61c69a602d6e26532b0",
    "sign_pre.h": "d7314c4f2526720e93c7f51311a35cfd876fba29eba3b2cf6cf07b786b233920",
    "sign.c": "c39565e40a87bbef179bb5b8eaef7bfed4f6c1526499bd1f550ab0451ff6b04c",
    "sample_challenge_sign.h": "26d904202841f16fef34585845db3e5740a7c7bb5b0f869ec43997405a4aecb7",
    "sample_challenge_verify.h": "2acc4655272e6b3ae724c35ba9d205a768ce766751f33328587ff5bd3cd21b68",
}

HEADER_SHA256 = {
    "cat1_gf16_fast_ct": "dc7418364b44c290ae4d2d35df808616c5c8bbd7a403f0a682a1c606e7b6bdeb",
    "cat1_gf16_fast_ot": "c7ee50b17401a0bd302e83a5b80e5f717a53ddae7d38c71e585ecd548328bc8a",
    "cat1_gf16_short_ct": "9311cbc1986b2f087d037c3c77cfcd41d17be8776377cd0e93a7ebe783f9af8a",
    "cat1_gf16_short_ot": "4d74325fb1052da91dbc73017dc9dd391d4b14d2d2d29bee92a1874148ba84db",
    "cat1_gf2_shorter_ct": "3a39c856b16fbb6c64c311ad0eeb5999a0247e1fdcf0e4baeeeb7dee39806281",
    "cat1_gf2_shorter_ot": "f9dd49402020203bb5fb54aa44a64410fdba56cb7f8540db81e5d8eaed7d8da1",
    "cat3_gf16_fast_ct": "6fa3003147c155f43b35ba1b22bf6cb01ce33840560dc92a97a33706f4c81f9b",
    "cat3_gf16_fast_ot": "458101730a518e8b1896a5d9bbbe8abc150f70b83bbd290df44696ca9f01a9c6",
    "cat3_gf16_short_ct": "d54e91168ae5bcb903fa03948271701f4cfc0dff479d6bee4d5201d882a9f404",
    "cat3_gf16_short_ot": "a0c658e52254c054dc1267a01f5f4cbdaab56316dd26ddc5acee0d4d4c14c87c",
    "cat3_gf2_shorter_ct": "37c9e579dd875cbbe79e00a4a5f3fdf3dd3ab5d9f67fc8afcdf7a57ca7aae67a",
    "cat3_gf2_shorter_ot": "f7c6549d014eaa01da58f29a231b5d8807adaea94b4c59535e9abb55c8364280",
    "cat5_gf16_fast_ct": "b3ca0d0f9cc7923f7650ed49eaa20d9cfbb16323c97c424f7577fc5eddc3ec2b",
    "cat5_gf16_fast_ot": "e4c35607ce6d54a68d6ada4e21f8ab2dfae3a6a886751bbd0b537331246d425d",
    "cat5_gf16_short_ct": "6f04fff1a052f7cac2e873f7cab731eafa88271d5c34e70e657c1ef2f99f6aca",
    "cat5_gf16_short_ot": "a5a486c3e7a7f9042dffc542e206ddbfaf902e0db2bd45868fee0cc57015eeca",
    "cat5_gf2_shorter_ct": "0a129fcef1310037b80c62764a6ea46a41ad37624f241e09d33ebf03c876725a",
    "cat5_gf2_shorter_ot": "7702beaee0be6a39448b3e9a6c5a82bb49aa2e5495c5cb497131bd142c629a47",
}

SPEC_MARKERS = {
    67: [
        "InAlgorithm44,wedescribeonepossiblemaskingmechanism,althoughanimplementermaysecurelyreplaceitwithanotherone,sincethemaskingproceduredoesnotaffecttheresultingsignature.",
        "Iflinkabilityisnotaconcern,itissufficienttomaskonlythemasterseedmseedcontainedinkey,sincealltheothercomponentsofthepre-signaturewilleventuallyberevealedaspartofthefinalsignature.",
    ],
    68: [
        "Algorithm44PreSign(sk)",
        "data←Serialize(presigid,salt,α1,ckey)",
        "mask←XOF(sk∥rnd,3λ+|α1|+|ckey|)",
        "maskeddata←data⊕mask",
        "Algorithm45FinalizeSign(sk,presig,msg)",
        "sigid←Hash4(presigid,msghash)",
        "(i∗,nonce)←SampleChallenge(sigid)",
        "opening←BLC.Open(key,i∗,α1)",
        "returnsig:=Serialize(sigid,salt,nonce,opening)",
    ],
}

# Exact admissible index-vector numerators for Category 1 OT (cross-checked
# against anthropics/crypto-notes 000008-threshold-mpc-in-the-head openings.out).
EXACT_CAT1_OT_NUMERATORS = {
    "cat1_gf16_fast_ot": 26181663387871275832925740579268354758622,
    "cat1_gf16_short_ot": 1743028987260112929251894205276324216832,
    "cat1_gf2_shorter_ot": 13097976312275595599226242789692694016,
}

# Reference 1-decimal Category 1 log2 counts (messages, hash, AES) from 000008 constants.py.
CRYPTO_NOTES_CAT1_LOG2 = {
    "cat1_gf16_fast_ct": (68.3, 70.3, 77.3),
    "cat1_gf16_short_ct": (66.3, 68.3, 74.3),
    "cat1_gf2_shorter_ct": (60.3, 62.3, 78.3),
    "cat1_gf16_fast_ot": (67.5, 70.1, 78.2),
    "cat1_gf16_short_ot": (65.5, 68.1, 75.1),
    "cat1_gf2_shorter_ot": (62.0, 68.7, 76.7),
}

MC_TRIALS = 2_000_000


C_EXACT_RYSER = r"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

static uint64_t powmod64(uint64_t a, uint64_t e, uint64_t p) {
    uint64_t r = 1;
    while (e) {
        if (e & 1) r = (uint64_t)(((__uint128_t)r * a) % p);
        a = (uint64_t)(((__uint128_t)a * a) % p);
        e >>= 1;
    }
    return r;
}

typedef struct { uint32_t pat; uint32_t size; int sign; } orbit_t;

static orbit_t *get_orbits(uint32_t tau, uint32_t *out_n) {
    uint32_t mask = (1U << tau) - 1U;
    uint8_t *seen = calloc(1U << tau, 1);
    orbit_t *orbs = malloc((1U << tau) * sizeof(orbit_t));
    uint32_t n = 0;
    for (uint32_t x = 0; x < (1U << tau); x++) {
        if (seen[x]) continue;
        uint32_t cur = x, cnt = 0;
        for (uint32_t r = 0; r < tau; r++) {
            if (!seen[cur]) { seen[cur] = 1; cnt++; }
            uint32_t neg = cur ^ mask;
            if (!seen[neg]) { seen[neg] = 1; cnt++; }
            cur = (cur >> 1) | ((cur & 1U) << (tau - 1));
        }
        orbs[n].pat = x;
        orbs[n].size = cnt;
        orbs[n].sign = (__builtin_popcount(x) & 1) ? -1 : 1;
        n++;
    }
    free(seen);
    *out_n = n;
    return orbs;
}

typedef struct {
    int is_perfect;
    int height;
    int start_rep;
    int left, right;
    int deg;
} node_op_t;

static int M_g, two_h_g, tau_g, max_h_g, n_ops_g;
static node_op_t ops_g[256];
static uint32_t P_g;
static uint64_t MU_g;
static uint32_t *PTS_g;
static int LEN_g;
static orbit_t *ORBS_g;
static uint32_t N_ORBS_g;
static uint32_t *WTS_g;
static int N_THREADS_g;

static inline uint32_t barrett_u64(uint64_t x, uint32_t p, uint64_t mu) {
    uint64_t q = (uint64_t)(((__uint128_t)x * mu) >> 64);
    uint64_t r = x - q * (uint64_t)p;
    if (r >= p) r -= p;
    if (r >= p) r -= p;
    return (uint32_t)r;
}

static uint32_t from_leaf_pos(uint32_t k) {
    return (k >= (uint32_t)two_h_g) ? (k - (uint32_t)two_h_g) : (k - (uint32_t)two_h_g + (uint32_t)M_g);
}

static int build_ops(uint32_t node) {
    uint32_t first = node, last = node;
    while (last < (uint32_t)M_g) {
        first = 2 * first;
        last = 2 * last + 1;
    }
    if (first < (uint32_t)M_g || last >= (uint32_t)(2 * M_g) || node == 1) {
        int l = build_ops(2 * node);
        int r = build_ops(2 * node + 1);
        int id = n_ops_g++;
        ops_g[id].is_perfect = 0;
        ops_g[id].left = l;
        ops_g[id].right = r;
        int d = ops_g[l].deg + ops_g[r].deg;
        ops_g[id].deg = d > tau_g ? tau_g : d;
        return id;
    } else {
        uint32_t sz = last - first + 1;
        int ht = 0;
        while ((1U << ht) < sz) ht++;
        if (ht > max_h_g) max_h_g = ht;
        int id = n_ops_g++;
        ops_g[id].is_perfect = 1;
        ops_g[id].height = ht;
        ops_g[id].start_rep = (int)(from_leaf_pos(first) % (uint32_t)tau_g);
        ops_g[id].deg = (sz > (uint32_t)tau_g) ? tau_g : (int)sz;
        return id;
    }
}

typedef struct { int tid; uint32_t *out; } worker_arg_t;

static void *worker(void *arg) {
    worker_arg_t *wa = (worker_arg_t *)arg;
    int tid = wa->tid, tau = tau_g, len = LEN_g;
    uint32_t p = P_g;
    uint64_t mu = MU_g;
    uint32_t *out = wa->out;
    memset(out, 0, (size_t)len * sizeof(uint32_t));

    int T1 = tau + 1;
    uint32_t *perf = malloc((size_t)(max_h_g + 1) * (size_t)tau * (size_t)T1 * sizeof(uint32_t));
    uint32_t *node_poly = malloc((size_t)n_ops_g * (size_t)T1 * sizeof(uint32_t));
    int root_id = n_ops_g - 1;

    for (uint32_t oi = (uint32_t)tid; oi < N_ORBS_g; oi += (uint32_t)N_THREADS_g) {
        uint32_t pat = ORBS_g[oi].pat, wt = WTS_g[oi];
        uint32_t sign_val[32];
        for (int r = 0; r < tau; r++) sign_val[r] = ((pat >> r) & 1U) ? (p - 1U) : 1U;
        for (int zi = 0; zi < len; zi++) {
            uint32_t z = PTS_g[zi];
            for (int r = 0; r < tau; r++) {
                uint32_t *dst = perf + (size_t)r * T1;
                dst[0] = 1;
                dst[1] = sign_val[r];
            }
            for (int ht = 1; ht <= max_h_g; ht++) {
                int half_deg = (1 << (ht - 1));
                if (half_deg > tau) half_deg = tau;
                int cur_deg = half_deg * 2;
                if (cur_deg > tau) cur_deg = tau;
                int shift = (1 << (ht - 1)) % tau;
                uint32_t *prev_base = perf + (size_t)(ht - 1) * tau * T1;
                uint32_t *cur_base  = perf + (size_t)ht * tau * T1;
                for (int r = 0; r < tau; r++) {
                    int r2 = r + shift;
                    if (r2 >= tau) r2 -= tau;
                    const uint32_t *L = prev_base + (size_t)r * T1;
                    const uint32_t *R = prev_base + (size_t)r2 * T1;
                    uint32_t *D = cur_base + (size_t)r * T1;
                    D[0] = 1;
                    for (int k = 1; k <= cur_deg; k++) {
                        int lo = k - half_deg;
                        if (lo < 0) lo = 0;
                        int hi = (k < half_deg) ? k : half_deg;
                        uint64_t acc = 0;
                        for (int j = lo; j <= hi; j++) acc += (uint64_t)L[j] * (uint64_t)R[k - j];
                        uint32_t s = barrett_u64(acc, p, mu);
                        D[k] = barrett_u64((uint64_t)s * z, p, mu);
                    }
                }
            }
            uint64_t sum_rot = 0;
            for (int rot = 0; rot < tau; rot++) {
                for (int id = 0; id < n_ops_g; id++) {
                    if (ops_g[id].is_perfect) continue;
                    int lid = ops_g[id].left, rid = ops_g[id].right;
                    const uint32_t *L = ops_g[lid].is_perfect
                        ? (perf + ((size_t)ops_g[lid].height * tau + (size_t)((ops_g[lid].start_rep + rot) % tau)) * T1)
                        : (node_poly + (size_t)lid * T1);
                    const uint32_t *R = ops_g[rid].is_perfect
                        ? (perf + ((size_t)ops_g[rid].height * tau + (size_t)((ops_g[rid].start_rep + rot) % tau)) * T1)
                        : (node_poly + (size_t)rid * T1);
                    int dl = ops_g[lid].deg, dr = ops_g[rid].deg, dc = ops_g[id].deg;
                    uint32_t *D = node_poly + (size_t)id * T1;
                    if (id == root_id) {
                        int lo = tau - dr;
                        if (lo < 0) lo = 0;
                        int hi = (tau < dl) ? tau : dl;
                        uint64_t acc = 0;
                        for (int j = lo; j <= hi; j++) acc += (uint64_t)L[j] * (uint64_t)R[tau - j];
                        uint32_t s = barrett_u64(acc, p, mu);
                        sum_rot += barrett_u64((uint64_t)s * z, p, mu);
                    } else {
                        D[0] = 1;
                        for (int k = 1; k <= dc; k++) {
                            int lo = k - dr;
                            if (lo < 0) lo = 0;
                            int hi = (k < dl) ? k : dl;
                            uint64_t acc = 0;
                            for (int j = lo; j <= hi; j++) acc += (uint64_t)L[j] * (uint64_t)R[k - j];
                            uint32_t s = barrett_u64(acc, p, mu);
                            D[k] = barrett_u64((uint64_t)s * z, p, mu);
                        }
                    }
                }
            }
            uint32_t sr = barrett_u64(sum_rot, p, mu);
            uint32_t term = barrett_u64((uint64_t)sr * wt, p, mu);
            uint32_t nv = out[zi] + term;
            out[zi] = (nv >= p) ? (nv - p) : nv;
        }
    }
    free(perf);
    free(node_poly);
    return NULL;
}

int main(int argc, char **argv) {
    tau_g = atoi(argv[1]);
    int logN = atoi(argv[2]);
    P_g = (uint32_t)strtoul(argv[3], NULL, 10);
    uint64_t g = strtoull(argv[4], NULL, 10);
    LEN_g = atoi(argv[5]);
    N_THREADS_g = atoi(argv[6]);
    if (N_THREADS_g < 1) N_THREADS_g = 1;
    if (N_THREADS_g > 32) N_THREADS_g = 32;
    MU_g = (uint64_t)((((__uint128_t)1) << 64) / P_g);

    M_g = tau_g * (1 << logN);
    int h = 0;
    while ((1 << h) < M_g) h++;
    two_h_g = 1 << h;
    n_ops_g = 0;
    max_h_g = 0;
    build_ops(1);

    PTS_g = malloc((size_t)LEN_g * sizeof(uint32_t));
    for (int j = 0; j < LEN_g; j++) {
        PTS_g[j] = (uint32_t)powmod64(g, (uint64_t)j * (P_g - 1) / (uint64_t)LEN_g, P_g);
    }
    ORBS_g = get_orbits((uint32_t)tau_g, &N_ORBS_g);
    uint64_t denom = ((uint64_t)tau_g * (1ULL << tau_g) % P_g) * (uint64_t)LEN_g % P_g;
    uint64_t scale = powmod64(denom, P_g - 2, P_g);
    WTS_g = malloc(N_ORBS_g * sizeof(uint32_t));
    for (uint32_t i = 0; i < N_ORBS_g; i++) {
        uint64_t s = (uint64_t)ORBS_g[i].size * scale % P_g;
        WTS_g[i] = (uint32_t)((ORBS_g[i].sign < 0) ? ((P_g - s) % P_g) : s);
    }

    pthread_t th[32];
    worker_arg_t wa[32];
    for (int t = 0; t < N_THREADS_g; t++) {
        wa[t].tid = t;
        wa[t].out = malloc((size_t)LEN_g * sizeof(uint32_t));
        pthread_create(&th[t], NULL, worker, &wa[t]);
    }
    uint64_t *vals = calloc((size_t)LEN_g, sizeof(uint64_t));
    for (int t = 0; t < N_THREADS_g; t++) {
        pthread_join(th[t], NULL);
        for (int zi = 0; zi < LEN_g; zi++) vals[zi] = (vals[zi] + wa[t].out[zi]) % P_g;
        free(wa[t].out);
    }
    for (int c = 0; c < LEN_g; c++) {
        uint64_t res = 0;
        for (int j = 0; j < LEN_g; j++) {
            int idx = ((-j * (c + tau_g - 1)) % LEN_g + LEN_g) % LEN_g;
            res = (res + vals[j] * (uint64_t)PTS_g[idx]) % P_g;
        }
        printf("%llu%c", (unsigned long long)res, (c + 1 == LEN_g) ? '\n' : ' ');
    }
    return 0;
}
"""


C_OT_DP_AND_MC = r"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <pthread.h>

/* 1) Exact BAVC tree DP for uniform tau-subset of M = tau*N leaves in MQOM heap tree.
 *    Computes P(cover_size <= T_open) in normalized double precision (~1e-15). */
#define MAX_TAU 40
#define MAX_HN 700
#define MAX_MEMO 64

typedef struct {
    uint32_t m, ml, mr;
    int max_k;
    int max_hn[MAX_TAU + 1];
    double *prob[MAX_TAU + 1]; /* prob[k][hn] */
} dp_node_t;

typedef struct {
    uint32_t M, tau;
    dp_node_t memo[MAX_MEMO];
    int n_memo;
} dp_ctx_t;

static uint32_t subtree_leaves(uint32_t v, uint32_t M) {
    uint32_t lo = v, hi = v;
    while (hi < M) { lo <<= 1; hi = (hi << 1) | 1U; }
    if (lo >= M) return hi - lo + 1U;
    return (hi - M + 1U) + 2U * (M - lo);
}

static double hypergeom_prob(uint32_t ml, uint32_t mr, uint32_t k, uint32_t k1) {
    uint32_t m = ml + mr, k2 = k - k1;
    double logp = lgamma((double)ml + 1.0) - lgamma((double)k1 + 1.0) - lgamma((double)(ml - k1) + 1.0)
                + lgamma((double)mr + 1.0) - lgamma((double)k2 + 1.0) - lgamma((double)(mr - k2) + 1.0)
                - (lgamma((double)m + 1.0) - lgamma((double)k + 1.0) - lgamma((double)(m - k) + 1.0));
    return exp(logp);
}

static const dp_node_t *solve_dp(dp_ctx_t *ctx, uint32_t v) {
    uint32_t m = (v >= ctx->M) ? 1U : subtree_leaves(v, ctx->M);
    uint32_t ml = (v >= ctx->M) ? 0U : subtree_leaves(2U * v, ctx->M);
    uint32_t mr = (v >= ctx->M) ? 0U : subtree_leaves(2U * v + 1U, ctx->M);
    for (int i = 0; i < ctx->n_memo; i++) {
        if (ctx->memo[i].m == m && ctx->memo[i].ml == ml && ctx->memo[i].mr == mr) {
            return &ctx->memo[i];
        }
    }
    const dp_node_t *L = NULL, *R = NULL;
    if (m > 1U) {
        L = solve_dp(ctx, 2U * v);
        R = solve_dp(ctx, 2U * v + 1U);
    }
    dp_node_t *nd = &ctx->memo[ctx->n_memo++];
    nd->m = m; nd->ml = ml; nd->mr = mr;
    nd->max_k = (m < ctx->tau) ? (int)m : (int)ctx->tau;
    for (int k = 0; k <= nd->max_k; k++) {
        nd->prob[k] = calloc(MAX_HN, sizeof(double));
        nd->max_hn[k] = 0;
    }
    nd->prob[0][0] = 1.0;
    if (m == 1U) {
        nd->prob[1][1] = 1.0;
        nd->max_hn[1] = 1;
        return nd;
    }
    for (int k = 1; k <= nd->max_k; k++) {
        int k1_lo = (k > R->max_k) ? (k - R->max_k) : 0;
        int k1_hi = (k < L->max_k) ? k : L->max_k;
        int best_hn = 0;
        for (int k1 = k1_lo; k1 <= k1_hi; k1++) {
            int k2 = k - k1;
            double w = hypergeom_prob(ml, mr, (uint32_t)k, (uint32_t)k1);
            if (w <= 0.0) continue;
            int h1_max = L->max_hn[k1], h2_max = R->max_hn[k2];
            const double *p1 = L->prob[k1], *p2 = R->prob[k2];
            double *dst = nd->prob[k];
            for (int h1 = 0; h1 <= h1_max; h1++) {
                double a = w * p1[h1];
                if (a == 0.0) continue;
                for (int h2 = 0; h2 <= h2_max; h2++) {
                    double b = p2[h2];
                    if (b == 0.0) continue;
                    int hn = h1 + h2 + 1;
                    dst[hn] += a * b;
                    if (hn > best_hn) best_hn = hn;
                }
            }
        }
        nd->max_hn[k] = best_hn;
    }
    return nd;
}

static double run_tree_dp(uint32_t tau, uint32_t logN, uint32_t topen) {
    dp_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.M = tau * (1U << logN);
    ctx.tau = tau;
    const dp_node_t *root = solve_dp(&ctx, 1U);
    int hn_lim = (int)topen + 2 * (int)tau - 1;
    if (hn_lim > root->max_hn[tau]) hn_lim = root->max_hn[tau];
    double s = 0.0;
    for (int hn = 0; hn <= hn_lim; hn++) s += root->prob[tau][hn];
    for (int i = 0; i < ctx.n_memo; i++) {
        for (int k = 0; k <= ctx.memo[i].max_k; k++) free(ctx.memo[i].prob[k]);
    }
    return s;
}

/* 2) Deterministic parallel Monte Carlo running MQOM's exact column-major
 *    LargeGGMIsValidOpeningSet (idx[e] = tau * i_star[e] + e). */
typedef struct {
    char name[64];
    uint32_t tau, logN, topen;
    uint64_t trials, seed;
    uint64_t pass;
    double dp_share;
} job_t;

static void *run_job(void *arg) {
    job_t *j = (job_t *)arg;
    j->dp_share = run_tree_dp(j->tau, j->logN, j->topen);

    uint64_t s0 = j->seed ^ 0x9e3779b97f4a7c15ULL;
    uint64_t s1 = (j->seed * 0xbf58476d1ce4e5b9ULL) ^ 0x94d049bb133111ebULL;
    uint32_t tau = j->tau, N = 1U << j->logN, M = tau * N;
    uint32_t h = 0; while ((1U << h) < M) h++;
    uint32_t two_h = 1U << h, nb_deep = 2U * M - two_h, maskN = N - 1U;
    uint32_t topen = j->topen;
    uint64_t pass = 0;
    uint32_t sorted[64], lp[32];

    for (uint64_t t = 0; t < j->trials; t++) {
        for (uint32_t e = 0; e < tau; e++) {
            uint64_t a = s0, b = s1;
            s0 = b;
            a ^= a << 23;
            s1 = a ^ b ^ (a >> 18) ^ (b >> 5);
            uint32_t i_star = (uint32_t)((s1 + b) & maskN);
            sorted[e] = tau * i_star + e;
        }
        for (uint32_t e = 1; e < tau; e++) {
            uint32_t key = sorted[e];
            int32_t k = (int32_t)e - 1;
            while (k >= 0 && sorted[k] > key) { sorted[k + 1] = sorted[k]; k--; }
            sorted[k + 1] = key;
        }
        for (uint32_t d = 0; d <= h; d++) lp[d] = 0;
        uint32_t nb_hidden = 0;
        for (uint32_t e = 0; e < tau; e++) {
            uint32_t idx = sorted[e];
            uint32_t node_idx, depth;
            if (idx < nb_deep) { node_idx = two_h + idx; depth = h; }
            else { node_idx = two_h + idx - M; depth = h - 1; }
            int32_t mp = (int32_t)depth;
            while (mp >= 0 && lp[mp] != node_idx) { lp[mp] = node_idx; node_idx >>= 1; mp--; }
            nb_hidden += depth - (uint32_t)(mp + 1) + 1;
        }
        if ((int32_t)nb_hidden - 2 * (int32_t)tau + 1 <= (int32_t)topen) pass++;
    }
    j->pass = pass;
    return NULL;
}

int main(int argc, char **argv) {
    /* args: trials name tau logN topen ... */
    uint64_t trials = strtoull(argv[1], NULL, 10);
    int n = (argc - 2) / 4;
    job_t jobs[16];
    pthread_t th[16];
    for (int i = 0; i < n; i++) {
        snprintf(jobs[i].name, sizeof(jobs[i].name), "%s", argv[2 + 4 * i]);
        jobs[i].tau = (uint32_t)atoi(argv[3 + 4 * i]);
        jobs[i].logN = (uint32_t)atoi(argv[4 + 4 * i]);
        jobs[i].topen = (uint32_t)atoi(argv[5 + 4 * i]);
        jobs[i].trials = trials;
        jobs[i].seed = 101ULL + (uint64_t)i;
        jobs[i].pass = 0;
        jobs[i].dp_share = 0.0;
        pthread_create(&th[i], NULL, run_job, &jobs[i]);
    }
    for (int i = 0; i < n; i++) pthread_join(th[i], NULL);
    printf("{");
    for (int i = 0; i < n; i++) {
        double mc_p = (double)jobs[i].pass / (double)trials;
        double mc_se = sqrt(mc_p * (1.0 - mc_p) / (double)trials);
        printf("%s\"%s\": {\"dp_share\": %.12f, \"mc_pass\": %llu, \"mc_trials\": %llu, \"mc_share\": %.12f, \"mc_se\": %.12f}",
               i ? ", " : "", jobs[i].name, jobs[i].dp_share,
               (unsigned long long)jobs[i].pass, (unsigned long long)trials, mc_p, mc_se);
    }
    printf("}\n");
    return 0;
}
"""


UNMODIFIED_DRIVER_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "mqom3_parameters.h"
#include "sign.h"
#include "sign_pre.h"
#include "xof.h"
#include "domain_separation.h"
#include "sample_challenge_sign.h"

static uint64_t prng_st = 0x9e3779b97f4a7c15ULL;
int randombytes(unsigned char *x, unsigned long long n) {
    while (n--) {
        prng_st ^= prng_st << 13;
        prng_st ^= prng_st >> 7;
        prng_st ^= prng_st << 17;
        *x++ = (unsigned char)(prng_st >> 24);
    }
    return 0;
}

static int compute_sig_id(const uint8_t presig_id[MQOM3_PARAM_DIGEST_SIZE],
                          const uint8_t *msg, size_t mlen,
                          uint8_t sig_id[MQOM3_PARAM_DIGEST_SIZE]) {
    uint8_t msg_hash[MQOM3_PARAM_DIGEST_SIZE];
    xof_context ctx = { 0 };
    if (xof_init(&ctx) != 0) return -1;
    if (xof_update(&ctx, (const uint8_t *)DOMAIN_SEP_MSGDIGEST, 1) != 0) return -1;
    if (xof_update(&ctx, msg, mlen) != 0) return -1;
    if (xof_squeeze(&ctx, msg_hash, MQOM3_PARAM_DIGEST_SIZE) != 0) return -1;
    xof_clean_ctx(&ctx);

    memset(&ctx, 0, sizeof(ctx));
    if (xof_init(&ctx) != 0) return -1;
    if (xof_update(&ctx, (const uint8_t *)DOMAIN_SEP_SIGID, 1) != 0) return -1;
    if (xof_update(&ctx, presig_id, MQOM3_PARAM_DIGEST_SIZE) != 0) return -1;
    if (xof_update(&ctx, msg_hash, MQOM3_PARAM_DIGEST_SIZE) != 0) return -1;
    if (xof_squeeze(&ctx, sig_id, MQOM3_PARAM_DIGEST_SIZE) != 0) return -1;
    xof_clean_ctx(&ctx);
    return 0;
}

int main(void) {
    uint8_t pk[MQOM3_PK_SIZE], sk[MQOM3_SK_SIZE];
    uint8_t presig[MQOM3_PRESIG_SIZE], mask[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t plain_presig_id[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t sig1[MQOM3_SIG_SIZE], sig_splice[MQOM3_SIG_SIZE];
    unsigned long long sl1 = 0;

    if (crypto_sign_keypair(pk, sk) != 0) return 2;
    if (crypto_sign_prepare(presig, sk) != 0) return 3;

    /* Independently unmask presig_id using XOF(sk || presig[0..31]) */
    xof_context ctx = { 0 };
    if (xof_init(&ctx) != 0) return 4;
    if (xof_update(&ctx, sk, MQOM3_SK_SIZE) != 0) return 4;
    if (xof_update(&ctx, &presig[0], MQOM3_PARAM_PRESIGN_RND_SIZE) != 0) return 4;
    if (xof_squeeze(&ctx, mask, MQOM3_PARAM_DIGEST_SIZE) != 0) return 4;
    xof_clean_ctx(&ctx);

    for (size_t i = 0; i < MQOM3_PARAM_DIGEST_SIZE; i++) {
        plain_presig_id[i] = presig[MQOM3_PARAM_PRESIGN_RND_SIZE + i] ^ mask[i];
    }
    int presig_id_is_masked = (memcmp(&presig[MQOM3_PARAM_PRESIGN_RND_SIZE],
                                      plain_presig_id, MQOM3_PARAM_DIGEST_SIZE) != 0);

    const uint8_t m1[] = "MQOM-15 unmodified honest message 1";
    const uint8_t m2[] = "MQOM-15 unmodified non-colliding message 2";
    int r_fin = crypto_sign_finalize(sig1, &sl1, m1, sizeof(m1) - 1, sk, presig);
    int v_honest = (r_fin == 0) ? crypto_sign_verify(sig1, sl1, m1, sizeof(m1) - 1, pk) : -2;

    uint8_t exp_sig_id1[MQOM3_PARAM_DIGEST_SIZE], sig_id2[MQOM3_PARAM_DIGEST_SIZE];
    if (compute_sig_id(plain_presig_id, m1, sizeof(m1) - 1, exp_sig_id1) != 0) return 5;
    if (compute_sig_id(plain_presig_id, m2, sizeof(m2) - 1, sig_id2) != 0) return 5;
    int unmasked_matches_sig1 = (memcmp(exp_sig_id1, &sig1[0], MQOM3_PARAM_DIGEST_SIZE) == 0);

    /* Non-colliding control: derive (i_star_2, nonce_2) for m2 and splice into sig1 */
    uint16_t is1[MQOM3_PARAM_TAU], is2[MQOM3_PARAM_TAU];
    uint8_t nonce1_check[4], nonce2[4];
    if (SampleChallenge(exp_sig_id1, is1, nonce1_check) != 0) return 6;
    if (SampleChallenge(sig_id2, is2, nonce2) != 0) return 6;
    int istar_diff = (memcmp(is1, is2, sizeof(is1)) != 0);

    memcpy(sig_splice, sig1, MQOM3_SIG_SIZE);
    memcpy(&sig_splice[0], sig_id2, MQOM3_PARAM_DIGEST_SIZE);
    memcpy(&sig_splice[MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE], nonce2, 4);
    int v_splice_default = Verify_default(pk, m2, sizeof(m2) - 1, sig_splice);
    int v_splice_memopt  = Verify_memopt(pk, m2, sizeof(m2) - 1, sig_splice);

    printf("{"
           "\"label\": \"%s\", "
           "\"presig_id_is_masked_in_storage\": %s, "
           "\"unmasked_presig_id_matches_sig1_hash4\": %s, "
           "\"honest_finalize_ret\": %d, "
           "\"honest_verify_ret\": %d, "
           "\"control_istar_distinct\": %s, "
           "\"control_noncolliding_verify_default\": %d, "
           "\"control_noncolliding_verify_memopt\": %d"
           "}\n",
           MQOM3_PARAM_LABEL,
           presig_id_is_masked ? "true" : "false",
           unmasked_matches_sig1 ? "true" : "false",
           r_fin, v_honest,
           istar_diff ? "true" : "false",
           v_splice_default, v_splice_memopt);
    return 0;
}
"""


REDUCED_FORGERY_DRIVER_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "mqom3_parameters.h"
#include "sign.h"
#include "sign_pre.h"
#include "xof.h"
#include "domain_separation.h"
#include "sample_challenge_sign.h"

static uint64_t prng_st = 0x243f6a8885a308d3ULL;
int randombytes(unsigned char *x, unsigned long long n) {
    while (n--) {
        prng_st ^= prng_st << 13;
        prng_st ^= prng_st >> 7;
        prng_st ^= prng_st << 17;
        *x++ = (unsigned char)(prng_st >> 24);
    }
    return 0;
}

static int compute_sig_id(const uint8_t presig_id[MQOM3_PARAM_DIGEST_SIZE],
                          const uint8_t *msg, size_t mlen,
                          uint8_t sig_id[MQOM3_PARAM_DIGEST_SIZE]) {
    uint8_t msg_hash[MQOM3_PARAM_DIGEST_SIZE];
    xof_context ctx = { 0 };
    if (xof_init(&ctx) != 0) return -1;
    if (xof_update(&ctx, (const uint8_t *)DOMAIN_SEP_MSGDIGEST, 1) != 0) return -1;
    if (xof_update(&ctx, msg, mlen) != 0) return -1;
    if (xof_squeeze(&ctx, msg_hash, MQOM3_PARAM_DIGEST_SIZE) != 0) return -1;
    xof_clean_ctx(&ctx);

    memset(&ctx, 0, sizeof(ctx));
    if (xof_init(&ctx) != 0) return -1;
    if (xof_update(&ctx, (const uint8_t *)DOMAIN_SEP_SIGID, 1) != 0) return -1;
    if (xof_update(&ctx, presig_id, MQOM3_PARAM_DIGEST_SIZE) != 0) return -1;
    if (xof_update(&ctx, msg_hash, MQOM3_PARAM_DIGEST_SIZE) != 0) return -1;
    if (xof_squeeze(&ctx, sig_id, MQOM3_PARAM_DIGEST_SIZE) != 0) return -1;
    xof_clean_ctx(&ctx);
    return 0;
}

static int is_all_zero(const uint8_t *buf, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) acc |= buf[i];
    return acc == 0;
}

typedef struct {
    int seen;
    int msg_idx;
    uint8_t sig_id[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t nonce[4];
    uint16_t i_star[MQOM3_PARAM_TAU];
} slot_t;

int main(void) {
    uint8_t pk[MQOM3_PK_SIZE], sk[MQOM3_SK_SIZE];
    uint8_t presig[MQOM3_PRESIG_SIZE], mask[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t leaked_presig_id[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t sig1[MQOM3_SIG_SIZE], sig_forge[MQOM3_SIG_SIZE], sig_bad[MQOM3_SIG_SIZE];
    unsigned long long sl1 = 0;

    if (crypto_sign_keypair(pk, sk) != 0) return 2;
    if (crypto_sign_prepare(presig, sk) != 0) return 3;

    /* Simulate §4.3's mseed-only masking advice: attacker reads ONLY the 32-byte
     * unmasked presig_id from untrusted storage (never sk, mseed, salt, alpha1, or ckey). */
    xof_context ctx = { 0 };
    if (xof_init(&ctx) != 0) return 4;
    if (xof_update(&ctx, sk, MQOM3_SK_SIZE) != 0) return 4;
    if (xof_update(&ctx, &presig[0], MQOM3_PARAM_PRESIGN_RND_SIZE) != 0) return 4;
    if (xof_squeeze(&ctx, mask, MQOM3_PARAM_DIGEST_SIZE) != 0) return 4;
    xof_clean_ctx(&ctx);
    for (size_t i = 0; i < MQOM3_PARAM_DIGEST_SIZE; i++) {
        leaked_presig_id[i] = presig[MQOM3_PARAM_PRESIGN_RND_SIZE + i] ^ mask[i];
    }

    /* Offline birthday search over messages using ONLY leaked_presig_id */
    slot_t table[256];
    memset(table, 0, sizeof(table));
    int m1_idx = -1, m2_idx = -1, m3_idx = -1;
    uint8_t sig_id1[MQOM3_PARAM_DIGEST_SIZE], sig_id2[MQOM3_PARAM_DIGEST_SIZE], sig_id3[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t nonce1[4], nonce2[4], nonce3[4];
    uint16_t is1[MQOM3_PARAM_TAU], is2[MQOM3_PARAM_TAU], is3[MQOM3_PARAM_TAU];
    int search_msgs = 0;

    for (int k = 0; k < 2000; k++) {
        char mbuf[64];
        int mlen = snprintf(mbuf, sizeof(mbuf), "mqom15-candidate-%d", k);
        uint8_t sid[MQOM3_PARAM_DIGEST_SIZE], nce[4];
        uint16_t ist[MQOM3_PARAM_TAU];
        if (compute_sig_id(leaked_presig_id, (const uint8_t *)mbuf, (size_t)mlen, sid) != 0) return 5;
        if (SampleChallenge(sid, ist, nce) != 0) return 6;
        search_msgs++;
        unsigned key = ((unsigned)(ist[0] & 0x0Fu) << 4) | (unsigned)(ist[1] & 0x0Fu);
        if (table[key].seen) {
            if (memcmp(table[key].i_star, ist, sizeof(ist)) == 0 &&
                memcmp(table[key].nonce, nce, 4) != 0) {
                m1_idx = table[key].msg_idx;
                m2_idx = k;
                memcpy(sig_id1, table[key].sig_id, MQOM3_PARAM_DIGEST_SIZE);
                memcpy(nonce1, table[key].nonce, 4);
                memcpy(is1, table[key].i_star, sizeof(is1));
                memcpy(sig_id2, sid, MQOM3_PARAM_DIGEST_SIZE);
                memcpy(nonce2, nce, 4);
                memcpy(is2, ist, sizeof(is2));
                break;
            }
        } else {
            table[key].seen = 1;
            table[key].msg_idx = k;
            memcpy(table[key].sig_id, sid, MQOM3_PARAM_DIGEST_SIZE);
            memcpy(table[key].nonce, nce, 4);
            memcpy(table[key].i_star, ist, sizeof(ist));
        }
    }
    if (m1_idx < 0 || m2_idx < 0) return 7;

    /* Pick a non-colliding control message M_3 with i_star(M_3) != i_star(M_1) */
    for (int k = m2_idx + 1; k < m2_idx + 100; k++) {
        char mbuf[64];
        int mlen = snprintf(mbuf, sizeof(mbuf), "mqom15-candidate-%d", k);
        if (compute_sig_id(leaked_presig_id, (const uint8_t *)mbuf, (size_t)mlen, sig_id3) != 0) return 8;
        if (SampleChallenge(sig_id3, is3, nonce3) != 0) return 8;
        if (memcmp(is3, is1, sizeof(is1)) != 0) {
            m3_idx = k;
            break;
        }
    }
    if (m3_idx < 0) return 9;

    char m1_str[64], m2_str[64], m3_str[64];
    int m1_len = snprintf(m1_str, sizeof(m1_str), "mqom15-candidate-%d", m1_idx);
    int m2_len = snprintf(m2_str, sizeof(m2_str), "mqom15-candidate-%d", m2_idx);
    int m3_len = snprintf(m3_str, sizeof(m3_str), "mqom15-candidate-%d", m3_idx);

    /* Request EXACTLY ONE honest Sign_Finalize on M_1 (zero presignature reuse) */
    int r_fin = crypto_sign_finalize(sig1, &sl1, (const uint8_t *)m1_str, (unsigned long long)m1_len, sk, presig);
    int presig_wiped = is_all_zero(presig, sizeof(presig));
    int v_m1_default = (r_fin == 0) ? Verify_default(pk, (const uint8_t *)m1_str, (unsigned long long)m1_len, sig1) : -2;
    int v_sig1_on_m2 = Verify_default(pk, (const uint8_t *)m2_str, (unsigned long long)m2_len, sig1);

    /* Confirm honest sig1 matches predicted (sig_id1, nonce1) */
    int sig1_matches_pred = (memcmp(&sig1[0], sig_id1, MQOM3_PARAM_DIGEST_SIZE) == 0) &&
                            (memcmp(&sig1[MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE], nonce1, 4) == 0);

    /* Forge sig_forge on never-signed M_2 by replacing ONLY (sig_id, nonce) */
    memcpy(sig_forge, sig1, MQOM3_SIG_SIZE);
    memcpy(&sig_forge[0], sig_id2, MQOM3_PARAM_DIGEST_SIZE);
    memcpy(&sig_forge[MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE], nonce2, 4);

    int v_forge_default = Verify_default(pk, (const uint8_t *)m2_str, (unsigned long long)m2_len, sig_forge);
    int v_forge_memopt  = Verify_memopt(pk, (const uint8_t *)m2_str, (unsigned long long)m2_len, sig_forge);
    int v_forge_on_m1   = Verify_default(pk, (const uint8_t *)m1_str, (unsigned long long)m1_len, sig_forge);

    /* Control: splice non-colliding (sig_id3, nonce3) into sig1 -> must fail */
    memcpy(sig_bad, sig1, MQOM3_SIG_SIZE);
    memcpy(&sig_bad[0], sig_id3, MQOM3_PARAM_DIGEST_SIZE);
    memcpy(&sig_bad[MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE], nonce3, 4);
    int v_bad_default = Verify_default(pk, (const uint8_t *)m3_str, (unsigned long long)m3_len, sig_bad);
    int v_bad_memopt  = Verify_memopt(pk, (const uint8_t *)m3_str, (unsigned long long)m3_len, sig_bad);

    uint32_t n1_u32 = (uint32_t)nonce1[0] | ((uint32_t)nonce1[1] << 8) | ((uint32_t)nonce1[2] << 16) | ((uint32_t)nonce1[3] << 24);
    uint32_t n2_u32 = (uint32_t)nonce2[0] | ((uint32_t)nonce2[1] << 8) | ((uint32_t)nonce2[2] << 16) | ((uint32_t)nonce2[3] << 24);

    printf("{"
           "\"label\": \"%s\", "
           "\"reduced_challenge_states\": 256, "
           "\"offline_messages_evaluated\": %d, "
           "\"m1\": \"%s\", "
           "\"m2\": \"%s\", "
           "\"m3_control\": \"%s\", "
           "\"colliding_istar_0_1\": [%u, %u], "
           "\"nonce1\": %u, "
           "\"nonce2\": %u, "
           "\"sig_id_distinct\": %s, "
           "\"nonce_distinct\": %s, "
           "\"istar_identical_all_tau\": %s, "
           "\"presig_consumed_and_wiped\": %s, "
           "\"honest_sig1_matches_offline_prediction\": %s, "
           "\"honest_verify_m1_default\": %d, "
           "\"honest_sig1_on_m2_rejected\": %d, "
           "\"forged_sig2_on_m2_verify_default\": %d, "
           "\"forged_sig2_on_m2_verify_memopt\": %d, "
           "\"forged_sig2_on_m1_rejected\": %d, "
           "\"control_noncolliding_m3_verify_default\": %d, "
           "\"control_noncolliding_m3_verify_memopt\": %d"
           "}\n",
           MQOM3_PARAM_LABEL,
           search_msgs,
           m1_str, m2_str, m3_str,
           (unsigned)is1[0], (unsigned)is1[1],
           (unsigned)n1_u32, (unsigned)n2_u32,
           (memcmp(sig_id1, sig_id2, MQOM3_PARAM_DIGEST_SIZE) != 0) ? "true" : "false",
           (n1_u32 != n2_u32) ? "true" : "false",
           (memcmp(is1, is2, sizeof(is1)) == 0) ? "true" : "false",
           presig_wiped ? "true" : "false",
           sig1_matches_pred ? "true" : "false",
           v_m1_default, v_sig1_on_m2,
           v_forge_default, v_forge_memopt, v_forge_on_m1,
           v_bad_default, v_bad_memopt);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_header(text: str) -> dict:
    def macro(name: str, optional: bool = False) -> str | None:
        found = re.findall(rf"^#define MQOM3_PARAM_{name}[ \t]+(.+?)[ \t]*(?:/\*.*)?$", text, re.M)
        if not found and optional:
            return None
        if len(found) != 1:
            raise ValueError(f"MQOM3_PARAM_{name} defined {len(found)} times")
        return found[0]

    lam = int(macro("SECURITY"))
    ot = int(macro("OT_VARIANT")) == 1
    tau = int(macro("TAU"))
    log_n = int(macro("NB_EVALS_LOG"))
    w = int(macro("W"))
    wtot = float(macro("GRIND_WTOT"))
    topen_s = macro("LARGE_GGM_T_OPEN", optional=True)
    return {
        "lambda": lam,
        "one_tree": ot,
        "tau": tau,
        "logN": log_n,
        "N": 1 << log_n,
        "w": w,
        "T_open": int(topen_s) if topen_s is not None else None,
        "header_w_tot": wtot,
    }


def spec_text_check(pdftotext: str) -> list[str]:
    missing: list[str] = []
    for page, markers in SPEC_MARKERS.items():
        done = subprocess.run(
            [pdftotext, "-f", str(page), "-l", str(page), str(SPEC), "-"],
            capture_output=True, text=True, timeout=60, check=True,
        )
        flat = re.sub(r"\s+", "", done.stdout)
        missing += [f"p.{page}: {m}" for m in markers if m not in flat]
    return missing


def exact_ot_count(ryser_exe: Path, tau: int, log_n: int, t_open: int, nthreads: int) -> tuple[int, int]:
    m_leaves = tau * (1 << log_n)
    inner = Counter(v.bit_length() for v in range(1, m_leaves))
    length = sum(min(c, tau) for c in inner.values()) - tau + 2
    bound = 1 << (log_n * tau)
    p = ((1 << 29) // length) * length + 1
    primes_list: list[int] = []
    prod = 1
    while prod <= bound:
        p -= length
        if all(p % d for d in range(2, math.isqrt(p) + 1)):
            primes_list.append(p)
            prod *= p
    counts = [0] * length
    mod = 1
    for pr in primes_list:
        g = 2
        while True:
            pts = [pow(g, j * (pr - 1) // length, pr) for j in range(length)]
            if len(set(pts)) == length:
                break
            g += 1
        out = subprocess.check_output(
            [str(ryser_exe), str(tau), str(log_n), str(pr), str(g), str(length), str(nthreads)],
            text=True, timeout=120,
        )
        residues = [int(x) for x in out.split()]
        inv_mod = pow(mod, -1, pr)
        for c in range(length):
            counts[c] += mod * ((residues[c] - counts[c]) * inv_mod % pr)
        mod *= pr
    if sum(counts) != bound:
        raise RuntimeError(f"CRT count sum mismatch for tau={tau}, logN={log_n}")
    return sum(counts[: t_open + 1]), bound


def patch_reduced_challenge(dst: Path) -> None:
    """Restrict ONLY the 17-entry i_star projection to a 256-state subset
    (i_star[0], i_star[1] in 0..15; i_star[2..TAU-1] = 0) in temporary copies
    of sample_challenge_sign.h and sample_challenge_verify.h."""
    repl_pairs = [
        (
            "        for (e = 0; e < MQOM3_PARAM_TAU; e++) {\n"
            "            i_star[e] = ((uint16_t)tmp[n][2 * e] + (uint16_t)tmp[n][2 * e + 1] * 256)\n"
            "                      & (uint16_t)((1 << MQOM3_PARAM_NB_EVALS_LOG) - 1);\n"
            "        }",
            "        i_star[0] = (uint16_t)(tmp[n][0] & 0x0Fu);\n"
            "        i_star[1] = (uint16_t)(tmp[n][2] & 0x0Fu);\n"
            "        for (e = 2; e < MQOM3_PARAM_TAU; e++) { i_star[e] = 0; }",
        ),
        (
            "        for (e = 0; e < MQOM3_PARAM_TAU; e++) {\n"
            "            i_star[e] = ((uint16_t)tmp[2 * e] + (uint16_t)tmp[2 * e + 1] * 256)\n"
            "                      & (uint16_t)((1 << MQOM3_PARAM_NB_EVALS_LOG) - 1);\n"
            "        }",
            "        i_star[0] = (uint16_t)(tmp[0] & 0x0Fu);\n"
            "        i_star[1] = (uint16_t)(tmp[2] & 0x0Fu);\n"
            "        for (e = 2; e < MQOM3_PARAM_TAU; e++) { i_star[e] = 0; }",
        ),
        (
            "    for (e = 0; e < MQOM3_PARAM_TAU; e++) {\n"
            "        i_star[e] = ((uint16_t)tmp[2 * e] + (uint16_t)tmp[2 * e + 1] * 256)\n"
            "                  & (uint16_t)((1 << MQOM3_PARAM_NB_EVALS_LOG) - 1);\n"
            "    }",
            "    i_star[0] = (uint16_t)(tmp[0] & 0x0Fu);\n"
            "    i_star[1] = (uint16_t)(tmp[2] & 0x0Fu);\n"
            "    for (e = 2; e < MQOM3_PARAM_TAU; e++) { i_star[e] = 0; }",
        ),
    ]
    for fname, expected_repls in (("sample_challenge_sign.h", 3), ("sample_challenge_verify.h", 1)):
        fpath = dst / fname
        txt = fpath.read_text()
        total = 0
        for old, new in repl_pairs:
            cnt = txt.count(old)
            if cnt:
                txt = txt.replace(old, new)
                total += cnt
        if total != expected_repls:
            raise RuntimeError(f"Expected {expected_repls} replacements in {fname}, got {total}")
        fpath.write_text(txt)


def build_and_run_mqom(work: Path, label: str, set_name: str, reduced: bool) -> dict:
    dst = work / label
    shutil.copytree(REF / set_name, dst)
    (dst / "tests" / "sign").mkdir(parents=True, exist_ok=True)
    if reduced:
        patch_reduced_challenge(dst)
        (dst / "tests" / "sign" / "test_presign.c").write_text(REDUCED_FORGERY_DRIVER_C)
    else:
        (dst / "tests" / "sign" / "test_presign.c").write_text(UNMODIFIED_DRIVER_C)
    res = subprocess.run(["make", "-j4", "test_presign"], cwd=dst, capture_output=True, text=True, timeout=180)
    if res.returncode != 0:
        raise RuntimeError(f"build {label} failed:\n{res.stdout}\n{res.stderr}")
    run = subprocess.run([str(dst / "test_presign")], cwd=dst, capture_output=True, text=True, timeout=60, check=True)
    return json.loads(run.stdout)


def birthday_costs(tau: int, log_n: int, w: int, s: float) -> tuple[float, float, float]:
    log2_m = 0.5 * (math.log2(math.pi / 2.0) + tau * log_n + math.log2(s))
    log2_h = log2_m + math.log2(3.0 + 1.0 / s)
    log2_a = log2_m + w - math.log2(s)
    return log2_m, log2_h, log2_a


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    make = shutil.which("make")
    pdftotext = shutil.which("pdftotext")
    if not cc or not make or not pdftotext:
        missing_tools = [t for t, p in (("cc", cc), ("make", make), ("pdftotext", pdftotext)) if not p]
        print(f"SKIP: required tools missing: {', '.join(missing_tools)}")
        return 77

    t0 = time.monotonic()
    checks: dict[str, bool] = {}

    # 1. Pin specification PDF and check verbatim §4.3 text & Algorithm 44.
    checks["specification_pdf_matches_pinned_sha256"] = SPEC.is_file() and sha256_file(SPEC) == SPEC_SHA256
    missing_markers = spec_text_check(pdftotext) if checks["specification_pdf_matches_pinned_sha256"] else ["pdf_mismatch"]
    checks["spec_sec43_mseed_only_remark_and_alg44_verified"] = not missing_markers

    # 2. Pin shared C sources and all 18 headers across all 36 directories.
    c_dirs = sorted(list(REF.glob("mqom3_cat*")) + list(OPT.glob("mqom3_cat*")))
    checks["thirty_six_c_parameter_directories"] = len(c_dirs) == 36
    for rel, expected in PINNED_SHARED.items():
        checks[f"pinned_{rel.replace('.', '_')}_across_36_dirs"] = all(
            (d / rel).is_file() and sha256_file(d / rel) == expected for d in c_dirs
        )
    checks["parameter_headers_match_pinned_sha256_across_36_dirs"] = all(
        (tree / f"mqom3_{name}" / f"mqom3_parameters_{name}.h").is_file()
        and sha256_file(tree / f"mqom3_{name}" / f"mqom3_parameters_{name}.h") == digest
        for tree in (REF, OPT)
        for name, digest in HEADER_SHA256.items()
    )

    sign_pre_text = (REF / "mqom3_cat1_gf16_fast_ct" / "sign_pre.c").read_text()
    checks["shipped_sign_pre_c_masks_presig_id_and_full_payload_past_rnd"] = (
        "uint8_t *presig_id = &presig[pos];" in sign_pre_text
        and "pos += MQOM3_PARAM_DIGEST_SIZE;" in sign_pre_text
        and "xof_squeeze(xof_ctx, mask, MQOM3_PRESIG_DATA_SIZE);" in sign_pre_text
        and "presig[MQOM3_PARAM_PRESIGN_RND_SIZE + i] ^= mask[i];" in sign_pre_text
    )

    parameters = {
        name: parse_header((REF / f"mqom3_{name}" / f"mqom3_parameters_{name}.h").read_text())
        for name in sorted(HEADER_SHA256)
    }
    checks["parameters_parsed_from_18_headers"] = len(parameters) == 18

    ot_names = [n for n, p in parameters.items() if p["one_tree"]]
    nthreads = min(os.cpu_count() or 4, 16)

    # 3 & 4. Run exact Cat-1 OT Ryser, all-9 OT DP + 2M-trial column-major MC,
    # and all 4 live C runtime witnesses in parallel inside TemporaryDirectory.
    with tempfile.TemporaryDirectory(prefix="mqom15_") as td:
        work = Path(td)
        ryser_src = work / "ryser.c"
        ryser_exe = work / "ryser"
        ryser_src.write_text(C_EXACT_RYSER)

        dpmc_src = work / "ot_dpmc.c"
        dpmc_exe = work / "ot_dpmc"
        dpmc_src.write_text(C_OT_DP_AND_MC)

        subprocess.run([cc, "-O3", "-pthread", str(ryser_src), "-o", str(ryser_exe)], check=True)
        subprocess.run([cc, "-O3", "-pthread", str(dpmc_src), "-lm", "-o", str(dpmc_exe)], check=True)

        dpmc_cmd = [str(dpmc_exe), str(MC_TRIALS)]
        for n in ot_names:
            p = parameters[n]
            dpmc_cmd += [n, str(p["tau"]), str(p["logN"]), str(p["T_open"])]

        def run_cat1_exact() -> dict[str, tuple[int, int]]:
            out = {}
            for n in ("cat1_gf2_shorter_ot", "cat1_gf16_short_ot", "cat1_gf16_fast_ot"):
                p = parameters[n]
                out[n] = exact_ot_count(ryser_exe, p["tau"], p["logN"], p["T_open"], nthreads)
            return out

        def run_dpmc() -> dict:
            res = subprocess.run(dpmc_cmd, capture_output=True, text=True, timeout=120, check=True)
            return json.loads(res.stdout)

        with ThreadPoolExecutor(max_workers=6) as pool:
            f_exact = pool.submit(run_cat1_exact)
            f_dpmc = pool.submit(run_dpmc)
            f_unmod_ct = pool.submit(build_and_run_mqom, work, "unmod_ct", "mqom3_cat1_gf16_fast_ct", False)
            f_unmod_ot = pool.submit(build_and_run_mqom, work, "unmod_ot", "mqom3_cat1_gf16_fast_ot", False)
            f_red_ct = pool.submit(build_and_run_mqom, work, "red_ct", "mqom3_cat1_gf16_fast_ct", True)
            f_red_ot = pool.submit(build_and_run_mqom, work, "red_ot", "mqom3_cat1_gf16_fast_ot", True)

            cat1_exact = f_exact.result()
            ot_dpmc = f_dpmc.result()
            unmod_ct = f_unmod_ct.result()
            unmod_ot = f_unmod_ot.result()
            red_ct = f_red_ct.result()
            red_ot = f_red_ot.result()

    # Check exact Cat-1 OT counts against 000008 exact integer numerators.
    checks["exact_cat1_ot_shares_match_exact_rational_values"] = all(
        cat1_exact[n][0] == EXACT_CAT1_OT_NUMERATORS[n]
        and cat1_exact[n][1] == (1 << (parameters[n]["logN"] * parameters[n]["tau"]))
        for n in EXACT_CAT1_OT_NUMERATORS
    )

    # Cross-check DP lower bound, 2M column-major MC, exact Cat-1, and header GRIND_WTOT.
    ot_consistency_ok = True
    for n in ot_names:
        p = parameters[n]
        dp_s = ot_dpmc[n]["dp_share"]
        mc_s = ot_dpmc[n]["mc_share"]
        mc_se = ot_dpmc[n]["mc_se"]
        if not (0.0 < dp_s < mc_s < 1.0):
            ot_consistency_ok = False
        if n in cat1_exact:
            ex_s = cat1_exact[n][0] / cat1_exact[n][1]
            if abs(mc_s - ex_s) > 4.0 * mc_se:
                ot_consistency_ok = False
            s_ref = ex_s
        else:
            s_ref = mc_s
        w_tot_computed = p["w"] - math.log2(s_ref)
        if abs(w_tot_computed - p["header_w_tot"]) > 0.20:
            ot_consistency_ok = False
    checks["ot_bavc_tree_dp_and_column_major_mc_consistent_across_9_ot_sets"] = ot_consistency_ok

    # Compute birthday forgery table across all 18 parameter sets.
    table = []
    unrounded_costs = {}
    for name in sorted(parameters):
        p = parameters[name]
        lam, tau, log_n, w = p["lambda"], p["tau"], p["logN"], p["w"]
        if not p["one_tree"]:
            s_primary = 1.0
            s_method = "exact_ct"
            s_dp = 1.0
            s_mc = 1.0
            s_mc_se = 0.0
        elif name in cat1_exact:
            s_primary = cat1_exact[name][0] / cat1_exact[name][1]
            s_method = "exact_column_major_ryser"
            s_dp = ot_dpmc[name]["dp_share"]
            s_mc = ot_dpmc[name]["mc_share"]
            s_mc_se = ot_dpmc[name]["mc_se"]
        else:
            s_primary = ot_dpmc[name]["mc_share"]
            s_method = "column_major_mc_2m_cross_checked_with_tree_dp"
            s_dp = ot_dpmc[name]["dp_share"]
            s_mc = ot_dpmc[name]["mc_share"]
            s_mc_se = ot_dpmc[name]["mc_se"]

        log2_m, log2_h, log2_a = birthday_costs(tau, log_n, w, s_primary)
        unrounded_costs[name] = (log2_m, log2_h, log2_a)
        _, _, log2_a_dp = birthday_costs(tau, log_n, w, s_dp)
        row = {
            "parameter_set": f"mqom3_{name}",
            "lambda": lam,
            "variant": "one-tree" if p["one_tree"] else "correlated-tree",
            "tau": tau,
            "N": p["N"],
            "w": w,
            "T_open": p["T_open"],
            "header_w_tot": p["header_w_tot"],
            "share_method": s_method,
            "s_primary": round(s_primary, 8),
            "s_tree_dp_uniform_subset": round(s_dp, 8),
            "s_col_mc_2m": round(s_mc, 8),
            "s_col_mc_se": round(s_mc_se, 8),
            "log2_M_exp": round(log2_m, 2),
            "log2_hash_calls": round(log2_h, 2),
            "log2_aes_calls": round(log2_a, 2),
            "log2_aes_calls_tree_dp": round(log2_a_dp, 2),
            "aes_shortfall_below_lambda_bits": round(lam - log2_a, 2),
            "hash_shortfall_below_lambda_bits": round(lam - log2_h, 2),
            "msg_shortfall_below_lambda_bits": round(lam - log2_m, 2),
        }
        if name in cat1_exact:
            row["exact_admissible_numerator"] = str(cat1_exact[name][0])
            row["exact_admissible_denominator"] = f"{p['N']}^{tau}"
        table.append(row)

    checks["cat1_birthday_costs_match_crypto_notes_000008"] = all(
        (
            round(unrounded_costs[n][0], 1),
            round(unrounded_costs[n][1], 1),
            round(unrounded_costs[n][2], 1),
        )
        == expected
        for n, expected in CRYPTO_NOTES_CAT1_LOG2.items()
    )

    cat1_rows = [r for r in table if r["lambda"] == 128]
    cat3_rows = [r for r in table if r["lambda"] == 192]
    cat5_rows = [r for r in table if r["lambda"] == 256]
    checks["cat1_cat3_cat5_shortfalls_match_expected_ranges"] = (
        49.5 <= min(r["aes_shortfall_below_lambda_bits"] for r in cat1_rows) <= 50.0
        and 53.5 <= max(r["aes_shortfall_below_lambda_bits"] for r in cat1_rows) <= 54.0
        and 77.0 <= min(r["aes_shortfall_below_lambda_bits"] for r in cat3_rows) <= 77.5
        and 81.0 <= max(r["aes_shortfall_below_lambda_bits"] for r in cat3_rows) <= 81.5
        and 103.5 <= min(r["aes_shortfall_below_lambda_bits"] for r in cat5_rows) <= 104.2
        and 112.0 <= max(r["aes_shortfall_below_lambda_bits"] for r in cat5_rows) <= 112.5
    )

    # Check unmodified C runtime controls (CT and OT).
    for lbl, run in (("unmodified_ct", unmod_ct), ("unmodified_ot", unmod_ot)):
        checks[f"{lbl}_shipped_sign_prepare_masks_presig_id_and_rejects_noncolliding_splice"] = (
            run["presig_id_is_masked_in_storage"] is True
            and run["unmasked_presig_id_matches_sig1_hash4"] is True
            and run["honest_finalize_ret"] == 0
            and run["honest_verify_ret"] == 0
            and run["control_istar_distinct"] is True
            and run["control_noncolliding_verify_default"] == -1
            and run["control_noncolliding_verify_memopt"] == -1
        )

    # Check reduced-challenge-space (256-state) live birthday forgery witnesses (CT and OT).
    for lbl, run in (("reduced_ct", red_ct), ("reduced_ot", red_ot)):
        checks[f"{lbl}_live_offline_birthday_forgery_passes_verify_default_and_verify_memopt"] = (
            run["reduced_challenge_states"] == 256
            and 2 <= run["offline_messages_evaluated"] <= 200
            and run["sig_id_distinct"] is True
            and run["nonce_distinct"] is True
            and run["istar_identical_all_tau"] is True
            and run["presig_consumed_and_wiped"] is True
            and run["honest_sig1_matches_offline_prediction"] is True
            and run["honest_verify_m1_default"] == 0
            and run["honest_sig1_on_m2_rejected"] == -1
            and run["forged_sig2_on_m2_verify_default"] == 0
            and run["forged_sig2_on_m2_verify_memopt"] == 0
            and run["forged_sig2_on_m1_rejected"] == -1
            and run["control_noncolliding_m3_verify_default"] == -1
            and run["control_noncolliding_m3_verify_memopt"] == -1
        )

    summary_by_cat = {}
    for cat, rows_c in (("category_1", cat1_rows), ("category_3", cat3_rows), ("category_5", cat5_rows)):
        summary_by_cat[cat] = {
            "log2_M_exp_min_max": [min(r["log2_M_exp"] for r in rows_c), max(r["log2_M_exp"] for r in rows_c)],
            "log2_hash_calls_min_max": [min(r["log2_hash_calls"] for r in rows_c), max(r["log2_hash_calls"] for r in rows_c)],
            "log2_aes_calls_min_max": [min(r["log2_aes_calls"] for r in rows_c), max(r["log2_aes_calls"] for r in rows_c)],
            "aes_shortfall_bits_min_max": [
                min(r["aes_shortfall_below_lambda_bits"] for r in rows_c),
                max(r["aes_shortfall_below_lambda_bits"] for r in rows_c),
            ],
            "hash_shortfall_bits_min_max": [
                min(r["hash_shortfall_below_lambda_bits"] for r in rows_c),
                max(r["hash_shortfall_below_lambda_bits"] for r in rows_c),
            ],
            "msg_shortfall_bits_min_max": [
                min(r["msg_shortfall_below_lambda_bits"] for r in rows_c),
                max(r["msg_shortfall_below_lambda_bits"] for r in rows_c),
            ],
        }

    result = {
        "candidate": CANDIDATE,
        "evidence": (
            "Specification SHA-256 and pdftotext verification of §4.3's mseed-only masking remark "
            "(physical p. 67) versus Algorithm 44's full-payload masking (physical p. 68); 36-directory "
            "source pin confirming shipped sign_pre.c masks presig_id; exact 18-parameter-set birthday "
            "forgery complexity across Categories 1, 3, and 5 (exact column-major Ryser counts for "
            "Category 1 OT plus exact BAVC tree DP and 2M-trial column-major LargeGGMIsValidOpeningSet "
            "Monte Carlo for all 9 OT sets); unmodified CT/OT runtime controls; and live reduced-challenge "
            "(256-state) end-to-end offline birthday forgery witnesses on both mqom3_cat1_gf16_fast_ct "
            "and mqom3_cat1_gf16_fast_ot passing both Verify_default and Verify_memopt from ONE honest "
            "Sign_Finalize call with zero presignature reuse."
        ),
        "checks": checks,
        "measurements": {
            "missing_spec_markers": missing_markers,
            "summary_by_category": summary_by_cat,
            "parameter_set_costs": table,
            "live_unmodified_controls": {
                "mqom3_cat1_gf16_fast_ct": unmod_ct,
                "mqom3_cat1_gf16_fast_ot": unmod_ot,
            },
            "live_reduced_challenge_forgery_witnesses": {
                "mqom3_cat1_gf16_fast_ct": red_ct,
                "mqom3_cat1_gf16_fast_ot": red_ot,
            },
            "elapsed_seconds": round(time.monotonic() - t0, 2),
        },
        "source_sha256": {
            "MQOM-spec.pdf": SPEC_SHA256,
            **{
                f"submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/{rel}": digest
                for rel, digest in PINNED_SHARED.items()
            },
            **{
                f"submission/submission_package_v3/Reference_Implementation/mqom3_{name}/"
                f"mqom3_parameters_{name}.h": digest
                for name, digest in HEADER_SHA256.items()
            },
        },
        "status": "PASS" if checks and all(checks.values()) else "FAIL",
    }

    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded)
    print(encoded, end="")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
