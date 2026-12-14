#!/usr/bin/env python3
"""Reproduce MQOM-7: SmallGGMTree_GetNextLeafs_batch swallows external AES
key-schedule errors via ERR_NULL (leaving ret == 0) and signs fail-open.

Checks:
  1. Pins SHA-256 digests of ggm_tree_small_incr_batch.c, ggm_tree_small_incr.c,
     common.h, blc_ct_memopt.c, blc_ct.h, and sign_pre.h across all 36 C
     directories (18 Reference_Implementation + 18 Optimized_Implementation).
  2. Builds unmodified Reference_Implementation/mqom3_cat1_gf16_fast_ct in a
     temporary directory with RIJNDAEL_EXTERNAL=1 USE_WEAK_LOW_LEVEL_API=1
     USE_ENC_CTX_CLEANSING=1 and a clean FIPS-197 AES-128 external backend
     supporting single-call setkey fault injection:
       (a) Fault-free baseline verifies under both the external backend and an
           independently built unmodified in-tree RIJNDAEL_TABLE verifier.
       (b) Full single-fault sweep (K = 1..2259, 2 victim keys) through
           Sign_Prepare + Sign_Finalize (and a public crypto_sign_prepare +
           crypto_sign_finalize check): exact 782/2259 fail-open per key
           (1,564/4,518 total; GetNextLeafs_batch returns 0, signing returns 0,
           verify == -1).
       (c) Full single-fault sweeps on SIGN_MEMOPT=1 USE_PIOP_CACHE=0 and
           MEMORY_EFFICIENT_BLC=1 via crypto_sign_signature: exact 782/4012
           fail-open on both, every fail-open signature rejected by verifier.
       (d) Default crypto_sign_signature control (without MEMORY_EFFICIENT_BLC):
           0/255 fail-open across the full single-fault sweep.
       (e) Public-only x[16:] witness recovery and sig_id filter refutation:
           using only the public key-independent fault layout map (built on a
           separate dummy key) and the public signature, recovers all 16 bytes
           of x[16:] (32 of 64 GF(16) witness coordinates) byte-exact on every
           exposed fail-open run (58/1,564 = 3.71% of fail-open runs;
           58/4,518 = 1.28% of all single-fault runs), while proving
           delta_preserved == 0 and hid == 2 (hidden leaf in two distinct slots)
           on 100% of exposed runs so sig_id cannot pre-filter K before solving.
       (f) Repaired 2-line control (setting ret = -1 at lines 162 and 176 of
           ggm_tree_small_incr_batch.c in a temporary copy): 0/2259 fail-open,
           all 782 previously fail-open fault positions fail closed (-1).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler or make).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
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

CANDIDATE = "MQOM-7"

PINNED_SHARED = {
    "ggm_tree/ggm_tree_small_incr_batch.c": "cdd6cbe5645b383fcc8a2d3c3cb446936e8c412029a4a98f922fa15b176c503e",
    "ggm_tree/ggm_tree_small_incr.c": "90ed21a879c8703a884918a72cf51665b89715c16244e08ff5a218a3f3c50999",
    "common.h": "2d636bfe2a652a5a456b21ad6785b9bbc2cb9cbe2421223c635b818423d77414",
    "blc/blc_ct_memopt.c": "3098911bdf28aacaf7b975bcb056d2c31ae221a4c004988bc71cb2cb41583e47",
    "blc/blc_ct.h": "f4da7ac536ac0c0ffdcb3297072e552d64526053b91bac6986703318c76a6fa3",
    "sign_pre.h": "d7314c4f2526720e93c7f51311a35cfd876fba29eba3b2cf6cf07b786b233920",
}

# Portable FIPS-197 AES-128 external backend (with AES-NI fast path when __AES__
# is defined). Stores key schedules in a fixed arena so setkey can inject one
# controlled failure on call number ext_fail_at, matching an allocation- or
# device-backed external backend.
EXT_AES_C = r"""
#include <stdint.h>
#include <string.h>
#if defined(__AES__)
#include <wmmintrin.h>
#include <emmintrin.h>
#endif

typedef struct { void *opaque; } ctx128;

unsigned long ext_calls = 0;
unsigned long ext_fail_at = 0;
unsigned long ext_failed = 0;

#define ARENA_SCHED (1u << 16)
typedef struct {
    uint8_t rk[176];
} sched128_t;

static sched128_t arena[ARENA_SCHED];
static unsigned long arena_used = 0;

void bk_reset(void) {
    arena_used = 0;
    ext_calls = 0;
    ext_fail_at = 0;
    ext_failed = 0;
}

#if defined(__AES__)
static __m128i ks_step(__m128i k, __m128i a) {
    a = _mm_shuffle_epi32(a, 0xff);
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    return _mm_xor_si128(k, a);
}

static void expand_key_128(const uint8_t key[16], uint8_t out[176]) {
    __m128i k = _mm_loadu_si128((const __m128i *)key);
    _mm_storeu_si128((__m128i *)(out + 0), k);
#define RK(i, rc) k = ks_step(k, _mm_aeskeygenassist_si128(k, rc)); _mm_storeu_si128((__m128i *)(out + 16 * (i)), k);
    RK(1, 0x01) RK(2, 0x02) RK(3, 0x04) RK(4, 0x08) RK(5, 0x10)
    RK(6, 0x20) RK(7, 0x40) RK(8, 0x80) RK(9, 0x1b) RK(10, 0x36)
#undef RK
}

static void encrypt_block_128(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    __m128i b = _mm_xor_si128(_mm_loadu_si128((const __m128i *)in), _mm_loadu_si128((const __m128i *)(rk + 0)));
    for (int r = 1; r < 10; r++) {
        b = _mm_aesenc_si128(b, _mm_loadu_si128((const __m128i *)(rk + 16 * r)));
    }
    b = _mm_aesenclast_si128(b, _mm_loadu_si128((const __m128i *)(rk + 160)));
    _mm_storeu_si128((__m128i *)out, b);
}
#else
static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};
static const uint8_t RCON[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00)); }

static void expand_key_128(const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16);
    for (int i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, rk + 4 * (i - 1), 4);
        if ((i & 3) == 0) {
            uint8_t tmp = t[0];
            t[0] = SBOX[t[1]] ^ RCON[i / 4 - 1];
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[tmp];
        }
        for (int j = 0; j < 4; j++) rk[4 * i + j] = rk[4 * (i - 4) + j] ^ t[j];
    }
}

static void encrypt_block_128(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int r = 1; r <= 10; r++) {
        uint8_t t[16];
        for (int i = 0; i < 16; i++) s[i] = SBOX[s[i]];
        t[0]=s[0]; t[1]=s[5]; t[2]=s[10]; t[3]=s[15];
        t[4]=s[4]; t[5]=s[9]; t[6]=s[14]; t[7]=s[3];
        t[8]=s[8]; t[9]=s[13]; t[10]=s[2]; t[11]=s[7];
        t[12]=s[12]; t[13]=s[1]; t[14]=s[6]; t[15]=s[11];
        if (r < 10) {
            for (int c = 0; c < 4; c++) {
                uint8_t a0=t[4*c], a1=t[4*c+1], a2=t[4*c+2], a3=t[4*c+3];
                uint8_t xr = a0 ^ a1 ^ a2 ^ a3;
                s[4*c]   = a0 ^ xr ^ xtime(a0 ^ a1);
                s[4*c+1] = a1 ^ xr ^ xtime(a1 ^ a2);
                s[4*c+2] = a2 ^ xr ^ xtime(a2 ^ a3);
                s[4*c+3] = a3 ^ xr ^ xtime(a3 ^ a0);
            }
        } else {
            memcpy(s, t, 16);
        }
        for (int i = 0; i < 16; i++) s[i] ^= rk[16 * r + i];
    }
    memcpy(out, s, 16);
}
#endif

int aes128_external_setkey_enc(ctx128 *ctx, const uint8_t key[16]) {
    ext_calls++;
    if (ext_fail_at && ext_calls == ext_fail_at) {
        ext_failed++;
        return -1;
    }
    if (arena_used >= ARENA_SCHED) return -1;
    sched128_t *slot = &arena[arena_used++];
    expand_key_128(key, slot->rk);
    ctx->opaque = slot;
    return 0;
}

int aes128_external_enc(const ctx128 *ctx, const uint8_t in[16], uint8_t out[16]) {
    if (!ctx || !ctx->opaque) return -1;
    const sched128_t *slot = (const sched128_t *)ctx->opaque;
    encrypt_block_128(slot->rk, in, out);
    return 0;
}

int aes128_external_enc_x2(const ctx128 *a, const ctx128 *b,
                           const uint8_t pa[16], const uint8_t pb[16],
                           uint8_t oa[16], uint8_t ob[16]) {
    uint8_t ta[16], tb[16];
    int r = aes128_external_enc(a, pa, ta) | aes128_external_enc(b, pb, tb);
    memcpy(oa, ta, 16);
    memcpy(ob, tb, 16);
    return r;
}

int aes128_external_enc_x4(const ctx128 *c1, const ctx128 *c2, const ctx128 *c3, const ctx128 *c4,
                           const uint8_t p1[16], const uint8_t p2[16], const uint8_t p3[16], const uint8_t p4[16],
                           uint8_t o1[16], uint8_t o2[16], uint8_t o3[16], uint8_t o4[16]) {
    return aes128_external_enc_x2(c1, c2, p1, p2, o1, o2)
         | aes128_external_enc_x2(c3, c4, p3, p4, o3, o4);
}

int aes128_external_enc_x8(const ctx128 *c1, const ctx128 *c2, const ctx128 *c3, const ctx128 *c4,
                           const ctx128 *c5, const ctx128 *c6, const ctx128 *c7, const ctx128 *c8,
                           const uint8_t p1[16], const uint8_t p2[16], const uint8_t p3[16], const uint8_t p4[16],
                           const uint8_t p5[16], const uint8_t p6[16], const uint8_t p7[16], const uint8_t p8[16],
                           uint8_t o1[16], uint8_t o2[16], uint8_t o3[16], uint8_t o4[16],
                           uint8_t o5[16], uint8_t o6[16], uint8_t o7[16], uint8_t o8[16]) {
    return aes128_external_enc_x4(c1, c2, c3, c4, p1, p2, p3, p4, o1, o2, o3, o4)
         | aes128_external_enc_x4(c5, c6, c7, c8, p5, p6, p7, p8, o5, o6, o7, o8);
}

static void zero_n(void *c, int n) {
    void **v = (void **)c;
    for (int i = 0; i < n; i++) v[i] = NULL;
}

#define CL(f, n) void f(void *c) { if (c) zero_n(c, n); }
CL(enc_clean_ctx, 1) CL(enc_clean_ctx_x2, 2) CL(enc_clean_ctx_x4, 4) CL(enc_clean_ctx_x8, 8) CL(enc_clean_ctx_ecb, 1)
CL(enc_clean_ctx_pub, 1) CL(enc_clean_ctx_pub_x2, 2) CL(enc_clean_ctx_pub_x4, 4) CL(enc_clean_ctx_pub_x8, 8) CL(enc_clean_ctx_pub_ecb, 1)
CL(enc_uninit_ctx, 1) CL(enc_uninit_ctx_x2, 2) CL(enc_uninit_ctx_x4, 4) CL(enc_uninit_ctx_x8, 8) CL(enc_uninit_ctx_ecb, 1)
CL(enc_uninit_ctx_pub, 1) CL(enc_uninit_ctx_pub_x2, 2) CL(enc_uninit_ctx_pub_x4, 4) CL(enc_uninit_ctx_pub_x8, 8) CL(enc_uninit_ctx_pub_ecb, 1)
#undef CL
"""

# Main driver compiled into the unmodified/memopt/repaired builds.
DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "mqom3_parameters.h"
#include "sign.h"
#include "sign_pre.h"
#include "blc_ct_common.h"
#include "ggm_tree_common.h"
#include "ggm_tree_small.h"
#include "ggm_tree_small_incr_batch.h"
#include "sample_challenge_verify.h"

#define SS  MQOM3_PARAM_SEED_SIZE
#define NE  MQOM3_PARAM_NB_EVALS
#define LG  MQOM3_PARAM_NB_EVALS_LOG
#define TAU MQOM3_PARAM_TAU
#define BSZ SMALL_GGM_TREE_NB_SIMULTANEOUS_LEAVES
#define NBATCH (NE / BSZ)
#define OPEN_OFF (MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE + 4)

extern unsigned long ext_calls, ext_fail_at, ext_failed;
void bk_reset(void);

static uint64_t prng_st = 0x123456789abcdef0ULL;
int randombytes(unsigned char *x, unsigned long long n) {
    while (n--) {
        prng_st ^= prng_st << 13;
        prng_st ^= prng_st >> 7;
        prng_st ^= prng_st << 17;
        *x++ = (unsigned char)(prng_st >> 24);
    }
    return 0;
}

/* Linker wrap around SmallGGMTree_GetNextLeafs_batch to record:
 *   1. whether the faulted batch returned 0 (fail-open),
 *   2. the exact leaf seeds committed during the call (used on a dummy key to
 *      build the key-independent public fault-layout table, and on victim keys
 *      solely for ground-truth delta_preserved / hid verification). */
int __real_SmallGGMTree_GetNextLeafs_batch(small_ggmtree_ctx_batch_t *ctx,
                                           uint8_t lseeds[][SS]);

static int g_capture = 0;
static unsigned long g_batch_calls = 0;
static int g_faulted_batch_ret = 12345;
static uint8_t g_captured[TAU][NE][SS];

int __wrap_SmallGGMTree_GetNextLeafs_batch(small_ggmtree_ctx_batch_t *ctx,
                                           uint8_t lseeds[][SS]) {
    unsigned long f_before = ext_failed;
    unsigned long call_idx = g_batch_calls++;
    int r = __real_SmallGGMTree_GetNextLeafs_batch(ctx, lseeds);
    if (ext_failed != f_before) {
        g_faulted_batch_ret = r;
    }
    if (g_capture && r == 0) {
        unsigned long e = call_idx / NBATCH;
        unsigned long b = call_idx % NBATCH;
        if (e < TAU && b < NBATCH) {
            memcpy(g_captured[e][b * BSZ], lseeds, BSZ * SS);
        }
    }
    return r;
}

static void build_honest_tree(const uint8_t leaves[NE][SS],
                              uint8_t tree[LG + 1][NE][SS]) {
    memcpy(tree[LG], leaves, NE * SS);
    for (int j = LG - 1; j >= 0; j--) {
        for (int k = 0; k < (1 << j); k++) {
            for (int b = 0; b < SS; b++) {
                tree[j][k][b] = tree[j + 1][2 * k][b] ^ tree[j + 1][2 * k + 1][b];
            }
        }
    }
}

static int locate_node(const uint8_t tree[LG + 1][NE][SS], const uint8_t v[SS]) {
    for (int j = 0; j <= LG; j++) {
        for (int k = 0; k < (1 << j); k++) {
            if (memcmp(tree[j][k], v, SS) == 0) {
                return j * 1024 + k;
            }
        }
    }
    return -1;
}

/* Public-only tree expansion from signature's (salt, e, path, i_star).
 * Uses zero secret inputs. Sets valid[j][k] = 1 for every public tree node. */
static int expand_public_tree(const uint8_t salt[MQOM3_PARAM_SALT_SIZE],
                              uint32_t e,
                              const uint8_t path[LG][SS],
                              uint16_t i_star,
                              uint8_t pub_tree[LG + 1][NE][SS],
                              uint8_t valid[LG + 1][NE]) {
    memset(valid, 0, (LG + 1) * NE);
    for (int j = 1; j <= LG; j++) {
        uint32_t sib = ((uint32_t)i_star >> (LG - j)) ^ 1u;
        memcpy(pub_tree[j][sib], path[LG - j], SS);
        valid[j][sib] = 1;
    }
    for (int j = 1; j < LG; j++) {
        uint8_t tweaked[MQOM3_PARAM_SALT_SIZE];
        enc_ctx_pub ctx = { 0 };
        TweakSalt(salt, tweaked, SALT_SEL_GGM, IndexIdentifier(e, (uint32_t)j));
        if (enc_key_sched_pub(&ctx, tweaked) != 0) {
            enc_clean_ctx_pub(&ctx);
            return -1;
        }
        for (int k = 0; k < (1 << j); k++) {
            if (!valid[j][k]) continue;
            if (SeedDerive_pub(&ctx, pub_tree[j][k], pub_tree[j + 1][2 * k]) != 0) {
                enc_clean_ctx_pub(&ctx);
                return -1;
            }
            for (int b = 0; b < SS; b++) {
                pub_tree[j + 1][2 * k + 1][b] = pub_tree[j + 1][2 * k][b] ^ pub_tree[j][k][b];
            }
            valid[j + 1][2 * k] = 1;
            valid[j + 1][2 * k + 1] = 1;
        }
        enc_clean_ctx_pub(&ctx);
    }
    return 0;
}

/* Compute block 1 of SeedExpand.Correlated (bytes 16..31 of acc_x for cat1_gf16)
 * purely from public (salt, e, seed). */
static int seed_expand_block1_pub(const uint8_t salt[MQOM3_PARAM_SALT_SIZE],
                                  uint32_t e,
                                  const uint8_t seed[SS],
                                  uint8_t out_blk1[SS]) {
    uint8_t tw0[MQOM3_PARAM_SALT_SIZE], tw1[MQOM3_PARAM_SALT_SIZE];
    uint8_t mask[SS], blk1[SS];
    enc_ctx_pub c0 = { 0 }, c1 = { 0 };
    TweakSalt(salt, tw0, SALT_SEL_SEED_EXPAND, IndexIdentifier(e, 0));
    TweakSalt(salt, tw1, SALT_SEL_SEED_EXPAND, IndexIdentifier(e, 1));
    if (enc_key_sched_pub(&c0, tw0) != 0 || enc_key_sched_pub(&c1, tw1) != 0) {
        enc_clean_ctx_pub(&c0); enc_clean_ctx_pub(&c1);
        return -1;
    }
    if (enc_encrypt_pub(&c0, seed, mask) != 0 || enc_encrypt_pub(&c1, seed, blk1) != 0) {
        enc_clean_ctx_pub(&c0); enc_clean_ctx_pub(&c1);
        return -1;
    }
    for (int b = 0; b < SS; b++) out_blk1[b] = blk1[b] ^ mask[b];
    enc_clean_ctx_pub(&c0); enc_clean_ctx_pub(&c1);
    return 0;
}

static unsigned long g_prepare_calls = 0;

static int run_sign_mode(int mode, const uint8_t *sk, const uint8_t *msg, size_t mlen,
                         const uint8_t *salt, const uint8_t *mseed, const uint8_t *rnd,
                         uint8_t *sig, unsigned long K) {
    static uint8_t pres[MQOM3_PRESIG_SIZE];
    bk_reset();
    g_batch_calls = 0;
    g_faulted_batch_ret = 12345;
    ext_fail_at = K;
    int r;
    if (mode == 'p') {
        r = Sign_Prepare(sk, salt, mseed, rnd, pres);
        g_prepare_calls = ext_calls;
        ext_fail_at = 0;
        if (r == 0) {
            r = Sign_Finalize(sk, msg, mlen, pres, sig);
        }
    } else {
        r = Sign(sk, msg, mlen, salt, mseed, sig);
        g_prepare_calls = ext_calls;
        ext_fail_at = 0;
    }
    return r;
}

typedef struct {
    unsigned long K;
    int e_fault;
    int map[NE];
} layout_t;

static layout_t g_layouts[1024];
static int g_nlayouts = 0;

static void build_public_layouts(unsigned long *total_k_out, int *layout_deterministic_out) {
    uint8_t pk[MQOM3_PK_SIZE], sk[MQOM3_SK_SIZE];
    uint8_t salt[MQOM3_PARAM_SALT_SIZE], mseed[SS], rnd[MQOM3_PARAM_PRESIGN_RND_SIZE];
    uint8_t ref_sig[MQOM3_SIG_SIZE], sig[MQOM3_SIG_SIZE];
    static uint8_t honest_trees[TAU][LG + 1][NE][SS];
    const uint8_t msg[] = "MQOM-7 dummy layout probe";

    /* Dummy key 0 */
    prng_st = 0xdeadbeef01020304ULL;
    bk_reset();
    crypto_sign_keypair(pk, sk);
    randombytes(salt, sizeof salt);
    randombytes(mseed, sizeof mseed);
    randombytes(rnd, sizeof rnd);

    g_capture = 1;
    memset(g_captured, 0, sizeof g_captured);
    int r0 = run_sign_mode('p', sk, msg, sizeof msg - 1, salt, mseed, rnd, ref_sig, 0);
    unsigned long total_k = g_prepare_calls;
    *total_k_out = total_k;
    if (r0 != 0) { fprintf(stderr, "dummy baseline failed\n"); exit(2); }
    for (int e = 0; e < TAU; e++) build_honest_tree(g_captured[e], honest_trees[e]);

    g_nlayouts = 0;
    for (unsigned long K = 1; K <= total_k; K++) {
        memset(g_captured, 0xEE, sizeof g_captured);
        int r = run_sign_mode('p', sk, msg, sizeof msg - 1, salt, mseed, rnd, sig, K);
        if (r != 0 || memcmp(sig, ref_sig, MQOM3_SIG_SIZE) == 0) continue;
        int ef = -1;
        for (int e = 0; e < TAU; e++) {
            if (memcmp(g_captured[e], honest_trees[e][LG], NE * SS) != 0) {
                ef = e;
                break;
            }
        }
        if (ef >= 0 && g_nlayouts < 1024) {
            layout_t *L = &g_layouts[g_nlayouts++];
            L->K = K;
            L->e_fault = ef;
            for (int s = 0; s < NE; s++) {
                L->map[s] = locate_node(honest_trees[ef], g_captured[ef][s]);
            }
        }
    }

    /* Independent dummy key 1: confirm slot-to-tree-position layout is 100% key-independent */
    prng_st = 0xabcdef9876543210ULL;
    bk_reset();
    crypto_sign_keypair(pk, sk);
    randombytes(salt, sizeof salt);
    randombytes(mseed, sizeof mseed);
    randombytes(rnd, sizeof rnd);
    memset(g_captured, 0, sizeof g_captured);
    run_sign_mode('p', sk, msg, sizeof msg - 1, salt, mseed, rnd, ref_sig, 0);
    for (int e = 0; e < TAU; e++) build_honest_tree(g_captured[e], honest_trees[e]);

    int all_same = 1;
    for (int idx = 0; idx < g_nlayouts; idx++) {
        layout_t *L = &g_layouts[idx];
        memset(g_captured, 0xEE, sizeof g_captured);
        int r = run_sign_mode('p', sk, msg, sizeof msg - 1, salt, mseed, rnd, sig, L->K);
        if (r != 0) { all_same = 0; break; }
        for (int s = 0; s < NE; s++) {
            if (locate_node(honest_trees[L->e_fault], g_captured[L->e_fault][s]) != L->map[s]) {
                all_same = 0;
                break;
            }
        }
        if (!all_same) break;
    }
    *layout_deterministic_out = all_same;
    g_capture = 0;
}

static int is_exposed_layout(const layout_t *L, uint16_t i_star, int *hid_out, int *s1_out, int *s2_out) {
    int hid = 0, s1 = -1, s2 = -1;
    for (int s = 0; s < NE; s++) {
        int m = L->map[s];
        if (m < 0) return 0;
        int j = m / 1024;
        int k = m % 1024;
        if (j == LG && k == (int)i_star) {
            if (hid == 0) s1 = s; else if (hid == 1) s2 = s;
            hid++;
        } else if (j == 0) {
            return 0;
        } else if (j < LG && k == ((int)i_star >> (LG - j))) {
            return 0;
        }
    }
    if (hid_out) *hid_out = hid;
    if (s1_out) *s1_out = s1;
    if (s2_out) *s2_out = s2;
    return (hid % 2) == 0;
}

int main(int argc, char **argv) {
    const char *mode_s = argc > 1 ? argv[1] : "presign";
    const char *dump_dir = argc > 2 ? argv[2] : NULL;
    const uint8_t msg[] = "MQOM-7 witness message";

    if (strcmp(mode_s, "verify_files") == 0 && dump_dir) {
        uint8_t pk[MQOM3_PK_SIZE], sig_ok[MQOM3_SIG_SIZE], sig_bad[MQOM3_SIG_SIZE];
        char path[512];
        FILE *f;
        snprintf(path, sizeof path, "%s/pk.bin", dump_dir);
        f = fopen(path, "rb"); if (!f || fread(pk, 1, sizeof pk, f) != sizeof pk) return 2; fclose(f);
        snprintf(path, sizeof path, "%s/sig_ok.bin", dump_dir);
        f = fopen(path, "rb"); if (!f || fread(sig_ok, 1, sizeof sig_ok, f) != sizeof sig_ok) return 2; fclose(f);
        snprintf(path, sizeof path, "%s/sig_bad.bin", dump_dir);
        f = fopen(path, "rb"); if (!f || fread(sig_bad, 1, sizeof sig_bad, f) != sizeof sig_bad) return 2; fclose(f);
        int vok = crypto_sign_verify(sig_ok, MQOM3_SIG_SIZE, msg, sizeof msg - 1, pk);
        int vbad = crypto_sign_verify(sig_bad, MQOM3_SIG_SIZE, msg, sizeof msg - 1, pk);
        printf("{\"verify_ok\": %d, \"verify_bad\": %d}\n", vok, vbad);
        return 0;
    }

    if (strcmp(mode_s, "presign") == 0) {
        unsigned long total_k = 0;
        int layout_det = 0;
        build_public_layouts(&total_k, &layout_det);

        int nkeys = 2;
        unsigned long tot_closed = 0, tot_harmless = 0, tot_open = 0;
        unsigned long tot_open_batch_ret0 = 0, tot_open_verify_neg1 = 0;
        unsigned long tot_exposed = 0, tot_xhi_exact = 0;
        unsigned long tot_delta_preserved = 0, tot_hid0 = 0, tot_hid2 = 0, tot_distinct_slots = 0;
        unsigned long sum_candidates_all_reps = 0;
        int dumped = 0;
        int pub_api_ok = 0;

        for (int key = 0; key < nkeys; key++) {
            uint8_t pk[MQOM3_PK_SIZE], sk[MQOM3_SK_SIZE];
            uint8_t salt[MQOM3_PARAM_SALT_SIZE], mseed[SS], rnd[MQOM3_PARAM_PRESIGN_RND_SIZE];
            uint8_t ref_sig[MQOM3_SIG_SIZE], sig[MQOM3_SIG_SIZE];
            static uint8_t victim_trees[TAU][LG + 1][NE][SS];

            prng_st = 0x55aa112233445566ULL + 0x9e3779b97f4a7c15ULL * (unsigned long)(key + 1);
            bk_reset();
            if (crypto_sign_keypair(pk, sk) != 0) return 3;
            randombytes(salt, sizeof salt);
            randombytes(mseed, sizeof mseed);
            randombytes(rnd, sizeof rnd);

            /* True secret witness bytes solely for verifying the public recovery */
            field_base_elt x_true[FIELD_BASE_PACKING(MQOM3_PARAM_MQ_N)];
            uint8_t x_ser[BYTE_SIZE_FIELD_BASE(MQOM3_PARAM_MQ_N)];
            field_base_parse(&sk[(2 * SS) + BYTE_SIZE_FIELD_EXT(MQOM3_PARAM_MQ_M / MQOM3_PARAM_MU)],
                             MQOM3_PARAM_MQ_N, x_true);
            field_base_serialize(x_true, MQOM3_PARAM_MQ_N, x_ser);

            g_capture = 1;
            memset(g_captured, 0, sizeof g_captured);
            int r0 = run_sign_mode('p', sk, msg, sizeof msg - 1, salt, mseed, rnd, ref_sig, 0);
            bk_reset();
            int v0 = crypto_sign_verify(ref_sig, MQOM3_SIG_SIZE, msg, sizeof msg - 1, pk);
            if (r0 != 0 || v0 != 0) return 4;
            for (int e = 0; e < TAU; e++) build_honest_tree(g_captured[e], victim_trees[e]);

            if (key == 0) {
                /* Public NIST API witness: crypto_sign_prepare + crypto_sign_finalize */
                uint8_t pres_api[MQOM3_PRESIG_SIZE], sig_api[MQOM3_SIG_SIZE];
                unsigned long long slen = 0;
                bk_reset();
                ext_fail_at = g_layouts[0].K;
                int rp = crypto_sign_prepare(pres_api, sk);
                ext_fail_at = 0;
                int rf = (rp == 0) ? crypto_sign_finalize(sig_api, &slen, msg, sizeof msg - 1, sk, pres_api) : -1;
                bk_reset();
                int va = crypto_sign_verify(sig_api, slen, msg, sizeof msg - 1, pk);
                pub_api_ok = (rp == 0 && rf == 0 && slen == MQOM3_SIG_SIZE && va == -1);
            }

            /* Map K -> layout index for O(1) lookup */
            static int k_to_idx[8192];
            memset(k_to_idx, -1, sizeof k_to_idx);
            for (int i = 0; i < g_nlayouts; i++) {
                if (g_layouts[i].K < 8192) k_to_idx[g_layouts[i].K] = i;
            }

            for (unsigned long K = 1; K <= total_k; K++) {
                memset(g_captured, 0xEE, sizeof g_captured);
                int r = run_sign_mode('p', sk, msg, sizeof msg - 1, salt, mseed, rnd, sig, K);
                if (r != 0) {
                    tot_closed++;
                    continue;
                }
                if (memcmp(sig, ref_sig, MQOM3_SIG_SIZE) == 0) {
                    tot_harmless++;
                    continue;
                }
                tot_open++;
                if (g_faulted_batch_ret == 0) tot_open_batch_ret0++;

                bk_reset();
                int vf = crypto_sign_verify(sig, MQOM3_SIG_SIZE, msg, sizeof msg - 1, pk);
                if (vf == -1) tot_open_verify_neg1++;

                if (dump_dir && !dumped) {
                    char path[512]; FILE *f;
                    snprintf(path, sizeof path, "%s/pk.bin", dump_dir);
                    f = fopen(path, "wb"); fwrite(pk, 1, sizeof pk, f); fclose(f);
                    snprintf(path, sizeof path, "%s/sig_ok.bin", dump_dir);
                    f = fopen(path, "wb"); fwrite(ref_sig, 1, sizeof ref_sig, f); fclose(f);
                    snprintf(path, sizeof path, "%s/sig_bad.bin", dump_dir);
                    f = fopen(path, "wb"); fwrite(sig, 1, sizeof sig, f); fclose(f);
                    dumped = 1;
                }

                int lidx = (K < 8192) ? k_to_idx[K] : -1;
                if (lidx < 0) continue;
                const layout_t *L = &g_layouts[lidx];

                /* Public-only challenge derivation from sig */
                const uint8_t *sig_id = &sig[0];
                const uint8_t *sig_salt = &sig[MQOM3_PARAM_DIGEST_SIZE];
                const uint8_t *sig_nonce = &sig[MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE];
                uint16_t i_star[TAU];
                grinding_material_t mat = { 0 };
                int mat_pre = 0;
                bk_reset();
                if (DeriveChallenge(sig_id, sig_nonce, i_star, &mat, &mat_pre) != 0) {
                    grinding_material_clean(&mat);
                    continue;
                }
                grinding_material_clean(&mat);

                int hid = 0, s1 = -1, s2 = -1;
                if (!is_exposed_layout(L, i_star[L->e_fault], &hid, &s1, &s2)) {
                    continue;
                }
                tot_exposed++;
                if (hid == 0) tot_hid0++;
                if (hid == 2) tot_hid2++;
                if (hid == 2 && s1 >= 0 && s2 >= 0 && s1 != s2) tot_distinct_slots++;

                /* Count how many of the 782 fail-open layouts across all TAU reps are exposed for public i* */
                unsigned long cands = 0;
                for (int i = 0; i < g_nlayouts; i++) {
                    if (is_exposed_layout(&g_layouts[i], i_star[g_layouts[i].e_fault], NULL, NULL, NULL)) {
                        cands++;
                    }
                }
                sum_candidates_all_reps += cands;

                /* Public-only x[16:] recovery from sig + public layout L */
                const uint8_t *chunk = &sig[OPEN_OFF + (size_t)L->e_fault * CT_CHUNK_SIZE];
                uint8_t path_e[LG][SS];
                memcpy(path_e, chunk, CT_CHUNK_PATH_SIZE);
                const uint8_t *pdelta = chunk + CT_CHUNK_PDELTA_OFF;

                static uint8_t pub_tree[LG + 1][NE][SS];
                static uint8_t pub_valid[LG + 1][NE];
                bk_reset();
                if (expand_public_tree(sig_salt, (uint32_t)L->e_fault, path_e,
                                       i_star[L->e_fault], pub_tree, pub_valid) != 0) {
                    return 5;
                }
                uint8_t acc_hi[SS] = { 0 };
                for (int s = 0; s < NE; s++) {
                    int m = L->map[s];
                    int j = m / 1024;
                    int k = m % 1024;
                    if (j == LG && k == (int)i_star[L->e_fault]) {
                        continue; /* hidden leaf appears twice; cancels in GF(2) */
                    }
                    if (!pub_valid[j][k]) return 6;
                    uint8_t blk1[SS];
                    bk_reset();
                    if (seed_expand_block1_pub(sig_salt, (uint32_t)L->e_fault,
                                               pub_tree[j][k], blk1) != 0) {
                        return 7;
                    }
                    for (int b = 0; b < SS; b++) acc_hi[b] ^= blk1[b];
                }
                uint8_t x_rec_hi[SS];
                for (int b = 0; b < SS; b++) x_rec_hi[b] = pdelta[b] ^ acc_hi[b];
                if (memcmp(x_rec_hi, x_ser + SS, SS) == 0) {
                    tot_xhi_exact++;
                }

                /* Ground-truth check of delta_preserved = (XOR_s lseed_used[s] == x[0..15]) */
                uint8_t xor_used[SS] = { 0 };
                for (int s = 0; s < NE; s++) {
                    for (int b = 0; b < SS; b++) xor_used[b] ^= g_captured[L->e_fault][s][b];
                }
                if (memcmp(xor_used, x_ser, SS) == 0) {
                    tot_delta_preserved++;
                }
            }
            g_capture = 0;
        }

        printf("{"
               "\"total_setkeys_per_key\": %lu, "
               "\"nkeys\": %d, "
               "\"layout_count\": %d, "
               "\"layout_key_independent\": %s, "
               "\"pub_api_fail_open_verified\": %s, "
               "\"fail_closed\": %lu, "
               "\"harmless\": %lu, "
               "\"fail_open\": %lu, "
               "\"fail_open_batch_ret0\": %lu, "
               "\"fail_open_verify_neg1\": %lu, "
               "\"exposed\": %lu, "
               "\"x_hi_recovered_byte_exact\": %lu, "
               "\"delta_preserved\": %lu, "
               "\"hid0\": %lu, "
               "\"hid2\": %lu, "
               "\"hid2_distinct_slots\": %lu, "
               "\"avg_exposed_K_all_reps_given_istar\": %.2f"
               "}\n",
               total_k, nkeys, g_nlayouts,
               layout_det ? "true" : "false",
               pub_api_ok ? "true" : "false",
               tot_closed, tot_harmless, tot_open,
               tot_open_batch_ret0, tot_open_verify_neg1,
               tot_exposed, tot_xhi_exact,
               tot_delta_preserved, tot_hid0, tot_hid2, tot_distinct_slots,
               tot_exposed ? (double)sum_candidates_all_reps / (double)tot_exposed : 0.0);
        return 0;
    }

    /* Sweep mode for sign_memopt / memopt_blc / default_sign / repaired_presign */
    int sign_mode = (strcmp(mode_s, "repaired_presign") == 0) ? 'p' : 's';
    uint8_t pk[MQOM3_PK_SIZE], sk[MQOM3_SK_SIZE];
    uint8_t salt[MQOM3_PARAM_SALT_SIZE], mseed[SS], rnd[MQOM3_PARAM_PRESIGN_RND_SIZE];
    uint8_t ref_sig[MQOM3_SIG_SIZE], sig[MQOM3_SIG_SIZE];

    prng_st = 0x778899aabbccdde0ULL;
    bk_reset();
    if (crypto_sign_keypair(pk, sk) != 0) return 3;
    randombytes(salt, sizeof salt);
    randombytes(mseed, sizeof mseed);
    randombytes(rnd, sizeof rnd);

    int r0 = run_sign_mode(sign_mode, sk, msg, sizeof msg - 1, salt, mseed, rnd, ref_sig, 0);
    unsigned long total_k = g_prepare_calls;
    bk_reset();
    int v0 = crypto_sign_verify(ref_sig, MQOM3_SIG_SIZE, msg, sizeof msg - 1, pk);
    if (r0 != 0 || v0 != 0) return 4;

    unsigned long closed = 0, harmless = 0, fail_open = 0, verify_neg1 = 0, batch_ret0 = 0;
    for (unsigned long K = 1; K <= total_k; K++) {
        int r = run_sign_mode(sign_mode, sk, msg, sizeof msg - 1, salt, mseed, rnd, sig, K);
        if (r != 0) {
            closed++;
            continue;
        }
        if (memcmp(sig, ref_sig, MQOM3_SIG_SIZE) == 0) {
            harmless++;
            continue;
        }
        fail_open++;
        if (g_faulted_batch_ret == 0) batch_ret0++;
        bk_reset();
        if (crypto_sign_verify(sig, MQOM3_SIG_SIZE, msg, sizeof msg - 1, pk) == -1) {
            verify_neg1++;
        }
    }

    printf("{"
           "\"mode\": \"%s\", "
           "\"total_setkeys\": %lu, "
           "\"baseline_ok\": true, "
           "\"fail_closed\": %lu, "
           "\"harmless\": %lu, "
           "\"fail_open\": %lu, "
           "\"fail_open_batch_ret0\": %lu, "
           "\"fail_open_verify_neg1\": %lu"
           "}\n",
           mode_s, total_k, closed, harmless, fail_open, batch_ret0, verify_neg1);
    return 0;
}
"""


VERIFY_ONLY_C = r"""
#include <stdio.h>
#include <stdint.h>
#include "api.h"
#include "mqom3_parameters.h"

int randombytes(unsigned char *x, unsigned long long n) {
    (void)x; (void)n;
    return -1;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const uint8_t msg[] = "MQOM-7 witness message";
    uint8_t pk[MQOM3_PK_SIZE], sig_ok[MQOM3_SIG_SIZE], sig_bad[MQOM3_SIG_SIZE];
    char path[512];
    FILE *f;
    snprintf(path, sizeof path, "%s/pk.bin", argv[1]);
    f = fopen(path, "rb"); if (!f || fread(pk, 1, sizeof pk, f) != sizeof pk) return 2; fclose(f);
    snprintf(path, sizeof path, "%s/sig_ok.bin", argv[1]);
    f = fopen(path, "rb"); if (!f || fread(sig_ok, 1, sizeof sig_ok, f) != sizeof sig_ok) return 2; fclose(f);
    snprintf(path, sizeof path, "%s/sig_bad.bin", argv[1]);
    f = fopen(path, "rb"); if (!f || fread(sig_bad, 1, sizeof sig_bad, f) != sizeof sig_bad) return 2; fclose(f);
    int vok = crypto_sign_verify(sig_ok, MQOM3_SIG_SIZE, msg, sizeof msg - 1, pk);
    int vbad = crypto_sign_verify(sig_bad, MQOM3_SIG_SIZE, msg, sizeof msg - 1, pk);
    printf("{\"verify_ok\": %d, \"verify_bad\": %d}\n", vok, vbad);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_variant(work: Path, label: str, extra_make_args: list[str],
                  patch_fix: bool = False, use_ext_aes: bool = True) -> Path:
    dst = work / label
    shutil.copytree(REF / "mqom3_cat1_gf16_fast_ct", dst)
    (dst / "tests" / "sign").mkdir(parents=True, exist_ok=True)
    (dst / "tests" / "sign" / "test_presign.c").write_text(DRIVER_C if use_ext_aes else VERIFY_ONLY_C)
    if use_ext_aes:
        (dst / "ext_aes.c").write_text(EXT_AES_C)
    if patch_fix:
        target = dst / "ggm_tree" / "ggm_tree_small_incr_batch.c"
        text = target.read_text()
        old = (
            "\t\tctx_enc_ptr = recover_enc_ctx(ctx->salt, ctx->e, j, &ctx_enc, ctx->ctx_enc);\n"
            "\t\tERR_NULL(ctx_enc_ptr, err);"
        )
        new = (
            "\t\tctx_enc_ptr = recover_enc_ctx(ctx->salt, ctx->e, j, &ctx_enc, ctx->ctx_enc);\n"
            "\t\tif (ctx_enc_ptr == NULL) { ret = -1; goto err; }"
        )
        assert text.count(old) == 2, f"expected 2 signer ERR_NULL sites, found {text.count(old)}"
        target.write_text(text.replace(old, new))

    cmd = ["make", "-j4", "test_presign", *extra_make_args]
    res = subprocess.run(cmd, cwd=dst, capture_output=True, text=True, timeout=180)
    if res.returncode != 0:
        raise RuntimeError(f"build {label} failed:\n{res.stdout}\n{res.stderr}")
    return dst / "test_presign"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    make = shutil.which("make")
    if not cc or not make:
        print("SKIP: C compiler and make are required to build MQOM-7 witnesses")
        return 77

    t0 = time.monotonic()
    checks: dict[str, bool] = {}
    measurements: dict[str, object] = {}

    c_dirs = sorted(list(REF.glob("mqom3_cat*")) + list(OPT.glob("mqom3_cat*")))
    checks["thirty_six_c_parameter_directories"] = len(c_dirs) == 36
    for rel, expected in PINNED_SHARED.items():
        ok = all((d / rel).is_file() and sha256_file(d / rel) == expected for d in c_dirs)
        checks[f"pinned_{rel.replace('/', '_').replace('.', '_')}_across_36_dirs"] = ok

    batch_lines = (REF / "mqom3_cat1_gf16_fast_ct" / "ggm_tree/ggm_tree_small_incr_batch.c").read_text().splitlines()
    incr_lines = (REF / "mqom3_cat1_gf16_fast_ct" / "ggm_tree/ggm_tree_small_incr.c").read_text().splitlines()
    common_lines = (REF / "mqom3_cat1_gf16_fast_ct" / "common.h").read_text().splitlines()
    checks["source_err_null_sites_and_safe_nonbatch_twin_verified"] = (
        "ERR_NULL(ctx_enc_ptr, err);" in batch_lines[161]
        and "ERR_NULL(ctx_enc_ptr, err);" in batch_lines[175]
        and "ERR_NULL(ctx_enc_ptr, err);" in batch_lines[249]
        and "ERR_NULL(ctx_enc_ptr, err);" in batch_lines[264]
        and "#define ERR_NULL(r, e) if(r == NULL) { goto e; }" in common_lines[251]
        and "ret = enc_key_sched(&ctx_enc" in incr_lines[72]
        and "ERR(ret, err);" in incr_lines[77]
    )

    ext_flags = [
        "RIJNDAEL_EXTERNAL=1",
        "USE_WEAK_LOW_LEVEL_API=1",
        "USE_ENC_CTX_CLEANSING=1",
        "EXTRA_SRC=ext_aes.c",
        "EXTRA_CFLAGS=-Wl,--wrap=SmallGGMTree_GetNextLeafs_batch",
    ]

    with tempfile.TemporaryDirectory(prefix="mqom7_") as td:
        work = Path(td)
        dump_dir = work / "dump"
        dump_dir.mkdir()

        build_specs = {
            "default_ext": (ext_flags, False, True),
            "sign_memopt": ([*ext_flags, "SIGN_MEMOPT=1", "USE_PIOP_CACHE=0"], False, True),
            "memopt_blc": ([*ext_flags, "MEMORY_EFFICIENT_BLC=1"], False, True),
            "repaired_ext": (ext_flags, True, True),
            "intree_verify": ([], False, False),
        }
        binaries: dict[str, Path] = {}
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = {
                name: pool.submit(build_variant, work, name, fargs, pfix, uext)
                for name, (fargs, pfix, uext) in build_specs.items()
            }
            for name, fut in futs.items():
                binaries[name] = fut.result()

        def run_json(bin_path: Path, *run_args: str) -> dict:
            res = subprocess.run(
                [str(bin_path), *run_args],
                capture_output=True, text=True, timeout=120, check=True,
            )
            return json.loads(res.stdout)

        with ThreadPoolExecutor(max_workers=5) as pool:
            f_pres = pool.submit(run_json, binaries["default_ext"], "presign", str(dump_dir))
            f_def = pool.submit(run_json, binaries["default_ext"], "default_sign")
            f_smem = pool.submit(run_json, binaries["sign_memopt"], "sign_memopt")
            f_mblc = pool.submit(run_json, binaries["memopt_blc"], "memopt_blc")
            f_rep = pool.submit(run_json, binaries["repaired_ext"], "repaired_presign")
            presign_res = f_pres.result()
            default_sign_res = f_def.result()
            sign_memopt_res = f_smem.result()
            memopt_blc_res = f_mblc.result()
            repaired_res = f_rep.result()
        intree_res = run_json(binaries["intree_verify"], str(dump_dir))

    checks["intree_rijndael_verifier_accepts_faultfree_and_rejects_failopen"] = (
        intree_res["verify_ok"] == 0 and intree_res["verify_bad"] == -1
    )
    checks["presign_fail_open_exact_782_per_key_all_verify_neg1"] = (
        presign_res["total_setkeys_per_key"] == 2259
        and presign_res["layout_count"] == 782
        and presign_res["layout_key_independent"] is True
        and presign_res["pub_api_fail_open_verified"] is True
        and presign_res["fail_open"] == 782 * presign_res["nkeys"]
        and presign_res["fail_open_batch_ret0"] == presign_res["fail_open"]
        and presign_res["fail_open_verify_neg1"] == presign_res["fail_open"]
        and presign_res["harmless"] == 0
    )
    checks["sign_memopt_fail_open_exact_782_of_4012_all_verify_neg1"] = (
        sign_memopt_res["total_setkeys"] == 4012
        and sign_memopt_res["fail_open"] == 782
        and sign_memopt_res["fail_open_batch_ret0"] == 782
        and sign_memopt_res["fail_open_verify_neg1"] == 782
        and sign_memopt_res["harmless"] == 0
    )
    checks["memory_efficient_blc_fail_open_exact_782_of_4012_all_verify_neg1"] = (
        memopt_blc_res["total_setkeys"] == 4012
        and memopt_blc_res["fail_open"] == 782
        and memopt_blc_res["fail_open_batch_ret0"] == 782
        and memopt_blc_res["fail_open_verify_neg1"] == 782
        and memopt_blc_res["harmless"] == 0
    )
    checks["control_default_crypto_sign_has_zero_fail_open"] = (
        default_sign_res["total_setkeys"] == 255
        and default_sign_res["fail_open"] == 0
        and default_sign_res["fail_closed"] == 255
    )
    checks["public_only_x_hi_recovered_byte_exact_on_all_exposed_runs"] = (
        presign_res["exposed"] > 0
        and presign_res["x_hi_recovered_byte_exact"] == presign_res["exposed"]
    )
    checks["sig_id_prefilter_refuted_delta_preserved_0_and_hid2_distinct_slots"] = (
        presign_res["exposed"] > 0
        and presign_res["delta_preserved"] == 0
        and presign_res["hid0"] == 0
        and presign_res["hid2"] == presign_res["exposed"]
        and presign_res["hid2_distinct_slots"] == presign_res["exposed"]
    )
    checks["control_repaired_2line_fix_has_zero_fail_open"] = (
        repaired_res["total_setkeys"] == 2259
        and repaired_res["fail_open"] == 0
        and repaired_res["fail_closed"] == 2259
    )

    measurements = {
        "parameter_set_run": "mqom3_cat1_gf16_fast_ct",
        "presign_sweep": presign_res,
        "sign_memopt_sweep": sign_memopt_res,
        "memory_efficient_blc_sweep": memopt_blc_res,
        "default_sign_control": default_sign_res,
        "repaired_2line_control": repaired_res,
        "intree_cross_verifier": intree_res,
        "elapsed_seconds": round(time.monotonic() - t0, 2),
    }

    result = {
        "candidate": CANDIDATE,
        "evidence": (
            "36-directory source SHA-256 pin and clean-checkout mqom3_cat1_gf16_fast_ct "
            "builds with RIJNDAEL_EXTERNAL=1 USE_ENC_CTX_CLEANSING=1 confirming exact "
            "782/2259 (Sign_Prepare+Finalize) and 782/4012 (SIGN_MEMOPT / MEMORY_EFFICIENT_BLC) "
            "fail-open counts returning non-verifying signatures, byte-exact public-only "
            "x[16:] witness recovery with delta_preserved == 0 and hid == 2 (refuting pre-solve "
            "sig_id filtering of K), default-Sign 0/255 control, and 2-line ret=-1 repaired control."
        ),
        "checks": checks,
        "measurements": measurements,
        "source_sha256": {
            f"submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/{rel}": digest
            for rel, digest in PINNED_SHARED.items()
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
