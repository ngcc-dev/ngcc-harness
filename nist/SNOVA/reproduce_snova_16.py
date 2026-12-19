#!/usr/bin/env python3
"""Reproduce SNOVA-16: secret seeds, expanded_SK, and SHAKE256 vinegar sponge state left on the stack.

All 18 ``Reference_Implementation`` directories, all 18 ``Optimized_Implementation``
directories, and ``Additional_Implementations/generic`` share ``sign.c``, which allocates
``uint8_t seed[48]`` on the stack in ``crypto_sign_keypair`` (``sign.c:23``) and
``expanded_SK skx_d`` on the stack in ``crypto_sign`` (``sign.c:41``) without clearing
either buffer before returning; ``snova_ref.c`` and ``snova_opt_16*.c`` likewise leave
``T12``, ``T12coef``, ``sk_data``, ``F12``, ``F21``, and ``vinegar_in_byte`` on the stack.
Moreover, across ALL FIVE submitted trees — including all 36 directories in
``Additional_Implementations/AVX2`` and ``GFNI``, which clear ``seed``, ``T12``, ``F12``,
``vinegar_in_byte``, and ``skx`` via ``snova_secure_clear`` — the stack-allocated
SHAKE256 vinegar sponge context (``keccak_ctx v_instance`` in ``snova_rect_sign.h:299-306``,
and ``shake_t v_instance`` in ``snova_ref.c:878-886``, ``snova_opt_16.c:780-788``,
``snova_opt_16_5.c:802-810``, ``snova_opt_16_2.c:1040-1048``, ``snova_opt_q_r.c:779-787``,
and ``snova_opt_q_s.c:835-843``) absorbs ``sk_seed || digest || salt || num_sign`` (113 B <
136 B SHAKE256 rate) and is never cleared before return (nor is ``expand_T12``'s sponge
``state`` in ``snova_rect.h:655-685`` or one-shot ``shake256``'s ``instance`` in
``symmetric*.c``). Because Keccak-f[1600] is an efficiently invertible bijection, the
unwiped 200-byte sponge state is directly equivalent to ``sk_seed``.

This script:

1. verifies pinned SHA-256 digests and unwiped source sites across all 73 directories
   in all five trees;
2. compiles unmodified ``Reference_Implementation/SNOVA_I_K``, unmodified
   ``Optimized_Implementation/SNOVA_I_K``, an ``Optimized`` copy with only the initial
   SNOVA-16 wipes (showing the vinegar sponge state still survives), a fully wiped
   ``Optimized`` control, unmodified ``Additional_Implementations/AVX2/SNOVA_I_K``,
   an ``AVX2`` control wiping ``v_instance`` and ``expand_T12``'s ``state``, and
   (when the host CPU supports GFNI) unmodified ``Additional_Implementations/GFNI/SNOVA_I_K``
   at ``-O3``;
3. runs ``crypto_sign_keypair`` and ``crypto_sign`` on driver-owned ``0xA5``-prefilled
   ``pthread`` stacks, zeroes the caller's ``sk`` immediately, scans the dead stacks for
   ``sk_seed``, ``T12``, the 200-byte vinegar sponge state, and its 64-byte capacity;
4. performs blind recovery on the dead ``crypto_sign`` stack using only ``pk``, the signed
   message, and the signature: both by ``pk_seed``/``pk_hash`` flanks (in Reference and
   Optimized) and by locating the unwiped ``v_instance`` sponge state and applying
   ``Keccak-f[1600]^{-1}`` four times (in AVX2, GFNI, Reference, Optimized, and the
   prior-wipe-only Optimized build), reconstructing a working 96-byte ``sk`` and signing
   a fresh message accepted (0) by unmodified ``crypto_sign_open``.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C11/pthread compiler).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import platform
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
SET = "SNOVA_I_K"

CANDIDATE = "SNOVA-16"
EVIDENCE = (
    "Across all 73 directories in all five Round 3 trees, crypto_sign leaves the "
    "200-byte SHAKE256 vinegar sponge state v_instance (which absorbed the 32-byte "
    "sk_seed plus public digest, salt, and attempt counter in a single 113-byte "
    "rate-136 block) unwiped on the dead stack — including in Additional_Implementations/"
    "AVX2 and GFNI (which wipe raw seed, T12, F12, vinegar_in_byte, and skx via "
    "snova_secure_clear) and in Optimized_Implementation even after applying the "
    "initial SNOVA-16 non-sponge wipes — while all 37 Reference, Optimized, and generic "
    "directories also leave raw 48-byte seed and expanded_SK (sk_seed, T12, F12, F21) "
    "unwiped; inverting Keccak-f[1600] four times on the dead-stack sponge state "
    "recovers sk_seed verbatim in AVX2, GFNI, Reference, and Optimized and signs fresh "
    "messages accepted (0) by unmodified crypto_sign_open, whereas wiping v_instance "
    "(and expand_T12/shake256 contexts) eliminates all residue matches."
)

PINNED = {
    "sign.c": "d79c85f77529a7f9d3787ca909c931c76dce14ba09ccf75e6b956bb1b7be8ddc",
    "ref/snova_ref.c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
    "ref/symmetric_ref.c": "88af5829f0bd9dfbff74b58abda0fa18abc5835c45be304bb26d2edab02e204e",
    "opt/snova_opt_16.c": "be17fd5e17ac4adc4892a9c844d0f16ca6932bc693db00d8d4084f5fbae9ed4e",
    "opt/snova_opt_16_5.c": "9937528115964adc20dc06927f7a2b2ea6bf2ff5200cd48353b8aa6d86d55be0",
    "opt/symmetric.c": "4d970520416d66d291a1a4b12bc324ce6a1ba5b6810c9c149d4167b390fdf7cc",
    "gen/snova_opt_16_2.c": "92e2356eb80c3c7e387193465009bbd36da7cb43f57370a97b7bc6f59487aaa1",
    "gen/snova_opt_q_r.c": "c5992f77a79ba0474a5d3b553f369165c1660810a6b72a43652409bd4aa0bffc",
    "gen/snova_opt_q_s.c": "fc6dc682b1a96aa16087af59f4ca0fd7d6788e7db6eadad89788bcad6af7c5dd",
    "avx2/secure_clear.h": "86767bd45f00ae85c841c044ac44720e3e45641541ae8a46422cca7f7f901a79",
    "avx2/snova_rect.h": "c4aadde75c026b58973b83f5aae3059f4335b62705083ab44ac65d557f4a71d4",
    "avx2/snova_rect_api.h": "21f577aa22e50ddf88a7fcdab67200198ac167753c7423e5891fff2f8055dacc",
    "avx2/snova_rect_sign.h": "0d21025a4e105b9b54639d9cc93889182e9817efd876cc1e916f1652b61dfdac",
    "avx2/snova_rect_keygen.h": "bf222a5e1992f1fcc435434c7b3f603cdbabcc88224078aabdfa1ce1c4c6ed1c",
    "avx2/keccak.c": "dde8f1f831b2048a7267913b4a4ede1fd1a8aaac3b173dbf244cf5abc7412912",
    "avx2/keccak.h": "a8b4d5bea0b01fc375bbcffe00c095502a85efc8453ddbd46699c773f3a78a22",
}

STACK_DRIVER_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

#ifdef AVX2_TREE_BUILD
#include "snova_core/drbg.h"
#include "primitives/sym_shake.h"
#include "third_party/keccak_legacy/keccak.h"
#else
#include "rng.h"
#include "symmetric.h"
#endif

enum {
    SNOVA_IK_V = 29,
    SNOVA_IK_O = 3,
    SNOVA_IK_L = 4,
    SNOVA_IK_L2 = 16,
    SNOVA_IK_LR = 32,
    VINEGAR_BYTES = (SNOVA_IK_V * SNOVA_IK_LR + 1) / 2, /* 464 bytes -> 4 Keccak-f calls */
    VINEGAR_BLOCKS = (VINEGAR_BYTES + 135) / 136,       /* 4 */
    VINEGAR_POS_END = VINEGAR_BYTES % 136,              /* 56 */
    T12_LEN = SNOVA_IK_O * SNOVA_IK_V * SNOVA_IK_L2,    /* 1,392 bytes */
    STACK_BYTES = 2 * 1024 * 1024
};

static void wipe_mem(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--) *vp++ = 0;
}

static size_t count_needle(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen) {
    if (nlen == 0 || hlen < nlen) return 0;
    size_t hits = 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) {
            hits++;
        }
    }
    return hits;
}

/* Exact FIPS-202 Keccak-f[1600] inverse to recover the absorbed rate-136 input block
 * (sk_seed || digest || salt || num_sign || 0x1F || 0..0 || 0x80 || 0^64) from an unwiped
 * 200-byte vinegar sponge state left on the dead stack. */
static const uint64_t K_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
static const int K_RHO[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};
static const int K_PI[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};
static uint64_t K_THETA_INV[320][5];

static inline uint64_t rol64(uint64_t x, int n) { return (x << n) | (x >> (64 - n)); }
static inline uint64_t ror64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

static void init_theta_inv(void) {
    uint64_t mat[320][5];
    memset(mat, 0, sizeof(mat));
    memset(K_THETA_INV, 0, sizeof(K_THETA_INV));
    for (int x = 0; x < 5; x++) {
        for (int z = 0; z < 64; z++) {
            int row = x * 64 + z;
            mat[row][x] |= (1ULL << z);
            mat[row][(x + 4) % 5] |= (1ULL << z);
            mat[row][(x + 1) % 5] |= (1ULL << ((z + 63) & 63));
            K_THETA_INV[row][x] |= (1ULL << z);
        }
    }
    for (int col = 0; col < 320; col++) {
        int cw = col >> 6, cb = col & 63;
        int piv = -1;
        for (int r = col; r < 320; r++) {
            if ((mat[r][cw] >> cb) & 1ULL) { piv = r; break; }
        }
        if (piv < 0) exit(20);
        if (piv != col) {
            for (int w = 0; w < 5; w++) {
                uint64_t t = mat[col][w]; mat[col][w] = mat[piv][w]; mat[piv][w] = t;
                t = K_THETA_INV[col][w]; K_THETA_INV[col][w] = K_THETA_INV[piv][w]; K_THETA_INV[piv][w] = t;
            }
        }
        for (int r = 0; r < 320; r++) {
            if (r != col && ((mat[r][cw] >> cb) & 1ULL)) {
                for (int w = 0; w < 5; w++) {
                    mat[r][w] ^= mat[col][w];
                    K_THETA_INV[r][w] ^= K_THETA_INV[col][w];
                }
            }
        }
    }
}

static void keccakf_inv_200(uint8_t state[200]) {
    uint64_t s[25];
    memcpy(s, state, 200);
    for (int r = 23; r >= 0; r--) {
        s[0] ^= K_RC[r];
        for (int j = 0; j < 25; j += 5) {
            uint64_t b[5], out[5];
            for (int i = 0; i < 5; i++) b[i] = s[j + i];
            for (int i = 0; i < 5; i++) {
                uint64_t t = b[(i + 2) % 5] ^ ((~b[(i + 3) % 5]) & b[(i + 4) % 5]);
                out[i] = b[i] ^ ((~b[(i + 1) % 5]) & t);
            }
            for (int i = 0; i < 5; i++) s[j + i] = out[i];
        }
        uint64_t old[25];
        old[0] = s[0];
        old[1] = ror64(s[K_PI[0]], K_RHO[0]);
        for (int i = 1; i < 24; i++) {
            old[K_PI[i - 1]] = ror64(s[K_PI[i]], K_RHO[i]);
        }
        memcpy(s, old, sizeof(s));

        uint64_t c_new[5], c_old[5] = {0};
        for (int x = 0; x < 5; x++) {
            c_new[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
        }
        for (int bit = 0; bit < 320; bit++) {
            uint64_t p = (K_THETA_INV[bit][0] & c_new[0]) ^ (K_THETA_INV[bit][1] & c_new[1])
                       ^ (K_THETA_INV[bit][2] & c_new[2]) ^ (K_THETA_INV[bit][3] & c_new[3])
                       ^ (K_THETA_INV[bit][4] & c_new[4]);
            if (__builtin_parityll(p)) {
                c_old[bit >> 6] |= (1ULL << (bit & 63));
            }
        }
        for (int x = 0; x < 5; x++) {
            uint64_t d = c_old[(x + 4) % 5] ^ rol64(c_old[(x + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) s[j + x] ^= d;
        }
    }
    memcpy(state, s, 200);
}

static void compute_expected_vinegar_state(
    const uint8_t sk_seed[32],
    const uint8_t digest[64],
    const uint8_t salt[16],
    uint8_t num_sign,
    uint8_t out_state[200]
) {
    uint8_t dummy[VINEGAR_BYTES];
#ifdef AVX2_TREE_BUILD
    keccak_ctx v;
    shake_init(&v, 256);
    shake_absorb(&v, sk_seed, 32);
    shake_absorb(&v, digest, 64);
    shake_absorb(&v, salt, 16);
    shake_absorb(&v, &num_sign, 1);
    shake_finalize(&v);
    shake_squeeze(&v, dummy, sizeof(dummy));
    memcpy(out_state, v.st, 200);
    wipe_mem(&v, sizeof(v));
#else
    shake_t v;
    shake256_init(&v);
    shake_absorb(&v, sk_seed, 32);
    shake_absorb(&v, digest, 64);
    shake_absorb(&v, salt, 16);
    shake_absorb(&v, &num_sign, 1);
    shake_finalize(&v);
    shake_squeeze(dummy, sizeof(dummy), &v);
    memcpy(out_state, v.state, 200);
    wipe_mem(&v, sizeof(v));
#endif
    wipe_mem(dummy, sizeof(dummy));
}

/* Recompute expected T12 (both 1,392-byte gf_t and 2,784-byte gf16_expand uint16_t forms)
 * from sk_seed using GF(16) = F_2[x]/(x^4 + x + 1) and SNOVA's S matrix, so the driver
 * verifies exact T12 trapdoor residue independently of internal static helpers. */
static uint8_t gf16_mul_ref(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 4; i++) {
        if (b & 1) p ^= a;
        b >>= 1;
        a <<= 1;
        if (a & 0x10) a ^= 0x13;
    }
    return (uint8_t)(p & 0x0f);
}

static uint16_t gf16_exp_u16(uint8_t a) {
    uint16_t v = (uint16_t)(a | (a << 3) | (a << 6) | (a << 9));
    return (uint16_t)(v & 0x1111u);
}

static void derive_expected_t12(
    const uint8_t sk_seed[32],
    uint8_t t12_gf[T12_LEN],
    uint16_t t12_u16[T12_LEN]
) {
    uint8_t S[4 * 16];
    memset(S, 0, sizeof(S));
    for (int i = 0; i < 4; i++) S[i * 4 + i] = 1;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            S[16 + i * 4 + j] = (uint8_t)(8 - (i + j));
    for (int ab = 2; ab < 4; ab++) {
        for (int i = 0; i < 4; i++)
            for (int j = 0; j < 4; j++) {
                uint8_t acc = 0;
                for (int k = 0; k < 4; k++)
                    acc ^= gf16_mul_ref(S[16 + i * 4 + k], S[(ab - 1) * 16 + k * 4 + j]);
                S[ab * 16 + i * 4 + j] = acc;
            }
    }
    uint8_t raw[(SNOVA_IK_O * SNOVA_IK_V * SNOVA_IK_L + 1) / 2];
    shake256(raw, sizeof(raw), sk_seed, 32);
    uint8_t coef[SNOVA_IK_O * SNOVA_IK_V * SNOVA_IK_L];
    for (size_t i = 0; i < sizeof(raw); i++) {
        coef[2 * i] = (uint8_t)(raw[i] & 0x0f);
        coef[2 * i + 1] = (uint8_t)(raw[i] >> 4);
    }
    for (size_t c = 0; c < SNOVA_IK_O * SNOVA_IK_V; c++) {
        for (int i = 0; i < 16; i++) {
            uint8_t sum = 0;
            for (int j = 0; j < 4; j++)
                sum ^= gf16_mul_ref(coef[c * 4 + j], S[j * 16 + i]);
            t12_gf[c * 16 + i] = sum;
            t12_u16[c * 16 + i] = gf16_exp_u16(sum);
        }
    }
    wipe_mem(raw, sizeof(raw));
    wipe_mem(coef, sizeof(coef));
}

typedef struct {
    uint8_t *pk;
    uint8_t *sk;
    const uint8_t *stack_base;
    uint8_t *snap;
    size_t snap_len;
    int rc;
} kp_job_t;

static void *kp_thread(void *arg) {
    kp_job_t *j = (kp_job_t *)arg;
    volatile uint8_t sp_marker = 0x5A;
    j->rc = crypto_sign_keypair(j->pk, j->sk);
    const volatile uint8_t *src = (const volatile uint8_t *)j->stack_base;
    size_t dead_len = (size_t)((const uint8_t *)&sp_marker - j->stack_base);
    if (dead_len > STACK_BYTES) dead_len = STACK_BYTES;
    for (size_t i = 0; i < dead_len; i++) {
        j->snap[i] = src[i];
    }
    j->snap_len = dead_len;
    return NULL;
}

typedef struct {
    uint8_t *sm;
    unsigned long long *smlen;
    const uint8_t *m;
    unsigned long long mlen;
    const uint8_t *sk;
    const uint8_t *stack_base;
    uint8_t *snap;
    size_t snap_len;
    int rc;
} sign_job_t;

static void *sign_thread(void *arg) {
    sign_job_t *j = (sign_job_t *)arg;
    volatile uint8_t sp_marker = 0x5A;
    j->rc = crypto_sign(j->sm, j->smlen, j->m, j->mlen, j->sk);
    const volatile uint8_t *src = (const volatile uint8_t *)j->stack_base;
    size_t dead_len = (size_t)((const uint8_t *)&sp_marker - j->stack_base);
    if (dead_len > STACK_BYTES) dead_len = STACK_BYTES;
    for (size_t i = 0; i < dead_len; i++) {
        j->snap[i] = src[i];
    }
    j->snap_len = dead_len;
    return NULL;
}

static void run_on_stack(void *(*fn)(void *), void *arg, void *stack_mem, size_t stack_len) {
    pthread_attr_t attr;
    pthread_t tid;
    if (pthread_attr_init(&attr) != 0) exit(10);
    if (pthread_attr_setstack(&attr, stack_mem, stack_len) != 0) exit(11);
    if (pthread_create(&tid, &attr, fn, arg) != 0) exit(12);
    pthread_attr_destroy(&attr);
    if (pthread_join(tid, NULL) != 0) exit(13);
}

static int sign_and_verify_fresh(
    const uint8_t pk[CRYPTO_PUBLICKEYBYTES],
    const uint8_t pk_hash[48],
    const uint8_t recovered_sk_seed[32],
    const uint8_t *fresh_msg,
    unsigned long long fresh_mlen,
    int *out_verify_rc
) {
    uint8_t rebuilt_sk[CRYPTO_SECRETKEYBYTES];
    memcpy(rebuilt_sk, pk, 16);
    memcpy(rebuilt_sk + 16, recovered_sk_seed, 32);
    memcpy(rebuilt_sk + 48, pk_hash, 48);
    uint8_t sm2[CRYPTO_BYTES + 512];
    uint8_t out2[CRYPTO_BYTES + 512];
    unsigned long long sm2_len = 0, out2_len = 0;
    int match = 0;
    *out_verify_rc = -1;
    if (crypto_sign(sm2, &sm2_len, fresh_msg, fresh_mlen, rebuilt_sk) == 0) {
        *out_verify_rc = crypto_sign_open(out2, &out2_len, sm2, sm2_len, pk);
        match = (
            *out_verify_rc == 0 &&
            out2_len == fresh_mlen &&
            memcmp(out2, fresh_msg, (size_t)fresh_mlen) == 0
        );
    }
    wipe_mem(rebuilt_sk, sizeof(rebuilt_sk));
    return match;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    init_theta_inv();

    uint8_t ent[48];
    for (int i = 0; i < 48; i++) {
        unsigned int v = 0;
        sscanf(argv[1] + 2 * i, "%02x", &v);
        ent[i] = (uint8_t)v;
    }
    const uint8_t *fresh_msg = (const uint8_t *)argv[2];
    const unsigned long long fresh_mlen = (unsigned long long)strlen(argv[2]);

    /* Warm lazy global tables on main stack before allocating test stacks. */
    {
        randombytes_init(ent, NULL, 256);
        uint8_t wpk[CRYPTO_PUBLICKEYBYTES], wsk[CRYPTO_SECRETKEYBYTES];
        uint8_t wsm[CRYPTO_BYTES + 8], wm[CRYPTO_BYTES + 8];
        unsigned long long wsmlen = 0, wmlen = 0;
        (void)crypto_sign_keypair(wpk, wsk);
        (void)crypto_sign(wsm, &wsmlen, (const uint8_t *)"warmup!", 7, wsk);
        (void)crypto_sign_open(wm, &wmlen, wsm, wsmlen, wpk);
        wipe_mem(wsk, sizeof(wsk));
    }

    randombytes_init(ent, NULL, 256);
    void *kp_stack_raw = NULL, *sg_stack_raw = NULL;
    if (posix_memalign(&kp_stack_raw, 4096, STACK_BYTES) != 0) return 3;
    if (posix_memalign(&sg_stack_raw, 4096, STACK_BYTES) != 0) return 3;
    uint8_t *kp_stack = (uint8_t *)kp_stack_raw;
    uint8_t *sg_stack = (uint8_t *)sg_stack_raw;
    memset(kp_stack, 0xA5, STACK_BYTES);
    memset(sg_stack, 0xA5, STACK_BYTES);

    uint8_t *kp_snap = (uint8_t *)malloc(STACK_BYTES);
    uint8_t *sg_snap = (uint8_t *)malloc(STACK_BYTES);
    if (!kp_snap || !sg_snap) return 3;
    memset(kp_snap, 0xA5, STACK_BYTES);
    memset(sg_snap, 0xA5, STACK_BYTES);

    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    kp_job_t kp_job = {
        .pk = pk, .sk = sk,
        .stack_base = kp_stack, .snap = kp_snap, .snap_len = 0,
        .rc = -1,
    };

    /* Run crypto_sign_keypair on kp_stack. */
    run_on_stack(kp_thread, &kp_job, kp_stack, STACK_BYTES);
    if (kp_job.rc != 0 || kp_job.snap_len == 0) return 4;

    /* Record expected sk_seed and T12 patterns, check prefill of sg_stack before sign. */
    uint8_t expected_seed48[48];
    uint8_t expected_sk_seed[32];
    memcpy(expected_seed48, sk, 48);
    memcpy(expected_sk_seed, sk + 16, 32);
    uint8_t expected_t12_gf[T12_LEN];
    uint16_t expected_t12_u16[T12_LEN];
    derive_expected_t12(expected_sk_seed, expected_t12_gf, expected_t12_u16);

    size_t prefill_sk_seed_hits = count_needle(sg_stack, STACK_BYTES, expected_sk_seed, 32);
    size_t prefill_t12_hits = count_needle(sg_stack, STACK_BYTES, expected_t12_gf, T12_LEN)
                            + count_needle(sg_stack, STACK_BYTES, (const uint8_t *)expected_t12_u16, sizeof(expected_t12_u16));

    /* Run crypto_sign on sg_stack. */
    const uint8_t msg1[27] = "SNOVA-16 initial signed msg";
    uint8_t sm1[CRYPTO_BYTES + sizeof(msg1)];
    unsigned long long sm1_len = 0;
    sign_job_t sg_job = {
        .sm = sm1, .smlen = &sm1_len, .m = msg1, .mlen = sizeof(msg1), .sk = sk,
        .stack_base = sg_stack, .snap = sg_snap, .snap_len = 0,
        .rc = -1,
    };
    run_on_stack(sign_thread, &sg_job, sg_stack, STACK_BYTES);
    if (sg_job.rc != 0 || sg_job.snap_len == 0) return 5;

    /* Zero caller's sk immediately before inspecting dead-stack snapshots. */
    wipe_mem(sk, sizeof(sk));

    uint8_t msg1_digest[64];
    shake256(msg1_digest, 64, msg1, sizeof(msg1));
    const uint8_t *salt1 = sm1 + CRYPTO_BYTES - 16;

    size_t kp_seed48_hits = count_needle(kp_snap, kp_job.snap_len, expected_seed48, 48);
    size_t kp_sk_seed_hits = count_needle(kp_snap, kp_job.snap_len, expected_sk_seed, 32);
    size_t kp_t12_gf_hits = count_needle(kp_snap, kp_job.snap_len, expected_t12_gf, T12_LEN);

    size_t sg_sk_seed_hits = count_needle(sg_snap, sg_job.snap_len, expected_sk_seed, 32);
    size_t sg_t12_gf_hits = count_needle(sg_snap, sg_job.snap_len, expected_t12_gf, T12_LEN);
    size_t sg_t12_u16_hits = count_needle(sg_snap, sg_job.snap_len, (const uint8_t *)expected_t12_u16, sizeof(expected_t12_u16));

    /* Check dead-stack presence of the 200-byte vinegar SHAKE256 sponge state and its 64-byte
     * capacity across num_sign attempts 1..32 (handling any rejection-sampling retry count). */
    memset(kp_stack, 0xA5, STACK_BYTES);
    size_t prefill_sponge_hits = 0;
    size_t sg_vinegar_sponge200_hits = 0;
    size_t sg_vinegar_cap64_hits = 0;
    int sg_vinegar_matched_attempt = 0;
    for (int att = 1; att <= 32; att++) {
        uint8_t exp_st[200];
        compute_expected_vinegar_state(expected_sk_seed, msg1_digest, salt1, (uint8_t)att, exp_st);
        if (att == 1) {
            prefill_sponge_hits += count_needle(kp_stack, STACK_BYTES, exp_st + 136, 64);
        }
        size_t h200 = count_needle(sg_snap, sg_job.snap_len, exp_st, 200);
        size_t h64 = count_needle(sg_snap, sg_job.snap_len, exp_st + 136, 64);
        if (h200 > 0 || h64 > 0) {
            sg_vinegar_sponge200_hits += h200;
            sg_vinegar_cap64_hits += h64;
            sg_vinegar_matched_attempt = att;
        }
        wipe_mem(exp_st, sizeof(exp_st));
    }

    /* Blind recovery 1 (pk_seed/pk_hash flanks in expanded_SK, snova.h:200-204). */
    uint8_t pk_hash[48];
    shake256(pk_hash, 48, pk, CRYPTO_PUBLICKEYBYTES);
    int blind_recovered = 0;
    int fresh_sign_verify_rc = -1;
    int fresh_msg_match = 0;
    for (size_t off = 0; off + 96 <= sg_job.snap_len; off++) {
        if (memcmp(sg_snap + off, pk, 16) == 0 &&
            memcmp(sg_snap + off + 48, pk_hash, 48) == 0) {
            blind_recovered = (memcmp(sg_snap + off + 16, expected_sk_seed, 32) == 0);
            fresh_msg_match = sign_and_verify_fresh(
                pk, pk_hash, sg_snap + off + 16, fresh_msg, fresh_mlen, &fresh_sign_verify_rc
            );
            break;
        }
    }

    /* Blind recovery 2 (vinegar SHAKE256 sponge state + Keccak-f[1600]^{-1}): locate the
     * context metadata on the dead stack using only public parameter constants, invert
     * Keccak-f[1600] VINEGAR_BLOCKS=4 times, validate public digest, salt, padding, and
     * zero capacity, then extract sk_seed = st0[0..32) and sign a fresh message. */
    int blind_sponge_recovered = 0;
    int sponge_fresh_sign_verify_rc = -1;
    int sponge_fresh_msg_match = 0;
    uint8_t zero_pad21[21] = {0};
    uint8_t zero_cap64[64] = {0};
#ifdef AVX2_TREE_BUILD
    const size_t ctx_size = sizeof(keccak_ctx);
    for (size_t off = 0; off + ctx_size <= sg_job.snap_len; off += 8) {
        keccak_ctx cand;
        memcpy(&cand, sg_snap + off, ctx_size);
        if (cand.pos == VINEGAR_POS_END && cand.rate == 136 &&
            cand.delim == 0x1Fu && cand.squeezing == 1) {
            uint8_t st[200];
            memcpy(st, cand.st, 200);
            for (int b = 0; b < VINEGAR_BLOCKS; b++) keccakf_inv_200(st);
            if (memcmp(st + 32, msg1_digest, 64) == 0 &&
                memcmp(st + 96, salt1, 16) == 0 &&
                st[112] >= 1 && st[112] <= 254 &&
                st[113] == 0x1Fu &&
                memcmp(st + 114, zero_pad21, 21) == 0 &&
                st[135] == 0x80u &&
                memcmp(st + 136, zero_cap64, 64) == 0) {
                blind_sponge_recovered = (memcmp(st, expected_sk_seed, 32) == 0);
                sponge_fresh_msg_match = sign_and_verify_fresh(
                    pk, pk_hash, st, fresh_msg, fresh_mlen, &sponge_fresh_sign_verify_rc
                );
                wipe_mem(st, sizeof(st));
                break;
            }
            wipe_mem(st, sizeof(st));
        }
    }
#else
    const size_t ctx_size = sizeof(shake_t);
    for (size_t off = 0; off + ctx_size <= sg_job.snap_len; off += 8) {
        shake_t cand;
        memcpy(&cand, sg_snap + off, ctx_size);
        if (cand.state[25] == (136u - VINEGAR_POS_END) && cand.state[26] == 136u) {
            uint8_t st[200];
            memcpy(st, cand.state, 200);
            for (int b = 0; b < VINEGAR_BLOCKS; b++) keccakf_inv_200(st);
            if (memcmp(st + 32, msg1_digest, 64) == 0 &&
                memcmp(st + 96, salt1, 16) == 0 &&
                st[112] >= 1 && st[112] <= 254 &&
                st[113] == 0x1Fu &&
                memcmp(st + 114, zero_pad21, 21) == 0 &&
                st[135] == 0x80u &&
                memcmp(st + 136, zero_cap64, 64) == 0) {
                blind_sponge_recovered = (memcmp(st, expected_sk_seed, 32) == 0);
                sponge_fresh_msg_match = sign_and_verify_fresh(
                    pk, pk_hash, st, fresh_msg, fresh_mlen, &sponge_fresh_sign_verify_rc
                );
                wipe_mem(st, sizeof(st));
                break;
            }
            wipe_mem(st, sizeof(st));
        }
    }
#endif

    uint8_t pk_digest[32], sm1_digest[32];
    shake256(pk_digest, 32, pk, sizeof(pk));
    shake256(sm1_digest, 32, sm1, (size_t)sm1_len);

    printf("prefill_sk_seed_hits=%zu\n", prefill_sk_seed_hits);
    printf("prefill_t12_hits=%zu\n", prefill_t12_hits);
    printf("prefill_sponge_hits=%zu\n", prefill_sponge_hits);
    printf("kp_seed48_hits=%zu\n", kp_seed48_hits);
    printf("kp_sk_seed_hits=%zu\n", kp_sk_seed_hits);
    printf("kp_t12_gf_hits=%zu\n", kp_t12_gf_hits);
    printf("sg_sk_seed_hits=%zu\n", sg_sk_seed_hits);
    printf("sg_t12_gf_hits=%zu\n", sg_t12_gf_hits);
    printf("sg_t12_u16_hits=%zu\n", sg_t12_u16_hits);
    printf("sg_vinegar_sponge200_hits=%zu\n", sg_vinegar_sponge200_hits);
    printf("sg_vinegar_cap64_hits=%zu\n", sg_vinegar_cap64_hits);
    printf("sg_vinegar_matched_attempt=%d\n", sg_vinegar_matched_attempt);
    printf("blind_recovered_from_pk_flanks=%d\n", blind_recovered);
    printf("fresh_sign_verify_rc=%d\n", fresh_sign_verify_rc);
    printf("fresh_msg_match=%d\n", fresh_msg_match);
    printf("blind_sponge_recovered=%d\n", blind_sponge_recovered);
    printf("sponge_fresh_sign_verify_rc=%d\n", sponge_fresh_sign_verify_rc);
    printf("sponge_fresh_msg_match=%d\n", sponge_fresh_msg_match);
    printf("pk_shake256=");
    for (int i = 0; i < 32; i++) printf("%02x", pk_digest[i]);
    printf("\nsm1_shake256=");
    for (int i = 0; i < 32; i++) printf("%02x", sm1_digest[i]);
    printf("\n");

    wipe_mem(expected_seed48, sizeof(expected_seed48));
    wipe_mem(expected_sk_seed, sizeof(expected_sk_seed));
    wipe_mem(expected_t12_gf, sizeof(expected_t12_gf));
    wipe_mem(expected_t12_u16, sizeof(expected_t12_u16));
    wipe_mem(kp_snap, STACK_BYTES);
    wipe_mem(sg_snap, STACK_BYTES);
    free(kp_snap);
    free(sg_snap);
    wipe_mem(kp_stack, STACK_BYTES);
    wipe_mem(sg_stack, STACK_BYTES);
    free(kp_stack_raw);
    free(sg_stack_raw);
    return 0;
}
"""


class Skip(Exception):
    """Raised when no C11/pthread compiler is available."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_checks() -> tuple[dict[str, bool], dict[str, str], list[str]]:
    checks: dict[str, bool] = {}
    pinned: dict[str, str] = {}
    problems: list[str] = []

    dirs = sorted(p.name for p in REF_TREE.iterdir() if p.is_dir())
    sign_ok = len(dirs) == 18
    for d in dirs:
        if sha256_file(REF_TREE / d / "sign.c") != PINNED["sign.c"]:
            problems.append(f"Reference_Implementation/{d}/sign.c mismatch")
            sign_ok = False
        if sha256_file(OPT_TREE / d / "sign.c") != PINNED["sign.c"]:
            problems.append(f"Optimized_Implementation/{d}/sign.c mismatch")
            sign_ok = False
    if sha256_file(GEN_TREE / "sign.c") != PINNED["sign.c"]:
        problems.append("Additional_Implementations/generic/sign.c mismatch")
        sign_ok = False
    pinned["{Reference,Optimized,generic}/sign.c"] = sha256_file(REF_TREE / SET / "sign.c")
    checks["all_37_ref_opt_generic_sign_c_identical_and_unwiped"] = (
        sign_ok and "clear" not in (REF_TREE / SET / "sign.c").read_text(encoding="utf-8").lower()
    )

    ref_dirs = sorted(p.name for p in REF_TREE.iterdir() if p.is_dir())
    opt_dirs = sorted(p.name for p in OPT_TREE.iterdir() if p.is_dir())
    core_ok = len(ref_dirs) == 18 and len(opt_dirs) == 18
    opt_16_count = 0
    opt_16_5_count = 0
    for d in ref_dirs:
        if sha256_file(REF_TREE / d / "snova_ref.c") != PINNED["ref/snova_ref.c"]:
            problems.append(f"Reference_Implementation/{d}/snova_ref.c mismatch")
            core_ok = False
        if sha256_file(REF_TREE / d / "symmetric_ref.c") != PINNED["ref/symmetric_ref.c"]:
            problems.append(f"Reference_Implementation/{d}/symmetric_ref.c mismatch")
            core_ok = False
    for d in opt_dirs:
        p16 = OPT_TREE / d / "snova_opt_16.c"
        p16_5 = OPT_TREE / d / "snova_opt_16_5.c"
        if p16.is_file():
            opt_16_count += 1
            if sha256_file(p16) != PINNED["opt/snova_opt_16.c"]:
                problems.append(f"Optimized_Implementation/{d}/snova_opt_16.c mismatch")
                core_ok = False
        elif p16_5.is_file():
            opt_16_5_count += 1
            if sha256_file(p16_5) != PINNED["opt/snova_opt_16_5.c"]:
                problems.append(f"Optimized_Implementation/{d}/snova_opt_16_5.c mismatch")
                core_ok = False
        else:
            problems.append(f"Optimized_Implementation/{d}: missing snova_opt_16*.c")
            core_ok = False
        if sha256_file(OPT_TREE / d / "symmetric.c") != PINNED["opt/symmetric.c"]:
            problems.append(f"Optimized_Implementation/{d}/symmetric.c mismatch")
            core_ok = False
    core_ok = core_ok and (opt_16_count == 12) and (opt_16_5_count == 6)
    pinned["Reference_Implementation/*/snova_ref.c"] = sha256_file(REF_TREE / SET / "snova_ref.c")
    pinned["Reference_Implementation/*/symmetric_ref.c"] = sha256_file(REF_TREE / SET / "symmetric_ref.c")
    pinned["Optimized_Implementation/{l=4}/snova_opt_16.c"] = sha256_file(OPT_TREE / SET / "snova_opt_16.c")
    pinned["Optimized_Implementation/{l=5}/snova_opt_16_5.c"] = sha256_file(OPT_TREE / "SNOVA_V_K/snova_opt_16_5.c")
    pinned["Optimized_Implementation/*/symmetric.c"] = sha256_file(OPT_TREE / SET / "symmetric.c")
    checks["all_36_ref_and_opt_core_and_symmetric_sources_match"] = core_ok

    avx2_ok = True
    for tree_name, tree in (("AVX2", AVX2_TREE), ("GFNI", GFNI_TREE)):
        tdirs = sorted(p for p in tree.iterdir() if p.is_dir())
        if len(tdirs) != 18:
            problems.append(f"{tree_name}: expected 18 dirs, found {len(tdirs)}")
            avx2_ok = False
        for d in tdirs:
            for key in ("secure_clear.h", "snova_rect_api.h", "snova_rect_sign.h", "snova_rect_keygen.h"):
                p = d / "src/snova_core" / key
                if sha256_file(p) != PINNED[f"avx2/{key}"]:
                    problems.append(f"{tree_name}/{d.name}/src/snova_core/{key} mismatch")
                    avx2_ok = False
    for key in ("secure_clear.h", "snova_rect_api.h", "snova_rect_sign.h", "snova_rect_keygen.h"):
        pinned[f"{{AVX2,GFNI}}/*/src/snova_core/{key}"] = sha256_file(AVX2_TREE / SET / "src/snova_core" / key)
    api_txt = (AVX2_TREE / SET / "src/snova_core/snova_rect_api.h").read_text(encoding="utf-8")
    sign_txt = (AVX2_TREE / SET / "src/snova_core/snova_rect_sign.h").read_text(encoding="utf-8")
    checks["all_36_avx2_and_gfni_trees_pinned_and_call_snova_clear_obj"] = (
        avx2_ok and "SNOVA_CLEAR_OBJ(seed);" in api_txt and "SNOVA_CLEAR_OBJ(skx);" in sign_txt
    )

    # Pin unwiped vinegar/T12 SHAKE256 sponge files across all 36 AVX2+GFNI dirs and generic.
    sponge_ok = True
    avx_sponge_files = (
        ("src/snova_core/snova_rect.h", PINNED["avx2/snova_rect.h"]),
        ("src/snova_core/snova_rect_sign.h", PINNED["avx2/snova_rect_sign.h"]),
        ("src/third_party/keccak_legacy/keccak.c", PINNED["avx2/keccak.c"]),
        ("src/third_party/keccak_legacy/keccak.h", PINNED["avx2/keccak.h"]),
    )
    for tree_name, tree in (("AVX2", AVX2_TREE), ("GFNI", GFNI_TREE)):
        tdirs = sorted(p for p in tree.iterdir() if p.is_dir())
        if len(tdirs) != 18:
            problems.append(f"{tree_name}: expected 18 dirs, found {len(tdirs)}")
            sponge_ok = False
        for d in tdirs:
            for rel, exp in avx_sponge_files:
                if sha256_file(d / rel) != exp:
                    problems.append(f"{tree_name}/{d.name}/{rel} mismatch")
                    sponge_ok = False
    for rel, _ in avx_sponge_files:
        pinned[f"{{AVX2,GFNI}}/*/{rel}"] = sha256_file(AVX2_TREE / SET / rel)

    other_sponge_files = (
        ("Additional_Implementations/generic/snova_opt_16_2.c", GEN_TREE / "snova_opt_16_2.c", PINNED["gen/snova_opt_16_2.c"]),
        ("Additional_Implementations/generic/snova_opt_q_r.c", GEN_TREE / "snova_opt_q_r.c", PINNED["gen/snova_opt_q_r.c"]),
        ("Additional_Implementations/generic/snova_opt_q_s.c", GEN_TREE / "snova_opt_q_s.c", PINNED["gen/snova_opt_q_s.c"]),
    )
    for label, path, exp in other_sponge_files:
        actual = sha256_file(path)
        pinned[label] = actual
        if actual != exp:
            problems.append(f"{label} mismatch")
            sponge_ok = False

    rect_txt = (AVX2_TREE / SET / "src/snova_core/snova_rect.h").read_text(encoding="utf-8")
    keccak_txt = (AVX2_TREE / SET / "src/third_party/keccak_legacy/keccak.c").read_text(encoding="utf-8")
    sym_txt = (OPT_TREE / SET / "symmetric.c").read_text(encoding="utf-8")
    sym_ref_txt = (REF_TREE / SET / "symmetric_ref.c").read_text(encoding="utf-8")
    sponge_sites_ok = (
        "keccak_ctx v_instance;" in sign_txt
        and "SNOVA_CLEAR_OBJ(vinegar_in_byte);" in sign_txt
        and "SNOVA_CLEAR_OBJ(v_instance)" not in sign_txt
        and "keccak_ctx state;" in rect_txt
        and "SNOVA_CLEAR_OBJ(state)" not in rect_txt
        and "snova_secure_clear" not in keccak_txt
        and "void shake_release(shake_t* instance) {\n\t(void)instance;\n}" in sym_txt
        and "void shake_release(shake_t* instance) {\n\t(void)instance;\n}" in sym_ref_txt
    )
    checks["pinned_sponge_sources_unwiped_across_all_five_trees"] = sponge_ok and sponge_sites_ok
    return checks, pinned, problems


def make_wiped_sign_c(text: str) -> str:
    helper = (
        "#include <string.h>\n"
        "static inline void snova_test_wipe(void *p, size_t n) {\n"
        "    memset(p, 0, n);\n"
        '    __asm__ __volatile__("" : : "r"(p) : "memory");\n'
        "}\n"
    )
    if text.count("#include <string.h>\n") != 1:
        raise RuntimeError("unexpected sign.c header")
    text = text.replace("#include <string.h>\n", helper, 1)
    old_kp = "\tint res = SNOVA_NAMESPACE(genkeys)(pk, sk, seed);\n\n\treturn res;\n"
    new_kp = "\tint res = SNOVA_NAMESPACE(genkeys)(pk, sk, seed);\n\tsnova_test_wipe(seed, sizeof(seed));\n\treturn res;\n"
    old_err = "\tif (res) {\n\t\treturn res;\n\t}\n"
    new_err = "\tif (res) {\n\t\tsnova_test_wipe(&skx_d, sizeof(skx_d));\n\t\treturn res;\n\t}\n"
    old_end = "\treturn res;\n}\n\nint crypto_sign_open("
    new_end = "\tsnova_test_wipe(&skx_d, sizeof(skx_d));\n\treturn res;\n}\n\nint crypto_sign_open("
    for old, new in ((old_kp, new_kp), (old_err, new_err), (old_end, new_end)):
        if text.count(old) != 1:
            raise RuntimeError("unexpected sign.c body when applying wipe control")
        text = text.replace(old, new, 1)
    return text


def make_wiped_snova_opt_16(text: str, wipe_sponge: bool = False) -> str:
    helper = (
        "#include <string.h>\n"
        "static inline void snova_opt_wipe(void *p, size_t n) {\n"
        "    memset(p, 0, n);\n"
        '    __asm__ __volatile__("" : : "r"(p) : "memory");\n'
        "}\n"
    )
    if text.count("#include <string.h>\n") != 1:
        raise RuntimeError("unexpected snova_opt_16.c include")
    text = text.replace("#include <string.h>\n", helper, 1)

    edits = [
        (
            "\tfor (size_t i1 = 0; i1 < SNOVA_o * SNOVA_v; i1++) {\n"
            "\t\tgen_a_FqS_sec(&T12[i1 * SNOVA_l2], &T12coef[i1 * SNOVA_l]);\n"
            "\t}\n"
            "}\n",
            "\tfor (size_t i1 = 0; i1 < SNOVA_o * SNOVA_v; i1++) {\n"
            "\t\tgen_a_FqS_sec(&T12[i1 * SNOVA_l2], &T12coef[i1 * SNOVA_l]);\n"
            "\t}\n"
            "\tsnova_opt_wipe(T12coef, sizeof(T12coef));\n"
            "\tsnova_opt_wipe(sk_data, sizeof(sk_data));\n"
            "}\n",
        ),
        (
            "#if HASH_PK\n"
            "\tshake256(sk + SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE, BYTES_PK_HASH, pk, BYTES_PK);\n"
            "#endif\n\n"
            "\treturn 0;\n"
            "}\n",
            "#if HASH_PK\n"
            "\tshake256(sk + SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE, BYTES_PK_HASH, pk, BYTES_PK);\n"
            "#endif\n"
            "\tsnova_opt_wipe(T12, sizeof(T12));\n"
            "\tsnova_opt_wipe(T12x, sizeof(T12x));\n"
            "\tsnova_opt_wipe(F12, sizeof(F12));\n"
            "\treturn 0;\n"
            "}\n",
        ),
        (
            "\tfor (int i1 = 0; i1 < SNOVA_o * SNOVA_v * SNOVA_l2; i1++) {\n"
            "\t\tskx->T12[i1] = gf16_expand(T12[i1]);\n"
            "\t}\n",
            "\tfor (int i1 = 0; i1 < SNOVA_o * SNOVA_v * SNOVA_l2; i1++) {\n"
            "\t\tskx->T12[i1] = gf16_expand(T12[i1]);\n"
            "\t}\n"
            "\tsnova_opt_wipe(T12, sizeof(T12));\n",
        ),
        (
            "\t\texpand_gf(signature_in_GF, vinegar_in_byte, SNOVA_v * SNOVA_lr);\n",
            "\t\texpand_gf(signature_in_GF, vinegar_in_byte, SNOVA_v * SNOVA_lr);\n"
            "\t\tsnova_opt_wipe(vinegar_in_byte, sizeof(vinegar_in_byte));\n"
            + ("\t\tsnova_opt_wipe(&v_instance, sizeof(v_instance));\n" if wipe_sponge else ""),
        ),
    ]
    for old, new in edits:
        if text.count(old) != 1:
            raise RuntimeError("unexpected block in snova_opt_16.c when applying wipe control")
        text = text.replace(old, new, 1)
    return text


def make_wiped_symmetric_c(text: str) -> str:
    old = (
        "void shake256(uint8_t* out, size_t outlen, const uint8_t* in, size_t inlen) {\n"
        "\tshake_t instance;\n"
        "\tshake256_init(&instance);\n"
        "\tshake_absorb(&instance, in, inlen);\n"
        "\tshake_finalize(&instance);\n"
        "\tshake_squeeze(out, outlen, &instance);\n"
        "}\n"
    )
    new = (
        "void shake256(uint8_t* out, size_t outlen, const uint8_t* in, size_t inlen) {\n"
        "\tshake_t instance;\n"
        "\tshake256_init(&instance);\n"
        "\tshake_absorb(&instance, in, inlen);\n"
        "\tshake_finalize(&instance);\n"
        "\tshake_squeeze(out, outlen, &instance);\n"
        "\tmemset(&instance, 0, sizeof(instance));\n"
        '\t__asm__ __volatile__("" : : "r"(&instance) : "memory");\n'
        "}\n"
    )
    if text.count(old) != 1:
        raise RuntimeError("unexpected shake256 in symmetric.c")
    return text.replace(old, new, 1)


def make_wiped_avx2_src(src_dir: Path, dst_dir: Path) -> None:
    shutil.copytree(src_dir, dst_dir)
    sign_h = dst_dir / "snova_core/snova_rect_sign.h"
    stxt = sign_h.read_text(encoding="utf-8")
    old_s = "        SNOVA_CLEAR_OBJ(vinegar_in_byte);\n"
    new_s = "        SNOVA_CLEAR_OBJ(vinegar_in_byte);\n        SNOVA_CLEAR_OBJ(v_instance);\n"
    if stxt.count(old_s) != 1:
        raise RuntimeError("unexpected vinegar_in_byte clear in snova_rect_sign.h")
    sign_h.write_text(stxt.replace(old_s, new_s, 1), encoding="utf-8")

    rect_h = dst_dir / "snova_core/snova_rect.h"
    rtxt = rect_h.read_text(encoding="utf-8")
    old_r = "    SNOVA_CLEAR_OBJ(T12coef);\n    SNOVA_CLEAR_OBJ(sk_data);\n"
    new_r = "    SNOVA_CLEAR_OBJ(T12coef);\n    SNOVA_CLEAR_OBJ(sk_data);\n    SNOVA_CLEAR_OBJ(state);\n"
    if rtxt.count(old_r) != 1:
        raise RuntimeError("unexpected expand_T12 clear in snova_rect.h")
    rect_h.write_text(rtxt.replace(old_r, new_r, 1), encoding="utf-8")


def host_cpu_feature(cc: str, work: Path, feature: str, flags: list[str], body: str) -> bool:
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        return False
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        low = cpuinfo.read_text(encoding="utf-8", errors="replace").lower()
        if feature not in low:
            return False
    t_c = work / f"probe_{feature}.c"
    t_b = work / f"probe_{feature}"
    t_c.write_text(body, encoding="utf-8")
    r = subprocess.run([cc, "-std=c11", *flags, str(t_c), "-o", str(t_b)], capture_output=True, text=True)
    return r.returncode == 0 and subprocess.run([str(t_b)], capture_output=True).returncode == 0


def parse_kv(stdout: str) -> dict[str, object]:
    out: dict[str, object] = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            out[k] = v if k.endswith("_shake256") else int(v)
    return out


def build_and_run(cc: str, work: Path) -> tuple[dict[str, dict], bool, bool]:
    drv_c = work / "stack_driver.c"
    drv_c.write_text(STACK_DRIVER_C, encoding="utf-8")

    ref_dir = REF_TREE / SET
    opt_dir = OPT_TREE / SET
    avx2_dir = AVX2_TREE / SET

    wiped_sign = work / "wiped_sign.c"
    wiped_opt_prior = work / "wiped_snova_opt_16_prior.c"
    wiped_opt_full = work / "wiped_snova_opt_16_full.c"
    wiped_sym = work / "wiped_symmetric.c"
    wiped_sign.write_text(make_wiped_sign_c((opt_dir / "sign.c").read_text(encoding="utf-8")), encoding="utf-8")
    wiped_opt_prior.write_text(make_wiped_snova_opt_16((opt_dir / "snova_opt_16.c").read_text(encoding="utf-8"), wipe_sponge=False), encoding="utf-8")
    wiped_opt_full.write_text(make_wiped_snova_opt_16((opt_dir / "snova_opt_16.c").read_text(encoding="utf-8"), wipe_sponge=True), encoding="utf-8")
    wiped_sym.write_text(make_wiped_symmetric_c((opt_dir / "symmetric.c").read_text(encoding="utf-8")), encoding="utf-8")

    wiped_avx2_src = work / "avx2_wiped_src"
    make_wiped_avx2_src(avx2_dir / "src", wiped_avx2_src)

    has_avx2 = host_cpu_feature(
        cc, work, "avx2", ["-mavx2", "-maes", "-mpclmul"],
        "#include <immintrin.h>\nint main(void){__m256i z=_mm256_setzero_si256();return _mm256_movemask_epi8(z);}\n",
    )
    has_gfni = has_avx2 and host_cpu_feature(
        cc, work, "gfni", ["-mavx2", "-maes", "-mpclmul", "-mgfni"],
        "#include <immintrin.h>\nint main(void){__m256i z=_mm256_setzero_si256();z=_mm256_gf2p8mul_epi8(z,z);return _mm256_movemask_epi8(z);}\n",
    )

    inc_a = [f"-I{avx2_dir / 'src'}", f"-I{avx2_dir / 'src/third_party/shake_xkcp'}"]
    inc_a_wiped = [f"-I{wiped_avx2_src}", f"-I{wiped_avx2_src / 'third_party/shake_xkcp'}"]
    avx2_common = [
        "-std=c11", "-O3", "-pthread", "-DAVX2_TREE_BUILD=1",
        "-DSNOVA_V=29", "-DSNOVA_O=3", "-DSNOVA_L=4", "-DSNOVA_Q=16", "-DSNOVA_R=8",
        "-DSNOVA_PK_EXPAND_SHAKE=1", "-DSNOVA_M1=5", "-DSNOVA_WRAPPER_STACK=1",
    ]
    if has_avx2:
        avx2_arch = [
            "-DSNOVA_ARCH_X86_AVX2=1", "-mavx2", "-maes", "-mpclmul",
            "-DRCT_QRP16=1", "-DRCT_MULLO=1", "-DRCT_COEF_MULLO=1",
            "-DRCT_SQ_CM_S2=1", "-DRCT_SQ_RIGHT_DUAL=1", "-DRCT_T12_MULLO=1", "-DRCT_KG_MULLO=1",
        ]
        avx2_support_srcs = [
            avx2_dir / "src/snova_core/drbg.c",
            avx2_dir / "src/primitives/snova_aes.c",
            avx2_dir / "src/gf16_core/gf16.c",
            avx2_dir / "src/gf16_core/gf16m.c",
            avx2_dir / "src/gf16_core/gf16m_mul.c",
            avx2_dir / "src/platforms/x86_avx2/xgf16_avx.c",
            avx2_dir / "src/platforms/x86_avx2/aes_ni.c",
            avx2_dir / "src/third_party/shake_xkcp/KeccakHash.c",
            avx2_dir / "src/third_party/shake_xkcp/SimpleFIPS202.c",
            avx2_dir / "src/third_party/shake_xkcp/KeccakP-1600-opt64.c",
            avx2_dir / "src/third_party/shake_xkcp/KeccakSponge.c",
            avx2_dir / "src/third_party/shake_xkcp/snova_shake_opt.c",
            avx2_dir / "src/third_party/shake_xkcp/KeccakP-1600-times4-SIMD256.c",
            avx2_dir / "src/third_party/keccak_legacy/keccak.c",
        ]
    else:
        avx2_arch = ["-DSNOVA_ARCH_REF=1"]
        avx2_support_srcs = [
            avx2_dir / "src/snova_core/drbg.c",
            avx2_dir / "src/primitives/snova_aes.c",
            avx2_dir / "src/gf16_core/gf16.c",
            avx2_dir / "src/gf16_core/gf16m.c",
            avx2_dir / "src/gf16_core/gf16m_mul.c",
            avx2_dir / "src/platforms/ref/xgf16_ref.c",
            avx2_dir / "src/platforms/ref/aes_ref.c",
            avx2_dir / "src/third_party/shake_xkcp/KeccakHash.c",
            avx2_dir / "src/third_party/shake_xkcp/SimpleFIPS202.c",
            avx2_dir / "src/third_party/shake_xkcp/KeccakP-1600-opt64.c",
            avx2_dir / "src/third_party/shake_xkcp/KeccakSponge.c",
            avx2_dir / "src/third_party/shake_xkcp/snova_shake_ref.c",
            avx2_dir / "src/third_party/keccak_legacy/keccak.c",
        ]

    # Precompile shared support objects in parallel so AVX2/GFNI/wiped/Opt builds share work.
    obj_jobs = []
    avx2_objs = []
    for idx, src in enumerate(avx2_support_srcs):
        obj = work / f"avx2_sup_{idx}_{src.stem}.o"
        avx2_objs.append(str(obj))
        obj_jobs.append(([cc, *avx2_common, *avx2_arch, *inc_a, "-c", str(src), "-o", str(obj)], obj))
    drv_avx2_o = work / "drv_avx2.o"
    obj_jobs.append(([cc, *avx2_common, *avx2_arch, *inc_a, "-c", str(drv_c), "-o", str(drv_avx2_o)], drv_avx2_o))

    opt_aes_o = work / "opt_aes.o"
    opt_rng_o = work / "opt_rng.o"
    opt_sym_o = work / "opt_sym.o"
    drv_opt_o = work / "drv_opt.o"
    for src, obj in (
        (opt_dir / "aes.c", opt_aes_o),
        (opt_dir / "rng.c", opt_rng_o),
        (opt_dir / "symmetric.c", opt_sym_o),
        (drv_c, drv_opt_o),
    ):
        obj_jobs.append(([cc, "-std=c11", "-O3", "-pthread", "-DUSE_AVX2=0", f"-I{opt_dir}", "-c", str(src), "-o", str(obj)], obj))

    def compile_obj(item):
        cmd, out = item
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"compile {out.name} failed: {r.stderr}")

    workers = min(os.cpu_count() or 4, 8)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(compile_obj, obj_jobs))

    jobs = [
        (
            "ref_unmodified",
            [
                cc, "-std=c11", "-O3", "-pthread", "-DSNOVA_REF=1", f"-I{ref_dir}",
                str(ref_dir / "snova_ref.c"), str(ref_dir / "symmetric_ref.c"),
                str(ref_dir / "sign.c"), str(opt_aes_o), str(opt_rng_o), str(drv_opt_o),
                "-o", str(work / "bin_ref_unmodified"),
            ],
            work / "bin_ref_unmodified",
        ),
        (
            "opt_unmodified",
            [
                cc, "-std=c11", "-O3", "-pthread", "-DUSE_AVX2=0", f"-I{opt_dir}",
                str(opt_dir / "snova_opt_16.c"), str(opt_dir / "sign.c"),
                str(opt_sym_o), str(opt_aes_o), str(opt_rng_o), str(drv_opt_o),
                "-o", str(work / "bin_opt_unmodified"),
            ],
            work / "bin_opt_unmodified",
        ),
        (
            "opt_wipes_added",
            [
                cc, "-std=c11", "-O3", "-pthread", "-DUSE_AVX2=0", f"-I{opt_dir}",
                str(wiped_opt_prior), str(wiped_sign),
                str(opt_sym_o), str(opt_aes_o), str(opt_rng_o), str(drv_opt_o),
                "-o", str(work / "bin_opt_wipes_added"),
            ],
            work / "bin_opt_wipes_added",
        ),
        (
            "opt_full_wiped",
            [
                cc, "-std=c11", "-O3", "-pthread", "-DUSE_AVX2=0", f"-I{opt_dir}",
                str(wiped_opt_full), str(wiped_sign), str(wiped_sym),
                str(opt_aes_o), str(opt_rng_o), str(drv_opt_o),
                "-o", str(work / "bin_opt_full_wiped"),
            ],
            work / "bin_opt_full_wiped",
        ),
        (
            "avx2_control",
            [
                cc, *avx2_common, *avx2_arch, *inc_a,
                str(avx2_dir / "src/snova_core/snova.c"),
                *avx2_objs, str(drv_avx2_o),
                "-o", str(work / "bin_avx2_control"),
            ],
            work / "bin_avx2_control",
        ),
        (
            "avx2_sponge_wiped",
            [
                cc, *avx2_common, *avx2_arch, *inc_a_wiped,
                str(wiped_avx2_src / "snova_core/snova.c"),
                *avx2_objs, str(drv_avx2_o),
                "-o", str(work / "bin_avx2_sponge_wiped"),
            ],
            work / "bin_avx2_sponge_wiped",
        ),
    ]
    if has_gfni:
        jobs.append((
            "gfni_unmodified",
            [
                cc, *avx2_common, *avx2_arch, "-mgfni", *inc_a,
                str(GFNI_TREE / SET / "src/snova_core/snova.c"),
                *avx2_objs, str(drv_avx2_o),
                "-o", str(work / "bin_gfni_unmodified"),
            ],
            work / "bin_gfni_unmodified",
        ))

    def build_one(item):
        name, cmd, out_bin = item
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"build {name} failed: {r.stderr}")
        return name, out_bin

    with ThreadPoolExecutor(max_workers=workers) as pool:
        bins = dict(pool.map(build_one, jobs))

    seed_hex = os.urandom(48).hex()
    fresh_msg = f"SNOVA-16 fresh message signed from stack residue {os.urandom(8).hex()}"

    def run_one(item):
        name, bpath = item
        r = subprocess.run(
            [str(bpath), seed_hex, fresh_msg],
            capture_output=True, text=True, check=True, timeout=30,
        )
        return name, parse_kv(r.stdout)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = dict(pool.map(run_one, bins.items()))
    return results, has_avx2, has_gfni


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

    with tempfile.TemporaryDirectory(prefix="snova-16-") as tmp:
        work = Path(tmp)
        try:
            probe = work / "p.c"
            probe.write_text("#include <pthread.h>\nint main(void){return 0;}\n", encoding="utf-8")
            if subprocess.run([cc, "-std=c11", "-pthread", str(probe), "-o", str(work / "p")], capture_output=True).returncode != 0:
                raise Skip("compiler lacks C11/pthread support")
            ver = subprocess.run([cc, "--version"], capture_output=True, text=True)
            compiler_line = (ver.stdout.splitlines() or [cc])[0]
            runs, has_avx2, has_gfni = build_and_run(cc, work)
        except Skip as reason:
            result["status"] = "SKIP"
            result["skip_reason"] = str(reason)
            return emit(result, args.output)
        except (RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as error:
            result.setdefault("problems", []).append(str(error))
            return emit(result, args.output)

    result["measurements"]["compiler"] = compiler_line
    result["measurements"]["parameter_set"] = SET
    result["measurements"]["host_avx2"] = has_avx2
    result["measurements"]["host_gfni"] = has_gfni
    result["measurements"]["stack_bytes_scanned_per_call"] = 2 * 1024 * 1024
    result["measurements"]["builds"] = runs

    ref = runs["ref_unmodified"]
    opt = runs["opt_unmodified"]
    wopt = runs["opt_wipes_added"]
    fopt = runs["opt_full_wiped"]
    avx2 = runs["avx2_control"]
    wavx2 = runs["avx2_sponge_wiped"]

    c = result["checks"]
    c["control_prefilled_stack_has_0_matches_before_calls"] = all(
        b["prefill_sk_seed_hits"] == 0 and b["prefill_t12_hits"] == 0 and b["prefill_sponge_hits"] == 0
        for b in runs.values()
    )
    c["reference_leaves_sk_seed_and_t12_on_keypair_and_sign_stacks"] = (
        ref["kp_seed48_hits"] >= 1
        and ref["kp_sk_seed_hits"] >= 1
        and ref["kp_t12_gf_hits"] >= 1
        and ref["sg_sk_seed_hits"] >= 1
        and ref["sg_t12_gf_hits"] >= 1
    )
    c["optimized_leaves_sk_seed_and_expanded_t12_on_keypair_and_sign_stacks"] = (
        opt["kp_seed48_hits"] >= 1
        and opt["kp_sk_seed_hits"] >= 1
        and opt["kp_t12_gf_hits"] >= 1
        and opt["sg_sk_seed_hits"] >= 1
        and (opt["sg_t12_u16_hits"] >= 1 or opt["sg_t12_gf_hits"] >= 1)
    )
    c["blind_pk_flank_recovery_signs_fresh_message_verified_by_crypto_sign_open"] = (
        ref["blind_recovered_from_pk_flanks"] == 1
        and ref["fresh_sign_verify_rc"] == 0
        and ref["fresh_msg_match"] == 1
        and opt["blind_recovered_from_pk_flanks"] == 1
        and opt["fresh_sign_verify_rc"] == 0
        and opt["fresh_msg_match"] == 1
    )
    c["control_avx2_tree_wipes_seed_and_skx_leaving_0_matches"] = (
        avx2["kp_seed48_hits"] == 0
        and avx2["kp_sk_seed_hits"] == 0
        and avx2["kp_t12_gf_hits"] == 0
        and avx2["sg_sk_seed_hits"] == 0
        and avx2["sg_t12_gf_hits"] == 0
        and avx2["sg_t12_u16_hits"] == 0
        and avx2["blind_recovered_from_pk_flanks"] == 0
    )
    c["control_wipe_added_optimized_copy_leaves_0_matches_and_preserves_outputs"] = (
        wopt["kp_seed48_hits"] == 0
        and wopt["kp_sk_seed_hits"] == 0
        and wopt["kp_t12_gf_hits"] == 0
        and wopt["sg_sk_seed_hits"] == 0
        and wopt["sg_t12_gf_hits"] == 0
        and wopt["sg_t12_u16_hits"] == 0
        and wopt["blind_recovered_from_pk_flanks"] == 0
        and wopt["pk_shake256"] == opt["pk_shake256"]
        and wopt["sm1_shake256"] == opt["sm1_shake256"]
    )
    # Extended checks (#289): unwiped SHAKE256 vinegar sponge state v_instance across all trees.
    c["avx2_leaves_unwiped_vinegar_sponge_and_keccak_inverse_recovers_sk_seed"] = (
        avx2["sg_sk_seed_hits"] == 0
        and avx2["sg_vinegar_sponge200_hits"] >= 1
        and avx2["sg_vinegar_cap64_hits"] >= 1
        and avx2["blind_sponge_recovered"] == 1
        and avx2["sponge_fresh_sign_verify_rc"] == 0
        and avx2["sponge_fresh_msg_match"] == 1
    )
    if has_gfni:
        gfni = runs["gfni_unmodified"]
        c["gfni_leaves_unwiped_vinegar_sponge_and_keccak_inverse_recovers_sk_seed"] = (
            gfni["sg_sk_seed_hits"] == 0
            and gfni["sg_vinegar_sponge200_hits"] >= 1
            and gfni["sg_vinegar_cap64_hits"] >= 1
            and gfni["blind_sponge_recovered"] == 1
            and gfni["sponge_fresh_sign_verify_rc"] == 0
            and gfni["sponge_fresh_msg_match"] == 1
        )
    c["ref_and_opt_including_prior_wipe_set_still_leave_vinegar_sponge"] = all(
        b["sg_vinegar_sponge200_hits"] >= 1
        and b["sg_vinegar_cap64_hits"] >= 1
        and b["blind_sponge_recovered"] == 1
        and b["sponge_fresh_sign_verify_rc"] == 0
        and b["sponge_fresh_msg_match"] == 1
        for b in (ref, opt, wopt)
    )
    c["control_avx2_sponge_wipe_eliminates_all_residue_and_preserves_outputs"] = (
        wavx2["kp_seed48_hits"] == 0
        and wavx2["kp_sk_seed_hits"] == 0
        and wavx2["sg_sk_seed_hits"] == 0
        and wavx2["sg_vinegar_sponge200_hits"] == 0
        and wavx2["sg_vinegar_cap64_hits"] == 0
        and wavx2["blind_sponge_recovered"] == 0
        and wavx2["pk_shake256"] == avx2["pk_shake256"]
        and wavx2["sm1_shake256"] == avx2["sm1_shake256"]
    )
    c["control_opt_full_wipe_eliminates_all_residue_and_preserves_outputs"] = (
        fopt["kp_seed48_hits"] == 0
        and fopt["kp_sk_seed_hits"] == 0
        and fopt["kp_t12_gf_hits"] == 0
        and fopt["sg_sk_seed_hits"] == 0
        and fopt["sg_t12_gf_hits"] == 0
        and fopt["sg_t12_u16_hits"] == 0
        and fopt["sg_vinegar_sponge200_hits"] == 0
        and fopt["sg_vinegar_cap64_hits"] == 0
        and fopt["blind_recovered_from_pk_flanks"] == 0
        and fopt["blind_sponge_recovered"] == 0
        and fopt["pk_shake256"] == opt["pk_shake256"]
        and fopt["sm1_shake256"] == opt["sm1_shake256"]
    )

    result["status"] = "PASS" if all(c.values()) and not problems else "FAIL"
    print(f"elapsed {time.monotonic() - started:.1f} s", file=sys.stderr)
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
