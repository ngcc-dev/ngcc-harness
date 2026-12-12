#!/usr/bin/env python3
"""Reproduce SNOVA-12: shared static rct_vf_ppair buffer in Additional_Implementations/AVX2.

In ``Additional_Implementations/AVX2/*/src/platforms/x86_avx2/rct_verify_avx2.h:91``,
``rct_vf_contract_nonaq`` declares ``static uint16_t rct_vf_ppair[...]`` without the
``RCT_SCRATCH`` macro used on lines 92 and 126, even though ``makefile:142-143`` sets
``-DSNOVA_WRAPPER_STACK=1`` by default.  All twelve recommended Category I and III
directories in ``Additional_Implementations/AVX2`` configure ``ARCH=x86_avx2``,
``GFNI=0``, and ``SNOVA_L=4``, routing ``crypto_sign_open`` through ``rct_vf_contract_nonaq``.

This script:

1. checks pinned SHA-256 digests and ``snova_config.mk`` settings across all twelve
   Category I and III ``Additional_Implementations/AVX2`` directories (and checks the
   matching header in ``Additional_Implementations/GFNI``);
2. compiles unmodified ``Additional_Implementations/AVX2/SNOVA_I_K`` with its
   ``snova_config.mk`` and ``makefile`` flags in a temporary directory, plus a temporary
   evaluation probe and a temporary ``RCT_SCRATCH _Alignas(32)`` repaired control;
3. constructs ``pk_c`` from ``pk_a`` alone by solving a 384 x 600 F_2 linear system on
   the trailing 150 ``P22`` nibbles for an ephemeral fresh message;
4. verifies single-threaded rejection, concurrent 4-thread honest-signature rejection
   under two honest keys, concurrent 4-thread acceptance of the ``pk_a``-only candidate
   when paired with ``pk_c`` (with a 1-bit-modified message control), and zero failures
   or false acceptances in the ``RCT_SCRATCH``-repaired control.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (non-x86_64 host, no AVX2/AES/PCLMUL CPU support,
or no C11 compiler with pthread and AVX2 intrinsics).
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
AVX2_TREE = ROUND3 / "Additional_Implementations/AVX2"
GFNI_TREE = ROUND3 / "Additional_Implementations/GFNI"
SET = "SNOVA_I_K"

CANDIDATE = "SNOVA-12"
EVIDENCE = (
    "In Additional_Implementations/AVX2 with the default SNOVA_WRAPPER_STACK=1 and GFNI=0 "
    "configuration used by all twelve Category I and III directories, rct_vf_contract_nonaq "
    "(rct_verify_avx2.h:91) stores the unpacked public matrix in an unsynchronized static "
    "rct_vf_ppair buffer while pkx_l lives on the stack: concurrent 4-thread verification "
    "under two honest keys rejects valid signatures, and concurrent verification with a "
    "second public key solved from pk_a alone makes unmodified crypto_sign_open accept a "
    "fresh-message candidate under pk_a, whereas single-threaded calls and an "
    "RCT_SCRATCH-qualified copy reject it."
)

CAT_I_III_SETS = (
    "SNOVA_I_B", "SNOVA_I_B_AES", "SNOVA_I_K", "SNOVA_I_K_AES", "SNOVA_I_S", "SNOVA_I_S_AES",
    "SNOVA_III_B", "SNOVA_III_B_AES", "SNOVA_III_K", "SNOVA_III_K_AES", "SNOVA_III_S", "SNOVA_III_S_AES",
)
CAT_V_SETS = (
    "SNOVA_V_B", "SNOVA_V_B_AES", "SNOVA_V_K", "SNOVA_V_K_AES", "SNOVA_V_S", "SNOVA_V_S_AES",
)

PINNED_SHA256 = {
    "makefile": "48046483b3feba6837751fc13f48a1dd901d25179aad0e9bcd4dc8ca8ab4e942",
    "src/api.h": "0a27272f08ee1bd2857b8088416277ba2a20fe86c8b07dec3b06cc6f08f91c4c",
    "src/snova.h": "55b12bb257fc37ba57c7a64d419ca0b32b4a6e7bf5ec5a5db9c3a67bae2b87cb",
    "src/snova_core/snova_rect.h": "c4aadde75c026b58973b83f5aae3059f4335b62705083ab44ac65d557f4a71d4",
    "src/snova_core/snova_rect_api.h": "21f577aa22e50ddf88a7fcdab67200198ac167753c7423e5891fff2f8055dacc",
    "src/snova_core/snova_rect_verify.h": "d0dc7d0066da3f953b517cc48b682fc82f7cc6a1077c4bde970e102ef247b9d8",
    "src/platforms/x86_avx2/rct_verify_avx2.h": "8b1bda8c52e70e7b7390ca9de988655d431f9e06c26815d39689cd0344e17b7e",
    "src/platforms/x86_avx2/rct_verify_tile4.h": "520b6ffb1c3f6799a979d87e69cf83326045457a05c39d02bb356afaeccffca6",
    "src/platforms/x86_avx2/rct_verify_oddq.h": "f3183f75cf518e72424325b2f5753eea0aeaa1f8cb007e390a677b374fc60b77",
    "src/platforms/x86_avx2/rct_oddq_avx2.h": "f0603c9eb6a1952614b20f78d6a947f2eeac9e7c29818a12c0f652ee5ab8f297",
    "src/platforms/generic/rct_verify_scalar.h": "703c0b3ecfe2b02defd4d2d9c463546c0cafae28c3709e318f77018429ddf024",
}
SNOVA_I_K_CONFIG_SHA256 = "bdcc1af327f6161dc70e9e3c9054fb0d1f5b9bb727efe34a390715c10afc1c00"

BLOCKS = {
    "wrapper_stack_default": (
        "makefile",
        142,
        "WRAPPER_STACK ?= 1\nSNOVA_FLAGS += -DSNOVA_WRAPPER_STACK=$(WRAPPER_STACK)\n",
    ),
    "rct_scratch_macro": (
        "src/snova_core/snova_rect.h",
        22,
        "#if SNOVA_WRAPPER_STACK\n#define RCT_SCRATCH\n#else\n#define RCT_SCRATCH static\n#endif\n",
    ),
    "stack_pkx_in_open": (
        "src/snova_core/snova_rect_api.h",
        32,
        "#if SNOVA_WRAPPER_STACK\n    _Alignas(64) rct_pk_t pkx_l;\n    rct_pk_t *pkx = &pkx_l;\n#else\n",
    ),
    "static_ppair_line": (
        "src/platforms/x86_avx2/rct_verify_avx2.h",
        90,
        "#if RCT_VF_MTK2\n"
        "        static uint16_t rct_vf_ppair[SNOVA_m1 * SNOVA_n * SNOVA_n * 8];\n"
        "        RCT_SCRATCH _Alignas(32) uint16_t rct_vf_wpair[SNOVA_n * SNOVA_l * 16];\n",
    ),
    "scalar_statics": (
        "src/platforms/generic/rct_verify_scalar.h",
        10,
        "    static gf_t whipped_sig[SNOVA_l * SNOVA_n * SNOVA_lr];\n",
    ),
    "tile4_static": (
        "src/platforms/x86_avx2/rct_verify_tile4.h",
        174,
        "#if RCT_TILE4_PREBAKE\n"
        "static _Alignas(32) uint8_t rct_t4_qall[(size_t)SNOVA_m1 * RCT_T4_NB * RCT_T4_NQ * 128];\n",
    ),
}

COMMON_SRCS = (
    "src/snova_core/drbg.c",
    "src/primitives/snova_aes.c",
    "src/gf16_core/gf16.c",
    "src/gf16_core/gf16m.c",
    "src/gf16_core/gf16m_mul.c",
    "src/platforms/x86_avx2/xgf16_avx.c",
    "src/platforms/x86_avx2/aes_ni.c",
    "src/third_party/shake_xkcp/KeccakHash.c",
    "src/third_party/shake_xkcp/SimpleFIPS202.c",
    "src/third_party/shake_xkcp/KeccakP-1600-opt64.c",
    "src/third_party/shake_xkcp/KeccakSponge.c",
    "src/third_party/shake_xkcp/snova_shake_opt.c",
    "src/third_party/shake_xkcp/KeccakP-1600-times4-SIMD256.c",
    "src/third_party/keccak_legacy/keccak.c",
)

SNOVA_I_K_FLAGS = (
    "-std=c11",
    "-O3",
    "-ftree-vectorize",
    "-DSNOVA_ARCH_X86_AVX2=1",
    "-mavx2",
    "-maes",
    "-mpclmul",
    "-DSNOVA_V=29",
    "-DSNOVA_O=3",
    "-DSNOVA_L=4",
    "-DSNOVA_Q=16",
    "-DSNOVA_R=8",
    "-DSNOVA_PK_EXPAND_SHAKE=1",
    "-DSNOVA_M1=5",
    "-DSNOVA_WRAPPER_STACK=1",
    "-DRCT_QRP16=1",
    "-DRCT_MULLO=1",
    "-DRCT_COEF_MULLO=1",
    "-DRCT_SQ_CM_S2=1",
    "-DRCT_SQ_RIGHT_DUAL=1",
    "-DRCT_T12_MULLO=1",
    "-DRCT_KG_MULLO=1",
    "-DRCT_OQ_WHIPVEC=1",
    "-DRCT_OQ_DEVFLOW=1",
)

PROBE_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "api.h"
#include "snova_core/drbg.h"
#include "primitives/sym_shake.h"

uint8_t g_probe_hash_gf[96];

static void unpack_96_nibbles(uint8_t out[96], const uint8_t in[48]) {
    for (int i = 0; i < 48; i++) {
        out[2 * i] = (uint8_t)(in[i] & 0x0f);
        out[2 * i + 1] = (uint8_t)(in[i] >> 4);
    }
}

static void target_gf_for_pk_msg_salt(
    uint8_t out_gf[96],
    const uint8_t pk[CRYPTO_PUBLICKEYBYTES],
    const uint8_t *msg,
    size_t mlen,
    const uint8_t salt[16]
) {
    uint8_t pk_hash[48];
    uint8_t digest[64];
    uint8_t combined[48];
    shake256(pk_hash, 48, pk, CRYPTO_PUBLICKEYBYTES);
    shake256(digest, 64, msg, mlen);
    keccak_ctx st;
    shake_init(&st, 256);
    shake_absorb(&st, pk_hash, 48);
    shake_absorb(&st, digest, 64);
    shake_absorb(&st, salt, 16);
    shake_finalize(&st);
    shake_squeeze(&st, combined, 48);
    unpack_96_nibbles(out_gf, combined);
}

static void print_hex(const char *label, const uint8_t *buf, size_t len) {
    printf("%s=", label);
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    uint8_t entropy_a[48], entropy_b[48];
    for (int i = 0; i < 48; i++) {
        entropy_a[i] = (uint8_t)(0x10 + i);
        entropy_b[i] = (uint8_t)(0x80 + 3 * i);
    }
    if (strlen(argv[1]) == 96) {
        for (int i = 0; i < 48; i++) {
            unsigned int v = 0;
            sscanf(argv[1] + 2 * i, "%02x", &v);
            entropy_a[i] = (uint8_t)v;
        }
    }
    const uint8_t *target_msg = (const uint8_t *)argv[2];
    const size_t target_mlen = strlen(argv[2]);

    uint8_t pk_a[CRYPTO_PUBLICKEYBYTES], sk_a[CRYPTO_SECRETKEYBYTES];
    uint8_t pk_b[CRYPTO_PUBLICKEYBYTES], sk_b[CRYPTO_SECRETKEYBYTES];
    randombytes_init(entropy_a, NULL, 256);
    if (crypto_sign_keypair(pk_a, sk_a) != 0) return 3;

    const uint8_t honest_msg[29] = "SNOVA-12 honest control input";
    uint8_t sm_a[CRYPTO_BYTES + sizeof(honest_msg)];
    unsigned long long sm_a_len = 0;
    if (crypto_sign(sm_a, &sm_a_len, honest_msg, sizeof(honest_msg), sk_a) != 0) return 4;

    randombytes_init(entropy_b, NULL, 256);
    if (crypto_sign_keypair(pk_b, sk_b) != 0) return 5;
    uint8_t sm_b[CRYPTO_BYTES + sizeof(honest_msg)];
    unsigned long long sm_b_len = 0;
    if (crypto_sign(sm_b, &sm_b_len, honest_msg, sizeof(honest_msg), sk_b) != 0) return 6;

    /* Wipe secret keys before solving from pk_a alone. */
    memset(sk_a, 0, sizeof(sk_a));
    memset(sk_b, 0, sizeof(sk_b));

    /* Fixed non-degenerate signature prefix + salt derived from target_msg. */
    uint8_t cand_sig[CRYPTO_BYTES];
    shake256(cand_sig, CRYPTO_BYTES, target_msg, target_mlen);

    uint8_t sm_cand[CRYPTO_BYTES + 256];
    if (target_mlen > 256) return 7;
    memcpy(sm_cand, cand_sig, CRYPTO_BYTES);
    memcpy(sm_cand + CRYPTO_BYTES, target_msg, target_mlen);
    const unsigned long long sm_cand_len = (unsigned long long)(CRYPTO_BYTES + target_mlen);

    uint8_t target_gf[96];
    target_gf_for_pk_msg_salt(
        target_gf, pk_a, target_msg, target_mlen, cand_sig + CRYPTO_BYTES - 16);

    /* Vary only the trailing 75 bytes (600 bits = 150 GF(16) nibbles in mi in {3, 4}). */
    const int start_byte = CRYPTO_PUBLICKEYBYTES - 75;
    uint8_t out_buf[CRYPTO_BYTES + 256];
    unsigned long long out_len = 0;

    (void)crypto_sign_open(out_buf, &out_len, sm_cand, sm_cand_len, pk_a);
    uint8_t base_gf[96];
    memcpy(base_gf, g_probe_hash_gf, 96);

    /* Build 384 x 600 F_2 matrix + RHS (bit 600 in word 9, bit 24). */
    uint64_t mat[384][10];
    memset(mat, 0, sizeof(mat));
    for (int nib = 0; nib < 96; nib++) {
        uint8_t rhs_nib = (uint8_t)(target_gf[nib] ^ base_gf[nib]);
        for (int b = 0; b < 4; b++) {
            if ((rhs_nib >> b) & 1u) {
                mat[4 * nib + b][600 >> 6] |= (1ULL << (600 & 63));
            }
        }
    }

    for (int col = 0; col < 600; col++) {
        uint8_t pki[CRYPTO_PUBLICKEYBYTES];
        memcpy(pki, pk_a, sizeof(pk_a));
        pki[start_byte + (col >> 3)] ^= (uint8_t)(1u << (col & 7));
        (void)crypto_sign_open(out_buf, &out_len, sm_cand, sm_cand_len, pki);
        for (int nib = 0; nib < 96; nib++) {
            uint8_t diff = (uint8_t)(base_gf[nib] ^ g_probe_hash_gf[nib]);
            for (int b = 0; b < 4; b++) {
                if ((diff >> b) & 1u) {
                    mat[4 * nib + b][col >> 6] |= (1ULL << (col & 63));
                }
            }
        }
    }

    int piv_col[384];
    int rank = 0;
    for (int col = 0; col < 600 && rank < 384; col++) {
        int piv = -1;
        for (int r = rank; r < 384; r++) {
            if ((mat[r][col >> 6] >> (col & 63)) & 1ULL) {
                piv = r;
                break;
            }
        }
        if (piv < 0) continue;
        if (piv != rank) {
            uint64_t tmp[10];
            memcpy(tmp, mat[rank], sizeof(tmp));
            memcpy(mat[rank], mat[piv], sizeof(tmp));
            memcpy(mat[piv], tmp, sizeof(tmp));
        }
        for (int r = 0; r < 384; r++) {
            if (r != rank && ((mat[r][col >> 6] >> (col & 63)) & 1ULL)) {
                for (int w = 0; w < 10; w++) mat[r][w] ^= mat[rank][w];
            }
        }
        piv_col[rank++] = col;
    }
    if (rank != 384) {
        fprintf(stderr, "unexpected rank %d\n", rank);
        return 8;
    }

    uint8_t pk_c[CRYPTO_PUBLICKEYBYTES];
    memcpy(pk_c, pk_a, sizeof(pk_a));
    for (int r = 0; r < 384; r++) {
        int rhs = (int)((mat[r][600 >> 6] >> (600 & 63)) & 1ULL);
        if (rhs) {
            int c = piv_col[r];
            pk_c[start_byte + (c >> 3)] ^= (uint8_t)(1u << (c & 7));
        }
    }

    /* Confirm map(pk_c, cand_sig) == target_gf(pk_a, target_msg, salt). */
    (void)crypto_sign_open(out_buf, &out_len, sm_cand, sm_cand_len, pk_c);
    int eq = (memcmp(g_probe_hash_gf, target_gf, 96) == 0);
    printf("rank=%d\n", rank);
    printf("map_equals_target=%d\n", eq);
    print_hex("pk_a", pk_a, sizeof(pk_a));
    print_hex("sm_a", sm_a, (size_t)sm_a_len);
    print_hex("pk_b", pk_b, sizeof(pk_b));
    print_hex("sm_b", sm_b, (size_t)sm_b_len);
    print_hex("pk_c", pk_c, sizeof(pk_c));
    print_hex("sm_cand", sm_cand, (size_t)sm_cand_len);
    return eq ? 0 : 9;
}
"""

RUNNER_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

static size_t parse_hex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex) / 2;
    if (n > cap) exit(2);
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + 2 * i, "%02x", &v) != 1) exit(2);
        out[i] = (uint8_t)v;
    }
    return n;
}

typedef struct {
    const uint8_t *pk;
    const uint8_t *sm;
    unsigned long long smlen;
    const uint8_t *expect_msg;
    size_t expect_mlen;
    int iters;
    atomic_int *stop_flag;
    pthread_barrier_t *bar;
    int ok_count;
    int fail_count;
    int msg_match_count;
} worker_t;

static void *verify_loop_worker(void *arg) {
    worker_t *w = (worker_t *)arg;
    uint8_t out[CRYPTO_BYTES + 512];
    pthread_barrier_wait(w->bar);
    if (w->iters > 0) {
        for (int i = 0; i < w->iters; i++) {
            unsigned long long mlen = 0;
            memset(out, 0, w->expect_mlen);
            int rc = crypto_sign_open(out, &mlen, w->sm, w->smlen, w->pk);
            if (rc == 0) {
                w->ok_count++;
                if (mlen == w->expect_mlen && memcmp(out, w->expect_msg, w->expect_mlen) == 0) {
                    w->msg_match_count++;
                }
            } else {
                w->fail_count++;
            }
        }
    } else {
        while (!atomic_load_explicit(w->stop_flag, memory_order_relaxed)) {
            unsigned long long mlen = 0;
            (void)crypto_sign_open(out, &mlen, w->sm, w->smlen, w->pk);
        }
    }
    return NULL;
}

static void run_concurrent_case(
    const uint8_t *pk_fg,
    const uint8_t *sm_fg,
    unsigned long long sm_fg_len,
    const uint8_t *expect_msg,
    size_t expect_mlen,
    const uint8_t *pk_bg,
    const uint8_t *sm_bg,
    unsigned long long sm_bg_len,
    int total_iters,
    int *out_ok,
    int *out_fail,
    int *out_msg_match
) {
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, 4);
    atomic_int stop_flag = 0;
    worker_t fg[2], bg[2];
    pthread_t tfg[2], tbg[2];
    for (int i = 0; i < 2; i++) {
        fg[i] = (worker_t){
            .pk = pk_fg, .sm = sm_fg, .smlen = sm_fg_len,
            .expect_msg = expect_msg, .expect_mlen = expect_mlen,
            .iters = total_iters / 2, .stop_flag = &stop_flag, .bar = &bar,
        };
        bg[i] = (worker_t){
            .pk = pk_bg, .sm = sm_bg, .smlen = sm_bg_len,
            .expect_msg = NULL, .expect_mlen = 0,
            .iters = 0, .stop_flag = &stop_flag, .bar = &bar,
        };
    }
    for (int i = 0; i < 2; i++) pthread_create(&tbg[i], NULL, verify_loop_worker, &bg[i]);
    for (int i = 0; i < 2; i++) pthread_create(&tfg[i], NULL, verify_loop_worker, &fg[i]);
    for (int i = 0; i < 2; i++) pthread_join(tfg[i], NULL);
    atomic_store_explicit(&stop_flag, 1, memory_order_relaxed);
    for (int i = 0; i < 2; i++) pthread_join(tbg[i], NULL);
    pthread_barrier_destroy(&bar);
    *out_ok = fg[0].ok_count + fg[1].ok_count;
    *out_fail = fg[0].fail_count + fg[1].fail_count;
    *out_msg_match = fg[0].msg_match_count + fg[1].msg_match_count;
}

int main(void) {
    char *line = NULL;
    size_t cap = 0;
    uint8_t pk_a[CRYPTO_PUBLICKEYBYTES], pk_b[CRYPTO_PUBLICKEYBYTES], pk_c[CRYPTO_PUBLICKEYBYTES];
    uint8_t sm_a[CRYPTO_BYTES + 512], sm_b[CRYPTO_BYTES + 512], sm_cand[CRYPTO_BYTES + 512];
    size_t sm_a_len = 0, sm_b_len = 0, sm_cand_len = 0;

    while (getline(&line, &cap, stdin) > 0) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (strncmp(line, "pk_a=", 5) == 0) parse_hex(line + 5, pk_a, sizeof(pk_a));
        else if (strncmp(line, "pk_b=", 5) == 0) parse_hex(line + 5, pk_b, sizeof(pk_b));
        else if (strncmp(line, "pk_c=", 5) == 0) parse_hex(line + 5, pk_c, sizeof(pk_c));
        else if (strncmp(line, "sm_a=", 5) == 0) sm_a_len = parse_hex(line + 5, sm_a, sizeof(sm_a));
        else if (strncmp(line, "sm_b=", 5) == 0) sm_b_len = parse_hex(line + 5, sm_b, sizeof(sm_b));
        else if (strncmp(line, "sm_cand=", 8) == 0) sm_cand_len = parse_hex(line + 8, sm_cand, sizeof(sm_cand));
    }
    free(line);

    const uint8_t *honest_msg = sm_a + CRYPTO_BYTES;
    const size_t honest_mlen = sm_a_len - CRYPTO_BYTES;
    const uint8_t *cand_msg = sm_cand + CRYPTO_BYTES;
    const size_t cand_mlen = sm_cand_len - CRYPTO_BYTES;

    /* 1. Single-threaded checks. */
    uint8_t out[CRYPTO_BYTES + 512];
    unsigned long long outlen = 0;
    int serial_honest_ok = 0;
    if (crypto_sign_open(out, &outlen, sm_a, sm_a_len, pk_a) == 0 &&
        outlen == honest_mlen && memcmp(out, honest_msg, honest_mlen) == 0) {
        serial_honest_ok = 1;
    }
    int serial_cand_accept = 0;
    for (int i = 0; i < 500; i++) {
        if (crypto_sign_open(out, &outlen, sm_cand, sm_cand_len, pk_a) == 0) {
            serial_cand_accept++;
        }
    }

    /* 2. Concurrent 4-thread checks with honest second key pk_b. */
    int honest_two_keys_ok = 0, honest_two_keys_fail = 0, honest_two_keys_match = 0;
    run_concurrent_case(
        pk_a, sm_a, sm_a_len, honest_msg, honest_mlen,
        pk_b, sm_b, sm_b_len, 1500,
        &honest_two_keys_ok, &honest_two_keys_fail, &honest_two_keys_match);

    int cand_with_honest_b_ok = 0, cand_with_honest_b_fail = 0, cand_with_honest_b_match = 0;
    run_concurrent_case(
        pk_a, sm_cand, sm_cand_len, cand_msg, cand_mlen,
        pk_b, sm_b, sm_b_len, 1500,
        &cand_with_honest_b_ok, &cand_with_honest_b_fail, &cand_with_honest_b_match);

    /* 3. Concurrent 4-thread check with pk_c, plus 1-bit-altered message control. */
    int cand_with_pk_c_ok = 0, cand_with_pk_c_fail = 0, cand_with_pk_c_match = 0;
    run_concurrent_case(
        pk_a, sm_cand, sm_cand_len, cand_msg, cand_mlen,
        pk_c, sm_cand, sm_cand_len, 2000,
        &cand_with_pk_c_ok, &cand_with_pk_c_fail, &cand_with_pk_c_match);

    uint8_t sm_cand_flipped[CRYPTO_BYTES + 512];
    memcpy(sm_cand_flipped, sm_cand, sm_cand_len);
    sm_cand_flipped[CRYPTO_BYTES] ^= 0x01;
    int flipped_ok = 0, flipped_fail = 0, flipped_match = 0;
    run_concurrent_case(
        pk_a, sm_cand_flipped, sm_cand_len, sm_cand_flipped + CRYPTO_BYTES, cand_mlen,
        pk_c, sm_cand, sm_cand_len, 2000,
        &flipped_ok, &flipped_fail, &flipped_match);

    printf("serial_honest_ok=%d\n", serial_honest_ok);
    printf("serial_cand_accept=%d\n", serial_cand_accept);
    printf("honest_two_keys_ok=%d\n", honest_two_keys_ok);
    printf("honest_two_keys_fail=%d\n", honest_two_keys_fail);
    printf("cand_with_honest_b_ok=%d\n", cand_with_honest_b_ok);
    printf("cand_with_pk_c_ok=%d\n", cand_with_pk_c_ok);
    printf("cand_with_pk_c_msg_match=%d\n", cand_with_pk_c_match);
    printf("flipped_msg_with_pk_c_ok=%d\n", flipped_ok);
    return 0;
}
"""


class Skip(Exception):
    """Raised when the host lacks an x86_64 AVX2/AES/PCLMUL build environment."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lines_at(path: Path, first: int, count: int) -> str:
    all_lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(all_lines[first - 1 : first - 1 + count])


def source_checks() -> tuple[dict[str, bool], dict[str, str], list[str]]:
    checks: dict[str, bool] = {}
    pinned: dict[str, str] = {}
    problems: list[str] = []

    base = AVX2_TREE / SET
    hash_ok = True
    for rel, expected in PINNED_SHA256.items():
        path = base / rel
        if not path.is_file():
            problems.append(f"missing {path}")
            hash_ok = False
            continue
        actual = sha256_file(path)
        pinned[f"AVX2/{SET}/{rel}"] = actual
        if actual != expected:
            problems.append(f"{rel}: sha256 {actual} != {expected}")
            hash_ok = False
    cfg_actual = sha256_file(base / "snova_config.mk")
    pinned[f"AVX2/{SET}/snova_config.mk"] = cfg_actual
    if cfg_actual != SNOVA_I_K_CONFIG_SHA256:
        problems.append(f"snova_config.mk: sha256 {cfg_actual} != {SNOVA_I_K_CONFIG_SHA256}")
        hash_ok = False
    checks["pinned_snova_i_k_sha256"] = hash_ok

    all_twelve_ok = True
    for name in CAT_I_III_SETS:
        d = AVX2_TREE / name
        for rel, expected in PINNED_SHA256.items():
            if not (d / rel).is_file() or sha256_file(d / rel) != expected:
                problems.append(f"AVX2/{name}/{rel} differs from pinned {SET}")
                all_twelve_ok = False
        cfg_lines = (d / "snova_config.mk").read_text(encoding="utf-8").splitlines()
        kv = dict(line.split("=", 1) for line in cfg_lines if "=" in line)
        if kv.get("ARCH") != "x86_avx2" or kv.get("GFNI") != "0" or kv.get("SNOVA_L") != "4":
            problems.append(f"AVX2/{name}/snova_config.mk unexpected {kv}")
            all_twelve_ok = False
    checks["all_12_cat_i_iii_avx2_dirs_identical_and_gfni0_l4"] = all_twelve_ok

    cat5_and_gfni_ok = True
    for name in CAT_V_SETS:
        cfg_lines = (AVX2_TREE / name / "snova_config.mk").read_text(encoding="utf-8").splitlines()
        kv = dict(line.split("=", 1) for line in cfg_lines if "=" in line)
        if kv.get("SNOVA_L") != "5":
            cat5_and_gfni_ok = False
    gfni_hdr = GFNI_TREE / SET / "src/platforms/x86_avx2/rct_verify_avx2.h"
    pinned[f"GFNI/{SET}/src/platforms/x86_avx2/rct_verify_avx2.h"] = sha256_file(gfni_hdr)
    if sha256_file(gfni_hdr) != PINNED_SHA256["src/platforms/x86_avx2/rct_verify_avx2.h"]:
        cat5_and_gfni_ok = False
    checks["gfni_tree_shares_identical_rct_verify_avx2_header"] = cat5_and_gfni_ok

    blocks_ok = True
    for label, (rel, line_no, expected_text) in BLOCKS.items():
        actual_text = lines_at(base / rel, line_no, expected_text.count("\n"))
        if actual_text != expected_text:
            problems.append(f"block {label} at {rel}:{line_no} differs")
            blocks_ok = False
    checks["cited_source_blocks_match"] = blocks_ok
    return checks, pinned, problems


def check_host_and_compiler(work: Path) -> dict[str, str]:
    machine = platform.machine().lower()
    if machine not in {"x86_64", "amd64"}:
        raise Skip(f"requires x86_64 host (found {machine})")
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        text = cpuinfo.read_text(encoding="utf-8", errors="replace").lower()
        for feat in ("avx2", "aes", "pclmulqdq"):
            if feat not in text:
                raise Skip(f"CPU lacks required {feat} feature")
    cc = shutil.which(os.environ.get("CC", "gcc")) or shutil.which("cc")
    if not cc:
        raise Skip("no C compiler found")
    test_c = work / "cpu_check.c"
    test_bin = work / "cpu_check"
    test_c.write_text(
        "#include <immintrin.h>\n#include <pthread.h>\n"
        "int main(void){__m256i z=_mm256_setzero_si256();return _mm256_movemask_epi8(z);}\n",
        encoding="utf-8",
    )
    comp = subprocess.run(
        [cc, "-std=c11", "-mavx2", "-maes", "-mpclmul", "-pthread", str(test_c), "-o", str(test_bin)],
        capture_output=True,
        text=True,
    )
    if comp.returncode != 0:
        raise Skip(f"compiler cannot build AVX2+pthread test: {comp.stderr.strip()}")
    run = subprocess.run([str(test_bin)], capture_output=True, text=True)
    if run.returncode != 0:
        raise Skip("AVX2 probe binary did not execute cleanly")
    ver = subprocess.run([cc, "--version"], capture_output=True, text=True)
    first_line = (ver.stdout.splitlines() or [cc])[0]
    return {"cc": cc, "compiler": first_line}


def parse_kv(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in stdout.splitlines():
        if "=" in raw:
            k, v = raw.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def build_and_run(tools: dict[str, str], work: Path) -> dict:
    cc = tools["cc"]
    base = AVX2_TREE / SET
    inc_unmod = [f"-I{base / 'src'}", f"-I{base / 'src/third_party/shake_xkcp'}"]

    def compile_obj(rel: str) -> str:
        obj = work / f"common_{Path(rel).stem}.o"
        cmd = [cc, *SNOVA_I_K_FLAGS, *inc_unmod, "-c", str(base / rel), "-o", str(obj)]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"compile {rel} failed: {res.stderr}")
        return str(obj)

    with ThreadPoolExecutor(max_workers=8) as pool:
        common_objs = list(pool.map(compile_obj, COMMON_SRCS))

    # 1. Probe binary (exports already-computed hash_in_GF to solve the 384x600 F_2 system).
    probe_root = work / "probe_tree"
    shutil.copytree(base / "src", probe_root / "src")
    verify_hdr = probe_root / "src/snova_core/snova_rect_verify.h"
    v_txt = verify_hdr.read_text(encoding="utf-8")
    marker = "    int result = 0;"
    if v_txt.count(marker) != 1:
        raise RuntimeError("expected single marker in snova_rect_verify.h")
    verify_hdr.write_text(
        v_txt.replace(
            marker,
            "    extern uint8_t g_probe_hash_gf[96]; memcpy(g_probe_hash_gf, hash_in_GF, 96);\n"
            + marker,
            1,
        ),
        encoding="utf-8",
    )
    probe_c_path = work / "probe.c"
    probe_c_path.write_text(PROBE_C, encoding="utf-8")
    probe_bin = work / "probe_bin"
    inc_probe = [f"-I{probe_root / 'src'}", f"-I{probe_root / 'src/third_party/shake_xkcp'}"]
    res = subprocess.run(
        [
            cc, *SNOVA_I_K_FLAGS, *inc_probe,
            str(probe_root / "src/snova_core/snova.c"),
            str(probe_c_path),
            *common_objs,
            "-o", str(probe_bin),
        ],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"link probe failed: {res.stderr}")

    # 2. Unmodified SNOVA_I_K runner binary.
    runner_c_path = work / "runner.c"
    runner_c_path.write_text(RUNNER_C, encoding="utf-8")
    unmod_bin = work / "runner_unmodified"
    res = subprocess.run(
        [
            cc, *SNOVA_I_K_FLAGS, "-pthread", *inc_unmod,
            str(base / "src/snova_core/snova.c"),
            str(runner_c_path),
            *common_objs,
            "-o", str(unmod_bin),
        ],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"link unmodified runner failed: {res.stderr}")

    # 3. Repaired temporary copy replacing static with RCT_SCRATCH _Alignas(32) at rct_verify_avx2.h:91.
    repaired_root = work / "repaired_tree"
    shutil.copytree(base / "src", repaired_root / "src")
    avx2_hdr = repaired_root / "src/platforms/x86_avx2/rct_verify_avx2.h"
    a_txt = avx2_hdr.read_text(encoding="utf-8")
    old_line = "        static uint16_t rct_vf_ppair[SNOVA_m1 * SNOVA_n * SNOVA_n * 8];\n"
    new_line = "        RCT_SCRATCH _Alignas(32) uint16_t rct_vf_ppair[SNOVA_m1 * SNOVA_n * SNOVA_n * 8];\n"
    if a_txt.count(old_line) != 1:
        raise RuntimeError("expected single static rct_vf_ppair declaration")
    avx2_hdr.write_text(a_txt.replace(old_line, new_line, 1), encoding="utf-8")
    repaired_bin = work / "runner_repaired"
    inc_rep = [f"-I{repaired_root / 'src'}", f"-I{repaired_root / 'src/third_party/shake_xkcp'}"]
    res = subprocess.run(
        [
            cc, *SNOVA_I_K_FLAGS, "-pthread", *inc_rep,
            str(repaired_root / "src/snova_core/snova.c"),
            str(runner_c_path),
            *common_objs,
            "-o", str(repaired_bin),
        ],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"link repaired runner failed: {res.stderr}")

    # Fresh ephemeral seed + fresh message per run so nothing is prebaked.
    ephemeral_seed = os.urandom(48).hex()
    ephemeral_msg = f"SNOVA-12 fresh message {os.urandom(8).hex()}"
    probe_run = subprocess.run(
        [str(probe_bin), ephemeral_seed, ephemeral_msg],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if probe_run.returncode != 0:
        raise RuntimeError(f"probe failed ({probe_run.returncode}): {probe_run.stderr}")
    probe_kv = parse_kv(probe_run.stdout)

    # Run unmodified runner (retry up to 3 scheduling rounds only if OS serialized threads).
    unmod_kv: dict[str, str] = {}
    attempts_used = 0
    for attempt in range(1, 4):
        attempts_used = attempt
        run_u = subprocess.run(
            [str(unmod_bin)],
            input=probe_run.stdout,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if run_u.returncode != 0:
            raise RuntimeError(f"unmodified runner failed: {run_u.stderr}")
        unmod_kv = parse_kv(run_u.stdout)
        if int(unmod_kv["honest_two_keys_fail"]) > 0 and int(unmod_kv["cand_with_pk_c_ok"]) > 0:
            break

    run_r = subprocess.run(
        [str(repaired_bin)],
        input=probe_run.stdout,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if run_r.returncode != 0:
        raise RuntimeError(f"repaired runner failed: {run_r.stderr}")
    rep_kv = parse_kv(run_r.stdout)

    return {
        "linear_system": {
            "equations_f2": 384,
            "variables_f2": 600,
            "trailing_p22_nibbles_varied": 150,
            "rank": int(probe_kv["rank"]),
            "map_equals_target": int(probe_kv["map_equals_target"]) == 1,
            "pk_a_sha256": hashlib.sha256(bytes.fromhex(probe_kv["pk_a"])).hexdigest(),
            "pk_c_sha256": hashlib.sha256(bytes.fromhex(probe_kv["pk_c"])).hexdigest(),
            "shared_16byte_seed_equal": probe_kv["pk_a"][:32] == probe_kv["pk_c"][:32],
        },
        "scheduling_rounds_used": attempts_used,
        "unmodified_avx2": {k: int(v) for k, v in unmod_kv.items()},
        "repaired_rct_scratch": {k: int(v) for k, v in rep_kv.items()},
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

    with tempfile.TemporaryDirectory(prefix="snova-12-") as tmp:
        work = Path(tmp)
        try:
            tools = check_host_and_compiler(work)
        except Skip as reason:
            result["status"] = "SKIP"
            result["skip_reason"] = str(reason)
            return emit(result, args.output)
        try:
            measured = build_and_run(tools, work)
        except (RuntimeError, subprocess.TimeoutExpired, OSError, KeyError, ValueError) as error:
            result.setdefault("problems", []).append(str(error))
            return emit(result, args.output)

    m = result["measurements"]
    m["compiler"] = tools["compiler"]
    m["parameter_set"] = f"Additional_Implementations/AVX2/{SET}"
    m["compile_flags"] = " ".join(SNOVA_I_K_FLAGS)
    m.update(measured)

    u = measured["unmodified_avx2"]
    r = measured["repaired_rct_scratch"]
    ls = measured["linear_system"]
    c = result["checks"]
    c["f2_system_full_rank_384_from_pk_only"] = (
        ls["rank"] == 384
        and ls["map_equals_target"] is True
        and ls["shared_16byte_seed_equal"] is True
        and ls["pk_a_sha256"] != ls["pk_c_sha256"]
    )
    c["single_threaded_accepts_honest_and_rejects_candidate_0_of_500"] = (
        u["serial_honest_ok"] == 1 and u["serial_cand_accept"] == 0
    )
    c["concurrent_two_honest_keys_rejects_honest_sig_and_rejects_candidate"] = (
        u["honest_two_keys_fail"] > 0 and u["cand_with_honest_b_ok"] == 0
    )
    c["concurrent_crafted_pk_c_accepts_fresh_message_candidate_under_pk_a"] = (
        u["cand_with_pk_c_ok"] > 0
        and u["cand_with_pk_c_msg_match"] == u["cand_with_pk_c_ok"]
    )
    c["control_1bit_modified_message_rejected_0_of_2000"] = (
        u["flipped_msg_with_pk_c_ok"] == 0
    )
    c["control_repaired_rct_scratch_0_honest_failures_and_0_candidate_accepts"] = (
        r["serial_honest_ok"] == 1
        and r["serial_cand_accept"] == 0
        and r["honest_two_keys_fail"] == 0
        and r["honest_two_keys_ok"] == 1500
        and r["cand_with_pk_c_ok"] == 0
        and r["flipped_msg_with_pk_c_ok"] == 0
    )

    result["status"] = "PASS" if all(c.values()) and not problems else "FAIL"
    print(f"elapsed {time.monotonic() - started:.1f} s", file=sys.stderr)
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
