#!/usr/bin/env python3
"""Reproduce SNOVA-12: shared static verifier buffer (WRAPPER_STACK=1) and static global .bss mode (WRAPPER_STACK=0/undefined).

This script verifies both parts of SNOVA-12 in ``Additional_Implementations/{AVX2,GFNI}``:

Part A — Default ``SNOVA_WRAPPER_STACK=1`` build (original SNOVA-12):
  In ``Additional_Implementations/AVX2/*/src/platforms/x86_avx2/rct_verify_avx2.h:91``,
  ``rct_vf_contract_nonaq`` declares ``static uint16_t rct_vf_ppair[...]`` without the
  ``RCT_SCRATCH`` macro used on lines 92 and 126, even though ``makefile:142-143`` sets
  ``-DSNOVA_WRAPPER_STACK=1`` by default.  All twelve recommended Category I and III
  directories in ``Additional_Implementations/AVX2`` configure ``ARCH=x86_avx2``,
  ``GFNI=0``, and ``SNOVA_L=4``, routing ``crypto_sign_open`` through ``rct_vf_contract_nonaq``.
  Constructs ``pk_c`` from ``pk_a`` alone by solving a 384 x 600 F_2 linear system on the
  trailing 150 ``P22`` nibbles for an ephemeral fresh message, and verifies single-threaded
  rejection, concurrent 4-thread honest-signature rejection, concurrent 4-thread acceptance of
  the ``pk_a``-only candidate when paired with ``pk_c`` (plus 1-bit-altered message control),
  and zero failures or false acceptances in a temporary ``RCT_SCRATCH``-repaired control.

Part B — ``SNOVA_WRAPPER_STACK=0`` or undefined (C source default / ``wasm`` / ``build_wasmapi``):
  Across all 36 ``Additional_Implementations/{AVX2,GFNI}`` directories (sharing one identical
  113-file ``src/`` tree and ``makefile``), ``src/`` contains zero ``#define SNOVA_WRAPPER_STACK``
  lines and ``make wasm`` / ``make build_wasmapi`` omit ``$(SNOVA_FLAGS)``.  Compiling ``src/``
  with ``SNOVA_WRAPPER_STACK`` undefined or ``0`` places ``T12``, ``P22``, ``F12``, ``wF12*``,
  ``skx``, ``rct_nist_pkx`` (including ``pk_hash``), ``rct_pub_Pmatrix``, and all 74
  ``RCT_SCRATCH`` buffers in global ``.bss``.  Inspects ``make -n`` and ``nm -S``, then runs a
  2-thread steady-state ``SNOVA_I_K`` harness (after single-threaded warm-up, OS ``getrandom``)
  showing concurrent keygen inconsistency and ``P22 = 0`` key emission (directly
  signing an ephemeral fresh message from each captured raced ``P22 = 0`` public
  key alone using ``T12 = 0`` and verifying ``crypto_sign_open == 0`` under the
  unmodified native verifier, matching SNOVA-13), concurrent signing
  corruption, and concurrent honest wrong-key acceptance ``ACCEPT(sig_A, pk_B)``
  with no crafted key under ``WRAPPER_STACK=0`` and undefined, versus zero on
  all three under ``WRAPPER_STACK=1`` and in single-threaded static execution.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (non-x86_64 Linux host, no AVX2/AES/PCLMUL CPU support,
or missing C11 compiler/``nm``/``make``/``pthread``/``getrandom``).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import platform
from pathlib import Path
import re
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
    "In Additional_Implementations/{AVX2,GFNI}, (A) under the default native build "
    "(SNOVA_WRAPPER_STACK=1, GFNI=0 on all 12 Category I/III AVX2 sets), rct_vf_contract_nonaq "
    "(rct_verify_avx2.h:91) leaves rct_vf_ppair unconditionally static while pkx_l stays on the "
    "stack, causing concurrent 4-thread verification to reject honest signatures and to accept a "
    "keyless fresh-message candidate when paired with a pk_a-only crafted pk_c (fixed by "
    "RCT_SCRATCH); and (B) across all 36 AVX2/GFNI directories, src/ has zero #define "
    "SNOVA_WRAPPER_STACK lines and make wasm/build_wasmapi omit SNOVA_FLAGS, so compiling with "
    "SNOVA_WRAPPER_STACK=0 or undefined places T12, P22, F12, wF12*, skx, rct_nist_pkx (including "
    "pk_hash), rct_pub_Pmatrix, and 74 RCT_SCRATCH buffers in global .bss, causing steady-state "
    "2-thread execution to emit inconsistent and P22=0 keypairs (directly signable on fresh "
    "messages from pk alone with T12=0, crypto_sign_open==0), corrupt signing, and accept an "
    "honest signature sig_A under an unrelated honest pk_B with no crafted key (0 under "
    "WRAPPER_STACK=1 and serially)."
)

CAT_I_III_SETS = (
    "SNOVA_I_B", "SNOVA_I_B_AES", "SNOVA_I_K", "SNOVA_I_K_AES", "SNOVA_I_S", "SNOVA_I_S_AES",
    "SNOVA_III_B", "SNOVA_III_B_AES", "SNOVA_III_K", "SNOVA_III_K_AES", "SNOVA_III_S", "SNOVA_III_S_AES",
)
CAT_V_SETS = (
    "SNOVA_V_B", "SNOVA_V_B_AES", "SNOVA_V_K", "SNOVA_V_K_AES", "SNOVA_V_S", "SNOVA_V_S_AES",
)
ALL_18_SETS = CAT_I_III_SETS + CAT_V_SETS

SRC_TREE_FILES = 113
SRC_TREE_SHA256 = "a158db94de722332d37c578ce7ec52346275ca8ee3fbca8f885b2490d081f77d"

PINNED_SHA256 = {
    "makefile": "48046483b3feba6837751fc13f48a1dd901d25179aad0e9bcd4dc8ca8ab4e942",
    "src/api.h": "0a27272f08ee1bd2857b8088416277ba2a20fe86c8b07dec3b06cc6f08f91c4c",
    "src/snova.h": "55b12bb257fc37ba57c7a64d419ca0b32b4a6e7bf5ec5a5db9c3a67bae2b87cb",
    "src/snova_core/snova.c": "36d3290d2497513a05c9937427de6f3605089baf67d7f85c99549f5db1fcc16f",
    "src/snova_core/snova_rect.h": "c4aadde75c026b58973b83f5aae3059f4335b62705083ab44ac65d557f4a71d4",
    "src/snova_core/snova_rect_keygen.h": "bf222a5e1992f1fcc435434c7b3f603cdbabcc88224078aabdfa1ce1c4c6ed1c",
    "src/snova_core/snova_rect_sign.h": "0d21025a4e105b9b54639d9cc93889182e9817efd876cc1e916f1652b61dfdac",
    "src/snova_core/snova_rect_api.h": "21f577aa22e50ddf88a7fcdab67200198ac167753c7423e5891fff2f8055dacc",
    "src/snova_core/snova_rect_verify.h": "d0dc7d0066da3f953b517cc48b682fc82f7cc6a1077c4bde970e102ef247b9d8",
    "src/platforms/generic/rct_pkx.h": "b0fad3bb7436c27cd81022d0e3c38b2f37e485d12dc4893fdca5c7268cd8aa96",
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
    "rct_pub_pmatrix_static": (
        "src/snova_core/snova_rect.h",
        724,
        "#if !SNOVA_WRAPPER_STACK && !(RCT_KG_STREAM && !RCT_JOG_PKXJOG)\n"
        "static gf_t rct_pub_Pmatrix[NUM_PUB_GF];\n"
        "#endif\n",
    ),
    "keygen_static_t12_p22": (
        "src/snova_core/snova_rect_keygen.h",
        42,
        "#else\n"
        "    static gf_t T12[SNOVA_o * SNOVA_v * SNOVA_l2 + 16];\n"
        "    static gf_t P22[SNOVA_m1 * SNOVA_o * SNOVA_o * SNOVA_l2];\n"
        "#endif\n",
    ),
    "keygen_static_f12": (
        "src/snova_core/snova_rect_keygen.h",
        209,
        "#else\n"
        "    static gf_t F12[SNOVA_m1 * SNOVA_v * SNOVA_o * SNOVA_l2 + 16];\n"
        "#endif\n",
    ),
    "sign_static_skx": (
        "src/snova_core/snova_rect_sign.h",
        525,
        "#if SNOVA_WRAPPER_STACK\n"
        "    _Alignas(64) rct_skx_t skx;\n"
        "#else\n"
        "    static rct_skx_t skx;\n"
        "#endif\n",
    ),
    "api_static_pkx": (
        "src/snova_core/snova_rect_api.h",
        2,
        "#if !SNOVA_WRAPPER_STACK\n"
        "static rct_pk_t rct_nist_pkx;\n"
        "#endif\n",
    ),
    "stack_pkx_in_open": (
        "src/snova_core/snova_rect_api.h",
        32,
        "#if SNOVA_WRAPPER_STACK\n    _Alignas(64) rct_pk_t pkx_l;\n    rct_pk_t *pkx = &pkx_l;\n#else\n",
    ),
    "verify_hashes_pkx_pk_hash": (
        "src/snova_core/snova_rect_verify.h",
        181,
        "#if HASH_PK\n"
        "    hash_combined(signed_bytes, digest, len_digest, pkx->pk_hash, salt);\n",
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

COMMON_NO_DRBG_SRCS = (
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
COMMON_SRCS = ("src/snova_core/drbg.c",) + COMMON_NO_DRBG_SRCS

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

# Exact SNOVA_I_K makefile COMPILE_FLAGS without SNOVA_WRAPPER_STACK.
SNOVA_I_K_MAKEFILE_BASE_FLAGS = (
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
    "-DRCT_QRP16=1",
    "-DRCT_MULLO=1",
    "-DRCT_COEF_MULLO=1",
    "-DRCT_SQ_CM_LEFT=1",
    "-DRCT_SQ_CM_TIGHT=1",
    "-DRCT_SQ_CM_S2=1",
    "-DRCT_SQ_RIGHT_DUAL=1",
    "-DRCT_SQ_CM_S3=1",
    "-DRCT_T12_MULLO=1",
    "-DRCT_KG_MULLO=1",
    "-DRCT_OQ_WHIPVEC=1",
    "-DRCT_OQ_DEVFLOW=1",
)

REQUIRED_STATIC_BSS_BASES = (
    "T12",
    "P22",
    "F12",
    "skx",
    "rct_nist_pkx",
    "rct_pub_Pmatrix",
    "wF12s",
    "wF12w",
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

RAND_OS_C = r"""
#include <sys/random.h>
int randombytes(unsigned char *x, unsigned long long n) {
    while (n) {
        long r = getrandom(x, n > 256 ? 256 : n, 0);
        if (r <= 0) return -1;
        x += r;
        n -= (unsigned long long)r;
    }
    return 0;
}
void randombytes_init(unsigned char *e, unsigned char *p, int s) {
    (void)e; (void)p; (void)s;
}
"""

STATIC_RACE_C = r"""
/* Steady-state 2-thread harness for SNOVA_WRAPPER_STACK=0 / undefined (after single-threaded warm-up). */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "api.h"

#define PK CRYPTO_PUBLICKEYBYTES
#define SK CRYPTO_SECRETKEYBYTES
#define SB CRYPTO_BYTES

static size_t parse_hex(const char *hex, unsigned char *out, size_t cap) {
    size_t n = strlen(hex) / 2;
    if (n > cap) exit(2);
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + 2 * i, "%02x", &v) != 1) exit(2);
        out[i] = (unsigned char)v;
    }
    return n;
}

static pthread_barrier_t b1, b2;
static unsigned char pk[2][PK], sk[2][SK], smA[SB + 32], sm_out[2][SB + 32], msg[32];
static unsigned char vf_m2[2][SB + 32];
static unsigned long long smlA, sm_out_len[2], vf_ml[2];
static int n_iters, mode, rc[2];
static uint64_t op_ns;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void busy_ns(uint64_t ns) {
    if (!ns) return;
    uint64_t end = now_ns() + ns;
    while (now_ns() < end) {
        __asm__ __volatile__("" ::: "memory");
    }
}

static void *worker(void *arg) {
    long i = (long)arg;
    for (int it = 0; it < n_iters; it++) {
        pthread_barrier_wait(&b1);
        if (mode == 0 && i == 1 && (it & 3) != 0) {
            uint64_t slot = (uint64_t)((it >> 2) % 32);
            busy_ns((op_ns * 11 * slot) / (10 * 31));
        } else if (mode == 1 && i == 0 && (it & 3) != 0) {
            uint64_t slot = (uint64_t)((it >> 2) % 32);
            busy_ns((op_ns * 45 * slot) / (100 * 31));
        }
        if (mode == 0) {
            rc[i] = crypto_sign_keypair(pk[i], sk[i]);
        } else if (mode == 1) {
            vf_ml[i] = 0;
            memset(vf_m2[i], 0, sizeof(vf_m2[i]));
            rc[i] = crypto_sign_open(vf_m2[i], &vf_ml[i], smA, smlA, pk[i]);
        } else {
            sm_out_len[i] = 0;
            rc[i] = crypto_sign(sm_out[i], &sm_out_len[i], msg, 32, sk[i]);
        }
        pthread_barrier_wait(&b2);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    if (!strcmp(argv[1], "kg")) mode = 0;
    else if (!strcmp(argv[1], "vf")) mode = 1;
    else if (!strcmp(argv[1], "sg")) mode = 2;
    else if (!strcmp(argv[1], "serial")) mode = 3;
    else if (!strcmp(argv[1], "verify_pk")) mode = 4;
    else return 2;
    n_iters = (mode == 4) ? 0 : atoi(argv[2]);
    memset(msg, 0x5a, 32);

    /* Single-threaded warm-up eliminates SNOVA-13 cold-start initialization. */
    if (crypto_sign_keypair(pk[0], sk[0]) != 0) return 3;
    if (crypto_sign_keypair(pk[1], sk[1]) != 0) return 4;
    if (crypto_sign(smA, &smlA, msg, 32, sk[0]) != 0) return 5;
    {
        unsigned char m2[SB + 32];
        unsigned long long ml = 0;
        if (crypto_sign_open(m2, &ml, smA, smlA, pk[0]) != 0) return 6;
        if (ml != 32 || memcmp(m2, msg, 32) != 0) return 7;
        if (crypto_sign_open(m2, &ml, smA, smlA, pk[1]) == 0) return 8;
    }

    if (mode == 4) {
        if (argc < 5) return 2;
        unsigned char pk_raced[PK], sm_forged[SB + 512], sm_flip[SB + 512], out[SB + 512];
        if (parse_hex(argv[2], pk_raced, sizeof(pk_raced)) != PK) return 2;
        size_t sm_len = parse_hex(argv[3], sm_forged, sizeof(sm_forged));
        const char *fresh_msg = argv[4];
        size_t fresh_mlen = strlen(fresh_msg);
        unsigned long long out_len = 0;
        memset(out, 0, sizeof(out));
        int rc_raced = crypto_sign_open(out, &out_len, sm_forged, (unsigned long long)sm_len, pk_raced);
        int msg_rec = (rc_raced == 0 && out_len == fresh_mlen && memcmp(out, fresh_msg, fresh_mlen) == 0);
        int rc_honest = crypto_sign_open(out, &out_len, sm_forged, (unsigned long long)sm_len, pk[0]);
        memcpy(sm_flip, sm_forged, sm_len);
        if (sm_len > SB) sm_flip[SB] ^= 0x01;
        int rc_flip = crypto_sign_open(out, &out_len, sm_flip, (unsigned long long)sm_len, pk_raced);
        printf("verify_raced_pk_rc=%d msg_recovered=%d verify_honest_pk_rc=%d verify_flipped_msg_rc=%d\n",
               rc_raced, msg_rec, rc_honest, rc_flip);
        return 0;
    }

    if (mode == 3) {
        long ok = 0, bad = 0, zero = 0;
        for (int it = 0; it < n_iters; it++) {
            unsigned char p[PK], s[SK], sm[SB + 32], m2[SB + 32];
            unsigned long long sl = 0, ml = 0;
            if (crypto_sign_keypair(p, s) != 0) { bad++; continue; }
            int z = 1;
            for (int k = 16; k < PK; k++) {
                if (p[k] != 0) { z = 0; break; }
            }
            int s_rc = crypto_sign(sm, &sl, msg, 32, s);
            int v_ok = (s_rc == 0) && (crypto_sign_open(m2, &ml, sm, sl, p) == 0)
                       && (ml == 32) && (memcmp(m2, msg, 32) == 0);
            zero += z;
            ok += v_ok;
            bad += !v_ok;
        }
        printf("keypairs=%d consistent=%ld inconsistent=%ld P22_all_zero=%ld\n",
               n_iters, ok, bad, zero);
        return 0;
    }

    {
        unsigned char p[PK], s[SK], m2[SB + 32];
        unsigned long long ml = 0;
        uint64_t t0 = now_ns();
        for (int k = 0; k < 20; k++) {
            if (mode == 0) crypto_sign_keypair(p, s);
            else if (mode == 1) crypto_sign_open(m2, &ml, smA, smlA, pk[0]);
            else crypto_sign(sm_out[0], &sm_out_len[0], msg, 32, sk[0]);
        }
        op_ns = (now_ns() - t0) / 20;
    }

    pthread_barrier_init(&b1, 0, 3);
    pthread_barrier_init(&b2, 0, 3);
    pthread_t th[2];
    for (long i = 0; i < 2; i++) {
        if (pthread_create(&th[i], 0, worker, (void *)i) != 0) return 9;
    }

    long ok = 0, bad = 0, zero = 0;
    long accA = 0, wrong = 0, wrong_msg_match = 0;
    long sg_ok = 0, sg_invalid = 0, sg_err = 0;
    int have_zero_pk = 0;
    unsigned char zero_pk[PK];

    for (int it = 0; it < n_iters; it++) {
        pthread_barrier_wait(&b1);
        pthread_barrier_wait(&b2);
        if (mode == 0) {
            for (int i = 0; i < 2; i++) {
                int z = 1;
                for (int k = 16; k < PK; k++) {
                    if (pk[i][k] != 0) { z = 0; break; }
                }
                if (rc[i] == 0 && z && !have_zero_pk) {
                    int seed_nz = 0;
                    for (int k = 0; k < 16; k++) seed_nz |= (pk[i][k] != 0);
                    if (seed_nz) {
                        memcpy(zero_pk, pk[i], PK);
                        have_zero_pk = 1;
                    }
                }
                unsigned char sm[SB + 32], m2[SB + 32];
                unsigned long long sl = 0, ml = 0;
                int s_rc = crypto_sign(sm, &sl, msg, 32, sk[i]);
                int v_ok = (rc[i] == 0) && (s_rc == 0)
                           && (crypto_sign_open(m2, &ml, sm, sl, pk[i]) == 0)
                           && (ml == 32) && (memcmp(m2, msg, 32) == 0);
                zero += z;
                ok += v_ok;
                bad += !v_ok;
            }
        } else if (mode == 1) {
            if (rc[0] == 0) accA++;
            if (rc[1] == 0) {
                wrong++;
                if (vf_ml[1] == 32 && memcmp(vf_m2[1], msg, 32) == 0) wrong_msg_match++;
            }
        } else {
            for (int i = 0; i < 2; i++) {
                if (rc[i] != 0) {
                    sg_err++;
                    continue;
                }
                unsigned char m2[SB + 32];
                unsigned long long ml = 0;
                int v_ok = (crypto_sign_open(m2, &ml, sm_out[i], sm_out_len[i], pk[i]) == 0)
                           && (ml == 32) && (memcmp(m2, msg, 32) == 0);
                sg_ok += v_ok;
                sg_invalid += !v_ok;
            }
        }
    }

    for (int i = 0; i < 2; i++) pthread_join(th[i], 0);
    pthread_barrier_destroy(&b1);
    pthread_barrier_destroy(&b2);

    if (mode == 0) {
        if (have_zero_pk) {
            printf("captured_p22_zero_pk=");
            for (int k = 0; k < PK; k++) printf("%02x", zero_pk[k]);
            printf("\n");
        }
        printf("keypairs=%d consistent=%ld inconsistent=%ld P22_all_zero=%ld op_ns=%llu\n",
               2 * n_iters, ok, bad, zero, (unsigned long long)op_ns);
    } else if (mode == 1) {
        printf("calls=%d accept_sigA_pkA=%ld accept_sigA_pkB=%ld wrong_msg_match=%ld op_ns=%llu\n",
               n_iters, accA, wrong, wrong_msg_match, (unsigned long long)op_ns);
    } else {
        printf("signatures=%d valid=%ld invalid=%ld sign_err=%ld op_ns=%llu\n",
               2 * n_iters, sg_ok, sg_invalid, sg_err, (unsigned long long)op_ns);
    }
    return 0;
}
"""

ZERO_T12_SIGN_C = r"""
/* Public-key-only T12 = 0 signer for any P22 = 0 SNOVA_I_K public key (no sk input). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "primitives/sym_shake.h"

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *pk_hex = argv[1];
    const unsigned char *msg = (const unsigned char *)argv[2];
    const size_t mlen = strlen(argv[2]);
    if (strlen(pk_hex) != 2 * CRYPTO_PUBLICKEYBYTES || mlen > 256) return 3;

    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    for (size_t i = 0; i < CRYPTO_PUBLICKEYBYTES; i++) {
        unsigned int v = 0;
        if (sscanf(pk_hex + 2 * i, "%02x", &v) != 1) return 4;
        pk[i] = (unsigned char)v;
    }

    /* Build synthetic sk from pk alone: seed_public = pk[0..16], dummy private seed = 0,
     * pk_hash = SHAKE256(pk); T12 is zeroed inside the patched rct_sk_expand copy. */
    unsigned char fake_sk[CRYPTO_SECRETKEYBYTES];
    memset(fake_sk, 0, sizeof(fake_sk));
    memcpy(fake_sk, pk, 16);
    shake256(fake_sk + 48, 48, pk, CRYPTO_PUBLICKEYBYTES);

    unsigned char sm[CRYPTO_BYTES + 256];
    unsigned long long smlen = 0;
    if (crypto_sign(sm, &smlen, msg, (unsigned long long)mlen, fake_sk) != 0) return 5;

    printf("sm_hex=");
    for (unsigned long long i = 0; i < smlen; i++) printf("%02x", sm[i]);
    printf("\n");
    return 0;
}
"""


class Skip(Exception):
    """Raised when the host lacks an x86_64 Linux AVX2/AES/PCLMUL build environment."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def src_tree_digest(src_dir: Path) -> tuple[int, str]:
    if not src_dir.is_dir():
        return 0, "missing"
    files = sorted(p for p in src_dir.rglob("*") if p.is_file())
    listing = "".join(f"{sha256_file(p)}  {p.relative_to(src_dir).as_posix()}\n" for p in files)
    return len(files), hashlib.sha256(listing.encode()).hexdigest()


def lines_at(path: Path, first: int, count: int) -> str:
    all_lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(all_lines[first - 1 : first - 1 + count])


def run_cmd(cmd, cwd: Path, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(x) for x in cmd],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=dict(os.environ, LC_ALL="C"),
    )


def source_checks() -> tuple[dict[str, bool], dict[str, str], dict, list[str]]:
    checks: dict[str, bool] = {}
    pinned: dict[str, str] = {}
    facts: dict = {}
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

    all_36_dirs = [AVX2_TREE / s for s in ALL_18_SETS] + [GFNI_TREE / s for s in ALL_18_SETS]
    all_36_ok = True
    for d in all_36_dirs:
        n_files, digest = src_tree_digest(d / "src")
        if (n_files, digest) != (SRC_TREE_FILES, SRC_TREE_SHA256):
            problems.append(f"{d.parent.name}/{d.name}/src digest mismatch: {n_files} {digest}")
            all_36_ok = False
        if sha256_file(d / "makefile") != PINNED_SHA256["makefile"]:
            problems.append(f"{d.parent.name}/{d.name}/makefile mismatch")
            all_36_ok = False
    pinned["{AVX2,GFNI}/*/src/**"] = SRC_TREE_SHA256 if all_36_ok else "mismatch"
    checks["all_36_avx2_gfni_dirs_share_identical_src_tree_and_makefile"] = all_36_ok

    blocks_ok = True
    for label, (rel, line_no, expected_text) in BLOCKS.items():
        actual_text = lines_at(base / rel, line_no, expected_text.count("\n"))
        if actual_text != expected_text:
            problems.append(f"block {label} at {rel}:{line_no} differs")
            blocks_ok = False
    checks["cited_source_blocks_match"] = blocks_ok

    define_hits = 0
    scratch_uses = 0
    scratch_files: set[str] = set()
    for p in sorted((base / "src").rglob("*")):
        if not p.is_file():
            continue
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if re.search(r"#\s*define\s+SNOVA_WRAPPER_STACK\b", line):
                define_hits += 1
            if re.search(r"\bRCT_SCRATCH\b", line) and not line.lstrip().startswith("#define RCT_SCRATCH"):
                scratch_uses += 1
                scratch_files.add(p.relative_to(base / "src").as_posix())
    checks["zero_define_snova_wrapper_stack_and_74_rct_scratch_sites_in_src"] = (
        define_hits == 0 and scratch_uses == 74
    )
    facts["src_scan"] = {
        "directories_checked": len(all_36_dirs),
        "src_files_per_directory": SRC_TREE_FILES,
        "define_snova_wrapper_stack_count": define_hits,
        "rct_scratch_use_sites": scratch_uses,
        "rct_scratch_files": len(scratch_files),
    }
    return checks, pinned, facts, problems


def check_host_and_compiler(work: Path) -> dict[str, str]:
    if platform.system() != "Linux":
        raise Skip(f"requires Linux host (found {platform.system()})")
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
    nm = shutil.which("nm")
    make = shutil.which("make")
    if not cc:
        raise Skip("no C compiler found")
    if not nm:
        raise Skip("nm not found")
    if not make:
        raise Skip("make not found")
    test_c = work / "cpu_check.c"
    test_bin = work / "cpu_check"
    test_c.write_text(
        "#define _GNU_SOURCE\n#include <immintrin.h>\n#include <pthread.h>\n#include <sys/random.h>\n"
        "int main(void){unsigned char b[8]; if(getrandom(b,8,0)!=8) return 1;"
        "__m256i z=_mm256_setzero_si256(); return _mm256_movemask_epi8(z);}\n",
        encoding="utf-8",
    )
    comp = subprocess.run(
        [cc, "-std=c11", "-mavx2", "-maes", "-mpclmul", "-pthread", str(test_c), "-o", str(test_bin)],
        capture_output=True,
        text=True,
    )
    if comp.returncode != 0:
        raise Skip(f"compiler cannot build AVX2+pthread+getrandom test: {comp.stderr.strip()}")
    run = subprocess.run([str(test_bin)], capture_output=True, text=True)
    if run.returncode != 0:
        raise Skip("AVX2/getrandom probe binary did not execute cleanly")
    ver = subprocess.run([cc, "--version"], capture_output=True, text=True)
    first_line = (ver.stdout.splitlines() or [cc])[0]
    return {"cc": cc, "nm": nm, "make": make, "compiler": first_line}


def check_makefile_dry_runs(tools: dict[str, str]) -> dict:
    rep_dir = AVX2_TREE / SET
    res_wasmapi = run_cmd([tools["make"], "-n", "build_wasmapi", "EMCC=emcc", "FUZZ_LF_OK=0"], rep_dir, 30)
    res_wasm = run_cmd([tools["make"], "-n", "wasm", "EMCC=emcc", "FUZZ_LF_OK=0"], rep_dir, 30)
    res_kat = run_cmd([tools["make"], "-n", "PQCgenKAT", "FUZZ_LF_OK=0"], rep_dir, 30)
    if res_wasmapi.returncode != 0 or res_wasm.returncode != 0 or res_kat.returncode != 0:
        raise RuntimeError(
            f"make -n failed: wasmapi={res_wasmapi.returncode} wasm={res_wasm.returncode} kat={res_kat.returncode}"
        )

    def emcc_cmd_text(stdout: str) -> str:
        joined = re.sub(r"\\\n\s*", " ", stdout)
        return "\n".join(line.strip() for line in joined.splitlines() if line.strip().startswith("emcc "))

    wasmapi_emcc = emcc_cmd_text(res_wasmapi.stdout)
    wasm_emcc = emcc_cmd_text(res_wasm.stdout)
    kat_flags = sorted(set(re.findall(r"SNOVA_WRAPPER_STACK=[01]", res_kat.stdout)))
    return {
        "build_wasmapi_has_emcc_line": bool(wasmapi_emcc),
        "build_wasmapi_wrapper_stack_mentions": wasmapi_emcc.count("SNOVA_WRAPPER_STACK"),
        "wasm_has_emcc_line": bool(wasm_emcc),
        "wasm_wrapper_stack_mentions": wasm_emcc.count("SNOVA_WRAPPER_STACK"),
        "pqcgenkat_wrapper_stack_flags": kat_flags,
    }


def inspect_bss(tools: dict[str, str], work: Path, obj_path: Path) -> dict:
    done = run_cmd([tools["nm"], "-S", obj_path], work, 60)
    if done.returncode != 0:
        raise RuntimeError(f"nm -S failed on {obj_path.name}: {done.stderr[-300:]}")
    entries: dict[str, int] = {}
    base_sizes: dict[str, int] = {}
    total_bytes = 0
    for line in done.stdout.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in ("b", "B"):
            size = int(parts[1], 16)
            sym = parts[3]
            entries[sym] = size
            total_bytes += size
            base = re.sub(r"\.\d+$", "", sym)
            base_sizes[base] = base_sizes.get(base, 0) + size
    return {
        "symbol_count": len(entries),
        "total_bss_bytes": total_bytes,
        "tracked_symbols_bytes": {name: base_sizes[name] for name in REQUIRED_STATIC_BSS_BASES if name in base_sizes},
        "all_base_symbols": sorted(base_sizes.keys()),
    }


def parse_kv(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in stdout.splitlines():
        if "=" in raw:
            k, v = raw.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_kv_line(line: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for tok in line.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = int(v)
    return out


def build_and_run(tools: dict[str, str], work: Path) -> dict:
    cc = tools["cc"]
    base = AVX2_TREE / SET
    inc_unmod = [f"-I{base / 'src'}", f"-I{base / 'src/third_party/shake_xkcp'}"]

    # Prepare temporary patched trees for Part A (probe and RCT_SCRATCH repair).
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

    repaired_root = work / "repaired_tree"
    shutil.copytree(base / "src", repaired_root / "src")
    avx2_hdr = repaired_root / "src/platforms/x86_avx2/rct_verify_avx2.h"
    a_txt = avx2_hdr.read_text(encoding="utf-8")
    old_line = "        static uint16_t rct_vf_ppair[SNOVA_m1 * SNOVA_n * SNOVA_n * 8];\n"
    new_line = "        RCT_SCRATCH _Alignas(32) uint16_t rct_vf_ppair[SNOVA_m1 * SNOVA_n * SNOVA_n * 8];\n"
    if a_txt.count(old_line) != 1:
        raise RuntimeError("expected single static rct_vf_ppair declaration")
    avx2_hdr.write_text(a_txt.replace(old_line, new_line, 1), encoding="utf-8")

    # Temporary T12 = 0 pk-only signer copy for validating raced P22 = 0 public keys.
    zero_t12_root = work / "zero_t12_tree"
    shutil.copytree(base / "src", zero_t12_root / "src")
    sign_hdr = zero_t12_root / "src/snova_core/snova_rect_sign.h"
    s_txt = sign_hdr.read_text(encoding="utf-8")
    old_t12 = "    expand_T12(skx->T12, seed + SEED_LENGTH_PUBLIC);\n"
    new_t12 = "    memset(skx->T12, 0, sizeof(skx->T12));\n"
    if s_txt.count(old_t12) != 1:
        raise RuntimeError("expected single expand_T12 call in snova_rect_sign.h")
    sign_hdr.write_text(s_txt.replace(old_t12, new_t12, 1), encoding="utf-8")

    probe_c_path = work / "probe.c"
    runner_c_path = work / "runner.c"
    rand_os_c_path = work / "rand_os.c"
    static_race_c_path = work / "static_race.c"
    zero_t12_c_path = work / "zero_t12_sign.c"
    probe_c_path.write_text(PROBE_C, encoding="utf-8")
    runner_c_path.write_text(RUNNER_C, encoding="utf-8")
    rand_os_c_path.write_text(RAND_OS_C, encoding="utf-8")
    static_race_c_path.write_text(STATIC_RACE_C, encoding="utf-8")
    zero_t12_c_path.write_text(ZERO_T12_SIGN_C, encoding="utf-8")

    inc_probe = [f"-I{probe_root / 'src'}", f"-I{probe_root / 'src/third_party/shake_xkcp'}"]
    inc_rep = [f"-I{repaired_root / 'src'}", f"-I{repaired_root / 'src/third_party/shake_xkcp'}"]
    inc_zero_t12 = [f"-I{zero_t12_root / 'src'}", f"-I{zero_t12_root / 'src/third_party/shake_xkcp'}"]

    def compile_one(src: Path, obj: Path, flags: list[str]) -> Path:
        res = subprocess.run([cc, *flags, "-c", str(src), "-o", str(obj)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"compile {src.name} -> {obj.name} failed: {res.stderr[-500:]}")
        return obj

    # Compile all common objects, drivers, and all 6 snova.c variants in parallel.
    with ThreadPoolExecutor(max_workers=min(10, os.cpu_count() or 4)) as pool:
        drbg_fut = pool.submit(compile_one, base / "src/snova_core/drbg.c", work / "common_drbg.o",
                               [*SNOVA_I_K_FLAGS, *inc_unmod])
        no_drbg_futs = [
            pool.submit(compile_one, base / rel, work / f"common_{Path(rel).stem}.o",
                        [*SNOVA_I_K_FLAGS, *inc_unmod])
            for rel in COMMON_NO_DRBG_SRCS
        ]
        probe_drv_fut = pool.submit(compile_one, probe_c_path, work / "probe_drv.o", [*SNOVA_I_K_FLAGS, *inc_probe])
        runner_drv_fut = pool.submit(compile_one, runner_c_path, work / "runner_drv.o", [*SNOVA_I_K_FLAGS, *inc_unmod])
        rand_os_fut = pool.submit(compile_one, rand_os_c_path, work / "rand_os.o", [*SNOVA_I_K_MAKEFILE_BASE_FLAGS, *inc_unmod])
        static_drv_fut = pool.submit(compile_one, static_race_c_path, work / "static_race.o", [*SNOVA_I_K_MAKEFILE_BASE_FLAGS, *inc_unmod])
        zero_t12_drv_fut = pool.submit(compile_one, zero_t12_c_path, work / "zero_t12_drv.o", [*SNOVA_I_K_MAKEFILE_BASE_FLAGS, "-DSNOVA_WRAPPER_STACK=1", *inc_zero_t12])

        snova_probe_fut = pool.submit(compile_one, probe_root / "src/snova_core/snova.c", work / "snova_probe.o",
                                      [*SNOVA_I_K_FLAGS, *inc_probe])
        snova_unmod_fut = pool.submit(compile_one, base / "src/snova_core/snova.c", work / "snova_unmod.o",
                                      [*SNOVA_I_K_FLAGS, *inc_unmod])
        snova_rep_fut = pool.submit(compile_one, repaired_root / "src/snova_core/snova.c", work / "snova_repaired.o",
                                    [*SNOVA_I_K_FLAGS, *inc_rep])
        snova_zero_t12_fut = pool.submit(compile_one, zero_t12_root / "src/snova_core/snova.c", work / "snova_zero_t12.o",
                                         [*SNOVA_I_K_MAKEFILE_BASE_FLAGS, "-DSNOVA_WRAPPER_STACK=1", *inc_zero_t12])
        snova_ws1_fut = pool.submit(compile_one, base / "src/snova_core/snova.c", work / "snova_ws1.o",
                                    [*SNOVA_I_K_MAKEFILE_BASE_FLAGS, "-DSNOVA_WRAPPER_STACK=1", *inc_unmod])
        snova_ws0_fut = pool.submit(compile_one, base / "src/snova_core/snova.c", work / "snova_ws0.o",
                                    [*SNOVA_I_K_MAKEFILE_BASE_FLAGS, "-DSNOVA_WRAPPER_STACK=0", *inc_unmod])
        snova_undef_fut = pool.submit(compile_one, base / "src/snova_core/snova.c", work / "snova_undef.o",
                                      [*SNOVA_I_K_MAKEFILE_BASE_FLAGS, *inc_unmod])

        drbg_obj = str(drbg_fut.result())
        no_drbg_objs = [str(f.result()) for f in no_drbg_futs]
        common_objs = [drbg_obj, *no_drbg_objs]
        probe_drv_obj = str(probe_drv_fut.result())
        runner_drv_obj = str(runner_drv_fut.result())
        rand_os_obj = str(rand_os_fut.result())
        static_drv_obj = str(static_drv_fut.result())
        zero_t12_drv_obj = str(zero_t12_drv_fut.result())
        snova_probe_obj = str(snova_probe_fut.result())
        snova_unmod_obj = str(snova_unmod_fut.result())
        snova_rep_obj = str(snova_rep_fut.result())
        snova_zero_t12_obj = str(snova_zero_t12_fut.result())
        snova_ws1_obj = snova_ws1_fut.result()
        snova_ws0_obj = snova_ws0_fut.result()
        snova_undef_obj = snova_undef_fut.result()

    # Link all binaries.
    def link_bin(out: Path, objs: list[str], extra: list[str] = []) -> Path:
        res = subprocess.run([cc, *extra, *objs, "-o", str(out)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"link {out.name} failed: {res.stderr[-500:]}")
        return out

    probe_bin = link_bin(work / "probe_bin", [snova_probe_obj, probe_drv_obj, *common_objs])
    unmod_bin = link_bin(work / "runner_unmodified", [snova_unmod_obj, runner_drv_obj, *common_objs], ["-pthread"])
    repaired_bin = link_bin(work / "runner_repaired", [snova_rep_obj, runner_drv_obj, *common_objs], ["-pthread"])
    zero_t12_bin = link_bin(work / "zero_t12_sign", [snova_zero_t12_obj, rand_os_obj, zero_t12_drv_obj, *no_drbg_objs])

    static_exes = {
        "ws1": link_bin(work / "static_ws1", [str(snova_ws1_obj), rand_os_obj, static_drv_obj, *no_drbg_objs], ["-pthread"]),
        "ws0": link_bin(work / "static_ws0", [str(snova_ws0_obj), rand_os_obj, static_drv_obj, *no_drbg_objs], ["-pthread"]),
        "undef": link_bin(work / "static_undef", [str(snova_undef_obj), rand_os_obj, static_drv_obj, *no_drbg_objs], ["-pthread"]),
    }

    # Part A execution (default WRAPPER_STACK=1 crafted-key race).
    ephemeral_seed = os.urandom(48).hex()
    ephemeral_msg = f"SNOVA-12 fresh message {os.urandom(8).hex()}"
    probe_run = subprocess.run([str(probe_bin), ephemeral_seed, ephemeral_msg], capture_output=True, text=True, timeout=30)
    if probe_run.returncode != 0:
        raise RuntimeError(f"probe failed ({probe_run.returncode}): {probe_run.stderr}")
    probe_kv = parse_kv(probe_run.stdout)

    unmod_kv: dict[str, str] = {}
    attempts_used = 0
    for attempt in range(1, 4):
        attempts_used = attempt
        run_u = subprocess.run([str(unmod_bin)], input=probe_run.stdout, capture_output=True, text=True, timeout=30)
        if run_u.returncode != 0:
            raise RuntimeError(f"unmodified runner failed: {run_u.stderr}")
        unmod_kv = parse_kv(run_u.stdout)
        if int(unmod_kv["honest_two_keys_fail"]) > 0 and int(unmod_kv["cand_with_pk_c_ok"]) > 0:
            break

    run_r = subprocess.run([str(repaired_bin)], input=probe_run.stdout, capture_output=True, text=True, timeout=30)
    if run_r.returncode != 0:
        raise RuntimeError(f"repaired runner failed: {run_r.stderr}")
    rep_kv = parse_kv(run_r.stdout)

    # Part B inspection (makefile dry runs, nm -S .bss, and 2-thread steady-state runtime).
    mk_dry = check_makefile_dry_runs(tools)
    bss_info = {
        "ws1": inspect_bss(tools, work, snova_ws1_obj),
        "ws0": inspect_bss(tools, work, snova_ws0_obj),
        "undef": inspect_bss(tools, work, snova_undef_obj),
    }

    def run_static_mode(exe: Path, mode_arg: str, count: int) -> tuple[dict[str, int], str | None]:
        done = run_cmd([exe, mode_arg, str(count)], work, 60)
        if done.returncode != 0:
            raise RuntimeError(f"{exe.name} {mode_arg} {count} failed (rc={done.returncode}): {done.stderr[-300:]}")
        lines = [line.strip() for line in done.stdout.splitlines() if line.strip()]
        if not lines:
            raise RuntimeError(f"{exe.name} {mode_arg} produced empty output")
        captured_pk = None
        for line in lines[:-1]:
            if line.startswith("captured_p22_zero_pk="):
                captured_pk = line.split("=", 1)[1].strip()
        return parse_kv_line(lines[-1]), captured_pk

    def run_static_batched(exe: Path, mode_arg: str, count: int, max_batches: int, pred) -> tuple[dict[str, int], str | None]:
        agg: dict[str, int] = {}
        captured_pk: str | None = None
        batches = 0
        for _ in range(max_batches):
            batches += 1
            cur, cap = run_static_mode(exe, mode_arg, count)
            if cap and captured_pk is None:
                captured_pk = cap
            for k, v in cur.items():
                agg[k] = v if k == "op_ns" else agg.get(k, 0) + v
            if pred(agg, captured_pk):
                break
        agg["batches"] = batches
        return agg, captured_pk

    def verify_p22_zero_pk_only_signing(tag: str, pk_hex: str | None) -> dict:
        if not pk_hex:
            return {"captured": False}
        pk_bytes = bytes.fromhex(pk_hex)
        pk_seed_nonzero = any(b != 0 for b in pk_bytes[:16])
        p22_all_zero = len(pk_bytes) > 16 and all(b == 0 for b in pk_bytes[16:])
        fresh_msg = f"SNOVA-12 P22=0 pk-only fresh msg {tag} {os.urandom(8).hex()}"
        signed = run_cmd([zero_t12_bin, pk_hex, fresh_msg], work, 30)
        if signed.returncode != 0:
            raise RuntimeError(f"zero_t12_sign failed ({tag}): {signed.stderr[-300:]}")
        sm_hex = parse_kv(signed.stdout).get("sm_hex", "")
        if not sm_hex:
            raise RuntimeError(f"zero_t12_sign returned empty sm_hex ({tag})")
        # Verify the pk-only T12=0 fresh-message signature under unmodified WRAPPER_STACK=1 verifier.
        verified = run_cmd([static_exes["ws1"], "verify_pk", pk_hex, sm_hex, fresh_msg], work, 30)
        if verified.returncode != 0:
            raise RuntimeError(f"verify_pk failed ({tag}): {verified.stderr[-300:]}")
        v_kv = parse_kv_line(verified.stdout.splitlines()[-1])
        return {
            "captured": True,
            "raced_pk_sha256": hashlib.sha256(pk_bytes).hexdigest(),
            "pk_seed_nonzero": pk_seed_nonzero,
            "p22_all_zero": p22_all_zero,
            **v_kv,
        }

    static_runtime: dict[str, dict] = {}
    for tag in ("ws1", "ws0", "undef"):
        exe = static_exes[tag]
        is_static = tag != "ws1"
        serial_res, _ = run_static_mode(exe, "serial", 100)
        kg_res, captured_zero_pk = run_static_batched(
            exe, "kg", 500, 3 if is_static else 1,
            lambda d, cap: (d["inconsistent"] > 0 and d["P22_all_zero"] > 0 and cap is not None) if is_static else True,
        )
        sg_res, _ = run_static_batched(
            exe, "sg", 12, 2 if is_static else 1,
            lambda d, _cap: (d["invalid"] > 0 and (d["invalid"] + d["sign_err"]) > 0) if is_static else True,
        )
        vf_res, _ = run_static_batched(
            exe, "vf", 3000, 3 if is_static else 1,
            lambda d, _cap: (d["accept_sigA_pkB"] > 0) if is_static else True,
        )
        entry: dict = {
            "serial": serial_res,
            "concurrent_keygen": kg_res,
            "concurrent_sign": sg_res,
            "concurrent_verify": vf_res,
        }
        if is_static:
            entry["p22_zero_pk_only_sign"] = verify_p22_zero_pk_only_signing(tag, captured_zero_pk)
        static_runtime[tag] = entry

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
        "static_mode_makefile_dry_runs": mk_dry,
        "static_mode_snova_o_bss": bss_info,
        "static_mode_runtime_2thread_steady_state": static_runtime,
    }


def render(value, depth: int = 0) -> str:
    if isinstance(value, dict) and value and depth < 4:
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
    checks, pinned, facts, problems = source_checks()
    result["checks"].update(checks)
    result["source_sha256"] = pinned
    result["measurements"].update(facts)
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
    mk_dry = measured["static_mode_makefile_dry_runs"]
    bss_info = measured["static_mode_snova_o_bss"]
    st = measured["static_mode_runtime_2thread_steady_state"]
    c = result["checks"]

    # Part A checks (original SNOVA-12 default WRAPPER_STACK=1).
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

    # Part B checks (SNOVA_WRAPPER_STACK=0 / undefined static global .bss mode).
    c["makefile_wasm_targets_omit_snova_wrapper_stack_and_pqcgenkat_sets_1"] = (
        mk_dry["build_wasmapi_has_emcc_line"]
        and mk_dry["build_wasmapi_wrapper_stack_mentions"] == 0
        and mk_dry["wasm_has_emcc_line"]
        and mk_dry["wasm_wrapper_stack_mentions"] == 0
        and mk_dry["pqcgenkat_wrapper_stack_flags"] == ["SNOVA_WRAPPER_STACK=1"]
    )
    c["nm_bss_has_skx_pkx_T12_F12_P22_wF12_when_undef_or_0_and_none_when_1"] = (
        all(sym in bss_info["undef"]["tracked_symbols_bytes"] for sym in REQUIRED_STATIC_BSS_BASES)
        and all(sym in bss_info["ws0"]["tracked_symbols_bytes"] for sym in REQUIRED_STATIC_BSS_BASES)
        and all(sym not in bss_info["ws1"]["tracked_symbols_bytes"] for sym in REQUIRED_STATIC_BSS_BASES)
    )
    c["static_mode_serial_control_zero_errors_and_zero_p22_zero"] = all(
        st[tag]["serial"]["inconsistent"] == 0
        and st[tag]["serial"]["P22_all_zero"] == 0
        and st[tag]["serial"]["consistent"] == 100
        for tag in ("ws1", "ws0", "undef")
    )
    c["static_mode_control_wrapper_stack_1_zero_keygen_sign_and_wrong_key_errors"] = (
        st["ws1"]["concurrent_keygen"]["inconsistent"] == 0
        and st["ws1"]["concurrent_keygen"]["P22_all_zero"] == 0
        and st["ws1"]["concurrent_sign"]["invalid"] == 0
        and st["ws1"]["concurrent_sign"]["sign_err"] == 0
        and st["ws1"]["concurrent_verify"]["accept_sigA_pkB"] == 0
    )
    c["static_mode_ws0_and_undef_concurrent_keygen_inconsistent_and_p22_all_zero"] = (
        st["ws0"]["concurrent_keygen"]["inconsistent"] > 0
        and st["ws0"]["concurrent_keygen"]["P22_all_zero"] > 0
        and st["undef"]["concurrent_keygen"]["inconsistent"] > 0
        and st["undef"]["concurrent_keygen"]["P22_all_zero"] > 0
    )
    c["static_mode_ws0_and_undef_raced_p22_zero_pk_only_fresh_signature_accepted"] = all(
        st[tag]["p22_zero_pk_only_sign"].get("captured") is True
        and st[tag]["p22_zero_pk_only_sign"].get("pk_seed_nonzero") is True
        and st[tag]["p22_zero_pk_only_sign"].get("p22_all_zero") is True
        and st[tag]["p22_zero_pk_only_sign"].get("verify_raced_pk_rc") == 0
        and st[tag]["p22_zero_pk_only_sign"].get("msg_recovered") == 1
        and st[tag]["p22_zero_pk_only_sign"].get("verify_honest_pk_rc", 0) != 0
        and st[tag]["p22_zero_pk_only_sign"].get("verify_flipped_msg_rc", 0) != 0
        for tag in ("ws0", "undef")
    )
    c["static_mode_ws0_and_undef_concurrent_sign_corrupts_or_fails"] = (
        st["ws0"]["concurrent_sign"]["invalid"] > 0
        and st["undef"]["concurrent_sign"]["invalid"] > 0
    )
    c["static_mode_ws0_and_undef_concurrent_verify_accepts_honest_sigA_under_pkB"] = (
        st["ws0"]["concurrent_verify"]["accept_sigA_pkB"] > 0
        and st["ws0"]["concurrent_verify"]["wrong_msg_match"]
        == st["ws0"]["concurrent_verify"]["accept_sigA_pkB"]
        and st["undef"]["concurrent_verify"]["accept_sigA_pkB"] > 0
        and st["undef"]["concurrent_verify"]["wrong_msg_match"]
        == st["undef"]["concurrent_verify"]["accept_sigA_pkB"]
    )

    result["status"] = "PASS" if all(c.values()) and not problems else "FAIL"
    print(f"elapsed {time.monotonic() - started:.1f} s", file=sys.stderr)
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
