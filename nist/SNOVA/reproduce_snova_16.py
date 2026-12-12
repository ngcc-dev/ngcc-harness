#!/usr/bin/env python3
"""Reproduce SNOVA-16: secret seeds and expanded_SK left on the stack after keygen and sign.

All 18 ``Reference_Implementation`` directories, all 18 ``Optimized_Implementation``
directories, and ``Additional_Implementations/generic`` share ``sign.c``, which allocates
``uint8_t seed[48]`` on the stack in ``crypto_sign_keypair`` (``sign.c:23``) and
``expanded_SK skx_d`` on the stack in ``crypto_sign`` (``sign.c:41``) without clearing
either buffer before returning; ``snova_ref.c`` and ``snova_opt_16*.c`` likewise leave
``T12``, ``T12coef``, ``sk_data``, ``F12``, ``F21``, and ``vinegar_in_byte`` on the stack.
By contrast, ``Additional_Implementations/AVX2`` and ``GFNI`` clear ``seed``, ``T12``,
``F12``, and ``skx`` via ``snova_secure_clear`` (``secure_clear.h``).

This script:

1. verifies that all 36 ``Reference`` and ``Optimized`` directories plus ``generic`` share
   the pinned ``sign.c`` and checks the ``snova_secure_clear`` sites in ``AVX2``/``GFNI``;
2. compiles unmodified ``Reference_Implementation/SNOVA_I_K``, unmodified
   ``Optimized_Implementation/SNOVA_I_K``, unmodified ``Additional_Implementations/AVX2/SNOVA_I_K``,
   and a wipe-added ``Optimized`` control at ``-O3``;
3. runs ``crypto_sign_keypair`` and ``crypto_sign`` on driver-owned ``0xA5``-prefilled
   ``pthread`` stacks, zeroes the caller's ``sk`` immediately, scans the dead thread
   stacks for ``sk_seed`` (32 bytes) and ``T12`` (1,392 GF(16) bytes and 2,784 uint16_t
   expanded bytes), reassembles a working 96-byte ``sk`` from the dead stack and ``pk``
   alone, and verifies a fresh-message signature through unmodified ``crypto_sign_open``.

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
    "In all 18 Reference_Implementation directories, all 18 Optimized_Implementation "
    "directories, and Additional_Implementations/generic (shared sign.c:23,41), "
    "crypto_sign_keypair and crypto_sign return without clearing the 48-byte stack seed "
    "or expanded_SK skx_d (and snova_ref.c / snova_opt_16*.c do not clear T12, F12, F21, "
    "or vinegar_in_byte): scanning driver-owned pthread stacks after unmodified -O3 "
    "SNOVA_I_K calls recovers sk_seed and T12 verbatim and produces valid fresh-message "
    "signatures from pk plus the dead stack residue, whereas Additional_Implementations/"
    "AVX2 (which calls snova_secure_clear) and a wipe-added Optimized copy leave zero "
    "matches."
)

PINNED = {
    "sign.c": "d79c85f77529a7f9d3787ca909c931c76dce14ba09ccf75e6b956bb1b7be8ddc",
    "ref/snova_ref.c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
    "opt/snova_opt_16.c": "be17fd5e17ac4adc4892a9c844d0f16ca6932bc693db00d8d4084f5fbae9ed4e",
    "opt/snova_opt_16_5.c": "9937528115964adc20dc06927f7a2b2ea6bf2ff5200cd48353b8aa6d86d55be0",
    "avx2/secure_clear.h": "86767bd45f00ae85c841c044ac44720e3e45641541ae8a46422cca7f7f901a79",
    "avx2/snova_rect_api.h": "21f577aa22e50ddf88a7fcdab67200198ac167753c7423e5891fff2f8055dacc",
    "avx2/snova_rect_sign.h": "0d21025a4e105b9b54639d9cc93889182e9817efd876cc1e916f1652b61dfdac",
    "avx2/snova_rect_keygen.h": "bf222a5e1992f1fcc435434c7b3f603cdbabcc88224078aabdfa1ce1c4c6ed1c",
}

STACK_DRIVER_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

#ifdef AVX2_TREE_BUILD
#include "snova_core/drbg.h"
#include "primitives/sym_shake.h"
#else
#include "rng.h"
#include "symmetric.h"
#endif

enum {
    SNOVA_IK_V = 29,
    SNOVA_IK_O = 3,
    SNOVA_IK_L = 4,
    SNOVA_IK_L2 = 16,
    T12_LEN = SNOVA_IK_O * SNOVA_IK_V * SNOVA_IK_L2, /* 1,392 bytes */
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
    /* Snapshot the entire dead stack region [stack_base .. &sp_marker) inline
     * without making any function call that would push a new frame below &sp_marker. */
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

int main(int argc, char **argv) {
    if (argc < 3) return 2;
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

    /* Record expected sk_seed and T12 digests/patterns, check prefill of sg_stack before sign. */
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

    size_t kp_seed48_hits = count_needle(kp_snap, kp_job.snap_len, expected_seed48, 48);
    size_t kp_sk_seed_hits = count_needle(kp_snap, kp_job.snap_len, expected_sk_seed, 32);
    size_t kp_t12_gf_hits = count_needle(kp_snap, kp_job.snap_len, expected_t12_gf, T12_LEN);

    size_t sg_sk_seed_hits = count_needle(sg_snap, sg_job.snap_len, expected_sk_seed, 32);
    size_t sg_t12_gf_hits = count_needle(sg_snap, sg_job.snap_len, expected_t12_gf, T12_LEN);
    size_t sg_t12_u16_hits = count_needle(sg_snap, sg_job.snap_len, (const uint8_t *)expected_t12_u16, sizeof(expected_t12_u16));

    /* Blind recovery from pk alone on sg_snap: in expanded_SK (snova.h:200-204),
     * pk_seed (16 B) is immediately followed by sk_seed (32 B) and pk_hash (48 B). */
    uint8_t pk_hash[48];
    shake256(pk_hash, 48, pk, CRYPTO_PUBLICKEYBYTES);
    int blind_recovered = 0;
    int fresh_sign_verify_rc = -1;
    int fresh_msg_match = 0;
    for (size_t off = 0; off + 96 <= sg_job.snap_len; off++) {
        if (memcmp(sg_snap + off, pk, 16) == 0 &&
            memcmp(sg_snap + off + 48, pk_hash, 48) == 0) {
            uint8_t rebuilt_sk[CRYPTO_SECRETKEYBYTES];
            memcpy(rebuilt_sk, pk, 16);
            memcpy(rebuilt_sk + 16, sg_snap + off + 16, 32);
            memcpy(rebuilt_sk + 48, pk_hash, 48);
            blind_recovered = (memcmp(rebuilt_sk + 16, expected_sk_seed, 32) == 0);

            uint8_t sm2[CRYPTO_BYTES + 512];
            uint8_t out2[CRYPTO_BYTES + 512];
            unsigned long long sm2_len = 0, out2_len = 0;
            if (crypto_sign(sm2, &sm2_len, fresh_msg, fresh_mlen, rebuilt_sk) == 0) {
                fresh_sign_verify_rc = crypto_sign_open(out2, &out2_len, sm2, sm2_len, pk);
                fresh_msg_match = (
                    fresh_sign_verify_rc == 0 &&
                    out2_len == fresh_mlen &&
                    memcmp(out2, fresh_msg, (size_t)fresh_mlen) == 0
                );
            }
            wipe_mem(rebuilt_sk, sizeof(rebuilt_sk));
            break;
        }
    }

    uint8_t pk_digest[32], sm1_digest[32];
    shake256(pk_digest, 32, pk, sizeof(pk));
    shake256(sm1_digest, 32, sm1, (size_t)sm1_len);

    printf("prefill_sk_seed_hits=%zu\n", prefill_sk_seed_hits);
    printf("prefill_t12_hits=%zu\n", prefill_t12_hits);
    printf("kp_seed48_hits=%zu\n", kp_seed48_hits);
    printf("kp_sk_seed_hits=%zu\n", kp_sk_seed_hits);
    printf("kp_t12_gf_hits=%zu\n", kp_t12_gf_hits);
    printf("sg_sk_seed_hits=%zu\n", sg_sk_seed_hits);
    printf("sg_t12_gf_hits=%zu\n", sg_t12_gf_hits);
    printf("sg_t12_u16_hits=%zu\n", sg_t12_u16_hits);
    printf("blind_recovered_from_pk_flanks=%d\n", blind_recovered);
    printf("fresh_sign_verify_rc=%d\n", fresh_sign_verify_rc);
    printf("fresh_msg_match=%d\n", fresh_msg_match);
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

    core_ok = (
        sha256_file(REF_TREE / SET / "snova_ref.c") == PINNED["ref/snova_ref.c"]
        and sha256_file(OPT_TREE / SET / "snova_opt_16.c") == PINNED["opt/snova_opt_16.c"]
        and sha256_file(OPT_TREE / "SNOVA_V_K/snova_opt_16_5.c") == PINNED["opt/snova_opt_16_5.c"]
    )
    pinned["Reference_Implementation/SNOVA_I_K/snova_ref.c"] = sha256_file(REF_TREE / SET / "snova_ref.c")
    pinned["Optimized_Implementation/SNOVA_I_K/snova_opt_16.c"] = sha256_file(OPT_TREE / SET / "snova_opt_16.c")
    pinned["Optimized_Implementation/SNOVA_V_K/snova_opt_16_5.c"] = sha256_file(OPT_TREE / "SNOVA_V_K/snova_opt_16_5.c")
    checks["pinned_ref_and_opt_core_sources_match"] = core_ok

    avx2_ok = True
    for key in ("secure_clear.h", "snova_rect_api.h", "snova_rect_sign.h", "snova_rect_keygen.h"):
        for tree_name, tree in (("AVX2", AVX2_TREE), ("GFNI", GFNI_TREE)):
            p = tree / SET / "src/snova_core" / key
            if sha256_file(p) != PINNED[f"avx2/{key}"]:
                problems.append(f"{tree_name}/{SET}/src/snova_core/{key} mismatch")
                avx2_ok = False
        pinned[f"AVX2/{SET}/src/snova_core/{key}"] = sha256_file(AVX2_TREE / SET / "src/snova_core" / key)
    api_txt = (AVX2_TREE / SET / "src/snova_core/snova_rect_api.h").read_text(encoding="utf-8")
    sign_txt = (AVX2_TREE / SET / "src/snova_core/snova_rect_sign.h").read_text(encoding="utf-8")
    checks["avx2_and_gfni_trees_call_snova_clear_obj"] = (
        avx2_ok and "SNOVA_CLEAR_OBJ(seed);" in api_txt and "SNOVA_CLEAR_OBJ(skx);" in sign_txt
    )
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


def make_wiped_snova_opt_16(text: str) -> str:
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
            "\t\tsnova_opt_wipe(vinegar_in_byte, sizeof(vinegar_in_byte));\n",
        ),
    ]
    for old, new in edits:
        if text.count(old) != 1:
            raise RuntimeError("unexpected block in snova_opt_16.c when applying wipe control")
        text = text.replace(old, new, 1)
    return text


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


def parse_kv(stdout: str) -> dict[str, object]:
    out: dict[str, object] = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            out[k] = v if k.endswith("_shake256") else int(v)
    return out


def build_and_run(cc: str, work: Path) -> dict[str, dict]:
    drv_c = work / "stack_driver.c"
    drv_c.write_text(STACK_DRIVER_C, encoding="utf-8")

    ref_dir = REF_TREE / SET
    opt_dir = OPT_TREE / SET
    avx2_dir = AVX2_TREE / SET

    wiped_sign = work / "wiped_sign.c"
    wiped_opt = work / "wiped_snova_opt_16.c"
    wiped_sign.write_text(make_wiped_sign_c((opt_dir / "sign.c").read_text(encoding="utf-8")), encoding="utf-8")
    wiped_opt.write_text(make_wiped_snova_opt_16((opt_dir / "snova_opt_16.c").read_text(encoding="utf-8")), encoding="utf-8")

    has_avx2 = host_has_avx2(cc, work)
    inc_a = [f"-I{avx2_dir / 'src'}", f"-I{avx2_dir / 'src/third_party/shake_xkcp'}"]
    avx2_common = [
        "-std=c11", "-O3", "-pthread", "-DAVX2_TREE_BUILD=1",
        "-DSNOVA_V=29", "-DSNOVA_O=3", "-DSNOVA_L=4", "-DSNOVA_Q=16", "-DSNOVA_R=8",
        "-DSNOVA_PK_EXPAND_SHAKE=1", "-DSNOVA_M1=5", "-DSNOVA_WRAPPER_STACK=1",
    ]
    if has_avx2:
        avx2_cmd = [
            cc, *avx2_common, "-DSNOVA_ARCH_X86_AVX2=1", "-mavx2", "-maes", "-mpclmul",
            "-DRCT_QRP16=1", "-DRCT_MULLO=1", "-DRCT_COEF_MULLO=1",
            "-DRCT_SQ_CM_S2=1", "-DRCT_SQ_RIGHT_DUAL=1", "-DRCT_T12_MULLO=1", "-DRCT_KG_MULLO=1",
            *inc_a,
            str(avx2_dir / "src/snova_core/snova.c"),
            str(avx2_dir / "src/snova_core/drbg.c"),
            str(avx2_dir / "src/primitives/snova_aes.c"),
            str(avx2_dir / "src/gf16_core/gf16.c"),
            str(avx2_dir / "src/gf16_core/gf16m.c"),
            str(avx2_dir / "src/gf16_core/gf16m_mul.c"),
            str(avx2_dir / "src/platforms/x86_avx2/xgf16_avx.c"),
            str(avx2_dir / "src/platforms/x86_avx2/aes_ni.c"),
            str(avx2_dir / "src/third_party/shake_xkcp/KeccakHash.c"),
            str(avx2_dir / "src/third_party/shake_xkcp/SimpleFIPS202.c"),
            str(avx2_dir / "src/third_party/shake_xkcp/KeccakP-1600-opt64.c"),
            str(avx2_dir / "src/third_party/shake_xkcp/KeccakSponge.c"),
            str(avx2_dir / "src/third_party/shake_xkcp/snova_shake_opt.c"),
            str(avx2_dir / "src/third_party/shake_xkcp/KeccakP-1600-times4-SIMD256.c"),
            str(avx2_dir / "src/third_party/keccak_legacy/keccak.c"),
            str(drv_c), "-o", str(work / "bin_avx2_control"),
        ]
    else:
        avx2_cmd = [
            cc, *avx2_common, "-DSNOVA_ARCH_REF=1", *inc_a,
            str(avx2_dir / "src/snova_core/snova.c"),
            str(avx2_dir / "src/snova_core/drbg.c"),
            str(avx2_dir / "src/primitives/snova_aes.c"),
            str(avx2_dir / "src/gf16_core/gf16.c"),
            str(avx2_dir / "src/gf16_core/gf16m.c"),
            str(avx2_dir / "src/gf16_core/gf16m_mul.c"),
            str(avx2_dir / "src/platforms/ref/xgf16_ref.c"),
            str(avx2_dir / "src/platforms/ref/aes_ref.c"),
            str(avx2_dir / "src/third_party/shake_xkcp/KeccakHash.c"),
            str(avx2_dir / "src/third_party/shake_xkcp/SimpleFIPS202.c"),
            str(avx2_dir / "src/third_party/shake_xkcp/KeccakP-1600-opt64.c"),
            str(avx2_dir / "src/third_party/shake_xkcp/KeccakSponge.c"),
            str(avx2_dir / "src/third_party/shake_xkcp/snova_shake_ref.c"),
            str(avx2_dir / "src/third_party/keccak_legacy/keccak.c"),
            str(drv_c), "-o", str(work / "bin_avx2_control"),
        ]

    jobs = [
        (
            "ref_unmodified",
            [
                cc, "-std=c11", "-O3", "-pthread", "-DSNOVA_REF=1", f"-I{ref_dir}",
                str(ref_dir / "snova_ref.c"), str(ref_dir / "symmetric_ref.c"),
                str(ref_dir / "sign.c"), str(ref_dir / "aes.c"), str(ref_dir / "rng.c"),
                str(drv_c), "-o", str(work / "bin_ref_unmodified"),
            ],
            work / "bin_ref_unmodified",
        ),
        (
            "opt_unmodified",
            [
                cc, "-std=c11", "-O3", "-pthread", "-DUSE_AVX2=0", f"-I{opt_dir}",
                str(opt_dir / "snova_opt_16.c"), str(opt_dir / "symmetric.c"),
                str(opt_dir / "sign.c"), str(opt_dir / "aes.c"), str(opt_dir / "rng.c"),
                str(drv_c), "-o", str(work / "bin_opt_unmodified"),
            ],
            work / "bin_opt_unmodified",
        ),
        (
            "opt_wipes_added",
            [
                cc, "-std=c11", "-O3", "-pthread", "-DUSE_AVX2=0", f"-I{opt_dir}",
                str(wiped_opt), str(opt_dir / "symmetric.c"),
                str(wiped_sign), str(opt_dir / "aes.c"), str(opt_dir / "rng.c"),
                str(drv_c), "-o", str(work / "bin_opt_wipes_added"),
            ],
            work / "bin_opt_wipes_added",
        ),
        ("avx2_control", avx2_cmd, work / "bin_avx2_control"),
    ]

    def build_one(item):
        name, cmd, out_bin = item
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"build {name} failed: {r.stderr}")
        return name, out_bin

    with ThreadPoolExecutor(max_workers=4) as pool:
        bins = dict(pool.map(build_one, jobs))

    seed_hex = os.urandom(48).hex()
    fresh_msg = f"SNOVA-16 fresh message signed from stack residue {os.urandom(8).hex()}"
    results: dict[str, dict] = {}
    for name, bpath in bins.items():
        r = subprocess.run(
            [str(bpath), seed_hex, fresh_msg],
            capture_output=True, text=True, check=True, timeout=30,
        )
        results[name] = parse_kv(r.stdout)
    return results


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
            runs = build_and_run(cc, work)
        except Skip as reason:
            result["status"] = "SKIP"
            result["skip_reason"] = str(reason)
            return emit(result, args.output)
        except (RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as error:
            result.setdefault("problems", []).append(str(error))
            return emit(result, args.output)

    result["measurements"]["compiler"] = compiler_line
    result["measurements"]["parameter_set"] = SET
    result["measurements"]["stack_bytes_scanned_per_call"] = 2 * 1024 * 1024
    result["measurements"]["builds"] = runs

    ref = runs["ref_unmodified"]
    opt = runs["opt_unmodified"]
    wopt = runs["opt_wipes_added"]
    avx2 = runs["avx2_control"]

    c = result["checks"]
    c["control_prefilled_stack_has_0_matches_before_calls"] = all(
        b["prefill_sk_seed_hits"] == 0 and b["prefill_t12_hits"] == 0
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

    result["status"] = "PASS" if all(c.values()) and not problems else "FAIL"
    print(f"elapsed {time.monotonic() - started:.1f} s", file=sys.stderr)
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
