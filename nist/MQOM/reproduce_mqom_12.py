#!/usr/bin/env python3
"""Reproduce MQOM-12: AVX-512 streaming verifier allocates 64-byte-aligned
OT_stream_verify_ctx_t and CT_stream_verify_ctx_t via mqom_malloc (malloc,
16-byte aligned on x86-64 glibc) and crashes with SIGSEGV on a 100-byte public
header.

Checks:
  1. Pins SHA-256 digests across all 36 C directories (18 Reference_Implementation
     + 18 Optimized_Implementation, byte-identical per variant) for
     verify_stream_ot.c, verify_stream_ct.c, verify_stream.h,
     verify_stream_ot.h, verify_stream_ct.h, common.h, xof.h,
     sha3/avx512/KeccakP-1600-SnP.h, sha3/avx2/KeccakP-1600-SnP.h,
     sha3/opt64/KeccakP-1600-SnP.h, sha3/KeccakSponge.h, and sha3/KeccakHash.h,
     plus all 36 Makefiles (variant line 1 and SHA-256 of the shared body from
     line 2 onward, including AVX-512 autodetection) and non-AVX-512 alignment
     constants.
  2. Verifies _Alignof(stream_verify_ctx_t) == 64 across all 18 AVX-512
     parameter sets (OT and CT), _Alignof == 8 under AVX2,
     offsetof(OT_stream_verify_ctx_t, i_star) == 0x160 on cat5_gf16_short_ot
     (TAU=25) and cat5_gf16_fast_ot (TAU=36), audits every mqom_malloc and
     mqom_calloc call site in the C tree, and confirms every non-stream heap
     type (blc_key_t, piop_cache, field_ext_elt, and all 10 SeedExpand_cache*
     variants, plus byte buffers) has alignment <= 16.
  3. Builds unmodified Reference_Implementation targets via make (CC=gcc) in
     tempfile.TemporaryDirectory():
       - mqom3_cat5_gf16_short_ot (default native AVX-512)
       - mqom3_cat5_gf16_fast_ot (AVX-512 with -mprefer-vector-width=256)
       - mqom3_cat5_gf16_fast_ct (default native AVX-512)
       - mqom3_cat5_gf16_short_ot (FORCE_PLATFORM_AVX2=1)
     and verifies with objdump that verify_stream_ot.o emits aligned
     vmovdqa 0x160(...), %ymm* for both OT builds.
  4. Natural unhooked glibc malloc witness on unmodified cat5_gf16_short_ot
     with prealloc sizes [0, 16, 32, 48, 64] and a 100-byte public header
     (sig_id[i] = 0x40 + i, zero salt, zero pk, nonce = 2337 = 21 09 00 00):
     covers all four mod-64 residues {0, 16, 32, 48}, terminating with SIGSEGV
     on both 16 and 48 and returning 0 on both 0 and 32.
  5. Controlled --wrap=malloc/calloc/free residue matrix on unmodified
     cat5_gf16_short_ot (native AVX-512, nonce = 2337) and cat5_gf16_fast_ot
     (-mprefer-vector-width=256, nonce = 1334 = 36 05 00 00):
     aligned64 -> 0, 0 -> 0, 16 -> SIGSEGV, 32 -> 0, 48 -> SIGSEGV.
  6. Failing-nonce control (nonce = 0) on cat5_gf16_short_ot at res=16 and
     res=48: DeriveChallenge rejects cleanly (ret == -1, no crash).
  7. UBSan (-fsanitize=alignment -fno-sanitize-recover=alignment) on AVX-512
     cat5_gf16_short_ot and cat5_gf16_fast_ct: passes at aligned64/0, traps at
     16/32/48 (verify_stream_ot.c:154 and verify_stream_ct.c:135).
  8. AVX2 control (FORCE_PLATFORM_AVX2=1 on cat5_gf16_short_ot): passes both
     Release and UBSan across all 5 placements (aligned64, 0, 16, 32, 48).
  9. Repaired allocator control (temporary copy replacing mqom_malloc of ctx
     with posix_memalign(&raw_ctx, _Alignof(*ctx), sizeof(*ctx)) in
     OT_StreamedVerify_Init and CT_StreamedVerify_Init): passes Release and
     UBSan cleanly (ret == 0, mod64 == 0) on cat5_gf16_short_ot (nonce = 2337)
     and cat5_gf16_fast_ct (nonce = 611).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing official sources, non-x86-64
Linux glibc host, missing AVX-512F/VL CPU support, gcc, make, objdump, linker
--wrap, or alignment UBSan).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import platform
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package_v3"
REF = PKG / "Reference_Implementation"
OPT = PKG / "Optimized_Implementation"

CANDIDATE = "MQOM-12"

PINNED_SHARED = {
    "verify_stream_ot.c": "79019c5ef16a0afba56e9043efa67194be887d57bbb3ad8cfcee50c6ceb00635",
    "verify_stream_ct.c": "d3c42329ed712b0a7bf1fcf53db64d4aeaca556d65cee8880d97736a8f7f07fa",
    "verify_stream.h": "cd744bdb5fc59f0c26d528cb13480c132caeea171876f6b0d5e55332932bb5a2",
    "verify_stream_ot.h": "5c1f331a68e56e2d9355960321d630af858cb4b63761450d53b6b58b96ce5a9e",
    "verify_stream_ct.h": "374f108900160461150070d8e024e436a7e7531c4a944a0a16b68842f1d0fa10",
    "common.h": "2d636bfe2a652a5a456b21ad6785b9bbc2cb9cbe2421223c635b818423d77414",
    "xof.h": "dbeff499d8f091fd589e93847ce570894f654b45b21ed03ac2a20a9f18d54c4d",
    "sha3/avx512/KeccakP-1600-SnP.h": "7c1dad7cc8cca2aaecb19061f497ee3dd42f80e8362dd2f1ac9f2e74e4c1abef",
    "sha3/avx2/KeccakP-1600-SnP.h": "830c9438fe1c80555bd1e36cd594874a6d5896d21fc86aa0776e30e1cad60119",
    "sha3/opt64/KeccakP-1600-SnP.h": "ff9c6e9924baf2a3c8d5906bbeca9da10255b0441440075ae29784bc20c7b72c",
    "sha3/KeccakSponge.h": "b7d79d085b011313d5e76fcfae9f42a6cac16b42a5dae554b50c44b21769e800",
    "sha3/KeccakHash.h": "63be4c306be8484c112a18492d3208bfc87a01848eed1e19d4a64b18f9f62411",
}
PINNED_MAKEFILE_BODY_SHA256 = "cc71f0ae816e1ed074744d6c1e175839867e966e716462991ae893d7ce2abb2e"

NONCE_SHORT_OT = 2337   # 0x00000921 -> 21 09 00 00
NONCE_FAST_OT = 1334    # 0x00000536 -> 36 05 00 00
NONCE_FAST_CT = 611     # 0x00000263 -> 63 02 00 00
PREALLOC_SIZES = (0, 16, 32, 48, 64)
PLACEMENTS = ("aligned64", "0", "16", "32", "48")

PINNED_HEAP_ALLOC_FILES = {
    "blc/blc_ct_default.c": "a9e5beeabdbdac5eb55975c15e4bc28a6773b0b184b6b891e9a5f4b29197cdaf",
    "blc/blc_ot_default.c": "d0ffdbf9d06439bd51de2d194c9856bbcebec5f4904340cf37cd775e3b1cb602",
    "expand_mq.c": "2bbf65af477e2e2b147669b029563b0ce3dfbc28d08e025afbcdcf15ddad72bb",
    "ggm_tree/ggm_tree_large_bfs.c": "884130a8bcaf9ad6ac786991f85b9abb2292db546804ab33c74197b042a4163b",
    "ggm_tree/ggm_tree_small.c": "ad19ce18fe8da90b52116a53757911bab3a98c24a76c29c06ed21bfbb52effba",
    "keygen.c": "fa3de73f67dc9a693bd5272fcb708c24480e6e1d265bf0623914aa888e1469d9",
    "piop/piop_cache.h": "4445008e659c8e61f16ee8a3f2d8c72d3e48a0c71006c258cede667d5a1b1789",
    "piop/piop_default.c": "18d2e5c99cdc1bef2a47e4aa327a1c388d97d94bcb77ab0ae9879d5031e68018",
    "seed_expand_cache.h": "d77e23944312a333ff123dfdce6d9731d96ea70c11ec79563a79ffbfd49b424b",
    "sign.c": "c39565e40a87bbef179bb5b8eaef7bfed4f6c1526499bd1f550ab0451ff6b04c",
    "verify_stream_ct.c": "d3c42329ed712b0a7bf1fcf53db64d4aeaca556d65cee8880d97736a8f7f07fa",
    "verify_stream_ot.c": "79019c5ef16a0afba56e9043efa67194be887d57bbb3ad8cfcee50c6ceb00635",
}

EXPECTED_HEAP_ALLOC_SITES: dict[str, list[str]] = {
    "blc/blc_ct_default.c": [
        "L51: node_e = mqom_malloc((size_t)(MQOM3_PARAM_FULL_TREE_SIZE + 1) * MQOM3_PARAM_SEED_SIZE);",
        "L53: ls_com_e = mqom_malloc((size_t)MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_DIGEST_SIZE);",
        "L68: lseed = mqom_malloc((size_t)MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_SEED_SIZE);",
        "L193: lseed = mqom_malloc((size_t)MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_SEED_SIZE);",
        "L196: ls_com_batch = mqom_malloc((size_t)BLC_HASH7_BATCH_MAX * MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_DIGEST_SIZE);",
        "L199: ls_com_scalar = mqom_malloc((size_t)MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_DIGEST_SIZE);",
    ],
    "blc/blc_ot_default.c": [
        "L38: uint8_t (*lseed_all)[MQOM3_PARAM_SEED_SIZE] = mqom_malloc((size_t)(MQOM3_PARAM_TAU * MQOM3_PARAM_NB_EVALS) * MQOM3_PARAM_SEED_SIZE);",
        "L49: ls_com_e = mqom_malloc((size_t)MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_DIGEST_SIZE);",
        "L72: lseed_e = mqom_malloc((size_t)MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_SEED_SIZE);",
        "L219: uint8_t (*lseed_all)[MQOM3_PARAM_SEED_SIZE] = mqom_malloc((size_t)(MQOM3_PARAM_TAU * MQOM3_PARAM_NB_EVALS) * MQOM3_PARAM_SEED_SIZE);",
        "L222: lseed_e = mqom_malloc((size_t)MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_SEED_SIZE);",
        "L225: ls_com_batch = mqom_malloc((size_t)BLC_HASH7_BATCH_MAX * MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_DIGEST_SIZE);",
        "L228: ls_com_scalar = mqom_malloc((size_t)MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_DIGEST_SIZE);",
    ],
    "expand_mq.c": [
        "L139: stream = (uint8_t*)mqom_malloc(nb_eq * sizeof(uint8_t));",
    ],
    "ggm_tree/ggm_tree_large_bfs.c": [
        "L174: uint8_t (*buf_a)[MQOM3_PARAM_SEED_SIZE] = mqom_malloc(level_buf_size);",
        "L175: uint8_t (*buf_b)[MQOM3_PARAM_SEED_SIZE] = mqom_malloc(level_buf_size);",
        "L176: uint8_t (*deep)[MQOM3_PARAM_SEED_SIZE] = mqom_malloc(deep_buf_size);",
        "L389: uint8_t (*node)[MQOM3_PARAM_SEED_SIZE] = mqom_malloc(node_sz);",
        "L456: uint8_t *buf = mqom_malloc(total_sz);",
    ],
    "ggm_tree/ggm_tree_small.c": [
        "L131: node = mqom_malloc((size_t)(MQOM3_PARAM_FULL_TREE_SIZE + 1) * MQOM3_PARAM_SEED_SIZE);",
    ],
    "keygen.c": [
        "L32: _A_hat = (field_ext_elt*)mqom_malloc(MQOM3_PARAM_MQ_M / MQOM3_PARAM_MU * MQOM3_PARAM_MQ_N * FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N) * sizeof(field_ext_elt));",
        "L37: _b_hat = (field_ext_elt*)mqom_malloc(MQOM3_PARAM_MQ_M / MQOM3_PARAM_MU * FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N) * sizeof(field_ext_elt));",
    ],
    "piop/piop_cache.h": [
        "L52: cache = (piop_cache*)mqom_calloc(num_elt, sizeof(piop_cache));",
    ],
    "piop/piop_default.c": [
        "L90: _A_hat = (field_ext_elt*)mqom_malloc((MQOM3_PARAM_MQ_M / MQOM3_PARAM_MU) * MQOM3_PARAM_MQ_N * FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N) * sizeof(field_ext_elt));",
        "L95: _b_hat = (field_ext_elt*)mqom_malloc((MQOM3_PARAM_MQ_M / MQOM3_PARAM_MU) * FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N) * sizeof(field_ext_elt));",
        "L199: _A_hat = (field_ext_elt*)mqom_malloc((MQOM3_PARAM_MQ_M / MQOM3_PARAM_MU) * MQOM3_PARAM_MQ_N * FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N) * sizeof(field_ext_elt));",
        "L204: _b_hat = (field_ext_elt*)mqom_malloc((MQOM3_PARAM_MQ_M / MQOM3_PARAM_MU) * FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N) * sizeof(field_ext_elt));",
    ],
    "seed_expand_cache.h": [
        "L80: cache = (concat2(SeedExpand_cache, SEED_EXPAND_SUFFIX)*)mqom_calloc(CEIL(n_bytes, SEED_EXPAND_BLOCK_SIZE), sizeof(concat2(SeedExpand_cache, SEED_EXPAND_SUFFIX)));",
    ],
    "sign.c": [
        "L42: blc_key_t *key = mqom_malloc(sizeof(*key));",
    ],
    "verify_stream_ct.c": [
        "L129: ctx = mqom_malloc(sizeof(CT_stream_verify_ctx_t));",
    ],
    "verify_stream_ot.c": [
        "L148: ctx = mqom_malloc(sizeof(OT_stream_verify_ctx_t));",
        "L154: ctx->prefix_buf = mqom_malloc((size_t)STREAM_VERIFY_OT_PREFIX_SIZE);",
    ],
}

LAYOUT_PROBE_C = r"""
#include <stdio.h>
#include <stddef.h>
#include <stdalign.h>
#include "mqom3_parameters.h"
#include "verify_stream.h"
#include "blc.h"
#include "piop/piop_cache.h"
#include "seed_expand.h"

static size_t max2(size_t a, size_t b) { return a > b ? a : b; }

int main(void) {
    size_t sec_max = alignof(SeedExpand_cache);
    sec_max = max2(sec_max, alignof(SeedExpand_cache_pub));
    sec_max = max2(sec_max, alignof(SeedExpand_cache_x2));
    sec_max = max2(sec_max, alignof(SeedExpand_cache_pub_x2));
    sec_max = max2(sec_max, alignof(SeedExpand_cache_x4));
    sec_max = max2(sec_max, alignof(SeedExpand_cache_pub_x4));
    sec_max = max2(sec_max, alignof(SeedExpand_cache_x8));
    sec_max = max2(sec_max, alignof(SeedExpand_cache_pub_x8));
    sec_max = max2(sec_max, alignof(SeedExpand_cache_ecb));
    sec_max = max2(sec_max, alignof(SeedExpand_cache_pub_ecb));
    printf("{\"label\":\"%s\",\"align\":%zu,\"size\":%zu,\"hdr\":%u,\"tau\":%u,"
           "\"i_star_off\":%zu,\"blc_align\":%zu,\"piop_align\":%zu,"
           "\"fext_align\":%zu,\"seed_expand_cache_max_align\":%zu}\n",
           MQOM3_PARAM_LABEL,
           alignof(stream_verify_ctx_t),
           sizeof(stream_verify_ctx_t),
           (unsigned)STREAM_VERIFY_HEADER_SIZE,
           (unsigned)MQOM3_PARAM_TAU,
           offsetof(stream_verify_ctx_t, i_star),
           alignof(blc_key_t),
           alignof(piop_cache),
           alignof(field_ext_elt),
           sec_max);
    return 0;
}
"""

COMMON_DRIVER_HEAD = r"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdalign.h>
#include "mqom3_parameters.h"
#include "verify_stream.h"

int randombytes(unsigned char *x, unsigned long long n) {
    (void)x;
    (void)n;
    return -1;
}

static void build_public_header(uint8_t hdr[STREAM_VERIFY_HEADER_SIZE], uint32_t nonce) {
    memset(hdr, 0, STREAM_VERIFY_HEADER_SIZE);
    for (size_t i = 0; i < MQOM3_PARAM_DIGEST_SIZE; i++) {
        hdr[i] = (uint8_t)(0x40u + i);
    }
    size_t noff = MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE;
    hdr[noff + 0] = (uint8_t)(nonce & 0xffu);
    hdr[noff + 1] = (uint8_t)((nonce >> 8) & 0xffu);
    hdr[noff + 2] = (uint8_t)((nonce >> 16) & 0xffu);
    hdr[noff + 3] = (uint8_t)((nonce >> 24) & 0xffu);
}
"""

NATURAL_DRIVER_C = COMMON_DRIVER_HEAD + r"""
int main(int argc, char **argv) {
    size_t pre = (argc > 1) ? (size_t)strtoull(argv[1], NULL, 0) : 0;
    uint32_t nonce = (argc > 2) ? (uint32_t)strtoul(argv[2], NULL, 0) : 2337u;

    void *volatile dummy = (pre != 0) ? malloc(pre) : NULL;
    if (dummy != NULL) {
        memset(dummy, 0x5a, pre);
    }

    uint8_t pk[MQOM3_PK_SIZE];
    memset(pk, 0, sizeof(pk));
    uint8_t hdr[STREAM_VERIFY_HEADER_SIZE];
    build_public_header(hdr, nonce);

    stream_verify_ctx_t *ctx = StreamedVerify_Init(pk);
    if (ctx == NULL) {
        free(dummy);
        return 2;
    }
    printf("align=%zu\ni_star_off=%zu\nhdr_size=%u\ntau=%u\nmod64=%zu\n",
           alignof(stream_verify_ctx_t),
           offsetof(stream_verify_ctx_t, i_star),
           (unsigned)STREAM_VERIFY_HEADER_SIZE,
           (unsigned)MQOM3_PARAM_TAU,
           ((uintptr_t)ctx) % 64u);
    fflush(stdout);

    int ret = StreamedVerify_Update(ctx, hdr, sizeof(hdr));
    printf("ret=%d\n", ret);
    fflush(stdout);

    StreamedVerify_Clean(ctx);
    free(dummy);
    return 0;
}
"""

WRAP_DRIVER_C = COMMON_DRIVER_HEAD + r"""
extern void *__real_malloc(size_t);
extern void *__real_calloc(size_t, size_t);
extern void __real_free(void *);

static int force_res = -1;
static void *raw_ctx_base = NULL;
static void *exposed_ctx_ptr = NULL;

static void *alloc_for_ctx(size_t sz, int zero) {
    if (sz == sizeof(stream_verify_ctx_t) && exposed_ctx_ptr == NULL) {
        void *base = __real_malloc(sz + 128u);
        if (base == NULL) {
            return NULL;
        }
        uintptr_t aligned = ((uintptr_t)base + 63u) & ~(uintptr_t)63u;
        uintptr_t res = (force_res < 0) ? 0u : (uintptr_t)force_res;
        void *p = (void *)(aligned + res);
        if (zero) {
            memset(p, 0, sz);
        }
        raw_ctx_base = base;
        exposed_ctx_ptr = p;
        return p;
    }
    return zero ? __real_calloc(1u, sz) : __real_malloc(sz);
}

void *__wrap_malloc(size_t sz) {
    return alloc_for_ctx(sz, 0);
}

void *__wrap_calloc(size_t nm, size_t sz) {
    if (nm == 1u) {
        return alloc_for_ctx(sz, 1);
    }
    if (sz == 1u) {
        return alloc_for_ctx(nm, 1);
    }
    return __real_calloc(nm, sz);
}

void __wrap_free(void *p) {
    if (p != NULL && p == exposed_ctx_ptr) {
        __real_free(raw_ctx_base);
        raw_ctx_base = NULL;
        exposed_ctx_ptr = NULL;
        return;
    }
    __real_free(p);
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "aligned64";
    uint32_t nonce = (argc > 2) ? (uint32_t)strtoul(argv[2], NULL, 0) : 2337u;
    force_res = (strcmp(mode, "aligned64") == 0) ? -1 : atoi(mode);

    uint8_t pk[MQOM3_PK_SIZE];
    memset(pk, 0, sizeof(pk));
    uint8_t hdr[STREAM_VERIFY_HEADER_SIZE];
    build_public_header(hdr, nonce);

    stream_verify_ctx_t *ctx = StreamedVerify_Init(pk);
    if (ctx == NULL) {
        return 2;
    }
    printf("align=%zu\ni_star_off=%zu\nhdr_size=%u\ntau=%u\nmod64=%zu\n",
           alignof(stream_verify_ctx_t),
           offsetof(stream_verify_ctx_t, i_star),
           (unsigned)STREAM_VERIFY_HEADER_SIZE,
           (unsigned)MQOM3_PARAM_TAU,
           ((uintptr_t)ctx) % 64u);
    fflush(stdout);

    int ret = StreamedVerify_Update(ctx, hdr, sizeof(hdr));
    printf("ret=%d\n", ret);
    fflush(stdout);

    StreamedVerify_Clean(ctx);
    return 0;
}
"""


class Skip(Exception):
    pass


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_kv(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            try:
                out[k.strip()] = int(v.strip(), 0)
            except ValueError:
                pass
    return out


def sig_name(rc: int) -> str:
    if rc < 0:
        try:
            return signal.Signals(-rc).name
        except ValueError:
            return f"SIG{-rc}"
    return f"EXIT_{rc}"


def param_defs(set_name: str) -> list[str]:
    parts = set_name.split("_")
    sec = {"cat1": 128, "cat3": 192, "cat5": 256}[parts[1]]
    bf = {"gf2": 1, "gf16": 4}[parts[2]]
    to = {"fast": 0, "short": 1, "shorter": 2}[parts[3]]
    ot = {"ct": 0, "ot": 1}[parts[4]]
    return [
        f"-DMQOM3_PARAM_SECURITY={sec}",
        f"-DMQOM3_PARAM_BASE_FIELD={bf}",
        f"-DMQOM3_PARAM_TRADEOFF={to}",
        f"-DMQOM3_PARAM_OT_VARIANT={ot}",
    ]


def check_host_prerequisites(work: Path) -> tuple[str, str, str, str, str]:
    if not REF.is_dir() or not OPT.is_dir():
        raise Skip("official MQOM submission sources are absent")
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        raise Skip(f"requires x86-64 Linux host (found {platform.system()} {platform.machine()})")
    libc_name, libc_ver = platform.libc_ver()
    if libc_name != "glibc":
        raise Skip(f"requires Linux glibc host for natural malloc placement check (found {libc_name or 'unknown'})")
    libc_desc = f"{libc_name} {libc_ver}".strip()

    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        raise Skip("/proc/cpuinfo unavailable to verify AVX-512F/VL")
    flags: set[str] = set()
    for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("flags"):
            flags.update(line.split(":", 1)[1].split())
    if not {"avx512f", "avx512vl"}.issubset(flags):
        raise Skip("CPU lacks required AVX-512F and AVX-512VL flags")

    gcc = shutil.which("gcc")
    make = shutil.which("make")
    objdump = shutil.which("objdump")
    if not gcc or not make or not objdump:
        raise Skip("requires gcc, make, and objdump")

    ver_res = subprocess.run([gcc, "--version"], capture_output=True, text=True, timeout=15)
    gcc_ver = ver_res.stdout.splitlines()[0].strip() if ver_res.stdout else ""

    defs = subprocess.run(
        [gcc, "-march=native", "-dM", "-E", "-x", "c", "/dev/null"],
        capture_output=True, text=True, timeout=15,
    )
    if defs.returncode != 0 or "__AVX512F__" not in defs.stdout or "__AVX512VL__" not in defs.stdout:
        raise Skip("gcc -march=native does not enable __AVX512F__ and __AVX512VL__")
    if "__clang__" in defs.stdout:
        raise Skip("requires GNU gcc (not clang) to verify GCC auto-vectorized vmovdqa behavior")

    probe_c = work / "prereq_probe.c"
    probe_c.write_text(
        "#include <immintrin.h>\n"
        "#include <stdlib.h>\n"
        "extern void *__real_malloc(size_t);\n"
        "void *__wrap_malloc(size_t n) { return __real_malloc(n); }\n"
        "int main(void) {\n"
        "  __m512i z = _mm512_setzero_si512();\n"
        "  volatile int x = _mm_cvtsi128_si32(_mm512_castsi512_si128(z));\n"
        "  void *p = malloc(64);\n"
        "  free(p);\n"
        "  return p == NULL ? 1 : (int)x;\n"
        "}\n",
        encoding="utf-8",
    )
    probe_bin = work / "prereq_probe"
    comp = subprocess.run(
        [
            gcc, "-O2", "-march=native", "-fsanitize=alignment", "-fno-sanitize-recover=alignment",
            str(probe_c), "-Wl,--wrap=malloc", "-o", str(probe_bin),
        ],
        capture_output=True, text=True, timeout=30,
    )
    if comp.returncode != 0:
        raise Skip(f"gcc lacks --wrap or -fsanitize=alignment runtime: {comp.stderr.strip().splitlines()[-1:]}")
    run_p = subprocess.run([str(probe_bin)], capture_output=True, text=True, timeout=15)
    if run_p.returncode != 0:
        raise Skip(f"AVX-512/UBSan probe execution failed (rc={run_p.returncode})")

    return gcc, make, objdump, gcc_ver, libc_desc


def build_tree(work: Path, label: str, set_name: str, gcc: str, make: str,
               extra_make_args: list[str], jobs: int) -> tuple[Path, list[str]]:
    dst = work / label
    shutil.copytree(REF / set_name, dst)
    (dst / "tests" / "sign").mkdir(parents=True, exist_ok=True)
    (dst / "tests" / "sign" / "test_verify_stream.c").write_text(NATURAL_DRIVER_C, encoding="utf-8")
    res = subprocess.run(
        [make, f"-j{jobs}", f"CC={gcc}", "piop/piop_bitslice.o", "test_verify_stream", *extra_make_args],
        cwd=dst, capture_output=True, text=True, timeout=180,
    )
    if res.returncode != 0:
        raise RuntimeError(f"build {label} failed:\n{res.stdout[-800:]}\n{res.stderr[-1200:]}")
    objs_res = subprocess.run(
        [make, "--no-print-directory", f"CC={gcc}", "print_objects", *extra_make_args],
        cwd=dst, capture_output=True, text=True, timeout=30, check=True,
    )
    objs = objs_res.stdout.splitlines()[0].split()
    return dst, objs


def make_repaired_stream_src(src_dir: Path, variant_kind: str, out_src: Path) -> Path:
    """Write a temporary patched copy of verify_stream_{ot,ct}.c into out_src,
    replacing mqom_malloc(sizeof(*ctx)) with posix_memalign(&raw_ctx, align, sizeof(*ctx))."""
    if variant_kind == "ot":
        src = src_dir / "verify_stream_ot.c"
        struct_type = "OT_stream_verify_ctx_t"
    else:
        src = src_dir / "verify_stream_ct.c"
        struct_type = "CT_stream_verify_ctx_t"

    txt = src.read_text(encoding="utf-8")
    old = (
        f"\tctx = mqom_malloc(sizeof({struct_type}));\n"
        "\tif (ctx == NULL) {\n"
        "\t\treturn NULL;\n"
        "\t}"
    )
    new = (
        "\t{\n"
        "\t\tvoid *raw_ctx = NULL;\n"
        "\t\tsize_t align = _Alignof(*ctx) < sizeof(void *) ? sizeof(void *) : _Alignof(*ctx);\n"
        "\t\tif (posix_memalign(&raw_ctx, align, sizeof(*ctx)) != 0) {\n"
        "\t\t\treturn NULL;\n"
        "\t\t}\n"
        f"\t\tctx = ({struct_type} *)raw_ctx;\n"
        "\t}"
    )
    if txt.count(old) != 1:
        raise RuntimeError(f"unexpected allocator snippet in {src.name}")
    out_src.write_text("#define _POSIX_C_SOURCE 200112L\n" + txt.replace(old, new, 1), encoding="utf-8")
    return out_src


def compile_unit(
    work: Path,
    src_dir: Path,
    set_name: str,
    gcc: str,
    src_file: Path,
    out_obj_name: str,
    cc_flags: list[str],
    keccak_dir: str,
) -> Path:
    inc = [
        f"-I{src_dir}", f"-I{src_dir / 'parameters'}", f"-I{src_dir / 'sha3'}",
        f"-I{src_dir / 'sha3' / keccak_dir}", f"-I{src_dir / 'fields'}",
        f"-I{src_dir / 'rijndael'}", f"-I{src_dir / 'ggm_tree'}",
        f"-I{src_dir / 'blc'}", f"-I{src_dir / 'piop'}",
    ]
    out_obj = work / out_obj_name
    cmd = [
        gcc, "-g", "-O3", "-DNDEBUG", *cc_flags, *param_defs(set_name), *inc,
        "-c", str(src_file), "-o", str(out_obj),
    ]
    res = subprocess.run(cmd, cwd=work, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        raise RuntimeError(f"compile {src_file.name} -> {out_obj_name} failed:\n{res.stderr[-1000:]}")
    return out_obj


def link_custom_binary(
    dst: Path,
    objs: list[str],
    gcc: str,
    driver_obj: Path,
    out_name: str,
    cc_flags: list[str],
    wrap: bool = False,
    replace_obj: tuple[str, Path] | None = None,
) -> Path:
    """Link precompiled driver and optional UBSan/repaired stream object against
    the unmodified make-built object set and sha3/libhash.a."""
    link_objs = list(objs)
    if replace_obj is not None:
        orig_obj, custom_obj = replace_obj
        replaced = 0
        new_objs: list[str] = []
        for o in link_objs:
            if Path(o).name == orig_obj:
                new_objs.append(str(custom_obj))
                replaced += 1
            else:
                new_objs.append(o)
        if replaced != 1:
            raise RuntimeError(f"expected to replace 1 object named {orig_obj}, replaced {replaced}")
        link_objs = new_objs

    out_bin = dst / out_name
    wrap_ld = ["-Wl,--wrap=malloc", "-Wl,--wrap=calloc", "-Wl,--wrap=free"] if wrap else []
    cmd = [gcc, *cc_flags, str(driver_obj), *link_objs, "sha3/libhash.a", *wrap_ld, "-o", str(out_bin)]
    res = subprocess.run(cmd, cwd=dst, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        raise RuntimeError(f"link {out_name} in {dst.name} failed:\n{res.stderr[-1200:]}")
    return out_bin


def run_case(exe: Path, cli_args: list[str]) -> dict[str, object]:
    proc = subprocess.run([str(exe), *cli_args], capture_output=True, text=True, timeout=30)
    kv = parse_kv(proc.stdout)
    stderr_lines = [ln.strip() for ln in proc.stderr.splitlines() if ln.strip()]
    return {
        "returncode": proc.returncode,
        "termination": sig_name(proc.returncode),
        "kv": kv,
        "stderr_first": stderr_lines[0] if stderr_lines else "",
    }


def probe_all_18_layouts(work: Path, gcc: str) -> dict[str, dict]:
    probe_c = work / "layout_probe.c"
    probe_c.write_text(LAYOUT_PROBE_C, encoding="utf-8")
    sets = sorted(p.name for p in REF.glob("mqom3_cat*"))

    def one(set_name: str) -> tuple[str, dict]:
        d = REF / set_name
        exe = work / f"layout_{set_name}"
        inc = [
            f"-I{d}", f"-I{d / 'parameters'}", f"-I{d / 'sha3'}", f"-I{d / 'sha3' / 'avx512'}",
            f"-I{d / 'fields'}", f"-I{d / 'rijndael'}", f"-I{d / 'ggm_tree'}", f"-I{d / 'blc'}", f"-I{d / 'piop'}",
        ]
        cmd = [
            gcc, "-O2", "-march=native", *param_defs(set_name),
            "-DXKCP_has_KeccakP1600times8", *inc, str(probe_c), "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if res.returncode != 0:
            raise RuntimeError(f"layout probe {set_name} failed: {res.stderr[-600:]}")
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15, check=True)
        return set_name, json.loads(run.stdout)

    out: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 2)) as pool:
        for k, v in pool.map(one, sets):
            out[k] = v
    return out


def check_vmovdqa_disasm(objdump: str, obj: Path) -> list[str]:
    if not obj.is_file():
        raise RuntimeError(f"missing object file for objdump: {obj}")
    res = subprocess.run([objdump, "-d", str(obj)], capture_output=True, text=True, timeout=30)
    if res.returncode != 0:
        raise RuntimeError(f"objdump -d {obj.name} failed (rc={res.returncode}): {res.stderr.strip()}")
    return [
        ln.strip()
        for ln in res.stdout.splitlines()
        if "vmovdqa" in ln and "0x160(" in ln and "%ymm" in ln
    ]


def audit_mqom_heap_alloc_sites(c_dirs: list[Path]) -> tuple[bool, dict[str, list[str]], int]:
    """Scan all C/H sources across all 36 MQOM parameter directories for mqom_malloc / mqom_calloc sites
    and verify both exact 32 call-site expressions and SHA-256 digests of all 12 allocation-bearing files."""
    ref_hits: dict[str, list[str]] | None = None
    all_ok = True
    for tree in c_dirs:
        hits: dict[str, list[str]] = {}
        for p in sorted(tree.rglob("*")):
            if not p.is_file() or p.suffix not in {".c", ".h"}:
                continue
            rel = p.relative_to(tree).as_posix()
            if rel == "common.h":
                continue
            for lineno, raw in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                stripped = raw.strip()
                if stripped.startswith(("*", "//", "/*")):
                    continue
                if "mqom_malloc(" in raw or "mqom_calloc(" in raw:
                    hits.setdefault(rel, []).append(f"L{lineno}: {stripped}")
        if ref_hits is None:
            ref_hits = hits
        if hits != EXPECTED_HEAP_ALLOC_SITES:
            all_ok = False
        for rel, expected_sha in PINNED_HEAP_ALLOC_FILES.items():
            if not (tree / rel).is_file() or sha256_file(tree / rel) != expected_sha:
                all_ok = False
    site_count = sum(len(v) for v in (ref_hits or {}).values())
    return all_ok and site_count == 32, (ref_hits or {}), site_count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    t0 = time.monotonic()
    checks: dict[str, bool] = {}
    measurements: dict[str, object] = {}
    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "36-directory SHA-256 source and Makefile pin, complete mqom_malloc/mqom_calloc "
            "site audit, 18-parameter-set AVX-512 struct-layout verification (including all "
            "10 SeedExpand_cache* variants), mandatory objdump vmovdqa disassembly check, "
            "and clean-checkout builds of cat5_gf16_short_ot, cat5_gf16_fast_ot "
            "(-mprefer-vector-width=256), and cat5_gf16_fast_ct confirming _Alignof == 64 "
            "on AVX-512 OT/CT streaming verifier contexts allocated via mqom_malloc (malloc), "
            "natural unhooked 64-bit glibc SIGSEGV and controlled mod-64 residue crashes "
            "(16 and 48) on a 100-byte public header, UBSan traps at verify_stream_ot.c:154 "
            "and verify_stream_ct.c:135 for residues 16/32/48, clean AVX2 controls "
            "(_Alignof == 8), and clean Release and UBSan passes with a posix_memalign "
            "allocator fix."
        ),
        "checks": checks,
        "measurements": measurements,
        "source_sha256": {
            **{
                f"submission/submission_package_v3/Reference_Implementation/mqom3_cat5_gf16_short_ot/{rel}": digest
                for rel, digest in {**PINNED_SHARED, **PINNED_HEAP_ALLOC_FILES}.items()
            },
            "submission/submission_package_v3/{Reference,Optimized}_Implementation/*/Makefile[lines 2..EOF]": PINNED_MAKEFILE_BODY_SHA256,
        },
    }

    try:
        with tempfile.TemporaryDirectory(prefix="mqom12_") as td:
            work = Path(td)
            gcc, make, objdump, gcc_ver, libc_desc = check_host_prerequisites(work)
            measurements["compiler"] = gcc_ver
            measurements["libc"] = libc_desc
            measurements["machine"] = platform.machine()

            # 1. Source pinning & static scope checks across all 36 C directories.
            c_dirs = sorted(list(REF.glob("mqom3_cat*")) + list(OPT.glob("mqom3_cat*")))
            checks["thirty_six_c_parameter_directories"] = len(c_dirs) == 36
            for rel, expected in PINNED_SHARED.items():
                checks[f"pinned_{rel.replace('/', '_').replace('.', '_')}_across_36_dirs"] = all(
                    (d / rel).is_file() and sha256_file(d / rel) == expected for d in c_dirs
                )

            ref_short = REF / "mqom3_cat5_gf16_short_ot"
            mk_ok = True
            for d in c_dirs:
                raw_lines = (d / "Makefile").read_text(encoding="utf-8").splitlines(keepends=True)
                ml = [ln.rstrip("\r\n") for ln in raw_lines]
                expected_variant = d.name.removeprefix("mqom3_")
                body_sha = hashlib.sha256("".join(raw_lines[1:]).encode("utf-8")).hexdigest()
                if not (
                    ml[0] == f"MQOM3_VARIANT = {expected_variant}"
                    and body_sha == PINNED_MAKEFILE_BODY_SHA256
                    and "ifneq ($(NO_NATIVE_TUNE),1)" in ml[34]
                    and "CFLAGS ?=" in ml[50]
                    and "ifeq ($(KECCAK_PLATFORM),)" in ml[743]
                    and "KECCAK_PLATFORM=avx512" in ml[765]
                    and "CFLAGS += -DXKCP_has_KeccakP1600times8" in ml[797]
                ):
                    mk_ok = False
                    break
            checks["all_36_makefiles_pinned_and_autoselect_avx512_keccak"] = mk_ok
            heap_audit_ok, heap_audit_hits, heap_site_count = audit_mqom_heap_alloc_sites(c_dirs)
            measurements["audited_heap_alloc_files"] = sorted(heap_audit_hits.keys())
            measurements["audited_heap_alloc_site_count"] = heap_site_count
            checks["all_32_mqom_heap_alloc_sites_and_12_files_pinned_across_36_dirs"] = heap_audit_ok

            ot_c = (ref_short / "verify_stream_ot.c").read_text(encoding="utf-8").splitlines()
            ct_c = (ref_short / "verify_stream_ct.c").read_text(encoding="utf-8").splitlines()
            avx512_h = (ref_short / "sha3/avx512/KeccakP-1600-SnP.h").read_text(encoding="utf-8").splitlines()
            avx2_h = (ref_short / "sha3/avx2/KeccakP-1600-SnP.h").read_text(encoding="utf-8").splitlines()
            opt64_h = (ref_short / "sha3/opt64/KeccakP-1600-SnP.h").read_text(encoding="utf-8").splitlines()
            non_avx512_align_8 = all(
                "KeccakP1600_stateAlignment      8" in (ref_short / f"sha3/{plat}/KeccakP-1600-SnP.h").read_text(encoding="utf-8")
                for plat in ("avx2", "opt64", "aarch64", "armv7m", "arm32_neon", "plain32")
            )
            checks["source_alignment_chain_and_malloc_sites_verified"] = (
                "KeccakP1600_stateAlignment      64" in avx512_h[33]
                and "KeccakP1600_stateAlignment      8" in avx2_h[33]
                and "KeccakP1600_stateAlignment      8" in opt64_h[76]
                and non_avx512_align_8
                and "ctx = mqom_malloc(sizeof(OT_stream_verify_ctx_t));" in ot_c[147]
                and "memset(ctx, 0, sizeof(*ctx));" in ot_c[151]
                and "ctx->prefix_buf = mqom_malloc" in ot_c[153]
                and "ctx->hidden_leaf_idxs[e] =" in ot_c[48]
                and "ctx = mqom_malloc(sizeof(CT_stream_verify_ctx_t));" in ct_c[128]
                and "memset(ctx, 0, sizeof(*ctx));" in ct_c[132]
                and "memcpy(ctx->pk, pk, MQOM3_PK_SIZE);" in ct_c[134]
            )

            # 2 & 3. Run 18-set layout probes, all 4 unmodified base make builds,
            # and all UBSan/repaired/driver object compilations concurrently.
            ncpu = os.cpu_count() or 4
            per_job = max(2, min(5, ncpu // 5))
            avx512_cc = ["-march=native", "-DXKCP_has_KeccakP1600times8"]
            avx2_cc = ["-maes", "-mavx2"]
            ubsan_cc = ["-fsanitize=alignment", "-fno-sanitize-recover=alignment"]

            wrap_drv_c = work / "wrap_driver.c"
            wrap_drv_c.write_text(WRAP_DRIVER_C, encoding="utf-8")
            nat_drv_c = work / "nat_driver.c"
            nat_drv_c.write_text(NATURAL_DRIVER_C, encoding="utf-8")

            ref_fast_ot = REF / "mqom3_cat5_gf16_fast_ot"
            ref_fast_ct = REF / "mqom3_cat5_gf16_fast_ct"
            rep_ot_c = make_repaired_stream_src(ref_short, "ot", work / "verify_stream_ot_repaired.c")
            rep_ct_c = make_repaired_stream_src(ref_fast_ct, "ct", work / "verify_stream_ct_repaired.c")

            base_specs = [
                ("short_ot_nat", "mqom3_cat5_gf16_short_ot", []),
                ("fast_ot_w256", "mqom3_cat5_gf16_fast_ot", ["EXTRA_CFLAGS=-mprefer-vector-width=256"]),
                ("fast_ct_nat", "mqom3_cat5_gf16_fast_ct", []),
                ("short_ot_avx2", "mqom3_cat5_gf16_short_ot", ["FORCE_PLATFORM_AVX2=1"]),
            ]
            extra_unit_specs = {
                "drv_wrap_short_ot": (ref_short, "mqom3_cat5_gf16_short_ot", wrap_drv_c, "drv_wrap_short_ot.o", avx512_cc, "avx512"),
                "drv_wrap_fast_ot": (ref_fast_ot, "mqom3_cat5_gf16_fast_ot", wrap_drv_c, "drv_wrap_fast_ot.o", [*avx512_cc, "-mprefer-vector-width=256"], "avx512"),
                "drv_wrap_short_ot_ubsan": (ref_short, "mqom3_cat5_gf16_short_ot", wrap_drv_c, "drv_wrap_short_ot_ubsan.o", [*avx512_cc, *ubsan_cc], "avx512"),
                "drv_wrap_fast_ct_ubsan": (ref_fast_ct, "mqom3_cat5_gf16_fast_ct", wrap_drv_c, "drv_wrap_fast_ct_ubsan.o", [*avx512_cc, *ubsan_cc], "avx512"),
                "drv_wrap_avx2": (ref_short, "mqom3_cat5_gf16_short_ot", wrap_drv_c, "drv_wrap_avx2.o", avx2_cc, "avx2"),
                "drv_wrap_avx2_ubsan": (ref_short, "mqom3_cat5_gf16_short_ot", wrap_drv_c, "drv_wrap_avx2_ubsan.o", [*avx2_cc, *ubsan_cc], "avx2"),
                "drv_nat_short_ot": (ref_short, "mqom3_cat5_gf16_short_ot", nat_drv_c, "drv_nat_short_ot.o", avx512_cc, "avx512"),
                "drv_nat_short_ot_ubsan": (ref_short, "mqom3_cat5_gf16_short_ot", nat_drv_c, "drv_nat_short_ot_ubsan.o", [*avx512_cc, *ubsan_cc], "avx512"),
                "drv_nat_fast_ct": (ref_fast_ct, "mqom3_cat5_gf16_fast_ct", nat_drv_c, "drv_nat_fast_ct.o", avx512_cc, "avx512"),
                "drv_nat_fast_ct_ubsan": (ref_fast_ct, "mqom3_cat5_gf16_fast_ct", nat_drv_c, "drv_nat_fast_ct_ubsan.o", [*avx512_cc, *ubsan_cc], "avx512"),
                "stream_short_ot_ubsan": (ref_short, "mqom3_cat5_gf16_short_ot", ref_short / "verify_stream_ot.c", "stream_short_ot_ubsan.o", [*avx512_cc, *ubsan_cc], "avx512"),
                "stream_fast_ct_ubsan": (ref_fast_ct, "mqom3_cat5_gf16_fast_ct", ref_fast_ct / "verify_stream_ct.c", "stream_fast_ct_ubsan.o", [*avx512_cc, *ubsan_cc], "avx512"),
                "stream_avx2_ubsan": (ref_short, "mqom3_cat5_gf16_short_ot", ref_short / "verify_stream_ot.c", "stream_avx2_ubsan.o", [*avx2_cc, *ubsan_cc], "avx2"),
                "stream_short_ot_rep": (ref_short, "mqom3_cat5_gf16_short_ot", rep_ot_c, "stream_short_ot_rep.o", avx512_cc, "avx512"),
                "stream_short_ot_rep_ubsan": (ref_short, "mqom3_cat5_gf16_short_ot", rep_ot_c, "stream_short_ot_rep_ubsan.o", [*avx512_cc, *ubsan_cc], "avx512"),
                "stream_fast_ct_rep": (ref_fast_ct, "mqom3_cat5_gf16_fast_ct", rep_ct_c, "stream_fast_ct_rep.o", avx512_cc, "avx512"),
                "stream_fast_ct_rep_ubsan": (ref_fast_ct, "mqom3_cat5_gf16_fast_ct", rep_ct_c, "stream_fast_ct_rep_ubsan.o", [*avx512_cc, *ubsan_cc], "avx512"),
            }

            dirs: dict[str, Path] = {}
            objs_map: dict[str, list[str]] = {}
            extra_objs: dict[str, Path] = {}
            with ThreadPoolExecutor(max_workers=len(base_specs) + 4) as pool:
                layout_fut = pool.submit(probe_all_18_layouts, work, gcc)
                futs = {
                    lbl: pool.submit(build_tree, work, lbl, sname, gcc, make, extra, per_job)
                    for lbl, sname, extra in base_specs
                }
                ufuts = {
                    k: pool.submit(compile_unit, work, sdir, sname, gcc, sfile, oobj, ccf, kdir)
                    for k, (sdir, sname, sfile, oobj, ccf, kdir) in extra_unit_specs.items()
                }
                layouts = layout_fut.result()
                for lbl, fut in futs.items():
                    dirs[lbl], objs_map[lbl] = fut.result()
                for k, fut in ufuts.items():
                    extra_objs[k] = fut.result()

            measurements["avx512_layouts_18_sets"] = {
                k: {
                    "align": v["align"],
                    "hdr": v["hdr"],
                    "tau": v["tau"],
                    "i_star_off": hex(v["i_star_off"]),
                    "seed_expand_cache_max_align": v["seed_expand_cache_max_align"],
                }
                for k, v in layouts.items()
            }
            checks["all_18_avx512_sets_have_alignof_64_and_other_heap_structs_le_16"] = (
                len(layouts) == 18
                and all(v["align"] == 64 for v in layouts.values())
                and all(
                    v["blc_align"] <= 16
                    and v["piop_align"] <= 16
                    and v["fext_align"] <= 16
                    and v["seed_expand_cache_max_align"] <= 16
                    for v in layouts.values()
                )
            )
            checks["cat5_gf16_short_ot_and_fast_ot_have_istar_offset_0x160_and_100B_header"] = (
                layouts["mqom3_cat5_gf16_short_ot"]["i_star_off"] == 0x160
                and layouts["mqom3_cat5_gf16_short_ot"]["tau"] == 25
                and layouts["mqom3_cat5_gf16_short_ot"]["hdr"] == 100
                and layouts["mqom3_cat5_gf16_fast_ot"]["i_star_off"] == 0x160
                and layouts["mqom3_cat5_gf16_fast_ot"]["tau"] == 36
                and layouts["mqom3_cat5_gf16_fast_ot"]["hdr"] == 100
            )

            dis_short = check_vmovdqa_disasm(objdump, dirs["short_ot_nat"] / "verify_stream_ot.o")
            dis_fast_w256 = check_vmovdqa_disasm(objdump, dirs["fast_ot_w256"] / "verify_stream_ot.o")
            measurements["vmovdqa_0x160_ymm_disasm"] = {
                "cat5_gf16_short_ot_native": dis_short,
                "cat5_gf16_fast_ot_w256": dis_fast_w256,
            }
            checks["disassembly_emits_aligned_vmovdqa_ymm_at_0x160"] = (
                len(dis_short) >= 1 and len(dis_fast_w256) >= 1
            )

            # 4. Natural unhooked glibc malloc witness on unmodified cat5_gf16_short_ot.
            nat_results = {
                str(pre): run_case(dirs["short_ot_nat"] / "test_verify_stream", [str(pre), str(NONCE_SHORT_OT)])
                for pre in PREALLOC_SIZES
            }
            measurements["natural_glibc_short_ot"] = nat_results
            nat_observed_residues = {
                r["kv"].get("mod64") for r in nat_results.values()
                if r["kv"].get("mod64") in {0, 16, 32, 48}
            }
            nat_crashes_16 = [
                pre for pre, r in nat_results.items()
                if r["kv"].get("mod64") == 16 and r["returncode"] == -signal.SIGSEGV
            ]
            nat_crashes_48 = [
                pre for pre, r in nat_results.items()
                if r["kv"].get("mod64") == 48 and r["returncode"] == -signal.SIGSEGV
            ]
            nat_passes_0 = [
                pre for pre, r in nat_results.items()
                if r["kv"].get("mod64") == 0 and r["returncode"] == 0 and r["kv"].get("ret") == 0
            ]
            nat_passes_32 = [
                pre for pre, r in nat_results.items()
                if r["kv"].get("mod64") == 32 and r["returncode"] == 0 and r["kv"].get("ret") == 0
            ]
            nat_every_residue_matches_rule = all(
                (r["returncode"] == -signal.SIGSEGV if r["kv"].get("mod64") in {16, 48}
                 else (r["returncode"] == 0 and r["kv"].get("ret") == 0))
                for r in nat_results.values()
            )
            checks["natural_glibc_short_ot_all_4_residues_crash_16_48_pass_0_32"] = (
                nat_observed_residues == {0, 16, 32, 48}
                and len(nat_crashes_16) >= 1
                and len(nat_crashes_48) >= 1
                and len(nat_passes_0) >= 1
                and len(nat_passes_32) >= 1
                and nat_every_residue_matches_rule
                and all(
                    r["kv"].get("align") == 64
                    and r["kv"].get("i_star_off") == 0x160
                    and r["kv"].get("hdr_size") == 100
                    for r in nat_results.values()
                )
            )

            # 5. Link all wrap, UBSan, and repaired binaries concurrently against make-built objects.
            link_jobs = {
                "wrap_short_ot": (
                    dirs["short_ot_nat"], objs_map["short_ot_nat"], extra_objs["drv_wrap_short_ot"],
                    "bin_wrap_short_ot", [], True, None,
                ),
                "wrap_fast_ot": (
                    dirs["fast_ot_w256"], objs_map["fast_ot_w256"], extra_objs["drv_wrap_fast_ot"],
                    "bin_wrap_fast_ot", [], True, None,
                ),
                "ubsan_short_ot": (
                    dirs["short_ot_nat"], objs_map["short_ot_nat"], extra_objs["drv_wrap_short_ot_ubsan"],
                    "bin_ubsan_short_ot", ubsan_cc, True,
                    ("verify_stream_ot.o", extra_objs["stream_short_ot_ubsan"]),
                ),
                "ubsan_fast_ct": (
                    dirs["fast_ct_nat"], objs_map["fast_ct_nat"], extra_objs["drv_wrap_fast_ct_ubsan"],
                    "bin_ubsan_fast_ct", ubsan_cc, True,
                    ("verify_stream_ct.o", extra_objs["stream_fast_ct_ubsan"]),
                ),
                "wrap_avx2": (
                    dirs["short_ot_avx2"], objs_map["short_ot_avx2"], extra_objs["drv_wrap_avx2"],
                    "bin_wrap_avx2", [], True, None,
                ),
                "ubsan_avx2": (
                    dirs["short_ot_avx2"], objs_map["short_ot_avx2"], extra_objs["drv_wrap_avx2_ubsan"],
                    "bin_ubsan_avx2", ubsan_cc, True,
                    ("verify_stream_ot.o", extra_objs["stream_avx2_ubsan"]),
                ),
                "repaired_short_ot_rel": (
                    dirs["short_ot_nat"], objs_map["short_ot_nat"], extra_objs["drv_nat_short_ot"],
                    "bin_rep_short_ot_rel", [], False,
                    ("verify_stream_ot.o", extra_objs["stream_short_ot_rep"]),
                ),
                "repaired_short_ot_ubsan": (
                    dirs["short_ot_nat"], objs_map["short_ot_nat"], extra_objs["drv_nat_short_ot_ubsan"],
                    "bin_rep_short_ot_ubsan", ubsan_cc, False,
                    ("verify_stream_ot.o", extra_objs["stream_short_ot_rep_ubsan"]),
                ),
                "repaired_fast_ct_rel": (
                    dirs["fast_ct_nat"], objs_map["fast_ct_nat"], extra_objs["drv_nat_fast_ct"],
                    "bin_rep_fast_ct_rel", [], False,
                    ("verify_stream_ct.o", extra_objs["stream_fast_ct_rep"]),
                ),
                "repaired_fast_ct_ubsan": (
                    dirs["fast_ct_nat"], objs_map["fast_ct_nat"], extra_objs["drv_nat_fast_ct_ubsan"],
                    "bin_rep_fast_ct_ubsan", ubsan_cc, False,
                    ("verify_stream_ct.o", extra_objs["stream_fast_ct_rep_ubsan"]),
                ),
            }
            bins: dict[str, Path] = {}
            with ThreadPoolExecutor(max_workers=len(link_jobs)) as pool:
                lfuts = {
                    k: pool.submit(link_custom_binary, d, ob, gcc, dobj, oname, ccf, wr, repl)
                    for k, (d, ob, dobj, oname, ccf, wr, repl) in link_jobs.items()
                }
                for k, fut in lfuts.items():
                    bins[k] = fut.result()

            # 6. Controlled --wrap residue matrices & failing-nonce control.
            mat_short_ot = {m: run_case(bins["wrap_short_ot"], [m, str(NONCE_SHORT_OT)]) for m in PLACEMENTS}
            mat_fast_ot = {m: run_case(bins["wrap_fast_ot"], [m, str(NONCE_FAST_OT)]) for m in PLACEMENTS}
            fail_nonce_ctrl = {m: run_case(bins["wrap_short_ot"], [m, "0"]) for m in ("16", "48")}
            measurements["wrap_matrix_short_ot_native"] = mat_short_ot
            measurements["wrap_matrix_fast_ot_w256"] = mat_fast_ot
            measurements["failing_nonce_control_short_ot"] = fail_nonce_ctrl

            def matrix_matches_sigsegv_16_48(mat: dict[str, dict[str, object]]) -> bool:
                return (
                    mat["aligned64"]["returncode"] == 0 and mat["aligned64"]["kv"].get("ret") == 0
                    and mat["0"]["returncode"] == 0 and mat["0"]["kv"].get("ret") == 0
                    and mat["16"]["returncode"] == -signal.SIGSEGV and mat["16"]["kv"].get("mod64") == 16
                    and mat["32"]["returncode"] == 0 and mat["32"]["kv"].get("ret") == 0 and mat["32"]["kv"].get("mod64") == 32
                    and mat["48"]["returncode"] == -signal.SIGSEGV and mat["48"]["kv"].get("mod64") == 48
                )

            checks["wrap_matrix_short_ot_native_crashes_16_48_passes_0_32"] = matrix_matches_sigsegv_16_48(mat_short_ot)
            checks["wrap_matrix_fast_ot_w256_crashes_16_48_passes_0_32"] = matrix_matches_sigsegv_16_48(mat_fast_ot)
            checks["control_failing_nonce_0_returns_minus_1_cleanly_at_16_and_48"] = all(
                fail_nonce_ctrl[m]["returncode"] == 0
                and fail_nonce_ctrl[m]["kv"].get("ret") == -1
                and fail_nonce_ctrl[m]["kv"].get("mod64") == int(m)
                for m in ("16", "48")
            )

            # 7. UBSan alignment checks on AVX-512 OT and CT.
            ubsan_ot = {m: run_case(bins["ubsan_short_ot"], [m, str(NONCE_SHORT_OT)]) for m in PLACEMENTS}
            ubsan_ct = {m: run_case(bins["ubsan_fast_ct"], [m, str(NONCE_FAST_CT)]) for m in PLACEMENTS}
            measurements["ubsan_short_ot"] = ubsan_ot
            measurements["ubsan_fast_ct"] = ubsan_ct

            def ubsan_traps_16_32_48(mat: dict[str, dict[str, object]], site: str) -> bool:
                return (
                    mat["aligned64"]["returncode"] == 0 and mat["aligned64"]["kv"].get("ret") == 0 and not mat["aligned64"]["stderr_first"]
                    and mat["0"]["returncode"] == 0 and mat["0"]["kv"].get("ret") == 0 and not mat["0"]["stderr_first"]
                    and all(
                        mat[m]["returncode"] != 0
                        and site in str(mat[m]["stderr_first"])
                        and "requires 64 byte alignment" in str(mat[m]["stderr_first"])
                        for m in ("16", "32", "48")
                    )
                )

            checks["ubsan_avx512_short_ot_traps_16_32_48_at_line_154"] = ubsan_traps_16_32_48(
                ubsan_ot, "verify_stream_ot.c:154"
            )
            checks["ubsan_avx512_fast_ct_traps_16_32_48_at_line_135"] = ubsan_traps_16_32_48(
                ubsan_ct, "verify_stream_ct.c:135"
            )

            # 8. AVX2 control (Release and UBSan across all 5 placements).
            avx2_rel = {m: run_case(bins["wrap_avx2"], [m, str(NONCE_SHORT_OT)]) for m in PLACEMENTS}
            avx2_ubs = {m: run_case(bins["ubsan_avx2"], [m, str(NONCE_SHORT_OT)]) for m in PLACEMENTS}
            measurements["control_avx2_release"] = avx2_rel
            measurements["control_avx2_ubsan"] = avx2_ubs
            checks["control_avx2_align_8_passes_release_and_ubsan_all_5_placements"] = all(
                r["returncode"] == 0
                and r["kv"].get("align") == 8
                and r["kv"].get("ret") == 0
                and not r["stderr_first"]
                for mat in (avx2_rel, avx2_ubs)
                for r in mat.values()
            )

            # 9. Repaired posix_memalign allocator controls (Release and UBSan on OT and CT).
            repaired_results = {
                "short_ot_release": {
                    str(pre): run_case(bins["repaired_short_ot_rel"], [str(pre), str(NONCE_SHORT_OT)])
                    for pre in PREALLOC_SIZES
                },
                "short_ot_ubsan": {
                    str(pre): run_case(bins["repaired_short_ot_ubsan"], [str(pre), str(NONCE_SHORT_OT)])
                    for pre in PREALLOC_SIZES
                },
                "fast_ct_release": {
                    str(pre): run_case(bins["repaired_fast_ct_rel"], [str(pre), str(NONCE_FAST_CT)])
                    for pre in PREALLOC_SIZES
                },
                "fast_ct_ubsan": {
                    str(pre): run_case(bins["repaired_fast_ct_ubsan"], [str(pre), str(NONCE_FAST_CT)])
                    for pre in PREALLOC_SIZES
                },
            }
            measurements["control_repaired_posix_memalign"] = repaired_results
            checks["control_repaired_posix_memalign_passes_release_and_ubsan_ot_and_ct"] = all(
                r["returncode"] == 0
                and r["kv"].get("align") == 64
                and r["kv"].get("mod64") == 0
                and r["kv"].get("ret") == 0
                and not r["stderr_first"]
                for per_build in repaired_results.values()
                for r in per_build.values()
            )

            result["status"] = "PASS" if checks and all(checks.values()) else "FAIL"
    except Skip as reason:
        result["status"] = "SKIP"
        result["reason"] = str(reason)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as err:
        result["status"] = "FAIL"
        result["error"] = str(err)

    measurements["elapsed_seconds"] = round(time.monotonic() - t0, 2)
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    status = str(result["status"])
    if status == "SKIP":
        print(f"SKIP {CANDIDATE}: {result.get('reason', '')}")
        return 77
    print(f"{status} {CANDIDATE}")
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
