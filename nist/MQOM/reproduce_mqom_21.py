#!/usr/bin/env python3
"""Reproduce MQOM-21: One-Tree DFS path-budget guards in ggm_tree_large_dfs.c
omit ret = -1 and are algebraically unreachable across all valid challenges.

All-36 pins and the 9-set algebraic result are source/parameter evidence; direct
unit execution is only on mqom3_cat1_gf16_fast_ot. Python and other parameter-set
runtime behavior were not assessed.

Checks:
  1. Pins SHA-256 digests across all 36 C directories (18 Reference_Implementation
     + 18 Optimized_Implementation) for ggm_tree/ggm_tree_large_dfs.c,
     ggm_tree/ggm_tree_large_bfs.c, ggm_tree/ggm_tree_large_common_impl.c,
     ggm_tree/ggm_tree_large.h, ggm_tree/ggm_tree_large_incr.c,
     ggm_tree/ggm_tree_large_incr_batch.c, and all 18 mqom3_parameters_*.h
     headers.
  2. Verifies across all 9 One-Tree parameter sets that tau * (N - 1) lies in
     [4335, 90090] >> T_open in [110, 241] (ratio 35.6x to 744.6x), proving
     nb_path_nodes == min(T_open, tau * (N - 1)) == T_open holds identically on
     every valid challenge.
  3. Compiles a clean-checkout unit harness in tempfile.TemporaryDirectory()
     against unmodified mqom3_cat1_gf16_fast_ot (T_open = 119) linking DFS, BFS,
     incremental, and common One-Tree helpers, and PASS-gates:
       - 1,000 sampled valid challenges plus extremal valid patterns (i_star = 0,
         i_star = N - 1, alternating 0 / (N - 1)) all produce nb_path_nodes ==
         119 == T_open identically, with byte-exact leaf agreement across DFS,
         BFS, and incremental partial expansion;
       - Direct unit call with non-distinct hidden_leaf_idxs (1 duplicate leaf:
         {0, 1, ..., 15, 15}, nb_hidden_nodes = 40, initial size = 7 <= 119,
         attempting to reveal 121 > 119 frontier nodes):
           * GetNodeIndexesInPath, LargeGGMTree_ExpandPath_bfs,
             LargeGGMTree_PartiallyExpand_bfs, and incremental
             LargeGGMTree_GetNextLeafPartial all return -1 (fail-closed);
           * Unmodified LargeGGMTree_ExpandPath_dfs and
             LargeGGMTree_PartiallyExpand_dfs hit path_len >= T_OPEN (line 111)
             and path_idx >= T_OPEN (line 209) after SeedDerive / SeedDerive_pub
             set ret = 0, returning 0 (fail-open) and leaving trailing non-hidden
             lseed entries unwritten (0xA5 sentinel intact);
       - Repaired ggm_tree_large_dfs.c control (setting ret = -1 before goto err
         at lines 112 and 210) returns -1 on both DFS functions while preserving
         100% of valid-challenge expansions.

Exit status: 0 PASS, 1 FAIL, 77 SKIP.
"""

from __future__ import annotations

import os
import sys

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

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
C_REF = PKG / "Reference_Implementation"
C_OPT = PKG / "Optimized_Implementation"

CANDIDATE = "MQOM-21"

PINNED_36 = {
    "ggm_tree/ggm_tree_large_dfs.c": "187232c9ffe37c76e6c259e14ddcbaef3df9ae93f3eb1e777d2f101874f84c64",
    "ggm_tree/ggm_tree_large_bfs.c": "884130a8bcaf9ad6ac786991f85b9abb2292db546804ab33c74197b042a4163b",
    "ggm_tree/ggm_tree_large_common_impl.c": "2ed65635376cff2d178c27ab32132278458fb80d95e2c37110c5885c73c705d8",
    "ggm_tree/ggm_tree_large.h": "93ea7537575c2f8b89c7440bbf63d42fdfede9606393646d175d6951ed2587ea",
    "ggm_tree/ggm_tree_large_incr.c": "a6745fc906d02bcd37e26d8f58a4c7f4748deaaec1d0d30ff10a103238a4464c",
    "ggm_tree/ggm_tree_large_incr_batch.c": "07e12ce4432d71e7c314a27912635de58a8635f575dbda70bfbaf46741dfc74f",
}

PINNED_PARAM_HEADERS = {
    "mqom3_parameters_cat1_gf16_fast_ct.h": "dc7418364b44c290ae4d2d35df808616c5c8bbd7a403f0a682a1c606e7b6bdeb",
    "mqom3_parameters_cat1_gf16_fast_ot.h": "c7ee50b17401a0bd302e83a5b80e5f717a53ddae7d38c71e585ecd548328bc8a",
    "mqom3_parameters_cat1_gf16_short_ct.h": "9311cbc1986b2f087d037c3c77cfcd41d17be8776377cd0e93a7ebe783f9af8a",
    "mqom3_parameters_cat1_gf16_short_ot.h": "4d74325fb1052da91dbc73017dc9dd391d4b14d2d2d29bee92a1874148ba84db",
    "mqom3_parameters_cat1_gf2_shorter_ct.h": "3a39c856b16fbb6c64c311ad0eeb5999a0247e1fdcf0e4baeeeb7dee39806281",
    "mqom3_parameters_cat1_gf2_shorter_ot.h": "f9dd49402020203bb5fb54aa44a64410fdba56cb7f8540db81e5d8eaed7d8da1",
    "mqom3_parameters_cat3_gf16_fast_ct.h": "6fa3003147c155f43b35ba1b22bf6cb01ce33840560dc92a97a33706f4c81f9b",
    "mqom3_parameters_cat3_gf16_fast_ot.h": "458101730a518e8b1896a5d9bbbe8abc150f70b83bbd290df44696ca9f01a9c6",
    "mqom3_parameters_cat3_gf16_short_ct.h": "d54e91168ae5bcb903fa03948271701f4cfc0dff479d6bee4d5201d882a9f404",
    "mqom3_parameters_cat3_gf16_short_ot.h": "a0c658e52254c054dc1267a01f5f4cbdaab56316dd26ddc5acee0d4d4c14c87c",
    "mqom3_parameters_cat3_gf2_shorter_ct.h": "37c9e579dd875cbbe79e00a4a5f3fdf3dd3ab5d9f67fc8afcdf7a57ca7aae67a",
    "mqom3_parameters_cat3_gf2_shorter_ot.h": "f7c6549d014eaa01da58f29a231b5d8807adaea94b4c59535e9abb55c8364280",
    "mqom3_parameters_cat5_gf16_fast_ct.h": "b3ca0d0f9cc7923f7650ed49eaa20d9cfbb16323c97c424f7577fc5eddc3ec2b",
    "mqom3_parameters_cat5_gf16_fast_ot.h": "e4c35607ce6d54a68d6ada4e21f8ab2dfae3a6a886751bbd0b537331246d425d",
    "mqom3_parameters_cat5_gf16_short_ct.h": "6f04fff1a052f7cac2e873f7cab731eafa88271d5c34e70e657c1ef2f99f6aca",
    "mqom3_parameters_cat5_gf16_short_ot.h": "a5a486c3e7a7f9042dffc542e206ddbfaf902e0db2bd45868fee0cc57015eeca",
    "mqom3_parameters_cat5_gf2_shorter_ct.h": "0a129fcef1310037b80c62764a6ea46a41ad37624f241e09d33ebf03c876725a",
    "mqom3_parameters_cat5_gf2_shorter_ot.h": "7702beaee0be6a39448b3e9a6c5a82bb49aa2e5495c5cb497131bd142c629a47",
}

EXPECTED_OT_SETS = {
    "cat1_gf16_fast_ot": (17, 256, 4335, 119),
    "cat1_gf16_short_ot": (12, 2048, 24564, 120),
    "cat1_gf2_shorter_ot": (10, 8192, 81910, 110),
    "cat3_gf16_fast_ot": (26, 256, 6630, 186),
    "cat3_gf16_short_ot": (19, 2048, 38893, 175),
    "cat3_gf2_shorter_ot": (17, 4096, 69615, 170),
    "cat5_gf16_fast_ot": (36, 256, 9180, 235),
    "cat5_gf16_short_ot": (25, 2048, 51175, 238),
    "cat5_gf2_shorter_ot": (22, 4096, 90090, 241),
}

OT_UNIT_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "ggm_tree_large.h"
#include "ggm_tree_large_dfs.h"
#include "ggm_tree_large_incr.h"
#include "ggm_tree_large_common.h"

/* Explicit prototypes for BFS functions compiled in a separate -DLARGE_TREE_BFS unit. */
int LargeGGMTree_ExpandPath_bfs(
        const uint8_t salt[MQOM3_PARAM_SALT_SIZE],
        const uint8_t mseed[MQOM3_PARAM_SEED_SIZE],
        const uint32_t hidden_leaf_idxs[MQOM3_PARAM_TAU],
        uint8_t path[MQOM3_PARAM_LARGE_GGM_T_OPEN * MQOM3_PARAM_SEED_SIZE],
        uint8_t hidden_lseeds[MQOM3_PARAM_TAU][MQOM3_PARAM_SEED_SIZE]);
int LargeGGMTree_PartiallyExpand_bfs(
        const uint8_t salt[MQOM3_PARAM_SALT_SIZE],
        const uint8_t path[MQOM3_PARAM_LARGE_GGM_T_OPEN * MQOM3_PARAM_SEED_SIZE],
        const uint32_t hidden_leaf_idxs[MQOM3_PARAM_TAU],
        uint8_t lseed[MQOM3_PARAM_TAU * MQOM3_PARAM_NB_EVALS][MQOM3_PARAM_SEED_SIZE]);

static uint64_t prng_s = 0x243f6a8885a308d3ULL;
static uint32_t next_u32(void) {
    prng_s += 0x9e3779b97f4a7c15ULL;
    uint64_t z = prng_s;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return (uint32_t)((z ^ (z >> 31)) & 0xffffffffU);
}

static int run_incr_partial(const uint8_t salt[MQOM3_PARAM_SALT_SIZE],
                            const uint8_t path[MQOM3_PARAM_LARGE_GGM_T_OPEN * MQOM3_PARAM_SEED_SIZE],
                            const uint32_t hidden[MQOM3_PARAM_TAU],
                            uint8_t lseed_out[MQOM3_PARAM_TAU * MQOM3_PARAM_NB_EVALS][MQOM3_PARAM_SEED_SIZE]) {
    large_ggmtree_incr_partial_ctx_t ictx;
    if (LargeGGMTree_InitIncrementalPartialExpansion(&ictx, salt, path, hidden) != 0) {
        return -1;
    }
    for (uint32_t idx = 0; idx < MQOM3_PARAM_TAU * MQOM3_PARAM_NB_EVALS; idx++) {
        int r = LargeGGMTree_GetNextLeafPartial(&ictx, lseed_out[idx]);
        if (r != 0) {
            LargeGGMTree_CleanIncrementalPartialExpansion(&ictx);
            return -1;
        }
    }
    int r_end = LargeGGMTree_GetNextLeafPartial(&ictx, lseed_out[0]);
    LargeGGMTree_CleanIncrementalPartialExpansion(&ictx);
    return (r_end == 1) ? 0 : -1;
}

static int check_valid_challenge(const uint32_t hidden[MQOM3_PARAM_TAU],
                                 const uint8_t salt[MQOM3_PARAM_SALT_SIZE],
                                 const uint8_t mseed[MQOM3_PARAM_SEED_SIZE],
                                 int run_full) {
    uint32_t hn[MQOM3_PARAM_TAU * (MQOM3_PARAM_LARGE_GGM_H + 1)];
    uint32_t path_idxs[MQOM3_PARAM_LARGE_GGM_T_OPEN];
    uint32_t nb_hn = 0, nb_path = 0;

    if (!LargeGGMIsValidOpeningSet(hidden)) {
        return -10;
    }
    GetSensitiveNodeIndexes(hidden, hn, &nb_hn);
    if (GetNodeIndexesInPath(hn, nb_hn, path_idxs, &nb_path) != 0) {
        return -11;
    }
    if (nb_path != MQOM3_PARAM_LARGE_GGM_T_OPEN) {
        return -12;
    }
    if (run_full) {
        uint8_t path_dfs[MQOM3_PARAM_LARGE_GGM_T_OPEN * MQOM3_PARAM_SEED_SIZE];
        uint8_t path_bfs[MQOM3_PARAM_LARGE_GGM_T_OPEN * MQOM3_PARAM_SEED_SIZE];
        uint8_t h_dfs[MQOM3_PARAM_TAU][MQOM3_PARAM_SEED_SIZE];
        uint8_t h_bfs[MQOM3_PARAM_TAU][MQOM3_PARAM_SEED_SIZE];
        static uint8_t l_dfs[MQOM3_PARAM_TAU * MQOM3_PARAM_NB_EVALS][MQOM3_PARAM_SEED_SIZE];
        static uint8_t l_bfs[MQOM3_PARAM_TAU * MQOM3_PARAM_NB_EVALS][MQOM3_PARAM_SEED_SIZE];
        static uint8_t l_inc[MQOM3_PARAM_TAU * MQOM3_PARAM_NB_EVALS][MQOM3_PARAM_SEED_SIZE];

        if (LargeGGMTree_ExpandPath_dfs(salt, mseed, hidden, path_dfs, h_dfs) != 0) return -13;
        if (LargeGGMTree_ExpandPath_bfs(salt, mseed, hidden, path_bfs, h_bfs) != 0) return -14;
        if (memcmp(path_dfs, path_bfs, sizeof(path_dfs)) != 0) return -15;
        if (memcmp(h_dfs, h_bfs, sizeof(h_dfs)) != 0) return -16;

        if (LargeGGMTree_PartiallyExpand_dfs(salt, path_dfs, hidden, l_dfs) != 0) return -17;
        if (LargeGGMTree_PartiallyExpand_bfs(salt, path_dfs, hidden, l_bfs) != 0) return -18;
        if (run_incr_partial(salt, path_dfs, hidden, l_inc) != 0) return -19;
        if (memcmp(l_dfs, l_bfs, sizeof(l_dfs)) != 0) return -20;
        if (memcmp(l_dfs, l_inc, sizeof(l_dfs)) != 0) return -21;
    }
    return 0;
}

int main(void) {
    uint8_t salt[MQOM3_PARAM_SALT_SIZE] = {1, 2, 3, 4};
    uint8_t mseed[MQOM3_PARAM_SEED_SIZE] = {5, 6, 7, 8};

    /* 1. Adversarial extremal valid patterns: i_star = 0, i_star = N - 1, alternating. */
    uint32_t h[MQOM3_PARAM_TAU];
    for (uint32_t e = 0; e < MQOM3_PARAM_TAU; e++) h[e] = e;
    if (check_valid_challenge(h, salt, mseed, 1) != 0) return 20;

    for (uint32_t e = 0; e < MQOM3_PARAM_TAU; e++) {
        h[e] = MQOM3_PARAM_TAU * (MQOM3_PARAM_NB_EVALS - 1) + e;
    }
    if (check_valid_challenge(h, salt, mseed, 1) != 0) return 21;

    for (uint32_t e = 0; e < MQOM3_PARAM_TAU; e++) {
        uint32_t idx = (e & 1u) ? (MQOM3_PARAM_NB_EVALS - 1) : 0u;
        h[e] = MQOM3_PARAM_TAU * idx + e;
    }
    if (check_valid_challenge(h, salt, mseed, 1) != 0) return 22;

    /* 2. Sample 1,000 valid random challenges and confirm nb_path_nodes == T_OPEN == 119. */
    int valid_tested = 0;
    while (valid_tested < 1000) {
        for (uint32_t e = 0; e < MQOM3_PARAM_TAU; e++) {
            uint32_t i_star_e = next_u32() % MQOM3_PARAM_NB_EVALS;
            h[e] = MQOM3_PARAM_TAU * i_star_e + e;
        }
        if (!LargeGGMIsValidOpeningSet(h)) {
            continue;
        }
        if (check_valid_challenge(h, salt, mseed, (valid_tested < 16) ? 1 : 0) != 0) {
            return 23;
        }
        valid_tested++;
    }

    /* 3. Direct unit call with non-distinct hidden_leaf_idxs (1 duplicate leaf: 0..15, 15):
     *    nb_hidden_nodes = 40 -> init_size = 40 - 34 + 1 = 7 <= 119, attempting to reveal
     *    121 > 119 frontier nodes. */
    uint32_t dup_h[MQOM3_PARAM_TAU];
    for (uint32_t e = 0; e < MQOM3_PARAM_TAU - 1; e++) dup_h[e] = e;
    dup_h[MQOM3_PARAM_TAU - 1] = MQOM3_PARAM_TAU - 2;

    uint32_t hn[MQOM3_PARAM_TAU * (MQOM3_PARAM_LARGE_GGM_H + 1)];
    uint32_t path_idxs[MQOM3_PARAM_LARGE_GGM_T_OPEN];
    uint32_t nb_hn = 0, nb_path = 0;
    GetSensitiveNodeIndexes(dup_h, hn, &nb_hn);
    int rc_idx = GetNodeIndexesInPath(hn, nb_hn, path_idxs, &nb_path);

    uint8_t path[MQOM3_PARAM_LARGE_GGM_T_OPEN * MQOM3_PARAM_SEED_SIZE] = {0};
    uint8_t hseeds[MQOM3_PARAM_TAU][MQOM3_PARAM_SEED_SIZE] = {{0}};
    static uint8_t lseed[MQOM3_PARAM_TAU * MQOM3_PARAM_NB_EVALS][MQOM3_PARAM_SEED_SIZE];
    static uint8_t lseed_inc[MQOM3_PARAM_TAU * MQOM3_PARAM_NB_EVALS][MQOM3_PARAM_SEED_SIZE];
    memset(lseed, 0xA5, sizeof(lseed));

    int rc_bfs_exp = LargeGGMTree_ExpandPath_bfs(salt, mseed, dup_h, path, hseeds);
    int rc_bfs_part = LargeGGMTree_PartiallyExpand_bfs(salt, path, dup_h, lseed);
    int rc_inc_part = run_incr_partial(salt, path, dup_h, lseed_inc);

    memset(lseed, 0xA5, sizeof(lseed));
    int rc_dfs_exp = LargeGGMTree_ExpandPath_dfs(salt, mseed, dup_h, path, hseeds);
    int rc_dfs_part = LargeGGMTree_PartiallyExpand_dfs(salt, path, dup_h, lseed);

    int unwritten_tail = 1;
    const uint32_t last_leaf = MQOM3_PARAM_TAU * MQOM3_PARAM_NB_EVALS - 1;
    for (int b = 0; b < MQOM3_PARAM_SEED_SIZE; b++) {
        if (lseed[last_leaf][b] != 0xA5) {
            unwritten_tail = 0;
        }
    }

    printf("{\"valid_tested\": %d, \"t_open\": %d, \"nb_hn_dup\": %u, "
           "\"rc_idx\": %d, \"rc_bfs_exp\": %d, \"rc_bfs_part\": %d, \"rc_inc_part\": %d, "
           "\"rc_dfs_exp\": %d, \"rc_dfs_part\": %d, \"unwritten_tail\": %d}\n",
           valid_tested, MQOM3_PARAM_LARGE_GGM_T_OPEN, nb_hn,
           rc_idx, rc_bfs_exp, rc_bfs_part, rc_inc_part,
           rc_dfs_exp, rc_dfs_part, unwritten_tail);
    return 0;
}
"""


def skip(msg: str) -> None:
    print(f"SKIP [{CANDIDATE}]: {msg}")
    sys.exit(77)


def fail(msg: str) -> None:
    print(f"FAIL [{CANDIDATE}]: {msg}")
    sys.exit(1)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_pinned_sources_and_bounds() -> None:
    if not C_REF.is_dir() or not C_OPT.is_dir():
        skip("missing Reference_Implementation or Optimized_Implementation tree")

    ref_dirs = sorted(p.name for p in C_REF.iterdir() if p.is_dir())
    opt_dirs = sorted(p.name for p in C_OPT.iterdir() if p.is_dir())
    if len(ref_dirs) != 18 or ref_dirs != opt_dirs:
        fail("expected 18 matching Reference/Optimized directories")

    found_ot: dict[str, tuple[int, int, int, int]] = {}
    for base in (C_REF, C_OPT):
        for d in ref_dirs:
            for rel, expected in PINNED_36.items():
                actual = sha256_bytes((base / d / rel).read_bytes())
                if actual != expected:
                    fail(f"{base.name}/{d}/{rel}: SHA-256 {actual} != {expected}")

            variant = d.removeprefix("mqom3_")
            hdr_name = f"mqom3_parameters_{variant}.h"
            hdr_path = base / d / hdr_name
            actual_hdr = sha256_bytes(hdr_path.read_bytes())
            if actual_hdr != PINNED_PARAM_HEADERS[hdr_name]:
                fail(f"{base.name}/{d}/{hdr_name}: SHA-256 mismatch")

            if base == C_REF and variant.endswith("_ot"):
                txt = hdr_path.read_text()
                tau = int(re.search(r"#define MQOM3_PARAM_TAU (\d+)", txt).group(1))
                n_evals = 1 << int(re.search(r"#define MQOM3_PARAM_NB_EVALS_LOG (\d+)", txt).group(1))
                topen = int(re.search(r"#define MQOM3_PARAM_LARGE_GGM_T_OPEN (\d+)", txt).group(1))
                found_ot[variant] = (tau, n_evals, tau * (n_evals - 1), topen)

    if found_ot != EXPECTED_OT_SETS:
        fail(f"OT parameter set table mismatch: {found_ot}")

    non_hidden = [v[2] for v in found_ot.values()]
    topens = [v[3] for v in found_ot.values()]
    if min(non_hidden) != 4335 or max(non_hidden) != 90090:
        fail(f"unexpected tau*(N-1) range: [{min(non_hidden)}, {max(non_hidden)}]")
    if min(topens) != 110 or max(topens) != 241:
        fail(f"unexpected T_open range: [{min(topens)}, {max(topens)}]")

    # Verify exact line anchors in ggm_tree_large_dfs.c
    dfs_lines = (C_REF / "mqom3_cat1_gf16_fast_ot/ggm_tree/ggm_tree_large_dfs.c").read_text().splitlines()
    if "if (path_len >= MQOM3_PARAM_LARGE_GGM_T_OPEN)" not in dfs_lines[110] or "goto err;" not in dfs_lines[111]:
        fail(f"ggm_tree_large_dfs.c:111-113 anchor mismatch: {dfs_lines[110:113]}")
    if "if(path_idx >= MQOM3_PARAM_LARGE_GGM_T_OPEN)" not in dfs_lines[208] or "goto err;" not in dfs_lines[209]:
        fail(f"ggm_tree_large_dfs.c:209-211 anchor mismatch: {dfs_lines[208:211]}")


def compile_and_run_unit(src_ot: Path, work_dir: Path, repaired: bool) -> dict[str, int]:
    shutil.copytree(src_ot, work_dir)
    if repaired:
        dfs_p = work_dir / "ggm_tree/ggm_tree_large_dfs.c"
        dfs_txt = dfs_p.read_text()
        old1 = "if (path_len >= MQOM3_PARAM_LARGE_GGM_T_OPEN) {\n\t\t\t\t\tgoto err;\n\t\t\t\t}"
        new1 = "if (path_len >= MQOM3_PARAM_LARGE_GGM_T_OPEN) {\n\t\t\t\t\tret = -1;\n\t\t\t\t\tgoto err;\n\t\t\t\t}"
        old2 = "if(path_idx >= MQOM3_PARAM_LARGE_GGM_T_OPEN) {\n\t\t\t\t\tgoto err;\n\t\t\t\t}"
        new2 = "if(path_idx >= MQOM3_PARAM_LARGE_GGM_T_OPEN) {\n\t\t\t\t\tret = -1;\n\t\t\t\t\tgoto err;\n\t\t\t\t}"
        if old1 not in dfs_txt or old2 not in dfs_txt:
            fail("ggm_tree_large_dfs.c guard anchors not found")
        dfs_p.write_text(dfs_txt.replace(old1, new1, 1).replace(old2, new2, 1))

    (work_dir / "ot_unit_21.c").write_text(OT_UNIT_C)
    common_flags = [
        "-O2",
        "-DFIELDS_REF",
        "-DRIJNDAEL_BITSLICE",
        "-DMQOM3_PARAM_SECURITY=128",
        "-DMQOM3_PARAM_BASE_FIELD=4",
        "-DMQOM3_PARAM_TRADEOFF=0",
        "-DMQOM3_PARAM_OT_VARIANT=1",
        "-I.",
        "-Iggm_tree",
        "-Irijndael",
        "-Isha3",
        "-Isha3/opt64",
        "-Ifields",
        "-Ifields_bitsliced",
        "-Iblc",
        "-Ipiop",
    ]
    c_bfs = subprocess.run(
        ["gcc", *common_flags, "-DLARGE_TREE_BFS", "-c", "ggm_tree/ggm_tree_large_bfs.c", "-o", "bfs.o"],
        cwd=work_dir,
        capture_output=True,
        text=True,
    )
    if c_bfs.returncode != 0:
        fail(f"bfs.o compile failed:\n{c_bfs.stderr}")

    c_all = subprocess.run(
        [
            "gcc",
            *common_flags,
            "ot_unit_21.c",
            "bfs.o",
            "ggm_tree/ggm_tree_large_dfs.c",
            "ggm_tree/ggm_tree_large_incr.c",
            "ggm_tree/ggm_tree_large_common_impl.c",
            "rijndael/rijndael_ct64.c",
            "rijndael/rijndael_table.c",
            "-o",
            "ot_unit_21",
        ],
        cwd=work_dir,
        capture_output=True,
        text=True,
    )
    if c_all.returncode != 0:
        fail(f"ot_unit_21 compile failed:\n{c_all.stderr}")

    rres = subprocess.run(["./ot_unit_21"], cwd=work_dir, capture_output=True, text=True)
    if rres.returncode != 0:
        fail(f"ot_unit_21 execution failed (rc={rres.returncode}): {rres.stdout} {rres.stderr}")
    return json.loads(rres.stdout.strip())


def main() -> None:
    t0 = time.monotonic()
    verify_pinned_sources_and_bounds()
    if shutil.which("gcc") is None:
        skip("missing required compiler: gcc")
    print(f"[1/3] 36-directory SHA-256 One-Tree source + 18-header pin and 9-set tau*(N-1) >> T_open proof check: PASS ({time.monotonic() - t0:.2f}s)")

    with tempfile.TemporaryDirectory(prefix="mqom21_") as tmp:
        tmp_p = Path(tmp)
        src_ot = C_REF / "mqom3_cat1_gf16_fast_ot"

        unmod = compile_and_run_unit(src_ot, tmp_p / "unmod", repaired=False)
        expected_unmod = {
            "valid_tested": 1000,
            "t_open": 119,
            "nb_hn_dup": 40,
            "rc_idx": -1,
            "rc_bfs_exp": -1,
            "rc_bfs_part": -1,
            "rc_inc_part": -1,
            "rc_dfs_exp": 0,
            "rc_dfs_part": 0,
            "unwritten_tail": 1,
        }
        if unmod != expected_unmod:
            fail(f"unmodified unit witness mismatch: got {unmod}, expected {expected_unmod}")
        print("[2/3] 1,000 valid challenges + extremal sets (nb_path_nodes==119, DFS==BFS==incr) and unmodified DFS fail-open (rc=0 vs BFS/incr -1): PASS")

        rep = compile_and_run_unit(src_ot, tmp_p / "rep", repaired=True)
        expected_rep = dict(expected_unmod, rc_dfs_exp=-1, rc_dfs_part=-1)
        if rep != expected_rep:
            fail(f"repaired unit control mismatch: got {rep}, expected {expected_rep}")
        print("[3/3] Repaired ggm_tree_large_dfs.c (ret = -1 before goto err) returns -1 on duplicate-index inputs: PASS")

    print(f"PASS [{CANDIDATE}] all checks passed in {time.monotonic() - t0:.2f}s")


if __name__ == "__main__":
    main()
