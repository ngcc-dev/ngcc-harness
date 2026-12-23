#!/usr/bin/env python3
"""MQOM-16: Default One-Tree signing fails open on leaf-seed allocation failure
and emits uninitialized heap and stack bytes.

Checks:
  1. Pins SHA-256 digests of blc/blc_ot_default.c, blc/blc_ot_default.h,
     common.h, sign.c, and crypto_sign.c across all 36 C directories
     (18 Reference_Implementation + 18 Optimized_Implementation; active in the
     18 One-Tree directories), and verifies exact bug-site lines plus the full
     18-site ERR_NULL census.
  2. Compiles unmodified Reference_Implementation OT sets in a temporary
     directory with GCC + -Wl,--wrap=malloc (failing only the first lseed_e
     allocation of size NB_EVALS * SEED_SIZE after poisoning heap chunks with
     "MQOMHEAP" and stack memory with 0x5C) and PASS-gates:
       - mqom3_cat1_gf16_fast_ot (default): crypto_sign_signature == 0,
         crypto_sign == 0, verify == -1, exact 1,360 / 3,316 B
         (out_ls_com 544 heap + delta_x 544 heap + alpha1 272 stack) leaked verbatim;
       - mqom3_cat1_gf16_fast_ot (-DBLC_DEFAULT_NO_KEEP_TREES): returns 0,
         verify == -1, exact 272 / 3,316 B (alpha1 stack) leaked verbatim
         (delta_x zeroed, out_ls_com freshly recomputed);
       - mqom3_cat1_gf2_shorter_ot (default): returns 0, verify == -1,
         exact 680 / 2,492 B (320 + 200 heap, 160 stack) leaked verbatim;
       - mqom3_cat3_gf16_short_ot (default): returns 0, verify == -1,
         exact 2,280 / 6,556 B (912 + 912 heap, 456 stack) leaked verbatim;
       - mqom3_cat5_gf16_fast_ot (default): returns 0, verify == -1,
         exact 5,760 / 13,380 B (2,304 + 2,304 heap, 1,152 stack) leaked verbatim;
       - Healthy control (no OOM, same heap/stack poison): sign == 0, verify == 0;
       - Repaired 1-line control (if (lseed_e == NULL) { ret = -1; goto err; }):
         returns -1 on both detached and attached APIs, sets siglen/smlen == 0,
         zeroes sig, and leaks 0 bytes (default and -DBLC_DEFAULT_NO_KEEP_TREES).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing GCC or --wrap linker support).
"""

from __future__ import annotations

import os
import sys

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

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
C_REF = PKG / "Reference_Implementation"
C_OPT = PKG / "Optimized_Implementation"

CANDIDATE = "MQOM-16"

PINNED_36 = {
    "blc/blc_ot_default.c": "d0ffdbf9d06439bd51de2d194c9856bbcebec5f4904340cf37cd775e3b1cb602",
    "blc/blc_ot_default.h": "93184f54c41664c2ad8b16819610d3a7481ebf94a123d4ce8de3f0068e4d03c3",
    "common.h": "2d636bfe2a652a5a456b21ad6785b9bbc2cb9cbe2421223c635b818423d77414",
    "sign.c": "c39565e40a87bbef179bb5b8eaef7bfed4f6c1526499bd1f550ab0451ff6b04c",
    "crypto_sign.c": "4ad08581020743fbcfc9ef3b26c969585160991e2b7da584a15c5c56c03dbd62",
}

OT_C_SOURCES = (
    "xof.c", "prg.c", "seed_expand.c", "expand_mq.c", "keygen.c",
    "sign.c", "crypto_sign.c",
    "rijndael/rijndael_ref.c", "rijndael/rijndael_table.c",
    "rijndael/rijndael_ct64.c",
    "ggm_tree/ggm_tree_large_common_impl.c", "ggm_tree/ggm_tree_large_dfs.c",
    "ggm_tree/ggm_tree_large_incr.c", "ggm_tree/ggm_tree_large_incr_batch.c",
    "blc/blc_ot_default.c",
    "piop/piop_default.c",
    "sha3/KeccakHash.c", "sha3/KeccakSponge.c", "sha3/KeccakSpongetimes4.c",
    "sha3/KeccakHashtimes4.c", "sha3/opt64/KeccakP-1600-opt64.c",
    "sha3/opt64/KeccakP-1600-times4-on1.c",
)

# (label, set_name, sec, base_field, tradeoff, extra_defs, exp_sig, exp_lscom, exp_dx, exp_alpha1, nokeep, repaired)
TEST_CASES = (
    ("cat1_gf16_fast_ot_default",   "mqom3_cat1_gf16_fast_ot",   128, 4, 0, (),                               544,  544,  272, 3316, False, False),
    ("cat1_gf16_fast_ot_nokeep",    "mqom3_cat1_gf16_fast_ot",   128, 4, 0, ("-DBLC_DEFAULT_NO_KEEP_TREES",),   0,    0,  272, 3316, True,  False),
    ("cat1_gf2_shorter_ot_default", "mqom3_cat1_gf2_shorter_ot", 128, 1, 2, (),                               320,  200,  160, 2492, False, False),
    ("cat3_gf16_short_ot_default",  "mqom3_cat3_gf16_short_ot",  192, 4, 1, (),                               912,  912,  456, 6556, False, False),
    ("cat5_gf16_fast_ot_default",   "mqom3_cat5_gf16_fast_ot",   256, 4, 0, (),                              2304, 2304, 1152,13380, False, False),
    ("cat1_gf16_fast_ot_repaired",  "mqom3_cat1_gf16_fast_ot",   128, 4, 0, (),                                 0,    0,    0, 3316, False, True),
    ("cat1_gf16_fast_ot_nokeep_rep","mqom3_cat1_gf16_fast_ot",   128, 4, 0, ("-DBLC_DEFAULT_NO_KEEP_TREES",),   0,    0,    0, 3316, True,  True),
)

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "common.h"
#include "fields.h"
#include "blc/blc_ot_default.h"

/* Deterministic register-only randombytes (zero heap allocs, minimal stack). */
static uint64_t g_rng_state = 0x123456789abcdef0ULL;

__attribute__((noinline))
int randombytes(unsigned char *x, unsigned long long xlen) {
    uint64_t s = g_rng_state;
    unsigned long long i;
    for (i = 0; i < xlen; i++) {
        s += 0x9e3779b97f4a7c15ULL;
        uint64_t z = s;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        z = z ^ (z >> 31);
        x[i] = (unsigned char)(z & 0xffU);
    }
    g_rng_state = s;
    return 0;
}

/* Linker --wrap=malloc instrumentation */
extern void *__real_malloc(size_t size);

static const uint8_t HEAP_PAT[8]  = { 'M','Q','O','M','H','E','A','P' };
static const uint8_t STACK_PAT[8] = { 0x5CU,0x5CU,0x5CU,0x5CU,0x5CU,0x5CU,0x5CU,0x5CU };
#define STACK_POISON 0x5CU
#define SIG_PREFILL  0xEEU
#define TARGET_LSEED_E_SIZE ((size_t)MQOM3_PARAM_NB_EVALS * (size_t)MQOM3_PARAM_SEED_SIZE)

static int g_poison_heap = 0;
static int g_fail_armed = 0;
static int g_failed_count = 0;
static size_t g_last_failed_size = 0;

void *__wrap_malloc(size_t size) {
    if (g_fail_armed && g_failed_count == 0 && size == TARGET_LSEED_E_SIZE) {
        g_failed_count++;
        g_last_failed_size = size;
        return NULL;
    }
    void *p = __real_malloc(size);
    if (p != NULL && g_poison_heap) {
        uint8_t *b = (uint8_t *)p;
        for (size_t i = 0; i < size; i++) {
            b[i] = HEAP_PAT[i & 7U];
        }
    }
    return p;
}

__attribute__((noinline))
static void poison_stack(uint8_t pat) {
    volatile uint8_t buf[65536];
    for (size_t i = 0; i < sizeof(buf); i++) {
        buf[i] = pat;
    }
    __asm__ volatile("" : : "r"(buf) : "memory");
}

static size_t count_byte(const uint8_t *buf, size_t len, uint8_t val) {
    size_t c = 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] == val) c++;
    }
    return c;
}

/* Count bytes belonging to 8-byte blocks that match pat8 verbatim (eliminates
 * single-byte 1/256 random collisions on genuine pseudorandom SeedCommit output). */
static size_t count_pat8_bytes(const uint8_t *buf, size_t len, const uint8_t pat8[8]) {
    size_t matched = 0;
    size_t i = 0;
    for (; i + 8U <= len; i += 8U) {
        if (memcmp(buf + i, pat8, 8U) == 0) {
            matched += 8U;
        }
    }
    if (i < len && memcmp(buf + i, pat8, len - i) == 0) {
        matched += (len - i);
    }
    return matched;
}

__attribute__((noinline))
static int call_detached(uint8_t *sig, unsigned long long *siglen,
                         const uint8_t *msg, unsigned long long mlen,
                         const uint8_t *sk) {
    return crypto_sign_signature(sig, siglen, msg, mlen, sk);
}

__attribute__((noinline))
static int call_attached(uint8_t *sm, unsigned long long *smlen,
                         const uint8_t *msg, unsigned long long mlen,
                         const uint8_t *sk) {
    return crypto_sign(sm, smlen, msg, mlen, sk);
}

int main(void) {
    const uint8_t msg[] = "MQOM-16 default OT lseed_e allocation-failure witness";
    const unsigned long long mlen = sizeof(msg) - 1;

    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    if (crypto_sign_keypair(pk, sk) != 0) {
        fprintf(stderr, "keygen failed\n");
        return 2;
    }

    const size_t off_opening = (size_t)MQOM3_PARAM_DIGEST_SIZE + (size_t)MQOM3_PARAM_SALT_SIZE + 4U;
    const size_t sz_path     = (size_t)MQOM3_PARAM_LARGE_GGM_T_OPEN * (size_t)MQOM3_PARAM_SEED_SIZE;
    const size_t sz_lscom    = (size_t)MQOM3_PARAM_TAU * (size_t)MQOM3_PARAM_DIGEST_SIZE;
    const size_t sz_deltax   = (size_t)MQOM3_PARAM_TAU * (size_t)BYTE_SIZE_FIELD_BASE(MQOM3_PARAM_MQ_N);
    const size_t sz_alpha1   = (size_t)MQOM3_PARAM_TAU * (size_t)BYTE_SIZE_FIELD_BASE(MQOM3_PARAM_ETA * MQOM3_PARAM_MU);
    const size_t off_lscom   = off_opening + sz_path;
    const size_t off_deltax  = off_lscom + sz_lscom;
    const size_t off_alpha1  = off_deltax + sz_deltax;
    if (off_alpha1 + sz_alpha1 != (size_t)CRYPTO_BYTES) {
        fprintf(stderr, "signature layout mismatch: %zu vs %zu\n",
                off_alpha1 + sz_alpha1, (size_t)CRYPTO_BYTES);
        return 3;
    }

    /* 1. Healthy control (no OOM, same heap & stack poisoning active) */
    uint8_t sig_ok[CRYPTO_BYTES];
    uint8_t sm_ok[sizeof(msg) + CRYPTO_BYTES];
    uint8_t open_out[sizeof(msg) + CRYPTO_BYTES];
    unsigned long long siglen_ok = 999999ULL, smlen_ok = 999999ULL, open_mlen = 999999ULL;

    g_poison_heap = 1;
    g_fail_armed = 0;
    g_failed_count = 0;
    memset(sig_ok, (int)SIG_PREFILL, sizeof(sig_ok));
    poison_stack(STACK_POISON);
    int rc_det_ok = call_detached(sig_ok, &siglen_ok, msg, mlen, sk);
    int rc_ver_ok = crypto_sign_verify(sig_ok, siglen_ok, msg, mlen, pk);

    memset(sm_ok, (int)SIG_PREFILL, sizeof(sm_ok));
    poison_stack(STACK_POISON);
    int rc_att_ok = call_attached(sm_ok, &smlen_ok, msg, mlen, sk);
    int rc_open_ok = crypto_sign_open(open_out, &open_mlen, sm_ok, smlen_ok, pk);
    int ok_open_match = (rc_open_ok == 0 && open_mlen == mlen && memcmp(open_out, msg, (size_t)mlen) == 0);

    /* 2. OOM on lseed_e via detached crypto_sign_signature */
    uint8_t sig_oom[CRYPTO_BYTES];
    unsigned long long siglen_oom = 999999ULL;
    memset(sig_oom, (int)SIG_PREFILL, sizeof(sig_oom));
    g_poison_heap = 1;
    g_fail_armed = 1;
    g_failed_count = 0;
    g_last_failed_size = 0;
    poison_stack(STACK_POISON);
    int rc_det_oom = call_detached(sig_oom, &siglen_oom, msg, mlen, sk);
    int det_oom_fired = g_failed_count;
    size_t det_oom_sz = g_last_failed_size;
    g_fail_armed = 0;
    g_poison_heap = 0;
    int rc_ver_oom = crypto_sign_verify(sig_oom, (rc_det_oom == 0) ? siglen_oom : (unsigned long long)CRYPTO_BYTES, msg, mlen, pk);

    size_t det_lscom_heap  = count_pat8_bytes(sig_oom + off_lscom,  sz_lscom,  HEAP_PAT);
    size_t det_dx_heap     = count_pat8_bytes(sig_oom + off_deltax, sz_deltax, HEAP_PAT);
    size_t det_dx_zero     = count_byte(sig_oom + off_deltax, sz_deltax, 0x00U);
    size_t det_alpha_stack = count_pat8_bytes(sig_oom + off_alpha1, sz_alpha1, STACK_PAT);
    size_t det_sig_zeros   = count_byte(sig_oom, (size_t)CRYPTO_BYTES, 0x00U);

    /* 3. OOM on lseed_e via attached crypto_sign */
    uint8_t sm_oom[sizeof(msg) + CRYPTO_BYTES];
    unsigned long long smlen_oom = 999999ULL;
    memset(sm_oom, (int)SIG_PREFILL, sizeof(sm_oom));
    g_poison_heap = 1;
    g_fail_armed = 1;
    g_failed_count = 0;
    g_last_failed_size = 0;
    poison_stack(STACK_POISON);
    int rc_att_oom = call_attached(sm_oom, &smlen_oom, msg, mlen, sk);
    int att_oom_fired = g_failed_count;
    size_t att_oom_sz = g_last_failed_size;
    g_fail_armed = 0;
    g_poison_heap = 0;
    unsigned long long open_mlen_oom = 999999ULL;
    int rc_open_oom = crypto_sign_open(open_out, &open_mlen_oom, sm_oom,
                                       (rc_att_oom == 0) ? smlen_oom : (mlen + (unsigned long long)CRYPTO_BYTES), pk);

    const uint8_t *att_sig = sm_oom + mlen;
    size_t att_lscom_heap  = count_pat8_bytes(att_sig + off_lscom,  sz_lscom,  HEAP_PAT);
    size_t att_dx_heap     = count_pat8_bytes(att_sig + off_deltax, sz_deltax, HEAP_PAT);
    size_t att_dx_zero     = count_byte(att_sig + off_deltax, sz_deltax, 0x00U);
    size_t att_alpha_stack = count_pat8_bytes(att_sig + off_alpha1, sz_alpha1, STACK_PAT);
    size_t att_sig_zeros   = count_byte(att_sig, (size_t)CRYPTO_BYTES, 0x00U);

    printf("{\n"
           "  \"sig_bytes\": %u,\n"
           "  \"lseed_e_bytes\": %zu,\n"
           "  \"key_struct_bytes\": %zu,\n"
           "  \"sz_lscom\": %zu,\n"
           "  \"sz_deltax\": %zu,\n"
           "  \"sz_alpha1\": %zu,\n"
           "  \"healthy\": {\n"
           "    \"rc_det\": %d, \"siglen\": %llu, \"rc_verify\": %d,\n"
           "    \"rc_att\": %d, \"smlen\": %llu, \"rc_open\": %d, \"open_match\": %d\n"
           "  },\n"
           "  \"oom_detached\": {\n"
           "    \"rc\": %d, \"siglen\": %llu, \"rc_verify\": %d,\n"
           "    \"oom_fired\": %d, \"oom_size\": %zu,\n"
           "    \"lscom_heap_leaked\": %zu, \"deltax_heap_leaked\": %zu,\n"
           "    \"deltax_zeros\": %zu, \"alpha1_stack_leaked\": %zu,\n"
           "    \"total_leaked\": %zu, \"sig_zeros\": %zu\n"
           "  },\n"
           "  \"oom_attached\": {\n"
           "    \"rc\": %d, \"smlen\": %llu, \"rc_open\": %d,\n"
           "    \"oom_fired\": %d, \"oom_size\": %zu,\n"
           "    \"lscom_heap_leaked\": %zu, \"deltax_heap_leaked\": %zu,\n"
           "    \"deltax_zeros\": %zu, \"alpha1_stack_leaked\": %zu,\n"
           "    \"total_leaked\": %zu, \"sig_zeros\": %zu\n"
           "  }\n"
           "}\n",
           (unsigned)CRYPTO_BYTES,
           TARGET_LSEED_E_SIZE,
           sizeof(OT_blc_key_default_t),
           sz_lscom, sz_deltax, sz_alpha1,
           rc_det_ok, siglen_ok, rc_ver_ok,
           rc_att_ok, smlen_ok, rc_open_ok, ok_open_match,
           rc_det_oom, siglen_oom, rc_ver_oom,
           det_oom_fired, det_oom_sz,
           det_lscom_heap, det_dx_heap, det_dx_zero, det_alpha_stack,
           det_lscom_heap + det_dx_heap + det_alpha_stack, det_sig_zeros,
           rc_att_oom, smlen_oom, rc_open_oom,
           att_oom_fired, att_oom_sz,
           att_lscom_heap, att_dx_heap, att_dx_zero, att_alpha_stack,
           att_lscom_heap + att_dx_heap + att_alpha_stack, att_sig_zeros);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_36_dirs_and_source() -> dict:
    ref_dirs = sorted(d for d in C_REF.iterdir() if d.is_dir())
    opt_dirs = sorted(d for d in C_OPT.iterdir() if d.is_dir())
    all_dirs = ref_dirs + opt_dirs
    assert len(ref_dirs) == 18 and len(opt_dirs) == 18, f"expected 18+18 dirs, got {len(ref_dirs)}+{len(opt_dirs)}"

    per_file = {}
    all_pinned_ok = True
    for rel, expected in PINNED_36.items():
        hashes = {sha256_file(d / rel) for d in all_dirs}
        ok = (len(hashes) == 1 and expected in hashes)
        all_pinned_ok &= ok
        per_file[rel] = {"ok": ok, "expected": expected, "dirs_checked": len(all_dirs)}

    sample = C_REF / "mqom3_cat1_gf16_fast_ot"
    blc_lines = (sample / "blc/blc_ot_default.c").read_text().splitlines()
    com_lines = (sample / "common.h").read_text().splitlines()
    sig_lines = (sample / "sign.c").read_text().splitlines()

    anchors_ok = (
        "LargeGGMTree_ExpandLeavesOnly(" in blc_lines[63]
        and "LargeGGMTree_Expand(" in blc_lines[65]
        and "ERR(ret, err);" in blc_lines[67]
        and "lseed_e = mqom_malloc(" in blc_lines[71]
        and "ERR_NULL(lseed_e, err);" in blc_lines[72]
        and "#define ERR_NULL(r, e) if(r == NULL) { goto e; }" in com_lines[251]
        and "blc_key_t *key = mqom_malloc(sizeof(*key));" in sig_lines[41]
        and "blc_key_t key_buf = { 0 };" in sig_lines[49]
        and "field_ext_elt u1[" in sig_lines[63]
        and "ret = BLC_Commit(" in sig_lines[121]
        and "ERR(ret, err);" in sig_lines[122]
    )

    # Full ERR_NULL site census across the shared C source tree
    err_null_sites = []
    for p in sorted(sample.rglob("*")):
        if p.is_file() and p.suffix in {".c", ".h"}:
            for lineno, line in enumerate(p.read_text().splitlines(), 1):
                if re.search(r"\bERR_NULL\s*\(", line) and "#define ERR_NULL" not in line:
                    err_null_sites.append(f"{p.relative_to(sample)}:{lineno}")

    return {
        "dirs_checked": len(all_dirs),
        "all_pinned_ok": all_pinned_ok,
        "files": per_file,
        "line_anchors_ok": anchors_ok,
        "err_null_site_count": len(err_null_sites),
        "err_null_sites": err_null_sites,
    }


def build_and_run_case(gcc: str, work: Path, case: tuple) -> dict:
    (label, set_name, sec, base_field, tradeoff, extra_defs,
     exp_lscom, exp_dx, exp_alpha1, exp_sig, nokeep, repaired) = case

    sdir = C_REF / set_name
    case_dir = work / label
    case_dir.mkdir(parents=True, exist_ok=True)
    driver_c = case_dir / "driver.c"
    driver_c.write_text(DRIVER_C)
    exe = case_dir / "witness"

    sources = []
    for rel in OT_C_SOURCES:
        if repaired and rel == "blc/blc_ot_default.c":
            patched = case_dir / "blc_ot_default_repaired.c"
            txt = (sdir / rel).read_text()
            old = (
                "\t/* Leaf seed buffer for one execution: lseed_e[i] = lseed_all[tau*i + e] */\n"
                "\tlseed_e = mqom_malloc((size_t)MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_SEED_SIZE);\n"
                "\tERR_NULL(lseed_e, err);"
            )
            new = (
                "\t/* Leaf seed buffer for one execution: lseed_e[i] = lseed_all[tau*i + e] */\n"
                "\tlseed_e = mqom_malloc((size_t)MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_SEED_SIZE);\n"
                "\tif (lseed_e == NULL) { ret = -1; goto err; }"
            )
            assert txt.count(old) == 1, "Failed to locate single lseed_e ERR_NULL site"
            patched.write_text(txt.replace(old, new, 1))
            sources.append(str(patched))
        else:
            sources.append(str(sdir / rel))

    incs = [
        f"-I{sdir}", f"-I{sdir}/sha3", f"-I{sdir}/sha3/opt64",
        f"-I{sdir}/rijndael", f"-I{sdir}/ggm_tree", f"-I{sdir}/blc",
        f"-I{sdir}/piop", f"-I{sdir}/fields", f"-I{sdir}/fields_bitsliced",
    ]
    defs = [
        "-DNDEBUG", "-DFIELDS_REF", "-DRIJNDAEL_CT64", "-DNO_MISALIGNED_ACCESSES",
        '-DKECCAK_PLATFORM="opt64"',
        f"-DMQOM3_PARAM_SECURITY={sec}",
        f"-DMQOM3_PARAM_BASE_FIELD={base_field}",
        f"-DMQOM3_PARAM_TRADEOFF={tradeoff}",
        "-DMQOM3_PARAM_OT_VARIANT=1",
        *extra_defs,
    ]
    cmd = [
        gcc, "-O2", *defs, *incs,
        str(driver_c), *sources,
        "-Wl,--wrap=malloc", "-o", str(exe),
    ]
    comp = subprocess.run(cmd, capture_output=True, text=True)
    if comp.returncode != 0:
        raise RuntimeError(f"Compile failed for {label}: {comp.stderr}")

    run = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
    data = json.loads(run.stdout)

    h = data["healthy"]
    d = data["oom_detached"]
    a = data["oom_attached"]

    healthy_ok = (
        h["rc_det"] == 0 and h["siglen"] == exp_sig and h["rc_verify"] == 0
        and h["rc_att"] == 0 and h["rc_open"] == 0 and h["open_match"] == 1
    )

    if repaired:
        case_ok = (
            healthy_ok
            and data["sig_bytes"] == exp_sig
            and d["rc"] == -1 and d["siglen"] == 0 and d["oom_fired"] == 1
            and d["oom_size"] == data["lseed_e_bytes"]
            and d["sig_zeros"] == exp_sig and d["total_leaked"] == 0
            and a["rc"] == -1 and a["smlen"] == 0 and a["oom_fired"] == 1
            and a["oom_size"] == data["lseed_e_bytes"]
            and a["sig_zeros"] == exp_sig and a["total_leaked"] == 0
        )
    else:
        exp_total = exp_lscom + exp_dx + exp_alpha1
        nokeep_dx_ok = (not nokeep) or (d["deltax_zeros"] == data["sz_deltax"] and a["deltax_zeros"] == data["sz_deltax"])
        case_ok = (
            healthy_ok
            and data["sig_bytes"] == exp_sig
            and d["rc"] == 0 and d["siglen"] == exp_sig and d["rc_verify"] == -1
            and d["oom_fired"] == 1 and d["oom_size"] == data["lseed_e_bytes"]
            and d["lscom_heap_leaked"] == exp_lscom
            and d["deltax_heap_leaked"] == exp_dx
            and d["alpha1_stack_leaked"] == exp_alpha1
            and d["total_leaked"] == exp_total
            and a["rc"] == 0 and a["rc_open"] == -1
            and a["oom_fired"] == 1 and a["oom_size"] == data["lseed_e_bytes"]
            and a["lscom_heap_leaked"] == exp_lscom
            and a["deltax_heap_leaked"] == exp_dx
            and a["alpha1_stack_leaked"] == exp_alpha1
            and a["total_leaked"] == exp_total
            and nokeep_dx_ok
        )

    return {
        "label": label,
        "set": set_name,
        "nokeep": nokeep,
        "repaired": repaired,
        "expected_sig_bytes": exp_sig,
        "expected_leaked_bytes": exp_lscom + exp_dx + exp_alpha1,
        "ok": case_ok,
        "result": data,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce MQOM-16 default OT lseed_e fail-open OOM uninitialized-byte emission")
    ap.add_argument("--json", action="store_true", help="Print JSON summary")
    ap.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    gcc = shutil.which("gcc")
    if not gcc:
        print("SKIP: gcc not found")
        return 77

    with tempfile.TemporaryDirectory(prefix="mqom16_") as td:
        work = Path(td)
        # Prerequisite probe for -Wl,--wrap=malloc
        probe_c = work / "wrap_probe.c"
        probe_c.write_text(
            "#include <stdlib.h>\n"
            "extern void *__real_malloc(size_t);\n"
            "void *__wrap_malloc(size_t n){return __real_malloc(n);}\n"
            "int main(void){void *p=malloc(16); free(p); return p==NULL;}\n"
        )
        probe_exe = work / "wrap_probe"
        r = subprocess.run([gcc, str(probe_c), "-Wl,--wrap=malloc", "-o", str(probe_exe)], capture_output=True)
        if r.returncode != 0:
            print("SKIP: linker does not support -Wl,--wrap=malloc")
            return 77

        t0 = time.monotonic()
        src_check = check_36_dirs_and_source()

        with ThreadPoolExecutor(max_workers=len(TEST_CASES)) as pool:
            case_results = list(pool.map(lambda c: build_and_run_case(gcc, work, c), TEST_CASES))

    cases_passed = sum(1 for c in case_results if c["ok"])
    all_ok = (
        src_check["all_pinned_ok"]
        and src_check["line_anchors_ok"]
        and src_check["err_null_site_count"] == 18
        and cases_passed == len(TEST_CASES)
    )

    summary = {
        "candidate": CANDIDATE,
        "status": "PASS" if all_ok else "FAIL",
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "source_check": src_check,
        "cases_passed": f"{cases_passed}/{len(TEST_CASES)}",
        "cases": case_results,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        c1 = case_results[0]["result"]["oom_detached"]
        c1nk = case_results[1]["result"]["oom_detached"]
        c5 = case_results[4]["result"]["oom_detached"]
        print(
            f"{summary['status']} {CANDIDATE}: 36-dir pins=OK, cases={summary['cases_passed']}, "
            f"cat1_fast={c1['total_leaked']}/{case_results[0]['expected_sig_bytes']}B "
            f"(nokeep={c1nk['total_leaked']}B), "
            f"cat5_fast={c5['total_leaked']}/{case_results[4]['expected_sig_bytes']}B, "
            f"repaired=0B_leaked ({summary['elapsed_seconds']}s)"
        )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
