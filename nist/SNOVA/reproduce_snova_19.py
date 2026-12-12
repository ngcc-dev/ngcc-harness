#!/usr/bin/env python3
"""Reproduce SNOVA-19: NIST API wrappers discard randombytes failure status in all 5 trees.

Across all 73 directories in all five SNOVA trees — ``sign.c:25,48`` in the 37 ``Reference``,
``Optimized``, and ``generic`` directories, plus ``src/snova_core/snova_rect_api.h:8,19`` in
the 36 ``Additional_Implementations/AVX2`` and ``GFNI`` directories (despite SNOVA's own
``src/snova_core/drbg.h:22-24`` documenting ``int randombytes(...); @return 0 on success``) —
``crypto_sign_keypair`` and ``crypto_sign`` discard the ``int`` return status of
``randombytes`` on uninitialized stack arrays ``seed[48]`` and ``salt[16]``.

This script:
1. checks pinned SHA-256 digests of ``sign.c`` (37 dirs), ``snova_rect_api.h`` (36 dirs), and
   ``drbg.h`` (36 dirs);
2. compiles unmodified ``SNOVA_I_K`` binaries from ``Reference_Implementation``,
   ``Optimized_Implementation``, and ``Additional_Implementations/AVX2`` without ``rng.c`` /
   ``drbg.c``, linking a controllable ``int randombytes`` test harness, plus status-checking
   repaired controls;
3. verifies both a zero-filling ``-1`` failure (producing all-zero-seed keys and ``0^16``-salt
   signatures with return code ``0``) and a non-writing ``-1`` failure (reading uninitialized
   caller stack residue into ``pk[0..16)``, ``T12``, and the public signature salt suffix
   ``sm[CRYPTO_BYTES - 16 .. CRYPTO_BYTES)`` with return code ``0``), while repaired controls
   fail closed with ``-1``.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C11 compiler).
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

CANDIDATE = "SNOVA-19"
EVIDENCE = (
    "All 37 Reference, Optimized, and generic directories (sign.c:25,48) and all 36 "
    "Additional_Implementations/AVX2 and GFNI directories (src/snova_core/snova_rect_api.h:8,19, "
    "where drbg.h:22 documents '@return 0 on success') discard the int return value of "
    "randombytes. Linked against a failing randombytes returning -1, unmodified Reference, "
    "Optimized, and AVX2 SNOVA_I_K builds return 0 on both crypto_sign_keypair and crypto_sign "
    "— generating all-zero-seed keys and zero-salt signatures when the failing stub zeroes its "
    "buffer, or consuming uninitialized stack bytes into pk[0..16) and the public signature "
    "salt sm[CRYPTO_BYTES-16..CRYPTO_BYTES) when the failing stub leaves its buffer untouched; "
    "status-checking controls return -1."
)

PINNED = {
    "sign.c": "d79c85f77529a7f9d3787ca909c931c76dce14ba09ccf75e6b956bb1b7be8ddc",
    "rng.h": "9e35940ba45d85f419780a79de232d3f98ea15695c701053c884eda3ea537a40",
    "avx2/drbg.h": "8952984d71a479cf1133b7908056d61e49059d24352d776828f49885fecd1373",
    "avx2/snova_rect_api.h": "21f577aa22e50ddf88a7fcdab67200198ac167753c7423e5891fff2f8055dacc",
}

HARNESS_C = r"""
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

/* Modes:
 * 0 = healthy deterministic fill, returns 0
 * 1 = failing zero-fill, returns -1
 * 2 = failing non-writing (leaves output buffer untouched!), returns -1
 */
static int g_rng_mode = 0;
static int g_rng_fail_calls = 0;
static uint8_t g_rng_ctr = 1;

#ifdef AVX2_TREE_BUILD
int randombytes(uint8_t *x, size_t xlen) {
#else
int randombytes(unsigned char *x, unsigned long long xlen) {
#endif
    if (g_rng_mode == 0) {
        for (size_t i = 0; i < (size_t)xlen; ++i)
            x[i] = (uint8_t)(g_rng_ctr * 29u + (unsigned)i + 7u);
        g_rng_ctr++;
        return 0;
    }
    g_rng_fail_calls++;
    if (g_rng_mode == 1) {
        memset(x, 0, (size_t)xlen);
        return -1;
    }
    (void)x;
    (void)xlen;
    return -1;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void scrub_deep_stack(uint8_t pattern) {
    volatile uint8_t frame[4096];
    for (size_t i = 0; i < sizeof(frame); ++i) frame[i] = pattern;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static int call_keypair_with_prefill(uint8_t pattern, uint8_t *pk, uint8_t *sk) {
    scrub_deep_stack(pattern);
    return crypto_sign_keypair(pk, sk);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static int call_sign_with_prefill(uint8_t pattern, uint8_t *sm, unsigned long long *smlen,
                                  const uint8_t *m, unsigned long long mlen, const uint8_t *sk) {
    scrub_deep_stack(pattern);
    return crypto_sign(sm, smlen, m, mlen, sk);
}

static void print_hex(const char *k, const uint8_t *b, size_t n) {
    printf("%s=", k);
    for (size_t i = 0; i < n; ++i) printf("%02x", b[i]);
    printf("\n");
}

int main(void) {
    const uint8_t msg[] = "SNOVA-19 randombytes failure handling check";
    const unsigned long long mlen = (unsigned long long)(sizeof(msg) - 1);

    /* 0. Healthy keypair for signing tests */
    g_rng_mode = 0;
    uint8_t good_pk[CRYPTO_PUBLICKEYBYTES] = {0};
    uint8_t good_sk[CRYPTO_SECRETKEYBYTES] = {0};
    int rc_good_kp = crypto_sign_keypair(good_pk, good_sk);
    uint8_t good_sm[CRYPTO_BYTES + 128] = {0};
    unsigned long long good_smlen = 0;
    int rc_good_sig = crypto_sign(good_sm, &good_smlen, msg, mlen, good_sk);
    uint8_t rec_m[CRYPTO_BYTES + 128] = {0};
    unsigned long long rec_mlen = 0;
    (void)crypto_sign_open(rec_m, &rec_mlen, good_sm, good_smlen, good_pk);
    int rc_good_open = crypto_sign_open(rec_m, &rec_mlen, good_sm, good_smlen, good_pk);

    /* 1. Zero-filling -1 failure */
    g_rng_mode = 1;
    g_rng_fail_calls = 0;
    uint8_t z_pk[CRYPTO_PUBLICKEYBYTES] = {0};
    uint8_t z_sk[CRYPTO_SECRETKEYBYTES] = {0};
    int rc_zero_kp = crypto_sign_keypair(z_pk, z_sk);
    uint8_t z_sm[CRYPTO_BYTES + 128] = {0};
    unsigned long long z_smlen = 0;
    int rc_zero_sig = crypto_sign(z_sm, &z_smlen, msg, mlen, good_sk);
    int z_fail_calls = g_rng_fail_calls;
    int rc_zero_open = -99;
    if (rc_zero_sig == 0 && z_smlen == CRYPTO_BYTES + mlen) {
        (void)crypto_sign_open(rec_m, &rec_mlen, z_sm, z_smlen, good_pk);
        rc_zero_open = crypto_sign_open(rec_m, &rec_mlen, z_sm, z_smlen, good_pk);
    }

    /* 2. Non-writing -1 failure with two stack prefill patterns (0x5A vs 0xA5) */
    g_rng_mode = 2;
    g_rng_fail_calls = 0;
    uint8_t u_pk_a[CRYPTO_PUBLICKEYBYTES] = {0}, u_sk_a[CRYPTO_SECRETKEYBYTES] = {0};
    uint8_t u_pk_b[CRYPTO_PUBLICKEYBYTES] = {0}, u_sk_b[CRYPTO_SECRETKEYBYTES] = {0};
    int rc_nw_kp_a = call_keypair_with_prefill(0x5A, u_pk_a, u_sk_a);
    int rc_nw_kp_b = call_keypair_with_prefill(0xA5, u_pk_b, u_sk_b);

    uint8_t u_sm_a[CRYPTO_BYTES + 128] = {0}, u_sm_b[CRYPTO_BYTES + 128] = {0};
    unsigned long long u_smlen_a = 0, u_smlen_b = 0;
    int rc_nw_sig_a = call_sign_with_prefill(0x5A, u_sm_a, &u_smlen_a, msg, mlen, good_sk);
    int rc_nw_sig_b = call_sign_with_prefill(0xA5, u_sm_b, &u_smlen_b, msg, mlen, good_sk);
    int nw_fail_calls = g_rng_fail_calls;

    printf("rc_good_kp=%d\n", rc_good_kp);
    printf("rc_good_sig=%d\n", rc_good_sig);
    printf("rc_good_open=%d\n", rc_good_open);
    printf("rc_zero_kp=%d\n", rc_zero_kp);
    printf("rc_zero_sig=%d\n", rc_zero_sig);
    printf("rc_zero_open=%d\n", rc_zero_open);
    printf("z_fail_calls=%d\n", z_fail_calls);
    print_hex("z_pk", z_pk, sizeof(z_pk));
    print_hex("z_salt", z_sm + CRYPTO_BYTES - 16, 16);
    printf("rc_nw_kp_a=%d\n", rc_nw_kp_a);
    printf("rc_nw_kp_b=%d\n", rc_nw_kp_b);
    printf("rc_nw_sig_a=%d\n", rc_nw_sig_a);
    printf("rc_nw_sig_b=%d\n", rc_nw_sig_b);
    printf("nw_fail_calls=%d\n", nw_fail_calls);
    print_hex("u_pk_a_seed", u_pk_a, 16);
    print_hex("u_pk_b_seed", u_pk_b, 16);
    print_hex("u_pk_a_full", u_pk_a, sizeof(u_pk_a));
    print_hex("u_pk_b_full", u_pk_b, sizeof(u_pk_b));
    print_hex("u_salt_a", u_sm_a + CRYPTO_BYTES - 16, 16);
    print_hex("u_salt_b", u_sm_b + CRYPTO_BYTES - 16, 16);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_cc() -> str | None:
    for cand in (os.environ.get("CC"), "cc", "gcc", "clang"):
        if cand and shutil.which(cand):
            return cand
    return None


def host_has_avx2(cc: str, work: Path) -> bool:
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        return False
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        low = cpuinfo.read_text(encoding="utf-8", errors="replace").lower()
        if not all(k in low for k in ("avx2", "aes", "pclmulqdq")):
            return False
    p_c = work / "probe.c"
    p_b = work / "probe"
    p_c.write_text("#include <immintrin.h>\nint main(void){__m256i z=_mm256_setzero_si256();return _mm256_movemask_epi8(z);}\n", encoding="utf-8")
    r = subprocess.run([cc, "-std=c11", "-mavx2", "-maes", "-mpclmul", str(p_c), "-o", str(p_b)], capture_output=True)
    return r.returncode == 0 and subprocess.run([str(p_b)], capture_output=True).returncode == 0


def source_checks() -> tuple[dict[str, bool], dict[str, str], list[str]]:
    checks: dict[str, bool] = {}
    pinned: dict[str, str] = {}
    problems: list[str] = []

    ref_dirs = sorted(p for p in REF_TREE.iterdir() if p.is_dir())
    opt_dirs = sorted(p for p in OPT_TREE.iterdir() if p.is_dir())
    avx2_dirs = sorted(p for p in AVX2_TREE.iterdir() if p.is_dir())
    gfni_dirs = sorted(p for p in GFNI_TREE.iterdir() if p.is_dir())

    sign_hashes = {sha256_file(d / "sign.c") for d in [*ref_dirs, *opt_dirs, GEN_TREE]}
    rng_h_hashes = {sha256_file(d / "rng.h") for d in [*ref_dirs, *opt_dirs, GEN_TREE]}
    drbg_h_hashes = {sha256_file(d / "src/snova_core/drbg.h") for d in [*avx2_dirs, *gfni_dirs]}
    rect_api_hashes = {sha256_file(d / "src/snova_core/snova_rect_api.h") for d in [*avx2_dirs, *gfni_dirs]}

    pinned["sign.c"] = next(iter(sign_hashes))
    pinned["rng.h"] = next(iter(rng_h_hashes))
    pinned["avx2/drbg.h"] = next(iter(drbg_h_hashes))
    pinned["avx2/snova_rect_api.h"] = next(iter(rect_api_hashes))

    checks["all_37_sign_c_and_rng_h_match_pinned"] = (
        len(ref_dirs) == 18
        and len(opt_dirs) == 18
        and sign_hashes == {PINNED["sign.c"]}
        and rng_h_hashes == {PINNED["rng.h"]}
    )
    checks["all_36_snova_rect_api_h_and_drbg_h_match_pinned"] = (
        len(avx2_dirs) == 18
        and len(gfni_dirs) == 18
        and drbg_h_hashes == {PINNED["avx2/drbg.h"]}
        and rect_api_hashes == {PINNED["avx2/snova_rect_api.h"]}
    )
    drbg_h_txt = (AVX2_TREE / SET / "src/snova_core/drbg.h").read_text(encoding="utf-8")
    checks["drbg_h_documents_zero_on_success"] = (
        "@return 0 on success" in drbg_h_txt and "int randombytes(" in drbg_h_txt
    )
    for k, ok in checks.items():
        if not ok:
            problems.append(f"source check failed: {k}")
    return checks, pinned, problems


def parse_kv(out: str) -> dict[str, str]:
    res: dict[str, str] = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            res[k.strip()] = v.strip()
    return res


def run_runtime(cc: str, work: Path) -> tuple[dict[str, bool], dict[str, object], list[str]]:
    checks: dict[str, bool] = {}
    details: dict[str, object] = {}
    problems: list[str] = []

    harness_c = work / "harness.c"
    harness_c.write_text(HARNESS_C, encoding="utf-8")

    ref_dir = REF_TREE / SET
    opt_dir = OPT_TREE / SET
    avx2_dir = AVX2_TREE / SET
    has_avx2 = host_has_avx2(cc, work)

    # Repaired copies checking randombytes(...) != 0
    rep_sign_c = work / "repaired_sign.c"
    s_txt = (ref_dir / "sign.c").read_text(encoding="utf-8")
    t1 = "\trandombytes(seed, SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE);\n"
    t2 = "\trandombytes(salt, BYTES_SALT);\n"
    if s_txt.count(t1) != 1 or s_txt.count(t2) != 1:
        raise RuntimeError("unexpected randombytes lines in sign.c")
    rep_sign_c.write_text(
        s_txt.replace(t1, "\tif (randombytes(seed, SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE) != 0) return -1;\n", 1)
             .replace(t2, "\tif (randombytes(salt, BYTES_SALT) != 0) return -1;\n", 1),
        encoding="utf-8",
    )

    rep_avx_src = work / "repaired_avx2"
    shutil.copytree(avx2_dir / "src", rep_avx_src)
    a_txt = (rep_avx_src / "snova_core/snova_rect_api.h").read_text(encoding="utf-8")
    a1 = "    randombytes(seed, SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE);\n"
    a2 = "    randombytes(salt, BYTES_SALT);\n"
    if a_txt.count(a1) != 1 or a_txt.count(a2) != 1:
        raise RuntimeError("unexpected randombytes lines in snova_rect_api.h")
    (rep_avx_src / "snova_core/snova_rect_api.h").write_text(
        a_txt.replace(a1, "    if (randombytes(seed, SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE) != 0) return -1;\n", 1)
             .replace(a2, "    if (randombytes(salt, BYTES_SALT) != 0) return -1;\n", 1),
        encoding="utf-8",
    )

    def avx2_cmd_for(src_root: Path, out_bin: Path) -> list[str]:
        inc = [f"-I{src_root}", f"-I{src_root / 'third_party/shake_xkcp'}"]
        common = [
            cc, "-std=c11", "-O1", "-fno-stack-protector", "-DAVX2_TREE_BUILD=1",
            "-DSNOVA_V=29", "-DSNOVA_O=3", "-DSNOVA_L=4", "-DSNOVA_Q=16", "-DSNOVA_R=8",
            "-DSNOVA_PK_EXPAND_SHAKE=1", "-DSNOVA_M1=5", "-DSNOVA_WRAPPER_STACK=1",
        ]
        if has_avx2:
            return [
                *common, "-DSNOVA_ARCH_X86_AVX2=1", "-mavx2", "-maes", "-mpclmul",
                "-DRCT_QRP16=1", "-DRCT_MULLO=1", "-DRCT_COEF_MULLO=1",
                "-DRCT_SQ_CM_S2=1", "-DRCT_SQ_RIGHT_DUAL=1", "-DRCT_T12_MULLO=1", "-DRCT_KG_MULLO=1",
                *inc,
                str(src_root / "snova_core/snova.c"),
                str(src_root / "primitives/snova_aes.c"),
                str(src_root / "gf16_core/gf16.c"),
                str(src_root / "gf16_core/gf16m.c"),
                str(src_root / "gf16_core/gf16m_mul.c"),
                str(src_root / "platforms/x86_avx2/xgf16_avx.c"),
                str(src_root / "platforms/x86_avx2/aes_ni.c"),
                str(src_root / "third_party/shake_xkcp/KeccakHash.c"),
                str(src_root / "third_party/shake_xkcp/SimpleFIPS202.c"),
                str(src_root / "third_party/shake_xkcp/KeccakP-1600-opt64.c"),
                str(src_root / "third_party/shake_xkcp/KeccakSponge.c"),
                str(src_root / "third_party/shake_xkcp/snova_shake_opt.c"),
                str(src_root / "third_party/shake_xkcp/KeccakP-1600-times4-SIMD256.c"),
                str(src_root / "third_party/keccak_legacy/keccak.c"),
                str(harness_c), "-o", str(out_bin),
            ]
        return [
            *common, "-DSNOVA_ARCH_REF=1", *inc,
            str(src_root / "snova_core/snova.c"),
            str(src_root / "primitives/snova_aes.c"),
            str(src_root / "gf16_core/gf16.c"),
            str(src_root / "gf16_core/gf16m.c"),
            str(src_root / "gf16_core/gf16m_mul.c"),
            str(src_root / "platforms/ref/xgf16_ref.c"),
            str(src_root / "platforms/ref/aes_ref.c"),
            str(src_root / "third_party/shake_xkcp/KeccakHash.c"),
            str(src_root / "third_party/shake_xkcp/SimpleFIPS202.c"),
            str(src_root / "third_party/shake_xkcp/KeccakP-1600-opt64.c"),
            str(src_root / "third_party/shake_xkcp/KeccakSponge.c"),
            str(src_root / "third_party/shake_xkcp/snova_shake_ref.c"),
            str(src_root / "third_party/keccak_legacy/keccak.c"),
            str(harness_c), "-o", str(out_bin),
        ]

    jobs = [
        (
            "ref",
            [cc, "-std=c11", "-O1", "-fno-stack-protector", "-DSNOVA_REF=1", f"-I{ref_dir}",
             str(ref_dir / "snova_ref.c"), str(ref_dir / "symmetric_ref.c"),
             str(ref_dir / "sign.c"), str(ref_dir / "aes.c"),
             str(harness_c), "-o", str(work / "bin_ref")],
            work / "bin_ref",
        ),
        (
            "opt",
            [cc, "-std=c11", "-O1", "-fno-stack-protector", "-DUSE_AVX2=0", f"-I{opt_dir}",
             str(opt_dir / "snova_opt_16.c"), str(opt_dir / "symmetric.c"),
             str(opt_dir / "sign.c"), str(opt_dir / "aes.c"),
             str(harness_c), "-o", str(work / "bin_opt")],
            work / "bin_opt",
        ),
        ("avx2", avx2_cmd_for(avx2_dir / "src", work / "bin_avx2"), work / "bin_avx2"),
        (
            "ref_repaired",
            [cc, "-std=c11", "-O1", "-fno-stack-protector", "-DSNOVA_REF=1", f"-I{ref_dir}",
             str(ref_dir / "snova_ref.c"), str(ref_dir / "symmetric_ref.c"),
             str(rep_sign_c), str(ref_dir / "aes.c"),
             str(harness_c), "-o", str(work / "bin_ref_repaired")],
            work / "bin_ref_repaired",
        ),
        ("avx2_repaired", avx2_cmd_for(rep_avx_src, work / "bin_avx2_repaired"), work / "bin_avx2_repaired"),
    ]

    def _build(job: tuple[str, list[str], Path]) -> tuple[str, Path]:
        label, cmd, out = job
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"compile {label} failed: {res.stderr}")
        return label, out

    outs: dict[str, dict[str, str]] = {}
    with ThreadPoolExecutor(max_workers=5) as pool:
        for label, out_bin in pool.map(_build, jobs):
            r = subprocess.run([str(out_bin)], capture_output=True, text=True, check=True)
            outs[label] = parse_kv(r.stdout)

    for tree in ("ref", "opt", "avx2"):
        kv = outs[tree]
        checks[f"{tree}_healthy_control_passes"] = (
            kv["rc_good_kp"] == "0" and kv["rc_good_sig"] == "0" and kv["rc_good_open"] == "0"
        )
        checks[f"{tree}_ignores_zero_fill_rng_failure"] = (
            kv["rc_zero_kp"] == "0"
            and kv["rc_zero_sig"] == "0"
            and kv["rc_zero_open"] == "0"
            and kv["z_fail_calls"] == "2"
            and kv["z_salt"] == "00" * 16
        )
        checks[f"{tree}_non_writing_rng_failure_uses_uninitialized_stack_in_pk_and_salt"] = (
            kv["rc_nw_kp_a"] == "0"
            and kv["rc_nw_kp_b"] == "0"
            and kv["rc_nw_sig_a"] == "0"
            and kv["rc_nw_sig_b"] == "0"
            and kv["nw_fail_calls"] == "4"
            and kv["u_pk_a_full"] != kv["u_pk_b_full"]
            and kv["u_salt_a"] != kv["u_salt_b"]
        )

    checks["zero_fill_failure_key_matches_across_ref_opt_avx2"] = (
        outs["ref"]["z_pk"] == outs["opt"]["z_pk"] == outs["avx2"]["z_pk"]
    )
    for rep in ("ref_repaired", "avx2_repaired"):
        kv = outs[rep]
        checks[f"control_{rep}_fails_closed_on_rng_error"] = (
            kv["rc_good_kp"] == "0"
            and kv["rc_good_sig"] == "0"
            and kv["rc_good_open"] == "0"
            and kv["rc_zero_kp"] == "-1"
            and kv["rc_zero_sig"] == "-1"
            and kv["rc_nw_kp_a"] == "-1"
            and kv["rc_nw_sig_a"] == "-1"
        )

    for k, ok in checks.items():
        if not ok:
            problems.append(f"runtime check failed: {k}")

    details["avx2_arch_used"] = "x86_avx2" if has_avx2 else "ref_fallback"
    details["zero_seed_pk_sha256"] = hashlib.sha256(bytes.fromhex(outs["ref"]["z_pk"])).hexdigest()
    details["sample_uninit_salts_avx2"] = [outs["avx2"]["u_salt_a"], outs["avx2"]["u_salt_b"]]
    details["sample_uninit_pk_seeds_avx2"] = [outs["avx2"]["u_pk_a_seed"], outs["avx2"]["u_pk_b_seed"]]
    return checks, details, problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="optional JSON output path")
    args = parser.parse_args()

    cc = find_cc()
    if cc is None:
        print(f"SKIP {CANDIDATE}: no C11 compiler available")
        return 77

    t0 = time.monotonic()
    src_checks, pinned, problems = source_checks()
    with tempfile.TemporaryDirectory(prefix="snova19_") as tmp:
        rt_checks, details, rt_problems = run_runtime(cc, Path(tmp))
    problems.extend(rt_problems)
    all_checks = {**src_checks, **rt_checks}
    passed = all(all_checks.values()) and not problems

    report = {
        "id": CANDIDATE,
        "status": "PASS" if passed else "FAIL",
        "evidence": EVIDENCE,
        "compiler": cc,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "pinned_sha256": pinned,
        "checks": all_checks,
        "details": details,
        "problems": problems,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
