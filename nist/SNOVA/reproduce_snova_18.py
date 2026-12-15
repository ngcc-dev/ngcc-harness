#!/usr/bin/env python3
"""Reproduce SNOVA-18: author-written src/snova_core/drbg.c in AVX2/GFNI omits an init guard.

Across all 36 directories in ``Additional_Implementations/AVX2`` (18) and
``Additional_Implementations/GFNI`` (18), SNOVA's ``makefile`` compiles an author-written
deterministic AES-256-CTR DRBG (``src/snova_core/drbg.c``) directly into
``SNOVA_CORE_SRC`` / ``ALL_SRC`` for ordinary build targets, and
``src/snova_core/snova_rect_api.h`` calls ``randombytes`` directly from
``snova_crypto_sign_keypair`` and ``snova_crypto_sign``. Because ``drbg.c`` never checks
``S.reseed_counter == 0`` on its file-scope zero-initialized state, calling
``crypto_sign_keypair`` without ``randombytes_init`` succeeds (``0``) and emits the same
deterministic keypair across independent processes.

Stock NIST KAT ``rng.c`` files in ``Reference_Implementation``, ``Optimized_Implementation``,
and ``Additional_Implementations/generic`` are out of scope under the KAT-fixture policy.

This script:
1. pins SHA-256 digests of ``src/snova_core/drbg.c``, ``src/snova_core/drbg.h``,
   ``src/snova_core/snova_rect_api.h``, and ``makefile`` across all 36 AVX2 and GFNI
   directories, confirming ``makefile`` includes ``src/snova_core/drbg.c`` in
   ``SNOVA_CORE_SRC`` / ``ALL_SRC``, ``snova_rect_api.h`` invokes ``randombytes`` directly,
   and ``drbg.c`` omits any ``S.reseed_counter == 0`` guard;
2. compiles unmodified ``Additional_Implementations/AVX2/SNOVA_I_K`` (linking
   ``src/snova_core/drbg.c``) and a guarded temporary copy in ``tempfile.TemporaryDirectory()``;
3. runs ``crypto_sign_keypair`` in fresh child processes without ``randombytes_init`` and
   verifies that both independent runs return ``0`` and emit the byte-identical zero-state
   keypair, whereas distinct seeded controls differ and the ``S.reseed_counter == 0`` guard
   control rejects uninitialized calls (``-1``) and accepts seeded calls (``0``).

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
AVX2_TREE = ROUND3 / "Additional_Implementations/AVX2"
GFNI_TREE = ROUND3 / "Additional_Implementations/GFNI"
SET = "SNOVA_I_K"

CANDIDATE = "SNOVA-18"
EVIDENCE = (
    "All 36 Additional_Implementations/AVX2 (18) and GFNI (18) directories ship byte-identical "
    "makefile (compiling author-written src/snova_core/drbg.c into SNOVA_CORE_SRC and ALL_SRC "
    "for ordinary targets), src/snova_core/snova_rect_api.h (calling randombytes directly), and "
    "src/snova_core/drbg.c (omitting any S.reseed_counter == 0 check on zero-initialized static "
    "AES-256-CTR state). Calling crypto_sign_keypair in fresh processes without randombytes_init "
    "returns 0 and emits the byte-identical zero-state SNOVA_I_K keypair across independent "
    "runs; seeded controls differ and a reseed_counter == 0 guard returns -1."
)

PINNED = {
    "avx2_gfni/makefile": "48046483b3feba6837751fc13f48a1dd901d25179aad0e9bcd4dc8ca8ab4e942",
    "avx2_gfni/drbg.c": "3b35f8eb5e6f7b987784132174ac87bb74a43316b0ff84a93f4d0a0ecd055277",
    "avx2_gfni/drbg.h": "8952984d71a479cf1133b7908056d61e49059d24352d776828f49885fecd1373",
    "avx2_gfni/snova_rect_api.h": "21f577aa22e50ddf88a7fcdab67200198ac167753c7423e5891fff2f8055dacc",
}
EXPECTED_ZERO_STATE_PK_SHA256 = "ccdbc44573fe430f3a3ca25ada4f7deb6e32c3f1ac03c3f9233f18795c2ad97e"
EXPECTED_ZERO_STATE_SK_PREFIX_HEX = "530f8afbc74536b9a963b4f1c4cb738b"

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "snova_core/drbg.h"

static void print_hex(const char *k, const uint8_t *b, size_t n) {
    printf("%s=", k);
    for (size_t i = 0; i < n; ++i) printf("%02x", b[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "uninit") == 0) {
        uint8_t pk[CRYPTO_PUBLICKEYBYTES] = {0};
        uint8_t sk[CRYPTO_SECRETKEYBYTES] = {0};
        int rc = crypto_sign_keypair(pk, sk);
        printf("rc=%d\n", rc);
        print_hex("pk", pk, sizeof(pk));
        print_hex("sk", sk, sizeof(sk));
        return 0;
    }
    if (strcmp(argv[1], "seeded") == 0 && argc >= 3) {
        uint8_t ent[48];
        uint8_t tag = (uint8_t)atoi(argv[2]);
        for (int i = 0; i < 48; ++i) ent[i] = (uint8_t)(tag * 37u + (unsigned)i + 1u);
        randombytes_init(ent, NULL, 256);
        uint8_t pk[CRYPTO_PUBLICKEYBYTES] = {0};
        uint8_t sk[CRYPTO_SECRETKEYBYTES] = {0};
        int rc = crypto_sign_keypair(pk, sk);
        printf("rc=%d\n", rc);
        print_hex("pk", pk, sizeof(pk));
        print_hex("sk", sk, sizeof(sk));
        return 0;
    }
    return 2;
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

    avx2_dirs = sorted(p for p in AVX2_TREE.iterdir() if p.is_dir())
    gfni_dirs = sorted(p for p in GFNI_TREE.iterdir() if p.is_dir())
    core_dirs = [*avx2_dirs, *gfni_dirs]

    mk_hashes = {sha256_file(d / "makefile") for d in core_dirs}
    drbg_c_hashes = {sha256_file(d / "src/snova_core/drbg.c") for d in core_dirs}
    drbg_h_hashes = {sha256_file(d / "src/snova_core/drbg.h") for d in core_dirs}
    rect_api_hashes = {sha256_file(d / "src/snova_core/snova_rect_api.h") for d in core_dirs}

    pinned["avx2_gfni/makefile"] = next(iter(mk_hashes))
    pinned["avx2_gfni/drbg.c"] = next(iter(drbg_c_hashes))
    pinned["avx2_gfni/drbg.h"] = next(iter(drbg_h_hashes))
    pinned["avx2_gfni/snova_rect_api.h"] = next(iter(rect_api_hashes))

    checks["all_36_avx2_gfni_core_drbg_and_makefile_match_pinned"] = (
        len(avx2_dirs) == 18
        and len(gfni_dirs) == 18
        and mk_hashes == {PINNED["avx2_gfni/makefile"]}
        and drbg_c_hashes == {PINNED["avx2_gfni/drbg.c"]}
        and drbg_h_hashes == {PINNED["avx2_gfni/drbg.h"]}
        and rect_api_hashes == {PINNED["avx2_gfni/snova_rect_api.h"]}
    )

    mk_txt = (AVX2_TREE / SET / "makefile").read_text(encoding="utf-8")
    api_txt = (AVX2_TREE / SET / "src/snova_core/snova_rect_api.h").read_text(encoding="utf-8")
    drbg_txt = (AVX2_TREE / SET / "src/snova_core/drbg.c").read_text(encoding="utf-8")

    checks["makefile_includes_drbg_c_in_snova_core_src_for_ordinary_targets"] = (
        "SNOVA_CORE_SRC :=" in mk_txt
        and "src/snova_core/drbg.c" in mk_txt.split("SNOVA_CORE_SRC :=", 1)[1].split("GF16_CORE_SRC", 1)[0]
        and "ALL_SRC := $(SNOVA_CORE_SRC)" in mk_txt
    )
    checks["snova_rect_api_calls_randombytes_directly"] = (
        "int snova_crypto_sign_keypair(uint8_t *pk, uint8_t *sk)" in api_txt
        and "randombytes(seed, SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE);" in api_txt
        and "randombytes(salt, BYTES_SALT);" in api_txt
    )
    checks["drbg_c_omits_reseed_counter_guard"] = (
        "int reseed_counter;" in drbg_txt
        and "reseed_counter == 0" not in drbg_txt
        and "reseed_counter < 1" not in drbg_txt
        and "!S.reseed_counter" not in drbg_txt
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

    drv = work / "driver.c"
    drv.write_text(DRIVER_C, encoding="utf-8")

    avx2_dir = AVX2_TREE / SET
    has_avx2 = host_has_avx2(cc, work)

    # Guarded AVX2 copy: drbg.c checks S.reseed_counter == 0 and snova_rect_api.h checks randombytes() != 0
    guard_src = work / "guarded_avx2"
    shutil.copytree(avx2_dir / "src", guard_src)
    g_drbg = (guard_src / "snova_core/drbg.c").read_text(encoding="utf-8")
    target_drbg = "int randombytes(uint8_t *x, size_t xlen) {\n"
    if g_drbg.count(target_drbg) != 1:
        raise RuntimeError("unexpected randombytes signature in drbg.c")
    (guard_src / "snova_core/drbg.c").write_text(
        g_drbg.replace(target_drbg, target_drbg + "    if (S.reseed_counter == 0) return -1;\n", 1),
        encoding="utf-8",
    )
    g_api = (guard_src / "snova_core/snova_rect_api.h").read_text(encoding="utf-8")
    target_api = "    randombytes(seed, SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE);\n"
    if g_api.count(target_api) != 1:
        raise RuntimeError("unexpected randombytes call in snova_rect_api.h")
    (guard_src / "snova_core/snova_rect_api.h").write_text(
        g_api.replace(target_api, "    if (randombytes(seed, SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE) != 0) return -1;\n", 1),
        encoding="utf-8",
    )

    def avx2_cmd_for(src_root: Path, out_bin: Path) -> list[str]:
        inc = [f"-I{src_root}", f"-I{src_root / 'third_party/shake_xkcp'}"]
        common = [
            cc, "-std=c11", "-O2",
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
                str(src_root / "snova_core/drbg.c"),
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
                str(drv), "-o", str(out_bin),
            ]
        return [
            *common, "-DSNOVA_ARCH_REF=1", *inc,
            str(src_root / "snova_core/snova.c"),
            str(src_root / "snova_core/drbg.c"),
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
            str(drv), "-o", str(out_bin),
        ]

    jobs = [
        ("avx2", avx2_cmd_for(avx2_dir / "src", work / "bin_avx2"), work / "bin_avx2"),
        ("avx2_guarded", avx2_cmd_for(guard_src, work / "bin_avx2_guarded"), work / "bin_avx2_guarded"),
    ]

    def _build(job: tuple[str, list[str], Path]) -> tuple[str, Path]:
        label, cmd, out = job
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"compile {label} failed: {res.stderr}")
        return label, out

    bins: dict[str, Path] = {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        for label, out in pool.map(_build, jobs):
            bins[label] = out

    def run_bin(b: Path, *cli: str) -> dict[str, str]:
        r = subprocess.run([str(b), *cli], capture_output=True, text=True, check=True)
        return parse_kv(r.stdout)

    avx_u1, avx_u2 = run_bin(bins["avx2"], "uninit"), run_bin(bins["avx2"], "uninit")
    zero_pk_sha = hashlib.sha256(bytes.fromhex(avx_u1["pk"])).hexdigest()
    checks["uninit_avx2_drbg_c_two_processes_identical"] = (
        avx_u1["rc"] == "0"
        and avx_u2["rc"] == "0"
        and avx_u1["pk"] == avx_u2["pk"]
        and avx_u1["sk"] == avx_u2["sk"]
        and zero_pk_sha == EXPECTED_ZERO_STATE_PK_SHA256
        and avx_u1["sk"][:32] == EXPECTED_ZERO_STATE_SK_PREFIX_HEX
    )

    s1 = run_bin(bins["avx2"], "seeded", "1")
    s2 = run_bin(bins["avx2"], "seeded", "2")
    checks["control_seeded_keypairs_distinct_and_non_zero_state"] = (
        s1["rc"] == "0" and s2["rc"] == "0" and s1["pk"] != s2["pk"] and s1["pk"] != avx_u1["pk"]
    )

    g_uninit = run_bin(bins["avx2_guarded"], "uninit")
    g_seeded = run_bin(bins["avx2_guarded"], "seeded", "1")
    checks["control_reseed_counter_guard_rejects_uninit_accepts_seeded"] = (
        g_uninit["rc"] == "-1" and g_seeded["rc"] == "0" and g_seeded["pk"] == s1["pk"]
    )

    for k, ok in checks.items():
        if not ok:
            problems.append(f"runtime check failed: {k}")

    details["avx2_arch_used"] = "x86_avx2" if has_avx2 else "ref_fallback"
    details["zero_state_pk_sha256"] = hashlib.sha256(bytes.fromhex(avx_u1["pk"])).hexdigest()
    details["zero_state_sk_prefix_pub_hex"] = avx_u1["sk"][:32]
    details["guarded_uninit_rc"] = int(g_uninit["rc"])
    details["guarded_seeded_rc"] = int(g_seeded["rc"])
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
    with tempfile.TemporaryDirectory(prefix="snova18_") as tmp:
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
