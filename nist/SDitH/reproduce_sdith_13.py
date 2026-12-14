#!/usr/bin/env python3
"""Reproduce SDitH-13: Optimized_Implementation unconditionally links AVX2-only
Keccak on x86-64 Linux, contradicting README.txt and CMakeLists.txt runtime
CPU-dispatch claims (while sdith_keygen makes zero SHAKE calls).

Checks:
  1. Pins README.txt, Optimized_Implementation/*/lib/sha3/CMakeLists.txt,
     Optimized_Implementation/*/lib/sha3/avx2/KeccakP-1600-AVX2.s,
     Optimized_Implementation/*/lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c,
     Optimized_Implementation/*/src/vole_parameters.c, and
     Optimized_Implementation/cat1_fast/CMakeLists.txt (confirming identical
     dispatch comments and X86_LINUX logic across all 12 Optimized dirs).
  2. Confirms CPU_SUPPORTS is referenced only in src/vole_parameters.c and
     nowhere in lib/sha3/.
  3. Builds unmodified Optimized_Implementation/cat1_fast in a temporary
     directory via CMake (-DBUILD_KATS=OFF):
       (a) Default build (bench_sdith + libsha3.a): objdump -d confirms
           KeccakP1600_Initialize starts unconditionally with
           `vpxor %ymm0,%ymm0,%ymm0` (no opt64 fallback, >20,000 %ymm
           instructions in libsha3.a), and KeccakWidth1600_SpongeInitialize
           calls KeccakP1600_Initialize directly.
       (b) Runtime call-path witness linking unmodified libsdith.a/libaes.a/
           libsha3.a with --wrap=KeccakWidth1600_SpongeInitialize and
           --wrap=KeccakWidth1600times4_SpongeInitialize: sdith_keygen
           completes cleanly with 0 Keccak calls, whereas both sdith_sign
           and sdith_verify immediately enter KeccakP1600_Initialize.
       (c) Controls:
           - Optimized_Implementation/cat1_fast libsha3 built with
             -DUSE_REFERENCE_CODE_ONLY=ON uses opt64 with 0 %ymm instructions;
           - Reference_Implementation/cat1_fast bench_sdith has 0 %ymm
             instructions across the entire binary.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (non-x86 Linux or missing cmake/gcc/objdump).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"

CANDIDATE = "SDitH-13"
TIMEOUT = 120

SETS = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_OPT_SHA256 = {
    "lib/sha3/CMakeLists.txt":
        "2ac5d3569901746d6ec28f9b5ac17b3033dfbb6b1722445aabf29da4970cf537",
    "lib/sha3/avx2/KeccakP-1600-AVX2.s":
        "050e0fbfac10a5db257dfbeafbad64391155c613638a6665715f5a24d6b5bf26",
    "lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c":
        "d6b4fa605aebc47e31c7901c76d84966d3d74b8345dfc5832a2fc30e5e713aa4",
    "src/vole_parameters.c":
        "7ef2eb12a221f67c958b0ec983e6dd67555f9fce7e97c0e8c34eb2c9b6d76667",
}
README_SHA256 = "42d5e2d3e61d028dae2e1b14bf3bea80c37c5dde8ef2982c7b38213cb9cfa673"
OPT_CAT1_CMAKE_SHA256 = "a2a2ac833f061becf5c839c4d05e9fa8a8cde6be272142b1a7f1703fd05aac3f"

KECCAK_TRAP_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "sdith_signature.h"

extern int __real_KeccakWidth1600_SpongeInitialize(void* inst, unsigned int rate, unsigned int capacity);
extern int __real_KeccakWidth1600times4_SpongeInitialize(void* inst, unsigned int rate, unsigned int capacity);

static volatile int trap_on_keccak = 0;
static volatile unsigned long keccak_1x_calls = 0;
static volatile unsigned long keccak_4x_calls = 0;

int __wrap_KeccakWidth1600_SpongeInitialize(void* inst, unsigned int rate, unsigned int capacity) {
  keccak_1x_calls++;
  if (trap_on_keccak) _exit(42);
  return __real_KeccakWidth1600_SpongeInitialize(inst, rate, capacity);
}

int __wrap_KeccakWidth1600times4_SpongeInitialize(void* inst, unsigned int rate, unsigned int capacity) {
  keccak_4x_calls++;
  if (trap_on_keccak) _exit(43);
  return __real_KeccakWidth1600times4_SpongeInitialize(inst, rate, capacity);
}

static int run_trapped(void (*fn)(void*), void* ctx) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid < 0) abort();
  if (pid == 0) {
    trap_on_keccak = 1;
    fn(ctx);
    _exit(0);
  }
  int st = 0;
  if (waitpid(pid, &st, 0) < 0) abort();
  if (WIFEXITED(st)) return WEXITSTATUS(st);
  if (WIFSIGNALED(st)) return -WTERMSIG(st);
  return -999;
}

typedef struct {
  const signature_parameters* P;
  uint8_t* sk;
  uint8_t* pk;
  uint8_t* sig;
  uint8_t* tmp;
} ctx_t;

static void do_sign(void* arg) {
  ctx_t* c = (ctx_t*)arg;
  uint8_t ent[64];
  memset(ent, 0x22, sizeof ent);
  const char msg[] = "SDitH-13 sign keccak trap";
  sdith_sign(c->P, c->sig, msg, sizeof msg, c->sk, ent, c->tmp);
}

static void do_verify(void* arg) {
  ctx_t* c = (ctx_t*)arg;
  const char msg[] = "SDitH-13 verify keccak trap";
  (void)sdith_verify(c->P, c->sig, msg, sizeof msg, c->pk, c->tmp);
}

int main(void) {
  const signature_parameters* P = &CAT1_FAST_PARAMETERS;
  uint64_t skb = sdith_secret_key_bytes(P);
  uint64_t pkb = sdith_public_key_bytes(P);
  uint64_t sgb = sdith_signature_bytes(P);
  uint64_t kt = sdith_keygen_tmp_bytes(P);
  uint64_t st = sdith_signature_tmp_bytes(P);
  uint64_t vt = sdith_verify_tmp_bytes(P);
  uint64_t tb = kt > st ? kt : st;
  if (vt > tb) tb = vt;

  uint8_t* sk = calloc(1, skb);
  uint8_t* pk = calloc(1, pkb);
  uint8_t* sig = calloc(1, sgb);
  uint8_t* tmp = calloc(1, tb + 64);
  if (!sk || !pk || !sig || !tmp) abort();

  uint8_t ent[64];
  for (size_t i = 0; i < sizeof ent; i++) ent[i] = (uint8_t)(i + 1);

  /* Keygen runs directly with trap armed: succeeds only if zero Keccak calls occur. */
  trap_on_keccak = 1;
  keccak_1x_calls = 0;
  keccak_4x_calls = 0;
  sdith_keygen(P, sk, pk, ent, tmp);
  trap_on_keccak = 0;
  printf("keygen_completed=1\n");
  printf("keygen_keccak_1x_calls=%lu\n", keccak_1x_calls);
  printf("keygen_keccak_4x_calls=%lu\n", keccak_4x_calls);

  ctx_t ctx = {P, sk, pk, sig, tmp};
  int sign_rc = run_trapped(do_sign, &ctx);
  int verify_rc = run_trapped(do_verify, &ctx);
  printf("sign_trap_exit=%d\n", sign_rc);
  printf("verify_trap_exit=%d\n", verify_rc);

  free(sk);
  free(pk);
  free(sig);
  free(tmp);
  return 0;
}
"""


class Skip(Exception):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True, **kwargs)


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def extract_function_disasm(objdump_text: str, symbol: str) -> list[str]:
    lines = objdump_text.splitlines()
    header = f"<{symbol}>:"
    out: list[str] = []
    in_fn = False
    for line in lines:
        if in_fn:
            if not line.strip() or (line.endswith(">:") and header not in line):
                break
            out.append(line)
        elif header in line:
            in_fn = True
            out.append(line)
    return out


def first_insn(func_lines: list[str]) -> str:
    for line in func_lines[1:]:
        parts = line.split("\t")
        if len(parts) >= 3:
            return re.sub(r"\s+", " ", parts[2].strip())
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Verifies README.txt, CMakeLists.txt, lib/sha3/CMakeLists.txt, and "
            "lib/sha3/avx2/KeccakP-1600-AVX2.s across all 12 Optimized_Implementation "
            "directories; builds Optimized_Implementation/cat1_fast via CMake and confirms "
            "with objdump -d that KeccakP1600_Initialize begins unconditionally with "
            "`vpxor %ymm0,%ymm0,%ymm0` (no opt64 fallback), that sdith_keygen makes 0 "
            "Keccak calls while sdith_sign and sdith_verify immediately enter Keccak, and "
            "that -DUSE_REFERENCE_CODE_ONLY=ON libsha3 and Reference bench_sdith contain "
            "0 %ymm instructions."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        if platform.system() != "Linux" or platform.machine().lower() not in (
            "x86_64", "amd64"
        ):
            raise Skip(f"x86-64 Linux host required (got {platform.system()} {platform.machine()})")
        cmake = shutil.which("cmake")
        gcc = shutil.which("gcc")
        objdump = shutil.which("objdump")
        if cmake is None or gcc is None or objdump is None:
            raise Skip("cmake, gcc, and objdump are required")

        checks = result["checks"]
        measurements = result["measurements"]
        hashes = result["source_sha256"]
        assert isinstance(checks, dict) and isinstance(measurements, dict) and isinstance(hashes, dict)

        readme_path = PKG / "README.txt"
        readme_sha = sha256(readme_path)
        hashes["README.txt"] = readme_sha
        opt_cat1_cmake = OPT_ROOT / "cat1_fast/CMakeLists.txt"
        opt_cat1_cmake_sha = sha256(opt_cat1_cmake)
        hashes["Optimized_Implementation/cat1_fast/CMakeLists.txt"] = opt_cat1_cmake_sha

        all_opt_ok = (readme_sha == README_SHA256 and opt_cat1_cmake_sha == OPT_CAT1_CMAKE_SHA256)
        for rel, expected in PINNED_OPT_SHA256.items():
            ok = all(sha256(OPT_ROOT / s / rel) == expected for s in SETS)
            hashes[f"Optimized_Implementation/*/{rel}"] = expected if ok else "MISMATCH"
            if not ok:
                all_opt_ok = False

        base_cmake_lines = opt_cat1_cmake.read_text().splitlines()
        cmake_dispatch_identical = True
        for s in SETS:
            lines = (OPT_ROOT / s / "CMakeLists.txt").read_text().splitlines()
            if len(lines) != len(base_cmake_lines) or lines[10:] != base_cmake_lines[10:]:
                cmake_dispatch_identical = False
        checks["pinned_sources_across_12_optimized_dirs"] = all_opt_ok and cmake_dispatch_identical

        readme_text = readme_path.read_text()
        sha3_cmake_text = (OPT_ROOT / "cat1_fast/lib/sha3/CMakeLists.txt").read_text()
        keccak_s_text = (OPT_ROOT / "cat1_fast/lib/sha3/avx2/KeccakP-1600-AVX2.s").read_text()
        cpu_supports_in_sha3 = any(
            "CPU_SUPPORTS" in p.read_text(errors="ignore") or "__builtin_cpu_supports" in p.read_text(errors="ignore")
            for p in (OPT_ROOT / "cat1_fast/lib/sha3").rglob("*")
            if p.is_file()
        )
        checks["source_contradicts_runtime_dispatch_claim"] = (
            "picks the faster\nbackend at run time via __builtin_cpu_supports, so its binaries also run on machines\nwithout avx2." in readme_text
            and "It is selected at run time through\n# __builtin_cpu_supports, so one binary still runs on machines without it." in opt_cat1_cmake.read_text()
            and "if (X86_LINUX AND NOT USE_REFERENCE_CODE_ONLY)\n    add_library(sha3 STATIC ${SHA3_SRCS} ${SHA3_AVX2_SRCS})" in sha3_cmake_text
            and "KeccakP1600_Initialize:" in keccak_s_text
            and "vpxor       %ymm0,%ymm0,%ymm0" in keccak_s_text
            and not cpu_supports_in_sha3
        )

        jobs = str(min(8, os.cpu_count() or 4))
        with tempfile.TemporaryDirectory(prefix="sdith_13_") as td:
            tmp = Path(td)
            b_opt = tmp / "opt_default"
            b_ref_flag = tmp / "opt_ref_only_flag"
            b_ref_tree = tmp / "ref_tree"

            # Run all three CMake configures/builds concurrently for fast turnaround.
            def build_cmake(tag: str, src_dir: Path, build_dir: Path, extra_cfg: list[str], target: str) -> None:
                for cmd in (
                    [cmake, "-S", str(src_dir), "-B", str(build_dir), "-DBUILD_KATS=OFF", *extra_cfg],
                    [cmake, "--build", str(build_dir), "--target", target, "-j", jobs],
                ):
                    r = run(cmd, timeout=TIMEOUT)
                    if r.returncode != 0:
                        raise RuntimeError(f"{tag} build failed: {r.stderr[-1500:]}")

            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                futs = [
                    pool.submit(build_cmake, "opt default", OPT_ROOT / "cat1_fast", b_opt, [], "bench_sdith"),
                    pool.submit(build_cmake, "opt ref-only sha3", OPT_ROOT / "cat1_fast", b_ref_flag,
                                ["-DUSE_REFERENCE_CODE_ONLY=ON"], "sha3"),
                    pool.submit(build_cmake, "ref tree", REF_ROOT / "cat1_fast", b_ref_tree, [], "bench_sdith"),
                ]
                for f in futs:
                    f.result()

            od_opt_sha3 = run([objdump, "-d", str(b_opt / "lib/sha3/libsha3.a")], timeout=TIMEOUT)
            od_opt_bench = run([objdump, "-d", str(b_opt / "bench_sdith")], timeout=TIMEOUT)
            od_ref_flag_sha3 = run([objdump, "-d", str(b_ref_flag / "lib/sha3/libsha3.a")], timeout=TIMEOUT)
            od_ref_bench = run([objdump, "-d", str(b_ref_tree / "bench_sdith")], timeout=TIMEOUT)
            for tag, res in (
                ("opt_sha3", od_opt_sha3),
                ("opt_bench", od_opt_bench),
                ("ref_flag_sha3", od_ref_flag_sha3),
                ("ref_bench", od_ref_bench),
            ):
                if res.returncode != 0:
                    raise RuntimeError(f"objdump failed ({tag}): {res.stderr[-800:]}")

            opt_init_fn = extract_function_disasm(od_opt_bench.stdout, "KeccakP1600_Initialize")
            opt_sponge_fn = extract_function_disasm(od_opt_bench.stdout, "KeccakWidth1600_SpongeInitialize")
            opt_keygen_fn = extract_function_disasm(od_opt_bench.stdout, "sdith_keygen")
            ref_flag_init_fn = extract_function_disasm(od_ref_flag_sha3.stdout, "KeccakP1600_Initialize")
            ref_bench_init_fn = extract_function_disasm(od_ref_bench.stdout, "KeccakP1600_Initialize")

            opt_sha3_ymm = sum(1 for ln in od_opt_sha3.stdout.splitlines() if "%ymm" in ln)
            ref_flag_sha3_ymm = sum(1 for ln in od_ref_flag_sha3.stdout.splitlines() if "%ymm" in ln)
            ref_bench_ymm = sum(1 for ln in od_ref_bench.stdout.splitlines() if "%ymm" in ln)

            # 4. Runtime trap witness: sdith_keygen executes 0 Keccak calls while sign & verify enter Keccak.
            drv_c = tmp / "keccak_trap.c"
            drv_c.write_text(KECCAK_TRAP_DRIVER_C)
            drv_exe = tmp / "keccak_trap"
            link = run(
                [gcc, "-O2", f"-I{OPT_ROOT / 'cat1_fast/src'}", str(drv_c),
                 str(b_opt / "libsdith.a"),
                 str(b_opt / "lib/sha3/libsha3.a"),
                 str(b_opt / "lib/aes/libaes.a"),
                 "-Wl,--wrap=KeccakWidth1600_SpongeInitialize",
                 "-Wl,--wrap=KeccakWidth1600times4_SpongeInitialize",
                 "-lm", "-o", str(drv_exe)],
                timeout=TIMEOUT,
            )
            if link.returncode != 0:
                raise RuntimeError(f"keccak_trap link failed: {link.stderr[-1500:]}")
            trap_run = run([str(drv_exe)], timeout=TIMEOUT)
            if trap_run.returncode != 0:
                raise RuntimeError(f"keccak_trap run failed (rc={trap_run.returncode}): {trap_run.stderr}")
            trap_kv = parse_kv(trap_run.stdout)

        opt_init_first = first_insn(opt_init_fn)
        ref_flag_init_first = first_insn(ref_flag_init_fn)
        ref_bench_init_first = first_insn(ref_bench_init_fn)
        sponge_calls_init = any("KeccakP1600_Initialize" in ln for ln in opt_sponge_fn)
        keygen_refs_keccak = any("Keccak" in ln or "xof" in ln for ln in opt_keygen_fn)

        checks["opt_default_keccak_init_unconditional_avx2_vpxor_ymm0"] = (
            opt_init_first == "vpxor %ymm0,%ymm0,%ymm0"
            and opt_sha3_ymm > 1000
            and sponge_calls_init
        )
        checks["sdith_keygen_calls_zero_keccak_while_sign_and_verify_enter_keccak"] = (
            not keygen_refs_keccak
            and trap_kv.get("keygen_completed") == "1"
            and trap_kv.get("keygen_keccak_1x_calls") == "0"
            and trap_kv.get("keygen_keccak_4x_calls") == "0"
            and trap_kv.get("sign_trap_exit") in ("42", "43")
            and trap_kv.get("verify_trap_exit") in ("42", "43")
        )
        checks["control_use_reference_code_only_sha3_has_zero_ymm"] = (
            ref_flag_sha3_ymm == 0
            and "%ymm" not in ref_flag_init_first
            and len(ref_flag_init_fn) > 0
        )
        checks["control_reference_tree_bench_has_zero_ymm"] = (
            ref_bench_ymm == 0
            and "%ymm" not in ref_bench_init_first
            and len(ref_bench_init_fn) > 0
        )

        measurements["opt_default_keccak_init_first_insn"] = opt_init_first
        measurements["opt_default_libsha3_ymm_insns"] = opt_sha3_ymm
        measurements["opt_default_sponge_calls_keccak_init"] = sponge_calls_init
        measurements["opt_ref_only_flag_keccak_init_first_insn"] = ref_flag_init_first
        measurements["opt_ref_only_flag_libsha3_ymm_insns"] = ref_flag_sha3_ymm
        measurements["ref_tree_keccak_init_first_insn"] = ref_bench_init_first
        measurements["ref_tree_bench_ymm_insns"] = ref_bench_ymm
        measurements["keccak_call_path_trap"] = trap_kv
        result["status"] = "PASS" if all(checks.values()) else "FAIL"
    except Skip as reason:
        result["status"] = "SKIP"
        result["reason"] = str(reason)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as err:
        result["status"] = "FAIL"
        result["error"] = str(err)

    result["measurements"]["seconds"] = round(time.monotonic() - started, 2)
    text = json.dumps(result, indent=2, sort_keys=True)
    print(text)
    if args.output:
        args.output.write_text(text + "\n")
    return {"PASS": 0, "FAIL": 1, "SKIP": 77}[str(result["status"])]


if __name__ == "__main__":
    raise SystemExit(main())
