#!/usr/bin/env python3
"""Reproduce SDitH-1: portable reference backend secret-dependent cipher tables
and measured division-branch timing channel at rsd.c:63.

Checks:
  1. All 12 Reference_Implementation parameter directories: pinned SHA-256 hashes
     and source anchors for AES-128/Rijndael-256 secret-indexed tables in keygen
     and signing, div_rem_u32_ct_ref secret branch at ct_utils.c:33 and sampling
     call site at rsd.c:63, harness backend selection, and supplied AVX2 helpers.
  2. Shipped CMake Release (-DBUILD_KATS=OFF) object-code check on x86-64 Linux:
     objdump confirms div_rem_u32_ct_ref in libsdith.a retains a secret cmp+jb
     conditional branch under gcc (and clang if present), whereas the branch-free
     value-barrier control (NC) removes the secret branch.
  3. Measured fixed-vs-random crypto_sign_keypair timing witness on x86-64 Linux
     pinned to a single CPU via os.sched_getaffinity/os.sched_setaffinity
     (rdtsc/lfence, pooled 95th-percentile crop, Welch t-test, 2 independent seeds):
     - S63 (only rsd.c:63 branchy; rsd.c:264 branch-free): |t_crop95| > 4.5 in both seeds,
     - NC (both call sites branch-free via value barrier, still running AES T-tables
       on sk_seed): |t_crop95| < 4.5 in both seeds,
     - PC (NC + injected secret branch): |t_crop95| > 4.5 in both seeds.

No witness map or key recovery is performed from timings.
Default timing mode requires Linux single-CPU affinity pinning
(os.sched_getaffinity/os.sched_setaffinity); if pinning is unavailable or fails,
the script exits 77 (SKIP) instead of running unpinned.
Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing prerequisites or unavailable CPU pinning).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HERE = Path(__file__).resolve().parent
REF = HERE / "submission/submission_package/Reference_Implementation"
OPT = HERE / "submission/submission_package/Optimized_Implementation"
TABLE_SHA256 = "20e926127ce2b6ee0e53edbe8efdbd8f744ba8a1fdaaff3d778218e0a3e46607"
CT_UTILS_SHA256 = "eebc30587162374c4070be707ab6d0f07e2af5d3f23ae673144659728b5b43ed"
RSD_SHA256 = "82241402285599d2ad7e516819e6c7eca5a631b90dfd6bf455c8a22d2ea56ceb"
PRNG_SHA256 = "aa8b9d804759c70cf2f26391daa02b6a97e8c235b81af208cd6c86e473758322"
VOLE_SHA256 = "b863e22da0eade81b8184425d9b658fe4afc6dd890766a184ce2d7dfdc33b1f3"
SIGNATURE_SHA256 = "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec"

TIMING_SEEDS = ("0x4D31A001", "0x4D31A002")
TIMING_N = 40000
PC_INJECT_ITERS = 300
T_THRESHOLD = 4.5

BRANCH_OLD = (
    "    if (rem >= public_d) {\n"
    "      rem -= public_d;\n"
    "      quo |= (uint32_t)1 << i;\n"
    "    }\n"
)
BRANCH_NEW = (
    "    uint64_t mask = -((((rem - (uint64_t)public_d) >> 63) ^ 1));  /* ~0 iff rem >= d */\n"
    '    __asm__("" : "+r"(mask));\n'
    "    rem -= (uint64_t)public_d & mask;\n"
    "    quo |= (uint32_t)(mask & 1) << i;\n"
)

TIMING_DRIVER = r"""
/* dudect-style fixed-vs-random timing driver for SDitH crypto_sign_keypair.
 * rdtsc fenced with lfence; classes interleaved in random order; pooled top-5%
 * crop; Welch t-test. Class 0 = fixed sk_seed, class 1 = fresh random sk_seed;
 * public pk_seed is identical across both classes. Own keys only; no recovery. */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "sdith_signature.h"

static inline uint64_t cyc(void) {
  uint32_t lo, hi;
  __asm__ __volatile__("lfence\n\trdtsc\n\tlfence" : "=a"(lo), "=d"(hi) :: "memory");
  return ((uint64_t)hi << 32) | lo;
}

static uint64_t sm_state;
static uint64_t sm64(void) {
  uint64_t z = (sm_state += UINT64_C(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return z ^ (z >> 31);
}
static void rbytes(uint8_t *p, size_t n) {
  while (n) {
    uint64_t v = sm64();
    size_t k = n < 8 ? n : 8;
    memcpy(p, &v, k);
    p += k;
    n -= k;
  }
}

#define ENT_MAX 64
static uint8_t ent_pub[ENT_MAX / 2], sk_fixed[ENT_MAX / 2], sk_rand[ENT_MAX / 2], ent[ENT_MAX];
static size_t LB;
static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];

int randombytes(unsigned char *x, unsigned long long n) {
  memcpy(x, ent, (size_t)n);
  return 0;
}

static void tgt_setup(void) {
  LB = (size_t)sdith_keygen_entropy_bytes(&SIGNATURE_PARAMS) / 2;
  if (2 * LB > ENT_MAX) abort();
  rbytes(ent_pub, LB);
  rbytes(sk_fixed, LB);
}

static void tgt_prepare(int cls) {
  rbytes(sk_rand, LB);
  memcpy(ent, ent_pub, LB);
  memcpy(ent + LB, cls ? sk_rand : sk_fixed, LB);
}

static void __attribute__((noinline)) inj_work(int k) {
  volatile uint64_t x = 0;
  for (int j = 0; j < k; j++) x += (uint64_t)j * x + 1;
}

static int cmpu64(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return x < y ? -1 : x > y;
}

static double welch_t(const uint64_t *c, const uint8_t *cls, size_t n, uint64_t thr,
                      double mean[2], size_t cnt[2]) {
  double s[2] = {0.0, 0.0}, q[2] = {0.0, 0.0};
  cnt[0] = cnt[1] = 0;
  for (size_t i = 0; i < n; i++) {
    if (c[i] > thr) continue;
    double x = (double)c[i];
    s[cls[i]] += x;
    q[cls[i]] += x * x;
    cnt[cls[i]]++;
  }
  double v[2];
  for (int k = 0; k < 2; k++) {
    mean[k] = cnt[k] ? s[k] / cnt[k] : 0.0;
    v[k] = cnt[k] > 1 ? (q[k] - cnt[k] * mean[k] * mean[k]) / (cnt[k] - 1) : 0.0;
  }
  if (!cnt[0] || !cnt[1]) return 0.0;
  double se = sqrt(v[0] / cnt[0] + v[1] / cnt[1]);
  return se > 0.0 ? (mean[0] - mean[1]) / se : 0.0;
}

static uint64_t pct95(const uint64_t *c, size_t n) {
  uint64_t *t = malloc(n * sizeof *t);
  if (!t) abort();
  memcpy(t, c, n * sizeof *t);
  qsort(t, n, sizeof *t, cmpu64);
  uint64_t r = t[(size_t)(0.95 * (double)(n - 1))];
  free(t);
  return r;
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  size_t N = strtoull(argv[1], 0, 0);
  sm_state = strtoull(argv[2], 0, 0);
  int inject = argc > 3 ? atoi(argv[3]) : 0;
  uint64_t *c = malloc(N * sizeof *c);
  uint8_t *cls = malloc(N);
  if (!c || !cls) return 3;
  tgt_setup();
  size_t warm = N / 50 + 10;
  for (size_t i = 0; i < warm; i++) {
    tgt_prepare((int)(sm64() & 1));
    crypto_sign_keypair(pk, sk);
  }
  for (size_t i = 0; i < N; i++) {
    int k = (int)(sm64() & 1);
    tgt_prepare(k);
    uint64_t t0 = cyc();
    crypto_sign_keypair(pk, sk);
    if (inject && (ent[LB] & 1)) inj_work(inject);
    uint64_t t1 = cyc();
    c[i] = t1 - t0;
    cls[i] = (uint8_t)k;
  }
  double m[2], mr[2];
  size_t cnt[2], cntr[2];
  uint64_t thr = pct95(c, N);
  double t95 = welch_t(c, cls, N, thr, m, cnt);
  double traw = welch_t(c, cls, N, UINT64_MAX, mr, cntr);
  printf("{\"n_fixed\":%zu,\"n_random\":%zu,\"crop95_thr\":%llu,"
         "\"mean_fixed\":%.1f,\"mean_random\":%.1f,\"diff\":%.1f,"
         "\"t_crop95\":%.2f,\"t_raw\":%.2f}\n",
         cnt[0], cnt[1], (unsigned long long)thr, m[0], m[1], m[0] - m[1], t95, traw);
  free(c);
  free(cls);
  return 0;
}
"""


class Skip(Exception):
    pass


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd, timeout=300, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
    if r.returncode:
        raise RuntimeError(f"command failed ({r.returncode}): {' '.join(map(str, cmd))}\n{r.stdout}{r.stderr}")
    return r


def emit(result: dict, output: Path | None) -> None:
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(encoded)
    print(encoded, end="")


def find_host_compiler(name: str, require_x86_64: bool) -> str | None:
    cands: list[str] = []
    for path_hint in ("/usr/bin", None):
        p = shutil.which(name, path=path_hint) if path_hint else shutil.which(name)
        if p and p not in cands:
            cands.append(p)
    for p in cands:
        if not require_x86_64:
            return p
        r = subprocess.run([p, "--version"], capture_output=True, text=True, timeout=15)
        dm = subprocess.run([p, "-dumpmachine"], capture_output=True, text=True, timeout=15)
        info = (r.stdout + "\n" + dm.stdout).lower()
        if r.returncode == 0 and any(tok in info for tok in ("x86_64", "amd64")):
            return p
    return None


def patch_variant(src: Path, variant: str) -> None:
    ct = src / "src/ct_utils.c"
    rsd = src / "src/rsd.c"
    s = ct.read_text()
    if s.count(BRANCH_OLD) != 1:
        raise RuntimeError("expected unique division branch in ct_utils.c")
    if variant == "nc":
        s = s.replace(BRANCH_OLD, BRANCH_NEW, 1)
    elif variant == "s63":
        start = s.index("EXPORT void div_rem_u32_ct_ref(")
        end = s.index("\n}\n", start) + 3
        fn = s[start:end].replace("EXPORT void div_rem_u32_ct_ref(", "void div_rem_u32_ct_barrier(", 1)
        fn = fn.replace(BRANCH_OLD, BRANCH_NEW, 1)
        s = s[:end] + "\n" + fn + s[end:]
        r = rsd.read_text()
        call = "      vole_params->ct.div_rem_u32(&si, &sij, si, (uint32_t)arj);\n"
        repl = "      div_rem_u32_ct_barrier(&si, &sij, si, (uint32_t)arj);\n"
        if r.count(call) != 1:
            raise RuntimeError("expected unique rsd.c:264 division call")
        r = r.replace(call, repl, 1)
        inc = r.index("\n", r.rindex("#include")) + 1
        decl = "void div_rem_u32_ct_barrier(uint32_t* q, uint32_t* r, uint32_t secret_n, uint32_t public_d);\n"
        r = r[:inc] + decl + r[inc:]
        rsd.write_text(r)
    else:
        raise ValueError(f"unknown variant {variant}")
    ct.write_text(s)


def build_cmake_libsdith(
    work: Path,
    name: str,
    cc: str,
    cmake: str,
    make_bin: str,
    variant: str | None,
    build_deps: bool,
    jobs: int,
) -> tuple[Path, Path, Path]:
    src = work / f"cm_src_{name}"
    shutil.copytree(REF / "cat1_fast", src)
    if variant is not None:
        patch_variant(src, variant)
    bld = work / f"cm_bld_{name}"
    bld.mkdir()
    env = {**os.environ, "CC": cc}
    run([cmake, "-DBUILD_KATS=OFF", str(src)], cwd=bld, env=env, timeout=120)
    target = "sdith" if build_deps else "sdith/fast"
    run([make_bin, f"-j{jobs}", target], cwd=bld, env=env, timeout=180)
    return src, bld, bld / "libsdith.a"


def link_timing_driver(
    work: Path,
    name: str,
    cc: str,
    src: Path,
    bld: Path,
    libsdith: Path,
    deps_bld: Path,
) -> Path:
    drv_c = work / "timing_driver.c"
    inc = [
        f"-I{src}/src", f"-I{src}/generator",
        f"-I{src}/lib/sha3", f"-I{src}/lib/sha3/opt64", f"-I{src}/lib/aes",
    ]
    sign_o = bld / "sign.o"
    drv_o = bld / "drv.o"
    exe = work / f"kg_{name}"
    run([cc, "-O3", "-g3", "-Wall", "-Werror", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
         *inc, "-c", str(src / "generator/sign.c"), "-o", str(sign_o)], timeout=120)
    run([cc, "-O2", *inc, "-c", str(drv_c), "-o", str(drv_o)], timeout=120)
    run([cc, str(drv_o), str(sign_o), str(libsdith),
         str(deps_bld / "lib/sha3/libsha3.a"), str(deps_bld / "lib/aes/libaes.a"),
         "-lm", "-o", str(exe)], timeout=120)
    return exe


def inspect_divrem_objdump(objdump: str, archive: Path) -> dict[str, object]:
    r = run([objdump, "-d", "--no-show-raw-insn", "--disassemble=div_rem_u32_ct_ref", str(archive)], timeout=60)
    insns: list[tuple[str, str, str]] = []
    in_fn = False
    for line in r.stdout.splitlines():
        if re.match(r"^[0-9a-f]+ <div_rem_u32_ct_ref>:$", line):
            in_fn = True
            continue
        if in_fn:
            if not line.strip() or re.match(r"^[0-9a-f]+ <.*>:$", line):
                break
            m = re.match(r"^\s*([0-9a-f]+):\s+([a-z0-9]+)\s*(.*)$", line)
            if m:
                insns.append((m.group(1), m.group(2), m.group(3).strip()))
    jcc_re = re.compile(r"^j(?!mp)[a-z]+$")
    cmp_jcc_ops = {"jb", "jae", "jl", "jge", "jbe", "ja", "jg", "jle", "jc", "jnc"}
    all_jcc: list[str] = []
    secret_cmp_branches: list[str] = []
    for idx, (addr, op, ops) in enumerate(insns):
        if jcc_re.match(op):
            all_jcc.append(f"{addr}: {op} {ops}".strip())
            if op in cmp_jcc_ops:
                for k in range(idx - 1, max(-1, idx - 4), -1):
                    kop = insns[k][1]
                    if kop == "cmp":
                        secret_cmp_branches.append(
                            f"{insns[k][0]}: {kop} {insns[k][2]} ; {addr}: {op} {ops}".strip()
                        )
                        break
                    if not kop.startswith(("mov", "lea")):
                        break
    return {
        "insn_count": len(insns),
        "all_jcc_count": len(all_jcc),
        "all_jcc": all_jcc,
        "secret_cmp_branch_count": len(secret_cmp_branches),
        "secret_cmp_branches": secret_cmp_branches,
        "has_secret_branch": bool(secret_cmp_branches),
    }


def select_pinned_cpu() -> int:
    if not hasattr(os, "sched_getaffinity") or not hasattr(os, "sched_setaffinity"):
        raise Skip(
            "Linux CPU affinity pinning unavailable "
            "(missing os.sched_getaffinity/os.sched_setaffinity)"
        )
    try:
        orig_affinity = os.sched_getaffinity(0)
    except OSError as exc:
        raise Skip(f"CPU affinity discovery failed: {exc}") from exc
    if not orig_affinity:
        raise Skip("CPU affinity discovery returned no usable CPUs")
    cpus = sorted(orig_affinity)
    pin_cpu = int(cpus[os.getpid() % len(cpus)])
    try:
        os.sched_setaffinity(0, {pin_cpu})
        applied = os.sched_getaffinity(0)
    except OSError as exc:
        raise Skip(f"CPU affinity pinning to CPU {pin_cpu} failed: {exc}") from exc
    finally:
        try:
            os.sched_setaffinity(0, set(orig_affinity))
        except OSError:
            pass
    if applied != {pin_cpu}:
        raise Skip(
            f"CPU affinity pinning to CPU {pin_cpu} did not take effect "
            f"(got {sorted(applied) if applied else applied})"
        )
    return pin_cpu


def run_timing(exe: Path, n_calls: int, seed: str, inject: int, pin_cpu: int) -> dict[str, object]:
    if not isinstance(pin_cpu, int) or isinstance(pin_cpu, bool):
        raise Skip("timing requires a single pinned CPU integer")
    if not hasattr(os, "sched_getaffinity") or not hasattr(os, "sched_setaffinity"):
        raise Skip(
            "Linux CPU affinity pinning unavailable "
            "(missing os.sched_getaffinity/os.sched_setaffinity)"
        )
    cmd = [str(exe), str(n_calls), seed]
    if inject > 0:
        cmd.append(str(inject))

    preexec_err: list[BaseException] = []

    def preexec() -> None:
        try:
            os.sched_setaffinity(0, {pin_cpu})
            if os.sched_getaffinity(0) != {pin_cpu}:
                raise OSError(f"CPU affinity pinning to CPU {pin_cpu} did not take effect")
        except OSError as exc:
            preexec_err.append(exc)
            raise

    t0 = time.monotonic()
    try:
        r = run(cmd, timeout=120, preexec_fn=preexec)
    except OSError as exc:
        if preexec_err:
            raise Skip(
                f"CPU affinity pinning to CPU {pin_cpu} failed in timing subprocess: {exc}"
            ) from exc
        raise
    except subprocess.SubprocessError as exc:
        if type(exc) is subprocess.SubprocessError and "preexec_fn" in str(exc):
            raise Skip(
                f"CPU affinity pinning to CPU {pin_cpu} failed in timing subprocess: {exc}"
            ) from exc
        raise
    data = json.loads(r.stdout.strip().splitlines()[-1])
    data["seed"] = seed
    data["n_calls"] = n_calls
    data["inject_iters"] = inject
    data["pinned_cpu"] = pin_cpu
    data["elapsed_s"] = round(time.monotonic() - t0, 2)
    return data


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    parser.add_argument("--skip-timing", action="store_true",
                        help="skip shipped CMake Release objdump and x86-64 timing checks")
    args = parser.parse_args()
    t0 = time.monotonic()

    try:
        is_linux_x86_64 = (
            platform.system() == "Linux"
            and platform.machine().lower() in {"x86_64", "amd64"}
        )
        gcc = find_host_compiler("gcc", require_x86_64=True) if is_linux_x86_64 else None
        clang = find_host_compiler("clang", require_x86_64=True) if is_linux_x86_64 else None
        cmake = shutil.which("cmake")
        make_bin = shutil.which("make")
        objdump = shutil.which("objdump")

        pin_cpu: int | None = None
        if not args.skip_timing:
            missing = []
            if not is_linux_x86_64:
                missing.append(f"x86-64 Linux (host={platform.system()}/{platform.machine()})")
            if not gcc:
                missing.append("gcc")
            if not cmake:
                missing.append("cmake")
            if not make_bin:
                missing.append("make")
            if not objdump:
                missing.append("objdump")
            if missing:
                raise Skip("missing timing prerequisites: " + ", ".join(missing))
            pin_cpu = select_pinned_cpu()

        tables = sorted(REF.glob("*/lib/aes/aes_ansi_littleendian_ref.c"))
        utils = sorted(REF.glob("*/src/ct_utils.c"))
        rsds = sorted(REF.glob("*/src/rsd.c"))
        prngs = sorted(REF.glob("*/src/sdith_prng.c"))
        voles = sorted(REF.glob("*/src/vole_expansion.c"))
        signatures = sorted(REF.glob("*/src/sdith_signature.c"))
        makefile = (HERE / "Makefile").read_text()

        checks: dict[str, bool] = {
            "12_reference_variants": len(tables) == len(utils) == len(rsds) == len(prngs) == len(voles) == len(signatures) == 12,
            "table_sources_pinned": bool(tables) and all(sha(path) == TABLE_SHA256 for path in tables),
            "secret_indexed_cipher_tables": bool(tables) and all(
                "Te0[s0 & 0xff]" in path.read_text() and "Te4[(temp >> 24)" in path.read_text()
                for path in tables
            ),
            "secret_seed_used_as_cipher_key": bool(prngs) and all(
                "aes128_key_schedule_x1_ref(s->rk, sk_seed)" in path.read_text()
                and "rijndael256_key_schedule_x1_ref(s->rk, sk_seed)" in path.read_text()
                for path in prngs
            ),
            "signing_root_seed_enters_prover_tree": bool(signatures) and all(
                sha(path) == SIGNATURE_SHA256
                and "memcpy(root_seed, ((uint8_t*)entropy) + par.lambda_bytes" in path.read_text()
                and "prover_generate_midsize_grey_vole_from_seeds_bfs_ct_ref" in path.read_text()
                for path in signatures
            ),
            "signing_tree_schedules_secret_nodes_and_leaves": bool(prngs) and bool(voles) and all(
                sha(path) == PRNG_SHA256
                and "aes128_key_schedule_x1_ref(extended_seed_out, seed128)" in path.read_text()
                and "ggm_seed_rng_lr_ext_cat1_aes128_ref" in path.read_text()
                for path in prngs
            ) and all(
                sha(path) == VOLE_SHA256
                and "vole_params->extend_leaf_seed_4x(out_ext_seed" in path.read_text()
                and "vole_params->ggm_extseed_rng_commit(out_commit" in path.read_text()
                and "vole_params->vole_extseed_rng(tmp_r" in path.read_text()
                for path in voles
            ),
            "secret_division_branch": bool(utils) and all(
                sha(path) == CT_UTILS_SHA256 and "if (rem >= public_d)" in path.read_text()
                for path in utils
            ),
            "rsd_63_sampling_division_pinned": bool(rsds) and all(
                sha(path) == RSD_SHA256
                and "vole_params->ct.div_rem_u32(&quo, &solution[i], pos, npw);" in path.read_text()
                for path in rsds
            ),
            "harness_forces_reference_backend": makefile.count("-DONLY_REF_IMPLEMENTATION") == 12,
            "optimized_hardened_helpers_present": len(list(OPT.glob("*/src/ct_utils_avx2.c"))) == 12,
        }

        measurements: dict[str, object] = {}
        if not args.skip_timing:
            assert gcc and cmake and make_bin and objdump
            assert isinstance(pin_cpu, int) and not isinstance(pin_cpu, bool)
            ncpu = os.cpu_count() or 4
            sub_jobs = max(2, min(8, ncpu // 3))
            with tempfile.TemporaryDirectory(prefix="sdith-1-") as tmp:
                work = Path(tmp)
                (work / "timing_driver.c").write_text(TIMING_DRIVER)

                cm_built: dict[str, tuple[Path, Path, Path]] = {}
                cm_exes: dict[str, Path] = {}
                with ThreadPoolExecutor(max_workers=min(4, ncpu)) as ex:
                    futs = {
                        "s63": ex.submit(
                            build_cmake_libsdith, work, "s63", gcc, cmake, make_bin, "s63", True, sub_jobs),
                        "nc": ex.submit(
                            build_cmake_libsdith, work, "nc", gcc, cmake, make_bin, "nc", False, sub_jobs),
                    }
                    if clang:
                        futs["t_clang"] = ex.submit(
                            build_cmake_libsdith, work, "t_clang", clang, cmake, make_bin, None, False, sub_jobs)
                    for name, fut in futs.items():
                        cm_built[name] = fut.result()
                    deps_bld = cm_built["s63"][1]
                    link_futs = {
                        name: ex.submit(link_timing_driver, work, name, gcc, *cm_built[name], deps_bld)
                        for name in ("s63", "nc")
                    }
                    for name, fut in link_futs.items():
                        cm_exes[name] = fut.result()

                od_s63 = inspect_divrem_objdump(objdump, cm_built["s63"][2])
                od_nc = inspect_divrem_objdump(objdump, cm_built["nc"][2])
                objdump_info: dict[str, object] = {
                    "shipped_gcc_div_rem_u32_ct_ref": od_s63,
                    "nc_branch_free_div_rem_u32_ct_ref": od_nc,
                }
                checks["objdump_shipped_gcc_retains_secret_branch"] = bool(od_s63["has_secret_branch"])
                checks["objdump_nc_value_barrier_removes_secret_branch"] = not bool(od_nc["has_secret_branch"])
                if "t_clang" in cm_built:
                    od_clang = inspect_divrem_objdump(objdump, cm_built["t_clang"][2])
                    objdump_info["shipped_clang_div_rem_u32_ct_ref"] = od_clang
                    checks["objdump_shipped_clang_retains_secret_branch"] = bool(od_clang["has_secret_branch"])

                runs_s63 = [run_timing(cm_exes["s63"], TIMING_N, s, 0, pin_cpu) for s in TIMING_SEEDS]
                runs_nc = [run_timing(cm_exes["nc"], TIMING_N, s, 0, pin_cpu) for s in TIMING_SEEDS]
                runs_pc = [run_timing(cm_exes["nc"], TIMING_N, s, PC_INJECT_ITERS, pin_cpu) for s in TIMING_SEEDS]

                checks["timing_pinned_cpu_set"] = (
                    isinstance(pin_cpu, int)
                    and not isinstance(pin_cpu, bool)
                    and all(r.get("pinned_cpu") == pin_cpu for r in runs_s63 + runs_nc + runs_pc)
                )
                checks["timing_s63_isolated_detects_both_seeds"] = all(
                    abs(r["t_crop95"]) > T_THRESHOLD for r in runs_s63)
                checks["timing_nc_branch_free_clean_both_seeds"] = all(
                    abs(r["t_crop95"]) < T_THRESHOLD for r in runs_nc)
                checks["timing_pc_injected_branch_fires_both_seeds"] = all(
                    abs(r["t_crop95"]) > T_THRESHOLD for r in runs_pc)

                measurements["objdump_div_rem_u32_ct_ref"] = objdump_info
                measurements["timing_cat1_fast"] = {
                    "parameter_set": "cat1_fast",
                    "n_calls_per_run": TIMING_N,
                    "seeds": list(TIMING_SEEDS),
                    "threshold_abs_t_crop95": T_THRESHOLD,
                    "pc_inject_iters": PC_INJECT_ITERS,
                    "pinned_cpu": pin_cpu,
                    "s63": runs_s63,
                    "nc": runs_nc,
                    "pc": runs_pc,
                }
        else:
            measurements["timing_skipped"] = True

        measurements["runtime_seconds"] = round(time.monotonic() - t0, 1)

        result = {
            "finding": "SDitH-1",
            "evidence": (
                "12-directory source-level root-cause witness for AES/Rijndael table lookups and "
                "div_rem_u32_ct_ref, plus shipped CMake Release objdump and CPU-pinned x86-64 Linux "
                "rdtsc/lfence fixed-vs-random timing measurement isolating rsd.c:63 (S63 vs "
                "branch-free NC and injected-branch PC); NC still runs AES T-tables with no "
                "fixed-vs-random effect at this resolution; no witness map or key recovery."
            ),
            "table_source_sha256": TABLE_SHA256,
            "ct_utils_sha256": CT_UTILS_SHA256,
            "rsd_sha256": RSD_SHA256,
            "prng_sha256": PRNG_SHA256,
            "vole_expansion_sha256": VOLE_SHA256,
            "signature_sha256": SIGNATURE_SHA256,
            "checks": checks,
            "measurements": measurements,
            "status": "PASS" if all(checks.values()) else "FAIL",
        }
        emit(result, args.output)
        return 0 if result["status"] == "PASS" else 1
    except Skip as exc:
        result = {
            "finding": "SDitH-1",
            "status": "SKIP",
            "reason": str(exc),
            "checks": {},
            "measurements": {"runtime_seconds": round(time.monotonic() - t0, 1)},
        }
        emit(result, args.output)
        return 77


if __name__ == "__main__":
    raise SystemExit(main())
