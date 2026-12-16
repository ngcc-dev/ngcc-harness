#!/usr/bin/env python3
"""Reproduce SDitH-4: division branch in div_rem_u32_ct_ref at rsd.c:264
determines the witness under an ideal branch trace and produces a measured
fixed-vs-random timing channel in shipped CMake Release key generation.

Checks:
  1. Pinned SHA-256 digests across all 12 Reference_Implementation and 12
     Optimized_Implementation directories, plus source anchors for ct_utils.c:33,
     rsd.c:63, rsd.c:264, and the branch-free AVX2 helper ct_utils_avx2.c.
  2. Emulated ideal branch-trace recovery on Reference_Implementation (cat1_fast,
     cat3_fast, cat5_fast; 3 seeds each = 9 keys): the rsd.c:264 outcomes equal
     pos // mu_1 and, with y = Hx, determine the full witness (kernel dim 0),
     whereas the no-trace control system is underdetermined.
  3. Shipped CMake Release (-DBUILD_KATS=OFF) object-code check on x86-64 Linux:
     objdump confirms div_rem_u32_ct_ref in libsdith.a retains a secret cmp+jb
     conditional branch under gcc (and clang if present), whereas the branch-free
     value-barrier control (NC) eliminates the secret branch.
  4. Measured fixed-vs-random crypto_sign_keypair timing witness on x86-64 Linux
     pinned to a single CPU via os.sched_getaffinity/os.sched_setaffinity
     (rdtsc/lfence, pooled 95th-percentile crop, Welch t-test, 2 independent seeds):
     - T-gcc (shipped Release, both call sites): |t_crop95| > 4.5 in both seeds,
     - S264 (only rsd.c:264 branchy; rsd.c:63 branch-free): |t_crop95| > 4.5 in both seeds,
     - NC (both call sites branch-free via value barrier): |t_crop95| < 4.5 in both seeds,
     - PC (NC + injected secret branch): |t_crop95| > 4.5 in both seeds.

No key or witness is recovered from timings alone.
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
PKG = HERE / "submission/submission_package"
REF = PKG / "Reference_Implementation"
OPT = PKG / "Optimized_Implementation"
SETS = ("cat1_fast", "cat3_fast", "cat5_fast")
SEEDS = (101, 102, 103)
TIMING_SEEDS = ("0x4D31A001", "0x4D31A002")
TIMING_N = 40000
PC_INJECT_ITERS = 300
T_THRESHOLD = 4.5

# Pinned submission files (byte-identical across all sets of a tree).
PINNED_SHA256 = {
    "Reference_Implementation/*/src/ct_utils.c":
        "eebc30587162374c4070be707ab6d0f07e2af5d3f23ae673144659728b5b43ed",
    "Reference_Implementation/*/src/rsd.c":
        "82241402285599d2ad7e516819e6c7eca5a631b90dfd6bf455c8a22d2ea56ceb",
    "Optimized_Implementation/*/src/ct_utils_avx2.c":
        "ae609d4ae4880fa8ea40be75db204da72a8624d785a21274763553306855c11f",
}

LIB_COMMON_SRC = (
    "src/commons.c src/sdith_prng.c src/gf256.c src/gf192.c "
    "src/matrix_vector_products_f2.c src/matrix_transpose_f2.c src/ggm.c "
    "src/vole_expansion.c src/piop_circuit.c src/gf128.c src/rsd.c "
    "src/sdith_signature.c src/sdith_signature_parameters.c src/vole_to_piop.c "
    "src/vole_parameters.c "
    "lib/aes/rijndael256.c lib/aes/aes_ansi_littleendian_ref.c "
    "lib/aes/aes128_ctrle_special_ref.c lib/aes/rijndael256_ctrle_special_ref.c "
    "lib/sha3/KeccakHash.c lib/sha3/KeccakSponge.c lib/sha3/KeccakSpongetimes4.c "
    "lib/sha3/KeccakHashtimes4.c lib/sha3/opt64/KeccakP-1600-opt64.c "
    "lib/sha3/opt64/KeccakP-1600-times4-on1.c"
).split()

# Instrumentation of the helper (applied to a copy in the temporary directory).
# Each anchor must occur exactly once in the pristine ct_utils.c.
CT_PATCHES = [
    ('#include "vole_private.h"\n',
     '#include "vole_private.h"\n'
     "/* REPRO instrumentation: emulated branch trace */\n"
     "void sdith_trace_call(uint32_t secret_n, uint32_t public_d);\n"
     "void sdith_trace_iter(void);\n"
     "void sdith_trace_taken(void);\n"
     "void sdith_trace_end(void);\n"),
    ('  CREQUIRE(public_d != 0, "division by zero");\n',
     '  CREQUIRE(public_d != 0, "division by zero");\n'
     "  sdith_trace_call(secret_n, public_d);\n"),
    ("    rem = (rem << 1) | ((secret_n >> i) & 1);\n",
     "    rem = (rem << 1) | ((secret_n >> i) & 1);\n"
     "    sdith_trace_iter();\n"),
    ("      rem -= public_d;\n",
     "      sdith_trace_taken();\n"
     "      rem -= public_d;\n"),
    ("  *q = quo;\n",
     "  sdith_trace_end();\n"
     "  *q = quo;\n"),
]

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

DRIVER = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"
#include "sdith_signature.h"
#include "vole_private.h"
#include "sdith_rsd.h"

/* deterministic randombytes (splitmix64), replaces the NIST DRBG */
static uint64_t rs;
static uint64_t sm64(void) {
  uint64_t z = (rs += UINT64_C(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return z ^ (z >> 31);
}
int randombytes(unsigned char* x, unsigned long long n) { while (n--) *x++ = (unsigned char)sm64(); return 0; }

/* trace sink: one line per helper call. The attacker-visible part is the
 * public divisor and the 32 branch outcomes (MSB-first loop order); the
 * dividend is printed separately as ground truth for the checks only. */
static FILE* tf; static int tracing;
static uint32_t c_n, c_d, c_bits, c_iters;
void sdith_trace_call(uint32_t n, uint32_t d) { if (!tracing) return; c_n = n; c_d = d; c_bits = 0; c_iters = 0; }
void sdith_trace_iter(void) { if (!tracing) return; c_bits <<= 1; c_iters++; }
void sdith_trace_taken(void) { if (!tracing) return; c_bits |= 1; }
void sdith_trace_end(void) { if (!tracing) return; fprintf(tf, "T %u %u %u truth %u\n", c_d, c_bits, c_iters, c_n); }

static void dump(const char* dir, const char* name, const void* p, size_t n) {
  char fn[4096]; snprintf(fn, sizeof fn, "%s/%s", dir, name);
  FILE* f = fopen(fn, "wb"); if (!f || fwrite(p, 1, n, f) != n) { perror(fn); exit(3); } fclose(f);
}

int main(int argc, char** argv) {
  if (argc != 3) return 2;
  static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
  const signature_parameters* P = &SIGNATURE_PARAMS;
  char fn[4096]; snprintf(fn, sizeof fn, "%s/trace.txt", argv[2]);
  tf = fopen(fn, "w"); if (!tf) return 3;
  rs = strtoull(argv[1], 0, 0);
  tracing = 1;
  if (crypto_sign_keypair(pk, sk)) return 4;
  tracing = 0;
  fclose(tf);
  extended_parameters_t par; compute_extended_parameters(&par, P);
  uint64_t nmk = par.rsd_n - par.rsd_codim, slice = par.rsd_codim_slice, cb = (par.rsd_codim + 7) / 8;
  uint8_t* h = aligned_alloc(32, ((nmk * slice + 31) / 32) * 32);
  rsd_expand_public_key_ref(par.rsd_w, par.rsd_n, par.rsd_codim, &par.vole_params,
                            (bitmat_t*)h, slice, (const seed_t*)pk);   /* public: from seedpk */
  uint8_t* hc = malloc(nmk * cb);
  for (uint64_t i = 0; i < nmk; i++) memcpy(hc + i * cb, h + i * slice, cb);
  dump(argv[2], "pk.bin", pk, sizeof pk);
  dump(argv[2], "sk.bin", sk, sizeof sk);
  dump(argv[2], "H.bin", hc, nmk * cb);
  printf("lambda %lu n %lu w %lu codim %lu depth %lu arities",
         (unsigned long)par.lambda, (unsigned long)par.rsd_n, (unsigned long)par.rsd_w,
         (unsigned long)par.rsd_codim, (unsigned long)P->mux_depth);
  for (uint64_t j = 0; j < P->mux_depth; j++) printf(" %lu", (unsigned long)P->mux_arities[j]);
  printf("\n");
  return 0;
}
"""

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


def build_all_traces(gcc: str, work: Path, workers: int) -> dict[str, Path]:
    base_src = work / "trace_common"
    shutil.copytree(REF / SETS[0], base_src)
    ct = base_src / "src/ct_utils.c"
    text = ct.read_text()
    for old, new in CT_PATCHES:
        if text.count(old) != 1:
            raise RuntimeError(f"anchor not unique in ct_utils.c: {old!r}")
        text = text.replace(old, new)
    ct.write_text(text)
    drv_c = work / "trace_driver.c"
    drv_c.write_text(DRIVER)

    common_inc = [f"-I{base_src}/src", f"-I{base_src}/lib/aes",
                  f"-I{base_src}/lib/sha3", f"-I{base_src}/lib/sha3/opt64"]
    common_flags = ["-O2", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION", *common_inc]

    common_objs: list[Path] = []
    compile_jobs: list[list[str]] = []
    for rel in LIB_COMMON_SRC + ["src/ct_utils.c"]:
        obj = base_src / (rel.replace("/", "_") + ".o")
        common_objs.append(obj)
        compile_jobs.append([gcc, *common_flags, "-c", str(base_src / rel), "-o", str(obj)])

    per_set_objs: dict[str, list[Path]] = {}
    for name in SETS:
        tree = REF / name
        sdir = work / f"trace_{name}"
        sdir.mkdir()
        inc = [f"-I{tree}/src", f"-I{tree}/generator", f"-I{tree}/lib/aes",
               f"-I{tree}/lib/sha3", f"-I{tree}/lib/sha3/opt64"]
        flags = ["-O2", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION", *inc]
        sign_o = sdir / "sign.o"
        drv_o = sdir / "driver.o"
        per_set_objs[name] = [sign_o, drv_o]
        compile_jobs.append([gcc, *flags, "-c", str(tree / "generator/sign.c"), "-o", str(sign_o)])
        compile_jobs.append([gcc, *flags, "-c", str(drv_c), "-o", str(drv_o)])

    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(run, compile_jobs))

    exes: dict[str, Path] = {}
    link_jobs = []
    for name in SETS:
        exe = work / f"keygen_{name}"
        exes[name] = exe
        link_jobs.append([gcc, *map(str, common_objs + per_set_objs[name]), "-o", str(exe), "-lm"])
    with ThreadPoolExecutor(max_workers=len(SETS)) as ex:
        list(ex.map(run, link_jobs))
    return exes


def patch_variant(src: Path, variant: str) -> None:
    ct = src / "src/ct_utils.c"
    rsd = src / "src/rsd.c"
    s = ct.read_text()
    if s.count(BRANCH_OLD) != 1:
        raise RuntimeError("expected unique division branch in ct_utils.c")
    if variant == "nc":
        s = s.replace(BRANCH_OLD, BRANCH_NEW, 1)
    elif variant == "s264":
        start = s.index("EXPORT void div_rem_u32_ct_ref(")
        end = s.index("\n}\n", start) + 3
        fn = s[start:end].replace("EXPORT void div_rem_u32_ct_ref(", "void div_rem_u32_ct_barrier(", 1)
        fn = fn.replace(BRANCH_OLD, BRANCH_NEW, 1)
        s = s[:end] + "\n" + fn + s[end:]
        r = rsd.read_text()
        call = "    vole_params->ct.div_rem_u32(&quo, &solution[i], pos, npw);\n"
        repl = "    div_rem_u32_ct_barrier(&quo, &solution[i], pos, npw);\n"
        if r.count(call) != 1:
            raise RuntimeError("expected unique rsd.c:63 division call")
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


def divrem_trace(n: int, d: int):
    """Transcription of ct_utils.c:27-39 returning (q, r, branch outcomes as an MSB-first int)."""
    rem = quo = bits = 0
    for i in range(31, -1, -1):
        rem = (rem << 1) | ((n >> i) & 1)
        b = rem >= d
        bits = (bits << 1) | int(b)
        if b:
            rem -= d
            quo |= 1 << i
    return quo, rem, bits


def gf2_solve(rows, nv):
    """rows: list of (mask, rhs). Returns (rank, solution or None, consistent)."""
    piv = {}
    for mask, rhs in rows:
        while mask:
            b = mask.bit_length() - 1
            if b in piv:
                pm, pr = piv[b]
                mask ^= pm
                rhs ^= pr
            else:
                piv[b] = (mask, rhs)
                break
        else:
            if rhs:
                return len(piv), None, False
    rank = len(piv)
    if rank != nv:
        return rank, None, True
    sol = [0] * nv
    for b in sorted(piv):  # back substitution, low pivots first
        pm, pr = piv[b]
        v = pr
        rest = pm ^ (1 << b)
        while rest:
            lb = rest & -rest
            v ^= sol[lb.bit_length() - 1]
            rest ^= lb
        sol[b] = v
    return rank, sol, True


def analyse(name: str, seed: int, out: Path, info: dict) -> dict:
    lam, n, w, codim = info["lambda"], info["n"], info["w"], info["codim"]
    mu = info["arities"]
    m = n // w
    lb = lam // 8
    cb = (codim + 7) // 8
    pk = (out / "pk.bin").read_bytes()
    sk = (out / "sk.bin").read_bytes()
    hb = (out / "H.bin").read_bytes()
    y = int.from_bytes(pk[lb:], "little")

    def col(j):
        return (1 << j) if j < codim else int.from_bytes(hb[(j - codim) * cb:(j - codim + 1) * cb], "little")

    # ground truth: decode the secret witness from sk (code convention rsd.c:259-272)
    wb = int.from_bytes(sk[lb + cb:], "little")
    mi = sum(u - 1 for u in mu)
    pos = []
    for i in range(w):
        bp = i * mi
        p = 0
        mul = 1
        for u in mu:
            dig = 0
            for k in range(u - 1):
                if (wb >> (bp + k)) & 1:
                    dig = k + 1
            p += dig * mul
            mul *= u
            bp += u - 1
        pos.append(p)
    acc = 0
    for i, p in enumerate(pos):
        acc ^= col(i * m + p)
    hx_equals_y = acc == y

    # parse the trace
    recs = []
    for line in (out / "trace.txt").read_text().split("\n"):
        if line.startswith("T "):
            t = line.split()
            recs.append((int(t[1]), int(t[2]), int(t[3]), int(t[5])))
    depth = len(mu)
    site63 = recs[:w]
    site264 = recs[w:]
    layout_ok = (len(recs) == w + w * depth
                 and all(r[0] == m and r[2] == 32 for r in site63)
                 and all(site264[i * depth + j][0] == mu[j] and site264[i * depth + j][2] == 32
                         for i in range(w) for j in range(depth)))
    # rsd.c:63: outcomes are the quotient of the 32-bit draw; the remainder is the position
    site63_quotient = all(r[1] == r[3] // m for r in site63)
    site63_rem_is_pos = [r[3] % m for r in site63] == pos
    # rsd.c:264: the first-level outcomes are pos // mu_1, and the whole per-chunk
    # trace is a function of pos // mu_1 alone
    leak = [site264[i * depth][1] for i in range(w)]
    level1_is_pos_div_mu1 = leak == [p // mu[0] for p in pos]

    def chunk_trace(p):
        tr = []
        for u in mu:
            p, _, bits = divrem_trace(p, u)
            tr.append(bits)
        return tr

    trace_matches_emulation = all(
        [site264[i * depth + j][1] for j in range(depth)] == chunk_trace(pos[i]) for i in range(w))
    trace_function_of_quotient = all(
        chunk_trace(p) == chunk_trace(mu[0] * (p // mu[0])) for p in pos)

    # attacker: candidates mu1*q + t < m, one-hot per chunk, y = Hx
    cand = [[mu[0] * q + t for t in range(mu[0]) if mu[0] * q + t < m] for q in leak]
    vars_ = [(i, c) for i in range(w) for c in cand[i]]
    nv = len(vars_)
    rows = []
    for r in range(codim):
        mask = 0
        for v, (i, c) in enumerate(vars_):
            if (col(i * m + c) >> r) & 1:
                mask |= 1 << v
        rows.append((mask, (y >> r) & 1))
    for i in range(w):
        mask = 0
        for v, (ii, _) in enumerate(vars_):
            if ii == i:
                mask |= 1 << v
        rows.append((mask, 1))
    rank, sol, consistent = gf2_solve(rows, nv)
    rec = None
    if sol is not None:
        rec = [None] * w
        for v, (i, c) in enumerate(vars_):
            if sol[v]:
                rec[i] = c
    recovered = rec == pos

    # control: no trace -> every position in [0, m) is a candidate
    crow = []
    nv0 = w * m
    bit_tables = [bytes(ord("1") if (v & (1 << b)) else ord("0") for v in range(256)) for b in range(8)]
    for r in range(codim):
        colb = hb[r >> 3::cb][::-1]
        mask = (int(colb.translate(bit_tables[r & 7]), 2) << codim) | (1 << r)
        crow.append((mask, (y >> r) & 1))
    for i in range(w):
        crow.append((((1 << m) - 1) << (i * m), 1))
    rank0, _, consistent0 = gf2_solve(crow, nv0)

    return {
        "set": name, "seed": seed,
        "hx_equals_y": hx_equals_y,
        "trace_layout_ok": layout_ok,
        "site63_outcomes_are_draw_quotient": site63_quotient,
        "site63_remainder_is_position": site63_rem_is_pos,
        "site264_level1_outcomes_eq_pos_div_mu1": level1_is_pos_div_mu1,
        "site264_trace_matches_emulation": trace_matches_emulation,
        "site264_trace_function_of_pos_div_mu1": trace_function_of_quotient,
        "unknowns": nv, "equations": len(rows), "kernel_dim": nv - rank,
        "consistent": consistent, "recovered": recovered,
        "control_unknowns": nv0, "control_equations": len(crow),
        "control_kernel_dim": nv0 - rank0, "control_consistent": consistent0,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    parser.add_argument("--skip-timing", action="store_true",
                        help="skip shipped CMake Release objdump and x86-64 timing checks")
    args = parser.parse_args()
    t0 = time.monotonic()
    result = {
        "candidate": "SDitH-4",
        "evidence": (
            "Combines (1) emulated ideal branch-trace recovery of 9/9 keys across "
            "cat1_fast/cat3_fast/cat5_fast at rsd.c:264 (with underdetermined no-trace "
            "control), (2) shipped CMake Release (-DBUILD_KATS=OFF) object-code check "
            "confirming cmp+jb in div_rem_u32_ct_ref (removed in branch-free NC), and "
            "(3) CPU-pinned x86-64 Linux rdtsc/lfence fixed-vs-random timing measurement of "
            "crypto_sign_keypair isolating rsd.c:264 (T-gcc, S264, NC, PC across two "
            "independent seeds); no key recovery from timings alone."
        ),
    }

    try:
        is_linux_x86_64 = (
            platform.system() == "Linux"
            and platform.machine().lower() in {"x86_64", "amd64"}
        )
        gcc = find_host_compiler("gcc", require_x86_64=not args.skip_timing)
        if not gcc:
            raise Skip("gcc not found")

        cmake = shutil.which("cmake")
        make_bin = shutil.which("make")
        objdump = shutil.which("objdump")
        clang = find_host_compiler("clang", require_x86_64=True) if is_linux_x86_64 else None

        pin_cpu: int | None = None
        if not args.skip_timing:
            missing = []
            if not is_linux_x86_64:
                missing.append(f"x86-64 Linux (host={platform.system()}/{platform.machine()})")
            if not cmake:
                missing.append("cmake")
            if not make_bin:
                missing.append("make")
            if not objdump:
                missing.append("objdump")
            if missing:
                raise Skip("missing timing prerequisites: " + ", ".join(missing))
            pin_cpu = select_pinned_cpu()

        ct_files = sorted(REF.glob("*/src/ct_utils.c"))
        rsd_files = sorted(REF.glob("*/src/rsd.c"))
        avx_files = sorted(OPT.glob("*/src/ct_utils_avx2.c"))
        opt_ct_files = sorted(OPT.glob("*/src/ct_utils.c"))
        source_sha = {
            "Reference_Implementation/*/src/ct_utils.c": PINNED_SHA256["Reference_Implementation/*/src/ct_utils.c"],
            "Reference_Implementation/*/src/rsd.c": PINNED_SHA256["Reference_Implementation/*/src/rsd.c"],
            "Optimized_Implementation/*/src/ct_utils_avx2.c":
                PINNED_SHA256["Optimized_Implementation/*/src/ct_utils_avx2.c"],
        }
        ct_lines = (REF / "cat1_fast/src/ct_utils.c").read_text().split("\n")
        rsd_lines = (REF / "cat1_fast/src/rsd.c").read_text().split("\n")
        avx_text = (OPT / "cat1_fast/src/ct_utils_avx2.c").read_text()
        avx_fn = avx_text[avx_text.index("EXPORT void div_rem_u32_ct_avx"):]
        avx_fn = avx_fn[:avx_fn.index("\n}\n")]
        checks: dict[str, bool] = {
            "sources_pinned_all_sets": (
                len(ct_files) == len(rsd_files) == len(avx_files) == len(opt_ct_files) == 12
                and all(sha(p) == source_sha["Reference_Implementation/*/src/ct_utils.c"] for p in ct_files + opt_ct_files)
                and all(sha(p) == source_sha["Reference_Implementation/*/src/rsd.c"] for p in rsd_files)
                and all(sha(p) == source_sha["Optimized_Implementation/*/src/ct_utils_avx2.c"] for p in avx_files)),
            "source_ct_utils_33_branch": ct_lines[32].strip() == "if (rem >= public_d) {",
            "source_rsd_264_call_on_position": (
                rsd_lines[263].strip() == "vole_params->ct.div_rem_u32(&si, &sij, si, (uint32_t)arj);"
                and rsd_lines[259].strip() == "uint32_t si = solution[i];"
                and "rsd_encode_solution_ref" in "\n".join(rsd_lines[200:260])),
            "source_rsd_63_call_on_draw": (
                rsd_lines[62].strip() == "vole_params->ct.div_rem_u32(&quo, &solution[i], pos, npw);"),
            "control_avx2_helper_has_no_branch": ("if (" not in avx_fn and "sbbq" in avx_fn),
        }

        per_key = []
        objdump_info: dict[str, object] = {}
        timing_info: dict[str, object] = {}
        ncpu = os.cpu_count() or 4

        with tempfile.TemporaryDirectory(prefix="sdith-4-") as tmp:
            work = Path(tmp)
            (work / "timing_driver.c").write_text(TIMING_DRIVER)

            # Build ideal-trace binaries and (when enabled) CMake Release binaries concurrently
            # before any timing measurement runs, so the CPU is idle during timing.
            cm_built: dict[str, tuple[Path, Path, Path]] = {}
            cm_exes: dict[str, Path] = {}
            sub_jobs = max(2, min(8, ncpu // 3))

            with ThreadPoolExecutor(max_workers=min(8, ncpu)) as ex:
                trace_fut = ex.submit(build_all_traces, gcc, work, min(12, ncpu))
                cm_futs = {}
                if not args.skip_timing:
                    assert cmake and make_bin and objdump
                    cm_futs["t_gcc"] = ex.submit(
                        build_cmake_libsdith, work, "t_gcc", gcc, cmake, make_bin, None, True, sub_jobs)
                    cm_futs["s264"] = ex.submit(
                        build_cmake_libsdith, work, "s264", gcc, cmake, make_bin, "s264", False, sub_jobs)
                    cm_futs["nc"] = ex.submit(
                        build_cmake_libsdith, work, "nc", gcc, cmake, make_bin, "nc", False, sub_jobs)
                    if clang:
                        cm_futs["t_clang"] = ex.submit(
                            build_cmake_libsdith, work, "t_clang", clang, cmake, make_bin, None, False, sub_jobs)
                trace_exes = trace_fut.result()
                for name, fut in cm_futs.items():
                    cm_built[name] = fut.result()
                if not args.skip_timing:
                    deps_bld = cm_built["t_gcc"][1]
                    link_futs = {
                        name: ex.submit(link_timing_driver, work, name, gcc, *cm_built[name], deps_bld)
                        for name in ("t_gcc", "s264", "nc")
                    }
                    for name, fut in link_futs.items():
                        cm_exes[name] = fut.result()

            # Ideal branch-trace runs (9 keys across 3 categories)
            for name in SETS:
                exe = trace_exes[name]
                for seed in SEEDS:
                    out = work / f"{name}_{seed}"
                    out.mkdir()
                    r = run([str(exe), str(seed), str(out)], timeout=120)
                    t = r.stdout.split()
                    info = {"lambda": int(t[1]), "n": int(t[3]), "w": int(t[5]), "codim": int(t[7]),
                            "arities": [int(x) for x in t[11:11 + int(t[9])]]}
                    res = analyse(name, seed, out, info)
                    res.update({"lambda": info["lambda"], "n": info["n"], "w": info["w"],
                                "m": info["n"] // info["w"], "codim": info["codim"],
                                "arities": info["arities"]})
                    per_key.append(res)

            if not args.skip_timing:
                assert objdump is not None
                assert isinstance(pin_cpu, int) and not isinstance(pin_cpu, bool)
                od_gcc = inspect_divrem_objdump(objdump, cm_built["t_gcc"][2])
                od_nc = inspect_divrem_objdump(objdump, cm_built["nc"][2])
                objdump_info["t_gcc"] = od_gcc
                objdump_info["nc"] = od_nc
                checks["objdump_shipped_gcc_retains_secret_branch"] = bool(od_gcc["has_secret_branch"])
                checks["objdump_nc_value_barrier_removes_secret_branch"] = not bool(od_nc["has_secret_branch"])
                if "t_clang" in cm_built:
                    od_clang = inspect_divrem_objdump(objdump, cm_built["t_clang"][2])
                    objdump_info["t_clang"] = od_clang
                    checks["objdump_shipped_clang_retains_secret_branch"] = bool(od_clang["has_secret_branch"])

                t_gcc_exe = cm_exes["t_gcc"]
                s264_exe = cm_exes["s264"]
                nc_exe = cm_exes["nc"]

                runs_t_gcc = [run_timing(t_gcc_exe, TIMING_N, s, 0, pin_cpu) for s in TIMING_SEEDS]
                runs_s264 = [run_timing(s264_exe, TIMING_N, s, 0, pin_cpu) for s in TIMING_SEEDS]
                runs_nc = [run_timing(nc_exe, TIMING_N, s, 0, pin_cpu) for s in TIMING_SEEDS]
                runs_pc = [run_timing(nc_exe, TIMING_N, s, PC_INJECT_ITERS, pin_cpu) for s in TIMING_SEEDS]

                timing_info = {
                    "parameter_set": "cat1_fast",
                    "n_calls_per_run": TIMING_N,
                    "seeds": list(TIMING_SEEDS),
                    "threshold_abs_t_crop95": T_THRESHOLD,
                    "pc_inject_iters": PC_INJECT_ITERS,
                    "pinned_cpu": pin_cpu,
                    "t_gcc": runs_t_gcc,
                    "s264": runs_s264,
                    "nc": runs_nc,
                    "pc": runs_pc,
                }
                checks["timing_pinned_cpu_set"] = (
                    isinstance(pin_cpu, int)
                    and not isinstance(pin_cpu, bool)
                    and all(
                        r.get("pinned_cpu") == pin_cpu
                        for r in runs_t_gcc + runs_s264 + runs_nc + runs_pc
                    )
                )
                checks["timing_t_gcc_shipped_detects_both_seeds"] = all(
                    abs(r["t_crop95"]) > T_THRESHOLD for r in runs_t_gcc)
                checks["timing_s264_isolated_detects_both_seeds"] = all(
                    abs(r["t_crop95"]) > T_THRESHOLD for r in runs_s264)
                checks["timing_nc_branch_free_clean_both_seeds"] = all(
                    abs(r["t_crop95"]) < T_THRESHOLD for r in runs_nc)
                checks["timing_pc_injected_branch_fires_both_seeds"] = all(
                    abs(r["t_crop95"]) > T_THRESHOLD for r in runs_pc)

        keybool = ["hx_equals_y", "trace_layout_ok", "site63_outcomes_are_draw_quotient",
                   "site63_remainder_is_position", "site264_level1_outcomes_eq_pos_div_mu1",
                   "site264_trace_matches_emulation", "site264_trace_function_of_pos_div_mu1"]
        for k in keybool:
            checks[k + "_all_keys"] = all(r[k] for r in per_key)
        checks["witness_recovered_all_keys"] = all(r["recovered"] and r["kernel_dim"] == 0 for r in per_key)
        checks["control_without_trace_underdetermined"] = all(
            r["control_consistent"] and r["control_kernel_dim"] > 0 for r in per_key)
        checks["nine_keys_three_categories"] = len(per_key) == 9 and len({r["lambda"] for r in per_key}) == 3

        measurements: dict[str, object] = {
            "keys": len(per_key),
            "keys_recovered": sum(r["recovered"] for r in per_key),
            "unknowns_min": min(r["unknowns"] for r in per_key),
            "unknowns_max": max(r["unknowns"] for r in per_key),
            "equations_min": min(r["equations"] for r in per_key),
            "equations_max": max(r["equations"] for r in per_key),
            "kernel_dim_max": max(r["kernel_dim"] for r in per_key),
            "control_kernel_dim_min": min(r["control_kernel_dim"] for r in per_key),
            "control_kernel_dim_max": max(r["control_kernel_dim"] for r in per_key),
            "per_key": [{k: r[k] for k in ("set", "seed", "lambda", "n", "w", "m", "codim", "arities",
                                           "unknowns", "equations", "kernel_dim", "recovered",
                                           "control_unknowns", "control_equations", "control_kernel_dim")}
                        for r in per_key],
            "runtime_seconds": round(time.monotonic() - t0, 1),
        }
        if not args.skip_timing:
            measurements["objdump_div_rem_u32_ct_ref"] = objdump_info
            measurements["timing_cat1_fast"] = timing_info
        else:
            measurements["timing_skipped"] = True

        result.update(checks=checks, measurements=measurements, source_sha256=source_sha,
                      status="PASS" if all(checks.values()) else "FAIL")
        emit(result, args.output)
        return 0 if result["status"] == "PASS" else 1
    except Skip as exc:
        result.update(
            status="SKIP",
            reason=str(exc),
            checks={},
            measurements={"runtime_seconds": round(time.monotonic() - t0, 1)},
            source_sha256={},
        )
        emit(result, args.output)
        return 77


if __name__ == "__main__":
    raise SystemExit(main())
