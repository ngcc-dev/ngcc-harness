#!/usr/bin/env python3
"""Reproduce SDitH-15: gf192_inverse_ref(1) and gf256_inverse_ref(1) omit the
log2a == 0 early return present in gf128_inverse_ref(1), tripping CREQUIRE and
aborting with SIGABRT under Release (-O3 -DNDEBUG), causing Reference vs AVX2
verifier divergence on delta1 = 1.

Checks:
  1. Pins src/gf128.c, src/gf192.c, src/gf256.c, src/vole_to_piop.c,
     src/vole_expansion.c, src/vole_parameters.c, src/sdith_signature.c, and
     src/sdith_signature_parameters.c across all 24 Reference_Implementation and
     Optimized_Implementation directories, plus src/gf192_avx2.c,
     src/gf256_avx2.c, and src/vole_parameters_avx2.c across all 12
     Optimized_Implementation directories.
  2. Confirms source anchors and computes exact Category III/V reachability across
     all 8 affected sets (honest probability <= 2^-182 per passing grinding
     counter; adversarial grinding work 2^194 for Cat III and 2^258 for Cat V).
  3. Builds unmodified Release (-O3 -DNDEBUG) binaries in a temporary directory
     for Reference cat1_fast, cat3_fast, and cat5_fast (plus Optimized AVX2
     cat3_fast and cat5_fast when host CPU supports AVX2+AES-NI+PCLMULQDQ), plus
     a 2-line repaired Reference control:
       (a) Direct verifier helper delta1_from_delta0_ref(1) -> delta2_from_delta1_ref:
           - Reference cat3_fast (gf192_inverse_ref(1)): SIGABRT ("bad left shift amount 192");
           - Reference cat5_fast (gf256_inverse_ref(1)): SIGABRT ("bad left shift amount 256");
           - Reference cat1_fast control (gf128_inverse_ref(1)): returns 1 cleanly;
           - Non-1 inputs (2, 3, and 16 deterministic random elements): all invert
             cleanly and pass an independent schoolbook GF(2^lambda) multiplication check;
           - AVX2 cat3_fast and cat5_fast (when supported): return 1 cleanly on delta0 = 1;
           - Repaired Reference control (matching gf128.c:143 early return): returns 1 cleanly.
       (b) End-to-end sdith_verify with forced delta0 = 1 (via --wrap on
           proofow_verify_w_shake_cat{1,3,5}):
           - Reference cat3_fast and cat5_fast abort with SIGABRT;
           - Reference cat1_fast, AVX2 cat3_fast/cat5_fast (when supported), and
             repaired Reference cat3_fast/cat5_fast do NOT abort and return verdict 0.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing gcc or linker --wrap support).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import platform
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"

CANDIDATE = "SDitH-15"
JOBS = 8
TIMEOUT = 120

SETS = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_24_SHA256 = {
    "src/gf128.c":
        "cc68dbbcb210b8c174747a4cb900ac8aaec4d55c489e910b53cf9bd10a1edb98",
    "src/gf192.c":
        "b26482ff6690419ab12755f9843706560c2ff1c05a955967608aaa876cd62b47",
    "src/gf256.c":
        "562dcaecf312e4c65476cb6add3b25d0f5b8a73e9d6cac8c96a5eb3800a87f35",
    "src/vole_to_piop.c":
        "ef6ef1a00c737a650efb863f0a8a1060db8fa711779a87bc3bbb4057a26d8490",
    "src/vole_expansion.c":
        "b863e22da0eade81b8184425d9b658fe4afc6dd890766a184ce2d7dfdc33b1f3",
    "src/vole_parameters.c":
        "7ef2eb12a221f67c958b0ec983e6dd67555f9fce7e97c0e8c34eb2c9b6d76667",
    "src/sdith_signature.c":
        "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec",
    "src/sdith_signature_parameters.c":
        "8a851aee6e180a1b775b7b6856b050db974e701551be94f1ee7f7923ebb26f70",
}

PINNED_12_OPT_SHA256 = {
    "src/gf192_avx2.c":
        "7c153364fe6c7564dafe647641dd90432182fe22bbd93e01eb0771d2e34cbbb3",
    "src/gf256_avx2.c":
        "24945cd20debfc48f0c4be1c6b121834ef6972fe22e41024f103201fd2420ec0",
    "src/vole_parameters_avx2.c":
        "4ca2e1a909cef6dfcf51e86d8da02b999be69c6d3425fa1b93a6c3494ec1f657",
}

REF_SRCS = (
    "src/commons.c",
    "src/sdith_prng.c",
    "src/gf256.c",
    "src/gf192.c",
    "src/ct_utils.c",
    "src/matrix_vector_products_f2.c",
    "src/matrix_transpose_f2.c",
    "src/ggm.c",
    "src/vole_expansion.c",
    "src/piop_circuit.c",
    "src/gf128.c",
    "src/rsd.c",
    "src/sdith_signature.c",
    "src/sdith_signature_parameters.c",
    "src/vole_to_piop.c",
    "src/vole_parameters.c",
    "lib/aes/rijndael256.c",
    "lib/aes/aes_ansi_littleendian_ref.c",
    "lib/aes/aes128_ctrle_special_ref.c",
    "lib/aes/rijndael256_ctrle_special_ref.c",
    "lib/sha3/KeccakHash.c",
    "lib/sha3/KeccakSponge.c",
    "lib/sha3/KeccakSpongetimes4.c",
    "lib/sha3/KeccakHashtimes4.c",
    "lib/sha3/opt64/KeccakP-1600-opt64.c",
    "lib/sha3/opt64/KeccakP-1600-times4-on1.c",
)

OPT_COMMON_SRCS = (
    "src/commons.c",
    "src/sdith_prng.c",
    "src/gf256.c",
    "src/gf192.c",
    "src/ct_utils.c",
    "src/matrix_vector_products_f2.c",
    "src/matrix_transpose_f2.c",
    "src/ggm.c",
    "src/vole_expansion.c",
    "src/piop_circuit.c",
    "src/gf128.c",
    "src/rsd.c",
    "src/sdith_signature.c",
    "src/sdith_signature_parameters.c",
    "src/vole_to_piop.c",
    "src/vole_parameters.c",
    "lib/aes/rijndael256.c",
    "lib/aes/aes_ansi_littleendian_ref.c",
    "lib/aes/aes128_ctrle_special_ref.c",
    "lib/aes/rijndael256_ctrle_special_ref.c",
    "lib/sha3/KeccakHash.c",
    "lib/sha3/KeccakSponge.c",
    "lib/sha3/KeccakSpongetimes4.c",
    "lib/sha3/KeccakHashtimes4.c",
)

OPT_AVX2_SRCS = (
    "src/ct_utils_avx2.c",
    "src/gf128_avx2.c",
    "src/gf192_avx2.c",
    "src/gf256_avx2.c",
    "src/matrix_vector_products_f2_avx2.c",
    "src/sdith_prng_avx2.c",
    "src/vole_parameters_avx2.c",
    "lib/aes/rijndael256_avx.c",
    "lib/aes/aes128_ctrle_special_avx2.c",
    "lib/aes/rijndael256_ctrle_special_avx2.c",
    "lib/sha3/avx2/KeccakP-1600-AVX2.s",
    "lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c",
)

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "sdith_signature.h"
#include "vole_generation.h"
#include "vole_parameters.h"
#include "sdith_vole_to_piop.h"

static int force_delta0_one = 0;

extern int __real_proofow_verify_w_shake_cat1(const void* st, void* d0, uint64_t ctr);
extern int __real_proofow_verify_w_shake_cat3(const void* st, void* d0, uint64_t ctr);
extern int __real_proofow_verify_w_shake_cat5(const void* st, void* d0, uint64_t ctr);

static int forced_delta0(void* d0, size_t nbytes) {
  memset(d0, 0, nbytes);
  ((uint8_t*)d0)[0] = 1;
  return 1;
}

int __wrap_proofow_verify_w_shake_cat1(const void* st, void* d0, uint64_t ctr) {
  if (force_delta0_one) return forced_delta0(d0, 16);
  return __real_proofow_verify_w_shake_cat1(st, d0, ctr);
}
int __wrap_proofow_verify_w_shake_cat3(const void* st, void* d0, uint64_t ctr) {
  if (force_delta0_one) return forced_delta0(d0, 24);
  return __real_proofow_verify_w_shake_cat3(st, d0, ctr);
}
int __wrap_proofow_verify_w_shake_cat5(const void* st, void* d0, uint64_t ctr) {
  if (force_delta0_one) return forced_delta0(d0, 32);
  return __real_proofow_verify_w_shake_cat5(st, d0, ctr);
}

static uint64_t lowpoly(int n) {
  return (n == 128) ? 0x87ULL : ((n == 192) ? 0x87ULL : 0x425ULL);
}

static void ind_mul(int n, uint64_t* r, const uint64_t* a, const uint64_t* b) {
  int w = n / 64;
  uint64_t acc[4] = {0, 0, 0, 0}, x[4] = {0, 0, 0, 0};
  memcpy(x, a, (size_t)(8 * w));
  for (int i = 0; i < n; i++) {
    if ((b[i / 64] >> (i % 64)) & 1ULL) {
      for (int k = 0; k < w; k++) acc[k] ^= x[k];
    }
    uint64_t top = (x[w - 1] >> 63) & 1ULL;
    for (int k = w - 1; k > 0; k--) x[k] = (x[k] << 1) | (x[k - 1] >> 63);
    x[0] <<= 1;
    if (top) x[0] ^= lowpoly(n);
  }
  memcpy(r, acc, (size_t)(8 * w));
}

static int is_one(int n, const uint64_t* v) {
  if (v[0] != 1ULL) return 0;
  for (int k = 1; k < n / 64; k++) if (v[k] != 0ULL) return 0;
  return 1;
}

static uint64_t rng_st = UINT64_C(0x5D17001500000001);
static uint64_t next64(void) {
  uint64_t z = (rng_st += UINT64_C(0x9E3779B97F4A7C15));
  z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
  return z ^ (z >> 31);
}

static void run_child_and_report(const char* key, int (*fn)(void*), void* arg) {
  fflush(stdout);
  int pipefd[2];
  if (pipe(pipefd) != 0) abort();
  pid_t pid = fork();
  if (pid < 0) abort();
  if (pid == 0) {
    close(pipefd[0]);
    dup2(pipefd[1], STDERR_FILENO);
    close(pipefd[1]);
    int rc = fn(arg);
    _exit(rc & 0xff);
  }
  close(pipefd[1]);
  char errbuf[512];
  ssize_t n = read(pipefd[0], errbuf, sizeof(errbuf) - 1);
  if (n < 0) n = 0;
  errbuf[n] = '\0';
  close(pipefd[0]);
  for (ssize_t i = 0; i < n; i++) {
    if (errbuf[i] == '\n' || errbuf[i] == '\r') errbuf[i] = ' ';
  }

  int st = 0;
  if (waitpid(pid, &st, 0) < 0) abort();
  if (WIFSIGNALED(st)) {
    printf("%s=SIG:%d\n%s_stderr=%s\n", key, WTERMSIG(st), key, errbuf);
  } else if (WIFEXITED(st)) {
    printf("%s=EXIT:%d\n%s_stderr=%s\n", key, WEXITSTATUS(st), key, errbuf);
  } else {
    printf("%s=OTHER\n", key);
  }
}

typedef struct {
  int lambda;
  uint64_t tau;
  uint64_t kappa;
  int use_avx;
} helper_arg_t;

static int test_delta0_one(void* p) {
  helper_arg_t* a = (helper_arg_t*)p;
  vole_parameters vp;
#ifdef USE_AVX2_BACKEND
  if (a->use_avx) vole_parameters_init_avx(&vp, a->lambda, a->tau, a->kappa);
  else
#endif
  vole_parameters_init_ref(&vp, a->lambda, a->tau, a->kappa);

  uint64_t d0[8] = {0};
  uint64_t d1[4] __attribute__((aligned(32))) = {0};
  uint64_t d2[4] __attribute__((aligned(32))) = {0};
  uint64_t pr[4] = {0};
  d0[0] = 1;
  delta1_from_delta0_ref(&vp, d1, d0);
  if (!is_one(a->lambda, d1)) return 10;
  delta2_from_delta1_ref(&vp, d2, d1);
  if (!is_one(a->lambda, d2)) return 11;
  ind_mul(a->lambda, pr, d1, d2);
  return is_one(a->lambda, pr) ? 0 : 12;
}

static int test_non_one_inputs(void* p) {
  helper_arg_t* a = (helper_arg_t*)p;
  vole_parameters vp;
#ifdef USE_AVX2_BACKEND
  if (a->use_avx) vole_parameters_init_avx(&vp, a->lambda, a->tau, a->kappa);
  else
#endif
  vole_parameters_init_ref(&vp, a->lambda, a->tau, a->kappa);

  int w = a->lambda / 64;
  for (int t = 0; t < 18; t++) {
    uint64_t d1[4] __attribute__((aligned(32))) = {0};
    uint64_t d2[4] __attribute__((aligned(32))) = {0};
    uint64_t pr[4] = {0};
    if (t == 0) {
      d1[0] = 2;
    } else if (t == 1) {
      d1[0] = 3;
    } else {
      for (int k = 0; k < w; k++) d1[k] = next64();
      d1[0] |= 2ULL; /* guarantee nonzero and != 1 */
    }
    delta2_from_delta1_ref(&vp, d2, d1);
    ind_mul(a->lambda, pr, d1, d2);
    if (!is_one(a->lambda, pr)) return 20 + t;
  }
  return 0;
}

static int test_e2e_verify_delta0_one(void* p) {
  const signature_parameters* P = (const signature_parameters*)p;
  uint64_t pkb = sdith_public_key_bytes(P);
  uint64_t sgb = sdith_signature_bytes(P);
  uint64_t vt = sdith_verify_tmp_bytes(P);
  uint8_t* pk = calloc(1, pkb + 64);
  uint8_t* sig = calloc(1, sgb + 64);
  void* tmp = NULL;
  if (posix_memalign(&tmp, 64, vt + 64) != 0) abort();
  memset(tmp, 0, vt + 64);
  const char msg[] = "SDitH-15 forced delta0=1 verify test";
  force_delta0_one = 1;
  uint8_t v = sdith_verify(P, sig, msg, sizeof msg, pk, (uint8_t*)tmp);
  force_delta0_one = 0;
  free(pk);
  free(sig);
  free(tmp);
  /* Expect verdict == 0 (normal rejection without aborting). */
  return (v == 0) ? 0 : 30;
}

int main(void) {
  const struct {
    const char* tag;
    int lambda;
    uint64_t tau;
    uint64_t kappa;
    const signature_parameters* params;
  } cases[3] = {
      {"cat1", 128, 18, 7, &CAT1_FAST_PARAMETERS},
      {"cat3", 192, 27, 7, &CAT3_FAST_PARAMETERS},
      {"cat5", 256, 36, 7, &CAT5_FAST_PARAMETERS},
  };

#ifdef USE_AVX2_BACKEND
  int use_avx = 1;
#else
  int use_avx = 0;
#endif

  for (int i = 0; i < 3; i++) {
    helper_arg_t arg = {cases[i].lambda, cases[i].tau, cases[i].kappa, use_avx};
    char k1[64], k2[64], k3[64];
    snprintf(k1, sizeof k1, "%s_delta0_one", cases[i].tag);
    snprintf(k2, sizeof k2, "%s_non_one_18", cases[i].tag);
    snprintf(k3, sizeof k3, "%s_verify_delta0_one", cases[i].tag);
    run_child_and_report(k1, test_delta0_one, &arg);
    run_child_and_report(k2, test_non_one_inputs, &arg);
    run_child_and_report(k3, test_e2e_verify_delta0_one, (void*)cases[i].params);
  }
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


def cpu_supports_avx2_aes_pclmul() -> bool:
    if platform.machine().lower() not in ("x86_64", "amd64"):
        return False
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return False
    text = cpuinfo.read_text(errors="ignore")
    m = re.search(r"^flags\s*:\s*(.*)$", text, re.M)
    if not m:
        return False
    flags = set(m.group(1).split())
    return {"avx2", "aes", "pclmulqdq", "sse2"}.issubset(flags)


def compile_ref_shared(gcc: str, tmp: Path, src_dir: Path, name: str) -> tuple[list[Path], Path]:
    out = tmp / name
    out.mkdir()
    flags = [
        "-O3", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
        f"-I{src_dir / 'src'}",
        f"-I{src_dir / 'lib/aes'}",
        f"-I{src_dir / 'lib/sha3'}",
        f"-I{src_dir / 'lib/sha3/opt64'}",
    ]
    drv_c = out / "driver.c"
    drv_c.write_text(DRIVER_C)
    jobs = []
    for rel in REF_SRCS:
        if rel in ("src/gf192.c", "src/gf256.c"):
            continue
        src = src_dir / rel
        obj = out / (rel.replace("/", "_") + ".o")
        jobs.append(([gcc, *flags, "-c", str(src), "-o", str(obj)], obj))
    drv_obj = out / "driver.o"
    jobs.append(([gcc, *flags, "-c", str(drv_c), "-o", str(drv_obj)], drv_obj))

    def one(job):
        cmd, _ = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed ({name}): {' '.join(cmd[-3:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, jobs))
    return [obj for _, obj in jobs], out


def link_ref_with_gf(gcc: str, shared_objs: list[Path], out: Path, src_dir: Path,
                     patched: bool) -> Path:
    out.mkdir(exist_ok=True)
    flags = [
        "-O3", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
        f"-I{src_dir / 'src'}",
        f"-I{src_dir / 'lib/aes'}",
        f"-I{src_dir / 'lib/sha3'}",
        f"-I{src_dir / 'lib/sha3/opt64'}",
    ]
    gf192_src = src_dir / "src/gf192.c"
    gf256_src = src_dir / "src/gf256.c"
    if patched:
        gf192_txt = gf192_src.read_text()
        old192 = "  while (gf192p_bitof(&aa, log2a) == 0) --log2a;\n  gf192 bb;"
        new192 = (
            "  while (gf192p_bitof(&aa, log2a) == 0) --log2a;\n"
            "  if (log2a == 0) { *res = GF192_ONE; return; }\n"
            "  gf192 bb;"
        )
        gf256_txt = gf256_src.read_text()
        old256 = "  while (gf256p_bitof(&aa, log2a) == 0) --log2a;\n  gf256 bb;"
        new256 = (
            "  while (gf256p_bitof(&aa, log2a) == 0) --log2a;\n"
            "  if (log2a == 0) { *res = GF256_ONE; return; }\n"
            "  gf256 bb;"
        )
        if old192 not in gf192_txt or old256 not in gf256_txt:
            raise RuntimeError("expected gf192.c/gf256.c snippets not found for repair control")
        gf192_src = out / "gf192_patched.c"
        gf256_src = out / "gf256_patched.c"
        gf192_src.write_text(gf192_txt.replace(old192, new192, 1))
        gf256_src.write_text(gf256_txt.replace(old256, new256, 1))

    o192 = out / "gf192.o"
    o256 = out / "gf256.o"
    for cmd in (
        [gcc, *flags, "-c", str(gf192_src), "-o", str(o192)],
        [gcc, *flags, "-c", str(gf256_src), "-o", str(o256)],
    ):
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed ({out.name}):\n{res.stderr[-1500:]}")

    exe = out / "driver"
    link = run(
        [gcc, *map(str, shared_objs), str(o192), str(o256),
         "-Wl,--wrap=proofow_verify_w_shake_cat1",
         "-Wl,--wrap=proofow_verify_w_shake_cat3",
         "-Wl,--wrap=proofow_verify_w_shake_cat5",
         "-lm", "-o", str(exe)],
        timeout=TIMEOUT,
    )
    if link.returncode != 0:
        raise RuntimeError(f"link failed ({out.name}):\n{link.stderr[-1500:]}")
    return exe


def build_opt_avx2_driver(gcc: str, tmp: Path, src_dir: Path, name: str) -> Path:
    out = tmp / name
    out.mkdir()
    base_flags = [
        "-O3", "-std=gnu11", "-DNDEBUG",
        f"-I{src_dir / 'src'}",
        f"-I{src_dir / 'lib/aes'}",
        f"-I{src_dir / 'lib/sha3'}",
        f"-I{src_dir / 'lib/sha3/avx2'}",
    ]
    avx_flags = [*base_flags, "-mpclmul", "-msse2", "-mavx2", "-maes"]
    drv_c = out / "driver.c"
    drv_c.write_text(DRIVER_C)
    jobs = []
    for rel in OPT_COMMON_SRCS:
        src = src_dir / rel
        obj = out / (rel.replace("/", "_") + ".o")
        jobs.append(([gcc, *base_flags, "-c", str(src), "-o", str(obj)], obj))
    for rel in OPT_AVX2_SRCS:
        src = src_dir / rel
        obj = out / (rel.replace("/", "_") + ".o")
        cmd = [gcc, "-mpclmul", "-msse2", "-mavx2", "-c", str(src), "-o", str(obj)] if rel.endswith(".s") else [gcc, *avx_flags, "-c", str(src), "-o", str(obj)]
        jobs.append((cmd, obj))
    drv_obj = out / "driver.o"
    jobs.append(([gcc, *base_flags, "-DUSE_AVX2_BACKEND", "-c", str(drv_c), "-o", str(drv_obj)], drv_obj))

    def one(job):
        cmd, _ = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed ({name}): {' '.join(cmd[-3:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, jobs))

    exe = out / "driver"
    link = run(
        [gcc, *[str(o) for _, o in jobs],
         "-Wl,--wrap=proofow_verify_w_shake_cat1",
         "-Wl,--wrap=proofow_verify_w_shake_cat3",
         "-Wl,--wrap=proofow_verify_w_shake_cat5",
         "-lm", "-o", str(exe)],
        timeout=TIMEOUT,
    )
    if link.returncode != 0:
        raise RuntimeError(f"link failed ({name}):\n{link.stderr[-1500:]}")
    return exe


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Pins gf128.c, gf192.c, gf256.c, vole_to_piop.c, vole_expansion.c, "
            "vole_parameters.c, sdith_signature.c, and sdith_signature_parameters.c across "
            "all 24 directories (plus AVX2 inverse/dispatch files across all 12 Optimized "
            "directories); demonstrates in unmodified Release (-O3 -DNDEBUG) builds that "
            "gf192_inverse_ref(1) and gf256_inverse_ref(1) abort with SIGABRT both directly "
            "via delta2_from_delta1_ref and end-to-end via sdith_verify on forced delta0 = 1, "
            "while gf128_inverse_ref(1), non-1 inputs, AVX2 gf{192,256}_inverse_pclmul(1), "
            "and a 2-line repaired Reference control return 1 without aborting."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        gcc = shutil.which("gcc")
        if gcc is None:
            raise Skip("gcc is required")

        checks = result["checks"]
        measurements = result["measurements"]
        hashes = result["source_sha256"]
        assert isinstance(checks, dict) and isinstance(measurements, dict) and isinstance(hashes, dict)

        all_24_ok = True
        for rel, expected in PINNED_24_SHA256.items():
            ok = all(
                sha256(root / s / rel) == expected
                for root in (REF_ROOT, OPT_ROOT)
                for s in SETS
            )
            hashes[f"{{Reference,Optimized}}_Implementation/*/{rel}"] = expected if ok else "MISMATCH"
            if not ok:
                all_24_ok = False
        all_12_ok = True
        for rel, expected in PINNED_12_OPT_SHA256.items():
            ok = all(sha256(OPT_ROOT / s / rel) == expected for s in SETS)
            hashes[f"Optimized_Implementation/*/{rel}"] = expected if ok else "MISMATCH"
            if not ok:
                all_12_ok = False
        checks["pinned_sources_across_24_dirs"] = all_24_ok and all_12_ok

        # Source anchor verification.
        gf128_txt = (REF_ROOT / "cat1_fast/src/gf128.c").read_text()
        gf192_txt = (REF_ROOT / "cat3_fast/src/gf192.c").read_text()
        gf256_txt = (REF_ROOT / "cat5_fast/src/gf256.c").read_text()
        checks["source_gf192_gf256_omit_gf128_log2a_zero_guard"] = (
            "if (log2a == 0) {" in gf128_txt
            and "if (log2a == 0)" not in gf192_txt
            and "CREQUIRE(amount < 192," in gf192_txt
            and "gf192p_lsh(&bb, &aa, 192 - log2a);" in gf192_txt
            and "if (log2a == 0)" not in gf256_txt
            and "CREQUIRE(amount < 256," in gf256_txt
            and "gf256p_lsh(&bb, &aa, 256 - log2a);" in gf256_txt
        )

        # Compute exact Cat III/V reachability from sdith_signature_parameters.c.
        param_src = (REF_ROOT / "cat1_fast/src/sdith_signature_parameters.c").read_text()
        reach: dict[str, dict[str, int]] = {}
        for name, body in re.findall(
            r"signature_parameters (CAT[35]_\w+?)_PARAMETERS = \{(.*?)\};", param_src, re.S
        ):
            def get_int(k: str) -> int:
                m = re.search(r"\." + k + r"\s*=\s*(\d+)", body)
                if not m:
                    raise RuntimeError(f"missing {k} in {name}")
                return int(m.group(1))
            lam, ka, ta, wp = get_int("lambda"), get_int("kappa"), get_int("tau"), get_int("proofow_w")
            reach[name] = {
                "lambda": lam,
                "tau": ta,
                "kappa": ka,
                "tau_kappa": ta * ka,
                "w_pow": wp,
                "grind_bits": ta * ka + wp,
            }
        checks["cat3_cat5_reachability_negligible"] = (
            len(reach) == 8
            and min(r["tau_kappa"] for r in reach.values()) == 182
            and all(r["grind_bits"] == r["lambda"] + 2 for r in reach.values())
        )

        have_avx2 = cpu_supports_avx2_aes_pclmul()
        with tempfile.TemporaryDirectory(prefix="sdith_15_") as td:
            tmp = Path(td)
            probe = tmp / "wrap_probe.c"
            probe.write_text(
                "void foo(void){}\nextern void __real_foo(void);\n"
                "void __wrap_foo(void){__real_foo();}\nint main(void){foo();return 0;}\n"
            )
            if run([gcc, str(probe), "-Wl,--wrap=foo", "-o", str(tmp / "wp")]).returncode != 0:
                raise Skip("linker does not support -Wl,--wrap")

            shared_ref, _ = compile_ref_shared(gcc, tmp, REF_ROOT / "cat3_fast", "ref_shared")
            exe_ref3 = link_ref_with_gf(gcc, shared_ref, tmp / "ref_cat3", REF_ROOT / "cat3_fast", patched=False)
            exe_ref5 = link_ref_with_gf(gcc, shared_ref, tmp / "ref_cat5", REF_ROOT / "cat5_fast", patched=False)
            exe_fix = link_ref_with_gf(gcc, shared_ref, tmp / "ref_patched", REF_ROOT / "cat3_fast", patched=True)

            kv_ref3 = parse_kv(run([str(exe_ref3)], timeout=TIMEOUT).stdout)
            kv_ref5 = parse_kv(run([str(exe_ref5)], timeout=TIMEOUT).stdout)
            kv_fix = parse_kv(run([str(exe_fix)], timeout=TIMEOUT).stdout)

            kv_avx: dict[str, str] | None = None
            if have_avx2:
                exe_avx = build_opt_avx2_driver(gcc, tmp, OPT_ROOT / "cat3_fast", "opt_avx2")
                res_avx = run([str(exe_avx)], timeout=TIMEOUT)
                if res_avx.returncode != 0:
                    raise RuntimeError(f"opt_avx2 failed: {res_avx.stderr}")
                kv_avx = parse_kv(res_avx.stdout)

        abrt = f"SIG:{int(signal.SIGABRT)}"
        checks["ref_gf192_and_gf256_inverse_1_abort_with_sigabrt"] = (
            kv_ref3.get("cat1_delta0_one") == "EXIT:0"
            and kv_ref3.get("cat3_delta0_one") == abrt
            and "bad left shift amount 192" in kv_ref3.get("cat3_delta0_one_stderr", "")
            and kv_ref3.get("cat5_delta0_one") == abrt
            and "bad left shift amount 256" in kv_ref3.get("cat5_delta0_one_stderr", "")
            and kv_ref5.get("cat3_delta0_one") == abrt
            and kv_ref5.get("cat5_delta0_one") == abrt
        )
        checks["ref_e2e_verify_forced_delta0_one_aborts_cat3_cat5_not_cat1"] = (
            kv_ref3.get("cat1_verify_delta0_one") == "EXIT:0"
            and kv_ref3.get("cat3_verify_delta0_one") == abrt
            and "bad left shift amount 192" in kv_ref3.get("cat3_verify_delta0_one_stderr", "")
            and kv_ref3.get("cat5_verify_delta0_one") == abrt
            and "bad left shift amount 256" in kv_ref3.get("cat5_verify_delta0_one_stderr", "")
            and kv_ref5.get("cat5_verify_delta0_one") == abrt
        )
        checks["control_non_one_inputs_invert_cleanly_all_fields"] = (
            kv_ref3.get("cat1_non_one_18") == "EXIT:0"
            and kv_ref3.get("cat3_non_one_18") == "EXIT:0"
            and kv_ref3.get("cat5_non_one_18") == "EXIT:0"
        )
        checks["control_repaired_ref_returns_1_without_aborting"] = (
            kv_fix.get("cat1_delta0_one") == "EXIT:0"
            and kv_fix.get("cat3_delta0_one") == "EXIT:0"
            and kv_fix.get("cat5_delta0_one") == "EXIT:0"
            and kv_fix.get("cat1_non_one_18") == "EXIT:0"
            and kv_fix.get("cat3_non_one_18") == "EXIT:0"
            and kv_fix.get("cat5_non_one_18") == "EXIT:0"
            and kv_fix.get("cat1_verify_delta0_one") == "EXIT:0"
            and kv_fix.get("cat3_verify_delta0_one") == "EXIT:0"
            and kv_fix.get("cat5_verify_delta0_one") == "EXIT:0"
        )
        if have_avx2 and kv_avx is not None:
            checks["avx2_pclmul_inverse_1_and_e2e_verify_succeed_without_aborting"] = (
                kv_avx.get("cat1_delta0_one") == "EXIT:0"
                and kv_avx.get("cat3_delta0_one") == "EXIT:0"
                and kv_avx.get("cat5_delta0_one") == "EXIT:0"
                and kv_avx.get("cat1_non_one_18") == "EXIT:0"
                and kv_avx.get("cat3_non_one_18") == "EXIT:0"
                and kv_avx.get("cat5_non_one_18") == "EXIT:0"
                and kv_avx.get("cat1_verify_delta0_one") == "EXIT:0"
                and kv_avx.get("cat3_verify_delta0_one") == "EXIT:0"
                and kv_avx.get("cat5_verify_delta0_one") == "EXIT:0"
            )
        else:
            measurements["avx2_subcheck_skipped"] = "host lacks AVX2+AES-NI+PCLMULQDQ"

        measurements["cat3_cat5_reachability"] = reach
        measurements["ref_cat3_fast"] = kv_ref3
        measurements["ref_cat5_fast"] = kv_ref5
        measurements["repaired_ref"] = kv_fix
        if kv_avx is not None:
            measurements["opt_avx2"] = kv_avx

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
