#!/usr/bin/env python3
"""Reproduce SNOVA-8: clang compiles constant-time pivot masks into secret-dependent branches.

Two submitted constant-time signing cores suffer the same clang code-generation
defect on their scalar Gaussian-elimination pivot mask:

1. ``Optimized_Implementation`` (all 18 directories, ``snova_opt_16.c`` and
   ``snova_opt_16_5.c``): ``ct_is_not_zero`` is ``return val != 0;`` and the
   pivot mask is built from it.  Under clang (-O3 and -Os), the mask compiles
   to a conditional jump (``test; jne``) on secret data once per row pair
   ``(i, j), j > i`` per signing attempt; gcc builds of the same source do not.
2. ``Additional_Implementations/{AVX2,GFNI}`` (all 36 directories, shared
   ``src/platforms/x86_avx2/rct_sign_gfni.h:87-90`` and
   ``src/snova_core/snova_rect.h:124``): the portable backends ``ARCH=ref`` and
   ``ARCH=portable_opt`` (documented in ``README.md`` for every non-AVX2 host,
   and also selected by the shipped LLVM/emscripten ``wasm`` target because
   ``__AVX2__`` is undefined) build the pivot mask from the textbook branch-free
   idiom ``ct_gf_nz(v) = (0u - v) >> 31`` and
   ``need = (1u - ct_gf_nz(gauss[i][i])) & ct_gf_nz(gauss[j][i])``.  Under
   clang ``-O3``, ``need`` compiles into a conditional jump skipping the row
   addition, failing the authors' own Valgrind CT gate ``test/ct_test.c``
   (whose ``test/ct/ct.supp`` is intentionally empty) with ``4,560`` reports
   per ``SNOVA_I_K`` signature (``18,240`` across 2 NIST API + 2 public-salt
   ``snova_sign_digest_skx`` signatures), whereas gcc ``-O3`` on ``ARCH=ref`` /
   ``ARCH=portable_opt``, clang ``-O3`` on ``ARCH=x86_avx2`` (``GFNI=0``), and
   a clang ``ARCH=ref`` build with a value barrier ``__asm__("" : "+r"(need))``
   all report ``0`` Memcheck errors.

Limits: this is taint tracking and disassembly, not a timing measurement, and
no key material is recovered.  The submitted Makefiles default to ``CC = gcc``
(native) and ``emcc`` (WebAssembly).  On x86-64 hosts, ``ARCH=x86_avx2`` is
unaffected; non-x86-64 hosts (``aarch64``, ``ppc64le``) and ``wasm`` targets
are not executed here.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no host-targeting clang-21..clang-15, no
working Valgrind, or no ``valgrind/memcheck.h``).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
SCHEME = HERE.name
ROUND3 = HERE / "submission/SNOVA_Round3"
OPT_REL = "submission/SNOVA_Round3/Optimized_Implementation"
OPT = HERE / OPT_REL
AVX2_TREE = ROUND3 / "Additional_Implementations/AVX2"
GFNI_TREE = ROUND3 / "Additional_Implementations/GFNI"

CANDIDATE = "SNOVA-8"
EVIDENCE = (
    "Valgrind Memcheck taint tracking and objdump disassembly show that host clang "
    "compiles the scalar Gaussian-elimination pivot mask into a secret-dependent "
    "conditional jump in both submitted constant-time signing cores: (1) "
    "Optimized_Implementation (snova_opt_16.c:1185 / snova_opt_16_5.c:1207, -O3 and "
    "-Os) and (2) Additional_Implementations/{AVX2,GFNI}'s portable backends "
    "(ARCH=ref and ARCH=portable_opt, rct_sign_gfni.h:87-90 with ct_gf_nz = "
    "(0u - v) >> 31), where the authors' own test/ct_test.c fails with 18,240 "
    "UninitCondition reports (4,560 per SNOVA_I_K signature, including public-salt "
    "snova_sign_digest_skx calls); gcc controls, AVX2 SIMD controls (ARCH=x86_avx2), "
    "and a value-barrier control (__asm__(\"\" : \"+r\"(need))) all report zero pivot "
    "branches; no timing measurement or key recovery is shown."
)

SIGNATURES = 4
JOBS = min(os.cpu_count() or 4, 16)

# Files shared by every optimized parameter-set directory (18 identical copies).
COMMON_SHA256 = {
    "symmetric.c": "4d970520416d66d291a1a4b12bc324ce6a1ba5b6810c9c149d4167b390fdf7cc",
    "sign.c": "d79c85f77529a7f9d3787ca909c931c76dce14ba09ccf75e6b956bb1b7be8ddc",
    "aes.c": "42936e69655a11a6443c65e21e05f32a4861c9aa7c949a4674995f12c651ae64",
    "snova.h": "91b38ca19ec6f12d34fb87a1cf5e299c5e71d4c96199f47e8714472579e5274c",
    "symmetric.h": "9740e4b354175edd9e7686b898c571c12e75c873ab99095bcc64eeaaa5ee7982",
    "api.h": "7bb2d75096a2d489eb32acf75777c7cf83b4881dbe8b84bf8b0fa7646e7ec192",
    "rng.h": "9e35940ba45d85f419780a79de232d3f98ea15695c701053c884eda3ea537a40",
    "keccak_opt64.h": "f1c22592d19e7353abd9df8a8b5471162a76f7a446b85a904b787fba6e47b5e8",
}

# Files shared identically across all 36 Additional_Implementations/{AVX2,GFNI} directories.
AVX2_PINNED = {
    "src/platforms/x86_avx2/rct_sign_gfni.h": "52e22e9a66554d1fc7aea083fbddb148c9b46d2aaee6c81b9f7f6dd8b7514e71",
    "src/platforms/x86_avx2/rct_sign_oddq.h": "55be0e409b29f0d2f1b954ce47973852b3634241f303e43fd3664e1dc24ff776",
    "src/snova_core/snova_rect.h": "c4aadde75c026b58973b83f5aae3059f4335b62705083ab44ac65d557f4a71d4",
    "src/snova_core/snova_rect_sign.h": "0d21025a4e105b9b54639d9cc93889182e9817efd876cc1e916f1652b61dfdac",
    "test/ct_test.c": "f1fe24005279236af93b2f3011c751b27d0e0de144896a4266300089fc04b97a",
    "test/ct/ct.supp": "f1da4e5cf40684113b417314fe92aaf0194865347cfa22c853556e990a94f95f",
    "README.md": "1cf2f0019a226f0de4acb13ca3745753089d1ff5f587110f00ecec6e2ea4010d",
    "makefile": "48046483b3feba6837751fc13f48a1dd901d25179aad0e9bcd4dc8ca8ab4e942",
    "src/wasmapi.c": "eab49dfdd2fa9d6a3653b1dad26dc959365a243a31a2840c59394fc6d1aabedc",
}

RCT_SCALAR_PIVOT_TEXT = (
    "            for (int j = i + 1; j < RCT_OLR; ++j) {\n"
    "                uint32_t need = (1u - ct_gf_nz((uint32_t)gauss[i][i])) & ct_gf_nz((uint32_t)gauss[j][i]);\n"
    "                gf_t m = (gf_t)(0u - need);\n"
    "                for (int k = i; k < RCT_W; ++k) gauss[i][k] = gf_add(gauss[i][k], (gf_t)(gauss[j][k] & m));\n"
    "            }\n"
)
RCT_CT_GF_NZ_LINE = "static inline uint32_t ct_gf_nz(const uint32_t v) { return (0u - v) >> 31; }\n"
RCT_BARRIER_OLD = (
    "                uint32_t need = (1u - ct_gf_nz((uint32_t)gauss[i][i])) & ct_gf_nz((uint32_t)gauss[j][i]);\n"
    "                gf_t m = (gf_t)(0u - need);\n"
)
RCT_BARRIER_NEW = (
    "                uint32_t need = (1u - ct_gf_nz((uint32_t)gauss[i][i])) & ct_gf_nz((uint32_t)gauss[j][i]);\n"
    '                __asm__("" : "+r"(need));\n'
    "                gf_t m = (gf_t)(0u - need);\n"
)

# The two Optimized_Implementation signer sources.
SIGNERS = {
    "snova_opt_16.c": {
        "sha256": "be17fd5e17ac4adc4892a9c844d0f16ca6932bc693db00d8d4084f5fbae9ed4e",
        "copies": 12,
        "makefile_sha256": "d856f8f3dbd491ce5dd843552e8fdb58ca0bb0cf1a19e46c5b7caef7a7de35fd",
        "helper_lines": (69, 72),
        "pivot_lines": (1184, 1189),
        "retry_lines": (1218, 1250),
    },
    "snova_opt_16_5.c": {
        "sha256": "9937528115964adc20dc06927f7a2b2ea6bf2ff5200cd48353b8aa6d86d55be0",
        "copies": 6,
        "makefile_sha256": "f11d1d1b028d45dee42129ee8080ff3c6f9972a2ecb4d6bc4e01ff96e8e45fb8",
        "helper_lines": (69, 72),
        "pivot_lines": (1206, 1211),
        "retry_lines": (1240, 1272),
    },
}

HELPER_TEXT = (
    "static inline uint32_t ct_is_not_zero(uint8_t val) {\n"
    "\t// return (val | (val >> 1) | (val >> 2) | (val >> 3)) & 1;\n"
    "\treturn val != 0;\n"
    "}\n"
)
PIVOT_TEXT = (
    "\t\t\tfor (int j = i + 1; j < SNOVA_o * SNOVA_lr; ++j) {\n"
    "\t\t\t\tint16_t mask = ct_is_not_zero(gauss16[i][i]) - 1;\n"
    "\t\t\t\tfor (int k = 0; k < SNOVA_olr; ++k) {\n"
    "\t\t\t\t\tgauss16[i][k] ^= mask & gauss16[j][k];\n"
    "\t\t\t\t}\n"
    "\t\t\t}\n"
)
RETRY_TEXT = ("\t\tif (!flag_redo) {\n", "\t} while (flag_redo);\n")
VARIANT_OLD = (
    "\t// return (val | (val >> 1) | (val >> 2) | (val >> 3)) & 1;\n"
    "\treturn val != 0;\n"
)
VARIANT_NEW = (
    "\treturn (val | (val >> 1) | (val >> 2) | (val >> 3)) & 1;\n"
    "\t// return val != 0;\n"
)
VARIANT_KEY = "SNOVA_I_K/clang-O3/sign/bitwise-helper-variant"
SIGN_C_RESULT_LINE = (57, "\tif (!res) {\n")

RUN_SETS = {
    "SNOVA_I_K": {
        "signer": "snova_opt_16.c",
        "params_sha256": "38c5eea6fadab312fede97ca97a0b27f30ab68c8b36523b0e9184c99c00925b8",
    },
    "SNOVA_V_S": {
        "signer": "snova_opt_16_5.c",
        "params_sha256": "1d465c9f979b12cc4dc62b8446f8ed38d64aa1410b31230d5386314ec7e62e30",
    },
}

TAINT = {
    "sign": "whole secret key and signing RNG output",
    "ssec": "32-byte private seed only",
    "clean": "nothing (harness control)",
}
PLAN = [
    ("SNOVA_I_K", "clang", "-O3", ("sign", "ssec", "clean"), None),
    ("SNOVA_I_K", "clang", "-Os", ("sign",), None),
    ("SNOVA_I_K", "gcc", "-O3", ("sign", "ssec"), None),
    ("SNOVA_I_K", "gcc", "-Os", ("sign",), None),
    ("SNOVA_V_S", "clang", "-O3", ("sign",), None),
    ("SNOVA_V_S", "gcc", "-O3", ("sign",), None),
    ("SNOVA_I_K", "clang", "-O3", ("sign",), "bitwise-helper-variant"),
]

DRIVER_C = r"""
/* Memcheck taint driver for the SNOVA optimized signer (reproducer harness,
 * not submission code).  randombytes() is a deterministic xorshift stream;
 * when taint_rng is set its output is marked undefined. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "api.h"

static int taint_rng = 0;
static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static uint8_t rng_next(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return (uint8_t)(rng_state >> 24);
}

int randombytes(unsigned char *x, unsigned long long xlen) {
    for (unsigned long long i = 0; i < xlen; i++) x[i] = rng_next();
    if (taint_rng) VALGRIND_MAKE_MEM_UNDEFINED(x, xlen);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "sign";
    int iters = argc > 2 ? atoi(argv[2]) : 1;
    static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    unsigned char m[33] = "ctgrind message for taint testing";
    unsigned long long mlen = sizeof m, smlen = 0, m2len = 0;
    unsigned char *sm = malloc(sizeof m + CRYPTO_BYTES);
    unsigned char *m2 = malloc(sizeof m + CRYPTO_BYTES);
    if (!sm || !m2) return 5;
    if (strcmp(mode, "sign") && strcmp(mode, "ssec") && strcmp(mode, "clean")) return 6;
    for (int it = 0; it < iters; it++) {
        rng_state = 0x1234567ULL + 7919ULL * (uint64_t)it;
        if (crypto_sign_keypair(pk, sk)) { puts("keypair failed"); return 2; }
        if (!strcmp(mode, "sign")) {
            VALGRIND_MAKE_MEM_UNDEFINED(sk, sizeof sk);
            taint_rng = 1;
        } else if (!strcmp(mode, "ssec")) {
            VALGRIND_MAKE_MEM_UNDEFINED(sk + SEED_LENGTH_PUBLIC, SEED_LENGTH_PRIVATE);
        }
        int rc = crypto_sign(sm, &smlen, m, mlen, sk);
        taint_rng = 0;
        VALGRIND_MAKE_MEM_DEFINED(&rc, sizeof rc);
        VALGRIND_MAKE_MEM_DEFINED(&smlen, sizeof smlen);
        VALGRIND_MAKE_MEM_DEFINED(sm, sizeof m + CRYPTO_BYTES);
        VALGRIND_MAKE_MEM_DEFINED(sk, sizeof sk);
        if (rc) { printf("sign rc=%d\n", rc); return 3; }
        if (crypto_sign_open(m2, &m2len, sm, smlen, pk) || m2len != mlen || memcmp(m, m2, mlen)) {
            puts("verify failed");
            return 4;
        }
    }
    free(sm);
    free(m2);
    printf("ok mode=%s signatures=%d valgrind=%d\n", mode, iters, (int)RUNNING_ON_VALGRIND);
    return 0;
}
"""

PROBE_C = r"""
#include <stdio.h>
#include <valgrind/memcheck.h>
int main(void) { printf("probe %d\n", (int)RUNNING_ON_VALGRIND); return 0; }
"""


class Skip(Exception):
    pass


def sha256(path: Path) -> str:
    if not path.is_file():
        return "missing"
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd, cwd: Path, timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(c) for c in cmd], cwd=cwd, capture_output=True, text=True,
        timeout=timeout, env=dict(os.environ, LC_ALL="C"),
    )


def first_line(cmd, cwd: Path) -> str:
    done = run(cmd, cwd, 60)
    text = (done.stdout or done.stderr).strip().splitlines()
    return text[0].strip() if text else ""


def lines(path: Path, first: int, last: int) -> str:
    return "".join(path.read_text(encoding="utf-8").splitlines(keepends=True)[first - 1:last])


def read_params(path: Path) -> dict:
    found = dict(re.findall(r"#define\s+SNOVA_(\w+)\s+(\w+)", path.read_text(encoding="utf-8")))
    return {k: int(found[k]) for k in ("v", "o", "q", "l", "r", "m1")}


def source_checks() -> tuple[dict, dict, list]:
    checks: dict = {}
    pinned: dict = {}
    problems: list = []

    def pin(path: Path, expected: str) -> bool:
        rel = f"{SCHEME}/{path.relative_to(HERE).as_posix()}"
        actual = sha256(path)
        pinned[rel] = actual
        if actual != expected:
            problems.append(f"sha256 mismatch {rel}: {actual}")
            return False
        return True

    ok = True
    set_dirs = sorted(p for p in OPT.iterdir() if p.is_dir()) if OPT.is_dir() else []
    per_signer = {name: [] for name in SIGNERS}
    all_sets = len(set_dirs) == 18
    for directory in set_dirs:
        present = [name for name in SIGNERS if (directory / name).is_file()]
        if len(present) != 1:
            problems.append(f"{directory.name}: expected exactly one signer source, found {present}")
            all_sets = False
            continue
        per_signer[present[0]].append(directory)
    for name, info in SIGNERS.items():
        all_sets &= len(per_signer[name]) == info["copies"]
        for directory in per_signer[name]:
            if sha256(directory / name) != info["sha256"]:
                problems.append(f"sha256 mismatch {directory.name}/{name}")
                all_sets = False
            if sha256(directory / "Makefile") != info["makefile_sha256"]:
                problems.append(f"sha256 mismatch {directory.name}/Makefile")
                all_sets = False
    checks["source_all_18_optimized_sets_use_the_two_pinned_signer_sources"] = all_sets

    helper_ok = pivot_ok = retry_ok = makefile_ok = True
    for set_name, entry in RUN_SETS.items():
        directory = OPT / set_name
        info = SIGNERS[entry["signer"]]
        ok &= pin(directory / entry["signer"], info["sha256"])
        ok &= pin(directory / "snova_params.h", entry["params_sha256"])
        ok &= pin(directory / "Makefile", info["makefile_sha256"])
        for name, digest in COMMON_SHA256.items():
            ok &= pin(directory / name, digest)
        if not ok:
            continue
        signer = directory / entry["signer"]
        helper_ok &= lines(signer, *info["helper_lines"]) == HELPER_TEXT
        pivot_ok &= lines(signer, *info["pivot_lines"]) == PIVOT_TEXT
        for number, text in zip(info["retry_lines"], RETRY_TEXT):
            retry_ok &= lines(signer, number, number) == text
        retry_ok &= lines(directory / "sign.c", SIGN_C_RESULT_LINE[0], SIGN_C_RESULT_LINE[0]) == SIGN_C_RESULT_LINE[1]
        makefile = (directory / "Makefile").read_text(encoding="utf-8")
        makefile_ok &= len(re.findall(r"^CC = gcc$", makefile, re.M)) == 1 and "clang" not in makefile
    checks["source_sha256_pinned_files_match"] = ok
    checks["source_ct_is_not_zero_is_a_plain_comparison"] = ok and helper_ok
    checks["source_pivot_mask_is_built_from_ct_is_not_zero"] = ok and pivot_ok
    checks["source_retry_flag_lines_as_cited"] = ok and retry_ok
    checks["source_submitted_makefile_sets_cc_gcc"] = ok and makefile_ok

    # Additional_Implementations/{AVX2,GFNI} (all 36 directories share identical src/, test/, README.md, makefile).
    avx2_all_ok = True
    for tree_name, tree in (("AVX2", AVX2_TREE), ("GFNI", GFNI_TREE)):
        tdirs = sorted(p for p in tree.iterdir() if p.is_dir()) if tree.is_dir() else []
        if len(tdirs) != 18:
            problems.append(f"{tree_name}: expected 18 dirs, found {len(tdirs)}")
            avx2_all_ok = False
        for d in tdirs:
            for rel, expected in AVX2_PINNED.items():
                if sha256(d / rel) != expected:
                    problems.append(f"sha256 mismatch {tree_name}/{d.name}/{rel}")
                    avx2_all_ok = False
    base = AVX2_TREE / "SNOVA_I_K"
    for rel in AVX2_PINNED:
        pinned[f"{SCHEME}/submission/SNOVA_Round3/Additional_Implementations/{{AVX2,GFNI}}/*/{rel}"] = sha256(base / rel)

    rct_lines_ok = (
        lines(base / "src/platforms/x86_avx2/rct_sign_gfni.h", 87, 91) == RCT_SCALAR_PIVOT_TEXT
        and lines(base / "src/snova_core/snova_rect.h", 124, 124) == RCT_CT_GF_NZ_LINE
        and "ARCH=ref" in (base / "README.md").read_text(encoding="utf-8")
        and "gcc/clang" in (base / "README.md").read_text(encoding="utf-8")
        and "INTENTIONALLY EMPTY" in (base / "test/ct/ct.supp").read_text(encoding="utf-8")
        and "WASM_ARCH ?= wasm_simd128" in (base / "makefile").read_text(encoding="utf-8")
    )
    checks["source_all_36_avx2_gfni_dirs_pin_scalar_rct_pivot_and_ct_test"] = avx2_all_ok and rct_lines_ok
    return checks, pinned, problems


def compiler_works(compiler: str, work: Path, tag: str) -> tuple[bool, str]:
    source = work / f"probe_{tag}.c"
    source.write_text(PROBE_C, encoding="utf-8")
    binary = work / f"probe_{tag}"
    built = run([compiler, "-std=c11", "-O1", source, "-o", binary], work, 120)
    if built.returncode:
        return False, built.stderr.strip()[-400:]
    try:
        ran = run([binary], work, 30)
    except OSError as error:
        return False, str(error)
    return (ran.returncode == 0 and ran.stdout.startswith("probe ")), ran.stderr.strip()[-400:]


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
    r = run([cc, "-std=c11", "-mavx2", "-maes", "-mpclmul", t_c, "-o", t_b], work, 60)
    return r.returncode == 0 and run([t_b], work, 30).returncode == 0


def find_tools(work: Path) -> dict:
    valgrind = shutil.which("valgrind")
    if not valgrind:
        raise Skip("valgrind not found")
    gcc = shutil.which("gcc")
    if not gcc:
        raise Skip("gcc not found")
    usable, detail = compiler_works(gcc, work, "gcc")
    if not usable:
        raise Skip(f"gcc cannot build a program that includes valgrind/memcheck.h: {detail}")
    try:
        probe = run([valgrind, "--tool=memcheck", "-q", work / "probe_gcc"], work, 120)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Skip(f"valgrind cannot be run: {error}") from error
    if probe.returncode or probe.stdout.strip() != "probe 1":
        raise Skip(f"valgrind does not run a test program: {probe.stderr.strip()[-300:]}")
    clang = None
    tried = []
    for version in range(21, 14, -1):
        candidate = shutil.which(f"clang-{version}")
        if not candidate:
            continue
        usable, detail = compiler_works(candidate, work, f"clang{version}")
        tried.append(f"clang-{version}: {'ok' if usable else detail}")
        if usable:
            clang = candidate
            break
    if not clang:
        raise Skip("no host-targeting clang-21..clang-15 found" + (f" ({'; '.join(tried)})" if tried else ""))
    return {
        "valgrind": valgrind,
        "gcc": gcc,
        "clang": clang,
        "objdump": shutil.which("objdump"),
        "has_avx2": host_has_avx2(clang, work),
    }


def parse_memcheck_xml(report: Path) -> dict:
    text = report.read_text(encoding="utf-8", errors="replace")
    counts_block = re.search(r"<errorcounts>(.*?)</errorcounts>", text, re.S)
    if not counts_block:
        raise RuntimeError(f"no <errorcounts> in Memcheck report {report.name}")
    counts = {pair.findtext("unique"): int(pair.findtext("count"))
              for pair in ET.fromstring("<x>" + counts_block.group(1) + "</x>").iter("pair")}
    errors = []
    for block in re.findall(r"<error>.*?</error>", text, re.S):
        element = ET.fromstring(block)
        frames = [{"ip": f.findtext("ip"), "fn": f.findtext("fn") or "",
                   "file": (f.findtext("file") or "").rsplit("/", 1)[-1],
                   "line": int(f.findtext("line") or 0)}
                  for f in element.find("stack").iter("frame")]
        errors.append({"kind": element.findtext("kind"), "frames": frames,
                       "count": counts.get(element.findtext("unique"), 0)})
    return {"errors": errors, "total": sum(counts.values())}


def build(tools: dict, work: Path, job: tuple) -> Path:
    set_name, compiler, opt, _, variant = job
    directory = OPT / set_name
    signer = directory / RUN_SETS[set_name]["signer"]
    name = f"{set_name}_{compiler}_{opt.lstrip('-')}"
    if variant:
        text = signer.read_text(encoding="utf-8")
        if text.count(VARIANT_OLD) != 1:
            raise RuntimeError("variant anchor does not occur exactly once")
        name += "_variant"
        signer = work / f"{name}_{signer.name}"
        signer.write_text(text.replace(VARIANT_OLD, VARIANT_NEW), encoding="utf-8")
    binary = work / name
    cmd = [tools[compiler], "-std=c11", "-g", opt, "-no-pie", f"-I{directory}",
           signer, directory / "symmetric.c", directory / "sign.c", directory / "aes.c",
           work / "taint_driver.c", "-o", binary]
    done = run(cmd, work, 300)
    if done.returncode:
        raise RuntimeError(f"build failed ({name}): {done.stderr[-800:]}")
    return binary


def memcheck(tools: dict, work: Path, binary: Path, mode: str) -> dict:
    report = work / f"{binary.name}.{mode}.xml"
    cmd = [tools["valgrind"], "--tool=memcheck", "--error-limit=no", "--leak-check=no",
           "--num-callers=12", "--xml=yes", f"--xml-file={report}",
           binary, mode, str(SIGNATURES)]
    done = run(cmd, work, 480)
    expected = f"ok mode={mode} signatures={SIGNATURES} valgrind=1"
    if done.returncode or done.stdout.strip() != expected:
        raise RuntimeError(f"taint run failed ({binary.name} {mode}): rc={done.returncode} "
                           f"stdout={done.stdout[-200:]!r} stderr={done.stderr[-400:]!r}")
    return parse_memcheck_xml(report)


def classify(report: dict, set_name: str) -> dict:
    signer = RUN_SETS[set_name]["signer"]
    info = SIGNERS[signer]
    sign_fn = f"_{set_name}_SNOVA_OPT_sign"
    low, high = info["pivot_lines"]
    result = {"total_reports": report["total"], "pivot_hits": 0, "retry_flag_hits": 0,
              "other_reports": 0, "attempts": 0, "sites": {}, "pivot_ip": None}
    for error in report["errors"]:
        site = next((f for f in error["frames"] if f["fn"] in (sign_fn, "crypto_sign", "main")), None)
        if site is None:
            site = error["frames"][0] if error["frames"] else {"fn": "?", "line": 0, "ip": None}
        where = {sign_fn: signer, "crypto_sign": "sign.c"}.get(site["fn"], site["fn"])
        key = f"{where}:{site['line']}"
        if error["kind"] != "UninitCondition":
            key += f" [{error['kind']}]"
        result["sites"][key] = result["sites"].get(key, 0) + error["count"]
        conditional = error["kind"] == "UninitCondition"
        if conditional and site["fn"] == sign_fn and low <= site["line"] <= high:
            result["pivot_hits"] += error["count"]
            result["pivot_ip"] = result["pivot_ip"] or site["ip"]
        elif conditional and ((site["fn"] == sign_fn and site["line"] in info["retry_lines"])
                              or (site["fn"] == "crypto_sign" and site["line"] == SIGN_C_RESULT_LINE[0])):
            result["retry_flag_hits"] += error["count"]
            if site["fn"] == sign_fn and site["line"] == info["retry_lines"][0]:
                result["attempts"] += error["count"]
        else:
            result["other_reports"] += error["count"]
    return result


def instruction_at(tools: dict, work: Path, binary: Path, symbol: str, ip: str | None):
    if not tools["objdump"] or not ip:
        return None
    done = run([tools["objdump"], "-d", "--no-show-raw-insn",
                f"--disassemble={symbol}", binary], work, 120)
    if done.returncode:
        return None
    listing = []
    for line in done.stdout.splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+(.*\S)\s*$", line)
        if match:
            listing.append((int(match.group(1), 16), re.sub(r"\s+", " ", re.sub(r"\s*<.*?>", "", match.group(2)))))
    target = int(ip, 16)
    for index, (address, _) in enumerate(listing):
        if address == target:
            return "; ".join(text for _, text in listing[max(0, index - 3):index + 1])
    return None


def is_conditional_jump(instructions: str | None) -> bool:
    if not instructions:
        return False
    mnemonic = instructions.split("; ")[-1].split()[0]
    return mnemonic.startswith("j") and not mnemonic.startswith("jmp")


def build_and_run_avx2_portable(tools: dict, work: Path) -> dict:
    """Build and Valgrind-test Additional_Implementations/AVX2/SNOVA_I_K using test/ct_test.c."""
    base = AVX2_TREE / "SNOVA_I_K"
    barrier_src = work / "avx2_barrier_src"
    shutil.copytree(base / "src", barrier_src)
    gfni_h = barrier_src / "platforms/x86_avx2/rct_sign_gfni.h"
    gtxt = gfni_h.read_text(encoding="utf-8")
    if gtxt.count(RCT_BARRIER_OLD) != 1:
        raise RuntimeError("unexpected rct_sign_gfni.h pivot anchor")
    gfni_h.write_text(gtxt.replace(RCT_BARRIER_OLD, RCT_BARRIER_NEW, 1), encoding="utf-8")

    ik_flags = [
        "-std=c11", "-O3", "-Wall", "-ftree-vectorize", "-no-pie", "-g", "-DSNOVA_CT_TEST", "-w",
        "-DSNOVA_V=29", "-DSNOVA_O=3", "-DSNOVA_L=4", "-DSNOVA_Q=16", "-DSNOVA_R=8",
        "-DSNOVA_PK_EXPAND_SHAKE=1", "-DSNOVA_M1=5", "-DSNOVA_WRAPPER_STACK=1",
        "-DRCT_QRP16=1", "-DRCT_MULLO=1", "-DRCT_COEF_MULLO=1", "-DRCT_SQ_CM_S2=1",
        "-DRCT_SQ_RIGHT_DUAL=1", "-DRCT_T12_MULLO=1", "-DRCT_KG_MULLO=1",
        "-DRCT_SQ_CM_LEFT=1", "-DRCT_SQ_CM_TIGHT=1", "-DRCT_SQ_CM_S3=1",
        "-DRCT_OQ_WHIPVEC=1", "-DRCT_OQ_DEVFLOW=1",
    ]
    common_srcs = [
        base / "src/snova_core/drbg.c",
        base / "src/primitives/snova_aes.c",
        base / "src/gf16_core/gf16.c",
        base / "src/gf16_core/gf16m.c",
        base / "src/gf16_core/gf16m_mul.c",
        base / "src/third_party/shake_xkcp/KeccakHash.c",
        base / "src/third_party/shake_xkcp/SimpleFIPS202.c",
        base / "src/third_party/shake_xkcp/KeccakP-1600-opt64.c",
        base / "src/third_party/shake_xkcp/KeccakSponge.c",
        base / "src/third_party/keccak_legacy/keccak.c",
        base / "test/ct_test.c",
    ]
    portable_extra = [
        base / "src/platforms/ref/aes_ref.c",
        base / "src/third_party/shake_xkcp/snova_shake_ref.c",
    ]

    # Precompile shared portable support objects once per compiler (gcc / clang).
    sup_objs: dict[str, list[Path]] = {"clang": [], "gcc": []}
    obj_jobs = []
    inc_orig = [f"-I{base / 'src'}", f"-I{base / 'src/third_party/shake_xkcp'}"]
    inc_bar = [f"-I{barrier_src}", f"-I{barrier_src / 'third_party/shake_xkcp'}"]
    for comp in ("clang", "gcc"):
        for idx, src in enumerate(common_srcs + portable_extra):
            obj = work / f"avx2sup_{comp}_{idx}_{src.stem}.o"
            sup_objs[comp].append(obj)
            obj_jobs.append(([tools[comp], *ik_flags, "-DSNOVA_ARCH_REF=1", *inc_orig, "-c", src, "-o", obj], obj))

    def build_obj(item):
        cmd, obj = item
        done = run(cmd, work, 180)
        if done.returncode:
            raise RuntimeError(f"compile {obj.name} failed: {done.stderr[-600:]}")

    with ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(build_obj, obj_jobs))

    ct_jobs = [
        ("SNOVA_I_K/ARCH=ref/clang-O3", "clang", ["-DSNOVA_ARCH_REF=1"], inc_orig, base / "src/snova_core/snova.c", [base / "src/platforms/ref/xgf16_ref.c"], sup_objs["clang"]),
        ("SNOVA_I_K/ARCH=portable_opt/clang-O3", "clang", ["-DSNOVA_ARCH_PORTABLE_OPT=1"], inc_orig, base / "src/snova_core/snova.c", [base / "src/platforms/portable_opt/xgf16_opt.c"], sup_objs["clang"]),
        ("SNOVA_I_K/ARCH=ref/gcc-O3", "gcc", ["-DSNOVA_ARCH_REF=1"], inc_orig, base / "src/snova_core/snova.c", [base / "src/platforms/ref/xgf16_ref.c"], sup_objs["gcc"]),
        ("SNOVA_I_K/ARCH=portable_opt/gcc-O3", "gcc", ["-DSNOVA_ARCH_PORTABLE_OPT=1"], inc_orig, base / "src/snova_core/snova.c", [base / "src/platforms/portable_opt/xgf16_opt.c"], sup_objs["gcc"]),
        ("SNOVA_I_K/ARCH=ref/clang-O3/value-barrier", "clang", ["-DSNOVA_ARCH_REF=1"], inc_bar, barrier_src / "snova_core/snova.c", [base / "src/platforms/ref/xgf16_ref.c"], sup_objs["clang"]),
    ]
    if tools["has_avx2"]:
        avx2_simd_srcs = [
            base / "src/platforms/x86_avx2/xgf16_avx.c",
            base / "src/platforms/x86_avx2/aes_ni.c",
            base / "src/third_party/shake_xkcp/snova_shake_opt.c",
            base / "src/third_party/shake_xkcp/KeccakP-1600-times4-SIMD256.c",
        ]
        ct_jobs.append((
            "SNOVA_I_K/ARCH=x86_avx2/clang-O3", "clang",
            ["-DSNOVA_ARCH_X86_AVX2=1", "-mavx2", "-maes", "-mpclmul"],
            inc_orig, base / "src/snova_core/snova.c",
            common_srcs + avx2_simd_srcs, [],
        ))

    def build_and_check(job):
        key, comp, arch_flags, inc_flags, snova_c, extra_srcs, objs = job
        safe = re.sub(r"[^A-Za-z0-9_]+", "_", key)
        binary = work / f"ct_{safe}"
        cmd = [tools[comp], *ik_flags, *arch_flags, *inc_flags, snova_c, *extra_srcs, *objs, "-o", binary]
        done = run(cmd, work, 240)
        if done.returncode:
            raise RuntimeError(f"build {key} failed: {done.stderr[-800:]}")
        report_xml = work / f"ct_{safe}.xml"
        vg = run([tools["valgrind"], "--tool=memcheck", "--error-limit=no", "--leak-check=no",
                  "--num-callers=12", "--xml=yes", f"--xml-file={report_xml}", binary, "2"], work, 300)
        if vg.returncode or "functional bad=0" not in vg.stdout:
            raise RuntimeError(f"ct_test failed ({key}): rc={vg.returncode} out={vg.stdout[-200:]!r} err={vg.stderr[-300:]!r}")
        parsed = parse_memcheck_xml(report_xml)
        pivot_hits = 0
        other_hits = 0
        nist_api_hits = 0
        public_salt_skx_hits = 0
        pivot_ip = None
        for err in parsed["errors"]:
            fns = [f["fn"] for f in err["frames"]]
            if err["kind"] == "UninitCondition" and "rct_sign_gauss_q16" in fns and "rct_sign_expanded" in fns:
                pivot_hits += err["count"]
                pivot_ip = pivot_ip or err["frames"][0]["ip"]
                if "snova_crypto_sign" in fns:
                    nist_api_hits += err["count"]
                elif any(f["file"] == "ct_test.c" for f in err["frames"]):
                    public_salt_skx_hits += err["count"]
            else:
                other_hits += err["count"]
        entry = {
            "total_reports": parsed["total"],
            "pivot_hits": pivot_hits,
            "nist_api_hits": nist_api_hits,
            "public_salt_skx_hits": public_salt_skx_hits,
            "other_reports": other_hits,
        }
        if comp == "clang" and pivot_ip:
            entry["pivot_instructions"] = instruction_at(tools, work, binary, "rct_sign_expanded", pivot_ip)
        return key, entry

    with ThreadPoolExecutor(max_workers=JOBS) as pool:
        return dict(pool.map(build_and_check, ct_jobs))


def measure(tools: dict, work: Path) -> tuple[dict, dict]:
    (work / "taint_driver.c").write_text(DRIVER_C, encoding="utf-8")

    def run_opt() -> dict:
        with ThreadPoolExecutor(max_workers=JOBS) as pool:
            binaries = list(pool.map(lambda job: build(tools, work, job), PLAN))
            jobs = [(job, binary, mode) for job, binary in zip(PLAN, binaries) for mode in job[3]]
            reports = list(pool.map(lambda item: memcheck(tools, work, item[1], item[2]), jobs))
        runs = {}
        for (job, binary, mode), report in zip(jobs, reports):
            set_name, compiler, opt, _, variant = job
            entry = classify(report, set_name)
            ip = entry.pop("pivot_ip")
            if compiler == "clang" and ip:
                entry["pivot_instructions"] = instruction_at(tools, work, binary, f"_{set_name}_SNOVA_OPT_sign", ip)
            runs[f"{set_name}/{compiler}{opt}/{mode}" + (f"/{variant}" if variant else "")] = entry
        return runs

    with ThreadPoolExecutor(max_workers=2) as outer:
        f_opt = outer.submit(run_opt)
        f_avx2 = outer.submit(build_and_run_avx2_portable, tools, work)
        return f_opt.result(), f_avx2.result()


def row_pairs(set_name: str) -> int:
    params = read_params(OPT / set_name / "snova_params.h")
    size = params["o"] * params["l"] * params["r"]
    return size * (size - 1) // 2


def render(value, depth: int = 0) -> str:
    if isinstance(value, dict) and value and depth < 3:
        pad = "  " * (depth + 1)
        rows = [f"{pad}{json.dumps(key)}: {render(value[key], depth + 1)}" for key in sorted(value)]
        return "{\n" + ",\n".join(rows) + "\n" + "  " * depth + "}"
    return json.dumps(value, sort_keys=True)


def emit(result: dict, output: Path | None) -> int:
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

    result = {"candidate": CANDIDATE, "evidence": EVIDENCE, "checks": {}, "measurements": {},
              "source_sha256": {}, "status": "FAIL"}
    checks, pinned, problems = source_checks()
    result["checks"].update(checks)
    result["source_sha256"] = pinned
    if problems:
        result["problems"] = problems
    if not all(checks.values()):
        return emit(result, args.output)

    with tempfile.TemporaryDirectory(prefix="snova-se1-") as temporary:
        work = Path(temporary)
        try:
            tools = find_tools(work)
        except Skip as reason:
            result["status"] = "SKIP"
            result["skip_reason"] = str(reason)
            return emit(result, args.output)
        result["measurements"]["tools"] = {
            "clang": first_line([tools["clang"], "--version"], work),
            "clang_target": first_line([tools["clang"], "-dumpmachine"], work),
            "gcc": first_line([tools["gcc"], "--version"], work),
            "valgrind": first_line([tools["valgrind"], "--version"], work),
            "objdump": first_line([tools["objdump"], "--version"], work) if tools["objdump"] else None,
            "host_avx2": tools["has_avx2"],
            "machine": platform.machine(),
        }
        try:
            runs, avx2_runs = measure(tools, work)
        except (RuntimeError, subprocess.TimeoutExpired, OSError, ET.ParseError) as error:
            result.setdefault("problems", []).append(str(error))
            return emit(result, args.output)

    variant_run = runs.pop(VARIANT_KEY)
    summary = result["measurements"]
    summary["build"] = ("<compiler> -std=c11 -g <-O3|-Os> -no-pie -I<set> <signer>.c symmetric.c sign.c aes.c "
                        "taint_driver.c (embedded; replaces rng.c)")
    summary["signatures_per_run"] = SIGNATURES
    summary["taint_modes"] = TAINT
    pairs = {name: row_pairs(name) for name in RUN_SETS}
    summary["row_pairs_per_attempt"] = pairs
    summary["runs"] = runs
    summary["additional_avx2_portable_ct_test_runs"] = avx2_runs
    c = result["checks"]

    def hits(key: str) -> int:
        return runs[key]["pivot_hits"]

    # Original Optimized_Implementation checks (all preserved intact).
    c["clang_O3_branches_on_tainted_pivot_I_K"] = hits("SNOVA_I_K/clang-O3/sign") > 0
    c["clang_Os_branches_on_tainted_pivot_I_K"] = hits("SNOVA_I_K/clang-Os/sign") > 0
    c["clang_O3_branch_remains_with_only_private_seed_tainted_I_K"] = hits("SNOVA_I_K/clang-O3/ssec") > 0
    c["clang_O3_branches_on_tainted_pivot_V_S"] = hits("SNOVA_V_S/clang-O3/sign") > 0
    c["clang_O3_hits_are_one_per_row_pair_per_attempt"] = all(
        runs[key]["attempts"] >= SIGNATURES
        and runs[key]["pivot_hits"] == pairs[key.split("/")[0]] * runs[key]["attempts"]
        for key in ("SNOVA_I_K/clang-O3/sign", "SNOVA_I_K/clang-O3/ssec", "SNOVA_V_S/clang-O3/sign"))
    disassembled = [runs[key].get("pivot_instructions")
                    for key in ("SNOVA_I_K/clang-O3/sign", "SNOVA_V_S/clang-O3/sign")]
    if all(disassembled):
        c["clang_O3_pivot_report_is_a_conditional_jump_instruction"] = all(
            is_conditional_jump(item) for item in disassembled)
    gcc_controls = ("SNOVA_I_K/gcc-O3/sign", "SNOVA_I_K/gcc-O3/ssec", "SNOVA_V_S/gcc-O3/sign")
    c["control_gcc_O3_no_tainted_branch_at_pivot"] = all(hits(key) == 0 for key in gcc_controls)
    c["control_gcc_O3_reports_only_the_retry_flag"] = all(
        runs[key]["other_reports"] == 0 and runs[key]["attempts"] >= SIGNATURES
        and runs[key]["total_reports"] == runs[key]["retry_flag_hits"] for key in gcc_controls)
    c["control_clang_O3_untainted_run_has_no_reports"] = (
        runs["SNOVA_I_K/clang-O3/clean"]["total_reports"] == 0)
    c["control_gcc_and_clang_made_the_same_number_of_attempts"] = all(
        runs[f"{name}/gcc-O3/{mode}"]["attempts"] == runs[f"{name}/clang-O3/{mode}"]["attempts"]
        for name, mode in (("SNOVA_I_K", "sign"), ("SNOVA_I_K", "ssec"), ("SNOVA_V_S", "sign")))

    # Extended checks (#290): Additional_Implementations/{AVX2,GFNI} portable backends (ARCH=ref & ARCH=portable_opt).
    ik_pairs = pairs["SNOVA_I_K"]
    ref_cl = avx2_runs["SNOVA_I_K/ARCH=ref/clang-O3"]
    popt_cl = avx2_runs["SNOVA_I_K/ARCH=portable_opt/clang-O3"]
    ref_gcc = avx2_runs["SNOVA_I_K/ARCH=ref/gcc-O3"]
    popt_gcc = avx2_runs["SNOVA_I_K/ARCH=portable_opt/gcc-O3"]
    ref_bar = avx2_runs["SNOVA_I_K/ARCH=ref/clang-O3/value-barrier"]
    c["avx2_tree_clang_O3_arch_ref_and_portable_opt_fail_ct_test_at_pivot"] = (
        ref_cl["total_reports"] == ref_cl["pivot_hits"] == 4 * ik_pairs
        and ref_cl["nist_api_hits"] == 2 * ik_pairs
        and ref_cl["public_salt_skx_hits"] == 2 * ik_pairs
        and ref_cl["other_reports"] == 0
        and popt_cl["total_reports"] == popt_cl["pivot_hits"] == 4 * ik_pairs
        and popt_cl["other_reports"] == 0
    )
    avx2_dis = [ref_cl.get("pivot_instructions"), popt_cl.get("pivot_instructions")]
    if all(avx2_dis):
        c["avx2_tree_clang_O3_portable_pivot_report_is_a_conditional_jump"] = all(
            is_conditional_jump(item) for item in avx2_dis
        )
    c["control_avx2_tree_gcc_O3_portable_and_value_barrier_pass_ct_test_cleanly"] = (
        ref_gcc["total_reports"] == 0
        and popt_gcc["total_reports"] == 0
        and ref_bar["total_reports"] == 0
    )
    if tools["has_avx2"]:
        c["control_avx2_tree_clang_O3_arch_x86_avx2_simd_passes_ct_test_cleanly"] = (
            avx2_runs["SNOVA_I_K/ARCH=x86_avx2/clang-O3"]["total_reports"] == 0
        )

    key = "SNOVA_I_K/clang-O3/sign"
    summary["I_K_clang_O3_pivot_hits_per_attempt"] = (
        runs[key]["pivot_hits"] / runs[key]["attempts"] if runs[key]["attempts"] else None)
    summary["I_K_clang_O3_total_reports_seed_only"] = runs["SNOVA_I_K/clang-O3/ssec"]["total_reports"]
    summary["I_K_gcc_Os_pivot_hits_not_in_review"] = hits("SNOVA_I_K/gcc-Os/sign")
    summary["variant_bitwise_helper_not_in_review"] = {
        "description": ("temporary copy of snova_opt_16.c with 'return (val | (val >> 1) | (val >> 2) | "
                        "(val >> 3)) & 1;' in place of 'return val != 0;', clang -O3, SNOVA_I_K, mode sign; "
                        "recorded only, no check depends on it"),
        "run": variant_run,
    }
    summary["review_values"] = {
        "I_K_pivot_hits_per_attempt": 4560,
        "I_K_seed_only_total_reports_4_signatures_5_attempts": 22810,
        "avx2_tree_ct_test_2_iters_4_signatures_expected_reports": 18240,
    }
    result["status"] = "PASS" if all(c.values()) else "FAIL"
    print(f"elapsed {time.monotonic() - started:.1f} s", file=sys.stderr)
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
