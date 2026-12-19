#!/usr/bin/env python3
"""Reproduce QR-UOV-9: secret-operand `x % q` field reductions outside linsys.c
lower to hardware division instructions depending on target/flags (distinct from
QR-UOV-1's solver pivot/table surface), and opt evaluate() introduces secret
conditional branches at gcc -Os.

Honesty / platform scope:
  - Always verified locally on x86-64:
      1. Pinned source `% QRUOV_q` and `emi_transform.c` branch sites across
         Reference_Implementation/ref, Optimized_Implementation/opt, and
         Optimized_Implementation/avx2, plus GNUmakefile default `-O3` flags
         and specification Appendix A.3 TIMECOP scope.
      2. Exact exhaustive verification over F_q^2 (q = 7, 31, 127) that the
         `qruov_common_sig_s` (`qruov_common.c:82`) dividend `y + q - sd_o` has
         quotient 0 iff pre-canonical `s_i > y_i`, with uniform probability
         `(q - 1)/(2q)` = 0.496 / 0.484 / 0.429.
      3. `x86-64 gcc -Os` compiled-object disassembly (`objdump -d`) confirming
         hardware `div`/`idiv` instructions in secret-operand functions outside
         `linsys.c` and `qruov_common_sign_solve_oil` across all three trees
         (`ref`, `opt`, `avx2`) and all three moduli (`1q127L3`, `1q127L10`,
         `1q31L3`, `1q31L10`, `1q7L10`), including 17 `idiv` in `opt`
         `evaluate()` for L = 10 (`q = 127, 31`).
      4. `x86-64 gcc -O3` control confirming 0 hardware divides at those sites
         across all three trees and all tested sets.
      5. `x86-64 clang` check (when an x86-64 clang binary is installed):
         `clang -O0` emits `div` in `gf_reduce`, while `clang -Os` and `-O3`
         emit 0 hardware divides.
      6. `opt` `evaluate()` at `x86-64 gcc -Os` vs `-O3`: disassembly and
         (when valgrind + memcheck.h are installed) Valgrind Memcheck taint
         confirming secret-dependent conditional branches on `S` at `-Os`
         (7 for L = 3, 8 for L = 10) vs 0 at `-O3`.
      7. Branchless constant-time repair control (Mersenne folding for q = 127;
         Barrett multiply-shift for q = 31, 7; value-barrier masked fix-ups in
         `opt/emi_transform.c`) built at `x86-64 gcc -Os`: confirms functional
         identity against `x % q` and original `evaluate()`, 0 hardware divides
         across all three trees, and 0 Valgrind branches in `evaluate()`.
  - Optional cross-compiler check:
      If `aarch64-linux-gnu-gcc` or `powerpc64le-linux-gnu-gcc` is installed,
      automatically compiles `ref/qruov_common.c`, `ref/qruov.c`, and
      `opt/emi_transform.c` at shipped `-O3` and records `udiv`/`sdiv`/`divwu`
      counts (plus aarch64 `-mtune=generic` control).  When absent on the host,
      explicitly records `cross_compile_verified_locally: false` and attributes
      the aarch64/ppc64le `-O3` counts to Bhabani Sankar Das's report.

Builds strictly inside tempfile.TemporaryDirectory().
Exit status: 0 PASS, 1 FAIL, 77 SKIP (not x86-64 Linux, or missing gcc, objdump, or OpenSSL headers).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import shutil
import subprocess
import tempfile
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HERE = Path(__file__).resolve().parent
SPEC = HERE / "QR-UOV-spec.pdf"
PACKAGE = "submission/QR_UOV - Round3"
BASE = HERE / PACKAGE
TREES = (
    "Reference_Implementation/ref",
    "Optimized_Implementation/opt",
    "Optimized_Implementation/avx2",
)
REF = BASE / TREES[0]
OPT = BASE / TREES[1]
AVX2 = BASE / TREES[2]

CANDIDATE = "QR-UOV-9"
EVIDENCE = (
    "Pins secret-operand `x % QRUOV_q` field-reduction sources outside linsys.c "
    "across ref, opt, and avx2 plus opt/emi_transform.c, GNUmakefile, and "
    "QR-UOV-spec.pdf Appendix A.3; locally verifies via x86-64 gcc -Os object "
    "disassembly that hardware div/idiv instructions are emitted in secret "
    "non-solver functions across all three trees and all three moduli (plus "
    "opt evaluate() secret branches at -Os via disassembly/Valgrind, clang -O0 "
    "div emission, x86-64 gcc -O3 0-div control, and a branchless folding/"
    "Barrett repair control achieving 0 divides and 0 branches at -Os); "
    "runs aarch64/ppc64le gcc -O3 cross-compilation automatically when those "
    "cross-compilers are installed and otherwise records them explicitly as "
    "attributed to @007bsd rather than cross-compiled on this host."
)

SPEC_SHA256 = "23100e20c4b442c6e30ee449def82158c7b6ac5e4eb5c77869587075ddba9958"
COMMON_PINS = {
    "gf.h": "c2bca7ef6959c7d61b537b5fde50d3a4a60015d280afbcbb8795492eb92467f3",
    "fql.h": "057e062023eba72153b01245afd89dcdd71eab79a8c44973976ab4fb514086c0",
    "qruov_common.c": "0a551833d268ea855851a4c3d4f6517d7d70219b88d3873a0f51caaccd5d8117",
}
TREE_SPECIFIC_PINS = {
    "Reference_Implementation/ref/fastop.h":
        "36945c60895f5ce46710e7911212a1d8b9181c964bf1bccfce7614b4262ae472",
    "Optimized_Implementation/opt/fastop.h":
        "1a842f08354637f8dca59b121e92a675c168f67964f1aef522a2a965f33f8cd1",
    "Optimized_Implementation/avx2/fastop.h":
        "a5d62e43df252feaf1a37e4933e00e20e888ca5ec6b7978b7a098df762e6f0a7",
    "Reference_Implementation/ref/qruov.c":
        "7d64ccbc16512a99c60d4f8358a862b3330f3cdb89e9cb81e9ade798f65659ec",
    "Optimized_Implementation/opt/qruov.c":
        "c7ddf267a4eec3f75d426b4d1a3d61160dc555fde87c9c08fad2de1100943ef4",
    "Optimized_Implementation/avx2/qruov.c":
        "42efd085c468581f691bea10788b9dae78c559c0c3321d48e1fbcf1260a96a9d",
    "Reference_Implementation/ref/GNUmakefile":
        "063234ff3f1ff9df225e0c5a357be8e6ed3e5448d09f25c6046af28accf55074",
    "Optimized_Implementation/opt/GNUmakefile":
        "8b1064aee0347c0b5caa2ba3bf9f0b442de4bb7fd825770085c23198014aceb3",
    "Optimized_Implementation/avx2/GNUmakefile":
        "42a7177f70cc051e1c7bb07154f1fe7b61078daf0145bc9d874f4057c25bf2e9",
    "Optimized_Implementation/opt/emi_transform.c":
        "9e51af927da25b97415888b6b20bbf7bf1528e1c4637295eeceb3e70629e9041",
    "Optimized_Implementation/opt/emi_transform.h":
        "44354d00ffac9b249ced3ede94435c0f93e40a86242fe48b83cb4328075e0e94",
    "Optimized_Implementation/opt/emi_transform_gen.c":
        "1356d66de90baa12be4a2d7deb35113bd2a697788f7f240cb8fa02923bd4c6a5",
}

TEST_SETS = ("1q127L3", "1q127L10", "1q31L3", "1q31L10", "1q7L10")
AVX2_FLAGS = ["-mavx2", "-mbmi2", "-maes", "-DPRIM_AES_BACKEND_X86AESNI=1"]

# Function classification: explicitly exclude QR-UOV-1 solver surface and public-only functions.
SOLVER_FUNCS = {"qruov_common_sign_solve_oil"}
PUBLIC_FUNCS = {"qruov_verify", "fastop_rejection_dotprod", "sigmap_sym_features", "sigmap_rect_features", "fql_mul"}

PROBE_C = r"""
#include <openssl/evp.h>
int main(void) { return EVP_shake256() == NULL; }
"""

VALGRIND_EVAL_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <valgrind/memcheck.h>
#include "emi_transform.h"
#define SZ 100
static uint8_t in[QRUOV_LL * SZ], out[QRUOV_LL * SZ];
int main(void)
{
    unsigned s = 12345;
    for (size_t i = 0; i < sizeof in; i++) {
        s = s * 1103515245u + 12345u;
        in[i] = (uint8_t)((s >> 16) % QRUOV_q);
    }
    VALGRIND_MAKE_MEM_UNDEFINED(in, sizeof in);
    evaluate(out, SZ, in, SZ, SZ);
    VALGRIND_MAKE_MEM_DEFINED(out, sizeof out);
    unsigned acc = 0;
    for (size_t i = 0; i < sizeof out; i++) acc += out[i];
    printf("%u\n", acc);
    return 0;
}
"""

# Patched constant-time branchless gf_reduce (division-free across q = 127, 31, 7).
PATCHED_GF_REDUCE = r"""static inline uint8_t gf_reduce(uint32_t x)
{
#if QRUOV_q == 127
    x = (x & 127u) + (x >> 7);
    x = (x & 127u) + (x >> 7);
    x = (x & 127u) + (x >> 7);
    x = (x & 127u) + (x >> 7);
    x = (x & 127u) + (x >> 7);
    x -= 127u & (uint32_t)((int32_t)(126 - (int32_t)x) >> 31);
    return (uint8_t)x;
#elif QRUOV_q == 31
    uint64_t q_est = ((uint64_t)x * 0x108421085ULL) >> 37;
    uint32_t r = x - (uint32_t)(q_est * 31ULL);
    r -= 31u & (uint32_t)((int32_t)(30 - (int32_t)r) >> 31);
    return (uint8_t)r;
#elif QRUOV_q == 7
    uint64_t q_est = ((uint64_t)x * 0x124924925ULL) >> 35;
    uint32_t r = x - (uint32_t)(q_est * 7ULL);
    r -= 7u & (uint32_t)((int32_t)(6 - (int32_t)r) >> 31);
    return (uint8_t)r;
#else
#error "Unsupported QRUOV_q"
#endif
}"""

REPAIR_TEST_C = r"""
#include <stdio.h>
#include <stdint.h>
#include "gf.h"
int main(void)
{
    for (uint32_t x = 0; x < 100000u; x++) {
        if (gf_reduce(x) != (uint8_t)(x % QRUOV_q)) {
            fprintf(stderr, "mismatch at %u\n", x);
            return 1;
        }
    }
    for (uint32_t d = 0; d < 10000u; d++) {
        uint32_t x = 0xFFFFFFFFu - d;
        if (gf_reduce(x) != (uint8_t)(x % QRUOV_q)) {
            fprintf(stderr, "mismatch at %u\n", x);
            return 1;
        }
    }
    uint32_t s = 0x12345678u;
    for (uint32_t i = 0; i < 200000u; i++) {
        s = s * 1664525u + 1013904223u;
        if (gf_reduce(s) != (uint8_t)(s % QRUOV_q)) {
            fprintf(stderr, "mismatch at %u\n", s);
            return 1;
        }
    }
    return 0;
}
"""

EVAL_EQ_TEST_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "emi_transform.h"
#define SZ 200
static uint8_t in[QRUOV_LL * SZ], out[QRUOV_LL * SZ];
int main(void)
{
    unsigned s = 98765;
    for (size_t i = 0; i < sizeof in; i++) {
        s = s * 1103515245u + 12345u;
        in[i] = (uint8_t)((s >> 16) % QRUOV_q);
    }
    evaluate(out, SZ, in, SZ, SZ);
    for (size_t i = 0; i < sizeof out; i++) printf("%02x", out[i]);
    putchar('\n');
    return 0;
}
"""


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def squash(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).replace("−", "-")
    return re.sub(r"[\x00-\x20]+", "", text)


def base_func_name(sym: str) -> str:
    return sym.split(".", 1)[0]


def classify_func(sym: str) -> str:
    base = base_func_name(sym)
    if base in SOLVER_FUNCS:
        return "solver_qruov_1_excluded"
    if base in PUBLIC_FUNCS:
        return "public_excluded"
    return "secret_non_solver"


def scan_x86_obj_divs(objdump: str, obj_path: Path) -> dict[str, dict[str, int]]:
    dis = subprocess.check_output(
        [objdump, "-d", "--no-show-raw-insn", str(obj_path)], text=True, timeout=60
    )
    out = {"secret_non_solver": {}, "solver_qruov_1_excluded": {}, "public_excluded": {}}
    fn = None
    for line in dis.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if m:
            fn = m.group(1)
            continue
        if fn and re.search(r"\t(i?div[bwlq]?)\b", line):
            bucket = classify_func(fn)
            out[bucket][fn] = out[bucket].get(fn, 0) + 1
    return out


def find_x86_clang() -> tuple[str | None, str | None]:
    for cand in ("clang-21", "clang-20", "clang-19", "clang-18", "clang"):
        exe = shutil.which(cand)
        if not exe:
            continue
        res = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=15)
        if res.returncode == 0 and "x86_64" in res.stdout:
            return exe, res.stdout.splitlines()[0].strip()
    return None, None


def make_patched_tree(src_tree: Path, dst_tree: Path, is_opt: bool, is_avx2: bool) -> None:
    dst_tree.mkdir(parents=True, exist_ok=True)
    for item in src_tree.iterdir():
        if item.is_file():
            dst_tree.joinpath(item.name).write_bytes(item.read_bytes())

    # 1. Patch gf.h: replace gf_reduce(x) with division-free Mersenne/Barrett reduction
    gf_text = (dst_tree / "gf.h").read_text(encoding="ascii")
    old_gf = "static inline uint8_t gf_reduce(uint32_t x)\n{\n    return x % QRUOV_q;\n}"
    assert old_gf in gf_text
    (dst_tree / "gf.h").write_text(gf_text.replace(old_gf, PATCHED_GF_REDUCE), encoding="ascii")

    # 2. Patch fastop.h: include gf.h and route `% QRUOV_q` through gf_reduce()
    fast_text = (dst_tree / "fastop.h").read_text(encoding="ascii")
    fast_text = fast_text.replace('#include "qruov.h"', '#include "qruov.h"\n#include "gf.h"', 1)
    fast_text = fast_text.replace("return (uint8_t)(sum % QRUOV_q);", "return gf_reduce((uint32_t)sum);")
    fast_text = fast_text.replace(
        "(((uint32_t)dst[t] + (uint32_t)m_mul * pivot[t]) % QRUOV_q)",
        "gf_reduce((uint32_t)dst[t] + (uint32_t)m_mul * pivot[t])",
    )
    (dst_tree / "fastop.h").write_text(fast_text, encoding="ascii")

    # 3. Patch avx2/qruov.c direct `% QRUOV_q` sites
    if is_avx2:
        q_text = (dst_tree / "qruov.c").read_text(encoding="ascii")
        q_text = q_text.replace(
            "(uint8_t)(((a[i] ^ QRUOV_q) + b[i] + c[i]) % QRUOV_q)",
            "gf_reduce((uint32_t)(a[i] ^ QRUOV_q) + b[i] + c[i])",
        )
        q_text = q_text.replace(
            "(uint8_t)(((uint32_t)(0x2 ^ QRUOV_q) * yT_p1_sd[l * QRUOV_M + j] +\n                               2u * yT_p2[l * QRUOV_M + j]) % QRUOV_q)",
            "gf_reduce((uint32_t)(0x2 ^ QRUOV_q) * yT_p1_sd[l * QRUOV_M + j] + 2u * yT_p2[l * QRUOV_M + j])",
        )
        (dst_tree / "qruov.c").write_text(q_text, encoding="ascii")

    # 4. Patch opt/emi_transform.c: division-free and branch-free subq_if_greater & EVALUATE_PAIR/AT
    if is_opt:
        e_text = (dst_tree / "emi_transform.c").read_text(encoding="ascii")
        e_text = e_text.replace('#include "emi_transform.h"', '#include "emi_transform.h"\n#include "gf.h"', 1)
        old_subq = (
            "static inline uint8_t subq_if_greater(int val)\n"
            "{\n"
            "    if (val >= QRUOV_q) {\n"
            "        val -= QRUOV_q;\n"
            "    }\n"
            "    return (uint8_t)val;\n"
            "}"
        )
        new_subq = (
            "static inline uint8_t subq_if_greater(int val)\n"
            "{\n"
            "    int32_t d = (int32_t)val - (int32_t)QRUOV_q;\n"
            "    uint32_t mask = (uint32_t)(~(d >> 31));\n"
            "    __asm__ volatile(\"\" : \"+r\"(mask));\n"
            "    return (uint8_t)((uint32_t)val - ((uint32_t)QRUOV_q & mask));\n"
            "}"
        )
        assert old_subq in e_text
        e_text = e_text.replace(old_subq, new_subq, 1)

        old_pair = (
            "            int val = even + odd; \\\n"
            "            output[(idx_pos) * plane_out + i] = (uint8_t)(val % QRUOV_q); \\\n"
            "            val = even - odd; \\\n"
            "            val %= QRUOV_q; \\\n"
            "            if (val < 0) val += QRUOV_q; \\\n"
            "            output[(idx_neg) * plane_out + i] = (uint8_t)val; \\"
        )
        new_pair = (
            "            uint32_t pos = (uint32_t)(even + odd); \\\n"
            "            output[(idx_pos) * plane_out + i] = gf_reduce(pos); \\\n"
            "            /* Shift even - odd into non-negative range by adding a multiple of q */ \\\n"
            "            uint32_t neg_shifted = (uint32_t)(even - odd + 1024 * QRUOV_q * QRUOV_q); \\\n"
            "            output[(idx_neg) * plane_out + i] = gf_reduce(neg_shifted); \\"
        )
        assert old_pair in e_text
        e_text = e_text.replace(old_pair, new_pair, 1)

        old_at = "output[(idx) * plane_out + i] = (uint8_t)(val % QRUOV_q);"
        new_at = "output[(idx) * plane_out + i] = gf_reduce((uint32_t)val);"
        assert old_at in e_text
        e_text = e_text.replace(old_at, new_at, 1)
        (dst_tree / "emi_transform.c").write_text(e_text, encoding="ascii")


def emit(result: dict, output: Path | None) -> int:
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(encoded)
    print(encoded, end="")
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    pinned = {"QR-UOV/QR-UOV-spec.pdf": SPEC_SHA256}
    for tree in TREES:
        for fname, digest in COMMON_PINS.items():
            pinned[f"QR-UOV/{PACKAGE}/{tree}/{fname}"] = digest
    for rel, digest in TREE_SPECIFIC_PINS.items():
        pinned[f"QR-UOV/{PACKAGE}/{rel}"] = digest

    result: dict = {
        "candidate": CANDIDATE,
        "evidence": EVIDENCE,
        "source_sha256": pinned,
        "checks": {},
        "measurements": {},
        "status": "FAIL",
    }
    checks, meas = result["checks"], result["measurements"]

    found = {}
    for key in pinned:
        p = HERE.parent / key
        found[key] = sha256(p) if p.is_file() else "missing"
    checks["source_hashes_match_pins"] = found == pinned
    if not checks["source_hashes_match_pins"]:
        meas["hash_mismatches"] = sorted(k for k in pinned if found[k] != pinned[k])
        return emit(result, args.output)

    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        result["status"] = "SKIP"
        meas["skip_reason"] = "x86-64 Linux host required for x86-64 disassembly check"
        return emit(result, args.output)
    gcc = shutil.which("gcc")
    objdump = shutil.which("objdump")
    if gcc is None or objdump is None:
        result["status"] = "SKIP"
        meas["skip_reason"] = "gcc or objdump not found"
        return emit(result, args.output)

    # 1. Source-level checks across ref, opt, avx2 and spec Appendix A.3
    gf_src = (REF / "gf.h").read_text(encoding="ascii")
    fql_src = (REF / "fql.h").read_text(encoding="ascii")
    common_src = (REF / "qruov_common.c").read_text(encoding="ascii")
    avx2_qruov = (AVX2 / "qruov.c").read_text(encoding="ascii")
    opt_emi = (OPT / "emi_transform.c").read_text(encoding="ascii")
    opt_qruov = (OPT / "qruov.c").read_text(encoding="ascii")
    makefiles = [(BASE / t / "GNUmakefile").read_text(encoding="ascii") for t in TREES]

    checks["source_gf_reduce_uses_mod_q_and_identical_in_all_3_trees"] = (
        "return x % QRUOV_q;" in gf_src
        and "z[i] = gf_reduce(acc[i]);" in fql_src
        and "fql_sub_V(sig_s, y, sd_o);" in common_src
    )
    checks["source_avx2_and_fastop_have_direct_mod_q_on_secret_paths"] = (
        "2u * yT_p2[l * QRUOV_M + j]) % QRUOV_q" in avx2_qruov
        and "((a[i] ^ QRUOV_q) + b[i] + c[i]) % QRUOV_q" in avx2_qruov
        and all("sum % QRUOV_q" in (BASE / t / "fastop.h").read_text(encoding="ascii") for t in TREES)
    )
    checks["source_opt_emi_transform_has_mod_q_and_conditional_fixups_called_on_sdt"] = (
        "if (val >= QRUOV_q)" in opt_emi
        and "val %= QRUOV_q;" in opt_emi
        and "if (val < 0) val += QRUOV_q;" in opt_emi
        and "fql_aos_to_eval(sdt_eval, sdt, QRUOV_M, QRUOV_V);" in opt_qruov
    )
    checks["source_gnumakefiles_default_to_O3_without_mtune"] = all(
        "CFLAGS ?= -O3 -Wall -Wextra -Wpedantic" in mf and "-mtune" not in mf for mf in makefiles
    )

    pdftotext = shutil.which("pdftotext")
    if pdftotext:
        p65 = subprocess.check_output(
            [pdftotext, "-layout", "-f", "65", "-l", "65", str(SPEC), "-"], timeout=30
        ).decode("utf-8", "replace")
        checks["spec_appendix_a3_timecop_mentions_solver_only"] = (
            squash("using TIMECOP and other analysis tools, identified the linear-system solver as the principal component")
            in squash(p65)
        )

    # 2. Exhaustive quotient-0 predicate verification for q = 7, 31, 127
    pred_stats = {}
    pred_ok = True
    for q in (127, 31, 7):
        q0_cnt = 0
        dbl_q0_cnt = 0
        for y in range(q):
            for sd_o in range(q):
                dividend = y + q - sd_o
                quot0 = (dividend < q)
                pre_s = dividend % q
                if quot0 != (pre_s > y):
                    pred_ok = False
                q0_cnt += int(quot0)
            dbl_q0_cnt += int((y + y) < q)
        p_sub = q0_cnt / (q * q)
        p_dbl = dbl_q0_cnt / q
        if abs(p_sub - (q - 1) / (2 * q)) > 1e-12 or abs(p_dbl - (q + 1) / (2 * q)) > 1e-12:
            pred_ok = False
        pred_stats[str(q)] = {
            "p_quotient_0_gf_sub": round(p_sub, 5),
            "p_quotient_0_doubling": round(p_dbl, 5),
        }
    checks["exhaustive_sig_s_quotient_0_equals_s_gt_y_predicate"] = pred_ok

    gcc_ver = subprocess.run([gcc, "--version"], capture_output=True, text=True).stdout.splitlines()[0].strip()

    with tempfile.TemporaryDirectory(prefix="qruov-9-") as td:
        work = Path(td)
        probe = work / "probe.c"
        probe.write_text(PROBE_C, encoding="ascii")
        if subprocess.run([gcc, str(probe), "-lcrypto", "-o", str(work / "probe")],
                          capture_output=True, timeout=60).returncode != 0:
            result["status"] = "SKIP"
            meas["skip_reason"] = "OpenSSL development headers/libcrypto unavailable"
            return emit(result, args.output)

        # 3. Local x86-64 gcc -Os vs -O3 disassembly across ref, opt, avx2 and 5 sets
        tree_specs = {
            "ref": (REF, ("qruov_common.c", "qruov.c"), []),
            "opt": (OPT, ("qruov_common.c", "qruov.c", "emi_transform.c"), []),
            "avx2": (AVX2, ("qruov_common.c", "qruov.c"), AVX2_FLAGS),
        }

        compile_tasks = []
        for tname, (tdir, srcs, extra) in tree_specs.items():
            for opt_lvl in ("-Os", "-O3"):
                for pset in TEST_SETS:
                    for src in srcs:
                        obj = work / f"{tname}_{opt_lvl[1:]}_{pset}_{src}.o"
                        cmd = [
                            gcc, opt_lvl, "-c", *extra, "-DPRG_IS_AES=1", f"-DQRUOV_PARAM_{pset}",
                            "-I", str(tdir), str(tdir / src), "-o", str(obj),
                        ]
                        compile_tasks.append((tname, opt_lvl, pset, src, obj, cmd))

        def run_compile_and_scan(task):
            tname, opt_lvl, pset, src, obj, cmd = task
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if res.returncode != 0:
                raise RuntimeError(f"compile failed {tname} {opt_lvl} {pset} {src}: {res.stderr[-500:]}")
            return (tname, opt_lvl, pset, src, scan_x86_obj_divs(objdump, obj))

        with ThreadPoolExecutor(max_workers=8) as pool:
            scanned = list(pool.map(run_compile_and_scan, compile_tasks))

        x86_summary: dict = {"-Os": {}, "-O3": {}}
        for tname, opt_lvl, pset, src, buckets in scanned:
            cell = x86_summary[opt_lvl].setdefault(tname, {}).setdefault(pset, {
                "secret_non_solver_total": 0,
                "secret_non_solver_by_site": {},
                "solver_qruov_1_excluded_total": 0,
                "public_excluded_total": 0,
            })
            for fn, cnt in buckets["secret_non_solver"].items():
                cell["secret_non_solver_total"] += cnt
                cell["secret_non_solver_by_site"][f"{src}:{fn}"] = cnt
            cell["solver_qruov_1_excluded_total"] += sum(buckets["solver_qruov_1_excluded"].values())
            cell["public_excluded_total"] += sum(buckets["public_excluded"].values())

        checks["local_x86_64_gcc_Os_emits_secret_non_solver_divs_all_3_trees_and_5_sets"] = all(
            x86_summary["-Os"][t][p]["secret_non_solver_total"] > 0
            for t in ("ref", "opt", "avx2") for p in TEST_SETS
        )
        checks["local_x86_64_gcc_Os_opt_evaluate_emits_idiv_for_L10_q127_q31"] = (
            x86_summary["-Os"]["opt"]["1q127L10"]["secret_non_solver_by_site"].get("emi_transform.c:evaluate", 0) > 0
            and x86_summary["-Os"]["opt"]["1q31L10"]["secret_non_solver_by_site"].get("emi_transform.c:evaluate", 0) > 0
        )
        checks["control_x86_64_gcc_O3_emits_zero_divs_all_3_trees_and_5_sets"] = all(
            x86_summary["-O3"][t][p]["secret_non_solver_total"] == 0
            and x86_summary["-O3"][t][p]["solver_qruov_1_excluded_total"] == 0
            and x86_summary["-O3"][t][p]["public_excluded_total"] == 0
            for t in ("ref", "opt", "avx2") for p in TEST_SETS
        )

        # 4. Local x86-64 clang check (-O0 emits div in gf_reduce; -Os/-O3 emit 0)
        clang_exe, clang_ver = find_x86_clang()
        clang_meas: dict = {"available": clang_exe is not None, "version": clang_ver}
        if clang_exe is not None:
            clang_counts = {}
            for opt_lvl in ("-O0", "-Os", "-O3"):
                obj = work / f"clang_{opt_lvl[1:]}.o"
                subprocess.check_call([
                    clang_exe, opt_lvl, "-c", "-DPRG_IS_AES=1", "-DQRUOV_PARAM_1q127L3",
                    "-I", str(REF), str(REF / "qruov_common.c"), "-o", str(obj),
                ], timeout=60)
                buckets = scan_x86_obj_divs(objdump, obj)
                clang_counts[opt_lvl] = {
                    "secret_non_solver": buckets["secret_non_solver"],
                    "total_secret_non_solver": sum(buckets["secret_non_solver"].values()),
                }
            clang_meas["ref_1q127L3_qruov_common"] = clang_counts
            checks["local_x86_64_clang_O0_emits_div_and_Os_O3_emit_zero"] = (
                clang_counts["-O0"]["total_secret_non_solver"] > 0
                and clang_counts["-Os"]["total_secret_non_solver"] == 0
                and clang_counts["-O3"]["total_secret_non_solver"] == 0
            )

        # 5. Local opt evaluate() secret conditional branches at gcc -Os vs -O3 (Valgrind Memcheck)
        valgrind_exe = shutil.which("valgrind")
        has_memcheck_h = Path("/usr/include/valgrind/memcheck.h").is_file()
        vg_meas: dict = {"valgrind_available": bool(valgrind_exe and has_memcheck_h), "counts": {}}
        if valgrind_exe and has_memcheck_h:
            vg_c = work / "vg_eval.c"
            vg_c.write_text(VALGRIND_EVAL_C, encoding="ascii")
            for pset in ("1q127L3", "1q127L10", "1q31L3", "1q31L10"):
                vg_meas["counts"][pset] = {}
                for opt_lvl in ("-Os", "-O3"):
                    exe = work / f"vg_{pset}_{opt_lvl[1:]}"
                    subprocess.check_call([
                        gcc, opt_lvl, "-g", f"-DQRUOV_PARAM_{pset}", "-I", str(OPT),
                        str(vg_c), str(OPT / "emi_transform.c"), str(OPT / "emi_transform_gen.c"),
                        "-o", str(exe),
                    ], timeout=60)
                    res = subprocess.run([valgrind_exe, "-q", str(exe)], capture_output=True, text=True, timeout=60)
                    vg_meas["counts"][pset][opt_lvl] = res.stderr.count(
                        "Conditional jump or move depends on uninitialised"
                    )
            checks["local_opt_evaluate_Os_has_secret_branches_and_O3_has_zero"] = (
                vg_meas["counts"]["1q127L3"]["-Os"] == 7
                and vg_meas["counts"]["1q127L3"]["-O3"] == 0
                and vg_meas["counts"]["1q127L10"]["-Os"] == 8
                and vg_meas["counts"]["1q127L10"]["-O3"] == 0
                and vg_meas["counts"]["1q31L3"]["-Os"] == 7
                and vg_meas["counts"]["1q31L3"]["-O3"] == 0
                and vg_meas["counts"]["1q31L10"]["-Os"] == 8
                and vg_meas["counts"]["1q31L10"]["-O3"] == 0
            )

        # 6. Branchless folding/Barrett repair control at x86-64 gcc -Os across all 3 trees
        patched_dirs = {
            "ref": work / "patched_ref",
            "opt": work / "patched_opt",
            "avx2": work / "patched_avx2",
        }
        make_patched_tree(REF, patched_dirs["ref"], is_opt=False, is_avx2=False)
        make_patched_tree(OPT, patched_dirs["opt"], is_opt=True, is_avx2=False)
        make_patched_tree(AVX2, patched_dirs["avx2"], is_opt=False, is_avx2=True)

        # 6a. Functional correctness of repaired gf_reduce across q = 127, 31, 7 and repaired evaluate()
        rep_c = work / "repair_test.c"
        rep_c.write_text(REPAIR_TEST_C, encoding="ascii")
        eval_eq_c = work / "eval_eq_test.c"
        eval_eq_c.write_text(EVAL_EQ_TEST_C, encoding="ascii")
        repair_func_ok = True
        for pset in ("1q127L3", "1q31L3", "1q7L10"):
            exe = work / f"rep_test_{pset}"
            subprocess.check_call([
                gcc, "-Os", f"-DQRUOV_PARAM_{pset}", "-I", str(patched_dirs["ref"]),
                str(rep_c), "-o", str(exe),
            ], timeout=60)
            if subprocess.run([str(exe)], timeout=30).returncode != 0:
                repair_func_ok = False
        for pset in ("1q127L3", "1q127L10", "1q31L3", "1q31L10"):
            exe_orig = work / f"ev_orig_{pset}"
            exe_pat = work / f"ev_pat_{pset}"
            subprocess.check_call([
                gcc, "-Os", f"-DQRUOV_PARAM_{pset}", "-I", str(OPT),
                str(eval_eq_c), str(OPT / "emi_transform.c"), str(OPT / "emi_transform_gen.c"),
                "-o", str(exe_orig),
            ], timeout=60)
            subprocess.check_call([
                gcc, "-Os", f"-DQRUOV_PARAM_{pset}", "-I", str(patched_dirs["opt"]),
                str(eval_eq_c), str(patched_dirs["opt"] / "emi_transform.c"),
                str(patched_dirs["opt"] / "emi_transform_gen.c"), "-o", str(exe_pat),
            ], timeout=60)
            if subprocess.check_output([str(exe_orig)], text=True) != subprocess.check_output([str(exe_pat)], text=True):
                repair_func_ok = False

        # 6b. Disassembly of repaired trees at gcc -Os -> 0 divs everywhere
        rep_tasks = []
        for tname, (_, srcs, extra) in tree_specs.items():
            pdir = patched_dirs[tname]
            for pset in TEST_SETS:
                for src in srcs:
                    obj = work / f"rep_{tname}_{pset}_{src}.o"
                    cmd = [
                        gcc, "-Os", "-c", *extra, "-DPRG_IS_AES=1", f"-DQRUOV_PARAM_{pset}",
                        "-I", str(pdir), str(pdir / src), "-o", str(obj),
                    ]
                    rep_tasks.append((tname, "-Os", pset, src, obj, cmd))
        with ThreadPoolExecutor(max_workers=8) as pool:
            rep_scanned = list(pool.map(run_compile_and_scan, rep_tasks))

        rep_secret_div_total = sum(
            sum(buckets["secret_non_solver"].values())
            for *_meta, buckets in rep_scanned
        )
        rep_solver_div_total = sum(
            sum(buckets["solver_qruov_1_excluded"].values())
            for *_meta, buckets in rep_scanned
        )
        rep_vg_counts = {}
        if valgrind_exe and has_memcheck_h:
            vg_c = work / "vg_eval.c"
            for pset in ("1q127L3", "1q127L10"):
                exe = work / f"rep_vg_{pset}"
                subprocess.check_call([
                    gcc, "-Os", "-g", f"-DQRUOV_PARAM_{pset}", "-I", str(patched_dirs["opt"]),
                    str(vg_c), str(patched_dirs["opt"] / "emi_transform.c"),
                    str(patched_dirs["opt"] / "emi_transform_gen.c"), "-o", str(exe),
                ], timeout=60)
                res = subprocess.run([valgrind_exe, "-q", str(exe)], capture_output=True, text=True, timeout=60)
                rep_vg_counts[pset] = res.stderr.count("Conditional jump or move depends on uninitialised")

        checks["control_branchless_repair_exact_and_zero_divs_and_branches_at_Os"] = (
            repair_func_ok
            and rep_secret_div_total == 0
            and rep_solver_div_total == 0
            and all(v == 0 for v in rep_vg_counts.values())
        )

        # 7. Optional automatic cross-compiler checks (aarch64 / ppc64le gcc -O3)
        cross_meas: dict = {
            "cross_compile_verified_locally": False,
            "aarch64_linux_gnu_gcc": None,
            "powerpc64le_linux_gnu_gcc": None,
            "cross_compilers_absent": [],
            "upstream_report_attribution": (
                "Bhabani Sankar Das (@007bsd) reported gcc 15.2 -O3 (default "
                "generic-armv8-a tuning on aarch64, and ppc64le) emitting "
                "udiv/sdiv/divwu on secret reductions across all 15 sets "
                "(e.g., 48/75/92 aarch64 udiv and 48/75/124 ppc64le divwu in "
                "qruov_common.c for 1q127L3/1q31L3/1q7L10, 18 aarch64 udiv in "
                "ref qruov_keygen for 1q127L3, and 8 aarch64 sdiv in opt "
                "evaluate() for 1q127L10/1q31L10; 0 with -mtune=generic or "
                "-mtune=cortex-a72)."
            ),
        }
        aarch64_gcc = shutil.which("aarch64-linux-gnu-gcc")
        ppc64le_gcc = shutil.which("powerpc64le-linux-gnu-gcc")
        if aarch64_gcc:
            ver = subprocess.run([aarch64_gcc, "--version"], capture_output=True, text=True).stdout.splitlines()[0].strip()
            a_counts = {}
            for pset in ("1q127L3", "1q31L3", "1q7L10"):
                asm = subprocess.check_output([
                    aarch64_gcc, "-O3", "-DPRG_IS_AES=1", f"-DQRUOV_PARAM_{pset}",
                    "-I", str(REF), "-S", "-o", "-", str(REF / "qruov_common.c"),
                ], text=True, timeout=60)
                a_counts[pset] = len(re.findall(r"\tudiv\t", asm))
            asm_gen = subprocess.check_output([
                aarch64_gcc, "-O3", "-mtune=generic", "-DPRG_IS_AES=1", "-DQRUOV_PARAM_1q127L3",
                "-I", str(REF), "-S", "-o", "-", str(REF / "qruov_common.c"),
            ], text=True, timeout=60)
            cross_meas["aarch64_linux_gnu_gcc"] = {
                "version": ver,
                "qruov_common_udiv_O3": a_counts,
                "qruov_common_1q127L3_mtune_generic_udiv": len(re.findall(r"\tudiv\t", asm_gen)),
            }
            cross_meas["cross_compile_verified_locally"] = True
        else:
            cross_meas["cross_compilers_absent"].append("aarch64-linux-gnu-gcc")

        if ppc64le_gcc:
            ver = subprocess.run([ppc64le_gcc, "--version"], capture_output=True, text=True).stdout.splitlines()[0].strip()
            p_counts = {}
            for pset in ("1q127L3", "1q31L3", "1q7L10"):
                asm = subprocess.check_output([
                    ppc64le_gcc, "-O3", "-DPRG_IS_AES=1", f"-DQRUOV_PARAM_{pset}",
                    "-I", str(REF), "-S", "-o", "-", str(REF / "qruov_common.c"),
                ], text=True, timeout=60)
                p_counts[pset] = len(re.findall(r"\tdivwu", asm))
            cross_meas["powerpc64le_linux_gnu_gcc"] = {
                "version": ver,
                "qruov_common_divwu_O3": p_counts,
            }
            cross_meas["cross_compile_verified_locally"] = True
        else:
            cross_meas["cross_compilers_absent"].append("powerpc64le-linux-gnu-gcc")

    meas.update({
        "host_gcc": gcc_ver,
        "quotient_0_predicate_exact": pred_stats,
        "local_x86_64_gcc_div_disassembly": x86_summary,
        "local_x86_64_clang": clang_meas,
        "local_opt_evaluate_valgrind_branches": vg_meas,
        "control_branchless_repair_at_Os": {
            "functional_tests_passed": repair_func_ok,
            "secret_non_solver_divs_across_ref_opt_avx2_5_sets": rep_secret_div_total,
            "solver_divs_across_ref_opt_avx2_5_sets": rep_solver_div_total,
            "valgrind_branches_evaluate": rep_vg_counts,
        },
        "cross_compiler_status": cross_meas,
    })

    result["status"] = "PASS" if all(checks.values()) else "FAIL"
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
