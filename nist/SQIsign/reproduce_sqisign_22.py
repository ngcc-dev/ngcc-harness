#!/usr/bin/env python3
"""SQIsign-22: gcc -Os (including stock MinSizeRel) and 32-bit x86 lower lll bit-count builtins to secret-dependent branches.

Independently verifies that sizered_msb (src/quaternion/ref/lvlx/lll/lehmer_xgcd.c:186-188),
inside the constant-time lattice reduction package (README.md, Chapter 7, Section 8.5),
calls __builtin_clzll(b | 1) and __builtin_clrsbll(d | 1) on secret-derived lattice
entries (reached from sizered_lehmer -> quat_lll_dim2_short_basis ->
quat_qlapoty_dim2_ct_reduce in keygen and signing):

- Under gcc -Os on x86-64 — including CMake's stock MinSizeRel build type, where
  MinSizeRel appends -Os after .cmake/flags.cmake's -O2 so -Os wins — gcc lowers
  __builtin_clrsbll to a call to libgcc's __clrsbdi2, which branches (je) on the
  secret-derived operand (d in {-1, -2}).
- Under gcc Release (-O2), gcc inlines branchless bsrq with 0 __clrsbdi2 calls.
- Replacing __builtin_clzll/__builtin_clrsbll in sizered_msb with a portable
  branch-free helper eliminates both the __clrsbdi2 call and the Valgrind
  secret-dependent jump report even at -Os.
- Under 32-bit x86 (gcc -m32 -O2 and -m32 -Os, freestanding codegen check),
  __builtin_clrsbll calls __clrsbdi2 and __builtin_clzll emits a conditional
  jump (je) on the high 32-bit word (matching mp_ct.h's RADIX_32 caveat, which
  README.md's lll section does not repeat).

What the script does, strictly inside tempfile.TemporaryDirectory():

1. Pins lehmer_xgcd.c, lll_lg2.c, gaussian_xgcd.c, qlapoty.c, lll_ct_ctgrind.c,
   mp_ct.h, .cmake/flags.cmake, and README.md (plus broadwell/arm64 equality
   and spec Ch. 7 / Section 8.5 when pdftotext is available).
2. Builds p324_3 with gcc across three CMake configurations in parallel:
   - stock MinSizeRel (-O2 ... -Os), verifying compile_commands.json effective
     flags end in -Os, objdump shows sizered_lehmer calling __clrsbdi2 and
     __clrsbdi2 containing je, and a direct quat_lll_dim2_short_basis ctgrind
     driver reports Memcheck Cond at __clrsbdi2;
   - stock Release (-O2) control: 0 __clrsbdi2 calls, bsr present, 0 Valgrind
     Cond reports in quat_lll_dim2_short_basis / __clrsbdi2;
   - branch-free sizered_msb repair built with stock MinSizeRel (-Os):
     0 __clrsbdi2 calls and 0 Valgrind Cond reports in quat_lll_dim2_short_basis.
3. In parallel, runs the submission's own ctgrind harness (sqisign_test_ct_p324_3)
   built with gcc RelWithDebInfo + -Os -g -DNDEBUG under Valgrind with
   test/ct-quaternion.supp, confirming Memcheck Cond at
   __clrsbdi2 <- sizered_msb (lehmer_xgcd.c:188) on the live keygen/sign path.
4. Runs freestanding gcc -O2, gcc -Os, and (when -m32 is supported) gcc -m32 -O2 /
   gcc -m32 -Os builtin lowering checks.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing x86-64 Linux, gcc, cmake, objdump,
valgrind, or valgrind/memcheck.h).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
SPEC = SCHEME / "SQIsign-spec.pdf"
PACKAGE = SCHEME / "submission/SQIsign"
REF = PACKAGE / "Reference_Implementation"

SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"
PINNED = {
    "src/quaternion/ref/lvlx/lll/lehmer_xgcd.c": "dc205554243267f7332161bb6737599a03e4daf432faed8cf53db85f391f6e4d",
    "src/quaternion/ref/lvlx/lll/lll_lg2.c": "94acc9bb877d8538cd3f19f191e544b07f898a7d29393f42c2c8d7eac12e7afa",
    "src/quaternion/ref/lvlx/lll/gaussian_xgcd.c": "f3f78dfb4e32d6c238c134c5ef2739c8f573959b8a85af8b910a19ab40b0a660",
    "src/quaternion/ref/lvlx/qlapoty.c": "fe7480c0554de6dcdf2e9a844de8f5df7258d842867faa2245934a2ad9151c95",
    "src/quaternion/ref/lvlx/lll/lll_ct_ctgrind.c": "7523e3ff3e43b49d88b44b66859b21ce96564c8ac988c11301693567d07e8cfc",
    "src/mp/ref/include/mp_ct.h": "6c0f0805a5fb98861314d49125936a5b604ca0e12d54c927fd1dd4875d8670a7",
    ".cmake/flags.cmake": "2b9833b73c183ffeef56f74fb4b56ecd7d7c358e71ea58c0ab7bff590b650ea9",
    "README.md": "c3899acb348d480c0092a66d309c87b74064ba4bd7f6dfadf39f5424fb75dd1d",
}

DET_SEED = (
    "--seed=0102030405060708090a0b0c0d0e0f101112131415161718"
    "191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30"
)

DIRECT_LLL_CT_DRIVER = r"""
#include <stdio.h>
#include <stdint.h>
#include <valgrind/memcheck.h>
#include <mp.h>
#include <quaternion.h>
#include <lll.h>

static void set_secret_ibz(ibz_t *x, int64_t v, int bound_bits) {
    ibz_set(x, v, bound_bits);
    VALGRIND_MAKE_MEM_UNDEFINED(x->limbs, sizeof(x->limbs));
}

int main(void) {
    ibz_mat_2x2_t basis, reduced;
    ibz_mat_2x2_init(&basis);
    ibz_mat_2x2_init(&reduced);

    /* HNF 2x2 lattices [[A, 0], [B, g]] exercising sizered_msb on secret limbs,
       including small negative/positive d values reaching d in {-1, -2}. */
    const int64_t cases[][3] = {
        { 1000003LL, 333331LL, 1LL },
        { 1000000007LL, 414213562LL, 1LL },
        { 1000000009LL, 999999999LL, 1LL },
        { 100000007LL, 50000003LL, 2LL },
        { 1234567891LL, 765432101LL, 1LL },
        { 987654323LL, 123456789LL, 3LL },
    };
    const int det_bits = 48;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        set_secret_ibz(&basis.m[0][0], cases[i][0], det_bits);
        set_secret_ibz(&basis.m[0][1], 0, det_bits);
        set_secret_ibz(&basis.m[1][0], cases[i][1], det_bits);
        set_secret_ibz(&basis.m[1][1], cases[i][2], det_bits);
        quat_lll_dim2_short_basis(&reduced, &basis, det_bits);
        VALGRIND_MAKE_MEM_DEFINED(&reduced, sizeof(reduced));
    }
    puts("done");
    return 0;
}
"""

BRANCHFREE_HELPERS = r"""
static inline uint32_t
ct_is_zero_u64_bf(uint64_t v)
{
    uint32_t r = (uint32_t)(((v | (0ULL - v)) >> 63) ^ 1ULL);
    __asm__ volatile("" : "+r"(r));
    return r;
}

static inline int32_t
ct_clz64_bf(uint64_t x)
{
    int32_t n = 0;
    uint32_t c;
    c = ct_is_zero_u64_bf(x >> 32); n += (int32_t)(c << 5); x <<= (c << 5);
    c = ct_is_zero_u64_bf(x >> 48); n += (int32_t)(c << 4); x <<= (c << 4);
    c = ct_is_zero_u64_bf(x >> 56); n += (int32_t)(c << 3); x <<= (c << 3);
    c = ct_is_zero_u64_bf(x >> 60); n += (int32_t)(c << 2); x <<= (c << 2);
    c = ct_is_zero_u64_bf(x >> 62); n += (int32_t)(c << 1); x <<= (c << 1);
    c = ct_is_zero_u64_bf(x >> 63); n += (int32_t)c;
    return n;
}

static inline int32_t
ct_clrsb64_bf(int64_t x)
{
    uint64_t ux = (uint64_t)x;
    uint64_t sign = (uint64_t)(x >> 63);
    uint64_t diff = ux ^ sign;
    int32_t z = ct_clz64_bf(diff | 1ULL) - 1;
    return z + (int32_t)ct_is_zero_u64_bf(diff);
}
"""

FREESTANDING_PROBE_C = (
    "int f(long long x){return __builtin_clrsbll(x);}\n"
    "int g(unsigned long long x){return __builtin_clzll(x|1ULL);}\n"
)


def find_host_gcc() -> str | None:
    for cand in (shutil.which("gcc"), "/usr/bin/gcc"):
        if not cand or not Path(cand).is_file():
            continue
        res = subprocess.run([cand, "-dumpmachine"], capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip().startswith("x86_64"):
            return cand
    return None


def has_header(cc: str, header: str) -> bool:
    res = subprocess.run(
        [cc, "-x", "c", "-E", "-"],
        input=f"#include <{header}>\n",
        capture_output=True,
        text=True,
    )
    return res.returncode == 0


def tool_version(cmd: str) -> str:
    res = subprocess.run([cmd, "--version"], capture_output=True, text=True)
    return res.stdout.splitlines()[0].strip() if res.returncode == 0 and res.stdout else "unknown"


def prepare_tree(dst: Path, repair_sizered: bool) -> None:
    shutil.copytree(REF, dst)
    (dst / "test/ct22_drv.c").write_text(DIRECT_LLL_CT_DRIVER, encoding="utf-8")
    cm = dst / "test/CMakeLists.txt"
    cm.write_text(
        cm.read_text(encoding="utf-8")
        + """
add_executable(ct22_drv ${CMAKE_CURRENT_SOURCE_DIR}/ct22_drv.c)
target_link_libraries(ct22_drv sqisign_quaternion_p324_3 sqisign_mp_p324_3 sqisign_precomp_p324_3 sqisign_common_sys)
target_include_directories(ct22_drv PUBLIC ${PROJECT_SOURCE_DIR}/src/quaternion/ref/lvlx/internal_quaternion_headers ${INC_QUATERNION} ${INC_MP} ${INC_PRECOMP_P324_3} ${INC_COMMON} ${INC_PUBLIC})
""",
        encoding="utf-8",
    )
    if repair_sizered:
        p = dst / "src/quaternion/ref/lvlx/lll/lehmer_xgcd.c"
        txt = p.read_text(encoding="utf-8")
        old_fn = "static int32_t\nsizered_msb(uint64_t a, uint64_t b, int64_t c, int64_t d)\n{\n    int32_t v1_shift = ct_min((int32_t)__builtin_clzll(b | 1) - 1, (int32_t)__builtin_clrsbll(d | 1));"
        new_fn = (
            BRANCHFREE_HELPERS
            + "\nstatic int32_t\nsizered_msb(uint64_t a, uint64_t b, int64_t c, int64_t d)\n{\n"
            "    int32_t v1_shift = ct_min(ct_clz64_bf(b | 1ULL) - 1, ct_clrsb64_bf(d | 1LL));"
        )
        assert txt.count(old_fn) == 1
        p.write_text(txt.replace(old_fn, new_fn, 1), encoding="utf-8")


def cmake_build(src_dir: Path, build_dir: Path, cmake_args: list[str], targets: list[str], jobs: int = 4) -> None:
    cfg = subprocess.run(
        ["cmake", "-S", str(src_dir), "-B", str(build_dir), *cmake_args],
        capture_output=True,
        text=True,
    )
    if cfg.returncode:
        raise RuntimeError(f"cmake configure failed:\n{cfg.stdout}\n{cfg.stderr}")
    bld = subprocess.run(
        ["cmake", "--build", str(build_dir), f"-j{jobs}", "--target", *targets],
        capture_output=True,
        text=True,
    )
    if bld.returncode:
        raise RuntimeError(f"cmake build failed:\n{bld.stdout}\n{bld.stderr}")


def inspect_binary_clrsb(binary: Path) -> dict:
    dis = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", str(binary)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    callers: list[str] = []
    clrsb_branches: list[str] = []
    sizered_bsr = 0
    cur = ""
    for line in dis.splitlines():
        m = re.match(r"^[0-9a-f]+\s+<([^>]+)>:", line)
        if m:
            cur = m.group(1)
            continue
        if "<__clrsbdi2" in line and "call" in line:
            callers.append(cur)
        if cur == "__clrsbdi2" and re.search(r"\tj[a-z]+\s+", line):
            clrsb_branches.append(line.split("\t", 1)[1].strip())
        if ("sizered_lehmer" in cur or "sizered_msb" in cur or "quat_lll_dim2_short_basis" in cur) and "\tbsr" in line:
            sizered_bsr += 1
    return {
        "clrsbdi2_callers": callers,
        "clrsbdi2_branches": clrsb_branches,
        "sizered_bsr_count": sizered_bsr,
    }


def parse_vg_clrsb(vg_text: str) -> dict:
    blocks = re.split(r"\n==\d+==\s*\n", vg_text)
    clrsb_cond = 0
    sizered_cond = 0
    any_lll_cond = 0
    for blk in blocks:
        if "Conditional jump or move depends on uninitialised value" not in blk:
            continue
        if "__clrsbdi2" in blk:
            clrsb_cond += 1
        if "sizered_msb" in blk or "sizered_lehmer" in blk:
            sizered_cond += 1
        if "__clrsbdi2" in blk or "sizered_" in blk or "quat_lll_dim2_short_basis" in blk:
            any_lll_cond += 1
    return {
        "clrsbdi2_cond_blocks": clrsb_cond,
        "sizered_cond_blocks": sizered_cond,
        "any_lll_cond_blocks": any_lll_cond,
    }


def run_valgrind(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"valgrind run failed (rc={res.returncode}):\n{res.stderr[-2000:]}")
    return res.stdout + "\n" + res.stderr


def check_freestanding_lowering(gcc: str, td: Path) -> dict:
    probe = td / "probe.c"
    probe.write_text(FREESTANDING_PROBE_C, encoding="utf-8")
    out: dict = {}
    for label, flags in [
        ("gcc_O2", ["-O2", "-nostdinc"]),
        ("gcc_Os", ["-Os", "-nostdinc"]),
        ("gcc_m32_O2", ["-m32", "-O2", "-nostdinc"]),
        ("gcc_m32_Os", ["-m32", "-Os", "-nostdinc"]),
    ]:
        res = subprocess.run([gcc, *flags, "-S", "-o", "-", str(probe)], capture_output=True, text=True)
        if res.returncode != 0:
            out[label] = {"supported": False}
            continue
        asm = res.stdout
        ops = re.findall(r"\b(?:call|j[a-z]+|bsr[lq]|cmov[a-z]+)\s+\S+", asm)
        out[label] = {
            "supported": True,
            "calls_clrsbdi2": "__clrsbdi2" in asm,
            "has_conditional_branch": bool(re.search(r"\bj(?!mp\b)[a-z]+\s+", asm)),
            "has_bsr": bool(re.search(r"\bbsr[lq]?\s+", asm)),
            "ops": [" ".join(op.split()) for op in ops],
        }
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {rel: hashlib.sha256((REF / rel).read_bytes()).hexdigest() for rel in PINNED}
    texts = {rel: (REF / rel).read_text(encoding="utf-8") for rel in PINNED}

    lehmer = texts["src/quaternion/ref/lvlx/lll/lehmer_xgcd.c"]
    qlapoty = texts["src/quaternion/ref/lvlx/qlapoty.c"]
    ct_lat = texts["src/quaternion/ref/lvlx/lll/lll_ct_ctgrind.c"]
    mp_ct = texts["src/mp/ref/include/mp_ct.h"]
    flags_cm = texts[".cmake/flags.cmake"]
    readme = texts["README.md"]

    checks: dict[str, bool] = {
        "pinned_sources": hashes == PINNED,
        "sizered_msb_uses_clzll_and_clrsbll_on_secret_lattice_entries": (
            "int32_t v1_shift = ct_min((int32_t)__builtin_clzll(b | 1) - 1, (int32_t)__builtin_clrsbll(d | 1));"
            in lehmer
            and "int32_t mu = sizered_msb(pa, pb, pc, pd);" in lehmer
            and "quat_lll_dim2_short_basis(Li, Li, det_bits);" in qlapoty
        ),
        "other_lll_files_and_mp_ct_also_use_builtin_clzll": (
            "__builtin_clzll" in texts["src/quaternion/ref/lvlx/lll/lll_lg2.c"]
            and "__builtin_clzll" in texts["src/quaternion/ref/lvlx/lll/gaussian_xgcd.c"]
            and "__builtin_clzll" in mp_ct
        ),
        "ct_lattice_harness_omits_quat_lll_dim2_short_basis": (
            "quat_lll_dim2_short_basis" not in ct_lat
        ),
        "flags_cmake_adds_O2_before_config_flags_and_readme_claims_lll_ct": (
            'set(STRICT_OPTIONS_C "${STRICT_OPTIONS_C} -O2")' in flags_cm
            and "deliberately constant-time" in readme
            and "Constant-time behaviour is claimed at RADIX_64; RADIX_32 is supported for correctness" in mp_ct
            and "RADIX_64" not in readme
        ),
        "shared_sources_identical_in_broadwell_and_arm64": all(
            (PACKAGE / "Additional_Implementations" / tree / rel).read_bytes() == (REF / rel).read_bytes()
            for tree in ("broadwell", "arm64")
            for rel in PINNED
            if rel != "README.md"
        ),
    }

    spec_checked = bool(shutil.which("pdftotext")) and SPEC.is_file()
    if spec_checked:
        p100 = subprocess.run(["pdftotext", "-layout", "-f", "100", "-l", "100", str(SPEC), "-"], capture_output=True, text=True).stdout
        p112 = subprocess.run(["pdftotext", "-layout", "-f", "112", "-l", "112", str(SPEC), "-"], capture_output=True, text=True).stdout
        checks["spec_ch7_and_sec_8_5_claim_constant_time_lattice_reduction"] = (
            hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256
            and "lattice reduction package in the quaternion module are implemented in constant time" in re.sub(r"\s+", " ", p100)
            and "constant-time algorithms (Section 4.3.3)" in re.sub(r"\s+", " ", p112)
        )

    result: dict = {"id": "SQIsign-22", "source_sha256": hashes}
    host_gcc = find_host_gcc()
    missing: list[str] = []
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        missing.append(f"x86_64 Linux (got {platform.system()} {platform.machine()})")
    if not host_gcc:
        missing.append("x86_64 gcc")
    for tool in ("cmake", "objdump", "valgrind"):
        if not shutil.which(tool):
            missing.append(tool)
    if host_gcc and not has_header(host_gcc, "valgrind/memcheck.h"):
        missing.append("valgrind/memcheck.h")

    if missing:
        result.update(status="SKIP", reason=f"missing prerequisites: {', '.join(missing)}", checks=checks)
    else:
        assert host_gcc is not None
        measurements: dict = {
            "host_gcc": tool_version(host_gcc),
            "valgrind": tool_version("valgrind"),
            "specification_text_checked": spec_checked,
        }

        with tempfile.TemporaryDirectory(prefix="sqisign-22-") as tmp:
            td = Path(tmp)
            unmod_copy = td / "ref_unmod"
            repaired_copy = td / "ref_repaired"
            prepare_tree(unmod_copy, repair_sizered=False)
            prepare_tree(repaired_copy, repair_sizered=True)

            def job_minsizerel() -> dict:
                b = td / "b_msr"
                cmake_build(
                    unmod_copy,
                    b,
                    [f"-DCMAKE_C_COMPILER={host_gcc}", "-DCMAKE_BUILD_TYPE=MinSizeRel", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"],
                    ["PQCgenKAT_sign_p324_3", "ct22_drv"],
                )
                cc_db = json.loads((b / "compile_commands.json").read_text(encoding="utf-8"))
                entry = next(x for x in cc_db if x["file"].endswith("lehmer_xgcd.c"))
                o_flags = [tok for tok in shlex.split(entry["command"]) if tok.startswith("-O")]
                binp = next(b.rglob("PQCgenKAT_sign_p324_3"))
                dis_info = inspect_binary_clrsb(binp)
                vg = run_valgrind(["valgrind", "--error-limit=no", "-s", str(b / "test/ct22_drv")])
                return {
                    "effective_O_flags": o_flags,
                    "disasm": dis_info,
                    "direct_valgrind": parse_vg_clrsb(vg),
                }

            def job_release() -> dict:
                b = td / "b_rel"
                cmake_build(
                    unmod_copy,
                    b,
                    [f"-DCMAKE_C_COMPILER={host_gcc}", "-DCMAKE_BUILD_TYPE=Release"],
                    ["PQCgenKAT_sign_p324_3", "ct22_drv"],
                )
                binp = next(b.rglob("PQCgenKAT_sign_p324_3"))
                dis_info = inspect_binary_clrsb(binp)
                vg = run_valgrind(["valgrind", "--error-limit=no", "-s", str(b / "test/ct22_drv")])
                return {
                    "disasm": dis_info,
                    "direct_valgrind": parse_vg_clrsb(vg),
                }

            def job_minsizerel_repaired() -> dict:
                b = td / "b_msr_rep"
                cmake_build(
                    repaired_copy,
                    b,
                    [f"-DCMAKE_C_COMPILER={host_gcc}", "-DCMAKE_BUILD_TYPE=MinSizeRel"],
                    ["PQCgenKAT_sign_p324_3", "ct22_drv"],
                )
                binp = next(b.rglob("PQCgenKAT_sign_p324_3"))
                dis_info = inspect_binary_clrsb(binp)
                vg = run_valgrind(["valgrind", "--error-limit=no", "-s", str(b / "test/ct22_drv")])
                return {
                    "disasm": dis_info,
                    "direct_valgrind": parse_vg_clrsb(vg),
                }

            def job_shipped_ct_os() -> dict:
                b = td / "b_ct_os"
                cmake_build(
                    REF,
                    b,
                    [
                        f"-DCMAKE_C_COMPILER={host_gcc}",
                        "-DENABLE_CT_TESTING=ON",
                        "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
                        "-DSQISIGN_TEST_REPS=1",
                        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-Os -g -DNDEBUG",
                    ],
                    ["sqisign_test_ct_p324_3"],
                    jobs=8,
                )
                vg = run_valgrind(
                    [
                        "valgrind",
                        "--max-stackframe=4116160",
                        "--num-callers=25",
                        "--error-limit=no",
                        "-s",
                        f"--suppressions={REF}/test/ct-quaternion.supp",
                        str(b / "test/sqisign_test_ct_p324_3"),
                        DET_SEED,
                    ]
                )
                return parse_vg_clrsb(vg)

            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                f_msr = pool.submit(job_minsizerel)
                f_rel = pool.submit(job_release)
                f_rep = pool.submit(job_minsizerel_repaired)
                f_ct = pool.submit(job_shipped_ct_os)
                f_low = pool.submit(check_freestanding_lowering, host_gcc, td)

                m_msr = f_msr.result()
                m_rel = f_rel.result()
                m_rep = f_rep.result()
                m_ct = f_ct.result()
                m_low = f_low.result()

        measurements.update(
            {
                "gcc_minsizerel_p324_3": m_msr,
                "gcc_release_p324_3": m_rel,
                "gcc_minsizerel_repaired_p324_3": m_rep,
                "valgrind_shipped_ct_gcc_Os_p324_3": m_ct,
                "freestanding_builtin_lowering": m_low,
            }
        )

        checks.update(
            {
                "stock_minsizerel_overrides_O2_with_Os": (
                    m_msr["effective_O_flags"] == ["-O2", "-Os"]
                ),
                "stock_minsizerel_calls_branching_libgcc_clrsbdi2": (
                    len(m_msr["disasm"]["clrsbdi2_callers"]) > 0
                    and len(m_msr["disasm"]["clrsbdi2_branches"]) > 0
                ),
                "control_release_O2_inlines_bsr_without_clrsbdi2": (
                    len(m_rel["disasm"]["clrsbdi2_callers"]) == 0
                    and m_rel["disasm"]["sizered_bsr_count"] > 0
                ),
                "control_repaired_minsizerel_eliminates_clrsbdi2": (
                    len(m_rep["disasm"]["clrsbdi2_callers"]) == 0
                ),
                "valgrind_direct_minsizerel_reports_secret_branch_in_clrsbdi2": (
                    m_msr["direct_valgrind"]["clrsbdi2_cond_blocks"] > 0
                ),
                "control_valgrind_direct_release_and_repaired_report_zero": (
                    m_rel["direct_valgrind"]["any_lll_cond_blocks"] == 0
                    and m_rep["direct_valgrind"]["any_lll_cond_blocks"] == 0
                ),
                "valgrind_shipped_ct_harness_gcc_Os_reports_clrsbdi2_from_sizered_msb": (
                    m_ct["clrsbdi2_cond_blocks"] > 0 and m_ct["sizered_cond_blocks"] > 0
                ),
                "freestanding_gcc_Os_calls_clrsbdi2_while_gcc_O2_inlines_bsr": (
                    m_low["gcc_Os"]["calls_clrsbdi2"]
                    and not m_low["gcc_O2"]["calls_clrsbdi2"]
                    and m_low["gcc_O2"]["has_bsr"]
                    and not m_low["gcc_O2"]["has_conditional_branch"]
                ),
            }
        )
        if m_low["gcc_m32_O2"].get("supported") and m_low["gcc_m32_Os"].get("supported"):
            checks["freestanding_gcc_m32_emits_clrsbdi2_and_clzll_branch"] = (
                m_low["gcc_m32_O2"]["calls_clrsbdi2"]
                and m_low["gcc_m32_O2"]["has_conditional_branch"]
                and m_low["gcc_m32_Os"]["calls_clrsbdi2"]
                and m_low["gcc_m32_Os"]["has_conditional_branch"]
            )

        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements=measurements,
            evidence=(
                f"With {measurements['host_gcc']}, CMake MinSizeRel compiles lehmer_xgcd.c with "
                f"{m_msr['effective_O_flags']}, lowering __builtin_clrsbll in sizered_msb to a call to "
                f"libgcc __clrsbdi2 (called by {m_msr['disasm']['clrsbdi2_callers']}, containing branch "
                f"{m_msr['disasm']['clrsbdi2_branches']}), whereas Release (-O2) inlines bsr with 0 "
                "__clrsbdi2 calls and the branch-free sizered_msb repair eliminates __clrsbdi2 even under "
                "MinSizeRel. Under Valgrind Memcheck on direct quat_lll_dim2_short_basis calls, MinSizeRel "
                f"triggers {m_msr['direct_valgrind']['clrsbdi2_cond_blocks']} secret-dependent jump reports "
                "in __clrsbdi2 versus 0 under Release and 0 under the repaired MinSizeRel control; the "
                "shipped sqisign_test_ct_p324_3 harness built with gcc -Os corroborates "
                f"{m_ct['clrsbdi2_cond_blocks']} __clrsbdi2 <- sizered_msb reports on live keygen/sign. "
                "Freestanding gcc -m32 -O2 and -m32 -Os additionally emit a conditional branch (je) for "
                "__builtin_clzll alongside the __clrsbdi2 call."
            ),
            limitations=[
                "Default Release and RelWithDebInfo builds on x86-64 GCC use -O2 (inlining branchless bsr) and are not affected; x86-64 clang 21 at -Os also emits branchless bsr.",
                "The 32-bit x86 check is freestanding assembly codegen only (no 32-bit libc link or runtime Valgrind execution); ARMv7e-M (Cortex-M4) and AArch64 toolchains were not executed.",
                "No timing side channel is measured; moreover, the reduced basis flows into documented non-constant-time multiprecision/quaternion code covered by SQIsign-2.",
            ],
        )

    rendered = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
