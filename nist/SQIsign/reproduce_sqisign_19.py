#!/usr/bin/env python3
"""SQIsign-19: clang default Release (ThinLTO) compiles ec_theta_to_montgomery's masked select into secret-selected address loads.

Independently verifies that under host clang (e.g. clang 21) the submission's
default Release build — which enables ThinLTO via .cmake/flags.cmake — lowers
the masked Montgomery-model selection in ec_theta_to_montgomery
(src/ec/ref/lvlx/normalize.c:99-117, inside the ec/gf modules claimed
constant-time in README.md and Section 8.5) into cmov-selected pointer loads
(secret-dependent addresses) that the non-LTO ctgrind CI job never observes.

What the script does, strictly inside tempfile.TemporaryDirectory():

1. Pins normalize.c, fp.c, fp2.c, fp_generic.c, splitting.c, .cmake/flags.cmake,
   README.md, and test/ct-quaternion.supp (and checks spec Ch. 7 / Section 8.5
   when pdftotext is available, plus broadwell/arm64 source equality).
2. Builds unmodified Reference_Implementation p324_3 (and Additional_Implementations/
   broadwell p324_3, p500_27, p664_17) with host clang default Release (ThinLTO)
   and verifies via objdump that:
   - -flto=thin is active by default in CMake Release build files;
   - ec_theta_to_montgomery contains cmov-selected pointer-then-deref loads
     (e.g. 12 in ref p324_3; 12/16/44 in broadwell p324_3/p500_27/p664_17).
3. Builds controls for p324_3 with gcc default Release and with a local
   value-barrier repair (__asm__ volatile("" : "+r"(cw)) in fp_select) under
   host clang default Release, verifying 0 pointer-select-then-deref sequences.
4. Runs Valgrind Memcheck taint verification on:
   - a targeted ctgrind driver linked against the ACTUAL default Release
     p324_3 libraries (clang ThinLTO vs gcc Release vs clang ThinLTO repaired),
     confirming 48 "Use of uninitialised value of size 8" secret-address
     reports in ec_theta_to_montgomery under clang Release vs 0 under gcc
     Release and 0 under the value-barrier repair;
   - the submission's own ctgrind harness (sqisign_test_ct_p324_3) under host
     clang RelWithDebInfo + -flto=thin, confirming secret-address reports at
     normalize.c:113 and :116 on the live keygen/sign path.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing x86-64 Linux, host clang, gcc,
cmake, objdump, valgrind, or valgrind/memcheck.h).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import platform
import re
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
BW = PACKAGE / "Additional_Implementations/broadwell"

SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"
PINNED = {
    "src/ec/ref/lvlx/normalize.c": "48bfbf00836e4ec69e1a1ece00c33b923abfbfae4217467ad5900aef2992c874",
    "src/gf/ref/lvlx/fp.c": "bf196dde5b4179f59240222af0c52d94b0878dfbc8ef074109e82a4f056d7da1",
    "src/gf/ref/lvlx/fp2.c": "e08ce4b2fa3935ba6230a29829c1834864dce0fc1be7f6462870d734fd12704b",
    "src/gf/sat64/lvlx/fp_generic.c": "e2c924ed1b2f5780ce1d64a1c737b736cb202d14209d213dce86baac9e98b01c",
    "src/hd/ref/lvlx/splitting.c": "6e56d1345e01dde28b5c24e186331419902724cdadac00fa28218885fccd838e",
    ".cmake/flags.cmake": "2b9833b73c183ffeef56f74fb4b56ecd7d7c358e71ea58c0ab7bff590b650ea9",
    "README.md": "c3899acb348d480c0092a66d309c87b74064ba4bd7f6dfadf39f5424fb75dd1d",
    "test/ct-quaternion.supp": "d51a9f38b19b74c4ed1718e25e53ce05c3214b410afa74f0f031b973c7cbbd5f",
}

DET_SEED = (
    "--seed=0102030405060708090a0b0c0d0e0f101112131415161718"
    "191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30"
)

DIRECT_CT_DRIVER = r"""
#include <stdio.h>
#include <valgrind/memcheck.h>
#include <ec.h>

int main(void) {
    ec_point_t th;
    ec_curve_t E;
    ec_change_coord_matrix_t M;
    fp_set_small(&th.x.re, 3);
    fp_set_small(&th.x.im, 7);
    fp_set_small(&th.z.re, 11);
    fp_set_small(&th.z.im, 13);
    VALGRIND_MAKE_MEM_UNDEFINED(&th, sizeof(th));
    int ok = ec_theta_to_montgomery(&E, &M, &th);
    VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof(ok));
    VALGRIND_MAKE_MEM_DEFINED(&E, sizeof(E));
    VALGRIND_MAKE_MEM_DEFINED(&M, sizeof(M));
    printf("ok=%d\n", ok);
    return ok ? 0 : 1;
}
"""


def find_host_compiler(names: tuple[str, ...], expected_arch: str) -> str | None:
    candidates: list[str] = []
    for name in names:
        found = shutil.which(name)
        if found and found not in candidates:
            candidates.append(found)
        for prefix in ("/usr/bin", "/usr/local/bin"):
            p = Path(prefix) / name
            if p.is_file() and str(p) not in candidates:
                candidates.append(str(p))
    for cand in candidates:
        res = subprocess.run([cand, "-dumpmachine"], capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip().startswith(expected_arch):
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


def compiler_version(cc: str) -> str:
    res = subprocess.run([cc, "--version"], capture_output=True, text=True)
    return res.stdout.splitlines()[0].strip() if res.returncode == 0 and res.stdout else "unknown"


def extract_function_disasm(binary: Path, func_substr: str) -> str:
    res = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", str(binary)],
        capture_output=True,
        text=True,
        check=True,
    )
    out_lines: list[str] = []
    inside = False
    for line in res.stdout.splitlines():
        if re.search(rf"<[A-Za-z0-9_.]*{re.escape(func_substr)}[A-Za-z0-9_.]*>:", line):
            inside = True
        elif inside and line == "":
            inside = False
        if inside:
            out_lines.append(line)
    return "\n".join(out_lines)


def count_pointer_select_loads(disasm: str) -> list[tuple[str, str, str]]:
    """Count x86-64 cmov results dereferenced as a memory base register within 4 instructions."""
    ins = [
        line.split("\t", 1)[1].strip()
        for line in disasm.splitlines()
        if "\t" in line and re.match(r"\s*[0-9a-f]+:", line)
    ]
    hits: list[tuple[str, str, str]] = []
    for i, s in enumerate(ins):
        m = re.match(r"cmov\w+\s+\S+,%(\w+)$", s)
        if not m:
            continue
        reg = m.group(1)
        for j in range(i + 1, min(i + 5, len(ins))):
            if re.search(rf"\(%{reg}[,)]", ins[j]):
                prev = ins[i - 1] if i > 0 else ""
                hits.append((prev, s, ins[j]))
                break
            if re.search(rf",%{reg}$", ins[j]) and not ins[j].startswith(("cmp", "test")):
                break
    return hits


def parse_valgrind_ec_theta(vg_text: str) -> dict:
    """Count Valgrind Memcheck error blocks whose stack includes ec_theta_to_montgomery."""
    blocks = re.split(r"\n==\d+==\s*\n", vg_text)
    ec_blocks = 0
    uninit_size8_blocks = 0
    line_hits: dict[str, int] = {}
    for blk in blocks:
        if "ec_theta_to_montgomery" not in blk:
            continue
        ec_blocks += 1
        if "Use of uninitialised value of size 8" in blk:
            uninit_size8_blocks += 1
        for m in re.finditer(r"ec_theta_to_montgomery\s+\([^:)]+:(\d+)\)", blk):
            ln = m.group(1)
            line_hits[ln] = line_hits.get(ln, 0) + 1
    return {
        "ec_theta_blocks": ec_blocks,
        "uninit_size8_blocks": uninit_size8_blocks,
        "line_hits": line_hits,
    }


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


def run_valgrind(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"valgrind run failed (rc={res.returncode}):\n{res.stderr[-2000:]}")
    return res.stdout + "\n" + res.stderr


def prepare_tree(dst: Path, apply_value_barrier: bool) -> None:
    shutil.copytree(REF, dst)
    (dst / "test/ct19_drv.c").write_text(DIRECT_CT_DRIVER, encoding="utf-8")
    cm = dst / "test/CMakeLists.txt"
    cm.write_text(
        cm.read_text(encoding="utf-8")
        + """
add_executable(ct19_drv ${CMAKE_CURRENT_SOURCE_DIR}/ct19_drv.c)
target_link_libraries(ct19_drv sqisign_ec_p324_3 sqisign_gf_p324_3 sqisign_precomp_p324_3 sqisign_common_sys)
target_include_directories(ct19_drv PUBLIC ${INC_EC} ${INC_GF} ${INC_GF_P324_3} ${INC_PRECOMP_P324_3} ${INC_COMMON} ${INC_PUBLIC})
""",
        encoding="utf-8",
    )
    if apply_value_barrier:
        fp_c = dst / "src/gf/ref/lvlx/fp.c"
        txt = fp_c.read_text(encoding="utf-8")
        target = "    digit_t cw = (int32_t)ctl;\n"
        replacement = '    digit_t cw = (int32_t)ctl;\n    __asm__ volatile("" : "+r"(cw));\n'
        assert txt.count(target) == 1
        fp_c.write_text(txt.replace(target, replacement, 1), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {rel: hashlib.sha256((REF / rel).read_bytes()).hexdigest() for rel in PINNED}
    texts = {rel: (REF / rel).read_text(encoding="utf-8") for rel in PINNED}

    checks: dict[str, bool] = {
        "pinned_sources": hashes == PINNED,
        "readme_claims_hd_ec_gf_constant_time": (
            "promise constant time" in texts["README.md"] and "`hd`, `ec` and `gf`" in texts["README.md"]
        ),
        "flags_cmake_enables_lto_for_release_and_disables_for_ct": (
            'NOT CMAKE_BUILD_TYPE STREQUAL "Debug" AND NOT CMAKE_BUILD_TYPE STREQUAL "COVERAGE" AND NOT ENABLE_CT_TESTING'
            in texts[".cmake/flags.cmake"]
            and "set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)" in texts[".cmake/flags.cmake"]
        ),
        "normalize_c_uses_unbarriered_fp2_select_on_tainted_max": (
            "uint8_t max = ec_find_max_coefficient_in_list(&E->A, Montgomery_coefs, 6);" in texts["src/ec/ref/lvlx/normalize.c"]
            and "fp2_select(&M->c, &th->z, &mb, -((max == 2) || (max == 3) || (max == 4)));" in texts["src/ec/ref/lvlx/normalize.c"]
            and "d->fp[i] = a0->fp[i] ^ (cw & (a0->fp[i] ^ a1->fp[i]));" in texts["src/gf/ref/lvlx/fp.c"]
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
        checks["spec_ch7_claims_gf_ec_hd_constant_time"] = (
            hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256
            and "modules gf, ec and hd" in re.sub(r"\s+", " ", p100)
        )

    result: dict = {"id": "SQIsign-19", "source_sha256": hashes}

    arch = platform.machine()
    host_clang = find_host_compiler(("clang", "clang-21", "clang-20", "clang-19"), "x86_64")
    host_gcc = find_host_compiler(("gcc",), "x86_64")
    missing: list[str] = []
    if platform.system() != "Linux" or arch != "x86_64":
        missing.append(f"x86_64 Linux (got {platform.system()} {arch})")
    if not host_clang:
        missing.append("x86_64 clang")
    if not host_gcc:
        missing.append("x86_64 gcc")
    for tool in ("cmake", "objdump", "valgrind"):
        if not shutil.which(tool):
            missing.append(tool)
    if host_clang and not has_header(host_clang, "valgrind/memcheck.h"):
        missing.append("valgrind/memcheck.h")

    if missing:
        result.update(status="SKIP", reason=f"missing prerequisites: {', '.join(missing)}", checks=checks)
    else:
        assert host_clang is not None and host_gcc is not None
        measurements: dict = {
            "host_clang": compiler_version(host_clang),
            "host_gcc": compiler_version(host_gcc),
            "valgrind": compiler_version("valgrind"),
            "specification_text_checked": spec_checked,
        }

        with tempfile.TemporaryDirectory(prefix="sqisign-19-") as tmp:
            td = Path(tmp)
            unmod_copy = td / "ref_unmod"
            repaired_copy = td / "ref_repaired"
            prepare_tree(unmod_copy, apply_value_barrier=False)
            prepare_tree(repaired_copy, apply_value_barrier=True)

            def job_clang_rel_ref() -> dict:
                b = td / "b_clang_rel_ref"
                cmake_build(
                    unmod_copy,
                    b,
                    [f"-DCMAKE_C_COMPILER={host_clang}", "-DCMAKE_BUILD_TYPE=Release"],
                    ["PQCgenKAT_sign_p324_3", "ct19_drv"],
                )
                lto_flags = sum(p.read_text(errors="ignore").count("-flto=thin") for p in b.rglob("flags.make"))
                binp = next(b.rglob("PQCgenKAT_sign_p324_3"))
                dis = extract_function_disasm(binp, "ec_theta_to_montgomery")
                hits = count_pointer_select_loads(dis)
                vg = run_valgrind(["valgrind", "--error-limit=no", "-s", str(b / "test/ct19_drv")])
                vg_m = parse_valgrind_ec_theta(vg)
                return {
                    "thinlto_flag_refs": lto_flags,
                    "pointer_select_loads": len(hits),
                    "sample_sequences": [" | ".join(h) for h in hits[:4]],
                    "direct_release_valgrind_uninit_size8": vg_m["uninit_size8_blocks"],
                }

            def job_clang_rel_bw() -> dict:
                b = td / "b_clang_rel_bw"
                targets = ["PQCgenKAT_sign_p324_3", "PQCgenKAT_sign_p500_27", "PQCgenKAT_sign_p664_17"]
                cmake_build(BW, b, [f"-DCMAKE_C_COMPILER={host_clang}", "-DCMAKE_BUILD_TYPE=Release"], targets)
                counts = {}
                for v in ("p324_3", "p500_27", "p664_17"):
                    binp = next(b.rglob(f"PQCgenKAT_sign_{v}"))
                    dis = extract_function_disasm(binp, "ec_theta_to_montgomery")
                    counts[v] = len(count_pointer_select_loads(dis))
                return counts

            def job_gcc_rel_ref() -> dict:
                b = td / "b_gcc_rel_ref"
                cmake_build(
                    unmod_copy,
                    b,
                    [f"-DCMAKE_C_COMPILER={host_gcc}", "-DCMAKE_BUILD_TYPE=Release"],
                    ["PQCgenKAT_sign_p324_3", "ct19_drv"],
                )
                binp = next(b.rglob("PQCgenKAT_sign_p324_3"))
                dis = extract_function_disasm(binp, "ec_theta_to_montgomery")
                vg = run_valgrind(["valgrind", "--error-limit=no", "-s", str(b / "test/ct19_drv")])
                vg_m = parse_valgrind_ec_theta(vg)
                return {
                    "pointer_select_loads": len(count_pointer_select_loads(dis)),
                    "direct_release_valgrind_uninit_size8": vg_m["uninit_size8_blocks"],
                }

            def job_clang_rel_repaired() -> dict:
                b = td / "b_clang_rel_rep"
                cmake_build(
                    repaired_copy,
                    b,
                    [f"-DCMAKE_C_COMPILER={host_clang}", "-DCMAKE_BUILD_TYPE=Release"],
                    ["PQCgenKAT_sign_p324_3", "ct19_drv"],
                )
                binp = next(b.rglob("PQCgenKAT_sign_p324_3"))
                dis = extract_function_disasm(binp, "ec_theta_to_montgomery")
                vg = run_valgrind(["valgrind", "--error-limit=no", "-s", str(b / "test/ct19_drv")])
                vg_m = parse_valgrind_ec_theta(vg)
                return {
                    "pointer_select_loads": len(count_pointer_select_loads(dis)),
                    "direct_release_valgrind_uninit_size8": vg_m["uninit_size8_blocks"],
                }

            def job_shipped_ct_clang_lto() -> dict:
                b = td / "b_clang_ct_lto"
                cmake_build(
                    REF,
                    b,
                    [
                        f"-DCMAKE_C_COMPILER={host_clang}",
                        "-DENABLE_CT_TESTING=ON",
                        "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
                        "-DSQISIGN_TEST_REPS=1",
                        "-DCMAKE_C_FLAGS=-flto=thin",
                        "-DCMAKE_EXE_LINKER_FLAGS=-flto=thin",
                    ],
                    ["sqisign_test_ct_p324_3"],
                )
                binp = b / "test/sqisign_test_ct_p324_3"
                dis = extract_function_disasm(binp, "ec_theta_to_montgomery")
                vg = run_valgrind(
                    [
                        "valgrind",
                        "--max-stackframe=4116160",
                        "--num-callers=25",
                        "--error-limit=no",
                        "-s",
                        f"--suppressions={REF}/test/ct-quaternion.supp",
                        str(binp),
                        DET_SEED,
                    ]
                )
                parsed = parse_valgrind_ec_theta(vg)
                parsed["pointer_select_loads"] = len(count_pointer_select_loads(dis))
                return parsed

            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                f_clang_ref = pool.submit(job_clang_rel_ref)
                f_clang_bw = pool.submit(job_clang_rel_bw)
                f_gcc_ref = pool.submit(job_gcc_rel_ref)
                f_clang_rep = pool.submit(job_clang_rel_repaired)
                f_ct_clang = pool.submit(job_shipped_ct_clang_lto)

                m_clang_ref = f_clang_ref.result()
                m_clang_bw = f_clang_bw.result()
                m_gcc_ref = f_gcc_ref.result()
                m_clang_rep = f_clang_rep.result()
                m_ct_clang = f_ct_clang.result()

        measurements.update(
            {
                "clang_release_ref_p324_3": m_clang_ref,
                "clang_release_broadwell": m_clang_bw,
                "gcc_release_ref_p324_3": m_gcc_ref,
                "clang_release_repaired_p324_3": m_clang_rep,
                "valgrind_shipped_ct_clang_thinlto_p324_3": m_ct_clang,
            }
        )

        checks.update(
            {
                "clang_default_release_enables_thinlto": m_clang_ref["thinlto_flag_refs"] > 0,
                "clang_default_release_ref_p324_3_emits_secret_pointer_select_loads": (
                    m_clang_ref["pointer_select_loads"] > 0
                ),
                "clang_default_release_broadwell_all_levels_emit_secret_pointer_select_loads": (
                    all(m_clang_bw[v] > 0 for v in ("p324_3", "p500_27", "p664_17"))
                ),
                "control_gcc_default_release_has_zero_pointer_select_loads": (
                    m_gcc_ref["pointer_select_loads"] == 0
                ),
                "control_value_barrier_repair_clang_release_has_zero_pointer_select_loads": (
                    m_clang_rep["pointer_select_loads"] == 0
                ),
                "valgrind_direct_release_clang_reports_secret_address_loads": (
                    m_clang_ref["direct_release_valgrind_uninit_size8"] > 0
                ),
                "control_valgrind_direct_release_gcc_and_repaired_report_zero": (
                    m_gcc_ref["direct_release_valgrind_uninit_size8"] == 0
                    and m_clang_rep["direct_release_valgrind_uninit_size8"] == 0
                ),
                "valgrind_shipped_ct_harness_clang_thinlto_reports_ec_theta_secret_address": (
                    m_ct_clang["uninit_size8_blocks"] > 0 and m_ct_clang["ec_theta_blocks"] > 0
                ),
            }
        )

        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements=measurements,
            evidence=(
                f"With {measurements['host_clang']}, the default CMake Release build enables ThinLTO "
                f"({m_clang_ref['thinlto_flag_refs']} -flto=thin references) and compiles masked fp2_select "
                f"calls in ec_theta_to_montgomery into {m_clang_ref['pointer_select_loads']} cmov-selected "
                f"pointer loads in Reference_Implementation p324_3 and "
                f"{m_clang_bw['p324_3']}/{m_clang_bw['p500_27']}/{m_clang_bw['p664_17']} in "
                "Additional_Implementations/broadwell (p324_3/p500_27/p664_17), versus 0 under gcc default "
                "Release and 0 under clang default Release with a value barrier on cw in fp_select. Under "
                "Valgrind Memcheck on the default Release p324_3 libraries, ec_theta_to_montgomery produces "
                f"{m_clang_ref['direct_release_valgrind_uninit_size8']} uninitialised-address reports under "
                "clang Release versus 0 under gcc Release and 0 with the value-barrier repair; the shipped "
                "sqisign_test_ct_p324_3 harness with clang + ThinLTO corroborates "
                f"{m_ct_clang['uninit_size8_blocks']} reports on the live keygen/sign path "
                f"(line hits: {m_ct_clang['line_hits']})."
            ),
            limitations=[
                "This is a compiled-code and Valgrind Memcheck taint witness; no execution-time or cache-state side channel is measured here (the reporter's pre-registered execution-time test was null).",
                "Codegen depends on clang's inlining heuristic: Reference_Implementation p500_27 and p664_17 keep fp_select out of line under clang 21 (0 pointer selects), while broadwell inlines fp_select across all three levels.",
                "ARM64 clang and AppleClang were not tested on this x86-64 Linux host.",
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
