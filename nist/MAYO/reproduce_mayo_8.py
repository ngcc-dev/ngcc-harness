#!/usr/bin/env python3
"""MAYO-8: Windowed back-substitution in sample_solution returns 1 with an
invalid solution (A * x != y) on crafted full-rank systems, diverging from
specification Algorithm 2 (SampleSolution, Section 2.1.2).

Checks, strictly inside a temporary directory without modifying submitted files:
  1. Spec pinning: SHA-256 of MAYO-spec.pdf plus pdftotext anchors on physical
     page 10 confirming Algorithm 2 (SampleSolution) requires an unbounded
     leading-entry search returning x with A * x = y whenever rank(A) = m.
  2. Source pinning across all 5 submitted C trees (Reference_Implementation,
     Optimized_Implementation, and Additional_Implementations/{AVX2,GFNI,NEON}):
     byte-identical src/arithmetic.c, src/AVX2/echelon_form.h, and
     src/neon/echelon_form.h all share the bounded window
     col_upper_bound = MAYO_MIN(row + (32 / (m - row)), k * o), which has width
     0 for every row r <= m - 33, while Additional_Implementations/sage/mayo.sage
     follows the unbounded specification search.
  3. Direct execution of unmodified sample_solution across all four parameter
     sets (MAYO_1, MAYO_2, MAYO_3, MAYO_5) on both generic (ref/opt) and AVX2
     (avx2/gfni, when host supports AVX2) back-ends:
       - random full-rank control: 0 invalid solutions across all four sets;
       - MAYO_1 (m = 80, k * o = 80): structurally immune (no full-rank matrix
         can have a non-diagonal pivot);
       - MAYO_2 (m = 64, k * o = 65), MAYO_3 (m = 108, k * o = 110), and
         MAYO_5 (m = 142, k * o = 144):
           * col0_zero (every row pivot shifted right by 1): sample_solution
             returns 1 on 100% of verified full-rank systems while 100% fail
             A * x == y;
           * dup_col_m_minus_33 (pivot shifted right in row m - 33, window
             width 0): sample_solution returns 1 while ~15/16 fail A * x == y;
           * dup_col_m_minus_32 (pivot shifted right in row m - 32, window
             width 1): 0 failures (exact window-boundary control).
  4. Repaired unbounded-search control (col_upper_bound = k * o - 1 in a
     temporary copy of src/arithmetic.c and src/AVX2/echelon_form.h): solves
     100% of the exact failing col0_zero and dup_col_m_minus_33 full-rank
     systems with A * x == y (0 failures).
  5. Exact probability verification for uniform random A over GF(16): confirms
     the dominant miss event (first m - 32 columns linearly dependent) has
     probability about (16/15) * 2^-132 (~2^-131.91), giving an honest-signer
     A * x != y rate of about 2^-132 per signing attempt on MAYO_2/3/5.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler or pdftotext).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal, getcontext
import hashlib
import json
import math
import platform
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC_PDF = HERE / "MAYO-spec.pdf"
PKG = HERE / "submission/MAYO"
REF_TREE = PKG / "Reference_Implementation"

CANDIDATE = "MAYO-8"

PINNED_SPEC_SHA256 = (
    "1fc7561dc8ffdbe36c101b985266e4d3c8aa88fa580e18ead215a80ac7bb371f"
)
PINNED_FILES = {
    "src/arithmetic.c": "5823524f2d75d2f7dc29b403547748f2b27d03dc503a9a76d1d1acba716f07b7",
    "src/AVX2/echelon_form.h": "256c129adf8d18946c94a3c4fb4234e2ae3376baaaec9c86fa71984bf4d57090",
    "src/neon/echelon_form.h": "3bf7a8905b27dcd77fcd1f344f3c41b5b552ae987869c225cfa9a8735cc8930c",
}
PINNED_SAGE_SHA256 = (
    "6395928c7721bdaeafbd65482381bb87c3175c5727f88a7bc50e9b24acf422b6"
)

C_TREES = (
    "Reference_Implementation",
    "Optimized_Implementation",
    "Additional_Implementations/AVX2",
    "Additional_Implementations/GFNI",
    "Additional_Implementations/NEON",
)

DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mayo.h>
#include <arithmetic.h>

#define P 0

static unsigned char gmul(unsigned char a, unsigned char b) {
    unsigned char p = 0;
    for (int i = 0; i < 4; i++) {
        if (a & (1 << i)) p ^= (unsigned char)(b << i);
    }
    for (int i = 7; i >= 4; i--) {
        if (p & (1 << i)) p ^= (unsigned char)(0x13 << (i - 4));
    }
    return (unsigned char)(p & 0xf);
}

static unsigned char ginv(unsigned char a) {
    for (unsigned char b = 1; b < 16; b++) {
        if (gmul(a, b) == 1) return b;
    }
    return 0;
}

static int grank(const unsigned char *A, int m, int cols, int ko) {
    static unsigned char M[256 * 256];
    int r = 0;
    for (int i = 0; i < m; i++) {
        for (int j = 0; j < ko; j++) {
            M[i * ko + j] = A[i * cols + j];
        }
    }
    for (int c = 0; c < ko && r < m; c++) {
        int piv = -1;
        for (int i = r; i < m; i++) {
            if (M[i * ko + c]) { piv = i; break; }
        }
        if (piv < 0) continue;
        for (int j = 0; j < ko; j++) {
            unsigned char t = M[r * ko + j];
            M[r * ko + j] = M[piv * ko + j];
            M[piv * ko + j] = t;
        }
        unsigned char iv = ginv(M[r * ko + c]);
        for (int j = 0; j < ko; j++) {
            M[r * ko + j] = gmul(iv, M[r * ko + j]);
        }
        for (int i = 0; i < m; i++) {
            if (i != r && M[i * ko + c]) {
                unsigned char f = M[i * ko + c];
                for (int j = 0; j < ko; j++) {
                    M[i * ko + j] ^= gmul(f, M[r * ko + j]);
                }
            }
        }
        r++;
    }
    return r;
}

static unsigned long long st = 88172645463325252ULL;
static unsigned char rnd16(void) {
    unsigned long long z = (st += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    z ^= z >> 31;
    return (unsigned char)(z & 15);
}

typedef struct {
    int full_rank;
    int ret1;
    int bad;
} stats_t;

static stats_t run_case(int mode, int trials, int m, int k, int o, int cols, int ko) {
    static unsigned char A[(M_MAX + 7) / 8 * 8 * (K_MAX * O_MAX + 1) + 32];
    static unsigned char A0[256 * 256];
    static unsigned char y[M_MAX], r[K_MAX * O_MAX + 1], x[K_MAX * N_MAX];

    /* Deterministic per-mode seed so repaired vs unmodified test identical matrices */
    st = 88172645463325252ULL + (unsigned long long)(mode + 1) * 0x100000001b3ULL;

    stats_t out = {0, 0, 0};
    for (int t = 0; t < trials; t++) {
        memset(A, 0, sizeof A);
        for (int i = 0; i < m; i++) {
            for (int j = 0; j < ko; j++) {
                A[i * cols + j] = rnd16();
            }
        }
        if (mode == 1) {
            for (int i = 0; i < m; i++) A[i * cols + 0] = 0;
        } else if (mode == 2) {
            for (int i = 0; i < m; i++) A[i * cols + (m - 33)] = A[i * cols + 0];
        } else if (mode == 3) {
            for (int i = 0; i < m; i++) A[i * cols + (m - 32)] = A[i * cols + 0];
        }
        for (int i = 0; i < m; i++) y[i] = rnd16();
        for (int i = 0; i < ko; i++) r[i] = rnd16();
        memcpy(A0, A, (size_t)m * (size_t)cols);

        if (grank(A0, m, cols, ko) != m) continue;
        out.full_rank++;

        if (!sample_solution(P, A, y, r, x, k, o, m, cols)) continue;
        out.ret1++;

        for (int i = 0; i < m; i++) {
            unsigned char acc = 0;
            for (int j = 0; j < ko; j++) {
                acc ^= gmul(A0[i * cols + j], x[j]);
            }
            if (acc != y[i]) {
                out.bad++;
                break;
            }
        }
    }
    return out;
}

int main(void) {
    const int m = PARAM_m(P), k = PARAM_k(P), o = PARAM_o(P), cols = PARAM_A_cols(P), ko = k * o;
    const int trials = 200;
    stats_t s0 = run_case(0, trials, m, k, o, cols, ko);
    stats_t s1 = run_case(1, trials, m, k, o, cols, ko);
    stats_t s2 = run_case(2, trials, m, k, o, cols, ko);
    stats_t s3 = run_case(3, trials, m, k, o, cols, ko);
    printf("{\"m\":%d,\"ko\":%d,"
           "\"random_control\":{\"full_rank\":%d,\"ret1\":%d,\"bad\":%d},"
           "\"col0_zero\":{\"full_rank\":%d,\"ret1\":%d,\"bad\":%d},"
           "\"dup_col_m_minus_33\":{\"full_rank\":%d,\"ret1\":%d,\"bad\":%d},"
           "\"dup_col_m_minus_32\":{\"full_rank\":%d,\"ret1\":%d,\"bad\":%d}}\n",
           m, ko,
           s0.full_rank, s0.ret1, s0.bad,
           s1.full_rank, s1.ret1, s1.bad,
           s2.full_rank, s2.ret1, s2.bad,
           s3.full_rank, s3.ret1, s3.bad);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_spec_and_sources(pdftotext_bin: str) -> dict:
    spec_sha = sha256_file(SPEC_PDF)
    pdf_text = subprocess.check_output([pdftotext_bin, str(SPEC_PDF), "-"], text=True)
    pages = pdf_text.split("\f")
    page10 = pages[9] if len(pages) >= 10 else ""
    spec_anchors = {
        "spec_sha256_match": spec_sha == PINNED_SPEC_SHA256,
        "page10_algorithm_2_samplesolution": "Algorithm 2 SampleSolution(A, y, r)" in page10,
        "page10_full_rank_promise": "satisfies Ax = y if rank(A) = m" in page10,
        "page10_unbounded_first_nonzero": (
            "Let c be the index of the first non-zero element of A[r, :]." in page10
        ),
    }

    tree_hashes_ok = {}
    for rel, expected in PINNED_FILES.items():
        all_match = True
        for tree in C_TREES:
            p = PKG / tree / rel
            if not p.is_file() or sha256_file(p) != expected:
                all_match = False
        tree_hashes_ok[rel] = all_match

    arith_lines = (REF_TREE / "src/arithmetic.c").read_text().splitlines()
    avx2_lines = (REF_TREE / "src/AVX2/echelon_form.h").read_text().splitlines()
    neon_lines = (REF_TREE / "src/neon/echelon_form.h").read_text().splitlines()
    sage_path = PKG / "Additional_Implementations/sage/mayo.sage"
    sage_text = sage_path.read_text()

    source_anchors = {
        "arithmetic_c_window_line_99": (
            "col_upper_bound = MAYO_MIN(row + (32/(m-row)), k*o);" in arith_lines[98]
        ),
        "avx2_echelon_window_line_451": (
            "int col_upper_bound = MAYO_MIN(row + (32 / (M_MAX - row)), BS_KO);"
            in avx2_lines[450]
        ),
        "neon_echelon_window_line_194": (
            "int col_upper_bound = MAYO_MIN(row + (32 / (M_MAX - row)), BS_KO);"
            in neon_lines[193]
        ),
        "sage_sha256_match": sha256_file(sage_path) == PINNED_SAGE_SHA256,
        "sage_unbounded_loop": "while A[r,c] == 0:" in sage_text,
        "sage_solution_assert": "assert A*x == y - A*r" in sage_text,
    }

    return {
        "spec_sha256": spec_sha,
        "spec_anchors": spec_anchors,
        "c_trees_checked": len(C_TREES),
        "all_5_trees_match_pinned_files": all(tree_hashes_ok.values()),
        "pinned_files": tree_hashes_ok,
        "source_anchors": source_anchors,
        "all_ok": (
            all(spec_anchors.values())
            and all(tree_hashes_ok.values())
            and all(source_anchors.values())
        ),
    }


def host_has_avx2(cc: str, work: Path) -> bool:
    if platform.machine().lower() not in ("x86_64", "amd64"):
        return False
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file() and "avx2" not in cpuinfo.read_text(errors="ignore").lower():
        return False
    probe_c = work / "avx2_probe.c"
    probe_b = work / "avx2_probe"
    probe_c.write_text("#include <immintrin.h>\nint main(void){__m256i z=_mm256_setzero_si256();return _mm256_movemask_epi8(z);}\n")
    r = subprocess.run([cc, "-std=c99", "-mavx2", str(probe_c), "-o", str(probe_b)], capture_output=True)
    return r.returncode == 0 and subprocess.run([str(probe_b)], capture_output=True).returncode == 0


def make_repaired_sources(work: Path) -> tuple[Path, Path]:
    rep_arith = work / "repaired_arithmetic.c"
    arith_txt = (REF_TREE / "src/arithmetic.c").read_text()
    old_a = "col_upper_bound = MAYO_MIN(row + (32/(m-row)), k*o);"
    new_a = "col_upper_bound = k * o - 1;"
    assert arith_txt.count(old_a) == 1
    rep_arith.write_text(arith_txt.replace(old_a, new_a, 1))

    rep_avx2_inc = work / "repaired_avx2_inc"
    rep_avx2_inc.mkdir(parents=True, exist_ok=True)
    for hdr in (REF_TREE / "src/AVX2").iterdir():
        if hdr.is_file():
            content = hdr.read_text()
            if hdr.name == "echelon_form.h":
                old_b = "int col_upper_bound = MAYO_MIN(row + (32 / (M_MAX - row)), BS_KO);"
                new_b = "int col_upper_bound = BS_KO - 1;"
                assert content.count(old_b) == 1
                content = content.replace(old_b, new_b, 1)
            (rep_avx2_inc / hdr.name).write_text(content)
    return rep_arith, rep_avx2_inc


def build_and_run(
    cc: str,
    work: Path,
    driver_c: Path,
    label: str,
    variant: int,
    backend: str,
    repaired: bool,
    rep_arith: Path,
    rep_avx2_inc: Path,
) -> tuple[str, dict]:
    exe = work / f"bin_{label}"
    arith_src = rep_arith if (repaired and backend == "generic") else (REF_TREE / "src/arithmetic.c")
    if backend == "generic":
        bflags = ["-DMAYO_BUILD_TYPE_REF", f"-I{REF_TREE}/src/generic"]
    else:
        avx2_dir = rep_avx2_inc if repaired else (REF_TREE / "src/AVX2")
        bflags = [
            "-DMAYO_BUILD_TYPE_AVX2", "-DMAYO_AVX", "-mavx2",
            f"-I{avx2_dir}", f"-I{REF_TREE}/src/generic",
        ]
    cmd = [
        cc, "-O3", "-funroll-loops", "-fno-strict-aliasing", "-std=gnu99",
        f"-DMAYO_VARIANT=MAYO_{variant}",
        f"-I{REF_TREE}/include", f"-I{REF_TREE}/src", f"-I{REF_TREE}/src/common",
        *bflags,
        str(arith_src), str(REF_TREE / "src/common/mem.c"), str(driver_c),
        "-o", str(exe),
    ]
    subprocess.run(cmd, check=True, capture_output=True)
    out = subprocess.check_output([str(exe)], text=True).strip()
    data = json.loads(out)

    rc = data["random_control"]
    c0 = data["col0_zero"]
    d33 = data["dup_col_m_minus_33"]
    d32 = data["dup_col_m_minus_32"]

    if variant == 1:
        ok = (
            data["m"] == 80
            and data["ko"] == 80
            and rc["full_rank"] > 0 and rc["ret1"] == rc["full_rank"] and rc["bad"] == 0
            and c0["full_rank"] == 0
            and d33["full_rank"] == 0
            and d32["full_rank"] == 0
        )
    elif repaired:
        ok = (
            rc["full_rank"] > 0 and rc["ret1"] == rc["full_rank"] and rc["bad"] == 0
            and c0["full_rank"] > 0 and c0["ret1"] == c0["full_rank"] and c0["bad"] == 0
            and d33["full_rank"] > 0 and d33["ret1"] == d33["full_rank"] and d33["bad"] == 0
            and d32["full_rank"] > 0 and d32["ret1"] == d32["full_rank"] and d32["bad"] == 0
        )
    else:
        ok = (
            rc["full_rank"] > 0 and rc["ret1"] == rc["full_rank"] and rc["bad"] == 0
            and c0["full_rank"] > 0 and c0["ret1"] == c0["full_rank"] and c0["bad"] == c0["full_rank"]
            and d33["full_rank"] > 0 and d33["ret1"] == d33["full_rank"] and d33["bad"] > int(0.8 * d33["full_rank"])
            and d32["full_rank"] > 0 and d32["ret1"] == d32["full_rank"] and d32["bad"] == 0
        )
    data["ok"] = ok
    return label, data


def compute_honest_probabilities() -> dict:
    getcontext().prec = 80
    out = {}
    for name, m, ko in (("MAYO_1", 80, 80), ("MAYO_2", 64, 65), ("MAYO_3", 108, 110), ("MAYO_5", 142, 144)):
        if ko == m:
            out[name] = {
                "m": m,
                "ko": ko,
                "immune": True,
                "p_first_m_minus_32_cols_dependent": 0.0,
                "log2_p_dep": None,
                "log2_p_mismatch_est": None,
            }
            continue
        prod = Decimal(1)
        for t in range(33, m + 1):
            prod *= Decimal(1) - (Decimal(16) ** (-t))
        p_dep = Decimal(1) - prod
        p_mis = p_dep * Decimal(15) / Decimal(16)
        log2_dep = math.log2(float(p_dep))
        log2_mis = math.log2(float(p_mis))
        out[name] = {
            "m": m,
            "ko": ko,
            "immune": False,
            "log2_p_dep": round(log2_dep, 3),
            "log2_p_mismatch_est": round(log2_mis, 3),
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce MAYO-8 windowed back-substitution divergence")
    ap.add_argument("--json", action="store_true", help="Print JSON summary")
    ap.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    t0 = time.monotonic()
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    pdftotext_bin = shutil.which("pdftotext")
    if not cc or not pdftotext_bin:
        reason = "missing C compiler" if not cc else "missing pdftotext"
        summary = {"candidate": CANDIDATE, "status": "SKIP", "reason": reason}
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(summary, indent=2) + "\n")
        print(f"SKIP {CANDIDATE}: {reason}")
        return 77

    spec_src = check_spec_and_sources(pdftotext_bin)
    probs = compute_honest_probabilities()

    with tempfile.TemporaryDirectory(prefix="mayo8_") as td:
        work = Path(td)
        driver_c = work / "driver.c"
        driver_c.write_text(DRIVER_C)
        rep_arith, rep_avx2_inc = make_repaired_sources(work)
        has_avx2 = host_has_avx2(cc, work)

        jobs = []
        for v in (1, 2, 3, 5):
            jobs.append((f"generic_MAYO_{v}", v, "generic", False))
        for v in (2, 3, 5):
            jobs.append((f"repaired_generic_MAYO_{v}", v, "generic", True))
        if has_avx2:
            for v in (1, 2, 3, 5):
                jobs.append((f"avx2_MAYO_{v}", v, "avx2", False))
            for v in (2, 3, 5):
                jobs.append((f"repaired_avx2_MAYO_{v}", v, "avx2", True))

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [
                pool.submit(build_and_run, cc, work, driver_c, lbl, v, b, rep, rep_arith, rep_avx2_inc)
                for lbl, v, b, rep in jobs
            ]
            runs = dict(f.result() for f in futs)

    prob_ok = (
        probs["MAYO_1"]["immune"]
        and all(
            abs(probs[n]["log2_p_dep"] - (-131.907)) < 0.02
            and abs(probs[n]["log2_p_mismatch_est"] - (-132.0)) < 0.02
            for n in ("MAYO_2", "MAYO_3", "MAYO_5")
        )
    )
    all_ok = spec_src["all_ok"] and prob_ok and all(v["ok"] for v in runs.values())

    summary = {
        "candidate": CANDIDATE,
        "status": "PASS" if all_ok else "FAIL",
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "avx2_tested": has_avx2,
        "spec_and_sources": spec_src,
        "honest_probabilities": probs,
        "runs": runs,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        g2 = runs["generic_MAYO_2"]["col0_zero"]
        g3 = runs["generic_MAYO_3"]["col0_zero"]
        g5 = runs["generic_MAYO_5"]["col0_zero"]
        r2 = runs["repaired_generic_MAYO_2"]["col0_zero"]
        print(
            f"{summary['status']} {CANDIDATE}: 5/5 C trees + spec Alg 2 pinned, "
            f"col0_zero Ax!=y generic MAYO_2={g2['bad']}/{g2['full_rank']}, "
            f"MAYO_3={g3['bad']}/{g3['full_rank']}, MAYO_5={g5['bad']}/{g5['full_rank']}, "
            f"MAYO_1 immune, avx2_tested={has_avx2}, "
            f"repaired MAYO_2={r2['bad']}/{r2['full_rank']} ({summary['elapsed_seconds']}s)"
        )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
