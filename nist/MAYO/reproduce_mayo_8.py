#!/usr/bin/env python3
"""MAYO-8: Bounded EF (+32 row) and back-substitution column windows in
sample_solution diverge from specification Algorithms 1-2 (Section 2.1.2) on
crafted linear systems across all five submitted C trees.

Checks, strictly inside a temporary directory without modifying submitted files:
  1. Spec pinning: SHA-256 of MAYO-spec.pdf plus pdftotext anchors on physical
     pages 9 and 10 confirming Algorithm 1 (EF) searches all rows pivot_row..m-1
     and Algorithm 2 (SampleSolution) performs an unbounded leading-entry search
     returning x with A * x = y if rank(A) = m and bottom otherwise.
  2. Source pinning across all 5 submitted C trees (Reference_Implementation,
     Optimized_Implementation, and Additional_Implementations/{AVX2,GFNI,NEON}):
     byte-identical src/arithmetic.c, src/generic/echelon_form.h,
     src/AVX2/echelon_form.h, src/AVX2/echelon_form_loop.h,
     src/neon/echelon_form.h, and src/neon/echelon_form_loop.h all share:
       - EF's +32 row cap: MAYO_MIN(nrows - 1, pivot_row_upper_bound + 32)
         (generic/echelon_form.h:80-81, AVX2/echelon_form.h:120,
         AVX2/echelon_form_loop.h:23, neon/echelon_form_loop.h:23), plus
         register-rounded elimination in AVX2 (pivot_col / 32) and NEON
         (pivot_col / 16);
       - back-substitution's column cap:
         col_upper_bound = MAYO_MIN(row + (32 / (m - row)), k * o)
         (arithmetic.c:99, AVX2/echelon_form.h:451, neon/echelon_form.h:194),
         which has width 0 for every row r <= m - 33;
     while Additional_Implementations/sage/mayo.sage uses unbounded searches.
  3. Direct execution of unmodified sample_solution across all four parameter
     sets (MAYO_1, MAYO_2, MAYO_3, MAYO_5) on both generic (ref/opt) and AVX2
     (when host supports AVX2) back-ends:
       (a) Back-substitution column window (200 trials/mode):
           - random full-rank control: 0 invalid solutions across all 4 sets;
           - MAYO_1 (m = 80, k * o = 80): structurally immune to the
             back-substitution window (no full-rank matrix has a non-diagonal
             pivot);
           - MAYO_2/3/5 (ko > m > 32): col0_zero returns 1 with A * x != y on
             100% of verified full-rank systems; dup_col_m_minus_33 fails ~15/16
             while dup_col_m_minus_32 has 0 failures (exact column boundary).
       (b) EF +32 row window (all 4 sets including MAYO_1):
           - ef_row33_fullrank (I_m with row 0 and row 33 swapped; col 0 rows
             0..32 zero and row 33 = 1; verified rank(A) = m):
             * generic (REF): returns 1 with A * x != y on all 4 sets including
               MAYO_1;
             * AVX2: returns 0 (false rank failure on full-rank A), directly
               diverging from generic/REF on all 4 sets;
           - ef_row32_control (row 0 swapped with row 32, inside +32 window):
             returns 1 with A * x == y on all 4 sets and both back-ends (exact
             row boundary);
           - ef_unsolvable_rank_m_minus_1 (row 0 = 0, rows 1..m-2 = e_1..e_{m-2},
             row m-1 = e_0, y[0] = 1, y[1..m-1] = 0; verified rank(A) = m - 1,
             rank([A|y]) = m): returns 1 (false success on an unsolvable system)
             across all 4 sets MAYO_1/2/3/5 on both generic (REF) and AVX2;
           - ef_unsolvable_y_nonzero_div (same rank-(m-1) matrix with y[m-1]=7):
             generic (REF) returns 0 while AVX2 returns 1 across all 4 sets
             (direct AVX2-vs-REF divergence on an unsolvable missed-pivot matrix).
  4. Repaired unbounded-search control (unbounded EF row scan and unbounded
     back-substitution column scan in temporary copies of generic and AVX2
     sources): eliminates all failures across all 4 sets (MAYO_1/2/3/5) on both
     back-ends (0 invalid full-rank solutions, all rank-(m-1) systems rejected).
  5. Honest-signer probability verification over uniform GF(16) systems:
     back-substitution miss ~2^-132 per attempt (MAYO_2/3/5; 0 for MAYO_1);
     EF +32 row-window miss union bound <= (m - 33) * 2^-132 (~2^-127.0 to
     ~2^-125.2 per attempt across MAYO_1/2/3/5).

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
    "src/generic/echelon_form.h": "98fab8fb6ac03ff1bb530f3d5fb7702912710577e5d7f10d7ebbe3a8d06382b8",
    "src/AVX2/echelon_form.h": "256c129adf8d18946c94a3c4fb4234e2ae3376baaaec9c86fa71984bf4d57090",
    "src/AVX2/echelon_form_loop.h": "1c955ccc6b862b1815a49e92186bb0db4e9d666a879125392ec5f0f5a86703d1",
    "src/neon/echelon_form.h": "3bf7a8905b27dcd77fcd1f344f3c41b5b552ae987869c225cfa9a8735cc8930c",
    "src/neon/echelon_form_loop.h": "85b8153401c9aec07c7b347e82b5ba21f609ca151df5a42c7cf294ab5990a2ca",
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

static int grank_aug(const unsigned char *A, const unsigned char *y,
                     int m, int cols, int ko, int include_y) {
    static unsigned char M[256 * 256];
    int width = include_y ? (ko + 1) : ko;
    int r = 0;
    for (int i = 0; i < m; i++) {
        for (int j = 0; j < ko; j++) {
            M[i * width + j] = A[i * cols + j];
        }
        if (include_y) {
            M[i * width + ko] = y[i];
        }
    }
    for (int c = 0; c < width && r < m; c++) {
        int piv = -1;
        for (int i = r; i < m; i++) {
            if (M[i * width + c]) { piv = i; break; }
        }
        if (piv < 0) continue;
        for (int j = 0; j < width; j++) {
            unsigned char t = M[r * width + j];
            M[r * width + j] = M[piv * width + j];
            M[piv * width + j] = t;
        }
        unsigned char iv = ginv(M[r * width + c]);
        for (int j = 0; j < width; j++) {
            M[r * width + j] = gmul(iv, M[r * width + j]);
        }
        for (int i = 0; i < m; i++) {
            if (i != r && M[i * width + c]) {
                unsigned char f = M[i * width + c];
                for (int j = 0; j < width; j++) {
                    M[i * width + j] ^= gmul(f, M[r * width + j]);
                }
            }
        }
        r++;
    }
    return r;
}

static int check_ax_eq_y(const unsigned char *A0, const unsigned char *y,
                         const unsigned char *x, int m, int cols, int ko) {
    for (int i = 0; i < m; i++) {
        unsigned char acc = 0;
        for (int j = 0; j < ko; j++) {
            acc ^= gmul(A0[i * cols + j], x[j]);
        }
        if (acc != y[i]) return 0;
    }
    return 1;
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

typedef struct {
    int rank_a;
    int rank_ay;
    int ret;
    int ax_eq_y;
    int a_last_col0;
} single_t;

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
        r[ko] = 0;
        memcpy(A0, A, (size_t)m * (size_t)cols);

        if (grank_aug(A0, y, m, cols, ko, 0) != m) continue;
        out.full_rank++;

        if (!sample_solution(P, A, y, r, x, k, o, m, cols)) continue;
        out.ret1++;

        if (!check_ax_eq_y(A0, y, x, m, cols, ko)) {
            out.bad++;
        }
    }
    return out;
}

static single_t run_ef_swap(int swap_row, int m, int k, int o, int cols, int ko) {
    static unsigned char A[(M_MAX + 7) / 8 * 8 * (K_MAX * O_MAX + 1) + 32];
    static unsigned char A0[256 * 256];
    static unsigned char y[M_MAX], r[K_MAX * O_MAX + 1], x[K_MAX * N_MAX];
    memset(A, 0, sizeof A);
    for (int i = 0; i < m; i++) A[i * cols + i] = 1;
    for (int j = 0; j < ko; j++) {
        unsigned char t = A[0 * cols + j];
        A[0 * cols + j] = A[swap_row * cols + j];
        A[swap_row * cols + j] = t;
    }
    for (int i = 0; i < m; i++) y[i] = (unsigned char)((i % 15) + 1);
    memset(r, 0, sizeof r);
    memset(x, 0, sizeof x);
    memcpy(A0, A, (size_t)m * (size_t)cols);

    single_t res;
    res.rank_a = grank_aug(A0, y, m, cols, ko, 0);
    res.rank_ay = grank_aug(A0, y, m, cols, ko, 1);
    res.ret = sample_solution(P, A, y, r, x, k, o, m, cols);
    res.ax_eq_y = check_ax_eq_y(A0, y, x, m, cols, ko);
    res.a_last_col0 = (int)A[(m - 1) * cols + 0];
    return res;
}

static single_t run_ef_unsolvable(unsigned char y_last, int m, int k, int o, int cols, int ko) {
    static unsigned char A[(M_MAX + 7) / 8 * 8 * (K_MAX * O_MAX + 1) + 32];
    static unsigned char A0[256 * 256];
    static unsigned char y[M_MAX], r[K_MAX * O_MAX + 1], x[K_MAX * N_MAX];
    memset(A, 0, sizeof A);
    /* Row 0 = 0, rows 1..m-2 = e_1..e_{m-2}, row m-1 = e_0 -> rank(A) = m - 1.
     * With y[0] = 1, equation 0 is 0*x = 1 -> rank([A|y]) = m (unsolvable). */
    for (int i = 1; i < m - 1; i++) A[i * cols + i] = 1;
    A[(m - 1) * cols + 0] = 1;
    memset(y, 0, sizeof y);
    y[0] = 1;
    y[m - 1] = y_last;
    memset(r, 0, sizeof r);
    memset(x, 0, sizeof x);
    memcpy(A0, A, (size_t)m * (size_t)cols);

    single_t res;
    res.rank_a = grank_aug(A0, y, m, cols, ko, 0);
    res.rank_ay = grank_aug(A0, y, m, cols, ko, 1);
    res.ret = sample_solution(P, A, y, r, x, k, o, m, cols);
    res.ax_eq_y = check_ax_eq_y(A0, y, x, m, cols, ko);
    res.a_last_col0 = (int)A[(m - 1) * cols + 0];
    return res;
}

int main(void) {
    const int m = PARAM_m(P), k = PARAM_k(P), o = PARAM_o(P), cols = PARAM_A_cols(P), ko = k * o;
    const int trials = 200;
    stats_t s0 = run_case(0, trials, m, k, o, cols, ko);
    stats_t s1 = run_case(1, trials, m, k, o, cols, ko);
    stats_t s2 = run_case(2, trials, m, k, o, cols, ko);
    stats_t s3 = run_case(3, trials, m, k, o, cols, ko);
    single_t e33 = run_ef_swap(33, m, k, o, cols, ko);
    single_t e32 = run_ef_swap(32, m, k, o, cols, ko);
    single_t eu0 = run_ef_unsolvable(0, m, k, o, cols, ko);
    single_t eu7 = run_ef_unsolvable(7, m, k, o, cols, ko);
    printf("{\"m\":%d,\"ko\":%d,"
           "\"random_control\":{\"full_rank\":%d,\"ret1\":%d,\"bad\":%d},"
           "\"col0_zero\":{\"full_rank\":%d,\"ret1\":%d,\"bad\":%d},"
           "\"dup_col_m_minus_33\":{\"full_rank\":%d,\"ret1\":%d,\"bad\":%d},"
           "\"dup_col_m_minus_32\":{\"full_rank\":%d,\"ret1\":%d,\"bad\":%d},"
           "\"ef_row33_fullrank\":{\"rank_a\":%d,\"rank_ay\":%d,\"ret\":%d,\"ax_eq_y\":%d,\"a_last_col0\":%d},"
           "\"ef_row32_control\":{\"rank_a\":%d,\"rank_ay\":%d,\"ret\":%d,\"ax_eq_y\":%d,\"a_last_col0\":%d},"
           "\"ef_unsolvable_rank_m_minus_1\":{\"rank_a\":%d,\"rank_ay\":%d,\"ret\":%d,\"ax_eq_y\":%d,\"a_last_col0\":%d},"
           "\"ef_unsolvable_y_nonzero_div\":{\"rank_a\":%d,\"rank_ay\":%d,\"ret\":%d,\"ax_eq_y\":%d,\"a_last_col0\":%d}}\n",
           m, ko,
           s0.full_rank, s0.ret1, s0.bad,
           s1.full_rank, s1.ret1, s1.bad,
           s2.full_rank, s2.ret1, s2.bad,
           s3.full_rank, s3.ret1, s3.bad,
           e33.rank_a, e33.rank_ay, e33.ret, e33.ax_eq_y, e33.a_last_col0,
           e32.rank_a, e32.rank_ay, e32.ret, e32.ax_eq_y, e32.a_last_col0,
           eu0.rank_a, eu0.rank_ay, eu0.ret, eu0.ax_eq_y, eu0.a_last_col0,
           eu7.rank_a, eu7.rank_ay, eu7.ret, eu7.ax_eq_y, eu7.a_last_col0);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_spec_and_sources(pdftotext_bin: str) -> dict:
    spec_sha = sha256_file(SPEC_PDF)
    pdf_text = subprocess.check_output([pdftotext_bin, str(SPEC_PDF), "-"], text=True)
    pages = pdf_text.split("\f")
    page9 = pages[8] if len(pages) >= 9 else ""
    page10 = pages[9] if len(pages) >= 10 else ""
    spec_anchors = {
        "spec_sha256_match": spec_sha == PINNED_SPEC_SHA256,
        "page9_algorithm_1_ef": "Algorithm 1 EF(B)" in page9,
        "page9_unbounded_possible_pivots": (
            "possible pivots" in page9 and "pivot row" in page9 and "i < m" in page9
        ),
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
    gen_ef_lines = (REF_TREE / "src/generic/echelon_form.h").read_text().splitlines()
    avx2_lines = (REF_TREE / "src/AVX2/echelon_form.h").read_text().splitlines()
    avx2_loop_lines = (REF_TREE / "src/AVX2/echelon_form_loop.h").read_text().splitlines()
    neon_lines = (REF_TREE / "src/neon/echelon_form.h").read_text().splitlines()
    neon_loop_lines = (REF_TREE / "src/neon/echelon_form_loop.h").read_text().splitlines()
    sage_path = PKG / "Additional_Implementations/sage/mayo.sage"
    sage_text = sage_path.read_text()

    source_anchors = {
        "generic_ef_row_window_line_80_81": (
            "for (int row = pivot_row_lower_bound;" in gen_ef_lines[79]
            and "row <= MAYO_MIN(nrows - 1, pivot_row_upper_bound + 32);" in gen_ef_lines[80]
        ),
        "gfni_ef_row_window_line_120": (
            "int search_end = MAYO_MIN(nrows - 1, pivot_row_upper_bound + 32);"
            in avx2_lines[119]
        ),
        "avx2_ef_row_window_line_23": (
            "const int ef_last = MAYO_MIN(nrows - 1, pivot_row_upper_bound + 32);"
            in avx2_loop_lines[22]
        ),
        "avx2_pivot_col_rounded_line_3": (
            "int pivot_col_rounded = pivot_col/32;" in avx2_loop_lines[2]
        ),
        "neon_ef_row_window_line_23": (
            "const int ef_last = MAYO_MIN(nrows - 1, pivot_row_upper_bound + 32);"
            in neon_loop_lines[22]
        ),
        "neon_pivot_col_rounded_line_3": (
            "int pivot_col_rounded = pivot_col/16;" in neon_loop_lines[2]
        ),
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
        "sage_unbounded_ef_loop": (
            "while next_pivot_row < self.m and B[next_pivot_row,pivot_col] == 0:" in sage_text
        ),
        "sage_unbounded_backsub_loop": "while A[r,c] == 0:" in sage_text,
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


def make_repaired_sources(work: Path) -> tuple[Path, Path, Path]:
    rep_arith = work / "repaired_arithmetic.c"
    arith_txt = (REF_TREE / "src/arithmetic.c").read_text()
    old_a = "col_upper_bound = MAYO_MIN(row + (32/(m-row)), k*o);"
    new_a = "col_upper_bound = k * o - 1;"
    assert arith_txt.count(old_a) == 1
    rep_arith.write_text(arith_txt.replace(old_a, new_a, 1))

    rep_gen_inc = work / "repaired_generic_inc"
    rep_gen_inc.mkdir(parents=True, exist_ok=True)
    for hdr in (REF_TREE / "src/generic").iterdir():
        if hdr.is_file():
            content = hdr.read_text()
            if hdr.name == "echelon_form.h":
                old_g = "row <= MAYO_MIN(nrows - 1, pivot_row_upper_bound + 32);"
                new_g = "row <= nrows - 1;"
                assert content.count(old_g) == 1
                content = content.replace(old_g, new_g, 1)
            (rep_gen_inc / hdr.name).write_text(content)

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
            elif hdr.name == "echelon_form_loop.h":
                old_l = "const int ef_last = MAYO_MIN(nrows - 1, pivot_row_upper_bound + 32);"
                new_l = "const int ef_last = nrows - 1;"
                assert content.count(old_l) == 1
                content = content.replace(old_l, new_l, 1)
                # Also widen uint64_t ef_nz/ef_cand shift safety: when nrows > 64,
                # use direct sequential selection matching generic EF semantics in
                # the repaired control so row indices >= 64 are handled without shift UB.
                old_block = """const int ef_n = ef_last - pivot_row_lower_bound + 1;
uint64_t ef_nz = 0, ef_cand = 0;
for (int i = 0; i < ef_n; i++) {
    const int row = pivot_row_lower_bound + i;
    const unsigned char v = A_bytes[row * AVX_REGS_PER_ROW * 32 + pivot_col];
    ef_val[i] = v;
    ef_nz   |= (uint64_t) ((v + 0xff) >> 8) << i;
    ef_cand |= (uint64_t) (((uint32_t) (eq32[row] | gt32[row])) >> 31) << i;
}
const uint64_t ef_first = (ef_nz & ef_cand) & (~(ef_nz & ef_cand) + 1);
const uint64_t ef_pfx = ef_cand & (ef_first | (ef_first - 1));
unsigned char pivot = 0;
for (int i = 0; i < ef_n; i++) {
    const uint32_t m = (uint32_t) -(int32_t) ((ef_pfx >> i) & 1);
    ef_sel[pivot_row_lower_bound + i] = m;
    pivot ^= ef_val[i] & (unsigned char) m;
}"""
                new_block = """unsigned char pivot = 0;
uint32_t still_zero = (uint32_t) -1;
for (int row = pivot_row_lower_bound; row <= ef_last; row++) {
    const unsigned char v = A_bytes[row * AVX_REGS_PER_ROW * 32 + pivot_col];
    const uint32_t eq = (uint32_t) eq32[row], gt = (uint32_t) gt32[row];
    const uint32_t m = eq | (gt & still_zero);
    ef_sel[row] = m;
    pivot ^= (unsigned char) (m & v);
    still_zero &= ~ct_compare_32((int) v, 0) | ~(eq | gt);
}"""
                assert content.count(old_block) == 1
                content = content.replace(old_block, new_block, 1)
            (rep_avx2_inc / hdr.name).write_text(content)
    return rep_arith, rep_gen_inc, rep_avx2_inc


def build_and_run(
    cc: str,
    work: Path,
    driver_c: Path,
    label: str,
    variant: int,
    backend: str,
    repaired: bool,
    rep_arith: Path,
    rep_gen_inc: Path,
    rep_avx2_inc: Path,
) -> tuple[str, dict]:
    exe = work / f"bin_{label}"
    arith_src = rep_arith if (repaired and backend == "generic") else (REF_TREE / "src/arithmetic.c")
    if backend == "generic":
        gen_dir = rep_gen_inc if repaired else (REF_TREE / "src/generic")
        bflags = ["-DMAYO_BUILD_TYPE_REF", f"-I{gen_dir}"]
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

    m = data["m"]
    rc = data["random_control"]
    c0 = data["col0_zero"]
    d33 = data["dup_col_m_minus_33"]
    d32 = data["dup_col_m_minus_32"]
    e33 = data["ef_row33_fullrank"]
    e32 = data["ef_row32_control"]
    eu0 = data["ef_unsolvable_rank_m_minus_1"]
    eu7 = data["ef_unsolvable_y_nonzero_div"]

    # Back-substitution column-window checks
    if variant == 1:
        bs_ok = (
            m == 80
            and data["ko"] == 80
            and rc["full_rank"] > 0 and rc["ret1"] == rc["full_rank"] and rc["bad"] == 0
            and c0["full_rank"] == 0
            and d33["full_rank"] == 0
            and d32["full_rank"] == 0
        )
    elif repaired:
        bs_ok = (
            rc["full_rank"] > 0 and rc["ret1"] == rc["full_rank"] and rc["bad"] == 0
            and c0["full_rank"] > 0 and c0["ret1"] == c0["full_rank"] and c0["bad"] == 0
            and d33["full_rank"] > 0 and d33["ret1"] == d33["full_rank"] and d33["bad"] == 0
            and d32["full_rank"] > 0 and d32["ret1"] == d32["full_rank"] and d32["bad"] == 0
        )
    else:
        bs_ok = (
            rc["full_rank"] > 0 and rc["ret1"] == rc["full_rank"] and rc["bad"] == 0
            and c0["full_rank"] > 0 and c0["ret1"] == c0["full_rank"] and c0["bad"] == c0["full_rank"]
            and d33["full_rank"] > 0 and d33["ret1"] == d33["full_rank"] and d33["bad"] > int(0.8 * d33["full_rank"])
            and d32["full_rank"] > 0 and d32["ret1"] == d32["full_rank"] and d32["bad"] == 0
        )

    # EF +32 row-window checks (all 4 parameter sets, including MAYO_1)
    if repaired:
        ef_ok = (
            e33["rank_a"] == m and e33["ret"] == 1 and e33["ax_eq_y"] == 1
            and e32["rank_a"] == m and e32["ret"] == 1 and e32["ax_eq_y"] == 1
            and eu0["rank_a"] == m - 1 and eu0["rank_ay"] == m and eu0["ret"] == 0
            and eu7["rank_a"] == m - 1 and eu7["rank_ay"] == m and eu7["ret"] == 0
        )
    elif backend == "generic":
        ef_ok = (
            e33["rank_a"] == m and e33["ret"] == 1 and e33["ax_eq_y"] == 0
            and e32["rank_a"] == m and e32["ret"] == 1 and e32["ax_eq_y"] == 1
            and eu0["rank_a"] == m - 1 and eu0["rank_ay"] == m and eu0["ret"] == 1 and eu0["ax_eq_y"] == 0 and eu0["a_last_col0"] == 1
            and eu7["rank_a"] == m - 1 and eu7["rank_ay"] == m and eu7["ret"] == 0
        )
    else:
        ef_ok = (
            e33["rank_a"] == m and e33["ret"] == 0
            and e32["rank_a"] == m and e32["ret"] == 1 and e32["ax_eq_y"] == 1
            and eu0["rank_a"] == m - 1 and eu0["rank_ay"] == m and eu0["ret"] == 1 and eu0["ax_eq_y"] == 0 and eu0["a_last_col0"] == 1
            and eu7["rank_a"] == m - 1 and eu7["rank_ay"] == m and eu7["ret"] == 1 and eu7["ax_eq_y"] == 0 and eu7["a_last_col0"] == 1
        )

    data["backsub_ok"] = bs_ok
    data["ef_window_ok"] = ef_ok
    data["ok"] = bs_ok and ef_ok
    return label, data


def compute_honest_probabilities() -> dict:
    getcontext().prec = 80
    out = {}
    for name, m, ko in (("MAYO_1", 80, 80), ("MAYO_2", 64, 65), ("MAYO_3", 108, 110), ("MAYO_5", 142, 144)):
        # EF +32 row-window miss union bound over columns 0..m-34 (where upper_bound+32 < m-1)
        ef_cols = m - 33
        p_ef_ub = Decimal(ef_cols) * (Decimal(16) ** (-33))
        log2_ef_ub = math.log2(float(p_ef_ub))
        if ko == m:
            out[name] = {
                "m": m,
                "ko": ko,
                "backsub_immune": True,
                "ef_row_window_affected": True,
                "p_first_m_minus_32_cols_dependent": 0.0,
                "log2_p_dep": None,
                "log2_p_mismatch_est": None,
                "ef_capped_cols": ef_cols,
                "log2_ef_miss_union_bound": round(log2_ef_ub, 3),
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
            "backsub_immune": False,
            "ef_row_window_affected": True,
            "log2_p_dep": round(log2_dep, 3),
            "log2_p_mismatch_est": round(log2_mis, 3),
            "ef_capped_cols": ef_cols,
            "log2_ef_miss_union_bound": round(log2_ef_ub, 3),
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce MAYO-8 bounded EF and back-substitution divergences")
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
        rep_arith, rep_gen_inc, rep_avx2_inc = make_repaired_sources(work)
        has_avx2 = host_has_avx2(cc, work)

        jobs = []
        for v in (1, 2, 3, 5):
            jobs.append((f"generic_MAYO_{v}", v, "generic", False))
            jobs.append((f"repaired_generic_MAYO_{v}", v, "generic", True))
        if has_avx2:
            for v in (1, 2, 3, 5):
                jobs.append((f"avx2_MAYO_{v}", v, "avx2", False))
                jobs.append((f"repaired_avx2_MAYO_{v}", v, "avx2", True))

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [
                pool.submit(
                    build_and_run, cc, work, driver_c, lbl, v, b, rep,
                    rep_arith, rep_gen_inc, rep_avx2_inc,
                )
                for lbl, v, b, rep in jobs
            ]
            runs = dict(f.result() for f in futs)

    divergence_ok = True
    if has_avx2:
        for v in (1, 2, 3, 5):
            g = runs[f"generic_MAYO_{v}"]
            a = runs[f"avx2_MAYO_{v}"]
            if not (
                g["ef_row33_fullrank"]["ret"] == 1 and a["ef_row33_fullrank"]["ret"] == 0
                and g["ef_unsolvable_y_nonzero_div"]["ret"] == 0 and a["ef_unsolvable_y_nonzero_div"]["ret"] == 1
            ):
                divergence_ok = False

    prob_ok = (
        probs["MAYO_1"]["backsub_immune"]
        and all(probs[n]["ef_row_window_affected"] and probs[n]["log2_ef_miss_union_bound"] < -125.0
                for n in ("MAYO_1", "MAYO_2", "MAYO_3", "MAYO_5"))
        and all(
            abs(probs[n]["log2_p_dep"] - (-131.907)) < 0.02
            and abs(probs[n]["log2_p_mismatch_est"] - (-132.0)) < 0.02
            for n in ("MAYO_2", "MAYO_3", "MAYO_5")
        )
    )
    all_ok = spec_src["all_ok"] and prob_ok and divergence_ok and all(v["ok"] for v in runs.values())

    summary = {
        "candidate": CANDIDATE,
        "status": "PASS" if all_ok else "FAIL",
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "avx2_tested": has_avx2,
        "avx2_vs_ref_divergence_confirmed": divergence_ok if has_avx2 else None,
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
        g1 = runs["generic_MAYO_1"]
        g2 = runs["generic_MAYO_2"]["col0_zero"]
        g3 = runs["generic_MAYO_3"]["col0_zero"]
        g5 = runs["generic_MAYO_5"]["col0_zero"]
        r1 = runs["repaired_generic_MAYO_1"]
        print(
            f"{summary['status']} {CANDIDATE}: 5/5 C trees (6 files) + spec Algs 1-2 pinned; "
            f"backsub col0_zero Ax!=y MAYO_2={g2['bad']}/{g2['full_rank']}, "
            f"MAYO_3={g3['bad']}/{g3['full_rank']}, MAYO_5={g5['bad']}/{g5['full_rank']} (MAYO_1 backsub-immune); "
            f"EF +32 row33 fullrank MAYO_1 generic ret={g1['ef_row33_fullrank']['ret']}/Ax==y:{g1['ef_row33_fullrank']['ax_eq_y']} "
            f"(AVX2 ret={runs['avx2_MAYO_1']['ef_row33_fullrank']['ret'] if has_avx2 else 'N/A'}), "
            f"unsolvable rank-(m-1) ret=1 on 4/4 sets (generic & AVX2), "
            f"repaired MAYO_1 row33 Ax==y:{r1['ef_row33_fullrank']['ax_eq_y']}/unsolvable ret={r1['ef_unsolvable_rank_m_minus_1']['ret']} "
            f"({summary['elapsed_seconds']}s)"
        )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
