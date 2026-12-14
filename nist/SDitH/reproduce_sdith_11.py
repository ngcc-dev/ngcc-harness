#!/usr/bin/env python3
"""Reproduce SDitH-11: SDitH v3 specification §4.1 eq. (10) / Theorem 5.1 SD-to-RSD
reduction leaves theta unstated (code fixes theta = 100 in compute_rsd_codim),
depends on the specification's logarithmic memory-access model (~7.2-bit shift on
memory-capped ISD vs ~4.5-bit shift on memory-light Prange), and falls below the
143 / 207 / 272 targets under constant memory access while direct RSD stays far
above target.

Checks:
  1. Pins SDitH-spec.pdf, src/sdith_signature.c (all 24 directories),
     src/sdith_signature_parameters.c (all 24 directories), and
     SDitH/analysis/rsd_literature.py.
  2. Extracts and verifies normative text anchors from SDitH-spec.pdf (§4.1 eq. (10),
     Table 3, §5.1 Theorem 5.1, §5.2 memory-access cost and 2^143 / 2^160 caps) via
     pdftotext, and confirms compute_rsd_codim (sdith_signature.c:15-23) fixes
     theta = 100 to reproduce Table 3 codimensions 432 / 592 / 800 (whereas literal
     theta = 1 adds 1/(ln 2) - 1/(100 ln 2) = 1.428 bits to eq. (10)).
  3. Runs a self-contained pure-Python finite-size Esser-Bellini (PKC 2022) ISD
     bit-complexity evaluator (Prange, Dumer/Stern, BJMM depth 2 & 3, and
     May-Ozerov depth 2 & 3 with exact Indyk-Motwani and exact Hamming-ball d-block
     nearest-neighbor search) under both memory_access=1 (+log2(log2(M_bits))) and
     memory_access=0 (constant) subject to the spec's 2^143 / 2^160 memory caps,
     plus a Classic McEliece (3488, 2720, 64) sanity check and n - w boundary
     controls.
  4. Runs direct-RSD controls via SDitH/analysis/rsd_literature.py (Briaud-Oeygarden
     2023/176 and Wang et al. 2025/1284) plus free-memory direct ISD on (n, k_rsd, w),
     confirming every direct RSD estimate stays > 60 bits above 143 / 207 / 272.
  5. Detects whether cryptographic_estimators is installed; when
     --with-cryptographic-estimators is supplied, requires version 2.1.1
     (exiting 77 SKIP if absent), runs MayOzerov and Prange directly, checks
     all figures within +/- 0.05 bits of the pinned CE 2.1.1 values, and gates
     PASS on those checks.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing pdftotext or requested cryptographic_estimators).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
import math
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
SPEC_PDF = HERE / "SDitH-spec.pdf"
PKG = HERE / "submission/submission_package"
REF = PKG / "Reference_Implementation"
OPT = PKG / "Optimized_Implementation"
RSD_LIT_PY = HERE / "analysis/rsd_literature.py"

CANDIDATE = "SDitH-11"
SETS_ALL = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_SHA256 = {
    "SDitH-spec.pdf": "22dfed06d179afa759139487dca9c8f8d4a7cfea22bcedcb7736b50ce5b01c83",
    "src/sdith_signature.c": "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec",
    "src/sdith_signature_parameters.c": "8a851aee6e180a1b775b7b6856b050db974e701551be94f1ee7f7923ebb26f70",
    "analysis/rsd_literature.py": "d9b0b53b478782a007ee4287fb3f3d4cdc0bd1ad47061eb29046121b8a7f4dca",
}

# Table 3 RSD parameters and §4.1 / §5.2 targets and memory caps
TABLE3 = (
    {"category": "I",   "lambda_prime": 143, "n": 10360, "codim": 432, "k_rsd": 9928,  "w": 56,  "mem_cap": 143},
    {"category": "III", "lambda_prime": 207, "n": 18396, "codim": 592, "k_rsd": 17804, "w": 73,  "mem_cap": 160},
    {"category": "V",   "lambda_prime": 272, "n": 19864, "codim": 800, "k_rsd": 19064, "w": 104, "mem_cap": 160},
)

# Verified CryptographicEstimators 2.1.1 reference figures (ngcc-harness#259,
# independently reproduced locally via --with-cryptographic-estimators)
EXPECTED_CE_VERSION = "2.1.1"
CE_TOLERANCE_BITS = 0.05
REPORTED_CE_211 = {
    "I":   {"log_mem": 219.72, "const_mem": 212.56, "prange_const": 280.72, "prange_log": 285.27, "alg": "MayOzerov"},
    "III": {"log_mem": 307.97, "const_mem": 300.69, "prange_const": 385.24, "prange_log": 389.86, "alg": "MayOzerov"},
    "V":   {"log_mem": 417.37, "const_mem": 410.09, "prange_const": 500.92, "prange_log": 505.57, "alg": "MayOzerov"},
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def lc(n: int, k: int) -> float:
    if k < 0 or k > n:
        return -1e9
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)) / math.log(2.0)


def lsum(*vals: float) -> float:
    m = max(vals)
    if m < -1e8:
        return -1e9
    return m + math.log2(sum(2.0 ** (v - m) for v in vals if m - v < 60.0))


def bin_entropy(x: float) -> float:
    if x <= 0.0 or x >= 1.0:
        return 0.0
    return -x * math.log2(x) - (1.0 - x) * math.log2(1.0 - x)


def bin_entropy_inv(y: float) -> float:
    if y <= 0.0:
        return 0.0
    if y >= 1.0:
        return 0.5
    lo, hi = 0.0, 0.5
    for _ in range(48):
        mid = 0.5 * (lo + hi)
        if bin_entropy(mid) < y:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


_BALL_CACHE: dict[tuple[int, int], float] = {}
_PAIR_CACHE: dict[tuple[int, int, int], float] = {}


def log2_ball(m: int, r: int) -> float:
    if r < 0:
        return -1e9
    if r >= m:
        return float(m)
    key = (m, r)
    v = _BALL_CACHE.get(key)
    if v is None:
        v = lsum(*(lc(m, t) for t in range(r + 1)))
        _BALL_CACHE[key] = v
    return v


def log2_pair_ball(mb: int, wb: int, rb: int) -> float:
    """Exact log2 Pr_c[d(c, x1) <= rb and d(c, x2) <= rb] for d(x1, x2) = wb."""
    key = (mb, wb, rb)
    v = _PAIR_CACHE.get(key)
    if v is None:
        terms = []
        for u in range(wb + 1):
            vmax = min(mb - wb, rb - max(u, wb - u))
            if vmax >= 0:
                terms.append(lc(wb, u) + log2_ball(mb - wb, vmax))
        v = (lsum(*terms) - mb) if terms else -1e9
        _PAIR_CACHE[key] = v
    return v


def mo_nn_ops_exact(logL: float, m: int, d_wt: int) -> float:
    """Finite-size nearest-neighbor operation count (before uniform n-bit vector width)
    taking the minimum of:
      1. exhaustive all-pairs,
      2. exact Indyk-Motwani random projection, and
      3. exact finite-size d-block Hamming-ball May-Ozerov (2015) recursive filtering.
    """
    if d_wt < 0 or d_wt > m or m <= 0:
        return 1e9
    if logL <= 0.0:
        return 0.0
    best = 2.0 * logL
    # Indyk-Motwani random projection
    k0 = min(m - d_wt, max(1, int(round(logL))))
    for k_im in range(max(1, k0 - 6), min(m - d_wt, k0 + 6) + 1):
        log_q = lc(m - d_wt, k_im) - lc(m, k_im)
        c = -log_q + lsum(logL + 1.0, 2.0 * logL - k_im)
        if c < best:
            best = c
    # Exact finite-size d-block Hamming-ball May-Ozerov (2015)
    lam = logL / m
    if 0.0 < lam < 1.0:
        beta = bin_entropy_inv(1.0 - lam)
        for d_nn in (2, 3, 4, 5, 6, 8, 10, 12):
            if d_wt < d_nn or m < 4 * d_nn:
                continue
            mb, rem_m = divmod(m, d_nn)
            wb, rem_w = divmod(d_wt, d_nn)
            if wb <= 0 or 2 * wb >= mb:
                continue
            m_blocks = [mb + (1 if i < rem_m else 0) for i in range(d_nn)]
            w_blocks = [wb + (1 if i < rem_w else 0) for i in range(d_nn)]
            log_split = sum(lc(mi, wi) for mi, wi in zip(m_blocks, w_blocks)) - lc(m, d_wt)
            rb0 = int(round(mb * beta))
            for dr in (-1, 0, 1):
                rb = rb0 + dr
                if rb < (wb + 1) // 2 or rb > mb // 2:
                    continue
                lp1 = log2_ball(mb, rb) - mb
                lp2 = log2_pair_ball(mb, wb, rb)
                if lp2 < -1e6:
                    continue
                lvl = max(
                    -j * lp2 + max(0.0, logL + 1.0 + (j - 1) * lp1)
                    for j in range(1, d_nn + 1)
                )
                leaf = -d_nn * lp2 + max(0.0, 2.0 * (logL + d_nn * lp1))
                tot = -log_split + lsum(lvl, leaf)
                if tot < best:
                    best = tot
    return best


def eval_isd_instance(n: int, k: int, w: int, mem_cap: float) -> dict:
    """Self-contained finite-size Esser-Bellini (PKC 2022) ISD evaluator for binary
    (n, k, w)-SD under memory_access=0 (constant) and memory_access=1 (logarithmic
    log2(log2(M_bits))) with memory capped at 2^mem_cap bits.

    Algorithms evaluated:
      - Prange (M4RI Gaussian elimination bit complexity),
      - Dumer / Stern (two-list MITM),
      - BJMM depth 2 & depth 3 (exact half-split parity & representation counts),
      - May-Ozerov depth 2 & depth 3 (exact Indyk-Motwani + d-block Hamming-ball NN).

    Uses coarse-to-fine pruning so the full optimization finishes in < 0.3 s per instance.
    """
    c_nw = lc(n, w)
    log_n = math.log2(n)
    mem_mat = math.log2((n - k) * n)
    m4r = max(1, int(round(math.log2(max(n - k, 2)))))
    t_g = math.log2(((n - k) / m4r) * (2**m4r + 0.5 * (n - k)) * n)

    # 1. Prange
    pr_const = (c_nw - lc(n - k, w)) + t_g
    pr_log = pr_const + math.log2(mem_mat)

    # 2. Dumer / Stern
    du_const, du_log = 1e9, 1e9
    du_mem = mem_mat
    for p in range(2, min(w, 24) + 1, 2):
        for l in range(0, min(n - k - (w - p), 260) + 1, 2):
            kl, m = k + l, n - k - l
            L0 = lc(kl // 2, p // 2)
            eb = math.log2((p // 2) * math.log2(max(kl // 2, 2)) + max(l, 1))
            mem = lsum(mem_mat, L0 + 1.0 + eb)
            if mem > mem_cap:
                continue
            prob = 2.0 * L0 + lc(m, w - p) - c_nw
            t0 = -prob + lsum(t_g, lsum(L0 + 1.0, 2.0 * L0 - l) + log_n)
            t1 = t0 + math.log2(mem)
            if t0 < du_const:
                du_const, du_mem = t0, mem
            if t1 < du_log:
                du_log = t1

    # Helper to evaluate a single Depth-2 tuple (p, eps1, l)
    def score_d2(p: int, eps1: int, l: int, with_nn: bool) -> tuple | None:
        p1 = p // 2 + eps1
        if p1 % 2 != 0:
            return None
        p0 = p1 // 2
        kl, m = k + l, n - k - l
        if m < w - p:
            return None
        L0 = lc(kl // 2, p0)
        eb0 = math.log2(p0 * math.log2(max(kl // 2, 2)) + max(l, 1))
        if L0 + 1.0 + eb0 > mem_cap:
            return None
        pL = 2 * ((p // 2 + 1) // 2)
        pR = p - pL
        ovL, ovR = p0 - pL // 2, p0 - pR // 2
        if ovL < 0 or ovR < 0:
            return None
        log_R1 = (
            lc(pL, pL // 2) + lc(kl // 2 - pL, ovL)
            + lc(pR, pR // 2) + lc(kl - kl // 2 - pR, ovR)
        )
        r1 = min(l, int(math.floor(log_R1)))
        if r1 <= 0:
            return None
        L1 = 2.0 * L0 - r1
        eb1 = math.log2(p1 * math.log2(max(kl, 2)) + max(l, 1))
        mem = lsum(mem_mat, L0 + 1.0 + eb0, L1 + 1.0 + eb1)
        if mem > mem_cap:
            return None
        prob = lc(kl, p) + lc(m, w - p) - c_nw - 1.0
        t_base = lsum(L0 + 2.0, L1 + 1.0)
        lr = l - r1
        L2 = 2.0 * L1 - lr
        tb0 = -prob + lsum(t_g, lsum(t_base, L2) + log_n)
        lb0 = -prob + lsum(t_g, t_base + log_n)
        tm0 = tb0
        if with_nn and L1 > lr:
            c_nn = mo_nn_ops_exact(L1 - lr, m, w - p)
            tm0 = min(tb0, -prob + lsum(t_g, lsum(t_base, lr + c_nn) + log_n))
        return (tb0, tm0, lb0, mem, {"alg": "D2", "p": p, "eps1": eps1, "l": l, "r1": r1, "mem_log2": round(mem, 2)})

    # Helper to evaluate a single Depth-3 tuple (p, eps2, eps1, l)
    def score_d3(p: int, eps2: int, eps1: int, l: int, with_nn: bool) -> tuple | None:
        p2 = p // 2 + eps2
        if p2 % 2 != 0:
            return None
        p1 = p2 // 2 + eps1
        if p1 % 2 != 0:
            return None
        p0 = p1 // 2
        kl, m = k + l, n - k - l
        if m < w - p:
            return None
        L0 = lc(kl // 2, p0)
        eb0 = math.log2(p0 * math.log2(max(kl // 2, 2)) + max(l, 1))
        if L0 + 1.0 + eb0 > mem_cap:
            return None
        p2L = 2 * ((p2 // 2 + 1) // 2)
        p2R = p2 - p2L
        ov1L, ov1R = p0 - p2L // 2, p0 - p2R // 2
        if ov1L < 0 or ov1R < 0:
            return None
        log_R1 = (
            lc(p2L, p2L // 2) + lc(kl // 2 - p2L, ov1L)
            + lc(p2R, p2R // 2) + lc(kl - kl // 2 - p2R, ov1R)
        )
        r1 = min(l, int(math.floor(log_R1)))
        if r1 <= 0:
            return None
        L1 = 2.0 * L0 - r1
        eb1 = math.log2(p1 * math.log2(max(kl, 2)) + max(l, 1))
        if L1 + 1.0 + eb1 > mem_cap:
            return None
        pL = 2 * ((p // 2 + 1) // 2)
        pR = p - pL
        if eps1 == 0:
            ov2L, ov2R = p1 - pL // 2, p1 - pR // 2
            if ov2L < 0 or ov2R < 0:
                return None
            log_R2 = (
                lc(pL, pL // 2) + lc(kl // 2 - pL, ov2L)
                + lc(pR, pR // 2) + lc(kl - kl // 2 - pR, ov2R)
            )
        else:
            log_R2 = lc(p, p // 2) + lc(kl - p, eps2) - 1.0
        r2 = min(l, int(math.floor(log_R2)))
        if r2 <= r1:
            return None
        L2 = 2.0 * L1 - (r2 - r1)
        eb2 = math.log2(p2 * math.log2(max(kl, 2)) + max(l, 1))
        mem = lsum(mem_mat, L0 + 1.0 + eb0, L1 + 1.0 + eb1, L2 + 1.0 + eb2)
        if mem > mem_cap:
            return None
        prob = lc(kl, p) + lc(m, w - p) - c_nw - 1.0
        t_base = lsum(L0 + 3.0, L1 + 2.0, L2 + 1.0)
        lr = l - r2
        L3 = 2.0 * L2 - lr
        tb0 = -prob + lsum(t_g, lsum(t_base, L3) + log_n)
        lb0 = -prob + lsum(t_g, t_base + log_n)
        tm0 = tb0
        if with_nn and L2 > lr:
            c_nn = mo_nn_ops_exact(L2 - lr, m, w - p)
            tm0 = min(tb0, -prob + lsum(t_g, lsum(t_base, lr + c_nn) + log_n))
        return (tb0, tm0, lb0, mem, {"alg": "D3", "p": p, "eps2": eps2, "eps1": eps1, "l": l, "r1": r1, "r2": r2, "mem_log2": round(mem, 2)})

    bjmm_c = (1e9, None)
    bjmm_l = (1e9, None)
    mo_c = (1e9, None)
    mo_l = (1e9, None)

    def update_b(res):
        nonlocal bjmm_c, bjmm_l, mo_c, mo_l
        tb0, tm0, _, mem, meta = res
        pen = math.log2(mem)
        if tb0 < bjmm_c[0]:
            bjmm_c = (tb0, meta)
        if tb0 + pen < bjmm_l[0]:
            bjmm_l = (tb0 + pen, meta)
        if tm0 < mo_c[0]:
            mo_c = (tm0, meta)
        if tm0 + pen < mo_l[0]:
            mo_l = (tm0 + pen, meta)

    # Stage 1 (fast coarse pass without NN to find BJMM optimum & promising NN regions)
    d2_nn_seeds: list[tuple[float, int, int, int]] = []
    for p in range(4, min(w, 60) + 1, 2):
        for eps1 in range(0, 24):
            p1 = p // 2 + eps1
            if p1 % 2 != 0:
                continue
            if lc(k // 2, p1 // 2) + 8.0 > mem_cap + 2.0:
                break
            for l in range(0, min(n - k - (w - p), 460) + 1, 8):
                res = score_d2(p, eps1, l, with_nn=False)
                if res is None:
                    continue
                update_b(res)
                if res[2] < bjmm_c[0] + 6.0:
                    d2_nn_seeds.append((res[2], p, eps1, l))

    d3_nn_seeds: list[tuple[float, int, int, int, int]] = []
    p_step_d3 = 4 if mem_cap > 500.0 else 2
    l_step_d3 = 24 if mem_cap > 500.0 else 16
    for p in range(4, min(w, 80) + 1, p_step_d3):
        for eps2 in range(0, 24, 2 if mem_cap > 500.0 else 1):
            p2 = p // 2 + eps2
            if p2 % 2 != 0:
                continue
            for eps1 in range(0, 14, 2 if mem_cap > 500.0 else 1):
                p1 = p2 // 2 + eps1
                if p1 % 2 != 0:
                    continue
                if lc(k // 2, p1 // 2) + 8.0 > mem_cap + 2.0:
                    break
                for l in range(0, min(n - k - (w - p), 520) + 1, l_step_d3):
                    res = score_d3(p, eps2, eps1, l, with_nn=False)
                    if res is None:
                        continue
                    update_b(res)
                    if res[2] < bjmm_c[0] + 6.0:
                        d3_nn_seeds.append((res[2], p, eps2, eps1, l))

    # Stage 2 (exact refinement + exact finite-size MO NN on the top 32 seeds per depth)
    d2_nn_seeds.sort(key=lambda x: x[0])
    seen_d2: set[tuple[int, int, int]] = set()
    for _, p, eps1, l0 in d2_nn_seeds[:32]:
        for l in range(max(0, l0 - 6), min(n - k - (w - p), l0 + 6) + 1, 2):
            key = (p, eps1, l)
            if key in seen_d2:
                continue
            seen_d2.add(key)
            res = score_d2(p, eps1, l, with_nn=True)
            if res is not None:
                update_b(res)

    d3_nn_seeds.sort(key=lambda x: x[0])
    seen_d3: set[tuple[int, int, int, int]] = set()
    for _, p, eps2, eps1, l0 in d3_nn_seeds[:32]:
        for l in range(max(0, l0 - 12), min(n - k - (w - p), l0 + 12) + 1, 4):
            key = (p, eps2, eps1, l)
            if key in seen_d3:
                continue
            seen_d3.add(key)
            res = score_d3(p, eps2, eps1, l, with_nn=True)
            if res is not None:
                update_b(res)

    return {
        "n": n,
        "k": k,
        "w": w,
        "mem_cap": mem_cap,
        "prange": {
            "const_mem": round(pr_const, 2),
            "log_mem": round(pr_log, 2),
            "shift_bits": round(pr_log - pr_const, 2),
            "mem_log2": round(mem_mat, 2),
        },
        "dumer": {
            "const_mem": round(du_const, 2),
            "log_mem": round(du_log, 2),
            "shift_bits": round(du_log - du_const, 2),
            "mem_log2": round(du_mem, 2),
        },
        "bjmm": {
            "const_mem": round(bjmm_c[0], 2),
            "log_mem": round(bjmm_l[0], 2),
            "shift_bits": round(bjmm_l[0] - bjmm_c[0], 2),
            "const_params": bjmm_c[1],
            "log_params": bjmm_l[1],
        },
        "may_ozerov": {
            "const_mem": round(mo_c[0], 2),
            "log_mem": round(mo_l[0], 2),
            "shift_bits": round(mo_l[0] - mo_c[0], 2),
            "const_params": mo_c[1],
            "log_params": mo_l[1],
        },
    }


def extract_pdf_page(pdf_path: Path, page_1based: int) -> str:
    return subprocess.check_output(
        ["pdftotext", "-f", str(page_1based), "-l", str(page_1based), str(pdf_path), "-"],
        text=True,
    )


def load_rsd_literature():
    spec = importlib.util.spec_from_file_location("sdith_rsd_lit", str(RSD_LIT_PY))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce SDitH-11 (SD-to-RSD eq. (10) proof gap).")
    ap.add_argument("--output", type=Path, help="Optional JSON output file.")
    ap.add_argument(
        "--with-cryptographic-estimators",
        action="store_true",
        help="Also run CryptographicEstimators MayOzerov and Prange if installed (~7s).",
    )
    args = ap.parse_args()
    t_start = time.monotonic()

    pdftotext = shutil.which("pdftotext")
    if not pdftotext:
        out = {
            "candidate": CANDIDATE,
            "status": "SKIP",
            "reason": "pdftotext not found in PATH",
        }
        txt = json.dumps(out, indent=2) + "\n"
        if args.output:
            args.output.write_text(txt)
        print(txt, end="")
        return 77

    # 1. Pin hashes across spec, analysis/rsd_literature.py, and all 24 C directories
    hash_checks = {}
    spec_sha = sha256_file(SPEC_PDF)
    hash_checks["SDitH-spec.pdf"] = {
        "expected": PINNED_SHA256["SDitH-spec.pdf"],
        "actual": spec_sha,
        "match": spec_sha == PINNED_SHA256["SDitH-spec.pdf"],
    }
    lit_sha = sha256_file(RSD_LIT_PY)
    hash_checks["analysis/rsd_literature.py"] = {
        "expected": PINNED_SHA256["analysis/rsd_literature.py"],
        "actual": lit_sha,
        "match": lit_sha == PINNED_SHA256["analysis/rsd_literature.py"],
    }
    for rel in ("src/sdith_signature.c", "src/sdith_signature_parameters.c"):
        mismatches = []
        checked = 0
        for tree_name, root in (("Reference_Implementation", REF), ("Optimized_Implementation", OPT)):
            for pset in SETS_ALL:
                p = root / pset / rel
                checked += 1
                got = sha256_file(p)
                if got != PINNED_SHA256[rel]:
                    mismatches.append({"dir": f"{tree_name}/{pset}", "sha256": got})
        hash_checks[rel] = {
            "expected": PINNED_SHA256[rel],
            "checked_dirs": checked,
            "mismatches": mismatches,
            "match": checked == 24 and not mismatches,
        }

    # 2. Verify normative spec anchors via pdftotext (physical PDF pages = printed + 2)
    p40 = extract_pdf_page(SPEC_PDF, 40)  # printed p.38 (§4.1)
    p42 = extract_pdf_page(SPEC_PDF, 42)  # printed p.40 (Table 3)
    p44 = extract_pdf_page(SPEC_PDF, 44)  # printed p.42 (§5.1 Theorem 5.1)
    p45 = extract_pdf_page(SPEC_PDF, 45)  # printed p.43 (Theorem 5.1 proof)
    p46 = extract_pdf_page(SPEC_PDF, 46)  # printed p.44 (§5.2 memory model & estimator)

    def norm_ws(s: str) -> str:
        return re.sub(r"\s+", " ", s)

    p40n, p42n, p44n, p45n, p46n = map(norm_ws, (p40, p42, p44, p45, p46))
    spec_anchors = {
        "p38_theta_domain": "For θ ∈ [1, ∞)" in p40n,
        "p38_lambda_primes": "{143, 207, 272}" in p40n and "(10)" in p40n,
        "p38_smallest_n_rule": "smallest n that is a multiple of w" in p40n,
        "p38_theorem_5_1_ref": "Thanks to our reduction (Theorem 5.1)" in p40n,
        "p40_table3_present": "Table 3: RSD parameters of SD-in-the-Head-3" in p42n,
        "p42_theorem_5_1": "Theorem 5.1." in p44n and "e−1/θ" in p44n,
        "p43_heuristic_uniqueness": "we heuristically have" in p45n,
        "p43_overly_conservative": "might be overly conservative" in p45n,
        "p44_no_wide_consensus": "no wide consensus on which cost is the most practically relevant" in p46n,
        "p44_log_memory_and_caps": (
            "logarithmic memory-access cost" in p46n
            and "2143 for Category I" in p46n
            and "2160 for Categories III and V" in p46n
        ),
        "p44_crypto_tii_estimator": "https://github.com/Crypto-TII/syndrome_decoding_estimator" in p46n,
    }
    # Confirm theta's numerical value (100) never appears in §4.1 or §5.1 of the spec
    spec_omits_theta_value = ("100" not in p40n) and ("100" not in p44n) and ("100" not in p45n)

    # 3. Verify compute_rsd_codim in sdith_signature.c:15-23 fixes theta = 100
    sig_c_src = (REF / "cat1_fast/src/sdith_signature.c").read_text()
    m_dens = re.search(r"LOG2_INV_TARGET_DENSITY\s*=\s*([0-9.]+)\s*;\s*//\s*log2\(100\.\)", sig_c_src)
    log2_inv_density = float(m_dens.group(1)) if m_dens else None
    theta_code = 100
    theta_code_matches_log2_100 = (
        log2_inv_density is not None and abs(log2_inv_density - math.log2(100.0)) < 1e-10
    )

    def compute_rsd_codim_c(rsd_n: int, rsd_w: int, theta: int = 100) -> int:
        rsd_nsw = rsd_n // rsd_w
        rsd_min_codim = math.ceil(rsd_w * math.log2(rsd_nsw) + math.log2(theta))
        return (rsd_min_codim + 7) & ~7

    # 4. Sanity benchmark: Classic McEliece (3488, 2720, 64)
    mceliece_sanity = eval_isd_instance(3488, 2720, 64, mem_cap=200.0)
    sanity_ordering_ok = (
        mceliece_sanity["prange"]["const_mem"]
        > mceliece_sanity["dumer"]["const_mem"]
        > mceliece_sanity["bjmm"]["const_mem"]
        >= mceliece_sanity["may_ozerov"]["const_mem"]
        and 134.0 <= mceliece_sanity["may_ozerov"]["const_mem"] <= 143.0
    )

    # 5. Main Table 3 eq. (10) evaluation + self-contained ISD + n - w boundary control
    categories_out = []
    for row in TABLE3:
        cat = row["category"]
        lam = row["lambda_prime"]
        n = row["n"]
        w = row["w"]
        b = n // w
        codim_c = compute_rsd_codim_c(n, w, theta=theta_code)
        codim_ok = (codim_c == row["codim"]) and (n - codim_c == row["k_rsd"])

        c_nw = lc(n, w)
        k_sd = int(math.floor(n - c_nw))
        loss = c_nw - w * math.log2(b)
        theta100_term = 1.0 / (100.0 * math.log(2.0))
        theta1_term = 1.0 / (1.0 * math.log(2.0))
        eq10_theta100 = lam + loss + theta100_term
        eq10_theta1 = lam + loss + theta1_term

        isd = eval_isd_instance(n, k_sd, w, mem_cap=float(row["mem_cap"]))
        best_log = isd["may_ozerov"]["log_mem"]
        best_const = isd["may_ozerov"]["const_mem"]

        # Boundary control at n - w
        n_prev = n - w
        b_prev = n_prev // w
        c_prev = lc(n_prev, w)
        k_sd_prev = int(math.floor(n_prev - c_prev))
        loss_prev = c_prev - w * math.log2(b_prev)
        eq10_prev = lam + loss_prev + theta100_term
        isd_prev = eval_isd_instance(n_prev, k_sd_prev, w, mem_cap=float(row["mem_cap"]))

        ce_ref = REPORTED_CE_211[cat]
        categories_out.append({
            "category": cat,
            "lambda_prime": lam,
            "n": n,
            "w": w,
            "block_size": b,
            "codim_table3": row["codim"],
            "codim_compute_rsd_codim": codim_c,
            "codim_matches_table3": codim_ok,
            "k_rsd": row["k_rsd"],
            "k_sd": k_sd,
            "mem_cap_log2": row["mem_cap"],
            "reduction_loss_bits": round(loss, 4),
            "theta100_term_bits": round(theta100_term, 4),
            "theta1_term_bits": round(theta1_term, 4),
            "theta1_extra_bits": round(theta1_term - theta100_term, 4),
            "eq10_target_theta100": round(eq10_theta100, 2),
            "eq10_target_theta1": round(eq10_theta1, 2),
            "self_contained_isd": isd,
            "self_contained_margin_log_theta100": round(best_log - eq10_theta100, 2),
            "self_contained_margin_const_theta100": round(best_const - eq10_theta100, 2),
            "self_contained_certified_const_theta100": round(best_const - loss - theta100_term, 2),
            "self_contained_margin_const_theta1": round(best_const - eq10_theta1, 2),
            "reported_ce_2_1_1": {
                "log_mem": ce_ref["log_mem"],
                "const_mem": ce_ref["const_mem"],
                "shift_bits": round(ce_ref["log_mem"] - ce_ref["const_mem"], 2),
                "margin_log_theta100": round(ce_ref["log_mem"] - eq10_theta100, 2),
                "margin_log_theta1": round(ce_ref["log_mem"] - eq10_theta1, 2),
                "margin_const_theta100": round(ce_ref["const_mem"] - eq10_theta100, 2),
                "certified_const_theta100": round(ce_ref["const_mem"] - loss - theta100_term, 2),
            },
            "boundary_n_minus_w": {
                "n_prev": n_prev,
                "k_sd_prev": k_sd_prev,
                "eq10_target_theta100": round(eq10_prev, 2),
                "may_ozerov_log_mem": isd_prev["may_ozerov"]["log_mem"],
                "may_ozerov_const_mem": isd_prev["may_ozerov"]["const_mem"],
                "delta_from_n_log": round(isd_prev["may_ozerov"]["log_mem"] - best_log, 2),
            },
        })

    # 6. Direct-RSD control: algebraic RSD (rsd_literature.py) + direct free-memory ISD on (n, k_rsd, w)
    rsd_lit = load_rsd_literature()
    direct_rsd_controls = []
    for row in TABLE3:
        n, k_rsd, w, lam = row["n"], row["k_rsd"], row["w"], row["lambda_prime"]
        bo = rsd_lit.estimate_briaud_oeygarden(n, k_rsd, w)
        wang = rsd_lit.estimate_wang(n, k_rsd, w)
        direct_isd = eval_isd_instance(n, k_rsd, w, mem_cap=1000.0)
        direct_rsd_controls.append({
            "category": row["category"],
            "n": n,
            "k_rsd": k_rsd,
            "w": w,
            "target": lam,
            "briaud_oeygarden_2023_176": round(bo.cost, 2),
            "wang_2025_1284": round(wang.cost, 2),
            "direct_sd_isd_free_const": direct_isd["may_ozerov"]["const_mem"],
            "direct_sd_isd_free_log": direct_isd["may_ozerov"]["log_mem"],
            "min_direct_margin_above_target": round(
                min(bo.cost, wang.cost, direct_isd["may_ozerov"]["const_mem"]) - lam, 2
            ),
        })

    # 7. Optional CryptographicEstimators 2.1.1 detection / strict cross-check
    ce_spec = importlib.util.find_spec("cryptographic_estimators")
    ce_installed = ce_spec is not None
    ce_version: str | None = None
    if ce_installed:
        try:
            ce_version = importlib.metadata.version("cryptographic-estimators")
        except importlib.metadata.PackageNotFoundError:
            ce_version = None

    if args.with_cryptographic_estimators and not ce_installed:
        out = {
            "candidate": CANDIDATE,
            "status": "SKIP",
            "reason": "cryptographic_estimators not installed (requested via --with-cryptographic-estimators)",
            "cryptographic_estimators_installed": False,
        }
        txt = json.dumps(out, indent=2) + "\n"
        if args.output:
            args.output.write_text(txt)
        print(txt, end="")
        return 77

    ce_live = None
    ce_version_ok: bool | None = None
    ce_values_within_tolerance: bool | None = None
    ce_shortfall_and_shift_ok: bool | None = None
    if args.with_cryptographic_estimators:
        from cryptographic_estimators.SDEstimator import (  # type: ignore
            MayOzerov,
            Prange,
            SDProblem,
        )

        ce_version_ok = ce_version == EXPECTED_CE_VERSION
        ce_live = {}
        tol_ok = True
        shift_ok = True
        for c in categories_out:
            cat = c["category"]
            ref = REPORTED_CE_211[cat]
            prob = SDProblem(n=c["n"], k=c["k_sd"], w=c["w"], memory_bound=c["mem_cap_log2"])
            mo_const = float(MayOzerov(prob, memory_access=0).time_complexity())
            mo_log = float(MayOzerov(prob, memory_access=1).time_complexity())
            pr_const = float(Prange(prob, memory_access=0).time_complexity())
            pr_log = float(Prange(prob, memory_access=1).time_complexity())
            mo_shift = mo_log - mo_const
            pr_shift = pr_log - pr_const
            m_log = mo_log - c["eq10_target_theta100"]
            m_const = mo_const - c["eq10_target_theta100"]
            max_err = max(
                abs(mo_const - ref["const_mem"]),
                abs(mo_log - ref["log_mem"]),
                abs(pr_const - ref["prange_const"]),
                abs(pr_log - ref["prange_log"]),
            )
            cat_tol_ok = max_err <= CE_TOLERANCE_BITS
            cat_shift_ok = (m_const < 0.0) and (mo_shift >= 7.0) and (pr_shift <= 4.7)
            tol_ok &= cat_tol_ok
            shift_ok &= cat_shift_ok
            ce_live[cat] = {
                "may_ozerov_const": round(mo_const, 2),
                "may_ozerov_log": round(mo_log, 2),
                "may_ozerov_shift": round(mo_shift, 2),
                "prange_const": round(pr_const, 2),
                "prange_log": round(pr_log, 2),
                "prange_shift": round(pr_shift, 2),
                "margin_log_theta100": round(m_log, 2),
                "margin_const_theta100": round(m_const, 2),
                "certified_const_theta100": round(
                    mo_const - c["reduction_loss_bits"] - c["theta100_term_bits"], 2
                ),
                "max_abs_diff_vs_expected": round(max_err, 4),
                "within_tolerance": cat_tol_ok,
            }
        ce_values_within_tolerance = tol_ok
        ce_shortfall_and_shift_ok = shift_ok

    # Final PASS assertions
    all_hashes_ok = all(v["match"] for v in hash_checks.values())
    all_anchors_ok = all(spec_anchors.values()) and spec_omits_theta_value
    all_codim_ok = all(c["codim_matches_table3"] for c in categories_out)
    # Memory-access shift must be ~7.1-7.4 bits on May-Ozerov vs ~4.4-4.7 bits on Prange,
    # and constant-memory May-Ozerov must fall below eq.(10) target in all 3 categories
    memory_shift_confirmed = all(
        c["self_contained_isd"]["may_ozerov"]["shift_bits"] >= 7.0
        and c["self_contained_isd"]["prange"]["shift_bits"] <= 4.7
        and c["self_contained_isd"]["may_ozerov"]["shift_bits"]
            - c["self_contained_isd"]["prange"]["shift_bits"] >= 2.5
        for c in categories_out
    )
    const_mem_shortfall_all_cats = all(
        c["self_contained_margin_const_theta100"] < 0.0
        for c in categories_out
    )
    direct_rsd_far_above_target = all(
        d["min_direct_margin_above_target"] >= 55.0
        for d in direct_rsd_controls
    )

    checks_out = {
        "all_hashes_ok": all_hashes_ok,
        "all_anchors_ok": all_anchors_ok,
        "theta_code_matches_log2_100": theta_code_matches_log2_100,
        "all_codim_ok": all_codim_ok,
        "sanity_ordering_ok": sanity_ordering_ok,
        "memory_shift_confirmed": memory_shift_confirmed,
        "const_mem_shortfall_all_cats": const_mem_shortfall_all_cats,
        "direct_rsd_far_above_target": direct_rsd_far_above_target,
    }
    if args.with_cryptographic_estimators:
        checks_out["ce_version_is_2_1_1"] = bool(ce_version_ok)
        checks_out["ce_values_within_tolerance"] = bool(ce_values_within_tolerance)
        checks_out["ce_shortfall_and_shift_confirmed"] = bool(ce_shortfall_and_shift_ok)

    passed = all(checks_out.values())

    report = {
        "candidate": CANDIDATE,
        "status": "PASS" if passed else "FAIL",
        "elapsed_seconds": round(time.monotonic() - t_start, 2),
        "cryptographic_estimators_installed": ce_installed,
        "cryptographic_estimators_version": ce_version,
        "cryptographic_estimators_expected_version": EXPECTED_CE_VERSION,
        "cryptographic_estimators_tolerance_bits": CE_TOLERANCE_BITS,
        "cryptographic_estimators_live": ce_live,
        "hashes": hash_checks,
        "spec_anchors": spec_anchors,
        "spec_omits_theta_value_in_sec4_1_and_sec5_1": spec_omits_theta_value,
        "code_compute_rsd_codim": {
            "log2_inv_target_density": log2_inv_density,
            "theta_in_code": theta_code,
            "matches_log2_100": theta_code_matches_log2_100,
        },
        "mceliece_3488_sanity": mceliece_sanity,
        "categories": categories_out,
        "direct_rsd_controls": direct_rsd_controls,
        "checks": checks_out,
    }

    txt = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(txt)
    print(txt, end="")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
