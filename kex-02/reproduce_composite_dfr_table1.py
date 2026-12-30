#!/usr/bin/env python3
"""kex-02-10 (Status: Lead, Severity: Medium): independent-coefficient
float64 model comparison of AFS-KEX Table 1 delta_AFS values with a packing-ball
calculation inspired by Theorem 7.2.

The script checks submitted parameters/source and prints numerical model intervals
and forensic comparisons. It does NOT certify Theorem 7.2's joint strided-block
probability: repeated convolution assumes independent coefficients, float64 and
probability trimming lack directed-rounding/discarded-mass accounting, and ring
convolution does not prove independence. It executes no decoder or protocol and
establishes no runtime-safety or QROM-margin conclusion. Standard library only,
with optional numpy acceleration; writes no files.
"""
from __future__ import annotations

from fractions import Fraction
from math import ceil, comb, log2, sqrt
from pathlib import Path
import re
import sys

try:
    import numpy as _np  # optional speedup only; floating-point model in both paths
except ImportError:
    _np = None


ID = "kex-02-10"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent if (HERE / "Implementations and Test_Vectors").is_dir() else Path.cwd()
CAND = ROOT / "kex-02"
IMPL = CAND / "Implementations and Test_Vectors" / "Implementations"
SPEC_MD = CAND / "kex-02-spec.md"

# (name, n_blk, tau, N, q, qhat, k, (eta_s, eta_e, eta_ct), du, dv, tab_delta, tab_dafs, q_target)
TABLE1 = (
    ("C128",   8,  1, 256, 3329, 4096, 2, (6, 6, 5), 10, 4, -138.14,  -67.98,  80),
    ("C256",   32, 2, 256, 3329, 4096, 4, (3, 3, 3), 10, 5, -209.94, -122.24, 128),
    ("C384",   32, 2, 512, 3329, 4096, 3, (2, 2, 2), 10, 4, -216.26, -166.17, 192),
    ("C512",   32, 2, 512, 3329, 4096, 4, (2, 2, 2), 10, 6, -232.71, -124.13, 256),
    ("C128-s", 8,  1, 256, 3329, 4096, 2, (6, 6, 6), 12, 5, -171.09,  -74.44,  80),
    ("C256-s", 32, 2, 256, 3329, 4096, 4, (3, 3, 3), 11, 6, -277.92, -158.22, 128),
    ("C384-s", 32, 2, 512, 3329, 4096, 3, (2, 2, 2), 11, 5, -370.79, -223.72, 192),
    ("C512-s", 32, 2, 512, 3329, 4096, 4, (2, 2, 2), 11, 7, -308.56, -168.48, 256),
)


def fail(msg: str) -> None:
    print(f"MODEL-CHECK FAILED {ID}: {msg}", file=sys.stderr)
    raise SystemExit(1)


def cbd_pmf(eta: int) -> dict[int, float]:
    return {x: comb(2 * eta, eta + x) / (4.0 ** eta) for x in range(-eta, eta + 1)}


def comp_err_pmf(q: int, d: int) -> dict[int, float]:
    nearest = lambda frac: (2 * frac.numerator + frac.denominator) // (2 * frac.denominator)
    law: dict[int, float] = {}
    for x in range(q):
        c = nearest(Fraction((1 << d) * x, q)) & ((1 << d) - 1)
        e = (x - nearest(Fraction(q * c, 1 << d))) % q
        if e > q // 2:
            e -= q
        law[e] = law.get(e, 0.0) + 1.0 / q
    return law


def dict_to_seq(d: dict[int, float]) -> tuple[int, list[float]]:
    lo, hi = min(d), max(d)
    arr = [0.0] * (hi - lo + 1)
    for k, v in d.items():
        arr[k - lo] += v
    return lo, arr


def conv_seq(a: tuple[int, list[float]], b: tuple[int, list[float]], trim: float = 1e-220) -> tuple[int, list[float]]:
    lo_a, aa = a
    lo_b, bb = b
    if _np is not None:
        out = _np.convolve(_np.asarray(aa, dtype=_np.float64), _np.asarray(bb, dtype=_np.float64)).tolist()
    else:
        na, nb = len(aa), len(bb)
        out = [0.0] * (na + nb - 1)
        for i, va in enumerate(aa):
            if va > trim:
                for j, vb in enumerate(bb):
                    out[i + j] += va * vb
    first = 0
    while first < len(out) and out[first] <= trim:
        first += 1
    last = len(out) - 1
    while last > first and out[last] <= trim:
        last -= 1
    return lo_a + lo_b + first, out[first : last + 1]


def pow_seq(base: tuple[int, list[float]], m: int) -> tuple[int, list[float]]:
    res = (0, [1.0])
    cur = base
    while m > 0:
        if m & 1:
            res = conv_seq(res, cur)
        m >>= 1
        if m > 0:
            cur = conv_seq(cur, cur)
    return res


def prod_pmf(a: dict[int, float], b: dict[int, float]) -> dict[int, float]:
    out: dict[int, float] = {}
    for va, pa in a.items():
        for vb, pb in b.items():
            out[va * vb] = out.get(va * vb, 0.0) + pa * pb
    return out


def coeff_law(m_terms: int, q: int, du: int, dv: int,
              pmf_ec: dict[int, float], pmf_sc: dict[int, float],
              pmf_r: dict[int, float], pmf_e1: dict[int, float],
              pmf_e2: dict[int, float]) -> tuple[int, list[float]]:
    t1 = dict_to_seq(prod_pmf(pmf_ec, pmf_r))
    lo_eu, arr_eu = conv_seq(dict_to_seq(pmf_e1), dict_to_seq(comp_err_pmf(q, du)))
    eu_dict = {lo_eu + i: v for i, v in enumerate(arr_eu) if v > 0.0}
    neg_sc = {-k: v for k, v in pmf_sc.items()}
    t2 = dict_to_seq(prod_pmf(neg_sc, eu_dict))
    pair = conv_seq(t1, t2)
    dots = pow_seq(pair, m_terms)
    tail = conv_seq(dict_to_seq(pmf_e2), dict_to_seq(comp_err_pmf(q, dv)))
    return conv_seq(dots, tail)


def ball_brackets(coeff: tuple[int, list[float]], n_blk: int, r0: float, bin_width: int = 800) -> tuple[float, float]:
    """Numerical float64 binning endpoints for an iid model, not certified joint bounds."""
    lo_c, arr_c = coeff
    target = r0 * r0
    size = ceil(target / bin_width)
    doublings = int(round(log2(n_blk)))
    assert (1 << doublings) == n_blk
    bounds: list[float] = []
    for upper in (False, True):
        inside = [0.0] * size
        outside = 0.0
        for idx, p in enumerate(arr_c):
            v = lo_c + idx
            v2 = v * v
            b = -(-v2 // bin_width) if upper else (v2 // bin_width)
            if b < size and (upper or v2 < target):
                inside[b] += p
            else:
                outside += p
        for step in range(doublings):
            tot_in = sum(inside)
            suffix = [0.0] * (size + 1)
            for i in range(size - 1, -1, -1):
                suffix[i] = suffix[i + 1] + inside[i]
            crossing = sum(val * suffix[size - i] for i, val in enumerate(inside))
            outside = 2.0 * outside * tot_in + outside * outside + crossing
            if step < doublings - 1:
                if _np is not None:
                    full = _np.convolve(_np.asarray(inside, dtype=_np.float64),
                                        _np.asarray(inside, dtype=_np.float64))
                    inside = full[:size].tolist()
                else:
                    nxt = [0.0] * size
                    for i, vi in enumerate(inside):
                        if vi > 0.0:
                            for j in range(size - i):
                                nxt[i + j] += vi * inside[j]
                    inside = nxt
        bounds.append(log2(outside))
    return bounds[0], bounds[1]


def bw32_voronoi_log2(coeff: tuple[int, list[float]], q: int, qhat: int, d_blocks: int) -> float:
    """146,880-face BW_32 Voronoi union bound per ciphertext (with worst rounding slack)."""
    lo_c, arr_c = coeff
    sym: dict[int, float] = {}
    for idx, p in enumerate(arr_c):
        v = lo_c + idx
        sym[v] = sym.get(v, 0.0) + 0.5 * p
        sym[-v] = sym.get(-v, 0.0) + 0.5 * p
    s1 = dict_to_seq(sym)
    s4 = pow_seq(s1, 4)
    s16 = pow_seq(s4, 4)
    slack = 0.5 * (1.0 + q / qhat)
    p1 = sum(p for idx, p in enumerate(s1[1]) if s1[0] + idx >= q / 2.0 - slack)
    p4 = sum(p for idx, p in enumerate(s4[1]) if s4[0] + idx >= q - 4.0 * slack)
    p16 = sum(p for idx, p in enumerate(s16[1]) if s16[0] + idx >= 2.0 * q - 16.0 * slack)
    union = d_blocks * (64.0 * p1 + 9920.0 * p4 + (146880.0 - 64.0 - 9920.0) * p16)
    return log2(max(union, 1e-300))


def check_sources() -> None:
    if not IMPL.is_dir():
        fail(f"missing {IMPL}")
    wrappers = sorted(IMPL.rglob("KEX_AlgorithmInstance.c"))
    if len(wrappers) != 15:
        fail(f"expected 15 KEX_AlgorithmInstance.c files, found {len(wrappers)}")
    ref_bytes = wrappers[0].read_bytes()
    for w in wrappers:
        if w.read_bytes() != ref_bytes:
            fail(f"{w} differs from {wrappers[0]}")
    wtxt = wrappers[0].read_text(encoding="utf-8", errors="replace")
    if "polyvec_add(&csk_vec, &sk_s_vec, &sk_e_vec);" not in wtxt or "polyvec_add(&cpk_vec, &pk_s_vec, &pk_e_vec);" not in wtxt:
        fail("composite key addition lines missing in KEX_AlgorithmInstance.c")

    for tag, exp_k, exp_n, exp_eta, exp_dv in (("256", 4, 256, 3, 5), ("512", 4, 512, 2, 6)):
        pfiles = [p for p in sorted(IMPL.rglob("params.h")) if f"C{tag}" in str(p) or f"-{tag}/" in str(p)]
        if len(pfiles) != 5:
            fail(f"expected 5 C{tag} params.h files, found {len(pfiles)}")
        for pf in pfiles:
            pt = pf.read_text(encoding="utf-8", errors="replace")
            if f"#define KYBER_K {exp_k}" not in pt and f"K {exp_k}" not in pt:
                fail(f"{pf} K mismatch")
            if f"ETA1 {exp_eta}" not in pt or f"ETA2 {exp_eta}" not in pt:
                fail(f"{pf} ETA mismatch")
            ic = (pf.parent / "indcpa.c").read_text(encoding="utf-8", errors="replace")
            if (
                "poly_getnoise_eta2(ep.vec+i" not in ic
                and "poly_getnoise_eta2(&ep.vec[i]" not in ic
                and "poly_getnoise_eta2_4x(" not in ic
            ):
                fail(f"{pf.parent}/indcpa.c missing eta2 encryption noise call")

    spec_note = ""
    if SPEC_MD.is_file():
        md = SPEC_MD.read_text(encoding="utf-8")
        for val in ("-122.24", "-166.17", "-124.13", "-158.22", "-223.72", "-168.48"):
            if val not in md:
                fail(f"kex-02-spec.md missing Table 1 value {val}")
        spec_note = " + kex-02-spec.md Table 1 verified"
    print(f"[1] Source audit: 15/15 KEX_AlgorithmInstance.c wrappers and 10/10 C256/C512 trees verified{spec_note}")


def main() -> None:
    check_sources()
    print("[2] Independent-coefficient float64 model intervals vs Table 1 (not joint certificates):")
    bw32_gaps: list[float] = []
    for (name, n_blk, tau, n_dim, q, qhat, k, (eta_s, eta_e, eta_ct),
         du, dv, tab_d, tab_dafs, q_target) in TABLE1:
        d_blocks = n_dim // n_blk
        r0 = (q * sqrt(2.0 * n_blk)) / (2.0 ** (tau + 2)) - (sqrt(n_blk) / 2.0) * (q / qhat + 1.0)
        bw = 500 if name not in ("C256", "C512") else 250

        c_std = coeff_law(k * n_dim, q, du, dv, cbd_pmf(eta_e), cbd_pmf(eta_s),
                          cbd_pmf(eta_s), cbd_pmf(eta_ct), cbd_pmf(eta_ct))
        std_lo, std_hi = [log2(d_blocks) + b for b in ball_brackets(c_std, n_blk, r0, bw)]

        c_afs = coeff_law(k * n_dim, q, du, dv, cbd_pmf(2 * eta_e), cbd_pmf(2 * eta_s),
                          cbd_pmf(eta_s), cbd_pmf(eta_ct), cbd_pmf(eta_ct))
        afs_lo, afs_hi = [log2(d_blocks) + b for b in ball_brackets(c_afs, n_blk, r0, bw)]

        c_h1 = coeff_law(k * n_dim, q, du, dv, cbd_pmf(eta_e), cbd_pmf(2 * eta_s),
                         cbd_pmf(eta_s), cbd_pmf(eta_ct), cbd_pmf(eta_ct))
        h1_lo, h1_hi = [log2(d_blocks) + b for b in ball_brackets(c_h1, n_blk, r0, 800)]
        h1_mid = 0.5 * (h1_lo + h1_hi)

        extra = ""
        if n_blk == 32:
            gap = afs_lo - tab_dafs
            bw32_gaps.append(gap)
            if name in ("C256", "C512"):
                vor = bw32_voronoi_log2(c_afs, q, qhat, d_blocks)
                extra = f" | BW32_Voronoi_model={vor:.1f}"
            if gap < 27.0:
                fail(f"{name}: expected >=27-bit model gap, got {gap:.2f}")
        else:
            if name == "C128" and abs(0.5 * (afs_lo + afs_hi) - tab_dafs) > 0.6:
                fail(f"C128 control drifted from Table 1: [{afs_lo:.2f}, {afs_hi:.2f}] vs {tab_dafs}")

        print(
            f"    {name:6s} (r0={r0:7.2f}, D={d_blocks:2d}): "
            f"delta Tab={tab_d:7.2f} iid-float64-model=[{std_lo:7.2f},{std_hi:7.2f}] | "
            f"delta_AFS Tab={tab_dafs:7.2f} iid-float64-model=[{afs_lo:7.2f},{afs_hi:7.2f}] "
            f"(gap={afs_lo - tab_dafs:+6.2f}b, H1_2s1e={h1_mid:7.2f}){extra}"
        )

    print(
        f"MODEL {ID}: independent-coefficient float64 outputs differ from all six BW_32 Table 1 "
        f"delta_AFS figures by {min(bw32_gaps):.1f} to {max(bw32_gaps):.1f} bits at the lower model endpoint; "
        f"no joint Theorem 7.2, runtime-decoder, or QROM conclusion is confirmed"
    )


if __name__ == "__main__":
    main()
