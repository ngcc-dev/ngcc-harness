#!/usr/bin/env python3
"""Fixing-cost aid for sign-33-9: the VDOO-512 repair sets of
fixing_cost_wedge_params.py checked against the Simple + Rectangular and
Simple + Padded MinRank attack of ePrint 2026/2178 (Cartor, Cartor and
Pierrottet), which recovers the second oil space O2 first.

Model: Support Minors, Eq. (1) for the cost and Eq. (2) for the degree b
(physical p. 9), with lam*(n - m) matrices of m columns, q/lam trials, and the
specification's 2 (log2 q)^2 + log2 q gates per field multiplication (section
5, physical p. 14), as in sign-33-9.  Eq. (2) is evaluated three ways: lam*n
rows as printed (A), lam*(n - 1) rows with K - 1 variables (B), and
lam*(n - 1) rows with K variables (C).  A reproduces the paper's Table 5 for
the original VDOO parameters; a set counts as clearing the attack only if all
three, for lam = 1 to 4, are at or above 2^512, and fails once A at lam = 1 is
below it.  Only sets on the wedge threshold line v + d + o1 = 314 (m = 195)
are searched; on that line the O1 stage, the next layer of the attack, is
checked to be cheaper than the O2 stage.  The semi-regularity heuristics are
the paper's and are not checked here.  The printed parameter sets are costing
aids, not recommended parameters.
"""

from math import comb, log2
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixing_cost_wedge_params as W  # noqa: E402

TARGET = 512.0
CONV = {"A": (0, 0), "B": (-1, -1), "C": (-1, 0)}  # (row offset, variable offset) in Eq. (2)


def degree_ok(K, R, c, rows, b):
    rank = sum((-1) ** (i + 1) * comb(c, R + i) * comb(rows + i - 1, i) * comb(K + b - i - 1, b - i)
               for i in range(1, b + 1))
    return comb(c, R) * comb(K + b - 1, b) - 1 <= rank


def support_minors(K, R, cols, rows, kv):
    best = None
    for c in range(R + 1, cols + 1):
        b = next((b for b in range(1, R + 2) if degree_ok(K + kv, R, c, rows, b)), None)
        if b is None:
            continue
        cost = log2(3 * (K - 1) * (R + 1)) + 2 * log2(comb(c, R)) + 2 * log2(comb(K + b - 2, b))
        if best is None or cost < best[0]:
            best = (cost, c, b)
    return best


def o2_stage(q, v, d, o1, o2, lam, conv):
    """log2 field operations, m' and b for the first O2 vector."""
    n, m = v + d + o1 + o2, d + o1 + o2
    dr, kv = CONV[conv]
    cost, c, b = support_minors(lam * (n - m), o2, m, lam * (n + dr), kv)
    return cost + log2(q / lam), c, b


def gates(q):
    return log2(2 * log2(q) ** 2 + log2(q))


def o2_gates(v, d, o1, o2):
    """Cheapest O2 stage over the three readings of Eq. (2) and lam = 1..4, in gates."""
    return min(o2_stage(256, v, d, o1, o2, lam, conv)[0] for conv in CONV for lam in (1, 2, 3, 4)) + gates(256)


def o1_gates(v, d, o1, o2):
    """O1 stage of the paper's peeling (section 7): F^n/O2 -> F^m/W, rank o1, reading A, lam = 1."""
    return o2_stage(256, v, d, 0, o1, 1, "A")[0] + gates(256)  # n1 = v + d + o1, m1 = d + o1, R = o1


def main():
    print("Control: Table 5 of 2026/2178 (original VDOO; m', b, rounded log2 field operations)")
    orig = {"SL-I": (16, 60, 30, 34, 36), "SL-III": (256, 100, 30, 40, 40), "SL-V": (256, 120, 50, 60, 70)}
    table5 = {1: {"SL-I": (47, 2, 106), "SL-III": (53, 3, 136), "SL-V": (91, 3, 194)},
              2: {"SL-I": (50, 1, 110), "SL-III": (56, 2, 141), "SL-V": (90, 3, 195)},
              3: {"SL-I": (50, 1, 111), "SL-III": (60, 1, 142), "SL-V": (90, 3, 199)}}
    for lam, row in table5.items():
        for name, (mp, b, bits) in row.items():
            q, *p = orig[name]
            cost, c, bb = o2_stage(q, *p, lam, "A")
            assert (c, bb) == (mp, b) and abs(cost - bits) < 1, (name, lam, cost, c, bb)
            print(f"  {name} lambda = {lam}: m' = {c}, b = {bb}, 2^{cost:.2f} (paper {mp}, {b}, {bits})")

    print("Control: Table 7 of 2026/2178 (O1 stage, rounded log2 field operations)")
    for name, bits in (("SL-I", 116), ("SL-III", 150), ("SL-V", 196)):
        q, v, d, o1, o2 = orig[name]
        cost = o2_stage(q, v, d, 0, o1, 1, "A")[0]
        assert round(cost) == bits, (name, cost)
        print(f"  {name}: 2^{cost:.2f} (paper {bits})")

    base = o2_gates(260, 10, 10, 175)
    print(f"Baseline VDOO-512 (260, 10, 10, 175): O2 stage 2^{base:.2f} gates")
    pk0, sig0 = W.sizes(455, 195)
    kg0 = W.keygen_work(455, 195)

    print("Wedge threshold v + d + o1 = 314: add dv vinegar variables and move 34 - dv"
          " from the second oil layer to the first (m = 195)")
    first = None
    for dv in range(0, 35):
        t = 34 - dv
        p = (260 + dv, 10, 10 + t, 175 - t)
        a1 = o2_stage(256, *p, 1, "A")[0] + gates(256)
        if a1 < TARGET:
            if dv in (0, 8, 16, 17):
                print(f"  dv = {dv:2d}  {p}  n = {sum(p)}  O2 stage 2^{a1:.2f} gates (A, lam = 1): below 2^512")
            continue
        first = p
        print(f"  dv = {dv:2d}  {p}  n = {sum(p)}  O2 stage at least 2^{o2_gates(*p):.2f} gates in every reading:"
              f" first set on the line at or above 2^512")
        break
    assert first == (278, 10, 26, 159), first

    for label, p in (("cheapest set clearing both", first), ("added vinegar only", (294, 10, 10, 175))):
        n, m, rec, oi, inter = W.vdoo(*p)
        wedge_ok = (rec is None or rec[0] >= TARGET) and (oi < 1 or inter is None or inter[0] >= TARGET)
        pk, sig = W.sizes(n, m)
        print(f"{label} {p}: n = {n}; wedge estimate at or above 2^512: {wedge_ok};"
              f" O2 stage 2^{o2_gates(*p):.2f} gates, O1 stage 2^{o1_gates(*p):.2f}")
        print(f"  pk {pk} B ({100 * (pk / pk0 - 1):+.2f}%), signature {sig} B ({100 * (sig / sig0 - 1):+.2f}%),"
              f" key generation {100 * (W.keygen_work(n, m) / kg0 - 1):+.2f}%,"
              f" verification {100 * (pk / pk0 - 1):+.2f}%")
        assert wedge_ok and o2_gates(*p) >= TARGET and o1_gates(*p) < o2_gates(*p)


if __name__ == "__main__":
    main()
