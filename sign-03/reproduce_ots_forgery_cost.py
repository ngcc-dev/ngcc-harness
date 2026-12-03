#!/usr/bin/env python3
"""sign-03-5 (by Hugo Louiso and Jintai Ding, PQC-X, with AI assistance; GitHub issue #64, finding 14).

CEDRUS+C: cost of a one-time-signature forgery when the verifier does not enforce the encoding.

Algorithm 5 of the specification (signing) searches a counter until the digest has z_b leading zero
bits and its digits x_i sum to s = floor(sum_j (w_j - 1) / 2). Algorithm 6 (pkFromSigOTS) and the
verifier of Construction 1 recompute the digits and walk the chains without either test, and
Algorithm 11 conditions on "ctr_OTS is valid" without defining validity. A verifier that does not
enforce the two conditions accepts a checksum-free Winternitz signature: from one genuine signature
with digits b, any digest whose digits dominate b (x_i >= b_i for all i) can be signed by advancing
every chain. A random digest dominates b with probability prod_i (w_i - b_i) / w_i.

This script reads the chain lengths w_i of every parameter set from the submitted headers, takes b
uniform on the constant-sum set of the signer, and computes exactly the mean of -log2 of that
probability: the log2 of the geometric-mean number of hash trials per targeted one-time key. It also
computes, by a dynamic program over the digit sum, log2 of the expected number of trials
E_b[prod_i w_i / (w_i - b_i)], which the rare hard vectors b dominate. It prints the height of the
top hypertree layer, floor(h/d): hitting a chosen leaf of that layer costs that many more bits.
Standard library only; it evaluates a counting formula and implements no part of the scheme.

Run from the harness root as `python3 sign-03/reproduce_ots_forgery_cost.py`, or give the
candidate directory as the first argument.
"""
from math import log2
from pathlib import Path
import re
import sys

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent
TREES = ("Reference_Implementation", "Optimized_Implementation")
SETS = ("160s", "160f", "256s", "256f", "384f", "384s", "512s", "512f")
EXPECTED = {"160s": 35.4, "160f": 48.9, "256s": 57.5, "256f": 78.6,
            "384f": 100.4, "384s": 115.9, "512s": 133.4, "512f": 134.7}
EXPECTED_WORK = {"160s": 39.3, "160f": 51.3, "256s": 63.5, "256f": 82.2,
                 "384f": 107.6, "384s": 121.2, "512s": 143.1, "512f": 144.5}


def header(tree, name):
    text = (ROOT / "Implementations" / tree / f"CEDRUSC-{name}" / "params" / f"params-cedrusc-sm3-{name}.h").read_text()
    get = lambda key: int(re.search(rf"#define {key}\s+(\d+)", text).group(1))
    w = [int(x) for x in re.findall(r"\d+", re.search(r"#define SPX_WOTS_W_ARRAY\s*\{([^}]*)\}", text).group(1))]
    return w, get("SPX_N"), get("SPX_FULL_HEIGHT"), get("SPX_D")


def times_digit(poly, w, top):
    """Multiply a counting polynomial by 1 + x + ... + x^(w-1), truncated at degree top."""
    out, window = [0] * (top + 1), 0
    for s in range(top + 1):
        window += poly[s] if s < len(poly) else 0
        if s - w >= 0 and s - w < len(poly):
            window -= poly[s - w]
        out[s] = window
    return out


def mean_log2_cost(w):
    """Mean over b uniform on {b : 0 <= b_i < w_i, sum b_i = s} of sum_i log2(w_i / (w_i - b_i))."""
    s = sum(x - 1 for x in w) // 2
    total = 0.0
    for kind in sorted(set(w)):                 # digits with the same w_i have the same law
        rest = list(w)
        rest.remove(kind)
        others = [1]
        for x in rest:
            others = times_digit(others, x, s)   # ways for the other digits to reach each sum
        ways = [others[s - v] if 0 <= s - v < len(others) else 0 for v in range(kind)]
        count = sum(ways)                        # number of codewords
        total += w.count(kind) * sum(ways[v] / count * log2(kind / (kind - v)) for v in range(kind))
    return s, total


def log2_expected_cost(w):
    """log2 of the mean over b uniform on the constant-sum set of prod_i w_i / (w_i - b_i).

    Digits are first drawn uniformly and independently (weight prod 1/w_i), so the weighted sums stay
    in floating-point range: A[v] is the weight of prefixes with digit sum v, B[v] the weighted sum
    of prod w_i / (w_i - b_i) over them, which is the sum of prod 1 / (w_i - b_i)."""
    s = sum(x - 1 for x in w) // 2
    A, B = [1.0], [1.0]
    for x in w:
        m = min(len(A) + x - 1, s + 1)
        nA, nB = [0.0] * m, [0.0] * m
        for v in range(len(A)):
            a, c = A[v] / x, B[v]
            for b in range(min(x, m - v)):
                nA[v + b] += a
                nB[v + b] += c / (x - b)
        A, B = nA, nB
    return log2(B[s] / A[s])


def main():
    ok = True
    print(f"{'set':6} {'digits':>6} {'digit sum s':>11} {'E[log2 trials]':>15} {'log2 E[trials]':>15} {'top layer floor(h/d)':>21}")
    for name in SETS:
        ref, opt = header(TREES[0], name), header(TREES[1], name)
        ok &= ref == opt
        w, n, h, d = ref
        s, cost = mean_log2_cost(w)
        work = log2_expected_cost(w)
        print(f"{name:6} {len(w):6d} {s:11d} {cost:15.1f} {work:15.1f} {h // d:21d}")
        ok &= abs(cost - EXPECTED[name]) < 0.05 and abs(work - EXPECTED_WORK[name]) < 0.05
    if not ok:
        print("NOT CONFIRMED sign-03-5: the parameter headers differ from the archive this was written for")
        return 1
    print("ATTACK sign-03-5 CEDRUS+C CONFIRMED: without the two encoding checks, a one-time forgery costs a geometric mean of "
          "about 2^35.4 (160s), 2^48.9 (160f), 2^57.5 (256s), 2^78.6 (256f), 2^100.4 (384f), 2^115.9 (384s), 2^133.4 (512s) "
          "and 2^134.7 (512f) hash trials per targeted key, and an expected 2^39.3 to 2^144.5, "
          "against the 160, 256, 384 and 512 bits claimed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
