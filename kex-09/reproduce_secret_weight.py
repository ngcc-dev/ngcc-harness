#!/usr/bin/env python3
"""TriQ secret weight: what the missing positions do to the (x, y) ISD cost.

Usage: reproduce_secret_weight.py n w bad T
  n, w  ring length and secret weight; bad, T  out-of-range draws among the T accepted
  24-bit values, as printed by the C witness from the real sampler.

All estimates are differences against the uniform weight-w secret of the specification,
first-order, Prange-type (the asymptotic exponent of all ISD variants for w = o(n)); a
Stern estimate is printed as a check of the per-position slope. Standard library only.
"""
import sys
from math import comb, lgamma, log, log2

LN2 = log(2)


def lc(a, b):
    return (lgamma(a + 1) - lgamma(b + 1) - lgamma(a - b + 1)) / LN2


def prange_struct(n, wx, wy):
    """-log2 of the best structured Prange success probability (spec Eq. 25, p = l = 0)
    for the [2n, n] instance with block weights wx, wy and k1 + k2 = n."""
    best = None
    for k1 in range(n // 2 - 2000, n // 2 + 2001, 5):
        k2 = n - k1
        c = -(lc(n - k1, wx) - lc(n, wx) + lc(n - k2, wy) - lc(n, wy))
        best = c if best is None else min(best, c)
    return best


def stern(N, K, t):
    """Simple Stern bit-cost model (Gaussian elimination + lists + collisions)."""
    best = None
    for p in range(0, 9):
        for l in range(0, 120, 2):
            if (K + l) // 2 < p or N - K - l < t - 2 * p or t - 2 * p < 0:
                continue
            L = lc((K + l) // 2, p)
            lp = 2 * L + lc(N - K - l, t - 2 * p) - lc(N, t)
            it = log2(N * (N - K) + 2 ** L * (l + 1) + 2 ** (2 * L - l) * N)
            c = it - lp
            best = c if best is None else min(best, c)
    return best


def main():
    n, w, bad, T = map(int, sys.argv[1:5])
    p = bad / T
    base_p = prange_struct(n, w, w)
    base_s = stern(2 * n, n, 2 * w)
    # Valid draws follow the real sampler's position counts; putting every under-sampled
    # position into the information set lowers the information-set mass to (1/2 - p)/(1 - p).
    bias_per_pos = log2((0.5 / (1 - p)) / 0.5)
    print("n=%d w=%d per-draw loss p=%.6f: P(wt(x)=w) = %.3f, mean deficit of (x,y) %.3f"
          % (n, w, p, (1 - p) ** w, 2 * w * p))
    print("uniform weight-w baseline: structured Prange 2^%.2f, Stern 2^%.2f (no Gaussian/DOOM terms)"
          % (base_p, base_s))
    for D in range(0, 10):
        dp = base_p - prange_struct(n, w - D // 2, w - (D + 1) // 2)
        ds = base_s - stern(2 * n, n, 2 * w - D)
        bias = (2 * w - D) * bias_per_pos
        print("  deficit %d: Prange -%.2f bits, Stern -%.2f bits; with under-sampled positions in the "
              "information set -%.2f bits" % (D, dp, ds, dp + bias))
    print("mean over keys of the Prange success probability: x 2^%.2f"
          % (2 * w * log2(1 + 2 * p)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
