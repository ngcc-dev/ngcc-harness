#!/usr/bin/env python3
"""TriQ-128 natural DFR in the specification's own model (Lemma V.3 BSC, Theorem V.4
weight-wise ML bound, Theorem V.6 RS tail), with and without the optimized decoder's
additional failures. The optimized peak search caps |Hadamard value| at 64 for M = 3: when
the true peak 192 - w exceeds 64 and another of the 127 indices has |2H - w| > 64,
H ~ Hypergeom(384, 192, w), it may return that index. A union bound over the 127
indices bounds the additional failures. Standard library only; about one second.
"""
import sys
from math import comb, exp, lgamma, log, log2

n, w, wr, we, n1, n2, k = 16301, 67, 67, 106, 42, 384, 128
M, d = n2 // 128, n2 // 2
reach = 1 << (5 + M // 2)


def lc(a, b):
    return lgamma(a + 1) - lgamma(b + 1) - lgamma(a - b + 1)


pu = sum(exp(lc(w, l) + lc(n - w, wr - l) - lc(n, wr)) for l in range(1, min(w, wr) + 1, 2))
pw = we / n
p = 2 * pu + pw - 2 * pu * pu - 4 * pu * pw + 4 * pu * pu * pw


def E(x):
    h = d // 2
    c = lambda a, b: comb(a, b) if 0 <= b <= a else 0
    return (255 * comb(d, h) * c(d, x - h)) / 2 + 255 * sum(comb(d, j) * c(d, x - j) for j in range(h + 1, d + 1)) \
        + comb(255, 2) * sum(comb(h, j) ** 3 * c(h, x - d + j) for j in range(h + 1)) / 2


def extra(x):
    if 64 * M - x <= reach:
        return 0.0
    s = sum(comb(d, h) * comb(d, x - h) for h in range(0, min(x, d) + 1) if abs(2 * h - x) > reach and x - h <= d)
    return 127 * s / comb(n2, x)


prm = prm2 = ext = 0.0
for x in range(1, n2 + 1):
    pr = exp(lc(n2, x) + x * log(p) + (n2 - x) * log(1 - p))
    b = min(1.0, E(x) / comb(n2, x))
    e = extra(x)
    prm += pr * b
    prm2 += pr * min(1.0, b + e)
    ext += pr * e
t = (n1 - k // 8) // 2
tail = lambda q: sum(comb(n1, j) * q ** j * (1 - q) ** (n1 - j) for j in range(t + 1, n1 + 1))
d1, d2 = tail(prm), tail(prm2)
print("TriQ-128: p=%.5f, peak-search reach %d (needs %d), RS radius %d of %d" % (p, reach, 32 * M, t, n1))
print("per-block failure: ML bound 2^%.2f, optimized extra (union bound) 2^%.2f" % (log2(prm), log2(ext)))
print("natural DFR: specification model 2^%.2f, with the extra term 2^%.2f (change %.1e bits)"
      % (log2(d1), log2(d2), log2(d2) - log2(d1)))
sys.exit(0 if abs(log2(d1) + 121.90) < 0.01 else 1)
