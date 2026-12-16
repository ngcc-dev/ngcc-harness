#!/usr/bin/env python3
"""kem-23-7: per-message bounds on the event Theorem 4.2.1 counts (more than delta inner
blocks decoded wrongly) for Mito-1, in the specification's error model: BSC(p*) on the
n_in bits of each duplicated RM(1,7) block with Table 3.5's p*, independent blocks
(Proposition 4.2.2, Theorem 4.2.1, physical p. 48). The submitted find_peaks keeps the
first maximum, so the byte whose low 7 bits are a loses an exact tie to each of the 2a
codewords of lower index.

  * Table 4.1 is recomputed from Proposition 4.2.2 (two-way tie term C(d,d/2)C(d,w-d/2));
  * the every-message bound is Proposition 4.2.2 with each tie counted as a failure and
    the three-way term dropped (factor 1 instead of 1/2), and, independently, the union
    bound 2a N_ge + (254-2a) N_gt + [w >= n/2] at a = 127, capped at C(n,w) per weight;
  * per block and per weight w, the lower bound is max(S1 - S2, de Caen) over the 254
    competitors of weight n/2, the upper bound the capped union bound;
  * for one recorded message per set (found by hill climbing on the sum of log2 lower
    bounds over the codeword's bytes), the Poisson-binomial tail of the per-block bounds.
All counts are exact integers; per-block probabilities are exact rationals rounded outward
to B-bit dyadics and the tail is exact integer arithmetic (monotone in every block).

With --mc-dir, per-weight Monte Carlo counts of the submitted rule (reproduce_mito_tie_dfr
mc) are clipped into the exact per-weight brackets to ESTIMATE the recorded messages' values.

usage: python3 -B reproduce_mito_tie_dfr.py [--impl kem-23/Implementations] [--jobs 2] [--mc-dir DIR]
"""
import argparse
import glob
import math
import os
import re
import sys
from fractions import Fraction as F
from math import comb
from multiprocessing import Pool

B = 640
SETS = {
    # lam: n_in, N, K, delta, p* (Table 3.5), log2 p_i, log2 DFR (Table 4.1), n, wx, wy, wr, wt, we
    128: (384, 40, 16, 12, "0.3161", -15.91, -173.34, 15373, (44, 41), (47, 40), (42, 45), (44, 45), 85),
    256: (384, 88, 32, 28, "0.3335", -12.06, -272.79, 33827, (65, 63), (72, 69), (63, 66), (71, 74), 133),
    512: (640, 166, 64, 51, "0.3671", -12.71, -516.22, 106261, (127, 126), (143, 131), (123, 134), (137, 138), 262),
}
FIXED = {
    128: "ffff7fffff7fffffffff7f7fffffff7f",
    256: "7f7fffffffffff7fff7fff7fffff7f7f7f7f7f7fff7fffffff7f7f7fff7fff7f",
    512: "7fff7fff7fffffffff7fff7fff7f7fff7b7f7fffffff7f7fffffff7f7fff7f2aff7fffffffff7fff7f7fff7ffff4"
         "ffff7fff7f7fff7f7fff7fff587f7fff7fff",
}


def log2f(x):
    x = F(x)
    nb, db = x.numerator.bit_length(), x.denominator.bit_length()
    num = x.numerator >> max(0, nb - 60)
    den = x.denominator >> max(0, db - 60)
    return math.log2(num) + max(0, nb - 60) - math.log2(den) - max(0, db - 60)


def ptilde(n, w, wr):
    s = sum(comb(n, i) * comb(n - i, w - i) * comb(n - w, wr - i) for i in range(1, min(w, wr) + 1, 2))
    return F(s, comb(n, w) * comb(n, wr))


def fodd(*ps):
    q = F(0)
    for p in ps:
        q = q * (1 - p) + (1 - q) * p
    return q


def pstar_exact(lam):
    n, wx, wy, wr, wt, we = SETS[lam][7:]
    p0 = fodd(ptilde(n, wx[0], wt[0]), ptilde(n, wy[0], wr[0]))
    p1 = fodd(ptilde(n, wx[1], wt[1]), ptilde(n, wy[1], wr[1]))
    return fodd(p0, p1, F(we, n))


def pack(coefs, W):
    v = 0
    for c in reversed(coefs):
        v = (v << W) | c
    return v


def unpack(v, W, L):
    mask = (1 << W) - 1
    out = []
    for _ in range(L):
        out.append(v & mask)
        v >>= W
    return out


def counts(nin):
    """Exact per-weight counts for one block of length nin = 2d (d = n/2, quarter q = d/2).
    For a weight-d codeword c, j = |e & supp c|: c strictly closer iff j > d/2, tie iff j = d/2."""
    d = nin // 2
    q = h = d // 2
    Cd = [comb(d, j) for j in range(d + 1)]
    N_gt, N_eq = [0] * (nin + 1), [0] * (nin + 1)
    for w in range(nin + 1):
        N_gt[w] = sum(Cd[j] * Cd[w - j] for j in range(max(h + 1, w - d), min(d, w) + 1))
        if 0 <= w - h <= d:
            N_eq[w] = Cd[h] * Cd[w - h]

    def comp(s1, s2):  # complementary pair: disjoint supports of size d
        return [sum(Cd[j] * Cd[w - j] for j in range(max(h + s1, w - d), min(d, w - h - s2) + 1))
                for w in range(nin + 1)]

    W = 3 * q + 8 + (3 * q).bit_length() + 2
    Cq = [comb(q, k) for k in range(q + 1)]
    oneq = pack(Cq, W)

    def G(beta):
        beta = max(beta, 0)
        return pack([Cq[b] if b >= beta else 0 for b in range(q + 1)], W)

    def pair(s1, s2):  # intersecting pair: atoms A,B,C,D of size q; a+b >= h+s1, a+c >= h+s2
        r = [0] * (nin + 1)
        for a in range(q + 1):
            for k, c in enumerate(unpack(G(h + s1 - a) * G(h + s2 - a) * oneq, W, 3 * q + 1)):
                if c:
                    r[k + a] += Cq[a] * c
        return r
    return dict(N_gt=N_gt, N_eq=N_eq, P00=pair(0, 0), P01=pair(0, 1), P11=pair(1, 1),
                C00=comp(0, 0), C11=comp(1, 1))


def weight_terms(c, nin, a, w, tot):
    L, M = 2 * a, 254 - 2 * a
    Nge = c['N_gt'][w] + c['N_eq'][w]
    Ngt = c['N_gt'][w]
    S1 = L * Nge + M * Ngt
    S2 = ((comb(L, 2) - a) * c['P00'][w] + a * c['C00'][w] + L * M * c['P01'][w]
          + (comb(M, 2) - (127 - a)) * c['P11'][w] + (127 - a) * c['C11'][w])
    u = min(tot, S1 + (tot if 2 * w >= nin else 0))
    DL = Nge + (L - 2) * c['P00'][w] + c['C00'][w] + M * c['P01'][w] if L and Nge else 0
    DM = Ngt + (M - 2) * c['P11'][w] + c['C11'][w] + L * c['P01'][w] if M and Ngt else 0
    return L, M, Nge, Ngt, S1, S2, u, DL, DM


def block_probs(args):
    """Certified [lower, upper] block failure probability for low-7-bit value a."""
    a, nin = args
    c, (PWN, PWD), Cn = CNT
    one = 1 << B
    lo = up = 0
    for w in range(nin + 1):
        tot = Cn[w]
        L, M, Nge, Ngt, S1, S2, u, DL, DM = weight_terms(c, nin, a, w, tot)
        lb = (max(S1 - S2, 0) << B) // tot
        dc = 0
        if DL:
            dc += ((L * Nge * Nge) << B) // (DL * tot)
        if DM:
            dc += ((M * Ngt * Ngt) << B) // (DM * tot)
        lo += min(max(lb, dc), one) * PWN[w]
        up += (-(-(u << B) // tot)) * PWN[w]
    return a, F(lo, PWD << B), F(up, PWD << B)


def init_worker(x):
    global CNT
    CNT = x


def spec_pin(nin, p, tie=F(1, 2), tri=F(1, 2)):
    """Proposition 4.2.2 with two-way tie factor `tie` and three-way factor `tri`."""
    d = nin // 2
    tot = F(0)
    for w in range(d // 2, nin + 1):
        t1 = comb(d, d // 2) * comb(d, w - d // 2) if 0 <= w - d // 2 <= d else 0
        t2 = sum(comb(d, j) * comb(d, w - j) for j in range(d // 2 + 1, d + 1) if 0 <= w - j <= d)
        t3 = sum(comb(d // 2, j) ** 3 * comb(d // 2, w - d + j) for j in range(d // 2 + 1) if 0 <= w - d + j <= d // 2)
        A = min(F(comb(nin, w)), tie * 255 * t1 + 255 * t2 + tri * comb(255, 2) * t3)
        tot += A * p ** w * (1 - p) ** (nin - w)
    return tot


def dyadic(x, up):
    v = x * (1 << B)
    i = v.numerator // v.denominator
    if up and i * v.denominator != v.numerator:
        i += 1
    return i


def tail_int(Qs, delta):
    """Exact P(at least delta+1 of the blocks fail), block probabilities Q/2^B."""
    one = 1 << B
    S = [1] + [0] * (delta + 1)
    for Q in Qs:
        R = one - Q
        top = S[delta + 1] * one + S[delta] * Q
        for k in range(delta, 0, -1):
            S[k] = S[k] * R + S[k - 1] * Q
        S[0] = S[0] * R
        S[delta + 1] = top
    return F(S[delta + 1], 1 << (B * len(Qs)))


def gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
    return r


def rs_poly(impl, lam):
    txt = open(os.path.join(impl, "Reference_Implementation", f"Mito-1-{lam}", "parameters.h")).read()
    blk = txt.split('#if lambda == 128')[1] if lam == 128 else txt.split('#elif lambda == %d' % lam)[1]
    blk = blk.split('RS_POLY_COEFS')[1].split('#')[0]
    return [int(x, 16) for x in re.findall(r'0x[0-9A-Fa-f]{2}', blk)]


def rs_encode(msg, N, K, poly):
    """reed_solomon_encode(): parity in bytes 0..N-K-1, message in N-K..N-1."""
    cdw = [0] * N
    for i in range(K):
        gate = msg[K - 1 - i] ^ cdw[N - K - 1]
        tmp = [gf_mul(gate, c) for c in poly]
        for k in range(N - K - 1, 0, -1):
            cdw[k] = cdw[k - 1] ^ tmp[k]
        cdw[0] = tmp[0] & 0xFF
    cdw[N - K:] = list(msg)
    return cdw


def mc_estimate(mc_dir, lam, c, cw, delta):
    nin = SETS[lam][0]
    p = F(SETS[lam][4])
    mc = {}
    for fn in glob.glob(os.path.join(mc_dir, f"mito{lam}_w*.txt")):
        v = open(fn).read().split()
        if len(v) == 130:
            mc[int(v[0])] = (int(v[1]), [int(t) for t in v[2:]])
    if not mc:
        return None
    pw = [float(F(comb(nin, w)) * p ** w * (1 - p) ** (nin - w)) for w in range(nin + 1)]
    est = [0.0] * 128
    for a in range(128):
        for w in range(nin + 1):
            tot = comb(nin, w)
            L, M, Nge, Ngt, S1, S2, u, DL, DM = weight_terms(c, nin, a, w, tot)
            lb = max(S1 - S2, 0) / tot
            dc = (L * Nge * Nge / (DL * tot) if DL else 0.0) + (M * Ngt * Ngt / (DM * tot) if DM else 0.0)
            lb, ub = min(max(lb, dc), 1.0), u / tot
            if w in mc and mc[w][1][a] >= 400:
                x = min(max(mc[w][1][a] / mc[w][0], lb), ub)
            else:
                x = 0.5 * (lb + ub)
            est[a] += pw[w] * x
    return log2f(tail_int([int(est[b & 0x7F] * (1 << B)) for b in cw], delta)), min(mc), max(mc), mc[min(mc)][0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--impl', default='kem-23/Implementations')
    ap.add_argument('--jobs', type=int, default=2)
    ap.add_argument('--mc-dir', default=None)
    args = ap.parse_args()
    ok = True
    every = {}
    table = {}

    def claim(cond, text):
        nonlocal ok
        print(f"  {'CONFIRMED' if cond else 'NOT CONFIRMED'}: {text}")
        ok &= bool(cond)

    for lam in (128, 256, 512):
        nin, N, K, delta, ps, lpi, ldfr = SETS[lam][:7]
        p = F(ps)
        print(f"== Mito-1-{lam}: n_in = {nin}, RS [{N},{K}], delta = {delta}, p* = {ps} "
              f"(Table 3.5; Proposition 4.2.1 gives {float(pstar_exact(lam)):.6f})")
        pin = spec_pin(nin, p)
        dfr = log2f(tail_int([dyadic(pin, True)] * N, delta))
        pin1 = spec_pin(nin, p, F(1), F(0))
        dfr1 = log2f(tail_int([dyadic(pin1, True)] * N, delta))
        print(f"  Proposition 4.2.2 / Theorem 4.2.1: p_i = 2^{log2f(pin):.3f}, DFR = 2^{dfr:.3f} "
              f"(Table 4.1: 2^{lpi}, 2^{ldfr})")
        print(f"  every tie counted as a failure: p_i = 2^{log2f(pin1):.3f}, every-message bound 2^{dfr1:.3f}")
        c = counts(nin)
        Cn = [comb(nin, w) for w in range(nin + 1)]
        P, D = p.numerator, p.denominator
        pws = ([comb(nin, w) * P ** w * (D - P) ** (nin - w) for w in range(nin + 1)], D ** nin)
        with Pool(args.jobs, initializer=init_worker, initargs=((c, pws, Cn),)) as pool:
            out = sorted(pool.map(block_probs, [(a, nin) for a in range(128)]))
        qlo = [o[1] for o in out]
        qup = [o[2] for o in out]
        uall = log2f(tail_int([dyadic(qup[127], True)] * N, delta))
        print(f"  per block: low bits 0 in [2^{log2f(qlo[0]):.4f}, 2^{log2f(qup[0]):.4f}], "
              f"low bits 127 in [2^{log2f(qlo[127]):.4f}, 2^{log2f(qup[127]):.4f}]")
        print(f"  direct union bound for every message (all ties lost): 2^{uall:.3f}")
        m = list(bytes.fromhex(FIXED[lam]))
        cw = rs_encode(m, N, K, rs_poly(args.impl, lam))
        lo = log2f(tail_int([dyadic(qlo[b & 0x7F], False) for b in cw], delta))
        up = log2f(tail_int([dyadic(qup[b & 0x7F], True) for b in cw], delta))
        print(f"  recorded message {FIXED[lam][:24]}...: 2^{lo:.3f} <= P(more than {delta} blocks fail) <= 2^{up:.3f}")
        if args.mc_dir:
            r = mc_estimate(args.mc_dir, lam, c, cw, delta)
            if r:
                print(f"  Monte Carlo estimate (weights {r[1]}..{r[2]}, {r[3]} samples each; not a certificate): 2^{r[0]:.2f}")
        claim(abs(dfr - ldfr) < 0.7 and abs(log2f(pin) - lpi) < 0.05,
              f"Table 4.1 reproduces: 2^{dfr:.2f} against 2^{ldfr}")
        claim(log2f(qlo[127]) > lpi and qup[0] < qlo[127],
              f"a block whose byte has low bits 127 fails with probability >= 2^{log2f(qlo[127]):.3f} > 2^{lpi}; "
              f"low bits 0: <= 2^{log2f(qup[0]):.3f}")
        if lam == 128:
            claim(lo > ldfr, f"the recorded message exceeds Table 4.1 by at least {lo - ldfr:.2f} bits")
        every[lam] = (dfr1, uall)
        table[lam] = (dfr, ldfr)
        sys.stdout.flush()

    print("== kem-23-7")
    e512 = every[512]
    claim(-512 < min(e512) and -500 < e512[0] < -498,
          f"Mito-1-512: with every tie counted as lost, Proposition 4.2.2 and Theorem 4.2.1 give 2^{e512[0]:.2f} "
          f"for every message (direct union 2^{e512[1]:.2f}), above 2^-512; Table 4.1 states 2^-516.22")
    claim(max(every[128]) < -128 and max(every[256]) < -256,
          f"Mito-1-128 and -256 keep their targets for every message: 2^{every[128][0]:.2f} < 2^-128, "
          f"2^{every[256][0]:.2f} < 2^-256")
    claim(all(abs(a - b) < 0.7 for a, b in table.values()),
          "Table 4.1 reproduces for all three sets: " + ", ".join(f"2^{a:.2f} (2^{b})" for a, b in table.values()))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
