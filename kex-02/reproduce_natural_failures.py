#!/usr/bin/env python3
"""kex-02-1 (by Hugo Louiso and Jintai Ding, PQC-X, with AI assistance; GitHub issue #64, finding 7).

AFS-KEX: with the composite key kept across sessions, honest decapsulations of C128 fail at a rate of about 2^-74, that is about 2^6 failures in 2^80 sessions.

Section 3.2 accepts a failure probability of 2^-67.98 for one decapsulation under the composite key
(Table 1, delta_AFS of AFS-KEM-BW-C128) because that key is fresh in every session, so that at most one
failure is observed for a key. kex-02-1 records that the submitted wrapper generates the composite key
once and keeps it, and kex-02-5 that a peer sees whether a decapsulation succeeded. This script counts
the failures of honest ciphertexts under one composite key.

It reads k, N, q, the decoding modulus, the compression widths and the three noise parameters from the
submitted params.h, the noise calls of indcpa.c and the generator of the block code of BWcoding.c, and
evaluates the error polynomial of Theorem 7.2,
    Err = e_c^T r - s_c^T (e1 + eps_u) + e2 + eps_v,
with s_c and e_c sums of two centred binomial keys (the composite key) and eps_u, eps_v the exact laws of
the compression errors, the coefficients being taken independent:
 1. the decoder of the code, which returns the nearest point of the lattice (q/2) C + q Z^8, C the
    [8,4,4] code: it fails for a block when Err crosses one of the 240 faces of the Voronoi cell, a
    union bound over 224 vectors (q/2)(+-1 on the support of a codeword of weight 4) and 16 vectors
    +-q e_i. Two thresholds are given: with no rounding, and with the worst rounding of the map to
    the decoding modulus and of the level q/2 (0.5 + 0.5 q/qhat for each coefficient);
 2. the criterion of Theorem 7.2, ||Err_block|| >= r0, the one behind Table 1;
 3. the same two for one key (the base scheme), and for e1 drawn with the parameter of e2, as Fig. 1
    and Fig. 14 write it, where the code draws it with the parameter of r.
The cumulant generating function of one coefficient is in closed form; tails are saddle-point
estimates. For the ball criterion the law of one coefficient is its saddle-point density, and the sum
of the eight squares is bounded from both sides by convolutions on bins.

Standard library only; it evaluates the noise model and implements no part of the scheme. Run from the
harness root as `python3 kex-02/reproduce_natural_failures.py`, or give the candidate directory as the
first argument. It takes a few seconds. It does not cover the observation channel (kex-02-5), the
selection of ciphertexts, nor the recovery of the key from failures.
"""
from fractions import Fraction
from math import ceil, comb, cosh, exp, log, log2, pi, sqrt
from operator import mul
from pathlib import Path
import re
import sys

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent
TREE = ROOT / "Implementations and Test_Vectors" / "Implementations" / "Reference_Implementation" / "AFS_KEX_C128"
TABLE1 = (-138.14, -67.98)                               # delta and delta_AFS of AFS-KEM-BW-C128
# composite key: log2 of the rate with the decoder (no rounding, worst rounding) and with the ball criterion
EXPECTED = (-74.4, -74.2, -62.06)


def read_parameters():
    """k, N, q, qhat, du, dv, eta of the key, of r, of e1 and of e2, and the generator of the block code."""
    text = (TREE / "params.h").read_text(errors="replace")
    define = lambda key: re.search(rf"#define\s+{key}\s+\(?(\w+)\)?\s*$", text, re.M).group(1)
    value = lambda key: int(define(key)) if define(key).isdigit() else value(define(key))
    indcpa = (TREE / "indcpa.c").read_text(errors="replace")
    calls = re.search(r"poly_getnoise_(eta\d)\(sp\.vec\+i.*?poly_getnoise_(eta\d)\(ep\.vec\+i.*?poly_getnoise_(eta\d)\(&epp", indcpa, re.S).groups()
    keygen = re.search(r"poly_getnoise_(eta\d)\(&skpv\.vec\[i\].*?poly_getnoise_(eta\d)\(&e\.vec\[i\]", indcpa, re.S).groups()
    eta = {"eta1": value("KYBER_ETA1"), "eta2": value("KYBER_ETA2")}
    assert keygen == ("eta1", "eta1")
    codec = (TREE / "BWcoding.c").read_text(errors="replace")
    masks = [int(m, 16) for m in re.search(r"generator_masks\[4\] = \{([^}]*)\}", codec).group(1).replace("u", "").split(",")]
    composite = "polyvec_add(&csk_vec, &sk_s_vec, &sk_e_vec);" in (TREE / "KEX_AlgorithmInstance.c").read_text(errors="replace")
    return dict(k=value("BWKEM128_K"), n=value("BWKEM128_N"), q=value("BWKEM128_Q"), qhat=value("BWKEM128_QHAT"),
                du=value("BWKEM128_P_BITS"), dv=value("BWKEM128_G_BITS"), key=eta[keygen[0]], r=eta[calls[0]],
                e1=eta[calls[1]], e2=eta[calls[2]], masks=masks, composite=composite)


def centred_binomial(eta):
    return {i: comb(2 * eta, eta + i) / 4.0 ** eta for i in range(-eta, eta + 1)}


def compression_error(q, d):
    """Law of x - Decompress(Compress(x, d), d) mod+- q for x uniform modulo q (Theorem 7.2)."""
    nearest = lambda fraction: (2 * fraction.numerator + fraction.denominator) // (2 * fraction.denominator)
    law = {}
    for x in range(q):
        e = (x - nearest(Fraction(q * (nearest(Fraction(2 ** d * x, q)) % 2 ** d), 2 ** d))) % q
        law[e - q if e > q // 2 else e] = law.get(e - q if e > q // 2 else e, 0.0) + 1 / q
    return law


class Noise:
    """One coefficient of Err: k N terms key * r, k N terms key * (e1 + eps_u), then e2 + eps_v."""

    def __init__(self, p, eta_key, eta_e1):
        self.terms, self.key = p["k"] * p["n"], centred_binomial(eta_key)
        self.eta_r, self.eta_e1, self.eta_e2 = p["r"], eta_e1, p["e2"]
        self.eps_u, self.eps_v = compression_error(p["q"], p["du"]), compression_error(p["q"], p["dv"])

    def symmetric(self, theta):
        """log E exp(theta .) of the part of the coefficient that has a symmetric law."""
        first = sum(pk * cosh(theta * i / 2) ** (2 * self.eta_r) for i, pk in self.key.items())
        second = sum(pk * cosh(theta * i / 2) ** (2 * self.eta_e1) * sum(pe * exp(theta * i * e) for e, pe in self.eps_u.items())
                     for i, pk in self.key.items())
        return self.terms * (log(first) + log(second)) + 2 * self.eta_e2 * log(cosh(theta / 2))

    def rounding(self, theta):
        return log(sum(pe * exp(theta * e) for e, pe in self.eps_v.items()))

    def coefficient(self, theta):
        return self.symmetric(theta) + self.rounding(theta)


def derivatives(cgf, theta, h):
    k0, kp, km, kpp, kmm = cgf(theta), cgf(theta + h), cgf(theta - h), cgf(theta + 2 * h), cgf(theta - 2 * h)
    return k0, (kp - 2 * k0 + km) / h ** 2, (kpp - 2 * kp + 2 * km - kmm) / (2 * h ** 3), (kpp - 4 * kp + 6 * k0 - 4 * km + kmm) / h ** 4


def solve(cgf, t, h, start=None):
    """theta with cgf'(theta) = t, by Newton from a neighbouring solution or by bisection."""
    first = lambda x: (cgf(x + h) - cgf(x - h)) / (2 * h)
    theta = start
    if theta is not None:
        for _ in range(40):
            step = (first(theta) - t) / ((cgf(theta + h) - 2 * cgf(theta) + cgf(theta - h)) / (h * h))
            theta -= step
            if abs(theta) > 0.5:
                break
            if abs(step) < 1e-12:
                return theta
    lo, hi = -0.5, 0.5                                   # cgf' is increasing
    for _ in range(70):
        theta = (lo + hi) / 2
        lo, hi = (theta, hi) if first(theta) < t else (lo, theta)
    return theta


def log2_tail(cgf, t):
    """log2 of the saddle-point estimate of P(S >= t), S integer-valued, with its first correction."""
    theta = solve(cgf, t, 1e-3)
    k0, k2, k3, k4 = derivatives(cgf, theta, 1e-3)
    r = exp(-theta)
    correction = (1 + k4 / (8 * k2 ** 2) - 5 * k3 ** 2 / (24 * k2 ** 3) - k3 * r / (2 * k2 ** 2 * (1 - r))
                  - r * (1 + r) / (2 * k2 * (1 - r) ** 2))
    return (k0 - theta * t) / log(2) + log2(correction / ((1 - r) * sqrt(2 * pi * k2)))


def log2_sum(values):
    top = max(values)
    return top + log2(sum(2.0 ** (v - top) for v in values))


def decoder(noise, q, slack, supports):
    """log2 of the union bound on the failure of one block for the nearest-point decoder.

    For each support of a codeword of weight 4 and each choice of signs, sum_i +-Err_i > q; for each
    coordinate and sign, +-Err_i > q/2. The thresholds are lowered by the rounding slack of each coefficient.
    """
    four, one = ceil(q + 1e-9 - 4 * slack) if slack else q + 1, ceil(q / 2 - slack)
    values = [log2(supports * comb(4, minus)) + log2_tail(
        lambda x, minus=minus: 4 * noise.symmetric(x) + (4 - minus) * noise.rounding(x) + minus * noise.rounding(-x), four)
        for minus in range(5)]
    values += [log2(8) + log2_tail(lambda x, sign=sign: noise.coefficient(sign * x), one) for sign in (1, -1)]
    return log2_sum(values)


def ball(noise, radius, width=1000, step=8, reach=2400):
    """log2 of a lower and an upper bound on P(sum of 8 squared coefficients >= radius^2).

    The law of one coefficient is its saddle-point density, computed every `step` integers and interpolated.
    The squares are put in bins of the given width, rounded down for the lower bound and up for the upper
    one, and the law of the sum is obtained by two convolutions and a last sum; a coefficient or a partial
    sum that is already outside the ball is counted apart.
    """
    grid = {}
    for sign in (1, -1):
        theta = 0.0
        for v in range(0, reach + 1, step):
            cgf = lambda x: noise.coefficient(sign * x)
            theta = solve(cgf, v, 1e-3, theta)
            k0, k2, k3, k4 = derivatives(cgf, theta, 1e-3)
            grid[sign * v] = k0 - theta * v + log((1 + k4 / (8 * k2 ** 2) - 5 * k3 ** 2 / (24 * k2 ** 3)) / sqrt(2 * pi * k2))
    density = {}
    for v in range(-reach, reach):                         # log-linear between two points of the grid
        low = v - v % step
        density[v] = exp(grid[low] + (grid[low + step] - grid[low]) * (v - low) / step)
    mass, target = sum(density.values()), radius * radius
    size, bounds = ceil(target / width), []
    for upper in (False, True):
        inside, outside = [0.0] * size, 0.0
        for v, p in density.items():
            index = -(-v * v // width) if upper else v * v // width
            if index < size and (upper or v * v < target):
                inside[index] += p / mass
            else:
                outside += p / mass
        for doubling in range(3):                          # one coefficient -> two -> four -> eight
            total, tail = sum(inside), [0.0] * (size + 1)
            for i in range(size - 1, -1, -1):              # tail[m]: mass of the bins m and above
                tail[i] = tail[i + 1] + inside[i]
            crossing = sum(value * tail[size - i] for i, value in enumerate(inside))     # sums of positive terms only
            outside = 2 * outside * total + outside * outside + crossing
            if doubling < 2:
                reverse = inside[::-1]
                inside = [sum(map(mul, inside[:k + 1], reverse[size - 1 - k:])) for k in range(size)]
        bounds.append(log2(outside))
    return bounds


def main():
    p = read_parameters()
    codewords = [0] * 16
    for nibble in range(16):
        for i, mask in enumerate(p["masks"]):
            if nibble >> i & 1:
                codewords[nibble] ^= mask
    weights = sorted(bin(c).count("1") for c in codewords)
    supports = weights.count(4)
    blocks = p["n"] // 8
    slack = 0.5 + 0.5 * p["q"] / p["qhat"]
    radius = p["q"] / 2 - sqrt(8) / 2 * (p["q"] / p["qhat"] + 1)
    ok = (p["k"], p["n"], p["q"], p["qhat"], p["du"], p["dv"], p["key"], p["r"], p["e1"], p["e2"]) == (2, 256, 3329, 4096, 10, 4, 6, 6, 6, 5)
    ok &= weights == [0] + [4] * 14 + [8] and p["composite"]
    print(f"AFS_KEX_C128: k={p['k']} N={p['n']} q={p['q']} qhat={p['qhat']} du={p['du']} dv={p['dv']}; key and r from CBD({p['key']}), "
          f"e1 from CBD({p['e1']}), e2 from CBD({p['e2']}); the composite secret is the sum of two keys: {p['composite']}")
    print(f"block code of BWcoding.c: {len(set(codewords))} codewords of weights 0, 4 ({supports} of them) and 8: "
          f"{16 * supports} + 16 = {16 * supports + 16} faces; ball of Theorem 7.2: r0 = {radius:.2f}")
    results = {}
    for label, eta_key, eta_e1 in (("composite key, as submitted", 2 * p["key"], p["e1"]), ("one key (base scheme), as submitted", p["key"], p["e1"]),
                                   ("composite key, e1 with the parameter of e2 (Fig. 1 and Fig. 14)", 2 * p["key"], p["e2"]),
                                   ("one key (base scheme), e1 with the parameter of e2", p["key"], p["e2"])):
        noise = Noise(p, eta_key, eta_e1)
        deviation = sqrt(derivatives(noise.coefficient, 0.0, 1e-3)[1])
        exact = log2(blocks) + decoder(noise, p["q"], 0.0, supports)
        worst = log2(blocks) + decoder(noise, p["q"], slack, supports)
        sphere = [log2(blocks) + bound for bound in ball(noise, radius)]
        results[label] = (exact, worst, sphere)
        print(f"{label}: standard deviation of one coefficient {deviation:.1f}")
        print(f"    nearest-point decoder: failure rate between 2^{exact:.2f} (no rounding) and 2^{worst:.2f} (worst rounding)")
        print(f"    ball criterion of Theorem 7.2: between 2^{sphere[0]:.2f} and 2^{sphere[1]:.2f}")
    exact, worst, sphere = results["composite key, as submitted"]
    figure = results["composite key, e1 with the parameter of e2 (Fig. 1 and Fig. 14)"][2]
    base = results["one key (base scheme), e1 with the parameter of e2"][2]
    print(f"Table 1: delta = 2^{TABLE1[0]} and delta_AFS = 2^{TABLE1[1]}; the ball criterion with e1 as in Fig. 1 gives "
          f"2^{sum(base) / 2:.1f} and 2^{sum(figure) / 2:.1f}, with the noise of the code "
          f"2^{sum(results['one key (base scheme), as submitted'][2]) / 2:.1f} and 2^{sum(sphere) / 2:.1f}")
    print(f"honest decapsulations under one composite key, 2^80 sessions: between 2^{80 + exact:.1f} and 2^{80 + worst:.1f} failures expected "
          f"with the decoder of the code (2^{80 + sum(sphere) / 2:.1f} if every block outside the ball failed)")
    ok &= abs(exact - EXPECTED[0]) < 0.15 and abs(worst - EXPECTED[1]) < 0.15
    ok &= sphere[0] - 0.05 < EXPECTED[2] < sphere[1] + 0.05 and sphere[1] - sphere[0] < 0.5
    ok &= abs(sum(figure) / 2 - TABLE1[1]) < 0.6 and 80 + exact > 5
    if not ok:
        print("NOT CONFIRMED kex-02-1: the sources or the rates differ from the archive this was written for")
        return 1
    print(f"ATTACK kex-02-1 AFS-KEX-C128 CONFIRMED: under one composite key an honest C128 ciphertext fails to decapsulate with probability about 2^{worst:.1f} "
          f"(2^{exact:.1f} without rounding), so about 2^{80 + worst:.0f} failures are expected in 2^80 sessions with the key kept; "
          f"the ball criterion gives 2^{sum(sphere) / 2:.1f} with the noise of the code and 2^{sum(figure) / 2:.1f} with e1 as in Fig. 1, "
          f"for 2^{TABLE1[1]} in Table 1")
    return 0


if __name__ == "__main__":
    sys.exit(main())
