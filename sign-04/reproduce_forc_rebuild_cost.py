#!/usr/bin/env python3
"""sign-04-2 follow-up: cost of a fresh-message forgery from one rebuilt FORC instance.

The 8-bit chain address leaves 256 chains per FORC instance (complete bottom
address).  An instance is rebuilt once its signatures have shown all 256; a
fresh digest that lands on it can be signed if, in every tree, the chain it
selects was seen at a position not above the digest's length.  The script
gives, per parameter set and with exactly 2^64 signatures, the probability
that a key has a fully disclosed instance and the H_msg trials per unit
success probability (1/p, p the success of one trial averaged over keys).
It also gives the signature count at which 2^h trials, about one per
instance, are expected to yield one forgery.

Model: instance loads are Poisson(N / 2^h).  The probability that n signatures
show all chains is exact (Markov chain over the number of chains seen; at
a = 7 the even and odd trees cover separate halves).  Given coverage, the
probability that a random digest is signable is taken from a zero-truncated
Poisson count per chain with mean k*n/256; a Monte Carlo check found this
conservative (it underestimates the signable fraction at small loads).
Needs NumPy; about 10 seconds.
"""
import sys
from math import exp, lgamma, log, log2

try:
    import numpy as np
except ImportError:
    print("SKIP sign-04-2: numpy unavailable")
    sys.exit(77)

# set: (h = hypertree height, a = FORC tree height, k = trees, W = chain length)
SETS = {
    "160f": (66, 7, 28, 4), "160s": (68, 10, 16, 8), "256f": (65, 8, 45, 2),
    "256s": (67, 12, 23, 4), "384f": (65, 10, 51, 2), "384s": (65, 12, 38, 4),
    "512f": (66, 10, 66, 4), "512s": (65, 13, 47, 4),
}
LEVEL = {"160": 160, "256": 256, "384": 384, "512": 512}
NMAX = 700


def cover_curve(chains, per_sig):
    st = np.zeros(chains + 1)
    st[0] = 1.0
    stay = np.arange(chains + 1) / chains
    out = [0.0]
    for _ in range(1, NMAX):
        for _ in range(per_sig):
            new = st * stay
            new[1:] += st[:-1] * (1 - stay[:-1])
            st = new
        out.append(st[chains])
    return np.array(out)


def truncated_mu(mean):
    lo, hi = 1e-12, mean
    for _ in range(200):
        mid = (lo + hi) / 2
        if mid / (1 - exp(-mid)) < mean:
            lo = mid
        else:
            hi = mid
    return lo


def signable_per_tree(mean, w):
    # E[(W - m)/W] for m = min of a zero-truncated Poisson number of uniform positions
    mu = truncated_mu(mean)
    z = 1 - exp(-mu)
    total = 0.0
    for x in range(w):
        q = (w - 1 - x) / w
        total += 1 - (exp(-mu * (1 - q)) - exp(-mu)) / z
    return total / w


def main():
    lg = np.array([lgamma(x + 1) for x in range(NMAX)])
    nn = np.arange(NMAX)
    below = []
    for name, (h, a, k, w) in SETS.items():
        cov = cover_curve(256, k) if a >= 8 else cover_curve(128, k // 2) ** 2
        f = np.zeros(NMAX)
        for n in range(1, NMAX):
            if k * n > 256:
                f[n] = cov[n] * signable_per_tree(k * n / 256, w) ** k

        def per_trial(l2):
            lam = 2.0 ** (l2 - h)
            return float(np.sum(np.exp(-lam + nn * log(lam) - lg) * f))

        lam64 = 2.0 ** (64 - h)
        covered = 2.0 ** h * float(np.sum(np.exp(-lam64 + nn * log(lam64) - lg) * cov))
        # number of signatures at which 2^h trials are expected to give one forgery
        lo, hi = 55.0, h + 8.0
        for _ in range(80):
            mid = (lo + hi) / 2
            if per_trial(mid) * 2.0 ** h < 1:
                lo = mid
            else:
                hi = mid
        t64 = -log2(per_trial(64.0))
        tfull = -log2(per_trial(hi))
        level = LEVEL[name[:3]]
        mean = float(np.sum(1 - cov))
        print(f"CEDRUSALPHA-{name}: {mean:.1f} signatures on average show all 256 chains of one instance; "
              f"one forgery expected per 2^{tfull:.2f} H_msg trials from 2^{hi:.2f} signatures; "
              f"with 2^64 signatures: some instance is fully disclosed with probability 2^{log2(-np.expm1(-covered)):.1f}, "
              f"2^{t64:.1f} trials per unit success probability ({'below' if t64 < level else 'not below'} {level})")
        if t64 < level and name[:3] != "160":
            below.append(name)
    if len(below) == 6:
        print("ATTACK sign-04-2 CEDRUSALPHA-256f,256s,384f,384s,512f,512s CONFIRMED: with 2^64 signatures, "
              "rebuilding one FORC instance gives a fresh-message forgery whose work per unit success "
              "probability is below the level (model)")
        return 0
    print(f"NOT CONFIRMED sign-04-2: below-level sets at 2^64: {below}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
