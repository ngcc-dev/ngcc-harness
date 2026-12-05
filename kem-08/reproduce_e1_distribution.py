#!/usr/bin/env python3
"""kem-08-4 (failure-rate part): BW-KEM-c128 decryption-failure estimate under the specification's
own model, with e1 drawn from B_5 (Fig. 2, Corollary 1) and from B_6 (submitted code).

Theorem 3 (physical pp. 16-17): delta <= (N/n) Pr[||(Err)_0|| >= r0],
  r0 = q sqrt(2n) / 2^(tau+2) - (sqrt(n)/2) (q/qhat + 1), qhat = 2^ceil(log2 q).
Section 5.2 (physical p. 26): (e^T r - s^T(e1 + eps_u))_i ~ N(0, sigma^2 I_n),
  sigma^2 = l N s1^2 (s1^2 + s2^2 + s_eu^2), s_i^2 = Var(B_eta_i), s_eu^2 = Var(phi_du);
  the remaining part e2 + eps_v has i.i.d. coordinates B_eta2 + phi_dv (Corollary 1, p. 23).
Two evaluations of Pr[||G + D||^2 >= r0^2]:
  (a) Chernoff bound  min_t E[exp(t ||G+D||^2)] exp(-t r0^2)  (closed form per coordinate);
  (b) exact tail of the same model: law of S = ||D||^2 by direct convolution, then a Poisson mixture
      of central chi-square tails (noncentral chi-square with lambda = S / sigma^2), in log space.
tau = 1 for c128 follows from Table 1's mu0 = tau n - (n/4)(k - 1) = 4 with n = 8, k = 3, and |K| = 16.
Controls: the Chernoff column must reproduce Table 2 (physical p. 28) for c128 with e1 ~ B_5 and for
c256, c384 and c512.  Requires numpy.  Run: python3 -B kem-08/reproduce_e1_distribution.py
"""
import sys
import math
try:
    import numpy as np
except ImportError:
    print("SKIP kem-08-4: numpy is required"); sys.exit(77)

q, qhat = 3329, 4096


def cbd(eta):
    return {k: math.comb(2 * eta, eta + k) / 4.0 ** eta for k in range(-eta, eta + 1)}


def phi(d):
    """x - Decompress_{2^d,q}(Compress_{q,2^d}(x)) mod+- q, x uniform in Z_q (round half up)."""
    out = {}
    for x in range(q):
        y = ((x << d) + q // 2) // q % (1 << d)          # round(2^d x / q) mod 2^d
        z = (y * q + (1 << (d - 1))) >> d                 # round(q y / 2^d)
        e = (x - z) % q
        if e > q // 2:
            e -= q
        out[e] = out.get(e, 0.0) + 1.0 / q
    return out


def second_moment(p):
    return sum(k * k * v for k, v in p.items())


def add(a, b):
    o = {}
    for i, x in a.items():
        for j, y in b.items():
            o[i + j] = o.get(i + j, 0.0) + x * y
    return o


def chernoff_log2(n, s2, D, R2):
    d2 = np.array([k * k for k in D], float)
    lp = np.log(np.array([D[k] for k in D], float))

    def f(t):                                    # natural log of the bound at t
        a = 1.0 - 2.0 * t * s2
        z = lp + t * d2 / a
        m = z.max()
        return n * (-0.5 * math.log(a) + m + math.log(np.exp(z - m).sum())) - t * R2

    tmax = 1.0 / (2.0 * s2)
    ts = np.linspace(0, tmax, 20001)[1:-1]
    vals = np.array([f(t) for t in ts])
    i = int(vals.argmin())
    lo, hi = ts[max(i - 1, 0)], ts[min(i + 1, len(ts) - 1)]
    for _ in range(200):                         # refine (f is convex in t)
        m1, m2 = lo + (hi - lo) / 3, hi - (hi - lo) / 3
        if f(m1) < f(m2):
            hi = m2
        else:
            lo = m1
    return f((lo + hi) / 2) / math.log(2)


def exact_log2(n, s2, D, R2):
    # law of S = sum of n i.i.d. squares d^2
    sq = {}
    for k, p in D.items():
        sq[k * k] = sq.get(k * k, 0.0) + p
    top = max(sq)
    S = np.zeros(n * top + 1)
    S[0] = 1.0
    for step in range(n):                        # sparse direct convolution, exact in float64
        T = np.zeros_like(S)
        hi = step * top + 1
        for k, p in sq.items():
            T[k:k + hi] += p * S[:hi]
        S = T
    idx = np.nonzero(S > 0)[0]
    w = np.log(S[idx])
    lam = idx / s2
    x = R2 / s2
    m = n // 2
    J = int(lam.max() / 2 + 40 * math.sqrt(lam.max() / 2 + 1) + 200)
    # log of central chi-square survival with 2(m + j) dof at x: e^{-x/2} sum_{i < m+j} (x/2)^i / i!
    i = np.arange(m + J + 1)
    terms = -x / 2 + i * math.log(x / 2) - np.array([math.lgamma(k + 1) for k in i])
    cum = np.logaddexp.accumulate(terms)
    logQ = cum[m - 1:m - 1 + J + 1]              # j = 0..J  -> dof n + 2j
    js = np.arange(J + 1)
    lgj = np.array([math.lgamma(j + 1) for j in js])
    total = -np.inf
    for c in range(0, len(lam), 2048):
        L = lam[c:c + 2048][:, None] / 2
        with np.errstate(divide="ignore"):
            lp = np.where(L > 0, -L + js * np.log(np.where(L > 0, L, 1.0)) - lgj,
                          np.where(js == 0, 0.0, -np.inf))
        row = np.logaddexp.reduce(lp + logQ, axis=1) + w[c:c + 2048]
        total = np.logaddexp(total, np.logaddexp.reduce(row))
    return total / math.log(2)


def delta(N, l, n, tau, eta1, eta_e1, eta2, du, dv):
    s1 = second_moment(cbd(eta1))
    se1 = second_moment(cbd(eta_e1))
    seu = second_moment(phi(du))                 # E[e^2] is the exact moment needed, since s has mean 0 (phi_du's mean is about -0.0006)
    sig2 = l * N * s1 * (s1 + se1 + seu)
    D = add(cbd(eta2), phi(dv))
    r0 = q * math.sqrt(2 * n) / 2 ** (tau + 2) - math.sqrt(n) / 2 * (q / qhat + 1)
    u = math.log2(N // n)
    return sig2, r0, chernoff_log2(n, sig2, D, r0 * r0) + u, exact_log2(n, sig2, D, r0 * r0) + u


ROWS = [  # label, N, l, n, tau, eta1, eta(e1), eta2, du, dv, Table 2 log2(delta)
    ("c128  e1~B5 (Fig. 2)", 256, 2, 8, 1, 6, 5, 5, 10, 4, -138.14),
    ("c128  e1~B6 (code)", 256, 2, 8, 1, 6, 6, 5, 10, 4, None),
    ("c256  control", 256, 4, 32, 2, 3, 3, 3, 10, 5, -209.94),
    ("c384  control", 512, 3, 32, 2, 2, 2, 2, 10, 4, -216.26),
    ("c512  control", 512, 4, 32, 2, 2, 2, 2, 10, 6, -232.71),
]


def main():
    print(f"{'set':22s} {'sigma^2':>9s} {'r0':>8s} {'Chernoff':>9s} {'exact':>9s} {'Table 2':>8s}")
    res = {}
    for r in ROWS:
        s2, r0, ch, ex = delta(*r[1:10])
        res[r[0]] = (ch, ex)
        tab = f"{r[10]:8.2f}" if r[10] is not None else f"{'-':>8s}"
        print(f"{r[0]:22s} {s2:9.1f} {r0:8.2f} {ch:9.2f} {ex:9.2f} {tab}", flush=True)
    ok_ctrl = all(abs(res[r[0]][0] - r[10]) < 1.0 for r in ROWS if r[10] is not None)
    fig2, code = res[ROWS[0][0]], res[ROWS[1][0]]
    if ok_ctrl and code[0] - fig2[0] > 8 and code[0] > -130:
        print(f"DFR c128: Table 2 method (Chernoff) 2^{fig2[0]:.2f} with e1 ~ B5, 2^{code[0]:.2f} with e1 ~ B6; "
              f"exact model tail 2^{fig2[1]:.2f} / 2^{code[1]:.2f}; expected failures in 2^80 decapsulations "
              f"2^{80 + code[0]:.1f}")
        return 0
    print("NOT CONFIRMED kem-08-4: the Chernoff column does not reproduce Table 2 as expected"); return 1


if __name__ == "__main__":
    sys.exit(main())
