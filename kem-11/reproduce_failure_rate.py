#!/usr/bin/env python3
"""kem-11-5: COMPASS-KEM's failure analysis uses the variance of the compression error where the
products e_t*r and e_1*s need its second moment; the error has mean -1/2.

Section 3.3 (physical p. 19) models e_t^T r - e_1^T s as N(0, n (sigma_et^2 sigma_r^2 + sigma_e1^2 sigma_s^2))
with the variances of Decomp_d(Comp_d(x)) - x (section 2.3.3, physical pp. 11-12; poly.c).  Because r and s
are centred but the errors are not, Var(e*r) = E[e^2] E[r^2].  For each level the script reads params.h
(reference and optimized trees), checks the compression code, and prints
  1. the law of the error (mean, second moment, variance), computed from Comp_d/Decomp_d over Z_q;
  2. the section 3.3 Gaussian model with the variance (reproduces Table 3) and with the second moment;
  3. the exact law of one coefficient of e_t^T r - e_1^T s + e_2 by direct convolution (independent
     coefficients, as in section 3.3) and the union bound over the n coefficients that Algorithm 3
     decodes (and over the 256 that poly_tomsg decodes, one bit lower at levels 384 and 512).
     Truncating the convolution only drops mass, so the per-coefficient tail is a lower bound.
Requires numpy.  Run from the repository root: python3 -B kem-11/reproduce_failure_rate.py
"""
import os, re, sys
from math import comb, erfc, log2, sqrt
from pathlib import Path

ID = "kem-11-5"
here = Path(__file__).resolve().parent
ROOT = next((r for r in (Path(os.environ.get("NGCC_ROOT", here.parent)), Path.cwd())
             if (r / "kem-11" / "Implementations and Test_Vectors").is_dir()), here.parent)
IMPL = ROOT / "kem-11" / "Implementations and Test_Vectors" / "Implementations"
TREES = ("Reference_Implementation", "Optimized_Implementation")
TABLE3 = {128: -189.27, 256: -181.13, 384: -404.51, 512: -250.31}
for var in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(var, "1")             # np.convolve calls BLAS dot; threads only slow it down
try:
    import numpy as np
except ImportError:
    print(f"SKIP {ID}: numpy is required for the exact convolution"); sys.exit(77)


def levels(tree):
    t = (IMPL / tree / "COMPASS-KEM-128" / "params.h").read_text()
    out = {}
    for lv, blk in re.findall(r"SECURITY_LEVEL == (\d+)\)(.*?)(?=#elif|#else|#endif)", t, re.S):
        out[int(lv)] = {k: int(re.search(rf"#define COMPASS_KEM_{k}\s+(\d+)", blk).group(1))
                        for k in ("K", "L", "N", "Q", "ETA1", "ETA2", "D", "D1", "D2")}
    return out


def cbd(eta):
    return {k: comb(2 * eta, k + eta) / 4.0 ** eta for k in range(-eta, eta + 1)}


def rounding(q, d):
    """Decomp_d(Comp_d(x)) - x for x uniform in Z_q: Comp_d(x) = (x - [x > 0]) >> d, Decomp_d(y) = y 2^d + 2^(d-1)."""
    out = {}
    for x in range(q):
        e = (((x - (1 if x else 0)) >> d) << d) + (1 << (d - 1)) - x
        out[e] = out.get(e, 0.0) + 1.0 / q
    return out


def moments(law):
    m = sum(k * v for k, v in law.items()); s = sum(k * k * v for k, v in law.items())
    return m, s, s - m * m


def product(a, b):
    out = {}
    for x, px in a.items():
        for y, py in b.items():
            out[x * y] = out.get(x * y, 0.0) + px * py
    return out


class Law:
    def __init__(self, d=None, lo=0, p=(1.0,)):
        if d is not None:
            lo = min(d); p = np.zeros(max(d) - lo + 1)
            for k, v in d.items(): p[k - lo] += v
        self.lo, self.p = lo, np.asarray(p, dtype=np.float64)

    def conv(self, other, L):
        p, lo = np.convolve(self.p, other.p), self.lo + other.lo
        a, b = max(0, -L - lo), min(len(p), L - lo + 1)
        return Law(lo=lo + a, p=p[a:b])

    def power(self, n, L):
        out, base = Law(), self
        while n:
            if n & 1: out = out.conv(base, L)
            n >>= 1
            if n: base = base.conv(base, L)
        return out

    def ge(self, t): return float(self.p[max(0, t - self.lo):].sum())
    def le(self, t): return float(self.p[:max(0, t - self.lo + 1)].sum())


def gaussian(p, second):
    q, n = p["Q"], p["N"]
    vt, v1 = (moments(rounding(q, p[d]))[1 if second else 2] for d in ("D", "D1"))
    sigma = sqrt(n * (p["K"] * vt * p["ETA2"] / 2 + p["L"] * v1 * p["ETA1"] / 2))
    up = lambda x: 0.5 * erfc(x / sqrt(2))
    t = (q - 1) / 4
    return log2(n * sum(pr * (up((t - e) / sigma) + up((t + e) / sigma)) for e, pr in rounding(q, p["D2"]).items()))


def exact(p, L=7000):
    q, n = p["Q"], p["N"]
    S = Law(product(rounding(q, p["D"]), cbd(p["ETA2"]))).power(p["K"] * n, L)
    S = S.conv(Law(product(rounding(q, p["D1"]), cbd(p["ETA1"]))).power(p["L"] * n, L), L)   # -e1*s: same law
    S = S.conv(Law(rounding(q, p["D2"])), L)
    lo, hi, enc = q // 4, (3 * q) // 4, (q - 1) // 2      # Algorithm 3 / poly_tomsg window, m*(q-1)/2 encoding
    f0 = S.ge(lo) + S.le(hi - q - 1)                       # m = 0
    f1 = S.ge(hi - enc) + S.le(lo - enc - 1)               # m = 1
    per = 0.5 * (f0 + f1)
    return log2(per), log2(per) + log2(n)


def main():
    poly = (IMPL / TREES[0] / "COMPASS-KEM-128" / "poly.c").read_text()
    for line in ("d_val -= (d_val != 0);", "t[j] = d_val >> 2;", "<< 2 ) | 2;"):
        if line not in poly:
            print(f"NOT CONFIRMED {ID}: compression code changed ({line!r} missing)"); return 1
    table = levels(TREES[0])
    if table != levels(TREES[1]) or sorted(table) != sorted(TABLE3):
        print(f"NOT CONFIRMED {ID}: params.h differs between trees or levels changed"); return 1
    ok = True
    for lv in sorted(table):
        p = table[lv]
        m, s, v = moments(rounding(p["Q"], p["D"]))
        g_var, g_2nd = gaussian(p, False), gaussian(p, True)
        per, rate = exact(p)
        print(f"COMPASS-KEM-{lv}: n={p['N']} q={p['Q']} k=l={p['K']} eta={p['ETA1']} (d,d1,d2)=({p['D']},{p['D1']},{p['D2']}); "
              f"error mean {m:+.3f}, second moment {s:.3f}, variance {v:.3f}")
        print(f"    Table 3: 2^{TABLE3[lv]}; section 3.3 Gaussian model with the variance 2^{g_var:.1f}, with the second moment 2^{g_2nd:.1f}")
        print(f"    exact: one coefficient 2^{per:.2f}, union over n = {p['N']} coefficients 2^{rate:.2f} "
              f"(2^{rate - TABLE3[lv]:.1f} times Table 3; union over the 256 decoded by poly_tomsg 2^{per + 8:.2f})")
        good = abs(g_var - TABLE3[lv]) < 1 and rate > TABLE3[lv] + 30 and abs(m + 0.5) < 0.01 and abs(s - 1.5) < 0.01
        if good:
            print(f"ATTACK {ID} COMPASS-KEM-{lv} CONFIRMED: failure rate 2^{rate:.1f} against 2^{TABLE3[lv]} in Table 3")
        ok &= good
    if not ok:
        print(f"NOT CONFIRMED {ID}: the rates differ from those this witness was written for"); return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
