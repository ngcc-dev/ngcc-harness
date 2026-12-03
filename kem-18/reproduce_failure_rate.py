#!/usr/bin/env python3
"""kem-18-7: LoongKEM's failure analysis gives the compression errors the variance of the
centred binomial law; their actual second moment is larger, and Loong128/Loong256 fail far more often.

Section 2.2.3 ("Probability of Decryption Failure", physical pp. 19-20) writes each noise entry as
<r,e1> + <r,e2> - <e3,s> - <e4,s> + e5 + e6 and models all six vectors with variance eta/2; e2 and e4
are the public-key and ciphertext compression errors.  Compress/Decompress (physical p. 7, poly.c)
leave an error uniform on 2^(13-d) values (second moment 5.5 when 3 bits are dropped).

For each set the script reads params.h (all three trees), checks the compression code, and prints
  1. the specification's closed formula (with product standard deviation eta/2), which gives Table 2;
  2. the exact law of one noise entry under the specification's own independence model, by direct
     convolution: (a) with e2 and e4 drawn from psi_eta as the specification assumes (control),
     (b) with the compression errors of the code.  Truncating the convolution only drops mass, so each
     per-entry tail is a lower bound; the union over the N^2 entries is the rate.
Requires numpy (direct convolution, no FFT).  Loong128 and Loong256 by default; NGCC_LONG=1 adds
Loong384 and Loong512.  Run from the repository root: python3 -B kem-18/reproduce_failure_rate.py
"""
import os, re, sys
from math import comb, erfc, log, log2, pi, sqrt
from pathlib import Path

ID = "kem-18-7"
here = Path(__file__).resolve().parent
ROOT = next((r for r in (Path(os.environ.get("NGCC_ROOT", here.parent)), Path.cwd()) if (r / "kem-18" / "Implementations").is_dir()), here.parent)
CAND = ROOT / "kem-18" / "Implementations"
TREES = ("Reference_Implementation", "Optimized_Implementation", "Additional_Implementation")
TABLE2 = {"Loong128": -141, "Loong256": -161, "Loong384": -190, "Loong512": -260}
for var in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(var, "1")             # np.convolve calls BLAS dot; threads only slow it down
try:
    import numpy as np
except ImportError:
    print(f"SKIP {ID}: numpy is required for the exact convolution"); sys.exit(77)


def params(tree, name):
    t = (CAND / tree / name / "params.h").read_text()
    return {k: int(re.search(rf"#define {k}\s+(\d+)", t).group(1))
            for k in ("N", "K1", "K2", "Q", "QBITS", "ETA", "DB", "DU", "DV")}


def cbd(eta):
    return {k: comb(2 * eta, k + eta) / 4.0 ** eta for k in range(-eta, eta + 1)}


def rounding(q, d):
    """Decompress(Compress(x)) - x for x uniform in [0, q-1], as in poly.c compress/decompress."""
    out = {}
    for x in range(q):
        t = min(((x >> d) << d) + (1 << (d - 1)), q - 1)
        out[t - x] = out.get(t - x, 0.0) + 1.0 / q
    return out


def combine(a, b, op):
    out = {}
    for x, px in a.items():
        for y, py in b.items():
            out[op(x, y)] = out.get(op(x, y), 0.0) + px * py
    return out


class Law:
    def __init__(self, d=None, lo=0, p=(1.0,)):
        if d is not None:
            lo = min(d); p = np.zeros(max(d) - lo + 1)
            for k, v in d.items(): p[k - lo] += v
        self.lo, self.p = lo, np.asarray(p, dtype=np.float64)

    def conv(self, other, L):
        p, lo = np.convolve(self.p, other.p), self.lo + other.lo
        a, b = max(0, -L - lo), min(len(p), L - lo + 1)        # keep [-L, L]; dropped mass only lowers tails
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

    def std(self):
        x = np.arange(self.lo, self.lo + len(self.p)); m = (x * self.p).sum()
        return sqrt((x * x * self.p).sum() - m * m)


def spec_formula(p):
    n, eta = (p["K1"] + p["K2"]) * p["N"], p["ETA"]
    margin = p["Q"] / 4 - 2 ** (p["QBITS"] - p["DV"] - 1) - eta
    return log2(n * erfc(margin / (sqrt(2) * sqrt(4 * n) * eta / 2)))


def entry_rate(p, e2, e4, L=6000):
    """log2 of the per-entry failure probability and of the union over N^2 entries; noise std."""
    eta, n, q = p["ETA"], (p["K1"] + p["K2"]) * p["N"], p["Q"]
    add, mul = (lambda a, b: a + b), (lambda a, b: a * b)
    t1 = Law(combine(cbd(eta), combine(cbd(eta), e2, add), mul)).power(n, L)    # r_i (e1_i + e2_i)
    t2 = Law(combine(cbd(eta), combine(cbd(eta), e4, add), mul)).power(n, L)    # s_i (e3_i + e4_i)
    S = t1.conv(t2, L).conv(Law(cbd(eta)), L).conv(Law(rounding(q, p["QBITS"] - p["DV"])), L)
    # decoder: (2(V'-W) mod+- q) mod 2 with V'-W = (q+1)/2 M + E fails for M=0 iff |E| >= 2048,
    # for M=1 iff E >= 2048 or E <= -2049 (q = 8191); M uniform
    t = (p["Q"] + 1) // 4
    per = S.ge(t) + 0.5 * (S.le(-t) + S.le(-t - 1))
    return log2(per), log2(per) + 2 * log2(p["N"]), S.std()


def main():
    poly = (CAND / TREES[0] / "Loong128" / "poly.c").read_text()
    for line in ("out[i] = vec[i]>>(d);", "int tmp  = (vec[i]<<(d)) + (1<<(d-1));", "out[i] = tmp >= (Q-1)?(Q-1):tmp;"):
        if line not in poly:
            print(f"NOT CONFIRMED {ID}: compression code changed ({line!r} missing)"); return 1
    names = list(TABLE2) if os.environ.get("NGCC_LONG") == "1" else ["Loong128", "Loong256"]
    ok = True
    for name in names:
        p = params(TREES[0], name)
        if any(params(t, name) != p for t in TREES[1:]):
            print(f"NOT CONFIRMED {ID}: params.h differs between trees for {name}"); return 1
        q, eta = p["Q"], p["ETA"]
        epk, ect = rounding(q, p["QBITS"] - p["DB"]), rounding(q, p["QBITS"] - p["DU"])
        m2 = sum(k * k * v for k, v in epk.items())
        formula = spec_formula(p)
        _, model, sd_model = entry_rate(p, cbd(eta), cbd(eta))
        per, rate, sd = entry_rate(p, epk, ect)
        print(f"{name}: eta={eta} (db,du,dv)=({p['DB']},{p['DU']},{p['DV']}) n={(p['K1'] + p['K2']) * p['N']}; "
              f"compression error second moment {m2:.3f} against eta/2 = {eta / 2}")
        print(f"    Table 2: 2^{TABLE2[name]}; specification formula 2^{formula:.1f}; exact, e2/e4 ~ psi_eta (spec model): "
              f"2^{model:.1f}, noise std {sd_model:.1f}")
        print(f"    exact, compression errors of the code: one entry 2^{per:.2f}, union over N^2 = {p['N'] ** 2} entries 2^{rate:.2f}, "
              f"noise std {sd:.1f}; expected failures in 2^80 honest decapsulations 2^{80 + rate:.1f}")
        good = abs(formula - TABLE2[name]) < 2 and abs(model - TABLE2[name]) < 12
        if name in ("Loong128", "Loong256"):
            good &= rate > TABLE2[name] + 40 and per > TABLE2[name] + 30
            if good:
                print(f"ATTACK {ID} {name} CONFIRMED: failure rate 2^{rate:.1f} (single entry 2^{per:.1f}) against 2^{TABLE2[name]} in Table 2")
        ok &= good
    if not ok:
        print(f"NOT CONFIRMED {ID}: the rates differ from those this witness was written for"); return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
