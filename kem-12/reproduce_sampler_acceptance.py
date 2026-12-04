#!/usr/bin/env python3
"""kem-12-4: Algorithm 7 (Sampler_fg) as printed accepted no draw in our tests.

Step 3a draws |phi_i(f~)|^2 and |phi_i(g~)|^2 independently and uniformly in [r^2, R^2], with
r = (alpha/3 + 2/(3 alpha)) sqrt(q) and R = (2 alpha/3 + 1/(3 alpha)) sqrt(q); step 5 rounds the
coefficients of f~ and g~; step 6 repeats steps 3-6 unless every |phi_i(f)|^2 + |phi_i(g)|^2 lies in
[L^2, U^2] = [q/alpha^2, alpha^2 q] (spec physical pp. 43-44, Table 1 on p. 27).

This script
 1. reads the alpha of the code (keygen_solve_alpha) from the reference trees and prints it beside
    Table 1's, with the coefficient standard deviation that the annulus gives, sqrt((r^2+R^2)/(4n) + 1/12);
 2. compares 2 r^2, the smallest pre-rounding sum, with U^2 for each set;
 3. runs steps 3-6 as printed 200 times per set (numpy, fixed seed): rounded f and g, then the test
    over the n/2 embeddings. No draw may pass, and it prints the mean and best number of embeddings
    within [L^2, U^2].
Run from the repository root as `python3 kem-12/reproduce_sampler_acceptance.py`. About 10 seconds.
"""
import re
import sys
from pathlib import Path

ID = "kem-12-4"
try:
    import numpy as np
except ImportError:
    print(f"SKIP {ID}: numpy is required"); sys.exit(77)

ROOT = Path(__file__).resolve().parent
REF = ROOT / "Implementations and Test_Vectors" / "KEM-CTL-x86-Reference_Implementation" / "crypto_kem" / "Implementations"
# Table 1 (physical p. 27): n, q, sigma_f, alpha
TABLE1 = {"CTL-257-512": (512, 257, 0.48, 1.17), "CTL-769-1024": (1024, 769, 0.47, 1.23),
          "CTL-3329-2048": (2048, 3329, 0.64, 1.40)}
TRIALS = 200


def code_alpha(name, n):
    text = (REF / name / "keygen.c").read_text()
    m = re.search(r"alpha_out = \(logn <= (\d+)\) \? ([0-9.]+) : ([0-9.]+);", text)
    if not m:
        print(f"NOT CONFIRMED {ID}: keygen_solve_alpha changed in {name}"); sys.exit(1)
    return float(m.group(2)) if n.bit_length() - 1 <= int(m.group(1)) else float(m.group(3))


def radii(q, a):
    return (a / 3 + 2 / (3 * a)) ** 2 * q, (2 * a / 3 + 1 / (3 * a)) ** 2 * q


def to_poly(z, n):
    """Coefficients of the real polynomial mod x^n + 1 whose embeddings at exp(i pi (2k+1)/n), k < n/2, are z."""
    full = np.concatenate([z, np.conj(z[::-1])])
    return np.real(np.fft.fft(full) / n * np.exp(-1j * np.pi * np.arange(n) / n))


def embed(f, n):
    return (np.fft.ifft(f * np.exp(1j * np.pi * np.arange(n) / n)) * n)[: n // 2]


def main():
    rng = np.random.default_rng(20261204)
    ok = True
    for name, (n, q, sigma_f, a_tab) in TABLE1.items():
        a_code = code_alpha(name, n)
        sd = {a: (sum(radii(q, a)) / (4 * n) + 1 / 12) ** 0.5 for a in (a_tab, a_code)}
        print(f"{name}: Table 1 alpha {a_tab}, sigma_f {sigma_f}; code alpha {a_code}; the annulus gives "
              f"standard deviation {sd[a_tab]:.3f} (Table 1 alpha), {sd[a_code]:.3f} (code alpha)")
        r2, R2 = radii(q, a_tab)
        L2, U2 = q / a_tab ** 2, a_tab ** 2 * q
        print(f"    step 3a: each squared magnitude in [{r2 / q:.3f} q, {R2 / q:.3f} q]; sum at least {2 * r2 / q:.3f} q; "
              f"step 6 bound U^2 = {U2 / q:.3f} q")
        z = rng.standard_normal(n // 2) + 1j * rng.standard_normal(n // 2)
        if np.max(np.abs(embed(to_poly(z, n), n) - z)) > 1e-9:
            print(f"NOT CONFIRMED {ID}: embedding round trip failed"); return 1
        passed, counts = 0, []
        for _ in range(TRIALS):
            x2, y2 = rng.uniform(r2, R2, n // 2), rng.uniform(r2, R2, n // 2)
            zf = np.sqrt(x2) * np.exp(2j * np.pi * rng.random(n // 2))
            zg = np.sqrt(y2) * np.exp(2j * np.pi * rng.random(n // 2))
            f, g = np.rint(to_poly(zf, n)), np.rint(to_poly(zg, n))
            s = np.abs(embed(f, n)) ** 2 + np.abs(embed(g, n)) ** 2
            inside = int(np.count_nonzero((s >= L2) & (s <= U2)))
            counts.append(inside)
            passed += inside == n // 2
        print(f"    steps 3-6 as printed: {passed} of {TRIALS} draws pass; embeddings within [L^2, U^2]: "
              f"mean {np.mean(counts):.1f}, best {max(counts)} of {n // 2}")
        expected_same = name == "CTL-769-1024"          # the code matches Table 1's alpha only here
        if passed or (a_code == a_tab) != expected_same:
            ok = False
        if passed == 0:
            note = "" if a_code == a_tab else f"; the code uses alpha {a_code} against {a_tab} in Table 1"
            print(f"ATTACK {ID} {name} CONFIRMED: Algorithm 7 as printed returned no key in {TRIALS} draws{note}")
    if not ok:
        print(f"NOT CONFIRMED {ID}: a draw passed step 6, or the code's alpha changed")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
