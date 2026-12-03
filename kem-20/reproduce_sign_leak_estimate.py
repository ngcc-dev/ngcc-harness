#!/usr/bin/env python3
"""kem-20-2: lattice cost of MAMBA-Frost key recovery once the branch has revealed every sign of S.

The decapsulation loop branches on the sign bit of each coefficient of S (Frost/src/kem.c).
This script assumes the complete, error-free sign pattern and re-estimates the public-key LWE
instance (spec Table 3: n = m, q, CBD(eta_s), quantiser error uniform on q / 2^t_pk values):

  - eta_s = 1 (Frost-256, Frost-512): the -1 coordinates are known; the other 3n/4 are binary
    with weight n/4 (P(1) = 1/3);
  - eta_s = 2 (Frost-128): each coefficient lies in {-2, -1} or {0, 1, 2}; after subtracting the
    known conditional mean the secret is modelled by the geometric mean of the conditional
    standard deviations, 0.5618.

The public-key instance without the leak is a control: its MATZOV figure must reproduce
Table 3 (131.85 at Frost-128) within half a bit.  By default only Frost-128 runs (about two
minutes); NGCC_LONG=1 adds Frost-256 and Frost-512.

Run from the repository root with a Python that provides sage.all:
    LATTICE_ESTIMATOR_PATH=../lattice-estimator sage -python kem-20/reproduce_sign_leak_estimate.py
"""
import os
import subprocess
import sys
from pathlib import Path

COMMIT = "53da5982597709ba0fdf94ea37a84d822310fd84"
KEM_C = Path("kem-20/Implementations/Reference_Implementation/MAMBA-Frost-128/Frost/src/kem.c")
BRANCH = "if ((S[i] & (1u << (PARAMS_SECRET_COEFF_BITS - 1u))) != 0u) {"
# name: (n = m, q, eta_s, t_pk, Table 3 MATZOV, target)
SETS = {"Frost-128": (512, 2 ** 15, 2, 10, 131.85, 128),
        "Frost-256": (1288, 2 ** 16, 1, 13, 257.08, 256),
        "Frost-512": (2600, 2 ** 16, 1, 14, 512.97, 512)}


def out(msg, code):
    print(msg)
    sys.exit(code)


def main():
    if BRANCH not in KEM_C.read_text():
        out(f"NOT CONFIRMED kem-20-2: sign branch not found in {KEM_C}", 1)
    path = Path(os.environ.get("LATTICE_ESTIMATOR_PATH", "../lattice-estimator")).resolve()
    try:
        rev = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True,
                                      stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        out(f"SKIP kem-20-2: no lattice-estimator checkout at {path}", 77)
    if rev != COMMIT:
        out(f"SKIP kem-20-2: lattice-estimator is at {rev}, need {COMMIT}", 77)
    sys.path.insert(0, str(path))
    try:
        from sage.all import log
        from estimator import LWE, ND, RC
    except ImportError as exc:
        out(f"SKIP kem-20-2: run with a Python that provides sage.all ({exc})", 77)

    bits = lambda r: float(log(r["rop"], 2))
    names = list(SETS) if os.environ.get("NGCC_LONG") == "1" else ["Frost-128"]
    ok = True
    for name in names:
        n, q, eta, t, table3, target = SETS[name]
        w = q >> t
        xe = ND.Uniform(-(w // 2) + 1, w // 2)
        pk = LWE.Parameters(n=n, q=q, Xs=ND.CenteredBinomial(eta), Xe=xe, m=n)
        if eta == 1:
            leak = LWE.Parameters(n=n - n // 4, q=q, Xs=ND.SparseBinary(n // 4, n - n // 4), Xe=xe, m=n)
        else:
            leak = LWE.Parameters(n=n, q=q, Xs=ND.DiscreteGaussian(0.5618), Xe=xe, m=n)
        base = bits(LWE.dual_hybrid(pk))
        known = bits(LWE.dual_hybrid(leak))
        core = bits(LWE.dual_hybrid(leak, red_cost_model=RC.ADPS16))
        print(f"{name}: MATZOV dual-hybrid, public key 2^{base:.1f} (Table 3: {table3}); "
              f"signs known 2^{known:.1f} (core-SVP 2^{core:.1f})")
        if abs(base - table3) > 0.5:
            print(f"NOT CONFIRMED kem-20-2 {name}: control 2^{base:.1f} does not reproduce Table 3")
            ok = False
        elif known < target:
            print(f"ATTACK kem-20-2 {name} CONFIRMED: with the leaked signs the MATZOV estimate falls "
                  f"from 2^{base:.1f} to 2^{known:.1f}, below 2^{target}")
        else:
            print(f"NOT CONFIRMED kem-20-2 {name}: 2^{known:.1f} is not below 2^{target}")
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
