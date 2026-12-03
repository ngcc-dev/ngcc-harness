#!/usr/bin/env python3
"""sign-07-10: the dual-hybrid attack puts the CS-512 MLWE instance of Table 4 below 512 bits.

Table 4 (physical p. 33) rates MLWE_{n,q,k,l,eta} for CS-512 as plain LWE with secret dimension
l*n = 2560, k*n = 3072 samples, q = 64513 and ternary secret and error (Table 3, p. 24;
Definition 4.1, p. 25): primal 518.88 and dual 515.67 core-SVP bits.  This script runs the
lattice-estimator's dual-hybrid attack on that instance in ADPS16 core-SVP and in the default
MATZOV gate-count model.  As a control it runs the same attack on the public key as published,
b1 = HighBits(b, 32), whose error s2 - b0 has variance 2/3 + (32^2 - 1)/12; that figure must
stay above 512; it needs block sizes above the estimator's cap of 1754, which
is raised in this process for the control only.

Run from the repository root with a Python that provides sage.all:
    LATTICE_ESTIMATOR_PATH=../lattice-estimator sage -python sign-07/reproduce_mlwe_dual_hybrid.py
It needs lattice-estimator commit 53da598 and takes several minutes.
"""
import os
import subprocess
import sys
from math import sqrt
from pathlib import Path

COMMIT = "53da5982597709ba0fdf94ea37a84d822310fd84"
PARAMS = Path("sign-07/Implementations/Reference_Implementation/CS-512/params.h")
LINES = ("#define q 64513", "#define n 512", "#define k 6", "#define l 5", "#define eta 1",
         "#define beta 5")  # code beta is log2 of the specification's beta = 32


def out(msg, code):
    print(msg)
    sys.exit(code)


def main():
    text = PARAMS.read_text()
    block = text.split("#elif lambda == 512", 1)[-1].split("#endif", 1)[0]
    if not all(s in block for s in LINES):
        out(f"NOT CONFIRMED sign-07-10: CS-512 parameters in {PARAMS} changed", 1)
    path = Path(os.environ.get("LATTICE_ESTIMATOR_PATH", "../lattice-estimator")).resolve()
    try:
        rev = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True,
                                      stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        out(f"SKIP sign-07-10: no lattice-estimator checkout at {path}", 77)
    if rev != COMMIT:
        out(f"SKIP sign-07-10: lattice-estimator is at {rev}, need {COMMIT}", 77)
    sys.path.insert(0, str(path))
    try:
        from sage.all import log
        from estimator import LWE, ND, RC
    except ImportError as exc:
        out(f"SKIP sign-07-10: run with a Python that provides sage.all ({exc})", 77)

    bits = lambda r: float(log(r["rop"], 2))
    n, m, q = 5 * 512, 6 * 512, 64513
    table4 = LWE.Parameters(n=n, q=q, Xs=ND.Uniform(-1, 1), Xe=ND.Uniform(-1, 1), m=m)
    pk = LWE.Parameters(n=n, q=q, Xs=ND.Uniform(-1, 1),
                        Xe=ND.DiscreteGaussian(sqrt(2 / 3 + (32 ** 2 - 1) / 12)), m=m)
    core = LWE.dual_hybrid(table4, red_cost_model=RC.ADPS16)
    gate = LWE.dual_hybrid(table4)
    import estimator.lwe_dual as LD
    LD.max_beta_global = 4096       # control needs block sizes above the cap of 1754; this process only
    ctrl = LWE.dual_hybrid(pk, red_cost_model=RC.ADPS16)
    print(f"CS-512 Table 4 MLWE: dual-hybrid 2^{bits(core):.1f} core-SVP (beta {core['beta']}), "
          f"2^{bits(gate):.1f} MATZOV (beta {gate['beta']})")
    print(f"control, public key b1 = HighBits(b, 32): dual-hybrid 2^{bits(ctrl):.1f} core-SVP")
    if not 512 <= bits(ctrl) < float("inf"):
        out("NOT CONFIRMED sign-07-10: control not a finite figure above 512", 1)
    if not (bits(core) < 512 and bits(gate) < 512):
        out("NOT CONFIRMED sign-07-10: Table 4 instance not below 512", 1)
    print(f"ATTACK sign-07-10 CS-512 CONFIRMED: Table 4's MLWE instance costs 2^{bits(core):.1f} core-SVP and "
          f"2^{bits(gate):.1f} MATZOV by dual hybrid, below 512; the published key alone costs 2^{bits(ctrl):.1f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
