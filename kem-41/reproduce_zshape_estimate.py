#!/usr/bin/env python3
"""kem-41-6: with a Z-shaped basis profile the primal attack on ZEN-512 is estimated below 512 bits.

ZEN-512 key recovery is an NTRU instance with n = 2048, q = 769 and f, g drawn coefficient-wise
with P(+1) = P(-1) = 3/32 (spec Table 3, physical p. 25; ZEN_512 params.h and tenary3_32 in
sample.c), modelled here with 192 entries +1 and 192 entries -1.  The script runs the
lattice-estimator's primal BDD attack in the default MATZOV gate-count model under three basis
shapes: GSA (the estimator's default and the shape behind Table 1, physical p. 24), ZGSA (the shape
the estimator's own NTRU core-SVP mode uses) and the CN11 BKZ simulator.  GSA is the control and
must stay above 512.

The block size exceeds the estimator's cap of 1754 for the GSA baseline, so the cap is raised
in this process only.  Run from the repository root with a Python that provides sage.all:
    LATTICE_ESTIMATOR_PATH=../lattice-estimator sage -python kem-41/reproduce_zshape_estimate.py
It needs lattice-estimator commit 53da598.
"""
import os
import subprocess
import sys
from pathlib import Path

COMMIT = "53da5982597709ba0fdf94ea37a84d822310fd84"
REF = Path("kem-41/Implementations/Reference_Implementation/ZEN_512")
CHECKS = ((REF / "params.h", "#define ZEN_N 2048"), (REF / "params.h", "#define ZEN_Q 769"),
          (REF / "sample.c", "r[i] = ((t[i] & t[i + ZEN_N]) - (t[i + 2 * ZEN_N] & t[i + 3 * ZEN_N])) * t[i + 4 * ZEN_N];"),
          (REF / "poly.c", "tenary3_32(a, buf);"))


def out(msg, code):
    print(msg)
    sys.exit(code)


def main():
    for f, s in CHECKS:
        if s not in f.read_text():
            out(f"NOT CONFIRMED kem-41-6: {f} no longer contains {s!r}", 1)
    path = Path(os.environ.get("LATTICE_ESTIMATOR_PATH", "../lattice-estimator")).resolve()
    try:
        rev = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True,
                                      stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        out(f"SKIP kem-41-6: no lattice-estimator checkout at {path}", 77)
    if rev != COMMIT:
        out(f"SKIP kem-41-6: lattice-estimator is at {rev}, need {COMMIT}", 77)
    sys.path.insert(0, str(path))
    try:
        from sage.all import log
        from estimator import NTRU, ND
        from estimator.ntru_primal import primal_bdd
        import estimator.lwe_primal as LP
    except ImportError as exc:
        out(f"SKIP kem-41-6: run with a Python that provides sage.all ({exc})", 77)
    LP.max_beta_global = 4096                      # this process only; the checkout is not changed

    n = 2048
    P = NTRU.Parameters(n=n, q=769, Xs=ND.SparseTernary(192, 192, n), Xe=ND.SparseTernary(192, 192, n), m=n)
    bits = lambda r: float(log(r["rop"], 2))
    res = {}
    for shape in ("gsa", "zgsa", "cn11"):
        r = primal_bdd(P, red_shape_model=shape)
        res[shape] = bits(r)
        print(f"ZEN-512 primal BDD, MATZOV, {shape:4s}: 2^{res[shape]:.1f} (beta {r['beta']}, eta {r['eta']})", flush=True)
    if res["gsa"] < 512:
        out("NOT CONFIRMED kem-41-6: GSA control is below 512", 1)
    if not (res["zgsa"] < 512 and res["cn11"] < 512):
        out("NOT CONFIRMED kem-41-6: a Z-aware estimate is not below 512", 1)
    print(f"ATTACK kem-41-6 ZEN-512 CONFIRMED: MATZOV primal BDD 2^{res['zgsa']:.1f} (ZGSA) and "
          f"2^{res['cn11']:.1f} (CN11), against 2^{res['gsa']:.1f} under GSA")
    return 0


if __name__ == "__main__":
    sys.exit(main())
