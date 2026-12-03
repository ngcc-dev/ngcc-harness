#!/usr/bin/env python3
"""kem-11-6: the MATZOV dual-hybrid estimate puts COMPASS-KEM-384 key recovery below 384 bits.

The COMPASS-KEM-384 public key is t = Comp_2(A s) with k = 3, n = 512, q = 7681 and a CBD(3)
secret (spec Table 1, Algorithm 1; params.h).  Written as LWE, the rounding error is uniform on
four values.  The script runs the lattice-estimator's dual-hybrid attack (MATZOV FFT dual,
default gate-count cost model) and its primal uSVP attack on that instance, and the dual-hybrid
attack on COMPASS-KEM-512 as a control.

Run from the repository root with a Python that provides sage.all:
    LATTICE_ESTIMATOR_PATH=../lattice-estimator sage -python kem-11/reproduce_dual_hybrid_384.py
It needs lattice-estimator commit 53da598 and takes a few minutes.
"""
import os
import subprocess
import sys
from pathlib import Path

COMMIT = "53da5982597709ba0fdf94ea37a84d822310fd84"
TREE = Path("kem-11/Implementations and Test_Vectors/Implementations")
PARAMS = ("#define COMPASS_KEM_K 3", "#define COMPASS_KEM_N 512", "#define COMPASS_KEM_Q 7681",
          "#define COMPASS_KEM_ETA1 3", "#define COMPASS_KEM_D  2")


def skip(msg):
    print(f"SKIP kem-11-6: {msg}")
    sys.exit(77)


def fail(msg):
    print(f"NOT CONFIRMED kem-11-6: {msg}")
    sys.exit(1)


def main():
    for tree in ("Reference_Implementation", "Optimized_Implementation"):
        text = (TREE / tree / "COMPASS-KEM-384" / "params.h").read_text()
        block = text.split("SECURITY_LEVEL == 384", 1)[-1].split("#elif", 1)[0]
        missing = [p for p in PARAMS if p not in block]
        if missing:
            fail(f"{tree} COMPASS-KEM-384 params.h no longer has {missing}")
    path = Path(os.environ.get("LATTICE_ESTIMATOR_PATH", "../lattice-estimator")).resolve()
    try:
        rev = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True,
                                      stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        skip(f"no lattice-estimator checkout at {path}")
    if rev != COMMIT:
        skip(f"lattice-estimator is at {rev}, need {COMMIT}")
    sys.path.insert(0, str(path))
    try:
        from sage.all import log
        from estimator import LWE, ND
    except ImportError as exc:
        skip(f"run with a Python that provides sage.all ({exc})")

    def inst(k, n, q, eta):
        return LWE.Parameters(n=k * n, q=q, Xs=ND.CenteredBinomial(eta), Xe=ND.Uniform(-2, 1), m=k * n)

    p384, p512 = inst(3, 512, 7681, 3), inst(4, 512, 7681, 4)
    dh384 = LWE.dual_hybrid(p384)
    us384 = LWE.primal_usvp(p384)
    dh512 = LWE.dual_hybrid(p512)
    bits = lambda r: float(log(r["rop"], 2))
    print(f"COMPASS-KEM-384 dual-hybrid (MATZOV): 2^{bits(dh384):.1f}, beta {dh384['beta']}")
    print(f"COMPASS-KEM-384 primal uSVP (MATZOV): 2^{bits(us384):.1f}, beta {us384['beta']}")
    print(f"control COMPASS-KEM-512 dual-hybrid (MATZOV): 2^{bits(dh512):.1f}, beta {dh512['beta']}")
    if not bits(us384) >= 384 or not bits(dh512) >= 512:
        fail("controls do not stay above their targets")
    if not bits(dh384) < 384:
        fail(f"dual-hybrid estimate 2^{bits(dh384):.1f} is not below 384")
    print(f"ATTACK kem-11-6 COMPASS-KEM-384 CONFIRMED: MATZOV dual-hybrid 2^{bits(dh384):.1f} < 2^384 "
          f"(primal uSVP 2^{bits(us384):.1f}; COMPASS-KEM-512 control 2^{bits(dh512):.1f})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
