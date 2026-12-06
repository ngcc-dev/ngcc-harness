#!/usr/bin/env python3
"""kem-24-5: estimated cost of recovering a rank-one Scabbard secret from the public key.

When every gen_s sample after the first fails to allocate, s = (s_0, ..., s_0) and the public key is
b_j = round((sum_i A_ij) * s_0 + h): l*n rounding samples in only n unknowns. This script models that
instance as LWE with n unknowns, m = l*n samples, modulus q = 2^EQ, a secret from CB(2) (cbd.c draws
each coefficient as a difference of two 2-bit sums) and a rounding error uniform modulo q/p, p = 2^EP,
with n, l, EQ and EP read from the reference params.h files. It runs the lattice-estimator (MATZOV
model, Arora-GB and BKW excluded) and requires every rank-one instance to stay below 2^80.
Run from the repository root with a Python that provides sage.all:
    LATTICE_ESTIMATOR_PATH=../lattice-estimator sage -python kem-24/reproduce_rank1_estimate.py
It needs lattice-estimator commit 53da598 and takes under a minute.
"""
import math
import os
import re
import subprocess
import sys
from pathlib import Path

ID = "kem-24-5"
COMMIT = "53da5982597709ba0fdf94ea37a84d822310fd84"
REF = Path("kem-24/Implementations/Reference_Implementation")


def out(msg, code):
    print(msg)
    sys.exit(code)


def param(text, name):
    m = re.search(r"#define\s+" + name + r"\s+(\d+)", text)
    if not m:
        out(f"NOT CONFIRMED {ID}: {name} not found", 1)
    return int(m.group(1))


def main():
    sets = []
    for lvl in (128, 256, 512):
        t = (REF / f"scabbard{lvl}" / "params.h").read_text()
        sets.append((f"Scabbard-{lvl}", param(t, "SCABBARD_N"), param(t, "SCABBARD_L"),
                     param(t, "SCABBARD_EQ"), param(t, "SCABBARD_EP"), param(t, "SCABBARD_ETA")))
    if "a = (d >> (4*j+0)) & 0x3;" not in (REF / "scabbard128" / "cbd.c").read_text():
        out(f"NOT CONFIRMED {ID}: cbd.c changed", 1)
    path = Path(os.environ.get("LATTICE_ESTIMATOR_PATH", "../lattice-estimator")).resolve()
    try:
        rev = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True,
                                      stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        out(f"SKIP {ID}: no lattice-estimator checkout at {path}", 77)
    if rev != COMMIT:
        out(f"SKIP {ID}: lattice-estimator is at {rev}, need {COMMIT}", 77)
    sys.path.insert(0, str(path))
    try:
        from estimator import LWE, ND, RC
    except ImportError as exc:
        out(f"SKIP {ID}: run with a Python that provides sage.all ({exc})", 77)
    ok = True
    for name, n, l, eq, ep, eta in sets:
        if eta != 4:
            out(f"NOT CONFIRMED {ID}: {name} SCABBARD_ETA is {eta}, the model assumes 4 bits (CB(2))", 1)
        q = 2 ** eq
        P = LWE.Parameters(n=n, q=q, Xs=ND.CenteredBinomial(2), Xe=ND.UniformMod(q // 2 ** ep), m=l * n, tag=name)
        r = LWE.estimate(P, red_cost_model=RC.MATZOV, deny_list=("arora-gb", "bkw"), jobs=1, quiet=True)
        best = min(r.items(), key=lambda kv: kv[1]["rop"])
        bits = math.log2(best[1]["rop"])
        print(f"{name}: rank-one instance n={n}, m={l * n}, q=2^{eq}, rounding to 2^{ep}: "
              + ", ".join(f"{k} 2^{math.log2(v['rop']):.1f}" for k, v in r.items()) + f"; best {best[0]} 2^{bits:.1f}")
        if bits >= 80:
            ok = False
        else:
            print(f"ATTACK {ID} {name} CONFIRMED: the rank-one key-recovery instance is estimated at 2^{bits:.1f}")
    if not ok:
        out(f"NOT CONFIRMED {ID}: a rank-one instance is estimated at 2^80 or more", 1)


if __name__ == "__main__":
    main()
