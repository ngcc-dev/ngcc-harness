#!/usr/bin/env python3
"""kex-03: the CreTAKE-512 ZEN instances embed ZEN-512 unchanged, and a Z-shaped basis profile puts its
primal key recovery below 512 bits.

CreTAKE's four 512-bit ZEN instances include Common/primitives/kem/ZEN_512 (primitive_interfaces.h) and
generate their static and ephemeral ZEN keys with it. The script checks that both embedded copies equal
the kem-41 ZEN_512 trees file by file (carriage returns ignored; build files are not compared), that n =
2048, q = 769 and the 3/32 ternary sampler are those of the copy, and that exactly these four instances
include it. It then runs the lattice-estimator's primal BDD attack on the NTRU instance h = g/f mod
(x^2048 + 1, 769), f and g with 192 entries +1 and 192 entries -1, in the default MATZOV gate-count model
under three basis shapes: GSA (the control, must stay above 512), ZGSA and the CN11 BKZ simulator.

The GSA optimum exceeds the estimator's block-size cap of 1754, so the cap is raised in this process
only. Run from the repository root with a Python that provides sage.all:
    LATTICE_ESTIMATOR_PATH=../lattice-estimator mamba run -n sage python kex-03/reproduce_zen512_zshape.py
It needs lattice-estimator commit 53da598 and takes about 20 seconds.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

ID = "kex-03-20"
COMMIT = "53da5982597709ba0fdf94ea37a84d822310fd84"
PAIRS = ((Path("kem-41/Implementations/Reference_Implementation/ZEN_512"),
          Path("kex-03/Implementations/Reference_Implementation/Common/primitives/kem/ZEN_512")),
         (Path("kem-41/Implementations/Optimized_Implementation/x86AVX2/ZEN_512"),
          Path("kex-03/Implementations/Optimized_Implementation/Common/primitives/kem/ZEN_512")))
SKIP_FILES = {"Makefile", "README.txt", ".DS_Store"}
EXPECTED = {"CreTAKE-K2K-ZEN512", "CreTAKE-K2S-ZEN512-BiT512", "CreTAKE-S2K-BiT512-ZEN512",
            "CreTAKE-S2S-BiT512-eZEN512"}
SAMPLER = "r[i] = ((t[i] & t[i + ZEN_N]) - (t[i + 2 * ZEN_N] & t[i + 3 * ZEN_N])) * t[i + 4 * ZEN_N];"


def out(msg, code):
    print(msg)
    sys.exit(code)


def files(d):
    return {p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file() and p.name not in SKIP_FILES}


def main():
    for k41, cre in PAIRS:
        if not k41.is_dir() or not cre.is_dir():
            out(f"NOT CONFIRMED {ID}: {k41} or {cre} missing", 1)
        a, b = files(k41), files(cre)
        if a != b:
            out(f"NOT CONFIRMED {ID}: file lists differ: {sorted(a ^ b)}", 1)
        diff = [f for f in sorted(a) if (k41 / f).read_bytes().replace(b"\r", b"") != (cre / f).read_bytes().replace(b"\r", b"")]
        if diff:
            out(f"NOT CONFIRMED {ID}: {cre} differs from {k41} in {diff}", 1)
        p = (cre / "params.h").read_text(errors="replace")
        if not (re.search(r"^#define ZEN_N 2048\b", p, re.M) and re.search(r"^#define ZEN_Q 769\b", p, re.M)):
            out(f"NOT CONFIRMED {ID}: {cre}/params.h is not n = 2048, q = 769", 1)
        print(f"source: {cre} equals {k41} in all {len(a)} source files; n = 2048, q = 769")
    ref = PAIRS[0][1]
    if SAMPLER not in (ref / "sample.c").read_text(errors="replace") or \
            "tenary3_32(a, buf);" not in (ref / "poly.c").read_text(errors="replace"):
        out(f"NOT CONFIRMED {ID}: the ternary sampler of {ref} changed", 1)
    for tree in ("Reference_Implementation", "Optimized_Implementation"):
        users = set()
        for lv in ("128", "256", "512"):
            for inst in sorted(Path(f"kex-03/Implementations/{tree}/CreTAKE{lv}").iterdir()):
                pi = inst / "primitive_interfaces.h"
                if pi.is_file() and "primitives/kem/ZEN_512/" in pi.read_text(errors="replace"):
                    users.add(inst.name)
        if users != EXPECTED:
            out(f"NOT CONFIRMED {ID}: {tree} instances including ZEN_512: {sorted(users)}", 1)
    print("source: exactly the four CreTAKE-512 ZEN instances include ZEN_512 in both trees: " + ", ".join(sorted(EXPECTED)))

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
        from sage.all import log
        from estimator import NTRU, ND
        from estimator.ntru_primal import primal_bdd
        import estimator.lwe_primal as LP
    except ImportError as exc:
        out(f"SKIP {ID}: run with a Python that provides sage.all ({exc})", 77)
    LP.max_beta_global = 4096                      # this process only; the checkout is not changed

    n = 2048
    P = NTRU.Parameters(n=n, q=769, Xs=ND.SparseTernary(192, 192, n), Xe=ND.SparseTernary(192, 192, n), m=n)
    res = {}
    for shape in ("gsa", "zgsa", "cn11"):
        r = primal_bdd(P, red_shape_model=shape)
        res[shape] = float(log(r["rop"], 2))
        print(f"CreTAKE ZEN-512 key, primal BDD, MATZOV, {shape:4s}: 2^{res[shape]:.1f} (beta {r['beta']}, eta {r['eta']})",
              flush=True)
    if res["gsa"] < 512:
        out(f"NOT CONFIRMED {ID}: GSA control is below 512", 1)
    if not (res["zgsa"] < 512 and res["cn11"] < 512):
        out(f"NOT CONFIRMED {ID}: a Z-aware estimate is not below 512", 1)
    print(f"ATTACK {ID} CreTAKE-512 ZEN instances CONFIRMED (estimate): recovering any of their ZEN-512 keys costs "
          f"2^{res['zgsa']:.1f} (ZGSA) and 2^{res['cn11']:.1f} (CN11) in the MATZOV primal BDD model, against "
          f"2^{res['gsa']:.1f} under GSA; an S2S-BiT512-eZEN512 session key follows from its one ephemeral key")
    return 0


if __name__ == "__main__":
    sys.exit(main())
