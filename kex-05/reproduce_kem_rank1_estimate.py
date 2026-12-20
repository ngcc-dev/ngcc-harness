#!/usr/bin/env python3
"""kex-05: estimated cost of recovering a rank-one LoomKEX initiator KEM secret from the public key in msg1.

When every noise-PRF allocation after the first fails, s = (s_0, ..., s_0) and the public key is
Compress_dt(NTT^-1(A s)), which compresses (sum_j A_ij) s_0: k*n rounding samples in only n unknowns.
This script models that instance as LWE with n unknowns, m = k*n samples, modulus q, a secret from
CB(eta1) and the rounding error of Compress_dt as a Gaussian of standard deviation (q/2^dt)/sqrt(12),
with (n, k, q, eta1, dt) read from the reference loom/kemparams.h blocks (Table 4). It runs the
lattice-estimator (MATZOV model; Arora-GB, BKW and the BDD hybrids excluded) and requires every
rank-one instance to be estimated below its claimed level.
Run from the repository root with a Python that provides sage.all:
    LATTICE_ESTIMATOR_PATH=../lattice-estimator sage -python kex-05/reproduce_kem_rank1_estimate.py
It needs lattice-estimator commit 53da598 and takes about a minute.
"""
import math
import os
import re
import subprocess
import sys
from pathlib import Path

ID = "kex-05"
COMMIT = "53da5982597709ba0fdf94ea37a84d822310fd84"
PARAMS = Path("kex-05/Implementations and Test_Vectors/Implementations/Reference_Implementation/LoomKEX-128/loom/kemparams.h")


def out(msg, code):
    print(msg)
    sys.exit(code)


def main():
    text = PARAMS.read_text()
    sets = []
    for level, mode in ((128, 1), (256, 3), (512, 5)):
        m = re.search(r"WEAVER_MODE == %d\)(.*?)(#elif|#else|#endif)" % mode, text, re.S)
        if not m:
            out(f"NOT CONFIRMED {ID}: WEAVER_MODE {mode} block not found", 1)
        blk = m.group(1)
        v = {}
        for name in ("N", "K", "Q", "ETA1", "DT"):
            mm = re.search(r"#define\s+(?:WEAVER|LOOM_KEM)_%s\s+(\d+)" % name, blk)
            if not mm:
                out(f"NOT CONFIRMED {ID}: WEAVER_{name} missing for mode {mode}", 1)
            v[name] = int(mm.group(1))
        sets.append((f"LoomKEX-{level}", level, v))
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
    for name, level, v in sets:
        n, k, q = v["N"], v["K"], v["Q"]
        Xe = ND.DiscreteGaussian((q / 2 ** v["DT"]) / math.sqrt(12))
        P = LWE.Parameters(n=n, q=q, Xs=ND.CenteredBinomial(v["ETA1"]), Xe=Xe, m=k * n, tag=name)
        r = LWE.estimate(P, red_cost_model=RC.MATZOV, deny_list=("arora-gb", "bkw", "bdd_mitm_hybrid", "bdd_hybrid"),
                         jobs=1, quiet=True)
        best = min(r.items(), key=lambda kv: kv[1]["rop"])
        bits = math.log2(best[1]["rop"])
        print(f"{name}: rank-one instance n={n}, m={k * n}, q={q}, eta1={v['ETA1']}, dt={v['DT']}: "
              + ", ".join(f"{a} 2^{math.log2(b['rop']):.1f}" for a, b in r.items()) + f"; best {best[0]} 2^{bits:.1f}")
        if bits >= level:
            ok = False
        else:
            print(f"ATTACK {ID} {name} CONFIRMED: the rank-one key-recovery instance is estimated at 2^{bits:.1f}, below {level} bits")
    if not ok:
        out(f"NOT CONFIRMED {ID}: a rank-one instance is estimated at or above its level", 1)


if __name__ == "__main__":
    main()
