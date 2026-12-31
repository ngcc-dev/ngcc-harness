#!/usr/bin/env python3
"""sign-19-14 (High / Proof gap / Design): audit Phoenix Section 7's
printed ITSR arithmetic and query accounting.

At q_s = 2^64, the printed 2^h leaf-union upper bound is below every
parameter set's classical target when evaluated before the outer (q_h + 1)
multiplier.  The script also reports the loose upper bound and exact
inclusion-exclusion (IE) evaluation of its independent-set model after
removing 2^h as a diagnostic.  These are P_ITSR bits BEFORE multiplication
by (q_h + 1), not a corrected scheme-wide security proof.  No adaptive-leaf
or forgery claim is made.

Pure Python 3 standard library only; writes no files.
"""
from __future__ import annotations

import math
import os
import re
import sys
from decimal import Decimal, getcontext
from pathlib import Path

getcontext().prec = 220

ID = "sign-19-14"
HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("NGCC_ROOT", str(HERE.parent))).resolve()
CAND = ROOT / "sign-19"
IMPL = CAND / "Implementations and Test_Vectors" / "Implementations"
SPEC_MD = CAND / "sign-19-spec.md"
VARIANTS = ("128s", "128f", "192s", "192f", "256s", "256f", "384s", "384f", "512s", "512f")
TARGETS = {
    "128s": 128, "128f": 128,
    "192s": 192, "192f": 192,
    "256s": 256, "256f": 256,
    "384s": 384, "384f": 384,
    "512s": 512, "512f": 512,
}


def fail(msg: str) -> None:
    print(f"NOT CONFIRMED {ID}: {msg}", file=sys.stderr)
    raise SystemExit(1)


def audit_sources() -> dict[str, tuple[int, int, int, int, int, int]]:
    if not IMPL.is_dir():
        fail(f"missing {IMPL}")
    params: dict[str, tuple[int, int, int, int, int, int]] = {}
    total_trees = 0
    for var in VARIANTS:
        cores = set()
        for hf in ("SM3", "SHAKE"):
            for tdir in (
                IMPL / "Reference_Implementation" / f"Phoenix-{hf}-{var}",
                IMPL / "Optimized_Implementation" / "avx2" / f"Phoenix-{hf}-{var}-avx2",
            ):
                hdr = tdir / "params" / f"params-phoenix-{hf.lower()}-{var}.h"
                src = (tdir / "sign.c") if (tdir / "sign.c").is_file() else (tdir / "SIG_AlgorithmInstance.c")
                if not hdr.is_file() or not src.is_file():
                    fail(f"missing {hdr} or {src}")
                if "SPX_TFORS_SIG_MAX" not in src.read_text(encoding="utf-8", errors="replace"):
                    fail(f"{src} missing SPX_TFORS_SIG_MAX check")
                txt = hdr.read_text(encoding="utf-8", errors="replace")

                def grab(name: str) -> int:
                    match = re.search(rf"#define\s+{name}\s+([0-9]+)", txt)
                    if not match:
                        fail(f"missing {name} in {hdr}")
                    return int(match.group(1))

                cores.add((
                    grab("SPX_N"), grab("SPX_FULL_HEIGHT"), grab("SPX_D"),
                    grab("SPX_TFORS_A"), grab("SPX_TFORS_K"), grab("SPX_TFORS_K_PRIME"),
                ))
                total_trees += 1
        if len(cores) != 1:
            fail(f"{var}: parameter mismatch across SM3/SHAKE Ref/AVX2 headers: {cores}")
        params[var] = cores.pop()
    print(f"[1] Source audit: verified (n, h, d, a, k, k') and SPX_TFORS_SIG_MAX across all {total_trees} trees")

    if SPEC_MD.is_file():
        md = SPEC_MD.read_text(encoding="utf-8")
        for needle in (
            r"P_{\mathrm{ITSR}} \le 2^h \cdot \sum_{\delta=1}^{q_s}",
            r"(q_h + 1) \cdot P_{\mathrm{ITSR}}",
        ):
            if needle not in md:
                fail(f"sign-19-spec.md missing expected Section 7 anchor `{needle}`")
        print("[2] Specification anchors: 2^h leaf-union factor and outer (q_h + 1) multiplier verified")
    else:
        print("[2] Specification anchors: sign-19-spec.md absent; C headers verified directly")
    return params


def eval_itsr_qs64(h: int, a: int, k: int, kp: int) -> tuple[float, float, float]:
    """Return (IE, loose UB, printed 2^h*UB) as -log2 P_ITSR bits.

    IE is exact inclusion-exclusion for the independent-set model evaluated
    here, not an exact probability for adaptive signing or leaf selection.
    None of the returned values includes the outer (q_h + 1) multiplier.
    """
    t = 1 << a
    ln2 = Decimal(2).ln()
    ckpk = Decimal(math.comb(kp, k))
    phs = [Decimal(1)] * (k + 1)
    for r in range(1, k + 1):
        ph = Decimal(0)
        for j in range(1, r + 1):
            term = Decimal(math.comb(r, j)) * Decimal(math.comb(kp - j, k - j)) / ckpk / (Decimal(t) ** j)
            ph += term if (j % 2 == 1) else -term
        phs[r] = Decimal(1) - ph
    combs_k = [Decimal(math.comb(k, r)) * (Decimal(1) if r % 2 == 0 else Decimal(-1)) for r in range(k + 1)]

    n_sigs = 1 << 64
    p = Decimal(1) / Decimal(1 << h)
    q = Decimal(1) - p
    pg = (Decimal(n_sigs) * (-p - (p * p) / 2 - (p * p * p) / 3)).exp()
    tot_ub = Decimal(0)
    tot_ie = Decimal(0)
    one_m_ps = Decimal(1) - Decimal(k) / (Decimal(kp) * Decimal(t))
    cur_pows = [Decimal(1)] * (k + 1)
    cur_omp = Decimal(1)
    for delta in range(1, 130):
        pg = pg * Decimal(n_sigs - delta + 1) / Decimal(delta) * (p / q)
        for r in range(k + 1):
            cur_pows[r] *= phs[r]
        cur_omp *= one_m_ps
        if pg < Decimal("1e-205") and delta > 10:
            break
        pub = (Decimal(1) - cur_omp) ** k
        pie = sum((combs_k[r] * cur_pows[r] for r in range(k + 1)), Decimal(0))
        tot_ub += pg * pub
        tot_ie += pg * pie

    ub_bits = float(-tot_ub.ln() / ln2)
    ie_bits = float(-tot_ie.ln() / ln2)
    printed_2h_bits = ub_bits - h
    return ie_bits, ub_bits, printed_2h_bits


def main() -> int:
    params = audit_sources()
    print("[3] Section 7 P_ITSR bits at q_s = 2^64, BEFORE the outer (q_h + 1) multiplier:")
    below_2h = 0
    below_no2h_ub: list[str] = []
    below_no2h_ie: list[str] = []
    printed_bits: dict[str, float] = {}

    for var in VARIANTS:
        _n, h, _d, a, k, kp = params[var]
        target = TARGETS[var]
        ie_b, ub_b, p2h_b = eval_itsr_qs64(h, a, k, kp)
        printed_bits[var] = p2h_b
        if p2h_b < target:
            below_2h += 1
        if ub_b < target:
            below_no2h_ub.append(var)
        if ie_b < target:
            below_no2h_ie.append(var)
        print(
            f"    Phoenix-{var:4s} (target={target:3d}, h={h}, a={a:2d}, k/k'={k:2d}/{kp:2d}): "
            f"printed 2^h*UB=2^-{p2h_b:6.2f} ({p2h_b-target:+6.2f}b) | "
            f"no-2^h loose UB=2^-{ub_b:6.2f} | independent-model IE=2^-{ie_b:6.2f} | "
            f"outer-bound unity crossing q_h~2^{p2h_b:.2f}"
        )

    if below_2h != 10:
        fail(f"expected 10/10 printed bounds below target at q_h=0, got {below_2h}")
    if below_no2h_ub != ["128s", "192s", "256s", "256f", "512s"]:
        fail(f"unexpected no-2^h loose-UB failing sets: {below_no2h_ub}")
    if below_no2h_ie != ["128s", "192s", "256f", "512s"]:
        fail(f"unexpected independent-model IE failing sets: {below_no2h_ie}")
    if not (abs(printed_bits["128s"] - 56.22) < 0.02 and abs(printed_bits["128f"] - 60.87) < 0.02):
        fail("128s/128f outer-bound unity crossings changed unexpectedly")

    print(
        f"PROOF-GAP {ID}: all 10 printed 2^h bounds are below target before (q_h+1); "
        f"the outer bound reaches unity at q_h~2^{printed_bits['128s']:.2f} on 128s and "
        f"2^{printed_bits['128f']:.2f} on 128f. Removing 2^h diagnostically leaves 5 loose-UB "
        "and 4 independent-model IE failures; this is not a corrected proof or an adaptive-leaf/forgery claim."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
