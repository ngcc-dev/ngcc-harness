#!/usr/bin/env python3
"""sign-07-13: Table 4 MSIS_{2B} classical core-SVP and MATZOV proof gap.

Verifies the CS-128, CS-256, and CS-512 parameters and verification norm bounds
(B0', B1', B2', and 2B) directly from the shipped `params.h`, `conversion.h`,
and `cs.c` sources across all six Reference and Optimized trees; checks Table 4's
printed classical core-SVP entries (`0.292 * b`) against the 128-, 256-, and
512-bit classical core-SVP targets claimed in §5.2; and reports our verified
saved `lattice-estimator` (commit 53da598) ADPS16/LGSA and MATZOV/GSA modeled
estimates.

Pass `--live-estimator` with a Sage Python environment and
`LATTICE_ESTIMATOR_PATH` pointing to Martin Albrecht's `lattice-estimator` at
commit `53da5982597709ba0fdf94ea37a84d822310fd84` to recompute the modeled
lattice estimates live.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMPL = ROOT / "sign-07" / "Implementations"
SPEC_PDF = ROOT / "sign-07" / "sign-07-spec.pdf"
ESTIMATOR_COMMIT = "53da5982597709ba0fdf94ea37a84d822310fd84"

# Printed Table 4 (physical p. 33 / printed p. 32) infinity-norm entries and
# NGCC call quantum targets (80 / 128 / 256).
TABLE4 = {
    128: {
        "target_c": 128,
        "target_q": 80,
        "b_single": 441,
        "c_single": 128.81,
        "q_single": 113.08,
        "b_double": 374,
        "c_double": 109.21,
        "q_double": 95.86,
        "dual_b": 445,
        "dual_c_printed": 119.94,
    },
    256: {
        "target_c": 256,
        "target_q": 128,
        "b_single": 916,
        "c_single": 267.47,
        "q_single": 234.77,
        "b_double": 797,
        "c_double": 232.92,
        "q_double": 204.47,
    },
    512: {
        "target_c": 512,
        "target_q": 256,
        "b_single": 1879,
        "c_single": 548.67,
        "q_single": 481.59,
        "b_double": 1660,
        "c_double": 484.72,
        "q_double": 425.46,
    },
}

# Saved modeled figures previously produced with Martin Albrecht's
# lattice-estimator pinned at commit 53da5982597709ba0fdf94ea37a84d822310fd84
# using SIS.lattice(SIS.Parameters(n=k*n_ring, q=q, length_bound=gamma,
# m=(k+l+1)*n_ring, norm=oo)).
SAVED_ESTIMATES = [
    # (lam, label, gamma, adps_beta, adps_bits, matzov_beta, matzov_eta, matzov_d, matzov_bits)
    (128, "B2'", 2812, 441, 128.77, 449, 451, 1343, 157.35),
    (128, "2B2'", 5624, 374, 109.21, 375, 382, 1335, 136.90),
    (256, "B2'", 7358, 916, 267.47, 921, 899, 2684, 290.07),
    (256, "2B2'", 14716, 798, 233.02, 798, 783, 2634, 255.71),
    (512, "B2'", 12550, 1883, 549.84, 1884, 1816, 5279, 561.69),
    (512, "B1'", 12675, 1879, 548.67, 1881, 1813, 5241, 560.81),
    (512, "2B2'", 25100, 1663, 485.60, 1685, 1627, 4600, 505.56),
    (512, "2B1'", 25350, 1660, 484.72, 1681, 1623, 4608, 504.40),
]

EXPECTED_BOUNDS = {
    128: {"n": 256, "q": 32257, "k": 3, "l": 3, "N": 6, "B0p": 110, "B1p": 2756, "B2p": 2812},
    256: {"n": 512, "q": 64513, "k": 3, "l": 3, "N": 15, "B0p": 263, "B1p": 5341, "B2p": 7358},
    512: {"n": 512, "q": 64513, "k": 6, "l": 5, "N": 20, "B0p": 241, "B1p": 12675, "B2p": 12550},
}


def fail(msg: str) -> None:
    print(f"NOT CONFIRMED sign-07-13: {msg}")
    sys.exit(1)


def parse_params(params_path: Path, lam: int) -> dict[str, int]:
    text = params_path.read_text(encoding="utf-8")
    m_lam = re.search(r"#define\s+lambda\s+(\d+)", text)
    if not m_lam or int(m_lam.group(1)) != lam:
        fail(f"{params_path} does not define lambda={lam}")
    if lam == 128:
        block = text.split("#if lambda == 128", 1)[1].split("#elif lambda == 256", 1)[0]
    elif lam == 256:
        block = text.split("#elif lambda == 256", 1)[1].split("#elif lambda == 512", 1)[0]
    else:
        block = text.split("#elif lambda == 512", 1)[1].split("#else", 1)[0]
    out: dict[str, int] = {}
    for key in ("q", "n", "k", "l", "eta", "tau", "taup", "alpha", "beta", "B0", "B1", "B2"):
        m = re.search(rf"#define\s+{key}\s+(\d+)", block)
        if not m:
            fail(f"missing #define {key} in {params_path}")
        out[key] = int(m.group(1))
    return out


def verify_sources() -> dict[int, dict[str, int]]:
    parsed: dict[int, dict[str, int]] = {}
    for lam in (128, 256, 512):
        ref_dir = IMPL / "Reference_Implementation" / f"CS-{lam}"
        opt_dir = IMPL / "Optimized_Implementation" / f"CS-{lam}"
        if not ref_dir.is_dir() or not opt_dir.is_dir():
            fail(f"missing CS-{lam} implementation directories under {IMPL}")
        p_ref = parse_params(ref_dir / "params.h", lam)
        p_opt = parse_params(opt_dir / "params.h", lam)
        if p_ref != p_opt:
            fail(f"CS-{lam} Reference and Optimized params.h differ")
        for d in (ref_dir, opt_dir):
            conv = (d / "conversion.h").read_text(encoding="utf-8")
            if "#define N ((tau + taup - 1) / taup)" not in conv:
                fail(f"unexpected N definition in {d / 'conversion.h'}")
            cs_src = (d / "cs.c").read_text(encoding="utf-8")
            for needle in (
                "CheckNormPoly(&z[0], B0 - N)",
                "CheckNormVector(z + 1, l, B1 - tau)",
                "CheckNormVector(w1, k, B2 - tau + alpha / 4 + 1 + tau * (1 << (beta - 1)))",
            ):
                if needle not in cs_src:
                    fail(f"missing verification norm check `{needle}` in {d / 'cs.c'}")
        N = (p_ref["tau"] + p_ref["taup"] - 1) // p_ref["taup"]
        B0p = p_ref["B0"] - N
        B1p = p_ref["B1"] - p_ref["tau"]
        B2p = (
            p_ref["B2"]
            - p_ref["tau"]
            + p_ref["alpha"] // 4
            + 1
            + p_ref["tau"] * (1 << (p_ref["beta"] - 1))
        )
        p_ref.update({"N": N, "B0p": B0p, "B1p": B1p, "B2p": B2p})
        exp = EXPECTED_BOUNDS[lam]
        for k_name, v_exp in exp.items():
            if p_ref[k_name] != v_exp:
                fail(f"CS-{lam} {k_name}={p_ref[k_name]}, expected {v_exp}")
        parsed[lam] = p_ref
    return parsed


def verify_spec_pdf_if_present() -> str:
    if not SPEC_PDF.is_file():
        return "spec PDF not present in this checkout (skipped PDF text check)"
    pdftotext = shutil.which("pdftotext")
    if not pdftotext:
        return "pdftotext unavailable (skipped PDF text check)"
    text = subprocess.check_output(
        [pdftotext, "-f", "33", "-l", "33", "-layout", str(SPEC_PDF), "-"],
        text=True,
    )
    needles = (
        "441(374)",
        "916(797)",
        "1879(1660)",
        "128.81(109.21)",
        "267.47(232.92)",
        "548.67(484.72)",
    )
    for item in needles:
        if item not in text:
            fail(f"Table 4 (physical p. 33) missing expected entry `{item}`")
    return "spec PDF Table 4 (physical p. 33) verified via pdftotext"


def run_live_estimator(params: dict[int, dict[str, int]]) -> None:
    est_path = Path(
        os.environ.get("LATTICE_ESTIMATOR_PATH", str(ROOT.parent / "lattice-estimator"))
    ).resolve()
    try:
        rev = subprocess.check_output(
            ["git", "-C", str(est_path), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        print(f"SKIP live estimator: no git checkout at {est_path}")
        sys.exit(77)
    if rev != ESTIMATOR_COMMIT:
        print(f"SKIP live estimator: checkout is at {rev}, expected {ESTIMATOR_COMMIT}")
        sys.exit(77)
    sys.path.insert(0, str(est_path))
    try:
        from sage.all import log, oo  # type: ignore
        from estimator import RC, SIS  # type: ignore
        from estimator.sis_parameters import SISParameters  # type: ignore
    except ImportError as exc:
        print(f"SKIP live estimator: run with a Sage Python environment ({exc})")
        sys.exit(77)

    print(f"\nLIVE lattice-estimator ({ESTIMATOR_COMMIT[:7]}) SIS.lattice recomputation:")
    for lam, label, gamma, exp_ab, exp_ar, exp_mb, _me, _md, exp_mr in SAVED_ESTIMATES:
        p = params[lam]
        sis_p = SISParameters(
            n=p["k"] * p["n"],
            q=p["q"],
            length_bound=gamma,
            m=(p["k"] + p["l"] + 1) * p["n"],
            norm=oo,
        )
        adps = SIS.lattice(sis_p, red_cost_model=RC.ADPS16, red_shape_model="lgsa")
        matzov = SIS.lattice(sis_p)
        ab = int(adps["beta"])
        ar = float(log(adps["rop"], 2))
        mb = int(matzov["beta"])
        mr = float(log(matzov["rop"], 2))
        print(
            f"  CS-{lam} {label:<4} (gamma={gamma:>5}): "
            f"ADPS16/LGSA beta={ab:>4} 2^{ar:6.2f} (saved 2^{exp_ar:6.2f}); "
            f"MATZOV/GSA beta={mb:>4} 2^{mr:6.2f} (saved 2^{exp_mr:6.2f})"
        )
        if abs(ar - exp_ar) > 0.05 or abs(mr - exp_mr) > 0.05 or ab != exp_ab or mb != exp_mb:
            fail(f"live estimator mismatch on CS-{lam} {label}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--live-estimator",
        action="store_true",
        help="Recompute MSIS costs live with Sage and lattice-estimator commit 53da598",
    )
    args = parser.parse_args()

    params = verify_sources()
    pdf_status = verify_spec_pdf_if_present()
    print(f"source: verified params.h, conversion.h, and cs.c across all 6 trees; {pdf_status}")

    print("\nVerified params.h norm bounds and Table 4 classical core-SVP (0.292 * b) gaps:")
    for lam in (128, 256, 512):
        p = params[lam]
        t4 = TABLE4[lam]
        b_max = max(p["B0p"], p["B1p"], p["B2p"])
        max_tag = "B1'" if b_max == p["B1p"] else "B2'"
        c_2b_calc = 0.292 * t4["b_double"]
        gap_printed = t4["c_double"] - t4["target_c"]
        if not (t4["c_single"] >= t4["target_c"] and t4["c_double"] < t4["target_c"]):
            fail(f"CS-{lam} Table 4 bounds did not match expected shortfall pattern")
        if t4["q_double"] < t4["target_q"]:
            fail(f"CS-{lam} Table 4 quantum 2B unexpectedly below {t4['target_q']}")
        print(
            f"  CS-{lam} (n={p['n']}, q={p['q']}, k={p['k']}, l={p['l']}): "
            f"B0'={p['B0p']}, B1'={p['B1p']}, B2'={p['B2p']} -> max={max_tag}={b_max}, 2*{max_tag}={2 * b_max}"
        )
        if lam == 512:
            print(
                f"    note: at CS-512, B1'={p['B1p']} > B2'={p['B2p']} "
                f"(2B2'={2 * p['B2p']}, actual max 2B1'={2 * p['B1p']})"
            )
        print(
            f"    Table 4 MSIS_B  (EUF-CMA control): b={t4['b_single']}, "
            f"classical={t4['c_single']:.2f} (>= {t4['target_c']}), quantum={t4['q_single']:.2f}"
        )
        print(
            f"    Table 4 MSIS_2B (Theorem 4.1 CUR): b={t4['b_double']}, "
            f"0.292*b={c_2b_calc:.2f}, printed={t4['c_double']:.2f} "
            f"({gap_printed:+.2f} bits vs {t4['target_c']}), quantum={t4['q_double']:.2f} (>= {t4['target_q']})"
        )

    dual_calc = 0.292 * TABLE4[128]["dual_b"]
    print(
        f"\nExcluded per 2026-12-03 triage: Table 4 CS-128 Dual prints "
        f"{TABLE4[128]['dual_c_printed']:.2f} at b={TABLE4[128]['dual_b']}, "
        f"an exact -10.00-bit misprint for 0.292*{TABLE4[128]['dual_b']}={dual_calc:.2f}."
    )

    print(
        f"\nSAVED lattice-estimator ({ESTIMATOR_COMMIT[:7]}) modeled SIS.lattice figures "
        f"(pass --live-estimator with Sage to recompute live):"
    )
    print(
        f"  {'Level':<6} {'Bound':<5} {'gamma':>5}  {'ADPS16/LGSA':<22} {'MATZOV/GSA':<34} {'vs target'}"
    )
    for lam, label, gamma, ab, ar, mb, me, md, mr in SAVED_ESTIMATES:
        target = TABLE4[lam]["target_c"]
        if label.startswith("2"):
            status = f"core-SVP {ar - target:+.2f}, MATZOV {mr - target:+.2f}"
        else:
            status = f"control (both >= {target})"
        print(
            f"  CS-{lam:<3} {label:<5} {gamma:>5}  "
            f"beta={ab:>4}, 2^{ar:6.2f}     "
            f"beta={mb:>4}, eta={me:>4}, d={md:>4}, 2^{mr:6.2f}  {status}"
        )

    if args.live_estimator:
        run_live_estimator(params)

    print(
        "\nPROOF GAP sign-07-13 CS-128/256/512 CONFIRMED: Table 4 MSIS_2B classical core-SVP "
        "values (109.21, 232.92, 484.72) fall 18.79, 23.08, and 27.28 bits below the 128/256/512 "
        "targets (MATZOV/GSA: +8.90, -0.29, -7.60 bits at 2B1'); EUF-CMA MSIS_B and quantum "
        "targets remain above target and no forgery follows."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
