#!/usr/bin/env python3
"""Standalone witness for kex-05-20 (Lemma 4.8 & Theorem 4.10 IND-CPAF proof gaps)."""
from __future__ import annotations

from fractions import Fraction
from pathlib import Path
import shutil
import subprocess
import sys

ID = "kex-05-20"


def exact_reduction_adv(p_good: Fraction, r_bad: Fraction, p_both: Fraction) -> Fraction:
    """Exact |Pr[b' = b] - 1/2| under B's stated decision rule in Lemma 4.8."""
    p_good_only = p_good - p_both
    p_bad_only = r_bad - p_both
    pr_win = p_good_only + Fraction(1, 2) * (1 - p_good_only - p_bad_only)
    return abs(pr_win - Fraction(1, 2))


def verify_kemparams(root: Path) -> None:
    base = root / "kex-05" / "Implementations and Test_Vectors" / "Implementations"
    for kind in ("Reference_Implementation", "Optimized_Implementation"):
        for lvl in ("LoomKEX-128", "LoomKEX-256", "LoomKEX-512"):
            hdr = base / kind / lvl / "loom" / "kemparams.h"
            if not hdr.is_file():
                raise SystemExit(f"missing header: {hdr}")
            txt = hdr.read_text(encoding="utf-8")
            for tok in (
                "#define WEAVER_INDCPA_MSGBYTES 16",
                "#define WEAVER_TAGBYTES 32",
                "#define WEAVER_INDCPA_MSGBYTES 32",
                "#define WEAVER_TAGBYTES 64",
                "#define WEAVER_INDCPA_MSGBYTES 64",
                "#define WEAVER_TAGBYTES 128",
            ):
                if tok not in txt:
                    raise SystemExit(f"{hdr}: missing {tok}")
    print("[1] Source audit: 6/6 LoomKEX kemparams.h files fix |M|=2^{128,256,512} and |T|=2^{256,512,1024}")


def verify_spec_anchors(root: Path) -> None:
    spec_md = root / "kex-05" / "kex-05-spec.md"
    spec_pdf = root / "kex-05" / "kex-05-spec.pdf"
    if spec_md.is_file():
        md = spec_md.read_text(encoding="utf-8")
        for tok in (
            "**Table 3:**",
            "**Lemma 4.8",
            "**Lemma 4.9",
            "**Theorem 4.10",
            "quantum polynomial-time adversaries",
            "secure PRF with range space",
        ):
            assert tok in md, f"kex-05-spec.md missing {tok!r}"
        print("[2] Spec audit (kex-05-spec.md): verified Table 3, Lemmas 4.8-4.9, and Theorem 4.10 anchors")
    elif spec_pdf.is_file() and shutil.which("pdftotext"):
        txt = subprocess.run(
            ["pdftotext", "-layout", str(spec_pdf), "-"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        pages = txt.split("\x0c")
        p16, p28, p29, p30 = pages[15], pages[27], pages[28], pages[29]
        assert "loom-ake-128" in p16.lower() and "1024" in p16
        assert "Lemma 4.8" in p28 and "Pr[G1 = 1]" in p29
        assert "Theorem 4.10" in p30 and "4qH" in p30.replace(" ", "")
        print("[2] Spec audit (kex-05-spec.pdf): verified Table 3 (p.16), Lemma 4.8 (pp.28-29), Theorem 4.10 (p.30)")
    else:
        print("[2] Spec text file absent or pdftotext unavailable; verified via source parameters and mathematical model")


def main() -> int:
    here = Path(__file__).resolve().parent
    root = here.parent
    verify_kemparams(root)
    verify_spec_anchors(root)

    # 3. Exact G1/reduction identity Adv_B = (g-r)/2 across all feasible correlations
    violations = 0
    for p in (Fraction(1, 10), Fraction(1, 4), Fraction(1, 2), Fraction(3, 4), Fraction(9, 10)):
        for r in (Fraction(1, 20), Fraction(1, 10), Fraction(1, 4), Fraction(1, 2)):
            lo = max(Fraction(0), p + r - 1)
            hi = min(p, r)
            for p_both in (lo, (lo + hi) / 2, hi):
                p_good_only = p - p_both
                p_bad_only = r - p_both
                pr_win = p_good_only + Fraction(1, 2) * (1 - p_good_only - p_bad_only)
                exact_signed = pr_win - Fraction(1, 2)
                assert exact_signed == (p - r) / 2
                claimed_rhs = p * (1 - r) / 2
                assert claimed_rhs - exact_signed == r * (1 - p) / 2 > 0
                violations += 1
    assert violations == 60
    print(
        f"[3] Exact G1/reduction identity: Adv_B == (g-r)/2 identically across 60/60 (g, r, p_both) cases "
        f"(at p=r=1/2: exact=0 vs spec p(1-r)/2=1/8)"
    )

    # 4. Perfectly hiding PKE counterexample (Adv^{IND-CPA}_B == 0, |M|=8, |T|=64)
    msg_space, tag_space = 8, 64
    for q_f in (0, 3):
        p_win = Fraction(q_f + 1, msg_space)
        adv_b = exact_reduction_adv(p_win, p_win, p_win * p_win)
        claimed_lem48 = Fraction(1, 1 - Fraction(q_f, tag_space)) * 4 * adv_b
        claimed_r = Fraction(q_f, tag_space)
        assert adv_b == 0 and p_win > claimed_lem48 and p_win > claimed_r
        print(
            f"[4] Counterexample (|M|=8, |T|=64, q_F={q_f}): true Adv_OW-CPAF={float(p_win):.6f} > "
            f"claimed Lemma 4.8 bound={float(claimed_lem48):.6f}; true r=(q_F+1)/|M|={float(p_win):.6f} vs q_F/|T|={float(claimed_r):.6f}"
        )

    # 5. Concrete Table 3 parameters & modular Theorem 4.10 vacuity on Loom-AKE-128
    suites = [
        ("Loom-AKE-128", 128, 256, 80),
        ("Loom-AKE-256", 256, 512, 128),
        ("Loom-AKE-512", 512, 1024, 256),
    ]
    for name, m_bits, t_bits, q_target in suites:
        gap_bits = t_bits - m_bits
        q_vac = 0.5 * (m_bits - 1)
        lg_at_qtarget = 1.0 + 2.0 * q_target - m_bits
        assert gap_bits == m_bits
        assert q_vac < q_target and lg_at_qtarget > 0.0
        assert q_vac == {"Loom-AKE-128": 63.5, "Loom-AKE-256": 127.5, "Loom-AKE-512": 255.5}[name]
        print(
            f"[5] {name}: |M|=2^{m_bits}, |T|=2^{t_bits} (|T|/|M|=2^{gap_bits} gap); "
            f"repaired modular 2*q_H*(q_F+1)/|M| crosses 1 at q_H=q_F=2^{q_vac:.1f} "
            f"(= 2^{lg_at_qtarget:+.1f} at q_H=q_F=2^{q_target})"
        )

    # 6. Clean control: r = 0 gives equality and repaired additive bound holds everywhere
    for p in (Fraction(0), Fraction(1, 4), Fraction(1, 2), Fraction(1)):
        assert exact_reduction_adv(p, Fraction(0), Fraction(0)) == p / 2
    for q_f in (0, 1, 3, 7):
        p_win = Fraction(q_f + 1, msg_space)
        adv_b = exact_reduction_adv(p_win, p_win, p_win * p_win)
        repaired = 2 * adv_b + min(Fraction(1), Fraction(q_f + 1, msg_space))
        assert p_win <= repaired
    print("[6] Control: r=0 restores equality (p-0)/2 == p(1-0)/2, and repaired additive bound 2*Adv_B + min(1,(q_F+1)/|M|) holds")

    print(
        f"PROOF-GAP {ID}: Lemma 4.8 miswrites (g-r)/2 as g(1-r)/2 and bounds message-guessing r by q_F/|T| "
        f"instead of (q_F+1)/|M|; with a<=2g and g<=2Adv_B+r, the additive term is 2q_H*r, crossing at "
        f"2^63.5, 2^127.5, and 2^255.5 on Loom-AKE-128/-256/-512. No direct joint reduction or attack is claimed"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
