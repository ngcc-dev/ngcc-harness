#!/usr/bin/env python3
r"""Standalone witness for kem-33-18 (QUBE, GitHub issue #640):
Section 3.1 of the QUBE specification explicitly asserts that Theorem 3 gives a
'tight reduction-based result' for QUBE.KEM in the QROM while:
  1. Quoting JZM19 ('Tighter security proofs...', ePrint 2019/134) whose O2H
     square-root bound 2*sqrt((q_F+1)*Adv + 2*(q_F+1)^2/|M|) + 4*q_F*sqrt(delta)
     + q_D/2^lambda reaches >= 1 at q_F = 2^62.50 < 2^64 (message-search
     term) and q_F = 2^66.75 < 2^80 (failure term) on QUBE-128. Table 6 is
     an attack-cost table, not an Adv_PKE advantage model, so no q_F=1
     bit-security cap is inferred from it.
  2. Stating the bound for unsalted single-oracle KEM-I = FO^{\not\perp}_m[PKE, F]
     rather than QUBE's actual salted multi-oracle (G, H, J, sigma) construction
     in Figures 5-6 and Reference src/common/{kem.c,symmetric.c}.

Pure Python 3 stdlib; guards *-spec.md and *-spec.pdf checks with .is_file()
so it executes cleanly in both ngcc1 and ngcc-harness.
"""

from __future__ import annotations

import math
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
ID = "kem-33-18"

# (ref_dir, lam, ngcc_q_target_or_none, table6_pk_q, table6_overall_q, table7_dfr_bits)
QUBE_SETS = (
    ("qube-128", 128, 80, 102.44, 98.3, 137.5),
    ("qube-192", 192, None, 136.73, 132.3, 200.1),
    ("qube-256", 256, 128, 170.71, 166.1, 264.3),
    ("qube-384", 384, 192, 237.87, 232.9, 392.4),
    ("qube-512", 512, 256, 303.73, 298.6, 520.6),
)


def verify_reference_headers(root: Path) -> None:
    ref_base = root / "kem-33" / "Implementations" / "Reference_Implementation"
    if not ref_base.is_dir():
        raise SystemExit(f"FAIL {ID}: missing {ref_base}")

    for ref_dir, lam, _, _, _, _ in QUBE_SETS:
        d = ref_base / ref_dir
        ph = (d / "src" / "ref" / "parameters.h").read_text(encoding="utf-8")
        sec = int(re.search(r"#define\s+PARAM_SECURITY\s+(\d+)", ph).group(1))
        assert sec == lam, (ref_dir, sec, lam)
        assert re.search(r"#define\s+SALT_BYTES\s+PARAM_SECURITY_BYTES\b", ph), f"{ref_dir} missing SALT_BYTES"

        sym = (d / "src" / "common" / "symmetric.c").read_text(encoding="utf-8")
        assert "QUBE_DOMAIN_H" in sym and "QUBE_DOMAIN_G" in sym and "QUBE_DOMAIN_J" in sym, (
            f"{ref_dir} symmetric.c missing multi-oracle H/G/J domain tags"
        )
        kem = (d / "src" / "common" / "kem.c").read_text(encoding="utf-8")
        assert "qube_sym_h(" in kem and "qube_sym_j(" in kem and "c_kem.salt" in kem, (
            f"{ref_dir} kem.c missing salted (H, G, J, salt) FO transform"
        )


def verify_optional_spec(root: Path) -> str:
    spec_md = root / "kem-33" / "kem-33-spec.md"
    spec_pdf = root / "kem-33" / "kem-33-spec.pdf"
    checked: list[str] = []

    if spec_md.is_file():
        md = spec_md.read_text(encoding="utf-8", errors="replace")
        assert "enjoys the following tight reduction-based result." in md, (
            "kem-33-spec.md missing Section 3.1 'tight reduction-based result' claim"
        )
        assert "Theorem 3 (FO transform under the QROM [14, Theorem 1], simplified)." in md, (
            "kem-33-spec.md missing Theorem 3 heading"
        )
        assert "4q_F\\sqrt{\\delta}" in md and "\\frac{2(q_F+1)^2}{\\lvert M \\rvert}" in md, (
            "kem-33-spec.md missing Theorem 3 QROM bound terms"
        )
        for _, _, _, _, ov_q, dfr_b in QUBE_SETS:
            assert f"{ov_q:.1f}" in md, f"kem-33-spec.md missing Table 6 Overall Quant. {ov_q}"
            assert f"{dfr_b:.1f}" in md, f"kem-33-spec.md missing Table 7 DFR Level {dfr_b}"
        checked.append("kem-33-spec.md(Tables 6-7, Sec. 3.1 Theorem 3)")

    if spec_pdf.is_file() and shutil.which("pdftotext"):
        p19_20 = subprocess.check_output(
            ["pdftotext", "-layout", "-f", "19", "-l", "20", str(spec_pdf), "-"],
            text=True,
        )
        norm = re.sub(r"\s+", " ", p19_20)
        assert "enjoys the following tight reduction-based result" in norm
        assert "Theorem 3" in norm
        p27 = subprocess.check_output(
            ["pdftotext", "-layout", "-f", "27", "-l", "27", str(spec_pdf), "-"],
            text=True,
        )
        assert "Tighter security proofs" in re.sub(r"\s+", " ", p27)
        checked.append("kem-33-spec.pdf(pp.19-20,27)")

    return ", ".join(checked) if checked else "headers-only (spec files absent)"


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT
    verify_reference_headers(root)
    spec_note = verify_optional_spec(root)
    print(f"spec_anchors: {spec_note} (verified 5/5 Reference salted multi-oracle H/G/J headers & kem.c)")

    msg_cross: dict[str, float] = {}
    dfr_cross: dict[str, float] = {}

    for ref_dir, lam, q_target, pk_q, ov_q, dfr_bits in QUBE_SETS:
        # 1. Message-search term inside radicand: 2 * sqrt(2 * (q_F + 1)^2 / 2^lam) = 1
        #    <=> q_F + 1 = 2^{lam / 2 - 1.5}
        q_msg_plus_1_exp = 0.5 * lam - 1.5
        q_msg_star_exp = math.log2((2.0 ** q_msg_plus_1_exp) - 1.0)
        msg_cross[ref_dir] = q_msg_star_exp

        # 2. Failure term: 4 * q_F * sqrt(2^{-dfr_bits}) = 1 <=> log2(q_F*) = dfr_bits / 2 - 2
        q_dfr_star_exp = 0.5 * dfr_bits - 2.0
        dfr_cross[ref_dir] = q_dfr_star_exp

        gap_msg = ov_q - q_msg_star_exp
        gap_dfr = ov_q - q_dfr_star_exp
        t_str = f"{q_target}Q" if q_target is not None else "192C-interm"
        print(
            f"  {ref_dir} (lam={lam}, target={t_str}, Table 6 Overall Quant.={ov_q:.1f}, DFR=2^-{dfr_bits:.1f}): "
            f"msg-term=1 at q_F=2^{q_msg_star_exp:.3f} (-{gap_msg:.2f}b vs Overall Q); "
            f"4*q_F*sqrt(delta)=1 at q_F=2^{q_dfr_star_exp:.3f} (-{gap_dfr:.2f}b vs Overall Q)"
        )

    assert abs(msg_cross["qube-128"] - 62.500) < 1e-3 and msg_cross["qube-128"] < 64.0
    assert abs(dfr_cross["qube-128"] - 66.750) < 1e-6 and dfr_cross["qube-128"] < 80.0
    dfr_at_2_80_q128 = 4.0 * (2.0 ** 80.0) * (2.0 ** (-137.5 / 2.0))
    assert abs(dfr_at_2_80_q128 - 9741.9847) < 0.01

    for ref_dir, _, q_target, _, _, _ in QUBE_SETS:
        if q_target is not None:
            assert msg_cross[ref_dir] < q_target

    print(
        f"PROOF-GAP CONFIRMED ({ID}): Section 3.1 claims Theorem 3 is a 'tight reduction-based result' "
        f"while pasting unsalted single-oracle KEM-I (vs salted H/G/J QUBE.KEM) with JZM19 square-root "
        f"loss (QUBE-128 message term crosses 1 at q_F=2^{msg_cross['qube-128']:.2f} < 2^64 "
        f"and DFR term at 2^{dfr_cross['qube-128']:.2f} < 2^80, reaching {dfr_at_2_80_q128:.1f} at q_F=2^80; "
        f"no q_F=1 cap inferred from Table 6)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
