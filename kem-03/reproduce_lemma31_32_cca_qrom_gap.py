#!/usr/bin/env python3
"""Standalone witness for kem-03-10 (BAG-Loong): Lemmas 3.1-3.2 IND-CPA vs IND-CCA2
proof gap, inverted classical-to-quantum implication in Section 3.2, and Lemma 3.2
QROM bound vacuity at BAG-Loong-128's 80-bit quantum target.

Pure Python 3 stdlib; works both in ngcc1 and in ngcc-harness (where *-spec.md
may be absent).
"""

from __future__ import annotations

import hashlib
import math
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
ID = "kem-03-10"

PARAM_SETS = (
    ("BAG-Loong-128", "Loong-Block-ms-128", 128, 80, 47, 3, 16),
    ("BAG-Loong-256", "Loong-Block-ms-256", 256, 128, 67, 4, 16),
    ("BAG-Loong-384", "Loong-Block-ms-384", 384, 192, 83, 5, 16),
    ("BAG-Loong-512", "Loong-Block-ms-512", 512, 256, 97, 6, 16),
)


def _norm(text: str) -> str:
    text = re.sub(r"-\s+", "", text)
    return re.sub(r"\s+", " ", text)


def verify_headers(root: Path) -> list[tuple[str, int, int, int, int, int]]:
    ref_base = root / "kem-03" / "Implementations" / "Reference_Implementation"
    if not ref_base.is_dir():
        raise SystemExit(f"FAIL {ID}: missing {ref_base}")
    rows: list[tuple[str, int, int, int, int, int]] = []
    for name, folder, c_sec, q_sec, exp_m, exp_k, exp_salt in PARAM_SETS:
        hdr = ref_base / folder / "src" / "loong_parameters.h"
        if not hdr.is_file():
            raise SystemExit(f"FAIL {ID}: missing {hdr}")
        txt = hdr.read_text(encoding="utf-8")
        m = int(re.search(r"#define\s+LOONG_M\s+(\d+)", txt).group(1))
        k = int(re.search(r"#define\s+LOONG_K\s+(\d+)", txt).group(1))
        salt_b = int(re.search(r"#define\s+LOONG_SALT_BYTES\s+(\d+)", txt).group(1))
        assert (m, k, salt_b) == (exp_m, exp_k, exp_salt), (name, m, k, salt_b)
        m_q = re.search(r"#define\s+LOONG_QUANTUM_SECURITY_BITS\s+(\d+)", txt)
        if m_q:
            assert int(m_q.group(1)) == q_sec, (name, m_q.group(1), q_sec)
        rows.append((name, c_sec, q_sec, m, k, salt_b * 8))
    return rows


def verify_optional_spec(root: Path) -> str:
    spec_pdf = root / "kem-03" / "kem-03-spec.pdf"
    spec_md = root / "kem-03" / "kem-03-spec.md"
    notes: list[str] = []

    if spec_pdf.is_file() and shutil.which("pdftotext"):
        sha = hashlib.sha256(spec_pdf.read_bytes()).hexdigest()
        assert sha.startswith("f72e55878826e6ff"), f"unexpected PDF SHA-256: {sha}"
        p10 = _norm(
            subprocess.check_output(
                ["pdftotext", "-layout", "-f", "10", "-l", "10", str(spec_pdf), "-"],
                text=True,
            )
        )
        p14 = _norm(
            subprocess.check_output(
                ["pdftotext", "-layout", "-f", "14", "-l", "14", str(spec_pdf), "-"],
                text=True,
            )
        )
        p15 = _norm(
            subprocess.check_output(
                ["pdftotext", "-layout", "-f", "15", "-l", "15", str(spec_pdf), "-"],
                text=True,
            )
        )
        assert "upgrade this IND-CPA secure PKE into an IND-CCA2 secure key encapsulation mechanism" in p14
        assert "Lemma 3.1 (SFO Transformation in RO Model [11])." in p15
        assert "Lemma 3.2 (SFO Transformation in QRO Model [11])." in p15
        assert "Apparently, by the above lemma, BAG-Loong.KEM transformed from the IND-CPA" in p15
        assert (
            "Since classical computers are special cases of quantum computers, "
            "the classical security reduction for IND-CPA security of BAG-Loong still holds in the quantum model"
        ) in p15
        assert "eCO.Ext" in p15
        l31 = p15.split("Lemma 3.1")[1].split("3.2 Security Analysis")[0]
        l32 = p15.split("Lemma 3.2")[1]
        assert "-CPA" in l31 and "q_D" not in l31 and "qD" not in l31
        assert "-CPA" in l32 and "IND-CCA" not in l32 and "q_D" not in l32 and "qD" not in l32
        assert "correct in the random oracle model." in l32
        l31_eq = l31.split("Adv")[1].split("where")[0]
        l32_eq = l32.split("Adv")[1].split("where")[0]
        assert "δ" not in l31_eq and "delta" not in l31_eq.lower()
        assert "δ" not in l32_eq and "delta" not in l32_eq.lower()
        assert re.search(r"q\s*j\s*[−-]\s*q\s*j", p10) is not None
        notes.append("kem-03-spec.pdf(pp.10,14-15)")

    if spec_md.is_file():
        md_txt = _norm(spec_md.read_text(encoding="utf-8", errors="replace"))
        assert "classical computers are special cases of quantum computers" in md_txt
        notes.append("kem-03-spec.md")

    return ", ".join(notes) if notes else "headers-only (spec files absent)"


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT
    rows = verify_headers(root)
    spec_note = verify_optional_spec(root)
    print(f"spec_anchors: {spec_note}")

    vacuous_sets: list[str] = []
    b128_val = 0.0
    b128_qstar = 0.0

    for name, c_sec, q_sec, m, k, salt_bits in rows:
        msg_bits = k * m
        # Lemma 3.2 QROM additive term: 4 * sqrt(d * t * (q_H + q_G) / |M|)
        # Evaluated at t = 1, q_G = 0, d = q_H = Q = 2^q_sec:
        log2_term = 2.0 + q_sec - 0.5 * msg_bits
        term_val = 2.0 ** log2_term
        log2_q_star = 0.5 * msg_bits - 2.0
        log2_q_star_two_oracles = 0.5 * msg_bits - 2.5
        log2_l31_rom = 1.0 + c_sec - msg_bits
        if log2_term >= 0.0:
            vacuous_sets.append(name)
        if name == "BAG-Loong-128":
            b128_val = term_val
            b128_qstar = log2_q_star
        print(
            f"  {name}: k={k}, m={m}, log2|M|={msg_bits}, salt={salt_bits}b, "
            f"targets=({c_sec}C,{q_sec}Q) | L3.2(d=q_H=2^{q_sec})=2^{log2_term:+.1f} ({term_val:.4f}), "
            f"vacuous>=2^{log2_q_star:.1f} (2-oracle 2^{log2_q_star_two_oracles:.1f}), "
            f"L3.1(2^{c_sec})=2^{log2_l31_rom:+.1f}"
        )

    assert vacuous_sets == ["BAG-Loong-128"], vacuous_sets
    assert math.isclose(b128_qstar, 68.5, rel_tol=0.0, abs_tol=1e-12)
    assert math.isclose(b128_val, 2.0 ** 11.5, rel_tol=1e-12)

    # Logical implication counterexample: C_adv <= Q_adv does NOT make C_adv <= eps imply Q_adv <= eps
    c_adv, q_adv, eps = 0.0, 1.0, 2.0 ** -80
    q_implies_c = (not (q_adv <= eps)) or (c_adv <= eps)
    c_implies_q = (not (c_adv <= eps)) or (q_adv <= eps)
    assert q_implies_c is True and c_implies_q is False

    # Clean parameter control: if k*m >= 166 bits, Lemma 3.2 term at d = q_H = 2^80 is <= 0.5 < 1
    clean_val = 2.0 ** (2.0 + 80.0 - 166.0 / 2.0)
    assert clean_val == 0.5

    print(
        f"PROOF-GAP {ID}: Lemmas 3.1-3.2 bound passive IND-CPA omitting q_D and delta, "
        f"Section 3.2 inverts classical-to-quantum implication, and Lemma 3.2 at Q=2^80 "
        f"is vacuous on BAG-Loong-128 (2^+11.5 = {b128_val:.1f} > 1, crossing 1 at 2^{b128_qstar:.1f})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
