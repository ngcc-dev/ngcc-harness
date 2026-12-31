#!/usr/bin/env python3
"""Standalone witness for kem-04-12 (BAG-Piglet): Lemmas 3.1-3.2 IND-CPA vs IND-CCA2
proof gap, inverted classical-to-quantum implication in Section 3.1, and Lemma 3.2
QROM bound vacuity at BAG-Piglet-128's 80-bit quantum target (both nominally and
under kem-04-9's 5-bit plaintext truncation).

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
ID = "kem-04-12"

PARAM_SETS = (
    ("bag_piglet128", 128, 80, 47, 3, 16),
    ("bag_piglet256", 256, 128, 79, 4, 16),
    ("bag_piglet384", 384, 192, 103, 4, 16),
    ("bag_piglet512", 512, 256, 131, 4, 16),
)


def _norm(text: str) -> str:
    text = re.sub(r"-\s+", "", text)
    return re.sub(r"\s+", " ", text)


def verify_headers(root: Path) -> list[tuple[str, int, int, int, int, int]]:
    impl_base = root / "kem-04" / "Implementations"
    if not impl_base.is_dir():
        raise SystemExit(f"FAIL {ID}: missing {impl_base}")
    rows: list[tuple[str, int, int, int, int, int]] = []
    for name, c_sec, q_sec, exp_m, exp_k, exp_salt in PARAM_SETS:
        for fam in ("Reference_Implementation", "Optimized_Implementation"):
            hdr = impl_base / fam / name / "src" / "scheme" / "parameters.h"
            ffi = impl_base / fam / name / "src" / "ffi" / "ffi_vec.c"
            if not hdr.is_file() or not ffi.is_file():
                raise SystemExit(f"FAIL {ID}: missing {hdr} or {ffi}")
            txt = hdr.read_text(encoding="utf-8")
            m = int(re.search(r"#define\s+PARAM_M\s+(\d+)", txt).group(1))
            k = int(re.search(r"#define\s+PARAM_K\s+(\d+)", txt).group(1))
            salt_b = int(re.search(r"#define\s+PARAMS_SALT_SIZE\s+(\d+)", txt).group(1))
            sec = int(re.search(r"#define\s+PARAM_SECURITY\s+(\d+)", txt).group(1))
            assert (m, k, salt_b, sec) == (exp_m, exp_k, exp_salt, c_sec), (fam, name, m, k, salt_b, sec)
            # Confirm kem-04-9 5-bit plaintext mask in message_random2
            assert "o[size - 1] &= 0x07;" in ffi.read_text(encoding="utf-8")
        rows.append((name, c_sec, q_sec, exp_m, exp_k, exp_salt * 8))
    return rows


def verify_optional_spec(root: Path) -> str:
    spec_pdf = root / "kem-04" / "kem-04-spec.pdf"
    spec_md = root / "kem-04" / "kem-04-spec.md"
    notes: list[str] = []

    if spec_pdf.is_file() and shutil.which("pdftotext"):
        sha = hashlib.sha256(spec_pdf.read_bytes()).hexdigest()
        assert sha.startswith("f38c754a"), f"unexpected PDF SHA-256: {sha}"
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
        p14_15 = p14 + " " + p15
        assert "Lemma 3.1 (SFO Transformation in RO Model [10])." in p14_15
        assert "Lemma 3.2 (SFO Transformation in QRO Model [10])." in p15
        assert "Apparently, by the above lemma, BAG-Piglet.KEM transformed from the IND-CPA" in p15
        assert (
            "Since classical computers are special cases of quantum computers, "
            "the aforementioned reduction naturally holds in the quantum model."
        ) in p15
        assert "eCO.Ext" in p15
        l31 = p14_15.split("Lemma 3.1")[1].split("Apparently,")[0]
        l32 = p15.split("Lemma 3.2")[1].split("3.2 Security Analysis")[0]
        assert "-CPA" in l31 and "IND-CCA" not in l31 and "q_D" not in l31 and "qD" not in l31
        assert "-CPA" in l32 and "IND-CCA" not in l32 and "q_D" not in l32 and "qD" not in l32
        assert "correct in the random oracle model." in l32
        l31_eq = l31.split("Adv")[1].split("where")[0]
        l32_eq = l32.split("Adv")[1].split("where")[0]
        assert "δ" not in l31_eq and "delta" not in l31_eq.lower()
        assert "δ" not in l32_eq and "delta" not in l32_eq.lower()
        assert re.search(r"q\s*j\s*[−-]\s*q\s*j", p10) is not None
        notes.append("kem-04-spec.pdf(pp.10,14-15)")

    if spec_md.is_file():
        md_txt = _norm(spec_md.read_text(encoding="utf-8", errors="replace"))
        assert "classical computers are special cases of quantum computers" in md_txt
        notes.append("kem-04-spec.md")

    return ", ".join(notes) if notes else "headers-only (spec files absent)"


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT
    rows = verify_headers(root)
    spec_note = verify_optional_spec(root)
    print(f"spec_anchors: {spec_note} (verified all 8 Reference/Optimized trees)")

    vacuous_sets: list[str] = []
    p128_nom_val = 0.0
    p128_eff_val = 0.0

    for name, c_sec, q_sec, m, k, salt_bits in rows:
        msg_bits = k * m
        eff_bits = msg_bits - 5  # kem-04-9 5-bit truncation in message_random2
        log2_nom = 2.0 + q_sec - 0.5 * msg_bits
        log2_eff = 2.0 + q_sec - 0.5 * eff_bits
        qstar_nom = 0.5 * msg_bits - 2.0
        qstar_eff = 0.5 * eff_bits - 2.0
        if log2_nom >= 0.0:
            vacuous_sets.append(name)
        if name == "bag_piglet128":
            p128_nom_val = 2.0 ** log2_nom
            p128_eff_val = 2.0 ** log2_eff
        print(
            f"  {name}: k={k}, m={m}, log2|M|={msg_bits} ({eff_bits} eff. w/ kem-04-9), salt={salt_bits}b, "
            f"targets=({c_sec}C,{q_sec}Q) | L3.2(d=q_H=2^{q_sec})=2^{log2_nom:+.1f} "
            f"(vacuous>=2^{qstar_nom:.1f}; eff. 2^{log2_eff:+.1f}, vacuous>=2^{qstar_eff:.1f})"
        )

    assert vacuous_sets == ["bag_piglet128"], vacuous_sets
    assert math.isclose(p128_nom_val, 2.0 ** 11.5, rel_tol=1e-12)
    assert math.isclose(p128_eff_val, 16384.0, rel_tol=1e-12)

    # Logical implication counterexample & clean control
    c_adv, q_adv, eps = 0.0, 1.0, 2.0 ** -80
    assert ((not (q_adv <= eps)) or (c_adv <= eps)) is True
    assert ((not (c_adv <= eps)) or (q_adv <= eps)) is False
    assert 2.0 ** (2.0 + 80.0 - 166.0 / 2.0) == 0.5

    print(
        f"PROOF-GAP {ID}: Lemmas 3.1-3.2 bound passive IND-CPA omitting q_D and delta, "
        f"Section 3.1 inverts classical-to-quantum implication, and Lemma 3.2 at Q=2^80 "
        f"is vacuous on bag_piglet128 (2^+11.5 = {p128_nom_val:.1f} > 1 crossing 1 at 2^68.5, "
        f"or 2^+14.0 = {p128_eff_val:.0f} crossing 1 at 2^66.0 with kem-04-9)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
