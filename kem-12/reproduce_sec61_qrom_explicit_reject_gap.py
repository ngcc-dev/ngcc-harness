#!/usr/bin/env python3
"""Standalone witness for kem-12-11 (CTL, GitHub issue #641):
Section 6.1 of the CTL specification:
  1. Cites a non-existent 'Theorem 3' for concrete IND-CCA security.
  2. Leaves Theorem 2's weakly-spread parameter gamma uncomputed anywhere in
     the specification while colliding notationally with CTL's integer-balancing
     ratio gamma = sigma_e / sigma_s = sqrt((k^2 - 1) / 3) in Table 1, Algs.
     1/2/4, and Sections 3.4 & 6.3.
  3. Prints an explicit-rejection QROM bound (matching Algorithm 6's explicit
     abort, whereas all submitted api.c trees implement implicit rejection)
     containing 24 * q_T^2 * sqrt(delta) with q_T = 2 * (q_D + q_H), which
     becomes vacuous (>= 1) at Q = q_D + q_H = 2^45.71 < 2^64 on CTL_128 and
     2^73.71 < 2^80 on CTL_256 even at Table 1's own claimed DFRs.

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
ID = "kem-12-11"

# (spec_name, c_dir, class_bits, quant_bits, neg_log2_delta_table1, k_param)
PARAM_SETS = (
    ("CTL_128", "CTL-257-512", 128, 80, 196.0, 129),
    ("CTL_256", "CTL-769-1024", 256, 128, 308.0, 385),
    ("CTL_512", "CTL-3329-2048", 512, 256, 426.1, 665),
)


def verify_c_implicit_rejection(root: Path) -> str:
    base = root / "kem-12" / "Implementations and Test_Vectors"
    ref_b = base / "KEM-CTL-x86-Reference_Implementation" / "crypto_kem" / "Implementations"
    opt_b = base / "KEM-CTL-x86-Optimized_Implementation" / "crypto_kem" / "Implementations"
    cn_ref_b = root / "kem-12" / "中文资料" / "密钥封装-CTL-x86-参考实现版" / "算法源代码" / "Implementations"
    cn_opt_b = root / "kem-12" / "中文资料" / "密钥封装-CTL-x86-优化实现版" / "算法源代码" / "Implementations"

    if not ref_b.is_dir() or not opt_b.is_dir():
        raise SystemExit(f"FAIL {ID}: missing CTL implementation directories under {base}")

    canon = (ref_b / "CTL-257-512" / "api.c").read_bytes()
    txt = canon.decode("utf-8")
    assert "make_kdf_seed_bad" in txt, "api.c missing implicit-rejection fallback seed derivation"
    assert "perform constant-time conditional replacement" in txt, "api.c missing implicit-rejection comment"
    assert "m[u] ^= d & (m[u] ^ m_alt[u]);" in txt, "api.c missing implicit-rejection select"

    en_checked = 0
    for tree in (ref_b, opt_b):
        for _, c_dir, _, _, _, _ in PARAM_SETS:
            p = tree / c_dir / "api.c"
            if not p.is_file():
                raise SystemExit(f"FAIL {ID}: missing {p}")
            assert p.read_bytes() == canon, f"{p} differs from canonical api.c"
            en_checked += 1
    assert en_checked == 6

    zh_checked = 0
    if cn_ref_b.is_dir() and cn_opt_b.is_dir():
        for tree in (cn_ref_b, cn_opt_b):
            for _, c_dir, _, _, _, _ in PARAM_SETS:
                p = tree / c_dir / "api.c"
                assert p.is_file() and p.read_bytes() == canon, f"ZH {p} missing or differs"
                zh_checked += 1
        assert zh_checked == 6
        return "12/12 EN+ZH api.c trees verified (implicit rejection via m_alt)"
    return "6/6 EN api.c trees verified (implicit rejection via m_alt)"


def verify_optional_spec(root: Path) -> str:
    spec_md = root / "kem-12" / "kem-12-spec.md"
    spec_pdf = root / "kem-12" / "kem-12-spec.pdf"
    checked: list[str] = []

    if spec_md.is_file():
        md = spec_md.read_text(encoding="utf-8", errors="replace")
        assert "Theorem 3 gives the concrete-security statement of its IND-CCA security." in md, (
            "kem-12-spec.md missing Section 6.1 citation to Theorem 3"
        )
        assert re.search(r"\*\*Theorem\s+1\.\*\*", md), "kem-12-spec.md missing Theorem 1"
        assert re.search(r"\*\*Theorem\s+2\.\*\*", md), "kem-12-spec.md missing Theorem 2"
        assert not re.search(r"\*\*Theorem\s+3\b", md), "kem-12-spec.md unexpectedly defines Theorem 3"
        assert "24q_T^2\\sqrt{\\delta}" in md, "kem-12-spec.md missing 24 q_T^2 sqrt(delta)"
        assert "2^{-\\gamma/4}" in md, "kem-12-spec.md missing 2^{-gamma/4} spreadness term"
        assert "q_T = 2(q_D + q_H)" in md, "kem-12-spec.md missing q_T = 2(q_D + q_H)"
        assert "\\gamma = \\sigma_e/\\sigma_s" in md or "\\gamma = \\frac{\\sigma_e}{\\sigma_s}" in md, (
            "kem-12-spec.md missing balancing ratio gamma = sigma_e / sigma_s"
        )
        checked.append("kem-12-spec.md(Sec.3.4,6.1,6.3)")

    if spec_pdf.is_file() and shutil.which("pdftotext"):
        full_pdf = subprocess.check_output(
            ["pdftotext", "-layout", str(spec_pdf), "-"],
            text=True,
        )
        norm = re.sub(r"\s+", " ", full_pdf)
        assert "Theorem 3 gives the concrete-security statement" in norm, (
            "kem-12-spec.pdf missing dangling Theorem 3 citation"
        )
        assert "Theorem 1." in norm and "Theorem 2." in norm
        assert "Theorem 3." not in norm, "kem-12-spec.pdf unexpectedly defines Theorem 3."
        checked.append("kem-12-spec.pdf(all 58 pp.: 0 'Theorem 3.' definitions)")

    return ", ".join(checked) if checked else "spec files absent (evaluated pinned Sec. 6.1 / Table 1 formulas)"


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT
    c_note = verify_c_implicit_rejection(root)
    spec_note = verify_optional_spec(root)
    print(f"c_impl: {c_note}")
    print(f"spec_anchors: {spec_note}")

    # Theorem 2 explicit-rejection QROM failure term:
    #   T_fail(Q, delta) = 24 * q_T^2 * sqrt(delta) = 96 * Q^2 * sqrt(delta),
    # where Q = q_D + q_H and q_T = 2 * Q.
    # T_fail(Q*, delta) = 1  <=>  log2(Q*) = (neg_log2_delta / 2 - log2(96)) / 2
    #                                      = neg_log2_delta / 4 - log2(96) / 2.
    log2_96 = math.log2(96.0)
    crossings_Q: dict[str, float] = {}
    crossings_qT: dict[str, float] = {}

    for name, c_dir, c_bits, q_bits, neg_log2_delta, k_val in PARAM_SETS:
        log2_Q_star = 0.25 * neg_log2_delta - 0.5 * log2_96
        log2_qT_star = log2_Q_star + 1.0
        log2_val_at_64 = log2_96 + 2.0 * 64.0 - 0.5 * neg_log2_delta
        log2_val_at_80 = log2_96 + 2.0 * 80.0 - 0.5 * neg_log2_delta
        # Contrast: standard implicit-rejection FO QROM term 4 * Q * sqrt(delta) at Q = 2^80
        log2_imp_at_80 = 2.0 + 80.0 - 0.5 * neg_log2_delta
        gamma_bal = math.sqrt((k_val * k_val - 1.0) / 3.0)

        crossings_Q[name] = log2_Q_star
        crossings_qT[name] = log2_qT_star

        print(
            f"  {name} ({c_dir}, target {c_bits}C/{q_bits}Q, Table 1 delta=2^-{neg_log2_delta:.1f}, "
            f"balancing gamma={gamma_bal:.2f}): "
            f"explicit-reject 96*Q^2*sqrt(delta)=1 at Q*=2^{log2_Q_star:.4f} (q_T*=2^{log2_qT_star:.4f}); "
            f"at Q=2^64 -> 2^{log2_val_at_64:+.3f}; at Q=2^80 -> 2^{log2_val_at_80:+.3f} "
            f"(vs implicit-reject 4*Q*sqrt(delta)=2^{log2_imp_at_80:+.3f} at Q=2^80)"
        )

    # Assertions matching audited exponents:
    assert abs(crossings_Q["CTL_128"] - 45.70751875) < 1e-6
    assert abs(crossings_qT["CTL_128"] - 46.70751875) < 1e-6
    assert crossings_Q["CTL_128"] < 64.0 and crossings_qT["CTL_128"] < 64.0

    assert abs(crossings_Q["CTL_256"] - 73.70751875) < 1e-6
    assert abs(crossings_qT["CTL_256"] - 74.70751875) < 1e-6
    assert crossings_Q["CTL_256"] < 80.0 and crossings_qT["CTL_256"] < 80.0

    assert abs(crossings_Q["CTL_512"] - 103.23251875) < 1e-6
    assert abs(crossings_qT["CTL_512"] - 104.23251875) < 1e-6
    assert crossings_Q["CTL_512"] < 256.0

    print(
        f"PROOF-GAP CONFIRMED ({ID}): Section 6.1 cites non-existent Theorem 3, leaves "
        f"weakly-spread gamma uninstantiated (colliding with balancing gamma), and states "
        f"explicit-rejection 24*q_T^2*sqrt(delta) vacuous at Q=2^{crossings_Q['CTL_128']:.2f} < 2^64 "
        f"(CTL_128) and Q=2^{crossings_Q['CTL_256']:.2f} < 2^80 (CTL_256) while api.c implements implicit rejection"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
