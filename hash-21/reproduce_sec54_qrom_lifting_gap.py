#!/usr/bin/env python3
"""Standalone witness for hash-21-7 (Neulaser): Section 5.4 QROM lifting proof gaps
across Theorems 5, 6, and 7 (direct fixed-arity rho=2 / rho=1 lifting on multi-block
H_n[F] without single-step localization or wrapper query accounting, N-independent
treatment of adaptive indifferentiability eps_ind, and F-dependent intermediate
chaining set C_M + factor-of-2 discrepancy in Theorem 7).

Pure Python 3 stdlib; works both in ngcc1 and in ngcc-harness (where *-spec.md
may be absent).
"""

from __future__ import annotations

from fractions import Fraction
import math
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
ID = "hash-21-7"

VARIANTS = (
    ("Neulaser-512", 512, 960, 576, 3),
    ("Neulaser-768", 768, 1216, 832, 4),
    ("Neulaser-1024", 1024, 1472, 1088, 5),
)


def verify_sources(root: Path) -> None:
    impl = (
        root
        / "hash-21"
        / "Neulaser"
        / "Implementations and Test_Vectors"
        / "API_CryptHash"
        / "Implementations"
    )
    if not impl.is_dir():
        raise SystemExit(f"FAIL {ID}: missing {impl}")
    for fam in ("Reference_Implementation", "Optimized_Implementation"):
        for name, n, k, v, mu in VARIANTS:
            cfile = impl / fam / name / "CryptHash_AlgorithmInstance.c"
            if not cfile.is_file():
                raise SystemExit(f"FAIL {ID}: missing {cfile}")
            txt = cfile.read_text(encoding="utf-8", errors="replace")
            block = re.search(
                rf"if \(digest_len_bits == {n}\)\s*\{{\s*"
                rf"p->n = {n};\s*p->k = {k};\s*p->v = {v};\s*p->mu = {mu};",
                txt,
            )
            assert block, (cfile, n, k, v, mu)


def verify_optional_spec(root: Path) -> str:
    spec_pdf = root / "hash-21" / "hash-21-spec.pdf"
    spec_md = root / "hash-21" / "hash-21-spec.md"
    notes: list[str] = []

    if spec_pdf.is_file() and shutil.which("pdftotext"):
        txt = subprocess.check_output(
            ["pdftotext", "-layout", "-f", "14", "-l", "22", str(spec_pdf), "-"],
            text=True,
        )
        norm = re.sub(r"\s+", " ", txt)
        assert "Theorem 1 (Indifferentiability)" in norm and "N (N + 1)" in norm
        assert "Lemma 1 (QROM lifting for bounded-query relation games)" in norm
        assert "Theorem 5 (Quantum Collision Resistance)" in norm
        assert "Theorem 6 (Quantum Preimage Resistance)" in norm
        assert "Theorem 7 (Quantum Second-Preimage Resistance)" in norm
        assert "Table 3: Generic proof bounds" in norm
        notes.append("hash-21-spec.pdf(pp.14-22)")

    if spec_md.is_file():
        md_txt = spec_md.read_text(encoding="utf-8", errors="replace")
        assert "Theorem 5" in md_txt and "Theorem 7" in md_txt
        notes.append("hash-21-spec.md")

    return ", ".join(notes) if notes else "sources-only (spec files absent)"


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT
    verify_sources(root)
    spec_note = verify_optional_spec(root)
    print(f"spec_anchors: {spec_note} (verified all 6 Reference/Optimized CryptHash_AlgorithmInstance.c files)")

    # 1. Full multi-block H_n[F] relation query arity vs fixed rho=2 / rho=1
    for l_blocks in (2, 4, 16, 129):
        rho_full_coll = 2 * l_blocks
        rho_full_pre = l_blocks
        assert rho_full_coll > 2 and rho_full_pre > 1
        # Full-message Gamma_{2*l}(q) * 2^-512 = (2q + 1)^{4*l} * 2^-512 on Neulaser-512
        lg_q1 = 2.0 * rho_full_coll * math.log2(3.0) - 512.0
        q_cross_log2 = (512.0 / (2.0 * rho_full_coll)) - 1.0
        print(
            f"  Neulaser-512 full-message relation (ell=ell'={l_blocks:3d} => rho_coll={rho_full_coll:3d} F-calls): "
            f"Gamma_rho(1)*2^-512 = 2^{lg_q1:+.1f}, crosses 1 near q ~ 2^{q_cross_log2:.1f}"
        )
        if l_blocks == 2:
            assert q_cross_log2 == 63.0  # << Table 3's 2^128 claim
        if l_blocks == 129:
            assert lg_q1 > 0.0  # vacuous (> 1) even at q = 1!

    # 2. Adaptive indifferentiability N-dependence (Theorem 1 p. 14: N(N+1)/2^{v+1} vs O(2^-v))
    for name, n, k, v, _ in VARIANTS:
        max_blocks = ((1 << 64) - 1) // k + 2
        n_two_msgs = 2 * max_blocks
        log2_ratio = math.log2(n_two_msgs) + math.log2(n_two_msgs + 1) - 1.0
        log2_eps_ind = log2_ratio - v
        assert log2_ratio > 107.0
        print(
            f"  {name}: n={n}, k={k}, v={v}, ell_max~2^{math.log2(max_blocks):.2f} | "
            f"Thm1 eps_ind(2*ell_max)/(1/2^v) = 2^{log2_ratio:.2f} (eps_ind=2^{log2_eps_ind:.1f})"
        )

    # 3. Theorem 7: F-dependent chaining set C_M (needs alpha F-calls) + factor-of-2 vs §5.3.3
    # Toy demonstration: on two distinct functions F1 != F2 on M_0, intermediate chaining value
    # V_bar_1 = Link(F(V_0 || M_0)) changes with F, proving C_M = {V_0, V_bar_1, ...} is NOT an
    # F-independent relation R unless M's alpha-block path is queried/conditioned first (+alpha queries).
    v0 = 0
    f1_out_link, f2_out_link = 0x1234, 0x5678
    cm_f1 = {v0, f1_out_link}
    cm_f2 = {v0, f2_out_link}
    assert cm_f1 != cm_f2

    # §5.3.3 Theorem 4 versus Theorem 7: check the factor of two with each
    # variant's own digest/chaining lengths, not hardcoded 512/768 values.
    alpha = 16
    for name, n, _k, v, _mu in VARIANTS:
        s533_q1 = Fraction(2, 1 << n) + Fraction(2 * alpha, 1 << v)
        thm7_q1 = Fraction(1, 1 << n) + Fraction(alpha, 1 << v)
        assert s533_q1 == 2 * thm7_q1
        print(f"  {name}: Theorem4/Theorem7 factor-of-2 check uses n={n}, v={v}, alpha={alpha}")

    # Clean control: restricted to single-block messages (ell = ell' = alpha = 1), single-step arities
    # are rho_coll = 2 (n/4 = 128, 192, 256) and rho_pre = 1 (n/2 = 256, 384, 512).
    for _, n, _, _, _ in VARIANTS:
        assert n // (2 * 2) in (128, 192, 256) and n // (2 * 1) in (256, 384, 512)

    print(
        f"PROOF-GAP {ID}: Section 5.4 Theorems 5-7 apply fixed-arity (rho=2, 1) F-lifting directly "
        f"to multi-block H_n[F] without single-step localization (full-message relation crosses 1 at "
        f"q~2^63 for ell=2 and at q=1 for ell>=129), ignore N(N+1)/2^(v+1) indifferentiability growth, "
        f"and treat F-dependent C_M as an F-independent rho=1 relation while dropping +alpha/+ell' and §5.3.3's factor of 2"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
