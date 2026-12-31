#!/usr/bin/env python3
"""Standalone witness for kem-16-7 (HARE): Section 7.1 Theorem 8 reduction failure
from 3-QCSD to UQCSD (destruction of quasi-cyclic systematic structure, HP instead
of HP^-1 with omitted output unpermutation, non-integer (2w_0+w_1)/3 = 967/3 at
HARE-512, and 28.2-61.4-bit Pr(B) tightness loss).

Pure Python 3 stdlib; works both in ngcc1 and in ngcc-harness (where *-spec.md
may be absent).
"""

from __future__ import annotations

import math
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
ID = "kem-16-7"

SHIPPED_SETS = (
    ("HARE-128", 20899, 79, 145),
    ("HARE-256", 52379, 131, 224),
    ("HARE-384", 104869, 193, 361),
    ("HARE-512", 173981, 259, 449),
)


def log2_comb(n: int, k: int) -> float:
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)) / math.log(2.0)


def verify_headers(root: Path) -> None:
    impl = root / "kem-16" / "Implementations and Test_Vectors" / "Implementations"
    if not impl.is_dir():
        raise SystemExit(f"FAIL {ID}: missing {impl}")
    checked = 0
    for fam, sub in (
        ("Reference_Implementation", "kr"),
        ("Optimized_Implementation", "kr"),
        ("Additional_Implementation", "kr-arm-sve"),
    ):
        for name, exp_n, exp_w0, exp_w1 in SHIPPED_SETS:
            hdr = impl / fam / name / sub / "parameters.h"
            if not hdr.is_file():
                raise SystemExit(f"FAIL {ID}: missing {hdr}")
            txt = hdr.read_text(encoding="utf-8")
            n = int(re.search(r"#define\s+PARAM_N\s+(\d+)", txt).group(1))
            w = int(re.search(r"#define\s+PARAM_OMEGA\s+(\d+)", txt).group(1))
            wr = int(re.search(r"#define\s+PARAM_OMEGA_R\s+(\d+)", txt).group(1))
            we = int(re.search(r"#define\s+PARAM_OMEGA_E\s+(\d+)", txt).group(1))
            assert (n, w, wr, we) == (exp_n, exp_w0, exp_w0, exp_w1), (hdr, n, w, wr, we)
            checked += 1
    assert checked == 12


def verify_optional_spec(root: Path) -> str:
    spec_pdf = root / "kem-16" / "kem-16-spec.pdf"
    spec_md = root / "kem-16" / "kem-16-spec.md"
    notes: list[str] = []

    if spec_pdf.is_file() and shutil.which("pdftotext"):
        p15_17 = subprocess.check_output(
            ["pdftotext", "-layout", "-f", "15", "-l", "17", str(spec_pdf), "-"],
            text=True,
        )
        norm = re.sub(r"\s+", " ", p15_17)
        assert "Theorem 8." in norm and "UQCSD" in norm and "3-QCSD" in norm
        assert "Definition 13" in norm and "Theorem 9." in norm
        notes.append("kem-16-spec.pdf(pp.15-17)")

    if spec_md.is_file():
        md_txt = spec_md.read_text(encoding="utf-8", errors="replace")
        assert "Theorem 8" in md_txt and "UQCSD" in md_txt
        notes.append("kem-16-spec.md")

    return ", ".join(notes) if notes else "headers-only (spec files absent)"


def is_circulant(block: list[list[int]]) -> bool:
    n = len(block)
    row0 = block[0]
    return all(block[r][c] == row0[(c - r) % n] for r in range(1, n) for c in range(n))


def is_uqcsd_matrix(mat: list[list[int]]) -> bool:
    n = len(mat) // 2
    for r in range(n):
        for c in range(2 * n):
            if mat[r][c] != (1 if c == r else 0):
                return False
            if mat[n + r][c] != (1 if c == n + r else 0):
                return False
    b02 = [row[2 * n : 3 * n] for row in mat[:n]]
    b12 = [row[2 * n : 3 * n] for row in mat[n:]]
    return is_circulant(b02) and is_circulant(b12)


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT
    verify_headers(root)
    spec_note = verify_optional_spec(root)
    print(f"spec_anchors: {spec_note} (verified all 12 Reference/Optimized/Additional parameters.h)")

    # 1. Algebraic check on systematic double-circulant 3-QCSD at n = 7
    rng = random.Random(20261231)
    n = 7
    h1 = [1, 0, 1, 1, 0, 0, 1]
    h2 = [0, 1, 1, 0, 1, 0, 1]
    mat_h = [[0] * (3 * n) for _ in range(2 * n)]
    for r in range(n):
        mat_h[r][r] = 1
        mat_h[n + r][n + r] = 1
        for c in range(n):
            mat_h[r][2 * n + c] = h1[(c - r) % n]
            mat_h[n + r][2 * n + c] = h2[(c - r) % n]
    assert is_uqcsd_matrix(mat_h)

    e_bal = [1, 1, 0, 0, 0, 0, 0] + [0, 1, 1, 0, 0, 0, 0] + [0, 0, 1, 1, 0, 0, 0]
    syn = [sum(mat_h[r][j] & e_bal[j] for j in range(3 * n)) & 1 for r in range(2 * n)]

    trials = 1000
    hp_qc_ok = 0
    hpinv_qc_ok = 0
    hp_syn_ok = 0
    hpinv_syn_ok = 0

    for _ in range(trials):
        perm = list(range(3 * n))
        rng.shuffle(perm)
        inv_perm = [0] * (3 * n)
        for i, p in enumerate(perm):
            inv_perm[p] = i
        # (P e)_i = e_{perm[i]} => (H P)_{r, c} = H_{r, inv_perm[c]}, (H P^-1)_{r, c} = H_{r, perm[c]}
        pe = [e_bal[perm[i]] for i in range(3 * n)]
        hp = [[mat_h[r][inv_perm[c]] for c in range(3 * n)] for r in range(2 * n)]
        hpinv = [[mat_h[r][perm[c]] for c in range(3 * n)] for r in range(2 * n)]

        if is_uqcsd_matrix(hp):
            hp_qc_ok += 1
        if is_uqcsd_matrix(hpinv):
            hpinv_qc_ok += 1
        if [sum(hp[r][c] & pe[c] for c in range(3 * n)) & 1 for r in range(2 * n)] == syn:
            hp_syn_ok += 1
        if [sum(hpinv[r][c] & pe[c] for c in range(3 * n)) & 1 for r in range(2 * n)] == syn:
            hpinv_syn_ok += 1

    # Also verify that NO block-circulant permutation in S_3 wr Z_n^3 can map balanced (2,2,2) to unbalanced (1,4,1)
    unbalanced_hits = 0
    for blk_p in ((0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0)):
        for s0 in range(n):
            for s1 in range(n):
                for s2 in range(n):
                    blocks = [e_bal[:n], e_bal[n : 2 * n], e_bal[2 * n :]]
                    shifts = (s0, s1, s2)
                    mapped = [
                        [blocks[blk_p[b]][(i - shifts[b]) % n] for i in range(n)]
                        for b in range(3)
                    ]
                    if tuple(sum(b) for b in mapped) == (1, 4, 1):
                        unbalanced_hits += 1

    assert hp_qc_ok == 0 and hpinv_qc_ok == 0
    assert hp_syn_ok < 20 and hpinv_syn_ok == trials
    assert unbalanced_hits == 0
    print(
        f"  toy 3-QCSD (n={n}, {trials} trials): QC_preserved(HP)={hp_qc_ok}/{trials}, "
        f"(HP)(Pe)==s: {hp_syn_ok}/{trials}, (HP^-1)(Pe)==s: {hpinv_syn_ok}/{trials}, "
        f"block-circulant (2,2,2)->(1,4,1) hits={unbalanced_hits}"
    )

    # 2. Shipped HARE parameter checks: (2 w_0 + w_1) mod 3 and log2 Pr(B)
    rems: dict[str, int] = {}
    losses: list[float] = []
    for name, param_n, w0, w1 in SHIPPED_SETS:
        tot = 2 * w0 + w1
        rem = tot % 3
        lg_pr_b = 2.0 * log2_comb(param_n, w0) + log2_comb(param_n, w1) - log2_comb(3 * param_n, tot)
        rems[name] = rem
        losses.append(-lg_pr_b)
        print(
            f"  {name}: n={param_n}, w0={w0}, w1={w1}, 2w0+w1={tot} (mod 3 = {rem}), "
            f"log2(Pr(B))={lg_pr_b:.2f} bits"
        )

    assert rems["HARE-512"] == 1
    assert 28.1 < losses[0] < 28.3 and 61.3 < losses[3] < 61.5

    print(
        f"PROOF-GAP {ID}: Theorem 8 random 3n x 3n permutation destroys QC structure "
        f"({hp_qc_ok}/{trials}), multiplies HP instead of HP^-1 ({hp_syn_ok}/{trials} vs "
        f"{hpinv_syn_ok}/{trials}), gives non-integer (2w0+w1)/3 = 967/3 at HARE-512, "
        f"and loses {losses[0]:.2f}-{losses[-1]:.2f} bits via Pr(B)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
