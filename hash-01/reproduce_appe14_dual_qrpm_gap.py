#!/usr/bin/env python3
"""Standalone witness for hash-01-6 (AFS-TrEDM): Appendix E.14 / Theorem E-7 QROM
proof gaps (unproved multi-block-to-single-core quantum localization, invalid
sequential full-permutation conditioning on dual QRPM (g, h) verified exhaustively
on a finite toy permutation model, and p. 74's (h/4, h/8, h/8) typo) plus exact
comparison of Theorem 1 (p. 34) vs Theorem E-1 (p. 69).

Pure Python 3 stdlib; works both in ngcc1 and in ngcc-harness (where *-spec.md
may be absent).
"""

from __future__ import annotations

import itertools
import math
from pathlib import Path
import random
import shutil
import subprocess
import sys
import unicodedata


ROOT = Path(__file__).resolve().parent.parent
ID = "hash-01-6"

TIERS = (
    ("AFS-TrEDM-512", 512, 1024, 576, 1600),
    ("AFS-TrEDM-768", 768, 768, 832, 1600),
    ("AFS-TrEDM-1024", 1024, 512, 1088, 1600),
)


def verify_sources(root: Path) -> None:
    ref = root / "hash-01" / "AFS-TrEDM" / "Implementations" / "Reference_Implementation"
    if not ref.is_dir():
        raise SystemExit(f"FAIL {ID}: missing {ref}")
    for name, _, _, _, _ in TIERS:
        tredm = ref / name / "afs_tredm.c"
        if not tredm.is_file():
            raise SystemExit(f"FAIL {ID}: missing {tredm}")
        txt = tredm.read_text(encoding="utf-8")
        # Confirm C_{g,h}(X) = h(g(X) xor E_S(P_S(X))): g, mid-capacity feed-forward, then h
        assert "afs_p1600_g(A);" in txt and "A[cap_start + i] ^= saved_capacity[i];" in txt and "afs_p1600_h(A);" in txt


def verify_optional_spec(root: Path) -> str:
    spec_pdf = root / "hash-01" / "hash-01-spec.pdf"
    spec_md = root / "hash-01" / "hash-01-spec.md"
    notes: list[str] = []

    if spec_pdf.is_file() and shutil.which("pdftotext"):
        p34 = unicodedata.normalize(
            "NFKC",
            subprocess.check_output(
                ["pdftotext", "-layout", "-f", "34", "-l", "34", str(spec_pdf), "-"],
                text=True,
            ),
        )
        p69 = subprocess.check_output(
            ["pdftotext", "-layout", "-f", "69", "-l", "69", str(spec_pdf), "-"],
            text=True,
        )
        p74 = unicodedata.normalize(
            "NFKC",
            subprocess.check_output(
                ["pdftotext", "-layout", "-f", "73", "-l", "74", str(spec_pdf), "-"],
                text=True,
            ),
        )
        assert "Theorem 1" in p34 and "2lmax" in p34
        assert "Theorem E-1" in p69
        assert "Theorem E-7" in p74 and "(h/4, h/8, h/8)" in p74
        notes.append("hash-01-spec.pdf(pp.34,69,73-74)")

    if spec_md.is_file():
        md_txt = unicodedata.normalize("NFKC", spec_md.read_text(encoding="utf-8", errors="replace"))
        assert "Theorem E-7" in md_txt
        notes.append("hash-01-spec.md")

    return ", ".join(notes) if notes else "sources-only (spec files absent)"


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT
    verify_sources(root)
    spec_note = verify_optional_spec(root)
    print(f"spec_anchors: {spec_note} (verified Reference AFS-TrEDM-{{512,768,1024}}/afs_tredm.c)")

    # 1. Exhaustive finite dual-permutation toy check refuting global-g conditioning:
    #    Toy parameters: b = 3 (N = 8, all 8! = 40,320 permutations g and all 8! = 40,320 h),
    #    r = 1, c = 2, d = 2 -> claimed conditional 1-witness bound delta_coll = 1/2^d + 2/2^c = 0.75 < 1.
    #    For AFS-TrEDM core C_{g,h}(X) = h(V_g(X)) with V_g(X) = g(X) ^ E_S(P_S(X)):
    #    whenever g has X != X' with V_g(X) == V_g(X'), h(V_g(X)) == h(V_g(X')) holds identically
    #    for EVERY permutation h (conditional probability = 1.0 > 0.75, with 0 h-queries!).
    b_toy, r_toy, c_toy, d_toy = 3, 1, 2, 2
    n_states = 1 << b_toy
    cap_mask = ((1 << c_toy) - 1) << r_toy  # 0b110
    claimed_bound_toy = (2.0 ** -d_toy) + 2.0 * (2.0 ** -c_toy)  # 0.75

    total_g = 0
    g_with_prob1_pair = 0
    first_bad_g = None
    first_pair = None

    for g in itertools.permutations(range(n_states)):
        total_g += 1
        seen_v: dict[int, int] = {}
        hit_pair = None
        for x in range(n_states):
            v = g[x] ^ (x & cap_mask)
            if v in seen_v:
                hit_pair = (seen_v[v], x)
                break
            seen_v[v] = x
        if hit_pair is not None:
            g_with_prob1_pair += 1
            if first_bad_g is None:
                first_bad_g = g
                first_pair = hit_pair

    assert total_g == 40320 and g_with_prob1_pair == 38912
    assert first_bad_g is not None and first_pair is not None
    x0, x1 = first_pair
    # Verify across ALL 8! = 40,320 permutations h that conditional collision probability on first_bad_g is 1.0
    h_wins = 0
    for h in itertools.permutations(range(n_states)):
        y0 = (h[first_bad_g[x0] ^ (x0 & cap_mask)] >> r_toy) & ((1 << d_toy) - 1)
        y1 = (h[first_bad_g[x1] ^ (x1 & cap_mask)] >> r_toy) & ((1 << d_toy) - 1)
        if y0 == y1:
            h_wins += 1
    cond_prob_h = h_wins / 40320.0
    avg_opt_prob = g_with_prob1_pair / float(total_g)
    assert cond_prob_h == 1.0 and cond_prob_h > claimed_bound_toy and avg_opt_prob > claimed_bound_toy

    # Also verify outer-masked TrEDM C_outer(X) = Trunc_d(h(g(X) ^ X) ^ g(X)) on b = 5, d = 2 (N = 32):
    # claimed 1/2^d + 2/2^b = 0.25 + 0.0625 = 0.3125, yet excess bits b - d = 3 produce (g(X)^X, Trunc_d(g(X)))
    # collisions giving conditional probability 1.0 > 0.3125 over h!
    rng = random.Random(20261231)
    b_out, d_out = 5, 2
    d_mask = (1 << d_out) - 1
    outer_prob1_hits = 0
    for _ in range(2000):
        g_perm = list(range(1 << b_out))
        rng.shuffle(g_perm)
        seen_key = set()
        for x in range(1 << b_out):
            key = (g_perm[x] ^ x, g_perm[x] & d_mask)
            if key in seen_key:
                outer_prob1_hits += 1
                break
            seen_key.add(key)
    assert outer_prob1_hits > 1500  # > 75% of g give conditional prob 1.0 > 0.3125 over h

    print(
        f"  exhaustive_toy_AFS_TrEDM(b={b_toy},r={r_toy},c={c_toy},d={d_toy}, 8!={total_g}): "
        f"g_with_V_collision={g_with_prob1_pair}/{total_g} ({avg_opt_prob:.4f}), "
        f"cond_prob_over_all_40320_h={cond_prob_h:.4f} > claimed {claimed_bound_toy:.4f}; "
        f"outer_masked_TrEDM(b=5,d=2): {outer_prob1_hits}/2000 g give cond_prob=1.0 > 0.3125"
    )

    # 2. Full-scale expected V_g(X) collisions & Theorem 1 vs Theorem E-1 comparison
    for name, d, r, c, b in TIERS:
        assert c == d + 64 and r + c == b == 1600
        # Expected unordered pairs {X, X'} (P_S(X) != P_S(X')) with V_g(X) == V_g(X'):
        # 2^(2r) * C(2^c, 2) / (2^b - 1) ~ 2^(b - 1) = 2^1599
        exp_v_colls_log2 = 2 * r + (2 * c - 1) - b
        assert exp_v_colls_log2 == 1599

        # Theorem 1 (p. 34) ideal sum S_Thm1(N) = (N^2 + 2N)/2^d OVERBOUNDS Theorem E-1's ideal sum
        # S_E1(N) = C(N,2)/2^d + 2*C(N,2)/2^c for EVERY N >= 1 (correcting #575's secondary claim),
        # while omitting + eps_{str,coll}:
        for n_q in (1, 2, 1 << 32, 1 << 66, 1 << (d // 2)):
            lhs_scaled = (n_q * n_q + 2 * n_q) * (1 << 64)
            rhs_scaled = (n_q * (n_q - 1) // 2) * (1 << 64) + n_q * (n_q - 1)
            assert lhs_scaled > rhs_scaled

        # Multi-block wrapper query loss (+2 * ell_max inside 8q + 1) across valid < 2^64-bit messages
        ell_max = ((1 << 64) + 128 + r - 1) // r
        q_no_l = ((2.0 ** (d / 8.0)) - 1.0) / 8.0
        q_with_l = q_no_l - 2.0 * ell_max
        bit_loss = math.log2(q_no_l) - math.log2(q_with_l)
        assert bit_loss < 0.06
        print(
            f"  {name}: b={b}, r={r}, c={c}, d={d} | E[#V_g-colls]~2^{exp_v_colls_log2}, "
            f"S_Thm1(N) > S_E1_ideal(N) for all N>=1, ell_max~2^{math.log2(ell_max):.2f} (+2L loss={bit_loss:.4f}b)"
        )

    print(
        f"PROOF-GAP {ID}: Appendix E.14 / Theorem E-7 applies k=2,4 QRPM lifting to multi-block "
        f"AFS-TrEDM without a quantum localization reduction and uses an invalid sequential "
        f"full-permutation conditioning step (g-conditioned h-collision probability = 1.0 on "
        f"38912/40320 toy b=3 permutations vs 0.75 bound, ~2^1599 pairs at b=1600), plus p.74 "
        f"(h/4,h/8,h/8) typo; Theorem 1 omits +eps_{{str,coll}} while overbounding E-1's ideal terms"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
