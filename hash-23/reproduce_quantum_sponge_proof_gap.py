#!/usr/bin/env python3
"""hash-23-3 (Status: Proof gap, Severity: Medium): audit QILIN's parameters
and the quantum-proof scope in Section 4.4.3.

The script checks the submitted Reference and Optimized C parameters and
evaluates Bhaumik's Eq. (7)/(9) expressions:

    delta_sp = sqrt(b * 2^-c + 2^-r)
    Adv <= min{1, C * ell^6 * q^3 * delta_sp + C * 2^-b}.

Bhaumik leaves C as an unspecified positive absolute constant; the paper does
not assert C >= 1.  The printed 2^168.73 / 2^254.06 / 2^181.33 values are
therefore illustrative C = 1, ell = 1 displayed-term crossovers, not
unconditional theorem-vacuity thresholds.  A monotonic ceiling for every
C >= 1 and ell >= 1 follows only if that additional assumption is made
explicitly.

The [ACMT25, Section VI] collision/preimage bounds are separate from the
comparison gap, but their primary theorems concern full-r-bit, single-squeeze
outputs.  They are not numerical caps on QILIN's shorter d-bit claims.  The
script also checks the specification's separate optimistic 3/12-round
QILIN-512 estimate marker; it does not validate that estimate or claim that
no full-round attack exists.

Standard library only; writes no files.
"""
from decimal import Decimal, getcontext
import math
import os
import re
import subprocess
import sys

getcontext().prec = 80

BASE = os.path.join("hash-23", "QILIN", "Implementations")
SPEC_MD = os.path.join("hash-23", "hash-23-spec.md")
SPEC_PDF = os.path.join("hash-23", "hash-23-spec.pdf")
TIERS = [
    # name, d, expected r, expected c, collision claim, preimage claim, full rounds
    ("QILIN-512", 512, 2112, 1024, "170.7", "256", 12),
    ("QILIN-768", 768, 1600, 1536, "256", "384", 14),
    ("QILIN-1024", 1024, 1088, 2048, "341.3", "512", 16),
]


def bhaumik_delta_sp(b: int, r: int, c: int) -> Decimal:
    """Bhaumik Eq. (7), without replacing the sum by a product."""
    return (Decimal(b) * (Decimal(2) ** Decimal(-c))
            + (Decimal(2) ** Decimal(-r))).sqrt()


def bhaumik_thm1_raw(b: int, r: int, c: int, q: Decimal,
                     ell: int = 1, const_c: Decimal = Decimal(1)) -> Decimal:
    """The displayed Eq. (9) right-hand side before min{1, ...}."""
    delta = bhaumik_delta_sp(b, r, c)
    return (const_c * (Decimal(ell) ** 6) * (q ** 3) * delta
            + const_c * (Decimal(2) ** Decimal(-b)))


def log2_dec(x: Decimal) -> float:
    return float(x.ln() / Decimal(2).ln())


def check_spec_text() -> str:
    """Check local wording when the specification is available (harness may omit it)."""
    if os.path.isfile(SPEC_MD):
        with open(SPEC_MD, encoding="utf-8") as fp:
            txt = fp.read()
        src_tag = "hash-23-spec.md"
    elif os.path.isfile(SPEC_PDF):
        txt = subprocess.check_output(["pdftotext", SPEC_PDF, "-"], text=True)
        src_tag = "hash-23-spec.pdf"
    else:
        return "skipped (no local spec text; harness mode)"
    assert "According to our understanding of their method" in txt
    assert "170.7" in txt and "341.3" in txt
    assert "Quantum collision attack on 3-round QILIN-512" in txt
    assert "139.18" in txt and "170.67" in txt
    return f"verified ({src_tag}; separate 3/12-round estimate marker present)"


def main() -> None:
    if not os.path.isdir(BASE):
        sys.exit("run from the repository root")

    print(f"[1] Specification Section 4.4.3 wording check: {check_spec_text()}")

    b = 3136
    rows = []
    for name, d, exp_r, exp_c, claim_col_str, claim_pre_str, full_rounds in TIERS:
        ref_p = os.path.join(BASE, "Reference_Implementation", name,
                             "CryptHash_AlgorithmInstance.c")
        opt_p = os.path.join(BASE, "Optimized_Implementation", name,
                             "CryptHash_AlgorithmInstance.c")
        with open(ref_p, encoding="utf-8") as fp:
            ref_c = fp.read()
        with open(opt_p, encoding="utf-8") as fp:
            opt_c = fp.read()
        for src in (ref_c, opt_c):
            assert re.search(r"3136\s*-\s*2\s*\*\s*digest_len_bits", src)
        # The reduced-round estimate is not a full-round attack on these instances.
        if name == "QILIN-512":
            assert re.search(r"int\s+R\s*=\s*12\s*;", ref_c)
        elif name == "QILIN-768":
            assert re.search(r"R\s*=\s*14\s*;", ref_c)
        else:
            assert re.search(r"R\s*=\s*16\s*;", ref_c)

        r = b - 2 * d
        c = 2 * d
        if (r, c) != (exp_r, exp_c):
            sys.exit(f"unexpected parameters for {name}: {(r, c)}")
        m = min(r, c)
        delta = bhaumik_delta_sp(b, r, c)

        # C=1, ell=1 displayed-term crossover.  The tiny C*2^-b term does
        # not change the displayed digits; retain it in the raw evaluation.
        q_c1_ell1 = (Decimal(1) / delta) ** (Decimal(1) / Decimal(3))
        log2_crossover = log2_dec(q_c1_ell1)
        claim_col = Decimal(claim_col_str)
        claim_pre = Decimal(claim_pre_str)
        raw_at_col = bhaumik_thm1_raw(
            b, r, c, Decimal(2) ** claim_col, ell=1, const_c=Decimal(1))
        raw_at_pre = bhaumik_thm1_raw(
            b, r, c, Decimal(2) ** claim_pre, ell=1, const_c=Decimal(1))
        # These are checks of the normalized illustration only.  In
        # particular, they say nothing about an unspecified C < 1.
        if raw_at_col < 1 or raw_at_pre < 1:
            sys.exit(f"{name}: normalized C=1 illustration did not cross 1 at both claims")

        # Proposition 3 is a necessary-query lower bound (tilde-Omega), not
        # an upper bound with a <= sign.  It is stated for full-r output.
        prop3_full_r_scale = m / 5.0
        informal_d_scale = min(prop3_full_r_scale, d / 3.0)
        rows.append({
            "name": name, "r": r, "c": c, "m": m,
            "crossover": log2_crossover,
            "prop3": prop3_full_r_scale,
            "informal_d": informal_d_scale,
            "claim_col": claim_col,
            "claim_pre": claim_pre,
        })
        print(f"[2] {name}: (b={b}, r={r}, c={c}, min={m}, full_rounds={full_rounds}) | "
              f"C=1,ell=1 Eq.9 displayed-term crossover=2^{log2_crossover:.6f} "
              f"(conditional ceiling only if C>=1,ell>=1); "
              f"raw Eq.9 at collision 2^{claim_col_str} and preimage 2^{claim_pre_str} "
              f"evaluated with Decimal; "
              f"ACMT25 full-r necessary-query scale=2^{prop3_full_r_scale:.2f}; "
              f"informal d-bit exponent=2^{informal_d_scale:.2f}")

    # Keep the arithmetic correction explicit without confusing the tiers:
    # 217.60 is 123.7 below QILIN-1024's own 341.3 claim and, as a separate
    # cross-tier numerical comparison, 38.4 below QILIN-768's 256.00 claim.
    q1024 = rows[2]
    own_gap = q1024["claim_col"] - Decimal(str(q1024["informal_d"]))
    cross_tier_gap = Decimal("256.00") - Decimal(str(q1024["informal_d"]))
    assert own_gap == Decimal("123.7")
    assert cross_tier_gap == Decimal("38.4")
    print(f"[3] QILIN-1024 informal exponent gap: own-tier {own_gap} bits; "
          f"separate cross-tier comparison to QILIN-768 256.00: {cross_tier_gap} bits")
    print("[4] Separate specification estimate: optimistic coherent-oracle 3/12-round "
          "QILIN-512 2^139.18 versus generic 2^170.67; not assessed here and not a "
          "full-round attack conclusion")
    print("PROOF-GAP hash-23-3 parameter and wording checks passed; "
          "C=1 illustrations are conditional, full-r theorems are not truncated-output "
          "certificates, and no unconditional vacuity or full-round attack claim is made")


if __name__ == "__main__":
    main()
