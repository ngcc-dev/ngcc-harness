#!/usr/bin/env python3
"""hash-17-6: MasterCube Tables 6 and 7 do not match the specification's own formulas,
overstating second-preimage margins by about 17 bits.

Verifies with exact arbitrary-precision Decimal arithmetic (and, when pdftotext is
available, parses hash-17/hash-17-spec.pdf directly to check the printed values on
physical/printed pp. 4, 9-10 and 15-17):
  1. Table 6 (preimage workload 2^n + 2^(c-1)): MasterCube-768 has c = 832, so
     c - 1 = 831 and log2(2^768 + 2^831) = 831.0000..., not the printed 2^830
     (1-bit understatement); MasterCube-512 (2^575) and -1024 (2^1087) match.
  2. Table 7 (second-preimage workload 2^c / |P| for max message length 2^64 - 1
     bits): exact values are 2^521.91, 2^777.46 and 2^1032.81 (whether |P| is
     (2^64 - 1)/r, floor, ceil, or pad10*1-padded ceil((2^64 + 1)/r)), whereas
     Table 7 prints 2^538.5, 2^794.2 and 2^1049.7 — overstating margins by
     +16.59, +16.74 and +16.89 bits.
  3. Root cause: c - ln((2^64 - 1)/r) using the natural logarithm instead of log2
     reproduces 538.5055 -> 538.5, 794.1954 -> 794.2 and 1049.7434 -> 1049.7 to
     every printed tenth of a bit.
  4. Table 8 (length extension max(2^(n-b), 2^-n)) is a clean control: all three
     printed entries (2^-512, 2^-768, 2^-512) are exact.
  5. All corrected workloads remain 8.81 to 9.91 bits above the claimed 512-, 768-
     and 1024-bit targets (Low severity).
"""

import os
import re
import shutil
import subprocess
import sys
from decimal import Decimal, ROUND_HALF_UP, getcontext
from pathlib import Path

ID = "hash-17-6"
getcontext().prec = 80

# (name, rate r, capacity c, hash size n, state b, printed Table 6 exp, printed Table 7 exp, printed Table 8 exp)
INSTANCES = (
    ("MasterCube-512",   960,  576,  512, 1536,  575, Decimal("538.5"),  -512),
    ("MasterCube-768",   704,  832,  768, 1536,  830, Decimal("794.2"),  -768),
    ("MasterCube-1024",  448, 1088, 1024, 1536, 1087, Decimal("1049.7"), -512),
)

MAX_MSG_BITS = (1 << 64) - 1
LN2 = Decimal(2).ln()


def log2_dec(x: Decimal) -> Decimal:
    return x.ln() / LN2


def round_1dp(x: Decimal) -> Decimal:
    return x.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)


def fail(msg: str) -> None:
    print(f"NOT CONFIRMED {ID}: {msg}")
    sys.exit(1)


def find_spec_pdf() -> Path:
    here = Path(__file__).resolve().parent
    root = Path(os.environ.get("NGCC_ROOT", str(here.parent))).resolve()
    for cand in (root / "hash-17" / "hash-17-spec.pdf", here / "hash-17-spec.pdf"):
        if cand.is_file():
            return cand
    return here / "hash-17-spec.pdf"


def check_pdf(pdf_path: Path) -> bool:
    if not pdf_path.is_file():
        print(f"pdf: {pdf_path} not found; skipping PDF text cross-check")
        return False
    pdftotext = shutil.which("pdftotext")
    if not pdftotext:
        print("pdf: pdftotext unavailable; skipping PDF text cross-check")
        return False

    def page_text(pno: int) -> str:
        return subprocess.check_output(
            [pdftotext, "-f", str(pno), "-l", str(pno), str(pdf_path), "-"],
            text=True,
            stderr=subprocess.DEVNULL,
        )

    p4 = page_text(4)
    p9 = page_text(9)
    p10 = page_text(10)
    p15 = page_text(15)
    p16 = page_text(16)
    p17 = page_text(17)

    # Table 1 (p. 4): rates 960, 704, 448; capacities 576, 832, 1088; hash sizes 512, 768, 1024
    for tok in ("Table 1:", "960", "704", "448", "576", "832", "1088"):
        if tok not in p4:
            fail(f"expected token {tok!r} on p. 4 (Table 1)")
    # §2.3 (p. 9): max input length 2^64 - 1 bits
    if "264" not in p9 or "1536 bits" not in p9:
        fail("expected 1536-bit state and 2^64 - 1 message bound on p. 9 (§2.3)")
    # Table 2 & §3.1 (p. 10)
    if "Table 2:" not in p10 or "3.1" not in p10 or "2c−1" not in p10:
        fail("expected Table 2 and §3.1 transformation-sponge formula on p. 10")
    # §4.3.2 & §4.3.3 (pp. 15-16)
    if "4.3.2" not in p15 or "4.3.3" not in p15 or "2n + 2c−1" not in p15:
        fail("expected §4.3.2/§4.3.3 on p. 15")
    # Table 6 (p. 16): printed 2^575, 2^830, 2^1087
    for tok in ("Table 6:", "2575", "2830", "21087"):
        if tok not in p16:
            fail(f"expected Table 6 entry {tok!r} on p. 16")
    # Table 7 (p. 16): printed 2^538.5, 2^794.2, 2^1049.7
    for tok in ("Table 7:", "538.5", "794.2", "1049.7"):
        if tok not in p16:
            fail(f"expected Table 7 entry {tok!r} on p. 16")
    # Table 8 (p. 17): printed 2^-512, 2^-768, 2^-512
    for tok in ("Table 8:", "1536", "2−512", "2−768"):
        if tok not in p17:
            fail(f"expected Table 8 entry {tok!r} on p. 17")
    if len(re.findall(r"2−512", p17)) < 2:
        fail("expected two 2^-512 entries in Table 8 on p. 17")

    print(
        f"pdf: parsed {pdf_path.name} (physical/printed pp. 4, 9-10, 15-17): "
        "Table 1 (r=960/704/448, c=576/832/1088), §2.3 (2^64-1 bits), "
        "Table 6 (2^575, 2^830, 2^1087), Table 7 (2^538.5, 2^794.2, 2^1049.7), "
        "Table 8 (2^-512, 2^-768, 2^-512)"
    )
    return True


def main() -> int:
    pdf_checked = check_pdf(find_spec_pdf())

    all_above_n = True
    t6_mismatch_found = False
    t7_overstatements = []
    true_margins = []

    for name, r, c, n, b, t6_printed, t7_printed, t8_printed in INSTANCES:
        if r + c != b:
            fail(f"{name}: r + c = {r + c} != b = {b}")

        # Table 6: theoretical workload 2^n + 2^(c-1)
        # Exact log2(2^n + 2^(c-1)) = (c - 1) + log2(1 + 2^(n - (c - 1)))
        t6_exact = Decimal(c - 1) + log2_dec(Decimal(1) + (Decimal(2) ** (n - (c - 1))))
        t6_expected_int = c - 1
        t6_diff = t6_printed - t6_expected_int
        if name == "MasterCube-768":
            if t6_diff != -1:
                fail(f"{name}: expected -1 bit Table 6 discrepancy, got {t6_diff}")
            t6_mismatch_found = True
        else:
            if t6_diff != 0:
                fail(f"{name}: unexpected Table 6 discrepancy {t6_diff}")

        # Table 7: theoretical workload 2^c / |P| with max message length 2^64 - 1 bits.
        # Check exact ratio (2^64-1)/r, floor, ceil, and pad10*1 padded block count ceil((2^64+1)/r).
        m_ratio = Decimal(MAX_MSG_BITS) / Decimal(r)
        m_floor = Decimal(MAX_MSG_BITS // r)
        m_ceil = Decimal((MAX_MSG_BITS + r - 1) // r)
        m_pad = Decimal(((MAX_MSG_BITS + 2) + r - 1) // r)

        t7_vals = [Decimal(c) - log2_dec(m) for m in (m_ratio, m_floor, m_ceil, m_pad)]
        spread = max(t7_vals) - min(t7_vals)
        if spread > Decimal("1e-12"):
            fail(f"{name}: block-count rounding spread unexpectedly large: {spread}")
        t7_exact = t7_vals[0]

        # Regime check: |P| < 2^(c/2) so 2^c / |P| > 2^(c/2)
        if not (log2_dec(m_pad) < Decimal(c) / Decimal(2)):
            fail(f"{name}: |P| exceeds 2^(c/2)")

        overstatement = t7_printed - t7_exact
        margin = t7_exact - Decimal(n)
        if t7_exact <= Decimal(n):
            all_above_n = False

        # Root cause: c - ln((2^64 - 1)/r) (natural log instead of base-2 log)
        t7_ln = Decimal(c) - m_ratio.ln()
        if round_1dp(t7_ln) != t7_printed:
            fail(f"{name}: c - ln((2^64-1)/r) = {t7_ln:.6f} rounds to {round_1dp(t7_ln)}, != printed {t7_printed}")

        # Table 8 control: max(2^(n-b), 2^-n)
        t8_exact = max(n - b, -n)
        if t8_exact != t8_printed:
            fail(f"{name}: Table 8 control mismatch: exact 2^{t8_exact} != printed 2^{t8_printed}")

        t7_overstatements.append(float(overstatement))
        true_margins.append(float(margin))

        print(
            f"{name:15s}: r={r:3d}, c={c:4d}, n={n:4d} | "
            f"T6 printed=2^{t6_printed} exact=2^{t6_exact:.6f} (diff={t6_diff:+d}) | "
            f"T7 printed=2^{t7_printed} exact=2^{t7_exact:.6f} (over=+{overstatement:.4f}b, margin=+{margin:.4f}b) | "
            f"ln-model={t7_ln:.6f}->{round_1dp(t7_ln)} | "
            f"T8 control=2^{t8_exact} (OK)"
        )

    if not t6_mismatch_found:
        fail("MasterCube-768 Table 6 discrepancy not observed")
    if not all_above_n:
        fail("expected all corrected Table 7 workloads to remain above n")

    pdf_note = "PDF verified" if pdf_checked else "arithmetic only"
    print(
        f"ATTACK {ID} MasterCube-512/768/1024 CONFIRMED ({pdf_note}): "
        f"Table 6 understates MasterCube-768 by 1 bit (2^830 vs 2^831); "
        f"Table 7 overstates second-preimage margins by "
        f"+{t7_overstatements[0]:.2f}, +{t7_overstatements[1]:.2f}, +{t7_overstatements[2]:.2f} bits "
        f"(exact c - ln((2^64-1)/r) natural-log error reproduces 538.5, 794.2, 1049.7); "
        f"corrected workloads 2^521.91, 2^777.46, 2^1032.81 remain "
        f"+{true_margins[0]:.2f}, +{true_margins[1]:.2f}, +{true_margins[2]:.2f} bits above 512/768/1024; "
        f"Table 8 control exact"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
