#!/usr/bin/env python3
"""Standalone witness for sign-24-11 (Sigurd): Lemma 4.2 & Theorem 8.2 vector-commitment
proximity-gap zero slack at Sigurd-512 and unquantified Lemma 2.11/2.13
correlated-agreement/DEEP errors.  No numerical DEEP failure floor is inferred
from a bare polynomial root-count ratio.

Pure Python 3 stdlib (Decimal precision); works both in ngcc1 and in ngcc-harness
(where *-spec.md may be absent).
"""

from __future__ import annotations

from decimal import Decimal, getcontext
import math
from pathlib import Path
import re
import shutil
import subprocess
import sys

getcontext().prec = 120
LN2 = Decimal(2).ln()
ROOT = Path(__file__).resolve().parent.parent
ID = "sign-24-11"


def dlog2(x: Decimal) -> float:
    return float(x.ln() / LN2)


def parse_sigurd_headers(root: Path) -> list[tuple[str, int, int, int, int, int, int]]:
    impl = root / "sign-24" / "Implementations"
    if not impl.is_dir():
        raise SystemExit(f"FAIL {ID}: missing {impl}")

    expected = (
        ("Sigurd-128", 128, 160, 4, 160, 392, 1568),
        ("Sigurd-256", 256, 256, 8, 171, 651, 5208),
        ("Sigurd-512", 512, 512, 16, 256, 1239, 19824),
    )
    rows: list[tuple[str, int, int, int, int, int, int]] = []
    optional_rows: list[tuple[str, int, int, int, int, int, int]] = []

    for name, lam, exp_fbits, exp_rden, exp_qvc, exp_mvc, exp_nvc in expected:
        for fam in ("Reference_Implementation", "Optimized_Implementation"):
            hdr = (impl / fam / name / "sig_core.h").read_text(encoding="utf-8")
            m_val = int(re.search(r"\bM\s*=\s*(\d+)", hdr).group(1))
            sigma_rep = int(re.search(r"\bSIGMA_REPETITIONS\s*=\s*(\d+)", hdr).group(1))
            tail_poly = int(re.search(r"\bTAIL_POLY_LEN\s*=\s*(\d+)", hdr).group(1))
            tau = int(re.search(r"\bRAW_POLY_LEN\s*=\s*(\d+)", hdr).group(1))
            fbits = 16 * tau

            if name == "Sigurd-512":
                rden = int(re.search(r"#define\s+SIG512_RS_RATE_FACTOR\s+(\d+)", hdr).group(1))
                m_open = re.search(
                    r"opennum\s*=\s*\(SIG512_RS_RATE_FACTOR\s*==\s*4\)\s*\?\s*(\d+)\s*:\s*"
                    r"\(\(SIG512_RS_RATE_FACTOR\s*==\s*8\)\s*\?\s*(\d+)\s*:\s*(\d+)\)",
                    hdr,
                )
                assert m_open is not None
                qvc = int(m_open.group(3))
                assert (int(m_open.group(1)), int(m_open.group(2))) == (512, 342)
                extra_tail = qvc
                # The optional rate-1/4 branch is present in BOTH families.
                opt_qvc = int(m_open.group(1))
                opt_mvc = (m_val // 6) + sigma_rep + tail_poly + opt_qvc
                opt_nvc = 4 * opt_mvc
                assert (opt_qvc, opt_mvc, opt_nvc) == (512, 1495, 5980)
                optional_rows.append((f"Sigurd-512-{fam}(rate=1/4)", 512, 512, 4,
                                      opt_qvc, opt_mvc, opt_nvc))
            elif name == "Sigurd-256":
                qvc = int(re.search(r"\bopennum\s*=\s*(\d+)", hdr).group(1))
                rden = int(re.search(r"\bN\s*=\s*(\d+)\s*\*\s*N_PRIME_LEN", hdr).group(1))
                extra_m = re.search(r"\bEXTRA_RANDOM_TAIL\s*=\s*opennum\s*\+\s*(\d+)", hdr)
                extra_tail = qvc + (int(extra_m.group(1)) if extra_m else 1)
            else:
                qvc = int(re.search(r"\bopennum\s*=\s*(\d+)", hdr).group(1))
                rden = int(re.search(r"\bN\s*=\s*(\d+)\s*\*\s*N_PRIME_LEN", hdr).group(1))
                extra_tail = qvc

            mvc = (m_val // 6) + sigma_rep + tail_poly + extra_tail
            nvc = rden * mvc
            assert (fbits, rden, qvc, mvc, nvc) == (exp_fbits, exp_rden, exp_qvc, exp_mvc, exp_nvc), (
                fam,
                name,
                fbits,
                rden,
                qvc,
                mvc,
                nvc,
            )
        rows.append((name, lam, exp_fbits, exp_rden, exp_qvc, exp_mvc, exp_nvc))

    rows.extend(optional_rows)
    return rows


def verify_optional_spec(root: Path) -> str:
    spec_pdf = root / "sign-24" / "sign-24-spec.pdf"
    spec_md = root / "sign-24" / "sign-24-spec.md"
    notes: list[str] = []

    if spec_pdf.is_file() and shutil.which("pdftotext"):
        p14 = subprocess.check_output(
            ["pdftotext", "-layout", "-f", "14", "-l", "15", str(spec_pdf), "-"], text=True
        )
        p21 = subprocess.check_output(
            ["pdftotext", "-layout", "-f", "21", "-l", "21", str(spec_pdf), "-"], text=True
        )
        p44 = subprocess.check_output(
            ["pdftotext", "-layout", "-f", "44", "-l", "46", str(spec_pdf), "-"], text=True
        )
        assert "Lemma 2.13 (DEEP Uniqueness" in p14
        assert "Lemma 4.2 (Security of VC.LinearProof)" in p21
        assert "GoodVC" in p44
        notes.append("sign-24-spec.pdf(pp.14-15,21,44-46)")

    if spec_md.is_file():
        md_txt = spec_md.read_text(encoding="utf-8", errors="replace")
        assert "Lemma 4.2" in md_txt and "Lemma 2.13" in md_txt
        notes.append("sign-24-spec.md")

    return ", ".join(notes) if notes else "headers-only (spec files absent)"


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT
    rows = parse_sigurd_headers(root)
    spec_note = verify_optional_spec(root)
    print(f"spec_anchors: {spec_note} (verified all 6 Reference/Optimized sig_core.h files)")

    for label, lam, fbits, rden, qvc, mvc, nvc in rows:
        sqrt_rho = Decimal(1) / Decimal(rden).sqrt()
        sup_bits = -dlog2(sqrt_rho ** qvc)
        slack_bits = sup_bits - lam
        eps_crit = (
            float(Decimal(2) ** (Decimal(-lam) / Decimal(qvc)) - sqrt_rho)
            if slack_bits > 0
            else 0.0
        )

        # Concrete Johnson-bound proximity slacks:
        #   eps_N   = 1 / (2 * sqrt(N_VC))
        #   eps_cap = 1 / (2 * sqrt(rho * N_VC)) = 1 / (2 * sqrt(m_VC))
        eps_n = Decimal(1) / (Decimal(2) * Decimal(nvc).sqrt())
        eps_cap = Decimal(1) / (Decimal(2) * Decimal(mvc).sqrt())
        bits_eps_n = -dlog2((sqrt_rho + eps_n) ** qvc)
        bits_eps_cap = -dlog2((sqrt_rho + eps_cap) ** qvc)

        print(
            f"  {label:24s}: |F|=2^{fbits}, rho=1/{rden}, Q_VC={qvc}, m_VC={mvc}, N_VC={nvc} | "
            f"sqrt(rho)^Q_VC=2^-{sup_bits:.2f} (slack={slack_bits:+.2f}b, eps_crit={eps_crit:.4g}), "
            f"at 1/(2sqrt(N_VC)): 2^-{bits_eps_n:.2f}, at 1/(2sqrt(rho*N_VC)): 2^-{bits_eps_cap:.2f}; "
            f"DEEP/CA error unquantified (no root-ratio lower bound inferred)"
        )

        if label.startswith("Sigurd-512"):
            assert math.isclose(sup_bits, 512.0, abs_tol=1e-9) and eps_crit == 0.0
            # Strict violation for EVERY eps_RS > 0 (even eps_RS = 2^-60)
            assert (sqrt_rho + Decimal(2) ** -60) ** qvc > Decimal(2) ** -512
            # Zero proximity slack independently supports High; no DEEP numeric floor asserted.
        elif label == "Sigurd-256":
            assert math.isclose(sup_bits, 256.5, abs_tol=1e-9)
            assert bits_eps_n < 252.0
            assert fbits == lam  # field slack is not quantified as a DEEP lower bound here
        elif label == "Sigurd-128":
            # Clean proximity control: Sigurd-128 has +32b query slack and |F| = 2^160.
            assert slack_bits >= 32.0 and bits_eps_n > 152.0 and fbits == 160

    print(
        f"PROOF-GAP {ID}: default and optional Sigurd-512 branches in BOTH Reference and Optimized have "
        f"zero proximity slack ((sqrt(rho)+eps_RS)^Q_VC > 2^-512 for every eps_RS > 0). "
        f"Lemma 2.11/2.13 errors remain unquantified; no numerical DEEP floor or forgery is claimed"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
