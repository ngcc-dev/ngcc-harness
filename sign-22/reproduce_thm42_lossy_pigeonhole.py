#!/usr/bin/env python3
"""sign-22-16 (High / Proof gap / Design): audit Rhyme's printed
Theorem 4.2 statistical lossy-soundness term

    (4B + 1)^((k + l)n) / q^(kn),  B = max(B1, B2).

The term is 2^+8,297.82 through 2^+38,099.66 across the eight submitted
parameter sets, so the printed bound is vacuous even before hash/signing
queries.  This witness checks source parameters and arithmetic only.  Domain
compression alone does not prove the distinct-challenge collision required by
the theorem for every matrix, and this script does not claim a forgery.

Pure Python 3 standard library only; writes no files.
"""
from __future__ import annotations

import math
import os
import re
import sys
from pathlib import Path

ID = "sign-22-16"
HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("NGCC_ROOT", str(HERE.parent))).resolve()
CAND = ROOT / "sign-22"
IMPL = CAND / "Implementations and Test_Vectors" / "Implementations"
SPEC_MD = CAND / "sign-22-spec.md"
MODES = (128, 256, 384, 512)
FAMILIES = ("Rhyme-SHAKE", "Rhyme-SM3")


def fail(msg: str) -> None:
    print(f"NOT CONFIRMED {ID}: {msg}", file=sys.stderr)
    raise SystemExit(1)


def parse_family_params(header: Path) -> dict[int, dict[str, int]]:
    text = header.read_text(encoding="utf-8", errors="replace")
    blocks = re.split(r"#(?:if|elif)\s+RHYME_MODE\s*==\s*(\d+)", text)
    out: dict[int, dict[str, int]] = {}
    for idx in range(1, len(blocks) - 1, 2):
        mode = int(blocks[idx])
        body = blocks[idx + 1].split("#endif", 1)[0]

        def grab(name: str) -> int:
            match = re.search(rf"#define\s+{name}\s+([0-9]+)", body)
            if not match:
                fail(f"missing {name} in {header} mode {mode}")
            return int(match.group(1))

        out[mode] = {
            "n": grab("RHYME_N"),
            "q": grab("RHYME_Q"),
            "dq": grab("RHYME_DQ"),
            "k": grab("RHYME_K"),
            "l": grab("RHYME_L"),
            "d": grab("RHYME_D"),
            "B1": grab("RHYME_B0"),
            "B2": grab("RHYME_B1"),
        }
    if tuple(sorted(out)) != MODES:
        fail(f"unexpected modes in {header}: {sorted(out)}")
    return out


def main() -> int:
    if not IMPL.is_dir():
        fail(f"missing {IMPL}")

    family_params: dict[str, dict[int, dict[str, int]]] = {}
    total_headers = 0
    for fam in FAMILIES:
        headers: list[Path] = []
        for tree in ("Reference_Implementation", "Optimized_Implementation"):
            for mode in MODES:
                include = IMPL / tree / fam / f"{fam}-{mode}" / "include"
                params_tables = include / "params_tables.h"
                params_h = include / "params.h"
                if not params_tables.is_file() or not params_h.is_file():
                    fail(f"missing {params_tables} or {params_h}")
                headers.append(params_tables)
                total_headers += 1
        reference = headers[0].read_bytes()
        for header in headers[1:]:
            if header.read_bytes() != reference:
                fail(f"{header} differs from {headers[0]}")
        family_params[fam] = parse_family_params(headers[0])

    print(f"[1] Source audit: params_tables.h and params.h present across all {total_headers} submitted trees")

    if SPEC_MD.is_file():
        md = SPEC_MD.read_text(encoding="utf-8")
        for needle in (
            r"\frac{(4B + 1)^{(k+l)n}}{q^{kn}}",
            "Corollary 3.",
            "EU-CMA-secure in the QROM",
        ):
            if needle not in md:
                fail(f"sign-22-spec.md missing expected anchor `{needle}`")
        print("[2] Specification anchors: Theorem 4.2, Corollary 3, and Theorem 4.6 QROM wording verified")
    else:
        print("[2] Specification anchors: sign-22-spec.md absent; C headers verified directly")

    print("[3] Exact Theorem 4.2 printed-term arithmetic (not a collision witness):")
    exponents: list[float] = []
    for fam in ("Rhyme-SM3", "Rhyme-SHAKE"):
        for mode in MODES:
            p = family_params[fam][mode]
            n, q, k, ell = p["n"], p["q"], p["k"], p["l"]
            b1, b2 = p["B1"], p["B2"]
            if p["dq"] != 2 * q or p["d"] != k + ell - 1:
                fail(f"{fam}-{mode}: unexpected dq or d")
            exponent = (k + ell) * n * math.log2(4 * max(b1, b2) + 1) - k * n * math.log2(q)
            exponents.append(exponent)
            print(f"    {fam}-{mode}: B1={b1}, B2={b2}; printed term = 2^+{exponent:.2f}")
            if exponent <= 1.0:
                fail(f"{fam}-{mode}: printed term is not vacuous")

    if not (abs(min(exponents) - 8297.82) < 0.05 and abs(max(exponents) - 38099.66) < 0.05):
        fail(f"printed exponent range mismatch: {min(exponents):.2f}..{max(exponents):.2f}")

    print(
        f"PROOF-GAP {ID}: Theorem 4.2's printed term is 2^+{min(exponents):,.2f} through "
        f"2^+{max(exponents):,.2f} across all 8 parameter sets; Corollary 3 and "
        "Theorem 4.6 bullet 2 therefore lack a non-vacuous printed QROM bound. "
        "No universal distinct-challenge collision or forgery is asserted."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
