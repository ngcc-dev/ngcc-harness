#!/usr/bin/env python3
"""Source-audit witness for hash-18-9 (Medium / Proof gap / Design).

Verifies that MEGASCON's constructive/greedy active-S-box discussion is followed
by lower-bound and full-round security assurances. A constructive trail gives an
upper bound on the minimum, not a certified lower bound. This script demonstrates
no sparser trail, distinguisher, or attack and writes no files.
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAND = HERE if (HERE / "hash-18-spec.md").is_file() else Path.cwd() / "hash-18"
SPEC = CAND / "hash-18-spec.md"


def main() -> None:
    text = SPEC.read_text(encoding="utf-8")
    required = (
        "we were not able to derive tight bounds",
        "While this approach does not guarantee optimality, it provides meaningful lower bounds",
        "the best trails we identified over 10 rounds involve 997 active S-boxes",
        "we were unable to find any trail with fewer than 1135 active S-boxes",
        "there is no full-round differential trials which beat any of the three generic quantum collision attacks",
        "The permutation Megascon used also has rigorous security margin",
    )
    for needle in required:
        if needle not in text:
            raise SystemExit(f"NOT CONFIRMED hash-18-9: missing specification text: {needle}")
    print("[1] Located greedy-search disclaimer, constructive 997/1135 counts, and 'meaningful lower bounds' wording")
    print("[2] Located subsequent full-round quantum-collision and 'rigorous security margin' assurances")
    print("PROOF-GAP hash-18-9: constructive/non-exhaustive search does not certify the claimed lower bound; no attack demonstrated")


if __name__ == "__main__":
    main()
