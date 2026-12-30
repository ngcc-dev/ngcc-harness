#!/usr/bin/env python3
"""Source-audit witness for hash-19-12 (Medium / Proof gap / Design).

Verifies that MoFang's constructive/greedy active-S-box discussion and 300–400
estimate are followed by lower-bound and full-round security assurances. This
script demonstrates no sparser trail, distinguisher, or attack and writes no files.
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAND = HERE if (HERE / "hash-19-spec.md").is_file() else Path.cwd() / "hash-19"
SPEC = CAND / "hash-19-spec.md"


def main() -> None:
    text = SPEC.read_text(encoding="utf-8")
    required = (
        "no optimal 4-round results on a server for over one week",
        "While this approach does not guarantee optimality, it provides meaningful lower bounds",
        "the best 9-round trails we identified for 576-bit MoFang-BC involve at least 574 active S-boxes",
        "we estimate the lower bound of active S-boxes along the optimal differential path over 9 rounds to be approximately between 300 and 400",
        "there is no full-round differential trials which beat any of the three generic quantum collision attacks",
    )
    for needle in required:
        if needle not in text:
            raise SystemExit(f"NOT CONFIRMED hash-19-12: missing specification text: {needle}")
    print("[1] Located MILP limitation, greedy disclaimer, 574-trail and 300–400 estimates")
    print("[2] Located 'meaningful lower bounds' wording and subsequent full-round quantum-collision assurance")
    print("PROOF-GAP hash-19-12: constructive trails and the 300–400 estimate do not certify the claimed lower bound; no attack demonstrated")


if __name__ == "__main__":
    main()
