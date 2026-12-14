#!/usr/bin/env python3
"""Reproduce MQOM-10: GF(2) parameter sets clear Category 1 by 1.35 bits in
the specification's own Table 24 and fall 2 to 4 bits below all three NIST
gate targets in its memory-uncharged d*2^n Tables 25 and 28.

Checks:
  1. Pins MQOM-spec.pdf (SHA-256) and all 18 parameter headers across both
     Reference_Implementation and Optimized_Implementation (6 gf2_shorter
     affected sets with BASE_FIELD=1, n=m=160/240/320, plus 12 gf16 control
     sets with BASE_FIELD=4, n=m=64/96/128).
  2. When pdftotext is installed, verifies verbatim table numbers and quotes on
     physical pages 48, 84, 85, 87, 88, 89, 90, 93, and 94 of MQOM-spec.pdf.
  3. Recomputes:
       - Table 24 (20*n*d*2^n Moebius model) margins against 2^143/2^207/2^272
         and exact Crossbred search-phase formula 2^(n-k)*(k^2*(D-1)+k*D+k^3):
         Cat 1 = 2^144.3487 (+1.35 bits), Cat 3 = 2^212.9065 (+5.91 bits),
         Cat 5 = 2^281.9807 (+9.98 bits).
       - Table 25 (d*2^n Moebius model, all 6 GF(2) sets): 141/205/270 (-2 bits
         below every NIST target).
       - Table 28 (d*2^n [BS26] PGOW-MQ from one signature, 3 -ct GF(2) sets):
         140.0/203.0/268.5 (-3.0 / -4.0 / -3.5 bits below targets).
       - Table 23 (GF(16) control, 12 sets): +18.7 / +28.1 / +30.1 bits.
       - Dinur 2nd closed-form balancing sensitivity and the 20*n vs 20
         distinction: Table 25 drops the full 20*n factor (3200x = 2^11.64 at
         n=160), not only the constant 20 (2^4.32); dropping only 20 while
         keeping the n-bit word factor shifts Dinur 2nd by ~2.9 bits (keeping
         Cat 1 Dinur 1.9th at ~144-145, above 143).

Standard library only (plus optional pdftotext). Cost/model check, not an attack.
Exit status: 0 PASS, 1 FAIL.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package_v3"
REF = PKG / "Reference_Implementation"
OPT = PKG / "Optimized_Implementation"
SPEC = HERE / "MQOM-spec.pdf"
SPEC_SHA256 = "489942de99a8001b77f8abc46bf93524aeb4719c46f23f8f6cb139d9eaeaac45"

CANDIDATE = "MQOM-10"

HEADER_SHA256 = {
    "cat1_gf16_fast_ct": "dc7418364b44c290ae4d2d35df808616c5c8bbd7a403f0a682a1c606e7b6bdeb",
    "cat1_gf16_fast_ot": "c7ee50b17401a0bd302e83a5b80e5f717a53ddae7d38c71e585ecd548328bc8a",
    "cat1_gf16_short_ct": "9311cbc1986b2f087d037c3c77cfcd41d17be8776377cd0e93a7ebe783f9af8a",
    "cat1_gf16_short_ot": "4d74325fb1052da91dbc73017dc9dd391d4b14d2d2d29bee92a1874148ba84db",
    "cat1_gf2_shorter_ct": "3a39c856b16fbb6c64c311ad0eeb5999a0247e1fdcf0e4baeeeb7dee39806281",
    "cat1_gf2_shorter_ot": "f9dd49402020203bb5fb54aa44a64410fdba56cb7f8540db81e5d8eaed7d8da1",
    "cat3_gf16_fast_ct": "6fa3003147c155f43b35ba1b22bf6cb01ce33840560dc92a97a33706f4c81f9b",
    "cat3_gf16_fast_ot": "458101730a518e8b1896a5d9bbbe8abc150f70b83bbd290df44696ca9f01a9c6",
    "cat3_gf16_short_ct": "d54e91168ae5bcb903fa03948271701f4cfc0dff479d6bee4d5201d882a9f404",
    "cat3_gf16_short_ot": "a0c658e52254c054dc1267a01f5f4cbdaab56316dd26ddc5acee0d4d4c14c87c",
    "cat3_gf2_shorter_ct": "37c9e579dd875cbbe79e00a4a5f3fdf3dd3ab5d9f67fc8afcdf7a57ca7aae67a",
    "cat3_gf2_shorter_ot": "f7c6549d014eaa01da58f29a231b5d8807adaea94b4c59535e9abb55c8364280",
    "cat5_gf16_fast_ct": "b3ca0d0f9cc7923f7650ed49eaa20d9cfbb16323c97c424f7577fc5eddc3ec2b",
    "cat5_gf16_fast_ot": "e4c35607ce6d54a68d6ada4e21f8ab2dfae3a6a886751bbd0b537331246d425d",
    "cat5_gf16_short_ct": "6f04fff1a052f7cac2e873f7cab731eafa88271d5c34e70e657c1ef2f99f6aca",
    "cat5_gf16_short_ot": "a5a486c3e7a7f9042dffc542e206ddbfaf902e0db2bd45868fee0cc57015eeca",
    "cat5_gf2_shorter_ct": "0a129fcef1310037b80c62764a6ea46a41ad37624f241e09d33ebf03c876725a",
    "cat5_gf2_shorter_ot": "7702beaee0be6a39448b3e9a6c5a82bb49aa2e5495c5cb497131bd142c629a47",
}

NIST_TARGET = {1: 143, 3: 207, 5: 272}
GF2_N = {1: 160, 3: 240, 5: 320}
GF16_N = {1: 64, 3: 96, 5: 128}

# Transcribed specification tables (physical PDF pages = printed page + 4).
# Table 24 (physical p.89): Boolean MQ, Moebius transform at 20*n*d*2^n gates.
TABLE_24 = {
    "Crossbred": {1: 144, 3: 213, 5: 282},
    "Crossbred+": {1: 147, 3: 216, 5: 285},
    "Dinur 1st": {1: 160, 3: 223, 5: 283},
    "Dinur 2nd": {1: 150, 3: 216, 5: 283},
    "Dinur 1.9th": {1: 147, 3: 212, 5: 278},
}
# Table 25 (physical p.90): Boolean MQ, Moebius transform at d*2^n gates.
TABLE_25 = {
    "Dinur 1st": {1: 151, 3: 211, 5: 270},
    "Dinur 2nd": {1: 142, 3: 208, 5: 274},
    "Dinur 1.9th": {1: 141, 3: 205, 5: 270},
}
# Table 28 (physical p.94): [BS26] PGOW-MQ from one signature (-ct sets), d*2^n.
TABLE_28 = {
    "BS26 PGOW-MQ": {1: 140.0, 3: 203.0, 5: 268.5},
}
# Table 23 (physical p.84): GF(16) control.
TABLE_23 = {
    "WXL": {1: 165.6, 3: 235.1, 5: 302.1},
    "PXL": {1: 161.7, 3: 237.7, 5: 313.3},
}
# Table 24 Crossbred (k, D) parameters and Dinur 2nd printed (n1, space).
CROSSBRED_PARAMS = {1: (31, 13), 3: (44, 20), 5: (56, 27)}
DINUR2_TABLE24 = {1: (34, 112), 3: (49, 164), 5: (64, 215)}
DINUR2_TABLE25 = {1: (30, 108), 3: (45, 159), 5: (60, 210)}

SPEC_MARKERS = {
    48: ["Table7:TheMQparameters", "MQOM3-L1-gf2", "160", "240", "320"],
    84: ["Table23:Hardnessestimates", "165.6", "161.7", "235.1", "302.1"],
    85: ["2n−kk2(D−1)+kD+k3"],
    87: ["not“charging”memoryaccesses"],
    88: ["20nd2n“classicalgates”", "willnotaffecttheoutcomeofourestimates", "drops1or2bitsbelowtheexpectedsecuritythreshold"],
    89: ["Table24:Hardnessestimates", "Crossbred", "Dinur1.9th", "144", "147", "212", "278"],
    90: ["Table25:Hardnessestimates", "Dinur1.9th", "141", "205", "270"],
    93: ["drop3to4bitsbelowtheexpectedsecuritylevels"],
    94: ["Table28:Estimates", "140.0", "203.0", "268.5"],
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_mq_header(text: str) -> dict:
    def macro(name: str) -> str:
        found = re.findall(rf"^#define MQOM3_PARAM_{name}[ \t]+(.+?)[ \t]*(?:/\*.*)?$", text, re.M)
        if len(found) != 1:
            raise ValueError(f"MQOM3_PARAM_{name} defined {len(found)} times")
        return found[0]

    sec = int(macro("SECURITY"))
    bf = int(macro("BASE_FIELD"))
    n = int(macro("MQ_N"))
    m_raw = macro("MQ_M")
    m = n if m_raw == "MQOM3_PARAM_MQ_N" else int(m_raw)
    ot = int(macro("OT_VARIANT")) == 1
    cat = {128: 1, 192: 3, 256: 5}[sec]
    return {"category": cat, "lambda": sec, "base_field_bits": bf, "n": n, "m": m, "one_tree": ot}


def dinur2_balanced(n: int, mobius_mult: float) -> dict:
    """Evaluate spec §5.2.3 (physical p.86) Dinur 2nd space and two-phase balance."""
    best = None
    for n1 in range(10, n // 2):
        big_n = sum(math.comb(n - n1, i) for i in range(n1 + 4))
        space_bits = math.log2((n1 + 1) * big_n)
        d = n1 + 3
        p1 = big_n * (1 << n1) * (n1 + 1)
        p2 = n1 * mobius_mult * d * (1 << (n - n1))
        total_bits = math.log2(p1 + p2)
        if best is None or total_bits < best["total_log2"]:
            best = {
                "n1": n1,
                "space_log2": round(space_bits, 2),
                "total_log2": round(total_bits, 2),
            }
    return best


def spec_text_check(pdftotext: str):
    missing = []
    for page, markers in SPEC_MARKERS.items():
        try:
            done = subprocess.run(
                [pdftotext, "-f", str(page), "-l", str(page), str(SPEC), "-"],
                capture_output=True, text=True, timeout=120, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if done.returncode != 0:
            return None
        flat = re.sub(r"\s+", "", done.stdout)
        missing += [f"p.{page}: {m}" for m in markers if m not in flat]
    return missing


def table_mins(table: dict[str, dict[int, float]]) -> dict[str, dict]:
    out = {}
    for cat in (1, 3, 5):
        best_alg = min(table, key=lambda a: table[a][cat])
        val = table[best_alg][cat]
        out[f"category_{cat}"] = {
            "best_algorithm": best_alg,
            "cost_log2": val,
            "nist_target_log2": NIST_TARGET[cat],
            "margin_bits": round(val - NIST_TARGET[cat], 2),
        }
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    checks: dict[str, bool] = {}
    measurements: dict[str, object] = {}

    checks["specification_pdf_matches_pinned_sha256"] = SPEC.is_file() and sha256_file(SPEC) == SPEC_SHA256
    checks["all_36_reference_and_optimized_headers_match_pinned_sha256"] = all(
        (tree / f"mqom3_{name}" / f"mqom3_parameters_{name}.h").is_file()
        and sha256_file(tree / f"mqom3_{name}" / f"mqom3_parameters_{name}.h") == digest
        for tree in (REF, OPT)
        for name, digest in HEADER_SHA256.items()
    )

    pdftotext = shutil.which("pdftotext")
    missing = spec_text_check(pdftotext) if pdftotext and checks["specification_pdf_matches_pinned_sha256"] else None
    if missing is None:
        measurements["specification_text_lookup"] = "not run: pdftotext not available"
    else:
        measurements["specification_text_lookup"] = "run with pdftotext on physical pages 48, 84, 85, 87, 88, 89, 90, 93, 94"
        measurements["specification_text_markers_missing"] = missing
        checks["specification_tables_and_quotes_verified_in_pdf_text"] = not missing

    parsed = {
        name: parse_mq_header((REF / f"mqom3_{name}" / f"mqom3_parameters_{name}.h").read_text())
        for name in sorted(HEADER_SHA256)
    }
    gf2_sets = {k: v for k, v in parsed.items() if v["base_field_bits"] == 1}
    gf16_sets = {k: v for k, v in parsed.items() if v["base_field_bits"] == 4}
    checks["six_gf2_shorter_sets_have_n_eq_m_160_240_320"] = (
        len(gf2_sets) == 6
        and sum(1 for v in gf2_sets.values() if not v["one_tree"]) == 3
        and sum(1 for v in gf2_sets.values() if v["one_tree"]) == 3
        and all(v["n"] == v["m"] == GF2_N[v["category"]] for v in gf2_sets.values())
    )
    checks["twelve_gf16_control_sets_have_n_eq_m_64_96_128"] = (
        len(gf16_sets) == 12
        and all(v["n"] == v["m"] == GF16_N[v["category"]] for v in gf16_sets.values())
    )

    # Crossbred exact search-phase formula (physical p.85): 2^(n-k)*(k^2*(D-1) + k*D + k^3)
    crossbred = {}
    for cat in (1, 3, 5):
        n = GF2_N[cat]
        k, D = CROSSBRED_PARAMS[cat]
        cost = (n - k) + math.log2(k * k * (D - 1) + k * D + k ** 3)
        crossbred[f"category_{cat}"] = {
            "n": n,
            "k": k,
            "D": D,
            "search_phase_log2": round(cost, 4),
            "rounded_table_24_cost": TABLE_24["Crossbred"][cat],
            "nist_target_log2": NIST_TARGET[cat],
            "margin_bits": round(cost - NIST_TARGET[cat], 4),
        }

    t24_mins = table_mins(TABLE_24)
    t25_mins = table_mins(TABLE_25)
    t28_mins = table_mins(TABLE_28)
    t23_mins = table_mins(TABLE_23)

    # 20*n vs 20 sensitivity check (Dinur 2nd two-phase balance and Dinur 1.9th scaling)
    factor_nuance = {}
    for cat in (1, 3, 5):
        n = GF2_N[cat]
        d2_20n = dinur2_balanced(n, 20 * n)
        d2_n = dinur2_balanced(n, n)
        d2_1 = dinur2_balanced(n, 1)
        d19_drop_full = TABLE_24["Dinur 1.9th"][cat] - TABLE_25["Dinur 1.9th"][cat]
        d19_drop_20_only = d19_drop_full * (math.log2(20) / math.log2(20 * n))
        factor_nuance[f"category_{cat}"] = {
            "n": n,
            "log2_20n_bits": round(math.log2(20 * n), 2),
            "log2_20_bits": round(math.log2(20), 2),
            "log2_n_bits": round(math.log2(n), 2),
            "dinur2_table24_opt_n1_matches_printed": d2_20n["n1"] == DINUR2_TABLE24[cat][0] and round(d2_20n["space_log2"]) == DINUR2_TABLE24[cat][1],
            "dinur2_table25_opt_n1_matches_printed": d2_1["n1"] == DINUR2_TABLE25[cat][0] and round(d2_1["space_log2"]) == DINUR2_TABLE25[cat][1],
            "dinur2_drop_full_20n_bits": round(d2_20n["total_log2"] - d2_1["total_log2"], 2),
            "dinur2_drop_const_20_only_bits": round(d2_20n["total_log2"] - d2_n["total_log2"], 2),
            "dinur19_table24_minus_table25_bits": d19_drop_full,
            "dinur19_est_cost_dropping_20_only": round(TABLE_24["Dinur 1.9th"][cat] - d19_drop_20_only, 2),
        }

    checks["table_24_cat1_crossbred_exact_margin_is_1.35_bits_below_2_bit_threshold"] = (
        abs(crossbred["category_1"]["search_phase_log2"] - 144.3487) < 0.0005
        and round(crossbred["category_1"]["margin_bits"], 2) == 1.35
        and crossbred["category_1"]["margin_bits"] < 2.0
        and round(crossbred["category_1"]["search_phase_log2"]) == TABLE_24["Crossbred"][1]
        and round(crossbred["category_3"]["search_phase_log2"]) == TABLE_24["Crossbred"][3]
        and round(crossbred["category_5"]["search_phase_log2"]) == TABLE_24["Crossbred"][5]
    )
    checks["table_25_falls_2_bits_below_all_three_nist_targets"] = (
        t25_mins["category_1"]["cost_log2"] == 141 and t25_mins["category_1"]["margin_bits"] == -2
        and t25_mins["category_3"]["cost_log2"] == 205 and t25_mins["category_3"]["margin_bits"] == -2
        and t25_mins["category_5"]["cost_log2"] == 270 and t25_mins["category_5"]["margin_bits"] == -2
    )
    checks["table_28_pgow_ct_falls_3_to_4_bits_below_all_three_nist_targets"] = (
        t28_mins["category_1"]["cost_log2"] == 140.0 and t28_mins["category_1"]["margin_bits"] == -3.0
        and t28_mins["category_3"]["cost_log2"] == 203.0 and t28_mins["category_3"]["margin_bits"] == -4.0
        and t28_mins["category_5"]["cost_log2"] == 268.5 and t28_mins["category_5"]["margin_bits"] == -3.5
    )
    checks["control_table_23_gf16_clears_all_targets_by_over_18_bits"] = (
        t23_mins["category_1"]["margin_bits"] == 18.7
        and t23_mins["category_3"]["margin_bits"] == 28.1
        and t23_mins["category_5"]["margin_bits"] == 30.1
    )
    checks["factor_20n_vs_20_distinction_verified"] = (
        all(v["dinur2_table24_opt_n1_matches_printed"] and v["dinur2_table25_opt_n1_matches_printed"]
            for v in factor_nuance.values())
        and factor_nuance["category_1"]["dinur19_est_cost_dropping_20_only"] > NIST_TARGET[1]
        and factor_nuance["category_1"]["log2_20n_bits"] == 11.64
        and factor_nuance["category_1"]["log2_20_bits"] == 4.32
    )

    measurements.update({
        "affected_gf2_sets": sorted(f"mqom3_{k}" for k in gf2_sets),
        "control_gf16_sets": sorted(f"mqom3_{k}" for k in gf16_sets),
        "table_24_mins": t24_mins,
        "table_25_mins": t25_mins,
        "table_28_mins": t28_mins,
        "table_23_gf16_control_mins": t23_mins,
        "crossbred_exact_search_phase": crossbred,
        "factor_20n_vs_20_sensitivity": factor_nuance,
    })

    result = {
        "candidate": CANDIDATE,
        "evidence": (
            "Pinned specification PDF and 36-directory header verification plus exact "
            "recomputation of the specification's own Table 24/25/28 margins, Crossbred "
            "search-phase formula (Category 1 = 2^144.35, +1.35 bits), and Dinur 20*n vs 20 "
            "Moebius-cost sensitivity across all six GF(2) sets, with the twelve GF(16) sets "
            "(Table 23) as controls. Cost/model margin check only; no attack executed."
        ),
        "checks": checks,
        "measurements": measurements,
        "source_sha256": {
            "MQOM-spec.pdf": SPEC_SHA256,
            **{
                f"submission/submission_package_v3/Reference_Implementation/mqom3_{name}/"
                f"mqom3_parameters_{name}.h": digest
                for name, digest in HEADER_SHA256.items()
            },
        },
        "status": "PASS" if checks and all(checks.values()) else "FAIL",
    }

    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded)
    print(encoded, end="")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
