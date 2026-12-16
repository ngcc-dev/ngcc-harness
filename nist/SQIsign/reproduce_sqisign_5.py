#!/usr/bin/env python3
"""Check SQIsign-5: pinned Theorem 8.1.7 and ePrint 2026/1775 Rev. 2 v3.0 bounds."""

from __future__ import annotations

import argparse
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"
LOG2_SIGN_QUERIES = 64
SIGNING_SEED_BYTES = 48
SIGNING_SEED_BITS = 8 * SIGNING_SEED_BYTES

REV2_SOURCE = {
    "id": "sqisign-proof-note",
    "eprint": "2026/1775",
    "url": "https://eprint.iacr.org/2026/1775",
    "authors": ["Maher Mamah", "David Jao"],
    "title": "A Note on the Security Proof of SQIsign",
    "revision": "Revision 2",
    "date": "2026-12-14",
    "pages": 13,
    "pdf_sha256_citation": "2497331505763be8288879eb7c8f6c6c3a3710a40d2951e78bb8d566df3bfaa3",
    "citation_verification_note": (
        "Versioned literature citation metadata only; this offline script checks "
        "the registered security/sources.json metadata entry and does not fetch "
        "or hash the external ePrint PDF."
    ),
    "anchors": {
        "corollary_1_2": "p. 5: v3.0 commitment min-entropy mu <= 4 / (2^lambda * sqrt(p)) for p >= 2^(2*lambda + 9) and Nmix >= p * 2^(2*lambda)",
        "proposition_1_and_corollary_2": "p. 7: product chi^2 bound for the wHVZK simulator",
        "theorem_3_and_corollary_3_2": "p. 10: v3.0 ROM EUF-CMA statistical terms (q+1)(2*sqrt(s)+1)/2^lambda + 4(q+s+1)s/(2^lambda*sqrt(p))",
        "table_1": "p. 11: summary of v2.0 and v3.0 concrete parameter bounds",
        "qrom_aim_eq_2": "pp. 11-12: QROM+AIM Eq. (2) query boundary q <= 2^(lambda/2)",
    },
}

SETS = {
    "p324_3": {"c": 3, "f": 324, "lambda": 128, "target": 143},
    "p500_27": {"c": 27, "f": 500, "lambda": 192, "target": 207},
    "p664_17": {"c": 17, "f": 664, "lambda": 256, "target": 272},
}


def log2_integer(value: int) -> float:
    return math.log2(value)


def log2_fraction(value: Fraction) -> float:
    return math.log2(value.numerator) - math.log2(value.denominator)


def ceil_isqrt(n: int) -> int:
    """Smallest nonnegative integer x with x**2 >= n."""
    if n <= 0:
        return 0
    r = math.isqrt(n)
    return r if r * r >= n else r + 1


def ceil_icbrt(n: int) -> int:
    """Smallest nonnegative integer x with x**3 >= n."""
    if n <= 0:
        return 0
    lo = 1
    hi = 1 << ((n.bit_length() + 2) // 3)
    while hi ** 3 < n:
        hi <<= 1
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** 3 >= n:
            hi = mid
        else:
            lo = mid + 1
    return lo


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    sign_queries = 1 << LOG2_SIGN_QUERIES
    sqrt_sign_queries = math.isqrt(sign_queries)
    cor3_2_s_factor = 2 * sqrt_sign_queries + 1
    seed_floor_denom = 1 << SIGNING_SEED_BITS

    rows = []
    exact_gates = {
        "thm817_at_first_ge_1": True,
        "thm817_at_first_minus_1_lt_1": True,
        "thm817_at_target_gt_1": True,
        "thm817_min_entropy_lt_1": True,
        "cor3_at_first_ge_1": True,
        "cor3_at_first_minus_1_lt_1": True,
        "cor3_dom_at_qs64_lt_1": True,
        "cor3_dom_at_target_gt_1": True,
        "cor3_second_at_qs64_lt_1": True,
        "cor3_second_at_q2lam_lt_1": True,
        "cor3_second_at_target_lt_1": True,
        "q23_crossing_ge": True,
        "q23_minus_1_lt": True,
        "q_qrom_aim_crossing_ge": True,
        "q_qrom_aim_minus_1_lt": True,
    }
    thm817_below_seed_floor: list[bool] = []
    cor1_2_below_seed_floor: list[bool] = []
    seed_floor_sub_num_den: dict[str, tuple[int, int]] = {}

    for name, values in SETS.items():
        lam = values["lambda"]
        target = values["target"]
        prime = values["c"] * (1 << values["f"]) - 1
        log2_p = math.log2(prime)
        two_lam = 1 << lam
        two_lam_plus_1 = 1 << (lam + 1)
        q_at_category_work = 1 << target
        q_2lam = two_lam

        # --- Pinned specification Theorem 8.1.7 (physical p. 106) ---
        # Statistical term: (q + 1) * (s + 1) / 2^(lambda + 1).
        first_vacuous_q = (two_lam_plus_1 + sign_queries) // (sign_queries + 1) - 1
        thm817_at_first_ge_1 = (first_vacuous_q + 1) * (sign_queries + 1) >= two_lam_plus_1
        thm817_at_first_minus_1_lt_1 = first_vacuous_q * (sign_queries + 1) < two_lam_plus_1
        thm817_at_target_gt_1 = (q_at_category_work + 1) * (sign_queries + 1) > two_lam_plus_1
        exact_gates["thm817_at_first_ge_1"] &= thm817_at_first_ge_1
        exact_gates["thm817_at_first_minus_1_lt_1"] &= thm817_at_first_minus_1_lt_1
        exact_gates["thm817_at_target_gt_1"] &= thm817_at_target_gt_1

        thm817_first_q_log2 = log2_integer(first_vacuous_q)
        thm817_term_at_target = Fraction((q_at_category_work + 1) * (sign_queries + 1), two_lam_plus_1)

        # Printed per-pair min-entropy factor: 1 / (sqrt(p) * 2^lambda)
        log2_thm817_per_pair = -lam - log2_p / 2.0
        # Exact integer squaring: 1 / (sqrt(p) * 2^lam) < 2^-384 <=> 2^(2*384) < p * 2^(2*lam)
        thm817_per_pair_lt_seed_floor = (seed_floor_denom ** 2) < prime * (two_lam ** 2)
        thm817_below_seed_floor.append(thm817_per_pair_lt_seed_floor)

        # Printed final min-entropy term at q = 2^lambda, s = 2^64:
        # (q + s + 1) * s / (sqrt(p) * 2^lambda)
        thm817_me_num = (q_2lam + sign_queries + 1) * sign_queries
        exact_gates["thm817_min_entropy_lt_1"] &= (thm817_me_num ** 2) < prime * (two_lam ** 2)
        log2_final_min_entropy_term = (
            log2_integer(q_2lam + sign_queries + 1)
            + LOG2_SIGN_QUERIES
            - log2_p / 2.0
            - lam
        )

        # --- ePrint 2026/1775 Rev. 2 (2026-12-14), Corollary 1(2) & Corollary 3(2) ---
        # Table 9 sets Dmix = next_prime(p * 2^(2*lambda)) >= p * 2^(2*lambda).
        cor1_2_min_p_exponent = 2 * lam + 9
        cor1_2_premise_holds = prime >= (1 << cor1_2_min_p_exponent)
        log2_cor1_2_mu = 2.0 - lam - log2_p / 2.0
        # Exact integer squaring: 4 / (2^lam * sqrt(p)) < 2^-384 <=> (4 * 2^384)^2 < p * 2^(2*lam)
        cor1_2_mu_lt_seed_floor = ((4 * seed_floor_denom) ** 2) < prime * (two_lam ** 2)
        cor1_2_below_seed_floor.append(cor1_2_mu_lt_seed_floor)

        # Substituted 48-byte signing-seed floor lower bound at q = 2^lambda, s = 2^64:
        # (q + s + 1) * s * 2^-384
        seed_sub_num = (q_2lam + sign_queries + 1) * sign_queries
        seed_floor_sub_num_den[name] = (seed_sub_num, seed_floor_denom)
        seed_sub_frac = Fraction(seed_sub_num, seed_floor_denom)
        log2_seed_sub_at_q2lam = log2_fraction(seed_sub_frac)

        # Dominant wHVZK term in Corollary 3(2): (q + 1) * (2*sqrt(s) + 1) / 2^lambda.
        first_q_cor3 = (two_lam + cor3_2_s_factor - 1) // cor3_2_s_factor - 1
        cor3_at_first_ge_1 = (first_q_cor3 + 1) * cor3_2_s_factor >= two_lam
        cor3_at_first_minus_1_lt_1 = first_q_cor3 * cor3_2_s_factor < two_lam
        cor3_dom_at_qs64_lt_1 = (sign_queries + 1) * cor3_2_s_factor < two_lam
        cor3_dom_at_target_gt_1 = (q_at_category_work + 1) * cor3_2_s_factor > two_lam
        exact_gates["cor3_at_first_ge_1"] &= cor3_at_first_ge_1
        exact_gates["cor3_at_first_minus_1_lt_1"] &= cor3_at_first_minus_1_lt_1
        exact_gates["cor3_dom_at_qs64_lt_1"] &= cor3_dom_at_qs64_lt_1
        exact_gates["cor3_dom_at_target_gt_1"] &= cor3_dom_at_target_gt_1

        cor3_first_q_log2 = log2_integer(first_q_cor3)
        cor3_dom_at_qs64 = Fraction((sign_queries + 1) * cor3_2_s_factor, two_lam)
        cor3_dom_at_target = Fraction((q_at_category_work + 1) * cor3_2_s_factor, two_lam)

        # Second (min-entropy) term in Corollary 3(2): 4 * (q + s + 1) * s / (2^lambda * sqrt(p)).
        sec_num_qs64 = 4 * (2 * sign_queries + 1) * sign_queries
        sec_num_q2lam = 4 * (q_2lam + sign_queries + 1) * sign_queries
        sec_num_target = 4 * (q_at_category_work + sign_queries + 1) * sign_queries
        rhs_sq = prime * (two_lam ** 2)
        exact_gates["cor3_second_at_qs64_lt_1"] &= (sec_num_qs64 ** 2) < rhs_sq
        exact_gates["cor3_second_at_q2lam_lt_1"] &= (sec_num_q2lam ** 2) < rhs_sq
        exact_gates["cor3_second_at_target_lt_1"] &= (sec_num_target ** 2) < rhs_sq

        log2_cor3_2_second_at_qs64 = (
            log2_integer(sec_num_qs64) - lam - log2_p / 2.0
        )
        log2_cor3_2_second_at_q2lam = (
            log2_integer(sec_num_q2lam) - lam - log2_p / 2.0
        )
        log2_cor3_2_second_at_category_work = (
            log2_integer(sec_num_target) - lam - log2_p / 2.0
        )

        # General s <= q regime (ROM): derive exact integer crossing q_23 for
        # q * sqrt(q) >= 2^lambda <=> q^3 >= 2^(2*lambda).
        two_2lam = 1 << (2 * lam)
        q_23 = ceil_icbrt(two_2lam)
        exact_gates["q23_crossing_ge"] &= (q_23 ** 3) >= two_2lam
        exact_gates["q23_minus_1_lt"] &= ((q_23 - 1) ** 3) < two_2lam
        q_23_log2 = log2_integer(q_23)

        # QROM+AIM Eq. (2) regime (Rev. 2, pp. 11-12): q^2 >= 2^lambda.
        q_qrom_aim = ceil_isqrt(two_lam)
        exact_gates["q_qrom_aim_crossing_ge"] &= (q_qrom_aim ** 2) >= two_lam
        exact_gates["q_qrom_aim_minus_1_lt"] &= ((q_qrom_aim - 1) ** 2) < two_lam
        q_qrom_aim_log2 = log2_integer(q_qrom_aim)

        rows.append({
            "parameter": name,
            "lambda": lam,
            "target_gate_exponent": target,
            "log2_p": round(log2_p, 4),
            "sign_queries_log2": LOG2_SIGN_QUERIES,
            "signing_seed_floor_log2": -SIGNING_SEED_BITS,
            "theorem_8_1_7": {
                "first_integer_q_making_statistical_term_at_least_one": first_vacuous_q,
                "first_integer_q_log2": round(thm817_first_q_log2, 9),
                "gap_below_target_bits": round(target - thm817_first_q_log2, 9),
                "exact_term_at_first_q_ge_1": thm817_at_first_ge_1,
                "exact_term_at_first_q_minus_1_lt_1": thm817_at_first_minus_1_lt_1,
                "exact_num_minus_denom_at_first_q": (first_vacuous_q + 1) * (sign_queries + 1) - two_lam_plus_1,
                "exact_num_minus_denom_at_first_q_minus_1": first_vacuous_q * (sign_queries + 1) - two_lam_plus_1,
                "log2_statistical_term_at_category_work": round(log2_fraction(thm817_term_at_target), 6),
                "log2_per_pair_bound": round(log2_thm817_per_pair, 4),
                "seed_floor_exceeds_per_pair_bound": thm817_per_pair_lt_seed_floor,
                "log2_final_min_entropy_term_at_q_2lambda": round(log2_final_min_entropy_term, 4),
                "log2_seed_floor_substituted_term_at_q_2lambda": round(log2_seed_sub_at_q2lam, 9),
            },
            "eprint_2026_1775_rev2": {
                "applicable_to_v3": True,
                "corollary_1_2_min_p_exponent": cor1_2_min_p_exponent,
                "corollary_1_2_premise_holds": cor1_2_premise_holds,
                "corollary_1_2_mu_log2": round(log2_cor1_2_mu, 4),
                "seed_floor_exceeds_corollary_1_2_mu": cor1_2_mu_lt_seed_floor,
                "corollary_3_2_first_vacuous_q": first_q_cor3,
                "corollary_3_2_first_vacuous_q_log2": round(cor3_first_q_log2, 9),
                "corollary_3_2_gap_below_target_bits": round(target - cor3_first_q_log2, 9),
                "corollary_3_2_exact_dominant_at_first_q_ge_1": cor3_at_first_ge_1,
                "corollary_3_2_exact_dominant_at_first_q_minus_1_lt_1": cor3_at_first_minus_1_lt_1,
                "corollary_3_2_exact_num_minus_denom_at_first_q": (first_q_cor3 + 1) * cor3_2_s_factor - two_lam,
                "corollary_3_2_exact_num_minus_denom_at_first_q_minus_1": first_q_cor3 * cor3_2_s_factor - two_lam,
                "corollary_3_2_dominant_log2_at_q_eq_s_eq_2_64": round(log2_fraction(cor3_dom_at_qs64), 9),
                "corollary_3_2_dominant_log2_at_category_work": round(log2_fraction(cor3_dom_at_target), 6),
                "corollary_3_2_second_term_log2_at_q_eq_s_eq_2_64": round(log2_cor3_2_second_at_qs64, 4),
                "corollary_3_2_second_term_log2_at_q_2lambda": round(log2_cor3_2_second_at_q2lam, 4),
                "corollary_3_2_second_term_log2_at_category_work": round(log2_cor3_2_second_at_category_work, 4),
                "rom_general_s_le_q_crossing_q": q_23,
                "rom_general_s_le_q_exact_q3_ge_2_2lambda": (q_23 ** 3) >= two_2lam,
                "rom_general_s_le_q_exact_q_minus_1_cubed_lt_2_2lambda": ((q_23 - 1) ** 3) < two_2lam,
                "rom_general_s_le_q_bit_security": round(q_23_log2, 6),
                "qrom_aim_crossing_q": q_qrom_aim,
                "qrom_aim_exact_q2_ge_2_lambda": (q_qrom_aim ** 2) >= two_lam,
                "qrom_aim_exact_q_minus_1_sq_lt_2_lambda": ((q_qrom_aim - 1) ** 2) < two_lam,
                "qrom_aim_bit_security": round(q_qrom_aim_log2, 6),
                "nmix_needed_for_full_lambda_bits_log2": round(log2_p + 3 * lam, 2),
            },
        })

    spec_path = HERE / "SQIsign-spec.pdf"
    rules_path = ROOT / "doc/NIST-rules.md"
    rules = rules_path.read_text(encoding="utf-8") if rules_path.is_file() else ""

    sources_path = ROOT / "security/sources.json"
    proof_note_entry = None
    if sources_path.is_file():
        for entry in json.loads(sources_path.read_text(encoding="utf-8")):
            if entry.get("id") == "sqisign-proof-note":
                proof_note_entry = entry
                break

    lvl3_seed_num, lvl3_seed_den = seed_floor_sub_num_den["p500_27"]
    lvl5_seed_num, lvl5_seed_den = seed_floor_sub_num_den["p664_17"]

    checks = {
        "pinned_specification": (
            spec_path.is_file()
            and hashlib.sha256(spec_path.read_bytes()).hexdigest() == SPEC_SHA256
        ),
        "nist_2^64_baseline_recorded": (
            "2^64 chosen-message signing queries" in " ".join(rules.split())
        ),
        "sources_json_records_rev2_proof_note_metadata": (
            proof_note_entry is not None
            and proof_note_entry.get("url") == REV2_SOURCE["url"]
            and r"2\lambda/3" in proof_note_entry.get("required_text", [])
            and "SQIsign" in proof_note_entry.get("schemes", [])
            and REV2_SOURCE["date"] in proof_note_entry.get("role", "")
        ),
        "exact_sqrt_sign_queries": sqrt_sign_queries * sqrt_sign_queries == sign_queries,
        "theorem_8_1_7_exact_threshold_and_minus_one_control": (
            exact_gates["thm817_at_first_ge_1"]
            and exact_gates["thm817_at_first_minus_1_lt_1"]
            and all(
                math.isclose(
                    row["theorem_8_1_7"]["first_integer_q_log2"],
                    exp_q,
                    abs_tol=1e-6,
                )
                and row["theorem_8_1_7"]["first_integer_q_log2"] < row["target_gate_exponent"]
                and math.isclose(
                    row["theorem_8_1_7"]["gap_below_target_bits"],
                    exp_gap,
                    abs_tol=1e-6,
                )
                for row, exp_q, exp_gap in zip(rows, [65, 129, 193], [78, 78, 79])
            )
        ),
        "theorem_8_1_7_category_work_makes_bound_vacuous": exact_gates["thm817_at_target_gt_1"],
        "theorem_8_1_7_min_entropy_values_match_and_below_one": (
            exact_gates["thm817_min_entropy_lt_1"]
            and all(
                math.isclose(
                    row["theorem_8_1_7"]["log2_final_min_entropy_term_at_q_2lambda"],
                    expected,
                    abs_tol=0.01,
                )
                for row, expected in zip(rows, [-98.7925, -188.3774, -270.0437])
            )
        ),
        "rev2_corollary_1_2_premise_p_ge_2_2lambda_plus_9_holds_for_all_v3_sets": all(
            row["eprint_2026_1775_rev2"]["corollary_1_2_premise_holds"] for row in rows
        ),
        "rev2_corollary_1_2_mu_values_match": all(
            math.isclose(
                row["eprint_2026_1775_rev2"]["corollary_1_2_mu_log2"],
                expected,
                abs_tol=0.01,
            )
            for row, expected in zip(rows, [-288.7925, -442.3774, -588.0437])
        ),
        "rev2_corollary_3_2_exact_threshold_and_minus_one_control": (
            exact_gates["cor3_at_first_ge_1"]
            and exact_gates["cor3_at_first_minus_1_lt_1"]
            and all(
                math.isclose(
                    row["eprint_2026_1775_rev2"]["corollary_3_2_first_vacuous_q_log2"],
                    exp_q,
                    abs_tol=1e-6,
                )
                and row["eprint_2026_1775_rev2"]["corollary_3_2_first_vacuous_q_log2"]
                < row["target_gate_exponent"]
                and math.isclose(
                    row["eprint_2026_1775_rev2"]["corollary_3_2_gap_below_target_bits"],
                    exp_gap,
                    abs_tol=1e-6,
                )
                for row, exp_q, exp_gap in zip(rows, [95, 159, 223], [48, 48, 49])
            )
        ),
        "rev2_corollary_3_2_dominant_term_at_qs64_and_category_work": (
            exact_gates["cor3_dom_at_qs64_lt_1"]
            and exact_gates["cor3_dom_at_target_gt_1"]
            and all(
                math.isclose(
                    row["eprint_2026_1775_rev2"]["corollary_3_2_dominant_log2_at_q_eq_s_eq_2_64"],
                    exp_qs64,
                    abs_tol=1e-6,
                )
                and row["eprint_2026_1775_rev2"]["corollary_3_2_dominant_log2_at_category_work"] > 0.0
                for row, exp_qs64 in zip(rows, [-31.0, -95.0, -159.0])
            )
        ),
        "rev2_corollary_3_2_second_min_entropy_term_exact_and_below_one": (
            exact_gates["cor3_second_at_qs64_lt_1"]
            and exact_gates["cor3_second_at_q2lam_lt_1"]
            and exact_gates["cor3_second_at_target_lt_1"]
            and all(
                math.isclose(
                    row["eprint_2026_1775_rev2"]["corollary_3_2_second_term_log2_at_q_eq_s_eq_2_64"],
                    exp_qs64,
                    abs_tol=0.01,
                )
                and math.isclose(
                    row["eprint_2026_1775_rev2"]["corollary_3_2_second_term_log2_at_q_2lambda"],
                    exp_q2lam,
                    abs_tol=0.01,
                )
                for row, exp_qs64, exp_q2lam in zip(
                    rows,
                    [-159.7925, -313.3774, -459.0437],
                    [-96.7925, -186.3774, -268.0437],
                )
            )
        ),
        "rev2_general_s_le_q_exact_crossing_and_minus_one_control": (
            exact_gates["q23_crossing_ge"]
            and exact_gates["q23_minus_1_lt"]
            and all(
                math.isclose(
                    row["eprint_2026_1775_rev2"]["rom_general_s_le_q_bit_security"],
                    expected,
                    abs_tol=1e-4,
                )
                and row["eprint_2026_1775_rev2"]["rom_general_s_le_q_bit_security"] < row["lambda"]
                and row["eprint_2026_1775_rev2"]["rom_general_s_le_q_bit_security"]
                < row["target_gate_exponent"]
                for row, expected in zip(rows, [85.3333, 128.0, 170.6667])
            )
        ),
        "rev2_qrom_aim_exact_crossing_and_minus_one_control": (
            exact_gates["q_qrom_aim_crossing_ge"]
            and exact_gates["q_qrom_aim_minus_1_lt"]
            and all(
                math.isclose(
                    row["eprint_2026_1775_rev2"]["qrom_aim_bit_security"],
                    expected,
                    abs_tol=1e-6,
                )
                for row, expected in zip(rows, [64.0, 96.0, 128.0])
            )
        ),
        "signing_seed_floor_exceeds_thm817_and_cor1_2_bounds_at_levels_3_and_5": (
            thm817_below_seed_floor == [False, True, True]
            and cor1_2_below_seed_floor == [False, True, True]
            and all(
                math.isclose(
                    row["theorem_8_1_7"]["log2_per_pair_bound"],
                    expected,
                    abs_tol=0.01,
                )
                for row, expected in zip(rows, [-290.7925, -444.3774, -590.0437])
            )
        ),
        "signing_seed_floor_substituted_lower_bounds_at_levels_3_and_5": (
            (lvl3_seed_num * (1 << 128)) >= lvl3_seed_den
            and lvl3_seed_num < lvl3_seed_den
            and (lvl5_seed_num * (1 << 64)) >= lvl5_seed_den
            and lvl5_seed_num < lvl5_seed_den
        ),
    }

    result = {
        "finding": "SQIsign-5",
        "evidence": (
            "deterministic exact-inequality check of pinned Theorem 8.1.7 and ePrint 2026/1775 Rev. 2 "
            "(2026-12-14) Corollary 1(2) and Corollary 3(2) on all three SQIsign v3.0 sets; not an attack"
        ),
        "eprint_2026_1775_rev2_source": REV2_SOURCE,
        "theorem_8_1_7_terms": "(q+1)(s+1)/2^(lambda+1) + (q+s+1)s/(sqrt(p)*2^lambda)",
        "eprint_2026_1775_rev2_corollary_3_2_terms": (
            "(q+1)*(2*sqrt(s)+1)/2^lambda + 4*(q+s+1)*s/(2^lambda*sqrt(p))"
        ),
        "parameter_sets": rows,
        "checks": checks,
        "status": "PASS" if all(checks.values()) else "FAIL",
    }
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
