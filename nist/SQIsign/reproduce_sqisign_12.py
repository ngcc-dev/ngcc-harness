#!/usr/bin/env python3
"""SQIsign-12: latent arithmetic, mask, and point-transport defects in mp.c, ec.c, normalize.c, and Algorithm 4.99.

Three confirmed internal helper and specification defects exist across all
three trees without affecting top-level ``crypto_sign_*`` calls on current
call paths:

1. ``normalise`` in ``mp/ref/lvlx/mp.c`` loops ``while (i < n - 1 && !a->limbs[i]) ++i;``
   and then tests ``if (i == n)``, which is dead code; shrinking ``-2^(bitlen-1)``
   via ``ibz_set_bound`` fails to clear it to zero as documented, and ``ibz_abs``
   overflows back to ``-2^(bitlen-1) < 0``.
2. ``ec_is_equal`` in ``ec/ref/lvlx/ec.c`` documents ``Returns 0xFFFFFFFF (true)``
   but writes ``~l_zero & ~r_zero * lr_equal`` (``*`` instead of ``&``),
   returning ``0x00000001`` for all finite equal points.
3. ``Algorithm 4.99`` (``TwoIsogenyChain``) returns evaluated ``pts`` without
   applying the normalizing curve isomorphism, and ``ec_normalize_montgomery``
   in ``ec/ref/lvlx/normalize.c`` applies a 1D-theta-to-Montgomery matrix ``M``
   (which maps ``O = (1 : 0)`` to a finite point) when ``B != NULL``.

What the script does, on unmodified pinned sources:

1. checks the pinned specification pages and source lines across all three trees;
2. builds unmodified ``p324_3`` reference sources with a small C driver that
   calls the submitted ``ibz_set_bound``, ``ibz_abs``, ``ec_is_equal``, and
   ``ec_normalize_montgomery`` directly, verifying each defect alongside a
   passing control.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler or make).
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
SPEC = SCHEME / "SQIsign-spec.pdf"
PACKAGE = SCHEME / "submission/SQIsign"
SOURCE = PACKAGE / "Reference_Implementation/src"
SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"

PINNED = {
    "mp/ref/lvlx/mp.c": "08da97fe30cd2c2801f580502557013015722c1897f18c5db58dbcbca99ed318",
    "ec/ref/lvlx/ec.c": "44074c5fd519249aaf15666154a6a2f390c316cc7de5075bc596aec2fa93a32f",
    "ec/ref/lvlx/isog.c": "b83aae0dd85b7d43dc1d413cb56cf8f9a7d762007d13ba0a106cf74988a092cd",
    "ec/ref/lvlx/normalize.c": "48bfbf00836e4ec69e1a1ece00c33b923abfbfae4217467ad5900aef2992c874",
}

DRIVER = r"""
#include <stdint.h>
#include <mp.h>
#include <ec.h>

void ec_compute_montgomery_coefficient(ec_point_t *mont, const ec_point_t *th);
uint8_t ec_find_max_coefficient_in_list(fp2_t *max, const fp2_t *list, const uint8_t len);

void sqisign_witness_latent_checks(uint32_t out[10])
{
    /* 1. normalise() dead-code check on -2^63 at bitlen = 64 */
    ibz_t a, abs_a, ctrl, abs_ctrl;
    ibz_init(&a);
    ibz_init(&abs_a);
    ibz_init(&ctrl);
    ibz_init(&abs_ctrl);

    ibz_set(&a, 1, 2);
    ibz_mul_2exp(&a, &a, 63);
    ibz_neg(&a, &a);       /* a = -2^63, bitlen = 65 */
    ibz_set_bound(&a, 64); /* documented to set -2^(64-1) to zero; dead code leaves -2^63 */
    ibz_abs(&abs_a, &a);

    ibz_add(&ctrl, &a, &ibz_const_one); /* -(2^63 - 1) */
    ibz_set_bound(&ctrl, 64);
    ibz_abs(&abs_ctrl, &ctrl);

    out[0] = (uint32_t)ibz_is_zero(&a);
    out[1] = (uint32_t)(ibz_cmp(&abs_a, &ibz_const_zero) < 0);
    out[2] = (uint32_t)(ibz_cmp(&abs_ctrl, &ibz_const_zero) > 0);

    /* 2. ec_is_equal mask return value on finite vs infinity points */
    ec_point_t inf1, inf2, fin1, fin2, diff;
    ec_point_init(&inf1);
    ec_point_init(&inf2);
    fp2_set_small(&fin1.x, 7);
    fp2_set_one(&fin1.z);
    fp2_set_small(&fin2.x, 14);
    fp2_set_small(&fin2.z, 2); /* projectively equal to fin1 */
    fp2_set_small(&diff.x, 9);
    fp2_set_one(&diff.z);

    out[3] = ec_is_equal(&inf1, &inf2);
    out[4] = ec_is_equal(&fin1, &fin2);
    out[5] = ec_is_equal(&fin1, &diff);

    /* 3. ec_normalize_montgomery with B != NULL maps O = (1 : 0) off infinity */
    ec_curve_t E;
    ec_curve_init(&E);
    ec_point_t four_torsion;
    fp2_set_small(&four_torsion.x, 3);
    fp2_set_small(&four_torsion.z, 1);
    ec_basis_t B;
    ec_point_init(&B.P); /* O = (1 : 0) */
    ec_point_init(&B.Q);
    ec_point_init(&B.PmQ);
    bool ok = ec_normalize_montgomery(&E, &four_torsion, &B);
    out[6] = (uint32_t)ok;
    out[7] = ec_is_zero(&B.P); /* 0 if O was mapped to a finite point */

    /* Control: Algorithm 4.96 (NormalizeMontgomery) on four_torsion = (X_P : Z_P) */
    fp2_t na, nb, nbi, invs[3], cands[6], alg496_max;
    ec_point_t p0, p1, p2, m0, m1, m2;
    fp2_add(&na, &four_torsion.x, &four_torsion.z);
    fp2_sub(&nb, &four_torsion.x, &four_torsion.z);
    fp2_mul_by_i(&nbi, &nb, 0);
    p0.x = na; p0.z = nb;
    fp2_add(&p1.x, &na, &nb);
    fp2_sub(&p1.z, &na, &nb);
    fp2_add(&p2.x, &na, &nbi);
    fp2_sub(&p2.z, &na, &nbi);
    ec_compute_montgomery_coefficient(&m0, &p0);
    ec_compute_montgomery_coefficient(&m1, &p1);
    ec_compute_montgomery_coefficient(&m2, &p2);
    invs[0] = m0.z; invs[1] = m1.z; invs[2] = m2.z;
    fp2_batched_inv(invs, 3);
    fp2_mul(&cands[0], &m0.x, &invs[0]);
    fp2_mul(&cands[1], &m1.x, &invs[1]);
    fp2_mul(&cands[2], &m2.x, &invs[2]);
    fp2_neg(&cands[3], &cands[0]);
    fp2_neg(&cands[4], &cands[1]);
    fp2_neg(&cands[5], &cands[2]);
    ec_find_max_coefficient_in_list(&alg496_max, cands, 6);
    out[8] = fp2_is_equal(&E.A, &alg496_max);
    out[9] = fp2_is_one(&E.C);
}
"""


def build(parameter: str, output: Path, driver: Path) -> None:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), f"lib/{parameter}.so"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if dry.returncode:
        raise RuntimeError(dry.stdout + dry.stderr)
    line = next((item for item in dry.stdout.splitlines() if " -shared " in item), None)
    if line is None:
        raise RuntimeError("could not obtain the SQIsign reference compile command")
    cmd = shlex.split(line)
    cmd[cmd.index("-o") + 1] = str(output)
    cmd.insert(cmd.index("-lm"), str(driver))
    completed = subprocess.run(cmd, cwd=SCHEME, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stdout + completed.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in PINNED}
    texts = {name: (SOURCE / name).read_text(encoding="utf-8") for name in PINNED}

    checks: dict[str, bool] = {
        "pinned_sources": hashes == PINNED,
        "source_normalise_has_unreachable_i_eq_n_guard": (
            "while (i < n - 1 && !a->limbs[i])\n        ++i;\n    if (i == n)" in texts["mp/ref/lvlx/mp.c"]
        ),
        "source_ec_is_equal_uses_multiply_instead_of_bitwise_and": (
            "// Returns 0xFFFFFFFF (true) if P=Q, 0 (false) otherwise" in texts["ec/ref/lvlx/ec.c"]
            and "return (l_zero & r_zero) | (~l_zero & ~r_zero * lr_equal);" in texts["ec/ref/lvlx/ec.c"]
        ),
        "source_isog_is_sole_caller_of_ec_normalize_montgomery_and_passes_null": (
            "if (!ec_normalize_montgomery(curve, &splits[current], NULL))" in texts["ec/ref/lvlx/isog.c"]
            and "if (!ec_theta_to_montgomery(E, &M, four_torsion))" in texts["ec/ref/lvlx/normalize.c"]
        ),
        "additional_implementations_share_affected_files": all(
            (PACKAGE / "Additional_Implementations" / tree / "src" / name).read_bytes() == (SOURCE / name).read_bytes()
            for tree in ("broadwell", "arm64") for name in PINNED
        ),
    }

    spec_checked = bool(shutil.which("pdftotext")) and SPEC.is_file()
    if spec_checked:
        def norm_page(p: int) -> str:
            out = subprocess.run(["pdftotext", "-layout", "-f", str(p), "-l", str(p), str(SPEC), "-"], capture_output=True, text=True).stdout
            return re.sub(r"\s+", "", out)

        p28, p62 = norm_page(28), norm_page(62)
        checks["spec_pages_28_and_62_state_ibz_bound_and_untransported_pts"] = (
            hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256
            and "satisfies|a|<2b−1" in p28
            and "NormalizeMontgomery(Q)" in p62
            and "pts" in p62
        )

    result: dict = {"id": "SQIsign-12", "source_sha256": hashes}
    if not shutil.which("cc") or not shutil.which("make"):
        result.update(status="SKIP", reason="C compiler or make unavailable", checks=checks)
    else:
        with tempfile.TemporaryDirectory(prefix="sqisign-12-") as tmp:
            tmpdir = Path(tmp)
            driver = tmpdir / "latent_driver.c"
            so = tmpdir / "p324_3.so"
            driver.write_text(DRIVER, encoding="utf-8")
            build("p324_3", so, driver)
            lib = ctypes.CDLL(str(so))
            out = (ctypes.c_uint32 * 10)()
            lib.sqisign_witness_latent_checks.argtypes = [ctypes.POINTER(ctypes.c_uint32)]
            lib.sqisign_witness_latent_checks.restype = None
            lib.sqisign_witness_latent_checks(out)
            vals = [int(x) for x in out]

            checks.update({
                "normalise_fails_to_zero_min_twos_complement_and_ibz_abs_stays_negative": (
                    vals[0] == 0 and vals[1] == 1
                ),
                "control_ibz_abs_is_positive_above_min_twos_complement": vals[2] == 1,
                "control_ec_is_equal_returns_full_mask_on_infinity_and_zero_on_distinct": (
                    vals[3] == 0xFFFFFFFF and vals[5] == 0
                ),
                "ec_is_equal_returns_1_instead_of_0xffffffff_on_equal_finite_points": vals[4] == 1,
                "ec_normalize_montgomery_with_basis_maps_point_at_infinity_to_finite_point": (
                    vals[6] == 1 and vals[7] == 0
                ),
                "control_ec_normalize_montgomery_E_matches_algorithm_4_96": (
                    vals[8] == 0xFFFFFFFF and vals[9] == 0xFFFFFFFF
                ),
            })
            result.update(
                status="PASS" if all(checks.values()) else "FAIL",
                checks=checks,
                measurements={
                    "specification_text_checked": spec_checked,
                    "min_twos_complement_zeroed": vals[0],
                    "ibz_abs_of_min_is_negative": vals[1],
                    "ec_is_equal_infinity_hex": f"0x{vals[3]:08x}",
                    "ec_is_equal_finite_hex": f"0x{vals[4]:08x}",
                    "ec_is_zero_after_normalize_montgomery_hex": f"0x{vals[7]:08x}",
                    "ec_normalize_montgomery_matches_alg496_A_hex": f"0x{vals[8]:08x}",
                    "ec_normalize_montgomery_C_is_one_hex": f"0x{vals[9]:08x}",
                },
                evidence=(
                    "Direct calls into the unmodified p324_3 reference library confirm that "
                    "ibz_set_bound(-2^63, 64) leaves -2^63 nonzero with ibz_abs(-2^63) < 0, "
                    "ec_is_equal returns 0x00000001 instead of 0xFFFFFFFF on finite equal points, "
                    "and ec_normalize_montgomery maps O = (1 : 0) off infinity when B != NULL."
                ),
                limitations=[
                    "All three defects are currently latent on top-level crypto_sign_* paths.",
                ],
            )

    rendered = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
