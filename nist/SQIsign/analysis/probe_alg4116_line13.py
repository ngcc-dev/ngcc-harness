#!/usr/bin/env python3
"""Focused probe of SQIsign Algorithm 4.116 line 13 zero-coordinate check.

Checks whether enforcing printed Algorithm 4.116 line 13 unconditionally
(removing ``verify &&`` at ``src/hd/ref/lvlx/theta_isogenies.c:47`` so the
zero-coordinate test runs on every step, including ``verify == false`` signing
steps and all ultimate splitting steps ``i == n - 1``) rejects honest Reference
``p324_3`` signatures across 16 deterministic trials, and counts zero entries
across all eight ``TT1`` / ``TT2`` coordinates.

This records empirical non-reproduction on the 16 Reference ``p324_3`` trials
(21,648 calls, 80 ultimate steps); it does not prove universal algebraic
nonvanishing across all inputs or parameter sets.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing cmake or C compiler).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


SCHEME_DIR = Path(__file__).resolve().parents[1]
PKG = SCHEME_DIR / "submission/SQIsign"
REF_TREE = PKG / "Reference_Implementation"

THETA_REL = "src/hd/ref/lvlx/theta_isogenies.c"
THETA_SHA256 = "6cfd8e5e397cc611e62786183038a2214ac4bb9bd125f97623c517ef6248cf9f"


class CheckFailure(RuntimeError):
    """Raised when a PASS gate fails (active under PYTHONOPTIMIZE=1)."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


DRIVER_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <api.h>
#include <rng.h>

extern unsigned long sqisign_alg4116_true_calls;
extern unsigned long sqisign_alg4116_false_calls;
extern unsigned long sqisign_alg4116_ultimate_calls;
extern unsigned long sqisign_alg4116_any8_zero_calls;
extern unsigned long sqisign_alg4116_ultimate_any8_zero_calls;
extern unsigned long sqisign_alg4116_ultimate_sum_zero_calls;
extern unsigned long sqisign_alg4116_ultimate_eq_calls;

int main(void) {
    int ok_runs = 0;
    for (int trial = 0; trial < 16; ++trial) {
        unsigned char seed[48];
        for (int i = 0; i < 48; ++i) seed[i] = (unsigned char)(trial * 17 + i + 1);
        randombytes_init(seed, NULL, 256);

        unsigned char pk[CRYPTO_PUBLICKEYBYTES];
        unsigned char sk[CRYPTO_SECRETKEYBYTES];
        if (crypto_sign_keypair(pk, sk) != 0) return 10 + trial;

        unsigned char msg[32];
        for (int i = 0; i < 32; ++i) msg[i] = (unsigned char)(trial ^ (i * 3));
        unsigned char sm[32 + CRYPTO_BYTES];
        unsigned long long smlen = 0;
        if (crypto_sign(sm, &smlen, msg, sizeof(msg), sk) != 0) return 40 + trial;

        unsigned char out[32 + CRYPTO_BYTES];
        unsigned long long outlen = 0;
        if (crypto_sign_open(out, &outlen, sm, smlen, pk) != 0) return 70 + trial;
        if (outlen != sizeof(msg) || memcmp(out, msg, sizeof(msg)) != 0) return 100 + trial;
        ok_runs++;
    }
    printf("{\"trials\":16,\"passed\":%d,\"verify_true_calls\":%lu,"
           "\"verify_false_calls\":%lu,\"total_calls\":%lu,"
           "\"ultimate_step_calls\":%lu,\"any_8coord_zero_calls\":%lu,"
           "\"ultimate_any_8coord_zero_calls\":%lu,"
           "\"ultimate_sum_zero_calls\":%lu,\"ultimate_verifykernel_eq_calls\":%lu}\n",
           ok_runs,
           sqisign_alg4116_true_calls,
           sqisign_alg4116_false_calls,
           sqisign_alg4116_true_calls + sqisign_alg4116_false_calls,
           sqisign_alg4116_ultimate_calls,
           sqisign_alg4116_any8_zero_calls,
           sqisign_alg4116_ultimate_any8_zero_calls,
           sqisign_alg4116_ultimate_sum_zero_calls,
           sqisign_alg4116_ultimate_eq_calls);
    return (ok_runs == 16) ? 0 : 1;
}
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Reference p324_3 probe for SQIsign Algorithm 4.116 line 13.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output only.")
    args = parser.parse_args()

    cc = shutil.which(os.environ.get("CC") or "") or shutil.which("gcc") or shutil.which("cc") or ""
    cmake = shutil.which("cmake") or ""
    if not cc or not cmake:
        print("SKIP: missing cmake or C compiler")
        return 77

    try:
        for tree in (
            REF_TREE,
            PKG / "Additional_Implementations/broadwell",
            PKG / "Additional_Implementations/arm64",
        ):
            p = tree / THETA_REL
            require(p.is_file(), f"missing {p}")
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            require(digest == THETA_SHA256, f"{p} SHA-256 mismatch: {digest}")

        with tempfile.TemporaryDirectory(prefix="sqisign_alg4116_") as tmp:
            work = Path(tmp)
            tree = work / "ref"
            shutil.copytree(REF_TREE, tree)
            theta_c = tree / THETA_REL
            txt = theta_c.read_text(encoding="utf-8")

            guard_needle = (
                "    if (verify && (fp2_is_zero(&TT2.x) | fp2_is_zero(&TT2.y) | fp2_is_zero(&TT2.z) | fp2_is_zero(&TT2.t) |\n"
                "                   fp2_is_zero(&TT1.x) | fp2_is_zero(&TT1.y))) {"
            )
            ult_needle = (
                "        if (i == n - 1) // ultimate step\n"
                "        {\n"
                "            ret = theta_isogeny_compute(&step, &thetaQ1[current], &thetaQ2[current], is_not_step2, false);\n"
                "        }"
            )
            vk_needle = (
                "    if (verify) {\n"
                "        fp2_mul(&t1, &TT1.z, &out->codomain.inv_dual_null_point.z);\n"
                "        fp2_mul(&t2, &TT1.t, &out->codomain.inv_dual_null_point.t);\n"
                "        if (!fp2_is_equal(&t1, &t2))\n"
                "            return 0;\n"
                "    }"
            )
            require(txt.count(guard_needle) == 1, "unexpected line-13 guard in theta_isogenies.c")
            require(txt.count(ult_needle) == 1, "unexpected ultimate-step block in theta_isogenies.c")
            require(txt.count(vk_needle) == 1, "unexpected VerifyKernel block in theta_isogenies.c")

            header = (
                "__attribute__((weak)) unsigned long sqisign_alg4116_true_calls = 0;\n"
                "__attribute__((weak)) unsigned long sqisign_alg4116_false_calls = 0;\n"
                "__attribute__((weak)) unsigned long sqisign_alg4116_ultimate_calls = 0;\n"
                "__attribute__((weak)) unsigned long sqisign_alg4116_any8_zero_calls = 0;\n"
                "__attribute__((weak)) unsigned long sqisign_alg4116_ultimate_any8_zero_calls = 0;\n"
                "__attribute__((weak)) unsigned long sqisign_alg4116_ultimate_sum_zero_calls = 0;\n"
                "__attribute__((weak)) unsigned long sqisign_alg4116_ultimate_eq_calls = 0;\n"
                "static int g_alg4116_in_ultimate = 0;\n"
            )
            guard_repl = (
                "    if (verify) sqisign_alg4116_true_calls++; else sqisign_alg4116_false_calls++;\n"
                "    {\n"
                "        uint32_t z8 = fp2_is_zero(&TT2.x) | fp2_is_zero(&TT2.y) | fp2_is_zero(&TT2.z) | fp2_is_zero(&TT2.t) |\n"
                "                      fp2_is_zero(&TT1.x) | fp2_is_zero(&TT1.y) | fp2_is_zero(&TT1.z) | fp2_is_zero(&TT1.t);\n"
                "        if (z8) {\n"
                "            sqisign_alg4116_any8_zero_calls++;\n"
                "            if (g_alg4116_in_ultimate) sqisign_alg4116_ultimate_any8_zero_calls++;\n"
                "        }\n"
                "    }\n"
                "    if ((fp2_is_zero(&TT2.x) | fp2_is_zero(&TT2.y) | fp2_is_zero(&TT2.z) | fp2_is_zero(&TT2.t) |\n"
                "         fp2_is_zero(&TT1.x) | fp2_is_zero(&TT1.y))) {"
            )
            vk_repl = (
                "    if (g_alg4116_in_ultimate) {\n"
                "        fp2_t u1, u2, usum;\n"
                "        fp2_mul(&u1, &TT1.z, &out->codomain.inv_dual_null_point.z);\n"
                "        fp2_mul(&u2, &TT1.t, &out->codomain.inv_dual_null_point.t);\n"
                "        fp2_add(&usum, &u1, &u2);\n"
                "        if (fp2_is_zero(&usum)) sqisign_alg4116_ultimate_sum_zero_calls++;\n"
                "        if (fp2_is_equal(&u1, &u2)) sqisign_alg4116_ultimate_eq_calls++;\n"
                "    }\n"
                + vk_needle
            )
            ult_repl = (
                "        if (i == n - 1) // ultimate step\n"
                "        {\n"
                "            sqisign_alg4116_ultimate_calls++;\n"
                "            g_alg4116_in_ultimate = 1;\n"
                "            ret = theta_isogeny_compute(&step, &thetaQ1[current], &thetaQ2[current], is_not_step2, false);\n"
                "            g_alg4116_in_ultimate = 0;\n"
                "        }"
            )
            patched = header + txt.replace(guard_needle, guard_repl, 1).replace(vk_needle, vk_repl, 1).replace(ult_needle, ult_repl, 1)
            theta_c.write_text(patched, encoding="utf-8")

            bdir = work / "build"
            jobs = str(min(16, os.cpu_count() or 8))
            subprocess.run(
                [cmake, "-S", str(tree), "-B", str(bdir), "-DSQISIGN_BUILD_TYPE=ref", "-DCMAKE_BUILD_TYPE=Release"],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                [cmake, "--build", str(bdir), "--target", "sqisign_p324_3_nistapi", "sqisign_common_test", "-j", jobs],
                check=True, capture_output=True, text=True,
            )

            drv_c = work / "driver.c"
            drv_c.write_text(DRIVER_C, encoding="utf-8")
            exe = work / "probe"
            libs = [str(p) for p in sorted(bdir.rglob("*.a")) if "foo" not in p.name]
            api_dir = next(p.parent for p in tree.rglob("api.h") if "p324_3" in str(p))
            rng_dir = next(tree.rglob("rng.h")).parent
            subprocess.run(
                [
                    cc, "-O2", "-DSQISIGN_BUILD_TYPE_REF", "-DSQISIGN_VARIANT=p324_3", "-DENABLE_SIGN",
                    "-I", str(tree / "include"),
                    "-I", str(api_dir),
                    "-I", str(rng_dir),
                    str(drv_c),
                    "-Wl,--start-group", *libs, "-Wl,--end-group",
                    "-o", str(exe),
                ],
                check=True,
            )
            raw = subprocess.check_output([str(exe)], text=True).strip()
            metrics = json.loads(raw)

        require(
            metrics["trials"] == 16
            and metrics["passed"] == 16
            and metrics["verify_true_calls"] == 3104
            and metrics["verify_false_calls"] == 18544
            and metrics["total_calls"] == 21648
            and metrics["ultimate_step_calls"] == 80
            and metrics["any_8coord_zero_calls"] == 0
            and metrics["ultimate_any_8coord_zero_calls"] == 0
            and metrics["ultimate_sum_zero_calls"] == 80
            and metrics["ultimate_verifykernel_eq_calls"] == 0,
            f"unexpected probe metrics: {metrics}",
        )
        out = {
            "probe": "SQIsign Algorithm 4.116 line 13",
            "status": "PASS",
            "scope": "Empirical Reference p324_3 non-reproduction across 16 deterministic trials; not a universal algebraic nonvanishing proof",
            "theta_isogenies_sha256": THETA_SHA256,
            "metrics": metrics,
        }
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            print("[Alg-4.116-line13-probe] PASS")
            print(json.dumps(out, indent=2))
        return 0
    except (CheckFailure, subprocess.CalledProcessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
