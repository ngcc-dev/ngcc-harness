#!/usr/bin/env python3
"""Reproduce MQOM-8: crypto_sign_finalize accepts consumed (all-zero) pre-signatures,
reopens one fixed key-wide commitment, and leaks DeriveDelta(x) in correlated-tree mode.

Checks:
  1. Pins SHA-256 digests of sign_pre.c, sign_pre.h, ggm_tree/ggm_tree_small.c,
     and blc/blc_ct_common.h across all 36 C directories (18 Reference_Implementation
     + 18 Optimized_Implementation), and verifies the wipe/contract comments and
     parse_ckey DeriveDelta(x) recomputation lines.
  2. Builds unmodified Reference_Implementation binaries in a temporary directory
     for mqom3_cat1_gf16_fast_ct, mqom3_cat1_gf2_shorter_ct, and mqom3_cat1_gf16_fast_ot:
       (a) Re-calling crypto_sign_finalize on a consumed (wiped) presig from two
           independent incidents (buffer A and buffer B) or on a never-prepared
           all-zero buffer (also produced on failed Sign_Prepare at sign_pre.c:242)
           returns 0 with *siglen == MQOM3_SIG_SIZE, emits an identical key-wide
           salt (distinct across two different keys), and fails verification (-1).
       (b) In correlated-tree mode (cat1_gf16_fast_ct and cat1_gf2_shorter_ct),
           the level-0 sibling path[LG - 1] is byte-identical iff the top bit of
           public i*[e] matches, and XORing TOP(s1, e) ^ TOP(s3, e) across every
           opposite-half repetition recovers all 16 bytes (128 bits) of the secret
           DeriveDelta(x) = x[0..15] byte-exact.
       (c) Healthy one-use controls (s0 and s2) pass verification (0), produce
           distinct salts, and have zero top-node collisions or delta leaks.
       (d) In one-tree mode (cat1_gf16_fast_ot), consumed/zero finalize still
           returns 0 with identical key-wide salt and verify == -1 (no CT delta).
  3. Builds a repaired temporary copy of mqom3_cat1_gf16_fast_ct adding a
     constant-time all-zero presig rejection guard at entry to crypto_sign_finalize,
     confirming consumed and zero buffers fail closed (ret == -1, siglen == 0)
     while healthy one-use signing continues to pass verification.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler or make).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package_v3"
REF = PKG / "Reference_Implementation"
OPT = PKG / "Optimized_Implementation"

CANDIDATE = "MQOM-8"

PINNED_SHARED = {
    "sign_pre.c": "17d74fc6fcb043f2807b80eebf1e9daf437df3aaeb96a61c69a602d6e26532b0",
    "sign_pre.h": "d7314c4f2526720e93c7f51311a35cfd876fba29eba3b2cf6cf07b786b233920",
    "ggm_tree/ggm_tree_small.c": "ad19ce18fe8da90b52116a53757911bab3a98c24a76c29c06ed21bfbb52effba",
    "blc/blc_ct_common.h": "91ab4045df2b14463bf62ac821148ac223caedc14acd642b45a630e584c5248f",
}

DRIVER_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "mqom3_parameters.h"
#include "sign_pre.h"
#include "sample_challenge_verify.h"
#if MQOM3_PARAM_OT_VARIANT != 1
#include "blc_ct_common.h"
#endif

static uint64_t prng_st = 0x243f6a8885a308d3ULL;
int randombytes(unsigned char *x, unsigned long long n) {
    while (n--) {
        prng_st ^= prng_st << 13;
        prng_st ^= prng_st >> 7;
        prng_st ^= prng_st << 17;
        *x++ = (unsigned char)(prng_st >> 24);
    }
    return 0;
}

#define SS MQOM3_PARAM_SEED_SIZE
#define TAU MQOM3_PARAM_TAU
#define LG MQOM3_PARAM_NB_EVALS_LOG
#define OPEN_OFF (MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE + 4)

#if MQOM3_PARAM_OT_VARIANT != 1
#define TOP_NODE(sig, e) (&(sig)[OPEN_OFF + (size_t)(e) * CT_CHUNK_SIZE + (size_t)(LG - 1) * SS])
#endif

static int is_all_zero(const uint8_t *buf, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) acc |= buf[i];
    return acc == 0;
}

static int derive_istar(const uint8_t sig[MQOM3_SIG_SIZE], uint16_t i_star[TAU]) {
    grinding_material_t mat = { 0 };
    int pre = 0;
    int r = DeriveChallenge(&sig[0], &sig[MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE],
                            i_star, &mat, &pre);
    grinding_material_clean(&mat);
    return r;
}

int main(void) {
    uint8_t pk1[MQOM3_PK_SIZE], sk1[MQOM3_SK_SIZE];
    uint8_t pk2[MQOM3_PK_SIZE], sk2[MQOM3_SK_SIZE];
    uint8_t presA[MQOM3_PRESIG_SIZE], presB[MQOM3_PRESIG_SIZE];
    uint8_t zero_pres[MQOM3_PRESIG_SIZE];
    uint8_t s0[MQOM3_SIG_SIZE], s1[MQOM3_SIG_SIZE], s2[MQOM3_SIG_SIZE];
    uint8_t s3[MQOM3_SIG_SIZE], s4[MQOM3_SIG_SIZE], s_k2[MQOM3_SIG_SIZE];
    unsigned long long sl0 = 999, sl1 = 999, sl2 = 999, sl3 = 999, sl4 = 999, sl_k2 = 999;

    memset(zero_pres, 0, sizeof zero_pres);
    if (crypto_sign_keypair(pk1, sk1) != 0) return 2;
    if (crypto_sign_keypair(pk2, sk2) != 0) return 2;

    const uint8_t m0[] = "MQOM-8 incident-1 fresh";
    const uint8_t m1[] = "MQOM-8 incident-1 reused-consumed";
    const uint8_t m2[] = "MQOM-8 incident-2 fresh";
    const uint8_t m3[] = "MQOM-8 incident-2 reused-consumed";
    const uint8_t m4[] = "MQOM-8 never-prepared-zero-buffer";

    /* Incident 1: prepare A, finalize once (healthy), verify wiped to zero, finalize again */
    if (crypto_sign_prepare(presA, sk1) != 0) return 3;
    int r0 = crypto_sign_finalize(s0, &sl0, m0, sizeof m0 - 1, sk1, presA);
    int v0 = (r0 == 0) ? crypto_sign_verify(s0, sl0, m0, sizeof m0 - 1, pk1) : -2;
    int wiped_A = is_all_zero(presA, sizeof presA);
    int r1 = crypto_sign_finalize(s1, &sl1, m1, sizeof m1 - 1, sk1, presA);
    int v1 = (r1 == 0) ? crypto_sign_verify(s1, sl1, m1, sizeof m1 - 1, pk1) : -2;

    /* Incident 2: independent prepare B, finalize once (healthy), finalize again */
    if (crypto_sign_prepare(presB, sk1) != 0) return 4;
    int r2 = crypto_sign_finalize(s2, &sl2, m2, sizeof m2 - 1, sk1, presB);
    int v2 = (r2 == 0) ? crypto_sign_verify(s2, sl2, m2, sizeof m2 - 1, pk1) : -2;
    int r3 = crypto_sign_finalize(s3, &sl3, m3, sizeof m3 - 1, sk1, presB);
    int v3 = (r3 == 0) ? crypto_sign_verify(s3, sl3, m3, sizeof m3 - 1, pk1) : -2;

    /* Never-prepared all-zero buffer (also matches failed Sign_Prepare zeroing at sign_pre.c:242) */
    int r4 = crypto_sign_finalize(s4, &sl4, m4, sizeof m4 - 1, sk1, zero_pres);
    int v4 = (r4 == 0) ? crypto_sign_verify(s4, sl4, m4, sizeof m4 - 1, pk1) : -2;

    /* Different key on all-zero buffer: key-wide salt must differ across keys */
    memset(zero_pres, 0, sizeof zero_pres);
    int r_k2 = crypto_sign_finalize(s_k2, &sl_k2, m4, sizeof m4 - 1, sk2, zero_pres);

    int salt_fresh_eq = (memcmp(&s0[MQOM3_PARAM_DIGEST_SIZE], &s2[MQOM3_PARAM_DIGEST_SIZE], MQOM3_PARAM_SALT_SIZE) == 0);
    int salt_wiped_eq = (r1 == 0 && r3 == 0) &&
                        (memcmp(&s1[MQOM3_PARAM_DIGEST_SIZE], &s3[MQOM3_PARAM_DIGEST_SIZE], MQOM3_PARAM_SALT_SIZE) == 0);
    int salt_zero_eq  = (r1 == 0 && r4 == 0) &&
                        (memcmp(&s1[MQOM3_PARAM_DIGEST_SIZE], &s4[MQOM3_PARAM_DIGEST_SIZE], MQOM3_PARAM_SALT_SIZE) == 0);
    int salt_k2_diff  = (r1 == 0 && r_k2 == 0) &&
                        (memcmp(&s1[MQOM3_PARAM_DIGEST_SIZE], &s_k2[MQOM3_PARAM_DIGEST_SIZE], MQOM3_PARAM_SALT_SIZE) != 0);

    int ct_variant = 0;
    int fresh_top_eq = 0;
    int consumed_same_half = 0, consumed_opp_half = 0;
    int top_eq_matches_topbit = 1;
    int delta_recovered_reps = 0;
    int fresh_delta_matches = 0;

#if MQOM3_PARAM_OT_VARIANT != 1
    ct_variant = 1;
    field_base_elt x_true[FIELD_BASE_PACKING(MQOM3_PARAM_MQ_N)];
    uint8_t delta_true[SS];
    field_base_parse(&sk1[(2 * SS) + BYTE_SIZE_FIELD_EXT(MQOM3_PARAM_MQ_M / MQOM3_PARAM_MU)],
                     MQOM3_PARAM_MQ_N, x_true);
    DeriveDelta(x_true, delta_true);

    for (int e = 0; e < TAU; e++) {
        if (memcmp(TOP_NODE(s0, e), TOP_NODE(s2, e), SS) == 0) fresh_top_eq++;
        uint8_t xored_f[SS];
        for (int b = 0; b < SS; b++) xored_f[b] = TOP_NODE(s0, e)[b] ^ TOP_NODE(s2, e)[b];
        if (memcmp(xored_f, delta_true, SS) == 0) fresh_delta_matches++;
    }

    if (r1 == 0 && r3 == 0) {
        uint16_t is1[TAU], is3[TAU];
        if (derive_istar(s1, is1) != 0 || derive_istar(s3, is3) != 0) return 5;
        for (int e = 0; e < TAU; e++) {
            int top1 = (is1[e] >> (LG - 1)) & 1;
            int top3 = (is3[e] >> (LG - 1)) & 1;
            int eq = (memcmp(TOP_NODE(s1, e), TOP_NODE(s3, e), SS) == 0);
            if (top1 == top3) {
                consumed_same_half++;
                if (!eq) top_eq_matches_topbit = 0;
            } else {
                consumed_opp_half++;
                if (eq) top_eq_matches_topbit = 0;
                uint8_t xored[SS];
                for (int b = 0; b < SS; b++) {
                    xored[b] = TOP_NODE(s1, e)[b] ^ TOP_NODE(s3, e)[b];
                }
                if (memcmp(xored, delta_true, SS) == 0) {
                    delta_recovered_reps++;
                }
            }
        }
    }
#endif

    printf("{"
           "\"label\": \"%s\", "
           "\"tau\": %d, "
           "\"sig_size\": %u, "
           "\"presig_size\": %u, "
           "\"ct_variant\": %s, "
           "\"fresh_A\": {\"ret\": %d, \"siglen\": %llu, \"verify\": %d}, "
           "\"wiped_A_all_zero\": %s, "
           "\"consumed_A\": {\"ret\": %d, \"siglen\": %llu, \"verify\": %d}, "
           "\"fresh_B\": {\"ret\": %d, \"siglen\": %llu, \"verify\": %d}, "
           "\"consumed_B\": {\"ret\": %d, \"siglen\": %llu, \"verify\": %d}, "
           "\"zero_buf\": {\"ret\": %d, \"siglen\": %llu, \"verify\": %d}, "
           "\"salt_fresh_eq\": %s, "
           "\"salt_consumed_A_B_eq\": %s, "
           "\"salt_consumed_A_zero_eq\": %s, "
           "\"salt_diff_keys_differ\": %s, "
           "\"fresh_top_node_eq\": %d, "
           "\"fresh_delta_matches\": %d, "
           "\"consumed_same_half_reps\": %d, "
           "\"consumed_opp_half_reps\": %d, "
           "\"top_eq_matches_istar_topbit\": %s, "
           "\"delta_recovered_exact_reps\": %d"
           "}\n",
           MQOM3_PARAM_LABEL, TAU, (unsigned)MQOM3_SIG_SIZE, (unsigned)MQOM3_PRESIG_SIZE,
           ct_variant ? "true" : "false",
           r0, sl0, v0,
           wiped_A ? "true" : "false",
           r1, sl1, v1,
           r2, sl2, v2,
           r3, sl3, v3,
           r4, sl4, v4,
           salt_fresh_eq ? "true" : "false",
           salt_wiped_eq ? "true" : "false",
           salt_zero_eq ? "true" : "false",
           salt_k2_diff ? "true" : "false",
           fresh_top_eq, fresh_delta_matches,
           consumed_same_half, consumed_opp_half,
           top_eq_matches_topbit ? "true" : "false",
           delta_recovered_reps);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_and_run(work: Path, label: str, set_name: str, patch_guard: bool = False) -> dict:
    dst = work / label
    shutil.copytree(REF / set_name, dst)
    (dst / "tests" / "sign").mkdir(parents=True, exist_ok=True)
    (dst / "tests" / "sign" / "test_presign.c").write_text(DRIVER_C)
    if patch_guard:
        sp = dst / "sign_pre.c"
        txt = sp.read_text()
        target = "\tret = Sign_Finalize(sk, msg, (size_t)mlen, presig, sig);"
        guard = (
            "\t{\n"
            "\t\tuint8_t _nz = 0;\n"
            "\t\tfor (size_t _i = 0; _i < MQOM3_PRESIG_SIZE; _i++) { _nz |= presig[_i]; }\n"
            "\t\tif (_nz == 0) { if (siglen != NULL) { *siglen = 0; } return -1; }\n"
            "\t}\n"
            + target
        )
        assert txt.count(target) == 1
        sp.write_text(txt.replace(target, guard, 1))

    res = subprocess.run(["make", "-j4", "test_presign"], cwd=dst, capture_output=True, text=True, timeout=180)
    if res.returncode != 0:
        raise RuntimeError(f"build {label} failed:\n{res.stdout}\n{res.stderr}")
    run = subprocess.run([str(dst / "test_presign")], cwd=dst, capture_output=True, text=True, timeout=60, check=True)
    return json.loads(run.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    make = shutil.which("make")
    if not cc or not make:
        print("SKIP: C compiler and make are required to build MQOM-8 witnesses")
        return 77

    t0 = time.monotonic()
    checks: dict[str, bool] = {}

    c_dirs = sorted(list(REF.glob("mqom3_cat*")) + list(OPT.glob("mqom3_cat*")))
    checks["thirty_six_c_parameter_directories"] = len(c_dirs) == 36
    for rel, expected in PINNED_SHARED.items():
        checks[f"pinned_{rel.replace('/', '_').replace('.', '_')}_across_36_dirs"] = all(
            (d / rel).is_file() and sha256_file(d / rel) == expected for d in c_dirs
        )

    sp_c = (REF / "mqom3_cat1_gf16_fast_ct" / "sign_pre.c").read_text().splitlines()
    sp_h = (REF / "mqom3_cat1_gf16_fast_ct" / "sign_pre.h").read_text().splitlines()
    checks["source_wipe_claim_and_derive_delta_recomputation_verified"] = (
        "processes" in sp_h[129]
        and "zeroed-out data instead of silently reopening the commitment" in sp_h[130]
        and "DeriveDelta(x, key->delta);" in sp_c[79]
        and "memset(presig, 0, MQOM3_PRESIG_SIZE);" in sp_c[241]
        and "cleanse the presig to enforce one-use only" in sp_c[420]
        and "mqom_cleanse(presig, MQOM3_PRESIG_SIZE);" in sp_c[421]
    )

    jobs = [
        ("cat1_gf16_fast_ct", "mqom3_cat1_gf16_fast_ct", False),
        ("cat1_gf2_shorter_ct", "mqom3_cat1_gf2_shorter_ct", False),
        ("cat1_gf16_fast_ot", "mqom3_cat1_gf16_fast_ot", False),
        ("repaired_cat1_gf16_fast_ct", "mqom3_cat1_gf16_fast_ct", True),
    ]
    results: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="mqom8_") as td:
        work = Path(td)
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = {
                lbl: pool.submit(build_and_run, work, lbl, sname, guard)
                for lbl, sname, guard in jobs
            }
            for lbl, fut in futs.items():
                results[lbl] = fut.result()

    for lbl in ("cat1_gf16_fast_ct", "cat1_gf2_shorter_ct", "cat1_gf16_fast_ot"):
        r = results[lbl]
        checks[f"{lbl}_fresh_controls_verify_and_have_distinct_salts"] = (
            r["fresh_A"]["ret"] == 0 and r["fresh_A"]["verify"] == 0
            and r["fresh_B"]["ret"] == 0 and r["fresh_B"]["verify"] == 0
            and r["wiped_A_all_zero"] is True
            and r["salt_fresh_eq"] is False
        )
        checks[f"{lbl}_consumed_and_zero_return_0_same_keywide_salt_invalid_sig"] = (
            r["consumed_A"]["ret"] == 0 and r["consumed_A"]["siglen"] == r["sig_size"] and r["consumed_A"]["verify"] == -1
            and r["consumed_B"]["ret"] == 0 and r["consumed_B"]["siglen"] == r["sig_size"] and r["consumed_B"]["verify"] == -1
            and r["zero_buf"]["ret"] == 0 and r["zero_buf"]["siglen"] == r["sig_size"] and r["zero_buf"]["verify"] == -1
            and r["salt_consumed_A_B_eq"] is True
            and r["salt_consumed_A_zero_eq"] is True
            and r["salt_diff_keys_differ"] is True
        )

    for lbl in ("cat1_gf16_fast_ct", "cat1_gf2_shorter_ct"):
        r = results[lbl]
        checks[f"{lbl}_exact_128bit_derive_delta_recovered_across_all_opp_half_reps"] = (
            r["ct_variant"] is True
            and r["fresh_top_node_eq"] == 0
            and r["fresh_delta_matches"] == 0
            and r["top_eq_matches_istar_topbit"] is True
            and r["consumed_opp_half_reps"] > 0
            and r["delta_recovered_exact_reps"] == r["consumed_opp_half_reps"]
        )

    rep = results["repaired_cat1_gf16_fast_ct"]
    checks["control_repaired_allzero_guard_rejects_consumed_and_zero_buffers"] = (
        rep["fresh_A"]["ret"] == 0 and rep["fresh_A"]["verify"] == 0
        and rep["fresh_B"]["ret"] == 0 and rep["fresh_B"]["verify"] == 0
        and rep["wiped_A_all_zero"] is True
        and rep["consumed_A"]["ret"] == -1 and rep["consumed_A"]["siglen"] == 0
        and rep["consumed_B"]["ret"] == -1 and rep["consumed_B"]["siglen"] == 0
        and rep["zero_buf"]["ret"] == -1 and rep["zero_buf"]["siglen"] == 0
    )

    result = {
        "candidate": CANDIDATE,
        "evidence": (
            "36-directory source SHA-256 pin and clean-checkout builds of mqom3_cat1_gf16_fast_ct, "
            "mqom3_cat1_gf2_shorter_ct, and mqom3_cat1_gf16_fast_ot confirming that crypto_sign_finalize "
            "returns 0 with an identical key-wide salt and non-verifying signature on consumed (wiped) "
            "and never-prepared zero pre-signature buffers, directly recovering the exact 128-bit "
            "DeriveDelta(x) = x[0..15] across every opposite-half repetition of two independent "
            "consumed pre-signatures in CT mode, with healthy one-use and all-zero-guard repaired controls."
        ),
        "checks": checks,
        "measurements": {
            "runs": results,
            "elapsed_seconds": round(time.monotonic() - t0, 2),
        },
        "source_sha256": {
            f"submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/{rel}": digest
            for rel, digest in PINNED_SHARED.items()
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
