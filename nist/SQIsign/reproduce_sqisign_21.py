#!/usr/bin/env python3
"""SQIsign-21: verifier hint decoding skips on-curve and full-order checks under NDEBUG, with no verdict effect.

Independently verifies that ec_curve_to_basis_2f_from_hint
(src/ec/ref/lvlx/basis.c:336) guards its on-curve check (is_on_curve),
non-square check (!fp2_is_square), and full 2^f-order check
(test_basis_order_twof) behind #ifndef NDEBUG (lines 397-409 and 420-425).
Shipped Release builds define NDEBUG, so all three caller guards in
verification/ref/lvlx/verify.c (:51-53, :102-103, :105-106) never reject a
malformed hint at decode time and rely on downstream isogeny checks and the
final hash check.

What the script does, on unmodified pinned sources (all builds inside
tempfile.TemporaryDirectory()):

1. Pins basis.c, verify.c, and sqisign.c (plus broadwell/arm64 byte-identity),
   confirming both #ifndef NDEBUG guard blocks and the three caller checks,
   and checks spec Alg. 3.12 (p. 21) and Section 4.4.2 (p. 59) when pdftotext
   is available.
2. Copies Reference_Implementation into a temporary directory, instruments
   only the three hint-decode caller returns in verify.c with non-invasive
   counters, and builds BOTH CMake Release (-DNDEBUG) and CMake Debug
   (without -DNDEBUG) for p324_3 in parallel.
3. Runs a deterministic differential suite over 4 honest signatures (2 keys x
   2 signatures) plus exhaustive single-byte mutations of hint_pk, hint_chall,
   and hint_aux (all 255 non-original values each), SQIsign-1 matrix high-bit
   aliases (known accept control), matrix structural/range mutations,
   special curve A values, challenge flips, and twist-like E_aux mutations:
   - confirms Release and Debug produce 100% identical per-input verdicts
     (matching verdict stream SHA-256, 0 mismatches, 0 crashes/timeouts);
   - confirms the only accepted inputs are honest signatures and known
     SQIsign-1 matrix high-bit aliases (0 unexpected accepts);
   - confirms the three verify.c hint-decode guards fire 0/0/0 times in
     Release versus hundreds of times each in Debug.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler or cmake).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
SPEC = SCHEME / "SQIsign-spec.pdf"
PACKAGE = SCHEME / "submission/SQIsign"
REF = PACKAGE / "Reference_Implementation"
SOURCE = REF / "src"

SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"
PINNED = {
    "ec/ref/lvlx/basis.c": "d3741b10f3aa2660226c302db034f583e7f10775ec31370eb381657048ff9989",
    "verification/ref/lvlx/verify.c": "b1f3f7ea681cd1ed25d122bcb753a215bef147c4e8756edc0da0e2c55423a665",
    "sqisign.c": "05181678099047318c2e52c57c8f655b85314dc745c0752b2fd55352e38ca95e",
}

DIFF_DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <rng.h>
#include <sig.h>
#include <api.h>
#include <encoded_sizes.h>

extern unsigned long sq21_hint_fail[3];

#define FB (FP2_ENCODED_BYTES / 2)
#define MOFF FP2_ENCODED_BYTES
#define COFF (MOFF + 4 * RESPONSE_BYTES)
#define HAUX (COFF + CHALLENGE_BYTES)
#define HCHL (HAUX + 1)

typedef struct {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned long long mlen;
    unsigned char m[64];
    unsigned char sig[CRYPTO_BYTES];
} rec_t;

static long total_runs = 0, total_acc = 0, total_rej = 0;
static long acc_honest = 0, acc_m1 = 0, acc_other = 0;
static unsigned long long verdict_hash = 14695981039346656037ULL; /* FNV-1a 64-bit */

static void check_one(int cls_id, const unsigned char *s, const rec_t *r, const unsigned char *pk) {
    int ok = (crypto_sign_verify(s, CRYPTO_BYTES, r->m, r->mlen, pk) == 0) ? 1 : 0;
    total_runs++;
    verdict_hash ^= (unsigned long long)(ok ? 'A' : 'R');
    verdict_hash *= 1099511628211ULL;
    if (ok) {
        total_acc++;
        if (cls_id == 0) acc_honest++;
        else if (cls_id == 1) acc_m1++;
        else acc_other++;
    } else {
        total_rej++;
    }
}

int main(int argc, char **argv) {
    unsigned nk = argc > 1 ? (unsigned)atoi(argv[1]) : 2;
    unsigned spk = argc > 2 ? (unsigned)atoi(argv[2]) : 2;

    unsigned char seed[48], sk[CRYPTO_SECRETKEYBYTES], s[CRYPTO_BYTES], pk2[CRYPTO_PUBLICKEYBYTES];
    rec_t r;
    unsigned long long sl;

    for (unsigned k = 0; k < nk; k++) {
        memset(seed, 0, 48);
        seed[0] = 0x7c;
        memcpy(seed + 1, &k, 4);
        randombytes_init(seed, NULL, 256);
        memset(&r, 0, sizeof r);
        if (crypto_sign_keypair(r.pk, sk) != 0)
            return 2;

        for (unsigned j = 0; j < spk; j++) {
            unsigned char lb;
            randombytes(&lb, 1);
            r.mlen = lb % 65;
            memset(r.m, 0, 64);
            randombytes(r.m, r.mlen);
            memset(r.sig, 0, sizeof r.sig);
            if (crypto_sign_signature(r.sig, &sl, r.m, r.mlen, sk) != 0 || sl != CRYPTO_BYTES)
                return 3;

            /* 0: honest signature */
            check_one(0, r.sig, &r, r.pk);

            /* 1: M1 matrix high bits (SQIsign-1 known accept) + control */
            for (int e = 0; e < 4; e++) {
                for (int b = RESPONSE_BITS; b < RESPONSE_BITS + 2; b++) {
                    memcpy(s, r.sig, CRYPTO_BYTES);
                    s[MOFF + e * RESPONSE_BYTES + b / 8] ^= (unsigned char)(1u << (b % 8));
                    check_one(1, s, &r, r.pk);
                }
                int b = RESPONSE_BITS - 1;
                memcpy(s, r.sig, CRYPTO_BYTES);
                s[MOFF + e * RESPONSE_BYTES + b / 8] ^= (unsigned char)(1u << (b % 8));
                check_one(2, s, &r, r.pk);
            }

            /* 2: all 255 mutated values of hint_aux, hint_chall, hint_pk */
            for (int h = 0; h < 256; h++) {
                if (r.sig[HAUX] != h) {
                    memcpy(s, r.sig, CRYPTO_BYTES);
                    s[HAUX] = (unsigned char)h;
                    check_one(2, s, &r, r.pk);
                }
                if (r.sig[HCHL] != h) {
                    memcpy(s, r.sig, CRYPTO_BYTES);
                    s[HCHL] = (unsigned char)h;
                    check_one(2, s, &r, r.pk);
                }
                if (r.pk[CRYPTO_PUBLICKEYBYTES - 1] != h) {
                    memcpy(pk2, r.pk, sizeof pk2);
                    pk2[CRYPTO_PUBLICKEYBYTES - 1] = (unsigned char)h;
                    check_one(2, r.sig, &r, pk2);
                }
            }

            /* 3: special A values on E_aux and E_pk */
            unsigned char vals[4][FB];
            memset(vals, 0, sizeof vals);
            vals[1][0] = 1;
            vals[2][0] = 2;
            memset(vals[3], 0xff, FB);
            for (int a = 0; a < 4; a++) {
                for (int part = 0; part < 2; part++) {
                    memcpy(s, r.sig, CRYPTO_BYTES);
                    memcpy(s + part * FB, vals[a], FB);
                    check_one(2, s, &r, r.pk);

                    memcpy(pk2, r.pk, sizeof pk2);
                    memcpy(pk2 + part * FB, vals[a], FB);
                    check_one(2, r.sig, &r, pk2);
                }
            }

            /* 4: matrix structural mutations */
            for (int e = 0; e < 4; e++) {
                memcpy(s, r.sig, CRYPTO_BYTES);
                memset(s + MOFF + e * RESPONSE_BYTES, 0, RESPONSE_BYTES);
                check_one(2, s, &r, r.pk);

                memcpy(s, r.sig, CRYPTO_BYTES);
                memset(s + MOFF + e * RESPONSE_BYTES, 0, RESPONSE_BYTES);
                s[MOFF + e * RESPONSE_BYTES] = 1;
                check_one(2, s, &r, r.pk);
            }
            {
                memcpy(s, r.sig, CRYPTO_BYTES);
                unsigned char t[RESPONSE_BYTES];
                memcpy(t, s + MOFF, RESPONSE_BYTES);
                memcpy(s + MOFF, s + MOFF + RESPONSE_BYTES, RESPONSE_BYTES);
                memcpy(s + MOFF + RESPONSE_BYTES, t, RESPONSE_BYTES);
                check_one(2, s, &r, r.pk);
            }
            memcpy(s, r.sig, CRYPTO_BYTES);
            memset(s + MOFF, 0, 4 * RESPONSE_BYTES);
            check_one(2, s, &r, r.pk);
            memcpy(s, r.sig, CRYPTO_BYTES);
            memset(s + MOFF, 0xff, 4 * RESPONSE_BYTES);
            check_one(2, s, &r, r.pk);

            /* 5: challenge coefficient flips */
            memcpy(s, r.sig, CRYPTO_BYTES);
            s[COFF] ^= 1;
            check_one(2, s, &r, r.pk);
            memcpy(s, r.sig, CRYPTO_BYTES);
            s[COFF + CHALLENGE_BYTES - 1] ^= 0x80;
            check_one(2, s, &r, r.pk);

            /* 6: twist-like E_aux A mutations */
            for (int t = 0; t < 8; t++) {
                memcpy(s, r.sig, CRYPTO_BYTES);
                for (int z = 0; z < FP2_ENCODED_BYTES; z++)
                    s[z] = (unsigned char)(0x11 * t + z * 7);
                check_one(2, s, &r, r.pk);
            }
        }
    }

    printf("SQ21_JSON:{\"runs\":%ld,\"accepts\":%ld,\"rejects\":%ld,"
           "\"acc_honest\":%ld,\"acc_sqisign1_mat_hibit\":%ld,\"acc_other\":%ld,"
           "\"verdict_fnv64\":\"%016llx\","
           "\"hint_fail_verify_53_pk\":%lu,\"hint_fail_verify_103_chall\":%lu,\"hint_fail_verify_106_aux\":%lu}\n",
           total_runs, total_acc, total_rej,
           acc_honest, acc_m1, acc_other,
           verdict_hash,
           sq21_hint_fail[0], sq21_hint_fail[1], sq21_hint_fail[2]);
    return 0;
}
"""


def instrument_verify_counters(src_copy: Path) -> None:
    v_path = src_copy / "src/verification/ref/lvlx/verify.c"
    txt = v_path.read_text(encoding="utf-8")
    header = '__attribute__((visibility("default"))) unsigned long sq21_hint_fail[3] = {0, 0, 0};\n'
    reps = [
        (
            "    if (!ec_curve_to_basis_2f_from_hint(\n"
            "            &bas_EA, &phi_chall.curve, CHALLENGE_BITS + EC_EXTRA_TORSION, hint_pk)) // canonical\n"
            "        return 0;",
            "    if (!ec_curve_to_basis_2f_from_hint(\n"
            "            &bas_EA, &phi_chall.curve, CHALLENGE_BITS + EC_EXTRA_TORSION, hint_pk)) {\n"
            "        sq21_hint_fail[0]++;\n"
            "        return 0;\n"
            "    }",
        ),
        (
            "    if (!ec_curve_to_basis_2f_from_hint(B_chall_can, E_chall, RESPONSE_BITS + HD_EXTRA_TORSION, sig->hint_chall))\n"
            "        return 0;",
            "    if (!ec_curve_to_basis_2f_from_hint(B_chall_can, E_chall, RESPONSE_BITS + HD_EXTRA_TORSION, sig->hint_chall)) {\n"
            "        sq21_hint_fail[1]++;\n"
            "        return 0;\n"
            "    }",
        ),
        (
            "    if (!ec_curve_to_basis_2f_from_hint(B_aux_can, E_aux, RESPONSE_BITS + HD_EXTRA_TORSION, sig->hint_aux))\n"
            "        return 0;",
            "    if (!ec_curve_to_basis_2f_from_hint(B_aux_can, E_aux, RESPONSE_BITS + HD_EXTRA_TORSION, sig->hint_aux)) {\n"
            "        sq21_hint_fail[2]++;\n"
            "        return 0;\n"
            "    }",
        ),
    ]
    for old, new in reps:
        assert txt.count(old) == 1
        txt = txt.replace(old, new, 1)
    v_path.write_text(header + txt, encoding="utf-8")

    (src_copy / "test/sq21_diff.c").write_text(DIFF_DRIVER_C, encoding="utf-8")
    cm = src_copy / "test/CMakeLists.txt"
    cm.write_text(
        cm.read_text(encoding="utf-8")
        + """
add_executable(sq21_diff_p324_3 ${CMAKE_CURRENT_SOURCE_DIR}/sq21_diff.c)
target_link_libraries(sq21_diff_p324_3 sqisign_p324_3_test_nistapi)
target_include_directories(sq21_diff_p324_3 PUBLIC ${PROJECT_SOURCE_DIR}/src/common ${INC_PUBLIC} ${INC_PRECOMP_P324_3} ${PROJECT_SOURCE_DIR}/src/nistapi/p324_3)
""",
        encoding="utf-8",
    )


def build_and_run(src_copy: Path, build_dir: Path, build_type: str) -> dict:
    cfg = subprocess.run(
        ["cmake", "-S", str(src_copy), "-B", str(build_dir), f"-DCMAKE_BUILD_TYPE={build_type}", "-DGF_RADIX=AUTO"],
        capture_output=True,
        text=True,
    )
    if cfg.returncode:
        raise RuntimeError(f"cmake configure ({build_type}) failed:\n{cfg.stdout}\n{cfg.stderr}")
    bld = subprocess.run(
        ["cmake", "--build", str(build_dir), "-j6", "--target", "sq21_diff_p324_3"],
        capture_output=True,
        text=True,
    )
    if bld.returncode:
        raise RuntimeError(f"cmake build ({build_type}) failed:\n{bld.stdout}\n{bld.stderr}")
    exe = build_dir / "test/sq21_diff_p324_3"
    run = subprocess.run([str(exe), "2", "2"], capture_output=True, text=True, timeout=60)
    if run.returncode != 0:
        raise RuntimeError(f"driver ({build_type}) exited with {run.returncode}: {run.stderr}")
    for line in reversed(run.stdout.splitlines()):
        if line.startswith("SQ21_JSON:"):
            return json.loads(line[len("SQ21_JSON:") :])
    raise RuntimeError(f"SQ21_JSON marker missing from driver ({build_type}) output")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {rel: hashlib.sha256((SOURCE / rel).read_bytes()).hexdigest() for rel in PINNED}
    texts = {rel: (SOURCE / rel).read_text(encoding="utf-8") for rel in PINNED}

    basis = texts["ec/ref/lvlx/basis.c"]
    verify = texts["verification/ref/lvlx/verify.c"]
    from_hint = basis[basis.index("ec_curve_to_basis_2f_from_hint(") :]

    checks: dict[str, bool] = {
        "pinned_sources": hashes == PINNED,
        "basis_c_guards_on_curve_and_full_order_checks_with_ifndef_NDEBUG": (
            "#ifndef NDEBUG\n    int passed = 1;" in from_hint
            and "passed = is_on_curve(&x_test, curve);" in from_hint
            and "passed &= !fp2_is_square(&x_test);" in from_hint
            and "#ifndef NDEBUG\n    passed &= test_basis_order_twof(PQ2, curve, f);" in from_hint
        ),
        "verify_c_checks_return_status_at_three_hint_decode_sites": (
            "if (!ec_curve_to_basis_2f_from_hint(\n            &bas_EA, &phi_chall.curve, CHALLENGE_BITS + EC_EXTRA_TORSION, hint_pk))"
            in verify
            and "if (!ec_curve_to_basis_2f_from_hint(B_chall_can, E_chall, RESPONSE_BITS + HD_EXTRA_TORSION, sig->hint_chall))"
            in verify
            and "if (!ec_curve_to_basis_2f_from_hint(B_aux_can, E_aux, RESPONSE_BITS + HD_EXTRA_TORSION, sig->hint_aux))"
            in verify
        ),
        "additional_implementations_share_basis_verify_sqisign": all(
            (PACKAGE / "Additional_Implementations" / tree / "src" / rel).read_bytes()
            == (SOURCE / rel).read_bytes()
            for tree in ("broadwell", "arm64")
            for rel in PINNED
        ),
    }

    spec_checked = bool(shutil.which("pdftotext")) and SPEC.is_file()
    if spec_checked:
        p21 = re.sub(
            r"\s+",
            " ",
            subprocess.run(["pdftotext", "-layout", "-f", "21", "-l", "21", str(SPEC), "-"], capture_output=True, text=True).stdout,
        )
        p59 = re.sub(
            r"\s+",
            " ",
            subprocess.run(["pdftotext", "-layout", "-f", "59", "-l", "59", str(SPEC), "-"], capture_output=True, text=True).stdout,
        )
        checks["spec_alg_3_12_and_sec_4_4_2_document_deferred_validity_check"] = (
            hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256
            and "Optimized implementations may drop the validity check if they have an indirect mean of checking validity later" in p21
            and "even when these values are not verified as points on E" in p59
        )

    result: dict = {"id": "SQIsign-21", "source_sha256": hashes}
    missing = [t for t in ("cc", "cmake") if not shutil.which(t)]
    if missing:
        result.update(status="SKIP", reason=f"missing prerequisites: {', '.join(missing)}", checks=checks)
    else:
        with tempfile.TemporaryDirectory(prefix="sqisign-21-") as tmp:
            td = Path(tmp)
            src_copy = td / "ref"
            shutil.copytree(REF, src_copy)
            instrument_verify_counters(src_copy)

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f_rel = pool.submit(build_and_run, src_copy, td / "b_release", "Release")
                f_dbg = pool.submit(build_and_run, src_copy, td / "b_debug", "Debug")
                m_rel = f_rel.result()
                m_dbg = f_dbg.result()

        checks.update(
            {
                "release_hint_decode_guards_never_fire": (
                    m_rel["hint_fail_verify_53_pk"] == 0
                    and m_rel["hint_fail_verify_103_chall"] == 0
                    and m_rel["hint_fail_verify_106_aux"] == 0
                ),
                "debug_hint_decode_guards_fire_on_all_three_caller_sites": (
                    m_dbg["hint_fail_verify_53_pk"] > 0
                    and m_dbg["hint_fail_verify_103_chall"] > 0
                    and m_dbg["hint_fail_verify_106_aux"] > 0
                ),
                "release_and_debug_produce_identical_verdicts_across_all_inputs": (
                    m_rel["runs"] == m_dbg["runs"]
                    and m_rel["runs"] > 3000
                    and m_rel["accepts"] == m_dbg["accepts"]
                    and m_rel["rejects"] == m_dbg["rejects"]
                    and m_rel["verdict_fnv64"] == m_dbg["verdict_fnv64"]
                ),
                "only_honest_and_known_sqisign1_matrix_aliases_accept": (
                    m_rel["acc_honest"] == 4
                    and m_rel["acc_sqisign1_mat_hibit"] > 0
                    and m_rel["acc_other"] == 0
                    and m_dbg["acc_other"] == 0
                ),
            }
        )

        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements={
                "specification_text_checked": spec_checked,
                "p324_3_release": m_rel,
                "p324_3_debug": m_dbg,
            },
            evidence=(
                "In the pinned basis.c, ec_curve_to_basis_2f_from_hint guards its on-curve, non-square, "
                "and full-order checks behind #ifndef NDEBUG (lines 397-409 and 420-425). Across "
                f"{m_rel['runs']} deterministic p324_3 verification inputs (4 honest signatures plus "
                "exhaustive single-byte hint_pk/hint_chall/hint_aux sweeps and structured curve/matrix/challenge "
                "mutations), Release and Debug returned identical per-input verdicts "
                f"(FNV-64 {m_rel['verdict_fnv64']}; {m_rel['accepts']} accepts = 4 honest + "
                f"{m_rel['acc_sqisign1_mat_hibit']} known SQIsign-1 matrix high-bit aliases, "
                f"{m_rel['rejects']} rejects, 0 unexpected accepts), while the three verify.c hint-decode "
                "caller guards fired 0/0/0 times in Release versus "
                f"{m_dbg['hint_fail_verify_53_pk']}/{m_dbg['hint_fail_verify_103_chall']}/"
                f"{m_dbg['hint_fail_verify_106_aux']} times in Debug."
            ),
            limitations=[
                "Only p324_3 is executed; p500_27 and p664_17 and the broadwell/arm64 trees share the same byte-identical basis.c and verify.c sources.",
                "The differential suite avoids the known crafted SQIsign-14 hang input (Re(A^2)=2 with hint 0x01) and measures only the three hint-decode caller guards rather than all 59 reject sites in the reporter's census.",
                "No false acceptance, crash, hang, or verdict divergence between Release and Debug was observed.",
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
