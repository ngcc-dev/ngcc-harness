#!/usr/bin/env python3
"""SQIsign-17: four signing helpers report failure only to assertions that release builds remove.

``protocols_sign`` and ``quat_response_element`` call four helpers
that return a status: commitment generation, selection of a small equivalent
ideal, lattice sampling, and ideal-to-isogeny conversion.  Each status is
consumed only by ``assert``.  The KAT and release builds define ``NDEBUG``,
so a reported failure does not stop signing.  For the conversion the callee
has a failure return before it writes the output curve and basis that the
caller goes on to use.

What the script does, on unmodified pinned sources:

1. checks the four call sites and the callee's early return in the pinned
   sources, and, as a contrast, one later call in the same function whose
   status is both asserted and checked;
2. preprocesses ``sign.c`` and ``protocol.c`` for each parameter set with
   this repository's reviewed compile flags (``make -n``; they include
   ``-DNDEBUG``), and again with ``NDEBUG`` undefined as a control:

   - with ``NDEBUG`` the four calls remain, three status variables are never
     read after their definition, and the statement after the commitment call
     does not mention its status;
   - without ``NDEBUG`` each status is read by the assertion.

No failing helper call is produced, so the effect on a signing call is not
measured.  Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler or make).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
PACKAGE = SCHEME / "submission/SQIsign"
SOURCE = PACKAGE / "Reference_Implementation/src"
SIGN = "signature/ref/lvlx/sign.c"
PROTOCOL = "quaternion/ref/lvlx/protocol.c"
CONVERSION = "id2iso/ref/lvlx/dim2id2iso.c"
PINNED = {
    SIGN: "bd85afe08014ce00bd2f839257735eb9c302bd2271044b644b06588474a21dd8",
    PROTOCOL: "ebe26e91ba2e7167787f320ac67fc3baad13dcdbb36d54b02a96b041e548dcb9",
    CONVERSION: "094a5446ecbcc684e2dc9bcd66430c7aa70cef2113851f3fdb18424c860673ee",
}
PARAMETERS = ("p324_3", "p500_27", "p664_17")
COMMIT_CALL = "ret = commit(&Ecom_Eaux.E1, &Ecom_Eaux.B1, &ideal_commit, &prng_commit_domain);"
CONVERSION_CALL = "dim2id2iso_ideal_to_isogeny_qlapoty(&b1, &d1, &Ecom_Eaux.E2, &Ecom_Eaux.B2, &ideal_skchall_aux);"
EQUIVALENT_CALL = "quat_ideal_small_equivalent_coprime( sk_chall_quat, sk_chall_ideal, sk_chall_ideal, &ibz_const_zero, &PRNG_default_domain);"
SAMPLING_CALL = "quat_lattice_sample_from_ball(resp_quat, norm, &prod, &bound, prng_domain);"


def squash(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def source_checks(texts: dict[str, str]) -> dict[str, bool]:
    sign, protocol, conversion = squash(texts[SIGN]), squash(texts[PROTOCOL]), squash(texts[CONVERSION])
    callee = conversion[conversion.index("dim2id2iso_ideal_to_isogeny_qlapoty(quat_alg_elem_t *beta1,"):]
    early_return = 'if (!ret) { debug_print("id2iso HD chain failed\\n"); return ret; }'
    commit = sign[sign.index("commit(ec_curve_t *E_com,"):sign.index("compute_challenge_ideal_signature")]
    return {
        "source_commitment_status_is_only_asserted": (
            COMMIT_CALL + " prng_domain_clear(&prng_commit_domain); // should never fail assert(ret); // Hash the message"
            in sign
        ),
        "source_commitment_helper_returns_its_failure": (
            "found = quat_random_ideal_O0_given_prime_norm(ideal_com, &COM_DEGREE, prng_commit_domain); assert(found);" in commit
            and "return found;" in commit
        ),
        "source_conversion_status_is_only_asserted": (
            "int UNUSED qlapoty = " + CONVERSION_CALL + " assert(qlapoty); // apply matrix" in sign
        ),
        "source_equivalent_ideal_status_is_only_asserted": (
            "int UNUSED resp = " + EQUIVALENT_CALL + " assert(resp); // keeping track" in protocol
        ),
        "source_lattice_sampling_status_is_only_asserted": (
            "int ok UNUSED = " + SAMPLING_CALL + " assert(ok);" in protocol
        ),
        "source_conversion_callee_returns_failure_before_writing_its_outputs": (
            early_return in callee
            and callee.index(early_return) < callee.index("ec_copy_curve(codomain, &theta_codomain.E2);")
            and callee.index(early_return) < callee.index("ec_copy_point(&basis->P, &push[0].P2);")
        ),
        "source_control_a_later_status_in_the_same_function_is_checked": (
            "ret = compute_dim2_isogeny_challenge(&Eaux2_Echall2, &Ecom_Eaux, &degree_resp_inv); assert(ret); if (!ret)" in sign
        ),
    }


def preprocess(parameter: str, name: str, release: bool) -> str:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), f"lib/{parameter}.so"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if dry.returncode:
        raise RuntimeError(dry.stdout + dry.stderr)
    line = next((item for item in dry.stdout.splitlines() if " -shared " in item), None)
    if line is None:
        raise RuntimeError("could not obtain the SQIsign reference compile command")
    tokens = shlex.split(line)
    flags = [token for token in tokens[1:] if token.startswith(("-D", "-I", "-std="))]
    if "-DNDEBUG" not in flags:
        raise RuntimeError("the reviewed compile command no longer defines NDEBUG")
    command = [tokens[0], "-E", "-P", *flags, *([] if release else ["-UNDEBUG"]), str(SOURCE / name)]
    completed = subprocess.run(command, cwd=SCHEME, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stderr)
    return squash(completed.stdout)


def uses(text: str, identifier: str) -> int:
    return len(re.findall(rf"(?<![A-Za-z0-9_]){identifier}(?![A-Za-z0-9_])", text))


def statement_after_commit(text: str) -> str | None:
    match = re.search(
        re.escape(COMMIT_CALL) + r" \w*prng_domain_clear\(&prng_commit_domain\); (.*?); ", text)
    return match.group(1) if match else None


def level_checks(parameter: str) -> tuple[dict[str, bool], dict]:
    sign = {release: preprocess(parameter, SIGN, release) for release in (True, False)}
    protocol = {release: preprocess(parameter, PROTOCOL, release) for release in (True, False)}
    # The functions under review are the last ones in each file; restrict the count to them.
    sign_body = {k: v[v.index("protocols_sign(signature_t *sig"):] for k, v in sign.items()}
    protocol_body = {k: v[v.index("quat_response_element(quat_ideal_t *sk_chall_ideal"):] for k, v in protocol.items()}
    after = {release: statement_after_commit(sign_body[release]) for release in (True, False)}
    counts = {
        "qlapoty": {str(k): uses(v, "qlapoty") for k, v in sign_body.items()},
        "resp": {str(k): uses(v, "resp") for k, v in protocol_body.items()},
        "ok": {str(k): uses(v, "ok") for k, v in protocol_body.items()},
    }
    checks = {
        # Exported helpers carry a per-build symbol prefix after preprocessing.
        f"{parameter}_release_build_keeps_the_four_helper_calls": (
            COMMIT_CALL in sign_body[True]
            and re.search(r"qlapoty = \w*dim2id2iso_ideal_to_isogeny_qlapoty\(", sign_body[True]) is not None
            and re.search(r"resp = \w*quat_ideal_small_equivalent_coprime\(", protocol_body[True]) is not None
            and re.search(r"= \w*quat_lattice_sample_from_ball\(resp_quat, norm, &prod, &bound, prng_domain\);", protocol_body[True]) is not None
        ),
        f"{parameter}_release_build_never_reads_the_conversion_status": counts["qlapoty"]["True"] == 1,
        f"{parameter}_release_build_never_reads_the_equivalent_ideal_status": counts["resp"]["True"] == 1,
        f"{parameter}_release_build_never_reads_the_lattice_sampling_status": counts["ok"]["True"] == 1,
        f"{parameter}_release_build_does_not_test_the_commitment_status": (
            after[True] is not None and uses(after[True], "ret") == 0
        ),
        f"{parameter}_control_debug_build_reads_all_four_statuses": (
            counts["qlapoty"]["False"] > 1 and counts["resp"]["False"] > 1 and counts["ok"]["False"] > 1
            and after[False] is not None and uses(after[False], "ret") > 0
        ),
    }
    measurements = {
        "status_identifier_uses": {name: {"release": value["True"], "debug": value["False"]} for name, value in counts.items()},
        "statement_after_commitment_call_release": after[True],
    }
    return checks, measurements


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    texts = {name: (SOURCE / name).read_text(encoding="utf-8") for name in PINNED}
    hashes = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in PINNED}
    result: dict = {"id": "SQIsign-17", "source_sha256": hashes}
    checks: dict[str, bool] = {"pinned_sources": hashes == PINNED}
    checks.update(source_checks(texts))
    checks["additional_implementations_share_the_three_files"] = all(
        (PACKAGE / "Additional_Implementations" / tree / "src" / name).read_bytes() == (SOURCE / name).read_bytes()
        for tree in ("broadwell", "arm64") for name in PINNED
    )
    if not shutil.which("cc") or not shutil.which("make"):
        result.update(status="SKIP", reason="C compiler or make unavailable", checks=checks)
    else:
        measurements: dict = {}
        for parameter in PARAMETERS:
            level, measurements[parameter] = level_checks(parameter)
            checks.update(level)
        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements=measurements,
            evidence=(
                "In the pinned sign.c and protocol.c the statuses of commitment generation, equivalent-ideal "
                "selection, lattice sampling and ideal-to-isogeny conversion are consumed only by assert. "
                "Preprocessed with the reviewed flags, which define NDEBUG, all four calls remain at every "
                "parameter set and no code reads their status; with NDEBUG undefined each status is read. The "
                "conversion callee returns failure before it writes the output curve and basis."
            ),
            limitations=[
                "No failing helper call was produced, so the effect on a signing call is not measured.",
                "The check is on preprocessed text, not on generated code.",
                "Only the reference tree is preprocessed. The broadwell and arm64 trees contain byte-identical copies of the three files.",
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
