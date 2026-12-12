#!/usr/bin/env python3
"""SQIsign-15: the fallback basis hints differ between the specification and the reference code.

A basis hint is one byte, ``2h + hA``: ``hA`` says whether the Montgomery
coefficient is a square and ``h`` is the search index.  When no index below 128
works, Algorithm 4.94 (specification) emits the byte 0, and Algorithm 4.95
decodes the byte 0 by repeating the whole generation.  The reference encoder
emits ``hA`` instead (0x00 or 0x01), and the reference decoder takes the branch
from that bit and searches from 128.  Section 3.4.3 requires implementations to
follow the two algorithms exactly.

What the script does, on unmodified pinned sources:

1. checks the quoted lines on physical pages 21 and 59 of the pinned
   specification (pdftotext) and the corresponding lines of ``basis.c``;
2. builds the three reference libraries in a temporary directory with this
   repository's reviewed compile command (``make -n``), together with a small
   driver that calls the submitted ``ec_curve_to_basis_2f_to_hint`` and
   ``ec_curve_to_basis_2f_from_hint`` and returns the normalized basis;
3. for honest public-key and auxiliary curves:

   - the driver's generated hint equals the published hint and decoding that
     hint returns the generated basis (controls);
   - decoding the byte 0x00 does not return the generated basis, although
     Algorithm 4.95 defines the byte 0 as "generate again";
   - the bytes 0x00 and 0x01 decode to different bases;

4. through ``crypto_sign_open``: the honest signed message is accepted, and
   the same message with either signature hint replaced by 0x00 is rejected;
5. counts the usable search indices below 128 on the square branch, which
   gives the probability that honest signing reaches the fallback.

The honest fallback itself cannot be exercised: it needs a curve on which
every index below 128 fails.  Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C
compiler, make or pdftotext).
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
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
BASIS = SOURCE / "ec/ref/lvlx/basis.c"
PINNED = {
    "SQIsign-spec.pdf": "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c",
    "ec/ref/lvlx/basis.c": "d3741b10f3aa2660226c302db034f583e7f10775ec31370eb381657048ff9989",
}
PRIMES = {
    "p324_3": 3 * 2**324 - 1,
    "p500_27": 27 * 2**500 - 1,
    "p664_17": 17 * 2**664 - 1,
}
EXPECTED_CANDIDATES = {"p324_3": 67, "p500_27": 64, "p664_17": 62}
SAMPLES = 24

# Text as pdftotext prints it, with all white space removed.
SPEC_PAGE_21 = (
    "Compliantimplementationsmustimplementthesefunctionexactlyastheyarespecifiedhere",
)
SPEC_PAGE_59 = {
    "generation_emits_zero_at_or_above_128": ("27:ifh≥128then", "28:hint←0", "30:hint←2h+hA"),
    "decoding_zero_repeats_the_generation": ("1:ifhint==0then", "2:B,hint←TorsionBasisToHint(A,e,0)"),
    "decoding_other_bytes_uses_the_direct_formula": (
        "4:hA←hintmod2", "5:h←hint÷2", "6:ifhA==1then", "7:R←(−A:1+i·h)", "9:R←(h·A:1)",
        "S←(−(XR+AZR):ZR)",
    ),
}

DRIVER = r"""
#include <stdint.h>
#include <ec.h>
#include <fp2.h>
#include <encoded_sizes.h>

static void encode_x(uint8_t *out, const ec_point_t *P)
{
    fp2_t t = P->z;
    fp2_inv(&t);
    fp2_mul(&t, &t, &P->x);
    fp2_encode(out, &t);
}

static void encode_basis(uint8_t *out, const ec_basis_t *B)
{
    encode_x(out, &B->P);
    encode_x(out + FP2_ENCODED_BYTES, &B->Q);
    encode_x(out + 2 * FP2_ENCODED_BYTES, &B->PmQ);
}

static int curve_from_bytes(ec_curve_t *E, const uint8_t *enc)
{
    fp2_t A;
    if (fp2_decode(&A, enc) != 0xFFFFFFFF)
        return 0;
    return ec_curve_init_from_A(E, &A);
}

/* Generation as submitted: returns the hint byte, or -1 for an invalid coefficient. */
int sqisign_witness_generate(uint8_t *basis, const uint8_t *enc)
{
    ec_curve_t E;
    ec_basis_t B;
    if (!curve_from_bytes(&E, enc))
        return -1;
    uint8_t hint = ec_curve_to_basis_2f_to_hint(&B, &E, TORSION_EVEN_POWER, 0);
    encode_basis(basis, &B);
    return hint;
}

/* Decoding as submitted: returns the decoder's status, or -1 for an invalid coefficient. */
int sqisign_witness_decode(uint8_t *basis, const uint8_t *enc, int hint)
{
    ec_curve_t E;
    ec_basis_t B;
    if (!curve_from_bytes(&E, enc))
        return -1;
    int status = ec_curve_to_basis_2f_from_hint(&B, &E, TORSION_EVEN_POWER, (uint8_t)hint);
    encode_basis(basis, &B);
    return status;
}
"""


class Meta(ctypes.Structure):
    _fields_ = [
        ("abi", ctypes.c_uint32), ("scheme", ctypes.c_char_p),
        ("parameter", ctypes.c_char_p), ("implementation", ctypes.c_char_p),
        ("pk", ctypes.c_uint64), ("sk", ctypes.c_uint64),
        ("sig", ctypes.c_uint64),
    ]


def buffer(data: bytes | int):
    if isinstance(data, int):
        return (ctypes.c_ubyte * data)()
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


def load(path: Path):
    lib = ctypes.CDLL(str(path))
    bytep = ctypes.POINTER(ctypes.c_ubyte)
    lib.nist_sig_get_api.restype = ctypes.POINTER(Meta)
    lib.nist_sig_seed.argtypes = [bytep]
    lib.nist_sig_seed.restype = ctypes.c_int
    lib.nist_sig_keypair.argtypes = [bytep, bytep]
    lib.nist_sig_keypair.restype = ctypes.c_int
    lib.nist_sig_sign.argtypes = [bytep, ctypes.POINTER(ctypes.c_uint64), bytep, ctypes.c_uint64, bytep]
    lib.nist_sig_sign.restype = ctypes.c_int
    lib.nist_sig_open.argtypes = [bytep, ctypes.POINTER(ctypes.c_uint64), bytep, ctypes.c_uint64, bytep]
    lib.nist_sig_open.restype = ctypes.c_int
    lib.sqisign_witness_generate.argtypes = [bytep, bytep]
    lib.sqisign_witness_generate.restype = ctypes.c_int
    lib.sqisign_witness_decode.argtypes = [bytep, bytep, ctypes.c_int]
    lib.sqisign_witness_decode.restype = ctypes.c_int
    return lib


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
    command = shlex.split(line)
    command[command.index("-o") + 1] = str(output)
    command.insert(command.index("-lm"), str(driver))
    completed = subprocess.run(command, cwd=SCHEME, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stdout + completed.stderr)


def spec_page(number: int) -> str:
    text = subprocess.run(
        ["pdftotext", "-layout", "-f", str(number), "-l", str(number), str(SPEC), "-"],
        capture_output=True, text=True, check=True,
    ).stdout
    return re.sub(r"\s+", "", text)


def text_checks() -> dict[str, bool]:
    page_21, page_59 = spec_page(21), spec_page(59)
    basis = BASIS.read_text(encoding="utf-8")
    decoder = basis[basis.index("ec_curve_to_basis_2f_from_hint(ec_basis_t *PQ2"):]
    checks = {
        "spec_page_21_requires_the_hint_functions_exactly_as_specified": all(item in page_21 for item in SPEC_PAGE_21),
        "spec_page_59_has_algorithms_4_94_and_4_95": (
            "Algorithm4.94TorsionBasisToHint(A,e,eh)" in page_59
            and "Algorithm4.95TorsionBasisFromHint(E,e,hint)" in page_59
        ),
    }
    checks.update({f"spec_{name}": all(item in page_59 for item in items) for name, items in SPEC_PAGE_59.items()})
    checks.update({
        "source_encoder_keeps_the_branch_bit_when_the_index_does_not_fit": (
            "hint = n <= 128 ? n - 1 : 0;" in basis
            and "uint8_t hint = n < 128 ? n : 0;" in basis
            and "return (hint << 1) | hint_A;" in basis
        ),
        "source_decoder_takes_the_branch_from_the_byte_and_searches_from_128": (
            "bool hint_A = hint & 1;" in decoder and "uint8_t hint_P = hint >> 1;" in decoder
            and re.search(
                r"if \(!hint_P\) \{.*?if \(!hint_A\) \{\s*PQ_from_qr\(&P, &Q, curve, 128\);\s*\} else \{\s*"
                r"PQ_from_nqr\(&P, &Q, curve, 128\);", decoder, re.S) is not None
            and "fp2_is_square(&curve->A)" not in decoder.split("#ifndef NDEBUG")[0]
        ),
    })
    return checks


def run_level(parameter: str, directory: Path, driver: Path) -> dict:
    p = PRIMES[parameter]
    library = directory / f"{parameter}.so"
    build(parameter, library, driver)
    lib = load(library)
    meta = lib.nist_sig_get_api().contents
    pk_len, sk_len, sig_len = int(meta.pk), int(meta.sk), int(meta.sig)
    fp2_len = pk_len - 1
    if fp2_len % 2 or fp2_len // 2 != (p.bit_length() + 7) // 8:
        raise RuntimeError(f"unexpected {parameter} encoding sizes")
    if lib.nist_sig_seed(buffer(bytes((5 + 13 * i) & 255 for i in range(48)))):
        raise RuntimeError("seeding failed")

    def opened(public_key: bytes, signed_message: bytes) -> bool:
        out = buffer(len(signed_message))
        outlen = ctypes.c_uint64()
        return lib.nist_sig_open(out, ctypes.byref(outlen), buffer(signed_message), len(signed_message), buffer(public_key)) == 0

    def generate(coefficient: bytes) -> tuple[int, bytes]:
        basis = buffer(3 * fp2_len)
        hint = lib.sqisign_witness_generate(basis, buffer(coefficient))
        return hint, bytes(basis)

    def decode(coefficient: bytes, hint: int) -> bytes:
        basis = buffer(3 * fp2_len)
        if lib.sqisign_witness_decode(basis, buffer(coefficient), hint) < 0:
            raise RuntimeError("driver rejected an honest coefficient")
        return bytes(basis)

    candidates = [b for b in range(1, 128) if pow(1 + b * b, (p - 1) // 2, p) == p - 1]
    curves: list[tuple[bytes, int]] = []
    api = {"honest_accepted": 0, "hint_aux_00_rejected": 0, "hint_chall_00_rejected": 0}
    square_hints: list[int] = []
    for index in range(SAMPLES):
        pk, sk = buffer(pk_len), buffer(sk_len)
        if lib.nist_sig_keypair(pk, sk):
            raise RuntimeError("key generation failed")
        message = b"SQIsign-15 hint witness %d" % index
        signed = buffer(sig_len + len(message))
        signed_len = ctypes.c_uint64()
        if lib.nist_sig_sign(signed, ctypes.byref(signed_len), buffer(message), len(message), sk):
            raise RuntimeError("signing failed")
        public_key, signed_message = bytes(pk), bytes(signed[:signed_len.value])
        curves.append((public_key[:fp2_len], public_key[-1]))
        curves.append((signed_message[:fp2_len], signed_message[sig_len - 2]))
        square_hints += [h >> 1 for h in (public_key[-1], signed_message[sig_len - 2], signed_message[sig_len - 1]) if h & 1]
        api["honest_accepted"] += opened(public_key, signed_message)
        for name, position in (("hint_aux_00_rejected", sig_len - 2), ("hint_chall_00_rejected", sig_len - 1)):
            changed = bytearray(signed_message)
            changed[position] = 0x00
            api[name] += not opened(public_key, bytes(changed))

    counts = collections.Counter()
    for coefficient, published in curves:
        hint, generated = generate(coefficient)
        zero, one = decode(coefficient, 0x00), decode(coefficient, 0x01)
        counts["generated_hint_equals_published"] += hint == published
        counts["published_hint_is_not_a_fallback_byte"] += published >> 1 != 0
        counts["published_hint_decodes_to_generated_basis"] += decode(coefficient, published) == generated
        counts["byte_00_decodes_to_a_different_basis"] += zero != generated
        counts["byte_01_decodes_to_a_different_basis"] += one != generated
        counts["bytes_00_and_01_decode_differently"] += zero != one
    total = len(curves)
    checks = {
        f"{parameter}_control_driver_reproduces_every_published_hint": counts["generated_hint_equals_published"] == total,
        f"{parameter}_control_published_hint_decodes_to_the_generated_basis": (
            counts["published_hint_decodes_to_generated_basis"] == total
            and counts["published_hint_is_not_a_fallback_byte"] == total
        ),
        f"{parameter}_byte_00_does_not_decode_to_the_generated_basis": counts["byte_00_decodes_to_a_different_basis"] == total,
        f"{parameter}_fallback_bytes_00_and_01_select_different_bases": (
            counts["bytes_00_and_01_decode_differently"] == total
            and counts["byte_01_decodes_to_a_different_basis"] == total
        ),
        f"{parameter}_control_honest_signed_messages_are_accepted": api["honest_accepted"] == SAMPLES,
        f"{parameter}_signature_hint_replaced_by_00_is_rejected": (
            api["hint_aux_00_rejected"] == SAMPLES and api["hint_chall_00_rejected"] == SAMPLES
        ),
        f"{parameter}_square_branch_has_the_expected_number_of_indices_below_128": len(candidates) == EXPECTED_CANDIDATES[parameter],
        f"{parameter}_every_observed_square_branch_hint_is_such_an_index": bool(square_hints) and all(h in candidates for h in square_hints),
    }
    return {
        "checks": checks,
        "measurements": {
            "keys_and_signatures": SAMPLES, "curves_decoded": total, **dict(counts), **api,
            "square_branch_indices_below_128": len(candidates),
            "square_branch_fallback_probability_log2_estimate": -len(candidates),
            "nonsquare_branch_fallback_probability_log2_estimate": -127,
            "expected_fallbacks_in_2^64_square_branch_bases_log2": 64 - len(candidates),
            "observed_square_branch_index_ranks": dict(sorted(collections.Counter(candidates.index(h) for h in square_hints).items())),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    hashes = {
        "SQIsign-spec.pdf": hashlib.sha256(SPEC.read_bytes()).hexdigest() if SPEC.is_file() else "",
        "ec/ref/lvlx/basis.c": hashlib.sha256(BASIS.read_bytes()).hexdigest(),
    }
    result: dict = {"id": "SQIsign-15", "source_sha256": hashes}
    checks: dict[str, bool] = {
        "pinned_sources": hashes == PINNED,
        "additional_implementations_share_basis_c": all(
            (PACKAGE / "Additional_Implementations" / tree / "src/ec/ref/lvlx/basis.c").read_bytes() == BASIS.read_bytes()
            for tree in ("broadwell", "arm64")
        ),
    }
    missing = [tool for tool in ("cc", "make", "pdftotext") if not shutil.which(tool)]
    if missing or not SPEC.is_file():
        result.update(status="SKIP", reason="unavailable: " + ", ".join(missing or ["SQIsign-spec.pdf"]), checks=checks)
    else:
        checks.update(text_checks())
        measurements: dict = {}
        with tempfile.TemporaryDirectory(prefix="sqisign-15-") as temporary:
            driver = Path(temporary) / "sqisign_witness_driver.c"
            driver.write_text(DRIVER, encoding="utf-8")
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(PRIMES)) as pool:
                futures = {name: pool.submit(run_level, name, Path(temporary), driver) for name in PRIMES}
                for name, future in futures.items():
                    level = future.result()
                    checks.update(level["checks"])
                    measurements[name] = level["measurements"]
        worst = min(EXPECTED_CANDIDATES.values())
        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements=measurements,
            evidence=(
                "Algorithm 4.94 emits the byte 0 when no search index below 128 works and Algorithm 4.95 decodes the "
                "byte 0 by repeating the generation; the reference encoder keeps the branch bit and the reference "
                "decoder searches from 128 on the branch that bit names. On honest public-key and auxiliary curves "
                "at all three levels the submitted decoder returns the generated basis for the published hint but a "
                "different basis for 0x00, and crypto_sign_open rejects an honest signature whose hint is replaced "
                f"by 0x00. The square branch has 67, 64 and 62 usable indices below 128, so an honest basis reaches "
                f"the fallback with probability about 2^-67, 2^-64 and 2^-{worst}, not 2^-128."
            ),
            limitations=[
                "No honest fallback hint was produced; that needs a curve on which every index below 128 fails.",
                "The fallback probabilities assume each usable index succeeds independently with probability 1/2.",
                "The specification's decoder is not implemented here; its behaviour is read from the pinned text.",
                "Only the reference tree is built. The broadwell and arm64 trees contain a byte-identical basis.c.",
            ],
        )
    rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
