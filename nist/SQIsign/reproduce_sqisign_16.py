#!/usr/bin/env python3
"""SQIsign-16: out-of-range field encodings decode to zero and the decoder's status is discarded.

Chapter 6 of the specification encodes an Fp element as an integer between 0
and p - 1.  The reference field decoder stores zero and reports failure for a
larger value, and ``fp2_decode`` combines the two component flags, but
``fp2_from_bytes`` in ``encode_public.c`` ignores the result.  Public keys and
the auxiliary curve of a signature are both parsed through that helper, and
the challenge hash is computed over a re-encoding of the parsed key.

What the script does, on unmodified pinned sources:

1. checks the quoted line on physical page 98 of the pinned specification
   when pdftotext is available, and the pinned source lines;
2. builds the three reference libraries in a temporary directory with this
   repository's reviewed compile command (``make -n``), together with a small
   driver that calls the submitted ``fp2_decode``, ``public_key_from_bytes``,
   ``public_key_to_bytes`` and ``hash_to_challenge``;
3. for a synthetic key whose coefficient has a zero imaginary part:

   - the canonical bytes decode with success status and re-encode to
     themselves (control);
   - two other byte strings (imaginary part p, and all 0xFF) decode with
     failure status, yet parse to the same key, re-encode to the canonical
     bytes and give the same challenge scalar;
   - a key with imaginary part 1 re-encodes to itself and gives a different
     challenge scalar (control);

4. through ``crypto_sign_open`` with an honest key and signature: the honest
   signed message is accepted; adding p to the real part of the public-key
   coefficient, or of the auxiliary coefficient, is not rejected by the parser
   but reads that part as zero, which is a different curve, and verification
   rejects.

No accepted alias of an honest key or signature is produced: that needs a
coefficient with a zero part.  Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C
compiler or make).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import hashlib
import json
import math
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
    "gf/ref/lvlx/fp2.c": "e08ce4b2fa3935ba6230a29829c1834864dce0fc1be7f6462870d734fd12704b",
    "gf/ref/p324_3/fp_p324_3_64.inc": "b6e96fc9537e81207656a0165f30b1150433b83db39a2a7477dfe88f1441a0cc",
    "gf/ref/p500_27/fp_p500_27_64.inc": "f9e1fead3c1a708d09159dd7477f690d6400f48f1d3feb4cfa4c20cfddf00b17",
    "gf/ref/p664_17/fp_p664_17_64.inc": "771e50af61c1899705bb218f975f947d3478ad9f1e0247f4783595172f4a5587",
    "sqisign.c": "05181678099047318c2e52c57c8f655b85314dc745c0752b2fd55352e38ca95e",
    "verification/ref/lvlx/common.c": "e4095504dc9976b347f80d1a9c9fcf498bb2b4042e5647e4fe7ec26a3a037dbf",
    "verification/ref/lvlx/encode_public.c": "2065548280633e7205af563094790d8a8e7c5a75cfe2417e5f81d24fd6c1f1cf",
}
SHARED = ("sqisign.c", "verification/ref/lvlx/common.c", "verification/ref/lvlx/encode_public.c", "gf/ref/lvlx/fp2.c")
PRIMES = {
    "p324_3": 3 * 2**324 - 1,
    "p500_27": 27 * 2**500 - 1,
    "p664_17": 17 * 2**664 - 1,
}
MESSAGE = b"SQIsign-16 field decoding witness"
SPEC_PAGE_98 = "ElementsofFpareencodedasunsignedintegersbetween0andp−1(inclusive),inlittle-endianorder"

DRIVER = r"""
#include <stdint.h>
#include <string.h>
#include <fp2.h>
#include <ec.h>
#include <verification.h>

/* Status of the submitted field decoder for the coefficient at the start of a key. */
uint32_t sqisign_witness_decode_status(const uint8_t *enc)
{
    fp2_t x;
    return fp2_decode(&x, enc);
}

/* Parse a public key as crypto_sign_open does and encode the parsed key again. */
void sqisign_witness_reencode(uint8_t *out, const uint8_t *enc)
{
    public_key_t pk;
    public_key_from_bytes(&pk, enc);
    public_key_to_bytes(out, &pk);
}

/* Challenge scalar for the parsed key, the curve A = 0 as commitment, and a message. */
int sqisign_witness_challenge(uint8_t *out, const uint8_t *enc, const uint8_t *message, size_t length)
{
    public_key_t pk;
    ec_curve_t commitment;
    scalar_t scalar;
    public_key_from_bytes(&pk, enc);
    ec_curve_init(&commitment);
    hash_to_challenge(&scalar, &pk, &commitment, message, length);
    memcpy(out, scalar, sizeof(scalar));
    return (int)sizeof(scalar);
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
    lib.sqisign_witness_decode_status.argtypes = [bytep]
    lib.sqisign_witness_decode_status.restype = ctypes.c_uint32
    lib.sqisign_witness_reencode.argtypes = [bytep, bytep]
    lib.sqisign_witness_reencode.restype = None
    lib.sqisign_witness_challenge.argtypes = [bytep, bytep, bytep, ctypes.c_size_t]
    lib.sqisign_witness_challenge.restype = ctypes.c_int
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


def source_checks(texts: dict[str, str]) -> dict[str, bool]:
    parser, fp2, common, api = (texts[name] for name in (
        "verification/ref/lvlx/encode_public.c", "gf/ref/lvlx/fp2.c", "verification/ref/lvlx/common.c", "sqisign.c"))
    generated = [text for name, text in texts.items() if name.endswith(".inc")]
    decode = fp2[fp2.index("fp2_decode(fp2_t *d, const void *src)"):]
    decode = decode[:decode.index("}")]
    hashing = common[common.index("hash_to_challenge(scalar_t *scalar,"):]
    return {
        "source_parser_discards_the_decoder_status": re.search(
            r"fp2_from_bytes\(fp2_t \*x, const byte_t \*enc\)\s*\{\s*fp2_decode\(x, enc\);\s*"
            r"return enc \+ FP2_ENCODED_BYTES;\s*\}", parser) is not None,
        "source_public_key_and_auxiliary_curve_use_that_parser": (
            "return proj_from_bytes(&curve->A, &curve->C, enc);" in parser
            and "enc = fp2_from_bytes(x, enc);" in parser
            and "enc = fp2_from_bytes(&sig->E_aux_A, enc);" in parser
        ),
        "source_extension_decoder_combines_both_component_flags": (
            "re = fp_decode(&(d->re), buf);" in decode
            and "im = fp_decode(&(d->im), buf + FP_ENCODED_BYTES);" in decode
            and "return re & im;" in decode
        ),
        "source_base_decoder_zeroes_out_of_range_values_and_reports_failure": len(generated) == len(PRIMES) and all(
            re.search(
                r"fp_decode\(fp_t \*d, const void \*src\)\s*\{.*?res = \(spint\)-modfsb\(d->fp\);.*?"
                r"d->fp\[i\] &= res;.*?return \(uint32_t\)res;", text, re.S) is not None
            for text in generated
        ),
        "source_challenge_hash_uses_a_reencoding_of_the_parsed_key": (
            "public_key_to_bytes(buf, pk);" in hashing and "shake256_inc_absorb(&ctx, buf, sizeof(buf));" in hashing
        ),
        "source_api_callers_cannot_see_a_parse_failure": (
            api.count("public_key_from_bytes(&pkt, pk);") == 2
            and "signature_from_bytes(&sigt, sm);" in api and "signature_from_bytes(&sigt, sig);" in api
            and "void\nsignature_from_bytes(signature_t *sig, const byte_t *enc)" in parser
        ),
    }


def run_level(parameter: str, directory: Path, driver: Path) -> dict:
    p = PRIMES[parameter]
    library = directory / f"{parameter}.so"
    build(parameter, library, driver)
    lib = load(library)
    meta = lib.nist_sig_get_api().contents
    pk_len, sk_len, sig_len = int(meta.pk), int(meta.sk), int(meta.sig)
    fp_len = (pk_len - 1) // 2
    if 2 * fp_len + 1 != pk_len or fp_len != (p.bit_length() + 7) // 8:
        raise RuntimeError(f"unexpected {parameter} encoding sizes")

    def element(value: int) -> bytes:
        return value.to_bytes(fp_len, "little")

    def status(key: bytes) -> int:
        return lib.sqisign_witness_decode_status(buffer(key))

    def reencode(key: bytes) -> bytes:
        out = buffer(pk_len)
        lib.sqisign_witness_reencode(out, buffer(key))
        return bytes(out)

    def challenge(key: bytes) -> bytes:
        out = buffer(256)
        length = lib.sqisign_witness_challenge(out, buffer(key), buffer(MESSAGE), len(MESSAGE))
        return bytes(out[:length])

    def opened(public_key: bytes, signed_message: bytes) -> bool:
        out = buffer(len(signed_message))
        outlen = ctypes.c_uint64()
        return lib.nist_sig_open(out, ctypes.byref(outlen), buffer(signed_message), len(signed_message), buffer(public_key)) == 0

    hint = bytes([0x02])
    canonical = element(5) + element(0) + hint
    aliases = {
        "imaginary_part_p": element(5) + element(p) + hint,
        "imaginary_part_all_ff": element(5) + b"\xff" * fp_len + hint,
    }
    other = element(5) + element(1) + hint

    if lib.nist_sig_seed(buffer(bytes((9 + 23 * i) & 255 for i in range(48)))):
        raise RuntimeError("seeding failed")
    pk, sk = buffer(pk_len), buffer(sk_len)
    if lib.nist_sig_keypair(pk, sk):
        raise RuntimeError("key generation failed")
    signed = buffer(sig_len + len(MESSAGE))
    signed_len = ctypes.c_uint64()
    if lib.nist_sig_sign(signed, ctypes.byref(signed_len), buffer(MESSAGE), len(MESSAGE), sk):
        raise RuntimeError("signing failed")
    public_key, signed_message = bytes(pk), bytes(signed[:signed_len.value])

    def shifted(data: bytes) -> bytes:
        """Add p to the real part of the coefficient at the start of a key or signature."""
        value = int.from_bytes(data[:fp_len], "little")
        if not 0 < value < p or value + p >= 1 << (8 * fp_len):
            raise RuntimeError("honest coefficient has no out-of-range representative")
        return element(value + p) + data[fp_len:]

    shifted_key, shifted_signature = shifted(public_key), shifted(signed_message)
    zeroed_key = element(0) + public_key[fp_len:]
    checks = {
        f"{parameter}_control_canonical_key_decodes_with_success_and_reencodes_to_itself": (
            status(canonical) == 0xFFFFFFFF and reencode(canonical) == canonical
        ),
        f"{parameter}_out_of_range_encodings_report_failure_to_the_field_decoder": all(
            status(key) == 0 for key in aliases.values()),
        f"{parameter}_out_of_range_encodings_parse_to_the_canonical_key": all(
            key != canonical and reencode(key) == canonical for key in aliases.values()),
        f"{parameter}_out_of_range_encodings_give_the_same_challenge_scalar": all(
            challenge(key) == challenge(canonical) for key in aliases.values()),
        f"{parameter}_control_different_key_gives_a_different_challenge_scalar": (
            status(other) == 0xFFFFFFFF and reencode(other) == other and challenge(other) != challenge(canonical)
        ),
        f"{parameter}_control_honest_signed_message_is_accepted": opened(public_key, signed_message),
        f"{parameter}_honest_key_plus_p_is_read_as_a_zero_part_not_reduced": (
            status(shifted_key) == 0 and reencode(shifted_key) == zeroed_key and zeroed_key != public_key
        ),
        f"{parameter}_honest_key_or_signature_plus_p_is_rejected_by_verification": (
            not opened(shifted_key, signed_message) and not opened(public_key, shifted_signature)
        ),
    }
    return {
        "checks": checks,
        "measurements": {
            "public_key_bytes": pk_len, "field_element_bytes": fp_len,
            "challenge_scalar_bytes": len(challenge(canonical)),
            "encodings_of_one_zero_part_log2": round(math.log2((1 << (8 * fp_len)) - p + 1), 2),
            "decoder_status": {name: status(key) for name, key in {"canonical": canonical, **aliases}.items()},
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    texts = {name: (SOURCE / name).read_text(encoding="utf-8") for name in PINNED}
    hashes = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in PINNED}
    result: dict = {"id": "SQIsign-16", "source_sha256": hashes}
    checks: dict[str, bool] = {"pinned_sources": hashes == PINNED}
    checks.update(source_checks(texts))
    checks["additional_implementations_share_the_parser_files"] = all(
        (PACKAGE / "Additional_Implementations" / tree / "src" / name).read_bytes() == (SOURCE / name).read_bytes()
        for tree in ("broadwell", "arm64") for name in SHARED
    )
    spec_checked = bool(shutil.which("pdftotext")) and SPEC.is_file()
    if spec_checked:
        page = subprocess.run(
            ["pdftotext", "-layout", "-f", "98", "-l", "98", str(SPEC), "-"], capture_output=True, text=True,
        ).stdout
        checks["spec_page_98_gives_the_range_0_to_p_minus_1"] = (
            hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256
            and SPEC_PAGE_98 in re.sub(r"\s+", "", page)
        )
    if not shutil.which("cc") or not shutil.which("make"):
        result.update(status="SKIP", reason="C compiler or make unavailable", checks=checks)
    else:
        measurements: dict = {"specification_text_checked": spec_checked}
        with tempfile.TemporaryDirectory(prefix="sqisign-16-") as temporary:
            driver = Path(temporary) / "sqisign_witness_driver.c"
            driver.write_text(DRIVER, encoding="utf-8")
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(PRIMES)) as pool:
                futures = {name: pool.submit(run_level, name, Path(temporary), driver) for name in PRIMES}
                for name, future in futures.items():
                    level = future.result()
                    checks.update(level["checks"])
                    measurements[name] = level["measurements"]
        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements=measurements,
            evidence=(
                "At all three levels the submitted field decoder reports failure for a component of p or more and "
                "stores zero, and the public-key parser ignores that report: byte strings with an out-of-range "
                "imaginary part parse to the key with imaginary part zero, re-encode to its canonical bytes and give "
                "the same challenge scalar. For an honest key or signature the out-of-range form is not rejected by "
                "the parser either, but it is read as a zero part, which is a different curve, and verification "
                "rejects."
            ),
            limitations=[
                "No accepted alias of an honest key or signature was produced; aliases exist only for a coefficient with a zero real or imaginary part, which honest keys and signatures have with negligible probability (about p^(-1/2), the density of supersingular curves defined over Fp).",
                "The aliasing key is synthetic and no signature is verified under it.",
                "Only the reference tree is built. The broadwell and arm64 trees share the parser files but have their own field decoders, which are not run here.",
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
