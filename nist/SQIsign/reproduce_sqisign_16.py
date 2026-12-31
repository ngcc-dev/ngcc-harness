#!/usr/bin/env python3
"""SQIsign-16: out-of-range field encodings decode to zero, mapping malformed public keys onto E_0 and accepting constructed-key and multi-encoding signatures.

Chapter 6 of the specification encodes an Fp element as an integer in [0, p - 1].
Both the ref and sat64 field decoders store zero and return failure (0) for any
limb >= p, and ``fp2_decode`` combines the two component flags, but
``fp2_from_bytes`` in ``encode_public.c`` discards the result while
``ec_curve_verify_A`` in ``ec.c`` rejects only A = +/- 2.  Consequently,
66.02% (p324_3), 98.69% (p500_27), and 87.16% (p664_17) of uniformly random
public-key blobs — as well as all-zero 0x00..00 and all-0xFF 0xFF..FF buffers —
parse to the public base curve E_0 (A = 0), on which
``ec_curve_to_basis_2f_from_hint`` ignores ``hint_pk`` and returns the public
compiled-in E_0 torsion basis.

What the script verifies on unmodified pinned sources (plus temporary-copy
repaired controls):

1. checks physical page 98 of the pinned specification when pdftotext is
   available, and thirteen pinned source files across all three trees;
2. builds unmodified p324_3, p500_27, and p664_17 reference libraries in a
   temporary directory and verifies at every level:
   - exact E_0 random-blob concentration fractions;
   - constructed-key E_0 signing through unmodified ``crypto_sign`` using only the
     public trivial ideal I_sk = O_0 = (1, 0, 0) and M_sk = diag(1, 1) on
     p324_3 or diag(1, 2^lambda - 1) on p500_27 and p664_17;
   - acceptance (``crypto_sign_open == 0``) under all-zero 0x00..00 and
     all-0xFF 0xFF..FF public keys, and simultaneous acceptance of one
     identical signed message under canonical (0, 0)||hint, all-0xFF||hint,
     and (p, p)||hint across hint in {0x00, 0x42, 0xFF};
   - wrong-hint, wrong-message, and honest-key + p negative controls;
3. builds two temporary-copy repaired p324_3 libraries confirming that
   propagating ``fp2_decode`` failure rejects all out-of-range encodings and
   additionally rejecting A == 0 in ``ec_curve_verify_A`` rejects 0x00..00 as
   well, while honest keys and signatures still verify.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler or make).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
from fractions import Fraction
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
    "ec/ref/lvlx/basis.c": "d3741b10f3aa2660226c302db034f583e7f10775ec31370eb381657048ff9989",
    "ec/ref/lvlx/ec.c": "44074c5fd519249aaf15666154a6a2f390c316cc7de5075bc596aec2fa93a32f",
    "gf/ref/lvlx/fp2.c": "e08ce4b2fa3935ba6230a29829c1834864dce0fc1be7f6462870d734fd12704b",
    "gf/ref/p324_3/fp_p324_3_64.inc": "b6e96fc9537e81207656a0165f30b1150433b83db39a2a7477dfe88f1441a0cc",
    "gf/ref/p500_27/fp_p500_27_64.inc": "f9e1fead3c1a708d09159dd7477f690d6400f48f1d3feb4cfa4c20cfddf00b17",
    "gf/ref/p664_17/fp_p664_17_64.inc": "771e50af61c1899705bb218f975f947d3478ad9f1e0247f4783595172f4a5587",
    "gf/sat64/lvlx/fp2.c": "be91b9167e0e4517d6156e0f1ec1290177777ff6f197ac9d261aa57d32399895",
    "gf/sat64/lvlx/fp_generic.c": "e2c924ed1b2f5780ce1d64a1c737b736cb202d14209d213dce86baac9e98b01c",
    "signature/ref/lvlx/encode_secret.c": "2e47ab585a63451aa6d3bf162329a4c502d04c44edbc9ab7055a7cd2cd150c16",
    "sqisign.c": "05181678099047318c2e52c57c8f655b85314dc745c0752b2fd55352e38ca95e",
    "verification/ref/lvlx/common.c": "e4095504dc9976b347f80d1a9c9fcf498bb2b4042e5647e4fe7ec26a3a037dbf",
    "verification/ref/lvlx/encode_public.c": "2065548280633e7205af563094790d8a8e7c5a75cfe2417e5f81d24fd6c1f1cf",
    "verification/ref/lvlx/verify.c": "b1f3f7ea681cd1ed25d122bcb753a215bef147c4e8756edc0da0e2c55423a665",
}
PRIMES = {
    "p324_3": 3 * 2**324 - 1,
    "p500_27": 27 * 2**500 - 1,
    "p664_17": 17 * 2**664 - 1,
}
DIAG_NEG_LEVELS = {"p324_3": 0, "p500_27": 1, "p664_17": 1}
EXPECTED_E0_PCT = {"p324_3": 66.02, "p500_27": 98.69, "p664_17": 87.16}
HINTS = (0x00, 0x42, 0xFF)
# Legacy deterministic message label retained so the witnessed input stays byte-identical.
MESSAGE = b"SQIsign-16 keyless E0 and dual-encoding witness"
OTHER_MESSAGE = b"SQIsign-16 distinct message control"
SPEC_PAGE_98 = "ElementsofFpareencodedasunsignedintegersbetween0andp−1(inclusive),inlittle-endianorder"

DRIVER = r"""
#include <stdint.h>
#include <string.h>
#include <fp2.h>
#include <ec.h>
#include <encoded_sizes.h>
#include <signature.h>
#include <verification.h>

/* Status of the submitted field decoder for the Fp2 element at the start of enc. */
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

/* Construct the public trivial-ideal secret_key_t for E_0 (A = 0) and serialize it. */
void sqisign_witness_build_e0_key(uint8_t *sk_out, uint8_t *pk_out, uint8_t hint, int diag_neg)
{
    secret_key_t sk;
    public_key_t pk;
    memset(&sk, 0, sizeof(sk));
    memset(&pk, 0, sizeof(pk));

    ec_curve_init(&pk.curve);
    pk.hint_pk = hint;
    sk.curve = pk.curve;

    quat_ideal_init(&sk.secret_ideal);
    ibz_set(&sk.secret_ideal.norm, 1, 2);
    ibz_set(&sk.secret_ideal.x, 0, 2);
    ibz_set(&sk.secret_ideal.y, 0, 2);

    ibz_mat_2x2_init(&sk.mat_BAcan_to_BA0_two);
    ibz_set(&sk.mat_BAcan_to_BA0_two.m[0][0], 1, 2);
    ibz_set(&sk.mat_BAcan_to_BA0_two.m[0][1], 0, 2);
    ibz_set(&sk.mat_BAcan_to_BA0_two.m[1][0], 0, 2);
    if (diag_neg) {
        ibz_t two_lam;
        ibz_init(&two_lam);
        ibz_mul_2exp(&two_lam, &ibz_const_one, CHALLENGE_BITS);
        ibz_sub(&sk.mat_BAcan_to_BA0_two.m[1][1], &two_lam, &ibz_const_one);
    } else {
        ibz_set(&sk.mat_BAcan_to_BA0_two.m[1][1], 1, 2);
    }

    public_key_to_bytes(pk_out, &pk);
    secret_key_to_bytes(sk_out, &sk, &pk);
}
"""


class Meta(ctypes.Structure):
    _fields_ = [
        ("abi", ctypes.c_uint32),
        ("scheme", ctypes.c_char_p),
        ("parameter", ctypes.c_char_p),
        ("implementation", ctypes.c_char_p),
        ("pk", ctypes.c_uint64),
        ("sk", ctypes.c_uint64),
        ("sig", ctypes.c_uint64),
    ]


def buffer(data: bytes | int):
    if isinstance(data, int):
        return (ctypes.c_ubyte * data)()
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


def load(path: Path, with_driver: bool = True):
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
    if with_driver:
        lib.sqisign_witness_decode_status.argtypes = [bytep]
        lib.sqisign_witness_decode_status.restype = ctypes.c_uint32
        lib.sqisign_witness_reencode.argtypes = [bytep, bytep]
        lib.sqisign_witness_reencode.restype = None
        lib.sqisign_witness_challenge.argtypes = [bytep, bytep, bytep, ctypes.c_size_t]
        lib.sqisign_witness_challenge.restype = ctypes.c_int
        lib.sqisign_witness_build_e0_key.argtypes = [bytep, bytep, ctypes.c_uint8, ctypes.c_int]
        lib.sqisign_witness_build_e0_key.restype = None
    return lib


def compile_command(parameter: str) -> list[str]:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), f"lib/{parameter}.so"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if dry.returncode:
        raise RuntimeError(dry.stdout + dry.stderr)
    line = next((item for item in dry.stdout.splitlines() if " -shared " in item), None)
    if line is None:
        raise RuntimeError("could not obtain the SQIsign reference compile command")
    return shlex.split(line)


def build(
    parameter: str,
    output: Path,
    driver: Path | None = None,
    replacements: dict[str, Path] | None = None,
) -> None:
    command = compile_command(parameter)
    command[command.index("-o") + 1] = str(output)
    if replacements:
        for suffix, replacement in replacements.items():
            replaced = False
            for idx, token in enumerate(command):
                if token.endswith(suffix):
                    command[idx] = str(replacement)
                    replaced = True
                    break
            if not replaced:
                raise RuntimeError(f"failed to substitute {suffix}")
    if driver is not None:
        command.insert(command.index("-lm"), str(driver))
    completed = subprocess.run(command, cwd=SCHEME, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stdout + completed.stderr)


def source_checks(texts: dict[str, str]) -> dict[str, bool]:
    parser = texts["verification/ref/lvlx/encode_public.c"]
    fp2_ref = texts["gf/ref/lvlx/fp2.c"]
    fp2_sat = texts["gf/sat64/lvlx/fp2.c"]
    fp_sat = texts["gf/sat64/lvlx/fp_generic.c"]
    common = texts["verification/ref/lvlx/common.c"]
    api = texts["sqisign.c"]
    ec = texts["ec/ref/lvlx/ec.c"]
    basis = texts["ec/ref/lvlx/basis.c"]
    generated = [text for name, text in texts.items() if name.endswith(".inc")]
    decode_ref = fp2_ref[fp2_ref.index("fp2_decode(fp2_t *d, const void *src)"):]
    decode_ref = decode_ref[:decode_ref.index("}")]
    decode_sat = fp2_sat[fp2_sat.index("fp2_decode(fp2_t *d, const void *src)"):]
    decode_sat = decode_sat[:decode_sat.index("}")]
    hashing = common[common.index("hash_to_challenge(scalar_t *scalar,"):]
    verify_a = ec[ec.index("ec_curve_verify_A(const fp2_t *A)"):]
    verify_a = verify_a[:verify_a.index("int\nec_curve_init_from_A")]
    from_hint = basis[basis.index("ec_curve_to_basis_2f_from_hint("):]
    from_hint = from_hint[:from_hint.index("// The LSB of hint")]
    return {
        "source_parser_discards_the_decoder_status": re.search(
            r"fp2_from_bytes\(fp2_t \*x, const byte_t \*enc\)\s*\{\s*fp2_decode\(x, enc\);\s*"
            r"return enc \+ FP2_ENCODED_BYTES;\s*\}",
            parser,
        )
        is not None,
        "source_public_key_and_auxiliary_curve_use_that_parser": (
            "return proj_from_bytes(&curve->A, &curve->C, enc);" in parser
            and "enc = fp2_from_bytes(x, enc);" in parser
            and "enc = fp2_from_bytes(&sig->E_aux_A, enc);" in parser
        ),
        "source_extension_decoders_combine_both_component_flags": (
            "re = fp_decode(&(d->re), buf);" in decode_ref
            and "im = fp_decode(&(d->im), buf + FP_ENCODED_BYTES);" in decode_ref
            and "return re & im;" in decode_ref
            and "re = fp_decode(&(d->re), buf);" in decode_sat
            and "im = fp_decode(&(d->im), buf + FP_ENCODED_BYTES);" in decode_sat
            and "return re & im;" in decode_sat
        ),
        "source_ref_and_sat64_base_decoders_zero_out_of_range_values": (
            len(generated) == len(PRIMES)
            and all(
                re.search(
                    r"fp_decode\(fp_t \*d, const void \*src\)\s*\{.*?res = \(spint\)-modfsb\(d->fp\);.*?"
                    r"d->fp\[i\] &= res;.*?return \(uint32_t\)res;",
                    text,
                    re.S,
                )
                is not None
                for text in generated
            )
            and re.search(
                r"fp_decode\(fpg_t \*d, const void \*src\)\s*\{.*?uint32_t ok = \(uint32_t\)0 - \(uint32_t\)b;.*?"
                r"d->v\[i\] &= mask64\(ok\);\s*return ok;",
                fp_sat,
                re.S,
            )
            is not None
        ),
        "source_ec_curve_verify_A_rejects_only_pm2_and_basis_short_circuits_E0": (
            "fp_add(&t.re, &t.re, &t.re); // t=2" in verify_a
            and "fp_neg(&t.re, &t.re); // t=-2" in verify_a
            and "fp2_is_zero" not in verify_a
            and "if (a_is_zero) {\n        ec_basis_E0_2f(PQ2, curve, f);\n        return 1;\n    }" in from_hint
        ),
        "source_challenge_hash_uses_a_reencoding_of_the_parsed_key": (
            "public_key_to_bytes(buf, pk);" in hashing
            and "shake256_inc_absorb(&ctx, buf, sizeof(buf));" in hashing
        ),
        "source_api_callers_cannot_see_a_parse_failure": (
            api.count("public_key_from_bytes(&pkt, pk);") == 2
            and "signature_from_bytes(&sigt, sm);" in api
            and "signature_from_bytes(&sigt, sig);" in api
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
        return int(lib.sqisign_witness_decode_status(buffer(key)))

    def reencode(key: bytes) -> bytes:
        out = buffer(pk_len)
        lib.sqisign_witness_reencode(out, buffer(key))
        return bytes(out)

    def challenge(key: bytes) -> bytes:
        out = buffer(256)
        length = lib.sqisign_witness_challenge(out, buffer(key), buffer(MESSAGE), len(MESSAGE))
        return bytes(out[:length])

    def sign_msg(secret_key: bytes, msg: bytes) -> bytes:
        sm = buffer(sig_len + len(msg))
        smlen = ctypes.c_uint64()
        if lib.nist_sig_sign(sm, ctypes.byref(smlen), buffer(msg), len(msg), buffer(secret_key)) != 0:
            raise RuntimeError(f"{parameter}: crypto_sign failed")
        return bytes(sm[: smlen.value])

    def opened(public_key: bytes, signed_message: bytes) -> bool:
        out = buffer(len(signed_message))
        outlen = ctypes.c_uint64()
        rc = lib.nist_sig_open(
            out, ctypes.byref(outlen), buffer(signed_message), len(signed_message), buffer(public_key)
        )
        return rc == 0 and bytes(out[: outlen.value]) == signed_message[sig_len:]

    # Exact E_0 random-blob concentration fraction: ((2^(8*fp_len) - p + 1) / 2^(8*fp_len))^2
    container = 1 << (8 * fp_len)
    zero_mapped_per_coord = container - p + 1
    e0_fraction = float(Fraction(zero_mapped_per_coord, container) ** 2)
    e0_pct = round(100.0 * e0_fraction, 2)

    if lib.nist_sig_seed(buffer(bytes((9 + 23 * i) & 255 for i in range(48)))):
        raise RuntimeError("seeding failed")

    # 1. Keyless E_0 trivial-ideal signing & multi-encoding public-key acceptance across hints
    diag_neg = DIAG_NEG_LEVELS[parameter]
    dual_results = {}
    all_zero_accepted = False
    all_ff_accepted = False
    dual_all_ok = True
    wrong_hint_all_rejected = True
    wrong_msg_all_rejected = True

    for hint in HINTS:
        sk_buf, pk_buf = buffer(sk_len), buffer(pk_len)
        lib.sqisign_witness_build_e0_key(sk_buf, pk_buf, hint, diag_neg)
        pk_canon = bytes(pk_buf)
        if pk_canon != bytes(2 * fp_len) + bytes([hint]):
            raise RuntimeError(f"{parameter}: unexpected canonical E_0 encoding")

        sm_e0 = sign_msg(bytes(sk_buf), MESSAGE)
        pk_ff_hint = b"\xff" * (2 * fp_len) + bytes([hint])
        pk_pp_hint = element(p) + element(p) + bytes([hint])
        pk_wrong_hint = bytes(2 * fp_len) + bytes([hint ^ 0x01])
        sm_tampered = sm_e0[:sig_len] + OTHER_MESSAGE

        ok_canon = opened(pk_canon, sm_e0)
        ok_ff = opened(pk_ff_hint, sm_e0)
        ok_pp = opened(pk_pp_hint, sm_e0)
        rej_wrong_hint = not opened(pk_wrong_hint, sm_e0)
        rej_wrong_msg = not opened(pk_canon, sm_tampered)

        if hint == 0x00:
            all_zero_accepted = pk_canon == bytes(pk_len) and ok_canon
        if hint == 0xFF:
            all_ff_accepted = pk_ff_hint == (b"\xff" * pk_len) and ok_ff

        dual_all_ok = (
            dual_all_ok
            and ok_canon
            and ok_ff
            and ok_pp
            and status(pk_canon) == 0xFFFFFFFF
            and status(pk_ff_hint) == 0
            and status(pk_pp_hint) == 0
            and reencode(pk_ff_hint) == pk_canon
            and reencode(pk_pp_hint) == pk_canon
            and challenge(pk_ff_hint) == challenge(pk_canon)
            and challenge(pk_pp_hint) == challenge(pk_canon)
        )
        wrong_hint_all_rejected = wrong_hint_all_rejected and rej_wrong_hint
        wrong_msg_all_rejected = wrong_msg_all_rejected and rej_wrong_msg
        dual_results[f"0x{hint:02x}"] = {
            "accepted_canonical_00": ok_canon,
            "accepted_noncanonical_ff": ok_ff,
            "accepted_noncanonical_pp": ok_pp,
            "rejected_flipped_hint": rej_wrong_hint,
        }

    # 2. Honest keypair & signature controls
    pk, sk = buffer(pk_len), buffer(sk_len)
    if lib.nist_sig_keypair(pk, sk):
        raise RuntimeError("key generation failed")
    public_key = bytes(pk)
    signed_message = sign_msg(bytes(sk), MESSAGE)

    def shifted(data: bytes) -> bytes:
        value = int.from_bytes(data[:fp_len], "little")
        if not 0 < value < p or value + p >= container:
            raise RuntimeError("honest coefficient has no out-of-range representative")
        return element(value + p) + data[fp_len:]

    shifted_key, shifted_signature = shifted(public_key), shifted(signed_message)
    zeroed_key = element(0) + public_key[fp_len:]

    checks = {
        f"{parameter}_random_pk_e0_concentration_matches_formula": e0_pct == EXPECTED_E0_PCT[parameter],
        f"{parameter}_constructed_key_e0_signature_accepted_under_all_zero_pk": all_zero_accepted,
        f"{parameter}_constructed_key_e0_signature_accepted_under_all_ff_pk": all_ff_accepted,
        f"{parameter}_identical_e0_signature_accepted_under_canonical_and_oob_pks": dual_all_ok,
        f"{parameter}_wrong_hint_and_tampered_message_rejected_on_e0": (
            wrong_hint_all_rejected and wrong_msg_all_rejected
        ),
        f"{parameter}_control_honest_signed_message_is_accepted": opened(public_key, signed_message),
        f"{parameter}_honest_key_plus_p_is_read_as_a_zero_part_not_reduced": (
            status(shifted_key) == 0 and reencode(shifted_key) == zeroed_key and zeroed_key != public_key
        ),
        f"{parameter}_honest_key_or_signature_plus_p_is_rejected_by_verification": (
            not opened(shifted_key, signed_message) and not opened(public_key, shifted_signature)
        ),
    }

    # 3. Temporary-copy repaired controls on p324_3
    repaired_summary = None
    if parameter == "p324_3":
        sk_e0_00, pk_e0_00 = buffer(sk_len), buffer(pk_len)
        lib.sqisign_witness_build_e0_key(sk_e0_00, pk_e0_00, 0x00, 0)
        sm_e0_00 = sign_msg(bytes(sk_e0_00), MESSAGE)
        pk_oob_ff = b"\xff" * (2 * fp_len) + b"\x00"
        pk_oob_pp = element(p) + element(p) + b"\x00"

        # Repair A: propagate fp2_decode canonicality failure in sqisign_open and sqisign_verify
        sqisign_src = (SOURCE / "sqisign.c").read_text(encoding="utf-8")
        guard_open = (
            "    {\n"
            "        fp2_t chk_pk, chk_sig;\n"
            "        if (fp2_decode(&chk_pk, pk) != 0xFFFFFFFFu || fp2_decode(&chk_sig, sm) != 0xFFFFFFFFu) {\n"
            "            *mlen = 0;\n"
            "            memset(m, 0, smlen - SIGNATURE_BYTES);\n"
            "            return -1;\n"
            "        }\n"
            "    }\n"
            "    public_key_from_bytes(&pkt, pk);"
        )
        sqisign_patched_text = sqisign_src.replace("    public_key_from_bytes(&pkt, pk);", guard_open, 1)
        if sqisign_patched_text == sqisign_src:
            raise RuntimeError("failed to construct repaired sqisign.c copy")
        sqisign_patched = directory / "sqisign_repaired.c"
        sqisign_patched.write_text("#include <fp2.h>\n" + sqisign_patched_text, encoding="utf-8")

        so_canon = directory / "p324_3_repaired_canon.so"
        build("p324_3", so_canon, replacements={"src/sqisign.c": sqisign_patched})
        lib_canon = load(so_canon, with_driver=False)

        def opened_with(target_lib, pk_bytes: bytes, sm_bytes: bytes) -> bool:
            out = buffer(len(sm_bytes))
            outlen = ctypes.c_uint64()
            return (
                target_lib.nist_sig_open(
                    out, ctypes.byref(outlen), buffer(sm_bytes), len(sm_bytes), buffer(pk_bytes)
                )
                == 0
            )

        # Repair B: canonical decode + reject A == 0 in ec_curve_verify_A
        ec_src = (SOURCE / "ec/ref/lvlx/ec.c").read_text(encoding="utf-8")
        ec_patched_text = ec_src.replace(
            "    fp2_t t;\n    fp2_set_one(&t);",
            "    if (fp2_is_zero(A))\n        return 0;\n    fp2_t t;\n    fp2_set_one(&t);",
            1,
        )
        if ec_patched_text == ec_src:
            raise RuntimeError("failed to construct repaired ec.c copy")
        ec_patched = directory / "ec_repaired.c"
        ec_patched.write_text(ec_patched_text, encoding="utf-8")

        so_strict = directory / "p324_3_repaired_strict.so"
        build(
            "p324_3",
            so_strict,
            replacements={"src/sqisign.c": sqisign_patched, "ec/ref/lvlx/ec.c": ec_patched},
        )
        lib_strict = load(so_strict, with_driver=False)

        canon_honest_ok = opened_with(lib_canon, public_key, signed_message)
        canon_rejects_ff = not opened_with(lib_canon, pk_oob_ff, sm_e0_00)
        canon_rejects_pp = not opened_with(lib_canon, pk_oob_pp, sm_e0_00)
        canon_rejects_oob_sig = not opened_with(lib_canon, public_key, shifted_signature)

        strict_honest_ok = opened_with(lib_strict, public_key, signed_message)
        strict_rejects_zero = not opened_with(lib_strict, bytes(pk_e0_00), sm_e0_00)
        strict_rejects_ff = not opened_with(lib_strict, pk_oob_ff, sm_e0_00)

        checks["p324_3_repaired_canonical_decode_rejects_oob_and_keeps_honest_valid"] = (
            canon_honest_ok and canon_rejects_ff and canon_rejects_pp and canon_rejects_oob_sig
        )
        checks["p324_3_repaired_reject_A_zero_also_rejects_all_zero_e0_pk"] = (
            strict_honest_ok and strict_rejects_zero and strict_rejects_ff
        )
        repaired_summary = {
            "canonical_decode_repair": {
                "honest_accepted": canon_honest_ok,
                "oob_ff_rejected": canon_rejects_ff,
                "oob_pp_rejected": canon_rejects_pp,
                "oob_sig_rejected": canon_rejects_oob_sig,
            },
            "canonical_plus_nonzero_A_repair": {
                "honest_accepted": strict_honest_ok,
                "all_zero_pk_rejected": strict_rejects_zero,
                "all_ff_pk_rejected": strict_rejects_ff,
            },
        }

    measurements = {
        "public_key_bytes": pk_len,
        "field_element_bytes": fp_len,
        "random_pk_e0_concentration_percent": e0_pct,
        "encodings_of_e0_per_hint_log2": round(2.0 * math.log2(zero_mapped_per_coord), 2),
        "e0_constructed_key_dual_encoding_by_hint": dual_results,
    }
    if repaired_summary is not None:
        measurements["repaired_controls"] = repaired_summary
    return {"checks": checks, "measurements": measurements}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    texts = {name: (SOURCE / name).read_text(encoding="utf-8") for name in PINNED}
    hashes = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in PINNED}
    result: dict = {"id": "SQIsign-16", "source_sha256": hashes}
    checks: dict[str, bool] = {"pinned_sources": hashes == PINNED}
    checks.update(source_checks(texts))
    checks["additional_implementations_share_all_pinned_files"] = all(
        (PACKAGE / "Additional_Implementations" / tree / "src" / name).read_bytes() == (SOURCE / name).read_bytes()
        for tree in ("broadwell", "arm64")
        for name in PINNED
    )
    spec_checked = bool(shutil.which("pdftotext")) and SPEC.is_file()
    if spec_checked:
        page = subprocess.run(
            ["pdftotext", "-layout", "-f", "98", "-l", "98", str(SPEC), "-"],
            capture_output=True,
            text=True,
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
                "Across p324_3, p500_27, and p664_17, out-of-range field limbs (>= p) are masked to zero and "
                "fp2_from_bytes discards the failure flag while ec_curve_verify_A rejects only A = +/- 2, mapping "
                "66.02%, 98.69%, and 87.16% of random public-key blobs (plus all-zero 0x00..00 and all-0xFF 0xFF..FF) "
                "onto E_0 (A = 0). Using only the public trivial ideal O_0 = (1, 0, 0), unmodified crypto_sign "
                "produces signatures accepted by unmodified crypto_sign_open under 0x00..00, 0xFF..FF, and "
                "simultaneously under canonical (0, 0)||hint and non-canonical 0xFF..FF||hint and (p, p)||hint across "
                "all three levels, while repaired controls reject malformed inputs and keep honest signatures valid."
            ),
            limitations=[
                "Honestly generated public keys from crypto_sign_keypair hit E_0 or a zero-component curve only with negligible probability (~O(p^(-1/2))), so EUF-CMA for honest keypairs is unaffected.",
                "Only the reference libraries are executed; broadwell and arm64 share the parser and curve files byte-for-byte and apply the same zero-masking rule in gf/sat64/lvlx/fp_generic.c.",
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
