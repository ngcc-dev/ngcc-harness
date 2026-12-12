#!/usr/bin/env python3
"""SQIsign-9: two's-complement wire integer specification rejects most honest NIST-III signatures.

Section 3.1.1 and Chapter 6 of the specification state that all integers (and
2x2 integer matrices) converted to or from byte arrays use little-endian two's-
complement representation, while Algorithm 3.24 Step 3 requires every entry of
M_chl to lie in [0 .. 2^(e_rsp + 2)[.  The reference C code instead encodes and
decodes M_chl, M_sk, I_sk = (N, x, y), and chl as unsigned little-endian
integers.  At NIST-III (p500_27), e_rsp + 2 = 304 = 8 * RESPONSE_BYTES (38
bytes, zero spare sign bit), so ~7/8 of honest signatures have at least one
M_chl entry >= 2^303, which decodes as negative in two's complement and is
rejected by Algorithm 3.24 Step 3.  Similarly, 8 * CHALLENGE_BYTES = lambda at
all three levels, so ~7/8 of honest secret keys overflow two's complement in
M_sk.

What the script does, on unmodified pinned sources:

1. checks the quoted lines on physical pages 16, 24, 98, and 99 of the pinned
   specification when pdftotext is available, and checks the pinned C encoders;
2. builds the three unmodified reference libraries and generates 16
   deterministic keypairs and signatures at each level:

   - at p500_27, verifies that most honest signatures have an M_chl entry >=
     2^303 and fail Algorithm 3.24 Step 3 under 38-byte two's-complement
     decoding, while 16/16 pass crypto_sign_open and unsigned decoding
     (control);
   - at p324_3 and p664_17 (where 8 * RESPONSE_BYTES exceeds e_rsp + 2 by 2 and
     6 bits), verifies that 0/16 honest signatures overflow two's complement
     (control);
   - at all three levels, verifies that most honest secret keys have an M_sk
     entry >= 2^(lambda - 1) that decodes as negative in CHALLENGE_BYTES-byte
     two's complement.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler or make).
"""

from __future__ import annotations

import argparse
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
SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"

PINNED = {
    "verification/ref/lvlx/encode_public.c": "2065548280633e7205af563094790d8a8e7c5a75cfe2417e5f81d24fd6c1f1cf",
    "verification/ref/lvlx/verify.c": "b1f3f7ea681cd1ed25d122bcb753a215bef147c4e8756edc0da0e2c55423a665",
    "signature/ref/lvlx/encode_secret.c": "2e47ab585a63451aa6d3bf162329a4c502d04c44edbc9ab7055a7cd2cd150c16",
    "precomp/ref/p324_3/include/encoded_sizes.h": "caeb092b3ee1158f36b7fe6acbbede91bd3ac79f531d272349c0b36550750b6b",
    "precomp/ref/p500_27/include/encoded_sizes.h": "5e6b6527a6f6a9a46001593e851f34e5c16963cf534d1a373ad9a6a0d21722f3",
    "precomp/ref/p664_17/include/encoded_sizes.h": "37f1242729df34d395d7ac0f4dd1273300111b0d9b8386ae05075c389f64855d",
}

PARAMS = {
    "p324_3": {"fp2_bytes": 82, "pk_bytes": 83, "fp_bytes": 41, "chall_bits": 128, "chall_bytes": 16, "ersp": 196, "rsp_bytes": 25},
    "p500_27": {"fp2_bytes": 128, "pk_bytes": 129, "fp_bytes": 64, "chall_bits": 192, "chall_bytes": 24, "ersp": 302, "rsp_bytes": 38},
    "p664_17": {"fp2_bytes": 168, "pk_bytes": 169, "fp_bytes": 84, "chall_bits": 256, "chall_bytes": 32, "ersp": 400, "rsp_bytes": 51},
}
TRIALS = 16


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


def build(parameter: str, output: Path) -> None:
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
    completed = subprocess.run(cmd, cwd=SCHEME, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stdout + completed.stderr)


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
    return lib


def run_level(parameter: str, tmpdir: Path) -> dict:
    cfg = PARAMS[parameter]
    so = tmpdir / f"{parameter}.so"
    build(parameter, so)
    lib = load(so)
    meta = lib.nist_sig_get_api().contents
    pk_len, sk_len, sig_len = int(meta.pk), int(meta.sk), int(meta.sig)

    seed = bytes((13 + 29 * i) & 255 for i in range(48))
    if lib.nist_sig_seed(buffer(seed)) != 0:
        raise RuntimeError("seeding failed")

    bound_rsp = 1 << (cfg["ersp"] + 2)
    bound_chl = 1 << cfg["chall_bits"]
    twos_rejected_sigs = 0
    unsigned_accepted_sigs = 0
    api_accepted_sigs = 0
    twos_negative_sks = 0
    unsigned_valid_sks = 0

    for t in range(TRIALS):
        pk, sk = buffer(pk_len), buffer(sk_len)
        if lib.nist_sig_keypair(pk, sk) != 0:
            raise RuntimeError("keypair failed")
        sk_bytes = bytes(sk)
        msk_off = cfg["pk_bytes"] + 3 * cfg["fp_bytes"]
        cb = cfg["chall_bytes"]
        msk_unsigned = [int.from_bytes(sk_bytes[msk_off + k * cb:msk_off + (k + 1) * cb], "little", signed=False) for k in range(4)]
        msk_signed = [int.from_bytes(sk_bytes[msk_off + k * cb:msk_off + (k + 1) * cb], "little", signed=True) for k in range(4)]
        if all(0 <= v < bound_chl for v in msk_unsigned):
            unsigned_valid_sks += 1
        if any(v < 0 for v in msk_signed):
            twos_negative_sks += 1

        msg = f"SQIsign-9 trial {t}".encode("ascii")
        sm = buffer(sig_len + len(msg))
        smlen = ctypes.c_uint64()
        if lib.nist_sig_sign(sm, ctypes.byref(smlen), buffer(msg), len(msg), sk) != 0:
            raise RuntimeError("sign failed")
        sm_bytes = bytes(sm[:smlen.value])
        opened = buffer(smlen.value)
        opened_len = ctypes.c_uint64()
        if lib.nist_sig_open(opened, ctypes.byref(opened_len), buffer(sm_bytes), len(sm_bytes), pk) == 0:
            api_accepted_sigs += 1

        rb = cfg["rsp_bytes"]
        mchl_off = cfg["fp2_bytes"]
        mchl_unsigned = [int.from_bytes(sm_bytes[mchl_off + k * rb:mchl_off + (k + 1) * rb], "little", signed=False) for k in range(4)]
        mchl_signed = [int.from_bytes(sm_bytes[mchl_off + k * rb:mchl_off + (k + 1) * rb], "little", signed=True) for k in range(4)]
        if all(0 <= v < bound_rsp for v in mchl_unsigned):
            unsigned_accepted_sigs += 1
        if not all(0 <= v < bound_rsp for v in mchl_signed):
            twos_rejected_sigs += 1

    checks = {
        f"{parameter}_control_all_honest_signatures_pass_api_and_unsigned_range": (
            api_accepted_sigs == TRIALS and unsigned_accepted_sigs == TRIALS and unsigned_valid_sks == TRIALS
        ),
        f"{parameter}_most_honest_secret_keys_overflow_twos_complement_M_sk": twos_negative_sks >= TRIALS // 2,
    }
    if parameter == "p500_27":
        checks["p500_27_most_honest_signatures_fail_alg_3_24_step_3_under_twos_complement"] = twos_rejected_sigs >= TRIALS // 2
    else:
        checks[f"{parameter}_control_spare_bits_prevent_twos_complement_M_chl_overflow"] = twos_rejected_sigs == 0

    return {
        "checks": checks,
        "measurements": {
            "trials": TRIALS,
            "ersp_plus_2_bits": cfg["ersp"] + 2,
            "response_wire_bits": 8 * cfg["rsp_bytes"],
            "challenge_bits": cfg["chall_bits"],
            "challenge_wire_bits": 8 * cfg["chall_bytes"],
            "twos_complement_rejected_signatures": twos_rejected_sigs,
            "unsigned_accepted_signatures": unsigned_accepted_sigs,
            "twos_complement_overflowed_secret_keys": twos_negative_sks,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in PINNED}
    texts = {name: (SOURCE / name).read_text(encoding="utf-8") for name in PINNED}

    checks: dict[str, bool] = {
        "pinned_sources": hashes == PINNED,
        "c_encoders_use_unsigned_nonnegative_digit_packing": (
            "// ibz_t: only works for positive inputs" in texts["signature/ref/lvlx/encode_secret.c"]
            and "// non-negative\n    ibz_copy_digits(x, d, ndigits);" in texts["signature/ref/lvlx/encode_secret.c"]
            and "decode_digits(sig->mat_Bchall_can_to_B_chall[0][0], enc, RESPONSE_BYTES, NWORDS_ORDER);"
            in texts["verification/ref/lvlx/encode_public.c"]
        ),
        "p500_27_has_zero_spare_bits_in_response_bytes": (
            "#define RESPONSE_BITS 302" in texts["precomp/ref/p500_27/include/encoded_sizes.h"]
            and "#define RESPONSE_BYTES 38" in texts["precomp/ref/p500_27/include/encoded_sizes.h"]
            and 302 + 2 == 8 * 38
        ),
    }

    spec_checked = bool(shutil.which("pdftotext")) and SPEC.is_file()
    if spec_checked:
        def norm_page(p: int) -> str:
            out = subprocess.run(["pdftotext", "-layout", "-f", str(p), "-l", str(p), str(SPEC), "-"], capture_output=True, text=True).stdout
            return re.sub(r"\s+", "", out).replace("’", "'")

        p16, p24, p98, p99 = norm_page(16), norm_page(24), norm_page(98), norm_page(99)
        checks["spec_pages_16_24_98_99_specify_twos_complement_and_nonnegative_M_chl_check"] = (
            hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256
            and "wealwaysusetwo'scomplementlittle-endianencoding" in p16
            and "CheckthatalltheentriesofMchlarein[0..2ersp+2[,otherwisereturnfalse" in p24
            and "IntegersinZareencodedinlittle-endiantwo'scomplementrepresentation" in p98
            and "eachentryofthematrixisrepresentedbyanintegerofRESPONSE_BYTESbytes" in p99
        )

    result: dict = {"id": "SQIsign-9", "source_sha256": hashes}
    if not shutil.which("cc") or not shutil.which("make"):
        result.update(status="SKIP", reason="C compiler or make unavailable", checks=checks)
    else:
        measurements: dict = {"specification_text_checked": spec_checked}
        with tempfile.TemporaryDirectory(prefix="sqisign-9-") as tmp:
            tmpdir = Path(tmp)
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(PARAMS)) as pool:
                futs = {lvl: pool.submit(run_level, lvl, tmpdir) for lvl in PARAMS}
                for lvl, fut in futs.items():
                    out = fut.result()
                    checks.update(out["checks"])
                    measurements[lvl] = out["measurements"]
        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements=measurements,
            evidence=(
                f"At p500_27 (e_rsp + 2 = 304 = 8 * 38), {measurements['p500_27']['twos_complement_rejected_signatures']}/{TRIALS} "
                "honest reference signatures have an M_chl entry >= 2^303 and fail Algorithm 3.24 Step 3 when decoded in "
                "Chapter 6's 38-byte two's complement, while 16/16 pass unsigned decoding. Across p324_3, p500_27, and "
                f"p664_17, {measurements['p324_3']['twos_complement_overflowed_secret_keys']}/{TRIALS}, "
                f"{measurements['p500_27']['twos_complement_overflowed_secret_keys']}/{TRIALS}, and "
                f"{measurements['p664_17']['twos_complement_overflowed_secret_keys']}/{TRIALS} honest secret keys overflow "
                "CHALLENGE_BYTES-byte two's complement in M_sk."
            ),
            limitations=[
                "The submitted C code and KATs consistently use unsigned little-endian encoding, so no failure occurs between two copies of the reference implementation.",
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
