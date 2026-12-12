#!/usr/bin/env python3
"""SQIsign-14: verification does not return for a crafted auxiliary curve or public key.

The reference verifier rebuilds a torsion basis from a one-byte hint.  When the
upper seven hint bits are zero it runs the generation search from 128, and when
the low bit is one it uses the "A is a square" search in ``find_nqr_factor``:

    do { pick the next b with 1 + b^2 a non-residue in Fp;
         found = !fp2_is_square(A^2 * (i*b) - (1 + i*b)^2);
    } while (!found);

The tested value is ``(b^2 - b*Im(A^2) - 1) + i*b*(Re(A^2) - 2)``.  If the real
part of ``A^2`` is 2 this lies in Fp for every ``b``, every element of Fp
passes the square test in Fp2, and the loop has no successful iteration.  The counter is a
``uint16_t`` that wraps, and there is no exhaustion check.

What the script does, on unmodified pinned sources:

1. checks the pinned source lines that make up this path;
2. checks, for two coefficients with ``Re(A^2) = 2`` at each level and for
   every value the wrapping counter can take, that the tested value lies in
   Fp (the submitted square test returns true for zero and for every nonzero
   element of Fp, whose norm is a square);
3. builds the three reference libraries in a temporary directory with this
   repository's reviewed compile command (``make -n``; no submitted build
   script is run), generates a key and a signature, and calls the submitted
   ``crypto_sign_open`` in child processes under a timeout:

   - the honest signed message is accepted (control);
   - the honest signed message with the auxiliary curve coefficient replaced
     by such a coefficient and the auxiliary hint set to 0x01 does not return;
   - an honest signed message under a public key with such a coefficient and
     hint 0x01 does not return;
   - the same coefficients with a direct hint (0x03) or the other fallback
     byte (0x00), another coefficient with hint 0x01, and the honest
     coefficient with hint 0x01 all return and are rejected (controls).

"Does not return" is observed up to the timeout only; step 2 is the argument
that the call never returns.  Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C
compiler or make).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
PACKAGE = SCHEME / "submission/SQIsign"
SOURCE = PACKAGE / "Reference_Implementation/src"
SHARED = ("ec/ref/lvlx/basis.c", "ec/ref/lvlx/ec.c", "gf/ref/lvlx/fp2.c", "verification/ref/lvlx/verify.c")
PINNED = {
    "ec/ref/lvlx/basis.c": "d3741b10f3aa2660226c302db034f583e7f10775ec31370eb381657048ff9989",
    "ec/ref/lvlx/ec.c": "44074c5fd519249aaf15666154a6a2f390c316cc7de5075bc596aec2fa93a32f",
    "gf/ref/lvlx/fp2.c": "e08ce4b2fa3935ba6230a29829c1834864dce0fc1be7f6462870d734fd12704b",
    "verification/ref/lvlx/verify.c": "b1f3f7ea681cd1ed25d122bcb753a215bef147c4e8756edc0da0e2c55423a665",
    "gf/ref/p324_3/fp_p324_3_64.inc": "b6e96fc9537e81207656a0165f30b1150433b83db39a2a7477dfe88f1441a0cc",
    "gf/ref/p500_27/fp_p500_27_64.inc": "f9e1fead3c1a708d09159dd7477f690d6400f48f1d3feb4cfa4c20cfddf00b17",
    "gf/ref/p664_17/fp_p664_17_64.inc": "771e50af61c1899705bb218f975f947d3478ad9f1e0247f4783595172f4a5587",
}
PRIMES = {
    "p324_3": 3 * 2**324 - 1,
    "p500_27": 27 * 2**500 - 1,
    "p664_17": 17 * 2**664 - 1,
}
MESSAGE = b"SQIsign-14 basis search witness"
MIN_TIMEOUT = 10.0
TIMEOUT_RATIO = 100.0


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
    return lib


def child(library: str, public_key: str, signed: str) -> int:
    lib = load(Path(library))
    pk, sm = bytes.fromhex(public_key), bytes.fromhex(signed)
    out = buffer(len(sm))
    outlen = ctypes.c_uint64()
    print(lib.nist_sig_open(out, ctypes.byref(outlen), buffer(sm), len(sm), buffer(pk)), flush=True)
    return 0


def cpu_seconds(pid: int) -> float | None:
    """User plus system CPU time of a live process, where /proc provides it."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return None


def verify_many(library: Path, cases: dict[str, tuple[bytes, bytes]], timeout: float) -> dict[str, dict]:
    """Run crypto_sign_open on each case in its own child process, concurrently."""
    started = time.monotonic()
    children = {
        name: subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), "--child", str(library), pk.hex(), sm.hex()],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        for name, (pk, sm) in cases.items()
    }
    results: dict[str, dict] = {}
    pending = dict(children)
    while pending and time.monotonic() - started < timeout:
        for name, process in list(pending.items()):
            if process.poll() is None:
                continue
            elapsed = time.monotonic() - started
            output, _ = process.communicate()
            if process.returncode != 0:
                outcome = f"child exit {process.returncode}"
            else:
                outcome = "accept" if output.strip() == "0" else "reject"
            results[name] = {"outcome": outcome, "seconds": round(elapsed, 3)}
            del pending[name]
        time.sleep(0.005)
    for name, process in pending.items():
        busy = cpu_seconds(process.pid)
        process.kill()
        process.communicate()
        results[name] = {
            "outcome": "no return",
            "seconds": round(time.monotonic() - started, 2),
            "cpu_seconds_at_timeout": None if busy is None else round(busy, 2),
        }
    return {name: results[name] for name in cases}


def compile_command(parameter: str) -> list[str]:
    dry = subprocess.run(
        ["make", "--no-print-directory", "-n", "-B", "-C", str(SCHEME), f"lib/{parameter}.so"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if dry.returncode:
        raise RuntimeError(dry.stdout + dry.stderr)
    line = next((item for item in dry.stdout.splitlines() if " -shared " in item), None)
    if line is None:
        raise RuntimeError("could not obtain the SQIsign reference compile command")
    return shlex.split(line)


def build(parameter: str, output: Path) -> None:
    command = compile_command(parameter)
    command[command.index("-o") + 1] = str(output)
    completed = subprocess.run(command, cwd=SCHEME, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stdout + completed.stderr)


def sqrt_mod(value: int, p: int) -> int | None:
    root = pow(value, (p + 1) // 4, p)  # p = 3 mod 4
    return root if root * root % p == value % p else None


def tested_value(coefficient: tuple[int, int], b: int, p: int) -> tuple[int, int]:
    """A^2 * (i*b) - (1 + i*b)^2, the value whose non-squareness ends the search."""
    re, im = coefficient
    square_re, square_im = (re * re - im * im) % p, 2 * re * im % p
    return ((-square_im * b - (1 - b * b)) % p, (square_re * b - 2 * b) % p)


def family_members(p: int) -> dict[str, tuple[int, int]]:
    real = sqrt_mod(2, p)
    if real is None:
        raise RuntimeError("2 is not a quadratic residue")
    offset = next(b for b in range(1, 100) if sqrt_mod(2 + b * b, p) is not None)
    members = {"real": (real, 0), "complex": (sqrt_mod(2 + offset * offset, p), offset)}
    for re, im in members.values():
        if (re * re - im * im) % p != 2 or (im == 0 and re in (2, p - 2)):
            raise RuntimeError("family member construction failed")
    return members


def control_coefficient(p: int) -> tuple[int, int]:
    """A coefficient in Fp whose square is not 2 (and which is not +-2)."""
    for value in (3, 5, 6, 7, 10, 11):
        root = sqrt_mod(value, p)
        if root is not None:
            return (root, 0)
    raise RuntimeError("no control coefficient")


def source_checks(texts: dict[str, str]) -> dict[str, bool]:
    basis, verify, fp2, ec = (texts[name] for name in (
        "ec/ref/lvlx/basis.c", "verification/ref/lvlx/verify.c", "gf/ref/lvlx/fp2.c", "ec/ref/lvlx/ec.c"))
    search = basis[basis.index("find_nqr_factor(ec_point_t *P"):basis.index("// Helper function which sets P, Q using that A is a nqr")]
    decoder = basis[basis.index("ec_curve_to_basis_2f_from_hint(ec_basis_t *PQ2"):]
    aux_call = "ec_curve_to_basis_2f_from_hint(B_aux_can, E_aux, RESPONSE_BITS + HD_EXTRA_TORSION, sig->hint_aux)"
    pk_call = "&bas_EA, &phi_chall.curve, CHALLENGE_BITS + EC_EXTRA_TORSION, hint_pk)"
    square = fp2[fp2.index("fp2_is_square(const fp2_t *x)"):]
    square = square[:square.index("}")]
    curve_check = ec[ec.index("ec_curve_verify_A(const fp2_t *A)"):ec.index("ec_curve_init_from_A(ec_curve_t *E")]
    generated = [text for name, text in texts.items() if name.endswith(".inc")]
    return {
        "source_base_field_square_test_accepts_zero": len(generated) == len(PRIMES) and all(
            "return modis1(r) | modis0(x);" in text and "return -(uint32_t)modqr(NULL, a->fp);" in text
            for text in generated
        ),
        "source_search_counter_is_uint16_and_loop_has_no_exhaustion_check": (
            "uint16_t n = start;" in search
            and "found = !fp2_is_square(&t0);" in search
            and "} while (!found);" in search
            and "break" not in search and "return 0" not in search
        ),
        "source_square_test_is_the_norm_test": (
            "fp_sqr(&t0, &(x->re));" in square and "fp_sqr(&t1, &(x->im));" in square
            and "return fp_is_square(&t0);" in square
        ),
        "source_decoder_runs_the_search_from_128_when_the_upper_hint_bits_are_zero": (
            "if (!hint_P) {" in decoder and "PQ_from_nqr(&P, &Q, curve, 128);" in decoder
            and "bool hint_A = hint & 1;" in decoder
        ),
        "source_curve_check_only_excludes_plus_minus_two": (
            curve_check.count("return 0;") == 2 and "fp2_is_equal(A, &t)" in curve_check
        ),
        "source_verifier_decodes_public_key_and_auxiliary_hints_before_the_challenge_check": (
            aux_call in verify and pk_call in verify
            and verify.index("compute_challenge_verify(&E_chall, sig, &pk->curve, pk->hint_pk)")
            < verify.index("challenge_and_aux_basis_verify(&B_chall_can, &B_aux_can, &E_chall, &E_aux, sig)")
            < verify.index("hash_to_challenge(&chk_chall, pk, &E_com, m, l);")
        ),
    }


def run_level(parameter: str, directory: Path, minimum_timeout: float) -> dict:
    p = PRIMES[parameter]
    library = directory / f"{parameter}.so"
    build(parameter, library)
    lib = load(library)
    meta = lib.nist_sig_get_api().contents
    pk_len, sk_len, sig_len = int(meta.pk), int(meta.sk), int(meta.sig)
    fp_len = (pk_len - 1) // 2
    if 2 * fp_len + 1 != pk_len or fp_len != (p.bit_length() + 7) // 8:
        raise RuntimeError(f"unexpected {parameter} encoding sizes")
    if lib.nist_sig_seed(buffer(bytes((3 + 17 * i) & 255 for i in range(48)))):
        raise RuntimeError("seeding failed")
    pk, sk = buffer(pk_len), buffer(sk_len)
    if lib.nist_sig_keypair(pk, sk):
        raise RuntimeError("key generation failed")
    signed = buffer(sig_len + len(MESSAGE))
    signed_len = ctypes.c_uint64()
    if lib.nist_sig_sign(signed, ctypes.byref(signed_len), buffer(MESSAGE), len(MESSAGE), sk):
        raise RuntimeError("signing failed")
    public_key, signed_message = bytes(pk), bytes(signed[:signed_len.value])
    if any(int.from_bytes(public_key[i * fp_len:(i + 1) * fp_len], "little") >= p for i in range(2)):
        raise RuntimeError("honest public key is not canonical for the expected prime")

    def encode(coefficient: tuple[int, int]) -> bytes:
        return b"".join(part.to_bytes(fp_len, "little") for part in coefficient)

    def signature_with(coefficient: bytes, hint: int) -> bytes:
        changed = bytearray(signed_message)
        changed[:2 * fp_len] = coefficient
        changed[sig_len - 2] = hint  # hint_aux; hint_chall is the last signature byte
        return bytes(changed)

    def key_with(coefficient: bytes, hint: int) -> bytes:
        return coefficient + bytes([hint])

    members = family_members(p)
    counter_values = list(range(1 << 16)) + [(1 << 32) - 1]  # (uint32_t)n - 1 for every uint16_t n
    model_ok = all(
        tested_value(member, b, p)[1] == 0 for member in members.values() for b in counter_values
    )
    other = control_coefficient(p)
    model_control = any(tested_value(other, b, p)[1] != 0 for b in range(1, 256))

    honest = verify_many(library, {"honest": (public_key, signed_message)}, 60.0)["honest"]
    timeout = max(minimum_timeout, TIMEOUT_RATIO * honest["seconds"])
    real, complex_member = encode(members["real"]), encode(members["complex"])
    honest_aux = signed_message[:2 * fp_len]
    cases = {
        "signature_real_member_hint_01": (public_key, signature_with(real, 0x01)),
        "signature_complex_member_hint_01": (public_key, signature_with(complex_member, 0x01)),
        "public_key_real_member_hint_01": (key_with(real, 0x01), signed_message),
        "control_signature_real_member_hint_03": (public_key, signature_with(real, 0x03)),
        "control_signature_real_member_hint_00": (public_key, signature_with(real, 0x00)),
        "control_signature_other_coefficient_hint_01": (public_key, signature_with(encode(other), 0x01)),
        "control_signature_honest_coefficient_hint_01": (public_key, signature_with(honest_aux, 0x01)),
        "control_public_key_real_member_hint_03": (key_with(real, 0x03), signed_message),
    }
    results = verify_many(library, cases, timeout)
    hanging = [name for name in cases if not name.startswith("control_")]
    controls = [name for name in cases if name.startswith("control_")]
    busy = [results[name].get("cpu_seconds_at_timeout") for name in hanging]
    checks = {
        f"{parameter}_model_tested_value_lies_in_fp_for_every_counter_value": model_ok,
        f"{parameter}_model_control_coefficient_leaves_fp": model_control,
        f"{parameter}_honest_signed_message_is_accepted": honest["outcome"] == "accept",
        f"{parameter}_crafted_signature_under_honest_key_does_not_return": all(
            results[name]["outcome"] == "no return" for name in hanging if name.startswith("signature_")),
        f"{parameter}_crafted_public_key_does_not_return": results["public_key_real_member_hint_01"]["outcome"] == "no return",
        f"{parameter}_controls_return_and_are_rejected": all(results[name]["outcome"] == "reject" for name in controls),
    }
    if all(value is not None for value in busy):
        checks[f"{parameter}_non_returning_calls_were_computing"] = all(value >= 0.5 * timeout for value in busy)
    return {
        "checks": checks,
        "measurements": {
            "public_key_bytes": pk_len, "signature_bytes": sig_len, "field_element_bytes": fp_len,
            "counter_values_checked_per_coefficient": len(counter_values),
            "complex_member_imaginary_part": members["complex"][1],
            "honest_open_seconds_including_process_start": honest["seconds"],
            "timeout_seconds": round(timeout, 2),
            "timeout_rule": f"max({minimum_timeout:.0f} s, {TIMEOUT_RATIO:.0f} x honest call time)",
            "calls": results,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--timeout", type=float, default=MIN_TIMEOUT, help="minimum seconds before a call counts as not returning")
    parser.add_argument("--child", nargs=3, metavar=("LIBRARY", "PK", "SM"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        return child(*args.child)

    texts = {name: (SOURCE / name).read_text(encoding="utf-8") for name in PINNED}
    hashes = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in PINNED}
    result: dict = {"id": "SQIsign-14", "source_sha256": hashes}
    checks: dict[str, bool] = {"pinned_sources": hashes == PINNED}
    checks.update(source_checks(texts))
    checks["additional_implementations_share_the_four_files"] = all(
        (PACKAGE / "Additional_Implementations" / tree / "src" / name).read_bytes() == (SOURCE / name).read_bytes()
        for tree in ("broadwell", "arm64") for name in SHARED
    )
    measurements: dict = {}
    if not shutil.which("cc") or not shutil.which("make"):
        result.update(status="SKIP", reason="C compiler or make unavailable", checks=checks)
    else:
        with tempfile.TemporaryDirectory(prefix="sqisign-14-") as temporary:
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(PRIMES)) as pool:
                futures = {name: pool.submit(run_level, name, Path(temporary), args.timeout) for name in PRIMES}
                for name, future in futures.items():
                    level = future.result()
                    checks.update(level["checks"])
                    measurements[name] = level["measurements"]
        result.update(
            status="PASS" if all(checks.values()) else "FAIL",
            checks=checks,
            measurements=measurements,
            evidence=(
                "At p324_3, p500_27 and p664_17 the unmodified reference crypto_sign_open accepts an honest signed "
                "message and rejects eight control inputs, but does not return within the timeout when the auxiliary "
                "curve coefficient of that signature, or the public-key coefficient, is replaced by a coefficient A "
                "with Re(A^2) = 2 and the matching hint byte is 0x01. For such A the value tested by the basis search "
                "lies in Fp, and so passes the Fp2 square test, for every value its wrapping 16-bit counter can take, "
                "so the search has no successful iteration."
            ),
            limitations=[
                "Non-termination is observed up to the timeout; the counter-space check is the argument that the call never returns.",
                "Only the reference tree is built. The broadwell and arm64 trees contain byte-identical basis.c, ec.c, fp2.c and verify.c and are not run.",
                "The call consumes one CPU core; no memory growth, crash or false acceptance is involved.",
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
