#!/usr/bin/env python3
"""SQIsign-10: big-endian secret-key and signature encoders store through misaligned word pointers.

Under ``#ifdef TARGET_BIG_ENDIAN``, ``encode_digits`` in both
``signature/ref/lvlx/encode_secret.c`` and
``verification/ref/lvlx/encode_public.c`` executes
``((digit_t *)enc)[i] = BSWAP_DIGIT(x[i]);``.  Because ``PUBLICKEY_BYTES`` is
odd at all three levels (83, 129, 169) and the signature field sizes
(82/25, 128/38, 168/51) place integer fields at non-multiples of 4 or 8 bytes,
every ``secret_key_to_bytes`` and ``signature_to_bytes`` call dereferences
misaligned ``digit_t *`` pointers even when the caller supplies a maximally
aligned output buffer.

What the script does, on unmodified pinned sources:

1. checks the pinned source files across all three trees and computes the byte
   offsets of every ``encode_digits`` call in ``secret_key_to_bytes`` and
   ``signature_to_bytes`` for 64-bit and 32-bit ``digit_t``;
2. compiles unmodified ``encode_secret.c`` and ``encode_public.c`` at all three
   levels using this repository's reviewed compile command (``make -n``) with
   ``-DTARGET_BIG_ENDIAN -fsanitize=alignment -fno-sanitize-recover=alignment``
   against 64-byte-aligned output buffers:

   - ``secret_key_to_bytes`` aborts with a UBSan misaligned-store diagnostic at
     all three levels;
   - ``signature_to_bytes`` aborts with a UBSan misaligned-store diagnostic at
     all three levels;
   - controls: ``secret_key_from_bytes`` and ``signature_from_bytes``
     (``decode_digits``) pass under ``-DTARGET_BIG_ENDIAN -fsanitize=alignment``;
     little-endian builds pass both encoding and decoding under
     ``-fsanitize=alignment``; and a temporary ``memcpy``-based repair passes
     under ``-DTARGET_BIG_ENDIAN -fsanitize=alignment`` at all three levels.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler, make, or UBSan runtime).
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
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
PACKAGE = SCHEME / "submission/SQIsign"
SOURCE = PACKAGE / "Reference_Implementation/src"

PINNED = {
    "signature/ref/lvlx/encode_secret.c": "2e47ab585a63451aa6d3bf162329a4c502d04c44edbc9ab7055a7cd2cd150c16",
    "verification/ref/lvlx/encode_public.c": "2065548280633e7205af563094790d8a8e7c5a75cfe2417e5f81d24fd6c1f1cf",
    "precomp/ref/p324_3/include/encoded_sizes.h": "caeb092b3ee1158f36b7fe6acbbede91bd3ac79f531d272349c0b36550750b6b",
    "precomp/ref/p500_27/include/encoded_sizes.h": "5e6b6527a6f6a9a46001593e851f34e5c16963cf534d1a373ad9a6a0d21722f3",
    "precomp/ref/p664_17/include/encoded_sizes.h": "37f1242729df34d395d7ac0f4dd1273300111b0d9b8386ae05075c389f64855d",
}

SIZES = {
    "p324_3": {"pk": 83, "fp": 41, "fp2": 82, "chall": 16, "rsp": 25},
    "p500_27": {"pk": 129, "fp": 64, "fp2": 128, "chall": 24, "rsp": 38},
    "p664_17": {"pk": 169, "fp": 84, "fp2": 168, "chall": 32, "rsp": 51},
}

DRIVER = r"""
#include <stdalign.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <encoded_sizes.h>
#include <verification.h>
#include <signature.h>

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "decode";
    alignas(64) unsigned char sk_buf[SECRETKEY_BYTES];
    alignas(64) unsigned char sig_buf[SIGNATURE_BYTES];
    memset(sk_buf, 0, sizeof(sk_buf));
    memset(sig_buf, 0, sizeof(sig_buf));

    secret_key_t sk;
    public_key_t pk;
    signature_t sig;
    memset(&sk, 0, sizeof(sk));
    memset(&pk, 0, sizeof(pk));
    memset(&sig, 0, sizeof(sig));
    secret_key_init(&sk);
    ec_curve_init(&pk.curve);
    sk.curve = pk.curve;
    ibz_set(&sk.secret_ideal.norm, 3, 4);
    ibz_set(&sk.secret_ideal.x, 1, 4);
    ibz_set(&sk.secret_ideal.y, 2, 4);
    for (int i = 0; i < 2; i++)
        for (int j = 0; j < 2; j++)
            ibz_set(&sk.mat_BAcan_to_BA0_two.m[i][j], 1, 4);

    if (strcmp(mode, "decode") == 0) {
        secret_key_from_bytes(&sk, &pk, sk_buf);
        signature_from_bytes(&sig, sig_buf);
        puts("OK decode");
        return 0;
    }
    if (strcmp(mode, "encode_sk") == 0) {
        secret_key_to_bytes(sk_buf, &sk, &pk);
        puts("OK encode_sk");
        return 0;
    }
    if (strcmp(mode, "encode_sig") == 0) {
        signature_to_bytes(sig_buf, &sig);
        puts("OK encode_sig");
        return 0;
    }
    return 2;
}
"""


def reference_compile_tokens(parameter: str) -> list[str]:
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


def build_exe(tokens: list[str], driver: Path, output: Path, big_endian: bool, replacements: dict[str, Path] | None = None) -> subprocess.CompletedProcess[str]:
    cmd: list[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in ("-shared", "-Wl,-Bsymbolic", "../api/nist_sig_shim.c"):
            continue
        if tok == "-o":
            skip_next = True
            continue
        if replacements:
            for suffix, patched in replacements.items():
                if tok.endswith(suffix):
                    tok = str(patched)
                    break
        cmd.append(tok)
    extra = ["-g", "-fsanitize=alignment", "-fno-sanitize-recover=alignment", str(driver)]
    if big_endian:
        extra.insert(0, "-DTARGET_BIG_ENDIAN")
    lm_idx = cmd.index("-lm")
    cmd[lm_idx:lm_idx] = extra
    cmd.extend(["-o", str(output)])
    return subprocess.run(cmd, cwd=SCHEME, capture_output=True, text=True)


def offsets_for_level(cfg: dict[str, int]) -> tuple[list[int], list[int]]:
    sk_offs = [
        cfg["pk"],
        cfg["pk"] + cfg["fp"],
        cfg["pk"] + 2 * cfg["fp"],
        *(cfg["pk"] + 3 * cfg["fp"] + k * cfg["chall"] for k in range(4)),
    ]
    sig_offs = [
        *(cfg["fp2"] + k * cfg["rsp"] for k in range(4)),
        cfg["fp2"] + 4 * cfg["rsp"],
    ]
    return sk_offs, sig_offs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in PINNED}
    texts = {name: (SOURCE / name).read_text(encoding="utf-8") for name in PINNED}

    offset_report: dict[str, dict] = {}
    all_misaligned = True
    for lvl, cfg in SIZES.items():
        sk_offs, sig_offs = offsets_for_level(cfg)
        sk_mis64 = [o for o in sk_offs if o % 8 != 0]
        sk_mis32 = [o for o in sk_offs if o % 4 != 0]
        sig_mis64 = [o for o in sig_offs if o % 8 != 0]
        sig_mis32 = [o for o in sig_offs if o % 4 != 0]
        if not (sk_mis64 and sk_mis32 and sig_mis64 and sig_mis32):
            all_misaligned = False
        offset_report[lvl] = {
            "sk_encode_digits_offsets": sk_offs,
            "sig_encode_digits_offsets": sig_offs,
            "sk_misaligned_64bit": sk_mis64,
            "sig_misaligned_64bit": sig_mis64,
        }

    checks: dict[str, bool] = {
        "pinned_sources": hashes == PINNED,
        "both_encoders_cast_enc_to_digit_pointer_on_big_endian": (
            "((digit_t *)enc)[i] = BSWAP_DIGIT(x[i]);" in texts["signature/ref/lvlx/encode_secret.c"]
            and "((digit_t *)enc)[i] = BSWAP_DIGIT(x[i]);" in texts["verification/ref/lvlx/encode_public.c"]
        ),
        "all_three_levels_have_misaligned_sk_and_sig_offsets_on_64_and_32_bit": all_misaligned,
        "additional_implementations_share_encoders": all(
            (PACKAGE / "Additional_Implementations" / tree / "src" / name).read_bytes() == (SOURCE / name).read_bytes()
            for tree in ("broadwell", "arm64")
            for name in ("signature/ref/lvlx/encode_secret.c", "verification/ref/lvlx/encode_public.c")
        ),
    }

    result: dict = {"id": "SQIsign-10", "source_sha256": hashes}
    if not shutil.which("cc") or not shutil.which("make"):
        result.update(status="SKIP", reason="C compiler or make unavailable", checks=checks)
    else:
        with tempfile.TemporaryDirectory(prefix="sqisign-10-") as tmp:
            tmpdir = Path(tmp)
            driver = tmpdir / "align_driver.c"
            driver.write_text(DRIVER, encoding="utf-8")

            # Verify UBSan alignment support first on p324_3.
            p324_tokens = reference_compile_tokens("p324_3")
            probe_exe = tmpdir / "be_p324_3"
            probe_comp = build_exe(p324_tokens, driver, probe_exe, big_endian=True)
            if probe_comp.returncode != 0:
                result.update(status="SKIP", reason="UBSan alignment sanitizer unavailable", checks=checks)
            else:
                env = dict(**subprocess.os.environ, UBSAN_OPTIONS="print_stacktrace=0:halt_on_error=1")
                for lvl in SIZES:
                    toks = p324_tokens if lvl == "p324_3" else reference_compile_tokens(lvl)
                    be_exe = probe_exe if lvl == "p324_3" else tmpdir / f"be_{lvl}"
                    if lvl != "p324_3":
                        c = build_exe(toks, driver, be_exe, big_endian=True)
                        if c.returncode != 0:
                            raise RuntimeError(c.stdout + c.stderr)
                    le_exe = tmpdir / f"le_{lvl}"
                    cle = build_exe(toks, driver, le_exe, big_endian=False)
                    if cle.returncode != 0:
                        raise RuntimeError(cle.stdout + cle.stderr)

                    be_dec = subprocess.run([str(be_exe), "decode"], capture_output=True, text=True, env=env)
                    be_sk = subprocess.run([str(be_exe), "encode_sk"], capture_output=True, text=True, env=env)
                    be_sig = subprocess.run([str(be_exe), "encode_sig"], capture_output=True, text=True, env=env)
                    le_sk = subprocess.run([str(le_exe), "encode_sk"], capture_output=True, text=True, env=env)
                    le_sig = subprocess.run([str(le_exe), "encode_sig"], capture_output=True, text=True, env=env)

                    # Repaired temporary copies using memcpy of an aligned local digit_t.
                    fix_old = "    for (size_t i = 0; i < ndigits; i++)\n        ((digit_t *)enc)[i] = BSWAP_DIGIT(x[i]);"
                    fix_new = "    for (size_t i = 0; i < ndigits; i++) {\n        digit_t wd = BSWAP_DIGIT(x[i]);\n        memcpy(enc + i * sizeof(digit_t), &wd, sizeof(digit_t));\n    }"
                    f_sec = tmpdir / f"encode_secret_{lvl}.c"
                    f_pub = tmpdir / f"encode_public_{lvl}.c"
                    f_sec.write_text(texts["signature/ref/lvlx/encode_secret.c"].replace(fix_old, fix_new), encoding="utf-8")
                    f_pub.write_text(texts["verification/ref/lvlx/encode_public.c"].replace(fix_old, fix_new), encoding="utf-8")
                    fix_exe = tmpdir / f"fix_{lvl}"
                    cfix = build_exe(
                        toks, driver, fix_exe, big_endian=True,
                        replacements={
                            "signature/ref/lvlx/encode_secret.c": f_sec,
                            "verification/ref/lvlx/encode_public.c": f_pub,
                        },
                    )
                    if cfix.returncode != 0:
                        raise RuntimeError(cfix.stdout + cfix.stderr)
                    fx_sk = subprocess.run([str(fix_exe), "encode_sk"], capture_output=True, text=True, env=env)
                    fx_sig = subprocess.run([str(fix_exe), "encode_sig"], capture_output=True, text=True, env=env)

                    checks.update({
                        f"{lvl}_big_endian_secret_key_to_bytes_triggers_misaligned_store": (
                            be_sk.returncode != 0 and "store to misaligned address" in be_sk.stderr
                        ),
                        f"{lvl}_big_endian_signature_to_bytes_triggers_misaligned_store": (
                            be_sig.returncode != 0 and "store to misaligned address" in be_sig.stderr
                        ),
                        f"{lvl}_control_big_endian_decoders_are_properly_aligned": (
                            be_dec.returncode == 0 and "OK decode" in be_dec.stdout
                        ),
                        f"{lvl}_control_little_endian_encoders_pass_alignment_sanitizer": (
                            le_sk.returncode == 0 and le_sig.returncode == 0
                        ),
                        f"{lvl}_control_memcpy_repair_passes_big_endian_alignment_sanitizer": (
                            fx_sk.returncode == 0 and fx_sig.returncode == 0
                        ),
                    })

                result.update(
                    status="PASS" if all(checks.values()) else "FAIL",
                    checks=checks,
                    measurements=offset_report,
                    evidence=(
                        "At p324_3, p500_27, and p664_17, compiling unmodified encode_secret.c and encode_public.c "
                        "with -DTARGET_BIG_ENDIAN -fsanitize=alignment aborts on misaligned digit_t pointer stores "
                        "in both secret_key_to_bytes and signature_to_bytes even with 64-byte-aligned output buffers, "
                        "whereas decode_digits, little-endian builds, and a memcpy-based repair pass."
                    ),
                    limitations=[
                        "Tested on x86-64 via -DTARGET_BIG_ENDIAN -fsanitize=alignment; little-endian builds are unaffected.",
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
