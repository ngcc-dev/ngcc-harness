#!/usr/bin/env python3
"""SQIsign-11: key generation ignores a randomness failure when serializing outputs.

In ``sqisign_keypair`` (``src/sqisign.c``), ``public_key_t pkt = { 0 };`` leaves
``pkt.curve.C = 0``.  When ``protocols_keygen`` fails (for example when OS
randomness returns an error in ``prng_seed``), ``sqisign_keypair`` still calls
``secret_key_to_bytes(sk, &skt, &pkt)`` and ``public_key_to_bytes(pk, &pkt)``
before returning ``-1``.  In assertion-enabled builds (such as default CMake
builds without ``-DNDEBUG``), ``proj_to_bytes`` aborts the process on
``assert(!fp2_is_zero(z))``; in ``-DNDEBUG`` builds, ``sqisign_keypair``
overwrites the caller's ``pk`` and ``sk`` buffers with zeroed/uncomputed key
bytes before returning ``-1``.

What the script does, on unmodified pinned sources:

1. checks the pinned source files across all three trees;
2. compiles unmodified ``p324_3``, ``p500_27``, and ``p664_17`` reference
   sources with ``randombytes_system.c`` (the production OS-entropy backend) in
   both assertion-enabled and ``-DNDEBUG`` modes, plus a tiny ``LD_PRELOAD``
   ``getrandom`` interposer that fails with ``EAGAIN`` when enabled via an
   environment variable:

   - without the fault, both builds return ``0`` and generate valid verifying
     keypairs (control);
   - under the ``getrandom`` fault, ``crypto_sign_keypair`` in the assertion-
     enabled build aborts with ``SIGABRT`` on ``assert(!fp2_is_zero(z))`` at
     all three levels;
   - under the ``getrandom`` fault, ``crypto_sign_keypair`` in the ``-DNDEBUG``
     build overwrites non-zero prefilled ``pk`` and ``sk`` buffers with all-zero
     bytes before returning ``-1``;
   - under the same ``getrandom`` fault, ``crypto_sign`` returns ``-1`` cleanly
     without aborting or writing the ``CRYPTO_BYTES`` signature prefix (control).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler, make, or non-Linux getrandom platform).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "SQIsign"
PACKAGE = SCHEME / "submission/SQIsign"
SOURCE = PACKAGE / "Reference_Implementation/src"

PINNED = {
    "sqisign.c": "05181678099047318c2e52c57c8f655b85314dc745c0752b2fd55352e38ca95e",
    "common/generic/prng.c": "e0bb0b523539d313666cf6fdd403e1c00d49801b39fdd810e716ad4673ce6c96",
    "common/generic/randombytes_system.c": "fc72b730e5a3c0c9f574672fff0c320e61d45c4fc34b098303cfdd4d2cd11d6b",
    "signature/ref/lvlx/keygen.c": "79641c9808023a241303478f04cf91d581b07c5d187b4633c2f4b0ca7606b77c",
    "verification/ref/lvlx/encode_public.c": "2065548280633e7205af563094790d8a8e7c5a75cfe2417e5f81d24fd6c1f1cf",
}
LEVELS = ("p324_3", "p500_27", "p664_17")

PRELOAD_C = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/types.h>

ssize_t getrandom(void *buf, size_t buflen, unsigned int flags)
{
    if (getenv("SQISIGN_FAIL_GETRANDOM")) {
        errno = EAGAIN;
        return -1;
    }
    ssize_t (*real_getrandom)(void *, size_t, unsigned int) =
        (ssize_t (*)(void *, size_t, unsigned int))dlsym(RTLD_NEXT, "getrandom");
    if (!real_getrandom) {
        errno = ENOSYS;
        return -1;
    }
    return real_getrandom(buf, buflen, flags);
}
"""

DRIVER_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <api.h>

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "keypair";
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    unsigned char msg[12] = "SQIsign-11";
    unsigned char sm[CRYPTO_BYTES + sizeof(msg)];
    unsigned char opened[CRYPTO_BYTES + sizeof(msg)];
    unsigned long long smlen = 0, mlen = 0;

    memset(pk, 0xCC, sizeof(pk));
    memset(sk, 0xDD, sizeof(sk));
    memset(sm, 0xEE, sizeof(sm));

    if (strcmp(mode, "healthy") == 0) {
        if (crypto_sign_keypair(pk, sk) != 0) return 2;
        if (crypto_sign(sm, &smlen, msg, sizeof(msg), sk) != 0) return 3;
        if (crypto_sign_open(opened, &mlen, sm, smlen, pk) != 0) return 4;
        puts("OK healthy");
        return 0;
    }

    if (strcmp(mode, "sign_fault") == 0) {
        if (crypto_sign_keypair(pk, sk) != 0) return 2;
        setenv("SQISIGN_FAIL_GETRANDOM", "1", 1);
        int rc = crypto_sign(sm, &smlen, msg, sizeof(msg), sk);
        int untouched = 1;
        for (size_t i = 0; i < CRYPTO_BYTES; i++) {
            if (sm[i] != 0xEE) untouched = 0;
        }
        printf("sign_fault rc=%d untouched=%d\n", rc, untouched);
        return (rc == -1 && untouched) ? 0 : 5;
    }

    if (strcmp(mode, "keypair_fault") == 0) {
        setenv("SQISIGN_FAIL_GETRANDOM", "1", 1);
        int rc = crypto_sign_keypair(pk, sk);
        int pk_zero = 1, sk_zero = 1;
        for (size_t i = 0; i < sizeof(pk); i++) if (pk[i] != 0) pk_zero = 0;
        for (size_t i = 0; i < sizeof(sk); i++) if (sk[i] != 0) sk_zero = 0;
        printf("keypair_fault rc=%d pk_zero=%d sk_zero=%d\n", rc, pk_zero, sk_zero);
        return 0;
    }
    return 6;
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


def build_variant_exe(parameter: str, driver: Path, output: Path, ndebug: bool) -> None:
    tokens = reference_compile_tokens(parameter)
    cmd: list[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in ("-shared", "-Wl,-Bsymbolic", "../api/nist_sig_shim.c", "-DRANDOMBYTES_C"):
            continue
        if tok == "-DNDEBUG" and not ndebug:
            continue
        if tok.endswith("randombytes_ctrdrbg.c") or tok.endswith("aes_c.c"):
            continue
        if tok == "-o":
            skip_next = True
            continue
        cmd.append(tok)
    lm_idx = cmd.index("-lm")
    cmd[lm_idx:lm_idx] = ["-D_POSIX_C_SOURCE=200809L", "-DRANDOMBYTES_SYSTEM", str(driver)]
    cmd.extend(["-o", str(output)])
    completed = subprocess.run(cmd, cwd=SCHEME, capture_output=True, text=True)
    if completed.returncode:
        raise RuntimeError(completed.stdout + completed.stderr)


def run_level(parameter: str, tmpdir: Path, driver: Path, preload_so: Path) -> dict:
    dbg_exe = tmpdir / f"{parameter}_assert"
    rel_exe = tmpdir / f"{parameter}_ndebug"
    build_variant_exe(parameter, driver, dbg_exe, ndebug=False)
    build_variant_exe(parameter, driver, rel_exe, ndebug=True)

    healthy_dbg = subprocess.run([str(dbg_exe), "healthy"], capture_output=True, text=True, timeout=60)
    healthy_rel = subprocess.run([str(rel_exe), "healthy"], capture_output=True, text=True, timeout=60)

    fault_env = {**os.environ, "LD_PRELOAD": str(preload_so)}
    sign_fault = subprocess.run([str(dbg_exe), "sign_fault"], capture_output=True, text=True, env=fault_env, timeout=60)
    kp_dbg = subprocess.run([str(dbg_exe), "keypair_fault"], capture_output=True, text=True, env=fault_env, timeout=60)
    kp_rel = subprocess.run([str(rel_exe), "keypair_fault"], capture_output=True, text=True, env=fault_env, timeout=60)

    aborted = (kp_dbg.returncode == -signal.SIGABRT or kp_dbg.returncode == 128 + signal.SIGABRT) and (
        "fp2_is_zero" in kp_dbg.stderr or "proj_to_bytes" in kp_dbg.stderr
    )
    checks = {
        f"{parameter}_control_healthy_os_rng_succeeds_in_both_builds": (
            healthy_dbg.returncode == 0 and healthy_rel.returncode == 0
        ),
        f"{parameter}_control_crypto_sign_returns_minus_1_cleanly_on_rng_failure": (
            sign_fault.returncode == 0 and "sign_fault rc=-1 untouched=1" in sign_fault.stdout
        ),
        f"{parameter}_assert_build_keypair_aborts_on_zero_z_when_rng_fails": aborted,
        f"{parameter}_ndebug_build_keypair_overwrites_pk_and_sk_with_zeros_on_rng_failure": (
            kp_rel.returncode == 0 and "keypair_fault rc=-1 pk_zero=1 sk_zero=1" in kp_rel.stdout
        ),
    }
    return {
        "checks": checks,
        "measurements": {
            "assert_build_returncode": kp_dbg.returncode,
            "ndebug_build_output": kp_rel.stdout.strip(),
            "sign_control_output": sign_fault.stdout.strip(),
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
        "sqisign_keypair_serializes_unconditionally_after_protocols_keygen": (
            "ret = -!protocols_keygen(&pkt, &skt);\n\n    secret_key_to_bytes(sk, &skt, &pkt);\n    public_key_to_bytes(pk, &pkt);"
            in texts["sqisign.c"]
            and "assert(!fp2_is_zero(z));" in texts["verification/ref/lvlx/encode_public.c"]
        ),
        "additional_implementations_share_affected_files": all(
            (PACKAGE / "Additional_Implementations" / tree / "src" / name).read_bytes() == (SOURCE / name).read_bytes()
            for tree in ("broadwell", "arm64") for name in PINNED
        ),
    }

    result: dict = {"id": "SQIsign-11", "source_sha256": hashes}
    if sys.platform != "linux" or not shutil.which("cc") or not shutil.which("make"):
        result.update(status="SKIP", reason="Linux getrandom LD_PRELOAD, C compiler, or make unavailable", checks=checks)
    else:
        rand_text = texts["common/generic/randombytes_system.c"]
        if "getrandom(" not in rand_text:
            result.update(status="SKIP", reason="randombytes_system.c does not use getrandom", checks=checks)
        else:
            measurements: dict = {}
            with tempfile.TemporaryDirectory(prefix="sqisign-11-") as tmp:
                tmpdir = Path(tmp)
                preload_c = tmpdir / "preload_getrandom.c"
                preload_so = tmpdir / "preload_getrandom.so"
                driver = tmpdir / "fault_driver.c"
                preload_c.write_text(PRELOAD_C, encoding="utf-8")
                driver.write_text(DRIVER_C, encoding="utf-8")
                comp_pre = subprocess.run(
                    ["cc", "-O2", "-shared", "-fPIC", str(preload_c), "-ldl", "-o", str(preload_so)],
                    capture_output=True, text=True,
                )
                if comp_pre.returncode != 0:
                    raise RuntimeError(comp_pre.stdout + comp_pre.stderr)
                with concurrent.futures.ThreadPoolExecutor(max_workers=len(LEVELS)) as pool:
                    futs = {lvl: pool.submit(run_level, lvl, tmpdir, driver, preload_so) for lvl in LEVELS}
                    for lvl, fut in futs.items():
                        out = fut.result()
                        checks.update(out["checks"])
                        measurements[lvl] = out["measurements"]
            result.update(
                status="PASS" if all(checks.values()) else "FAIL",
                checks=checks,
                measurements=measurements,
                evidence=(
                    "At p324_3, p500_27, and p664_17, when getrandom fails with EAGAIN, crypto_sign_keypair "
                    "aborts with SIGABRT on assert(!fp2_is_zero(z)) in assertion-enabled builds and overwrites "
                    "prefilled pk and sk buffers with all-zero bytes before returning -1 in -DNDEBUG builds, "
                    "whereas crypto_sign returns -1 cleanly without touching sm."
                ),
                limitations=[
                    "Triggered by an operating-system entropy failure rather than attacker-supplied wire input.",
                    "Only the reference tree was compiled; broadwell and arm64 share identical source files on this path.",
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
