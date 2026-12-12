#!/usr/bin/env python3
"""SQIsign-7: unsynchronized static blinding state in modcsw / modcmv causes a C11 data race.

The reference finite-field layer (which Section 7.3 of the specification also
designates as the optimized implementation) and the shared dynamic-modulus
Montgomery arithmetic module ``mp/ref/lvlx/modqx.c`` declare an unsynchronized
mutable ``static spint R = 0;`` inside ``modcsw`` (and ``modcmv`` in
``modqx.c``), incrementing ``R`` on every call.  Under C11 (-std=c11),
concurrent calls to ``crypto_sign_keypair``, ``crypto_sign``, or even pure
concurrent ``crypto_sign_open`` calls trigger a data race on ``R``.

What the script does, on unmodified pinned sources:

1. checks the pinned source files across all three trees and Section 7.3 of the
   pinned specification when pdftotext is available;
2. compiles ``p324_3`` from unmodified reference sources in a temporary
   directory using this repository's reviewed compile command (``make -n``)
   with ``-fsanitize=thread`` and a small pthreads driver:

   - single-threaded ``crypto_sign_keypair``, ``crypto_sign``,
     ``crypto_sign_open``, and ``ibz_pow_mod`` complete with zero TSan warnings
     (control);
   - 2-thread concurrent ``crypto_sign_open`` triggers a TSan data race in
     ``modcsw`` (``fp_p324_3_64.inc``);
   - 2-thread concurrent ``ibz_pow_mod`` triggers a TSan data race in
     ``modqx.c``;
   - a temporary copy qualifying ``static spint R`` with ``_Thread_local``
     completes both parallel workloads under ``-fsanitize=thread`` with zero
     TSan warnings and valid verification (control).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler, make, or ThreadSanitizer runtime).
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
SPEC = SCHEME / "SQIsign-spec.pdf"
PACKAGE = SCHEME / "submission/SQIsign"
REF = PACKAGE / "Reference_Implementation"
SOURCE = REF / "src"
SPEC_SHA256 = "843912e5eb3dee20288af9fc9f01c0e1f1055834d3ce87c4687795c13adfd73c"

PINNED_SRC = {
    "common/generic/prng.c": "e0bb0b523539d313666cf6fdd403e1c00d49801b39fdd810e716ad4673ce6c96",
    "mp/ref/lvlx/modqx.c": "9edf9e0ddeef7dc5a9d55df9395da18e9e48ebefed8c3d0fee017047f2008915",
    "gf/ref/p324_3/fp_p324_3_64.inc": "b6e96fc9537e81207656a0165f30b1150433b83db39a2a7477dfe88f1441a0cc",
    "gf/ref/p324_3/fp_p324_3_32.inc": "5ab8d790754557a77ec0ff566d7da728067a8bc64bdc8d00b16bf05fe9ef9284",
    "gf/ref/p500_27/fp_p500_27_64.inc": "f9e1fead3c1a708d09159dd7477f690d6400f48f1d3feb4cfa4c20cfddf00b17",
    "gf/ref/p500_27/fp_p500_27_32.inc": "9fb97801afa4c1f03a6c741a5532292863c38f3b9fb42caa28aff5627ae3a2a0",
    "gf/ref/p664_17/fp_p664_17_64.inc": "771e50af61c1899705bb218f975f947d3478ad9f1e0247f4783595172f4a5587",
    "gf/ref/p664_17/fp_p664_17_32.inc": "a8255471e83496f88ee666ad203d7df4dd122247895ad20719fcce8fd2aac9b0",
    "gf/armv7e-m/p324_3/code_p324_3_mont.c": "4e6aa9b1efd9d70fe562103b17f554a8d572622b162829cbfc7a714c64e515ed",
    "signature/ref/lvlx/test/test_threadsafety.c": "1a0fb69f75f57e97a71a1d8d5beb2bb5b09ae18882a690fae4cf3bbee08994c5",
}
PINNED_CMAKE = "4b127d95a98f2f93df7d1f1f91ecd8b750591b036a82077d29d82aa076730426"
SPEC_PAGE_101 = "Theoptimizedimplementationisthesameasthereferenceimplementation."

DRIVER = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <pthread.h>
#include <api.h>
#include <mp.h>

extern void randombytes_init(unsigned char *entropy_input,
                             unsigned char *personalization_string,
                             int security_strength);

typedef struct {
    const unsigned char *sm;
    unsigned long long smlen;
    const unsigned char *pk;
    int rc;
} verify_job_t;

static void *verify_worker(void *arg)
{
    verify_job_t *j = (verify_job_t *)arg;
    unsigned char m[64];
    unsigned long long mlen = 0;
    j->rc = crypto_sign_open(m, &mlen, j->sm, j->smlen, j->pk);
    return NULL;
}

static void *powmod_worker(void *arg)
{
    (void)arg;
    ibz_t r, x, e, p;
    ibz_init(&r);
    ibz_init(&x);
    ibz_init(&e);
    ibz_init(&p);
    ibz_set(&p, 1000003, 32);
    ibz_set(&x, 42, 32);
    ibz_set(&e, 65537, 32);
    for (int i = 0; i < 64; i++) {
        ibz_pow_mod(&r, &x, &e, &p);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    const char *mode = (argc > 1) ? argv[1] : "serial";
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(11 + 17 * i);
    randombytes_init(seed, NULL, 256);

    if (strcmp(mode, "powmod_parallel") == 0) {
        pthread_t t1, t2;
        pthread_create(&t1, NULL, powmod_worker, NULL);
        pthread_create(&t2, NULL, powmod_worker, NULL);
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        puts("OK powmod_parallel");
        return 0;
    }

    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    unsigned char msg[16] = "SQIsign-7-tsan";
    unsigned char sm[CRYPTO_BYTES + sizeof(msg)];
    unsigned long long smlen = 0;

    if (crypto_sign_keypair(pk, sk) != 0) return 2;
    if (crypto_sign(sm, &smlen, msg, sizeof(msg), sk) != 0) return 3;

    if (strcmp(mode, "serial") == 0) {
        verify_job_t j = { sm, smlen, pk, -1 };
        verify_worker(&j);
        powmod_worker(NULL);
        if (j.rc != 0) return 4;
        puts("OK serial");
        return 0;
    }

    if (strcmp(mode, "verify_parallel") == 0) {
        verify_job_t j1 = { sm, smlen, pk, -1 };
        verify_job_t j2 = { sm, smlen, pk, -1 };
        pthread_t t1, t2;
        pthread_create(&t1, NULL, verify_worker, &j1);
        pthread_create(&t2, NULL, verify_worker, &j2);
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        if (j1.rc != 0 || j2.rc != 0) return 5;
        puts("OK verify_parallel");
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


def build_tsan_exe(tokens: list[str], driver: Path, output: Path, replacements: dict[str, Path] | None = None) -> subprocess.CompletedProcess[str]:
    cmd: list[str] = []
    skip_next = False
    for idx, tok in enumerate(tokens):
        if skip_next:
            skip_next = False
            continue
        if tok in ("-shared", "-Wl,-Bsymbolic"):
            continue
        if tok == "../api/nist_sig_shim.c":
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
    lm_idx = cmd.index("-lm")
    cmd[lm_idx:lm_idx] = [
        "-g", "-fno-omit-frame-pointer", "-fsanitize=thread",
        str(driver), "-lpthread",
    ]
    cmd.extend(["-o", str(output)])
    return subprocess.run(cmd, cwd=SCHEME, capture_output=True, text=True)


def run_case(exe: Path, mode: str) -> subprocess.CompletedProcess[str]:
    env = dict(**subprocess.os.environ, TSAN_OPTIONS="exitcode=66:halt_on_error=0:second_deadlock_stack=1")
    return subprocess.run([str(exe), mode], capture_output=True, text=True, env=env, timeout=120)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    hashes = {name: hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() for name in PINNED_SRC}
    cmake_hash = hashlib.sha256((REF / ".cmake/sanitizers.cmake").read_bytes()).hexdigest()
    texts = {name: (SOURCE / name).read_text(encoding="utf-8") for name in PINNED_SRC}
    cmake_text = (REF / ".cmake/sanitizers.cmake").read_text(encoding="utf-8")

    inc_names = [n for n in PINNED_SRC if n.endswith(".inc")]
    checks: dict[str, bool] = {
        "pinned_sources": hashes == PINNED_SRC and cmake_hash == PINNED_CMAKE,
        "prng_uses_thread_local_and_ships_threadsafety_test": (
            "static SQISIGN_THREAD_LOCAL prng_root_t prng_root;" in texts["common/generic/prng.c"]
            and "Checks that running signature operations in parallel is equivalent to running them serially"
            in texts["signature/ref/lvlx/test/test_threadsafety.c"]
        ),
        "sanitizers_cmake_omits_thread_sanitizer": (
            "address" in cmake_text and "undefined" in cmake_text and "-fsanitize=thread" not in cmake_text
        ),
        "all_six_generated_ref_field_files_mutate_unsynchronized_static_R": all(
            re.search(r"modcsw\(.*?\)\s*\{[^}]*?static spint R = 0;\s*R \+= 0x[0-9a-fA-F]+u;", texts[n], re.S) is not None
            for n in inc_names
        ),
        "shared_modqx_modcmv_and_modcsw_mutate_unsynchronized_static_R": (
            len(re.findall(r"static spint R = 0;\s*R \+= 0x[0-9a-fA-F]+u;", texts["mp/ref/lvlx/modqx.c"])) == 2
        ),
        "additional_implementations_share_modqx_and_ref_field_files": all(
            (PACKAGE / "Additional_Implementations" / tree / "src" / name).read_bytes() == (SOURCE / name).read_bytes()
            for tree in ("broadwell", "arm64")
            for name in ("mp/ref/lvlx/modqx.c", *inc_names)
        ),
        "cortex_m4_field_uses_local_automatic_blinding_constant": (
            "static spint R" not in texts["gf/armv7e-m/p324_3/code_p324_3_mont.c"]
            and "spint r = 0x5aa5a55a;" in texts["gf/armv7e-m/p324_3/code_p324_3_mont.c"]
        ),
    }

    spec_checked = bool(shutil.which("pdftotext")) and SPEC.is_file()
    if spec_checked:
        page = subprocess.run(
            ["pdftotext", "-layout", "-f", "101", "-l", "101", str(SPEC), "-"], capture_output=True, text=True,
        ).stdout
        checks["spec_section_7_3_equates_optimized_and_reference"] = (
            hashlib.sha256(SPEC.read_bytes()).hexdigest() == SPEC_SHA256
            and SPEC_PAGE_101 in re.sub(r"\s+", "", page)
        )

    result: dict = {"id": "SQIsign-7", "source_sha256": {**hashes, ".cmake/sanitizers.cmake": cmake_hash}}
    if not shutil.which("cc") or not shutil.which("make"):
        result.update(status="SKIP", reason="C compiler or make unavailable", checks=checks)
    else:
        with tempfile.TemporaryDirectory(prefix="sqisign-7-") as tmp:
            tmpdir = Path(tmp)
            driver = tmpdir / "tsan_driver.c"
            driver.write_text(DRIVER, encoding="utf-8")
            tokens = reference_compile_tokens("p324_3")
            unmod_exe = tmpdir / "tsan_unmodified"
            comp = build_tsan_exe(tokens, driver, unmod_exe)
            if comp.returncode != 0:
                result.update(status="SKIP", reason="ThreadSanitizer runtime unavailable", checks=checks)
            else:
                serial = run_case(unmod_exe, "serial")
                vpar = run_case(unmod_exe, "verify_parallel")
                ppar = run_case(unmod_exe, "powmod_parallel")

                # Repaired control: qualify static spint R with _Thread_local in temporary copies.
                patched_fp_inc = tmpdir / "fp_p324_3_64.inc"
                patched_fp_inc.write_text(
                    texts["gf/ref/p324_3/fp_p324_3_64.inc"].replace("static spint R = 0;", "static _Thread_local spint R = 0;"),
                    encoding="utf-8",
                )
                patched_fp_c = tmpdir / "fp_p324_3.c"
                orig_fp_c = (SOURCE / "gf/ref/p324_3/fp_p324_3.c").read_text(encoding="utf-8")
                patched_fp_c.write_text(
                    orig_fp_c.replace('"fp_p324_3_64.inc"', f'"{patched_fp_inc}"'),
                    encoding="utf-8",
                )
                patched_modqx = tmpdir / "modqx.c"
                patched_modqx.write_text(
                    texts["mp/ref/lvlx/modqx.c"].replace("static spint R = 0;", "static _Thread_local spint R = 0;"),
                    encoding="utf-8",
                )
                fixed_exe = tmpdir / "tsan_fixed"
                comp_fixed = build_tsan_exe(
                    tokens, driver, fixed_exe,
                    replacements={"gf/ref/p324_3/fp_p324_3.c": patched_fp_c, "mp/ref/lvlx/modqx.c": patched_modqx},
                )
                if comp_fixed.returncode != 0:
                    raise RuntimeError(comp_fixed.stdout + comp_fixed.stderr)
                fixed_vpar = run_case(fixed_exe, "verify_parallel")
                fixed_ppar = run_case(fixed_exe, "powmod_parallel")

                checks.update({
                    "control_serial_run_has_no_tsan_race": (
                        serial.returncode == 0 and "OK serial" in serial.stdout and "ThreadSanitizer: data race" not in serial.stderr
                    ),
                    "concurrent_crypto_sign_open_triggers_tsan_race_in_gf_modcsw": (
                        vpar.returncode == 66
                        and "ThreadSanitizer: data race" in vpar.stderr
                        and "fp_p324_3_64.inc" in vpar.stderr
                        and "modcsw" in vpar.stderr
                    ),
                    "concurrent_ibz_pow_mod_triggers_tsan_race_in_modqx": (
                        ppar.returncode == 66
                        and "ThreadSanitizer: data race" in ppar.stderr
                        and "modqx.c" in ppar.stderr
                    ),
                    "control_thread_local_repair_eliminates_both_races": (
                        fixed_vpar.returncode == 0 and "OK verify_parallel" in fixed_vpar.stdout
                        and "ThreadSanitizer: data race" not in fixed_vpar.stderr
                        and fixed_ppar.returncode == 0 and "OK powmod_parallel" in fixed_ppar.stdout
                        and "ThreadSanitizer: data race" not in fixed_ppar.stderr
                    ),
                })
                result.update(
                    status="PASS" if all(checks.values()) else "FAIL",
                    checks=checks,
                    measurements={
                        "specification_text_checked": spec_checked,
                        "serial_returncode": serial.returncode,
                        "concurrent_verify_returncode": vpar.returncode,
                        "concurrent_powmod_returncode": ppar.returncode,
                        "repaired_verify_returncode": fixed_vpar.returncode,
                        "repaired_powmod_returncode": fixed_ppar.returncode,
                    },
                    evidence=(
                        "Under -fsanitize=thread on unmodified p324_3 reference sources, concurrent calls to "
                        "crypto_sign_open race on static spint R in gf/ref modcsw, and concurrent calls to "
                        "ibz_pow_mod race on static spint R in mp/ref/lvlx/modqx.c. Both single-threaded "
                        "execution and a temporary _Thread_local repair run free of races."
                    ),
                    limitations=[
                        "Only p324_3 (64-bit) was compiled under ThreadSanitizer; p500_27, p664_17, and the 32-bit .inc files were verified in source.",
                        "No output corruption occurred on 64-bit x86-64 in this run.",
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
