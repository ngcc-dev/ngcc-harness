#!/usr/bin/env python3
"""Reproduce pinned SDitH-2: Algorithm 10/12 Hash_lines interoperability mismatch.

This is deliberately separate from analysis/reproduce_algorithm12_omitted_delta_wit.py,
which covers auditor-devised omitted-Delta_wit variants and external forgery
vectors. No forgery, solver-cost, or hypothetical-deployment claim is gated here.

Checks:
* SHA-256 pins for SDitH-spec.pdf, the compact KAT TSV, all 24 signature and
  parameter source copies, and every file in the clean Reference cat1_fast
  build tree (85 files, path lengths and contents included in the tree hash).
* pdftotext anchors showing Algorithm 10 hashes Delta_wit, Algorithm 12 omits
  it, Hash_piop uses h_lines, and batching challenges expand from h_lines.
* One unmodified CMake build supplies common objects. Two signature objects are
  then compiled with identical flags: unmodified code and a verifier-only
  deletion of the Delta_wit absorption. The same deterministic KAT record 0 is
  generated and opened side by side. Both must reproduce the pinned pk/sk/sm
  bytes; unmodified open must return 0 with the exact message, and the
  verifier-only variant must return 1 without message recovery.

The verifier-only object is a root-cause modified-C witness, not an independent
implementation of the specification. Runtime coverage is Reference cat1_fast;
the other parameter sets and all 24 directories are source-derived scope.
Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing cmake, C compiler, or pdftotext).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "SDitH/SDitH-spec.pdf"
PKG = ROOT / "SDitH/submission/submission_package"
SOURCE = PKG / "Reference_Implementation/cat1_fast/src/sdith_signature.c"
TREE = SOURCE.parents[1]
KAT_TSV = ROOT / "SDitH/kat/cat1_fast.tsv"

SPEC_SHA256 = "22dfed06d179afa759139487dca9c8f8d4a7cfea22bcedcb7736b50ce5b01c83"
SIG_C_SHA256 = "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec"
PARAMS_C_SHA256 = "8a851aee6e180a1b775b7b6856b050db974e701551be94f1ee7f7923ebb26f70"
KAT_SHA256 = "c6b383d28accc7c3388c0ce5f8b7bdc0fc4fcddbde9c41e09479961c5148222a"
TREE_SHA256 = "365b1cb1bac7e937c749eaf5256e9775189100b47e1fe89caffc1a0d433cda96"
TREE_FILE_COUNT = 85

SIGNER_LINE = (
    "  par.vole_params.xof.xof_seed(&hash_lines_ctx, sign.circuit_in_pub, "
    "(par.num_inputs_pairs + 7) >> 3);"
)
VERIFIER_LINE = (
    "  par.vole_params.xof.xof_seed(&verif_hash_lines_ctx, sign.circuit_in_pub, "
    "(par.num_inputs_pairs + 7) >> 3);"
)

KAT0_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "rng.h"

static void hex_encode(const uint8_t *in, size_t n, char *out) {
  static const char hx[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[2 * i] = hx[in[i] >> 4];
    out[2 * i + 1] = hx[in[i] & 0x0f];
  }
  out[2 * n] = '\0';
}

int main(void) {
  unsigned char entropy_input[48];
  for (int i = 0; i < 48; i++) entropy_input[i] = (unsigned char)i;
  randombytes_init(entropy_input, NULL, 256);

  unsigned char seed[48], msg[33];
  unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
  unsigned char sm[33 + CRYPTO_BYTES], m1[33 + CRYPTO_BYTES];
  unsigned long long smlen = 0, mlen1 = 0;
  randombytes(seed, 48);
  randombytes(msg, 33);
  randombytes_init(seed, NULL, 256);

  if (crypto_sign_keypair(pk, sk) != 0) return 2;
  if (crypto_sign(sm, &smlen, msg, 33, sk) != 0) return 3;
  int open_rc = crypto_sign_open(m1, &mlen1, sm, smlen, pk);
  int msg_ok = (open_rc == 0 && mlen1 == 33 && memcmp(msg, m1, 33) == 0);

  char *pk_hex = malloc(2 * sizeof(pk) + 1);
  char *sk_hex = malloc(2 * sizeof(sk) + 1);
  char *sm_hex = malloc(2 * (size_t)smlen + 1);
  char seed_hex[97], msg_hex[67];
  if (!pk_hex || !sk_hex || !sm_hex) return 4;
  hex_encode(seed, 48, seed_hex);
  hex_encode(msg, 33, msg_hex);
  hex_encode(pk, sizeof pk, pk_hex);
  hex_encode(sk, sizeof sk, sk_hex);
  hex_encode(sm, (size_t)smlen, sm_hex);
  printf("{\"open_rc\":%d,\"msg_ok\":%s,\"smlen\":%llu,\"seed_hex\":\"%s\",\"msg_hex\":\"%s\",\"pk_hex\":\"%s\",\"sk_hex\":\"%s\",\"sm_hex\":\"%s\"}\n",
         open_rc, msg_ok ? "true" : "false", smlen, seed_hex, msg_hex,
         pk_hex, sk_hex, sm_hex);
  free(pk_hex); free(sk_hex); free(sm_hex);
  return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_sha256(root: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    files = sorted(p for p in root.rglob("*") if p.is_file())
    for path in files:
        rel = path.relative_to(root).as_posix().encode()
        data = path.read_bytes()
        digest.update(len(rel).to_bytes(4, "big"))
        digest.update(rel)
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return len(files), digest.hexdigest()


def checked(command: list[str], cwd: Path | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(command)}\n{proc.stdout}{proc.stderr}"
        )
    return proc


def parse_kat0() -> dict[str, str]:
    for line in KAT_TSV.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if cols[0] == "0":
            return {
                "seed": cols[1], "mlen": cols[2], "msg": cols[3],
                "sha256_pk": cols[4], "sha256_sk": cols[5],
                "smlen": cols[6], "sha256_sm": cols[7],
            }
    raise RuntimeError("KAT record 0 not found")


def source_checks(pdftotext: str) -> dict[str, bool]:
    sig_copies = sorted(PKG.glob("*_Implementation/*/src/sdith_signature.c"))
    param_copies = sorted(PKG.glob("*_Implementation/*/src/sdith_signature_parameters.c"))
    source_text = SOURCE.read_text()
    source_lines = source_text.splitlines()
    tree_count, tree_hash = tree_sha256(TREE)
    checks = {
        "spec_sha256": sha256_file(SPEC) == SPEC_SHA256,
        "kat_sha256": sha256_file(KAT_TSV) == KAT_SHA256,
        "complete_cat1_fast_tree_pin": tree_count == TREE_FILE_COUNT and tree_hash == TREE_SHA256,
        "24_signature_copies": len(sig_copies) == 24 and {sha256_file(p) for p in sig_copies} == {SIG_C_SHA256},
        "24_parameter_copies": len(param_copies) == 24 and {sha256_file(p) for p in param_copies} == {PARAMS_C_SHA256},
        "signer_and_verifier_absorb_delta": (
            source_text.count(SIGNER_LINE) == 1
            and source_text.count(VERIFIER_LINE) == 1
            and SIGNER_LINE in source_lines[415]
            and VERIFIER_LINE in source_lines[703]
        ),
    }
    pdf_text = checked([pdftotext, "-layout", str(SPEC), "-"]).stdout
    alg3 = pdf_text.index("Algorithm 3 SD-in-the-Head-3")
    alg4 = pdf_text.index("Algorithm 4 SD-in-the-Head-3")
    alg10 = pdf_text.index("Algorithm 10 BLC.Commit")
    alg12 = pdf_text.index("Algorithm 12 BLC.RecomputeEvaluation")
    alg19 = pdf_text.index("Algorithm 19 PIOP.Prover.Run")
    alg20 = pdf_text.index("Algorithm 20 PIOP.Verifier.Run")
    norm3 = " ".join(pdf_text[alg3:alg4].split())
    norm4 = " ".join(pdf_text[alg4:alg4 + 3500].split())
    norm10 = " ".join(pdf_text[alg10:alg12].split())
    norm12 = " ".join(pdf_text[alg12:alg12 + 8000].split())
    norm19 = " ".join(pdf_text[alg19:alg20].split())
    norm20 = " ".join(pdf_text[alg20:alg20 + 3000].split())
    checks["algorithm_10_includes_algorithm_12_omits_delta"] = (
        "Hashlines (haux , α′plain , α′base , ∆wit)" in norm10
        and "Hashlines (haux , α′plain , α′base )" in norm12
        and "Hashlines (haux , α′plain , α′base , ∆wit)" not in norm12
        and "(aux ∥ α′plain ∥ ∆wit) ← aux′" in norm12
    )
    checks["h_piop_and_batching_challenge_anchors"] = (
        "Hashpiop (pk, hlines , α1 , . . . , αd , msg)" in norm3
        and "Hashpiop (pk, hlines , α1 , . . . , αd , msg)" in norm4
        and "ExpandBatchingChallenge(hlines )" in norm19
        and "ExpandBatchingChallenge(hlines )" in norm20
    )
    return checks


def summarize_run(run: dict, expected: dict[str, str]) -> dict:
    return {
        "open_rc": run["open_rc"],
        "msg_ok": run["msg_ok"],
        "smlen": run["smlen"],
        "seed_match": run["seed_hex"] == expected["seed"],
        "msg_match": run["msg_hex"] == expected["msg"],
        "pk_sha256": hashlib.sha256(bytes.fromhex(run["pk_hex"])).hexdigest(),
        "sk_sha256": hashlib.sha256(bytes.fromhex(run["sk_hex"])).hexdigest(),
        "sm_sha256": hashlib.sha256(bytes.fromhex(run["sm_hex"])).hexdigest(),
    }


def exact_kat_bytes(summary: dict, expected: dict[str, str]) -> bool:
    return (
        summary["seed_match"] and summary["msg_match"]
        and str(summary["smlen"]) == expected["smlen"]
        and summary["pk_sha256"] == expected["sha256_pk"]
        and summary["sk_sha256"] == expected["sha256_sk"]
        and summary["sm_sha256"] == expected["sha256_sm"]
    )


def runtime_checks(cmake: str, cc: str, work: Path) -> tuple[dict[str, bool], dict]:
    expected = parse_kat0()
    src = work / "cat1_fast"
    build = work / "build"
    shutil.copytree(TREE, src)
    jobs = str(max(2, min(8, os.cpu_count() or 4)))
    checked([cmake, "-S", str(src), "-B", str(build), "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_KATS=ON"])
    checked([cmake, "--build", str(build), "--target", "PQCgenKAT_cat1_fast", "-j", jobs])

    obj_dir = build / "CMakeFiles/sdith.dir/src"
    support = sorted(str(p) for p in obj_dir.glob("*.o") if p.name != "sdith_signature.c.o")
    if not support:
        raise RuntimeError("no common SDitH objects found")
    inc = [
        f"-I{src / 'src'}", f"-I{src / 'lib/sha3'}",
        f"-I{src / 'lib/sha3/opt64'}", f"-I{src / 'lib/aes'}",
    ]
    libs = [str(build / "lib/sha3/libsha3.a"), str(build / "lib/aes/libaes.a"), "-lm"]
    original = SOURCE.read_text()
    if original.count(VERIFIER_LINE) != 1:
        raise RuntimeError("verifier Delta_wit anchor is not unique")
    variants = {
        "unmodified": original,
        "verifier_only_omits_delta": original.replace(
            VERIFIER_LINE, "  /* Root-cause variant: verifier omits Delta_wit. */", 1
        ),
    }
    driver = work / "kat0.c"
    driver.write_text(KAT0_C)
    summaries = {}
    for name, text in variants.items():
        sig_c = work / f"{name}.c"
        sig_o = work / f"{name}.o"
        exe = work / name
        sig_c.write_text(text)
        checked([cc, "-O3", "-DNDEBUG", *inc, "-c", str(sig_c), "-o", str(sig_o)])
        checked([
            cc, "-O2", f"-I{src / 'generator'}", *inc, str(driver),
            str(src / "generator/sign.c"), str(src / "generator/rng.c"),
            str(sig_o), *support, *libs, "-lcrypto", "-o", str(exe),
        ])
        run = json.loads(checked([str(exe)]).stdout)
        summaries[name] = summarize_run(run, expected)

    unmodified = summaries["unmodified"]
    variant = summaries["verifier_only_omits_delta"]
    checks = {
        "unmodified_exact_kat0_and_accepts": exact_kat_bytes(unmodified, expected) and unmodified["open_rc"] == 0 and unmodified["msg_ok"] is True,
        "verifier_only_same_exact_kat0_and_rejects": exact_kat_bytes(variant, expected) and variant["open_rc"] == 1 and variant["msg_ok"] is False,
    }
    return checks, summaries


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    cmake = shutil.which("cmake")
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    pdftotext = shutil.which("pdftotext")
    if not cmake or not cc or not pdftotext:
        result = {"candidate": "SDitH-2", "status": "SKIP", "reason": "missing cmake, C compiler, or pdftotext"}
        rc = 77
    else:
        try:
            with tempfile.TemporaryDirectory(prefix="sdith-2-pinned-") as td:
                checks = source_checks(pdftotext)
                runtime, summaries = runtime_checks(cmake, cc, Path(td))
                checks.update(runtime)
            ok = bool(checks) and all(checks.values())
            result = {
                "candidate": "SDitH-2", "status": "PASS" if ok else "FAIL",
                "checks": checks, "kat0": summaries,
                "scope": "Reference cat1_fast runtime; all-12 specification and 24-directory source-derived scope",
                "hypothetical_forgery_analysis": "separate; not executed or gated here",
            }
            rc = 0 if ok else 1
        except (RuntimeError, subprocess.SubprocessError, json.JSONDecodeError, KeyError) as exc:
            result = {"candidate": "SDitH-2", "status": "FAIL", "error": str(exc)}
            rc = 1
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"{result['status']} SDitH-2: " + (
            "exact KAT record 0 accepted by unmodified C and rejected (rc=1) by verifier-only Delta_wit omission; complete source/tree pins pass"
            if result["status"] == "PASS" else result.get("error", result.get("reason", "checks failed"))
        ))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
