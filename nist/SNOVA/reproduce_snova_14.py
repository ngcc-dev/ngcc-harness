#!/usr/bin/env python3
"""Reproduce SNOVA-14: negated-signature alias (-X mod q, salt) on odd-q alternatives A-F.

In SNOVA's specification (Algorithms 17, 20, and 21, physical pp. 25-28), the public
verification map P*_i(X) is homogeneous of degree 2 in X with no linear term and no
sign-canonicalization rule.  In characteristic 2 (q = 16, all nine recommended Table 5
parameter sets), -X = X so no distinct alias exists.  In all six odd-characteristic
Table 6 alternatives (A: q=19, B: q=13, C: q=11, D: q=19, E: q=19, F: q=19),
P*_i(-X) = (-1)^2 P*_i(X) = P*_i(X), so replacing every coordinate u of X by
(q - u) mod q from the public signature bytes alone produces a byte-distinct,
canonically packed valid signature on the same message.

This script:

1. checks pinned SHA-256 digests of ``SNOVA-spec.pdf``, ``alternative-parameters.csv``,
   and ``Additional_Implementations/generic`` sources;
2. compiles unmodified ``REF`` (``snova_ref.c``) and ``OPT`` (``snova_opt_q_r.c`` /
   ``snova_opt_q_s.c`` via ``snova_opt.c``) builds for all six odd-q sets A through F;
3. signs a fresh ephemeral message on each set, computes ``(-X mod q, salt)`` in Python
   from the public signature bytes alone, and verifies that it is byte-distinct and
   accepted by unmodified ``crypto_sign_open`` in both ``REF`` and ``OPT`` builds;
4. checks negative controls on every set: 1-bit-altered message, partial negation of
   only the first matrix block ``X_0``, and non-unit-square scaling ``2 * X mod q``.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C11 compiler).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
GEN = HERE / "submission/SNOVA_Round3/Additional_Implementations/generic"

CANDIDATE = "SNOVA-14"
EVIDENCE = (
    "Across all six Table 6 odd-characteristic SNOVA alternative parameter sets "
    "(Alternatives A-F, q in {11, 13, 19}), unpacking a valid signature (X, salt) from "
    "its public bytes alone, replacing each coordinate u of X by (q - u) mod q, and "
    "re-encoding canonically via Algorithm 1 produces a byte-distinct signature accepted "
    "by unmodified crypto_sign_open in both reference (snova_ref.c) and optimized "
    "(snova_opt_q_r.c / snova_opt_q_s.c) builds, while 1-bit message mutations, single-"
    "block negations, and 2*X mod q scalings are rejected; the nine recommended q = 16 "
    "sets have characteristic 2 (-X = X) and are unaffected."
)

PINNED = {
    "SNOVA-spec.pdf": "67bf2e5414001d4562f76fff77cbc72b6c997ff2cffef3b5180a886359892898",
    "alternative-parameters.csv": "081eaa23398614f7778f8009521163a64a97ced28c6aeba61b8480bc776554eb",
    "generic/snova.h": "91b38ca19ec6f12d34fb87a1cf5e299c5e71d4c96199f47e8714472579e5274c",
    "generic/sign.c": "d79c85f77529a7f9d3787ca909c931c76dce14ba09ccf75e6b956bb1b7be8ddc",
    "generic/snova_ref.c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
    "generic/snova_opt.c": "e274a66c399a3bdf4890df564086b633d00e2a292e359cfce43463a4f1e38841",
    "generic/snova_opt_q_r.c": "c5992f77a79ba0474a5d3b553f369165c1660810a6b72a43652409bd4aa0bffc",
    "generic/snova_opt_q_s.c": "fc6dc682b1a96aa16087af59f4ca0fd7d6788e7db6eadad89788bcad6af7c5dd",
    "generic/symmetric.c": "4d970520416d66d291a1a4b12bc324ce6a1ba5b6810c9c149d4167b390fdf7cc",
    "generic/symmetric_ref.c": "88af5829f0bd9dfbff74b58abda0fa18abc5835c45be304bb26d2edab02e204e",
    "generic/aes.c": "42936e69655a11a6443c65e21e05f32a4861c9aa7c949a4674995f12c651ae64",
    "generic/rng.c": "919b953692022f10b87ba9e28fba14c31e2d75d3d3986b72516b13e5094aef04",
}

PACK_PARAMS = {
    11: (16, 7),
    13: (15, 7),
    19: (15, 8),
}

ODD_Q_SETS = (
    # (name, v, o, q, l, r, m1, pk_bytes, sig_bytes)
    ("A", 27, 4, 19, 4, 6, 5, 699, 413),
    ("B", 27, 5, 13, 4, 4, 5, 950, 255),
    ("C", 39, 5, 11, 4, 6, 7, 1241, 478),
    ("D", 38, 5, 19, 4, 6, 7, 1510, 567),
    ("E", 40, 5, 19, 5, 6, 6, 2016, 736),
    ("F", 47, 6, 19, 4, 6, 9, 2781, 695),
)

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "rng.h"

static size_t parse_hex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex) / 2;
    if (n > cap) exit(2);
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + 2 * i, "%02x", &v) != 1) exit(2);
        out[i] = (uint8_t)v;
    }
    return n;
}

static void print_hex(const char *label, const uint8_t *buf, size_t len) {
    printf("%s=", label);
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "sign") == 0) {
        if (argc < 4) return 2;
        uint8_t ent[48];
        if (parse_hex(argv[2], ent, sizeof(ent)) != 48) return 2;
        const uint8_t *msg = (const uint8_t *)argv[3];
        const unsigned long long mlen = (unsigned long long)strlen(argv[3]);
        randombytes_init(ent, NULL, 256);

        uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
        if (crypto_sign_keypair(pk, sk) != 0) return 3;
        uint8_t sm[CRYPTO_BYTES + 512];
        unsigned long long smlen = 0;
        if (crypto_sign(sm, &smlen, msg, mlen, sk) != 0) return 4;
        printf("pk_bytes=%d\n", CRYPTO_PUBLICKEYBYTES);
        printf("sk_bytes=%d\n", CRYPTO_SECRETKEYBYTES);
        printf("sig_bytes=%d\n", CRYPTO_BYTES);
        print_hex("pk", pk, sizeof(pk));
        print_hex("sm", sm, (size_t)smlen);
        return 0;
    }
    if (strcmp(argv[1], "verify") == 0) {
        if (argc < 5) return 2;
        uint8_t pk[CRYPTO_PUBLICKEYBYTES];
        if (parse_hex(argv[2], pk, sizeof(pk)) != CRYPTO_PUBLICKEYBYTES) return 2;
        uint8_t sm[CRYPTO_BYTES + 512];
        size_t smlen = parse_hex(argv[3], sm, sizeof(sm));
        const char *expect_msg = argv[4];
        const size_t expect_mlen = strlen(expect_msg);

        uint8_t out[CRYPTO_BYTES + 512];
        unsigned long long outlen = 0;
        /* Warm process-global snova_init() state first so snova_ref.c does not hit
         * SNOVA-6 (first crypto_sign_open in a fresh process sees uninitialized fixed_abq). */
        (void)crypto_sign_open(out, &outlen, sm, (unsigned long long)smlen, pk);

        memset(out, 0, sizeof(out));
        outlen = 0;
        int rc = crypto_sign_open(out, &outlen, sm, (unsigned long long)smlen, pk);
        int match = (rc == 0 && outlen == expect_mlen && memcmp(out, expect_msg, expect_mlen) == 0);
        printf("rc=%d\n", rc);
        printf("msg_match=%d\n", match);
        return 0;
    }
    return 2;
}
"""


class Skip(Exception):
    """Raised when no C11 compiler is available."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def expand_gf_oddq(data: bytes, num: int, q: int) -> list[int]:
    pack_gf, pack_bytes = PACK_PARAMS[q]
    num_bytes = (pack_bytes * num + pack_gf - 1) // pack_gf
    if len(data) != num_bytes:
        raise ValueError(f"expected {num_bytes} packed bytes, got {len(data)}")
    idx = 0
    out: list[int] = []
    carry_or = 0
    while len(out) < num:
        val = 0
        i1 = 0
        while i1 < pack_bytes and idx < num_bytes:
            val ^= data[idx] << (8 * i1)
            idx += 1
            i1 += 1
        j1 = 0
        while j1 < pack_gf and len(out) < num:
            out.append(val % q)
            val //= q
            j1 += 1
        carry_or |= val
    if carry_or != 0:
        raise ValueError("non-canonical packed F_q block")
    return out


def compress_gf_oddq(elems: list[int], q: int) -> bytes:
    pack_gf, pack_bytes = PACK_PARAMS[q]
    num = len(elems)
    num_bytes = (pack_bytes * num + pack_gf - 1) // pack_gf
    out = bytearray(num_bytes)
    idx = 0
    out_idx = 0
    while idx < num:
        val = 0
        fact = 1
        i1 = 0
        while i1 < pack_gf and idx < num:
            val += fact * (elems[idx] % q)
            idx += 1
            i1 += 1
            fact *= q
        j1 = 0
        while j1 < pack_bytes and out_idx < num_bytes:
            out[out_idx] = val & 0xFF
            out_idx += 1
            val >>= 8
            j1 += 1
    return bytes(out)


def source_checks() -> tuple[dict[str, bool], dict[str, str], list[str]]:
    checks: dict[str, bool] = {}
    pinned: dict[str, str] = {}
    problems: list[str] = []

    hash_ok = True
    for key, expected in PINNED.items():
        path = (GEN / key.removeprefix("generic/")) if key.startswith("generic/") else (HERE / key)
        if not path.is_file():
            problems.append(f"missing {path}")
            hash_ok = False
            continue
        actual = sha256_file(path)
        pinned[key] = actual
        if actual != expected:
            problems.append(f"{key}: {actual} != {expected}")
            hash_ok = False
    checks["pinned_sha256_match"] = hash_ok

    with (HERE / "alternative-parameters.csv").open(newline="", encoding="utf-8") as handle:
        by_name = {row["PaperSet"]: row for row in csv.DictReader(handle)}
    csv_ok = True
    for name, v, o, q, l, r, m1, pk_b, sig_b in ODD_Q_SETS:
        row = by_name.get(name)
        if not row or (
            int(row["v"]), int(row["o"]), int(row["q"]), int(row["l"]), int(row["r"]),
            int(row["m1"]), int(row["PublicKeyBytes"]), int(row["SignatureBytes"]),
        ) != (v, o, q, l, r, m1, pk_b, sig_b):
            problems.append(f"alternative-parameters.csv mismatch on {name}")
            csv_ok = False
    checks["table6_odd_q_parameters_match_csv"] = csv_ok

    # Characteristic-2 algebra check: over GF(2^4) addition is XOR, so -u == u for every u in 0..15.
    checks["characteristic_2_recommended_q16_has_no_negation_alias"] = all(
        (u ^ 0) == u and (u ^ u) == 0 for u in range(16)
    )
    return checks, pinned, problems


def parse_kv(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def run_all_sets(cc: str, work: Path) -> dict[str, dict]:
    drv = work / "driver.c"
    drv.write_text(DRIVER_C, encoding="utf-8")

    # Precompile parameter-independent helper objects once.
    common_specs = [
        ("sym_ref.o", GEN / "symmetric_ref.c"),
        ("sym_opt.o", GEN / "symmetric.c"),
        ("aes.o", GEN / "aes.c"),
        ("rng.o", GEN / "rng.c"),
    ]
    for obj_name, src_file in common_specs:
        res = subprocess.run(
            [cc, "-std=c11", "-O3", f"-I{GEN}", "-c", str(src_file), "-o", str(work / obj_name)],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"compile {src_file.name} failed: {res.stderr}")

    build_jobs = []
    for row in ODD_Q_SETS:
        name, v, o, q, l, r, m1, _pk_b, _sig_b = row
        param_defs = [
            f"-DSNOVA_v={v}", f"-DSNOVA_o={o}", f"-DSNOVA_q={q}",
            f"-DSNOVA_l={l}", f"-DSNOVA_r={r}", f"-DSNOVA_m1={m1}",
            f"-DSNOVA_NAME=snova_alt_{name}",
        ]
        build_jobs.append((
            f"{name}_REF",
            [
                cc, "-std=c11", "-O3", f"-I{GEN}", "-DSNOVA_REF=1", "-DSNOVA_OPT=ref",
                *param_defs,
                str(GEN / "snova_ref.c"), str(GEN / "sign.c"), str(drv),
                str(work / "sym_ref.o"), str(work / "aes.o"), str(work / "rng.o"),
                "-o", str(work / f"bin_{name}_REF"),
            ],
            work / f"bin_{name}_REF",
        ))
        build_jobs.append((
            f"{name}_OPT",
            [
                cc, "-std=c11", "-O3", "-DUSE_AVX2=0", f"-I{GEN}", "-DSNOVA_OPT=opt",
                *param_defs,
                str(GEN / "snova_opt.c"), str(GEN / "sign.c"), str(drv),
                str(work / "sym_opt.o"), str(work / "aes.o"), str(work / "rng.o"),
                "-o", str(work / f"bin_{name}_OPT"),
            ],
            work / f"bin_{name}_OPT",
        ))

    def compile_job(job):
        tag, cmd, out_path = job
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"build {tag} failed: {res.stderr}")
        return tag, out_path

    with ThreadPoolExecutor(max_workers=8) as pool:
        bins = dict(pool.map(compile_job, build_jobs))

    per_set: dict[str, dict] = {}
    for name, v, o, q, l, r, m1, pk_b, sig_b in ODD_Q_SETS:
        seed_hex = os.urandom(48).hex()
        msg = f"SNOVA-14 odd-q set {name} fresh message {os.urandom(6).hex()}"
        msg_bytes = msg.encode("utf-8")
        ref_bin = bins[f"{name}_REF"]
        opt_bin = bins[f"{name}_OPT"]

        s_ref = parse_kv(subprocess.run(
            [str(ref_bin), "sign", seed_hex, msg],
            capture_output=True, text=True, check=True, timeout=30,
        ).stdout)
        s_opt = parse_kv(subprocess.run(
            [str(opt_bin), "sign", seed_hex, msg],
            capture_output=True, text=True, check=True, timeout=30,
        ).stdout)

        pk_hex = s_ref["pk"]
        sm_orig = bytes.fromhex(s_ref["sm"])
        num_gf = (v + o) * l * r
        packed_len = sig_b - 16
        packed_x = sm_orig[:packed_len]
        salt = sm_orig[packed_len:sig_b]
        attached_msg = sm_orig[sig_b:]

        x_elems = expand_gf_oddq(packed_x, num_gf, q)
        repacked_orig = compress_gf_oddq(x_elems, q)
        nonzero_coords = sum(1 for u in x_elems if u != 0)

        neg_elems = [(q - u) % q for u in x_elems]
        packed_neg = compress_gf_oddq(neg_elems, q)
        sm_neg = packed_neg + salt + attached_msg

        # Control 1: 1-bit altered message on negated signature.
        flipped_msg = bytearray(attached_msg)
        flipped_msg[0] ^= 0x01
        sm_neg_bad_msg = packed_neg + salt + bytes(flipped_msg)

        # Control 2: negate only first block X_0 (l * r elements).
        block0_len = l * r
        partial_elems = [(q - u) % q for u in x_elems[:block0_len]] + x_elems[block0_len:]
        sm_partial = compress_gf_oddq(partial_elems, q) + salt + attached_msg

        # Control 3: scalar multiple 2 * X mod q (2^2 = 4 != 1 mod q for q in {11, 13, 19}).
        scaled_elems = [(2 * u) % q for u in x_elems]
        sm_scaled = compress_gf_oddq(scaled_elems, q) + salt + attached_msg

        def verify_on(binary: Path, sm_bytes: bytes, expected_text: str) -> tuple[int, bool]:
            kv = parse_kv(subprocess.run(
                [str(binary), "verify", pk_hex, sm_bytes.hex(), expected_text],
                capture_output=True, text=True, check=True, timeout=30,
            ).stdout)
            return int(kv["rc"]), int(kv["msg_match"]) == 1

        ref_orig_rc, ref_orig_ok = verify_on(ref_bin, sm_orig, msg)
        opt_orig_rc, opt_orig_ok = verify_on(opt_bin, sm_orig, msg)
        ref_neg_rc, ref_neg_ok = verify_on(ref_bin, sm_neg, msg)
        opt_neg_rc, opt_neg_ok = verify_on(opt_bin, sm_neg, msg)

        ref_bad_msg_rc, _ = verify_on(ref_bin, sm_neg_bad_msg, bytes(flipped_msg).decode("latin1"))
        opt_bad_msg_rc, _ = verify_on(opt_bin, sm_neg_bad_msg, bytes(flipped_msg).decode("latin1"))
        ref_partial_rc, _ = verify_on(ref_bin, sm_partial, msg)
        opt_partial_rc, _ = verify_on(opt_bin, sm_partial, msg)
        ref_scaled_rc, _ = verify_on(ref_bin, sm_scaled, msg)
        opt_scaled_rc, _ = verify_on(opt_bin, sm_scaled, msg)

        differing_sig_bytes = sum(a != b for a, b in zip(packed_x, packed_neg))
        per_set[name] = {
            "params": {"v": v, "o": o, "q": q, "l": l, "r": r, "m1": m1},
            "opt_backend": "snova_opt_q_s.c" if l == r else "snova_opt_q_r.c",
            "pk_bytes": int(s_ref["pk_bytes"]),
            "sig_bytes": int(s_ref["sig_bytes"]),
            "ref_opt_identical_key_and_sig": (s_ref["pk"] == s_opt["pk"] and s_ref["sm"] == s_opt["sm"]),
            "canonical_repack_matches_original": (repacked_orig == packed_x),
            "nonzero_gf_coordinates": nonzero_coords,
            "total_gf_coordinates": num_gf,
            "differing_packed_signature_bytes": differing_sig_bytes,
            "byte_distinct": (sm_neg != sm_orig and differing_sig_bytes > 0),
            "attached_message_unchanged": (attached_msg == msg_bytes),
            "ref_accepts_original": (ref_orig_rc == 0 and ref_orig_ok),
            "opt_accepts_original": (opt_orig_rc == 0 and opt_orig_ok),
            "ref_accepts_negated": (ref_neg_rc == 0 and ref_neg_ok),
            "opt_accepts_negated": (opt_neg_rc == 0 and opt_neg_ok),
            "controls_rejected": {
                "ref_1bit_msg_rc": ref_bad_msg_rc,
                "opt_1bit_msg_rc": opt_bad_msg_rc,
                "ref_partial_block0_neg_rc": ref_partial_rc,
                "opt_partial_block0_neg_rc": opt_partial_rc,
                "ref_scaled_2x_rc": ref_scaled_rc,
                "opt_scaled_2x_rc": opt_scaled_rc,
            },
        }
    return per_set


def render(value, depth: int = 0) -> str:
    if isinstance(value, dict) and value and depth < 3:
        pad = "  " * (depth + 1)
        rows = [f"{pad}{json.dumps(k)}: {render(v, depth + 1)}" for k, v in value.items()]
        return "{\n" + ",\n".join(rows) + "\n" + "  " * depth + "}"
    return json.dumps(value)


def emit(result: dict, output: Path | None) -> int:
    result["status"] = result.pop("status")
    rendered = render(result) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    sys.stdout.flush()
    print(f"{result['status']} {CANDIDATE}", file=sys.stderr)
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write the JSON result to this file")
    args = parser.parse_args()
    started = time.monotonic()

    result: dict = {
        "candidate": CANDIDATE,
        "evidence": EVIDENCE,
        "checks": {},
        "measurements": {},
        "source_sha256": {},
        "status": "FAIL",
    }
    checks, pinned, problems = source_checks()
    result["checks"].update(checks)
    result["source_sha256"] = pinned
    if problems:
        result["problems"] = problems
    if not all(checks.values()):
        return emit(result, args.output)

    cc = shutil.which(os.environ.get("CC", "gcc")) or shutil.which("cc")
    if not cc:
        result["status"] = "SKIP"
        result["skip_reason"] = "no C compiler found"
        return emit(result, args.output)

    with tempfile.TemporaryDirectory(prefix="snova-14-") as tmp:
        work = Path(tmp)
        try:
            ver = subprocess.run([cc, "--version"], capture_output=True, text=True)
            compiler_line = (ver.stdout.splitlines() or [cc])[0]
            per_set = run_all_sets(cc, work)
        except (RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as error:
            result.setdefault("problems", []).append(str(error))
            return emit(result, args.output)

    result["measurements"]["compiler"] = compiler_line
    result["measurements"]["odd_q_alternatives"] = per_set

    c = result["checks"]
    c["all_6_sets_negated_signature_byte_distinct_and_accepted_by_ref_and_opt"] = all(
        entry["canonical_repack_matches_original"]
        and entry["nonzero_gf_coordinates"] > 0
        and entry["byte_distinct"]
        and entry["ref_accepts_original"]
        and entry["opt_accepts_original"]
        and entry["ref_accepts_negated"]
        and entry["opt_accepts_negated"]
        for entry in per_set.values()
    )
    c["control_1bit_modified_message_rejected_on_all_6_sets"] = all(
        entry["controls_rejected"]["ref_1bit_msg_rc"] == -1
        and entry["controls_rejected"]["opt_1bit_msg_rc"] == -1
        for entry in per_set.values()
    )
    c["control_partial_first_block_negation_rejected_on_all_6_sets"] = all(
        entry["controls_rejected"]["ref_partial_block0_neg_rc"] == -1
        and entry["controls_rejected"]["opt_partial_block0_neg_rc"] == -1
        for entry in per_set.values()
    )
    c["control_scalar_2x_rejected_on_all_6_sets"] = all(
        entry["controls_rejected"]["ref_scaled_2x_rc"] == -1
        and entry["controls_rejected"]["opt_scaled_2x_rc"] == -1
        for entry in per_set.values()
    )

    result["status"] = "PASS" if all(c.values()) and not problems else "FAIL"
    print(f"elapsed {time.monotonic() - started:.1f} s", file=sys.stderr)
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
