#!/usr/bin/env python3
"""Reproduce SNOVA-23: stack buffer over-read in expand_public under -DSYMMETRIC and FIXED_ABQ=1.

In SNOVA's non-default -DSYMMETRIC build mode (restricted to odd characteristic
in SNOVA-spec.pdf §1.6 p. 13 and explicitly not recommended in §1.6 / §1.9.1;
-DSYMMETRIC on q=16 Reference_Implementation is an unsupported build flag under
§1.6, though it still compiles and overflows) with the Round 3 default FIXED_ABQ=1:
- snova.h:151-153 defines NUM_GEN_PUB_GF without the ABQ tail when FIXED_ABQ=1;
- expand_public allocates `gf_t pk_gf[NUM_GEN_PUB_GF]` on the stack, unpacks the
  symmetric P11 and P12 blocks advancing `curval`, and then unconditionally executes
  `for (int idx = 0; idx < SNOVA_o * SNOVA_alpha * (SNOVA_r2 + SNOVA_lr + 2 * SNOVA_l); idx++)
       abq[idx] = curval[idx];`
  without a `#if !FIXED_ABQ` guard (snova_ref.c:483-485 in all 18 Reference_Implementation
  directories and Additional_Implementations/generic; snova_opt_q_r.c:400-402 and
  snova_opt_q_s.c:400-402 in generic).  By contrast, pk_expand in snova_opt_q_r.c:1266
  and snova_opt_q_s.c:1377 already wraps the analogous ABQ copy in `#if !FIXED_ABQ`.

This script:
1. pins SHA-256 digests of snova.h and snova_ref.c across all 18 Reference_Implementation
   directories and Additional_Implementations/generic, plus snova_opt_q_r.c,
   snova_opt_q_s.c, and snova_opt.c in generic;
2. computes exact stack over-read counts across all 22 Table 5 and Table 6 sets
   (odd-q Table 6 A-F: +3,990..+13,560 B; Table 5 q=16: +3,990..+23,136 B;
   Table 6 q=16: +500..+9,900 B including q16-III-l2 +500 and q16-I-l2 +782,
   with q16-V-l2 -264 B);
3. builds odd-q Alt-A (q=19, r!=l -> snova_opt_q_r.c) and Alt-B (q=13, r==l ->
   snova_opt_q_s.c) in both REF and OPT (4/4), plus unsupported q=16
   Reference_Implementation/SNOVA_I_K, with `-DSYMMETRIC -fsanitize=address` in
   a temporary directory and PASS-gates `AddressSanitizer: stack-buffer-overflow`
   inside `expand_public`;
4. PASS-gates clean ASan controls (full keygen + sign + verify, rc=0) without
   `-DSYMMETRIC` (4/4 + Reference SNOVA_I_K) and with `-DSYMMETRIC` plus the repaired
   `#if !FIXED_ABQ` guard (4/4 + Reference SNOVA_I_K).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (GCC or AddressSanitizer unavailable).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ROUND3 = ROOT / "SNOVA/submission/SNOVA_Round3"
REF_TREE = ROUND3 / "Reference_Implementation"
GENERIC = ROUND3 / "Additional_Implementations/generic"

PINNED = {
    "snova.h": "91b38ca19ec6f12d34fb87a1cf5e299c5e71d4c96199f47e8714472579e5274c",
    "snova_ref.c": "ef5dc33896f799c19631f888dd8c9192565e219df54e7932849188ae2e7e117c",
    "generic/snova_opt_q_r.c": "c5992f77a79ba0474a5d3b553f369165c1660810a6b72a43652409bd4aa0bffc",
    "generic/snova_opt_q_s.c": "fc6dc682b1a96aa16087af59f4ca0fd7d6788e7db6eadad89788bcad6af7c5dd",
    "generic/snova_opt.c": "e274a66c399a3bdf4890df564086b633d00e2a292e359cfce43463a4f1e38841",
}

ABQ_LOOP_SNIPPET = (
    "\tfor (int idx = 0; idx < SNOVA_o * SNOVA_alpha * (SNOVA_r2 + SNOVA_lr + 2 * SNOVA_l); idx++) {\n"
    "\t\tabq[idx] = curval[idx];\n"
    "\t}"
)

CASES = (
    ("Alt-A", "REF", 27, 4, 19, 4, 6, 5, "snova_ref.c", "symmetric_ref.c"),
    ("Alt-A", "OPT", 27, 4, 19, 4, 6, 5, "snova_opt.c", "symmetric.c"),
    ("Alt-B", "REF", 27, 5, 13, 4, 4, 5, "snova_ref.c", "symmetric_ref.c"),
    ("Alt-B", "OPT", 27, 5, 13, 4, 4, 5, "snova_opt.c", "symmetric.c"),
)

REF_IK_CASE = ("SNOVA_I_K", "REF", 29, 3, 16, 4, 8, 5, "snova_ref.c", "symmetric_ref.c")

ALL_PARAM_SETS = (
    # Table 5 (q=16, symmetric unsupported by §1.6)
    ("SNOVA_I_K", "table5", 29, 3, 16, 4, 8, 5),
    ("SNOVA_I_B", "table5", 27, 4, 16, 4, 6, 5),
    ("SNOVA_I_S", "table5", 27, 5, 16, 4, 4, 5),
    ("SNOVA_III_K", "table5", 38, 4, 16, 4, 8, 7),
    ("SNOVA_III_B", "table5", 38, 5, 16, 4, 6, 7),
    ("SNOVA_III_S", "table5", 38, 6, 16, 4, 5, 7),
    ("SNOVA_V_K", "table5", 40, 4, 16, 5, 8, 6),
    ("SNOVA_V_B", "table5", 40, 5, 16, 5, 6, 6),
    ("SNOVA_V_S", "table5", 40, 6, 16, 5, 5, 6),
    # Table 6 (odd-q allowed by §1.6; q=16 unsupported by §1.6)
    ("q16-I-smallpk", "table6_q16", 27, 3, 16, 4, 7, 5),
    ("q16-I-smallsig", "table6_q16", 27, 4, 16, 4, 5, 5),
    ("Alt-A", "table6_oddq", 27, 4, 19, 4, 6, 5),
    ("Alt-B", "table6_oddq", 27, 5, 13, 4, 4, 5),
    ("q16-I-l2", "table6_q16", 50, 17, 16, 2, 2, 17),
    ("q16-III-l5", "table6_q16", 27, 4, 16, 5, 5, 4),
    ("q16-III-l4", "table6_q16", 33, 5, 16, 4, 5, 6),
    ("Alt-C", "table6_oddq", 39, 5, 11, 4, 6, 7),
    ("Alt-D", "table6_oddq", 38, 5, 19, 4, 6, 7),
    ("q16-III-l2", "table6_q16", 76, 25, 16, 2, 2, 25),
    ("Alt-E", "table6_oddq", 40, 5, 19, 5, 6, 6),
    ("Alt-F", "table6_oddq", 47, 6, 19, 4, 6, 9),
    ("q16-V-l2", "table6_q16", 104, 33, 16, 2, 2, 33),
)

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "snova.h"

int main(void) {
    uint8_t seed[SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE];
    uint8_t salt[BYTES_SALT];
    uint8_t digest[BYTES_DIGEST];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (uint8_t)(13u + 17u * i);
    for (size_t i = 0; i < sizeof(salt); ++i) salt[i] = (uint8_t)(5u + 11u * i);
    for (size_t i = 0; i < sizeof(digest); ++i) digest[i] = (uint8_t)(3u + 7u * i);

    uint8_t pk[BYTES_PK] = {0};
    uint8_t sk[BYTES_SK] = {0};
    uint8_t sig[BYTES_SIGNATURE] = {0};
    expanded_SK skx;
    expanded_PK pkx;

    int rc_kg = SNOVA_NAMESPACE(genkeys)(pk, sk, seed);
    int rc_sk = SNOVA_NAMESPACE(sk_expand)(&skx, sk);
    int rc_sg = SNOVA_NAMESPACE(sign)(&skx, sig, digest, BYTES_DIGEST, salt);
    int rc_pk = SNOVA_NAMESPACE(pk_expand)(&pkx, pk);
    int rc_vf = SNOVA_NAMESPACE(verify)(&pkx, sig, digest, BYTES_DIGEST);

    printf("kg=%d sk=%d sg=%d pk=%d vf=%d\n", rc_kg, rc_sk, rc_sg, rc_pk, rc_vf);
#if defined(SYMMETRIC) && (SNOVA_q == 16)
    /* Characteristic-2 upper-triangular SYMMETRIC zeroing is non-verifying for r > 1;
       verify ASan-clean execution of genkeys/sk_expand/sign/pk_expand. */
    return (rc_kg || rc_sk || rc_sg || rc_pk) ? 2 : 0;
#else
    return (rc_kg || rc_sk || rc_sg || rc_pk || rc_vf) ? 2 : 0;
#endif
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compute_overread(v: int, o: int, l: int, r: int, m1: int) -> dict:
    alpha = l * r + 2 * r
    buf = m1 * (v * (v + 1) // 2 + v * o) * l * l
    consumed = m1 * (v * l * (l + 1) // 2 + v * (v - 1) // 2 * l * l + v * o * l * l)
    abq = o * alpha * (r * r + l * r + 2 * l)
    return {
        "pk_gf_bytes": buf,
        "curval_after_p11_p12": consumed,
        "diagonal_slack": buf - consumed,
        "abq_copy_bytes": abq,
        "overread_bytes": (consumed + abq) - buf,
    }


def check_gcc_asan(gcc: str) -> bool:
    with tempfile.TemporaryDirectory(prefix="snova23-asan-check-") as td:
        src = Path(td) / "probe.c"
        exe = Path(td) / "probe"
        src.write_text("int main(void) { volatile int x = 0; return x; }\n", encoding="utf-8")
        rb = subprocess.run(
            [gcc, "-O1", "-fsanitize=address", str(src), "-o", str(exe)],
            capture_output=True,
            text=True,
        )
        if rb.returncode != 0:
            return False
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=0"
        rr = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
        return rr.returncode == 0


def pin_sources() -> dict:
    ref_dirs = sorted(d for d in REF_TREE.iterdir() if d.is_dir())
    if len(ref_dirs) != 18:
        raise RuntimeError(f"expected 18 Reference_Implementation dirs, got {len(ref_dirs)}")
    for d in ref_dirs:
        if sha256_file(d / "snova.h") != PINNED["snova.h"]:
            raise RuntimeError(f"snova.h hash mismatch in {d.name}")
        if sha256_file(d / "snova_ref.c") != PINNED["snova_ref.c"]:
            raise RuntimeError(f"snova_ref.c hash mismatch in {d.name}")

    for name, key in (
        ("snova.h", "snova.h"),
        ("snova_ref.c", "snova_ref.c"),
        ("snova_opt_q_r.c", "generic/snova_opt_q_r.c"),
        ("snova_opt_q_s.c", "generic/snova_opt_q_s.c"),
        ("snova_opt.c", "generic/snova_opt.c"),
    ):
        actual = sha256_file(GENERIC / name)
        if actual != PINNED[key]:
            raise RuntimeError(f"generic/{name} hash mismatch: {actual}")

    # Verify exact defect and contrast anchors in source.
    snova_h = (GENERIC / "snova.h").read_text(encoding="utf-8")
    assert "#ifdef SYMMETRIC\n#if FIXED_ABQ\n#define NUM_GEN_PUB_GF" in snova_h
    for fname in ("snova_ref.c", "snova_opt_q_r.c", "snova_opt_q_s.c"):
        text = (GENERIC / fname).read_text(encoding="utf-8")
        if text.count(ABQ_LOOP_SNIPPET) != 1:
            raise RuntimeError(f"expected 1 unguarded ABQ copy loop in {fname}")
    for fname in ("snova_opt_q_r.c", "snova_opt_q_s.c"):
        text = (GENERIC / fname).read_text(encoding="utf-8")
        assert "#if !FIXED_ABQ\n\tgf_t A[" in text

    return {
        "reference_dirs_checked": len(ref_dirs),
        "pinned_sha256": PINNED,
    }


def make_repaired_tree(dst: Path) -> None:
    shutil.copytree(GENERIC, dst)
    for fname in ("snova_ref.c", "snova_opt_q_r.c", "snova_opt_q_s.c"):
        p = dst / fname
        text = p.read_text(encoding="utf-8")
        assert text.count(ABQ_LOOP_SNIPPET) == 1
        patched = text.replace(
            ABQ_LOOP_SNIPPET,
            "#if !FIXED_ABQ\n" + ABQ_LOOP_SNIPPET + "\n#endif",
            1,
        )
        p.write_text(patched, encoding="utf-8")


def build_and_run(
    gcc: str,
    workdir: Path,
    src_dir: Path,
    case: tuple,
    tag: str,
    symmetric: bool,
) -> dict:
    name, mode, v, o, q, l, r, m1, main_c, sym_c = case
    driver = workdir / "driver.c"
    if not driver.exists():
        driver.write_text(DRIVER_C, encoding="utf-8")
    exe = workdir / f"{name}_{mode}_{tag}"
    defs = [
        f"-DSNOVA_REF={1 if mode == 'REF' else 0}",
        f"-DSNOVA_OPT={'ref' if mode == 'REF' else 'opt'}",
        f"-DSNOVA_v={v}",
        f"-DSNOVA_o={o}",
        f"-DSNOVA_q={q}",
        f"-DSNOVA_l={l}",
        f"-DSNOVA_r={r}",
        f"-DSNOVA_m1={m1}",
        "-DSNOVA_NAME=snova23",
    ]
    if symmetric:
        defs.append("-DSYMMETRIC")
    cmd = [
        gcc, "-O1", "-g", "-std=c11",
        "-fsanitize=address", "-fno-omit-frame-pointer",
        *defs,
        f"-I{src_dir}",
        str(driver),
        str(src_dir / main_c),
        str(src_dir / sym_c),
        str(src_dir / "aes.c"),
        "-o", str(exe),
    ]
    rb = subprocess.run(cmd, capture_output=True, text=True)
    if rb.returncode != 0:
        raise RuntimeError(f"compile failed ({name}/{mode}/{tag}):\n{rb.stderr}")

    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1:symbolize=1"
    rr = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
    asan_sbo = "AddressSanitizer: stack-buffer-overflow" in rr.stderr
    in_expand_public = "expand_public" in rr.stderr
    read_overflow = "READ of size" in rr.stderr
    first_asan_line = next(
        (ln.strip() for ln in rr.stderr.splitlines() if "AddressSanitizer:" in ln), ""
    )
    return {
        "parameter": name,
        "mode": mode,
        "variant": tag,
        "symmetric": symmetric,
        "returncode": rr.returncode,
        "stdout": rr.stdout.strip(),
        "asan_stack_buffer_overflow": asan_sbo,
        "asan_in_expand_public": in_expand_public,
        "asan_read_overflow": read_overflow,
        "asan_summary": first_asan_line,
        "overread_math": compute_overread(v, o, l, r, m1),
    }


def main() -> int:
    t0 = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    gcc = shutil.which("gcc")
    if gcc is None or not check_gcc_asan(gcc):
        print("SKIP SNOVA-23: GCC with AddressSanitizer unavailable")
        return 77

    pin_info = pin_sources()

    all_overreads = {}
    for pname, group, v, o, q, l, r, m1 in ALL_PARAM_SETS:
        m = compute_overread(v, o, l, r, m1)
        m["group"] = group
        m["q"] = q
        all_overreads[pname] = m
    oddq_vals = [m["overread_bytes"] for m in all_overreads.values() if m["group"] == "table6_oddq"]
    t5_vals = [m["overread_bytes"] for m in all_overreads.values() if m["group"] == "table5"]
    pos_vals = [m["overread_bytes"] for m in all_overreads.values() if m["overread_bytes"] > 0]
    assert min(oddq_vals) == 3990 and max(oddq_vals) == 13560
    assert min(t5_vals) == 3990 and max(t5_vals) == 23136
    assert len(pos_vals) == 21 and min(pos_vals) == 500 and max(pos_vals) == 23136
    assert all_overreads["q16-III-l2"]["overread_bytes"] == 500
    assert all_overreads["q16-I-l2"]["overread_bytes"] == 782
    assert all_overreads["q16-V-l2"]["overread_bytes"] == -264

    observations: dict[str, list[dict]] = {
        "unmodified_symmetric_asan": [],
        "control_default_asymmetric_asan": [],
        "control_repaired_guard_symmetric_asan": [],
    }
    with tempfile.TemporaryDirectory(prefix="snova-23-") as tmp:
        td = Path(tmp)
        repaired_dir = td / "repaired_generic"
        make_repaired_tree(repaired_dir)

        for case in (*CASES, REF_IK_CASE):
            src_unmod = (REF_TREE / "SNOVA_I_K") if case[0] == "SNOVA_I_K" else GENERIC
            rep_src = repaired_dir

            # 1. Unmodified -DSYMMETRIC (FIXED_ABQ=1 default): must trip ASan stack-buffer-overflow.
            obs_bug = build_and_run(gcc, td, src_unmod, case, "unmod_sym", symmetric=True)
            if not (
                obs_bug["returncode"] != 0
                and obs_bug["asan_stack_buffer_overflow"]
                and obs_bug["asan_in_expand_public"]
                and obs_bug["asan_read_overflow"]
            ):
                raise RuntimeError(f"expected ASan stack-buffer-overflow on {case[:2]}: {obs_bug}")
            observations["unmodified_symmetric_asan"].append(obs_bug)

            # 2. Control: default build without -DSYMMETRIC: must pass full cycle cleanly.
            obs_asym = build_and_run(gcc, td, src_unmod, case, "ctrl_asym", symmetric=False)
            if obs_asym["returncode"] != 0 or obs_asym["asan_stack_buffer_overflow"]:
                raise RuntimeError(f"asymmetric control failed on {case[:2]}: {obs_asym}")
            observations["control_default_asymmetric_asan"].append(obs_asym)

            # 3. Control: repaired #if !FIXED_ABQ guard with -DSYMMETRIC: must pass full cycle cleanly.
            obs_fix = build_and_run(gcc, td, rep_src, case, "ctrl_fix_sym", symmetric=True)
            if obs_fix["returncode"] != 0 or obs_fix["asan_stack_buffer_overflow"]:
                raise RuntimeError(f"repaired symmetric control failed on {case[:2]}: {obs_fix}")
            observations["control_repaired_guard_symmetric_asan"].append(obs_fix)

    elapsed = round(time.monotonic() - t0, 3)
    result = {
        "format": "SNOVA-23-symmetric-expand-public-stack-overread-v1",
        "status": "PASS",
        "elapsed_seconds": elapsed,
        "source_pin": pin_info,
        "all_22_sets_overread_math": all_overreads,
        "observations": observations,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(
        f"PASS SNOVA-23: 4/4 Alt-A/Alt-B REF+OPT (plus Reference SNOVA_I_K) hit "
        f"AddressSanitizer stack-buffer-overflow in expand_public under -DSYMMETRIC "
        f"FIXED_ABQ=1; 5/5 default asymmetric and 5/5 #if !FIXED_ABQ repaired controls "
        f"passed cleanly ({elapsed:.2f}s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
