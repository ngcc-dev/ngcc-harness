#!/usr/bin/env python3
"""Reproduce SDitH-16: sdith_signature.c:492 retries the delta0 == 0 branch
(Algorithm 11's Delta_inv = 0 check) with `continue;` without incrementing
pow_ctr, causing an infinite loop on the same counter.

Checks:
  1. Pins SDitH-spec.pdf, src/sdith_signature.c, src/sdith_signature_parameters.c,
     and src/sdith_prng.c across all 24 Reference_Implementation and
     Optimized_Implementation directories, plus src/sdith_prng_avx2.c across all
     12 Optimized_Implementation directories.
  2. Verifies the Algorithm 11 (printed p.29 / PDF p.31) anchor via pdftotext,
     the missing `++pow_ctr` at sdith_signature.c:492, the verifier's matching
     delta0 != 0 check at sdith_signature.c:635, and inclusive `*ctr_in_out`
     resumption across all 10 hash/cipher grinders.
  3. Computes exact honest trigger probabilities 2^-(tau*kappa) = 2^-(lambda+2-w_pow)
     per passing grinding counter across all 12 parameter sets from
     sdith_signature_parameters.c (2^-119 on cat1_fast_cipherpow to 2^-253 on
     cat5_short / cat5_short_cipherpow).
  4. Builds Reference_Implementation/cat1_fast (-O3 -DNDEBUG) in a temporary
     directory with a --wrap=proofow_grind_w_shake_cat1 harness forcing delta0 = 0
     at the first passing counter ctr_0 (while leaving all other counters normal):
       (a) Direct inclusive-resume check: re-invoking the real grinder at ctr_0
           returns ctr_0 again, whereas ctr_0 + 1 advances strictly past ctr_0.
       (b) Unmodified sdith_signature.c:492 under forced delta0 = 0 at ctr_0:
           - bounded run hits ctr_0 2,000 consecutive times with 0 other counters;
           - uncapped subprocess hangs and hits the 1.0 s watchdog timeout.
       (c) Negative control (unmodified, nothing forced): signs and verifies (== 1).
       (d) Repaired control (`{ ++pow_ctr; continue; }` at sdith_signature.c:492)
           under the same forced delta0 = 0 at ctr_0: sees ctr_0 once, advances past
           ctr_0, completes signing immediately, and verifies cleanly (== 1).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing gcc, pdftotext, or --wrap support).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"
CAT1_FAST = REF_ROOT / "cat1_fast"
SPEC_PDF = HERE / "SDitH-spec.pdf"

CANDIDATE = "SDitH-16"
JOBS = 8
TIMEOUT = 120

SETS = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_24_SHA256 = {
    "src/sdith_signature.c":
        "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec",
    "src/sdith_signature_parameters.c":
        "8a851aee6e180a1b775b7b6856b050db974e701551be94f1ee7f7923ebb26f70",
    "src/sdith_prng.c":
        "aa8b9d804759c70cf2f26391daa02b6a97e8c235b81af208cd6c86e473758322",
}
PINNED_12_OPT_SHA256 = {
    "src/sdith_prng_avx2.c":
        "100a286b3254a8c05fccd26c25ccea725b1e064cd21d99ba61140dfecd1049dd",
}
SPEC_SHA256 = "22dfed06d179afa759139487dca9c8f8d4a7cfea22bcedcb7736b50ce5b01c83"

LIB_SRCS = (
    "src/commons.c",
    "src/sdith_prng.c",
    "src/gf256.c",
    "src/gf192.c",
    "src/ct_utils.c",
    "src/matrix_vector_products_f2.c",
    "src/matrix_transpose_f2.c",
    "src/ggm.c",
    "src/vole_expansion.c",
    "src/piop_circuit.c",
    "src/gf128.c",
    "src/rsd.c",
    "src/sdith_signature.c",
    "src/sdith_signature_parameters.c",
    "src/vole_to_piop.c",
    "src/vole_parameters.c",
    "lib/aes/rijndael256.c",
    "lib/aes/aes_ansi_littleendian_ref.c",
    "lib/aes/aes128_ctrle_special_ref.c",
    "lib/aes/rijndael256_ctrle_special_ref.c",
    "lib/sha3/KeccakHash.c",
    "lib/sha3/KeccakSponge.c",
    "lib/sha3/KeccakSpongetimes4.c",
    "lib/sha3/KeccakHashtimes4.c",
    "lib/sha3/opt64/KeccakP-1600-opt64.c",
    "lib/sha3/opt64/KeccakP-1600-times4-on1.c",
)

REPAIR_OLD = "    if (bitvec_is_zero_nonct(delta0, par.tau * par.kappa)) continue; // retry"
REPAIR_NEW = "    if (bitvec_is_zero_nonct(delta0, par.tau * par.kappa)) { ++pow_ctr; continue; } // retry"

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sdith_signature.h"
#include "vole_private.h"

extern int __real_proofow_grind_w_shake_cat1(proofow_ctx_t* st, bitvec_t* d0, uint64_t* ctr_io);

static int inject_zero = 0;
static unsigned long max_same_cap = 0;
static int have_ctr0 = 0;
static uint64_t ctr0 = 0;
static uint64_t last_ctr = 0;
static unsigned long same_ctr_calls = 0;
static unsigned long other_ctr_calls = 0;
static size_t delta0_nbytes = 16;

int __wrap_proofow_grind_w_shake_cat1(proofow_ctx_t* st, bitvec_t* d0, uint64_t* ctr_io) {
  int r = __real_proofow_grind_w_shake_cat1(st, d0, ctr_io);
  if (!r) return 0;
  last_ctr = *ctr_io;
  if (inject_zero) {
    if (!have_ctr0) {
      have_ctr0 = 1;
      ctr0 = *ctr_io;
    }
    if (*ctr_io == ctr0) {
      memset(d0, 0, delta0_nbytes);
      same_ctr_calls++;
      if (max_same_cap > 0 && same_ctr_calls >= max_same_cap) {
        printf("stuck=1\n");
        printf("ctr0=%llu\n", (unsigned long long)ctr0);
        printf("same_ctr_calls=%lu\n", same_ctr_calls);
        printf("other_ctr_calls=%lu\n", other_ctr_calls);
        fflush(stdout);
        exit(0);
      }
      return 1;
    }
  }
  other_ctr_calls++;
  return 1;
}

static void* zalloc64(size_t n) {
  void* p = NULL;
  if (posix_memalign(&p, 64, n + 64) != 0) abort();
  memset(p, 0, n + 64);
  return p;
}

int main(int argc, char** argv) {
  const char* mode = (argc > 1) ? argv[1] : "normal";
  const signature_parameters* P = &CAT1_FAST_PARAMETERS;
  extended_parameters_t par;
  compute_extended_parameters(&par, P);
  delta0_nbytes = (size_t)((par.tau * par.kappa + 7) / 8);

  if (!strcmp(mode, "inclusive")) {
    uint8_t h_piop[32];
    for (int i = 0; i < 32; i++) h_piop[i] = (uint8_t)(0xA0 + i);
    proofow_ctx_t* pctx = (proofow_ctx_t*)zalloc64(par.vole_params.bytes_of_proofow_ctx());
    uint8_t d1[32] = {0}, d2[32] = {0}, d3[32] = {0};
    par.vole_params.proofow_init(pctx, par.lambda, par.kappa, par.tau, par.proofow_w, h_piop);
    uint64_t c1 = 0;
    int r1 = __real_proofow_grind_w_shake_cat1(pctx, d1, &c1);
    uint64_t c2 = c1;
    int r2 = __real_proofow_grind_w_shake_cat1(pctx, d2, &c2);
    uint64_t c3 = c1 + 1;
    int r3 = __real_proofow_grind_w_shake_cat1(pctx, d3, &c3);
    printf("r1=%d\nr2=%d\nr3=%d\n", r1, r2, r3);
    printf("c1=%llu\nc2=%llu\nc3=%llu\n",
           (unsigned long long)c1, (unsigned long long)c2, (unsigned long long)c3);
    printf("d1_eq_d2=%d\n", memcmp(d1, d2, delta0_nbytes) == 0);
    free(pctx);
    return 0;
  }

  uint64_t skb = sdith_secret_key_bytes(P);
  uint64_t pkb = sdith_public_key_bytes(P);
  uint64_t sgb = sdith_signature_bytes(P);
  uint64_t kt = sdith_keygen_tmp_bytes(P);
  uint64_t st = sdith_signature_tmp_bytes(P);
  uint64_t vt = sdith_verify_tmp_bytes(P);
  uint64_t tb = kt > st ? kt : st;
  if (vt > tb) tb = vt;

  uint8_t* sk = zalloc64(skb);
  uint8_t* pk = zalloc64(pkb);
  uint8_t* sig = zalloc64(sgb);
  uint8_t* tmp = zalloc64(tb);
  uint8_t ke[64] = {0}, se[64] = {0};
  for (int i = 0; i < 32; i++) {
    ke[i] = (uint8_t)(i * 7 + 1);
    se[i] = (uint8_t)(i * 11 + 3);
  }
  sdith_keygen(P, sk, pk, ke, tmp);

  if (!strcmp(mode, "stuck_capped")) {
    inject_zero = 1;
    max_same_cap = 2000;
  } else if (!strcmp(mode, "stuck_hang")) {
    inject_zero = 1;
    max_same_cap = 0;
  } else if (!strcmp(mode, "forced_repaired")) {
    inject_zero = 1;
    max_same_cap = 2000;
  } else {
    inject_zero = 0;
    max_same_cap = 0;
  }

  const char msg[] = "SDitH-16 zero-delta0 retry loop test";
  sdith_sign(P, sig, msg, sizeof msg, sk, se, tmp);
  int v = sdith_verify(P, sig, msg, sizeof msg, pk, tmp);

  printf("stuck=0\n");
  printf("verify=%d\n", v);
  printf("ctr0=%llu\n", (unsigned long long)ctr0);
  printf("final_ctr=%llu\n", (unsigned long long)last_ctr);
  printf("same_ctr_calls=%lu\n", same_ctr_calls);
  printf("other_ctr_calls=%lu\n", other_ctr_calls);

  free(sk); free(pk); free(sig); free(tmp);
  return 0;
}
"""


class Skip(Exception):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True, **kwargs)


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def compile_common_objects(gcc: str, tmp: Path) -> list[Path]:
    obj_dir = tmp / "common_objs"
    obj_dir.mkdir()
    flags = [
        "-O3", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
        f"-I{CAT1_FAST / 'src'}",
        f"-I{CAT1_FAST / 'lib/aes'}",
        f"-I{CAT1_FAST / 'lib/sha3'}",
        f"-I{CAT1_FAST / 'lib/sha3/opt64'}",
    ]
    jobs = []
    for rel in LIB_SRCS:
        if rel == "src/sdith_signature.c":
            continue
        src = CAT1_FAST / rel
        obj = obj_dir / (rel.replace("/", "_") + ".o")
        jobs.append(([gcc, *flags, "-c", str(src), "-o", str(obj)], obj))

    def one(job):
        cmd, _ = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-3:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, jobs))
    return [obj for _, obj in jobs]


def build_variant(gcc: str, tmp: Path, common_objs: list[Path], name: str,
                  sig_c: Path) -> Path:
    out = tmp / name
    out.mkdir()
    flags = [
        "-O3", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
        f"-I{CAT1_FAST / 'src'}",
        f"-I{CAT1_FAST / 'lib/aes'}",
        f"-I{CAT1_FAST / 'lib/sha3'}",
        f"-I{CAT1_FAST / 'lib/sha3/opt64'}",
    ]
    sig_obj = out / "sdith_signature.o"
    drv_c = out / "driver.c"
    drv_c.write_text(DRIVER_C)
    drv_obj = out / "driver.o"
    for cmd in (
        [gcc, *flags, "-c", str(sig_c), "-o", str(sig_obj)],
        [gcc, *flags, "-c", str(drv_c), "-o", str(drv_obj)],
    ):
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed ({name}):\n{res.stderr[-1500:]}")
    exe = out / "driver"
    link = run(
        [gcc, *map(str, common_objs), str(sig_obj), str(drv_obj),
         "-Wl,--wrap=proofow_grind_w_shake_cat1", "-lm", "-o", str(exe)],
        timeout=TIMEOUT,
    )
    if link.returncode != 0:
        raise RuntimeError(f"link failed ({name}):\n{link.stderr[-1500:]}")
    return exe


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Pins SDitH-spec.pdf, sdith_signature.c, sdith_signature_parameters.c, and "
            "sdith_prng.c across all 24 directories (plus sdith_prng_avx2.c across 12 "
            "Optimized directories); verifies Algorithm 11's retry anchor and exact "
            "2^-(tau*kappa) trigger probabilities (2^-119 to 2^-253) across all 12 sets; "
            "and demonstrates on Reference cat1_fast with a forced delta0 = 0 counter that "
            "unmodified sdith_signature.c:492 spins indefinitely on the same counter "
            "(2,000/2,000 capped iterations and 1.0 s uncapped timeout) while adding "
            "`++pow_ctr;` advances immediately and produces a valid signature (verify == 1)."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        gcc = shutil.which("gcc")
        pdftotext = shutil.which("pdftotext")
        if gcc is None or pdftotext is None:
            raise Skip("gcc and pdftotext are required")

        checks = result["checks"]
        measurements = result["measurements"]
        hashes = result["source_sha256"]
        assert isinstance(checks, dict) and isinstance(measurements, dict) and isinstance(hashes, dict)

        spec_sha = sha256(SPEC_PDF)
        hashes["SDitH-spec.pdf"] = spec_sha
        all_ok = (spec_sha == SPEC_SHA256)
        for rel, expected in PINNED_24_SHA256.items():
            ok = all(
                sha256(root / s / rel) == expected
                for root in (REF_ROOT, OPT_ROOT)
                for s in SETS
            )
            hashes[f"{{Reference,Optimized}}_Implementation/*/{rel}"] = expected if ok else "MISMATCH"
            if not ok:
                all_ok = False
        for rel, expected in PINNED_12_OPT_SHA256.items():
            ok = all(sha256(OPT_ROOT / s / rel) == expected for s in SETS)
            hashes[f"Optimized_Implementation/*/{rel}"] = expected if ok else "MISMATCH"
            if not ok:
                all_ok = False
        checks["pinned_spec_and_24_dir_sources"] = all_ok

        # Check Algorithm 11 anchor in SDitH-spec.pdf (PDF p.31 / printed p.29).
        pdf_res = run([pdftotext, str(SPEC_PDF), "-"], timeout=TIMEOUT)
        if pdf_res.returncode != 0:
            raise RuntimeError(f"pdftotext failed: {pdf_res.stderr}")
        pages = pdf_res.stdout.split("\x0c")
        p31 = pages[30] if len(pages) >= 31 else ""
        checks["spec_alg11_advances_ctr_on_zero_delta_inv"] = (
            "Algorithm 11 BLC.OpenRandomEvaluation" in p31
            and "∆inv = 0 then" in p31
            and "ctr ← ctr + 1" in p31
            and "goto retry" in p31
        )

        # Check exact source anchors in sdith_signature.c and all grinders.
        sig_lines = (CAT1_FAST / "src/sdith_signature.c").read_text().splitlines()
        prng_txt = (OPT_ROOT / "cat1_fast/src/sdith_prng.c").read_text()
        prng_avx_txt = (OPT_ROOT / "cat1_fast/src/sdith_prng_avx2.c").read_text()
        checks["source_missing_pow_ctr_increment_and_inclusive_grinders"] = (
            sig_lines[491] == REPAIR_OLD
            and sig_lines[495].strip() == "++pow_ctr;"
            and "VERIFY_OR_FAIL(!bitvec_is_zero_nonct(verif_delta0, par.tau * par.kappa)" in sig_lines[634]
            and prng_txt.count("uint64_t ctr = *ctr_in_out;") == 7
            and prng_avx_txt.count("uint64_t ctr = *ctr_in_out;") == 3
        )

        # Compute exact trigger probabilities across all 12 parameter sets.
        param_src = (CAT1_FAST / "src/sdith_signature_parameters.c").read_text()
        probs: dict[str, dict[str, int]] = {}
        for name, body in re.findall(
            r"signature_parameters (CAT\d_\w+?)_PARAMETERS = \{(.*?)\};", param_src, re.S
        ):
            def get_int(k: str) -> int:
                m = re.search(r"\." + k + r"\s*=\s*(\d+)", body)
                if not m:
                    raise RuntimeError(f"missing {k} in {name}")
                return int(m.group(1))
            lam, ka, ta, wp = get_int("lambda"), get_int("kappa"), get_int("tau"), get_int("proofow_w")
            probs[name] = {
                "lambda": lam,
                "tau": ta,
                "kappa": ka,
                "w_pow": wp,
                "tau_kappa_bits": ta * ka,
                "sum_bits": ta * ka + wp,
            }
        min_bits = min(v["tau_kappa_bits"] for v in probs.values())
        max_bits = max(v["tau_kappa_bits"] for v in probs.values())
        checks["exact_12_set_probabilities_2_minus_119_to_2_minus_253"] = (
            len(probs) == 12
            and min_bits == 119
            and max_bits == 253
            and probs["CAT1_FAST_CIPHERPOW"]["tau_kappa_bits"] == 119
            and probs["CAT5_SHORT"]["tau_kappa_bits"] == 253
            and probs["CAT5_SHORT_CIPHERPOW"]["tau_kappa_bits"] == 253
            and all(v["sum_bits"] == v["lambda"] + 2 for v in probs.values())
        )

        with tempfile.TemporaryDirectory(prefix="sdith_16_") as td:
            tmp = Path(td)
            probe = tmp / "wrap_probe.c"
            probe.write_text(
                "void foo(void){}\nextern void __real_foo(void);\n"
                "void __wrap_foo(void){__real_foo();}\nint main(void){foo();return 0;}\n"
            )
            if run([gcc, str(probe), "-Wl,--wrap=foo", "-o", str(tmp / "wp")]).returncode != 0:
                raise Skip("linker does not support -Wl,--wrap")

            common_objs = compile_common_objects(gcc, tmp)
            orig_sig_c = CAT1_FAST / "src/sdith_signature.c"
            exe_unmod = build_variant(gcc, tmp, common_objs, "unmod", orig_sig_c)

            sig_txt = orig_sig_c.read_text()
            if REPAIR_OLD not in sig_txt:
                raise RuntimeError("expected sdith_signature.c:492 line not found")
            repaired_sig_c = tmp / "sdith_signature_repaired.c"
            repaired_sig_c.write_text(sig_txt.replace(REPAIR_OLD, REPAIR_NEW, 1))
            exe_fix = build_variant(gcc, tmp, common_objs, "repaired", repaired_sig_c)

            kv_incl = parse_kv(run([str(exe_unmod), "inclusive"], timeout=TIMEOUT).stdout)
            kv_norm = parse_kv(run([str(exe_unmod), "normal"], timeout=TIMEOUT).stdout)
            kv_cap = parse_kv(run([str(exe_unmod), "stuck_capped"], timeout=TIMEOUT).stdout)
            kv_fix = parse_kv(run([str(exe_fix), "forced_repaired"], timeout=TIMEOUT).stdout)

            # Uncapped hang check: unmodified binary must not terminate within 1.0 s.
            hung_timeout = False
            try:
                run([str(exe_unmod), "stuck_hang"], timeout=1.0)
            except subprocess.TimeoutExpired:
                hung_timeout = True

        checks["grinder_resumes_inclusively_at_ctr_in_out"] = (
            kv_incl.get("r1") == "1"
            and kv_incl.get("r2") == "1"
            and kv_incl.get("r3") == "1"
            and kv_incl.get("c1") == kv_incl.get("c2")
            and int(kv_incl.get("c3", "0")) > int(kv_incl.get("c1", "0"))
            and kv_incl.get("d1_eq_d2") == "1"
        )
        checks["unmodified_loops_indefinitely_on_forced_zero_delta0"] = (
            kv_cap.get("stuck") == "1"
            and kv_cap.get("same_ctr_calls") == "2000"
            and kv_cap.get("other_ctr_calls") == "0"
            and hung_timeout
        )
        checks["control_unmodified_normal_signs_and_verifies"] = (
            kv_norm.get("stuck") == "0"
            and kv_norm.get("verify") == "1"
            and int(kv_norm.get("other_ctr_calls", "0")) >= 1
        )
        checks["control_repaired_advances_pow_ctr_and_verifies"] = (
            kv_fix.get("stuck") == "0"
            and kv_fix.get("verify") == "1"
            and kv_fix.get("same_ctr_calls") == "1"
            and int(kv_fix.get("other_ctr_calls", "0")) >= 1
            and int(kv_fix.get("final_ctr", "0")) > int(kv_fix.get("ctr0", "0"))
        )

        measurements["parameter_set_probabilities"] = probs
        measurements["inclusive_grinder_check"] = kv_incl
        measurements["unmodified_normal_control"] = kv_norm
        measurements["unmodified_forced_zero_capped"] = kv_cap
        measurements["unmodified_forced_zero_1s_timeout"] = hung_timeout
        measurements["repaired_forced_zero_control"] = kv_fix
        result["status"] = "PASS" if all(checks.values()) else "FAIL"
    except Skip as reason:
        result["status"] = "SKIP"
        result["reason"] = str(reason)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as err:
        result["status"] = "FAIL"
        result["error"] = str(err)

    result["measurements"]["seconds"] = round(time.monotonic() - started, 2)
    text = json.dumps(result, indent=2, sort_keys=True)
    print(text)
    if args.output:
        args.output.write_text(text + "\n")
    return {"PASS": 0, "FAIL": 1, "SKIP": 77}[str(result["status"])]


if __name__ == "__main__":
    raise SystemExit(main())
