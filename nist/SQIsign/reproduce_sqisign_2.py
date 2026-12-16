#!/usr/bin/env python3
"""Reproduce SQIsign-2: source certificate + shipped Release LTO disassembly and timing channel.

Checks:
1. Source-level certificate across p324_3, p500_27, and p664_17:
   - ideal_skchall.norm -> ibz_invmod call site in sign.c (distinct from public deg_odd),
   - variable-time Lehmer/division implementation in mp.c,
   - explicit ctgrind exclusions in ct-quaternion.supp and README.md,
   - parameter inventory in SQIsign/libraries.json and Euclid trace control.
2. Shipped CMake Release build (SQISIGN_BUILD_TYPE=ref, CMAKE_BUILD_TYPE=Release,
   p324_3, GCC -O2 LTO) in a temporary directory:
   - objdump confirms sqisign_gen_ibz_invmod survives LTO with >= 100 conditional jumps,
   - strictly sequential single-CPU-pinned x86-64 rdtsc/lfence fixed-vs-random
     per-signature randomness timing witness (2 seeds x N=150), A/A negative
     control (N=100), and branch-free ~2%-shift positive control (N=100).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing x86-64 Linux, build/disassembly
tools, or single-CPU pinning via os.sched_setaffinity).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "SQIsign/submission/SQIsign/Reference_Implementation"
SIGN = BASE / "src/signature/ref/lvlx/sign.c"
MP = BASE / "src/mp/ref/lvlx/mp.c"
SUPPRESSIONS = BASE / "test/ct-quaternion.supp"
README = BASE / "README.md"

REQUIRED = {
    SIGN: [
        "ibz_invmod(&degree_resp_inv, &ideal_skchall.norm, &remain);",
        "ibz_invmod(&degree_resp_inv, &deg_odd, &remain);",
        "quat_response_element(&ideal_skchall,",
        "if (!ibz_is_one(&tmp_int))",
        "if (!ibz_is_one(&tmp_int) || !ibz_is_one(&tmp_int2))",
    ],
    MP: [
        "Variable-time (non-constant-time) modular inverse",
        "if (mp_compare(abs_a.limbs, abs_mod.limbs",
        "while (ulen > 1 && u[ulen - 1] == 0)",
        "while (1)",
        "steps = mp_lehmer_inner",
        "mp_div_unsigned(qbuf, rbuf, u, ulen, v, vlen);",
    ],
    SUPPRESSIONS: [
        "KNOWN to be",
        "non-constant-time in its current state",
        "fun:sqisign_gen_ibz_*",
        "fun:*id2iso_*",
    ],
    README: [
        "Accepted exemptions (the remaining",
        "non-constant-time parts of mp, id2iso and the quaternion layer)",
    ],
}

DRIVER_C = r"""
/* Pinned-core rdtsc/lfence signing timing witness for SQIsign-2.
 * Uses the shipped NIST API (crypto_sign_keypair, crypto_sign, crypto_sign_open)
 * and the shipped test CTR-DRBG (randombytes_init) on own keys only.
 * Modes:
 *   fvr : class 0 = fixed per-signature DRBG seed, class 1 = fresh random seed.
 *   aa  : both classes use the fixed DRBG seed (negative control).
 *   pos : as aa, plus a branch-free calibrated spin (~2% class-1 mean shift).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

void randombytes_init(unsigned char *entropy_input,
                      unsigned char *personalization_string,
                      int security_strength);

static inline uint64_t rdtsc_fenced(void) {
    unsigned lo, hi;
    __asm__ __volatile__("lfence\n\trdtsc\n\tlfence"
                         : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

typedef struct { uint64_t s[4]; } xoshiro_t;

static inline uint64_t rotl64(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static inline uint64_t xoshiro_next(xoshiro_t *r) {
    uint64_t *s = r->s;
    uint64_t res = rotl64(s[1] * 5, 7) * 9;
    uint64_t t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = rotl64(s[3], 45);
    return res;
}

static inline void xoshiro_seed(xoshiro_t *r, uint64_t seed) {
    for (int i = 0; i < 4; i++) {
        uint64_t z = (seed += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        r->s[i] = z ^ (z >> 31);
    }
}

static inline void xoshiro_bytes(xoshiro_t *r, unsigned char *out, size_t n) {
    while (n) {
        uint64_t v = xoshiro_next(r);
        size_t k = n < 8 ? n : 8;
        memcpy(out, &v, k);
        out += k;
        n -= k;
    }
}

static void __attribute__((noinline)) spin_work(volatile uint64_t *sink, uint64_t iters) {
    for (uint64_t i = 0; i < iters; i++) {
        *sink += i;
    }
}

static uint32_t fnv32(const unsigned char *p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

#define MLEN 32

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s fvr|aa|pos N seed\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    long N = atol(argv[2]);
    uint64_t rs = strtoull(argv[3], NULL, 0);
    int fvr = !strcmp(mode, "fvr");
    int pos = !strcmp(mode, "pos");

    xoshiro_t R;
    xoshiro_seed(&R, rs);

    unsigned char kseed[48], fseed[48], dseed[48], m0[MLEN];
    xoshiro_bytes(&R, kseed, 48);
    xoshiro_bytes(&R, fseed, 48);
    xoshiro_bytes(&R, m0, MLEN);

    static unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    static unsigned char sk[CRYPTO_SECRETKEYBYTES];
    randombytes_init(kseed, NULL, 256);
    if (crypto_sign_keypair(pk, sk) != 0) {
        fprintf(stderr, "keygen failed\n");
        return 1;
    }

    static unsigned char sm[CRYPTO_BYTES + MLEN];
    static unsigned char opened[CRYPTO_BYTES + MLEN];
    unsigned long long smlen = 0, mlen = 0;
    volatile uint64_t sink = 0;
    uint64_t base_cyc = 0;

    /* Untimed warmup */
    for (int w = 0; w < 3; w++) {
        randombytes_init(fseed, NULL, 256);
        uint64_t a = rdtsc_fenced();
        if (crypto_sign(sm, &smlen, m0, MLEN, sk) != 0) {
            return 3;
        }
        uint64_t b = rdtsc_fenced();
        base_cyc = b - a;
    }

    /* Calibrate positive-control spin to ~4% on sbit==1 (~2% class-1 mean shift). */
    uint64_t K = 0;
    if (pos) {
        uint64_t probe = 200000;
        uint64_t a = rdtsc_fenced();
        spin_work(&sink, probe);
        uint64_t b = rdtsc_fenced();
        uint64_t dt = (b > a) ? (b - a) : 1;
        K = (base_cyc / 25) * probe / dt;
        if (K < 10000) {
            K = 10000;
        }
    }

    int verify_fails = 0;
    int verified = 0;
    for (long i = 0; i < N; i++) {
        uint64_t c = xoshiro_next(&R) & 1;
        uint64_t sbit = ((xoshiro_next(&R) >> 7) & 1) & c & (uint64_t)pos;
        __asm__ __volatile__("" : "+r"(sbit));

        unsigned char rnd[48];
        xoshiro_bytes(&R, rnd, 48);
        uint8_t msk = (uint8_t)(0 - (uint8_t)(c & (uint64_t)fvr));
        __asm__ __volatile__("" : "+r"(msk));
        for (int j = 0; j < 48; j++) {
            dseed[j] = (uint8_t)((fseed[j] & (uint8_t)~msk) | (rnd[j] & msk));
        }

        randombytes_init(dseed, NULL, 256);
        uint64_t t0 = rdtsc_fenced();
        int r = crypto_sign(sm, &smlen, m0, MLEN, sk);
        spin_work(&sink, K * sbit);
        uint64_t t1 = rdtsc_fenced();
        if (r != 0) {
            return 4;
        }

        if (i < 10) {
            verified++;
            if (crypto_sign_open(opened, &mlen, sm, smlen, pk) != 0 ||
                mlen != MLEN || memcmp(opened, m0, MLEN) != 0) {
                verify_fails++;
            }
        }
        printf("%d %llu %08x\n",
               (int)c,
               (unsigned long long)(t1 - t0),
               fnv32(sm, (size_t)smlen));
    }
    printf("# verified=%d verify_fails=%d K=%llu base_cyc=%llu sink=%llu\n",
           verified, verify_fails,
           (unsigned long long)K,
           (unsigned long long)base_cyc,
           (unsigned long long)sink);
    return 0;
}
"""


def euclid_trace(a: int, modulus: int) -> list[dict[str, int]]:
    """Small control showing that value-driven inverse traces differ."""
    u, v = modulus, a
    trace = []
    while v:
        trace.append({"u": u, "v": v, "quotient": u // v})
        u, v = v, u % v
    return trace


def welch_stats(a: list[int], b: list[int]) -> dict[str, float]:
    na, nb = len(a), len(b)
    ma = sum(a) / na
    mb = sum(b) / nb
    va = sum((x - ma) ** 2 for x in a) / (na - 1) if na > 1 else 0.0
    vb = sum((x - mb) ** 2 for x in b) / (nb - 1) if nb > 1 else 0.0
    denom = math.sqrt(va / na + vb / nb)
    t_val = (ma - mb) / denom if denom > 0 else 0.0
    var_ratio_1_over_0 = (vb / va) if va > 0 else float("inf")
    sym_ratio = (max(va, vb) / min(va, vb)) if min(va, vb) > 0 else float("inf")
    return {
        "n0": na,
        "n1": nb,
        "mean0": ma,
        "mean1": mb,
        "sd0": math.sqrt(va),
        "sd1": math.sqrt(vb),
        "t": t_val,
        "var1_over_var0": var_ratio_1_over_0,
        "sym_var_ratio": sym_ratio,
    }


def trimmed_var(xs: list[int], frac: float = 0.95) -> float:
    s = sorted(xs)
    k = max(2, int(len(s) * frac))
    sub = s[:k]
    m = sum(sub) / len(sub)
    return sum((x - m) ** 2 for x in sub) / (len(sub) - 1)


def iqr(xs: list[int]) -> float:
    s = sorted(xs)
    n = len(s)
    return float(s[(3 * n) // 4] - s[n // 4])


def analyze_driver_output(
    stdout: str,
    mode: str,
    seed: str,
    cpu: int,
    elapsed: float,
    start_rel_s: float,
    end_rel_s: float,
) -> dict:
    c0: list[int] = []
    c1: list[int] = []
    h0: set[str] = set()
    h1: set[str] = set()
    meta: dict[str, int] = {}
    for line in stdout.splitlines():
        if line.startswith("#"):
            for tok in line[1:].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    if v.isdigit():
                        meta[k] = int(v)
            continue
        parts = line.split()
        if len(parts) != 3 or parts[0] not in ("0", "1"):
            continue
        cls, cyc, sig_h = int(parts[0]), int(parts[1]), parts[2]
        if cls == 0:
            c0.append(cyc)
            h0.add(sig_h)
        else:
            c1.append(cyc)
            h1.add(sig_h)

    pooled = sorted(c0 + c1)
    thr95 = pooled[int(len(pooled) * 0.95) - 1]
    k0 = [x for x in c0 if x <= thr95]
    k1 = [x for x in c1 if x <= thr95]
    crop = welch_stats(k0, k1)
    raw = welch_stats(c0, c1)
    tv0 = trimmed_var(c0, 0.95)
    tv1 = trimmed_var(c1, 0.95)
    vr_trim95 = (tv1 / tv0) if tv0 > 0 else float("inf")
    sym_vr_trim95 = (max(tv0, tv1) / min(tv0, tv1)) if min(tv0, tv1) > 0 else float("inf")
    iqr0 = iqr(c0)
    iqr1 = iqr(c1)
    iqr_ratio_sq = ((iqr1 / iqr0) ** 2) if iqr0 > 0 else float("inf")
    return {
        "mode": mode,
        "seed": seed,
        "cpu": cpu,
        "start_rel_s": round(start_rel_s, 3),
        "end_rel_s": round(end_rel_s, 3),
        "elapsed_s": round(elapsed, 2),
        "n0": len(c0),
        "n1": len(c1),
        "n0_crop95": crop["n0"],
        "n1_crop95": crop["n1"],
        "distinct_sigs_c0": len(h0),
        "distinct_sigs_c1": len(h1),
        "verified": meta.get("verified", 0),
        "verify_fails": meta.get("verify_fails", -1),
        "spin_k": meta.get("K", 0),
        "crop95_thr_cycles": thr95,
        "mean0_mcycles_crop95": round(crop["mean0"] / 1e6, 2),
        "mean1_mcycles_crop95": round(crop["mean1"] / 1e6, 2),
        "sd0_mcycles_crop95": round(crop["sd0"] / 1e6, 2),
        "sd1_mcycles_crop95": round(crop["sd1"] / 1e6, 2),
        "t_crop95": round(crop["t"], 2),
        "t_raw": round(raw["t"], 2),
        "var1_over_var0_crop95": round(crop["var1_over_var0"], 2),
        "var1_over_var0_trim95": round(vr_trim95, 2),
        "var1_over_var0_raw": round(raw["var1_over_var0"], 2),
        "sym_var_ratio_crop95": round(crop["sym_var_ratio"], 2),
        "sym_var_ratio_trim95": round(sym_vr_trim95, 2),
        "iqr_ratio_sq": round(iqr_ratio_sq, 2),
    }


def inspect_invmod_disassembly(objdump: str, binary: Path) -> dict:
    proc = subprocess.run(
        [objdump, "-d", "--no-show-raw-insn", str(binary)],
        capture_output=True,
        text=True,
        check=True,
    )
    current_fn = None
    invmod_symbols: list[str] = []
    cond_jumps = 0
    call_sites = 0
    for line in proc.stdout.splitlines():
        m_fn = re.match(r"^[0-9a-f]+ <(.*)>:$", line)
        if m_fn:
            current_fn = m_fn.group(1)
            if "ibz_invmod" in current_fn:
                invmod_symbols.append(current_fn)
            continue
        if re.search(r"\bcall\b.*ibz_invmod", line):
            call_sites += 1
        if current_fn and "ibz_invmod" in current_fn:
            m_op = re.match(r"^\s*[0-9a-f]+:\s+([a-z0-9]+)\b", line)
            if m_op and re.fullmatch(r"j(?!mp)[a-z]+", m_op.group(1)):
                cond_jumps += 1
    return {
        "symbols": invmod_symbols,
        "conditional_jumps": cond_jumps,
        "call_sites": call_sites,
    }


def probe_single_cpu_pin() -> tuple[int | None, list[int], str | None]:
    """Verify single-CPU pinning via os.sched_setaffinity; restore original mask."""
    if not (hasattr(os, "sched_getaffinity") and hasattr(os, "sched_setaffinity")):
        return None, [], "os.sched_getaffinity/sched_setaffinity unavailable for single-CPU pinning"
    try:
        orig_cpus = sorted(os.sched_getaffinity(0))
        if not orig_cpus:
            return None, [], "no CPUs available in current affinity mask"
        target_cpu = orig_cpus[1] if len(orig_cpus) >= 2 else orig_cpus[0]
        os.sched_setaffinity(0, {target_cpu})
        actual = os.sched_getaffinity(0)
        try:
            os.sched_setaffinity(0, set(orig_cpus))
        except OSError:
            pass
        if actual != {target_cpu}:
            return (
                None,
                orig_cpus,
                f"single-CPU pinning verification failed (requested {{{target_cpu}}}, got {sorted(actual)})",
            )
        return target_cpu, orig_cpus, None
    except OSError as exc:
        return None, [], f"single-CPU pinning via os.sched_setaffinity failed: {exc}"


def emit(document: dict, output: Path | None) -> int:
    rendered = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return {"PASS": 0, "FAIL": 1, "SKIP": 77}[document["status"]]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    t_all = time.monotonic()

    # --- Part 1: Deterministic source certificate ---
    sources = []
    source_markers_ok = True
    for path, tokens in REQUIRED.items():
        if not path.is_file():
            source_markers_ok = False
            continue
        data = path.read_bytes()
        text = data.decode("utf-8")
        missing = [token for token in tokens if token not in text]
        if missing:
            source_markers_ok = False
        sources.append({
            "path": str(path.relative_to(ROOT)),
            "sha256": hashlib.sha256(data).hexdigest(),
            "markers": tokens,
            "missing_markers": missing,
        })

    libraries = json.loads((ROOT / "SQIsign/libraries.json").read_text(encoding="utf-8"))
    parameters = sorted(entry["parameter"] for entry in libraries)
    traces = {str(a): euclid_trace(a, 256) for a in (3, 7)}

    checks: dict[str, bool] = {
        "source_markers_present": source_markers_ok and len(sources) == len(REQUIRED),
        "parameter_inventory_matches_all_three_sets": parameters == ["p324_3", "p500_27", "p664_17"],
        "euclid_trace_controls_differ_in_length": len(traces["3"]) != len(traces["7"]),
    }

    document: dict = {
        "finding": "SQIsign-2",
        "format": "SQIsign-2-witness-v2",
        "status": "FAIL",
        "affected_parameters": parameters,
        "source_trace": (
            "secret response norm ideal_skchall.norm -> "
            "ibz_invmod -> value-dependent Lehmer/division control flow"
        ),
        "public_context": (
            "The second inverse operand deg_odd is q_rsp, which is disclosed by "
            "the response representation and is not evidence for this finding."
        ),
        "sources": sources,
        "abstract_inverse_trace_controls": traces,
        "checks": checks,
        "limitations": [
            "The specification (§8.5) and README disclose that the reference signer is not constant time overall.",
            "Whole-call signing timing does not isolate ibz_invmod from rejection sampling in commit, quat_response_element, and quat_random_ideal_O0_given_arbitrary_odd_norm.",
            "Measured timing shows per-signature secret-state dependence; no long-term key dependence or recovery is claimed.",
        ],
    }

    # --- Prerequisite checks for x86-64 Linux Release LTO build and timing ---
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        document["status"] = "SKIP"
        document["skip_reason"] = f"x86-64 Linux required for rdtsc timing witness (got {platform.system()} {platform.machine()})"
        return emit(document, args.output)

    cmake = shutil.which("cmake")
    gcc = shutil.which("gcc")
    objdump = shutil.which("objdump")
    make_tool = shutil.which("make") or shutil.which("ninja")
    missing_tools = [
        name for name, path in (
            ("cmake", cmake), ("gcc", gcc), ("objdump", objdump), ("make/ninja", make_tool),
        )
        if not path
    ]
    if missing_tools:
        document["status"] = "SKIP"
        document["skip_reason"] = f"missing required tools: {', '.join(missing_tools)}"
        return emit(document, args.output)

    pinned_cpu, orig_cpus, pin_err = probe_single_cpu_pin()
    if pinned_cpu is None:
        document["status"] = "SKIP"
        document["skip_reason"] = pin_err or "single-CPU pinning unavailable"
        return emit(document, args.output)

    # --- Part 2: Shipped ref Release p324_3 build, LTO disassembly, and timing ---
    with tempfile.TemporaryDirectory(prefix="sqisign-2-") as scratch:
        work = Path(scratch)
        bdir = work / "build"
        t_build0 = time.monotonic()

        cmake_cmd = [
            cmake, "-S", str(BASE), "-B", str(bdir),
            "-DSQISIGN_BUILD_TYPE=ref",
            "-DCMAKE_BUILD_TYPE=Release",
            f"-DCMAKE_C_COMPILER={gcc}",
            "-DENABLE_TESTS=OFF",
        ]
        if not shutil.which("make") and shutil.which("ninja"):
            cmake_cmd.extend(["-G", "Ninja"])

        cfg = subprocess.run(cmake_cmd, capture_output=True, text=True)
        if cfg.returncode != 0:
            document["status"] = "FAIL"
            document["build_error"] = (cfg.stdout + "\n" + cfg.stderr)[-2000:]
            return emit(document, args.output)

        build_jobs = str(min(os.cpu_count() or 4, 8))
        bld = subprocess.run(
            [cmake, "--build", str(bdir), "--target", "sqisign_p324_3_test_nistapi", "-j", build_jobs],
            capture_output=True,
            text=True,
        )
        if bld.returncode != 0:
            document["status"] = "FAIL"
            document["build_error"] = (bld.stdout + "\n" + bld.stderr)[-2000:]
            return emit(document, args.output)

        drv_c = work / "sqisign_2_drv.c"
        drv_c.write_text(DRIVER_C, encoding="utf-8")
        exe = work / "sqisign_2_drv"
        lib_root = bdir / "src"
        link_cmd = [
            gcc, "-O2", "-std=gnu11", "-funroll-loops", "-fno-strict-aliasing", "-DNDEBUG",
            "-DENABLE_SIGN", "-DHAVE_UINT128", "-DRADIX_64",
            "-DSQISIGN_BUILD_TYPE_REF", "-DSQISIGN_GF_IMPL_REF",
            "-DSQISIGN_VARIANT=p324_3", "-DTARGET_AMD64",
            "-flto=auto", "-fno-fat-lto-objects",
            f"-I{BASE}", f"-I{BASE}/src/nistapi/p324_3", f"-I{BASE}/include",
            str(drv_c), "-o", str(exe),
            str(lib_root / "libsqisign_p324_3_test_nistapi.a"),
            str(lib_root / "libsqisign_p324_3_test.a"),
            str(lib_root / "signature/ref/p324_3/libsqisign_signature_p324_3.a"),
            str(lib_root / "verification/ref/p324_3/libsqisign_verification_p324_3.a"),
            str(lib_root / "id2iso/ref/p324_3/libsqisign_id2iso_p324_3.a"),
            str(lib_root / "quaternion/ref/p324_3/libsqisign_quaternion_p324_3.a"),
            "-lm",
            str(lib_root / "hd/ref/p324_3/libsqisign_hd_p324_3.a"),
            str(lib_root / "ec/ref/p324_3/libsqisign_ec_p324_3.a"),
            str(lib_root / "gf/ref/p324_3/libsqisign_gf_p324_3.a"),
            str(lib_root / "mp/ref/p324_3/libsqisign_mp_p324_3.a"),
            str(lib_root / "precomp/ref/p324_3/libsqisign_precomp_p324_3.a"),
            str(lib_root / "common/generic/libsqisign_common_test.a"),
        ]
        lnk = subprocess.run(link_cmd, capture_output=True, text=True)
        if lnk.returncode != 0:
            document["status"] = "FAIL"
            document["build_error"] = (lnk.stdout + "\n" + lnk.stderr)[-2000:]
            return emit(document, args.output)
        build_elapsed = time.monotonic() - t_build0

        disasm = inspect_invmod_disassembly(objdump, exe)
        gcc_ver = subprocess.run([gcc, "--version"], capture_output=True, text=True).stdout.splitlines()

        plan = [
            ("fvr_1", "fvr", 150, "0xA101"),
            ("fvr_2", "fvr", 150, "0x5E1F0002"),
            ("aa", "aa", 100, "0xC303"),
            ("pos", "pos", 100, "0xD505"),
        ]

        def pin_child() -> None:
            os.sched_setaffinity(0, {pinned_cpu})
            actual_child = os.sched_getaffinity(0)
            if actual_child != {pinned_cpu}:
                raise OSError(
                    f"child CPU pinning mismatch (requested {{{pinned_cpu}}}, got {sorted(actual_child)})"
                )

        runs: dict[str, dict] = {}
        try:
            os.sched_setaffinity(0, {pinned_cpu})
            actual_parent = os.sched_getaffinity(0)
            if actual_parent != {pinned_cpu}:
                document["status"] = "SKIP"
                document["skip_reason"] = (
                    f"single-CPU pinning verification failed before timing "
                    f"(requested {{{pinned_cpu}}}, got {sorted(actual_parent)})"
                )
                return emit(document, args.output)

            for tag, mode, n_calls, seed in plan:
                t0 = time.monotonic()
                proc = subprocess.run(
                    [str(exe), mode, str(n_calls), seed],
                    capture_output=True,
                    text=True,
                    check=True,
                    preexec_fn=pin_child,
                    timeout=120,
                )
                t1 = time.monotonic()
                runs[tag] = analyze_driver_output(
                    proc.stdout,
                    mode,
                    seed,
                    pinned_cpu,
                    t1 - t0,
                    t0 - t_all,
                    t1 - t_all,
                )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            raise
        except (OSError, subprocess.SubprocessError) as exc:
            document["status"] = "SKIP"
            document["skip_reason"] = f"single-CPU pinning via os.sched_setaffinity failed: {exc}"
            return emit(document, args.output)
        finally:
            try:
                os.sched_setaffinity(0, set(orig_cpus))
            except OSError:
                pass

    fvr1, fvr2, aa, pos = runs["fvr_1"], runs["fvr_2"], runs["aa"], runs["pos"]

    checks.update({
        "ibz_invmod_survives_lto_with_ge_100_cond_jumps": (
            any("ibz_invmod" in sym for sym in disasm["symbols"])
            and disasm["conditional_jumps"] >= 100
            and disasm["call_sites"] >= 1
        ),
        "timing_runs_sequential_on_single_pinned_cpu": (
            len({r["cpu"] for r in runs.values()}) == 1
            and all(r["cpu"] == pinned_cpu for r in runs.values())
            and all(
                runs[plan[i][0]]["end_rel_s"] <= runs[plan[i + 1][0]]["start_rel_s"]
                for i in range(len(plan) - 1)
            )
        ),
        "sample_signatures_verify_without_error": all(
            r["verified"] == 10 and r["verify_fails"] == 0 for r in runs.values()
        ),
        "fvr_distinct_signature_counts_confirm_class_separation": (
            fvr1["distinct_sigs_c0"] == 1 and fvr1["distinct_sigs_c1"] == fvr1["n1"]
            and fvr2["distinct_sigs_c0"] == 1 and fvr2["distinct_sigs_c1"] == fvr2["n1"]
            and aa["distinct_sigs_c0"] == 1 and aa["distinct_sigs_c1"] == 1
            and pos["distinct_sigs_c0"] == 1 and pos["distinct_sigs_c1"] == 1
        ),
        "fvr_variance_ratio_gt_5_both_runs": (
            fvr1["var1_over_var0_trim95"] > 5.0 and fvr2["var1_over_var0_trim95"] > 5.0
        ),
        "fvr_welch_t_crop95_gt_4_5_both_runs": (
            abs(fvr1["t_crop95"]) > 4.5 and abs(fvr2["t_crop95"]) > 4.5
        ),
        "aa_negative_control_null": (
            abs(aa["t_crop95"]) < 4.5 and aa["sym_var_ratio_trim95"] < 3.0
        ),
        "positive_control_detected": abs(pos["t_crop95"]) > 4.5,
    })

    document["measurements"] = {
        "parameter_set": "p324_3",
        "build_type": "SQISIGN_BUILD_TYPE=ref CMAKE_BUILD_TYPE=Release (GCC -O2 LTO)",
        "compiler": gcc_ver[0] if gcc_ver else "",
        "execution_mode": "sequential_single_pinned_cpu",
        "pinned_cpu": pinned_cpu,
        "build_elapsed_s": round(build_elapsed, 2),
        "total_elapsed_s": round(time.monotonic() - t_all, 2),
        "disassembly_ibz_invmod": disasm,
        "runs": runs,
    }
    document["status"] = "PASS" if all(checks.values()) else "FAIL"
    return emit(document, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
