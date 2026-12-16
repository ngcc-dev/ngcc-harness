#!/usr/bin/env python3
"""Reproduce MQOM-1: 18-set source witness + RIJNDAEL_TABLE enc_encrypt_x2_x2 microbenchmark.

Checks:
1. Deterministic source witness across all 18 submitted reference parameter directories:
   - pinned rijndael_table.c SHA-256 across all 18 sets,
   - secret-indexed Te0..Te3 / sbox expressions in rijndael_table.c,
   - secret GGM seed reaching sc_encrypt_x2_x2 plaintext in blc/seed_commit_impl.h,
   - harness MQOM/Makefile selecting -DRIJNDAEL_TABLE for all 18 sets,
   - submitted constant-time bitsliced rijndael_ct64.c alternative present in all 18 sets.
2. Fast x86-64 Linux pinned-core rdtsc/lfence microbenchmark of enc_encrypt_x2_x2
   (matching the SeedCommit_F call shape on mqom3_cat1_gf16_fast_ct, evict=1 L1 sweep,
   N=1,000,000 per run) built in a temporary directory:
   - RIJNDAEL_TABLE fvr on seeds 0x1A01 and 0x1A02 (|t_crop95| > 4.5 on both),
   - RIJNDAEL_BITSLICE fvr negative control on 0x1A03 (|t_crop95| < 4.5),
   - RIJNDAEL_TABLE A/A negative control on 0x1A04 (|t_crop95| < 4.5),
   - RIJNDAEL_TABLE positive control on 0x1A05 with K=8 (|t_crop95| > 4.5).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing x86-64 Linux, gcc, or single-CPU affinity pinning).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
EXPECTED_TABLE_SHA256 = "57334c49e51ab5eb2544907c35769124890455744f4905360ddf05ff1cdf0ca5"
TARGET_SET = "mqom3_cat1_gf16_fast_ct"
MICROBENCH_N = 1_000_000

DRIVER_C = r"""
/* Pinned-core rdtsc/lfence enc_encrypt_x2_x2 microbenchmark for MQOM-1.
 * Matches SeedCommit_F call shape: secret 16-byte GGM seed as both plaintexts,
 * public 16-byte keys fixed per run, branch-free class selection, optional
 * 64 KiB L1 eviction sweep before each timed call.
 */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mqom3_parameters.h"
#include "enc.h"
#include "fields.h"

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

static volatile uint8_t evbuf[65536];
static void evict_l1(void) {
    uint8_t s = 0;
    for (size_t i = 0; i < sizeof evbuf; i += 64) {
        s ^= evbuf[i];
    }
    evbuf[0] = s;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void welch(const uint64_t *c, const uint8_t *cls, size_t n, uint64_t thr,
                  double *out_t, double mean[2], size_t cnt[2]) {
    double s[2] = {0.0, 0.0};
    double q[2] = {0.0, 0.0};
    cnt[0] = cnt[1] = 0;
    for (size_t i = 0; i < n; i++) {
        if (c[i] > thr) {
            continue;
        }
        double x = (double)c[i];
        int k = cls[i];
        s[k] += x;
        q[k] += x * x;
        cnt[k]++;
    }
    double v[2] = {0.0, 0.0};
    for (int k = 0; k < 2; k++) {
        mean[k] = cnt[k] ? s[k] / (double)cnt[k] : 0.0;
        v[k] = cnt[k] > 1 ? (q[k] - (double)cnt[k] * mean[k] * mean[k]) / (double)(cnt[k] - 1) : 0.0;
        if (v[k] < 0.0) {
            v[k] = 0.0;
        }
    }
    double denom = (cnt[0] && cnt[1]) ? sqrt(v[0] / (double)cnt[0] + v[1] / (double)cnt[1]) : 0.0;
    *out_t = denom > 0.0 ? (mean[0] - mean[1]) / denom : 0.0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "kat")) {
        uint8_t k1[16], k2[16], pt[16], c1[16], c2[16];
        for (int i = 0; i < 16; i++) {
            k1[i] = (uint8_t)(0x10 + i);
            k2[i] = (uint8_t)(0x40 + i);
            pt[i] = (uint8_t)(0x80 + 3 * i);
        }
        enc_ctx_x2 ctx;
        enc_key_sched_x2(&ctx, k1, k2);
        enc_encrypt_x2_x2(&ctx, pt, pt, c1, c2);
        for (int i = 0; i < 16; i++) printf("%02x", c1[i]);
        putchar(':');
        for (int i = 0; i < 16; i++) printf("%02x", c2[i]);
        putchar('\n');
        return 0;
    }
    if (argc < 5) {
        fprintf(stderr, "usage: %s fvr|aa|pos N seed evict [K]\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    size_t N = strtoull(argv[2], NULL, 0);
    uint64_t rs = strtoull(argv[3], NULL, 0);
    int ev = atoi(argv[4]);
    uint64_t K = argc > 5 ? strtoull(argv[5], NULL, 0) : 0;
    int fvr = !strcmp(mode, "fvr");
    int pos = !strcmp(mode, "pos");

    xoshiro_t R;
    xoshiro_seed(&R, rs);
    volatile uint64_t sink = 0;

    uint8_t k1[16], k2[16], fix[16], rnd[16], c1[16], c2[16], sin[16];
    xoshiro_bytes(&R, k1, 16);
    xoshiro_bytes(&R, k2, 16);
    xoshiro_bytes(&R, fix, 16);

    enc_ctx_x2 ctx;
    enc_key_sched_x2(&ctx, k1, k2);

    /* Untimed warmup */
    for (int w = 0; w < 2000; w++) {
        enc_encrypt_x2_x2(&ctx, fix, fix, c1, c2);
    }

    uint64_t *cyc = malloc(N * sizeof *cyc);
    uint8_t *cls = malloc(N);
    uint64_t *sorted = malloc(N * sizeof *sorted);
    if (!cyc || !cls || !sorted) {
        free(cyc);
        free(cls);
        free(sorted);
        return 3;
    }

    for (size_t i = 0; i < N; i++) {
        uint64_t c = xoshiro_next(&R) & 1;
        uint64_t sbit = ((xoshiro_next(&R) >> 9) & 1) & c & (uint64_t)pos;
        __asm__ __volatile__("" : "+r"(sbit));
        xoshiro_bytes(&R, rnd, 16);
        uint8_t msk = (uint8_t)(0 - (uint8_t)(c & (uint64_t)fvr));
        __asm__ __volatile__("" : "+r"(msk));
        for (int j = 0; j < 16; j++) {
            sin[j] = (uint8_t)((fix[j] & (uint8_t)~msk) | (rnd[j] & msk));
        }
        if (ev) {
            evict_l1();
        }
        uint64_t t0 = rdtsc_fenced();
        enc_encrypt_x2_x2(&ctx, sin, sin, c1, c2);
        if (sbit) {
            spin_work(&sink, K);
        }
        uint64_t t1 = rdtsc_fenced();
        sink += c1[0] ^ c2[0];
        cyc[i] = t1 - t0;
        cls[i] = (uint8_t)c;
        sorted[i] = cyc[i];
    }

    qsort(sorted, N, sizeof *sorted, cmp_u64);
    uint64_t thr95 = sorted[(size_t)(0.95 * (double)(N - 1))];
    double t_crop95 = 0.0, t_raw = 0.0;
    double mc[2] = {0.0, 0.0}, mr[2] = {0.0, 0.0};
    size_t kc[2] = {0, 0}, kr[2] = {0, 0};
    welch(cyc, cls, N, thr95, &t_crop95, mc, kc);
    welch(cyc, cls, N, UINT64_MAX, &t_raw, mr, kr);

    printf("n0=%zu n1=%zu n0c=%zu n1c=%zu thr95=%llu mean0=%.2f mean1=%.2f diff=%.3f t_crop95=%.2f t_raw=%.2f sink=%llu\n",
           kr[0], kr[1], kc[0], kc[1],
           (unsigned long long)thr95,
           mc[0], mc[1], mc[0] - mc[1],
           t_crop95, t_raw,
           (unsigned long long)sink);

    free(cyc);
    free(cls);
    free(sorted);
    return 0;
}
"""


def parse_kv_line(line: str) -> dict:
    parsed: dict = {}
    for tok in line.strip().split():
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        try:
            parsed[k] = int(v)
        except ValueError:
            parsed[k] = float(v)
    return parsed


def emit(result: dict, output: Path | None) -> int:
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return {"PASS": 0, "FAIL": 1, "SKIP": 77}[result["status"]]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    t_all = time.monotonic()

    # --- Part 1: Deterministic 18-directory source witness ---
    impl = HERE / "submission/submission_package_v3/Reference_Implementation"
    tables = sorted(impl.glob("*/rijndael/rijndael_table.c"))
    seeds = sorted(impl.glob("*/blc/seed_commit_impl.h"))
    makefile = (HERE / "Makefile").read_text(encoding="utf-8")

    checks: dict[str, bool] = {
        "18_parameter_directories": len(tables) == 18 and len(seeds) == 18,
        "table_sources_pinned": bool(tables) and all(
            hashlib.sha256(path.read_bytes()).hexdigest() == EXPECTED_TABLE_SHA256
            for path in tables
        ),
        "secret_indexed_round_tables": bool(tables) and all(
            "Te0[ ( (Y0)       ) & 0xFF ]" in path.read_text(encoding="utf-8")
            and "sbox[ ( Y0   ) & 0xFF ]" in path.read_text(encoding="utf-8")
            for path in tables
        ),
        "secret_seed_reaches_cipher_plaintext": bool(seeds) and all(
            "sc_encrypt_x2_x2(&ctx->enc_ctx_x2, seed, seed" in path.read_text(encoding="utf-8")
            for path in seeds
        ),
        "harness_selects_table_backend": makefile.count("-DRIJNDAEL_TABLE") == 18,
        "submitted_ct64_alternative_present": len(list(impl.glob("*/rijndael/rijndael_ct64.c"))) == 18,
    }

    result: dict = {
        "finding": "MQOM-1",
        "evidence": (
            "18-set source root-cause witness plus pinned-core enc_encrypt_x2_x2 "
            "primitive microbenchmark (RIJNDAEL_TABLE vs RIJNDAEL_BITSLICE); "
            "end-to-end signing unmeasured and no key recovery"
        ),
        "table_source_sha256": EXPECTED_TABLE_SHA256,
        "table_source_copies": len(tables),
        "checks": checks,
        "status": "FAIL",
    }

    # --- Prerequisite checks for x86-64 Linux microbenchmark ---
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        result["status"] = "SKIP"
        result["skip_reason"] = f"x86-64 Linux required for rdtsc microbenchmark (got {platform.system()} {platform.machine()})"
        return emit(result, args.output)

    gcc = shutil.which("gcc")
    if not gcc:
        result["status"] = "SKIP"
        result["skip_reason"] = "gcc not found"
        return emit(result, args.output)

    src_dir = impl / TARGET_SET
    if not src_dir.is_dir():
        result["status"] = "FAIL"
        result["error"] = f"missing parameter directory: {src_dir}"
        return emit(result, args.output)

    # --- Part 2: Build and run enc_encrypt_x2_x2 microbenchmark in temp dir ---
    with tempfile.TemporaryDirectory(prefix="mqom-1-") as scratch:
        work = Path(scratch)
        drv_c = work / "mqom_1_drv.c"
        drv_c.write_text(DRIVER_C, encoding="utf-8")

        common_flags = [
            gcc, "-O2", "-g", "-std=gnu11", "-w", "-DNDEBUG",
            "-DFIELDS_REF", "-DNO_MISALIGNED_ACCESSES",
            '-DKECCAK_PLATFORM="opt64"',
            "-DMQOM3_PARAM_SECURITY=128", "-DMQOM3_PARAM_BASE_FIELD=4",
            "-DMQOM3_PARAM_TRADEOFF=0", "-DMQOM3_PARAM_OT_VARIANT=0",
            f"-I{src_dir}", f"-I{src_dir}/sha3", f"-I{src_dir}/sha3/opt64",
            f"-I{src_dir}/rijndael", f"-I{src_dir}/ggm_tree", f"-I{src_dir}/blc",
            f"-I{src_dir}/piop", f"-I{src_dir}/fields", f"-I{src_dir}/fields_bitsliced",
        ]
        srcs = [
            str(drv_c),
            str(src_dir / "rijndael/rijndael_ref.c"),
            str(src_dir / "rijndael/rijndael_table.c"),
            str(src_dir / "rijndael/rijndael_ct64.c"),
            str(src_dir / "rijndael/rijndael_external.c"),
            "-lm",
        ]
        bin_table = work / "aes_table"
        bin_ct64 = work / "aes_ct64"

        t_build0 = time.monotonic()

        def compile_one(item: tuple[str, Path]) -> tuple[str, int, str]:
            macro, out_bin = item
            proc = subprocess.run(
                common_flags + [f"-D{macro}"] + srcs + ["-o", str(out_bin)],
                capture_output=True,
                text=True,
            )
            return macro, proc.returncode, proc.stderr

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            builds = list(pool.map(compile_one, [
                ("RIJNDAEL_TABLE", bin_table),
                ("RIJNDAEL_BITSLICE", bin_ct64),
            ]))
        build_elapsed = time.monotonic() - t_build0

        if any(rc != 0 for _, rc, _ in builds):
            result["build_errors"] = {m: err[-2000:] for m, rc, err in builds if rc != 0}
            return emit(result, args.output)

        kat_table = subprocess.run([str(bin_table), "kat"], capture_output=True, text=True, check=True).stdout.strip()
        kat_ct64 = subprocess.run([str(bin_ct64), "kat"], capture_output=True, text=True, check=True).stdout.strip()
        gcc_ver = subprocess.run([gcc, "--version"], capture_output=True, text=True).stdout.splitlines()

        try:
            orig_affinity = os.sched_getaffinity(0)
            cpus = sorted(orig_affinity)
            if not cpus:
                raise OSError("empty CPU affinity mask")
            pin_cpu = cpus[-1]
            os.sched_setaffinity(0, {pin_cpu})
            if os.sched_getaffinity(0) != {pin_cpu}:
                raise OSError(f"affinity did not restrict to CPU {pin_cpu}")
        except (AttributeError, OSError) as exc:
            result["status"] = "SKIP"
            result["skip_reason"] = f"CPU affinity pinning unavailable: {exc}"
            return emit(result, args.output)

        def pin() -> None:
            os.sched_setaffinity(0, {pin_cpu})
            if os.sched_getaffinity(0) != {pin_cpu}:
                raise OSError(f"child affinity did not restrict to CPU {pin_cpu}")

        plan = [
            ("table_fvr_1", bin_table, "RIJNDAEL_TABLE", "fvr", "0x1A01", 1, 0),
            ("table_fvr_2", bin_table, "RIJNDAEL_TABLE", "fvr", "0x1A02", 1, 0),
            ("bitslice_fvr_neg", bin_ct64, "RIJNDAEL_BITSLICE", "fvr", "0x1A03", 1, 0),
            ("table_aa", bin_table, "RIJNDAEL_TABLE", "aa", "0x1A04", 1, 0),
            ("table_pos", bin_table, "RIJNDAEL_TABLE", "pos", "0x1A05", 1, 8),
        ]

        runs: dict[str, dict] = {}
        try:
            for tag, exe, backend, mode, seed, evict, k_spin in plan:
                cmd = [str(exe), mode, str(MICROBENCH_N), seed, str(evict)]
                if k_spin:
                    cmd.append(str(k_spin))
                t0 = time.monotonic()
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, check=True, preexec_fn=pin, timeout=60)
                except (OSError, subprocess.SubprocessError) as exc:
                    if isinstance(exc, (subprocess.CalledProcessError, subprocess.TimeoutExpired)):
                        raise
                    result["status"] = "SKIP"
                    result["skip_reason"] = f"CPU affinity pinning refused for child process: {exc}"
                    return emit(result, args.output)
                stats = parse_kv_line(proc.stdout)
                runs[tag] = {
                    "backend": backend,
                    "mode": mode,
                    "seed": seed,
                    "evict": evict,
                    "spin_k": k_spin,
                    "cpu": pin_cpu,
                    "elapsed_s": round(time.monotonic() - t0, 2),
                    **stats,
                }
        finally:
            try:
                os.sched_setaffinity(0, orig_affinity)
            except (AttributeError, OSError):
                pass

    checks.update({
        "table_and_bitslice_kat_outputs_match": bool(kat_table) and kat_table == kat_ct64,
        "table_fvr_1_exceeds_threshold": abs(runs["table_fvr_1"]["t_crop95"]) > 4.5,
        "table_fvr_2_exceeds_threshold": abs(runs["table_fvr_2"]["t_crop95"]) > 4.5,
        "bitslice_negative_control_null": abs(runs["bitslice_fvr_neg"]["t_crop95"]) < 4.5,
        "table_aa_negative_control_null": abs(runs["table_aa"]["t_crop95"]) < 4.5,
        "table_positive_control_detected": abs(runs["table_pos"]["t_crop95"]) > 4.5,
    })

    result["measurements"] = {
        "parameter_set": TARGET_SET,
        "primitive": "enc_encrypt_x2_x2 (SeedCommit_F call shape)",
        "samples_per_run": MICROBENCH_N,
        "evict_sweep_bytes": 65536,
        "compiler": gcc_ver[0] if gcc_ver else "",
        "kat_digest": kat_table,
        "build_elapsed_s": round(build_elapsed, 2),
        "total_elapsed_s": round(time.monotonic() - t_all, 2),
        "runs": runs,
    }
    result["status"] = "PASS" if all(checks.values()) else "FAIL"
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
