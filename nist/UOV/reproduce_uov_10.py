#!/usr/bin/env python3
"""UOV-10: Overlapping m/sm buffers silently corrupt the message in
crypto_sign_open and crypto_sign across all 60 submitted UOV directories.

Checks:
  1. All 60 Reference_Implementation and Optimized_Implementation directories
     contain the byte-identical sign.c (pinned SHA-256).
  2. Unmodified Reference_Implementation (all 12 instances) and, on x86-64
     CPUs with AVX2/AES-NI/PCLMUL, Optimized_Implementation/avx2 (all 12
     instances) compiled in a temporary directory:
       - disjoint and in-place (m == sm, k = 0) controls succeed (rc == 0);
       - crypto_sign_open partial forward overlap m = sm + k (k in
         {1, 3, 7, 16, 31, 63}, mlen = 64) returns rc == 0 (verified) while
         silently overwriting m[0..63] with period-k repetition orig_m[i % k];
       - crypto_sign partial forward overlap m = sm + k returns rc == 0 while
         overwriting sm[64 - k .. 63] with sig[0 .. k - 1], causing
         crypto_sign_open to reject (-1), while restoring orig_m makes it pass.
  3. Repaired temporary copy of Reference_Implementation/Ip (memmove in
     crypto_sign_open, memmove before signing in crypto_sign) passes all
     partial overlaps and in-place controls with exact recovery and rejects
     1-bit-corrupted signatures (-1).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler or OpenSSL headers).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import platform
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/UOV-R3"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"

CANDIDATE = "UOV-10"
SIGN_C_SHA256 = "a17c11cb832d875a050fad444387ce486a5c2b354c54ea7fe687515e0d7ebc5e"

TREES = (
    REF_ROOT,
    OPT_ROOT / "amd64",
    OPT_ROOT / "avx2",
    OPT_ROOT / "gfni",
    OPT_ROOT / "neon",
)
INSTANCES = (
    "Ip", "Is", "III", "V",
    "Ip_pkc", "Is_pkc", "III_pkc", "V_pkc",
    "Ip_pkc_skc", "Is_pkc_skc", "III_pkc_skc", "V_pkc_skc",
)
REF_SOURCES = (
    "parallel_matrix_op.c", "blas_matrix_ref.c", "fips202.c", "blas_matrix.c",
    "sign.c", "ov_keypair.c", "utils_prng.c", "ov_keypair_computation.c",
    "ov_publicmap.c", "utils_hash.c", "utils_randombytes.c", "aes128_4r_ffs.c",
    "utils.c", "ov.c",
)
AVX2_SOURCES = (
    "aes128_4r_ffs.c", "blas_matrix.c", "blas_matrix_avx2.c", "blas_matrix_ref.c",
    "blas_matrix_sse.c", "fips202.c", "gf16_tabs.c", "gf256_tabs.c", "ov.c",
    "ov_keypair.c", "ov_keypair_computation.c", "ov_publicmap.c",
    "parallel_matrix_op.c", "sign.c", "utils.c", "utils_hash.c",
    "utils_prng.c", "utils_randombytes.c", "x86aesni.c",
)

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "rng.h"

int main(int argc, char **argv) {
    int expect_repaired = (argc > 1 && strcmp(argv[1], "repaired") == 0);
    unsigned char seed[48];
    for (int i = 0; i < 48; ++i) seed[i] = (unsigned char)(0xA5u ^ (unsigned char)(i * 7));
    randombytes_init(seed, NULL, 256);

    unsigned char *pk = malloc(CRYPTO_PUBLICKEYBYTES);
    unsigned char *sk = malloc(CRYPTO_SECRETKEYBYTES);
    if (!pk || !sk) return 2;
    if (crypto_sign_keypair(pk, sk) != 0) return 3;

    const unsigned long long mlen = 64;
    unsigned char orig_m[64];
    for (unsigned long long i = 0; i < mlen; ++i) orig_m[i] = (unsigned char)(0x10u + i);

    const unsigned long long sm_cap = mlen + CRYPTO_BYTES + 256;
    unsigned char *sm_ref = malloc(sm_cap);
    unsigned char *buf = malloc(sm_cap + 256);
    unsigned char *rec = malloc(sm_cap);
    if (!sm_ref || !buf || !rec) return 2;

    unsigned long long smlen_ref = 0;
    if (crypto_sign(sm_ref, &smlen_ref, orig_m, mlen, sk) != 0) return 4;
    if (smlen_ref != mlen + CRYPTO_BYTES) return 4;

    /* Baseline disjoint control */
    unsigned long long out_mlen = 9999;
    if (crypto_sign_open(rec, &out_mlen, sm_ref, smlen_ref, pk) != 0 ||
        out_mlen != mlen || memcmp(rec, orig_m, mlen) != 0) return 5;

    /* Bad-signature rejection control */
    memcpy(buf, sm_ref, smlen_ref);
    buf[mlen] ^= 1;
    out_mlen = 9999;
    if (crypto_sign_open(rec, &out_mlen, buf, smlen_ref, pk) != -1) return 6;

    const unsigned long long ks[] = {1, 3, 7, 16, 31, 63};
    const size_t nks = sizeof(ks) / sizeof(ks[0]);

    /* 1. crypto_sign_open partial forward overlap m = sm + k */
    for (size_t ki = 0; ki < nks; ++ki) {
        unsigned long long k = ks[ki];
        memset(buf, 0xCC, sm_cap + 256);
        memcpy(buf, sm_ref, smlen_ref);
        out_mlen = 9999;
        int rc = crypto_sign_open(buf + k, &out_mlen, buf, smlen_ref, pk);
        if (rc != 0 || out_mlen != mlen) return 10;
        if (expect_repaired) {
            if (memcmp(buf + k, orig_m, mlen) != 0) return 11;
        } else {
            if (memcmp(buf + k, orig_m, mlen) == 0) return 12;
            for (unsigned long long i = 0; i < mlen; ++i) {
                if (buf[k + i] != orig_m[i % k]) return 13;
            }
        }
    }

    /* In-place m == sm (k = 0) open control */
    memset(buf, 0xCC, sm_cap + 256);
    memcpy(buf, sm_ref, smlen_ref);
    out_mlen = 9999;
    if (crypto_sign_open(buf, &out_mlen, buf, smlen_ref, pk) != 0 ||
        out_mlen != mlen || memcmp(buf, orig_m, mlen) != 0) return 14;

    /* 2. crypto_sign partial forward overlap m = sm + k */
    for (size_t ki = 0; ki < nks; ++ki) {
        unsigned long long k = ks[ki];
        randombytes_init(seed, NULL, 256);
        memset(buf, 0xCC, sm_cap + 256);
        memcpy(buf + k, orig_m, mlen);
        unsigned long long out_smlen = 0;
        int rc_s = crypto_sign(buf, &out_smlen, buf + k, mlen, sk);
        if (rc_s != 0 || out_smlen != mlen + CRYPTO_BYTES) return 20;
        if (expect_repaired) {
            out_mlen = 9999;
            if (crypto_sign_open(rec, &out_mlen, buf, out_smlen, pk) != 0 ||
                out_mlen != mlen || memcmp(rec, orig_m, mlen) != 0) return 21;
        } else {
            if (memcmp(buf + (mlen - k), buf + mlen, k) != 0) return 22;
            out_mlen = 9999;
            if (crypto_sign_open(rec, &out_mlen, buf, out_smlen, pk) != -1) return 23;
            memcpy(buf, orig_m, mlen);
            out_mlen = 9999;
            if (crypto_sign_open(rec, &out_mlen, buf, out_smlen, pk) != 0 ||
                out_mlen != mlen || memcmp(rec, orig_m, mlen) != 0) return 24;
        }
    }

    /* In-place m == sm (k = 0) sign control */
    memset(buf, 0xCC, sm_cap + 256);
    memcpy(buf, orig_m, mlen);
    unsigned long long out_smlen = 0;
    if (crypto_sign(buf, &out_smlen, buf, mlen, sk) != 0 ||
        out_smlen != mlen + CRYPTO_BYTES) return 25;
    out_mlen = 9999;
    if (crypto_sign_open(rec, &out_mlen, buf, out_smlen, pk) != 0 ||
        out_mlen != mlen || memcmp(rec, orig_m, mlen) != 0) return 26;

    free(rec); free(buf); free(sm_ref); free(sk); free(pk);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def host_has_avx2_aes(cc: str, work: Path) -> bool:
    if platform.machine().lower() not in ("x86_64", "amd64"):
        return False
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        low = cpuinfo.read_text(errors="ignore").lower()
        if not all(f in low for f in ("avx2", "aes", "pclmulqdq")):
            return False
    probe_c = work / "avx2_probe.c"
    probe_b = work / "avx2_probe"
    probe_c.write_text("#include <immintrin.h>\nint main(void){__m256i z=_mm256_setzero_si256();return _mm256_movemask_epi8(z);}\n")
    r = subprocess.run([cc, "-std=c99", "-mavx2", "-maes", "-mpclmul", str(probe_c), "-o", str(probe_b)], capture_output=True)
    return r.returncode == 0 and subprocess.run([str(probe_b)], capture_output=True).returncode == 0


def check_all_60_sign_c() -> dict:
    dirs = [tree / inst for tree in TREES for inst in INSTANCES]
    hashes = {sha256_file(d / "sign.c") for d in dirs if (d / "sign.c").is_file()}
    return {
        "directories": len(dirs),
        "all_60_sign_c_match_pinned_sha256": len(dirs) == 60 and hashes == {SIGN_C_SHA256},
        "sign_c_sha256": SIGN_C_SHA256,
    }


def patch_repaired_sign_c(src_path: Path, dst_path: Path) -> None:
    txt = src_path.read_text()
    old_sign = (
        "    int r = crypto_sign_signature(sm + mlen, smlen, m, mlen, sk);\n\n"
        "    memmove( sm, m, mlen );\n"
        "    smlen[0] = mlen + OV_SIGNATUREBYTES;\n\n"
        "    return r;"
    )
    new_sign = (
        "    if (mlen > 0) memmove( sm, m, mlen );\n"
        "    int r = crypto_sign_signature(sm + mlen, smlen, sm, mlen, sk);\n"
        "    if (r == 0) { smlen[0] = mlen + OV_SIGNATUREBYTES; } else { smlen[0] = 0; }\n"
        "    return r;"
    )
    old_open = (
        "      for(i = 0; i < *mlen; ++i)\n"
        "        m[i] = sm[i];"
    )
    new_open = "      if (*mlen > 0) memmove(m, sm, *mlen);"
    assert txt.count(old_sign) == 1 and txt.count(old_open) == 1
    dst_path.write_text(txt.replace(old_sign, new_sign, 1).replace(old_open, new_open, 1))


def build_and_run_one(cc: str, work: Path, driver_c: Path, label: str, src_dir: Path,
                      sources: tuple[str, ...], extra_flags: list[str], repaired: bool = False) -> tuple[str, bool]:
    nistkat = REF_ROOT / "nistkat"
    out_bin = work / f"bin_{label.replace('/', '_')}"
    src_paths = []
    for s in sources:
        if repaired and s == "sign.c":
            rep_c = work / f"repaired_{label.replace('/', '_')}_sign.c"
            patch_repaired_sign_c(src_dir / s, rep_c)
            src_paths.append(str(rep_c))
        else:
            src_paths.append(str(src_dir / s))
    cmd = [
        cc, "-O2", "-std=c99", "-D_NIST_KAT_", *extra_flags,
        f"-I{src_dir}", f"-I{nistkat}",
        str(driver_c), *src_paths, str(nistkat / "rng.c"),
        "-lcrypto", "-o", str(out_bin),
    ]
    subprocess.run(cmd, check=True, capture_output=True)
    run_cmd = [str(out_bin), "repaired"] if repaired else [str(out_bin)]
    r = subprocess.run(run_cmd, capture_output=True, text=True)
    return label, (r.returncode == 0)


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce UOV-10 overlapping-buffer silent corruption")
    ap.add_argument("--json", action="store_true", help="Print JSON summary")
    ap.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        print("SKIP: no C compiler found")
        return 77

    t0 = time.monotonic()
    src_check = check_all_60_sign_c()
    assert src_check["all_60_sign_c_match_pinned_sha256"], src_check

    with tempfile.TemporaryDirectory(prefix="uov10_") as td:
        work = Path(td)
        # Check OpenSSL headers
        ssl_c = work / "ssl_probe.c"
        ssl_c.write_text("#include <openssl/evp.h>\nint main(void){return 0;}\n")
        if subprocess.run([cc, str(ssl_c), "-lcrypto", "-o", str(work / "ssl_probe")], capture_output=True).returncode != 0:
            print("SKIP: OpenSSL development headers/libcrypto unavailable")
            return 77

        driver_c = work / "driver.c"
        driver_c.write_text(DRIVER_C)
        has_avx2 = host_has_avx2_aes(cc, work)

        jobs = []
        for inst in INSTANCES:
            jobs.append((f"ref/{inst}", REF_ROOT / inst, REF_SOURCES, [], False))
        if has_avx2:
            for inst in INSTANCES:
                jobs.append((f"avx2/{inst}", OPT_ROOT / "avx2" / inst, AVX2_SOURCES, ["-mavx2", "-maes", "-mpclmul"], False))
        jobs.append(("repaired/ref/Ip", REF_ROOT / "Ip", REF_SOURCES, [], True))

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(build_and_run_one, cc, work, driver_c, *j) for j in jobs]
            results = dict(f.result() for f in futs)

    ref_passed = sum(1 for inst in INSTANCES if results.get(f"ref/{inst}"))
    avx2_passed = sum(1 for inst in INSTANCES if results.get(f"avx2/{inst}"))
    repaired_passed = bool(results.get("repaired/ref/Ip"))
    all_ok = (
        src_check["all_60_sign_c_match_pinned_sha256"]
        and ref_passed == len(INSTANCES)
        and (not has_avx2 or avx2_passed == len(INSTANCES))
        and repaired_passed
    )
    summary = {
        "candidate": CANDIDATE,
        "status": "PASS" if all_ok else "FAIL",
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "source_check": src_check,
        "ref_builds_confirmed": f"{ref_passed}/{len(INSTANCES)}",
        "avx2_tested": has_avx2,
        "avx2_builds_confirmed": f"{avx2_passed}/{len(INSTANCES)}" if has_avx2 else "SKIP",
        "repaired_control_passed": repaired_passed,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"{summary['status']} {CANDIDATE}: 60/60 sign.c pinned, "
            f"ref={summary['ref_builds_confirmed']}, avx2={summary['avx2_builds_confirmed']}, "
            f"repaired_control={repaired_passed} ({summary['elapsed_seconds']}s)"
        )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
