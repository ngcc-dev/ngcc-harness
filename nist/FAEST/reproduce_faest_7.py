#!/usr/bin/env python3
"""FAEST-7: AVX2/AArch64 crypto_sign ignores faest_sign failure and returns 0
with unwritten signature bytes.

Checks:
  1. Pinned SHA-256 hashes across all 24 AVX2 and AArch64 directories for
     api.hpp, faest.inc, vole_commit.hpp, and faest_keys.inc.
  2. Unmodified Additional_Implementations/avx2/faest_128f built in a temporary
     directory (-std=c++23 -O2 -march=haswell -maes -mpclmul -DNDEBUG) with
     -Wl,--wrap=aligned_alloc and sm prefilled with 0xA5 canary bytes:
       - healthy allocator control: crypto_sign returns 0, crypto_sign_open 0;
       - forced NULL on each of the 7 aligned_alloc calls in
         vole_commit_data<P, false>::alloc() (k = 1..7): crypto_sign returns 0
         with *smlen == mlen + CRYPTO_BYTES while all CRYPTO_BYTES signature
         bytes at sm + mlen remain untouched 0xA5 (crypto_sign_open returns -1);
       - out-of-domain secret key ((sk[16] & 3) == 3) with healthy allocator:
         unmodified crypto_sign returns 0 with non-verifying output (because
         secret_key::unpack returns {} == valid expected<secret_key> rather than
         std::unexpected), and with std::unexpected fixed in faest_keys.inc
         alone unmodified api.hpp likewise returns 0 with all CRYPTO_BYTES
         signature bytes untouched 0xA5.
  3. Repaired temporary copy (checking faest_sign in api.hpp and returning
     std::unexpected in faest_keys.inc): returns -1 on all 7 allocation
     failures and on the out-of-domain secret key, and 0 on the healthy path.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
SUBMISSION = HERE / "submission/nist_submission_round3"
AVX2_ROOT = SUBMISSION / "Additional_Implementations/avx2"
AARCH64_ROOT = SUBMISSION / "Additional_Implementations/aarch64"
AVX2_128F = AVX2_ROOT / "faest_128f"
REF_128F = SUBMISSION / "Reference_Implementation/faest_128f"
CANDIDATE = "FAEST-7"
JOBS = 8
TIMEOUT = 120
MLEN = 16
CRYPTO_BYTES = 5170

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

HOST_FLAGS = {
    "avx", "avx2", "bmi1", "bmi2", "fma", "movbe", "abm", "popcnt",
    "f16c", "rdrand", "fsgsbase", "aes", "pclmulqdq",
}

PINNED_SHA256 = {
    "Additional_Implementations/avx2/*/api.hpp":
        "907d80abf9cfec2868225820e34b2c4828f7dcde3a896724ac0fb4aba85f76da",
    "Additional_Implementations/avx2/*/faest.inc":
        "58086c874ca32b3f253a22869996166b82e737eb27b4a7c2bef6de3e8ec009fe",
    "Additional_Implementations/avx2/*/vole_commit.hpp":
        "836b6737f4dd5a57b3f18d8b4c017b1359feaf3cd3973df302cf88af4df2c813",
    "Additional_Implementations/avx2/*/faest_keys.inc":
        "1eb042e9142fc0a72bd0b18757cf1494c9f61c130d2043266d4642d4b178c9d6",
    "Additional_Implementations/aarch64/*/api.hpp":
        "907d80abf9cfec2868225820e34b2c4828f7dcde3a896724ac0fb4aba85f76da",
    "Additional_Implementations/aarch64/*/faest.inc":
        "58086c874ca32b3f253a22869996166b82e737eb27b4a7c2bef6de3e8ec009fe",
    "Additional_Implementations/aarch64/*/vole_commit.hpp":
        "836b6737f4dd5a57b3f18d8b4c017b1359feaf3cd3973df302cf88af4df2c813",
    "Additional_Implementations/aarch64/*/faest_keys.inc":
        "1eb042e9142fc0a72bd0b18757cf1494c9f61c130d2043266d4642d4b178c9d6",
    "Reference_Implementation/faest_128f/crypto_sign.c":
        "8027cf72b17c85ab5bb964644897aed8d2e86e08d446a627d721428dfc460c0a",
}

CXX23_PROBE = """\
int main() { [[assume(true)]]; return 0; }
"""

KEYS_UNPACK_OLD = """\
    if (faest_compute_witness(&unpacked))
        return unpacked;
    else
        return {};"""

KEYS_UNPACK_NEW = """\
    if (faest_compute_witness(&unpacked))
        return unpacked;
    else
        return std::unexpected(std::monostate{});"""

API_SIGN_OLD = """\
        *smlen = mlen + FAEST_SIGNATURE_BYTES<P>;
        memmove(sm, m, mlen);

        uint8_t random_seed[P::secpar_bytes];
        rand_bytes(random_seed, sizeof(random_seed));
        faest_sign<P>(sm + mlen, sm, mlen, sk, random_seed, sizeof(random_seed));
        return 0;"""

API_SIGN_NEW = """\
        uint8_t random_seed[P::secpar_bytes];
        rand_bytes(random_seed, sizeof(random_seed));
        memmove(sm, m, mlen);
        if (!faest_sign<P>(sm + mlen, sm, mlen, sk, random_seed, sizeof(random_seed)))
            return -1;
        *smlen = mlen + FAEST_SIGNATURE_BYTES<P>;
        return 0;"""

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

static uint64_t rng_state = UINT64_C(0xFAE5700700000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

static int fail_on_call = -1;
static int call_idx = 0;
extern void* __real_aligned_alloc(size_t alignment, size_t size);
void* __wrap_aligned_alloc(size_t alignment, size_t size) {
  int cur = ++call_idx;
  if (fail_on_call == cur) return NULL;
  return __real_aligned_alloc(alignment, size);
}

static size_t count_canary(const unsigned char* p, size_t n, unsigned char c) {
  size_t hits = 0;
  for (size_t i = 0; i < n; i++) if (p[i] == c) hits++;
  return hits;
}

int main(void) {
  enum { MLEN = 16 };
  const unsigned char msg[MLEN] = "FAEST-7 API test";
  unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pk, sk) != 0) return 2;

  unsigned char* sm = malloc(MLEN + CRYPTO_BYTES);
  unsigned char* m2 = malloc(MLEN + CRYPTO_BYTES);
  if (!sm || !m2) return 3;

  /* 1. Healthy allocator control. */
  fail_on_call = -1;
  call_idx = 0;
  unsigned long long smlen = 0, mlen = 0;
  memset(sm, 0xA5, MLEN + CRYPTO_BYTES);
  int healthy_sign_rc = crypto_sign(sm, &smlen, msg, MLEN, sk);
  int sign_total_allocs = call_idx;
  int healthy_open_rc = -99, healthy_msg_ok = 0;
  if (healthy_sign_rc == 0 && smlen == MLEN + CRYPTO_BYTES) {
    healthy_open_rc = crypto_sign_open(m2, &mlen, sm, smlen, pk);
    healthy_msg_ok = (healthy_open_rc == 0 && mlen == MLEN && memcmp(m2, msg, MLEN) == 0);
  }
  printf("healthy_sign_rc=%d\nhealthy_open_rc=%d\nhealthy_msg_ok=%d\nsign_total_allocs=%d\n",
         healthy_sign_rc, healthy_open_rc, healthy_msg_ok, sign_total_allocs);

  /* 2. Forced NULL on each of the 7 aligned_alloc calls in vole_commit_data::alloc. */
  for (int k = 1; k <= 7; k++) {
    fail_on_call = k;
    call_idx = 0;
    smlen = 0xDEADBEEFULL;
    memset(sm, 0xA5, MLEN + CRYPTO_BYTES);
    int rc = crypto_sign(sm, &smlen, msg, MLEN, sk);
    size_t canary_bytes = count_canary(sm + MLEN, CRYPTO_BYTES, 0xA5);
    fail_on_call = -1;
    int open_rc = crypto_sign_open(m2, &mlen, sm, MLEN + CRYPTO_BYTES, pk);
    printf("oom_%d_sign_rc=%d\noom_%d_smlen=%llu\noom_%d_canary_bytes=%zu\noom_%d_open_rc=%d\n",
           k, rc, k, smlen, k, canary_bytes, k, open_rc);
  }

  /* 3. Out-of-domain secret key ((sk[16] & 3) == 3) with healthy allocator. */
  unsigned char bad_sk[CRYPTO_SECRETKEYBYTES];
  memcpy(bad_sk, sk, sizeof(sk));
  bad_sk[16] |= 0x03;
  fail_on_call = -1;
  call_idx = 0;
  smlen = 0xDEADBEEFULL;
  memset(sm, 0xA5, MLEN + CRYPTO_BYTES);
  int badsk_sign_rc = crypto_sign(sm, &smlen, msg, MLEN, bad_sk);
  size_t badsk_canary_bytes = count_canary(sm + MLEN, CRYPTO_BYTES, 0xA5);
  int badsk_open_rc = crypto_sign_open(m2, &mlen, sm, MLEN + CRYPTO_BYTES, pk);
  printf("badsk_sign_rc=%d\nbadsk_smlen=%llu\nbadsk_canary_bytes=%zu\nbadsk_open_rc=%d\n",
         badsk_sign_rc, smlen, badsk_canary_bytes, badsk_open_rc);

  free(sm);
  free(m2);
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
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def host_flags() -> set[str]:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("flags"):
                return set(line.split(":", 1)[1].split())
    except OSError:
        pass
    return set()


def check_sources() -> tuple[dict[str, bool], dict[str, str]]:
    checks: dict[str, bool] = {}
    hashes: dict[str, str] = {}

    pinned_ok = True
    for pattern, expected in PINNED_SHA256.items():
        if "/*/" in pattern:
            prefix, rel = pattern.split("/*/")
            seen = set()
            for s in SETS:
                h_val = sha256(SUBMISSION / prefix / s / rel)
                seen.add(h_val)
                if h_val != expected:
                    pinned_ok = False
            hashes[pattern] = next(iter(seen)) if len(seen) == 1 else "MISMATCH"
        else:
            actual = sha256(SUBMISSION / pattern)
            hashes[pattern] = actual
            if actual != expected:
                pinned_ok = False
    checks["pinned_sources_across_24_dirs"] = pinned_ok

    api_lines = (AVX2_128F / "api.hpp").read_text().splitlines()
    inc_lines = (AVX2_128F / "faest.inc").read_text().splitlines()
    vole_txt = (AVX2_128F / "vole_commit.hpp").read_text()
    ref_sign = (REF_128F / "crypto_sign.c").read_text().splitlines()

    checks["source_api_hpp_discards_faest_sign_bool_and_returns_0"] = (
        api_lines[59].strip() == "faest_sign<P>(sm + mlen, sm, mlen, sk, random_seed, sizeof(random_seed));"
        and api_lines[60].strip() == "return 0;"
    )
    checks["source_faest_inc_returns_false_on_unpack_or_alloc_error"] = (
        "if (!faest_unpack_sk_and_get_pubkey<P>(pk_packed, sk_packed, &sk))" in inc_lines[34]
        and inc_lines[35].strip() == "return false;"
        and inc_lines[79].strip() == "if (!vole_com_data_e)"
        and inc_lines[80].strip() == "return false;"
        and "constexpr auto ERROR = std::unexpected(std::monostate{});" in vole_txt
    )
    checks["source_reference_crypto_sign_forwards_return_code"] = (
        ref_sign[28].strip() == "return faest_128f_sign(sk, sm, mlen, sm + mlen, &signature_len);"
    )
    return checks, hashes


def build_avx2_variant(gcc: str, gxx: str, src_dir: Path, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    drv = out_dir / "driver.c"
    drv.write_text(DRIVER_C)
    arch = ["-O2", "-march=haswell", "-maes", "-mpclmul", "-DNDEBUG"]
    cpp = [f"-I{src_dir}", f"-I{src_dir / 'sha3'}", "-DHAVE_OPENSSL"]

    cxx_names = (
        "api.cpp", "aes.cpp", "crt_constants_128f.cpp",
        "polynomials_constants.cpp", "vector_com.cpp",
    )
    jobs: list[tuple[list[str], Path]] = []
    for name in cxx_names:
        s = src_dir / name
        obj = out_dir / f"cxx_{s.stem}.o"
        jobs.append(([gxx, *arch, "-std=c++23", *cpp, "-c", str(s), "-o", str(obj)], obj))
    for s in [src_dir / "randomness_randombytes.c", drv, *sorted((src_dir / "sha3").glob("*.c"))]:
        obj = out_dir / f"c_{s.stem}.o"
        jobs.append(([gcc, *arch, "-std=gnu2x", *cpp, "-c", str(s), "-o", str(obj)], obj))
    for s in sorted((src_dir / "sha3").glob("*.s")):
        obj = out_dir / f"s_{s.stem}.o"
        jobs.append(([gcc, "-c", str(s), "-o", str(obj)], obj))

    def one(job):
        cmd, _ = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-4:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, jobs))

    exe = out_dir / "witness"
    link = run(
        [gxx, *[str(obj) for _, obj in jobs], "-o", str(exe),
         "-no-pie", "-Wl,--wrap=aligned_alloc"],
        timeout=TIMEOUT,
    )
    if link.returncode != 0:
        raise RuntimeError(f"link failed:\n{link.stderr[-1500:]}")
    return exe


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Verifies pinned api.hpp, faest.inc, vole_commit.hpp, and "
            "faest_keys.inc across all 24 AVX2 and AArch64 directories, then "
            "demonstrates on unmodified AVX2 faest_128f that forced NULL on any "
            "of the 7 vole_commit_data::alloc aligned_alloc calls makes "
            "crypto_sign return 0 with *smlen == mlen + CRYPTO_BYTES while all "
            "5170 signature bytes remain untouched 0xA5 canary bytes, and that "
            "an out-of-domain secret key ((sk[16] & 3) == 3) likewise returns 0 "
            "(emitting uninitialized-key bytes unmodified, or untouched 0xA5 "
            "canary bytes once secret_key::unpack returns std::unexpected); a "
            "repaired temporary copy returns -1 on all failure paths and 0 on "
            "the healthy path."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        gcc, gxx = shutil.which("gcc"), shutil.which("g++")
        if gcc is None or gxx is None:
            raise Skip("gcc and g++ are required")
        missing = sorted(HOST_FLAGS - host_flags())
        if missing:
            raise Skip("host CPU lacks " + " ".join(missing))

        s_checks, hashes = check_sources()
        checks = result["checks"]
        measurements = result["measurements"]
        assert isinstance(checks, dict) and isinstance(measurements, dict)
        checks.update(s_checks)
        result["source_sha256"] = hashes

        with tempfile.TemporaryDirectory(prefix="faest_7_") as td:
            tmp = Path(td)
            (tmp / "cx.cpp").write_text(CXX23_PROBE)
            if run([gxx, "-std=c++23", "-Werror", "-c", str(tmp / "cx.cpp"),
                    "-o", str(tmp / "cx.o")]).returncode != 0:
                raise Skip("g++ does not support -std=c++23")
            wp = tmp / "wp.c"
            wp.write_text(
                "void foo(void){}\nextern void __real_foo(void);\n"
                "void __wrap_foo(void){__real_foo();}\nint main(void){foo();return 0;}\n"
            )
            if run([gcc, str(wp), "-Wl,--wrap=foo", "-o", str(tmp / "wp")]).returncode != 0:
                raise Skip("linker does not support -Wl,--wrap")

            # 1) Unmodified submitted AVX2 faest_128f.
            exe_unmod = build_avx2_variant(gcc, gxx, AVX2_128F, tmp / "build_unmod")
            res_unmod = run([str(exe_unmod)], timeout=TIMEOUT)
            if res_unmod.returncode != 0:
                raise RuntimeError(f"unmodified witness failed: {res_unmod.stderr}")
            kv_unmod = parse_kv(res_unmod.stdout)

            # 2) Isolated unpack fix (std::unexpected in faest_keys.inc, unmodified api.hpp):
            #    isolates faest.inc:35-36 -> api.hpp:60 returning 0 with 5170 untouched 0xA5 bytes.
            unpack_only_dir = tmp / "src_unpack_only"
            shutil.copytree(AVX2_128F, unpack_only_dir)
            keys_txt = (unpack_only_dir / "faest_keys.inc").read_text()
            if KEYS_UNPACK_OLD not in keys_txt:
                raise RuntimeError("expected faest_keys.inc snippet missing")
            (unpack_only_dir / "faest_keys.inc").write_text(
                keys_txt.replace(KEYS_UNPACK_OLD, KEYS_UNPACK_NEW)
            )
            exe_unpack = build_avx2_variant(gcc, gxx, unpack_only_dir, tmp / "build_unpack_only")
            res_unpack = run([str(exe_unpack)], timeout=TIMEOUT)
            if res_unpack.returncode != 0:
                raise RuntimeError(f"unpack-only witness failed: {res_unpack.stderr}")
            kv_unpack = parse_kv(res_unpack.stdout)

            # 3) Full repair (api.hpp checks faest_sign + faest_keys.inc returns std::unexpected).
            repaired_dir = tmp / "src_repaired"
            shutil.copytree(unpack_only_dir, repaired_dir)
            api_txt = (repaired_dir / "api.hpp").read_text()
            if API_SIGN_OLD not in api_txt:
                raise RuntimeError("expected api.hpp snippet missing")
            (repaired_dir / "api.hpp").write_text(
                api_txt.replace(API_SIGN_OLD, API_SIGN_NEW, 1)
            )
            exe_fix = build_avx2_variant(gcc, gxx, repaired_dir, tmp / "build_repaired")
            res_fix = run([str(exe_fix)], timeout=TIMEOUT)
            if res_fix.returncode != 0:
                raise RuntimeError(f"repaired control failed: {res_fix.stderr}")
            kv_fix = parse_kv(res_fix.stdout)

        wanted_smlen = str(MLEN + CRYPTO_BYTES)
        wanted_canary = str(CRYPTO_BYTES)

        checks["control_healthy_alloc_signs_and_verifies"] = (
            kv_unmod.get("healthy_sign_rc") == "0"
            and kv_unmod.get("healthy_open_rc") == "0"
            and kv_unmod.get("healthy_msg_ok") == "1"
        )
        checks["unmodified_oom_k1_to_7_returns_0_with_untouched_canary_sig"] = all(
            kv_unmod.get(f"oom_{k}_sign_rc") == "0"
            and kv_unmod.get(f"oom_{k}_smlen") == wanted_smlen
            and kv_unmod.get(f"oom_{k}_canary_bytes") == wanted_canary
            and kv_unmod.get(f"oom_{k}_open_rc") == "-1"
            for k in range(1, 8)
        )
        checks["unmodified_bad_sk_returns_0_and_fails_open"] = (
            kv_unmod.get("badsk_sign_rc") == "0"
            and kv_unmod.get("badsk_smlen") == wanted_smlen
            and kv_unmod.get("badsk_open_rc") == "-1"
        )
        checks["unmodified_api_hpp_with_fixed_unpack_returns_0_and_untouched_canary_on_bad_sk"] = (
            kv_unpack.get("badsk_sign_rc") == "0"
            and kv_unpack.get("badsk_smlen") == wanted_smlen
            and kv_unpack.get("badsk_canary_bytes") == wanted_canary
            and kv_unpack.get("badsk_open_rc") == "-1"
        )
        checks["control_repaired_returns_minus1_on_all_failures_and_0_on_healthy"] = (
            kv_fix.get("healthy_sign_rc") == "0"
            and kv_fix.get("healthy_open_rc") == "0"
            and kv_fix.get("healthy_msg_ok") == "1"
            and all(
                kv_fix.get(f"oom_{k}_sign_rc") == "-1"
                and kv_fix.get(f"oom_{k}_canary_bytes") == wanted_canary
                for k in range(1, 8)
            )
            and kv_fix.get("badsk_sign_rc") == "-1"
            and kv_fix.get("badsk_canary_bytes") == wanted_canary
        )

        measurements["unmodified"] = {k: int(v) for k, v in kv_unmod.items()}
        measurements["unpack_fixed_api_unmodified_badsk"] = {
            k: int(v) for k, v in kv_unpack.items() if k.startswith("badsk_")
        }
        measurements["repaired_control"] = {k: int(v) for k, v in kv_fix.items()}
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
