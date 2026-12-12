#!/usr/bin/env python3
"""SDitH-7: generator/sign.c uses overlapping memcpy and overwrites the
signature before verification when m overlaps sm.

Checks:
  1. All 24 Reference_Implementation and Optimized_Implementation parameter
     directories contain the byte-identical generator/sign.c (pinned SHA-256).
  2. Unmodified Reference_Implementation/cat1_fast compiled in a temporary
     directory:
       - disjoint m and sm control: 16/16 honest signatures accepted (rc == 0);
       - partial overlap m = buf + offset for offset in {1, 32, 64} with
         mlen = 128: 16/16 honest signatures rejected (rc != 0) because
         memcpy(m, sm, *mlen) overwrites sm + *mlen before sdith_verify runs;
       - linker --wrap=memcpy check on in-place sm == m calls to crypto_sign and
         crypto_sign_open: records 2/2 overlapping memcpy(dst == src, len == 128)
         invocations (C11 7.24.2.1 undefined behavior).
  3. Repaired temporary copy of generator/sign.c (verifying sm in place before
     copying with memmove on success, returning -1 on failure, and using memmove
     in crypto_sign): accepts 16/16 partial-overlap and in-place honest
     signatures, rejects 16/16 1-bit-corrupted signatures with rc == -1 without
     modifying m or *mlen, and triggers 0 overlapping memcpy calls.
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
PKG = HERE / "submission/submission_package"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"
CAT1_FAST = REF_ROOT / "cat1_fast"
CANDIDATE = "SDitH-7"
JOBS = 8
TIMEOUT = 120

SETS = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

SIGN_C_SHA256 = "63a64f85f628c254551936fa246d2a81e79932c0e4397a4e6390995430b2c76b"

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

REPAIRED_SIGN_OLD_1 = """\
  *smlen = CRYPTO_BYTES + mlen;
  memcpy(sm, m, mlen);
  sdith_sign(&SIGNATURE_PARAMS, sm + mlen, m, mlen, sk, entropy, tmp_space);"""

REPAIRED_SIGN_NEW_1 = """\
  *smlen = CRYPTO_BYTES + mlen;
  memmove(sm, m, mlen);
  sdith_sign(&SIGNATURE_PARAMS, sm + mlen, sm, mlen, sk, entropy, tmp_space);"""

REPAIRED_SIGN_OLD_2 = """\
  *mlen = smlen - CRYPTO_BYTES;
  memcpy(m, sm, *mlen);
  uint8_t res = sdith_verify(&SIGNATURE_PARAMS, sm + *mlen, m, *mlen, pk, tmp_space);
  free(tmp_space);  // verify touches only public data, nothing to wipe
  return !res;"""

REPAIRED_SIGN_NEW_2 = """\
  unsigned long long msg_len = smlen - CRYPTO_BYTES;
  uint8_t res = sdith_verify(&SIGNATURE_PARAMS, sm + msg_len, sm, msg_len, pk, tmp_space);
  free(tmp_space);
  if (!res) return -1;
  *mlen = msg_len;
  memmove(m, sm, msg_len);
  return 0;"""

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

static uint64_t rng_state = UINT64_C(0x5D17000700000001);
int randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
  return 0;
}

#ifdef WRAP_MEMCPY
static uintptr_t api_watch_lo = 0, api_watch_hi = 0;
static unsigned int api_overlap_calls = 0;
static unsigned int exact_same_128_calls = 0;
extern void* __real_memcpy(void* dst, const void* src, size_t n);
void* __wrap_memcpy(void* dst, const void* src, size_t n) {
  if (n > 0) {
    uintptr_t d = (uintptr_t)dst;
    uintptr_t s = (uintptr_t)src;
    if ((d <= s && s < d + n) || (s <= d && d < s + n)) {
      if (d >= api_watch_lo && d < api_watch_hi && s >= api_watch_lo && s < api_watch_hi) {
        api_overlap_calls++;
        if (d == s && n == 128) exact_same_128_calls++;
      }
      return memmove(dst, src, n);
    }
  }
  return __real_memcpy(dst, src, n);
}
#endif

int main(void) {
  enum { TRIALS = 16, MLEN = 128 };
  unsigned char pk[CRYPTO_PUBLICKEYBYTES];
  unsigned char sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pk, sk) != 0) return 2;

  unsigned char msgs[TRIALS][MLEN];
  unsigned char sms[TRIALS][MLEN + CRYPTO_BYTES];
  unsigned long long smlens[TRIALS];

  for (int t = 0; t < TRIALS; t++) {
    for (int i = 0; i < MLEN; i++) {
      msgs[t][i] = (unsigned char)((t * 37 + i * 13 + 7) & 0xff);
    }
    if (crypto_sign(sms[t], &smlens[t], msgs[t], MLEN, sk) != 0) return 3;
    if (smlens[t] != MLEN + CRYPTO_BYTES) return 4;
  }

  /* 1. Disjoint control. */
  int disjoint_accept = 0;
  for (int t = 0; t < TRIALS; t++) {
    unsigned char out[MLEN + CRYPTO_BYTES];
    unsigned long long outlen = 0;
    memset(out, 0xCC, sizeof(out));
    int rc = crypto_sign_open(out, &outlen, sms[t], smlens[t], pk);
    if (rc == 0 && outlen == MLEN && memcmp(out, msgs[t], MLEN) == 0) {
      disjoint_accept++;
    }
  }
  printf("disjoint_accept=%d\n", disjoint_accept);

  /* 2. Partial overlap m = buf + offset for offset in {1, 32, 64}. */
  const int offsets[3] = {1, 32, 64};
  for (int oi = 0; oi < 3; oi++) {
    int off = offsets[oi];
    int accepted = 0, rejected = 0, first_rc = 0, unauth_written = 0;
    for (int t = 0; t < TRIALS; t++) {
      unsigned char buf[MLEN + CRYPTO_BYTES + 128];
      memset(buf, 0xAA, sizeof(buf));
      memcpy(buf, sms[t], smlens[t]);
      unsigned long long outlen = 0xDEADBEEFULL;
      int rc = crypto_sign_open(buf + off, &outlen, buf, smlens[t], pk);
      if (t == 0) first_rc = rc;
      if (rc == 0 && outlen == MLEN && memcmp(buf + off, msgs[t], MLEN) == 0) {
        accepted++;
      } else if (rc != 0) {
        rejected++;
        if (outlen == MLEN) unauth_written++;
      }
    }
    printf("offset_%d_accepted=%d\noffset_%d_rejected=%d\noffset_%d_first_rc=%d\noffset_%d_mlen_clobbered_on_reject=%d\n",
           off, accepted, off, rejected, off, first_rc, off, unauth_written);
  }

  /* 3. Corrupted-signature rejection check (disjoint buffer prefilled with 0x55). */
  int corrupt_rejected_minus1 = 0, corrupt_untouched_m = 0;
  for (int t = 0; t < TRIALS; t++) {
    unsigned char bad_sm[MLEN + CRYPTO_BYTES];
    memcpy(bad_sm, sms[t], smlens[t]);
    bad_sm[MLEN + (t % CRYPTO_BYTES)] ^= 0x01;
    unsigned char out[MLEN + CRYPTO_BYTES];
    memset(out, 0x55, sizeof(out));
    unsigned long long outlen = 0x77777777ULL;
    int rc = crypto_sign_open(out, &outlen, bad_sm, smlens[t], pk);
    if (rc == -1) corrupt_rejected_minus1++;
    int untouched = (outlen == 0x77777777ULL);
    for (int i = 0; i < MLEN; i++) if (out[i] != 0x55) untouched = 0;
    if (untouched) corrupt_untouched_m++;
  }
  printf("corrupt_rejected_minus1=%d\ncorrupt_untouched_m=%d\n",
         corrupt_rejected_minus1, corrupt_untouched_m);

#ifdef WRAP_MEMCPY
  /* 4. In-place sm == m overlap measurement for crypto_sign and crypto_sign_open. */
  unsigned char inplace[MLEN + CRYPTO_BYTES];
  memcpy(inplace, msgs[0], MLEN);
  api_watch_lo = (uintptr_t)inplace;
  api_watch_hi = (uintptr_t)(inplace + sizeof(inplace));
  api_overlap_calls = 0;
  exact_same_128_calls = 0;
  unsigned long long inplace_smlen = 0, inplace_mlen = 0;
  int inplace_sign_rc = crypto_sign(inplace, &inplace_smlen, inplace, MLEN, sk);
  int inplace_open_rc = crypto_sign_open(inplace, &inplace_mlen, inplace, inplace_smlen, pk);
  api_watch_lo = api_watch_hi = 0;
  int inplace_msg_ok = (inplace_open_rc == 0 && inplace_mlen == MLEN &&
                        memcmp(inplace, msgs[0], MLEN) == 0);
  printf("inplace_sign_rc=%d\ninplace_open_rc=%d\ninplace_msg_ok=%d\n",
         inplace_sign_rc, inplace_open_rc, inplace_msg_ok);
  printf("wrap_overlap_calls=%u\nwrap_exact_same_128_calls=%u\n",
         api_overlap_calls, exact_same_128_calls);
#endif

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


def compile_common_objects(gcc: str, tmp: Path) -> list[Path]:
    obj_dir = tmp / "common_objs"
    obj_dir.mkdir()
    flags = [
        "-O2", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
        f"-I{CAT1_FAST / 'src'}",
        f"-I{CAT1_FAST / 'generator'}",
        f"-I{CAT1_FAST / 'lib/aes'}",
        f"-I{CAT1_FAST / 'lib/sha3'}",
        f"-I{CAT1_FAST / 'lib/sha3/opt64'}",
    ]
    jobs = []
    for rel in LIB_SRCS:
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
                  sign_c: Path, wrap_memcpy: bool) -> Path:
    out = tmp / name
    out.mkdir()
    inc = [
        "-O2", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
        f"-I{CAT1_FAST / 'src'}",
        f"-I{CAT1_FAST / 'generator'}",
    ]
    sign_flags = [*inc]
    drv_flags = [*inc]
    link_flags = ["-lm"]
    if wrap_memcpy:
        sign_flags.append("-fno-builtin-memcpy")
        drv_flags.extend(["-DWRAP_MEMCPY", "-fno-builtin-memcpy"])
        link_flags.append("-Wl,--wrap=memcpy")

    sign_obj = out / "sign.o"
    drv_src = out / "driver.c"
    drv_src.write_text(DRIVER_C)
    drv_obj = out / "driver.o"

    for cmd in (
        [gcc, *sign_flags, "-c", str(sign_c), "-o", str(sign_obj)],
        [gcc, *drv_flags, "-c", str(drv_src), "-o", str(drv_obj)],
    ):
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed ({name}):\n{res.stderr[-1500:]}")

    exe = out / "driver"
    link = run([gcc, *map(str, common_objs), str(sign_obj), str(drv_obj),
                "-o", str(exe), *link_flags], timeout=TIMEOUT)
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
            "Verifies byte-identical generator/sign.c across all 24 Reference and "
            "Optimized directories, then demonstrates on unmodified Reference "
            "cat1_fast that partial overlap m = sm + offset (offset in {1, 32, 64}, "
            "mlen = 128) rejects 16/16 honest signatures by overwriting sm + mlen "
            "before sdith_verify runs, and that in-place sm == m calls invoke "
            "2/2 overlapping memcpy(dst == src, 128) calls; a repaired temporary "
            "copy accepts 16/16 partial-overlap and in-place calls and triggers 0 "
            "overlapping memcpy calls."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        gcc = shutil.which("gcc")
        if gcc is None:
            raise Skip("gcc is required")

        checks = result["checks"]
        measurements = result["measurements"]
        hashes = result["source_sha256"]
        assert isinstance(checks, dict) and isinstance(measurements, dict) and isinstance(hashes, dict)

        all_24_match = True
        for tree_name, root in (("Reference_Implementation", REF_ROOT),
                                ("Optimized_Implementation", OPT_ROOT)):
            for s in SETS:
                h_val = sha256(root / s / "generator/sign.c")
                if h_val != SIGN_C_SHA256:
                    all_24_match = False
            hashes[f"{tree_name}/*/generator/sign.c"] = (
                SIGN_C_SHA256 if all_24_match else "MISMATCH"
            )
        checks["pinned_sign_c_across_24_dirs"] = all_24_match

        sign_lines = (CAT1_FAST / "generator/sign.c").read_text().splitlines()
        checks["source_sign_c_uses_memcpy_before_verify"] = (
            sign_lines[43].strip() == "memcpy(sm, m, mlen);"
            and sign_lines[59].strip() == "memcpy(m, sm, *mlen);"
            and "sdith_verify(&SIGNATURE_PARAMS, sm + *mlen, m, *mlen" in sign_lines[60]
        )

        with tempfile.TemporaryDirectory(prefix="sdith_7_") as td:
            tmp = Path(td)
            wrap_probe = tmp / "wrap_probe.c"
            wrap_probe.write_text(
                "void foo(void){}\nextern void __real_foo(void);\n"
                "void __wrap_foo(void){__real_foo();}\nint main(void){foo();return 0;}\n"
            )
            if run([gcc, str(wrap_probe), "-Wl,--wrap=foo", "-o", str(tmp / "wp")]).returncode != 0:
                raise Skip("linker does not support -Wl,--wrap")

            common_objs = compile_common_objects(gcc, tmp)
            unmod_sign = CAT1_FAST / "generator/sign.c"

            # 1) Unmodified native build (real glibc memcpy, no --wrap).
            exe_unmod = build_variant(gcc, tmp, common_objs, "unmod_native", unmod_sign, False)
            res_unmod = run([str(exe_unmod)], timeout=TIMEOUT)
            if res_unmod.returncode != 0:
                raise RuntimeError(f"unmod_native failed: {res_unmod.stderr}")
            kv_unmod = parse_kv(res_unmod.stdout)

            # 2) Unmodified build with --wrap=memcpy to record in-place sm == m UB calls.
            exe_wrap = build_variant(gcc, tmp, common_objs, "unmod_wrap", unmod_sign, True)
            res_wrap = run([str(exe_wrap)], timeout=TIMEOUT)
            if res_wrap.returncode != 0:
                raise RuntimeError(f"unmod_wrap failed: {res_wrap.stderr}")
            kv_wrap = parse_kv(res_wrap.stdout)

            # 3) Repaired temporary copy of sign.c.
            repaired_txt = unmod_sign.read_text()
            if REPAIRED_SIGN_OLD_1 not in repaired_txt or REPAIRED_SIGN_OLD_2 not in repaired_txt:
                raise RuntimeError("expected sign.c snippets not found for repair control")
            repaired_txt = (
                repaired_txt
                .replace(REPAIRED_SIGN_OLD_1, REPAIRED_SIGN_NEW_1, 1)
                .replace(REPAIRED_SIGN_OLD_2, REPAIRED_SIGN_NEW_2, 1)
            )
            repaired_sign = tmp / "repaired_sign.c"
            repaired_sign.write_text(repaired_txt)
            exe_fix = build_variant(gcc, tmp, common_objs, "repaired_wrap", repaired_sign, True)
            res_fix = run([str(exe_fix)], timeout=TIMEOUT)
            if res_fix.returncode != 0:
                raise RuntimeError(f"repaired_wrap failed: {res_fix.stderr}")
            kv_fix = parse_kv(res_fix.stdout)

        checks["control_disjoint_unmodified_accepts_16_of_16"] = (
            kv_unmod.get("disjoint_accept") == "16"
        )
        checks["unmodified_partial_overlap_rejects_all_16_at_offsets_1_32_64"] = all(
            kv_unmod.get(f"offset_{off}_accepted") == "0"
            and kv_unmod.get(f"offset_{off}_rejected") == "16"
            and kv_unmod.get(f"offset_{off}_mlen_clobbered_on_reject") == "16"
            for off in (1, 32, 64)
        )
        checks["unmodified_inplace_triggers_2_overlapping_memcpy_calls"] = (
            kv_wrap.get("wrap_overlap_calls") == "2"
            and kv_wrap.get("wrap_exact_same_128_calls") == "2"
        )
        checks["repaired_accepts_16_of_16_overlap_and_inplace_with_0_overlapping_memcpy"] = (
            kv_fix.get("disjoint_accept") == "16"
            and all(kv_fix.get(f"offset_{off}_accepted") == "16" for off in (1, 32, 64))
            and kv_fix.get("inplace_sign_rc") == "0"
            and kv_fix.get("inplace_open_rc") == "0"
            and kv_fix.get("inplace_msg_ok") == "1"
            and kv_fix.get("corrupt_rejected_minus1") == "16"
            and kv_fix.get("corrupt_untouched_m") == "16"
            and kv_fix.get("wrap_overlap_calls") == "0"
        )

        measurements["unmodified_native"] = {k: int(v) for k, v in kv_unmod.items()}
        measurements["unmodified_wrap_memcpy"] = {
            k: int(v) for k, v in kv_wrap.items() if k.startswith(("inplace_", "wrap_"))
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
