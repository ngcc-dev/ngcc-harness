#!/usr/bin/env python3
"""FAEST-16: Bundled reference Keccak sponge carries CVE-2022-37454 and crashes or hangs on ~4 GiB messages.

All-12 Reference reachability is source-derived; executed witnesses cover only
faest_128f, faest_192f, and faest_em_256f. Signing requires a key/signing oracle.
Additional implementations are source-pinned only, and external SHAKE providers
are outside this bundled-sponge finding and were not assessed.

Checks:
  1. Source pins across all 12 Reference_Implementation directories and all 24
     Additional_Implementations/{avx2,aarch64} directories:
       - Reference_Implementation/*/sha3/KeccakSponge.inc
         (c28166b9ce0f2c70d1ee01f6308568b10a124d113f24ef3d6859b475f54beb3e)
         contains the pre-CVE-2022-37454 32-bit unsigned addition guard
         `partialBlock = (unsigned int)(dataByteLen - i);`
         `if (partialBlock+instance->byteIOIndex > rateInBytes)` in
         SpongeAbsorb (:191-193) and SpongeSqueeze (:287-289);
       - Reference_Implementation/*/hash_shake.h and Makefile set -DHAVE_OPENSSL
         without -DWITH_SHAKE_OPENSSL (or -DWITH_SHAKE_S390_CPACF / -DOQS),
         routing hash_update directly to bundled Keccak_HashUpdate ->
         KeccakWidth1600_SpongeAbsorb;
       - Reference_Implementation/*/faest_impl.c (hash_mu :155-164, faest_sign
         :371, faest_verify :507-513) and all 12 crypto_sign.c wrappers;
       - Additional_Implementations/{avx2,aarch64}/*/sha3/KeccakSponge.inc
         (ea5725a6...) and sha3/KeccakSponge-times4.inc (ef103e4c...) across all
         24 optimized directories already carry the post-CVE-2022-37454
         subtraction comparison `if (dataByteLen-i > rateInBytes-instance->byteIOIndex)`.
  2. Exact public-key prefix sizes B = owf_input_size + owf_output_size
     (= byteIOIndex in hash_mu immediately before H2_update(&h1_ctx, msg, msglen))
     and SHAKE rate R across all 12 Reference_Implementation parameter sets:
       - B = 32 B (R = 168 B, SHAKE128) on faest_128{s,f} and faest_em_128{s,f};
       - B = 48 B (R = 136 B, SHAKE256) on faest_192{s,f}, faest_em_192{s,f},
         and faest_256{s,f};
       - B = 64 B (R = 136 B, SHAKE256) on faest_em_256{s,f};
     confirming 0 < B < R on every set so H2_update(msg, msglen) always enters
     SpongeAbsorb's partial-queue branch on iteration 1.
  3. Clean-checkout C runtime witnesses in a TemporaryDirectory across
     representative sets covering all three public-key sizes — faest_128f
     (B = 32), faest_192f (B = 48), and faest_em_256f (B = 64):
       - Unmodified faest_<set>_verify (with all-zero dummy signature and
         all-zero pk, which pass check_challenge_3 and enter hash_mu
         immediately), unmodified crypto_sign_open (which calls
         faest_<set>_verify before memmove), and unmodified faest_<set>_sign
         all crash immediately with SIGSEGV at msglen = 2^32 - B and
         msglen = 2^32 - 1;
       - Unmodified faest_<set>_verify (all three sets) and unmodified
         faest_128f_sign enter an infinite loop (partialBlock == 0) at
         msglen = 2^32 (iteration 1) and msglen = 2^32 + 16 (iteration 2, since
         16 < R - B), caught deterministically by alarm(1) (SIGALRM);
       - Controls: honest short-message keygen/sign/verify/crypto_sign_open pass
         (rc == 0) across all three sets; unmodified faest_128f_verify returns
         -1 cleanly at msglen = 2^32 - 33 (2^32 - B - 1); and a 1-line
         CVE-2022-37454-patched KeccakSponge.inc copy on faest_128f produces
         byte-identical short-message signatures while returning -1 cleanly
         instead of crashing at msglen = 2^32 - 32 and returning -1 cleanly
         instead of hanging at msglen = 2^32.

Prerequisites:
  64-bit LP64 platform (sizeof(size_t) == 8, sizeof(unsigned int) == 4), gcc,
  OpenSSL libcrypto headers/library,
  and ~4.1 GiB PROT_READ anonymous MAP_NORESERVE virtual address space; exits
  77 / SKIP cleanly if unavailable.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
SUBMISSION = HERE / "submission/nist_submission_round3"
REF_ROOT = SUBMISSION / "Reference_Implementation"
AVX2_ROOT = SUBMISSION / "Additional_Implementations/avx2"
AARCH64_ROOT = SUBMISSION / "Additional_Implementations/aarch64"
CANDIDATE = "FAEST-16"
JOBS = min(16, os.cpu_count() or 8)
TIMEOUT = 120

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

EXPECTED_B_AND_RATE: dict[str, tuple[int, int, int, int]] = {
    # set: (lambda_bits, owf_input_size, owf_output_size, shake_rate_bytes)
    "faest_128s": (128, 16, 16, 168),
    "faest_128f": (128, 16, 16, 168),
    "faest_em_128s": (128, 16, 16, 168),
    "faest_em_128f": (128, 16, 16, 168),
    "faest_192s": (192, 16, 32, 136),
    "faest_192f": (192, 16, 32, 136),
    "faest_em_192s": (192, 24, 24, 136),
    "faest_em_192f": (192, 24, 24, 136),
    "faest_256s": (256, 16, 32, 136),
    "faest_256f": (256, 16, 32, 136),
    "faest_em_256s": (256, 32, 32, 136),
    "faest_em_256f": (256, 32, 32, 136),
}

REP_SETS: tuple[tuple[str, int, int], ...] = (
    ("faest_128f", 32, 168),
    ("faest_192f", 48, 136),
    ("faest_em_256f", 64, 136),
)

PINNED_SHA256 = {
    "Reference_Implementation/*/sha3/KeccakSponge.inc":
        "c28166b9ce0f2c70d1ee01f6308568b10a124d113f24ef3d6859b475f54beb3e",
    "Reference_Implementation/*/hash_shake.h":
        "967f3d0eb6bfa44da08ae39bf3c18430e71574453b359afe84498425ce4c16b5",
    "Reference_Implementation/*/Makefile":
        "336d58a7e5953936673cd55c4f35da254a13c3cde1ce6e8835695cd2e74b0013",
    "Reference_Implementation/*/faest_impl.c":
        "90fd42dc5982ebd7107e0c26af6cf8bfe374298c69fc91dc354cfc607717af71",
    "Additional_Implementations/avx2/*/sha3/KeccakSponge.inc":
        "ea5725a6373f21ccad08abccad8cfbdb6bdecab5a8863dd8a914d58c4f126d0b",
    "Additional_Implementations/avx2/*/sha3/KeccakSponge-times4.inc":
        "ef103e4c05845db655fda141e5e52fb9e1d79e83244d5cbb6d49b9f9d0f9593e",
    "Additional_Implementations/aarch64/*/sha3/KeccakSponge.inc":
        "ea5725a6373f21ccad08abccad8cfbdb6bdecab5a8863dd8a914d58c4f126d0b",
    "Additional_Implementations/aarch64/*/sha3/KeccakSponge-times4.inc":
        "ef103e4c05845db655fda141e5e52fb9e1d79e83244d5cbb6d49b9f9d0f9593e",
}

SPONGE_ABSORB_VULN = """\
            partialBlock = (unsigned int)(dataByteLen - i);
            if (partialBlock+instance->byteIOIndex > rateInBytes)
                partialBlock = rateInBytes-instance->byteIOIndex;"""

SPONGE_ABSORB_FIXED = """\
            if (dataByteLen - i > rateInBytes - instance->byteIOIndex)
                partialBlock = rateInBytes - instance->byteIOIndex;
            else
                partialBlock = (unsigned int)(dataByteLen - i);"""

HOST_PROBE_C = r"""
#define _GNU_SOURCE
#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

_Static_assert(sizeof(size_t) == 8, "64-bit size_t required");

#ifndef MAP_NORESERVE
#define MAP_NORESERVE 0
#endif

int main(void) {
  if (EVP_aes_128_ecb() == NULL) return 2;
  const size_t map_len = (UINT64_C(1) << 32) + 65536u;
  void* p = mmap(NULL, map_len, PROT_READ,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (p == MAP_FAILED) return 77;
  volatile unsigned char b = ((const volatile unsigned char*)p)[0] ^
                             ((const volatile unsigned char*)p)[UINT64_C(1) << 32];
  munmap(p, map_len);
  return b == 0 ? 0 : 3;
}
"""

DRIVER_TEMPLATE_C = r"""
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

#include "api.h"
#include "__SET__.h"

_Static_assert(sizeof(size_t) == 8, "LP64 64-bit size_t required");

#ifndef MAP_NORESERVE
#define MAP_NORESERVE 0
#endif

static uint64_t rng_state = UINT64_C(0xFAE5701600000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

static void print_hex_sha_like(const uint8_t* buf, size_t n) {
  /* FNV-1a 64-bit fingerprint + first/last 8 bytes for compact determinism check */
  uint64_t h = UINT64_C(14695981039346656037);
  for (size_t i = 0; i < n; i++) {
    h ^= buf[i];
    h *= UINT64_C(1099511628211);
  }
  printf("sig_fnv64=%016llx\n", (unsigned long long)h);
}

int main(int argc, char** argv) {
  struct rlimit rl_zero = {0, 0};
  setrlimit(RLIMIT_CORE, &rl_zero);
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
  if (argc < 2) return 2;
  const char* mode = argv[1];

  if (strcmp(mode, "honest") == 0) {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    if (crypto_sign_keypair(pk, sk) != 0) return 3;
    const unsigned char msg[19] = "FAEST-16-honest-msg";
    unsigned char sm[sizeof(msg) + CRYPTO_BYTES];
    unsigned long long smlen = 0;
    int sign_rc = crypto_sign(sm, &smlen, msg, sizeof(msg), sk);
    int ver_rc = __SET___verify(pk, msg, sizeof(msg), sm + sizeof(msg), CRYPTO_BYTES);
    unsigned char out[sizeof(msg) + CRYPTO_BYTES];
    unsigned long long out_len = 0;
    int open_rc = crypto_sign_open(out, &out_len, sm, smlen, pk);
    int msg_ok = (open_rc == 0 && out_len == sizeof(msg) &&
                  memcmp(out, msg, sizeof(msg)) == 0);
    printf("pk_bytes=%d\nsk_bytes=%d\nsig_bytes=%d\n",
           CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES, CRYPTO_BYTES);
    printf("sign_rc=%d\nver_rc=%d\nopen_rc=%d\nmsg_ok=%d\n",
           sign_rc, ver_rc, open_rc, msg_ok);
    print_hex_sha_like(sm + sizeof(msg), CRYPTO_BYTES);
    return (sign_rc == 0 && ver_rc == 0 && open_rc == 0 && msg_ok) ? 0 : 1;
  }

  if (argc < 4) return 2;
  const unsigned long long msglen_ull = strtoull(argv[2], NULL, 10);
  const int alarm_sec = atoi(argv[3]);
  const size_t msglen = (size_t)msglen_ull;
  const size_t map_len = msglen + (size_t)CRYPTO_BYTES + 4096u;

  unsigned char* buf = mmap(NULL, map_len, PROT_READ,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (buf == MAP_FAILED) {
    perror("mmap");
    return 77;
  }

  if (strcmp(mode, "verify") == 0) {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES] = {0};
    unsigned char sig[CRYPTO_BYTES] = {0};
    if (alarm_sec > 0) alarm((unsigned int)alarm_sec);
    int rc = __SET___verify(pk, buf, msglen, sig, CRYPTO_BYTES);
    if (alarm_sec > 0) alarm(0);
    printf("rc=%d\n", rc);
    munmap(buf, map_len);
    return 0;
  }

  if (strcmp(mode, "open") == 0) {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES] = {0};
    unsigned char dummy_out[16] = {0};
    unsigned long long out_mlen = 0;
    /* In anonymous zero-filled mapping `buf`, bytes [msglen .. msglen + CRYPTO_BYTES)
     * are all zero, passing check_challenge_3 and entering hash_mu before memmove. */
    if (alarm_sec > 0) alarm((unsigned int)alarm_sec);
    int rc = crypto_sign_open(dummy_out, &out_mlen, buf,
                              msglen_ull + (unsigned long long)CRYPTO_BYTES, pk);
    if (alarm_sec > 0) alarm(0);
    printf("rc=%d\n", rc);
    munmap(buf, map_len);
    return 0;
  }

  if (strcmp(mode, "sign") == 0) {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    if (crypto_sign_keypair(pk, sk) != 0) {
      munmap(buf, map_len);
      return 3;
    }
    unsigned char sig[CRYPTO_BYTES];
    size_t siglen = CRYPTO_BYTES;
    if (alarm_sec > 0) alarm((unsigned int)alarm_sec);
    int rc = __SET___sign(sk, buf, msglen, sig, &siglen);
    if (alarm_sec > 0) alarm(0);
    printf("rc=%d\n", rc);
    munmap(buf, map_len);
    return 0;
  }

  munmap(buf, map_len);
  return 2;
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


def check_sources() -> tuple[dict[str, bool], dict[str, str], dict[str, dict[str, int]]]:
    checks: dict[str, bool] = {}
    hashes: dict[str, str] = {}

    pinned_ok = True
    for pattern, expected in PINNED_SHA256.items():
        prefix, rel = pattern.split("/*/")
        seen = set()
        for s in SETS:
            h_val = sha256(SUBMISSION / prefix / s / rel)
            seen.add(h_val)
            if h_val != expected:
                pinned_ok = False
        hashes[pattern] = next(iter(seen)) if len(seen) == 1 else "MISMATCH"
    checks["pinned_sources_across_12_ref_and_24_additional_dirs"] = pinned_ok

    # Reference KeccakSponge.inc carries pre-CVE-2022-37454 partialBlock + byteIOIndex overflow
    ref_sponge = (REF_ROOT / "faest_128f/sha3/KeccakSponge.inc").read_text()
    checks["ref_keccak_sponge_has_cve_2022_37454_u32_add_overflow"] = (
        ref_sponge.count(SPONGE_ABSORB_VULN) == 2
        and "dataByteLen - i > rateInBytes - instance->byteIOIndex" not in ref_sponge
        and "dataByteLen-i > rateInBytes-instance->byteIOIndex" not in ref_sponge
    )

    # Optimized AVX2 & AArch64 KeccakSponge.inc and KeccakSponge-times4.inc are already patched
    avx_sponge = (AVX2_ROOT / "faest_128f/sha3/KeccakSponge.inc").read_text()
    avx_t4 = (AVX2_ROOT / "faest_128f/sha3/KeccakSponge-times4.inc").read_text()
    checks["additional_24_dirs_ship_post_cve_2022_37454_subtraction_guard"] = (
        avx_sponge.count("if (dataByteLen-i > rateInBytes-instance->byteIOIndex)") == 2
        and avx_t4.count("if (dataByteLen-i > rateInBytes-instance->byteIOIndex)") == 2
        and "partialBlock+instance->byteIOIndex > rateInBytes" not in avx_sponge
        and "partialBlock+instance->byteIOIndex > rateInBytes" not in avx_t4
    )

    # Reference Makefile + hash_shake.h select bundled sha3/ by default
    mk_ok = True
    cs_ok = True
    for s in SETS:
        mk = (REF_ROOT / s / "Makefile").read_text()
        if (
            "-DHAVE_OPENSSL" not in mk
            or "WITH_SHAKE_OPENSSL" in mk
            or "WITH_SHAKE_S390_CPACF" in mk
            or "-DOQS" in mk
        ):
            mk_ok = False
        cs = (REF_ROOT / s / "crypto_sign.c").read_text()
        ver_call = f"if ({s}_verify(pk, sm, m_length, sm + m_length,"
        memmove_call = "memmove(m, sm, m_length);"
        if (
            f"return {s}_sign(sk, sm, mlen, sm + mlen, &signature_len);" not in cs
            or ver_call not in cs
            or memmove_call not in cs
            or cs.index(ver_call) >= cs.index(memmove_call)
        ):
            cs_ok = False
    hs = (REF_ROOT / "faest_128f/hash_shake.h").read_text()
    impl = (REF_ROOT / "faest_128f/faest_impl.c").read_text()
    checks["ref_makefile_hash_shake_faest_impl_and_crypto_sign_verified"] = (
        mk_ok
        and cs_ok
        and "Keccak_HashUpdate(ctx, data, size << 3);" in hs
        and "H2_update(&h1_ctx, owf_input, owf_input_size);" in impl
        and "H2_update(&h1_ctx, owf_output, owf_output_size);" in impl
        and "H2_update(&h1_ctx, msg, msglen);" in impl
        and "if (!check_challenge_3(dsignature_chall_3(sig, params), lambda - params->w_grind, lambda))" in impl
    )

    # Exact B = pk_bytes = owf_input_size + owf_output_size and SHAKE rate R across all 12 sets
    params_h = (REF_ROOT / "faest_128f/parameters.h").read_text()
    b_table: dict[str, dict[str, int]] = {}
    b_ok = True
    for s in SETS:
        macro = s.upper()
        lam = int(re.search(rf"#define {macro}_LAMBDA\s+(\d+)", params_h).group(1))
        in_sz = int(re.search(rf"#define {macro}_OWF_INPUT_SIZE\s+(\d+)", params_h).group(1))
        out_sz = int(re.search(rf"#define {macro}_OWF_OUTPUT_SIZE\s+(\d+)", params_h).group(1))
        pk_sz = int(re.search(rf"#define {macro}_PK_SIZE\s+(\d+)", params_h).group(1))
        api_h = (REF_ROOT / s / "api.h").read_text()
        api_pk = int(re.search(r"#define CRYPTO_PUBLICKEYBYTES\s+(\d+)", api_h).group(1))
        rate = 168 if lam == 128 else 136
        exp = EXPECTED_B_AND_RATE[s]
        if (lam, in_sz, out_sz, rate) != exp or pk_sz != in_sz + out_sz or api_pk != pk_sz:
            b_ok = False
        if not (0 < pk_sz < rate):
            b_ok = False
        b_table[s] = {
            "lambda_bits": lam,
            "owf_input_bytes": in_sz,
            "owf_output_bytes": out_sz,
            "byteIOIndex_B": pk_sz,
            "shake_rate_R": rate,
            "first_queue_room_R_minus_B": rate - pk_sz,
        }
    checks["all_12_sets_pk_prefix_B_and_shake_rate_R_verified"] = b_ok
    return checks, hashes, b_table


def compile_many(jobs: list[tuple[list[str], Path]]) -> None:
    def one(job: tuple[list[str], Path]) -> None:
        cmd, _ = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-4:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, jobs))


def build_ref_executables(gcc: str, tmp: Path) -> dict[str, Path]:
    base_src = REF_ROOT / "faest_128f"
    shared_dir = tmp / "shared_objs"
    shared_dir.mkdir(parents=True, exist_ok=True)
    base_flags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{base_src}", f"-I{base_src / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
    ]
    shared_c = [
        p for p in sorted(base_src.glob("*.c"))
        if p.name not in {"faest_128f.c", "crypto_sign.c"}
    ] + sorted((base_src / "sha3").glob("*.c"))

    jobs: list[tuple[list[str], Path]] = []
    shared_objs: dict[str, Path] = {}
    for s in shared_c:
        key = f"{s.parent.name}/{s.name}"
        obj = shared_dir / f"{s.parent.name}_{s.stem}.o"
        shared_objs[key] = obj
        jobs.append(([gcc, *base_flags, "-c", str(s), "-o", str(obj)], obj))

    # Compile per-set wrapper objects + drivers + 1 patched KeccakSponge.c object in parallel
    per_set_objs: dict[str, list[Path]] = {}
    for set_name, _, _ in REP_SETS:
        sdir = REF_ROOT / set_name
        odir = tmp / f"set_{set_name}"
        odir.mkdir(parents=True, exist_ok=True)
        drv = odir / "driver.c"
        drv.write_text(DRIVER_TEMPLATE_C.replace("__SET__", set_name))
        sflags = [
            "-O3", "-std=gnu11", "-march=native",
            f"-I{sdir}", f"-I{sdir / 'sha3'}",
            "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
        ]
        sobjs: list[Path] = []
        for cpath in (sdir / f"{set_name}.c", sdir / "crypto_sign.c", drv):
            obj = odir / f"{cpath.stem}.o"
            sobjs.append(obj)
            jobs.append(([gcc, *sflags, "-c", str(cpath), "-o", str(obj)], obj))
        per_set_objs[set_name] = sobjs

    # Patched sha3/KeccakSponge.inc -> recompile only sha3/KeccakSponge.c
    fixed_root = tmp / "fixed_128f"
    shutil.copytree(base_src, fixed_root)
    fixed_sha3_dir = fixed_root / "sha3"
    sponge_inc = fixed_sha3_dir / "KeccakSponge.inc"
    txt = sponge_inc.read_text()
    if txt.count(SPONGE_ABSORB_VULN) != 2:
        raise RuntimeError("expected 2 vulnerable partialBlock guards in KeccakSponge.inc")
    sponge_inc.write_text(txt.replace(SPONGE_ABSORB_VULN, SPONGE_ABSORB_FIXED))
    fixed_sponge_obj = tmp / "fixed_KeccakSponge.o"
    fixed_flags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{fixed_root}", f"-I{fixed_sha3_dir}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
    ]
    jobs.append(([gcc, *fixed_flags, "-c", str(fixed_sha3_dir / "KeccakSponge.c"),
                  "-o", str(fixed_sponge_obj)], fixed_sponge_obj))

    compile_many(jobs)

    exes: dict[str, Path] = {}
    for set_name, _, _ in REP_SETS:
        exe = tmp / f"{set_name}_witness"
        link = run(
            [gcc, *[str(o) for o in shared_objs.values()],
             *[str(o) for o in per_set_objs[set_name]], "-lcrypto", "-o", str(exe)],
            timeout=TIMEOUT,
        )
        if link.returncode != 0:
            raise RuntimeError(f"link failed ({set_name}):\n{link.stderr[-1500:]}")
        exes[set_name] = exe

    fixed_shared = dict(shared_objs)
    fixed_shared["sha3/KeccakSponge.c"] = fixed_sponge_obj
    exe_fixed = tmp / "faest_128f_fixed_witness"
    link_fixed = run(
        [gcc, *[str(o) for o in fixed_shared.values()],
         *[str(o) for o in per_set_objs["faest_128f"]], "-lcrypto", "-o", str(exe_fixed)],
        timeout=TIMEOUT,
    )
    if link_fixed.returncode != 0:
        raise RuntimeError(f"link failed (faest_128f_fixed):\n{link_fixed.stderr[-1500:]}")
    exes["faest_128f_fixed"] = exe_fixed
    return exes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Pins Reference_Implementation/*/sha3/KeccakSponge.inc (pre-CVE-2022-37454 "
            "32-bit partialBlock + byteIOIndex overflow), hash_shake.h, Makefile "
            "(-DHAVE_OPENSSL without -DWITH_SHAKE_OPENSSL), faest_impl.c, and "
            "crypto_sign.c across all 12 Reference directories, plus post-CVE-2022-37454 "
            "KeccakSponge.inc and KeccakSponge-times4.inc across all 24 AVX2/AArch64 "
            "directories; verifies exact pk prefix lengths B in {32, 48, 64} across all "
            "12 sets; confirms unmodified faest_<set>_verify (with all-zero dummy sig/pk), "
            "crypto_sign_open, and faest_<set>_sign crash with SIGSEGV at msglen = 2^32 - B "
            "and 2^32 - 1 across faest_128f, faest_192f, and faest_em_256f; unmodified "
            "verify hangs with SIGALRM at msglen = 2^32 and 2^32 + 16 across those three "
            "sets, while sign hang witnesses are limited to faest_128f; and confirms unmodified "
            "faest_128f_verify returns -1 at 2^32 - 33 while a CVE-2022-37454-patched "
            "KeccakSponge.inc control returns -1 cleanly at both 2^32 - 32 and 2^32."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        if struct.calcsize("P") != 8:
            raise Skip("64-bit platform (sizeof(size_t) == 8) is required")
        if struct.calcsize("I") != 4:
            raise Skip("32-bit unsigned int (sizeof(unsigned int) == 4) is required")
        gcc = shutil.which("gcc")
        if gcc is None:
            raise Skip("gcc is required")

        s_checks, hashes, b_table = check_sources()
        checks = result["checks"]
        measurements = result["measurements"]
        assert isinstance(checks, dict) and isinstance(measurements, dict)
        checks.update(s_checks)
        result["source_sha256"] = hashes
        measurements["parameter_set_sponge_queue_offsets"] = b_table

        with tempfile.TemporaryDirectory(prefix="faest_16_") as td:
            tmp = Path(td)

            # Host guard: OpenSSL headers/libcrypto + ~4.1 GiB PROT_READ anonymous mmap
            probe_c = tmp / "host_probe.c"
            probe_exe = tmp / "host_probe"
            probe_c.write_text(HOST_PROBE_C)
            comp = run([gcc, "-O2", "-std=gnu11", str(probe_c), "-lcrypto", "-o", str(probe_exe)],
                       timeout=TIMEOUT)
            if comp.returncode != 0:
                raise Skip("OpenSSL development headers or libcrypto unavailable")
            pr = run([str(probe_exe)], timeout=TIMEOUT)
            if pr.returncode == 77:
                raise Skip("4.1 GiB PROT_READ MAP_NORESERVE anonymous mmap unavailable (RLIMIT_AS?)")
            if pr.returncode != 0:
                raise Skip(f"host mmap/OpenSSL probe failed (rc={pr.returncode})")

            # Build unmodified representative sets covering B = 32, 48, 64 + patched faest_128f
            exes = build_ref_executables(gcc, tmp)

            # 1. Honest short-message sign/verify/open controls
            honest: dict[str, dict[str, object]] = {}
            for label, exe in exes.items():
                r = run([str(exe), "honest"], timeout=TIMEOUT)
                if r.returncode != 0:
                    raise RuntimeError(f"honest control failed ({label}): {r.stderr}")
                honest[label] = parse_kv(r.stdout)
            measurements["honest_short_message_controls"] = honest
            checks["control_honest_short_message_sign_verify_open_pass"] = (
                all(
                    honest[k].get("sign_rc") == "0"
                    and honest[k].get("ver_rc") == "0"
                    and honest[k].get("open_rc") == "0"
                    and honest[k].get("msg_ok") == "1"
                    for k in ("faest_128f", "faest_192f", "faest_em_256f", "faest_128f_fixed")
                )
                and honest["faest_128f"].get("sig_fnv64") == honest["faest_128f_fixed"].get("sig_fnv64")
            )

            two32 = 1 << 32

            # 2. SIGSEGV crash witnesses across all 3 representative sets (verify, open, sign)
            crash_tasks: list[tuple[str, list[str]]] = []
            for s, b_len, _ in REP_SETS:
                for tag, mlen in ((f"2^32-{b_len}", two32 - b_len), ("2^32-1", two32 - 1)):
                    for mode in ("verify", "open", "sign"):
                        crash_tasks.append((f"{s}:{mode}:{tag}", [str(exes[s]), mode, str(mlen), "0"]))

            # 3. Infinite-loop hang witnesses caught by alarm(1) -> SIGALRM (run in parallel!)
            hang_tasks: list[tuple[str, list[str]]] = []
            for s, _, _ in REP_SETS:
                for tag, mlen in (("2^32", two32), ("2^32+16", two32 + 16)):
                    hang_tasks.append((f"{s}:verify:{tag}", [str(exes[s]), "verify", str(mlen), "1"]))
            for tag, mlen in (("2^32", two32), ("2^32+16", two32 + 16)):
                hang_tasks.append((f"faest_128f:sign:{tag}", [str(exes["faest_128f"]), "sign", str(mlen), "1"]))

            # 4. Full ~4 GiB non-crashing boundary & patched controls (run in parallel!)
            scan_tasks: list[tuple[str, list[str]]] = [
                ("unmod_faest_128f:verify:2^32-33", [str(exes["faest_128f"]), "verify", str(two32 - 33), "0"]),
                ("fixed_faest_128f:verify:2^32-32", [str(exes["faest_128f_fixed"]), "verify", str(two32 - 32), "0"]),
                ("fixed_faest_128f:verify:2^32", [str(exes["faest_128f_fixed"]), "verify", str(two32), "0"]),
            ]

            def exec_task(item: tuple[str, list[str]]) -> tuple[str, dict[str, object]]:
                key, cmd = item
                t0 = time.monotonic()
                r = run(cmd, timeout=TIMEOUT)
                kv = parse_kv(r.stdout)
                sig_num = -r.returncode if r.returncode < 0 else 0
                sig_name = signal.Signals(sig_num).name if sig_num in signal.Signals._value2member_map_ else None
                return key, {
                    "returncode": r.returncode,
                    "signal": sig_name,
                    "rc": int(kv["rc"]) if "rc" in kv else None,
                    "seconds": round(time.monotonic() - t0, 3),
                }

            # Run all child witnesses concurrently so 1s SIGALRM and ~9s 4 GiB scans overlap
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, max(8, JOBS))) as pool:
                all_res = dict(pool.map(exec_task, crash_tasks + hang_tasks + scan_tasks))

            crash_res = {k: all_res[k] for k, _ in crash_tasks}
            hang_res = {k: all_res[k] for k, _ in hang_tasks}
            scan_res = {k: all_res[k] for k, _ in scan_tasks}

            measurements["sigsegv_crash_witnesses"] = crash_res
            measurements["sigalrm_infinite_loop_witnesses"] = hang_res
            measurements["full_4gib_boundary_and_patched_controls"] = scan_res

            checks["unmodified_verify_open_and_sign_crash_with_sigsegv_at_2p32_minus_B_and_2p32_minus_1"] = all(
                v["returncode"] == -signal.SIGSEGV for v in crash_res.values()
            )
            checks["unmodified_verify_and_sign_hang_with_sigalrm_at_2p32_and_2p32_plus_16"] = all(
                v["returncode"] == -signal.SIGALRM for v in hang_res.values()
            )
            checks["control_unmodified_faest_128f_verify_cleanly_rejects_2p32_minus_33"] = (
                scan_res["unmod_faest_128f:verify:2^32-33"]["returncode"] == 0
                and scan_res["unmod_faest_128f:verify:2^32-33"]["rc"] == -1
            )
            checks["control_cve_2022_37454_patched_keccak_sponge_cleanly_rejects_2p32_minus_32_and_2p32"] = (
                scan_res["fixed_faest_128f:verify:2^32-32"]["returncode"] == 0
                and scan_res["fixed_faest_128f:verify:2^32-32"]["rc"] == -1
                and scan_res["fixed_faest_128f:verify:2^32"]["returncode"] == 0
                and scan_res["fixed_faest_128f:verify:2^32"]["rc"] == -1
            )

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
