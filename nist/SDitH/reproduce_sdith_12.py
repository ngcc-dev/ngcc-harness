#!/usr/bin/env python3
"""Reproduce SDitH-12: generator/sign.c ignores randombytes return status and leaves
all five malloc calls unchecked across all 24 Reference and Optimized directories.

Checks:
  1. Pins generator/sign.c, generator/rng.h, and generator/rng.c across all 24
     Reference_Implementation and Optimized_Implementation directories, confirming
     byte-identical sources, unchecked randombytes() and malloc() calls in sign.c,
     int randombytes() / RNG_SUCCESS declaration in rng.h, and unconditional
     return RNG_SUCCESS in the bundled KAT rng.c.
  2. Compiles unmodified Reference_Implementation/cat1_fast (-O3 -DNDEBUG) in a
     temporary directory against a controllable int randombytes provider:
       (a) Zero-filling failing stub (memset 0, return -1): crypto_sign_keypair
           and crypto_sign both return 0, producing sk == sdith_keygen(0^lambda || 0^lambda)
           and sig == sdith_sign(0^lambda || 0^lambda) accepted by crypto_sign_open.
       (b) Non-writing failing stub (return -1 without writing output):
           crypto_sign_keypair and crypto_sign both return 0; because sign.c
           zeroizes entropy before free(), recycled heap chunks leave sk_seed = 0^lambda
           and root_seed = 0^lambda while exposing 8 bytes of heap/tcache residue in
           the public salt/pk_seed prefix (also confirmed with a pre-poisoned recycled
           heap chunk).
       (c) Linker --wrap=malloc failure injection at all 5 allocation sites in
           generator/sign.c (isolated forked children): 5/5 fail closed with SIGSEGV
           and 0/5 return 0.
  3. Controls:
       - Healthy deterministic RNG returns 0 with fresh keys/signatures that do not
         match all-zero sk_seed/root_seed derivations.
       - A repaired temporary copy of generator/sign.c checking randombytes(...) == 0
         and malloc(...) != NULL fails closed with -1 on both failing RNG modes and
         on all 5 injected malloc NULL sites without crashing, while passing healthy
         keygen/sign/open.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (non-64-bit Linux glibc >= 2.32 with tcache enabled, or missing gcc / --wrap).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"
CAT1_FAST = REF_ROOT / "cat1_fast"

CANDIDATE = "SDitH-12"
JOBS = 8
TIMEOUT = 120

SETS = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_SHA256 = {
    "generator/sign.c": "63a64f85f628c254551936fa246d2a81e79932c0e4397a4e6390995430b2c76b",
    "generator/rng.h": "a61d5071d4a1f706fc4789b1ed1341c35971d807174b1743cf7ba44283f8d669",
    "generator/rng.c": "2cc42477d95648f6f4900ce9906bb8840990290a410fa5206caed58663b6d5cd",
}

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

REPAIRED_SIGN_C = r"""
#include <stdlib.h>
#include <string.h>

#include "sdith_signature.h"
#include "api.h"
#include "rng.h"

static void secure_zeroize(void* ptr, size_t len) {
  volatile unsigned char* p = (volatile unsigned char*)ptr;
  while (len--) *p++ = 0;
}

int crypto_sign_keypair(unsigned char* pk, unsigned char* sk) {
  if (CRYPTO_BYTES != sdith_signature_bytes(&SIGNATURE_PARAMS) ||
      CRYPTO_PUBLICKEYBYTES != sdith_public_key_bytes(&SIGNATURE_PARAMS) ||
      CRYPTO_SECRETKEYBYTES != sdith_secret_key_bytes(&SIGNATURE_PARAMS))
    abort();

  uint64_t entropy_bytes = sdith_keygen_entropy_bytes(&SIGNATURE_PARAMS);
  uint64_t tmp_bytes = sdith_keygen_tmp_bytes(&SIGNATURE_PARAMS);
  uint8_t* entropy = malloc(entropy_bytes);
  if (!entropy) return -1;
  uint8_t* tmp_space = malloc(tmp_bytes);
  if (!tmp_space) {
    free(entropy);
    return -1;
  }
  if (randombytes(entropy, entropy_bytes) != RNG_SUCCESS) {
    secure_zeroize(entropy, entropy_bytes);
    free(tmp_space);
    free(entropy);
    return -1;
  }
  sdith_keygen(&SIGNATURE_PARAMS, sk, pk, entropy, tmp_space);
  secure_zeroize(tmp_space, tmp_bytes);
  secure_zeroize(entropy, entropy_bytes);
  free(tmp_space);
  free(entropy);
  return 0;
}

int crypto_sign(unsigned char* sm, unsigned long long* smlen, const unsigned char* m, unsigned long long mlen,
                const unsigned char* sk) {
  uint64_t entropy_bytes = sdith_signature_entropy_bytes(&SIGNATURE_PARAMS);
  uint64_t tmp_bytes = sdith_signature_tmp_bytes(&SIGNATURE_PARAMS);
  uint8_t* entropy = malloc(entropy_bytes);
  if (!entropy) return -1;
  uint8_t* tmp_space = malloc(tmp_bytes);
  if (!tmp_space) {
    free(entropy);
    return -1;
  }
  if (randombytes(entropy, entropy_bytes) != RNG_SUCCESS) {
    secure_zeroize(entropy, entropy_bytes);
    free(tmp_space);
    free(entropy);
    return -1;
  }
  *smlen = CRYPTO_BYTES + mlen;
  memcpy(sm, m, mlen);
  sdith_sign(&SIGNATURE_PARAMS, sm + mlen, m, mlen, sk, entropy, tmp_space);
  secure_zeroize(tmp_space, tmp_bytes);
  secure_zeroize(entropy, entropy_bytes);
  free(tmp_space);
  free(entropy);
  return 0;
}

int crypto_sign_open(unsigned char* m, unsigned long long* mlen, const unsigned char* sm, unsigned long long smlen,
                     const unsigned char* pk) {
  if (smlen < CRYPTO_BYTES) return -1;
  uint64_t tmp_bytes = sdith_verify_tmp_bytes(&SIGNATURE_PARAMS);
  uint8_t* tmp_space = malloc(tmp_bytes);
  if (!tmp_space) return -1;
  *mlen = smlen - CRYPTO_BYTES;
  memcpy(m, sm, *mlen);
  uint8_t res = sdith_verify(&SIGNATURE_PARAMS, sm + *mlen, m, *mlen, pk, tmp_space);
  free(tmp_space);
  return !res;
}
"""

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "api.h"
#include "rng.h"
#include "sdith_signature.h"

enum {
  RNG_HEALTHY = 0,
  RNG_FAIL_ZERO = 1,
  RNG_FAIL_NOWRITE = 2
};

static int rng_mode = RNG_HEALTHY;
static unsigned int rng_fail_calls = 0;
static uint64_t rng_st = UINT64_C(0x5D17001200000001);

static uint64_t next64(void) {
  uint64_t z = (rng_st += UINT64_C(0x9E3779B97F4A7C15));
  z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
  return z ^ (z >> 31);
}

int randombytes(unsigned char* x, unsigned long long xlen) {
  if (rng_mode == RNG_FAIL_ZERO) {
    rng_fail_calls++;
    memset(x, 0, (size_t)xlen);
    return -1;
  }
  if (rng_mode == RNG_FAIL_NOWRITE) {
    rng_fail_calls++;
    return -1;
  }
  for (unsigned long long i = 0; i < xlen; i++) {
    x[i] = (unsigned char)(next64() & 0xff);
  }
  return RNG_SUCCESS;
}

extern void* __real_malloc(size_t n);
static int malloc_arm = 0;
static int malloc_fail_on = 0;
static int malloc_seen = 0;

void* __wrap_malloc(size_t n) {
  if (malloc_arm) {
    malloc_seen++;
    if (malloc_seen == malloc_fail_on) {
      return NULL;
    }
  }
  return __real_malloc(n);
}

static void print_hex(const uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

static int is_all_zero(const uint8_t* p, size_t n) {
  uint8_t acc = 0;
  for (size_t i = 0; i < n; i++) acc |= p[i];
  return acc == 0;
}

static void run_rng_case(const char* prefix, int mode) {
  const signature_parameters* P = &SIGNATURE_PARAMS;
  const size_t lb = (size_t)(P->lambda >> 3);
  static unsigned char pk1[CRYPTO_PUBLICKEYBYTES], sk1[CRYPTO_SECRETKEYBYTES];
  static unsigned char pk2[CRYPTO_PUBLICKEYBYTES], sk2[CRYPTO_SECRETKEYBYTES];
  static unsigned char pk_ref[CRYPTO_PUBLICKEYBYTES], sk_ref[CRYPTO_SECRETKEYBYTES];
  static unsigned char msg[32] = "SDitH-12 rng-failure test msg!!";
  static unsigned char sm[CRYPTO_BYTES + sizeof msg];
  static unsigned char mo[CRYPTO_BYTES + sizeof msg];
  static unsigned char sig_ref[CRYPTO_BYTES];
  unsigned long long smlen = 0, mlen = 0;

  size_t tb = (size_t)sdith_signature_tmp_bytes(P) + (size_t)sdith_keygen_tmp_bytes(P) + 64;
  uint8_t* tmp = __real_malloc(tb);
  if (!tmp) abort();

  rng_mode = mode;
  rng_fail_calls = 0;

  int rk1 = crypto_sign_keypair(pk1, sk1);
  unsigned int fails_after_k1 = rng_fail_calls;

  int sk1_zero_seed_match = 0, pk1_zero_seed_match = 0;
  if (rk1 == 0) {
    uint8_t ent[64];
    memset(ent, 0, sizeof ent);
    memcpy(ent, pk1, lb);
    sdith_keygen(P, sk_ref, pk_ref, ent, tmp);
    sk1_zero_seed_match = (memcmp(sk1, sk_ref, sizeof sk1) == 0);
    pk1_zero_seed_match = (memcmp(pk1, pk_ref, sizeof pk1) == 0);
  }

  /* If keygen failed closed (patched control), generate a valid key with healthy RNG
   * so we can independently test crypto_sign under the failing RNG mode. */
  if (rk1 != 0) {
    rng_mode = RNG_HEALTHY;
    if (crypto_sign_keypair(pk1, sk1) != 0) abort();
    rng_mode = mode;
  }

  int rs = crypto_sign(sm, &smlen, msg, sizeof msg, sk1);
  unsigned int fails_after_s = rng_fail_calls;

  int ro = -99, sig_zero_root_match = 0, salt_lo8_nonzero = 0, salt_hi8_zero = 0;
  if (rs == 0) {
    ro = crypto_sign_open(mo, &mlen, sm, smlen, pk1);
    const unsigned char* sig = sm + sizeof msg;
    uint8_t ent[64];
    memset(ent, 0, sizeof ent);
    memcpy(ent, sig, lb);
    sdith_sign(P, sig_ref, msg, sizeof msg, sk1, ent, tmp);
    sig_zero_root_match = (memcmp(sig, sig_ref, CRYPTO_BYTES) == 0);
    salt_lo8_nonzero = !is_all_zero(sig, 8);
    salt_hi8_zero = is_all_zero(sig + 8, lb - 8);
  }

  /* Second keypair call immediately after crypto_sign freed zeroized 32-byte entropy chunk. */
  int rk2 = crypto_sign_keypair(pk2, sk2);
  int sk2_zero_seed_match = 0, pk2_lo8_nonzero = 0, pk2_hi8_zero = 0;
  if (rk2 == 0) {
    uint8_t ent[64];
    memset(ent, 0, sizeof ent);
    memcpy(ent, pk2, lb);
    sdith_keygen(P, sk_ref, pk_ref, ent, tmp);
    sk2_zero_seed_match = (memcmp(sk2, sk_ref, sizeof sk2) == 0);
    pk2_lo8_nonzero = !is_all_zero(pk2, 8);
    pk2_hi8_zero = is_all_zero(pk2 + 8, lb - 8);
  }

  printf("%s_rk1=%d\n", prefix, rk1);
  printf("%s_fails_k1=%u\n", prefix, fails_after_k1);
  printf("%s_sk1_zero_seed_match=%d\n", prefix, sk1_zero_seed_match);
  printf("%s_pk1_zero_seed_match=%d\n", prefix, pk1_zero_seed_match);
  printf("%s_pk1_seed_allzero=%d\n", prefix, (rk1 == 0) ? is_all_zero(pk1, lb) : -1);
  printf("%s_rs=%d\n", prefix, rs);
  printf("%s_fails_s=%u\n", prefix, fails_after_s);
  printf("%s_ro=%d\n", prefix, ro);
  printf("%s_sig_zero_root_match=%d\n", prefix, sig_zero_root_match);
  printf("%s_salt_lo8_nonzero=%d\n", prefix, salt_lo8_nonzero);
  printf("%s_salt_hi8_zero=%d\n", prefix, salt_hi8_zero);
  if (rs == 0) {
    printf("%s_salt_hex=", prefix);
    print_hex(sm + sizeof msg, lb);
    printf("\n");
  }
  printf("%s_rk2=%d\n", prefix, rk2);
  printf("%s_sk2_zero_seed_match=%d\n", prefix, sk2_zero_seed_match);
  printf("%s_pk2_lo8_nonzero=%d\n", prefix, pk2_lo8_nonzero);
  printf("%s_pk2_hi8_zero=%d\n", prefix, pk2_hi8_zero);
  if (rk2 == 0) {
    printf("%s_pk2_seed_hex=", prefix);
    print_hex(pk2, lb);
    printf("\n");
  }

  free(tmp);
}

static void run_poisoned_heap_case(void) {
  const signature_parameters* P = &SIGNATURE_PARAMS;
  const size_t eb = (size_t)sdith_keygen_entropy_bytes(P);
  const size_t lb = (size_t)(P->lambda >> 3);
  static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
  static unsigned char pk_ref[CRYPTO_PUBLICKEYBYTES], sk_ref[CRYPTO_SECRETKEYBYTES];

  /* Poison a chunk matching entropy_bytes and free it so the next malloc(eb) recycles it. */
  uint8_t* volatile chunk = __real_malloc(eb);
  if (!chunk) abort();
  memset((void*)chunk, 0xA5, eb);
  free((void*)chunk);

  rng_mode = RNG_FAIL_NOWRITE;
  int rk = crypto_sign_keypair(pk, sk);
  int sk_matches_poison = 0;
  int sk_matches_zero = 0;
  if (rk == 0) {
    uint8_t* tmp = __real_malloc((size_t)sdith_keygen_tmp_bytes(P) + 64);
    if (!tmp) abort();
    /* Bytes [16..31] (sk_seed) retain the prior 0xA5 heap residue untouched by tcache. */
    uint8_t ent[64];
    memcpy(ent, pk, lb);
    memset(ent + lb, 0xA5, lb);
    sdith_keygen(P, sk_ref, pk_ref, ent, tmp);
    sk_matches_poison = (memcmp(sk, sk_ref, sizeof sk) == 0);
    memset(ent + lb, 0x00, lb);
    sdith_keygen(P, sk_ref, pk_ref, ent, tmp);
    sk_matches_zero = (memcmp(sk, sk_ref, sizeof sk) == 0);
    free(tmp);
  }
  printf("poison_rk=%d\n", rk);
  printf("poison_sk_matches_a5=%d\n", sk_matches_poison);
  printf("poison_sk_matches_zero=%d\n", sk_matches_zero);
  if (rk == 0) {
    printf("poison_pk_seed_hex=");
    print_hex(pk, lb);
    printf("\n");
  }
}

static void run_malloc_sites(void) {
  static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
  static unsigned char msg[32] = "SDitH-12 malloc-fail test msg!!";
  static unsigned char sm[CRYPTO_BYTES + sizeof msg];
  static unsigned char mo[CRYPTO_BYTES + sizeof msg];
  unsigned long long smlen = 0, mlen = 0;

  rng_mode = RNG_HEALTHY;
  if (crypto_sign_keypair(pk, sk) != 0) abort();
  if (crypto_sign(sm, &smlen, msg, sizeof msg, sk) != 0) abort();
  if (crypto_sign_open(mo, &mlen, sm, smlen, pk) != 0) abort();

  const char* names[5] = {
      "keygen_entropy",
      "keygen_tmp",
      "sign_entropy",
      "sign_tmp",
      "open_tmp"
  };

  for (int site = 0; site < 5; site++) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) abort();
    if (pid == 0) {
      int rc = -999;
      malloc_seen = 0;
      malloc_arm = 1;
      if (site == 0) {
        malloc_fail_on = 1;
        rc = crypto_sign_keypair(pk, sk);
      } else if (site == 1) {
        malloc_fail_on = 2;
        rc = crypto_sign_keypair(pk, sk);
      } else if (site == 2) {
        malloc_fail_on = 1;
        rc = crypto_sign(sm, &smlen, msg, sizeof msg, sk);
      } else if (site == 3) {
        malloc_fail_on = 2;
        rc = crypto_sign(sm, &smlen, msg, sizeof msg, sk);
      } else {
        malloc_fail_on = 1;
        rc = crypto_sign_open(mo, &mlen, sm, smlen, pk);
      }
      malloc_arm = 0;
      _exit(rc == -1 ? 42 : (rc == 0 ? 10 : 20));
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) abort();
    if (WIFSIGNALED(st)) {
      printf("malloc_site_%s=SIG:%d\n", names[site], WTERMSIG(st));
    } else if (WIFEXITED(st)) {
      int code = WEXITSTATUS(st);
      if (code == 42) printf("malloc_site_%s=RET:-1\n", names[site]);
      else if (code == 10) printf("malloc_site_%s=RET:0\n", names[site]);
      else printf("malloc_site_%s=EXIT:%d\n", names[site], code);
    } else {
      printf("malloc_site_%s=OTHER\n", names[site]);
    }
  }
}

int main(int argc, char** argv) {
  const char* mode = (argc > 1) ? argv[1] : "all";
  if (!strcmp(mode, "zero")) {
    run_rng_case("zero", RNG_FAIL_ZERO);
  } else if (!strcmp(mode, "nowrite")) {
    run_rng_case("nowrite", RNG_FAIL_NOWRITE);
  } else if (!strcmp(mode, "poison")) {
    run_poisoned_heap_case();
  } else if (!strcmp(mode, "healthy")) {
    run_rng_case("healthy", RNG_HEALTHY);
  } else if (!strcmp(mode, "malloc")) {
    run_malloc_sites();
  } else {
    return 2;
  }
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
                  sign_c: Path) -> Path:
    out = tmp / name
    out.mkdir()
    inc = [
        "-O3", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
        f"-I{CAT1_FAST / 'src'}",
        f"-I{CAT1_FAST / 'generator'}",
    ]
    sign_obj = out / "sign.o"
    drv_src = out / "driver.c"
    drv_src.write_text(DRIVER_C)
    drv_obj = out / "driver.o"
    for cmd in (
        [gcc, *inc, "-c", str(sign_c), "-o", str(sign_obj)],
        [gcc, *inc, "-c", str(drv_src), "-o", str(drv_obj)],
    ):
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed ({name}):\n{res.stderr[-1500:]}")
    exe = out / "driver"
    link = run(
        [gcc, *map(str, common_objs), str(sign_obj), str(drv_obj),
         "-Wl,--wrap=malloc", "-lm", "-o", str(exe)],
        timeout=TIMEOUT,
    )
    if link.returncode != 0:
        raise RuntimeError(f"link failed ({name}):\n{link.stderr[-1500:]}")
    return exe


def run_modes(exe: Path, modes: tuple[str, ...]) -> dict[str, str]:
    merged: dict[str, str] = {}
    for mode in modes:
        res = run([str(exe), mode], timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"{exe.name} {mode} failed (rc={res.returncode}): {res.stderr}")
        merged.update(parse_kv(res.stdout))
    return merged


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Verifies byte-identical generator/sign.c, generator/rng.h, and generator/rng.c "
            "across all 24 Reference and Optimized directories; demonstrates on unmodified "
            "Reference cat1_fast (-O3 -DNDEBUG) that a failing external int randombytes "
            "provider (both zero-filling and non-writing) leaves crypto_sign_keypair and "
            "crypto_sign returning 0 with all-zero sk_seed and root_seed (plus 8-byte "
            "heap/tcache residue in public salt/pk_seed on recycled chunks), that all 5 "
            "unchecked malloc sites fail closed with SIGSEGV, and that healthy RNG and "
            "status-checking patched controls behave cleanly."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        libc_name, libc_ver = platform.libc_ver()
        ver_parts = [int(x) for x in re.findall(r"\d+", libc_ver)[:2]]
        ver_tuple = tuple(ver_parts) if len(ver_parts) == 2 else (0, 0)
        tunables = os.environ.get("GLIBC_TUNABLES", "")
        tcache_disabled = bool(re.search(r"glibc\.malloc\.tcache_count=0(?::|$)", tunables))
        if (
            platform.system() != "Linux"
            or struct.calcsize("P") != 8
            or libc_name != "glibc"
            or ver_tuple < (2, 32)
            or tcache_disabled
        ):
            raise Skip(
                f"64-bit Linux glibc >= 2.32 with tcache enabled required for safe-linking "
                f"tcache residue check (got {platform.system()} {struct.calcsize('P') * 8}-bit "
                f"{libc_name} {libc_ver}, tcache_disabled={tcache_disabled})"
            )
        gcc = shutil.which("gcc")
        if gcc is None:
            raise Skip("gcc is required")

        checks = result["checks"]
        measurements = result["measurements"]
        hashes = result["source_sha256"]
        assert isinstance(checks, dict) and isinstance(measurements, dict) and isinstance(hashes, dict)

        all_pinned_ok = True
        for rel, expected in PINNED_SHA256.items():
            ok = True
            for root in (REF_ROOT, OPT_ROOT):
                for s in SETS:
                    if sha256(root / s / rel) != expected:
                        ok = False
            hashes[f"{{Reference,Optimized}}_Implementation/*/{rel}"] = expected if ok else "MISMATCH"
            if not ok:
                all_pinned_ok = False
        checks["pinned_sources_byte_identical_across_24_dirs"] = all_pinned_ok

        sign_lines = (CAT1_FAST / "generator/sign.c").read_text().splitlines()
        rng_h_text = (CAT1_FAST / "generator/rng.h").read_text()
        rng_c_text = (CAT1_FAST / "generator/rng.c").read_text()
        checks["source_sign_c_ignores_randombytes_and_malloc"] = (
            sign_lines[23].strip() == "uint8_t* entropy = malloc(entropy_bytes);"
            and sign_lines[24].strip() == "uint8_t* tmp_space = malloc(tmp_bytes);"
            and sign_lines[25].strip() == "randombytes(entropy, entropy_bytes);"
            and sign_lines[39].strip() == "uint8_t* entropy = malloc(entropy_bytes);"
            and sign_lines[40].strip() == "uint8_t* tmp_space = malloc(tmp_bytes);"
            and sign_lines[41].strip() == "randombytes(entropy, entropy_bytes);"
            and sign_lines[57].strip() == "uint8_t* tmp_space = malloc(tmp_bytes);"
            and "#define RNG_SUCCESS 0" in rng_h_text
            and "int randombytes(" in rng_h_text
            and "return RNG_SUCCESS;" in rng_c_text
        )

        with tempfile.TemporaryDirectory(prefix="sdith_12_") as td:
            tmp = Path(td)
            probe = tmp / "wrap_probe.c"
            probe.write_text(
                "#include <stddef.h>\n"
                "extern void* __real_malloc(size_t n);\n"
                "void* __wrap_malloc(size_t n){return __real_malloc(n);}\n"
                "int main(void){void* p = __wrap_malloc(16); return p == 0;}\n"
            )
            if run([gcc, str(probe), "-Wl,--wrap=malloc", "-o", str(tmp / "wp")]).returncode != 0:
                raise Skip("linker does not support -Wl,--wrap=malloc")

            common_objs = compile_common_objects(gcc, tmp)
            exe_unmod = build_variant(gcc, tmp, common_objs, "unmod", CAT1_FAST / "generator/sign.c")
            patched_sign = tmp / "sign_repaired.c"
            patched_sign.write_text(REPAIRED_SIGN_C)
            exe_fix = build_variant(gcc, tmp, common_objs, "repaired", patched_sign)

            kv_unmod = run_modes(exe_unmod, ("zero", "nowrite", "poison", "healthy", "malloc"))
            kv_fix = run_modes(exe_fix, ("zero", "nowrite", "healthy", "malloc"))

        segv_str = f"SIG:{int(signal.SIGSEGV)}"
        sites = ("keygen_entropy", "keygen_tmp", "sign_entropy", "sign_tmp", "open_tmp")

        checks["unmodified_zero_fill_rng_fail_returns_0_with_zero_seeds"] = (
            kv_unmod.get("zero_rk1") == "0"
            and kv_unmod.get("zero_fails_k1") == "1"
            and kv_unmod.get("zero_pk1_seed_allzero") == "1"
            and kv_unmod.get("zero_sk1_zero_seed_match") == "1"
            and kv_unmod.get("zero_pk1_zero_seed_match") == "1"
            and kv_unmod.get("zero_rs") == "0"
            and kv_unmod.get("zero_ro") == "0"
            and kv_unmod.get("zero_sig_zero_root_match") == "1"
        )
        checks["unmodified_nowrite_rng_fail_returns_0_with_zero_secret_seeds_and_heap_residue"] = (
            kv_unmod.get("nowrite_rk1") == "0"
            and kv_unmod.get("nowrite_rs") == "0"
            and kv_unmod.get("nowrite_ro") == "0"
            and kv_unmod.get("nowrite_sig_zero_root_match") == "1"
            and kv_unmod.get("nowrite_rk2") == "0"
            and kv_unmod.get("nowrite_sk2_zero_seed_match") == "1"
            and kv_unmod.get("poison_rk") == "0"
            and kv_unmod.get("poison_sk_matches_a5") == "1"
            and kv_unmod.get("poison_sk_matches_zero") == "0"
        )
        checks["unmodified_recycled_tcache_leaks_8B_prefix_in_salt_and_pk2"] = (
            kv_unmod.get("nowrite_salt_lo8_nonzero") == "1"
            and kv_unmod.get("nowrite_salt_hi8_zero") == "1"
            and kv_unmod.get("nowrite_pk2_lo8_nonzero") == "1"
            and kv_unmod.get("nowrite_pk2_hi8_zero") == "1"
        )
        checks["unmodified_all_5_malloc_failures_fail_closed_with_sigsegv"] = all(
            kv_unmod.get(f"malloc_site_{s}") == segv_str for s in sites
        )
        checks["control_healthy_rng_succeeds_without_zero_seed_match"] = (
            kv_unmod.get("healthy_rk1") == "0"
            and kv_unmod.get("healthy_sk1_zero_seed_match") == "0"
            and kv_unmod.get("healthy_rs") == "0"
            and kv_unmod.get("healthy_ro") == "0"
            and kv_unmod.get("healthy_sig_zero_root_match") == "0"
        )
        checks["control_patched_sign_c_fails_closed_on_rng_and_all_5_malloc_failures"] = (
            kv_fix.get("zero_rk1") == "-1"
            and kv_fix.get("zero_rs") == "-1"
            and kv_fix.get("nowrite_rk1") == "-1"
            and kv_fix.get("nowrite_rs") == "-1"
            and kv_fix.get("healthy_rk1") == "0"
            and kv_fix.get("healthy_rs") == "0"
            and kv_fix.get("healthy_ro") == "0"
            and all(kv_fix.get(f"malloc_site_{s}") == "RET:-1" for s in sites)
        )

        measurements["unmodified"] = kv_unmod
        measurements["patched_control"] = kv_fix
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
