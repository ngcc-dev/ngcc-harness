#!/usr/bin/env python3
"""FAEST-18: Informational implementation hygiene findings — Reference fail-closed
unchecked allocations, Reference-only KeccakP-1600-opt64.c FastLoop alignment UB,
unguarded empty-message memmove nonnull UB, and dead N_MULT%8 mask / unbounded ctr loop.

Checks and PASS-gates all four pure Implementation-layer sub-items:
  1. Reference_Implementation -DNDEBUG unchecked allocations (Makefile:4,
     faest_impl.c, utils.c, vole.c, bavc.c, faest_aes_{128,192,256}.c):
       - 12-directory source audit confirming Makefile:4 sets -DNDEBUG and
         vole.c:330-336 (bavc_rec.s) is the sole explicit NULL check across all
         86 proof/verification allocation statements;
       - live -Wl,--wrap=malloc,--wrap=calloc,--wrap=aligned_alloc per-site OOM
         sweep across all 65 signing and 52 verification allocations reached in
         Reference faest_128f, confirming 100% fail-closed termination (65/65
         sign SIGSEGV; 1/52 verify -1 at vole.c:330 and 51/52 SIGSEGV; 0 fail-open).
  2. Reference_Implementation-only misaligned uint64_t* loads in
     sha3/KeccakP-1600-opt64.c:
       - 12-dir Reference vs. 12-dir aarch64 (load-store.h XKCP_load64 memcpy)
         and 12-dir avx2 source pin;
       - live -fsanitize=alignment -fno-sanitize-recover=alignment builds of
         Reference faest_128f on mlen = 3 distinguishing the default first trap
         at KeccakP1600_AddLanes :156 in hash_iv -> H4 on signature_iv_pre =
         sm + 5153 (1 mod 8, offset 0) from the later -DNO_MISALIGNED_ACCESSES
         trap at KeccakF1600_FastLoop_Absorb :535 in hash_challenge_1 on
         c + 104 (3 mod 8), after the offset-64 AddBytesInLane memcpy prefix;
         UBSan trap-line/address-modulus and static call-path/offset anchors
         PASS-gate this distinction, while memcpy-lane repaired Reference and unmodified avx2
         faest_128f controls both pass cleanly with 0 errors.
  3. Unguarded (NULL, 0) empty-message memmove UB in Reference crypto_sign.c:26,44
     and AVX2/AArch64 api.hpp:56,72:
       - 36-directory source pin and live -fsanitize=nonnull-attribute runs
         confirming crypto_sign(..., NULL, 0, sk) and crypto_sign_open(NULL, ...,
         sm, CRYPTO_BYTES, pk) trap in both Reference and AVX2, while guarded
         (`if (mlen > 0)` / `if (m_length > 0)`) controls pass with 0 errors.
  4. Dead N_MULT % 8 padding mask (faest_sig.hpp:145-155, all 24 avx2/aarch64
     dirs) and unbounded uint32_t ctr grinding loop
     (faest_impl.c:465, all 12 Reference dirs):
       - N_MULT in {312, 504, 696, 704} verified divisible by 8 across all 12
         parameter sets while MASK = ~((1 << (8 - r)) - 1) is inverted for all
         asymmetric nonzero remainders r in {1, 2, 3, 5, 6, 7};
       - FAEST-spec.pdf Fig. 8.2 (p. 65) / Section 10 G_5 (p. 117) and
         vector_com.inc:1066-1069 counter-abort anchors verified alongside an
         empirical 65,536-trial BAVC.Open rate measurement on faest_192s
         (w_grind = 12), recorded as context only rather than a probability
         upper-bound proof.

Prerequisites:
  64-bit Linux x86-64 with AVX, AVX2, BMI1, BMI2, FMA, MOVBE, ABM, POPCNT,
  F16C, RDRAND, FSGSBASE, AES-NI, and PCLMULQDQ; gcc, g++ (-std=c++23), a linker
  supporting --wrap, UBSan (-fsanitize=alignment,nonnull-attribute), OpenSSL
  libcrypto headers/lib, and pdftotext; exits 77 / SKIP cleanly if unavailable.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import platform
import re
import shutil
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
SPEC_PDF = HERE / "FAEST-spec.pdf"
CANDIDATE = "FAEST-18"
JOBS = min(16, os.cpu_count() or 8)
TIMEOUT = 120

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

HOST_FLAGS = {
    "avx", "avx2", "bmi1", "bmi2", "fma", "movbe", "abm", "popcnt",
    "f16c", "rdrand", "fsgsbase", "aes", "pclmulqdq",
}

SPEC_SHA256 = "a880ae59c1f35e0a54a83316de85e2b70bf3ca80f1b4b593340008bc4ef9107b"

PINNED_REF_12 = {
    "Makefile": "336d58a7e5953936673cd55c4f35da254a13c3cde1ce6e8835695cd2e74b0013",
    "faest_impl.c": "90fd42dc5982ebd7107e0c26af6cf8bfe374298c69fc91dc354cfc607717af71",
    "random_oracle.c": "94d8a959b985fbe955b76c62989b6a0ce6c006fb4eede1cfe85c0a5b27afc227",
    "parameters.h": "b65b8e9e1c4d8a1e882a808b4abbe8a44755ce46d905f169d91d2d6facf949c5",
    "vole.c": "06983ecb8f3caafaeb7d3a9ae7a04d6ae3c9230e20a77ce944aa6ebc0b519a49",
    "utils.c": "7161ca1398532773769c08d699524f8caaba07d84f90c5025bc318acdd8d20d2",
    "bavc.c": "837e6f26675f1c8e32382e49ea68c1bc5ba7111a2276d365d234481c33ab1d83",
    "faest_aes_128.c": "71f7db11bf83dd44d9dac7c445a9a06140895cbc0c455a2946a80e40e57707fe",
    "faest_aes_192.c": "419bc09f065e8c0098c7581da14b49e24ade7a538b75a49ad07b03f6d1a8efd6",
    "faest_aes_256.c": "89cb8ec2764c8e8dbecec755f90e8d9dc8a3ace0e1191fa41b9e29f0961ca248",
    "compat.h": "81fb370004a3959aab77464c6fec48688b6ae64a470db14b32318f7eef3cfa89",
    "sha3/KeccakP-1600-opt64.c": "b66afacd81e5d1128722f616c690d3b68e16dd72203b248ede940eec563eaa6e",
    "sha3/KeccakP-1600-SnP.h": "33fbb3574de178289f4e9edf87d885ab19886254fcb3da740334103be073ced3",
    "sha3/SnP-Relaned.h": "ed9f475f38abbec81c86c22122bf951e108f88471a47bc1cd7a01a8d3bd9812a",
}

PINNED_ADD_24 = {
    "faest_sig.hpp": "842cf7b1ccb22e8b262a2a80df96b97aa774a03cacd89c5e96e835a2eb9eb796",
    "api.hpp": "907d80abf9cfec2868225820e34b2c4828f7dcde3a896724ac0fb4aba85f76da",
    "vector_com.inc": "9605c965bf2c5b38f03d0d7dea33cb72c38f17fa8ae891c37a850463594bcb41",
    "sha3/load-store.h": "d6279858810b8ce0d04a212fd164bef993a91c4abc650db8c53af57b74322ca7",
}

PINNED_AARCH64_12 = {
    "sha3/KeccakP-1600-opt64.c": "835a8bf731942067839af1ffb91c33ebff095848379c08f692da661f23ef6407",
}

UB_DRIVER_C = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>

#include "api.h"

static uint64_t rng_state = UINT64_C(0xFAE5701800000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

int main(int argc, char** argv) {
  struct rlimit rl_zero = {0, 0};
  setrlimit(RLIMIT_CORE, &rl_zero);
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);

  if (argc < 2) return 2;
  const char* mode = argv[1];

  if (strcmp(mode, "unaligned_mlen3") == 0) {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    if (crypto_sign_keypair(pk, sk) != 0) return 3;
    __attribute__((aligned(64))) unsigned char sm[64 + CRYPTO_BYTES];
    __attribute__((aligned(64))) unsigned char out[64 + CRYPTO_BYTES];
    const unsigned char msg[3] = {'A', 'B', 'C'};
    unsigned long long smlen = 0, outlen = 0;
    int sign_rc = crypto_sign(sm, &smlen, msg, 3, sk);
    int open_rc = crypto_sign_open(out, &outlen, sm, smlen, pk);
    int ok = (sign_rc == 0 && open_rc == 0 && outlen == 3 && memcmp(out, msg, 3) == 0);
    printf("sign_rc=%d\nopen_rc=%d\nok=%d\n", sign_rc, open_rc, ok);
    return ok ? 0 : 1;
  }

  if (strcmp(mode, "null_empty_sign") == 0) {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    if (crypto_sign_keypair(pk, sk) != 0) return 3;
    __attribute__((aligned(64))) unsigned char sm[CRYPTO_BYTES + 64];
    unsigned long long smlen = 0;
    int sign_rc = crypto_sign(sm, &smlen, NULL, 0, sk);
    printf("sign_rc=%d\nsmlen=%llu\n", sign_rc, smlen);
    return sign_rc == 0 ? 0 : 1;
  }

  if (strcmp(mode, "null_empty_open") == 0) {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    if (crypto_sign_keypair(pk, sk) != 0) return 3;
    unsigned char dummy = 0;
    __attribute__((aligned(64))) unsigned char sm[CRYPTO_BYTES + 64];
    unsigned long long smlen = 0, outlen = 99;
    if (crypto_sign(sm, &smlen, &dummy, 0, sk) != 0) return 4;
    int open_rc = crypto_sign_open(NULL, &outlen, sm, smlen, pk);
    printf("open_rc=%d\noutlen=%llu\n", open_rc, outlen);
    return (open_rc == 0 && outlen == 0) ? 0 : 1;
  }

  return 2;
}
"""

OOM_SWEEP_DRIVER_C = r"""
#define _GNU_SOURCE
#include <openssl/evp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "api.h"
#include "bavc.h"
#include "faest_128f.h"
#include "instances.h"
#include "utils.h"

static uint64_t rng_state = UINT64_C(0xFAE5701700000099);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

void* __real_malloc(size_t size);
void* __real_calloc(size_t nmemb, size_t size);
void* __real_aligned_alloc(size_t alignment, size_t size);

static int g_track_allocs = 0;
static int g_alloc_idx = 0;
static int g_fail_at = 0;

void* __wrap_malloc(size_t size) {
  if (g_track_allocs) {
    ++g_alloc_idx;
    if (g_fail_at > 0 && g_alloc_idx == g_fail_at) return NULL;
  }
  return __real_malloc(size);
}

void* __wrap_calloc(size_t nmemb, size_t size) {
  if (g_track_allocs) {
    ++g_alloc_idx;
    if (g_fail_at > 0 && g_alloc_idx == g_fail_at) return NULL;
  }
  return __real_calloc(nmemb, size);
}

void* __wrap_aligned_alloc(size_t alignment, size_t size) {
  if (g_track_allocs) {
    ++g_alloc_idx;
    if (g_fail_at > 0 && g_alloc_idx == g_fail_at) return NULL;
  }
  return __real_aligned_alloc(alignment, size);
}

int main(void) {
  struct rlimit rl_zero = {0, 0};
  setrlimit(RLIMIT_CORE, &rl_zero);
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);

  EVP_CIPHER_CTX* warm = EVP_CIPHER_CTX_new();
  if (warm) {
    uint8_t zero16[16] = {0};
    EVP_EncryptInit_ex(warm, EVP_aes_128_ecb(), NULL, zero16, NULL);
    EVP_CIPHER_CTX_free(warm);
  }

  uint8_t pk[CRYPTO_PUBLICKEYBYTES];
  uint8_t sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pk, sk) != 0) return 2;

  const uint8_t msg[20] = "FAEST-18-oom-witness";
  const uint8_t rho[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
  uint8_t valid_sig[CRYPTO_BYTES];
  size_t siglen = CRYPTO_BYTES;

  g_alloc_idx = 0;
  g_fail_at = 0;
  g_track_allocs = 1;
  int healthy_sign_rc = faest_128f_sign_with_randomness(
      sk, msg, sizeof(msg), rho, sizeof(rho), valid_sig, &siglen);
  g_track_allocs = 0;
  int n_sign_allocs = g_alloc_idx;

  g_alloc_idx = 0;
  g_fail_at = 0;
  g_track_allocs = 1;
  int healthy_ver_rc = faest_128f_verify(pk, msg, sizeof(msg), valid_sig, CRYPTO_BYTES);
  g_track_allocs = 0;
  int n_ver_allocs = g_alloc_idx;

  if (healthy_sign_rc != 0 || healthy_ver_rc != 0 || n_sign_allocs <= 0 || n_ver_allocs <= 0) {
    return 3;
  }

  int sign_sigsegv = 0, sign_clean_err = 0, sign_fail_open = 0, sign_other = 0;
  for (int k = 1; k <= n_sign_allocs; ++k) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
      prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
      uint8_t out_sig[CRYPTO_BYTES];
      memset(out_sig, 0xA5, sizeof(out_sig));
      size_t sl = CRYPTO_BYTES;
      g_alloc_idx = 0;
      g_fail_at = k;
      g_track_allocs = 1;
      int rc = faest_128f_sign_with_randomness(
          sk, msg, sizeof(msg), rho, sizeof(rho), out_sig, &sl);
      g_track_allocs = 0;
      _exit(rc == 0 ? 100 : 101);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV) {
      ++sign_sigsegv;
    } else if (WIFEXITED(status) && WEXITSTATUS(status) == 101) {
      ++sign_clean_err;
    } else if (WIFEXITED(status) && WEXITSTATUS(status) == 100) {
      ++sign_fail_open;
    } else {
      ++sign_other;
    }
  }

  int ver_sigsegv = 0, ver_clean_err = 0, ver_fail_open = 0, ver_other = 0;
  int ver_clean_err_site = -1;
  for (int k = 1; k <= n_ver_allocs; ++k) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
      prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
      g_alloc_idx = 0;
      g_fail_at = k;
      g_track_allocs = 1;
      int rc = faest_128f_verify(pk, msg, sizeof(msg), valid_sig, CRYPTO_BYTES);
      g_track_allocs = 0;
      _exit(rc == 0 ? 100 : (rc == -1 ? 101 : 102));
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV) {
      ++ver_sigsegv;
    } else if (WIFEXITED(status) && WEXITSTATUS(status) == 101) {
      ++ver_clean_err;
      ver_clean_err_site = k;
    } else if (WIFEXITED(status) && WEXITSTATUS(status) == 100) {
      ++ver_fail_open;
    } else {
      ++ver_other;
    }
  }

  const faest_paramset_t* p192s = faest_get_paramset(FAEST_192S);
  const unsigned int s_bytes = (2 * p192s->L - 1 + 7) / 8;
  uint8_t* s_bits = malloc(s_bytes);
  int open_hits_192s = 0;
  const int trials_192s = 65536;
  for (int t = 0; t < trials_192s; ++t) {
    uint8_t ch[24];
    randombytes(ch, sizeof(ch));
    ch[22] &= 0x0f;
    ch[23] = 0x00;
    uint16_t idelta[MAX_TAU];
    if (!decode_all_chall_3(idelta, ch, p192s)) continue;
    memset(s_bits, 0, s_bytes);
    unsigned int nh = 0;
    const unsigned int tmp_half = 1u << (p192s->k - 1);
    const unsigned int mask = tmp_half - 1;
    for (unsigned int i = 0; i < p192s->tau; ++i) {
      unsigned int j = idelta[i];
      unsigned int alpha = (j < tmp_half)
          ? (p192s->L - 1 + p192s->tau * j + i)
          : (p192s->L - 1 + p192s->tau * tmp_half + p192s->tau1 * (j & mask) + i);
      ptr_set_bit(s_bits, alpha, 1);
      ++nh;
      while (alpha > 0 && ptr_get_bit(s_bits, (alpha - 1) / 2) == 0) {
        alpha = (alpha - 1) / 2;
        ptr_set_bit(s_bits, alpha, 1);
        ++nh;
      }
    }
    if (nh - 2 * p192s->tau + 1 <= p192s->T_open) {
      ++open_hits_192s;
    }
  }
  free(s_bits);

  printf("healthy_sign_rc=%d\nhealthy_ver_rc=%d\n", healthy_sign_rc, healthy_ver_rc);
  printf("n_sign_allocs=%d\nsign_sigsegv=%d\nsign_clean_err=%d\nsign_fail_open=%d\nsign_other=%d\n",
         n_sign_allocs, sign_sigsegv, sign_clean_err, sign_fail_open, sign_other);
  printf("n_ver_allocs=%d\nver_sigsegv=%d\nver_clean_err=%d\nver_clean_err_site=%d\nver_fail_open=%d\nver_other=%d\n",
         n_ver_allocs, ver_sigsegv, ver_clean_err, ver_clean_err_site, ver_fail_open, ver_other);
  printf("bavc_192s_open_hits=%d\nbavc_192s_trials=%d\n", open_hits_192s, trials_192s);
  return 0;
}
"""

OPT64_FASTLOOP_OLD = """\
    uint64_t *stateAsLanes = (uint64_t*)state;
    uint64_t *inDataAsLanes = (uint64_t*)data;

    copyFromState(A, stateAsLanes)
    while(dataByteLen >= laneCount*8) {
        addInput(A, inDataAsLanes, laneCount)
        rounds24
        inDataAsLanes += laneCount;
        dataByteLen -= laneCount*8;
    }"""

OPT64_FASTLOOP_NEW = """\
    uint64_t *stateAsLanes = (uint64_t*)state;
    const unsigned char *curData = data;
    uint64_t alignedLanes[25];

    copyFromState(A, stateAsLanes)
    while(dataByteLen >= laneCount*8) {
        memcpy(alignedLanes, curData, laneCount*8);
        addInput(A, alignedLanes, laneCount)
        rounds24
        curData += laneCount*8;
        dataByteLen -= laneCount*8;
    }"""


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


def misaligned_mod8(stderr: str) -> int | None:
    match = re.search(r"misaligned address 0x([0-9a-fA-F]+)", stderr)
    return int(match.group(1), 16) % 8 if match else None


def host_flags() -> set[str]:
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return set()
    for line in cpuinfo.read_text(errors="replace").splitlines():
        if line.lower().startswith("flags"):
            return set(line.split(":", 1)[1].lower().split())
    return set()


def check_prerequisites(tmp: Path) -> tuple[str, str, str]:
    if platform.system().lower() != "linux" or struct.calcsize("P") != 8:
        raise Skip("64-bit Linux host is required")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        raise Skip("x86-64 host is required for AVX2 UBSan control")
    missing = sorted(HOST_FLAGS - host_flags())
    if missing:
        raise Skip("host CPU lacks " + " ".join(missing))
    gcc = shutil.which("gcc")
    gxx = shutil.which("g++")
    pdftotext = shutil.which("pdftotext")
    if not gcc or not gxx or not pdftotext:
        raise Skip("gcc, g++, and pdftotext are required")

    p_c = tmp / "prereq.c"
    p_exe = tmp / "prereq"
    p_c.write_text(
        "#include <openssl/evp.h>\n"
        "#include <stdint.h>\n"
        "__attribute__((noinline)) uint64_t rd64(const void* p){return *(const uint64_t*)p;}\n"
        "int main(void){\n"
        "  if (EVP_aes_128_ecb() == NULL) return 2;\n"
        "  uint8_t b[16] = {0};\n"
        "  return (int)rd64(b + 1);\n"
        "}\n"
    )
    r = run([gcc, "-O1", "-std=gnu11", "-fsanitize=alignment,nonnull-attribute",
             "-fno-sanitize-recover=alignment,nonnull-attribute",
             str(p_c), "-lcrypto", "-o", str(p_exe)], timeout=TIMEOUT)
    if r.returncode != 0:
        raise Skip("OpenSSL headers/libcrypto or GCC UBSan runtime unavailable")
    ub = run([str(p_exe)], timeout=TIMEOUT)
    if ub.returncode == 0 or "misaligned address" not in ub.stderr:
        raise Skip("UBSan -fsanitize=alignment did not trap misaligned probe")

    p_cpp = tmp / "prereq23.cpp"
    p_cpp.write_text("int main(){ [[assume(true)]]; return 0; }\n")
    if run([gxx, "-std=c++23", "-c", str(p_cpp), "-o", str(tmp / "p23.o")], timeout=TIMEOUT).returncode != 0:
        raise Skip("g++ lacks -std=c++23 support")
    return gcc, gxx, pdftotext


def check_sources_and_static_items(pdftotext: str) -> tuple[dict[str, bool], dict[str, str], dict[str, object]]:
    checks: dict[str, bool] = {}
    hashes: dict[str, str] = {}
    meta: dict[str, object] = {}

    spec_h = sha256(SPEC_PDF)
    hashes["FAEST-spec.pdf"] = spec_h
    pin_ok = (spec_h == SPEC_SHA256)

    for rel, expected in PINNED_REF_12.items():
        ok = all(sha256(REF_ROOT / s / rel) == expected for s in SETS)
        hashes[f"Reference_Implementation/*/{rel}"] = expected if ok else "MISMATCH"
        pin_ok = pin_ok and ok

    for rel, expected in PINNED_ADD_24.items():
        ok = all(
            sha256(root / s / rel) == expected
            for root in (AVX2_ROOT, AARCH64_ROOT)
            for s in SETS
        )
        hashes[f"Additional_Implementations/{{avx2,aarch64}}/*/{rel}"] = expected if ok else "MISMATCH"
        pin_ok = pin_ok and ok

    for rel, expected in PINNED_AARCH64_12.items():
        ok = all(sha256(AARCH64_ROOT / s / rel) == expected for s in SETS)
        hashes[f"Additional_Implementations/aarch64/*/{rel}"] = expected if ok else "MISMATCH"
        pin_ok = pin_ok and ok

    checks["pinned_sources_across_12_ref_and_24_additional_dirs"] = pin_ok

    # 1. Source audit: Reference -DNDEBUG unchecked allocations (vole.c:330 sole explicit NULL check)
    ref_base = REF_ROOT / "faest_128f"
    mk_txt = (ref_base / "Makefile").read_text()
    alloc_sites: list[str] = []
    explicit_null_checks: list[str] = []
    audit_files = (
        "faest_impl.c", "utils.c", "vole.c", "bavc.c",
        "faest_aes_128.c", "faest_aes_192.c", "faest_aes_256.c",
    )
    for fname in audit_files:
        lines = (ref_base / fname).read_text().splitlines()
        for idx, line in enumerate(lines, 1):
            s = line.strip()
            if s.startswith("#define BFSSS_ALLOC") or s.startswith("faest_aligned_alloc("):
                continue
            if fname == "utils.c" and "alloc_pointer_array(" in s:
                continue
            if re.search(r"\b(malloc|calloc|BFSSS_ALLOC|alloc_pointer_array)\s*\(", s):
                alloc_sites.append(f"{fname}:{idx}")
                window = "\n".join(lines[idx - 1: min(len(lines), idx + 5)])
                m_var = re.match(r"(?:[A-Za-z0-9_*]+\s+)*([A-Za-z0-9_.\->]+)\s*=", s)
                if m_var:
                    vname = re.escape(m_var.group(1))
                    if re.search(rf"if\s*\(\s*!{vname}\b|if\s*\(\s*{vname}\s*==\s*NULL\b", window):
                        explicit_null_checks.append(f"{fname}:{idx}")
    meta["reference_allocation_audit"] = {
        "total_proof_verify_alloc_statements": len(alloc_sites),
        "explicit_null_checked_sites": explicit_null_checks,
    }
    checks["source_item1_ref_ndebug_sole_explicit_null_check_is_vole_c_330"] = (
        "-DNDEBUG" in mk_txt
        and len(alloc_sites) == 86
        and explicit_null_checks == ["vole.c:330"]
    )

    # 2. Source check: Reference opt64 misaligned uint64_t* casts vs AArch64/AVX2 load-store.h XKCP_load64
    ref_opt64 = (ref_base / "sha3/KeccakP-1600-opt64.c").read_text()
    ref_snp = (ref_base / "sha3/KeccakP-1600-SnP.h").read_text()
    arm_opt64 = (AARCH64_ROOT / "faest_128f/sha3/KeccakP-1600-opt64.c").read_text()
    arm_ls = (AARCH64_ROOT / "faest_128f/sha3/load-store.h").read_text()
    checks["source_item2_ref_only_keccak_opt64_misaligned_casts_vs_aarch64_load_store"] = (
        not (ref_base / "sha3/load-store.h").exists()
        and "((uint64_t*)data)[i+0]" in ref_opt64
        and "uint64_t *inDataAsLanes = (uint64_t*)data;" in ref_opt64
        and "#define KeccakF1600_FastLoop_supported" in ref_snp
        and '#include "load-store.h"' in arm_opt64
        and "XKCP_load64(data+(i+0)*8)" in arm_opt64
        and "memcpy(&v, p, sizeof(v));" in arm_ls
    )

    impl_txt = (ref_base / "faest_impl.c").read_text()
    random_oracle_txt = (ref_base / "random_oracle.c").read_text()
    relaned_txt = (ref_base / "sha3/SnP-Relaned.h").read_text()
    params_txt = (ref_base / "parameters.h").read_text()
    sig_size = int(re.search(r"#define FAEST_128F_SIG_SIZE\s+(\d+)", params_txt).group(1))
    ell = int(re.search(r"#define FAEST_128F_ELL\s+(\d+)", params_txt).group(1))
    tau = int(re.search(r"#define FAEST_128F_TAU\s+(\d+)", params_txt).group(1))
    iv_pre_offset = 3 + sig_size - 4 - 16
    c_bytes = (ell // 8) * (tau - 1)
    first_c_partial = 168 - 64
    meta["item2_alignment_call_path_offsets"] = {
        "mlen": 3, "sig_size": sig_size, "signature_iv_pre_offset": iv_pre_offset,
        "signature_iv_pre_mod8": iv_pre_offset % 8, "c_mod8": 3,
        "challenge_prefix_byteIOIndex": 64, "c_bytes": c_bytes,
        "first_c_partial": first_c_partial, "remaining_c_bytes": c_bytes - first_c_partial,
        "c_plus_first_partial_mod8": (3 + first_c_partial) % 8,
    }
    checks["source_item2_alignment_call_paths_and_offsets"] = (
        "return base_ptr + params->sig_size - sizeof(uint32_t) - IV_SIZE;" in impl_txt
        and "H4(iv, iv_pre, mu, lambda);" in impl_txt
        and "hash_update(&ctx, pre_iv, IV_SIZE);" in random_oracle_txt
        and "H2_update(&h2_ctx, c, ell_bytes * (tau - 1));" in impl_txt
        and "if ((offset) == 0)" in relaned_txt
        and "SnP_AddBytesInLane" in relaned_txt
        and "memcpy(&lane, data, length);" in ref_opt64
        and sig_size == 5170
        and iv_pre_offset == 5153
        and iv_pre_offset % 8 == 1
        and c_bytes == 1920
        and first_c_partial == 104
        and c_bytes - first_c_partial == 1816
        and (3 + first_c_partial) % 8 == 3
    )

    # 3. Source check: unguarded memmove(sm, m, mlen) & memmove(m, sm, m_length) in crypto_sign.c & api.hpp
    cs_ok = all(
        "memmove(sm, m, mlen);" in (REF_ROOT / s / "crypto_sign.c").read_text()
        and "memmove(m, sm, m_length);" in (REF_ROOT / s / "crypto_sign.c").read_text()
        for s in SETS
    )
    ah_txt = (AVX2_ROOT / "faest_128f/api.hpp").read_text()
    checks["source_item3_unguarded_memmove_in_crypto_sign_c_and_api_hpp"] = (
        cs_ok
        and "memmove(sm, m, mlen);" in ah_txt
        and "memmove(m, sm, m_length);" in ah_txt
    )

    # 4(a). faest_sig.hpp:145-155 inverted N_MULT % 8 mask verified dead across all 12 sets
    params_h = (ref_base / "parameters.h").read_text()
    sig_hpp = (AVX2_ROOT / "faest_128f/faest_sig.hpp").read_text()
    n_mult_vals = sorted({
        int(re.search(rf"#define {s.upper()}_N_MULT\s+(\d+)", params_h).group(1))
        for s in SETS
    })
    inverted_for_asymmetric_rem = all(
        (((~((1 << (8 - r)) - 1)) & 0xFF).bit_count() == r)
        and (((~((1 << r) - 1)) & 0xFF).bit_count() == 8 - r)
        and (((~((1 << (8 - r)) - 1)) & 0xFF) != ((~((1 << r) - 1)) & 0xFF))
        for r in (1, 2, 3, 5, 6, 7)
    )
    meta["n_mult_values_across_12_sets"] = n_mult_vals
    checks["item4a_faest_sig_hpp_inverted_n_mult_padding_mask_dead_across_12_sets"] = (
        "constexpr auto PADDING_BITS = N_MULT % 8;" in sig_hpp
        and "constexpr auto MASK = ~((uint8_t{1} << (8 - PADDING_BITS)) - 1);" in sig_hpp
        and n_mult_vals == [312, 504, 696, 704]
        and all(v % 8 == 0 for v in n_mult_vals)
        and inverted_for_asymmetric_rem
    )

    # 4(b). Reference faest_impl.c:465 `for (; true; ++ctr)` vs FAEST-spec.pdf Fig. 8.2 (p. 65) / G_5 (p. 117)
    impl_txt = (ref_base / "faest_impl.c").read_text()
    vec_inc = (AVX2_ROOT / "faest_128f/vector_com.inc").read_text()
    p65 = " ".join(run([pdftotext, "-f", "65", "-l", "65", "-layout", str(SPEC_PDF), "-"]).stdout.split())
    p117 = " ".join(run([pdftotext, "-f", "117", "-l", "117", "-layout", str(SPEC_PDF), "-"]).stdout.split())
    checks["item4b_ref_unbounded_ctr_loop_vs_spec_fig82_and_g5_verified"] = (
        "uint32_t ctr = 0;\n  for (; true; ++ctr)" in impl_txt
        and "} while (counter != 0);\n\n    // Exhausted all possible counter values.\n    return false;" in vec_inc
        and "if ctr = 232" in p65 and "return ⊥" in p65
        and "for at most 232 iterations" in p117 and "returns ⊥, exactly as FAEST.Sign" in p117
    )

    return checks, hashes, meta


def compile_many(jobs: list[tuple[list[str], str]]) -> None:
    def one(job: tuple[list[str], str]) -> None:
        cmd, label = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"build failed ({label}):\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, jobs))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Source-pins all four Implementation-layer Informational items across all "
            "12 Reference and 24 AVX2/AArch64 directories; runtime witnesses are "
            "limited to Reference/AVX2 faest_128f and the faest_192s sample "
            "(AArch64 and other sets not executed): (1) Reference -DNDEBUG "
            "unchecked allocations (vole.c:330 sole NULL check across 86 statements; "
            "100% fail-closed --wrap=malloc/calloc/aligned_alloc sweep across 65 sign "
            "and 52 verify allocations on faest_128f with 0 fail-open returns); "
            "(2) Reference-only KeccakP-1600-opt64.c alignment UB with distinct "
            "call paths: default :156 in hash_iv -> H4 on signature_iv_pre = "
            "sm+5153 (1 mod 8, offset 0), and -DNO_MISALIGNED_ACCESSES :535 in "
            "hash_challenge_1 on c+104 (3 mod 8) after the offset-64 memcpy "
            "prefix, with clean "
            "memcpy-repaired and unmodified AVX2 faest_128f controls; (3) unguarded (NULL, 0) "
            "memmove calls in crypto_sign.c:26,44 and api.hpp:56,72 trapping "
            "-fsanitize=nonnull-attribute in Reference/AVX2 faest_128f with clean guarded "
            "controls; and (4) dead faest_sig.hpp N_MULT%8 mask (N_MULT in "
            "{312, 504, 696, 704}) and an unbounded Reference uint32_t ctr grinding "
            "loop; the deterministic BAVC.Open sample is empirical context only, "
            "not a numerical upper-bound proof."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="faest_18_") as td:
            tmp = Path(td)
            gcc, gxx, pdftotext = check_prerequisites(tmp)

            s_checks, hashes, meta = check_sources_and_static_items(pdftotext)
            checks = result["checks"]
            measurements = result["measurements"]
            assert isinstance(checks, dict) and isinstance(measurements, dict)
            checks.update(s_checks)
            result["source_sha256"] = hashes
            measurements.update(meta)

            ref_128f = REF_ROOT / "faest_128f"
            avx_128f = AVX2_ROOT / "faest_128f"

            # Repaired Reference KeccakP-1600-opt64.c + guarded crypto_sign.c
            opt64_txt = (ref_128f / "sha3/KeccakP-1600-opt64.c").read_text()
            if opt64_txt.count(OPT64_FASTLOOP_OLD) != 1:
                raise RuntimeError("unexpected KeccakF1600_FastLoop_Absorb body")
            ref_fixed_dir = tmp / "ref_128f_fixed"
            shutil.copytree(ref_128f, ref_fixed_dir)
            (ref_fixed_dir / "sha3/KeccakP-1600-opt64.c").write_text(
                "#define NO_MISALIGNED_ACCESSES\n"
                + opt64_txt.replace(OPT64_FASTLOOP_OLD, OPT64_FASTLOOP_NEW, 1)
            )
            cs_txt = (ref_fixed_dir / "crypto_sign.c").read_text()
            (ref_fixed_dir / "crypto_sign.c").write_text(
                cs_txt
                .replace("  memmove(sm, m, mlen);", "  if (mlen > 0) memmove(sm, m, mlen);", 1)
                .replace("  memmove(m, sm, m_length);", "  if (m_length > 0) memmove(m, sm, m_length);", 1)
            )

            # Guarded api.hpp include override for AVX2 Item 3 control
            avx_fixed_dir = tmp / "avx_128f_fixed_api"
            avx_fixed_dir.mkdir()
            ah_txt = (avx_128f / "api.hpp").read_text()
            (avx_fixed_dir / "api.hpp").write_text(
                ah_txt
                .replace("        memmove(sm, m, mlen);", "        if (mlen > 0) memmove(sm, m, mlen);", 1)
                .replace("        memmove(m, sm, m_length);", "        if (m_length > 0) memmove(m, sm, m_length);", 1)
            )

            ub_drv_c = tmp / "ub_drv.c"
            ub_drv_c.write_text(UB_DRIVER_C)
            oom_drv_c = tmp / "oom_drv.c"
            oom_drv_c.write_text(OOM_SWEEP_DRIVER_C)

            ub_san = [
                "-fsanitize=alignment,nonnull-attribute",
                "-fno-sanitize-recover=alignment,nonnull-attribute",
            ]
            avx_rel_arch = ["-O2", "-march=haswell", "-maes", "-mpclmul"]
            avx_ub_arch = ["-O2", "-g", "-march=haswell", "-maes", "-mpclmul", *ub_san]
            avx_inc_128f = [f"-I{avx_128f}", f"-I{avx_128f / 'sha3'}", "-DHAVE_OPENSSL"]

            # Modular single-parameter v3::faest_128_f C++23 compilation units
            mod_dir = tmp / "avx_mods"
            mod_dir.mkdir()
            avx_mod_sources: dict[str, str] = {
                "enc_128f": (
                    '#include "constants.hpp"\n#include "owf_proof_enc_v3.inc"\n#include "parameters.hpp"\n'
                    "namespace faest::zk {\n"
                    "using P = faest::v3::faest_128_f;\n"
                    "using QSP = quicksilver_state<P::secpar_v, false, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "using QSV = quicksilver_state<P::secpar_v, true, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "template void enc_constraints_v3<QSP, P::owf_v>(QSP*, size_t, const owf_round_key_bits<QSP, P::OWF_CONSTS>&, const owf_round_key_bytes<QSP, P::OWF_CONSTS>&, owf_block<P::secpar_v, P::owf_v>, owf_block<P::secpar_v, P::owf_v>);\n"
                    "template void enc_constraints_v3<QSV, P::owf_v>(QSV*, size_t, const owf_round_key_bits<QSV, P::OWF_CONSTS>&, const owf_round_key_bytes<QSV, P::OWF_CONSTS>&, owf_block<P::secpar_v, P::owf_v>, owf_block<P::secpar_v, P::owf_v>);\n"
                    "}\n"
                ),
                "vole_128f": (
                    '#include "vole_commit.inc"\n'
                    "namespace faest {\n"
                    "using P = v3::faest_128_f;\n"
                    "template void crt_vole_commit<P>(block_secpar<P::secpar_v>, block128, const vole_commit_data<P, false>&, std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CORRECTIONS_SIZE>, std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CHECK_SIZE>, std::span<uint8_t, P::CONSTS::CRT_CMULT_SIZE_BYTES>);\n"
                    "template bool crt_vole_reconstruct<P>(block128, const vole_commit_data<P, true>&, block_secpar<P::secpar_v>, std::span<const uint8_t, P::CONSTS::VOLE_COMMIT_CORRECTIONS_SIZE>, std::span<const uint8_t, P::bavc_t::OPEN_SIZE>, std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CHECK_SIZE>, std::span<const uint8_t, P::CONSTS::CRT_CMULT_SIZE_BYTES>);\n"
                    "template block_secpar<P::secpar_v> crt_lift_delta<P>(block_secpar<P::secpar_v>);\n"
                    "}\n"
                ),
                "faest_128f": (
                    '#include "faest.inc"\n'
                    "namespace faest {\n"
                    "using P = v3::faest_128_f;\n"
                    "template bool faest_unpack_secret_key(secret_key<P>*, const uint8_t*);\n"
                    "template void faest_pack_public_key(uint8_t*, const public_key<P>*);\n"
                    "template void faest_unpack_public_key(public_key<P>*, const uint8_t*);\n"
                    "template bool faest_seckey<P>(const uint8_t*);\n"
                    "template bool faest_pubkey<P>(uint8_t*, const uint8_t*);\n"
                    "template bool faest_sign<P>(uint8_t*, const uint8_t*, size_t, const uint8_t*, const uint8_t*, size_t);\n"
                    "template bool faest_verify<P>(const uint8_t*, const uint8_t*, size_t, const uint8_t*);\n"
                    "}\n"
                ),
                "owf_128f": '#include "owf_proof.inc"\nnamespace faest { INST_OWF_CONSTRAINTS(v3::faest_128_f); }\n',
                "ksched_128f": (
                    '#include "constants.hpp"\n#include "owf_proof_key_sched.inc"\n#include "parameters.hpp"\n'
                    "namespace faest::zk {\n"
                    "using P = faest::v3::faest_128_f;\n"
                    "using QSP = quicksilver_state<P::secpar_v, false, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "using QSV = quicksilver_state<P::secpar_v, true, P::OWF_CONSTS::QS_DEGREE>;\n"
                    "template void key_sched_constraints<QSP, P::owf_v>(QSP*, owf_round_key_bits<QSP, P::OWF_CONSTS>&, owf_round_key_bytes<QSP, P::OWF_CONSTS>&, owf_round_key_bytes<QSP, P::OWF_CONSTS>&);\n"
                    "template void key_sched_constraints<QSV, P::owf_v>(QSV*, owf_round_key_bits<QSV, P::OWF_CONSTS>&, owf_round_key_bytes<QSV, P::OWF_CONSTS>&, owf_round_key_bytes<QSV, P::OWF_CONSTS>&);\n"
                    "}\n"
                ),
                "small_vole_128f": (
                    '#include "small_vole.inc"\n'
                    "namespace faest {\n"
                    "template void vole_sender<v3::faest_128_f>(unsigned int, const block_secpar<v3::faest_128_f::secpar_v>* __restrict__, block128, uint32_t, const vole_block* __restrict__, vole_block* __restrict__, vole_block* __restrict__);\n"
                    "template void vole_receiver<v3::faest_128_f>(unsigned int, const block_secpar<v3::faest_128_f::secpar_v>* __restrict__, block128, uint32_t, const vole_block* __restrict__, vole_block* __restrict__, const uint8_t* __restrict__);\n"
                    "template void vole_receiver_apply_correction<v3::faest_128_f>(size_t, size_t, const vole_block* __restrict__, vole_block* __restrict__, const uint8_t* __restrict__);\n"
                    "}\n"
                ),
            }
            avx_mod_objs: list[Path] = []
            compile_jobs: list[tuple[list[str], str]] = []
            for mname, msrc in avx_mod_sources.items():
                mcpp = mod_dir / f"{mname}.cpp"
                mobj = mod_dir / f"{mname}.o"
                mcpp.write_text(msrc)
                avx_mod_objs.append(mobj)
                compile_jobs.append(([gxx, *avx_rel_arch, "-std=c++23", *avx_inc_128f,
                                      "-c", str(mcpp), "-o", str(mobj)], f"mod:{mname}"))

            api_128f_thin_cpp = mod_dir / "api_128f_thin.cpp"
            api_128f_thin_cpp.write_text(
                '#include "api.hpp"\n'
                "using S = faest::faest_scheme<faest::v3::faest_128_f>;\n"
                'extern "C" int crypto_sign_keypair(unsigned char* pk, unsigned char* sk) { return S::crypto_sign_keypair(pk, sk); }\n'
                'extern "C" int crypto_sign(unsigned char* sm, unsigned long long* smlen, const unsigned char* m, unsigned long long mlen, const unsigned char* sk) { return S::crypto_sign(sm, smlen, m, mlen, sk); }\n'
                'extern "C" int crypto_sign_open(unsigned char* m, unsigned long long* mlen, const unsigned char* sm, unsigned long long smlen, const unsigned char* pk) { return S::crypto_sign_open(m, mlen, sm, smlen, pk); }\n'
            )
            avx_api_ub_o = mod_dir / "api_ub.o"
            avx_api_ub_fix_o = mod_dir / "api_ub_fix.o"
            avx_drv_ub_o = mod_dir / "drv_ub.o"
            avx_crt_128f_o = mod_dir / "crt_128f.o"
            compile_jobs.extend([
                ([gxx, *avx_ub_arch, "-std=c++23", *avx_inc_128f,
                  "-c", str(api_128f_thin_cpp), "-o", str(avx_api_ub_o)], "api_128f_ub"),
                ([gxx, *avx_ub_arch, "-std=c++23", f"-I{avx_fixed_dir}", *avx_inc_128f,
                  "-c", str(api_128f_thin_cpp), "-o", str(avx_api_ub_fix_o)], "api_128f_ub_fix"),
                ([gxx, *avx_rel_arch, "-std=c++23", *avx_inc_128f,
                  "-c", str(avx_128f / "crt_constants_128f.cpp"), "-o", str(avx_crt_128f_o)], "crt_128f"),
                ([gcc, *avx_ub_arch, "-std=gnu11", *avx_inc_128f,
                  "-c", str(ub_drv_c), "-o", str(avx_drv_ub_o)], "avx_drv_ub"),
            ])

            avx_sup_dir = tmp / "avx_sup"
            avx_sup_dir.mkdir()
            avx_sup_ub_objs: list[Path] = []
            for name in ("vector_com.cpp", "aes.cpp", "polynomials_constants.cpp"):
                op = avx_sup_dir / f"cxx_{Path(name).stem}.o"
                avx_sup_ub_objs.append(op)
                compile_jobs.append(([gxx, *avx_rel_arch, "-std=c++23", *avx_inc_128f,
                                      "-c", str(avx_128f / name), "-o", str(op)], f"sup:{name}"))
            for cpath in [avx_128f / "randomness_randombytes.c", *sorted((avx_128f / "sha3").glob("*.c"))]:
                op = avx_sup_dir / f"c_{cpath.stem}.o"
                avx_sup_ub_objs.append(op)
                compile_jobs.append(([gcc, *avx_ub_arch, "-std=gnu2x", *avx_inc_128f,
                                      "-c", str(cpath), "-o", str(op)], f"sup_ub:{cpath.name}"))
            for spath in sorted((avx_128f / "sha3").glob("*.s")):
                op = avx_sup_dir / f"s_{spath.stem}.o"
                avx_sup_ub_objs.append(op)
                compile_jobs.append(([gcc, "-c", str(spath), "-o", str(op)], f"sup:{spath.name}"))

            # Reference Release objects for OOM sweep
            ref_rel_dir = tmp / "ref_rel"
            ref_rel_dir.mkdir()
            ref_rel_flags = [
                "-O3", "-std=gnu11", "-march=native",
                f"-I{ref_128f}", f"-I{ref_128f / 'sha3'}",
                "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
            ]
            ref_rel_objs: list[Path] = []
            for s in [*sorted(ref_128f.glob("*.c")), *sorted((ref_128f / "sha3").glob("*.c")), oom_drv_c]:
                op = ref_rel_dir / f"{s.parent.name}_{s.stem}.o"
                ref_rel_objs.append(op)
                compile_jobs.append(([gcc, *ref_rel_flags, "-c", str(s), "-o", str(op)], f"ref_rel:{s.name}"))

            # Reference UBSan objects
            ref_ub_dir = tmp / "ref_ub"
            ref_ub_dir.mkdir()
            ref_ub_flags = [
                "-O1", "-g", "-std=gnu11", *ub_san,
                f"-I{ref_128f}", f"-I{ref_128f / 'sha3'}",
                "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
            ]
            ref_ub_objs: dict[str, Path] = {}
            for s in [*sorted(ref_128f.glob("*.c")), *sorted((ref_128f / "sha3").glob("*.c"))]:
                key = f"{s.parent.name}/{s.name}"
                op = ref_ub_dir / f"{s.parent.name}_{s.stem}.o"
                ref_ub_objs[key] = op
                compile_jobs.append(([gcc, *ref_ub_flags, "-c", str(s), "-o", str(op)], f"ref_ub:{s.name}"))
            ref_ub_drv_o = ref_ub_dir / "drv.o"
            ref_ub_opt64_nma_o = ref_ub_dir / "opt64_nma.o"
            ref_ub_opt64_fix_o = ref_ub_dir / "opt64_fix.o"
            ref_ub_cs_fix_o = ref_ub_dir / "cs_fix.o"
            compile_jobs.extend([
                ([gcc, *ref_ub_flags, "-c", str(ub_drv_c), "-o", str(ref_ub_drv_o)], "ref_ub:drv"),
                ([gcc, *ref_ub_flags, "-DNO_MISALIGNED_ACCESSES",
                  "-c", str(ref_128f / "sha3/KeccakP-1600-opt64.c"), "-o", str(ref_ub_opt64_nma_o)],
                 "ref_ub:opt64_nma"),
                ([gcc, "-O1", "-g", "-std=gnu11", *ub_san,
                  f"-I{ref_fixed_dir}", f"-I{ref_fixed_dir / 'sha3'}",
                  "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
                  "-c", str(ref_fixed_dir / "sha3/KeccakP-1600-opt64.c"), "-o", str(ref_ub_opt64_fix_o)],
                 "ref_ub:opt64_fix"),
                ([gcc, "-O1", "-g", "-std=gnu11", *ub_san,
                  f"-I{ref_fixed_dir}", f"-I{ref_fixed_dir / 'sha3'}",
                  "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
                  "-c", str(ref_fixed_dir / "crypto_sign.c"), "-o", str(ref_ub_cs_fix_o)],
                 "ref_ub:cs_fix"),
            ])

            compile_many(compile_jobs)

            exe_ref_oom = tmp / "exe_ref_oom"
            exe_ref_ub = tmp / "exe_ref_ub"
            exe_ref_ub_nma = tmp / "exe_ref_ub_nma"
            exe_ref_ub_nonnull = tmp / "exe_ref_ub_nonnull"
            exe_ref_ub_fix = tmp / "exe_ref_ub_fix"
            exe_avx_ub = tmp / "exe_avx_ub"
            exe_avx_ub_fix = tmp / "exe_avx_ub_fix"

            ref_ub_nma_map = {**ref_ub_objs, "sha3/KeccakP-1600-opt64.c": ref_ub_opt64_nma_o}
            ref_ub_nonnull_map = {**ref_ub_objs, "sha3/KeccakP-1600-opt64.c": ref_ub_opt64_fix_o}
            ref_ub_fix_map = {
                **ref_ub_objs,
                "sha3/KeccakP-1600-opt64.c": ref_ub_opt64_fix_o,
                "faest_128f/crypto_sign.c": ref_ub_cs_fix_o,
            }
            avx_common = [*avx_mod_objs, avx_crt_128f_o, avx_drv_ub_o, *avx_sup_ub_objs]

            link_jobs: list[tuple[list[str], str]] = [
                ([gcc, *map(str, ref_rel_objs),
                  "-Wl,--wrap=malloc,--wrap=calloc,--wrap=aligned_alloc",
                  "-lcrypto", "-o", str(exe_ref_oom)], "link:ref_oom"),
                ([gcc, *map(str, ref_ub_objs.values()), str(ref_ub_drv_o), *ub_san,
                  "-lcrypto", "-o", str(exe_ref_ub)], "link:ref_ub"),
                ([gcc, *map(str, ref_ub_nma_map.values()), str(ref_ub_drv_o), *ub_san,
                  "-lcrypto", "-o", str(exe_ref_ub_nma)], "link:ref_ub_nma"),
                ([gcc, *map(str, ref_ub_nonnull_map.values()), str(ref_ub_drv_o), *ub_san,
                  "-lcrypto", "-o", str(exe_ref_ub_nonnull)], "link:ref_ub_nonnull"),
                ([gcc, *map(str, ref_ub_fix_map.values()), str(ref_ub_drv_o), *ub_san,
                  "-lcrypto", "-o", str(exe_ref_ub_fix)], "link:ref_ub_fix"),
                ([gxx, str(avx_api_ub_o), *map(str, avx_common), *ub_san,
                  "-lcrypto", "-o", str(exe_avx_ub)], "link:avx_ub"),
                ([gxx, str(avx_api_ub_fix_o), *map(str, avx_common), *ub_san,
                  "-lcrypto", "-o", str(exe_avx_ub_fix)], "link:avx_ub_fix"),
            ]
            compile_many(link_jobs)

            witness_cmds = [
                ("oom_sweep", [str(exe_ref_oom)]),
                ("ub_ref_def", [str(exe_ref_ub), "unaligned_mlen3"]),
                ("ub_ref_nma", [str(exe_ref_ub_nma), "unaligned_mlen3"]),
                ("ub_ref_fix", [str(exe_ref_ub_fix), "unaligned_mlen3"]),
                ("ub_avx", [str(exe_avx_ub), "unaligned_mlen3"]),
                ("ref_nn_sign", [str(exe_ref_ub_nonnull), "null_empty_sign"]),
                ("ref_nn_open", [str(exe_ref_ub_nonnull), "null_empty_open"]),
                ("ref_nn_fix_s", [str(exe_ref_ub_fix), "null_empty_sign"]),
                ("ref_nn_fix_o", [str(exe_ref_ub_fix), "null_empty_open"]),
                ("avx_nn_sign", [str(exe_avx_ub), "null_empty_sign"]),
                ("avx_nn_open", [str(exe_avx_ub), "null_empty_open"]),
                ("avx_nn_fix_s", [str(exe_avx_ub_fix), "null_empty_sign"]),
                ("avx_nn_fix_o", [str(exe_avx_ub_fix), "null_empty_open"]),
            ]

            def exec_one(item: tuple[str, list[str]]) -> tuple[str, subprocess.CompletedProcess[str]]:
                k, cmd = item
                return k, run(cmd, timeout=TIMEOUT)

            with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
                wres = dict(pool.map(exec_one, witness_cmds))

            def clean_diag(stderr: str) -> str:
                first = (stderr.strip().splitlines() or [""])[0]
                return first.replace(str(HERE) + "/", "").replace(str(tmp) + "/", "<tmp>/")

            # Item 1 (+ Item 4b BAVC rate): OOM sweep
            oom_r = wres["oom_sweep"]
            if oom_r.returncode != 0:
                raise RuntimeError(f"oom sweep failed: {oom_r.stderr}")
            oom_kv = {k: int(v) for k, v in parse_kv(oom_r.stdout).items()}
            measurements["item1_reference_per_site_oom_sweep"] = oom_kv
            checks["item1_reference_oom_sweep_100pct_fail_closed_zero_fail_open"] = (
                oom_kv["healthy_sign_rc"] == 0
                and oom_kv["healthy_ver_rc"] == 0
                and oom_kv["n_sign_allocs"] == 65
                and oom_kv["sign_sigsegv"] == 65
                and oom_kv["sign_fail_open"] == 0
                and oom_kv["sign_other"] == 0
                and oom_kv["n_ver_allocs"] == 52
                and oom_kv["ver_clean_err"] == 1
                and oom_kv["ver_sigsegv"] == 51
                and oom_kv["ver_fail_open"] == 0
                and oom_kv["ver_other"] == 0
            )

            p_open_192s = oom_kv["bavc_192s_open_hits"] / oom_kv["bavc_192s_trials"]
            p_iter_192s = (2.0 ** -12) * p_open_192s
            exhaust_neg_log2 = -(2 ** 32) * math.log2(1.0 - p_iter_192s)
            measurements["item4b_grinding_empirical_estimate"] = {
                "parameter_set": "faest_192s",
                "w_grind": 12,
                "deterministic_trials": oom_kv["bavc_192s_trials"],
                "bavc_open_hits": oom_kv["bavc_192s_open_hits"],
                "empirical_bavc_p_open": round(p_open_192s, 5),
                "per_counter_success_prob": round(p_iter_192s, 8),
                "finite_sample_exhaust_2p32_neg_log2_bits": round(exhaust_neg_log2, 1),
                "interpretation": "empirical context only; not an upper-bound proof",
            }
            checks["item4b_grinding_empirical_rate_recorded"] = (
                oom_kv["bavc_192s_open_hits"] == 10108
                and oom_kv["bavc_192s_trials"] == 65536
                and math.isfinite(exhaust_neg_log2)
                and exhaust_neg_log2 > 0.0
            )

            # Item 2: Reference-only KeccakP-1600-opt64.c alignment UB
            r_ub_def = wres["ub_ref_def"]
            r_ub_nma = wres["ub_ref_nma"]
            r_ub_fix = wres["ub_ref_fix"]
            r_avx_ub = wres["ub_avx"]
            measurements["item2_keccak_alignment_ubsan"] = {
                "ref_default": {
                    "returncode": r_ub_def.returncode,
                    "stderr_first_line": clean_diag(r_ub_def.stderr),
                    "misaligned_address_mod8": misaligned_mod8(r_ub_def.stderr),
                },
                "ref_no_misaligned_accesses": {
                    "returncode": r_ub_nma.returncode,
                    "stderr_first_line": clean_diag(r_ub_nma.stderr),
                    "misaligned_address_mod8": misaligned_mod8(r_ub_nma.stderr),
                },
                "ref_memcpy_repaired_control": {
                    "returncode": r_ub_fix.returncode,
                    "stderr": clean_diag(r_ub_fix.stderr),
                },
                "avx2_unmodified_control": {
                    "returncode": r_avx_ub.returncode,
                    "stderr": clean_diag(r_avx_ub.stderr),
                },
            }
            checks["item2_ref_keccak_opt64_traps_ubsan_default_and_nma_while_repaired_and_avx2_pass"] = (
                r_ub_def.returncode != 0
                and "KeccakP-1600-opt64.c:156" in r_ub_def.stderr
                and misaligned_mod8(r_ub_def.stderr) == 1
                and r_ub_nma.returncode != 0
                and "KeccakP-1600-opt64.c:535" in r_ub_nma.stderr
                and misaligned_mod8(r_ub_nma.stderr) == 3
                and r_ub_fix.returncode == 0
                and r_ub_fix.stderr.strip() == ""
                and r_avx_ub.returncode == 0
                and r_avx_ub.stderr.strip() == ""
            )

            # Item 3: memmove(..., NULL, 0) trips -fsanitize=nonnull-attribute
            ref_nn_sign = wres["ref_nn_sign"]
            ref_nn_open = wres["ref_nn_open"]
            ref_nn_fix_s = wres["ref_nn_fix_s"]
            ref_nn_fix_o = wres["ref_nn_fix_o"]
            avx_nn_sign = wres["avx_nn_sign"]
            avx_nn_open = wres["avx_nn_open"]
            avx_nn_fix_s = wres["avx_nn_fix_s"]
            avx_nn_fix_o = wres["avx_nn_fix_o"]
            measurements["item3_nonnull_memmove_ubsan"] = {
                "ref_null_sign_trapped": ref_nn_sign.returncode != 0,
                "ref_null_sign_diag": clean_diag(ref_nn_sign.stderr),
                "ref_null_open_trapped": ref_nn_open.returncode != 0,
                "ref_null_open_diag": clean_diag(ref_nn_open.stderr),
                "ref_guarded_sign_rc": ref_nn_fix_s.returncode,
                "ref_guarded_open_rc": ref_nn_fix_o.returncode,
                "avx2_null_sign_trapped": avx_nn_sign.returncode != 0,
                "avx2_null_sign_diag": clean_diag(avx_nn_sign.stderr),
                "avx2_null_open_trapped": avx_nn_open.returncode != 0,
                "avx2_null_open_diag": clean_diag(avx_nn_open.stderr),
                "avx2_guarded_sign_rc": avx_nn_fix_s.returncode,
                "avx2_guarded_open_rc": avx_nn_fix_o.returncode,
            }
            checks["item3_null_empty_message_memmove_trips_ubsan_and_guarded_controls_pass"] = (
                ref_nn_sign.returncode != 0 and "null pointer passed as argument 2" in ref_nn_sign.stderr
                and ref_nn_open.returncode != 0 and "null pointer passed as argument 1" in ref_nn_open.stderr
                and ref_nn_fix_s.returncode == 0 and ref_nn_fix_s.stderr.strip() == ""
                and ref_nn_fix_o.returncode == 0 and ref_nn_fix_o.stderr.strip() == ""
                and avx_nn_sign.returncode != 0 and "null pointer passed as argument 2" in avx_nn_sign.stderr
                and avx_nn_open.returncode != 0 and "null pointer passed as argument 1" in avx_nn_open.stderr
                and avx_nn_fix_s.returncode == 0 and avx_nn_fix_s.stderr.strip() == ""
                and avx_nn_fix_o.returncode == 0 and avx_nn_fix_o.stderr.strip() == ""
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
