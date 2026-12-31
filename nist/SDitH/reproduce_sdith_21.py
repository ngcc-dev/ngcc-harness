#!/usr/bin/env python3
"""Reproduce SDitH-21: unvalidated secret keys in sdith_sign and crypto_sign
returning 0 with unverifiable signatures, direct sdith_sign message/signature
buffer aliasing, and PoW-exhaustion abort(), plus a repaired validation control.

Checks performed without modifying SDitH/submission/:
  1. Pin src/sdith_signature.h, src/sdith_signature.c, src/rsd.c,
     generator/sign.c, and generator/api.h across all 24 Reference/Optimized
     directories (120 SHA-256 checks) and verify line anchors.
  2. Execute unmodified Reference cat1_fast, cat3_fast, cat5_fast (and AVX2
     Optimized cat1_fast when supported by the host CPU) across honest keys and
     six malformed secret-key classes (all-zero, all-0xFF, seeded SplitMix64
     pseudorandom, pkey_seed bit flip, pkey_y bit flip, and
     skey_encoded_solution bit flip), confirming that all six tested classes
     return crypto_sign == 0 with sdith_verify == 0 and crypto_sign_open == 1.
  3. Execute direct library-level sdith_sign buffer aliasing (signature == message)
     on Reference cat1_fast, confirming message overwrite before Hash_piop and
     verification failure against both the original message and final buffer.
  4. Execute forked-child witnesses on Reference cat1_fast confirming raw SIGABRT
     at sdith_signature.c:491 when proofow_grind_w returns 0 (and under
     -DPARANOIA_CHECK on a malformed secret key).
  5. Build a temporary-copy repaired Reference cat1_fast control adding pre-sign
     overlap, canonical mux/padding, and H * e == y syndrome validation plus int
     error propagation through crypto_sign, confirming -1 rejection on all
     malformed keys, aliased buffers, and forced PoW failure without SIGABRT
     while honest keys sign and verify (0 / 0).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (non-POSIX host or missing C compiler).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"

CANDIDATE = "SDitH-21"
JOBS = min(16, os.cpu_count() or 8)

SETS = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_24 = {
    "src/sdith_signature.h":
        "354dc7cbe6c13feeaef2ca39e34b692b27b159f356d29054395b8432ffe96acc",
    "src/sdith_signature.c":
        "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec",
    "src/rsd.c":
        "82241402285599d2ad7e516819e6c7eca5a631b90dfd6bf455c8a22d2ea56ceb",
    "generator/sign.c":
        "63a64f85f628c254551936fa246d2a81e79932c0e4397a4e6390995430b2c76b",
}

PINNED_API_H = {
    "cat1_fast":
        "39004083e450964895317c875d84e74c58a352b905b674969f36155163991bd7",
    "cat1_fast_cipherpow":
        "9d03f18b23f3305a594a7649ffea40c2bf979c9fac4a9db2937590170f60e22e",
    "cat1_short":
        "ba459a2d61069a573b82e1ce401bb90c67c152d17de897cf416b19c5c6feff3e",
    "cat1_short_cipherpow":
        "9cd0d5b24944f4635df21c7507374db511006bb381ede4753b570506a9740849",
    "cat3_fast":
        "64b4f9de4330e3a74334a2a87ab1e0a96f60c241fa7aac5cb5a35a1e15920aa9",
    "cat3_fast_cipherpow":
        "c45ed5eb185cd52f2253c24634bb774e983814f98c0e2920bcf768571d948d60",
    "cat3_short":
        "007d38e788d81ec84043fa3129cd2be6b8ac9f0029125da9dc75e3c3312c931d",
    "cat3_short_cipherpow":
        "8d91dae1cf94d5b8f30831bb772cc06f8a209954897ad15dc66c694cd737970b",
    "cat5_fast":
        "44977a70aed781fe85cbbf03fd7b3035ce84ecaeab381dcaf1a58f0729ea10fd",
    "cat5_fast_cipherpow":
        "00812b1f5780ac10d5e0e0fa8d7536aa69cda85d6da3d0c47ad5b452659711a3",
    "cat5_short":
        "98a9872e3f1b4b62377a268bcb0feb5e21dba80e6aa074776950f72361cdddd4",
    "cat5_short_cipherpow":
        "8a36f1c0b85757995b34b83613cab8e97ea160ddc45d1ba64733ad598772f036",
}


class CheckFailure(RuntimeError):
    """Raised when any PASS gate fails (active under PYTHONOPTIMIZE=1)."""


class SkipRun(RuntimeError):
    """Raised when required host prerequisites are unavailable."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_source_pins() -> dict[str, object]:
    require(REF_ROOT.is_dir() and OPT_ROOT.is_dir(), "missing SDitH submission directories")
    checked = 0
    for tree_name, root in (("Reference_Implementation", REF_ROOT), ("Optimized_Implementation", OPT_ROOT)):
        for s in SETS:
            base = root / s
            require(base.is_dir(), f"missing {tree_name}/{s}")
            for rel, expected in PINNED_24.items():
                actual = sha256_file(base / rel)
                require(actual == expected, f"{tree_name}/{s}/{rel} SHA-256 mismatch")
                checked += 1
            actual_api = sha256_file(base / "generator/api.h")
            require(actual_api == PINNED_API_H[s], f"{tree_name}/{s}/generator/api.h SHA-256 mismatch")
            checked += 1

    ref1 = REF_ROOT / "cat1_fast"
    sig_h = (ref1 / "src/sdith_signature.h").read_text(encoding="utf-8").splitlines()
    require("EXPORT void sdith_sign(" in sig_h[101], "sdith_signature.h:102 void sdith_sign anchor mismatch")

    sig_c = (ref1 / "src/sdith_signature.c").read_text(encoding="utf-8").splitlines()
    require("EXPORT void sdith_sign(" in sig_c[297], "sdith_signature.c:298 void sdith_sign anchor mismatch")
    require(sig_c[452].strip() == "#ifdef PARANOIA_CHECK", "sdith_signature.c:453 PARANOIA_CHECK anchor mismatch")
    require(
        "memcpy(sign.circuit_cz_pub, cz_pub_full + par.lambda_bytes" in sig_c[467],
        "sdith_signature.c:468 circuit_cz_pub constant-term omission anchor mismatch",
    )
    require(
        "par.vole_params.xof.xof_seed(&hash_piop_ctx, message, message_bytes);" in sig_c[475],
        "sdith_signature.c:476 Hash_piop message absorption anchor mismatch",
    )
    require("if (!r) abort();" in sig_c[490], "sdith_signature.c:491 PoW abort() anchor mismatch")

    sign_w = (ref1 / "generator/sign.c").read_text(encoding="utf-8").splitlines()
    require("sdith_sign(&SIGNATURE_PARAMS, sm + mlen, m, mlen, sk, entropy, tmp_space);" in sign_w[44], "generator/sign.c:45 anchor mismatch")
    require(sign_w[50].strip() == "return 0;", "generator/sign.c:51 unconditional return 0 anchor mismatch")

    return {"pinned_file_checks": checked, "directories_verified": 24}


PROBE_HOST_C = r"""
#include <stdio.h>
int main(void) {
  int avx2_ok = 0;
#if defined(__x86_64__)
  if (__builtin_cpu_supports("avx2") && __builtin_cpu_supports("aes") &&
      __builtin_cpu_supports("pclmul") && __builtin_cpu_supports("sse2")) {
    avx2_ok = 1;
  }
#endif
  printf("{\"avx2\":%d}\n", avx2_ok);
  return 0;
}
"""

UNMOD_SUITE_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "api.h"
#include "rng.h"
#include "sdith_signature.h"

static uint64_t rng_state = UINT64_C(0x5D17402100000001);
int randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
  return RNG_SUCCESS;
}

static void fill_seeded_prng(uint8_t* out, size_t n, uint64_t seed) {
  uint64_t s = seed;
  for (size_t i = 0; i < n; ++i) {
    uint64_t z = (s += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    out[i] = (uint8_t)((z ^ (z >> 31)) & 0xFFu);
  }
}

int main(void) {
  const uint8_t msg[32] = "SDitH-21 secret-key validation!";
  const unsigned long long mlen = 32;

  uint8_t pk[CRYPTO_PUBLICKEYBYTES];
  uint8_t sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pk, sk) != 0) return 2;

  uint8_t sm[32 + CRYPTO_BYTES];
  uint8_t out_m[32 + CRYPTO_BYTES];
  unsigned long long smlen = 0, out_mlen = 0;
  int honest_sign_rc = crypto_sign(sm, &smlen, msg, mlen, sk);
  int honest_open_rc = crypto_sign_open(out_m, &out_mlen, sm, smlen, pk);
  uint8_t* vtmp = (uint8_t*)malloc((size_t)sdith_verify_tmp_bytes(&SIGNATURE_PARAMS));
  int honest_direct_ok = (int)sdith_verify(&SIGNATURE_PARAMS, sm + mlen, msg, mlen, pk, vtmp);

  const size_t lambda_bytes = SIGNATURE_PARAMS.lambda >> 3;
  /* Compute rsd_codim_bytes = CRYPTO_PUBLICKEYBYTES - lambda_bytes */
  const size_t codim_bytes = CRYPTO_PUBLICKEYBYTES - lambda_bytes;

  uint8_t bad_sk[6][CRYPTO_SECRETKEYBYTES];
  /* 0: all-zero */
  memset(bad_sk[0], 0x00, CRYPTO_SECRETKEYBYTES);
  /* 1: all-0xFF */
  memset(bad_sk[1], 0xFF, CRYPTO_SECRETKEYBYTES);
  /* 2: seeded SplitMix64 pseudorandom bytes (seed 0x5D174021BAD5EED1) */
  fill_seeded_prng(bad_sk[2], CRYPTO_SECRETKEYBYTES, UINT64_C(0x5D174021BAD5EED1));
  /* 3: pkey_seed bit flip */
  memcpy(bad_sk[3], sk, CRYPTO_SECRETKEYBYTES);
  bad_sk[3][0] ^= 0x01u;
  /* 4: pkey_y bit flip */
  memcpy(bad_sk[4], sk, CRYPTO_SECRETKEYBYTES);
  bad_sk[4][lambda_bytes] ^= 0x01u;
  /* 5: skey_encoded_solution bit flip (chunk 0 mux digit) */
  memcpy(bad_sk[5], sk, CRYPTO_SECRETKEYBYTES);
  bad_sk[5][lambda_bytes + codim_bytes] ^= 0x01u;

  int bad_sign_zero_count = 0;
  int bad_rejected_orig_pk = 0;
  int bad_rejected_emb_pk = 0;
  for (int k = 0; k < 6; ++k) {
    unsigned long long b_smlen = 0, b_mlen = 0;
    int s_rc = crypto_sign(sm, &b_smlen, msg, mlen, bad_sk[k]);
    if (s_rc == 0 && b_smlen == mlen + CRYPTO_BYTES) bad_sign_zero_count++;
    int o_orig = crypto_sign_open(out_m, &b_mlen, sm, b_smlen, pk);
    int d_orig = (int)sdith_verify(&SIGNATURE_PARAMS, sm + mlen, msg, mlen, pk, vtmp);
    /* Embedded pk in sk is the first CRYPTO_PUBLICKEYBYTES bytes (pkey_seed || pkey_y) */
    int o_emb = crypto_sign_open(out_m, &b_mlen, sm, b_smlen, bad_sk[k]);
    int d_emb = (int)sdith_verify(&SIGNATURE_PARAMS, sm + mlen, msg, mlen, bad_sk[k], vtmp);
    if (o_orig == 1 && d_orig == 0) bad_rejected_orig_pk++;
    if (o_emb == 1 && d_emb == 0) bad_rejected_emb_pk++;
  }

  /* Direct sdith_sign buffer aliasing (signature == message) */
  uint8_t orig64[64];
  for (size_t i = 0; i < 64; ++i) orig64[i] = (uint8_t)(0x30u + (i & 31u));
  uint8_t ent[128];
  randombytes(ent, sdith_signature_entropy_bytes(&SIGNATURE_PARAMS));
  uint8_t* stmp = (uint8_t*)malloc((size_t)sdith_signature_tmp_bytes(&SIGNATURE_PARAMS));
  uint8_t* disjoint_sig = (uint8_t*)malloc(CRYPTO_BYTES);
  uint8_t* aliased_buf = (uint8_t*)malloc(CRYPTO_BYTES);
  memcpy(aliased_buf, orig64, 64);

  sdith_sign(&SIGNATURE_PARAMS, disjoint_sig, orig64, 64, sk, ent, stmp);
  int disjoint_ok = (int)sdith_verify(&SIGNATURE_PARAMS, disjoint_sig, orig64, 64, pk, vtmp);

  sdith_sign(&SIGNATURE_PARAMS, aliased_buf, aliased_buf, 64, sk, ent, stmp);
  int alias_mutated_msg = (memcmp(aliased_buf, orig64, 64) != 0) ? 1 : 0;
  int alias_verify_orig = (int)sdith_verify(&SIGNATURE_PARAMS, aliased_buf, orig64, 64, pk, vtmp);
  int alias_verify_mut = (int)sdith_verify(&SIGNATURE_PARAMS, aliased_buf, aliased_buf, 64, pk, vtmp);

  free(aliased_buf);
  free(disjoint_sig);
  free(stmp);
  free(vtmp);

  printf("{\"honest_sign_rc\":%d,\"honest_open_rc\":%d,\"honest_direct_ok\":%d,"
         "\"bad_sign_zero_count\":%d,\"bad_rejected_orig_pk\":%d,\"bad_rejected_emb_pk\":%d,"
         "\"disjoint_ok\":%d,\"alias_mutated_msg\":%d,\"alias_verify_orig\":%d,\"alias_verify_mut\":%d}\n",
         honest_sign_rc, honest_open_rc, honest_direct_ok,
         bad_sign_zero_count, bad_rejected_orig_pk, bad_rejected_emb_pk,
         disjoint_ok, alias_mutated_msg, alias_verify_orig, alias_verify_mut);
  return 0;
}
"""

ABORT_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "api.h"
#include "rng.h"
#include "sdith_signature.h"

static uint64_t rng_state = UINT64_C(0x5D17402100000099);
int randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
  return RNG_SUCCESS;
}

#ifdef FORCE_POW_ZERO
int proofow_grind_w_shake_cat1(const void* ctx, uint8_t* delta0, uint64_t* ctr) {
  (void)ctx; (void)delta0; (void)ctr;
  return 0;
}
#endif

int main(void) {
  uint8_t pk[CRYPTO_PUBLICKEYBYTES];
  uint8_t sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pk, sk) != 0) return 2;
#ifdef TEST_PARANOIA_BAD_SK
  memset(sk, 0xFF, CRYPTO_SECRETKEYBYTES);
#endif
  const uint8_t msg[8] = "abort?";
  uint8_t sm[8 + CRYPTO_BYTES];
  unsigned long long smlen = 0;

  pid_t pid = fork();
  if (pid < 0) return 77;
  if (pid == 0) {
    fclose(stderr);
    (void)crypto_sign(sm, &smlen, msg, 8, sk);
    _exit(0);
  }
  int status = 0;
  waitpid(pid, &status, 0);
  int sig = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
  int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  printf("{\"term_signal\":%d,\"exit_code\":%d}\n", sig, code);
  return 0;
}
"""

REPAIRED_PATCH_C = r"""
/* Appended to temporary copy of src/sdith_signature.c: validated int-returning signing helper */
int sdith_validate_secret_key(const extended_parameters_t* par, const skey_mapping_t* sk) {
  const uint64_t sol_bits = par->rsd_w * par->mux_inputs;
  const uint64_t sol_bytes = (sol_bits + 7) >> 3;
  if ((sol_bits & 7) != 0) {
    uint8_t mask = (uint8_t)(0xFFu << (sol_bits & 7));
    if ((sk->skey_encoded_solution[sol_bytes - 1] & mask) != 0) return 0;
  }
  if ((par->rsd_codim & 7) != 0) {
    uint8_t mask = (uint8_t)(0xFFu << (par->rsd_codim & 7));
    if ((sk->pkey_y[par->rsd_codim_bytes - 1] & mask) != 0) return 0;
  }
  const uint64_t npw = par->rsd_n / par->rsd_w;
  uint32_t coords[256];
  if (par->rsd_w > 256) return 0;

  uint64_t bitpos = 0;
  for (uint64_t i = 0; i < par->rsd_w; ++i) {
    uint64_t si = 0;
    uint64_t stride = 1;
    for (uint64_t j = 0; j < par->mux_depth; ++j) {
      const uint64_t arj = par->mux_arities[j];
      uint64_t digit = 0;
      uint64_t pop = 0;
      for (uint64_t b = 0; b < arj - 1; ++b) {
        uint64_t p = bitpos + b;
        uint8_t bit = (sk->skey_encoded_solution[p >> 3] >> (p & 7)) & 1u;
        if (bit) {
          pop++;
          digit = b + 1;
        }
      }
      if (pop > 1) return 0;
      si += digit * stride;
      stride *= arj;
      bitpos += arj - 1;
    }
    if (si >= npw) return 0;
    coords[i] = (uint32_t)si;
  }

  const uint64_t row_bytes = par->rsd_codim_limbs * par->lambda_bytes;
  uint8_t* y_chk = (uint8_t*)calloc(1, row_bytes);
  uint8_t* h_row = (uint8_t*)calloc(1, row_bytes + 64);
  if (!y_chk || !h_row) { free(y_chk); free(h_row); return 0; }
  uint8_t* h_aligned = (uint8_t*)(((uintptr_t)h_row + 31u) & ~(uintptr_t)31u);

  matrix_rng_t pk_rng;
  par->vole_params.matrix_prg.matrix_rng_init(&pk_rng, sk->pkey_seed, par->rsd_codim);
  for (uint64_t i = 0; i < par->rsd_w; ++i) {
    uint64_t real_index = i * npw + coords[i];
    if (real_index < par->rsd_codim) {
      y_chk[real_index >> 3] ^= (uint8_t)(1u << (real_index & 7));
    } else {
      par->vole_params.matrix_prg.matrix_rng_get_row(&pk_rng, h_aligned, real_index - par->rsd_codim);
      for (uint64_t k = 0; k < par->rsd_codim_bytes; ++k) y_chk[k] ^= h_aligned[k];
    }
  }
  if ((par->rsd_codim & 7) != 0) {
    y_chk[par->rsd_codim_bytes - 1] &= (uint8_t)((1u << (par->rsd_codim & 7)) - 1u);
  }
  int ok = (memcmp(y_chk, sk->pkey_y, par->rsd_codim_bytes) == 0) ? 1 : 0;
  free(h_row);
  free(y_chk);
  return ok;
}
"""

REPAIRED_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "rng.h"
#include "sdith_signature.h"

EXPORT int sdith_sign_checked(const signature_parameters* sig_params,
                              void* signature,
                              const void* message, uint64_t message_bytes,
                              const void* skey,
                              const void* entropy,
                              uint8_t* tmp_space);

static int g_force_pow_fail = 0;
int orig_proofow_grind_w_shake_cat1(const void* ctx, uint8_t* delta0, uint64_t* ctr);
int proofow_grind_w_shake_cat1(const void* ctx, uint8_t* delta0, uint64_t* ctr) {
  if (g_force_pow_fail) return 0;
  return orig_proofow_grind_w_shake_cat1(ctx, delta0, ctr);
}

static uint64_t rng_state = UINT64_C(0x5D17402100000001);
int randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
  return RNG_SUCCESS;
}

static void fill_seeded_prng(uint8_t* out, size_t n, uint64_t seed) {
  uint64_t s = seed;
  for (size_t i = 0; i < n; ++i) {
    uint64_t z = (s += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    out[i] = (uint8_t)((z ^ (z >> 31)) & 0xFFu);
  }
}

int main(void) {
  const uint8_t msg[32] = "SDitH-21 repaired control check!";
  const unsigned long long mlen = 32;

  uint8_t pk[CRYPTO_PUBLICKEYBYTES];
  uint8_t sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pk, sk) != 0) return 2;

  uint8_t sm[32 + CRYPTO_BYTES];
  uint8_t out_m[32 + CRYPTO_BYTES];
  unsigned long long smlen = 0, out_mlen = 0;
  int honest_sign_rc = crypto_sign(sm, &smlen, msg, mlen, sk);
  int honest_open_rc = crypto_sign_open(out_m, &out_mlen, sm, smlen, pk);

  const size_t lambda_bytes = SIGNATURE_PARAMS.lambda >> 3;
  const size_t codim_bytes = CRYPTO_PUBLICKEYBYTES - lambda_bytes;

  uint8_t bad_sk[6][CRYPTO_SECRETKEYBYTES];
  memset(bad_sk[0], 0x00, CRYPTO_SECRETKEYBYTES);
  memset(bad_sk[1], 0xFF, CRYPTO_SECRETKEYBYTES);
  fill_seeded_prng(bad_sk[2], CRYPTO_SECRETKEYBYTES, UINT64_C(0x5D174021BAD5EED1));
  memcpy(bad_sk[3], sk, CRYPTO_SECRETKEYBYTES); bad_sk[3][0] ^= 0x01u;
  memcpy(bad_sk[4], sk, CRYPTO_SECRETKEYBYTES); bad_sk[4][lambda_bytes] ^= 0x01u;
  memcpy(bad_sk[5], sk, CRYPTO_SECRETKEYBYTES); bad_sk[5][lambda_bytes + codim_bytes] ^= 0x01u;

  int bad_rejected = 0;
  for (int k = 0; k < 6; ++k) {
    unsigned long long b_smlen = 999;
    int rc = crypto_sign(sm, &b_smlen, msg, mlen, bad_sk[k]);
    if (rc == -1 && b_smlen == 0) bad_rejected++;
  }

  uint8_t* aliased = (uint8_t*)malloc(CRYPTO_BYTES);
  memcpy(aliased, msg, 32);
  uint8_t ent[64];
  randombytes(ent, sdith_signature_entropy_bytes(&SIGNATURE_PARAMS));
  uint8_t* stmp = (uint8_t*)malloc((size_t)sdith_signature_tmp_bytes(&SIGNATURE_PARAMS));
  int alias_rc = sdith_sign_checked(&SIGNATURE_PARAMS, aliased, aliased, 32, sk, ent, stmp);

  g_force_pow_fail = 1;
  unsigned long long pow_smlen = 999;
  int pow_fail_rc = crypto_sign(sm, &pow_smlen, msg, mlen, sk);
  g_force_pow_fail = 0;

  free(stmp);
  free(aliased);

  printf("{\"honest_sign_rc\":%d,\"honest_open_rc\":%d,\"bad_rejected\":%d,"
         "\"alias_rc\":%d,\"pow_fail_rc\":%d,\"pow_smlen\":%llu}\n",
         honest_sign_rc, honest_open_rc, bad_rejected,
         alias_rc, pow_fail_rc, pow_smlen);
  return 0;
}
"""


def ref_sources(pkg_dir: Path) -> list[Path]:
    return sorted((pkg_dir / "src").glob("*.c")) + [
        pkg_dir / "lib/aes/rijndael256.c",
        pkg_dir / "lib/aes/aes_ansi_littleendian_ref.c",
        pkg_dir / "lib/aes/aes128_ctrle_special_ref.c",
        pkg_dir / "lib/aes/rijndael256_ctrle_special_ref.c",
        pkg_dir / "lib/sha3/KeccakHash.c",
        pkg_dir / "lib/sha3/KeccakSponge.c",
        pkg_dir / "lib/sha3/KeccakHashtimes4.c",
        pkg_dir / "lib/sha3/KeccakSpongetimes4.c",
        pkg_dir / "lib/sha3/opt64/KeccakP-1600-opt64.c",
        pkg_dir / "lib/sha3/opt64/KeccakP-1600-times4-on1.c",
    ]


def opt_sources(pkg_dir: Path) -> list[Path]:
    return (
        sorted((pkg_dir / "src").glob("*.c"))
        + [p for p in sorted((pkg_dir / "lib/aes").glob("*.c")) if p.name != "aes_ansi_ref.c"]
        + sorted((pkg_dir / "lib/aes").glob("*.s"))
        + sorted((pkg_dir / "lib/sha3").glob("*.c"))
        + sorted((pkg_dir / "lib/sha3/avx2").glob("*.c"))
        + sorted((pkg_dir / "lib/sha3/avx2").glob("*.s"))
        + sorted((pkg_dir / "lib/sha3/avx2").glob("*.S"))
    )


def compile_and_run_unmodified(cc: str, work_dir: Path, pkg_dir: Path, is_opt: bool, tag: str) -> dict[str, int]:
    drv = work_dir / f"{tag}_drv.c"
    drv.write_text(UNMOD_SUITE_C, encoding="utf-8")
    if is_opt:
        flags = [
            "-O3", "-DNDEBUG", "-std=gnu11", "-mavx2", "-maes", "-mpclmul", "-msse2",
            "-I", str(pkg_dir / "src"),
            "-I", str(pkg_dir / "lib/aes"),
            "-I", str(pkg_dir / "lib/sha3"),
            "-I", str(pkg_dir / "lib/sha3/avx2"),
            "-I", str(pkg_dir / "generator"),
        ]
        srcs = [*opt_sources(pkg_dir), pkg_dir / "generator/sign.c", drv]
    else:
        flags = [
            "-O3", "-DNDEBUG", "-std=gnu11", "-DONLY_REF_IMPLEMENTATION",
            "-I", str(pkg_dir / "src"),
            "-I", str(pkg_dir / "lib/aes"),
            "-I", str(pkg_dir / "lib/sha3"),
            "-I", str(pkg_dir / "lib/sha3/opt64"),
            "-I", str(pkg_dir / "generator"),
        ]
        srcs = [*ref_sources(pkg_dir), pkg_dir / "generator/sign.c", drv]

    def build_obj(idx_src: tuple[int, Path]) -> str:
        idx, src = idx_src
        obj = work_dir / f"{tag}_{idx}_{src.stem}.o"
        cmd = [cc, *flags, "-c", str(src), "-o", str(obj)]
        if src.suffix in (".s", ".S"):
            cmd = [cc, "-c", str(src), "-o", str(obj)]
        subprocess.run(cmd, check=True)
        return str(obj)

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as ex:
        objs = list(ex.map(build_obj, enumerate(srcs)))
    exe = work_dir / f"{tag}_exe"
    subprocess.run([cc, *objs, "-lm", "-o", str(exe)], check=True)
    out = subprocess.check_output([str(exe)], text=True).strip()
    return json.loads(out)


def run_abort_witnesses(cc: str, work_dir: Path) -> dict[str, object]:
    pkg_dir = REF_ROOT / "cat1_fast"
    base_flags = [
        "-O3", "-DNDEBUG", "-std=gnu11", "-DONLY_REF_IMPLEMENTATION",
        "-I", str(pkg_dir / "src"),
        "-I", str(pkg_dir / "lib/aes"),
        "-I", str(pkg_dir / "lib/sha3"),
        "-I", str(pkg_dir / "lib/sha3/opt64"),
        "-I", str(pkg_dir / "generator"),
    ]
    drv = work_dir / "abort_drv.c"
    drv.write_text(ABORT_DRIVER_C, encoding="utf-8")

    # 1. Forced PoW-grind 0 return hitting unmodified sdith_signature.c:491 abort()
    pow_objs: list[str] = []
    for idx, src in enumerate([*ref_sources(pkg_dir), pkg_dir / "generator/sign.c"]):
        obj = work_dir / f"pow_{idx}_{src.stem}.o"
        extra = ["-Dproofow_grind_w_shake_cat1=orig_proofow_grind_w_shake_cat1"] if src.name == "sdith_prng.c" else []
        subprocess.run([cc, *base_flags, *extra, "-c", str(src), "-o", str(obj)], check=True)
        pow_objs.append(str(obj))
    pow_drv_o = work_dir / "pow_drv.o"
    subprocess.run([cc, *base_flags, "-DFORCE_POW_ZERO=1", "-c", str(drv), "-o", str(pow_drv_o)], check=True)
    pow_exe = work_dir / "pow_abort_exe"
    subprocess.run([cc, *pow_objs, str(pow_drv_o), "-lm", "-o", str(pow_exe)], check=True)
    pow_res = json.loads(subprocess.check_output([str(pow_exe)], text=True).strip())

    # 2. -DPARANOIA_CHECK on malformed sk hitting CREQUIRE -> abort() at sdith_signature.c:459
    par_objs: list[str] = []
    for idx, src in enumerate([*ref_sources(pkg_dir), pkg_dir / "generator/sign.c"]):
        obj = work_dir / f"par_{idx}_{src.stem}.o"
        extra = ["-DPARANOIA_CHECK=1"] if src.name == "sdith_signature.c" else []
        subprocess.run([cc, *base_flags, *extra, "-c", str(src), "-o", str(obj)], check=True)
        par_objs.append(str(obj))
    par_drv_o = work_dir / "par_drv.o"
    subprocess.run([cc, *base_flags, "-DTEST_PARANOIA_BAD_SK=1", "-c", str(drv), "-o", str(par_drv_o)], check=True)
    par_exe = work_dir / "par_abort_exe"
    subprocess.run([cc, *par_objs, str(par_drv_o), "-lm", "-o", str(par_exe)], check=True)
    par_res = json.loads(subprocess.check_output([str(par_exe)], text=True).strip())

    return {"pow_zero_abort": pow_res, "paranoia_check_abort": par_res}


def run_repaired_control(cc: str, work_dir: Path) -> dict[str, int]:
    rep_dir = work_dir / "repaired_cat1"
    shutil.copytree(REF_ROOT / "cat1_fast", rep_dir)

    sig_h = rep_dir / "src/sdith_signature.h"
    sig_h.write_text(
        sig_h.read_text(encoding="utf-8").replace(
            "#endif  // SDITH_SIGNATURE_H",
            "EXPORT int sdith_sign_checked(const signature_parameters* sig_params, void* signature,\n"
            "                              const void* message, uint64_t message_bytes,\n"
            "                              const void* skey, const void* entropy, uint8_t* tmp_space);\n"
            "#endif  // SDITH_SIGNATURE_H",
            1,
        ),
        encoding="utf-8",
    )

    sig_c_path = rep_dir / "src/sdith_signature.c"
    sig_c = sig_c_path.read_text(encoding="utf-8")
    target_hdr = (
        "EXPORT void sdith_sign(const signature_parameters* sig_params,       //\n"
        "                       void* signature,                              // out: signature\n"
        "                       const void* message, uint64_t message_bytes,  // in: message\n"
        "                       const void* skey,                             // secret key\n"
        "                       const void* entropy,                          // in: entropy\n"
        "                       uint8_t* tmp_space) {"
    )
    require(target_hdr in sig_c, "failed to locate sdith_sign header for repaired control")
    checked_hdr = (
        REPAIRED_PATCH_C
        + "\nEXPORT int sdith_sign_checked(const signature_parameters* sig_params,\n"
        "                              void* signature,\n"
        "                              const void* message, uint64_t message_bytes,\n"
        "                              const void* skey,\n"
        "                              const void* entropy,\n"
        "                              uint8_t* tmp_space) {\n"
        "  if (!sig_params || !signature || (!message && message_bytes > 0) || !skey || !entropy || !tmp_space) return -1;\n"
        "  if (message_bytes > 0) {\n"
        "    const uintptr_t s0 = (uintptr_t)signature;\n"
        "    const uintptr_t s1 = s0 + (uintptr_t)sdith_signature_bytes(sig_params);\n"
        "    const uintptr_t m0 = (uintptr_t)message;\n"
        "    const uintptr_t m1 = m0 + (uintptr_t)message_bytes;\n"
        "    if (s0 < m1 && m0 < s1) return -1;\n"
        "  }\n"
    )
    sig_c = sig_c.replace(target_hdr, checked_hdr, 1)
    sig_c = sig_c.replace(
        "  // secret key\n  const skey_mapping_t sk = map_secret_key(&par, skey);",
        "  // secret key\n  const skey_mapping_t sk = map_secret_key(&par, skey);\n"
        "  if (!sdith_validate_secret_key(&par, &sk)) return -1;",
        1,
    )
    sig_c = sig_c.replace(
        "#ifdef PARANOIA_CHECK",
        "  for (uint64_t i = 0; i < par.lambda_bytes; i++) { if (res_f[i] != 0) return -1; }\n#ifdef PARANOIA_CHECK",
        1,
    )
    sig_c = sig_c.replace(
        "if (!r) abort(); // SIGNATURE FAILED: impossible to do the proofow // TODO return code?",
        "if (!r) return -1;",
        1,
    )
    end_needle = "  memset(ggm_sibling_path_zero_start, 0, (par.target_topen - topen) * par.lambda_bytes);\n}"
    require(end_needle in sig_c, "failed to locate end of sdith_sign for repaired control")
    sig_c = sig_c.replace(
        end_needle,
        "  memset(ggm_sibling_path_zero_start, 0, (par.target_topen - topen) * par.lambda_bytes);\n  return 0;\n}",
        1,
    )
    sig_c_path.write_text(sig_c, encoding="utf-8")

    sign_w_path = rep_dir / "generator/sign.c"
    sign_w = sign_w_path.read_text(encoding="utf-8")
    sign_w = sign_w.replace(
        "  *smlen = CRYPTO_BYTES + mlen;\n"
        "  memcpy(sm, m, mlen);\n"
        "  sdith_sign(&SIGNATURE_PARAMS, sm + mlen, m, mlen, sk, entropy, tmp_space);\n"
        "  // tmp_space and entropy hold secret signing state: wipe both.\n"
        "  secure_zeroize(tmp_space, tmp_bytes);\n"
        "  secure_zeroize(entropy, entropy_bytes);\n"
        "  free(tmp_space);\n"
        "  free(entropy);\n"
        "  return 0;",
        "  *smlen = CRYPTO_BYTES + mlen;\n"
        "  memcpy(sm, m, mlen);\n"
        "  int rc = sdith_sign_checked(&SIGNATURE_PARAMS, sm + mlen, m, mlen, sk, entropy, tmp_space);\n"
        "  secure_zeroize(tmp_space, tmp_bytes);\n"
        "  secure_zeroize(entropy, entropy_bytes);\n"
        "  free(tmp_space);\n"
        "  free(entropy);\n"
        "  if (rc != 0) {\n"
        "    memset(sm, 0, CRYPTO_BYTES + mlen);\n"
        "    *smlen = 0;\n"
        "    return -1;\n"
        "  }\n"
        "  return 0;",
        1,
    )
    sign_w_path.write_text(sign_w, encoding="utf-8")

    flags = [
        "-O3", "-DNDEBUG", "-std=gnu11", "-DONLY_REF_IMPLEMENTATION",
        "-I", str(rep_dir / "src"),
        "-I", str(rep_dir / "lib/aes"),
        "-I", str(rep_dir / "lib/sha3"),
        "-I", str(rep_dir / "lib/sha3/opt64"),
        "-I", str(rep_dir / "generator"),
    ]
    drv = work_dir / "rep_drv.c"
    drv.write_text(REPAIRED_DRIVER_C, encoding="utf-8")

    objs: list[str] = []
    for idx, src in enumerate([*ref_sources(rep_dir), rep_dir / "generator/sign.c", drv]):
        obj = work_dir / f"rep_{idx}_{src.stem}.o"
        extra = ["-Dproofow_grind_w_shake_cat1=orig_proofow_grind_w_shake_cat1"] if src.name == "sdith_prng.c" else []
        subprocess.run([cc, *flags, *extra, "-c", str(src), "-o", str(obj)], check=True)
        objs.append(str(obj))
    exe = work_dir / "rep_exe"
    subprocess.run([cc, *objs, "-lm", "-o", str(exe)], check=True)
    return json.loads(subprocess.check_output([str(exe)], text=True).strip())


def main() -> int:
    parser = argparse.ArgumentParser(description="Reproduce SDitH-21 unvalidated secret keys, aliasing, and PoW abort.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary only.")
    args = parser.parse_args()

    if not hasattr(os, "fork"):
        print("SKIP: POSIX fork() is unavailable on this host")
        return 77
    cc = shutil.which("gcc") or shutil.which("cc") or ""
    if not cc:
        print("SKIP: missing C compiler (gcc/cc)")
        return 77

    t_start = time.time()
    try:
        pins = verify_source_pins()
        with tempfile.TemporaryDirectory(prefix="sdith21_") as tmp:
            work_dir = Path(tmp)
            probe_c = work_dir / "probe.c"
            probe_exe = work_dir / "probe"
            probe_c.write_text(PROBE_HOST_C, encoding="utf-8")
            subprocess.run([cc, "-O2", str(probe_c), "-o", str(probe_exe)], check=True)
            host_caps = json.loads(subprocess.check_output([str(probe_exe)], text=True).strip())

            suites: dict[str, dict[str, int]] = {}
            for s in ("cat1_fast", "cat3_fast", "cat5_fast"):
                res = compile_and_run_unmodified(cc, work_dir, REF_ROOT / s, is_opt=False, tag=f"ref_{s}")
                require(
                    res["honest_sign_rc"] == 0
                    and res["honest_open_rc"] == 0
                    and res["honest_direct_ok"] == 1
                    and res["bad_sign_zero_count"] == 6
                    and res["bad_rejected_orig_pk"] == 6
                    and res["bad_rejected_emb_pk"] == 6
                    and res["disjoint_ok"] == 1
                    and res["alias_mutated_msg"] == 1
                    and res["alias_verify_orig"] == 0
                    and res["alias_verify_mut"] == 0,
                    f"unexpected Reference {s} result: {res}",
                )
                suites[f"Reference_{s}"] = res

            opt_tested = bool(host_caps.get("avx2"))
            if opt_tested:
                opt_res = compile_and_run_unmodified(cc, work_dir, OPT_ROOT / "cat1_fast", is_opt=True, tag="opt_cat1_fast")
                require(
                    opt_res["honest_sign_rc"] == 0
                    and opt_res["honest_open_rc"] == 0
                    and opt_res["honest_direct_ok"] == 1
                    and opt_res["bad_sign_zero_count"] == 6
                    and opt_res["bad_rejected_orig_pk"] == 6
                    and opt_res["bad_rejected_emb_pk"] == 6
                    and opt_res["disjoint_ok"] == 1
                    and opt_res["alias_mutated_msg"] == 1
                    and opt_res["alias_verify_orig"] == 0
                    and opt_res["alias_verify_mut"] == 0,
                    f"unexpected Optimized cat1_fast result: {opt_res}",
                )
                suites["Optimized_cat1_fast"] = opt_res

            aborts = run_abort_witnesses(cc, work_dir)
            require(
                aborts["pow_zero_abort"]["term_signal"] == int(signal.SIGABRT)
                and aborts["paranoia_check_abort"]["term_signal"] == int(signal.SIGABRT),
                f"expected SIGABRT on forced PoW zero and PARANOIA_CHECK malformed sk: {aborts}",
            )

            repaired = run_repaired_control(cc, work_dir)
            require(
                repaired["honest_sign_rc"] == 0
                and repaired["honest_open_rc"] == 0
                and repaired["bad_rejected"] == 6
                and repaired["alias_rc"] == -1
                and repaired["pow_fail_rc"] == -1
                and repaired["pow_smlen"] == 0,
                f"unexpected repaired cat1_fast control result: {repaired}",
            )

        summary = {
            "candidate": CANDIDATE,
            "severity": "Low",
            "classification_status": "Confirmed",
            "status": "PASS",
            "elapsed_seconds": round(time.time() - t_start, 2),
            "host_compiler": Path(cc).name,
            "optimized_avx2_tested": opt_tested,
            "source_pins": pins,
            "unmodified_suites": suites,
            "abort_witnesses_ref_cat1_fast": aborts,
            "repaired_control_ref_cat1_fast": repaired,
        }
        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            print(f"[{CANDIDATE}] PASS ({summary['elapsed_seconds']:.2f}s)")
            print(json.dumps(summary, indent=2))
        return 0
    except SkipRun as exc:
        print(f"SKIP: {exc}")
        return 77
    except (CheckFailure, subprocess.CalledProcessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
