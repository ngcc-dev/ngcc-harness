#!/usr/bin/env python3
"""Reproduce SDitH-10: rsd_generate_random_instance_ref leaves keygen_rng_ctx sk_rng
(sk_seed, full AES-128/Rijndael-256 round-key schedule, and 4 keystream blocks) on
the dead stack after crypto_sign_keypair returns, and Category III keygen/signing
seed-padding helpers (sdith/sdith#7) leave 32-byte key256 and k[4][32] seed buffers
unwiped on the stack.

Checks:
  1. Pins src/rsd.c, src/sdith_prng.c, src/sdith_prng.h, src/sdith_prng_private.h,
     src/vole_expansion.c, src/sdith_signature.h, and generator/sign.c across all
     24 Reference_Implementation and Optimized_Implementation directories (plus
     src/sdith_prng_avx2.c across all 12 Optimized_Implementation directories),
     confirming the unwiped stack context at rsd.c:48-91 and all five Category III
     key256 / k[4][32] seed-padding stack buffers (sdith/sdith#7). The two other
     Category III key256 sites, matrix_rng_init_rijndael256_cat3_{ref,avx}, are
     excluded from the census: every matrix_rng_init caller in rsd.c passes the
     public pk_seed (or the public-key seed h_seed), so their key256 holds no
     secret; this exclusion is checked in source.
  2. Compiles unmodified Release (-O3 -DNDEBUG) binaries in a temporary directory for:
       - Reference_Implementation/cat1_fast (AES-128, 176 B / 11 round-key blocks),
       - Optimized_Implementation/cat1_fast (AVX2 dispatch, when host CPU supports AVX2+AES+PCLMUL),
       - Reference_Implementation/cat3_fast (Rijndael-256, 480 B / 30 round-key blocks),
       - Optimized_Implementation/cat3_fast (AVX2 dispatch, when supported),
       - Reference_Implementation/cat5_short (Rijndael-256, 480 B / 30 round-key blocks),
       - Optimized_Implementation/cat5_short_cipherpow (AVX2 dispatch, when supported).
  3. Executes crypto_sign_keypair on a driver-owned 0xA5-prefilled pthread stack, zeroes
     the caller's sk immediately, scans the dead stack snapshot, blindly recovers sk_seed
     from the intact round-key schedule on the dead stack, rebuilds the full sk from
     (pk_seed || recovered_sk_seed), and verifies a fresh-message signature through
     unmodified crypto_sign_open (rc == 0). Also verifies that direct sdith_sign leaves
     root_seed in caller tmp_space, and on Category III (cat3_fast) checks dead-stack
     persistence of 32-byte key256 after keygen_rng.init (even when sk_rng is wiped!)
     and of padded signing hidden-leaf seeds after extend_leaf_seed / extend_leaf_seed_4x.
     Category III runtime checks run on Reference and Optimized cat3_fast only;
     cat3_short and both Category III cipherpow sets are covered by the
     byte-identical source pins in check 1, not by execution.
  4. Controls:
       - 0xA5-prefilled stack scanned before keygen: 0 matches;
       - unused 16-byte negative-control needle on dead stack: 0 matches;
       - volatile-wipe repaired copies of rsd.c + sdith_prng.c + sdith_prng_avx2.c at
         -O3 -DNDEBUG (ref_cat1_fast, ref_cat3_fast, plus opt_cat1_fast and opt_cat3_fast
         when AVX2 is available): 0 sk_seed hits, 0 round-key blocks, 0 keystream blocks,
         0 blind recoveries, and 0 Category III key256 / k[4][32] padded-seed hits while
         emitting byte-identical valid keys and signatures.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing gcc/pthread).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package"
REF = PKG / "Reference_Implementation"
OPT = PKG / "Optimized_Implementation"

CANDIDATE = "SDitH-10"
SETS_ALL = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_SHA256 = {
    "src/rsd.c": "82241402285599d2ad7e516819e6c7eca5a631b90dfd6bf455c8a22d2ea56ceb",
    "src/sdith_prng.c": "aa8b9d804759c70cf2f26391daa02b6a97e8c235b81af208cd6c86e473758322",
    "src/sdith_prng.h": "e3369af52c7c19e58aec5f5bc26e2bef051d9b21a6757c5eb41d7c4b254d3fe0",
    "src/sdith_prng_private.h": "3851e87a718a0c8f40d35d0f24e7add13632bc8398cef9e4ed4f03aee3b19ddc",
    "src/vole_expansion.c": "b863e22da0eade81b8184425d9b658fe4afc6dd890766a184ce2d7dfdc33b1f3",
    "src/sdith_signature.h": "354dc7cbe6c13feeaef2ca39e34b692b27b159f356d29054395b8432ffe96acc",
    "generator/sign.c": "63a64f85f628c254551936fa246d2a81e79932c0e4397a4e6390995430b2c76b",
}

PINNED_OPT_SHA256 = {
    "src/sdith_prng_avx2.c": "100a286b3254a8c05fccd26c25ccea725b1e064cd21d99ba61140dfecd1049dd",
}

REF_SRCS = (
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
    "generator/sign.c",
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

OPT_COMMON_SRCS = (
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
    "generator/sign.c",
    "lib/aes/rijndael256.c",
    "lib/aes/aes_ansi_littleendian_ref.c",
    "lib/aes/aes128_ctrle_special_ref.c",
    "lib/aes/rijndael256_ctrle_special_ref.c",
    "lib/sha3/KeccakHash.c",
    "lib/sha3/KeccakSponge.c",
    "lib/sha3/KeccakSpongetimes4.c",
    "lib/sha3/KeccakHashtimes4.c",
)

OPT_AVX2_SRCS = (
    "src/ct_utils_avx2.c",
    "src/gf128_avx2.c",
    "src/gf192_avx2.c",
    "src/gf256_avx2.c",
    "src/matrix_vector_products_f2_avx2.c",
    "src/sdith_prng_avx2.c",
    "src/vole_parameters_avx2.c",
    "lib/aes/rijndael256_avx.c",
    "lib/aes/aes128_ctrle_special_avx2.c",
    "lib/aes/rijndael256_ctrle_special_avx2.c",
    "lib/sha3/avx2/KeccakP-1600-AVX2.s",
    "lib/sha3/avx2/KeccakP-1600-times4-SIMD256.c",
)

REPAIR_ANCHOR = """\
    uint32_t quo;
    vole_params->ct.div_rem_u32(&quo, &solution[i], pos, npw);
  }"""

REPAIR_REPLACEMENT = """\
    uint32_t quo;
    vole_params->ct.div_rem_u32(&quo, &solution[i], pos, npw);
  }
  {
    volatile uint8_t* vp = (volatile uint8_t*)&sk_rng;
    for (size_t z = 0; z < sizeof(sk_rng); z++) vp[z] = 0;
  }"""

PRNG_CAT3_EXT_REF_OLD = """\
EXPORT void extend_leaf_seed_cat3_rijndael256_ref(void* extended_seed_out, const void* seed192) {
  uint8_t key256[32] = {};  // k || 0^64
  memcpy(key256, seed192, 24);
  rijndael256_key_schedule_x1_ref(extended_seed_out, key256);
}"""
PRNG_CAT3_EXT_REF_NEW = """\
EXPORT void extend_leaf_seed_cat3_rijndael256_ref(void* extended_seed_out, const void* seed192) {
  uint8_t key256[32] = {};  // k || 0^64
  memcpy(key256, seed192, 24);
  rijndael256_key_schedule_x1_ref(extended_seed_out, key256);
  for (volatile size_t z = 0; z < sizeof(key256); z++) ((volatile uint8_t*)key256)[z] = 0;
}"""

PRNG_CAT3_KG_REF_OLD = """\
EXPORT void keygen_rng_init_rijndael256_cat3_ref(keygen_rng_ctx* rng, const seed_t* sk_seed) {
  struct keygen_rng_rijndael256_t* s = (struct keygen_rng_rijndael256_t*) rng;
  // the 192-bit seed is padded with 64 zero bits in the MSB to make a rijndael256 key
  uint64_t key256[4] = {};  // ZERO
  memcpy(key256, sk_seed, 24);
  rijndael256_key_schedule_x1_ref(s->rk, key256);
  KEYGEN_RNG_INIT_EMPTY(s);
}"""
PRNG_CAT3_KG_REF_NEW = """\
EXPORT void keygen_rng_init_rijndael256_cat3_ref(keygen_rng_ctx* rng, const seed_t* sk_seed) {
  struct keygen_rng_rijndael256_t* s = (struct keygen_rng_rijndael256_t*) rng;
  uint64_t key256[4] = {};  // ZERO
  memcpy(key256, sk_seed, 24);
  rijndael256_key_schedule_x1_ref(s->rk, key256);
  for (volatile size_t z = 0; z < sizeof(key256); z++) ((volatile uint8_t*)key256)[z] = 0;
  KEYGEN_RNG_INIT_EMPTY(s);
}"""

PRNG_CAT3_EXT_AVX_OLD = """\
EXPORT void extend_leaf_seed_cat3_rijndael256_avx2(void* extended_seed_out, const void* seed192) {
  uint8_t key256[32] = {};  // k || 0^64
  memcpy(key256, seed192, 24);
  rijndael256_key_schedule_x1_avx2(extended_seed_out, key256);
}"""
PRNG_CAT3_EXT_AVX_NEW = """\
EXPORT void extend_leaf_seed_cat3_rijndael256_avx2(void* extended_seed_out, const void* seed192) {
  uint8_t key256[32] = {};  // k || 0^64
  memcpy(key256, seed192, 24);
  rijndael256_key_schedule_x1_avx2(extended_seed_out, key256);
  for (volatile size_t z = 0; z < sizeof(key256); z++) ((volatile uint8_t*)key256)[z] = 0;
}"""

PRNG_CAT3_EXT4_AVX_OLD = """\
EXPORT void extend_leaf_seed_cat3_rijndael256_4x_avx2(void* extended_seed_out, const void* seeds) {
  uint8_t* o = (uint8_t*)extended_seed_out;
  const uint8_t* s = (const uint8_t*)seeds;
  uint8_t k[4][32] = {};  // each seed padded to k || 0^64
  for (int i = 0; i < 4; i++) memcpy(k[i], s + i * 24, 24);
  rijndael256_key_schedule_x4_avx2(o, o + 480, o + 960, o + 1440, k[0], k[1], k[2], k[3]);
}"""
PRNG_CAT3_EXT4_AVX_NEW = """\
EXPORT void extend_leaf_seed_cat3_rijndael256_4x_avx2(void* extended_seed_out, const void* seeds) {
  uint8_t* o = (uint8_t*)extended_seed_out;
  const uint8_t* s = (const uint8_t*)seeds;
  uint8_t k[4][32] = {};  // each seed padded to k || 0^64
  for (int i = 0; i < 4; i++) memcpy(k[i], s + i * 24, 24);
  rijndael256_key_schedule_x4_avx2(o, o + 480, o + 960, o + 1440, k[0], k[1], k[2], k[3]);
  for (volatile size_t z = 0; z < sizeof(k); z++) ((volatile uint8_t*)k)[z] = 0;
}"""

PRNG_CAT3_KG_AVX_OLD = """\
EXPORT void keygen_rng_init_rijndael256_cat3_avx(keygen_rng_ctx* rng, const seed_t* sk_seed) {
  struct keygen_rng_rijndael256_t* s = (struct keygen_rng_rijndael256_t*)rng;
  // the 192-bit seed is padded with 64 zero bits in the MSB to make a rijndael256 key
  uint64_t key256[4] = {};  // ZERO
  memcpy(key256, sk_seed, 24);
  rijndael256_key_schedule_x1_avx2(s->rk, key256);
  KEYGEN_RNG_INIT_EMPTY(s);
}"""
PRNG_CAT3_KG_AVX_NEW = """\
EXPORT void keygen_rng_init_rijndael256_cat3_avx(keygen_rng_ctx* rng, const seed_t* sk_seed) {
  struct keygen_rng_rijndael256_t* s = (struct keygen_rng_rijndael256_t*)rng;
  uint64_t key256[4] = {};  // ZERO
  memcpy(key256, sk_seed, 24);
  rijndael256_key_schedule_x1_avx2(s->rk, key256);
  for (volatile size_t z = 0; z < sizeof(key256); z++) ((volatile uint8_t*)key256)[z] = 0;
  KEYGEN_RNG_INIT_EMPTY(s);
}"""

DRIVER_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aes128_ctrle.h"
#include "api.h"
#include "ggm.h"
#include "rijndael256_ctrle.h"
#include "sdith_prng.h"
#include "sdith_signature.h"
#include "vole_private.h"

enum { STACK_BYTES = 512 * 1024 };

static uint64_t rng_st = UINT64_C(0x5D170010A1B2C3D4);
static uint8_t captured_ent[64];
static size_t captured_len = 0;
static int capture_enabled = 0;

static uint64_t sm64(void) {
  uint64_t z = (rng_st += UINT64_C(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return z ^ (z >> 31);
}

int randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) x[i] = (unsigned char)sm64();
  if (capture_enabled && xlen <= sizeof(captured_ent)) {
    memcpy(captured_ent, x, (size_t)xlen);
    captured_len = (size_t)xlen;
    capture_enabled = 0;
  }
  return 0;
}

static void wipe_mem(void* p, size_t n) {
  volatile uint8_t* vp = (volatile uint8_t*)p;
  while (n--) *vp++ = 0;
}

static size_t count_needle(const uint8_t* hay, size_t hlen, const uint8_t* needle, size_t nlen) {
  if (nlen == 0 || hlen < nlen) return 0;
  size_t hits = 0;
  for (size_t i = 0; i + nlen <= hlen; i++) {
    if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) hits++;
  }
  return hits;
}

typedef struct {
  unsigned char* pk;
  unsigned char* sk;
  const uint8_t* stack_base;
  uint8_t* snap;
  size_t snap_len;
  int rc;
} kp_job_t;

static void* kp_thread(void* arg) {
  kp_job_t* j = (kp_job_t*)arg;
  volatile uint8_t sp_marker = 0x5A;
  j->rc = crypto_sign_keypair(j->pk, j->sk);
  const volatile uint8_t* src = (const volatile uint8_t*)j->stack_base;
  size_t dead_len = (size_t)((const uint8_t*)&sp_marker - j->stack_base);
  if (dead_len > STACK_BYTES) dead_len = STACK_BYTES;
  for (size_t i = 0; i < dead_len; i++) j->snap[i] = src[i];
  j->snap_len = dead_len;
  return NULL;
}

typedef struct {
  const vole_parameters* vp;
  const uint8_t* in_seeds;
  int mode;  /* 0 = keygen_rng.init + wipe sk_rng; 1 = extend_leaf_seed; 2 = extend_leaf_seed_4x */
  const uint8_t* stack_base;
  uint8_t* snap;
  size_t snap_len;
} cat3_pad_job_t;

static void* cat3_pad_thread(void* arg) {
  cat3_pad_job_t* j = (cat3_pad_job_t*)arg;
  volatile uint8_t sp_marker = 0x5A;
  if (j->mode == 0) {
    keygen_rng_ctx ctx;
    j->vp->keygen_rng.init(&ctx, j->in_seeds);
    wipe_mem(&ctx, sizeof(ctx));
  } else if (j->mode == 1) {
    uint8_t ext[512] __attribute__((aligned(32)));
    j->vp->extend_leaf_seed(ext, j->in_seeds);
    wipe_mem(ext, sizeof(ext));
  } else {
    uint8_t ext4[4 * 512] __attribute__((aligned(32)));
    j->vp->extend_leaf_seed_4x(ext4, j->in_seeds);
    wipe_mem(ext4, sizeof(ext4));
  }
  const volatile uint8_t* src = (const volatile uint8_t*)j->stack_base;
  size_t dead_len = (size_t)((const uint8_t*)&sp_marker - j->stack_base);
  if (dead_len > STACK_BYTES) dead_len = STACK_BYTES;
  for (size_t i = 0; i < dead_len; i++) j->snap[i] = src[i];
  j->snap_len = dead_len;
  return NULL;
}

static void run_on_stack(void* (*fn)(void*), void* arg, void* stack_mem, size_t stack_len) {
  pthread_attr_t attr;
  pthread_t tid;
  if (pthread_attr_init(&attr) != 0) exit(10);
  if (pthread_attr_setstack(&attr, stack_mem, stack_len) != 0) exit(11);
  if (pthread_create(&tid, &attr, fn, arg) != 0) exit(12);
  pthread_attr_destroy(&attr);
  if (pthread_join(tid, NULL) != 0) exit(13);
}

static int is_uniform_byte(const uint8_t* p, size_t n) {
  for (size_t i = 1; i < n; i++) if (p[i] != p[0]) return 0;
  return 1;
}

int main(void) {
  const signature_parameters* P = &SIGNATURE_PARAMS;
  const size_t lb = (size_t)(P->lambda >> 3);

  void* stack_raw = NULL;
  if (posix_memalign(&stack_raw, 4096, STACK_BYTES) != 0) return 3;
  uint8_t* stack_mem = (uint8_t*)stack_raw;
  memset(stack_mem, 0xA5, STACK_BYTES);
  uint8_t* snap = (uint8_t*)malloc(STACK_BYTES);
  if (!snap) return 3;
  memset(snap, 0xA5, STACK_BYTES);

  unsigned char pk[CRYPTO_PUBLICKEYBYTES];
  unsigned char sk[CRYPTO_SECRETKEYBYTES];
  unsigned char sk_saved[CRYPTO_SECRETKEYBYTES];

  capture_enabled = 1;
  kp_job_t job = {
      .pk = pk, .sk = sk,
      .stack_base = stack_mem, .snap = snap, .snap_len = 0, .rc = -1,
  };
  run_on_stack(kp_thread, &job, stack_mem, STACK_BYTES);
  if (job.rc != 0 || job.snap_len == 0 || captured_len != 2 * lb) return 4;

  /* Save an internal copy only for equality verification, then immediately wipe caller sk. */
  memcpy(sk_saved, sk, sizeof(sk));
  wipe_mem(sk, sizeof(sk));

  uint8_t sk_seed[32] = {0};
  memcpy(sk_seed, captured_ent + lb, lb);

  /* Prefill control: verify an untouched 0xA5 stack buffer has 0 hits for sk_seed. */
  uint8_t* prefill_buf = (uint8_t*)malloc(STACK_BYTES);
  memset(prefill_buf, 0xA5, STACK_BYTES);
  size_t prefill_seed_hits = count_needle(prefill_buf, STACK_BYTES, sk_seed, lb);
  free(prefill_buf);

  /* Compute expected key schedule and first 16 keystream blocks after snapshot. */
  uint8_t rk[512] __attribute__((aligned(32)));
  uint8_t ks[16 * 32] __attribute__((aligned(32)));
  memset(rk, 0, sizeof(rk));
  memset(ks, 0, sizeof(ks));
  uint64_t ctr[4] = {0};
  size_t rkb, blk;
  if (lb == 16) {
    aes128_key_schedule_x1_ref(rk, sk_seed);
    aes128_ctrle_nocarry_nblocks_ref(ks, rk, ctr, 16);
    rkb = 176;
    blk = 16;
  } else {
    rijndael256_key_schedule_x1_ref(rk, sk_seed);
    rijndael256_ctrle_nocarry_nblocks_ref(ks, rk, ctr, 16);
    rkb = RIJNDAEL256_RK_BYTES;
    blk = 32;
  }

  size_t seed_hits = count_needle(snap, job.snap_len, sk_seed, lb);
  size_t full_rk_hits = count_needle(snap, job.snap_len, rk, rkb);
  size_t rk_blocks_found = 0, rk_blocks_total = rkb / 16;
  for (size_t j = 0; j < rkb; j += 16) {
    if (count_needle(snap, job.snap_len, rk + j, 16) > 0) rk_blocks_found++;
  }
  size_t ks_blocks_found = 0;
  for (size_t b = 0; b < 16; b++) {
    if (count_needle(snap, job.snap_len, ks + b * blk, blk) > 0) ks_blocks_found++;
  }
  const uint8_t unused_ctl[16] = {
      0x13, 0x37, 0xc0, 0xff, 0xee, 0x42, 0x99, 0x01,
      0x5a, 0xa5, 0x77, 0x88, 0x10, 0x20, 0x30, 0x41,
  };
  size_t unused_ctl_hits = count_needle(snap, job.snap_len, unused_ctl, 16);

  /* Blind structural recovery from dead stack alone (no knowledge of sk_seed). */
  int blind_recovered = 0;
  int rebuilt_sk_exact = 0;
  int rebuilt_pk_exact = 0;
  int fresh_verify_rc = -1;
  int fresh_msg_match = 0;
  uint8_t test_rk[512] __attribute__((aligned(32)));
  for (size_t off = 0; off + rkb <= job.snap_len; off += 16) {
    const uint8_t* cand = snap + off;
    if (is_uniform_byte(cand, lb)) continue;
    if (lb == 24) {
      uint64_t pad = 0;
      memcpy(&pad, cand + 24, 8);
      if (pad != 0) continue;
    }
    if (lb == 16) {
      aes128_key_schedule_x1_ref(test_rk, cand);
    } else {
      rijndael256_key_schedule_x1_ref(test_rk, cand);
    }
    if (memcmp(test_rk, cand, rkb) == 0) {
      uint8_t rec_ent[64] = {0};
      memcpy(rec_ent, pk, lb);
      memcpy(rec_ent + lb, cand, lb);
      uint64_t kt = sdith_keygen_tmp_bytes(P);
      uint8_t* ktmp = (uint8_t*)aligned_alloc(64, ((kt + 63) & ~63ULL));
      unsigned char pk2[CRYPTO_PUBLICKEYBYTES], sk2[CRYPTO_SECRETKEYBYTES];
      sdith_keygen(P, sk2, pk2, rec_ent, ktmp);
      wipe_mem(ktmp, kt);
      free(ktmp);
      if (memcmp(pk2, pk, CRYPTO_PUBLICKEYBYTES) == 0) {
        blind_recovered = 1;
        rebuilt_pk_exact = 1;
        rebuilt_sk_exact = (memcmp(sk2, sk_saved, CRYPTO_SECRETKEYBYTES) == 0);
        const unsigned char fresh_msg[] = "SDitH-10 fresh message forged from dead stack sk_seed";
        const unsigned long long fmlen = (unsigned long long)(sizeof(fresh_msg) - 1);
        unsigned char* sm = (unsigned char*)malloc(CRYPTO_BYTES + fmlen);
        unsigned char* outm = (unsigned char*)malloc(CRYPTO_BYTES + fmlen);
        unsigned long long smlen = 0, outlen = 0;
        if (crypto_sign(sm, &smlen, fresh_msg, fmlen, sk2) == 0) {
          fresh_verify_rc = crypto_sign_open(outm, &outlen, sm, smlen, pk);
          fresh_msg_match = (fresh_verify_rc == 0 && outlen == fmlen &&
                             memcmp(outm, fresh_msg, (size_t)fmlen) == 0);
        }
        free(sm);
        free(outm);
        wipe_mem(sk2, sizeof(sk2));
        wipe_mem(rec_ent, sizeof(rec_ent));
        break;
      }
      wipe_mem(sk2, sizeof(sk2));
      wipe_mem(rec_ent, sizeof(rec_ent));
    }
  }

  /* Secondary library-API check: direct sdith_sign leaves root_seed in caller tmp_space. */
  uint64_t st = sdith_signature_tmp_bytes(P);
  uint8_t* stmp = (uint8_t*)calloc(1, st);
  uint8_t* raw_sig = (uint8_t*)malloc(sdith_signature_bytes(P));
  uint8_t sign_ent[64];
  for (size_t i = 0; i < 64; i++) sign_ent[i] = (uint8_t)(0x90 + i);
  sdith_sign(P, raw_sig, "m", 1, sk_saved, sign_ent, stmp);
  size_t sign_tmp_root_seed_hits = count_needle(stmp, st, sign_ent + lb, lb);
  wipe_mem(stmp, st);
  free(stmp);

  /* Category III (lb == 24) sdith/sdith#7 seed-padding stack checks:
   *   1. keygen_rng.init(&ctx, sk_seed) followed by wiping ctx leaves 32-byte
   *      key256 = (sk_seed || 0^64) on the dead stack;
   *   2. derive the actual signing hidden leaf seeds for raw_sig (expanded at
   *      vole_expansion.c:726 & :186), verify against raw_sig's first hidden-leaf
   *      commitment, and check dead-stack residue of extend_leaf_seed (key256, 32 B)
   *      and extend_leaf_seed_4x (k[4][32], 4 x 32 B on AVX2, 1 x 32 B on Ref). */
  size_t cat3_kg_key256_hits = 0;
  size_t cat3_sign_hidden_key256_hits = 0;
  size_t cat3_sign_hidden_4x_seeds_found = 0;
  int cat3_hidden_commit_verified = 0;
  if (lb == 24) {
    extended_parameters_t par;
    compute_extended_parameters(&par, P);

    uint8_t kg_seed_in[24];
    memcpy(kg_seed_in, sk_seed, 24);
    memset(stack_mem, 0xA5, STACK_BYTES);
    memset(snap, 0xA5, STACK_BYTES);
    cat3_pad_job_t pj0 = {&par.vole_params, kg_seed_in, 0, stack_mem, snap, 0};
    run_on_stack(cat3_pad_thread, &pj0, stack_mem, STACK_BYTES);
    cat3_kg_key256_hits = count_needle(snap, pj0.snap_len, sk_seed, 32);
    wipe_mem(kg_seed_in, sizeof(kg_seed_in));

    /* Expand signing GGM tree to extract actual hidden leaf seeds of raw_sig. */
    uint64_t total_leaves = par.tau << par.kappa;
    uint64_t total_nodes = 2 * total_leaves - 1;
    uint8_t* tree = (uint8_t*)calloc(total_nodes + 1, 24);
    memcpy(tree + 24, sign_ent + 24, 24);
    uint64_t ggm_salt[4] = {0};
    compute_tweaked_salts(&par.vole_params, ggm_salt, NULL, sign_ent);
    uint8_t ext_tmp[512] __attribute__((aligned(32)));
    for (uint64_t node = 1; node < total_leaves; node++) {
      par.vole_params.extend_leaf_seed(ext_tmp, tree + node * 24);
      par.vole_params.ggm_extseed_rng_lr(tree + 2 * node * 24, ggm_salt, ext_tmp, 2 * node, 14);
    }
    uint64_t sigb = sdith_signature_bytes(P);
    uint64_t pow_ctr = 0;
    memcpy(&pow_ctr, raw_sig + sigb - 4, 4);
    uint8_t* pow_buf = (uint8_t*)aligned_alloc(32, 1024);
    uint8_t delta0[64] = {0};
    par.vole_params.proofow_init((proofow_ctx_t*)pow_buf, par.lambda, par.kappa, par.tau,
                                 par.proofow_w, raw_sig + sigb - 4 - 48);
    if (par.vole_params.proofow_verify_w((proofow_ctx_t*)pow_buf, delta0, pow_ctr)) {
      uint32_t hidx[64];
      hidden_leaves_indexes2(par.kappa, par.tau, hidx, delta0);
      uint8_t cmt0[48];
      par.vole_params.extend_leaf_seed(ext_tmp, tree + hidx[0] * 24);
      par.vole_params.ggm_extseed_rng_commit(cmt0, ggm_salt, ext_tmp, hidx[0]);
      cat3_hidden_commit_verified =
          (memcmp(cmt0, raw_sig + 24 + par.target_topen * 24, 48) == 0);

      /* Check extend_leaf_seed on the last hidden leaf seed (vole_expansion.c:726). */
      uint8_t last_hidden_pad32[32] = {0};
      memcpy(last_hidden_pad32, tree + hidx[par.tau - 1] * 24, 24);
      memset(stack_mem, 0xA5, STACK_BYTES);
      memset(snap, 0xA5, STACK_BYTES);
      cat3_pad_job_t pj1 = {&par.vole_params, last_hidden_pad32, 1, stack_mem, snap, 0};
      run_on_stack(cat3_pad_thread, &pj1, stack_mem, STACK_BYTES);
      cat3_sign_hidden_key256_hits = count_needle(snap, pj1.snap_len, last_hidden_pad32, 32);

      /* Check extend_leaf_seed_4x on four hidden leaf seeds (k[4][32]). */
      uint8_t four_hidden[4 * 24];
      for (int i = 0; i < 4; i++) memcpy(four_hidden + i * 24, tree + hidx[i] * 24, 24);
      memset(stack_mem, 0xA5, STACK_BYTES);
      memset(snap, 0xA5, STACK_BYTES);
      cat3_pad_job_t pj2 = {&par.vole_params, four_hidden, 2, stack_mem, snap, 0};
      run_on_stack(cat3_pad_thread, &pj2, stack_mem, STACK_BYTES);
      for (int i = 0; i < 4; i++) {
        uint8_t hpad[32] = {0};
        memcpy(hpad, four_hidden + i * 24, 24);
        if (count_needle(snap, pj2.snap_len, hpad, 32) > 0) cat3_sign_hidden_4x_seeds_found++;
        wipe_mem(hpad, sizeof(hpad));
      }
      wipe_mem(last_hidden_pad32, sizeof(last_hidden_pad32));
      wipe_mem(four_hidden, sizeof(four_hidden));
    }
    wipe_mem(ext_tmp, sizeof(ext_tmp));
    wipe_mem(tree, (total_nodes + 1) * 24);
    free(tree);
    free(pow_buf);
  }
  free(raw_sig);

  /* Print key fingerprint so repaired control can confirm byte-identical key generation. */
  uint64_t pk_fnv = UINT64_C(1469598103934665603);
  for (size_t i = 0; i < CRYPTO_PUBLICKEYBYTES; i++) {
    pk_fnv ^= pk[i];
    pk_fnv *= UINT64_C(1099511628211);
  }
  uint64_t sk_fnv = UINT64_C(1469598103934665603);
  for (size_t i = 0; i < CRYPTO_SECRETKEYBYTES; i++) {
    sk_fnv ^= sk_saved[i];
    sk_fnv *= UINT64_C(1099511628211);
  }

  printf("lambda_bytes=%zu\n", lb);
  printf("rk_bytes=%zu\n", rkb);
  printf("prefill_seed_hits=%zu\n", prefill_seed_hits);
  printf("dead_sk_seed_hits=%zu\n", seed_hits);
  printf("dead_full_rk_hits=%zu\n", full_rk_hits);
  printf("dead_rk_blocks_found=%zu\n", rk_blocks_found);
  printf("dead_rk_blocks_total=%zu\n", rk_blocks_total);
  printf("dead_ks_blocks_found=%zu\n", ks_blocks_found);
  printf("unused_ctl_hits=%zu\n", unused_ctl_hits);
  printf("blind_recovered=%d\n", blind_recovered);
  printf("rebuilt_pk_exact=%d\n", rebuilt_pk_exact);
  printf("rebuilt_sk_exact=%d\n", rebuilt_sk_exact);
  printf("fresh_verify_rc=%d\n", fresh_verify_rc);
  printf("fresh_msg_match=%d\n", fresh_msg_match);
  printf("sign_tmp_root_seed_hits=%zu\n", sign_tmp_root_seed_hits);
  printf("cat3_hidden_commit_verified=%d\n", cat3_hidden_commit_verified);
  printf("cat3_kg_key256_hits=%zu\n", cat3_kg_key256_hits);
  printf("cat3_sign_hidden_key256_hits=%zu\n", cat3_sign_hidden_key256_hits);
  printf("cat3_sign_hidden_4x_seeds_found=%zu\n", cat3_sign_hidden_4x_seeds_found);
  printf("pk_fnv=%016llx\n", (unsigned long long)pk_fnv);
  printf("sk_fnv=%016llx\n", (unsigned long long)sk_fnv);

  wipe_mem(sk_saved, sizeof(sk_saved));
  wipe_mem(sk_seed, sizeof(sk_seed));
  wipe_mem(rk, sizeof(rk));
  wipe_mem(ks, sizeof(ks));
  wipe_mem(snap, STACK_BYTES);
  wipe_mem(stack_mem, STACK_BYTES);
  free(snap);
  free(stack_raw);
  return 0;
}
"""


class Skip(Exception):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd: list[str], timeout: int = 240) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def cpu_has_avx2_aes_pclmul() -> bool:
    if platform.machine() not in ("x86_64", "AMD64"):
        return False
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return False
    txt = cpuinfo.read_text(errors="ignore")
    for line in txt.splitlines():
        if line.startswith("flags"):
            flags = set(line.split(":", 1)[1].split())
            return {"avx2", "aes", "pclmulqdq"}.issubset(flags)
    return False


def build_target(
    gcc: str,
    src_root: Path,
    work: Path,
    tag: str,
    optimized: bool,
    repair_stack: bool = False,
) -> Path:
    src = work / f"src_{tag}"
    bdir = work / f"bld_{tag}"
    shutil.copytree(src_root, src)
    bdir.mkdir(parents=True)
    if repair_stack:
        rsd_p = src / "src/rsd.c"
        txt = rsd_p.read_text()
        if txt.count(REPAIR_ANCHOR) != 1:
            raise RuntimeError("rsd.c repair anchor not unique")
        rsd_p.write_text(txt.replace(REPAIR_ANCHOR, REPAIR_REPLACEMENT, 1))

        prng_p = src / "src/sdith_prng.c"
        ptxt = prng_p.read_text()
        if ptxt.count(PRNG_CAT3_EXT_REF_OLD) != 1 or ptxt.count(PRNG_CAT3_KG_REF_OLD) != 1:
            raise RuntimeError("sdith_prng.c Cat-III repair anchors not unique")
        prng_p.write_text(
            ptxt.replace(PRNG_CAT3_EXT_REF_OLD, PRNG_CAT3_EXT_REF_NEW, 1)
            .replace(PRNG_CAT3_KG_REF_OLD, PRNG_CAT3_KG_REF_NEW, 1)
        )

        if optimized:
            avx_p = src / "src/sdith_prng_avx2.c"
            atxt = avx_p.read_text()
            if (atxt.count(PRNG_CAT3_EXT_AVX_OLD) != 1
                    or atxt.count(PRNG_CAT3_EXT4_AVX_OLD) != 1
                    or atxt.count(PRNG_CAT3_KG_AVX_OLD) != 1):
                raise RuntimeError("sdith_prng_avx2.c Cat-III repair anchors not unique")
            avx_p.write_text(
                atxt.replace(PRNG_CAT3_EXT_AVX_OLD, PRNG_CAT3_EXT_AVX_NEW, 1)
                .replace(PRNG_CAT3_EXT4_AVX_OLD, PRNG_CAT3_EXT4_AVX_NEW, 1)
                .replace(PRNG_CAT3_KG_AVX_OLD, PRNG_CAT3_KG_AVX_NEW, 1)
            )
    drv = bdir / "driver.c"
    drv.write_text(DRIVER_C)

    sha3_sub = "lib/sha3/avx2" if optimized else "lib/sha3/opt64"
    inc = [
        f"-I{src / 'src'}",
        f"-I{src / 'generator'}",
        f"-I{src / 'lib/aes'}",
        f"-I{src / 'lib/sha3'}",
        f"-I{src / sha3_sub}",
    ]
    base_flags = ["-O3", "-DNDEBUG", "-std=gnu11", *inc]
    if not optimized:
        base_flags.append("-DONLY_REF_IMPLEMENTATION")

    jobs = []
    objs = []
    srcs = OPT_COMMON_SRCS if optimized else REF_SRCS
    for rel in srcs:
        obj = bdir / (rel.replace("/", "_") + ".o")
        objs.append(obj)
        jobs.append([gcc, *base_flags, "-c", str(src / rel), "-o", str(obj)])
    if optimized:
        avx_flags = [*base_flags, "-mpclmul", "-msse2", "-mavx2", "-maes"]
        for rel in OPT_AVX2_SRCS:
            obj = bdir / (rel.replace("/", "_") + ".o")
            objs.append(obj)
            if rel.endswith(".s"):
                jobs.append([gcc, "-O3", "-mpclmul", "-msse2", "-mavx2", "-c", str(src / rel), "-o", str(obj)])
            else:
                jobs.append([gcc, *avx_flags, "-c", str(src / rel), "-o", str(obj)])
    drv_obj = bdir / "driver.o"
    objs.append(drv_obj)
    jobs.append([gcc, "-O2", "-DNDEBUG", "-std=gnu11", "-pthread", *inc,
                 *([] if optimized else ["-DONLY_REF_IMPLEMENTATION"]),
                 "-c", str(drv), "-o", str(drv_obj)])

    def _compile(cmd: list[str]) -> None:
        r = run(cmd)
        if r.returncode != 0:
            raise RuntimeError(f"compile failed ({tag}): {' '.join(cmd[-3:])}\n{r.stderr[-1500:]}")

    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(_compile, jobs))

    exe = bdir / f"drv_{tag}"
    link = run([gcc, "-pthread", *map(str, objs), "-o", str(exe), "-lm"])
    if link.returncode != 0:
        raise RuntimeError(f"link failed ({tag}):\n{link.stderr[-1500:]}")
    return exe


def run_and_parse(exe: Path) -> dict[str, object]:
    r = run([str(exe)])
    if r.returncode != 0:
        raise RuntimeError(f"{exe.name} exited {r.returncode}:\n{r.stdout}\n{r.stderr}")
    raw = parse_kv(r.stdout)
    out: dict[str, object] = {}
    for k, v in raw.items():
        out[k] = v if k.endswith("_fnv") else int(v)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()
    started = time.monotonic()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Verifies byte-identical src/rsd.c, src/sdith_prng.c, and src/vole_expansion.c "
            "across all 24 Reference and Optimized directories (and src/sdith_prng_avx2.c "
            "across all 12 Optimized directories), runs unmodified Release (-O3 -DNDEBUG) "
            "crypto_sign_keypair on driver-owned 0xA5-prefilled pthread stacks across "
            "Categories I, III, and V (ref and AVX2 opt), confirms sk_seed, the complete "
            "176 B AES-128 / 480 B Rijndael-256 round-key schedule, and 4 keystream blocks "
            "persist on the dead stack, blindly recovers sk_seed from the dead stack to "
            "rebuild sk and verify a fresh-message signature via unmodified crypto_sign_open, "
            "confirms Category III keygen_rng.init and signing extend_leaf_seed / "
            "extend_leaf_seed_4x leave 32-byte key256 and k[4][32] seed-padding buffers on "
            "the dead stack (sdith/sdith#7), and confirms volatile-wipe controls leave 0 "
            "secret bytes."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
        "limitations": [
            "Category III issue-7 runtime evidence and repaired controls are Reference/Optimized cat3_fast only; cat3_short and both Category III cipherpow sets are source-pinned but not executed.",
            "General residue targets are Reference cat1_fast/cat3_fast/cat5_short and, on AVX2 hosts, Optimized cat1_fast/cat3_fast/cat5_short_cipherpow; repaired controls cover only cat1_fast and cat3_fast.",
            "matrix_rng_init_rijndael256_cat3_ref/avx are excluded from the secret-site census because rsd.c callers pass public pk_seed/h_seed.",
        ],
    }

    try:
        gcc = shutil.which("gcc", path="/usr/bin") or shutil.which("gcc")
        if not gcc:
            raise Skip("gcc not found")
        has_avx2 = cpu_has_avx2_aes_pclmul()

        checks = result["checks"]
        meas = result["measurements"]
        hashes = result["source_sha256"]
        if not (isinstance(checks, dict) and isinstance(meas, dict) and isinstance(hashes, dict)):
            raise RuntimeError("result dictionary structure invalid")

        all_24_pinned = True
        for rel, expected in PINNED_SHA256.items():
            ok_rel = True
            for root in (REF, OPT):
                for s in SETS_ALL:
                    if sha256(root / s / rel) != expected:
                        ok_rel = False
            hashes[f"{{Reference,Optimized}}_Implementation/*/{rel}"] = expected if ok_rel else "MISMATCH"
            all_24_pinned &= ok_rel
        for rel, expected in PINNED_OPT_SHA256.items():
            ok_rel = all(sha256(OPT / s / rel) == expected for s in SETS_ALL)
            hashes[f"Optimized_Implementation/*/{rel}"] = expected if ok_rel else "MISMATCH"
            all_24_pinned &= ok_rel
        checks["sources_pinned_all_24_dirs"] = all_24_pinned

        rsd_txt = (REF / "cat1_fast/src/rsd.c").read_text()
        prng_txt = (REF / "cat3_fast/src/sdith_prng.c").read_text()
        prng_avx_txt = (OPT / "cat3_fast/src/sdith_prng_avx2.c").read_text()
        vole_txt = (REF / "cat3_fast/src/vole_expansion.c").read_text()
        sign_c_txt = (REF / "cat1_fast/generator/sign.c").read_text()
        sig_h_txt = (REF / "cat1_fast/src/sdith_signature.h").read_text()
        rsd_fn = rsd_txt[rsd_txt.index("EXPORT void rsd_generate_random_instance_ref"):
                         rsd_txt.index("/** expand the public key")]
        checks["source_sk_rng_unwiped_while_wrapper_wipes_heap"] = (
            "keygen_rng_ctx sk_rng;" in rsd_fn
            and "memset(&sk_rng" not in rsd_fn
            and "secure_zeroize" in sign_c_txt
            and "the caller must scrub it." in sig_h_txt
        )
        checks["source_cat3_seed_padding_buffers_unwiped_issue7"] = (
            PRNG_CAT3_EXT_REF_OLD in prng_txt
            and PRNG_CAT3_KG_REF_OLD in prng_txt
            and PRNG_CAT3_EXT_AVX_OLD in prng_avx_txt
            and PRNG_CAT3_EXT4_AVX_OLD in prng_avx_txt
            and PRNG_CAT3_KG_AVX_OLD in prng_avx_txt
            and "vole_params->extend_leaf_seed(ext_seed, seeds + (TAU - i - 1) * SEED_BYTES);" in vole_txt
        )

        matrix_inits = re.findall(r"matrix_prg\.matrix_rng_init\(&\w+, (\w+), rsd_codim\);", rsd_txt)
        checks["source_matrix_rng_cat3_key256_excluded_public_seed_only"] = (
            "EXPORT void matrix_rng_init_rijndael256_cat3_ref(" in prng_txt
            and "EXPORT void matrix_rng_init_rijndael256_cat3_avx(" in prng_avx_txt
            and len(matrix_inits) == 3
            and set(matrix_inits) <= {"pk_seed", "h_seed"}
            and "const seed_t* h_seed                                 // in: pubkey seed" in rsd_txt
        )
        meas["matrix_rng_init_seed_args_in_rsd_c"] = matrix_inits

        targets = [
            ("ref_cat1_fast", REF / "cat1_fast", False, 11),
            ("ref_cat3_fast", REF / "cat3_fast", False, 30),
            ("ref_cat5_short", REF / "cat5_short", False, 30),
        ]
        if has_avx2:
            targets.append(("opt_cat1_fast", OPT / "cat1_fast", True, 11))
            targets.append(("opt_cat3_fast", OPT / "cat3_fast", True, 30))
            targets.append(("opt_cat5_short_cipherpow", OPT / "cat5_short_cipherpow", True, 30))

        repair_targets = [
            ("ref_cat1_fast", REF / "cat1_fast", False),
            ("ref_cat3_fast", REF / "cat3_fast", False),
        ]
        if has_avx2:
            repair_targets.append(("opt_cat1_fast", OPT / "cat1_fast", True))
            repair_targets.append(("opt_cat3_fast", OPT / "cat3_fast", True))

        runs: dict[str, dict[str, object]] = {}
        repaired_runs: dict[str, dict[str, object]] = {}
        with tempfile.TemporaryDirectory(prefix="sdith_10_") as td:
            work = Path(td)
            for tag, sroot, is_opt, _exp_blocks in targets:
                exe = build_target(gcc, sroot, work, tag, optimized=is_opt, repair_stack=False)
                runs[tag] = run_and_parse(exe)

            for tag, sroot, is_opt in repair_targets:
                exe_fix = build_target(gcc, sroot, work, f"fix_{tag}", optimized=is_opt, repair_stack=True)
                repaired_runs[tag] = run_and_parse(exe_fix)

        for tag, _sroot, is_opt, exp_blocks in targets:
            m = runs[tag]
            base_ok = (
                m["prefill_seed_hits"] == 0
                and m["unused_ctl_hits"] == 0
                and int(m["dead_sk_seed_hits"]) >= 1
                and int(m["dead_full_rk_hits"]) >= 1
                and m["dead_rk_blocks_found"] == exp_blocks
                and m["dead_rk_blocks_total"] == exp_blocks
                and int(m["dead_ks_blocks_found"]) >= 4
                and m["blind_recovered"] == 1
                and m["rebuilt_pk_exact"] == 1
                and m["rebuilt_sk_exact"] == 1
                and m["fresh_verify_rc"] == 0
                and m["fresh_msg_match"] == 1
                and int(m["sign_tmp_root_seed_hits"]) >= 1
            )
            checks[f"residue_and_recovery_{tag}"] = base_ok
            if "cat3" in tag:
                exp_4x = 4 if is_opt else 1
                checks[f"cat3_issue7_key256_and_signing_hidden_leaf_stack_{tag}"] = (
                    m["cat3_hidden_commit_verified"] == 1
                    and int(m["cat3_kg_key256_hits"]) >= 1
                    and int(m["cat3_sign_hidden_key256_hits"]) >= 1
                    and int(m["cat3_sign_hidden_4x_seeds_found"]) >= exp_4x
                )

        for tag, m_fix in repaired_runs.items():
            m_orig = runs[tag]
            fix_ok = (
                m_fix["dead_sk_seed_hits"] == 0
                and m_fix["dead_full_rk_hits"] == 0
                and m_fix["dead_rk_blocks_found"] == 0
                and m_fix["dead_ks_blocks_found"] == 0
                and m_fix["blind_recovered"] == 0
                and m_fix["pk_fnv"] == m_orig["pk_fnv"]
                and m_fix["sk_fnv"] == m_orig["sk_fnv"]
            )
            if "cat3" in tag:
                fix_ok = (
                    fix_ok
                    and m_fix["cat3_hidden_commit_verified"] == 1
                    and m_fix["cat3_kg_key256_hits"] == 0
                    and m_fix["cat3_sign_hidden_key256_hits"] == 0
                    and m_fix["cat3_sign_hidden_4x_seeds_found"] == 0
                )
            checks[f"control_volatile_wipe_{tag}_zero_residue_same_key"] = fix_ok

        meas["avx2_tested"] = has_avx2
        meas["unmodified_runs"] = runs
        meas["repaired_volatile_wipe_controls"] = repaired_runs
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
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n")
    return {"PASS": 0, "FAIL": 1, "SKIP": 77}[str(result["status"])]


if __name__ == "__main__":
    raise SystemExit(main())
