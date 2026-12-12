#!/usr/bin/env python3
"""FAEST-6: third challenge reserves no bits for the degree-7 QuickSilver check.

Checks:
  1. Pinned SHA-256 of FAEST-spec.pdf (and Section 10.1.3 p. 72 stale 3/2^lambda
     text when pdftotext is installed) and pinned SHA-256 of Reference, AVX2,
     and AArch64 headers across all 12 parameter-set directories each.
  2. Parameter accounting across all 12 sets in all 3 trees: D_ZK == 7 /
     QS_DEGREE == 7, and tau1 * k + tau0 * (k - 1) == lambda - w_grind (leaving
     0 bits in chall_3 for log2(7) = 2.807).
  3. Deterministic H_2^3 sponge block-remainder arithmetic (0, 112, 56 buffered
     bytes + 5 bytes < rate 168, 136, 136) and classical gate comparisons
     against NIST CFP p. 17 and Boyar-Peralta AES-128/192/256 key search.
  4. Runtime witness compiled in a temporary directory from unmodified
     Reference_Implementation/faest_128f:
       - wraps KeccakP1600_Permute_24rounds to confirm byteIOIndex in {0,112,56}
         and 1 permutation per ctr trial for lambda in {128, 192, 256};
       - constructs a key-free false-witness VOLE commitment on a victim
         faest_128f public key, Lagrange-interpolates (a0_tilde, a1..a6) over
         GF(2^128) across 7 pre-chosen admissible challenges (w_grind zero bits
         and BAVC opening <= T_open), and verifies 7/7 planted admissible
         challenges pass vole_reconstruct + compute_D + aes_128_verifier, 0/33
         unplanted admissible controls pass, 6/6 pass under a degree-5 control
         (a6_tilde = 0, 0/34 unplanted), and 1/1 honest signature verifies.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
SPEC = HERE / "FAEST-spec.pdf"
SUBMISSION = HERE / "submission/nist_submission_round3"
REF_ROOT = SUBMISSION / "Reference_Implementation"
AVX2_ROOT = SUBMISSION / "Additional_Implementations/avx2"
AARCH64_ROOT = SUBMISSION / "Additional_Implementations/aarch64"
REF_128F = REF_ROOT / "faest_128f"
CANDIDATE = "FAEST-6"
JOBS = 4
TIMEOUT = 120

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

SPEC_SHA256 = "a880ae59c1f35e0a54a83316de85e2b70bf3ca80f1b4b593340008bc4ef9107b"
COMMON_SHA256 = {
    "Reference_Implementation/*/instances.h":
        "58359318ae88d167ef34485c82490cd0c2549fb1223c49f036f8ca8902ab10e4",
    "Reference_Implementation/*/instances.c":
        "d542895915c250696fb56844b2c1ec597546c70c7e654f2681e5d25e090a34a0",
    "Reference_Implementation/*/parameters.h":
        "b65b8e9e1c4d8a1e882a808b4abbe8a44755ce46d905f169d91d2d6facf949c5",
    "Reference_Implementation/*/faest_impl.c":
        "90fd42dc5982ebd7107e0c26af6cf8bfe374298c69fc91dc354cfc607717af71",
    "Reference_Implementation/*/random_oracle.c":
        "94d8a959b985fbe955b76c62989b6a0ce6c006fb4eede1cfe85c0a5b27afc227",
    "Additional_Implementations/avx2/*/constants.hpp":
        "d036e69d46d8c79f933d2edad1320c2982139def92d77e4f42c7f6c0ad338728",
    "Additional_Implementations/avx2/*/parameters.hpp":
        "22012c1e0ef85dd07b5fc8752a5ad0cec828c6e27b8ec642f45ad39384525f32",
    "Additional_Implementations/avx2/*/faest.inc":
        "58086c874ca32b3f253a22869996166b82e737eb27b4a7c2bef6de3e8ec009fe",
    "Additional_Implementations/aarch64/*/constants.hpp":
        "d036e69d46d8c79f933d2edad1320c2982139def92d77e4f42c7f6c0ad338728",
    "Additional_Implementations/aarch64/*/parameters.hpp":
        "22012c1e0ef85dd07b5fc8752a5ad0cec828c6e27b8ec642f45ad39384525f32",
    "Additional_Implementations/aarch64/*/faest.inc":
        "58086c874ca32b3f253a22869996166b82e737eb27b4a7c2bef6de3e8ec009fe",
}

OPENSSL_PROBE_C = """\
#include <openssl/evp.h>
int main(void) { return EVP_aes_128_ecb() == NULL; }
"""

DRIVER_C = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "bavc.h"
#include "faest_128f.h"
#include "faest_aes.h"
#include "faest_impl.h"
#include "fields.h"
#include "instances.h"
#include "owf.h"
#include "parameters.h"
#include "random_oracle.h"
#include "universal_hashing.h"
#include "utils.h"
#include "vole.h"

/* Deterministic splitmix64 for HAVE_RANDOMBYTES. */
static uint64_t rng_state = UINT64_C(0xFAE5700600000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

/* Count exact Keccak-f[1600] permutations via linker --wrap. */
static unsigned long permute_calls = 0;
extern void __real_KeccakP1600_Permute_24rounds(void* state);
void __wrap_KeccakP1600_Permute_24rounds(void* state) {
  permute_calls++;
  __real_KeccakP1600_Permute_24rounds(state);
}
extern size_t __real_KeccakF1600_FastLoop_Absorb(void* state, unsigned int laneCount,
                                                 const unsigned char* data, size_t dataByteLen);
size_t __wrap_KeccakF1600_FastLoop_Absorb(void* state, unsigned int laneCount,
                                          const unsigned char* data, size_t dataByteLen) {
  size_t absorbed = __real_KeccakF1600_FastLoop_Absorb(state, laneCount, data, dataByteLen);
  if (laneCount > 0) permute_calls += absorbed / (laneCount * 8);
  return absorbed;
}

/* Multiplicative inverse in GF(2^128) via x^(2^128 - 2). */
static bf128_t bf128_inv(const bf128_t* x) {
  bf128_t acc = bf128_one();
  bf128_t cur = *x;
  for (int i = 0; i < 127; i++) {
    bf128_square(&cur, &cur);
    bf128_mul_inplace(&acc, &cur);
  }
  return acc;
}

static bool bf128_eq(const bf128_t* a, const bf128_t* b) {
  uint8_t ab[16], bb[16];
  bf128_store(ab, a);
  bf128_store(bb, b);
  return memcmp(ab, bb, 16) == 0;
}

/* Lagrange interpolation over GF(2^128): returns coeffs[0..n-1] of degree < n
 * such that sum_{j=0}^{n-1} coeffs[j] * xs[r]^j == ys[r] for r = 0..n-1. */
static void lagrange_interpolate_gf2_128(bf128_t* coeffs, const bf128_t* xs,
                                         const bf128_t* ys, unsigned int n) {
  for (unsigned int j = 0; j < n; j++) {
    coeffs[j] = bf128_zero();
  }
  for (unsigned int r = 0; r < n; r++) {
    bf128_t basis[8];
    for (unsigned int j = 0; j <= n; j++) {
      basis[j] = bf128_zero();
    }
    basis[0] = bf128_one();
    unsigned int deg = 0;
    bf128_t denom = bf128_one();

    for (unsigned int s = 0; s < n; s++) {
      if (s == r) continue;
      bf128_t diff;
      bf128_add(&diff, &xs[r], &xs[s]);
      bf128_mul_inplace(&denom, &diff);

      /* Multiply basis(z) by (z + xs[s]) in characteristic 2. */
      for (int j = (int)deg; j >= 0; j--) {
        bf128_t prod;
        bf128_mul(&prod, &basis[j], &xs[s]);
        bf128_add_inplace(&basis[j + 1], &basis[j]);
        basis[j] = prod;
      }
      deg++;
    }
    bf128_t inv_denom = bf128_inv(&denom);
    bf128_t scale;
    bf128_mul(&scale, &ys[r], &inv_denom);
    for (unsigned int j = 0; j < n; j++) {
      bf128_t term;
      bf128_mul(&term, &basis[j], &scale);
      bf128_add_inplace(&coeffs[j], &term);
    }
  }
}

static bool check_chall3_grind(const uint8_t* chall_3, unsigned int start, unsigned int lambda) {
  const unsigned int lambda_bytes = lambda / 8;
  uint8_t res = (start % 8) ? (chall_3[start / 8] >> (start % 8)) : 0;
  for (unsigned int b = (start + 7) / 8; b != lambda_bytes; ++b) {
    res |= chall_3[b];
  }
  return !res;
}

static void measure_h2_3_sponge(unsigned int lambda, unsigned long* init_perms,
                                unsigned int* byte_io_idx, unsigned long* trial_perms) {
  const unsigned int lb = lambda / 8;
  uint8_t chall_2[3 * 32 + 8] = {0x42};
  uint8_t a0[32] = {0x11};
  uint8_t a1to6[6 * 32] = {0x22};
  uint8_t out[32];

  H2_context_t ctx;
  permute_calls = 0;
  H2_init(&ctx, lambda);
  H2_update(&ctx, chall_2, 3 * lb + 8);
  H2_update(&ctx, a0, lb);
  H2_update(&ctx, a1to6, (D_ZK - 1) * lb);
  *init_perms = permute_calls;
  *byte_io_idx = ctx.sponge.byteIOIndex;

  permute_calls = 0;
  for (uint32_t ctr = 0; ctr < 16; ctr++) {
    H2_context_t cpy;
    H2_copy(&cpy, &ctx);
    H2_update_u32_le(&cpy, ctr);
    H2_3_final(&cpy, out, lb);
  }
  *trial_perms = permute_calls;
}

int main(void) {
  /* 1. Check all 12 compiled parameter sets in instances.c. */
  int param_sets_ok = 1;
  for (int id = 1; id < PARAMETER_SET_MAX_INDEX; id++) {
    const faest_paramset_t* p = faest_get_paramset((faest_paramid_t)id);
    if (!p) { param_sets_ok = 0; break; }
    unsigned int bits = (unsigned int)p->tau1 * p->k + (unsigned int)p->tau0 * (p->k - 1);
    if (bits != (unsigned int)(p->lambda - p->w_grind) ||
        (unsigned int)(p->tau0 + p->tau1) != p->tau) {
      param_sets_ok = 0;
    }
  }
  printf("d_zk=%d\nparam_sets_12_ok=%d\n", D_ZK, param_sets_ok);

  /* 2. Runtime sponge permutation & byteIOIndex measurements for 128/192/256. */
  const unsigned int lambdas[3] = {128, 192, 256};
  for (int i = 0; i < 3; i++) {
    unsigned long init_p = 0, trial_p = 0;
    unsigned int bio = 0;
    measure_h2_3_sponge(lambdas[i], &init_p, &bio, &trial_p);
    printf("sponge_%u_init_perms=%lu\nsponge_%u_byte_io_index=%u\nsponge_%u_perms_for_16_trials=%lu\n",
           lambdas[i], init_p, lambdas[i], bio, lambdas[i], trial_p);
  }

  /* 3. Honest signature control on faest_128f. */
  uint8_t pk_victim[FAEST_128F_PUBLIC_KEY_SIZE];
  uint8_t sk_victim[FAEST_128F_PRIVATE_KEY_SIZE];
  if (faest_128f_keygen(pk_victim, sk_victim) != 0) return 2;

  const uint8_t msg[] = "FAEST-6 key-free 7-root Lagrange witness";
  uint8_t honest_sig[FAEST_128F_SIGNATURE_SIZE];
  size_t honest_sig_len = sizeof(honest_sig);
  int honest_sign_rc = faest_128f_sign(sk_victim, msg, sizeof(msg) - 1, honest_sig, &honest_sig_len);
  int honest_verify_rc = faest_128f_verify(pk_victim, msg, sizeof(msg) - 1, honest_sig, honest_sig_len);
  printf("honest_control_ok=%d\n", honest_sign_rc == 0 && honest_verify_rc == 0);

  /* Wipe sk_victim immediately: key-free false-witness setup uses only pk_victim. */
  memset(sk_victim, 0, sizeof(sk_victim));

  /* 4. Build false witness w* from an unrelated valid key k* on pk_victim's owf_in. */
  const faest_paramset_t* params = faest_get_paramset(FAEST_128F);
  const unsigned int ell = params->ell;
  const unsigned int ell_bytes = ell / 8;
  const unsigned int lambda = params->lambda;
  const unsigned int lambda_bytes = lambda / 8;
  const unsigned int n_mult_bytes = (params->n_mult + 7) / 8;
  const unsigned int c_mult_bytes = N_MASK * n_mult_bytes;
  const unsigned int ell_hat = ell + N_MASK * bavc_max_node_depth(0, params->tau1, params->k);
  const unsigned int ell_hat_bytes = (ell_hat + 7) / 8;

  const uint8_t* owf_in = pk_victim;
  const uint8_t* owf_out_victim = pk_victim + 16;

  uint8_t sk_star[FAEST_128F_PRIVATE_KEY_SIZE];
  memcpy(sk_star, owf_in, 16);
  do {
    randombytes(sk_star + 16, 16);
    sk_star[16] &= ~UINT8_C(0x03); /* ensure valid shrunk-keyspace bits (00) */
  } while (0);

  faest_128f_unpacked_private_key_t unpacked_star;
  if (faest_128f_unpack_private_key(&unpacked_star, sk_star) != 0) return 3;
  int false_witness_distinct = memcmp(unpacked_star.owf_output, owf_out_victim, 16) != 0;
  printf("false_witness_owf_mismatch=%d\n", false_witness_distinct);

  /* 5. Commit honestly to VOLE once with random rootkey and iv_pre. */
  uint8_t mu[32], rootkey[16], iv_pre[16], iv[16];
  {
    H2_context_t h1_ctx;
    H2_init(&h1_ctx, lambda);
    H2_update(&h1_ctx, owf_in, 16);
    H2_update(&h1_ctx, owf_out_victim, 16);
    H2_update(&h1_ctx, msg, sizeof(msg) - 1);
    H2_0_final(&h1_ctx, mu, 32);
  }
  randombytes(rootkey, sizeof(rootkey));
  randombytes(iv_pre, sizeof(iv_pre));
  H4(iv, iv_pre, mu, lambda);

  uint8_t sig_buf[FAEST_128F_SIGNATURE_SIZE];
  memset(sig_buf, 0, sizeof(sig_buf));
  uint8_t* sig_c = sig_buf;
  uint8_t* sig_cmult = sig_buf + (params->tau - 1) * ell_bytes;
  uint8_t* sig_utilde = sig_cmult + c_mult_bytes;
  uint8_t* sig_d = sig_utilde + 4 * lambda_bytes;
  uint8_t* sig_decom = sig_buf + params->tau * ell_bytes + c_mult_bytes + 4 * lambda_bytes +
                       (D_ZK - 1) * lambda_bytes;

  bavc_t bavc;
  uint8_t* u = malloc(ell_bytes);
  uint8_t** V_row = alloc_pointer_array(ell + 2 * N_MASK, lambda_bytes);
  uint8_t* v_bar = V_row[ell];
  uint8_t* u_bar = V_row[ell + N_MASK];
  uint8_t** V = alloc_pointer_array(lambda, ell_hat_bytes);

  vole_commit(rootkey, iv, ell_hat, params, &bavc, sig_c, sig_cmult, u, V, u_bar, v_bar);
  transpose_matrix(V, V_row, lambda, ell);
  free_pointer_array(&V);

  uint8_t chall_1[8 * 16 + 8] = {0};
  {
    H2_context_t h2_ctx;
    H2_init(&h2_ctx, lambda);
    H2_update(&h2_ctx, mu, 32);
    H2_update(&h2_ctx, bavc.h, 32);
    H2_update(&h2_ctx, sig_c, ell_bytes * (params->tau - 1));
    H2_update(&h2_ctx, sig_cmult, c_mult_bytes);
    H2_update(&h2_ctx, iv_pre, IV_SIZE);
    H2_1_final(&h2_ctx, chall_1, 8 * lambda_bytes + 8);
  }

  const unsigned int uh_0_bytes = lambda_bytes * (ell + D_ZK - 1);
  uint8_t* uh = calloc(1, uh_0_bytes + 4 * lambda_bytes);
  for (unsigned int bit_idx = 0; bit_idx < ell; ++bit_idx) {
    uh[bit_idx * lambda_bytes] = ptr_get_bit(u, bit_idx);
  }
  memcpy(uh + lambda_bytes * ell, u_bar, (D_ZK - 1 + 4) * lambda_bytes);
  vole_hash(sig_utilde, chall_1, uh, ell, D_ZK, lambda);
  free(uh);

  uint8_t V_tilde[4 * 16] = {0};
  vole_hash(V_tilde, chall_1, V_row[0], ell, D_ZK, lambda);
  xor_u8_array(sig_d, unpacked_star.witness, u, ell_bytes);

  uint8_t chall_2[3 * 16 + 8];
  {
    H2_context_t h2_ctx;
    H2_init(&h2_ctx, lambda);
    H2_update(&h2_ctx, chall_1, 8 * lambda_bytes + 8);
    H2_update(&h2_ctx, sig_utilde, 4 * lambda_bytes);
    H2_update(&h2_ctx, V_tilde, 4 * lambda_bytes);
    H2_update(&h2_ctx, sig_d, ell_bytes);
    H2_2_final(&h2_ctx, chall_2, 3 * lambda_bytes + 8);
  }

  /* 6. Sample 40 distinct admissible challenges (w_grind == 0 and BAVC open <= T_open):
   *    0..6 = 7 planted challenges, 7..39 = 33 unplanted admissible controls. */
  enum { TOTAL_CHALL = 40, PLANTED = 7 };
  uint8_t chall3_list[TOTAL_CHALL][16];
  uint8_t* decom_list = malloc(TOTAL_CHALL * FAEST_128F_SIGNATURE_SIZE);
  size_t decom_stride = FAEST_128F_SIGNATURE_SIZE;
  bf128_t delta_list[TOTAL_CHALL];
  bf128_t qtilde_list[TOTAL_CHALL];

  unsigned int found = 0;
  unsigned int sampled_attempts = 0;
  uint8_t zero_a1to6[6 * 16] = {0};

  while (found < TOTAL_CHALL) {
    sampled_attempts++;
    uint8_t cand[16];
    randombytes(cand, 16);
    cand[15] = 0; /* w_grind = 8 upper bits zero */
    if (!check_chall3_grind(cand, lambda - params->w_grind, lambda)) continue;

    bool dup = false;
    for (unsigned int k = 0; k < found; k++) {
      if (memcmp(chall3_list[k], cand, 16) == 0) { dup = true; break; }
    }
    if (dup) continue;

    uint16_t decoded[MAX_TAU];
    if (!decode_all_chall_3(decoded, cand, params)) continue;
    uint8_t* decom_slot = decom_list + found * decom_stride;
    if (!bavc_open(decom_slot, &bavc, decoded, params)) continue;

    /* Run verifier reconstruction to obtain Delta and q_tilde(Delta). */
    uint8_t** Q = alloc_pointer_array(lambda, ell_hat_bytes);
    uint8_t** Q_row = alloc_pointer_array(ell + N_MASK, lambda_bytes);
    uint8_t* q_bar = Q_row[ell];
    uint8_t hcom[32];
    uint8_t Delta_bytes[16] = {0};
    if (!vole_reconstruct(hcom, Q, iv, cand, decom_slot, sig_c, sig_cmult,
                          q_bar, Delta_bytes, ell_hat, params)) {
      free_pointer_array(&Q_row);
      free_pointer_array(&Q);
      return 4;
    }
    transpose_matrix(Q, Q_row, lambda, ell);
    free_pointer_array(&Q);

    /* Confirm verifier recomputes identical chall_2 (VOLE consistency holds). */
    uint8_t v_chall_1[8 * 16 + 8] = {0};
    {
      H2_context_t h2_ctx;
      H2_init(&h2_ctx, lambda);
      H2_update(&h2_ctx, mu, 32);
      H2_update(&h2_ctx, hcom, 32);
      H2_update(&h2_ctx, sig_c, ell_bytes * (params->tau - 1));
      H2_update(&h2_ctx, sig_cmult, c_mult_bytes);
      H2_update(&h2_ctx, iv_pre, IV_SIZE);
      H2_1_final(&h2_ctx, v_chall_1, 8 * lambda_bytes + 8);
    }
    uint8_t Q_tilde[4 * 16] = {0};
    vole_hash(Q_tilde, v_chall_1, Q_row[0], ell, D_ZK, lambda);
    bf128_t bf_delta;
    bf128_load(&bf_delta, Delta_bytes);
    for (unsigned int i = 0; i < 4; i++) {
      bf128_t bq, bu;
      bf128_load(&bq, Q_tilde + i * 16);
      bf128_load(&bu, sig_utilde + i * 16);
      bf128_mul_inplace(&bu, &bf_delta);
      bf128_add_inplace(&bq, &bu);
      bf128_store(Q_tilde + i * 16, &bq);
    }
    uint8_t v_chall_2[3 * 16 + 8];
    {
      H2_context_t h2_ctx;
      H2_init(&h2_ctx, lambda);
      H2_update(&h2_ctx, v_chall_1, 8 * lambda_bytes + 8);
      H2_update(&h2_ctx, sig_utilde, 4 * lambda_bytes);
      H2_update(&h2_ctx, Q_tilde, 4 * lambda_bytes);
      H2_update(&h2_ctx, sig_d, ell_bytes);
      H2_2_final(&h2_ctx, v_chall_2, 3 * lambda_bytes + 8);
    }
    if (memcmp(v_chall_2, chall_2, sizeof(chall_2)) != 0) return 5;

    uint8_t q_tilde_bytes[16];
    aes_128_verifier(q_tilde_bytes, sig_d, Q_row, q_bar, owf_in, owf_out_victim,
                     v_chall_2, Delta_bytes, zero_a1to6, params);
    free_pointer_array(&Q_row);

    memcpy(chall3_list[found], cand, 16);
    delta_list[found] = bf_delta;
    bf128_load(&qtilde_list[found], q_tilde_bytes);
    found++;
  }

  /* Verify all 7 planted CRT lifts Delta_0..Delta_6 are pairwise distinct. */
  int distinct_deltas = 1;
  for (unsigned int i = 0; i < PLANTED; i++) {
    for (unsigned int j = i + 1; j < PLANTED; j++) {
      if (bf128_eq(&delta_list[i], &delta_list[j])) distinct_deltas = 0;
    }
  }

  /* 7. Degree-6 Lagrange interpolation across 7 planted roots (D_ZK = 7). */
  bf128_t coeffs7[7];
  lagrange_interpolate_gf2_128(coeffs7, delta_list, qtilde_list, 7);
  uint8_t planted_a0[16];
  uint8_t planted_a1to6[6 * 16];
  bf128_store(planted_a0, &coeffs7[0]);
  for (unsigned int j = 1; j < 7; j++) {
    bf128_store(planted_a1to6 + (j - 1) * 16, &coeffs7[j]);
  }

  unsigned int planted7_accept = 0, unplanted7_accept = 0;
  for (unsigned int idx = 0; idx < TOTAL_CHALL; idx++) {
    uint8_t** Q = alloc_pointer_array(lambda, ell_hat_bytes);
    uint8_t** Q_row = alloc_pointer_array(ell + N_MASK, lambda_bytes);
    uint8_t* q_bar = Q_row[ell];
    uint8_t hcom[32], Delta_bytes[16] = {0};
    bool ok = vole_reconstruct(hcom, Q, iv, chall3_list[idx],
                               decom_list + idx * decom_stride, sig_c, sig_cmult,
                               q_bar, Delta_bytes, ell_hat, params);
    transpose_matrix(Q, Q_row, lambda, ell);
    free_pointer_array(&Q);

    uint8_t rec_a0[16];
    aes_128_verifier(rec_a0, sig_d, Q_row, q_bar, owf_in, owf_out_victim,
                     chall_2, Delta_bytes, planted_a1to6, params);
    free_pointer_array(&Q_row);

    if (ok && memcmp(rec_a0, planted_a0, 16) == 0) {
      if (idx < PLANTED) planted7_accept++;
      else unplanted7_accept++;
    }
  }

  /* 8. Degree-5 control (only 6 roots interpolated, a6_tilde = 0). */
  bf128_t coeffs6[6];
  lagrange_interpolate_gf2_128(coeffs6, delta_list, qtilde_list, 6);
  uint8_t ctrl_a0[16];
  uint8_t ctrl_a1to6[6 * 16] = {0};
  bf128_store(ctrl_a0, &coeffs6[0]);
  for (unsigned int j = 1; j < 6; j++) {
    bf128_store(ctrl_a1to6 + (j - 1) * 16, &coeffs6[j]);
  }

  unsigned int planted6_accept = 0, unplanted6_accept = 0;
  for (unsigned int idx = 0; idx < TOTAL_CHALL; idx++) {
    uint8_t** Q = alloc_pointer_array(lambda, ell_hat_bytes);
    uint8_t** Q_row = alloc_pointer_array(ell + N_MASK, lambda_bytes);
    uint8_t* q_bar = Q_row[ell];
    uint8_t hcom[32], Delta_bytes[16] = {0};
    bool ok = vole_reconstruct(hcom, Q, iv, chall3_list[idx],
                               decom_list + idx * decom_stride, sig_c, sig_cmult,
                               q_bar, Delta_bytes, ell_hat, params);
    transpose_matrix(Q, Q_row, lambda, ell);
    free_pointer_array(&Q);

    uint8_t rec_a0[16];
    aes_128_verifier(rec_a0, sig_d, Q_row, q_bar, owf_in, owf_out_victim,
                     chall_2, Delta_bytes, ctrl_a1to6, params);
    free_pointer_array(&Q_row);

    if (ok && memcmp(rec_a0, ctrl_a0, 16) == 0) {
      if (idx < 6) planted6_accept++;
      else unplanted6_accept++;
    }
  }

  printf("distinct_planted_deltas=%d\n", distinct_deltas);
  printf("admissible_attempts_for_40=%u\n", sampled_attempts);
  printf("planted_deg6_accepted=%u\n", planted7_accept);
  printf("unplanted_deg6_accepted=%u\n", unplanted7_accept);
  printf("control_deg5_planted_accepted=%u\n", planted6_accept);
  printf("control_deg5_unplanted_accepted=%u\n", unplanted6_accept);

  free(decom_list);
  free_pointer_array(&V_row);
  free(u);
  bavc_clear(&bavc);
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


def check_pinned_and_params() -> tuple[dict[str, bool], dict[str, str], dict[str, object]]:
    checks: dict[str, bool] = {}
    hashes: dict[str, str] = {}
    info: dict[str, object] = {}

    spec_h = sha256(SPEC)
    hashes["FAEST-spec.pdf"] = spec_h
    checks["pinned_spec_sha256"] = (spec_h == SPEC_SHA256)

    pdftotext = shutil.which("pdftotext")
    if pdftotext:
        p72 = run([pdftotext, "-f", "72", "-l", "72", str(SPEC), "-"], timeout=30)
        norm = " ".join(p72.stdout.split())
        checks["spec_p72_quotes_stale_3_over_2lambda"] = (
            "10.1.3 Attack Soundness of the ZK Protocol" in norm
            and "3/2" in norm
            and "SHAKE is more costly to evaluate than AES" in norm
        )
        p77 = run([pdftotext, "-f", "77", "-l", "77", str(SPEC), "-"], timeout=30)
        norm77 = " ".join(p77.stdout.split())
        checks["spec_p77_sec10_2_4_reduced_3_4_keyspace"] = (
            "10.2.4 Accounting for the Reduced Key Space" in norm77
            and "remaining 3/4 of the key space" in norm77
        )
        info["pdftotext_checked_p72"] = True
        info["pdftotext_checked_p77"] = True
    else:
        info["pdftotext_checked_p72"] = False
        info["pdftotext_checked_p77"] = False

    all_hashes_ok = True
    for pattern, expected in COMMON_SHA256.items():
        tree_prefix, rel = pattern.split("/*/")
        seen = set()
        for s in SETS:
            h_val = sha256(SUBMISSION / tree_prefix / s / rel)
            seen.add(h_val)
            if h_val != expected:
                all_hashes_ok = False
        hashes[pattern] = next(iter(seen)) if len(seen) == 1 else "MISMATCH"
    checks["pinned_sources_across_36_dirs"] = all_hashes_ok

    # Parse Reference parameters.h and AVX2/AArch64 parameters.hpp + api.cpp across all 12 sets.
    ref_params_txt = (REF_128F / "parameters.h").read_text()
    ref_inst_h = (REF_128F / "instances.h").read_text()
    checks["ref_instances_h_defines_d_zk_7"] = bool(
        re.search(r"(?m)^#define\s+D_ZK\s+7\s*$", ref_inst_h)
    )

    add_params_txt = (AVX2_ROOT / "faest_128f/parameters.hpp").read_text()
    add_consts_txt = (AVX2_ROOT / "faest_128f/constants.hpp").read_text()
    checks["additional_constants_hpp_deg7_returns_7"] = (
        "if constexpr (is_owf_with_deg7_proof(O))\n            return 7;" in add_consts_txt
        and "owf_flag_deg7_proof" in add_params_txt
    )
    ref_shrunk_ok = all(
        "(ptr_get_bit(SK_KEY(sk), 0) & ptr_get_bit(SK_KEY(sk), 1)) == 0"
        in (REF_ROOT / s / f"{s}.c").read_text()
        for s in SETS
    )
    add_shrunk_ok = (
        "v3 = aes_ecb | owf_flag_zero_sboxes | owf_flag_deg7_proof | owf_flag_shrunk_keyspace" in add_params_txt
        and "v3_em = aes_em | owf_flag_zero_sboxes | owf_flag_deg7_proof | owf_flag_shrunk_keyspace" in add_params_txt
    )
    checks["all_12_sets_constrain_k0_and_k1_zero_3_4_keyspace"] = (ref_shrunk_ok and add_shrunk_ok)

    ref_accounting_ok = True
    add_accounting_ok = True
    table_rows = {}
    for s in SETS:
        macro_prefix = s.upper()
        lam = int(re.search(rf"#define\s+{macro_prefix}_LAMBDA\s+(\d+)", ref_params_txt).group(1))
        tau = int(re.search(rf"#define\s+{macro_prefix}_TAU\s+(\d+)", ref_params_txt).group(1))
        w_grind = int(re.search(rf"#define\s+{macro_prefix}_W_GRIND\s+(\d+)", ref_params_txt).group(1))
        t_open = int(re.search(rf"#define\s+{macro_prefix}_T_OPEN\s+(\d+)", ref_params_txt).group(1))
        n_delta = lam - w_grind
        tau1 = n_delta % tau
        tau0 = tau - tau1
        k = (n_delta // tau) + 1
        if tau1 * k + tau0 * (k - 1) != lam - w_grind:
            ref_accounting_ok = False

        # Match v3::<set> in parameters.hpp (e.g. faest_128_f or faest_em_128_f).
        cxx_name = re.sub(r"_(128|192|256)([sf])$", r"_\1_\2", s)
        m = re.search(
            rf"using\s+{cxx_name}\s*=\s*v3_parameter_set<secpar::s(\d+),\s*(\d+),\s*(true|false),\s*(\d+),\s*(\d+)>;",
            add_params_txt,
        )
        if not m:
            add_accounting_ok = False
        else:
            s_lam, s_tau, _, s_w, s_topen = int(m.group(1)), int(m.group(2)), m.group(3), int(m.group(4)), int(m.group(5))
            if (s_lam, s_tau, s_w, s_topen) != (lam, tau, w_grind, t_open):
                add_accounting_ok = False
        for root in (AVX2_ROOT, AARCH64_ROOT):
            api_cpp = (root / s / "api.cpp").read_text()
            if f"using faest_params = faest::v3::{cxx_name};" not in api_cpp:
                add_accounting_ok = False

        table_rows[s] = {
            "lambda": lam, "tau": tau, "w_grind": w_grind, "T_open": t_open,
            "k": k, "tau0": tau0, "tau1": tau1, "bavc_index_bits": tau1 * k + tau0 * (k - 1),
        }

    checks["ref_12_sets_zero_extra_chall3_bits"] = ref_accounting_ok
    checks["avx2_aarch64_24_dirs_v3_deg7_and_zero_extra_bits"] = add_accounting_ok
    info["parameter_sets"] = table_rows
    return checks, hashes, info


def compute_cost_model() -> tuple[dict[str, bool], dict[str, object]]:
    g_keccak_2in = 24 * (3200 + 1600 + 1600)          # 153,600 (4,800 XOR + 1,600 AND / round)
    g_keccak_not = 24 * (3200 + 1600 + 1600 + 1600)   # 192,000 (+ 1,600 NOT / round)
    log2_keccak_cfp = 146.0 - (128.0 + 0.5 * math.log2(math.pi / 2.0))  # 17.674252

    # Boyar-Peralta 115-gate S-box (32 AND + 83 XOR/XNOR) + 108-XOR MixColumns.
    bp_aes = {
        128: 200 * 115 + 1280 + 1408 + 36 * 108,  # 29,576
        192: 224 * 115 + 1472 + 1664 + 44 * 108,  # 33,648
        256: 276 * 115 + 1664 + 1920 + 52 * 108,  # 40,940
    }
    cfp_target = {128: 143.0, 192: 207.0, 256: 272.0}
    rates = {128: 168, 192: 136, 256: 136}
    expected_rem = {128: 0, 192: 112, 256: 56}

    sponge_ok = True
    crossover_ok = True
    shrunk_crossover_ok = True
    shrunk_keyspace_loss_bits = -math.log2(3.0 / 4.0)  # 0.415037
    by_lambda = {}
    for lam in (128, 192, 256):
        lb = lam // 8
        prefix_bytes = (3 * lb + 8) + lb + 6 * lb  # 10*(lambda/8) + 8
        rate = rates[lam]
        rem = prefix_bytes % rate
        # After prefix_bytes, appending 4-byte ctr + 1-byte domain sep (5 bytes) + SHAKE pad fits 1 block.
        fits_one_block = (rem == expected_rem[lam]) and (rem + 5 <= rate - 1) and (lb <= rate)
        if not fits_one_block:
            sponge_ok = False

        calls_log2 = lam - math.log2(7.0)
        g2_log2 = calls_log2 + math.log2(g_keccak_2in)
        gn_log2 = calls_log2 + math.log2(g_keccak_not)
        gc_log2 = calls_log2 + log2_keccak_cfp
        aes_avg_log2 = (lam - 1) + math.log2(bp_aes[lam])
        shrunk_aes_avg_evals_log2 = lam + math.log2(3.0 / 8.0)  # lambda - 1.415037
        shrunk_aes_avg_log2 = shrunk_aes_avg_evals_log2 + math.log2(bp_aes[lam])
        gk_over_gaes = g_keccak_2in / bp_aes[lam]
        bounded_gain_v3 = 7.0 / gk_over_gaes
        bounded_gain_v3_shrunk_3_4 = (7.0 / (4.0 / 3.0)) / gk_over_gaes  # (21/4) / (G_K/G_AES)
        bounded_gain_v2 = 3.0 / gk_over_gaes
        if not (bounded_gain_v3 > 1.0 and bounded_gain_v2 < 1.0):
            crossover_ok = False
        if not (1.01 < bounded_gain_v3_shrunk_3_4 < 1.41 and abs(shrunk_keyspace_loss_bits - 0.415) < 0.001):
            shrunk_crossover_ok = False

        by_lambda[f"lambda_{lam}"] = {
            "h2_3_prefix_bytes": prefix_bytes,
            "shake_rate_bytes": rate,
            "buffered_bytes_before_ctr": rem,
            "bytes_after_ctr_and_domsep": rem + 5,
            "expected_keccak_calls_log2": round(calls_log2, 4),
            "gates_2input_log2": round(g2_log2, 4),
            "gates_with_not_log2": round(gn_log2, 4),
            "gates_cfp_implied_log2": round(gc_log2, 4),
            "margin_vs_nist_cfp_bits": [
                round(g2_log2 - cfp_target[lam], 3),
                round(gc_log2 - cfp_target[lam], 3),
            ],
            "bp_aes_gates": bp_aes[lam],
            "bp_aes_avg_search_gates_log2": round(aes_avg_log2, 4),
            "margin_vs_bp_aes_avg_bits": round(g2_log2 - aes_avg_log2, 3),
            "shrunk_3_4_avg_evals_log2": round(shrunk_aes_avg_evals_log2, 4),
            "shrunk_3_4_bp_aes_avg_gates_log2": round(shrunk_aes_avg_log2, 4),
            "margin_vs_shrunk_3_4_bp_aes_avg_bits": round(g2_log2 - shrunk_aes_avg_log2, 3),
            "keccak_to_aes_gate_ratio": round(gk_over_gaes, 3),
            "bounded_work_success_per_gate_vs_aes_d7": round(bounded_gain_v3, 3),
            "bounded_work_success_per_gate_vs_shrunk_3_4_aes_d7": round(bounded_gain_v3_shrunk_3_4, 3),
            "bounded_work_success_per_gate_vs_aes_d3_v2": round(bounded_gain_v2, 3),
        }

    checks = {
        "sponge_remainder_fits_single_permutation": sponge_ok,
        "deg7_reverses_sec10_1_3_bounded_work_ratio": crossover_ok,
        "deg7_maintains_bounded_work_advantage_over_sec10_2_4_shrunk_keyspace": shrunk_crossover_ok,
    }
    return checks, by_lambda


def build_and_run_witness(gcc: str, tmp: Path) -> dict[str, str]:
    (tmp / "probe.c").write_text(OPENSSL_PROBE_C)
    if run([gcc, str(tmp / "probe.c"), "-o", str(tmp / "probe"), "-lcrypto"]).returncode != 0:
        raise Skip("OpenSSL headers or libcrypto unavailable")

    wrap_probe = tmp / "wrap_probe.c"
    wrap_probe.write_text(
        "void foo(void){}\nextern void __real_foo(void);\n"
        "void __wrap_foo(void){__real_foo();}\nint main(void){foo();return 0;}\n"
    )
    if run([gcc, str(wrap_probe), "-Wl,--wrap=foo", "-o", str(tmp / "wrap_probe")]).returncode != 0:
        raise Skip("linker does not support -Wl,--wrap")

    (tmp / "driver.c").write_text(DRIVER_C)
    out = tmp / "build"
    out.mkdir()
    flags = [
        "-O2", "-std=gnu11",
        f"-I{REF_128F}", f"-I{REF_128F / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
    ]
    sources = sorted(REF_128F.glob("*.c")) + sorted((REF_128F / "sha3").glob("*.c"))
    sources.append(tmp / "driver.c")

    jobs = []
    for src in sources:
        obj = out / f"{src.parent.name}_{src.stem}.o"
        jobs.append(([gcc, *flags, "-c", str(src), "-o", str(obj)], obj))

    def compile_one(job):
        cmd, _ = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-3:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(compile_one, jobs))

    exe = out / "witness"
    link = run(
        [
            gcc, *[str(obj) for _, obj in jobs],
            "-Wl,--wrap=KeccakP1600_Permute_24rounds",
            "-Wl,--wrap=KeccakF1600_FastLoop_Absorb",
            "-o", str(exe), "-lcrypto",
        ],
        timeout=TIMEOUT,
    )
    if link.returncode != 0:
        raise RuntimeError(f"link failed:\n{link.stderr[-1500:]}")

    exec_res = run([str(exe)], timeout=TIMEOUT)
    if exec_res.returncode != 0:
        raise RuntimeError(f"witness exited {exec_res.returncode}:\n{exec_res.stderr[-1500:]}")
    return parse_kv(exec_res.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Root-cause runtime witness and deterministic gate-cost check: confirms D_ZK=7 "
            "and zero extra chall_3 bits across all 36 Reference/AVX2/AArch64 directories, "
            "confirms 1 Keccak-f[1600] permutation per H_2^3 ctr trial at lambda=128/192/256, "
            "and demonstrates key-free 7-root Lagrange interpolation on unmodified reference "
            "faest_128f (7/7 planted admissible challenges accepted, 0/33 unplanted controls "
            "accepted, 6/6 under degree-5 control, 1/1 honest signature verified)."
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

        p_checks, hashes, p_info = check_pinned_and_params()
        c_checks, c_model = compute_cost_model()
        checks = result["checks"]
        assert isinstance(checks, dict)
        checks.update(p_checks)
        checks.update(c_checks)
        result["source_sha256"] = hashes
        measurements = result["measurements"]
        assert isinstance(measurements, dict)
        measurements["cost_model"] = c_model
        measurements["pdftotext_checked_p72"] = p_info["pdftotext_checked_p72"]

        with tempfile.TemporaryDirectory(prefix="faest_6_") as td:
            kv = build_and_run_witness(gcc, Path(td))

        checks["runtime_compiled_12_paramsets_match"] = (
            kv.get("d_zk") == "7" and kv.get("param_sets_12_ok") == "1"
        )
        checks["runtime_sponge_1_perm_per_ctr_trial"] = (
            kv.get("sponge_128_init_perms") == "1"
            and kv.get("sponge_192_init_perms") == "1"
            and kv.get("sponge_256_init_perms") == "2"
            and kv.get("sponge_128_byte_io_index") == "0"
            and kv.get("sponge_192_byte_io_index") == "112"
            and kv.get("sponge_256_byte_io_index") == "56"
            and kv.get("sponge_128_perms_for_16_trials") == "16"
            and kv.get("sponge_192_perms_for_16_trials") == "16"
            and kv.get("sponge_256_perms_for_16_trials") == "16"
        )
        checks["runtime_honest_signature_verifies"] = (kv.get("honest_control_ok") == "1")
        checks["runtime_false_witness_7_planted_accepted"] = (
            kv.get("false_witness_owf_mismatch") == "1"
            and kv.get("distinct_planted_deltas") == "1"
            and kv.get("planted_deg6_accepted") == "7"
        )
        checks["runtime_unplanted_33_controls_rejected"] = (
            kv.get("unplanted_deg6_accepted") == "0"
        )
        checks["runtime_deg5_control_6_planted_0_unplanted"] = (
            kv.get("control_deg5_planted_accepted") == "6"
            and kv.get("control_deg5_unplanted_accepted") == "0"
        )
        measurements["witness_runtime"] = {k: int(v) for k, v in kv.items()}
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
