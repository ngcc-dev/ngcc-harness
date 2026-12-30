#!/usr/bin/env python3
"""HYPOTHETICAL ANALYSIS ONLY -- not a pinned-submission finding reproducer.

This harness evaluates auditor-devised SDitH variants that delete Delta_wit
from the verifier only (alg12) or from both signer and verifier
(alg12_consistent) in temporary copies of Reference cat1_fast. It also checks
externally supplied forged vectors against those modified-C variants. It is not
an independent implementation of specification Algorithm 12 and does not
establish a working deployment or a submitted-C forgery.

The external reporter's solver cost (2^40.36 operations, 16.0 GiB, 92 minutes)
is recorded as attributed evidence; this script does not rerun the solver.
Only sig1 receives the full extracted-witness/syndrome checks. The 214/432
value uses shipped-C matrix/mux conventions, not an independent specification
certificate. Runtime coverage is Reference cat1_fast plus source inspection;
it is not an all-24-build or all-KAT execution. Capture hooks and pure/variant
builds have different instrumentation, so this harness is supporting
mechanism analysis only. The numbered SDitH-2 reproducer separately provides
the pinned side-by-side honest-KAT control.

Exit status: 0 local modified-C checks passed, 1 FAIL, 77 SKIP (missing tools).
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = ROOT / "SDitH/SDitH-spec.pdf"
PKG = ROOT / "SDitH/submission/submission_package"
SOURCE = PKG / "Reference_Implementation/cat1_fast/src/sdith_signature.c"
PARAMS_SRC = PKG / "Reference_Implementation/cat1_fast/src/sdith_signature_parameters.c"
TREE = SOURCE.parents[1]
KAT_TSV = ROOT / "SDitH/kat/cat1_fast.tsv"

CANDIDATE = "SDitH-2-hypothetical-analysis"

SPEC_SHA256 = "22dfed06d179afa759139487dca9c8f8d4a7cfea22bcedcb7736b50ce5b01c83"
SIG_C_SHA256 = "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec"
PARAMS_C_SHA256 = "8a851aee6e180a1b775b7b6856b050db974e701551be94f1ee7f7923ebb26f70"

SIGNER_LINE = (
    "  par.vole_params.xof.xof_seed(&hash_lines_ctx, sign.circuit_in_pub, "
    "(par.num_inputs_pairs + 7) >> 3);"
)
VERIFIER_LINE = (
    "  par.vole_params.xof.xof_seed(&verif_hash_lines_ctx, sign.circuit_in_pub, "
    "(par.num_inputs_pairs + 7) >> 3);"
)

# Read-only instrumentation hooks injected ONLY into temp-dir copies of sdith_signature.c.
CAPTURE_DECLS = """
/* Read-only capture globals for SDitH-2 root-cause witness (no behavior change). */
long r2b_cip_off = -1, r2b_cip_len = 0;
long r2b_cchk_off = -1, r2b_cchk_len = 0;
uint8_t r2b_verif_hl[64];
uint8_t r2b_verif_chall_a[64 * 4];
uint8_t r2b_verif_chall_u[64 * 104];
long r2b_verif_chall_a_len = 0, r2b_verif_chall_u_len = 0;
long r2b_verif_capture_valid = 0;
long r2b_prover_hl_valid = 0, r2b_prover_resf_valid = 0;
uint8_t r2b_prover_hl[64];
uint8_t r2b_prover_chall_a[64 * 4];
uint8_t r2b_prover_chall_u[64 * 104];
uint8_t r2b_prover_chall_a_H[16 * 10360];
uint8_t r2b_prover_chall_a_y[32];
uint8_t r2b_prover_res_f0[32];
"""

PROVER_HL_ANCHOR = "  par.vole_params.xof.xof_output(&chall_rng, chall_unitary, par.lambda_bytes * par.rsd_w);"
PROVER_HL_HOOK = PROVER_HL_ANCHOR + """
  memcpy(r2b_prover_hl, hash_lines, 2 * par.lambda_bytes);
  memcpy(r2b_prover_chall_a, chall_a, par.lambda_bytes * par.rsd_codim_limbs);
  memcpy(r2b_prover_chall_u, chall_unitary, par.lambda_bytes * par.rsd_w);
  r2b_prover_hl_valid = 1;"""

PROVER_RESF_ANCHOR = "  //  checkzero\n  prover_cst_vole_check_zero_gate_ct_ref("
PROVER_RESF_HOOK = """  memcpy(r2b_prover_chall_a_H, chall_a_H, par.lambda_bytes * par.rsd_n);
  memcpy(r2b_prover_chall_a_y, chall_a_y, par.lambda_bytes);
  memcpy(r2b_prover_res_f0, res_f, par.lambda_bytes);
  r2b_prover_resf_valid = 1;
""" + PROVER_RESF_ANCHOR

VERIF_HOOK_ANCHOR = "  par.vole_params.xof.xof_output(&verif_chall_rng, verif_chall_unitary, par.lambda_bytes * par.rsd_w);"
VERIF_HOOK_CODE = VERIF_HOOK_ANCHOR + """
  memcpy(r2b_verif_hl, verif_hash_lines, 2 * par.lambda_bytes);
  r2b_cip_off = (long)((const uint8_t*)sign.circuit_in_pub - (const uint8_t*)signature);
  r2b_cip_len = (long)((par.num_inputs_pairs + 7) >> 3);
  r2b_cchk_off = (long)((const uint8_t*)sign.cchk_u - (const uint8_t*)signature);
  r2b_cchk_len = (long)(par.num_cchk_pairs >> 3);
  r2b_verif_chall_a_len = (long)(par.lambda_bytes * par.rsd_codim_limbs);
  r2b_verif_chall_u_len = (long)(par.lambda_bytes * par.rsd_w);
  memcpy(r2b_verif_chall_a, verif_chall_a, (size_t)r2b_verif_chall_a_len);
  memcpy(r2b_verif_chall_u, verif_chall_unitary, (size_t)r2b_verif_chall_u_len);
  r2b_verif_capture_valid = 1;"""

WITNESS_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "sdith_signature.h"
#include "vole_private.h"

extern long r2b_cip_off, r2b_cip_len;
extern long r2b_cchk_off, r2b_cchk_len;
extern uint8_t r2b_verif_hl[64];
extern uint8_t r2b_verif_chall_a[64 * 4];
extern uint8_t r2b_verif_chall_u[64 * 104];
extern long r2b_verif_chall_a_len, r2b_verif_chall_u_len;
extern long r2b_verif_capture_valid;
extern long r2b_prover_hl_valid, r2b_prover_resf_valid;
extern uint8_t r2b_prover_hl[64];
extern uint8_t r2b_prover_chall_a[64 * 4];
extern uint8_t r2b_prover_chall_u[64 * 104];
extern uint8_t r2b_prover_chall_a_H[16 * 10360];
extern uint8_t r2b_prover_chall_a_y[32];
extern uint8_t r2b_prover_res_f0[32];

typedef struct {
  long flips;
  long captures;
  long hl_same;
  long gamma_same;
  long accepted;
} flip_counts_t;

static void hex_encode(const uint8_t *in, size_t n, char *out) {
  static const char hx[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[2 * i] = hx[in[i] >> 4];
    out[2 * i + 1] = hx[in[i] & 0x0f];
  }
  out[2 * n] = '\0';
}

static uint64_t xorshift64(uint64_t *st) {
  uint64_t x = *st;
  x ^= x << 13;
  x ^= x >> 7;
  x ^= x << 17;
  *st = x;
  return x;
}

static flip_counts_t run_flip_sweep(const signature_parameters *P,
                                    const uint8_t *pk,
                                    const uint8_t *sig, uint64_t sgb,
                                    const char *msg, uint64_t mlen,
                                    uint64_t tb,
                                    const uint8_t hl0[32],
                                    const uint8_t *ca0, long ca_len,
                                    const uint8_t *cu0, long cu_len,
                                    long field_off, long field_len) {
  long ncpus = sysconf(_SC_NPROCESSORS_ONLN);
  int nworkers = (ncpus > 8) ? 8 : (ncpus < 1 ? 1 : (int)ncpus);
  if (nworkers > field_len) nworkers = (int)field_len;

  int fds[8][2];
  pid_t pids[8];
  for (int w = 0; w < nworkers; w++) {
    if (pipe(fds[w]) != 0) _exit(10);
    long start_b = (field_len * w) / nworkers;
    long end_b = (field_len * (w + 1)) / nworkers;
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) _exit(11);
    if (pid == 0) {
      close(fds[w][0]);
      uint8_t *mut = calloc(1, sgb);
      uint8_t *tmp = calloc(1, tb + 64);
      flip_counts_t c = {0, 0, 0, 0, 0};
      for (long byte = start_b; byte < end_b; byte++) {
        for (int b = 0; b < 8; b++) {
          memcpy(mut, sig, sgb);
          mut[field_off + byte] ^= (uint8_t)(1u << b);
          r2b_verif_capture_valid = 0;
          r2b_verif_chall_a_len = 0;
          r2b_verif_chall_u_len = 0;
          c.accepted += sdith_verify(P, mut, msg, mlen, pk, tmp);
          c.flips++;
          int captured = (r2b_verif_capture_valid == 1
                          && r2b_verif_chall_a_len == ca_len
                          && r2b_verif_chall_u_len == cu_len
                          && r2b_cip_off >= 0 && r2b_cip_len > 0
                          && r2b_cchk_off >= 0 && r2b_cchk_len > 0);
          c.captures += captured;
          if (captured && memcmp(hl0, r2b_verif_hl, 32) == 0) c.hl_same++;
          if (captured && memcmp(ca0, r2b_verif_chall_a, (size_t)ca_len) == 0 &&
              memcmp(cu0, r2b_verif_chall_u, (size_t)cu_len) == 0) {
            c.gamma_same++;
          }
        }
      }
      if (write(fds[w][1], &c, sizeof c) != (ssize_t)sizeof c) _exit(12);
      close(fds[w][1]);
      free(mut);
      free(tmp);
      _exit(0);
    }
    close(fds[w][1]);
    pids[w] = pid;
  }

  flip_counts_t total = {0, 0, 0, 0, 0};
  for (int w = 0; w < nworkers; w++) {
    flip_counts_t part = {0, 0, 0, 0, 0};
    if (read(fds[w][0], &part, sizeof part) != (ssize_t)sizeof part) exit(13);
    close(fds[w][0]);
    int st = 0;
    waitpid(pids[w], &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) exit(14);
    total.flips += part.flips;
    total.captures += part.captures;
    total.hl_same += part.hl_same;
    total.gamma_same += part.gamma_same;
    total.accepted += part.accepted;
  }
  return total;
}

int main(int argc, char **argv) {
  const char *mode = (argc > 1) ? argv[1] : "code";
  const char *cross_sig_path = (argc > 2 && argv[2][0] != '\0') ? argv[2] : NULL;
  const char *save_sig_path = (argc > 3 && argv[3][0] != '\0') ? argv[3] : NULL;

  const signature_parameters *P = &CAT1_FAST_PARAMETERS;
  uint64_t pkb = sdith_public_key_bytes(P);
  uint64_t skb = sdith_secret_key_bytes(P);
  uint64_t sgb = sdith_signature_bytes(P);
  uint64_t tb = sdith_keygen_tmp_bytes(P);
  if (sdith_signature_tmp_bytes(P) > tb) tb = sdith_signature_tmp_bytes(P);
  if (sdith_verify_tmp_bytes(P) > tb) tb = sdith_verify_tmp_bytes(P);

  uint8_t *pk = calloc(1, pkb);
  uint8_t *sk = calloc(1, skb);
  uint8_t *sig = calloc(1, sgb);
  uint8_t *tmp = calloc(1, tb + 64);
  if (!pk || !sk || !sig || !tmp) return 2;

  uint8_t ent_kg[512], ent_sg[512];
  for (int i = 0; i < 512; i++) ent_kg[i] = (uint8_t)(i * 73 + 11);
  for (int i = 0; i < 512; i++) ent_sg[i] = (uint8_t)(ent_kg[i] ^ 0x5a);
  sdith_keygen(P, sk, pk, ent_kg, tmp);

  const char msg[] = "R2-BIND SDitH-2 escalation witness";
  sdith_sign(P, sig, msg, sizeof msg, sk, ent_sg, tmp);
  if (save_sig_path) {
    FILE *f = fopen(save_sig_path, "wb");
    if (!f || fwrite(sig, 1, sgb, f) != sgb) return 3;
    fclose(f);
  }

  int cross_verify = -1;
  if (cross_sig_path) {
    uint8_t *xsig = calloc(1, sgb);
    FILE *f = fopen(cross_sig_path, "rb");
    if (!f || fread(xsig, 1, sgb, f) != sgb) return 4;
    fclose(f);
    cross_verify = sdith_verify(P, xsig, msg, sizeof msg, pk, tmp);
    free(xsig);
  }
  if (strcmp(mode, "cross_only") == 0) {
    printf("{\"cross_verify\": %d}\n", cross_verify);
    free(pk); free(sk); free(sig); free(tmp);
    return 0;
  }

  r2b_verif_capture_valid = 0;
  r2b_verif_chall_a_len = 0;
  r2b_verif_chall_u_len = 0;
  int honest_ok = sdith_verify(P, sig, msg, sizeof msg, pk, tmp);
  if (!r2b_verif_capture_valid || r2b_verif_chall_a_len <= 0 || r2b_verif_chall_u_len <= 0) return 5;
  uint8_t hl0[32], ca0[64 * 4], cu0[64 * 104];
  memcpy(hl0, r2b_verif_hl, 32);
  long ca_len = r2b_verif_chall_a_len, cu_len = r2b_verif_chall_u_len;
  memcpy(ca0, r2b_verif_chall_a, (size_t)ca_len);
  memcpy(cu0, r2b_verif_chall_u, (size_t)cu_len);

  long cip_off = r2b_cip_off, cip_len = r2b_cip_len;
  long cchk_off = r2b_cchk_off, cchk_len = r2b_cchk_len;

  flip_counts_t cip = run_flip_sweep(P, pk, sig, sgb, msg, sizeof msg, tb,
                                     hl0, ca0, ca_len, cu0, cu_len, cip_off, cip_len);
  flip_counts_t cchk = run_flip_sweep(P, pk, sig, sgb, msg, sizeof msg, tb,
                                      hl0, ca0, ca_len, cu0, cu_len, cchk_off, cchk_len);

  /* Algebraic PIOP reduction check (run in alg12_consistent mode):
   * Secret key layout (map_secret_key): pkey_seed (16 B) | pkey_y (54 B) | skey_encoded_solution (77 B). */
  int alg_trials = 0, alg_captures = 0, alg_gamma_same = 0, alg_const_exact = 0, alg_const_nonzero = 0, alg_rand_accepted = 0;
  int post_gamma_resf0_zero = -1, post_gamma_gamma_same = -1, post_gamma_verify = -1;

  if (strcmp(mode, "alg12_consistent") == 0) {
    uint8_t *sk_zero = calloc(1, skb);
    uint8_t *sig_tmp = calloc(1, sgb);
    memcpy(sk_zero, pk, pkb); /* pkey_seed (16 B) | pkey_y (54 B), witness = 0^616 */

    r2b_prover_hl_valid = 0;
    r2b_prover_resf_valid = 0;
    sdith_sign(P, sig_tmp, msg, sizeof msg, sk_zero, ent_sg, tmp);
    if (!r2b_prover_hl_valid || !r2b_prover_resf_valid) return 6;
    uint8_t p_hl0[32], p_ca0[64 * 4], p_cu0[64 * 104];
    uint8_t p_aH[16 * 10360], p_ay[16];
    memcpy(p_hl0, r2b_prover_hl, 32);
    memcpy(p_ca0, r2b_prover_chall_a, (size_t)ca_len);
    memcpy(p_cu0, r2b_prover_chall_u, (size_t)cu_len);
    memcpy(p_aH, r2b_prover_chall_a_H, sizeof p_aH);
    memcpy(p_ay, r2b_prover_chall_a_y, 16);

    vole_parameters vp;
    memset(&vp, 0, sizeof vp);
    vole_parameters_init_with_variant(&vp, P->lambda, P->tau, P->kappa, P->proofow_variant);
    const uint64_t rsd_codim = 432;
    uint64_t prng = 0x123456789abcdef1ULL;

    for (int t = 0; t < 8; t++) {
      uint32_t sol[56];
      uint8_t expected[16];
      memcpy(expected, p_ay, 16);
      for (int i = 0; i < 56; i++) {
        sol[i] = (uint32_t)(xorshift64(&prng) % 185U);
        const uint8_t *col = p_aH + 16 * ((size_t)i * 185U + sol[i]);
        for (int b = 0; b < 16; b++) expected[b] ^= col[b];
      }
      uint8_t *sk_fake = calloc(1, skb);
      memcpy(sk_fake, pk, pkb);
      rsd_encode_solution_ref(P->rsd_w, P->rsd_n, rsd_codim, &vp,
                              P->mux_depth, P->mux_arities,
                              sk_fake + pkb, 77, sol);
      r2b_prover_hl_valid = 0;
      r2b_prover_resf_valid = 0;
      sdith_sign(P, sig_tmp, msg, sizeof msg, sk_fake, ent_sg, tmp);
      alg_trials++;
      int captured = r2b_prover_hl_valid && r2b_prover_resf_valid;
      alg_captures += captured;
      if (captured && memcmp(p_hl0, r2b_prover_hl, 32) == 0 &&
          memcmp(p_ca0, r2b_prover_chall_a, (size_t)ca_len) == 0 &&
          memcmp(p_cu0, r2b_prover_chall_u, (size_t)cu_len) == 0) {
        alg_gamma_same++;
      }
      if (captured && memcmp(expected, r2b_prover_res_f0, 16) == 0) {
        alg_const_exact++;
      }
      int nz = 0;
      if (captured) for (int b = 0; b < 16; b++) if (r2b_prover_res_f0[b] != 0) nz = 1;
      if (captured && nz) alg_const_nonzero++;
      alg_rand_accepted += sdith_verify(P, sig_tmp, msg, sizeof msg, pk, tmp);
      free(sk_fake);
    }

    /* Post-gamma valid-sum control: supply wit_sk after h_lines & gamma were fixed. */
    r2b_prover_hl_valid = 0;
    r2b_prover_resf_valid = 0;
    sdith_sign(P, sig_tmp, msg, sizeof msg, sk, ent_sg, tmp);
    int post_captured = r2b_prover_hl_valid && r2b_prover_resf_valid;
    post_gamma_gamma_same = (post_captured && memcmp(p_hl0, r2b_prover_hl, 32) == 0 &&
                             memcmp(p_ca0, r2b_prover_chall_a, (size_t)ca_len) == 0 &&
                             memcmp(p_cu0, r2b_prover_chall_u, (size_t)cu_len) == 0) ? 1 : 0;
    uint8_t z16[16] = {0};
    post_gamma_resf0_zero = (post_captured && memcmp(r2b_prover_res_f0, z16, 16) == 0) ? 1 : 0;
    post_gamma_verify = sdith_verify(P, sig_tmp, msg, sizeof msg, pk, tmp);
    free(sk_zero);
    free(sig_tmp);
  }

  char hl0_hex[65];
  hex_encode(hl0, 32, hl0_hex);

  printf("{"
         "\"mode\": \"%s\", "
         "\"sig_bytes\": %llu, "
         "\"delta_wit_offset\": %ld, "
         "\"delta_wit_bytes\": %ld, "
         "\"cchk_u_offset\": %ld, "
         "\"cchk_u_bytes\": %ld, "
         "\"honest_verify\": %d, "
         "\"cross_verify\": %d, "
         "\"delta_wit_bitflips\": %ld, "
         "\"delta_wit_captures\": %ld, "
         "\"delta_wit_h_lines_unchanged\": %ld, "
         "\"delta_wit_gamma_unchanged\": %ld, "
         "\"delta_wit_flips_accepted\": %ld, "
         "\"cchk_u_bitflips\": %ld, "
         "\"cchk_u_captures\": %ld, "
         "\"cchk_u_h_lines_unchanged\": %ld, "
         "\"cchk_u_flips_accepted\": %ld, "
         "\"h_lines0_hex\": \"%s\", "
         "\"algebraic_trials\": %d, "
         "\"algebraic_captures\": %d, "
         "\"algebraic_gamma_unchanged\": %d, "
         "\"algebraic_res_f0_matches_ksum_exact\": %d, "
         "\"algebraic_res_f0_nonzero\": %d, "
         "\"algebraic_random_accepted\": %d, "
         "\"post_gamma_gamma_unchanged\": %d, "
         "\"post_gamma_res_f0_zero\": %d, "
         "\"post_gamma_verify\": %d"
         "}\n",
         mode, (unsigned long long)sgb, cip_off, cip_len, cchk_off, cchk_len,
         honest_ok, cross_verify,
         cip.flips, cip.captures, cip.hl_same, cip.gamma_same, cip.accepted,
         cchk.flips, cchk.captures, cchk.hl_same, cchk.accepted,
         hl0_hex,
         alg_trials, alg_captures, alg_gamma_same, alg_const_exact, alg_const_nonzero, alg_rand_accepted,
         post_gamma_gamma_same, post_gamma_resf0_zero, post_gamma_verify);

  free(pk); free(sk); free(sig); free(tmp);
  return 0;
}
"""

KAT0_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "rng.h"

static void hex_encode(const uint8_t *in, size_t n, char *out) {
  static const char hx[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[2 * i] = hx[in[i] >> 4];
    out[2 * i + 1] = hx[in[i] & 0x0f];
  }
  out[2 * n] = '\0';
}

int main(void) {
  unsigned char entropy_input[48];
  for (int i = 0; i < 48; i++) entropy_input[i] = (unsigned char)i;
  randombytes_init(entropy_input, NULL, 256);

  unsigned char seed[48], msg[33];
  unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
  unsigned char sm[33 + CRYPTO_BYTES], m1[33 + CRYPTO_BYTES];
  unsigned long long smlen = 0, mlen1 = 0;

  randombytes(seed, 48);
  randombytes(msg, 33);
  randombytes_init(seed, NULL, 256);

  if (crypto_sign_keypair(pk, sk) != 0) return 2;
  if (crypto_sign(sm, &smlen, msg, 33, sk) != 0) return 3;
  int open_rc = crypto_sign_open(m1, &mlen1, sm, smlen, pk);
  int msg_ok = (open_rc == 0 && mlen1 == 33 && memcmp(msg, m1, 33) == 0);

  char *pk_hex = malloc(2 * sizeof(pk) + 1);
  char *sk_hex = malloc(2 * sizeof(sk) + 1);
  char *sm_hex = malloc(2 * (size_t)smlen + 1);
  char seed_hex[97], msg_hex[67];
  hex_encode(seed, 48, seed_hex);
  hex_encode(msg, 33, msg_hex);
  hex_encode(pk, sizeof pk, pk_hex);
  hex_encode(sk, sizeof sk, sk_hex);
  hex_encode(sm, (size_t)smlen, sm_hex);

  printf("{\"open_rc\": %d, \"msg_ok\": %s, \"smlen\": %llu, "
         "\"seed_hex\": \"%s\", \"msg_hex\": \"%s\", "
         "\"pk_hex\": \"%s\", \"sk_hex\": \"%s\", \"sm_hex\": \"%s\"}\n",
         open_rc, msg_ok ? "true" : "false", (unsigned long long)smlen,
         seed_hex, msg_hex, pk_hex, sk_hex, sm_hex);

  free(pk_hex); free(sk_hex); free(sm_hex);
  return 0;
}
"""

# Concrete Category-I (SDitH3-L1-gf2-fast / cat1_fast) keyless universal forgery
# vectors from ngcc-harness#547 / sdith/sdith#23 (@007bsd).
FORGED_PK_HEX = (
    "a11a5d17f0c9e2b34d5e6f708192a3b4f84b9baf932c9266fbcfde0fd2ed9523"
    "6edf5958a6b207a6b3c3eea92739f82353711c7108730a2725c735afbca412b7"
    "9cfa932f9d36"
)
FORGED_ENTROPY_HEX = "5a1e" + ("00" * 29) + "01"
FORGED_M1 = (
    b"Lane A SDitH-2 executed forgery, 2026-12-30: "
    b"fresh message signed under own key A without its secret.\n"
)
FORGED_M2 = (
    b"critic second message 2026-12-30: "
    b"the k-sum solution does not depend on the message\n"
)
FORGED_SIG1_SHA256 = "6723867289cb5ad3d88a8687df32102cbcbe13f8ad170a361b6b6b6dfe90e90d"
FORGED_SIG2_SHA256 = "6bbde888a954e6481864bbd12cbe11fc8dc238eaf46bb5c6f641170254a1895a"
FORGED_POSITIONS = [
    28, 7, 3, 23, 21, 7, 8, 27, 12, 3, 1, 0, 19, 12,
    18, 24, 25, 24, 19, 23, 4, 6, 25, 19, 57, 28, 46, 27,
    30, 63, 18, 46, 14, 4, 46, 34, 12, 13, 32, 49, 25, 5,
    3, 63, 19, 43, 21, 23, 20, 33, 48, 37, 17, 32, 37, 43,
]

FORGED_SIG1_B64 = """\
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
IuCdZtSl73sOAAAA"""

FORGED_SIG2_B64 = """\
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
YqyCV1WCGvkAAAAA"""

FORGED_CHECK_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "ggm.h"
#include "vole_private.h"
#include "sdith_signature.h"
#include "sdith_rsd.h"
#include "api.h"

int randombytes(unsigned char *x, unsigned long long xlen) {
  memset(x, 0, (size_t)xlen);
  return 0;
}

static uint8_t *read_exact(const char *path, size_t *out_len) {
  FILE *f = fopen(path, "rb");
  if (!f) exit(20);
  if (fseek(f, 0, SEEK_END) != 0) exit(21);
  long n = ftell(f);
  if (n < 0 || fseek(f, 0, SEEK_SET) != 0) exit(22);
  uint8_t *buf = calloc(1, (size_t)(n ? n : 1));
  if (!buf) exit(23);
  if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) exit(24);
  fclose(f);
  *out_len = (size_t)n;
  return buf;
}

static int run_open_check(const uint8_t *pk, const uint8_t *msg, size_t mlen,
                          const uint8_t *sig, size_t slen, int *msg_ok_out) {
  unsigned char *sm = calloc(1, mlen + slen);
  unsigned char *mout = calloc(1, mlen + slen);
  if (!sm || !mout) exit(25);
  memcpy(sm, msg, mlen);
  memcpy(sm + mlen, sig, slen);
  unsigned long long outlen = 0;
  int rc = crypto_sign_open(mout, &outlen, sm, (unsigned long long)(mlen + slen), pk);
  *msg_ok_out = (rc == 0 && outlen == mlen && memcmp(mout, msg, mlen) == 0) ? 1 : 0;
  free(sm);
  free(mout);
  return rc;
}

/* Expand Phase 0/1 VOLE input mask r_wit (rvp_u_in, 77 B = 616 bits) and
 * literal-Algorithm-12 batching challenges directly from (salt, root_seed). */
static void expand_r_wit_and_alg12_challenge(
    const extended_parameters_t *par,
    const uint8_t *pk,
    const uint8_t *salt,
    const uint8_t *root_seed,
    uint8_t *r_wit_out,
    uint8_t *chall_a_out,
    uint8_t *chall_a_H_out,
    uint8_t *chall_a_y_out,
    uint8_t *tmp_space) {
  const uint64_t enc_bytes = (par->num_inputs_pairs + 7) >> 3;
  uint8_t hash_com[64], hash_aux[64], hash_lines[64], cchk_u[64];
  uint8_t *u = calloc(1, par->Lslice * par->tau);
  uint8_t *v = calloc(1, par->Lslice * par->lambda);
  uint8_t *v2 = calloc(1, par->Lslice * par->lambda);
  uint8_t *cchk_matrix = calloc(1, (par->cchk_matrix_nrows * par->cchk_matrix_ncols) >> 3);
  uint8_t *cchk_res_v = calloc(1, par->lambda_bytes * par->cchk_matrix_nrows);
  uint8_t *corr_u = calloc(1, (par->tau - 1) * par->Lbyte);
  if (!u || !v || !v2 || !cchk_matrix || !cchk_res_v || !corr_u) exit(26);

  prover_generate_midsize_grey_vole_from_seeds_bfs_ct_ref(
      &par->vole_params, par->L, hash_com, u, v, salt, root_seed, tmp_space);
  memset(v + par->kappa * par->tau * par->Lslice, 0,
         (par->lambda - par->kappa * par->tau) * par->Lslice);
  prover_midsize_to_fullsize_std_vole_ct_ref(
      &par->vole_params, par->L, u, u + par->Lslice, v2, u, v);
  for (uint64_t i = 0; i < par->tau - 1; ++i) {
    memcpy(corr_u + i * par->Lbyte, u + (i + 1) * par->Lslice, par->Lbyte);
  }

  const uint8_t pfx_aux = 2, pfx_lines = 3;
  xof_ctx hash_aux_ctx;
  par->vole_params.xof.xof_init_and_seed(&hash_aux_ctx, &pfx_aux, 1);
  par->vole_params.xof.xof_seed(&hash_aux_ctx, hash_com, 2 * par->lambda_bytes);
  par->vole_params.xof.xof_seed(&hash_aux_ctx, corr_u, (par->tau - 1) * par->Lbyte);
  par->vole_params.xof.xof_finalize_and_output(&hash_aux_ctx, hash_aux, 2 * par->lambda_bytes);

  both_vole_consistency_check_matrix(&par->vole_params, par->L, cchk_matrix,
                                     hash_aux, 2 * par->lambda_bytes);
  prover_vole_consistency_check(&par->vole_params, par->L, cchk_u, cchk_res_v,
                                u, v2, cchk_matrix);

  uint8_t *rvp_u_in = u + (par->num_cchk_pairs >> 3);
  uint8_t *rvp_v_in = v2 + (par->num_cchk_pairs * par->lambda_bytes);
  prover_f2_std_to_cst_vole_ct_ref(&par->vole_params, par->num_inputs_pairs,
                                   rvp_u_in, rvp_v_in, rvp_u_in, rvp_v_in);
  memcpy(r_wit_out, rvp_u_in, enc_bytes);

  /* Literal Algorithm 12 line 26: h_lines omits Delta_wit (circuit_in_pub). */
  xof_ctx hl_ctx;
  par->vole_params.xof.xof_init_and_seed(&hl_ctx, &pfx_lines, 1);
  par->vole_params.xof.xof_seed(&hl_ctx, hash_aux, 2 * par->lambda_bytes);
  par->vole_params.xof.xof_seed(&hl_ctx, cchk_u, (par->num_cchk_pairs + 7) >> 3);
  par->vole_params.xof.xof_seed(&hl_ctx, cchk_res_v,
                                par->cchk_matrix_nrows * par->lambda_bytes);
  par->vole_params.xof.xof_finalize_and_output(&hl_ctx, hash_lines,
                                               2 * par->lambda_bytes);

  xof_ctx chall_rng;
  par->vole_params.xof.xof_init_and_seed(&chall_rng, hash_lines,
                                         2 * par->lambda_bytes);
  par->vole_params.xof.xof_finalize_and_output(
      &chall_rng, chall_a_out, par->lambda_bytes * par->rsd_codim_limbs);

  rsd_public_key_times_challenge_ref(
      &par->vole_params, par->rsd_w, par->rsd_n, par->rsd_codim,
      chall_a_H_out, chall_a_y_out, chall_a_out,
      pk, pk + par->lambda_bytes, tmp_space);

  free(u); free(v); free(v2); free(cchk_matrix); free(cchk_res_v); free(corr_u);
}

static int decode_onehot_mux_witness(const extended_parameters_t *par,
                                     const uint8_t *wit,
                                     uint32_t *pos_out) {
  int valid = 1;
  uint64_t bitpos = 0;
  for (uint64_t i = 0; i < par->rsd_w; i++) {
    uint32_t pos_i = 0, mult = 1;
    for (uint64_t j = 0; j < par->mux_depth; j++) {
      uint64_t arj = par->mux_arities[j];
      uint32_t field = 0;
      for (uint64_t k = 0; k < arj - 1; k++) {
        uint64_t bp = bitpos + k;
        field |= (uint32_t)(((wit[bp >> 3] >> (bp & 7)) & 1u) << k);
      }
      bitpos += arj - 1;
      if (field != 0 && (field & (field - 1)) != 0) valid = 0;
      uint32_t digit = (field == 0) ? 0u : (uint32_t)(__builtin_ctz(field) + 1);
      pos_i += digit * mult;
      mult *= (uint32_t)arj;
    }
    if (pos_i >= par->rsd_npw) valid = 0;
    pos_out[i] = pos_i;
  }
  return valid;
}

static void compute_full_rsd_syndrome(const extended_parameters_t *par,
                                      const uint8_t *pk_seed,
                                      const uint32_t *pos,
                                      uint8_t *y_out) {
  memset(y_out, 0, par->rsd_codim_bytes);
  uint8_t h_row[64];
  matrix_rng_t pk_rng;
  par->vole_params.matrix_prg.matrix_rng_init(&pk_rng, pk_seed, par->rsd_codim);
  for (uint64_t i = 0; i < par->rsd_w; i++) {
    uint64_t real_index = i * par->rsd_npw + pos[i];
    if (real_index < par->rsd_codim) {
      y_out[real_index >> 3] ^= (uint8_t)(1u << (real_index & 7));
    } else {
      memset(h_row, 0, sizeof(h_row));
      par->vole_params.matrix_prg.matrix_rng_get_row(
          &pk_rng, h_row, real_index - par->rsd_codim);
      for (uint64_t b = 0; b < par->rsd_codim_bytes; b++) y_out[b] ^= h_row[b];
    }
  }
}

int main(int argc, char **argv) {
  if (argc != 7) return 2;
  size_t pk_len, m1_len, s1_len, m2_len, s2_len, ent_len;
  uint8_t *pk = read_exact(argv[1], &pk_len);
  uint8_t *m1 = read_exact(argv[2], &m1_len);
  uint8_t *sig1 = read_exact(argv[3], &s1_len);
  uint8_t *m2 = read_exact(argv[4], &m2_len);
  uint8_t *sig2 = read_exact(argv[5], &s2_len);
  uint8_t *ent = read_exact(argv[6], &ent_len);

  const signature_parameters *P = &CAT1_FAST_PARAMETERS;
  extended_parameters_t par;
  compute_extended_parameters(&par, P);
  uint64_t pkb = sdith_public_key_bytes(P);
  uint64_t skb = sdith_secret_key_bytes(P);
  uint64_t sgb = sdith_signature_bytes(P);
  if (pk_len != pkb || s1_len != sgb || s2_len != sgb || ent_len != 32) return 3;

  uint64_t tb = sdith_keygen_tmp_bytes(P);
  if (sdith_signature_tmp_bytes(P) > tb) tb = sdith_signature_tmp_bytes(P);
  if (sdith_verify_tmp_bytes(P) > tb) tb = sdith_verify_tmp_bytes(P);
  uint8_t *tmp = calloc(1, tb + 128);
  if (!tmp) return 4;

  int m1_sdith = sdith_verify(P, sig1, m1, m1_len, pk, tmp);
  int m2_sdith = sdith_verify(P, sig2, m2, m2_len, pk, tmp);
  int m1_open_ok = 0, m2_open_ok = 0, cx12_open_ok = 0, cx21_open_ok = 0;
  int m1_open_rc = run_open_check(pk, m1, m1_len, sig1, s1_len, &m1_open_ok);
  int m2_open_rc = run_open_check(pk, m2, m2_len, sig2, s2_len, &m2_open_ok);

  int cx_m1_sig2_sdith = sdith_verify(P, sig2, m1, m1_len, pk, tmp);
  int cx_m2_sig1_sdith = sdith_verify(P, sig1, m2, m2_len, pk, tmp);
  int cx_m1_sig2_open_rc = run_open_check(pk, m1, m1_len, sig2, s2_len, &cx12_open_ok);
  int cx_m2_sig1_open_rc = run_open_check(pk, m2, m2_len, sig1, s1_len, &cx21_open_ok);

  /* Honest control keypair + tamper checks. */
  uint8_t ctl_kg_ent[32], ctl_sg_ent[32];
  for (int i = 0; i < 32; i++) {
    ctl_kg_ent[i] = (uint8_t)(0x31 + i * 17);
    ctl_sg_ent[i] = (uint8_t)(0xA5 ^ (i * 29));
  }
  uint8_t *pk_ctl = calloc(1, pkb);
  uint8_t *sk_ctl = calloc(1, skb);
  uint8_t *sig_ctl = calloc(1, sgb);
  sdith_keygen(P, sk_ctl, pk_ctl, ctl_kg_ent, tmp);
  const char ctl_msg[] = "SDitH-2 honest control key syndrome check";
  sdith_sign(P, sig_ctl, ctl_msg, sizeof(ctl_msg) - 1, sk_ctl, ctl_sg_ent, tmp);

  int wrong_pk_m1 = sdith_verify(P, sig1, m1, m1_len, pk_ctl, tmp);
  int wrong_pk_m2 = sdith_verify(P, sig2, m2, m2_len, pk_ctl, tmp);

  uint8_t *mut = calloc(1, sgb);
  memcpy(mut, sig1, sgb);
  mut[4753] ^= 1;
  int tamper_dw = sdith_verify(P, mut, m1, m1_len, pk, tmp);
  memcpy(mut, sig1, sgb);
  mut[4878] ^= 1;
  int tamper_hp = sdith_verify(P, mut, m1, m1_len, pk, tmp);

  /* Extract wit* = r_wit XOR Delta_wit from forged sig1 and check 432-bit syndrome. */
  const uint64_t enc_bytes = (par.num_inputs_pairs + 7) >> 3;
  const uint64_t cip_off = par.lambda_bytes
                         + par.target_topen * par.lambda_bytes
                         + par.tau * 2 * par.lambda_bytes
                         + par.Lbyte * (par.tau - 1)
                         + (par.num_cchk_pairs >> 3);
  const uint8_t *salt1 = sig1;
  const uint8_t *salt2 = sig2;
  const uint8_t *cip1 = sig1 + cip_off;
  const uint8_t *cip2 = sig2 + cip_off;
  int same_salt_and_dw = (cip_off == 4753 &&
                          memcmp(salt1, ent, 16) == 0 &&
                          memcmp(salt1, salt2, 16) == 0 &&
                          memcmp(cip1, cip2, enc_bytes) == 0);

  uint8_t r_wit[128] = {0}, wit_star[128] = {0}, wit_reenc[128] = {0};
  uint8_t chall_a[64 * 4] = {0}, chall_a_y[32] = {0};
  uint8_t *chall_a_H = calloc(1, par.lambda_bytes * par.rsd_n);
  expand_r_wit_and_alg12_challenge(&par, pk, salt1, ent + 16,
                                   r_wit, chall_a, chall_a_H, chall_a_y, tmp);
  for (uint64_t b = 0; b < enc_bytes; b++) {
    wit_star[b] = (uint8_t)(r_wit[b] ^ cip1[b]);
  }
  uint32_t pos_star[64] = {0};
  int wit_star_onehot = decode_onehot_mux_witness(&par, wit_star, pos_star);
  rsd_encode_solution_ref(par.rsd_w, par.rsd_n, par.rsd_codim, &par.vole_params,
                          par.mux_depth, par.mux_arities, wit_reenc, enc_bytes, pos_star);
  int wit_star_reenc_ok = (memcmp(wit_star, wit_reenc, enc_bytes) == 0);

  uint8_t y_star_padded[64] = {0};
  compute_full_rsd_syndrome(&par, pk, pos_star, y_star_padded);
  int forged_diff_bits = 0;
  for (uint64_t b = 0; b < par.rsd_codim_bytes; b++) {
    forged_diff_bits += __builtin_popcount((unsigned)(y_star_padded[b] ^ pk[16 + b]));
  }

  /* Verify 128-bit gamma-batched k-sum and gamma^T Phi(y*) == gamma^T Phi(y). */
  uint8_t ksum_acc[16];
  memcpy(ksum_acc, chall_a_y, 16);
  for (uint64_t i = 0; i < par.rsd_w; i++) {
    const uint8_t *col = chall_a_H + 16 * (i * par.rsd_npw + pos_star[i]);
    for (int b = 0; b < 16; b++) ksum_acc[b] ^= col[b];
  }
  int ksum_zero = 1;
  for (int b = 0; b < 16; b++) if (ksum_acc[b] != 0) ksum_zero = 0;

  uint8_t ksum_shift[16];
  memcpy(ksum_shift, chall_a_y, 16);
  for (uint64_t i = 0; i < par.rsd_w; i++) {
    uint32_t p = (i == 0) ? ((pos_star[0] + 1) % (uint32_t)par.rsd_npw) : pos_star[i];
    const uint8_t *col = chall_a_H + 16 * (i * par.rsd_npw + p);
    for (int b = 0; b < 16; b++) ksum_shift[b] ^= col[b];
  }
  int ksum_shift_nz = 0;
  for (int b = 0; b < 16; b++) if (ksum_shift[b] != 0) ksum_shift_nz = 1;

  uint8_t batched_y_star[32] = {0};
  par.vole_params.flambda_dot_product(batched_y_star, y_star_padded, chall_a,
                                      par.rsd_codim_limbs);
  int batched_y_eq = (memcmp(batched_y_star, chall_a_y, 16) == 0);

  /* Honest control witness extraction: must match 432/432 syndrome bits! */
  const uint8_t *salt_ctl = sig_ctl;
  const uint8_t *cip_ctl = sig_ctl + cip_off;
  uint8_t r_wit_ctl[128] = {0}, wit_ctl[128] = {0}, wit_ctl_reenc[128] = {0};
  uint8_t dummy_ca[64 * 4], dummy_cy[32];
  expand_r_wit_and_alg12_challenge(&par, pk_ctl, salt_ctl, ctl_sg_ent + 16,
                                   r_wit_ctl, dummy_ca, chall_a_H, dummy_cy, tmp);
  for (uint64_t b = 0; b < enc_bytes; b++) {
    wit_ctl[b] = (uint8_t)(r_wit_ctl[b] ^ cip_ctl[b]);
  }
  uint32_t pos_ctl[64] = {0};
  int ctl_onehot = decode_onehot_mux_witness(&par, wit_ctl, pos_ctl);
  rsd_encode_solution_ref(par.rsd_w, par.rsd_n, par.rsd_codim, &par.vole_params,
                          par.mux_depth, par.mux_arities, wit_ctl_reenc, enc_bytes, pos_ctl);
  int ctl_matches_sk = (memcmp(wit_ctl, sk_ctl + pkb, enc_bytes) == 0 &&
                        memcmp(wit_ctl, wit_ctl_reenc, enc_bytes) == 0);
  uint8_t y_ctl[64] = {0};
  compute_full_rsd_syndrome(&par, pk_ctl, pos_ctl, y_ctl);
  int ctl_diff_bits = 0;
  for (uint64_t b = 0; b < par.rsd_codim_bytes; b++) {
    ctl_diff_bits += __builtin_popcount((unsigned)(y_ctl[b] ^ pk_ctl[16 + b]));
  }

  printf("{"
         "\"m1_sig1_sdith_verify\": %d, "
         "\"m1_sig1_open_rc\": %d, "
         "\"m1_sig1_open_msg_ok\": %d, "
         "\"m2_sig2_sdith_verify\": %d, "
         "\"m2_sig2_open_rc\": %d, "
         "\"m2_sig2_open_msg_ok\": %d, "
         "\"cross_m1_sig2_sdith_verify\": %d, "
         "\"cross_m1_sig2_open_rc\": %d, "
         "\"cross_m2_sig1_sdith_verify\": %d, "
         "\"cross_m2_sig1_open_rc\": %d, "
         "\"wrong_pk_m1_sdith_verify\": %d, "
         "\"wrong_pk_m2_sdith_verify\": %d, "
         "\"tamper_delta_wit_sdith_verify\": %d, "
         "\"tamper_hash_piop_sdith_verify\": %d, "
         "\"sig1_sig2_same_salt_and_delta_wit\": %d, "
         "\"wit_star_valid_onehot\": %d, "
         "\"wit_star_reencode_exact\": %d, "
         "\"forged_syndrome_total_bits\": %llu, "
         "\"forged_syndrome_diff_bits\": %d, "
         "\"forged_syndrome_match_bits\": %d, "
         "\"forged_batched_ksum_zero\": %d, "
         "\"forged_shifted_ksum_nonzero\": %d, "
         "\"forged_batched_syndrome_matches_y\": %d, "
         "\"control_wit_valid_onehot\": %d, "
         "\"control_wit_matches_sk\": %d, "
         "\"control_syndrome_diff_bits\": %d, "
         "\"control_syndrome_match_bits\": %d, "
         "\"decoded_positions\": [",
         m1_sdith, m1_open_rc, m1_open_ok,
         m2_sdith, m2_open_rc, m2_open_ok,
         cx_m1_sig2_sdith, cx_m1_sig2_open_rc,
         cx_m2_sig1_sdith, cx_m2_sig1_open_rc,
         wrong_pk_m1, wrong_pk_m2, tamper_dw, tamper_hp,
         same_salt_and_dw, wit_star_onehot, wit_star_reenc_ok,
         (unsigned long long)par.rsd_codim,
         forged_diff_bits, (int)par.rsd_codim - forged_diff_bits,
         ksum_zero, ksum_shift_nz, batched_y_eq,
         ctl_onehot, ctl_matches_sk,
         ctl_diff_bits, (int)par.rsd_codim - ctl_diff_bits);
  for (uint64_t i = 0; i < par.rsd_w; i++) {
    printf("%s%u", i ? ", " : "", pos_star[i]);
  }
  printf("]}\n");

  free(chall_a_H); free(mut); free(pk_ctl); free(sk_ctl); free(sig_ctl);
  free(tmp); free(pk); free(m1); free(sig1); free(m2); free(sig2); free(ent);
  return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checked(command: list[str], cwd: Path | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"{result.stdout}{result.stderr}"
        )
    return result


def instrument_source(text: str, drop_signer: bool, drop_verifier: bool) -> str:
    if drop_signer:
        if text.count(SIGNER_LINE) != 1:
            raise RuntimeError("expected exactly one signer circuit_in_pub line")
        text = text.replace(SIGNER_LINE, "  /* Omitted Delta_wit in consistent Alg-12 model. */", 1)
    if drop_verifier:
        if text.count(VERIFIER_LINE) != 1:
            raise RuntimeError("expected exactly one verifier circuit_in_pub line")
        text = text.replace(VERIFIER_LINE, "  /* Algorithm 12 literal behavior: Delta_wit is omitted here. */", 1)

    sig_fn = "EXPORT void sdith_sign("
    if text.count(sig_fn) != 1:
        raise RuntimeError("expected sdith_sign anchor")
    text = text.replace(sig_fn, CAPTURE_DECLS + "\n" + sig_fn, 1)

    if text.count(PROVER_HL_ANCHOR) != 1:
        raise RuntimeError("expected prover chall_unitary anchor")
    text = text.replace(PROVER_HL_ANCHOR, PROVER_HL_HOOK, 1)

    if text.count(PROVER_RESF_ANCHOR) != 1:
        raise RuntimeError("expected prover checkzero anchor")
    text = text.replace(PROVER_RESF_ANCHOR, PROVER_RESF_HOOK, 1)

    if text.count(VERIF_HOOK_ANCHOR) != 1:
        raise RuntimeError("expected verifier chall_unitary anchor")
    text = text.replace(VERIF_HOOK_ANCHOR, VERIF_HOOK_CODE, 1)
    return text


def compute_wagner_table() -> dict[str, dict]:
    """Verify exact RSD codimensions and balanced Wagner k-tree costs across all 3 Categories."""
    log2_100 = 6.64385618977
    categories = {
        "Category_I": {"lambda": 128, "n": 10360, "w": 56, "arities": [4, 4, 4, 3]},
        "Category_III": {"lambda": 192, "n": 18396, "w": 73, "arities": [4, 4, 4, 4]},
        "Category_V": {"lambda": 256, "n": 19864, "w": 104, "arities": [4, 4, 4, 3]},
    }
    out: dict[str, dict] = {}
    for cat, p in categories.items():
        lam, n, w = p["lambda"], p["n"], p["w"]
        b = n // w
        assert n == w * b
        min_codim = math.ceil(w * math.log2(b) + log2_100)
        r = (min_codim + 7) & (-8)
        wit_bits = w * sum(a - 1 for a in p["arities"])
        best = None
        for a in range(1, 10):
            k = 1 << a
            if k > w:
                break
            need = lam / (a + 1)
            blocks_per_list = w // k
            avail = blocks_per_list * math.log2(b)
            if avail >= need:
                cost = math.log2(k) + need
                if best is None or cost < best["cost_log2"]:
                    best = {
                        "a": a,
                        "k": k,
                        "blocks_per_list": blocks_per_list,
                        "extra_blocks": w % k,
                        "list_size_log2": round(need, 2),
                        "avail_per_list_log2": round(avail, 2),
                        "cost_log2": round(cost, 2),
                        "memory_log2": round(need, 2),
                    }
        out[cat] = {
            "lambda": lam,
            "n": n,
            "w": w,
            "b": b,
            "codim_r": r,
            "witness_bits": wit_bits,
            "witness_bytes": (wit_bits + 7) // 8,
            "rank_gamma_upper": min(r, lam),
            "optimal_balanced_wagner": best,
        }
    return out


def parse_kat_record_0() -> dict[str, str]:
    for line in KAT_TSV.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if cols[0] == "0":
            return {
                "seed": cols[1],
                "mlen": cols[2],
                "msg": cols[3],
                "sha256_pk": cols[4],
                "sha256_sk": cols[5],
                "smlen": cols[6],
                "sha256_sm": cols[7],
            }
    raise RuntimeError("record 0 not found in SDitH/kat/cat1_fast.tsv")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    cmake = shutil.which("cmake")
    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    pdftotext = shutil.which("pdftotext")
    if not cmake or not cc or not pdftotext:
        print("SKIP: cmake, C compiler, and pdftotext are required for SDitH-2")
        return 77

    t0 = time.monotonic()
    checks: dict[str, bool] = {}
    measurements: dict[str, object] = {}

    # 1. Pin specification PDF and all 24 implementation copies.
    spec_sha = sha256_file(SPEC)
    checks["specification_pdf_matches_pinned_sha256"] = (spec_sha == SPEC_SHA256)

    sig_copies = sorted(PKG.glob("*_Implementation/*/src/sdith_signature.c"))
    sig_hashes = {sha256_file(p) for p in sig_copies}
    param_copies = sorted(PKG.glob("*_Implementation/*/src/sdith_signature_parameters.c"))
    param_hashes = {sha256_file(p) for p in param_copies}
    source_text = SOURCE.read_text(encoding="utf-8")
    source_lines = source_text.splitlines()
    checks["twenty_four_identical_sdith_signature_and_parameters_c"] = (
        len(sig_copies) == 24
        and sig_hashes == {SIG_C_SHA256}
        and len(param_copies) == 24
        and param_hashes == {PARAMS_C_SHA256}
        and source_text.count(SIGNER_LINE) == 1
        and source_text.count(VERIFIER_LINE) == 1
        and SIGNER_LINE in source_lines[415]
        and VERIFIER_LINE in source_lines[703]
    )

    # 2. Extract and verify specification Algorithms 3, 4, 10, 12, 19, 20, and Section 5.3.
    pdf_text = checked([pdftotext, "-layout", str(SPEC), "-"]).stdout
    alg3_start = pdf_text.index("Algorithm 3 SD-in-the-Head-3")
    alg4_start = pdf_text.index("Algorithm 4 SD-in-the-Head-3")
    alg10_start = pdf_text.index("Algorithm 10 BLC.Commit")
    alg12_start = pdf_text.index("Algorithm 12 BLC.RecomputeEvaluation")
    alg19_start = pdf_text.index("Algorithm 19 PIOP.Prover.Run")
    alg20_start = pdf_text.index("Algorithm 20 PIOP.Verifier.Run")
    sec53_start = pdf_text.rindex("5.3 Unforgeability")

    norm_alg3 = " ".join(pdf_text[alg3_start:alg4_start].split())
    norm_alg4 = " ".join(pdf_text[alg4_start:alg4_start + 3500].split())
    norm_alg10 = " ".join(pdf_text[alg10_start:alg12_start].split())
    norm_alg12 = " ".join(pdf_text[alg12_start:alg12_start + 8000].split())
    norm_alg19 = " ".join(pdf_text[alg19_start:alg20_start].split())
    norm_alg20 = " ".join(pdf_text[alg20_start:alg20_start + 3000].split())
    norm_sec53 = " ".join(pdf_text[sec53_start:sec53_start + 3000].split())

    checks["spec_alg10_includes_delta_wit_and_alg12_omits_it"] = (
        "Hashlines (haux , α′plain , α′base , ∆wit)" in norm_alg10
        and "Hashlines (haux , α′plain , α′base )" in norm_alg12
        and "Hashlines (haux , α′plain , α′base , ∆wit)" not in norm_alg12
        and "(aux ∥ α′plain ∥ ∆wit) ← aux′" in norm_alg12
    )
    checks["spec_hash_piop_omits_delta_wit_and_gamma_from_h_lines_only"] = (
        "Hashpiop (pk, hlines , α1 , . . . , αd , msg)" in norm_alg3
        and "Hashpiop (pk, hlines , α1 , . . . , αd , msg)" in norm_alg4
        and "ExpandBatchingChallenge(hlines )" in norm_alg19
        and "ExpandBatchingChallenge(hlines )" in norm_alg20
        and "formal proof of the EUF-CMA security of SD-in-the-Head will be included in a future version" in norm_sec53
    )

    # 3. Single CMake build of Reference_Implementation/cat1_fast (with literal Alg-12 PQCgenKAT),
    #    plus fast per-variant sdith_signature.o compiles strictly inside TemporaryDirectory().
    jobs = str(max(2, min(8, os.cpu_count() or 4)))
    kat0_expected = parse_kat_record_0()

    with tempfile.TemporaryDirectory(prefix="sdith-2-") as temporary:
        work = Path(temporary)
        src_base = work / "cat1_fast"
        bld_base = work / "build"
        shutil.copytree(TREE, src_base)

        # Build the literal Algorithm 12 PQCgenKAT_cat1_fast target directly (exact original SDitH-2 check).
        sig_alg12_kat = src_base / "src/sdith_signature.c"
        orig_sig_text = sig_alg12_kat.read_text(encoding="utf-8")
        sig_alg12_kat.write_text(
            orig_sig_text.replace(
                VERIFIER_LINE,
                "  /* Algorithm 12 literal behavior: Delta_wit is omitted here. */",
                1,
            ),
            encoding="utf-8",
        )
        checked([
            cmake, "-S", str(src_base), "-B", str(bld_base),
            "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_KATS=ON",
        ])
        checked([cmake, "--build", str(bld_base), "--target", "PQCgenKAT_cat1_fast", "-j", jobs])

        # Literal Algorithm 12 PQCgenKAT_cat1_fast control (rejects first honest KAT signature).
        literal_kat = subprocess.run(
            [str(bld_base / "generator/PQCgenKAT_cat1_fast")],
            cwd=bld_base / "generator",
            capture_output=True, text=True, timeout=60,
        )
        literal_combined = literal_kat.stdout + literal_kat.stderr
        checks["modified_c_verifier_only_pqcgenkat_nonzero_with_open_failure"] = (
            literal_kat.returncode != 0
            and "crypto_sign_open returned <1>" in literal_combined
        )

        # Compile three instrumented sdith_signature.o variants (code, alg12, alg12_consistent)
        # and link each against the already-built support objects (excluding sdith_signature.c.o).
        obj_dir = bld_base / "CMakeFiles/sdith.dir/src"
        support_objs = sorted(
            str(p) for p in obj_dir.glob("*.o") if p.name != "sdith_signature.c.o"
        )
        common_libs = [
            str(bld_base / "lib/sha3/libsha3.a"),
            str(bld_base / "lib/aes/libaes.a"),
            "-lm",
        ]
        inc_flags = [
            f"-I{src_base / 'src'}",
            f"-I{src_base / 'lib/sha3'}",
            f"-I{src_base / 'lib/sha3/opt64'}",
            f"-I{src_base / 'lib/aes'}",
        ]

        wit_c = work / "witness.c"
        wit_c.write_text(WITNESS_C, encoding="utf-8")

        def build_wit(name: str, drop_s: bool, drop_v: bool) -> tuple[Path, Path]:
            sig_v = work / f"sdith_signature_{name}.c"
            sig_v.write_text(instrument_source(orig_sig_text, drop_s, drop_v), encoding="utf-8")
            sig_o = work / f"sdith_signature_{name}.o"
            checked([cc, "-O3", "-DNDEBUG", *inc_flags, "-c", str(sig_v), "-o", str(sig_o)])
            exe = work / f"wit_{name}"
            checked([cc, "-O3", *inc_flags, str(wit_c), str(sig_o), *support_objs, *common_libs, "-o", str(exe)])
            return sig_o, exe

        with ThreadPoolExecutor(max_workers=3) as pool:
            f_code = pool.submit(build_wit, "code", False, False)
            f_alg12 = pool.submit(build_wit, "alg12", False, True)
            f_cons = pool.submit(build_wit, "alg12_consistent", True, True)
            sig_o_code, exe_code = f_code.result()
            _, exe_alg12 = f_alg12.result()
            _, exe_cons = f_cons.result()

        # Verify unmodified code matches KAT record 0 in SDitH/kat/cat1_fast.tsv.
        kat0_c = work / "kat0_check.c"
        kat0_c.write_text(KAT0_C, encoding="utf-8")
        kat0_exe = work / "kat0_check"
        checked([
            cc, "-O2",
            f"-I{src_base / 'generator'}", *inc_flags,
            str(kat0_c),
            str(src_base / "generator/sign.c"),
            str(src_base / "generator/rng.c"),
            str(sig_o_code), *support_objs, *common_libs, "-lcrypto",
            "-o", str(kat0_exe),
        ])
        kat0_run = json.loads(checked([str(kat0_exe)]).stdout)
        kat0_pk_sha = hashlib.sha256(bytes.fromhex(kat0_run["pk_hex"])).hexdigest()
        kat0_sk_sha = hashlib.sha256(bytes.fromhex(kat0_run["sk_hex"])).hexdigest()
        kat0_sm_sha = hashlib.sha256(bytes.fromhex(kat0_run["sm_hex"])).hexdigest()
        checks["unmodified_code_matches_and_verifies_first_kat"] = (
            kat0_run["open_rc"] == 0
            and kat0_run["msg_ok"] is True
            and kat0_run["seed_hex"] == kat0_expected["seed"]
            and kat0_run["msg_hex"] == kat0_expected["msg"]
            and str(kat0_run["smlen"]) == kat0_expected["smlen"]
            and kat0_pk_sha == kat0_expected["sha256_pk"]
            and kat0_sk_sha == kat0_expected["sha256_sk"]
            and kat0_sm_sha == kat0_expected["sha256_sm"]
        )

        # Run code + alg12_consistent first (saving their signatures), then cross-verify with alg12 & code.
        sig_code_file = work / "sig_code.bin"
        sig_cons_file = work / "sig_cons.bin"
        wit_code = json.loads(checked([str(exe_code), "code", "", str(sig_code_file)]).stdout)
        wit_cons = json.loads(
            checked([str(exe_cons), "alg12_consistent", str(sig_code_file), str(sig_cons_file)]).stdout
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_a12 = pool.submit(checked, [str(exe_alg12), "alg12", str(sig_cons_file)])
            f_cxs = pool.submit(checked, [str(exe_code), "cross_only", str(sig_cons_file)])
            wit_alg12 = json.loads(f_a12.result().stdout)
            wit_code_vs_cons = json.loads(f_cxs.result().stdout)

        # 5. Verify concrete executed Category-I keyless universal forgery vectors
        #    (ngcc-harness#547 / sdith/sdith#23) against pure literal Algorithm 12
        #    and pure unmodified shipped C verifiers (zero solver execution).
        forged_pk = bytes.fromhex(FORGED_PK_HEX)
        forged_ent = bytes.fromhex(FORGED_ENTROPY_HEX)
        forged_sig1 = base64.b64decode(FORGED_SIG1_B64)
        forged_sig2 = base64.b64decode(FORGED_SIG2_B64)
        forged_sig1_sha = hashlib.sha256(forged_sig1).hexdigest()
        forged_sig2_sha = hashlib.sha256(forged_sig2).hexdigest()

        fp_pk = work / "forged_pk.bin"
        fp_m1 = work / "forged_m1.bin"
        fp_s1 = work / "forged_sig1.bin"
        fp_m2 = work / "forged_m2.bin"
        fp_s2 = work / "forged_sig2.bin"
        fp_ent = work / "forged_ent.bin"
        fp_pk.write_bytes(forged_pk)
        fp_m1.write_bytes(FORGED_M1)
        fp_s1.write_bytes(forged_sig1)
        fp_m2.write_bytes(FORGED_M2)
        fp_s2.write_bytes(forged_sig2)
        fp_ent.write_bytes(forged_ent)

        # Pure unmodified sdith_signature.o (no capture hooks) vs pure literal Alg-12
        # sdith_signature.c.o already built by CMake in bld_base.
        sig_pure_code_c = work / "sdith_signature_pure_code.c"
        sig_pure_code_c.write_text(orig_sig_text, encoding="utf-8")
        sig_pure_code_o = work / "sdith_signature_pure_code.o"
        sig_pure_alg12_o = obj_dir / "sdith_signature.c.o"
        forged_c = work / "forged_check.c"
        forged_c.write_text(FORGED_CHECK_C, encoding="utf-8")
        forged_exe_alg12 = work / "forged_check_alg12"
        forged_exe_code = work / "forged_check_code"

        checked([cc, "-O3", "-DNDEBUG", *inc_flags, "-c", str(sig_pure_code_c), "-o", str(sig_pure_code_o)])
        with ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(
                checked,
                [
                    cc, "-O2", f"-I{src_base / 'generator'}", *inc_flags,
                    str(forged_c), str(src_base / "generator/sign.c"),
                    str(sig_pure_alg12_o), *support_objs, *common_libs,
                    "-o", str(forged_exe_alg12),
                ],
            )
            fc = pool.submit(
                checked,
                [
                    cc, "-O2", f"-I{src_base / 'generator'}", *inc_flags,
                    str(forged_c), str(src_base / "generator/sign.c"),
                    str(sig_pure_code_o), *support_objs, *common_libs,
                    "-o", str(forged_exe_code),
                ],
            )
            fa.result()
            fc.result()

        forged_args = [str(fp_pk), str(fp_m1), str(fp_s1), str(fp_m2), str(fp_s2), str(fp_ent)]
        forged_alg12 = json.loads(checked([str(forged_exe_alg12), *forged_args]).stdout)
        forged_code = json.loads(checked([str(forged_exe_code), *forged_args]).stdout)

    # 4. PASS-gate all live runtime observations.
    checks["code_binds_all_616_delta_wit_bits_and_144_cchk_bits"] = (
        wit_code["sig_bytes"] == 4914
        and wit_code["delta_wit_offset"] == 4753
        and wit_code["delta_wit_bytes"] == 77
        and wit_code["cchk_u_bytes"] == 18
        and wit_code["honest_verify"] == 1
        and wit_code["delta_wit_bitflips"] == 616
        and wit_code["delta_wit_captures"] == 616
        and wit_code["delta_wit_h_lines_unchanged"] == 0
        and wit_code["delta_wit_gamma_unchanged"] == 0
        and wit_code["delta_wit_flips_accepted"] == 0
        and wit_code["cchk_u_bitflips"] == 144
        and wit_code["cchk_u_captures"] == 144
        and wit_code["cchk_u_h_lines_unchanged"] == 0
        and wit_code_vs_cons["cross_verify"] == 0
    )
    checks["modified_c_verifier_only_leaves_h_lines_and_gamma_invariant_for_616_of_616_delta_wit_bits"] = (
        wit_alg12["honest_verify"] == 0
        and wit_alg12["cross_verify"] == 1
        and wit_alg12["delta_wit_bitflips"] == 616
        and wit_alg12["delta_wit_captures"] == 616
        and wit_alg12["delta_wit_h_lines_unchanged"] == 616
        and wit_alg12["delta_wit_gamma_unchanged"] == 616
        and wit_alg12["delta_wit_flips_accepted"] == 0
        and wit_alg12["cchk_u_bitflips"] == 144
        and wit_alg12["cchk_u_captures"] == 144
        and wit_alg12["cchk_u_h_lines_unchanged"] == 0
    )
    checks["alg12_consistent_self_verifies_rejects_code_sig_and_is_delta_wit_invariant"] = (
        wit_cons["honest_verify"] == 1
        and wit_cons["cross_verify"] == 0
        and wit_cons["delta_wit_bitflips"] == 616
        and wit_cons["delta_wit_captures"] == 616
        and wit_cons["delta_wit_h_lines_unchanged"] == 616
        and wit_cons["delta_wit_gamma_unchanged"] == 616
        and wit_cons["delta_wit_flips_accepted"] == 0
        and wit_cons["cchk_u_bitflips"] == 144
        and wit_cons["cchk_u_captures"] == 144
        and wit_cons["cchk_u_h_lines_unchanged"] == 0
    )
    checks["algebraic_piop_constant_term_reduces_exactly_to_128bit_ksum_and_post_gamma_accepts"] = (
        wit_cons["algebraic_trials"] == 8
        and wit_cons["algebraic_captures"] == 8
        and wit_cons["algebraic_gamma_unchanged"] == 8
        and wit_cons["algebraic_res_f0_matches_ksum_exact"] == 8
        and wit_cons["algebraic_res_f0_nonzero"] == 8
        and wit_cons["algebraic_random_accepted"] == 0
        and wit_cons["post_gamma_gamma_unchanged"] == 1
        and wit_cons["post_gamma_res_f0_zero"] == 1
        and wit_cons["post_gamma_verify"] == 1
    )
    checks["external_vectors_accepted_by_modified_c_verifier_only_and_rejected_by_code"] = (
        len(forged_pk) == 70
        and len(forged_sig1) == 4914
        and len(forged_sig2) == 4914
        and forged_sig1_sha == FORGED_SIG1_SHA256
        and forged_sig2_sha == FORGED_SIG2_SHA256
        and forged_alg12["m1_sig1_sdith_verify"] == 1
        and forged_alg12["m1_sig1_open_rc"] == 0
        and forged_alg12["m1_sig1_open_msg_ok"] == 1
        and forged_alg12["m2_sig2_sdith_verify"] == 1
        and forged_alg12["m2_sig2_open_rc"] == 0
        and forged_alg12["m2_sig2_open_msg_ok"] == 1
        and forged_alg12["cross_m1_sig2_sdith_verify"] == 0
        and forged_alg12["cross_m1_sig2_open_rc"] == 1
        and forged_alg12["cross_m2_sig1_sdith_verify"] == 0
        and forged_alg12["cross_m2_sig1_open_rc"] == 1
        and forged_alg12["wrong_pk_m1_sdith_verify"] == 0
        and forged_alg12["wrong_pk_m2_sdith_verify"] == 0
        and forged_alg12["tamper_delta_wit_sdith_verify"] == 0
        and forged_alg12["tamper_hash_piop_sdith_verify"] == 0
        and forged_code["m1_sig1_sdith_verify"] == 0
        and forged_code["m1_sig1_open_rc"] == 1
        and forged_code["m1_sig1_open_msg_ok"] == 0
        and forged_code["m2_sig2_sdith_verify"] == 0
        and forged_code["m2_sig2_open_rc"] == 1
        and forged_code["m2_sig2_open_msg_ok"] == 0
    )
    checks["extracted_forged_witness_not_rsd_secret_key_214_of_432_syndrome_diff_vs_0_of_432_honest"] = (
        forged_alg12["sig1_sig2_same_salt_and_delta_wit"] == 1
        and forged_alg12["wit_star_valid_onehot"] == 1
        and forged_alg12["wit_star_reencode_exact"] == 1
        and forged_alg12["decoded_positions"] == FORGED_POSITIONS
        and forged_alg12["forged_syndrome_total_bits"] == 432
        and forged_alg12["forged_syndrome_diff_bits"] == 214
        and forged_alg12["forged_syndrome_match_bits"] == 218
        and forged_alg12["forged_batched_ksum_zero"] == 1
        and forged_alg12["forged_shifted_ksum_nonzero"] == 1
        and forged_alg12["forged_batched_syndrome_matches_y"] == 1
        and forged_alg12["control_wit_valid_onehot"] == 1
        and forged_alg12["control_wit_matches_sk"] == 1
        and forged_alg12["control_syndrome_diff_bits"] == 0
        and forged_alg12["control_syndrome_match_bits"] == 432
    )

    # 5. Wagner k = 8 cost model check across all 3 Categories (12 sets).
    wagner = compute_wagner_table()
    checks["wagner_k8_feasible_and_far_below_claimed_security_all_3_categories"] = (
        wagner["Category_I"]["codim_r"] == 432
        and wagner["Category_I"]["b"] == 185
        and wagner["Category_I"]["optimal_balanced_wagner"]["k"] == 8
        and wagner["Category_I"]["optimal_balanced_wagner"]["cost_log2"] == 35.0
        and wagner["Category_I"]["optimal_balanced_wagner"]["avail_per_list_log2"] > 52.7
        and wagner["Category_III"]["codim_r"] == 592
        and wagner["Category_III"]["b"] == 252
        and wagner["Category_III"]["optimal_balanced_wagner"]["k"] == 8
        and wagner["Category_III"]["optimal_balanced_wagner"]["cost_log2"] == 51.0
        and wagner["Category_III"]["optimal_balanced_wagner"]["avail_per_list_log2"] > 71.7
        and wagner["Category_V"]["codim_r"] == 800
        and wagner["Category_V"]["b"] == 191
        and wagner["Category_V"]["optimal_balanced_wagner"]["k"] == 8
        and wagner["Category_V"]["optimal_balanced_wagner"]["cost_log2"] == 67.0
        and wagner["Category_V"]["optimal_balanced_wagner"]["avail_per_list_log2"] > 98.5
    )

    measurements["implementation_copies"] = {
        "sdith_signature_c_count": len(sig_copies),
        "sdith_signature_c_sha256": SIG_C_SHA256,
        "sdith_signature_parameters_c_count": len(param_copies),
        "sdith_signature_parameters_c_sha256": PARAMS_C_SHA256,
    }
    measurements["unmodified_kat0_control"] = {
        "open_rc": kat0_run["open_rc"],
        "smlen": kat0_run["smlen"],
        "sha256_pk": kat0_pk_sha,
        "sha256_sk": kat0_sk_sha,
        "sha256_sm": kat0_sm_sha,
    }
    measurements["modified_c_verifier_only_pqcgenkat_control"] = {
        "parameter": "cat1_fast",
        "returncode": literal_kat.returncode,
        "observed": "crypto_sign_open returned <1>",
    }
    measurements["delta_wit_binding_witness"] = {
        "code": wit_code,
        "code_vs_alg12_consistent_sig": wit_code_vs_cons["cross_verify"],
        "alg12": wit_alg12,
        "alg12_consistent": wit_cons,
    }
    measurements["external_vectors_modified_c_checks"] = {
        "parameter": "SDitH3-L1-gf2-fast (cat1_fast)",
        "pk_sha256": hashlib.sha256(forged_pk).hexdigest(),
        "sig1_sha256": forged_sig1_sha,
        "sig2_sha256": forged_sig2_sha,
        "m1_bytes": len(FORGED_M1),
        "m2_bytes": len(FORGED_M2),
        "modified_c_verifier_only": forged_alg12,
        "unmodified_shipped_code_verifier": {
            "m1_sig1_sdith_verify": forged_code["m1_sig1_sdith_verify"],
            "m1_sig1_open_rc": forged_code["m1_sig1_open_rc"],
            "m2_sig2_sdith_verify": forged_code["m2_sig2_sdith_verify"],
            "m2_sig2_open_rc": forged_code["m2_sig2_open_rc"],
        },
        "reported_solver_cost": {
            "algorithm": "Dinur/Howgrave-Graham-Joux K=8 (40-bit vOW PCS 4x2^27 lists + 27-bit 4-list join)",
            "group_evals_log2": 39.33,
            "list_ops_log2": 39.39,
            "total_ops_log2": 40.36,
            "peak_rss_gib": 16.0,
            "wall_minutes_8threads": 91.7,
        },
    }
    measurements["wagner_ksum_cost_estimate"] = wagner
    measurements["elapsed_seconds"] = round(time.monotonic() - t0, 2)

    result = {
        "candidate": CANDIDATE,
        "format": "SDitH-hypothetical-omitted-delta-wit-analysis-v1",
        "evidence": "Local modified-C mechanism checks and externally supplied vectors only; not an independent Algorithm 12 implementation or a submitted-C attack.",
        "checks": checks,
        "measurements": measurements,
        "limitations": [
            "Auditor-devised verifier-only and omitted-both variants are hypothetical analysis, not the pinned submission.",
            "Only Reference cat1_fast was executed; all-24 runtime and all-KAT claims are not established.",
            "Only sig1 receives extracted-witness/syndrome checks; sig2 is checked for acceptance and rejection controls only.",
            "The 214/432 syndrome comparison uses shipped-C conventions, not an independent specification certificate.",
            "Solver work, memory, and wall time are external reporter values and were not rerun; Categories III/V costs are idealized estimates.",
            "The post-gamma accepted control uses the honest secret key, not an independent keyless witness.",
        ],
        "status": "HYPOTHETICAL_CHECKS_PASS" if checks and all(checks.values()) else "FAIL",
    }

    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if result["status"] == "HYPOTHETICAL_CHECKS_PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
