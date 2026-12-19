#!/usr/bin/env python3
"""Reproduce SDitH-2: Algorithm 12 omits Delta_wit (circuit_in_pub) from
Hash_lines, causing both literal-spec interoperability failure (honest
signatures rejected) and a soundness-critical weak Fiat-Shamir binding defect
reducing keyless forgery against a literal Algorithm 12 verifier to a
lambda-bit k-sum (~2^35 / ~2^51 / ~2^67 via Wagner k = 8).

Checks:
  1. Pins SDitH-spec.pdf SHA-256 and verifies Algorithms 3, 4, 10, 12, 19, 20,
     and Section 5.3 via pdftotext: Algorithm 10 line 24 hashes Delta_wit into
     h_lines, Algorithm 12 line 26 omits Delta_wit, Hash_piop omits Delta_wit,
     and (gamma, gamma') = ExpandBatchingChallenge(h_lines).
  2. Pins all 24 byte-identical Reference_Implementation and
     Optimized_Implementation copies of src/sdith_signature.c (verifying signer
     :416 and verifier :704 both hash sign.circuit_in_pub) and
     src/sdith_signature_parameters.c (verifying all 12 parameter sets share
     the three Category RSD triples).
  3. Builds Reference_Implementation/cat1_fast strictly inside
     tempfile.TemporaryDirectory() in three isolated signature-unit variants:
       - code: unmodified behavior (+ read-only capture hook);
       - alg12: literal Algorithm 12 (verifier line :704 deleted), including
         PQCgenKAT_cat1_fast control (rejects first honest KAT signature with
         `crypto_sign_open returned <1>`);
       - alg12_consistent: spec-consistent omitted-Delta_wit reading (both
         signer :416 and verifier :704 deleted, + read-only prover capture).
  4. Runs live witnesses on cat1_fast (sig_bytes=4914, Delta_wit=616 bits at
     offset 4753, cchk_u=144 bits):
       (a) Unmodified code verifies honest KAT record 0 (matching
           SDitH/kat/cat1_fast.tsv) and honest own-key signature; 0/616
           Delta_wit bit flips leave h_lines or (chall_a, chall_unitary)
           unchanged; 0/144 cchk_u flips leave h_lines unchanged.
       (b) Literal alg12 rejects the first honest KAT signature and own-key
           signature; 616/616 Delta_wit bit flips leave h_lines and
           (chall_a, chall_unitary) bit-for-bit identical; 0/144 cchk_u flips
           leave h_lines unchanged.
       (c) Spec-consistent alg12_consistent verifies its own signature (also
           accepted by literal alg12, rejected by unmodified code), rejects
           code's honest signature, and leaves h_lines and (chall_a,
           chall_unitary) unchanged across 616/616 Delta_wit flips (0/144 on
           cchk_u).
       (d) Algebraic PIOP reduction witness: under alg12_consistent on a fixed
           cat1_fast keypair, 8/8 arbitrary keyless regular vectors e* chosen
           strictly AFTER observing (chall_a, chall_unitary) leave h_lines and
           (chall_a, chall_unitary) identical, satisfy
           res_f[0] == chall_a_y XOR XOR_{i=0}^{55} chall_a_H[i*185 + p_i]
           bit-for-bit (confirming all UnitaryChecks vanish at X=0), and are
           rejected when res_f[0] != 0; supplying a post-gamma witness with
           res_f[0] == 0 yields full acceptance (1) by literal alg12.
  5. Verifies the Wagner k = 8 k-sum cost estimate across all 3 Categories
     (all 12 parameter sets): Cat I ~2^35, Cat III ~2^51, Cat V ~2^67.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing cmake, gcc, or pdftotext).
"""

from __future__ import annotations

import argparse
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

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "SDitH/SDitH-spec.pdf"
PKG = ROOT / "SDitH/submission/submission_package"
SOURCE = PKG / "Reference_Implementation/cat1_fast/src/sdith_signature.c"
PARAMS_SRC = PKG / "Reference_Implementation/cat1_fast/src/sdith_signature_parameters.c"
TREE = SOURCE.parents[1]
KAT_TSV = ROOT / "SDitH/kat/cat1_fast.tsv"

CANDIDATE = "SDitH-2"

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
  memcpy(r2b_prover_chall_u, chall_unitary, par.lambda_bytes * par.rsd_w);"""

PROVER_RESF_ANCHOR = "  //  checkzero\n  prover_cst_vole_check_zero_gate_ct_ref("
PROVER_RESF_HOOK = """  memcpy(r2b_prover_chall_a_H, chall_a_H, par.lambda_bytes * par.rsd_n);
  memcpy(r2b_prover_chall_a_y, chall_a_y, par.lambda_bytes);
  memcpy(r2b_prover_res_f0, res_f, par.lambda_bytes);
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
  memcpy(r2b_verif_chall_u, verif_chall_unitary, (size_t)r2b_verif_chall_u_len);"""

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
extern uint8_t r2b_prover_hl[64];
extern uint8_t r2b_prover_chall_a[64 * 4];
extern uint8_t r2b_prover_chall_u[64 * 104];
extern uint8_t r2b_prover_chall_a_H[16 * 10360];
extern uint8_t r2b_prover_chall_a_y[32];
extern uint8_t r2b_prover_res_f0[32];

typedef struct {
  long flips;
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
      flip_counts_t c = {0, 0, 0, 0};
      for (long byte = start_b; byte < end_b; byte++) {
        for (int b = 0; b < 8; b++) {
          memcpy(mut, sig, sgb);
          mut[field_off + byte] ^= (uint8_t)(1u << b);
          c.accepted += sdith_verify(P, mut, msg, mlen, pk, tmp);
          c.flips++;
          if (memcmp(hl0, r2b_verif_hl, 32) == 0) c.hl_same++;
          if (memcmp(ca0, r2b_verif_chall_a, (size_t)ca_len) == 0 &&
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

  flip_counts_t total = {0, 0, 0, 0};
  for (int w = 0; w < nworkers; w++) {
    flip_counts_t part = {0, 0, 0, 0};
    if (read(fds[w][0], &part, sizeof part) != (ssize_t)sizeof part) exit(13);
    close(fds[w][0]);
    int st = 0;
    waitpid(pids[w], &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) exit(14);
    total.flips += part.flips;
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

  int honest_ok = sdith_verify(P, sig, msg, sizeof msg, pk, tmp);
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
  int alg_trials = 0, alg_gamma_same = 0, alg_const_exact = 0, alg_const_nonzero = 0, alg_rand_accepted = 0;
  int post_gamma_resf0_zero = -1, post_gamma_gamma_same = -1, post_gamma_verify = -1;

  if (strcmp(mode, "alg12_consistent") == 0) {
    uint8_t *sk_zero = calloc(1, skb);
    uint8_t *sig_tmp = calloc(1, sgb);
    memcpy(sk_zero, pk, pkb); /* pkey_seed (16 B) | pkey_y (54 B), witness = 0^616 */

    sdith_sign(P, sig_tmp, msg, sizeof msg, sk_zero, ent_sg, tmp);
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
      sdith_sign(P, sig_tmp, msg, sizeof msg, sk_fake, ent_sg, tmp);
      alg_trials++;
      if (memcmp(p_hl0, r2b_prover_hl, 32) == 0 &&
          memcmp(p_ca0, r2b_prover_chall_a, (size_t)ca_len) == 0 &&
          memcmp(p_cu0, r2b_prover_chall_u, (size_t)cu_len) == 0) {
        alg_gamma_same++;
      }
      if (memcmp(expected, r2b_prover_res_f0, 16) == 0) {
        alg_const_exact++;
      }
      int nz = 0;
      for (int b = 0; b < 16; b++) if (r2b_prover_res_f0[b] != 0) nz = 1;
      if (nz) alg_const_nonzero++;
      alg_rand_accepted += sdith_verify(P, sig_tmp, msg, sizeof msg, pk, tmp);
      free(sk_fake);
    }

    /* Post-gamma valid-sum control: supply wit_sk after h_lines & gamma were fixed. */
    sdith_sign(P, sig_tmp, msg, sizeof msg, sk, ent_sg, tmp);
    post_gamma_gamma_same = (memcmp(p_hl0, r2b_prover_hl, 32) == 0 &&
                             memcmp(p_ca0, r2b_prover_chall_a, (size_t)ca_len) == 0 &&
                             memcmp(p_cu0, r2b_prover_chall_u, (size_t)cu_len) == 0) ? 1 : 0;
    uint8_t z16[16] = {0};
    post_gamma_resf0_zero = (memcmp(r2b_prover_res_f0, z16, 16) == 0) ? 1 : 0;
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
         "\"delta_wit_h_lines_unchanged\": %ld, "
         "\"delta_wit_gamma_unchanged\": %ld, "
         "\"delta_wit_flips_accepted\": %ld, "
         "\"cchk_u_bitflips\": %ld, "
         "\"cchk_u_h_lines_unchanged\": %ld, "
         "\"cchk_u_flips_accepted\": %ld, "
         "\"h_lines0_hex\": \"%s\", "
         "\"algebraic_trials\": %d, "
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
         cip.flips, cip.hl_same, cip.gamma_same, cip.accepted,
         cchk.flips, cchk.hl_same, cchk.accepted,
         hl0_hex,
         alg_trials, alg_gamma_same, alg_const_exact, alg_const_nonzero, alg_rand_accepted,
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
        checks["literal_alg12_pqcgenkat_rejects_first_honest_signature"] = (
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

    # 4. PASS-gate all live runtime observations.
    checks["code_binds_all_616_delta_wit_bits_and_144_cchk_bits"] = (
        wit_code["sig_bytes"] == 4914
        and wit_code["delta_wit_offset"] == 4753
        and wit_code["delta_wit_bytes"] == 77
        and wit_code["cchk_u_bytes"] == 18
        and wit_code["honest_verify"] == 1
        and wit_code["delta_wit_bitflips"] == 616
        and wit_code["delta_wit_h_lines_unchanged"] == 0
        and wit_code["delta_wit_gamma_unchanged"] == 0
        and wit_code["delta_wit_flips_accepted"] == 0
        and wit_code["cchk_u_bitflips"] == 144
        and wit_code["cchk_u_h_lines_unchanged"] == 0
        and wit_code_vs_cons["cross_verify"] == 0
    )
    checks["literal_alg12_leaves_h_lines_and_gamma_invariant_for_616_of_616_delta_wit_bits"] = (
        wit_alg12["honest_verify"] == 0
        and wit_alg12["cross_verify"] == 1
        and wit_alg12["delta_wit_bitflips"] == 616
        and wit_alg12["delta_wit_h_lines_unchanged"] == 616
        and wit_alg12["delta_wit_gamma_unchanged"] == 616
        and wit_alg12["delta_wit_flips_accepted"] == 0
        and wit_alg12["cchk_u_bitflips"] == 144
        and wit_alg12["cchk_u_h_lines_unchanged"] == 0
    )
    checks["alg12_consistent_self_verifies_rejects_code_sig_and_is_delta_wit_invariant"] = (
        wit_cons["honest_verify"] == 1
        and wit_cons["cross_verify"] == 0
        and wit_cons["delta_wit_bitflips"] == 616
        and wit_cons["delta_wit_h_lines_unchanged"] == 616
        and wit_cons["delta_wit_gamma_unchanged"] == 616
        and wit_cons["delta_wit_flips_accepted"] == 0
        and wit_cons["cchk_u_bitflips"] == 144
        and wit_cons["cchk_u_h_lines_unchanged"] == 0
    )
    checks["algebraic_piop_constant_term_reduces_exactly_to_128bit_ksum_and_post_gamma_accepts"] = (
        wit_cons["algebraic_trials"] == 8
        and wit_cons["algebraic_gamma_unchanged"] == 8
        and wit_cons["algebraic_res_f0_matches_ksum_exact"] == 8
        and wit_cons["algebraic_res_f0_nonzero"] == 8
        and wit_cons["algebraic_random_accepted"] == 0
        and wit_cons["post_gamma_gamma_unchanged"] == 1
        and wit_cons["post_gamma_res_f0_zero"] == 1
        and wit_cons["post_gamma_verify"] == 1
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
    measurements["literal_algorithm_12_pqcgenkat_control"] = {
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
    measurements["wagner_ksum_cost_estimate"] = wagner
    measurements["elapsed_seconds"] = round(time.monotonic() - t0, 2)

    result = {
        "candidate": CANDIDATE,
        "format": "SDitH-2-specification-mismatch-and-binding-v2",
        "evidence": (
            "Pinned SDitH-spec.pdf (Algorithms 3, 4, 10, 12, 19, 20, and Section 5.3) "
            "and 24-directory source verification plus isolated cat1_fast builds confirming: "
            "(1) unmodified code passes KAT record 0 and binds all 616/616 Delta_wit bits "
            "into h_lines and (gamma, gamma'); (2) literal Algorithm 12 rejects the first "
            "honest KAT signature (`crypto_sign_open returned <1>`) and leaves h_lines and "
            "(gamma, gamma') invariant across 616/616 Delta_wit flips (0/144 on cchk_u); "
            "(3) under omitted Delta_wit, 8/8 post-gamma keyless regular vectors verify the "
            "exact PIOP constant-term reduction to a single 128-bit XOR-sum, and a post-gamma "
            "zero-sum witness is accepted by literal Algorithm 12; and (4) balanced Wagner "
            "k = 8 cost estimates give ~2^35 / ~2^51 / ~2^67 across Categories I / III / V "
            "(estimated, no full-scale solver executed)."
        ),
        "checks": checks,
        "measurements": measurements,
        "source_sha256": {
            "SDitH-spec.pdf": SPEC_SHA256,
            "submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature.c": SIG_C_SHA256,
            "submission/submission_package/Reference_Implementation/cat1_fast/src/sdith_signature_parameters.c": PARAMS_C_SHA256,
        },
        "limitations": [
            "No submitted C implementation or published KAT is affected: all 24 copies hash circuit_in_pub in both signer (:416) and verifier (:704).",
            "A literal Algorithm 12 verifier rejects all honest submitted signatures and KATs.",
            "The Wagner k = 8 forgery costs (~2^35 / ~2^51 / ~2^67) are analytical cost estimates; no full-scale k-sum solver was executed.",
        ],
        "status": "PASS" if checks and all(checks.values()) else "FAIL",
    }

    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
