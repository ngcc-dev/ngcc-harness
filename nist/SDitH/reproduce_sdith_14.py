#!/usr/bin/env python3
"""Reproduce SDitH-14: the public key enters the Fiat-Shamir transcript only at
Hash_piop, after the PIOP batching challenge gamma is derived, enabling an
adaptive-pk witness that verifies fresh messages under unmodified sdith_verify
without knowing or using a witness for pk' (with an exact union bound showing
> 99.87% of H'-independent kernel shifts yield a pk' with no regular RSD witness).

Checks:
  1. Pins SDitH-spec.pdf and byte-identical src/sdith_signature.c, src/sdith_prng.c,
     src/rsd.c, src/vole_expansion.c, and src/sdith_signature_parameters.c across
     all 24 Reference_Implementation and Optimized_Implementation directories.
  2. Verifies specification anchors in Algorithms 3, 4, 7, 10, 12, 19 and §5.3 via
     pdftotext, and source anchors showing pk is omitted until Hash_piop.
  3. Parses all 12 parameter sets from src/sdith_signature_parameters.c and checks
     exact ker(gamma) dimensions (304 / 400 / 544 bits for Categories I / III / V),
     exact rational union bounds (n/w)^w / 2^codim <= 0.123732% under the
     ideal/uniform matrix-PRG model for systematic H = [I | H'] when wt(e) > 2w
     (so >= 99.876268% of H'-independent e in ker(gamma) leave pk' with no
     regular weight-w RSD witness at all; >= 99.917461% at Category I), and the
     inversion-free 2-limb construction e = (gamma_1, gamma_0, 0, ...) metrics:
     2*lambda < codim, exact Pr[wt(e) > 2w] (97.376416% / 99.999846% / 99.998723%),
     and regular-chunk I_codim overlap ceil(codim / (n/w)) = 3 / 3 / 5 chunks
     (so wt(e) > 6 / 6 / 10 already excludes all regular x' agreeing on H').
  4. Compiles unmodified Reference_Implementation/cat1_fast (-O3 -DNDEBUG) in a
     temporary directory (using a read-only --wrap=rsd_public_key_times_challenge_ref
     observation hook that does not alter execution) and verifies:
       (a) gamma (chall_a) is byte-identical across 4 distinct public keys
           (genuine pk, flipped seed_pk, flipped y, unrelated pk2), while flipping
           one byte of corr_u changes gamma;
       (b) Adaptive-pk witness without using a witness for pk': choosing a nonzero
           H'-independent kernel vector e in ker(gamma) (<e, gamma> = 0 in GF(2^128))
           and setting pk' = (seed_pk, y XOR e) confirms directly that H*x != y'
           (the original x is not a witness for pk') and that unmodified sdith_sign
           + sdith_verify accept 3/3 distinct fresh messages under pk';
       (c) Inversion-free 2-limb witness e_2limb = (gamma_1, gamma_0, 0, ...):
           verifies <e_2limb, gamma> = 0, wt(e_2limb) > 2w, 3/3 fresh-message
           acceptance under pk'' = (seed_pk, y XOR e_2limb), 3/3 rejection under
           original pk, and cross-message rejection;
       (d) Negative controls: verifying those signatures under original pk rejects
           (3/3, Hash_piop still prevents key substitution), verifying sig_1 on msg_2
           under pk' rejects, and perturbing e by 1 bit outside ker(gamma) rejects.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing gcc, pdftotext, or --wrap support).
"""

from __future__ import annotations

import argparse
import concurrent.futures
from fractions import Fraction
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
PKG = HERE / "submission/submission_package"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"
CAT1_FAST = REF_ROOT / "cat1_fast"
SPEC_PDF = HERE / "SDitH-spec.pdf"

CANDIDATE = "SDitH-14"
JOBS = 8
TIMEOUT = 120

SETS = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_SHA256 = {
    "src/sdith_signature.c":
        "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec",
    "src/sdith_prng.c":
        "aa8b9d804759c70cf2f26391daa02b6a97e8c235b81af208cd6c86e473758322",
    "src/rsd.c":
        "82241402285599d2ad7e516819e6c7eca5a631b90dfd6bf455c8a22d2ea56ceb",
    "src/vole_expansion.c":
        "b863e22da0eade81b8184425d9b658fe4afc6dd890766a184ce2d7dfdc33b1f3",
    "src/sdith_signature_parameters.c":
        "8a851aee6e180a1b775b7b6856b050db974e701551be94f1ee7f7923ebb26f70",
}
SPEC_SHA256 = "22dfed06d179afa759139487dca9c8f8d4a7cfea22bcedcb7736b50ce5b01c83"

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

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sdith_rsd.h"
#include "sdith_signature.h"
#include "vole_private.h"

static uint8_t observed_gamma[64];
static int observed_gamma_valid = 0;

extern void __real_rsd_public_key_times_challenge_ref(
    const vole_parameters* vole_params,
    uint64_t rsd_w, uint64_t rsd_n, uint64_t rsd_codim,
    flambda_t* chall_a_H, flambda_t* chall_a_y,
    const flambda_t* chall_a, const seed_t* pk_seed,
    const bitvec_t* y, uint8_t* tmp_space);

void __wrap_rsd_public_key_times_challenge_ref(
    const vole_parameters* vole_params,
    uint64_t rsd_w, uint64_t rsd_n, uint64_t rsd_codim,
    flambda_t* chall_a_H, flambda_t* chall_a_y,
    const flambda_t* chall_a, const seed_t* pk_seed,
    const bitvec_t* y, uint8_t* tmp_space) {
  uint64_t limbs = (rsd_codim + vole_params->LAMBDA - 1) / vole_params->LAMBDA;
  size_t nbytes = (size_t)(limbs * vole_params->lambda_bytes);
  if (nbytes <= sizeof(observed_gamma)) {
    memcpy(observed_gamma, chall_a, nbytes);
    observed_gamma_valid = 1;
  }
  __real_rsd_public_key_times_challenge_ref(
      vole_params, rsd_w, rsd_n, rsd_codim,
      chall_a_H, chall_a_y, chall_a, pk_seed, y, tmp_space);
}

static void* zalloc64(size_t n) {
  void* p = NULL;
  if (posix_memalign(&p, 64, n + 64) != 0) abort();
  memset(p, 0, n + 64);
  return p;
}

static void print_hex(const uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

static int popcount_bytes(const uint8_t* p, size_t n) {
  int c = 0;
  for (size_t i = 0; i < n; i++) c += __builtin_popcount((unsigned)p[i]);
  return c;
}

int main(void) {
  const signature_parameters* P = &CAT1_FAST_PARAMETERS;
  extended_parameters_t par;
  compute_extended_parameters(&par, P);

  const uint64_t skb = sdith_secret_key_bytes(P);
  const uint64_t pkb = sdith_public_key_bytes(P);
  const uint64_t sgb = sdith_signature_bytes(P);
  const uint64_t ke = sdith_keygen_entropy_bytes(P);
  const uint64_t se = sdith_signature_entropy_bytes(P);
  const uint64_t kt = sdith_keygen_tmp_bytes(P);
  const uint64_t st = sdith_signature_tmp_bytes(P);
  const uint64_t vt = sdith_verify_tmp_bytes(P);
  uint64_t tb = kt > st ? kt : st;
  if (vt > tb) tb = vt;

  uint8_t* sk1 = zalloc64(skb);
  uint8_t* pk1 = zalloc64(pkb);
  uint8_t* sk2 = zalloc64(skb);
  uint8_t* pk2 = zalloc64(pkb);
  uint8_t* sig0 = zalloc64(sgb);
  uint8_t* ent = zalloc64(ke > se ? ke : se);
  uint8_t* tmp = zalloc64(tb);

  for (uint64_t i = 0; i < ke; i++) ent[i] = (uint8_t)(i * 7 + 1);
  sdith_keygen(P, sk1, pk1, ent, tmp);
  for (uint64_t i = 0; i < ke; i++) ent[i] = (uint8_t)(i * 13 + 5);
  sdith_keygen(P, sk2, pk2, ent, tmp);

  uint8_t sign_ent[64];
  memset(sign_ent, 0, sizeof sign_ent);
  for (uint64_t i = 0; i < se; i++) sign_ent[i] = (uint8_t)(i * 3 + 9);
  const char msg0[] = "SDitH-14 baseline message";

  observed_gamma_valid = 0;
  sdith_sign(P, sig0, msg0, sizeof msg0, sk1, sign_ent, tmp);
  if (!observed_gamma_valid) return 3;
  uint8_t gamma_sign[64];
  memcpy(gamma_sign, observed_gamma, 64);

  /* Part A: gamma is identical across 4 distinct public keys. */
  uint8_t* pk_seedflip = zalloc64(pkb);
  uint8_t* pk_yflip = zalloc64(pkb);
  memcpy(pk_seedflip, pk1, pkb);
  pk_seedflip[0] ^= 0x01;
  memcpy(pk_yflip, pk1, pkb);
  pk_yflip[pkb - 1] ^= 0x80;

  const uint8_t* keys[4] = {pk1, pk_seedflip, pk_yflip, pk2};
  const char* knames[4] = {"genuine", "seedflip", "yflip", "unrelated"};
  for (int i = 0; i < 4; i++) {
    observed_gamma_valid = 0;
    int v = sdith_verify(P, sig0, msg0, sizeof msg0, keys[i], tmp);
    int eq = observed_gamma_valid && (memcmp(observed_gamma, gamma_sign, 64) == 0);
    printf("gamma_%s_verdict=%d\n", knames[i], v);
    printf("gamma_%s_eq_signer=%d\n", knames[i], eq);
  }

  /* Control: mutating corr_u (bound in Hash_aux before gamma) changes gamma. */
  uint8_t* sig_corru = zalloc64(sgb);
  memcpy(sig_corru, sig0, sgb);
  uint64_t lb = par.lambda_bytes;
  uint64_t corr_u_off = lb + P->target_topen * lb + P->tau * 2 * lb;
  sig_corru[corr_u_off] ^= 0x01;
  observed_gamma_valid = 0;
  int v_corru = sdith_verify(P, sig_corru, msg0, sizeof msg0, pk1, tmp);
  int eq_corru = observed_gamma_valid && (memcmp(observed_gamma, gamma_sign, 64) == 0);
  printf("gamma_corru_flip_verdict=%d\n", v_corru);
  printf("gamma_corru_flip_eq_signer=%d\n", eq_corru);

  /* Part B: Construct nonzero e in ker(gamma) over GF(2^128)^4 (codim = 432 bits = 54 B).
   * y_full layout in rsd_public_key_times_challenge_ref:
   *   limb 0: bytes  0..15 (128 bits)
   *   limb 1: bytes 16..31 (128 bits)
   *   limb 2: bytes 32..47 (128 bits)
   *   limb 3: bytes 48..53 ( 48 bits, zero-padded to 16 B)
   * Choose arbitrary nonzero (e_1, e_2, e_3) (304 free bits) and solve
   * e_0 = gamma_0^{-1} * (e_1 * gamma_1 + e_2 * gamma_2 + e_3 * gamma_3). */
  static const uint8_t e1_seed[16] = {
      0x57, 0x49, 0x54, 0x4e, 0x45, 0x53, 0x53, 0x5f,
      0x46, 0x52, 0x45, 0x45, 0x5f, 0x50, 0x4b, 0x21
  }; /* 16 fixed H'-independent bytes */
  uint8_t e_limbs[64] __attribute__((aligned(32)));
  memset(e_limbs, 0, sizeof e_limbs);
  memcpy(e_limbs + 16, e1_seed, 16);
  memcpy(e_limbs + 32, "ADAPTIVE_POP_14!", 16);
  memcpy(e_limbs + 48, "KERNEL", 6); /* 48 bits = 6 bytes, tail 10 bytes stay 0 */

  uint8_t g_limbs[64] __attribute__((aligned(32)));
  memcpy(g_limbs, gamma_sign, 64);

  int g0_nonzero = 0;
  for (int i = 0; i < 16; i++) if (g_limbs[i] != 0) g0_nonzero = 1;
  if (!g0_nonzero) return 4; /* probability 2^-128; otherwise invert another nonzero gamma_j or resample */

  uint8_t acc[16] __attribute__((aligned(32)));
  uint8_t prod[16] __attribute__((aligned(32)));
  uint8_t g0_inv[16] __attribute__((aligned(32)));
  uint8_t check_dot[16] __attribute__((aligned(32)));
  memset(acc, 0, sizeof acc);
  for (int idx = 1; idx < 4; idx++) {
    par.vole_params.flambda_product(prod, e_limbs + idx * 16, g_limbs + idx * 16);
    par.vole_params.flambda_sum(acc, acc, prod);
  }
  par.vole_params.flambda_inverse(g0_inv, g_limbs);
  par.vole_params.flambda_product(e_limbs, acc, g0_inv);

  /* Independently check <e, gamma> == 0 in GF(2^128). */
  par.vole_params.flambda_dot_product(check_dot, e_limbs, g_limbs, 4);
  int dot_zero = 1;
  for (int i = 0; i < 16; i++) if (check_dot[i] != 0) dot_zero = 0;
  int e_hw = popcount_bytes(e_limbs, par.rsd_codim_bytes);

  /* Adaptive public key pk' = (seed_pk, y XOR e) with e in ker(gamma) and wt(e) > 2w.
   * Note: sk_adapt carries pk' in its public-key header and the ORIGINAL x (for y, not y')
   * as its witness bytes; H*x XOR y' = e != 0. */
  uint8_t* pk_adapt = zalloc64(pkb);
  uint8_t* sk_adapt = zalloc64(skb);
  memcpy(pk_adapt, pk1, pkb);
  memcpy(sk_adapt, sk1, skb);
  for (uint64_t i = 0; i < par.rsd_codim_bytes; i++) {
    pk_adapt[lb + i] ^= e_limbs[i];
    sk_adapt[lb + i] ^= e_limbs[i];
  }
  int pk_diff = (memcmp(pk_adapt, pk1, pkb) != 0);
  /* Explicitly verify that the original x does NOT satisfy H*x == y' (y XOR y' == e != 0). */
  int orig_x_not_witness = (memcmp(pk_adapt + lb, pk1 + lb, par.rsd_codim_bytes) != 0);

  const char* fresh_msgs[3] = {
      "SDitH-14 adaptive-pk message #1",
      "SDitH-14 adaptive-pk message #2 (distinct payload)",
      "SDitH-14 adaptive-pk message #3 (PoP test)"
  };
  uint8_t* sigs[3];
  int adapt_accepts = 0, orig_pk_rejects = 0, gamma_matches = 0;
  for (int m = 0; m < 3; m++) {
    sigs[m] = zalloc64(sgb);
    observed_gamma_valid = 0;
    sdith_sign(P, sigs[m], fresh_msgs[m], strlen(fresh_msgs[m]), sk_adapt, sign_ent, tmp);
    int g_eq_s = observed_gamma_valid && (memcmp(observed_gamma, gamma_sign, 64) == 0);

    observed_gamma_valid = 0;
    int v_adapt = sdith_verify(P, sigs[m], fresh_msgs[m], strlen(fresh_msgs[m]), pk_adapt, tmp);
    int g_eq_v = observed_gamma_valid && (memcmp(observed_gamma, gamma_sign, 64) == 0);
    int v_orig = sdith_verify(P, sigs[m], fresh_msgs[m], strlen(fresh_msgs[m]), pk1, tmp);
    if (v_adapt == 1) adapt_accepts++;
    if (v_orig == 0) orig_pk_rejects++;
    if (g_eq_s && g_eq_v) gamma_matches++;
  }
  int sigs_distinct = (memcmp(sigs[0], sigs[1], sgb) != 0) &&
                      (memcmp(sigs[0], sigs[2], sgb) != 0) &&
                      (memcmp(sigs[1], sigs[2], sgb) != 0);
  int cross_msg_verdict = sdith_verify(P, sigs[0], fresh_msgs[1], strlen(fresh_msgs[1]), pk_adapt, tmp);

  /* Negative control: perturb e by 1 bit outside ker(gamma) -> <e_bad, gamma> = gamma_0 != 0. */
  uint8_t* pk_bad = zalloc64(pkb);
  uint8_t* sk_bad = zalloc64(skb);
  uint8_t* sig_bad = zalloc64(sgb);
  memcpy(pk_bad, pk_adapt, pkb);
  memcpy(sk_bad, sk_adapt, skb);
  pk_bad[lb] ^= 0x01;
  sk_bad[lb] ^= 0x01;
  sdith_sign(P, sig_bad, fresh_msgs[0], strlen(fresh_msgs[0]), sk_bad, sign_ent, tmp);
  int outside_ker_verdict = sdith_verify(P, sig_bad, fresh_msgs[0], strlen(fresh_msgs[0]), pk_bad, tmp);

  /* Part C: Inversion-free 2-limb kernel witness e_2limb = (gamma_1, gamma_0, 0, ...).
   * Fits in 2*lambda = 256 < codim = 432 bits, requires no field inversion, and satisfies
   * <e_2limb, gamma> = gamma_1*gamma_0 + gamma_0*gamma_1 = 0 in characteristic 2. */
  uint8_t e2_limbs[64] __attribute__((aligned(32)));
  memset(e2_limbs, 0, sizeof e2_limbs);
  memcpy(e2_limbs, g_limbs + 16, 16);
  memcpy(e2_limbs + 16, g_limbs, 16);

  int e2_nonzero = 0;
  for (int i = 0; i < 32; i++) if (e2_limbs[i] != 0) e2_nonzero = 1;
  uint8_t check_dot2[16] __attribute__((aligned(32)));
  par.vole_params.flambda_dot_product(check_dot2, e2_limbs, g_limbs, 4);
  int e2_dot_zero = 1;
  for (int i = 0; i < 16; i++) if (check_dot2[i] != 0) e2_dot_zero = 0;
  int e2_hw = popcount_bytes(e2_limbs, par.rsd_codim_bytes);

  uint8_t* pk2_adapt = zalloc64(pkb);
  uint8_t* sk2_adapt = zalloc64(skb);
  memcpy(pk2_adapt, pk1, pkb);
  memcpy(sk2_adapt, sk1, skb);
  for (uint64_t i = 0; i < par.rsd_codim_bytes; i++) {
    pk2_adapt[lb + i] ^= e2_limbs[i];
    sk2_adapt[lb + i] ^= e2_limbs[i];
  }
  int pk2_diff = (memcmp(pk2_adapt, pk1, pkb) != 0);
  int pk2_diff_pk1_adapt = (memcmp(pk2_adapt, pk_adapt, pkb) != 0);

  uint8_t* sigs2[3];
  int adapt2_accepts = 0, orig_pk_rejects2 = 0, gamma_matches2 = 0;
  for (int m = 0; m < 3; m++) {
    sigs2[m] = zalloc64(sgb);
    observed_gamma_valid = 0;
    sdith_sign(P, sigs2[m], fresh_msgs[m], strlen(fresh_msgs[m]), sk2_adapt, sign_ent, tmp);
    int g_eq_s = observed_gamma_valid && (memcmp(observed_gamma, gamma_sign, 64) == 0);

    observed_gamma_valid = 0;
    int v_adapt = sdith_verify(P, sigs2[m], fresh_msgs[m], strlen(fresh_msgs[m]), pk2_adapt, tmp);
    int g_eq_v = observed_gamma_valid && (memcmp(observed_gamma, gamma_sign, 64) == 0);
    int v_orig = sdith_verify(P, sigs2[m], fresh_msgs[m], strlen(fresh_msgs[m]), pk1, tmp);
    if (v_adapt == 1) adapt2_accepts++;
    if (v_orig == 0) orig_pk_rejects2++;
    if (g_eq_s && g_eq_v) gamma_matches2++;
  }
  int sigs2_distinct = (memcmp(sigs2[0], sigs2[1], sgb) != 0) &&
                       (memcmp(sigs2[0], sigs2[2], sgb) != 0) &&
                       (memcmp(sigs2[1], sigs2[2], sgb) != 0);
  int cross_msg_verdict2 = sdith_verify(P, sigs2[0], fresh_msgs[1], strlen(fresh_msgs[1]), pk2_adapt, tmp);

  printf("rsd_codim_bits=%lu\n", (unsigned long)par.rsd_codim);
  printf("rsd_w=%lu\n", (unsigned long)par.rsd_w);
  printf("two_w=%lu\n", (unsigned long)(2 * par.rsd_w));
  printf("lambda_bits=%lu\n", (unsigned long)par.lambda);
  printf("kernel_dim_bits=%lu\n", (unsigned long)(par.rsd_codim - par.lambda));
  printf("gamma0_nonzero=%d\n", g0_nonzero);
  printf("e_dot_gamma_zero=%d\n", dot_zero);
  printf("e_hamming_weight=%d\n", e_hw);
  printf("e_hw_gt_two_w=%d\n", e_hw > (int)(2 * par.rsd_w));
  printf("pk_adapt_differs_from_pk1=%d\n", pk_diff);
  printf("orig_x_not_witness=%d\n", orig_x_not_witness);
  printf("adapt_fresh_msgs_accepted=%d\n", adapt_accepts);
  printf("adapt_gamma_matches=%d\n", gamma_matches);
  printf("adapt_sigs_distinct=%d\n", sigs_distinct);
  printf("control_orig_pk_rejects=%d\n", orig_pk_rejects);
  printf("control_cross_msg_verdict=%d\n", cross_msg_verdict);
  printf("control_outside_kernel_verdict=%d\n", outside_ker_verdict);
  printf("e2_nonzero=%d\n", e2_nonzero);
  printf("e2_dot_gamma_zero=%d\n", e2_dot_zero);
  printf("e2_hamming_weight=%d\n", e2_hw);
  printf("e2_hw_gt_two_w=%d\n", e2_hw > (int)(2 * par.rsd_w));
  printf("pk2_adapt_differs_from_pk1=%d\n", pk2_diff);
  printf("pk2_adapt_differs_from_pk_adapt=%d\n", pk2_diff_pk1_adapt);
  printf("adapt2_fresh_msgs_accepted=%d\n", adapt2_accepts);
  printf("adapt2_gamma_matches=%d\n", gamma_matches2);
  printf("adapt2_sigs_distinct=%d\n", sigs2_distinct);
  printf("control2_orig_pk_rejects=%d\n", orig_pk_rejects2);
  printf("control2_cross_msg_verdict=%d\n", cross_msg_verdict2);
  printf("gamma_hex=");
  print_hex(gamma_sign, 64);
  printf("\n");
  printf("e_hex=");
  print_hex(e_limbs, par.rsd_codim_bytes);
  printf("\n");
  printf("e2_hex=");
  print_hex(e2_limbs, par.rsd_codim_bytes);
  printf("\n");

  for (int m = 0; m < 3; m++) { free(sigs[m]); free(sigs2[m]); }
  free(sk1); free(pk1); free(sk2); free(pk2); free(sig0); free(ent); free(tmp);
  free(pk_seedflip); free(pk_yflip); free(sig_corru);
  free(pk_adapt); free(sk_adapt); free(pk_bad); free(sk_bad); free(sig_bad);
  free(pk2_adapt); free(sk2_adapt);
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


def compile_and_link(gcc: str, tmp: Path) -> Path:
    obj_dir = tmp / "objs"
    obj_dir.mkdir()
    flags = [
        "-O3", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
        f"-I{CAT1_FAST / 'src'}",
        f"-I{CAT1_FAST / 'generator'}",
        f"-I{CAT1_FAST / 'lib/aes'}",
        f"-I{CAT1_FAST / 'lib/sha3'}",
        f"-I{CAT1_FAST / 'lib/sha3/opt64'}",
    ]
    drv_c = tmp / "driver.c"
    drv_c.write_text(DRIVER_C)
    jobs = []
    for rel in LIB_SRCS:
        src = CAT1_FAST / rel
        obj = obj_dir / (rel.replace("/", "_") + ".o")
        jobs.append(([gcc, *flags, "-c", str(src), "-o", str(obj)], obj))
    drv_obj = obj_dir / "driver.o"
    jobs.append(([gcc, *flags, "-c", str(drv_c), "-o", str(drv_obj)], drv_obj))

    def one(job):
        cmd, _ = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-3:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, jobs))

    exe = tmp / "sdith14_driver"
    link = run(
        [gcc, *[str(o) for _, o in jobs],
         "-Wl,--wrap=rsd_public_key_times_challenge_ref",
         "-lm", "-o", str(exe)],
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
            "Pins SDitH-spec.pdf and byte-identical sdith_signature.c, sdith_prng.c, "
            "rsd.c, vole_expansion.c, and sdith_signature_parameters.c across all 24 "
            "directories; verifies specification anchors (Algorithms 3, 4, 7, 10, 12, 19 "
            "and §5.3); parses all 12 parameter sets to PASS-gate Category I/III/V "
            "ker(gamma) dimensions (304/400/544 bits), exact rational union bounds "
            "under the ideal/uniform matrix-PRG model for systematic H = [I | H'] when "
            "wt(e) > 2w (alt-witness probability <= 0.082539% / 0.123732% / 0.025321%, "
            "hence >= 99.917461% / 99.876268% / 99.974679% have no regular RSD witness), "
            "and 2-limb inversion-free metrics (2*lambda < codim, Pr[wt(e_2limb) > 2w] = "
            "97.376416% / 99.999846% / 99.998723%, and regular I_codim chunk overlap "
            "3 / 3 / 5 chunks so wt(e) > 6 / 6 / 10 excludes all regular x' agreeing on H'); "
            "and demonstrates on unmodified Reference cat1_fast that gamma is "
            "pk-independent across 4 keys, that both a full-kernel witness (gamma_0 != 0, "
            "wt(e) = 194 > 2w = 112) and the inversion-free 2-limb witness e_2limb = "
            "(gamma_1, gamma_0, 0, ...) (wt(e_2limb) = 118 > 2w = 112) satisfy <e, gamma> = 0 "
            "and H*x != y' and verify 3/3 distinct fresh messages under unmodified "
            "sdith_verify without using a witness for the adaptive pk, while original-pk, "
            "cross-message, and 1-bit outside-kernel controls reject."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        gcc = shutil.which("gcc")
        pdftotext = shutil.which("pdftotext")
        if gcc is None or pdftotext is None:
            raise Skip("gcc and pdftotext are required")

        checks = result["checks"]
        measurements = result["measurements"]
        hashes = result["source_sha256"]
        assert isinstance(checks, dict) and isinstance(measurements, dict) and isinstance(hashes, dict)

        spec_sha = sha256(SPEC_PDF)
        hashes["SDitH-spec.pdf"] = spec_sha
        all_pinned_ok = (spec_sha == SPEC_SHA256)
        for rel, expected in PINNED_SHA256.items():
            ok = all(
                sha256(root / s / rel) == expected
                for root in (REF_ROOT, OPT_ROOT)
                for s in SETS
            )
            hashes[f"{{Reference,Optimized}}_Implementation/*/{rel}"] = expected if ok else "MISMATCH"
            if not ok:
                all_pinned_ok = False
        checks["pinned_spec_and_24_dir_sources"] = all_pinned_ok

        # Check specification anchors via pdftotext.
        pdf_res = run([pdftotext, str(SPEC_PDF), "-"], timeout=TIMEOUT)
        if pdf_res.returncode != 0:
            raise RuntimeError(f"pdftotext failed: {pdf_res.stderr}")
        pages = pdf_res.stdout.split("\x0c")
        p15 = pages[14] if len(pages) >= 15 else ""
        p16 = pages[15] if len(pages) >= 16 else ""
        p24 = pages[23] if len(pages) >= 24 else ""
        p30 = pages[29] if len(pages) >= 30 else ""
        p32 = pages[31] if len(pages) >= 32 else ""
        p38 = pages[37] if len(pages) >= 38 else ""
        p46 = pages[45] if len(pages) >= 46 else ""

        spec_anchors = {
            "alg3_hash_piop_after_piop": (
                "Algorithm 3" in p15
                and "BLC.Commit(salt, rseed, wit)" in p15
                and "Hashpiop (pk, hlines" in p15
            ),
            "alg4_hash_piop_after_piop": (
                "Algorithm 4" in p16
                and "BLC.RecomputeEvaluation(aux, pdecom, salt, hpiop )" in p16
                and "Hashpiop (pk, hlines" in p16
            ),
            "alg7_hcom_omits_pk": (
                "Algorithm 7" in p24
                and "Hashbavc (salt, hash com[0]" in p24
            ),
            "alg10_haux_hlines_omit_pk": (
                "Algorithm 10" in p30
                and "Hashaux (hcom , aux[1]" in p30
                and "Hashlines (haux ," in p30
            ),
            "alg12_haux_hlines_omit_pk": (
                "Algorithm 12" in p32
                and "Hashaux (hcom , aux[1]" in p32
                and "Hashlines (haux ," in p32
            ),
            "alg19_gamma_from_hlines": (
                "Algorithm 19" in p38
                and "ExpandBatchingChallenge(hlines )" in p38
            ),
            "sec53_defers_formal_proof": (
                "5.3 Unforgeability" in p46
                and "formal proof of the EUF-CMA security of SD-in-the-Head will be included" in p46
            ),
        }
        checks["spec_anchors_confirm_pk_bound_only_in_hash_piop"] = all(spec_anchors.values())

        # Parse all 12 parameter sets from sdith_signature_parameters.c and verify
        # exact ker(gamma) dimensions and H-independence union bounds across Cat I/III/V.
        params_src = (CAT1_FAST / "src/sdith_signature_parameters.c").read_text()
        parsed_sets = {}
        for m in re.finditer(
            r"const signature_parameters\s+(CAT\d+_[A-Z_]+)_PARAMETERS\s*=\s*\{(.*?)\};",
            params_src,
            re.S,
        ):
            name, body = m.group(1), m.group(2)
            lam = int(re.search(r"\.lambda\s*=\s*(\d+)", body).group(1))
            w = int(re.search(r"\.rsd_w\s*=\s*(\d+)", body).group(1))
            n = int(re.search(r"\.rsd_n\s*=\s*(\d+)", body).group(1))
            b = n // w
            min_codim = math.ceil(w * math.log2(b) + math.log2(100.0))
            codim = (min_codim + 7) & ~7
            kdim = codim - lam
            # Exact rational union bound under the ideal/uniform matrix-PRG model for
            # systematic H = [I_codim | H']: requiring wt(e) > 2w algebraically excludes
            # every regular weight-w x' with (x XOR x')_{H'} = 0, and every remaining x'
            # hits y XOR e with probability 2^-codim, giving Pr <= (b^w) / 2^codim.
            alt_frac = Fraction(b ** w, 1 << codim)
            alt_prob_upper = float(alt_frac)
            no_witness_lower = float(1 - alt_frac)
            log2_alt_prob = w * math.log2(b) - codim
            # Inversion-free 2-limb witness e_2limb = (gamma_1, gamma_0, 0, ...) metrics:
            # 2*lambda < codim; under uniform (gamma_0, gamma_1), wt(e_2limb) ~ Binomial(2*lambda, 1/2).
            two_lam = 2 * lam
            two_limb_gt_2w_frac = Fraction(
                sum(math.comb(two_lam, k) for k in range(2 * w + 1, two_lam + 1)),
                1 << two_lam,
            )
            chunks_in_codim = math.ceil(codim / b)
            max_reg_i_diff_wt = 2 * chunks_in_codim
            parsed_sets[name] = {
                "lambda": lam,
                "n": n,
                "w": w,
                "two_w": 2 * w,
                "block_size": b,
                "codim": codim,
                "kernel_dim_bits": kdim,
                "two_lambda_bits": two_lam,
                "two_limb_gt_2w_pct": round(float(two_limb_gt_2w_frac) * 100.0, 6),
                "two_limb_le_2w_pct": round(float(1 - two_limb_gt_2w_frac) * 100.0, 6),
                "regular_chunks_in_codim": chunks_in_codim,
                "regular_same_hprime_max_wt": max_reg_i_diff_wt,
                "log2_alt_witness_upper_bound": round(log2_alt_prob, 4),
                "alt_witness_prob_upper_bound_pct": round(alt_prob_upper * 100.0, 6),
                "no_witness_prob_lower_bound_pct": round(no_witness_lower * 100.0, 6),
            }
        by_lam = {v["lambda"]: v for v in parsed_sets.values()}
        expected_no_wit_pct = {128: 99.917461, 192: 99.876268, 256: 99.974679}
        expected_alt_pct = {128: 0.082539, 192: 0.123732, 256: 0.025321}
        expected_2limb_gt_2w = {128: 97.376416, 192: 99.999846, 256: 99.998723}
        expected_reg_chunks = {128: 3, 192: 3, 256: 5}
        checks["all_12_sets_kernel_dims_and_exact_union_bounds"] = (
            len(parsed_sets) == 12
            and set(by_lam.keys()) == {128, 192, 256}
            and by_lam[128]["codim"] == 432 and by_lam[128]["kernel_dim_bits"] == 304
            and by_lam[192]["codim"] == 592 and by_lam[192]["kernel_dim_bits"] == 400
            and by_lam[256]["codim"] == 800 and by_lam[256]["kernel_dim_bits"] == 544
            and all(
                abs(v["alt_witness_prob_upper_bound_pct"] - expected_alt_pct[v["lambda"]]) <= 1e-6
                and abs(v["no_witness_prob_lower_bound_pct"] - expected_no_wit_pct[v["lambda"]]) <= 1e-6
                for v in parsed_sets.values()
            )
        )
        checks["all_12_sets_2limb_bounds_and_regular_chunk_overlap"] = (
            len(parsed_sets) == 12
            and all(
                v["two_lambda_bits"] < v["codim"]
                and abs(v["two_limb_gt_2w_pct"] - expected_2limb_gt_2w[v["lambda"]]) <= 1e-6
                and v["regular_chunks_in_codim"] == expected_reg_chunks[v["lambda"]]
                and v["regular_same_hprime_max_wt"] == 2 * expected_reg_chunks[v["lambda"]]
                for v in parsed_sets.values()
            )
            and abs(by_lam[128]["two_limb_le_2w_pct"] - 2.623584) <= 1e-6
            and by_lam[192]["two_limb_gt_2w_pct"] > 99.998
            and by_lam[256]["two_limb_gt_2w_pct"] > 99.998
        )

        # Check source anchors in sdith_signature.c.
        sig_c_lines = (CAT1_FAST / "src/sdith_signature.c").read_text().splitlines()
        checks["source_gamma_derived_before_pk_absorbed_in_hash_piop"] = (
            "xof_init_and_seed(&chall_rng, hash_lines" in sig_c_lines[424]
            and "xof_seed(&hash_piop_ctx, sk.pkey_seed" in sig_c_lines[471]
            and "xof_seed(&hash_piop_ctx, sk.pkey_y" in sig_c_lines[472]
            and "xof_init_and_seed(&verif_chall_rng, verif_hash_lines" in sig_c_lines[734]
            and "xof_seed(&verif_hash_piop_ctx, pk.pkey_seed" in sig_c_lines[785]
            and "xof_seed(&verif_hash_piop_ctx, pk.pkey_y" in sig_c_lines[786]
        )

        with tempfile.TemporaryDirectory(prefix="sdith_14_") as td:
            tmp = Path(td)
            probe = tmp / "wrap_probe.c"
            probe.write_text(
                "void foo(void){}\nextern void __real_foo(void);\n"
                "void __wrap_foo(void){__real_foo();}\nint main(void){foo();return 0;}\n"
            )
            if run([gcc, str(probe), "-Wl,--wrap=foo", "-o", str(tmp / "wp")]).returncode != 0:
                raise Skip("linker does not support -Wl,--wrap")

            exe = compile_and_link(gcc, tmp)
            res = run([str(exe)], timeout=TIMEOUT)
            if res.returncode != 0:
                raise RuntimeError(f"driver failed (rc={res.returncode}): {res.stderr}")
            kv = parse_kv(res.stdout)

        checks["gamma_identical_across_4_keys_and_changed_by_corr_u"] = (
            kv.get("gamma_genuine_verdict") == "1"
            and kv.get("gamma_genuine_eq_signer") == "1"
            and kv.get("gamma_seedflip_verdict") == "0"
            and kv.get("gamma_seedflip_eq_signer") == "1"
            and kv.get("gamma_yflip_verdict") == "0"
            and kv.get("gamma_yflip_eq_signer") == "1"
            and kv.get("gamma_unrelated_verdict") == "0"
            and kv.get("gamma_unrelated_eq_signer") == "1"
            and kv.get("gamma_corru_flip_verdict") == "0"
            and kv.get("gamma_corru_flip_eq_signer") == "0"
        )
        checks["adaptive_pk_accepts_3_of_3_fresh_messages_without_using_witness_for_pk_prime"] = (
            kv.get("kernel_dim_bits") == "304"
            and kv.get("gamma0_nonzero") == "1"
            and kv.get("e_dot_gamma_zero") == "1"
            and kv.get("e_hw_gt_two_w") == "1"
            and int(kv.get("e_hamming_weight", "0")) > int(kv.get("two_w", "9999"))
            and kv.get("pk_adapt_differs_from_pk1") == "1"
            and kv.get("orig_x_not_witness") == "1"
            and kv.get("adapt_fresh_msgs_accepted") == "3"
            and kv.get("adapt_gamma_matches") == "3"
            and kv.get("adapt_sigs_distinct") == "1"
        )
        checks["controls_orig_pk_cross_msg_and_outside_kernel_reject"] = (
            kv.get("control_orig_pk_rejects") == "3"
            and kv.get("control_cross_msg_verdict") == "0"
            and kv.get("control_outside_kernel_verdict") == "0"
        )
        checks["adaptive_pk_2limb_inversion_free_witness_accepts_3_of_3_and_controls_reject"] = (
            kv.get("e2_nonzero") == "1"
            and kv.get("e2_dot_gamma_zero") == "1"
            and kv.get("e2_hw_gt_two_w") == "1"
            and int(kv.get("e2_hamming_weight", "0")) > int(kv.get("two_w", "9999"))
            and kv.get("pk2_adapt_differs_from_pk1") == "1"
            and kv.get("pk2_adapt_differs_from_pk_adapt") == "1"
            and kv.get("adapt2_fresh_msgs_accepted") == "3"
            and kv.get("adapt2_gamma_matches") == "3"
            and kv.get("adapt2_sigs_distinct") == "1"
            and kv.get("control2_orig_pk_rejects") == "3"
            and kv.get("control2_cross_msg_verdict") == "0"
        )

        measurements["spec_anchors"] = spec_anchors
        measurements["all_12_parameter_sets"] = parsed_sets
        measurements["runtime"] = kv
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
    status = str(result["status"])
    print(f"{status} {CANDIDATE}")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n")
    return {"PASS": 0, "FAIL": 1, "SKIP": 77}[status]


if __name__ == "__main__":
    raise SystemExit(main())
