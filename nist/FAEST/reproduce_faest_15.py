#!/usr/bin/env python3
"""FAEST-15: Verifiers accept non-minimal grinding counters, so a deterministic second-counter signature exposes the signing key.

Checks:
  1. Pinned SHA-256 hashes of FAEST-spec.pdf, Reference_Implementation
     (faest_impl.c, bavc.c, vole.c across all 12 dirs), and
     Additional_Implementations/{avx2,aarch64} (vector_com.inc and faest.inc
     across all 24 dirs).
  2. Normative specification check via pdftotext on FAEST-spec.pdf pp. 65-67:
     Figure 8.2 specifies deterministic signing (rho := 0^lambda) and ascending
     counter grinding (ctr = 0, 1, ...), while Figure 8.3 (FAEST.Verify) accepts
     any admissible counter ctr without checking minimality.
  3. Source audit across all 12 Reference_Implementation dirs (faest_impl.c)
     and all 24 Additional_Implementations/{avx2,aarch64} dirs
     (vector_com.inc, faest.inc): all shipped signers scan counters in ascending
     order and emit the least admissible counter ctr_1, while both C and C++
     verifiers accept any admissible counter ctr.
  4. Live end-to-end witnesses on faest_128f and faest_em_128f (strictly
     process-isolated in tempfile.TemporaryDirectory()):
     - Honest determinism control: calling unmodified
       faest_<set>_sign_with_randomness(..., NULL, 0) twice produces
       byte-identical sig_1 with counter ctr_1.
     - Second-counter deterministic witness: sig_1 comes from unmodified
       faest_<set>_sign_with_randomness(..., NULL, 0) (ctr_1), and sig_2 comes
       from a temporary 2-line second-counter copy skipping ctr_1 (ctr_2 > ctr_1,
       same rho = NULL, 0). Both sig_1 != sig_2 pass unmodified
       faest_<set>_verify == 0 and crypto_sign_open == 0 with identical iv_pre
       and identical commitment prefix before decom_i.
     - Public key recovery and fresh-message forgery: the attacker process
       receives ONLY (pk, msg, sig_1, sig_2) -- NEVER sk -- expands the two
       overlapping BAVC openings of the shared (r, iv) tree, recovers the hidden
       leaves, VOLE mask u, and exact signing key k across every differing
       repetition, signs a fresh message using ONLY (pk, recovered_k) via
       unmodified faest_<set>_sign, and passes BOTH unmodified
       faest_<set>_verify == 0 and crypto_sign_open == 0.
     - Fresh-rho control: repeating sig_2 with fresh nonzero rho_2 != 0 still
       passes unmodified verify/open, yields distinct iv_pre, 0 compatible tree
       openings, 0 recovered keys, and no forgery.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
SPEC_PDF = HERE / "FAEST-spec.pdf"
SUBMISSION = HERE / "submission/nist_submission_round3"
REF_ROOT = SUBMISSION / "Reference_Implementation"
AVX2_ROOT = SUBMISSION / "Additional_Implementations/avx2"
AARCH64_ROOT = SUBMISSION / "Additional_Implementations/aarch64"
CANDIDATE = "FAEST-15"
JOBS = min(16, os.cpu_count() or 8)
TIMEOUT = 120

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

PINNED_SHA256 = {
    "FAEST-spec.pdf":
        "a880ae59c1f35e0a54a83316de85e2b70bf3ca80f1b4b593340008bc4ef9107b",
    "Reference_Implementation/*/faest_impl.c":
        "90fd42dc5982ebd7107e0c26af6cf8bfe374298c69fc91dc354cfc607717af71",
    "Reference_Implementation/*/bavc.c":
        "837e6f26675f1c8e32382e49ea68c1bc5ba7111a2276d365d234481c33ab1d83",
    "Reference_Implementation/*/vole.c":
        "06983ecb8f3caafaeb7d3a9ae7a04d6ae3c9230e20a77ce944aa6ebc0b519a49",
    "Additional_Implementations/avx2/*/vector_com.inc":
        "9605c965bf2c5b38f03d0d7dea33cb72c38f17fa8ae891c37a850463594bcb41",
    "Additional_Implementations/aarch64/*/vector_com.inc":
        "9605c965bf2c5b38f03d0d7dea33cb72c38f17fa8ae891c37a850463594bcb41",
    "Additional_Implementations/avx2/*/faest.inc":
        "58086c874ca32b3f253a22869996166b82e737eb27b4a7c2bef6de3e8ec009fe",
    "Additional_Implementations/aarch64/*/faest.inc":
        "58086c874ca32b3f253a22869996166b82e737eb27b4a7c2bef6de3e8ec009fe",
}

OPENSSL_PROBE_C = """\
#include <openssl/evp.h>
int main(void) { return EVP_aes_128_ecb() == NULL; }
"""

# Exact 2-line temporary patch to faest_impl.c (skipping ctr_1 to emit ctr_2 > ctr_1).
SECOND_CTR_OLD = """\
  uint32_t ctr = 0;
  for (; true; ++ctr) {
    uint8_t* chall_3 = signature_chall_3(sig, params);
    hash_challenge_3_final(chall_3, &h2_ctx, ctr, lambda);

    // declassify chall_3 which is put into the signature
    faest_declassify(chall_3, lambda / 8);

    // line 27
    if (!check_challenge_3(chall_3, lambda - params->w_grind, lambda)) {
      continue;
    }

    // line 29
    uint16_t decoded_chall_3[MAX_TAU];
    if (!decode_all_chall_3(decoded_chall_3, chall_3, params)) {
      continue;
    }

    // line 30
    if (bavc_open(signature_decom_i(sig, params), &bavc, decoded_chall_3, params)) {
      break;
    }
  }"""

SECOND_CTR_NEW = """\
  bool skipped_first = false;
  uint32_t ctr = 0;
  for (; true; ++ctr) {
    uint8_t* chall_3 = signature_chall_3(sig, params);
    hash_challenge_3_final(chall_3, &h2_ctx, ctr, lambda);

    // declassify chall_3 which is put into the signature
    faest_declassify(chall_3, lambda / 8);

    // line 27
    if (!check_challenge_3(chall_3, lambda - params->w_grind, lambda)) {
      continue;
    }

    // line 29
    uint16_t decoded_chall_3[MAX_TAU];
    if (!decode_all_chall_3(decoded_chall_3, chall_3, params)) {
      continue;
    }

    // line 30
    if (bavc_open(signature_decom_i(sig, params), &bavc, decoded_chall_3, params)) {
      if (!skipped_first) { skipped_first = true; continue; }
      break;
    }
  }"""

# Process 1: Unmodified keygen + honest deterministic sig_1 (and repeat check).
SIGN1_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if TARGET_EM
#include "faest_em_128f.h"
#define PK_SIZE FAEST_EM_128F_PUBLIC_KEY_SIZE
#define SK_SIZE FAEST_EM_128F_PRIVATE_KEY_SIZE
#define SIG_SIZE FAEST_EM_128F_SIGNATURE_SIZE
#define KEYGEN_FN faest_em_128f_keygen
#define SIGN_WR_FN faest_em_128f_sign_with_randomness
#define SEED_VAL UINT64_C(0xFAE57015E128F001)
#else
#include "faest_128f.h"
#define PK_SIZE FAEST_128F_PUBLIC_KEY_SIZE
#define SK_SIZE FAEST_128F_PRIVATE_KEY_SIZE
#define SIG_SIZE FAEST_128F_SIGNATURE_SIZE
#define KEYGEN_FN faest_128f_keygen
#define SIGN_WR_FN faest_128f_sign_with_randomness
#define SEED_VAL UINT64_C(0xFAE570150128F001)
#endif

static uint64_t rng_state = SEED_VAL;
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

static void print_hex(const char* name, const uint8_t* p, size_t n) {
  printf("%s=", name);
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
  printf("\n");
}

int main(int argc, char** argv) {
  if (argc != 3) return 1;
  uint8_t pk[PK_SIZE], sk[SK_SIZE];
  if (KEYGEN_FN(pk, sk) != 0) return 2;

  const uint8_t msg[] = "FAEST-15 deterministic second-counter message";
  const uint32_t ml = (uint32_t)(sizeof(msg) - 1);
  uint8_t rho_fresh[16];
  randombytes(rho_fresh, sizeof(rho_fresh));

  uint8_t sig1[SIG_SIZE], sig1_rep[SIG_SIZE];
  size_t sl1 = sizeof(sig1), sl1_rep = sizeof(sig1_rep);
  int rc1 = SIGN_WR_FN(sk, msg, ml, NULL, 0, sig1, &sl1);
  int rc1_rep = SIGN_WR_FN(sk, msg, ml, NULL, 0, sig1_rep, &sl1_rep);
  int honest_det_eq = (rc1 == 0 && rc1_rep == 0 && sl1 == SIG_SIZE &&
                       sl1_rep == SIG_SIZE && memcmp(sig1, sig1_rep, SIG_SIZE) == 0);

  /* Write public bundle (pk, msg, sig1) for attacker process. */
  FILE* fpub = fopen(argv[1], "wb");
  if (!fpub) return 3;
  if (fwrite(pk, 1, PK_SIZE, fpub) != PK_SIZE ||
      fwrite(&ml, sizeof(ml), 1, fpub) != 1 ||
      fwrite(msg, 1, ml, fpub) != ml ||
      fwrite(sig1, 1, SIG_SIZE, fpub) != SIG_SIZE) return 4;
  fclose(fpub);

  /* Write signer-only bundle (sk, msg, rho_fresh) for temporary second-counter signer. */
  FILE* fsec = fopen(argv[2], "wb");
  if (!fsec) return 5;
  if (fwrite(sk, 1, SK_SIZE, fsec) != SK_SIZE ||
      fwrite(&ml, sizeof(ml), 1, fsec) != 1 ||
      fwrite(msg, 1, ml, fsec) != ml ||
      fwrite(rho_fresh, 1, sizeof(rho_fresh), fsec) != sizeof(rho_fresh)) return 6;
  fclose(fsec);

  printf("sig1_rc=%d\nhonest_det_eq=%d\n", rc1, honest_det_eq);
  print_hex("true_k", sk + 16, 16);
  print_hex("rho_fresh", rho_fresh, sizeof(rho_fresh));
  return 0;
}
"""

# Process 2: Temporary 2-line second-counter signer emitting sig_2_det (rho=NULL)
# and sig_2_fresh (rho=rho_fresh).
SIGN2_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#if TARGET_EM
#include "faest_em_128f.h"
#define SK_SIZE FAEST_EM_128F_PRIVATE_KEY_SIZE
#define SIG_SIZE FAEST_EM_128F_SIGNATURE_SIZE
#define SIGN_WR_FN faest_em_128f_sign_with_randomness
#else
#include "faest_128f.h"
#define SK_SIZE FAEST_128F_PRIVATE_KEY_SIZE
#define SIG_SIZE FAEST_128F_SIGNATURE_SIZE
#define SIGN_WR_FN faest_128f_sign_with_randomness
#endif

void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) x[i] = 0x55;
}

int main(int argc, char** argv) {
  if (argc != 3) return 1;
  FILE* fsec = fopen(argv[1], "rb");
  if (!fsec) return 2;
  uint8_t sk[SK_SIZE];
  uint32_t ml = 0;
  uint8_t msg[1024];
  uint8_t rho_fresh[16];
  if (fread(sk, 1, SK_SIZE, fsec) != SK_SIZE ||
      fread(&ml, sizeof(ml), 1, fsec) != 1 || ml > sizeof(msg) ||
      fread(msg, 1, ml, fsec) != ml ||
      fread(rho_fresh, 1, sizeof(rho_fresh), fsec) != sizeof(rho_fresh)) return 3;
  fclose(fsec);

  uint8_t sig2_det[SIG_SIZE], sig2_fresh[SIG_SIZE];
  size_t sl_det = sizeof(sig2_det), sl_fresh = sizeof(sig2_fresh);
  int rc_det = SIGN_WR_FN(sk, msg, ml, NULL, 0, sig2_det, &sl_det);
  int rc_fresh = SIGN_WR_FN(sk, msg, ml, rho_fresh, sizeof(rho_fresh), sig2_fresh, &sl_fresh);
  if (rc_det != 0 || sl_det != SIG_SIZE || rc_fresh != 0 || sl_fresh != SIG_SIZE) return 4;

  FILE* fout = fopen(argv[2], "wb");
  if (!fout) return 5;
  if (fwrite(sig2_det, 1, SIG_SIZE, fout) != SIG_SIZE ||
      fwrite(sig2_fresh, 1, SIG_SIZE, fout) != SIG_SIZE) return 6;
  fclose(fout);

  printf("sig2_det_rc=%d\nsig2_fresh_rc=%d\n", rc_det, rc_fresh);
  return 0;
}
"""

# Process 3: 100% unmodified verifier + public key-recovery attacker + fresh-message forger.
# Receives ONLY (pk, msg, sig_1, sig_2_det, sig_2_fresh) -- NEVER reads sk!
ATTACK_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "aes.h"
#include "bavc.h"
#include "endian_compat.h"
#include "instances.h"
#include "owf.h"
#include "random_oracle.h"
#include "utils.h"

#if TARGET_EM
#include "faest_em_128f.h"
#define PARAM_ENUM FAEST_EM_128F
#define PK_SIZE FAEST_EM_128F_PUBLIC_KEY_SIZE
#define SK_SIZE FAEST_EM_128F_PRIVATE_KEY_SIZE
#define SIG_SIZE FAEST_EM_128F_SIGNATURE_SIZE
#define SIGN_FN faest_em_128f_sign
#define VERIFY_FN faest_em_128f_verify
#define OWF_FN faest_em_128f_owf
#else
#include "faest_128f.h"
#define PARAM_ENUM FAEST_128F
#define PK_SIZE FAEST_128F_PUBLIC_KEY_SIZE
#define SK_SIZE FAEST_128F_PRIVATE_KEY_SIZE
#define SIG_SIZE FAEST_128F_SIGNATURE_SIZE
#define SIGN_FN faest_128f_sign
#define VERIFY_FN faest_128f_verify
#define OWF_FN faest_128f_owf
#endif

static uint64_t rng_state = UINT64_C(0xA77AC01500000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

static void print_hex(const char* name, const uint8_t* p, size_t n) {
  printf("%s=", name);
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
  printf("\n");
}

static const uint8_t* sig_c(const uint8_t* s, unsigned int idx, const faest_paramset_t* p) {
  return s + idx * (p->ell / 8);
}
static const uint8_t* sig_d(const uint8_t* s, const faest_paramset_t* p) {
  return s + (p->tau - 1) * (p->ell / 8) + N_MASK * ((p->n_mult + 7) / 8) + 4 * (p->lambda / 8);
}
static size_t sig_decom_offset(const faest_paramset_t* p) {
  return p->tau * (p->ell / 8) + N_MASK * ((p->n_mult + 7) / 8) + (4 + D_ZK - 1) * (p->lambda / 8);
}
static const uint8_t* sig_decom(const uint8_t* s, const faest_paramset_t* p) {
  return s + sig_decom_offset(p);
}
static const uint8_t* sig_chall3(const uint8_t* s, const faest_paramset_t* p) {
  return s + p->sig_size - sizeof(uint32_t) - IV_SIZE - (p->lambda / 8);
}
static const uint8_t* sig_ivpre(const uint8_t* s, const faest_paramset_t* p) {
  return s + p->sig_size - sizeof(uint32_t) - IV_SIZE;
}
static uint32_t sig_ctr_u32(const uint8_t* s, const faest_paramset_t* p) {
  uint32_t v;
  memcpy(&v, s + p->sig_size - sizeof(uint32_t), sizeof(v));
  return le32toh(v);
}

static int check_open(const uint8_t* pk, const uint8_t* msg, size_t ml,
                      const uint8_t* sig, size_t sl) {
  unsigned char* sm = malloc(ml + sl);
  unsigned char* out = malloc(ml + sl);
  if (!sm || !out) return -99;
  memcpy(sm, msg, ml);
  memcpy(sm + ml, sig, sl);
  unsigned long long outlen = 0;
  int rc = crypto_sign_open(out, &outlen, sm, ml + sl, pk);
  int ok = (rc == 0 && outlen == ml && memcmp(out, msg, ml) == 0);
  free(sm);
  free(out);
  return rc == 0 ? (ok ? 0 : -98) : rc;
}

typedef struct {
  int ivpre_equal;
  int com_equal;
  int clashes;
  int compatible_hidden_leaves;
  int total_tau;
  int valid_key_recoveries;
  int all_recoveries_identical;
  uint8_t k_rec[16];
} recovery_stats_t;

/* Purely public key recovery from (pk, msg, sig1, sig2) ONLY -- zero secret inputs. */
static void recover_from_pair(const uint8_t* pk, const uint8_t* msg, size_t ml,
                              const uint8_t* sig1, const uint8_t* sig2,
                              const faest_paramset_t* p, recovery_stats_t* st) {
  memset(st, 0, sizeof(*st));
  st->total_tau = (int)p->tau;
  st->all_recoveries_identical = 1;

  const uint8_t* ivp1 = sig_ivpre(sig1, p);
  const uint8_t* ivp2 = sig_ivpre(sig2, p);
  st->ivpre_equal = (memcmp(ivp1, ivp2, IV_SIZE) == 0);
  if (!st->ivpre_equal) {
    return;
  }

  uint8_t mu[32];
  H2_context_t ctx;
  H2_init(&ctx, 128);
  H2_update(&ctx, pk, p->owf_input_size);
  H2_update(&ctx, pk + p->owf_input_size, p->owf_output_size);
  H2_update(&ctx, msg, ml);
  H2_0_final(&ctx, mu, 32);

  uint8_t iv[IV_SIZE];
  H4(iv, ivp1, mu, 128);

  uint16_t d1[MAX_TAU], d2[MAX_TAU];
  if (!decode_all_chall_3(d1, sig_chall3(sig1, p), p) ||
      !decode_all_chall_3(d2, sig_chall3(sig2, p), p)) {
    return;
  }

  const unsigned int lb = p->lambda / 8;
  const unsigned int ell_bytes = p->ell / 8;
  uint8_t h1[32], h2[32];
  bavc_rec_t rec1 = { .h = h1, .s = malloc((p->L - p->tau) * lb) };
  bavc_rec_t rec2 = { .h = h2, .s = malloc((p->L - p->tau) * lb) };
  if (!rec1.s || !rec2.s) exit(91);

  if (!bavc_reconstruct(&rec1, sig_decom(sig1, p), d1, iv, p) ||
      !bavc_reconstruct(&rec2, sig_decom(sig2, p), d2, iv, p)) {
    free(rec1.s);
    free(rec2.s);
    return;
  }

  st->com_equal = (memcmp(h1, h2, 32) == 0);
  if (!st->com_equal) {
    free(rec1.s);
    free(rec2.s);
    return;
  }

  const uint8_t* s1 = rec1.s;
  const uint8_t* s2 = rec2.s;
  uint8_t* u_agg = malloc(ell_bytes);
  uint8_t* prg_buf = malloc(ell_bytes);
  if (!u_agg || !prg_buf) exit(92);

  for (unsigned int i = 0; i < p->tau; i++) {
    const unsigned int Ni = bavc_max_node_index(i, p->tau1, p->k);

    /* Cross-check every leaf revealed by BOTH openings. */
    for (unsigned int j = 0; j < Ni; j++) {
      if (j == d1[i] || j == d2[i]) continue;
      unsigned int off1 = (j < d1[i]) ? j : (j - 1);
      unsigned int off2 = (j < d2[i]) ? j : (j - 1);
      if (memcmp(s1 + off1 * lb, s2 + off2 * lb, lb) != 0) {
        st->clashes++;
      }
    }

    if (d1[i] != d2[i]) {
      st->compatible_hidden_leaves++;
      memset(u_agg, 0, ell_bytes);
      const uint32_t tweak = i ^ UINT32_C(0x80000000);
      for (unsigned int j = 0; j < Ni; j++) {
        const uint8_t* leaf_seed = NULL;
        if (j != d1[i]) {
          unsigned int off1 = (j < d1[i]) ? j : (j - 1);
          leaf_seed = s1 + off1 * lb;
        } else {
          /* Hidden in sig1, revealed in sig2! */
          unsigned int off2 = (j < d2[i]) ? j : (j - 1);
          leaf_seed = s2 + off2 * lb;
        }
        prg(leaf_seed, iv, tweak, prg_buf, p->lambda, ell_bytes);
        xor_u8_array_inplace(u_agg, prg_buf, ell_bytes);
      }
      if (i > 0) {
        xor_u8_array_inplace(u_agg, sig_c(sig1, i - 1, p), ell_bytes);
      }
      uint8_t k_cand[16];
      const uint8_t* d_vec = sig_d(sig1, p);
      for (int b = 0; b < 16; b++) k_cand[b] = d_vec[b] ^ u_agg[b];

      uint8_t y_check[16];
      OWF_FN(k_cand, pk, y_check);
      if (memcmp(y_check, pk + 16, 16) == 0) {
        if (st->valid_key_recoveries == 0) {
          memcpy(st->k_rec, k_cand, 16);
        } else if (memcmp(st->k_rec, k_cand, 16) != 0) {
          st->all_recoveries_identical = 0;
        }
        st->valid_key_recoveries++;
      }
    }

    s1 += (Ni - 1) * lb;
    s2 += (Ni - 1) * lb;
  }

  free(prg_buf);
  free(u_agg);
  free(rec1.s);
  free(rec2.s);
}

int main(int argc, char** argv) {
  if (argc != 3) return 1;
  const faest_paramset_t* p = faest_get_paramset(PARAM_ENUM);

  FILE* fpub = fopen(argv[1], "rb");
  if (!fpub) return 2;
  uint8_t pk[PK_SIZE];
  uint32_t ml = 0;
  uint8_t msg[1024];
  uint8_t sig1[SIG_SIZE];
  if (fread(pk, 1, PK_SIZE, fpub) != PK_SIZE ||
      fread(&ml, sizeof(ml), 1, fpub) != 1 || ml > sizeof(msg) ||
      fread(msg, 1, ml, fpub) != ml ||
      fread(sig1, 1, SIG_SIZE, fpub) != SIG_SIZE) return 3;
  fclose(fpub);

  FILE* fs2 = fopen(argv[2], "rb");
  if (!fs2) return 4;
  uint8_t sig2_det[SIG_SIZE], sig2_fresh[SIG_SIZE];
  if (fread(sig2_det, 1, SIG_SIZE, fs2) != SIG_SIZE ||
      fread(sig2_fresh, 1, SIG_SIZE, fs2) != SIG_SIZE) return 5;
  fclose(fs2);

  /* Verify all three signatures under unmodified verify and crypto_sign_open. */
  int v1 = VERIFY_FN(pk, msg, ml, sig1, SIG_SIZE);
  int o1 = check_open(pk, msg, ml, sig1, SIG_SIZE);
  int v2d = VERIFY_FN(pk, msg, ml, sig2_det, SIG_SIZE);
  int o2d = check_open(pk, msg, ml, sig2_det, SIG_SIZE);
  int v2f = VERIFY_FN(pk, msg, ml, sig2_fresh, SIG_SIZE);
  int o2f = check_open(pk, msg, ml, sig2_fresh, SIG_SIZE);

  uint32_t ctr1 = sig_ctr_u32(sig1, p);
  uint32_t ctr2_det = sig_ctr_u32(sig2_det, p);
  uint32_t ctr2_fresh = sig_ctr_u32(sig2_fresh, p);
  int det_sigs_distinct = (memcmp(sig1, sig2_det, SIG_SIZE) != 0);
  int det_chall3_distinct = (memcmp(sig_chall3(sig1, p), sig_chall3(sig2_det, p), 16) != 0);
  int det_prefix_equal = (memcmp(sig1, sig2_det, sig_decom_offset(p)) == 0);

  /* Attack on deterministic second-counter pair (sig1, sig2_det). */
  recovery_stats_t det_st;
  recover_from_pair(pk, msg, ml, sig1, sig2_det, p, &det_st);

  /* Fresh-message forgery using ONLY (pk, det_st.k_rec). */
  int forge_sign_rc = -99, forge_ver_rc = -99, forge_open_rc = -99;
  if (det_st.valid_key_recoveries > 0) {
    uint8_t sk_forged[SK_SIZE];
    memcpy(sk_forged, pk, 16);
    memcpy(sk_forged + 16, det_st.k_rec, 16);
    const uint8_t msg_fresh[] = "FAEST-15 fresh forged message";
    const size_t mf_len = sizeof(msg_fresh) - 1;
    uint8_t sig_fresh[SIG_SIZE];
    size_t sf_len = sizeof(sig_fresh);
    forge_sign_rc = SIGN_FN(sk_forged, msg_fresh, mf_len, sig_fresh, &sf_len);
    if (forge_sign_rc == 0) {
      forge_ver_rc = VERIFY_FN(pk, msg_fresh, mf_len, sig_fresh, sf_len);
      forge_open_rc = check_open(pk, msg_fresh, mf_len, sig_fresh, sf_len);
    }
  }

  /* Fresh-rho control on (sig1, sig2_fresh). */
  recovery_stats_t fresh_st;
  recover_from_pair(pk, msg, ml, sig1, sig2_fresh, p, &fresh_st);

  printf("v1=%d\no1=%d\nv2d=%d\no2d=%d\nv2f=%d\no2f=%d\n", v1, o1, v2d, o2d, v2f, o2f);
  printf("ctr1=%u\nctr2_det=%u\nctr2_fresh=%u\n", ctr1, ctr2_det, ctr2_fresh);
  printf("det_sigs_distinct=%d\ndet_chall3_distinct=%d\ndet_prefix_equal=%d\n",
         det_sigs_distinct, det_chall3_distinct, det_prefix_equal);
  printf("det_ivpre_equal=%d\ndet_com_equal=%d\ndet_clashes=%d\n",
         det_st.ivpre_equal, det_st.com_equal, det_st.clashes);
  printf("det_compatible_hidden=%d\ndet_total_tau=%d\ndet_valid_recoveries=%d\ndet_all_identical=%d\n",
         det_st.compatible_hidden_leaves, det_st.total_tau,
         det_st.valid_key_recoveries, det_st.all_recoveries_identical);
  printf("forge_sign_rc=%d\nforge_ver_rc=%d\nforge_open_rc=%d\n",
         forge_sign_rc, forge_ver_rc, forge_open_rc);
  printf("fresh_ivpre_equal=%d\nfresh_com_equal=%d\nfresh_compatible_hidden=%d\nfresh_valid_recoveries=%d\n",
         fresh_st.ivpre_equal, fresh_st.com_equal,
         fresh_st.compatible_hidden_leaves, fresh_st.valid_key_recoveries);
  print_hex("recovered_k", det_st.k_rec, 16);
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


def check_spec_pdf(pdftotext: str) -> dict[str, bool]:
    p65 = run([pdftotext, "-f", "65", "-l", "65", str(SPEC_PDF), "-"], timeout=TIMEOUT)
    p67 = run([pdftotext, "-f", "67", "-l", "67", str(SPEC_PDF), "-"], timeout=TIMEOUT)
    if p65.returncode != 0 or p67.returncode != 0:
        raise RuntimeError("pdftotext failed on FAEST-spec.pdf")
    t65 = re.sub(r"\s+", " ", p65.stdout)
    t67 = re.sub(r"\s+", " ", p67.stdout)
    fig82 = t65.split("Fig. 8.2:")[0]
    fig83 = t67.split("Fig. 8.3:")[0]
    return {
        "spec_fig82_deterministic_rho_and_ascending_counter": (
            "For deterministic signing, set" in fig82
            and "ctr ← −1" in fig82
            and "ctr ← ctr + 1" in fig82
            and "BAVC.Open(decom, I;" in fig82
        ),
        "spec_fig83_verify_accepts_any_admissible_counter_without_minimality_check": (
            "FAEST.Verify(msg, pk," in fig83
            and "BitDec(ctr, 32)" in fig83
            and "return true if chall3 =" in fig83
            and "while " not in fig83
            and "for " not in fig83
            and "ctr + 1" not in fig83
        ),
    }


def check_sources() -> tuple[dict[str, bool], dict[str, str]]:
    checks: dict[str, bool] = {}
    hashes: dict[str, str] = {}

    pinned_ok = True
    for pattern, expected in PINNED_SHA256.items():
        if pattern == "FAEST-spec.pdf":
            actual = sha256(SPEC_PDF)
            hashes[pattern] = actual
            if actual != expected:
                pinned_ok = False
        elif "/*/" in pattern:
            prefix, rel = pattern.split("/*/")
            seen = set()
            for s in SETS:
                h_val = sha256(SUBMISSION / prefix / s / rel)
                seen.add(h_val)
                if h_val != expected:
                    pinned_ok = False
            hashes[pattern] = next(iter(seen)) if len(seen) == 1 else "MISMATCH"
        else:
            actual = sha256(SUBMISSION / pattern)
            hashes[pattern] = actual
            if actual != expected:
                pinned_ok = False
    checks["pinned_sources"] = pinned_ok

    fi = (REF_ROOT / "faest_128f/faest_impl.c").read_text()
    fsign = fi.split("void faest_sign(")[1].split("int faest_verify(")[0]
    fver = fi.split("int faest_verify(")[1]
    checks["source_all_12_ref_sign_emits_least_counter_verify_accepts_any"] = (
        SECOND_CTR_OLD in fsign
        and "hash_challenge_3(chall_1, chall_1, a0_tilde, dsignature_a1toi_tilde(sig, params)," in fver
        and "dsignature_ctr(sig, params), lambda);" in fver
        and "return memcmp(chall_1, dsignature_chall_3(sig, params), lambda_bytes) == 0 ? 0 : -1;" in fver
        and "for (" not in fver
        and "while (" not in fver
    )

    vc = (AVX2_ROOT / "faest_128f/vector_com.inc").read_text()
    finc = (AVX2_ROOT / "faest_128f/faest.inc").read_text()
    finc_ver = finc.split("bool faest_verify(")[1]
    checks["source_all_24_avx2_aarch64_sign_emits_least_counter_verify_accepts_any"] = (
        "for (size_t i = 0; i < 4; i++)" in vc
        and "*counter_out = counter - 4 + i;" in vc
        and "BAVC::open(forest, hashed_leaves, delta_bytes.data(), opening)" in vc
        and "hasher.update(signature.grinding_ctr());" in finc_ver
        and "return memcmp(signature.delta().data(), &delta_check, sizeof(delta_check)) == 0;" in finc_ver
        and "grinding_ctr()" in finc_ver
        and finc_ver.count("grinding_ctr") == 1
    )
    return checks, hashes


def compile_objects(gcc: str, src_dir: Path, obj_dir: Path) -> list[Path]:
    obj_dir.mkdir(parents=True, exist_ok=True)
    flags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{src_dir}", f"-I{src_dir / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
    ]
    sources = [*sorted(src_dir.glob("*.c")), *sorted((src_dir / "sha3").glob("*.c"))]
    cmds = []
    objs = []
    for s in sources:
        obj = obj_dir / f"{s.parent.name}_{s.stem}.o"
        cmds.append([gcc, *flags, "-c", str(s), "-o", str(obj)])
        objs.append(obj)

    def one(cmd: list[str]) -> None:
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-4:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, cmds))
    return objs


def compile_second_ctr_obj(gcc: str, src_dir: Path, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    fi_txt = (src_dir / "faest_impl.c").read_text()
    if SECOND_CTR_OLD not in fi_txt:
        raise RuntimeError("expected faest_impl.c grinding loop snippet missing")
    patched_c = out_dir / "faest_impl_second.c"
    patched_c.write_text(fi_txt.replace(SECOND_CTR_OLD, SECOND_CTR_NEW, 1))
    patched_o = out_dir / "faest_impl_second.o"
    flags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{src_dir}", f"-I{src_dir / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
    ]
    res = run([gcc, *flags, "-c", str(patched_c), "-o", str(patched_o)], timeout=TIMEOUT)
    if res.returncode != 0:
        raise RuntimeError(f"compile second-counter faest_impl.c failed:\n{res.stderr[-1500:]}")
    return patched_o


def link_driver(
    gcc: str,
    src_dir: Path,
    base_objs: list[Path],
    driver_src: str,
    out_exe: Path,
    target_em: int,
    replace_faest_impl: Path | None = None,
) -> Path:
    drv_c = out_exe.with_suffix(".c")
    drv_o = out_exe.with_suffix(".o")
    drv_c.write_text(driver_src)
    flags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{src_dir}", f"-I{src_dir / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
        f"-DTARGET_EM={target_em}",
    ]
    res = run([gcc, *flags, "-c", str(drv_c), "-o", str(drv_o)], timeout=TIMEOUT)
    if res.returncode != 0:
        raise RuntimeError(f"compile {out_exe.name} failed:\n{res.stderr[-1500:]}")
    objs = list(base_objs)
    if replace_faest_impl is not None:
        target_o = f"{src_dir.name}_faest_impl.o"
        objs = [replace_faest_impl if o.name == target_o else o for o in objs]
    objs.append(drv_o)
    link = run([gcc, *[str(o) for o in objs], "-o", str(out_exe), "-lcrypto"], timeout=TIMEOUT)
    if link.returncode != 0:
        raise RuntimeError(f"link {out_exe.name} failed:\n{link.stderr[-1500:]}")
    return out_exe


def run_set_witness(gcc: str, set_name: str, target_em: int, tmp: Path) -> tuple[dict[str, bool], dict[str, object]]:
    src_dir = REF_ROOT / set_name
    work = tmp / set_name
    objs = compile_objects(gcc, src_dir, work / "objs")
    second_impl_o = compile_second_ctr_obj(gcc, src_dir, work / "second_impl")

    exe_s1 = link_driver(gcc, src_dir, objs, SIGN1_C, work / "sign1", target_em)
    exe_s2 = link_driver(gcc, src_dir, objs, SIGN2_C, work / "sign2", target_em, second_impl_o)
    exe_atk = link_driver(gcc, src_dir, objs, ATTACK_C, work / "attack", target_em)

    pub_bin = work / "pub.bin"
    sec_bin = work / "sec.bin"
    sig2_bin = work / "sig2.bin"

    r1 = run([str(exe_s1), str(pub_bin), str(sec_bin)], timeout=TIMEOUT)
    if r1.returncode != 0:
        raise RuntimeError(f"{set_name} sign1 failed ({r1.returncode}): {r1.stderr}")
    r2 = run([str(exe_s2), str(sec_bin), str(sig2_bin)], timeout=TIMEOUT)
    if r2.returncode != 0:
        raise RuntimeError(f"{set_name} sign2 failed ({r2.returncode}): {r2.stderr}")
    # Remove secret bundle before invoking attacker process (extra defense-in-depth).
    sec_bin.unlink()
    ra = run([str(exe_atk), str(pub_bin), str(sig2_bin)], timeout=TIMEOUT)
    if ra.returncode != 0:
        raise RuntimeError(f"{set_name} attack failed ({ra.returncode}): {ra.stderr}")

    kv1 = parse_kv(r1.stdout)
    kv2 = parse_kv(r2.stdout)
    kva = parse_kv(ra.stdout)

    ctr1 = int(kva["ctr1"])
    ctr2_det = int(kva["ctr2_det"])
    ctr2_fresh = int(kva["ctr2_fresh"])
    compat_det = int(kva["det_compatible_hidden"])
    total_tau = int(kva["det_total_tau"])
    rec_det = int(kva["det_valid_recoveries"])

    checks = {
        f"{set_name}_honest_deterministic_signer_repeatable": (
            kv1["sig1_rc"] == "0" and kv1["honest_det_eq"] == "1"
        ),
        f"{set_name}_both_counters_pass_unmodified_verify_and_open": (
            kv2["sig2_det_rc"] == "0"
            and kva["v1"] == "0" and kva["o1"] == "0"
            and kva["v2d"] == "0" and kva["o2d"] == "0"
            and kva["det_sigs_distinct"] == "1"
            and kva["det_chall3_distinct"] == "1"
            and kva["det_prefix_equal"] == "1"
            and kva["det_ivpre_equal"] == "1"
            and ctr2_det > ctr1
        ),
        f"{set_name}_deterministic_second_counter_public_key_recovery_and_forgery": (
            kva["det_com_equal"] == "1"
            and kva["det_clashes"] == "0"
            and compat_det >= 1
            and rec_det == compat_det
            and kva["det_all_identical"] == "1"
            and kva["recovered_k"] == kv1["true_k"]
            and kva["forge_sign_rc"] == "0"
            and kva["forge_ver_rc"] == "0"
            and kva["forge_open_rc"] == "0"
        ),
        f"{set_name}_fresh_rho_control_zero_recovery_and_no_forgery": (
            kv2["sig2_fresh_rc"] == "0"
            and any(bytes.fromhex(kv1["rho_fresh"]))
            and kva["v2f"] == "0" and kva["o2f"] == "0"
            and kva["fresh_ivpre_equal"] == "0"
            and kva["fresh_com_equal"] == "0"
            and kva["fresh_compatible_hidden"] == "0"
            and kva["fresh_valid_recoveries"] == "0"
        ),
    }
    meas: dict[str, object] = {
        "ctr_1": ctr1,
        "ctr_2_det": ctr2_det,
        "ctr_2_fresh": ctr2_fresh,
        "sig1_verify_rc": int(kva["v1"]),
        "sig1_open_rc": int(kva["o1"]),
        "sig2_det_verify_rc": int(kva["v2d"]),
        "sig2_det_open_rc": int(kva["o2d"]),
        "sig2_fresh_verify_rc": int(kva["v2f"]),
        "sig2_fresh_open_rc": int(kva["o2f"]),
        "det_ivpre_equal": int(kva["det_ivpre_equal"]),
        "det_prefix_before_decom_equal": int(kva["det_prefix_equal"]),
        "det_clashes": int(kva["det_clashes"]),
        "det_compatible_hidden_leaves": compat_det,
        "total_tau": total_tau,
        "det_valid_key_recoveries": rec_det,
        "exact_key_recovered": int(kva["recovered_k"] == kv1["true_k"]),
        "forge_verify_rc": int(kva["forge_ver_rc"]),
        "forge_open_rc": int(kva["forge_open_rc"]),
        "fresh_ivpre_equal": int(kva["fresh_ivpre_equal"]),
        "fresh_compatible_hidden_leaves": int(kva["fresh_compatible_hidden"]),
        "fresh_valid_key_recoveries": int(kva["fresh_valid_recoveries"]),
    }
    return checks, meas


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Pins FAEST-spec.pdf (Figures 8.2-8.3, pp. 65-67), Reference_Implementation "
            "(faest_impl.c, bavc.c, vole.c across all 12 dirs), and "
            "Additional_Implementations/{avx2,aarch64} (vector_com.inc and faest.inc across "
            "all 24 dirs), confirming all shipped signers emit the least admissible grinding "
            "counter ctr_1 while verifiers accept any admissible counter ctr. Demonstrates "
            "live on faest_128f and faest_em_128f that emitting a deterministic second-counter "
            "signature (ctr_2 > ctr_1, rho = 0) yields two distinct valid signatures accepted "
            "by unmodified verify and crypto_sign_open with identical iv_pre and commitment "
            "prefix, from which a strictly public attacker (no sk access) recovers exact k "
            "and forges a fresh message passing unmodified verify and crypto_sign_open, while "
            "a fresh nonzero rho_2 control yields distinct iv_pre, 0 compatible openings, "
            "0 recovered keys, and no forgery."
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
        pdftotext = shutil.which("pdftotext")
        if pdftotext is None:
            raise Skip("pdftotext is required")

        checks = result["checks"]
        measurements = result["measurements"]
        assert isinstance(checks, dict) and isinstance(measurements, dict)

        s_checks, hashes = check_sources()
        checks.update(s_checks)
        checks.update(check_spec_pdf(pdftotext))
        result["source_sha256"] = hashes

        with tempfile.TemporaryDirectory(prefix="faest_15_") as td:
            tmp = Path(td)
            (tmp / "op.c").write_text(OPENSSL_PROBE_C)
            if run([gcc, str(tmp / "op.c"), "-o", str(tmp / "op"), "-lcrypto"]).returncode != 0:
                raise Skip("OpenSSL headers or libcrypto unavailable")

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f128 = pool.submit(run_set_witness, gcc, "faest_128f", 0, tmp)
                fem = pool.submit(run_set_witness, gcc, "faest_em_128f", 1, tmp)
                for set_name, fut in (("faest_128f", f128), ("faest_em_128f", fem)):
                    c, m = fut.result()
                    checks.update(c)
                    measurements[set_name] = m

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
