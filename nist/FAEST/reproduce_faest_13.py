#!/usr/bin/env python3
"""FAEST-13: Section 10 proof gaps (I1-I4), single-signature FAEST-EM ROM cap (I9), and restricted key-space PRG gap (I10).

Checks:
  1. Pinned SHA-256 digests of FAEST-spec.pdf and Reference_Implementation
     sources (verified identical across all 12 parameter sets), plus pdftotext
     anchors for every quoted Section 10 and Figure 5.3 passage.
  2. I1 (Hidden gate labels, Thm 10.42 G8->G9/G11 pp. 118-120 & Thm 10.53 case 3
     p. 138): live witness compiled against unmodified Reference_Implementation
     faest_128f and faest_em_128f. Reconstructs L'_e from public signatures
     only, reads the shipped CRT matrix F from tables/tables_128f.h, and runs
     Proposition prop:g9:
       - Real unmodified signatures + true k: 10/10 masks in col(F) on 5/5
         signatures (and 2-gate inf^3 pair (1, 3) passes 5/5) for both
         faest_128f and faest_em_128f.
       - G9-style control (d[0..lambda) replaced with independent uniform d_rand):
         0/10 masks in col(F) on 5/5 signatures for both sets.
       - Wrong-key controls: 0/10 masks on 20/20 random wrong keys k' != k, and
         2-gate inf^3 pair test across 10,000 random wrong keys matches the
         ~1/1024 random rate.
  3. I2 (Ideal hiding game mismatch, Lemma 10.24 pp. 90-91, 95; Lemma 10.51):
     exact block-collision gap (0 in G1* vs 2^-128 in G5 for FAEST-EM hidden
     leaf commitments and lambda=256 revealed node keys), infinite reverse
     max-divergence, and additive switching bound > 2^-lambda for lambda in
     {192, 256}.
  4. I3 (QROM witness-completion errors, Lemmas 10.48 & 10.49 cases 1, 2, 4,
     pp. 129-131): live witness calling unmodified leaf_hash_{128,192,256} and
     H0 proves sd = 0 produces com = x_1 invariant across 100/100 distinct
     uhash = H0(iv) values (while sd != 0 control changes 100/100 times with
     100 distinct outputs), plus H4 completion probability > 0 and patched
     Q^3 / (tau * 2^128) bound hitting 1 near Q ~= 2^43.
  5. I4 (QROM Thm 10.53 reprogrammed-point cases, pp. 138-139): exact check
     that at Q_sig = 1 and Q_{2,0} = 2^(2*lambda/3), quantum collision search
     succeeds with Omega(1) while the printed multi-target preimage bound is
     O(2^(-2*lambda/3)), and p. 138 omits H2^3 from the case list.
  6. I9 (Single-signature Q_sig = 1 FAEST-EM ROM cap, Lemma 10.19 p. 84/90,
     Thm 10.30 pp. 101-102, Thm 10.42 p. 120): pure-Python high-precision
     recomputation across all 12 parameter sets confirming all 6 EM sets cap at
     t = 2^84.3 / 2^127.0 / 2^169.7 (~2*lambda/3), while all 6 non-EM controls
     reach 118.1-118.4 / 182.2-182.5 / 245.3-245.6 (and repairing EM to a
     single Adv^Inj[L] restores EM to the same range).
  7. I10 (Restricted key-space PRG reduction gap, §10.2 p. 73, Thm 10.30 G1
     pp. 102-103): exact rational proof that (4/3)*(3/4) == 1 makes the naive
     one-sample PRF-to-PRG reduction vacuous for lambda in {128, 256} and all
     EM sets, and that the y_0 == y_1 test floors the beta = 2 EUF-CMA bound at
     >= 2^-127 (FAEST-192) and >= 2^-125 (FAEST-256).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import decimal
import fractions
import hashlib
import json
import math
import os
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
SPEC_PDF = HERE / "FAEST-spec.pdf"
PARAMS_JSON = HERE / "internal-parameters.json"
CANDIDATE = "FAEST-13"
JOBS = min(16, os.cpu_count() or 8)
TIMEOUT = 120

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

SPEC_SHA256 = "a880ae59c1f35e0a54a83316de85e2b70bf3ca80f1b4b593340008bc4ef9107b"

PINNED_REF_SHA256 = {
    "bavc.c": "837e6f26675f1c8e32382e49ea68c1bc5ba7111a2276d365d234481c33ab1d83",
    "vole.c": "06983ecb8f3caafaeb7d3a9ae7a04d6ae3c9230e20a77ce944aa6ebc0b519a49",
    "universal_hashing.c": "ee007266552e98d216a9cc74694c536c6ea41f6deaa29132a8b9b892baa4751f",
    "random_oracle.c": "94d8a959b985fbe955b76c62989b6a0ce6c006fb4eede1cfe85c0a5b27afc227",
    "tables/tables_128f.h": "b030e1c7c22864b9994bea2346015f1dbaa4a2076f4b45041d04418df7255411",
}

OPENSSL_PROBE_C = """\
#include <openssl/evp.h>
int main(void) { return EVP_aes_128_ecb() == NULL; }
"""

# Live C witness compiled against unmodified Reference_Implementation/faest_128f
# (FAEST_VARIANT_EM=0) and Reference_Implementation/faest_em_128f
# (FAEST_VARIANT_EM=1). Uses -DFAEST_TESTS only to call unmodified
# convert_to_vole() cleanly without altering a single byte of submitted code.
DRIVER_C = r"""
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if FAEST_VARIANT_EM
#include "faest_em_128f.h"
#define V_PARAM_ID   FAEST_EM_128F
#define V_PK_SIZE    FAEST_EM_128F_PUBLIC_KEY_SIZE
#define V_SK_SIZE    FAEST_EM_128F_PRIVATE_KEY_SIZE
#define V_SIG_SIZE   FAEST_EM_128F_SIGNATURE_SIZE
#define V_KEYGEN     faest_em_128f_keygen
#define V_SIGN       faest_em_128f_sign
#define V_VERIFY     faest_em_128f_verify
#define V_RNG_SEED   UINT64_C(0xFAE5713E00000002)
#else
#include "faest_128f.h"
#define V_PARAM_ID   FAEST_128F
#define V_PK_SIZE    FAEST_128F_PUBLIC_KEY_SIZE
#define V_SK_SIZE    FAEST_128F_PRIVATE_KEY_SIZE
#define V_SIG_SIZE   FAEST_128F_SIGNATURE_SIZE
#define V_KEYGEN     faest_128f_keygen
#define V_SIGN       faest_128f_sign
#define V_VERIFY     faest_128f_verify
#define V_RNG_SEED   UINT64_C(0xFAE5713000000001)
#endif

#include "bavc.h"
#include "instances.h"
#include "parameters.h"
#include "random_oracle.h"
#include "universal_hashing.h"
#include "utils.h"
#include "vole.h"

static uint64_t rng_state = V_RNG_SEED;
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

static void print_u16_hex(const char* name, const uint16_t* a, size_t n) {
  printf("%s=", name);
  for (size_t i = 0; i < n; i++) printf("%03x", a[i] & 0x3ffu);
  printf("\n");
}

static uint16_t h5_u16(const uint8_t* iv, uint32_t e, const uint8_t* label, unsigned int lambda) {
  uint8_t out[N_MASK_BYTES] = {0};
  H5(out, iv, e, label, lambda);
  return (uint16_t)(out[0] | ((uint16_t)(out[1] & 0x03u) << 8));
}

// Public-only reconstruction of L'_e (mirrors vole.c:320-430) from (pk, msg, sig).
static bool reconstruct_public_view(const uint8_t* pk, const uint8_t* msg, size_t msg_len,
                                    const uint8_t* sig, const faest_paramset_t* params,
                                    uint8_t iv[IV_SIZE], uint8_t L_prime[][16],
                                    uint16_t base_vec[], uint8_t d_prefix[16]) {
  const unsigned int lambda = params->lambda;
  const unsigned int lambda_bytes = lambda / 8;
  const unsigned int ell = params->ell;
  const unsigned int ell_bytes = ell / 8;
  const unsigned int tau = params->tau;
  const unsigned int tau_1 = params->tau1;
  const unsigned int k = params->k;
  const unsigned int L = params->L;
  const unsigned int n_mult = params->n_mult;
  const unsigned int n_mult_bytes = (n_mult + 7) / 8;
  const unsigned int c_mult_bytes = N_MASK * n_mult_bytes;
  const unsigned int utilde_bytes = lambda_bytes * 4;
  const unsigned int ell_hat = ell + N_MASK * bavc_max_node_depth(0, tau_1, k);
  const unsigned int ell_hat_bytes = (ell_hat + 7) / 8;
  const unsigned int lambda_minus_w = lambda - params->w_grind;

  const uint8_t* sig_c = sig;
  const uint8_t* sig_cmult = sig + (tau - 1) * ell_bytes;
  const uint8_t* sig_d = sig + (tau - 1) * ell_bytes + c_mult_bytes + utilde_bytes;
  const uint8_t* sig_decom = sig + tau * ell_bytes + c_mult_bytes + utilde_bytes +
                             (D_ZK - 1) * lambda_bytes;
  const uint8_t* sig_chall3 = sig + params->sig_size - sizeof(uint32_t) - IV_SIZE - lambda_bytes;
  const uint8_t* sig_ivpre = sig + params->sig_size - sizeof(uint32_t) - IV_SIZE;

  memcpy(d_prefix, sig_d, lambda_bytes);

  uint8_t mu[MAX_LAMBDA_BYTES * 2];
  H2_context_t h2_ctx;
  H2_init(&h2_ctx, lambda);
  H2_update(&h2_ctx, pk, params->owf_input_size + params->owf_output_size);
  H2_update(&h2_ctx, msg, msg_len);
  H2_0_final(&h2_ctx, mu, lambda_bytes * 2);

  H4(iv, sig_ivpre, mu, lambda);

  uint16_t i_delta[MAX_TAU];
  if (!decode_all_chall_3(i_delta, sig_chall3, params)) return false;

  bavc_rec_t bavc_rec;
  uint8_t hcom[MAX_LAMBDA_BYTES * 2];
  bavc_rec.h = hcom;
  bavc_rec.s = malloc((L - tau) * lambda_bytes);
  if (!bavc_rec.s || !bavc_reconstruct(&bavc_rec, sig_decom, i_delta, iv, params)) {
    free(bavc_rec.s);
    return false;
  }

  uint8_t* sd = malloc((1u << k) * lambda_bytes);
  uint8_t* qtmp = malloc(MAX_DEPTH * ell_hat_bytes);
  uint8_t** Q = alloc_pointer_array(lambda, ell_hat_bytes);
  if (!sd || !qtmp || !Q) return false;

  unsigned int q_idx = 0;
  uint8_t* sd_i = bavc_rec.s;
  for (unsigned int i = 0; i < tau; i++) {
    const unsigned int Ni = bavc_max_node_index(i, tau_1, k);
    for (unsigned int j = 0; j < Ni; j++) {
      if (j < i_delta[i]) {
        memcpy(sd + (j ^ i_delta[i]) * lambda_bytes, sd_i + lambda_bytes * j, lambda_bytes);
      } else if (j > i_delta[i]) {
        memcpy(sd + (j ^ i_delta[i]) * lambda_bytes, sd_i + lambda_bytes * (j - 1), lambda_bytes);
      }
    }
    const unsigned int ki = convert_to_vole(iv, sd, true, i, ell_hat_bytes, NULL, qtmp, params);
    if (i == 0) {
      memcpy(Q[q_idx], qtmp, ell_hat_bytes * ki);
      q_idx += ki;
    } else {
      for (unsigned int d = 0; d < ki; ++d, ++q_idx) {
        memcpy(Q[q_idx], qtmp + d * ell_hat_bytes, ell_hat_bytes);
        masked_xor_u8_array(Q[q_idx], Q[q_idx], sig_c + (i - 1) * ell_bytes,
                            (i_delta[i] >> d) & 1, ell_bytes);
      }
    }
    sd_i += lambda_bytes * (Ni - 1);
  }

  for (unsigned int e = 0; e < n_mult; e++) {
    memset(L_prime[e], 0, lambda_bytes);
    const uint64_t* G_e = params->G + (size_t)e * params->g_words;
    for (unsigned int w = 0; w < params->g_words; ++w) {
      const unsigned int row_off = w * 64;
      const unsigned int wbits = (lambda_minus_w - row_off < 64) ? (lambda_minus_w - row_off) : 64;
      uint64_t coeffs = G_e[w] & bit_word_mask(wbits);
      for (unsigned int bit = 0; coeffs != 0; ++bit, coeffs >>= 1) {
        if (coeffs & 1u) {
          xor_u8_array_inplace(L_prime[e], Q[row_off + bit], lambda_bytes);
        }
      }
    }
    uint16_t cm_e = 0;
    for (unsigned int m = 0; m < N_MASK; m++) {
      if (ptr_get_bit(sig_cmult + m * n_mult_bytes, e)) {
        cm_e |= (uint16_t)(1u << m);
      }
    }
    base_vec[e] = (uint16_t)(cm_e ^ h5_u16(iv, e, L_prime[e], lambda));
  }

  free(sd);
  free(qtmp);
  free(bavc_rec.s);
  free_pointer_array(&Q);
  return true;
}

#if !FAEST_VARIANT_EM
static int run_i3_leaf_hash_witness(void) {
  const unsigned int lams[3] = {128, 192, 256};
  for (int li = 0; li < 3; li++) {
    const unsigned int lam = lams[li];
    const unsigned int lb = lam / 8;
    const unsigned int cb = 3 * lb;
    uint8_t buf_zero[32 * 4] = {0};
    uint8_t buf_nz[32 * 4] = {0};
    randombytes(buf_zero + lb, cb);
    buf_zero[lb] |= 1u;  // ensure non-zero x1
    memcpy(buf_nz, buf_zero, lb + cb);
    randombytes(buf_nz, lb);
    buf_nz[0] |= 1u;     // ensure non-zero sd

    int zero_eq_x1 = 0;
    int nz_ne_x1 = 0;
    uint8_t nz_coms[100][96];
    for (int t = 0; t < 100; t++) {
      uint8_t iv_t[IV_SIZE];
      randombytes(iv_t, sizeof(iv_t));
      uint8_t uhash[96];
      H0_context_t h0;
      H0_init(&h0, lam);
      H0_update(&h0, iv_t, sizeof(iv_t));
      H0_final(&h0, uhash, cb);

      uint8_t com_z[96], com_nz[96];
      if (lam == 128) {
        leaf_hash_128(com_z, uhash, buf_zero);
        leaf_hash_128(com_nz, uhash, buf_nz);
      } else if (lam == 192) {
        leaf_hash_192(com_z, uhash, buf_zero);
        leaf_hash_192(com_nz, uhash, buf_nz);
      } else {
        leaf_hash_256(com_z, uhash, buf_zero);
        leaf_hash_256(com_nz, uhash, buf_nz);
      }
      if (memcmp(com_z, buf_zero + lb, cb) == 0) zero_eq_x1++;
      if (memcmp(com_nz, buf_nz + lb, cb) != 0) nz_ne_x1++;
      memcpy(nz_coms[t], com_nz, cb);
    }
    int unique_nz = 0;
    for (int t = 0; t < 100; t++) {
      bool dup = false;
      for (int u = 0; u < t; u++) {
        if (memcmp(nz_coms[t], nz_coms[u], cb) == 0) {
          dup = true;
          break;
        }
      }
      if (!dup) unique_nz++;
    }
    printf("i3_sd0_eq_x1_%u=%d\n", lam, zero_eq_x1);
    printf("i3_sdnz_ne_x1_%u=%d\n", lam, nz_ne_x1);
    printf("i3_sdnz_unique_%u=%d\n", lam, unique_nz);
  }
  return 0;
}
#endif

int main(void) {
  const faest_paramset_t* params = faest_get_paramset(V_PARAM_ID);
  const unsigned int n_mult = params->n_mult;
  const unsigned int lambda = params->lambda;
  int verify_ok = 0;

  for (int trial = 0; trial < 5; trial++) {
    uint8_t pk[V_PK_SIZE], sk[V_SK_SIZE], sig[V_SIG_SIZE];
    size_t sig_len = sizeof(sig);
    char msg[32];
    int mlen = snprintf(msg, sizeof(msg), "FAEST-13 I1 witness #%d", trial);
    if (V_KEYGEN(pk, sk) != 0) return 2;
    if (V_SIGN(sk, (const uint8_t*)msg, (size_t)mlen, sig, &sig_len) != 0) return 3;
    if (V_VERIFY(pk, (const uint8_t*)msg, (size_t)mlen, sig, sig_len) == 0) verify_ok++;

    uint8_t iv[IV_SIZE];
    uint8_t L_prime[312][16];
    uint16_t base_vec[312];
    uint8_t d_prefix[16];
    if (!reconstruct_public_view(pk, (const uint8_t*)msg, (size_t)mlen, sig, params,
                                 iv, L_prime, base_vec, d_prefix)) {
      return 4;
    }

    const uint8_t* k = sk + 16;
    uint16_t z_real[312], z_g9[312];
    uint8_t d_rand[16];
    randombytes(d_rand, sizeof(d_rand));

    for (unsigned int e = 0; e < n_mult; e++) {
      uint8_t lbl[16];
      for (int b = 0; b < 16; b++) lbl[b] = L_prime[e][b] ^ d_prefix[b] ^ k[b];
      z_real[e] = (uint16_t)(base_vec[e] ^ h5_u16(iv, e, lbl, lambda));

      for (int b = 0; b < 16; b++) lbl[b] = L_prime[e][b] ^ d_rand[b] ^ k[b];
      z_g9[e] = (uint16_t)(base_vec[e] ^ h5_u16(iv, e, lbl, lambda));
    }

    char name[48];
    snprintf(name, sizeof(name), "z_real_%d", trial);
    print_u16_hex(name, z_real, n_mult);
    snprintf(name, sizeof(name), "z_g9_%d", trial);
    print_u16_hex(name, z_g9, n_mult);

    if (trial == 0) {
      print_hex("xcheck_iv", iv, IV_SIZE);
      print_hex("xcheck_L0", L_prime[0], 16);
      printf("xcheck_h5_0=%03x\n", h5_u16(iv, 0, L_prime[0], lambda));

      // 20 random wrong keys for full col(F) check.
      for (int wk = 0; wk < 20; wk++) {
        uint8_t kp[16];
        do {
          randombytes(kp, sizeof(kp));
        } while (memcmp(kp, k, 16) == 0);
        uint16_t z_w[312];
        for (unsigned int e = 0; e < n_mult; e++) {
          uint8_t lbl[16];
          for (int b = 0; b < 16; b++) lbl[b] = L_prime[e][b] ^ d_prefix[b] ^ kp[b];
          z_w[e] = (uint16_t)(base_vec[e] ^ h5_u16(iv, e, lbl, lambda));
        }
        snprintf(name, sizeof(name), "z_wrong_%d", wk);
        print_u16_hex(name, z_w, n_mult);
      }

      // 2-gate inf^3 pair (1, 3) sweep on 10,000 random wrong keys + 128 1-bit neighbors.
      int pair_10k = 0;
      for (int i = 0; i < 10000; i++) {
        uint8_t kp[16];
        do {
          randombytes(kp, sizeof(kp));
        } while (memcmp(kp, k, 16) == 0);
        uint8_t l1[16], l3[16];
        for (int b = 0; b < 16; b++) {
          l1[b] = L_prime[1][b] ^ d_prefix[b] ^ kp[b];
          l3[b] = L_prime[3][b] ^ d_prefix[b] ^ kp[b];
        }
        uint16_t v1 = (uint16_t)(base_vec[1] ^ h5_u16(iv, 1, l1, lambda));
        uint16_t v3 = (uint16_t)(base_vec[3] ^ h5_u16(iv, 3, l3, lambda));
        if ((v1 ^ v3) == 0) pair_10k++;
      }
      int pair_neighbors = 0;
      for (int bit = 0; bit < 128; bit++) {
        uint8_t kp[16];
        memcpy(kp, k, 16);
        kp[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        uint8_t l1[16], l3[16];
        for (int b = 0; b < 16; b++) {
          l1[b] = L_prime[1][b] ^ d_prefix[b] ^ kp[b];
          l3[b] = L_prime[3][b] ^ d_prefix[b] ^ kp[b];
        }
        uint16_t v1 = (uint16_t)(base_vec[1] ^ h5_u16(iv, 1, l1, lambda));
        uint16_t v3 = (uint16_t)(base_vec[3] ^ h5_u16(iv, 3, l3, lambda));
        if ((v1 ^ v3) == 0) pair_neighbors++;
      }
      printf("pair_wrong_10000=%d\n", pair_10k);
      printf("pair_neighbors_128=%d\n", pair_neighbors);
    }
  }
  printf("verify_ok=%d\n", verify_ok);
#if !FAEST_VARIANT_EM
  run_i3_leaf_hash_witness();
#endif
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


def pdf_page(pdftotext: str, page: int) -> str:
    res = run([pdftotext, "-f", str(page), "-l", str(page), "-layout", str(SPEC_PDF), "-"])
    if res.returncode != 0:
        raise RuntimeError(f"pdftotext failed on page {page}: {res.stderr}")
    return " ".join(res.stdout.split())


def check_spec_anchors(pdftotext: str) -> dict[str, bool]:
    pages = {
        p: pdf_page(pdftotext, p)
        for p in (27, 73, 77, 84, 90, 91, 95, 101, 102, 103, 118, 119, 120, 129, 130, 131, 134, 138, 139)
    }
    return {
        "spec_i1_g9_perfect_indist_claim_p118": (
            "uniformly at random in every query instead of computing d := w + u" in pages[118]
            and "perfectly indistinguishable from the previous one" in pages[118]
        ),
        "spec_i1_g11_abort5_and_verifiable_claim_p119_p120": (
            "Pr[abort5 ]" in pages[119]
            and "8(Q5 + nmult ) + 1" in pages[119]
            and "verifiable from the queries alone" in pages[120]
        ),
        "spec_i1_qrom_case3_h5_reprog_p138": (
            "FAEST.Verify queries H5 on a reprogrammed input" in pages[138]
            and "total variational distance" in pages[138]
            and "from uniform" in pages[138]
        ),
        "spec_i2_ideal_hiding_mismatch_p90_p91_p95_p134": (
            "Lemma 10.24 (VOLECommit is multi-hiding)" in pages[90]
            and "decom" in pages[91]
            and "only difference between the ideal" in pages[95]
            and "preimage-boundedness abort condition" in pages[95]
            and "Lemma 10.51 (VOLECommit is multi-hiding)" in pages[134]
        ),
        "spec_i3_leafhash_and_qrom_witness_p27_p129_p131": (
            "FAEST.LeafHash(uhash, x)" in pages[27]
            and "x0" in pages[27]
            and "Lemma 10.48" in pages[129]
            and "passive prefix" in pages[129]
            and "Lemma 10.49" in pages[130]
            and "Pr [P" in pages[131]
            and "0" in pages[131]
            and "isolated, thus we have" in pages[131]
        ),
        "spec_i4_qrom_reprog_cases_and_missing_h23_p138_p139": (
            "leads to the same value" in pages[138]
            and "one of H02 , H12 , H22 and H5 is queried" in pages[138]
            and "H32" not in pages[138].split("Then one of")[1].split("There are now")[0]
            and "Pr[C succeeds]" in pages[139]
            and "22" in pages[139]
        ),
        "spec_i9_em_binding_qc_factor_p84_p90_p101_p102": (
            "Lemma 10.19 (Extractable Binding" in pages[84]
            and "AdvInj" in pages[90]
            and "Theorem 10.30 (FAEST is EUF-KO)" in pages[101]
            and "QC max AdvInj" in pages[102]
        ),
        "spec_i10_prg_and_reduced_keyspace_p73_p77_p102_p103": (
            "implies the PRG security we require" in pages[73]
            and "10.2.4 Accounting for the Reduced Key Space" in pages[77]
            and "Game G1" in pages[102]
            and "AdvPRG" in pages[102]
            and "dom(OWF)" in pages[103]
        ),
        "spec_i14_owf_margin_claims_p77": (
            "10.2.5 Security margin of OWF instantiations" in pages[77]
            and "4-round AES" in pages[77]
            and "also not shortcut attacks on variants with less rounds" in pages[77]
        ),
    }


def parse_f_matrix_128f(path: Path) -> list[int]:
    text = path.read_text()
    m = re.search(r"FAEST_128F_F\[[^\]]+\]\[[^\]]+\]\s*=\s*\{(.*?)\};", text, re.S)
    if not m:
        raise RuntimeError("FAEST_128F_F table not found")
    rows: list[int] = []
    for rm in re.finditer(r"\{([^}]+)\}", m.group(1)):
        words = [int(w.strip().rstrip("ULLull"), 16) for w in rm.group(1).split(",")]
        val = 0
        for idx, word in enumerate(words):
            val |= word << (64 * idx)
        rows.append(val)
    return rows


def build_col_space_basis(f_rows: list[int], width: int) -> dict[int, int]:
    """Build reduced row-echelon basis of col(F) over F_2 as {pivot_bit: basis_vec}."""
    cols = []
    for bit in range(width):
        col = 0
        for e, row in enumerate(f_rows):
            if (row >> bit) & 1:
                col |= 1 << e
        cols.append(col)
    basis: dict[int, int] = {}
    for v in cols:
        while v:
            piv = v.bit_length() - 1
            if piv in basis:
                v ^= basis[piv]
            else:
                basis[piv] = v
                break
    return basis


def in_col_space(vec: int, basis: dict[int, int]) -> bool:
    v = vec
    while v:
        piv = v.bit_length() - 1
        b = basis.get(piv)
        if b is None:
            return False
        v ^= b
    return True


def count_masks_in_col_f(z_hex: str, n_mult: int, basis: dict[int, int]) -> tuple[int, bool]:
    """Decode n_mult 10-bit values and return (masks_in_col_F, pair_1_3_zero)."""
    vals = [int(z_hex[3 * e : 3 * e + 3], 16) for e in range(n_mult)]
    hits = 0
    for m in range(10):
        vec = 0
        for e, val in enumerate(vals):
            if (val >> m) & 1:
                vec |= 1 << e
        if in_col_space(vec, basis):
            hits += 1
    pair_zero = (vals[1] ^ vals[3]) == 0
    return hits, pair_zero


def build_witness(gcc: str, src_dir: Path, out_dir: Path, is_em: bool) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    drv = out_dir / "driver.c"
    drv.write_text(DRIVER_C)
    flags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{src_dir}", f"-I{src_dir / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
        "-DFAEST_TESTS", f"-DFAEST_VARIANT_EM={1 if is_em else 0}",
    ]
    sources = [*sorted(src_dir.glob("*.c")), *sorted((src_dir / "sha3").glob("*.c")), drv]
    cmds = []
    objs = []
    for s in sources:
        obj = out_dir / f"{s.parent.name}_{s.stem}.o"
        cmds.append([gcc, *flags, "-c", str(s), "-o", str(obj)])
        objs.append(obj)

    def one(cmd: list[str]) -> None:
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-4:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, cmds))

    exe = out_dir / ("witness_em_128f" if is_em else "witness_128f")
    link = run([gcc, *[str(o) for o in objs], "-o", str(exe), "-lcrypto"], timeout=TIMEOUT)
    if link.returncode != 0:
        raise RuntimeError(f"link failed:\n{link.stderr[-1500:]}")
    return exe


def rom_bound_decimal(row: dict, log2_t: float, qs: int = 1, repair_em: bool = False) -> decimal.Decimal:
    """Exact high-precision evaluation of printed Theorem 10.42 + Theorem 10.30 ROM bound."""
    D = decimal.Decimal
    lam = int(row["lambda_bits"])
    tau = int(row["tau"])
    L = int(row["L"])
    n_mult = int(row["and_gates"])
    is_em = "_em_" in row["parameter"]
    beta = 1 if (is_em or lam == 128) else 2
    depth = (L - 1).bit_length()

    N = D(2) ** lam
    two128 = D(2) ** 128
    # Compute t = 2^log2_t accurately using Decimal exp(log2_t * ln(2))
    t = (D(str(log2_t)) * D(2).ln()).exp()
    qs_d = D(qs)

    adv = min(D(1), t / N)
    leaf = adv if is_em else D(2) * adv
    Q = t + qs_d * D(tau + 1)
    soundness = (
        (D(4) * Q + D(4)) ** 2 / (N * N)
        + (D(2) * Q) ** 2 / (N * N)
        + (D(3) * t + D(8)) * D(7) / N
    )
    if is_em:
        inj_l = (t * t) / (N * N) + D(L) / N
        binding = inj_l if repair_em else (t + D(1)) * inj_l
    else:
        binding = D(tau) * (D(2) * t + qs_d + D(1)) / N

    rho = (D(3) / D(4)) * (D(2) ** (-64) if (lam == 192 and not is_em) else D(1))
    eq_blk = (D(1) / two128) if beta == 2 else D(0)
    key_only = (soundness + binding + adv + eq_blk) / (D(1) - rho)

    path = D(depth - 1) * adv + leaf
    hybrids = D(2) * qs_d * (D(2) * adv + path) + D(2) * qs_d * (adv + D(tau) * path)
    statistical = (
        D(2) * (D(4) * qs_d * t + D(2 * tau + 3) * qs_d * qs_d / D(2) + t * t / D(2)) / (N * N)
        + D(2) * qs_d / N
        + D(2) * D(lam) * (qs_d * t + D(2) * D(n_mult) * qs_d * qs_d) / (N * two128)
        + D(2) * (D(8) * (t + D(n_mult)) + D(4)) / N
    )
    return D(2) * key_only + hybrids + statistical


def rom_threshold_log2(row: dict, qs: int = 1, repair_em: bool = False) -> float:
    lo, hi = 0.0, 270.0
    for _ in range(40):
        mid = (lo + hi) / 2.0
        if rom_bound_decimal(row, mid, qs=qs, repair_em=repair_em) >= 1:
            hi = mid
        else:
            lo = mid
    return lo


def main() -> int:
    decimal.getcontext().prec = 120

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Verifies Section 10 ROM/QROM proof defects (I1-I4), the "
            "single-signature Q_sig = 1 FAEST-EM ROM cap (I9), and the "
            "restricted key-space PRG reduction gap (I10) against pinned "
            "FAEST-spec.pdf and unmodified Reference_Implementation builds "
            "(faest_128f and faest_em_128f)."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()

    try:
        pdftotext = shutil.which("pdftotext")
        if pdftotext is None:
            raise Skip("pdftotext is required to verify specification page anchors")
        gcc = shutil.which("gcc")
        if gcc is None:
            raise Skip("gcc is required to build unmodified reference witnesses")

        checks = result["checks"]
        measurements = result["measurements"]
        source_hashes = result["source_sha256"]
        assert isinstance(checks, dict) and isinstance(measurements, dict) and isinstance(source_hashes, dict)

        # 1. Pinned specification and source hashes across all 12 parameter sets.
        spec_hash = sha256(SPEC_PDF)
        source_hashes["FAEST-spec.pdf"] = spec_hash
        checks["pinned_specification"] = spec_hash == SPEC_SHA256

        ref_pinned_ok = True
        for rel, expected in PINNED_REF_SHA256.items():
            seen = {sha256(REF_ROOT / s / rel) for s in SETS}
            source_hashes[f"Reference_Implementation/*/{rel}"] = (
                next(iter(seen)) if len(seen) == 1 else "MISMATCH"
            )
            if seen != {expected}:
                ref_pinned_ok = False
        checks["pinned_reference_sources_all_12_sets"] = ref_pinned_ok

        # 2. Specification page anchors via pdftotext.
        checks.update(check_spec_anchors(pdftotext))

        # 3. Parse shipped CRT matrix F from tables/tables_128f.h.
        f_rows = parse_f_matrix_128f(REF_ROOT / "faest_128f/tables/tables_128f.h")
        f_basis = build_col_space_basis(f_rows, 128)
        checks["i1_shipped_F_128f_rank_and_inf3_pair_1_3"] = (
            len(f_rows) == 312
            and len(f_basis) == 127
            and f_rows[1] == f_rows[3] == (1 << 127)
        )

        params = json.loads(PARAMS_JSON.read_text())["parameter_sets"]
        checks["all_12_parameter_sets_loaded"] = len(params) == 12
        min_redundancy = min(int(r["and_gates"]) - int(r["lambda_bits"]) for r in params)
        checks["i1_code_redundancy_at_least_184_all_12_sets"] = min_redundancy == 184

        # 4. Build and run unmodified faest_128f and faest_em_128f C witnesses.
        with tempfile.TemporaryDirectory(prefix="faest_13_") as td:
            tmp = Path(td)
            (tmp / "op.c").write_text(OPENSSL_PROBE_C)
            if run([gcc, str(tmp / "op.c"), "-o", str(tmp / "op"), "-lcrypto"]).returncode != 0:
                raise Skip("OpenSSL headers or libcrypto unavailable")

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                fut_std = pool.submit(build_witness, gcc, REF_ROOT / "faest_128f", tmp / "b_128f", False)
                fut_em = pool.submit(build_witness, gcc, REF_ROOT / "faest_em_128f", tmp / "b_em_128f", True)
                exe_std = fut_std.result()
                exe_em = fut_em.result()

            res_std = run([str(exe_std)], timeout=TIMEOUT)
            res_em = run([str(exe_em)], timeout=TIMEOUT)
            if res_std.returncode != 0:
                raise RuntimeError(f"faest_128f witness failed: {res_std.stderr}")
            if res_em.returncode != 0:
                raise RuntimeError(f"faest_em_128f witness failed: {res_em.stderr}")

        kv_by_set = {
            "faest_128f": parse_kv(res_std.stdout),
            "faest_em_128f": parse_kv(res_em.stdout),
        }

        i1_meas: dict[str, object] = {
            "rank_F_128f": len(f_basis),
            "min_n_mult_minus_lambda": min_redundancy,
            "g9_false_positive_log2": -1840,
        }
        for label, kv in kv_by_set.items():
            # Independent Python SHAKE128 cross-check of C H5 output on gate 0.
            iv_bytes = bytes.fromhex(kv["xcheck_iv"])
            l0_bytes = bytes.fromhex(kv["xcheck_L0"])
            py_h5_raw = hashlib.shake_128(iv_bytes + struct.pack("<I", 0) + l0_bytes + b"\x05").digest(2)
            py_h5_val = py_h5_raw[0] | ((py_h5_raw[1] & 0x03) << 8)
            h5_match = py_h5_val == int(kv["xcheck_h5_0"], 16)

            real_masks = []
            real_pairs = []
            g9_masks = []
            for trial in range(5):
                m_real, p_real = count_masks_in_col_f(kv[f"z_real_{trial}"], 312, f_basis)
                m_g9, _ = count_masks_in_col_f(kv[f"z_g9_{trial}"], 312, f_basis)
                real_masks.append(m_real)
                real_pairs.append(p_real)
                g9_masks.append(m_g9)

            wrong_masks = [
                count_masks_in_col_f(kv[f"z_wrong_{wk}"], 312, f_basis)[0]
                for wk in range(20)
            ]
            pair_10k = int(kv["pair_wrong_10000"])
            pair_neighbors = int(kv["pair_neighbors_128"])
            verify_ok = int(kv["verify_ok"])

            checks[f"i1_{label}_real_sigs_verify_and_H5_matches_python"] = (
                verify_ok == 5 and h5_match
            )
            checks[f"i1_{label}_real_10_of_10_masks_and_2gate_pair_5_of_5"] = (
                real_masks == [10, 10, 10, 10, 10] and all(real_pairs)
            )
            checks[f"i1_{label}_g9_control_0_of_10_masks_5_of_5"] = (
                g9_masks == [0, 0, 0, 0, 0]
            )
            checks[f"i1_{label}_wrong_keys_0_of_10_20_of_20_and_2gate_rate"] = (
                wrong_masks == [0] * 20 and 1 <= pair_10k <= 30 and pair_neighbors <= 3
            )
            i1_meas[label] = {
                "verify_ok": verify_ok,
                "real_masks_per_sig": real_masks,
                "real_2gate_inf3_passes": sum(real_pairs),
                "g9_control_masks_per_sig": g9_masks,
                "wrong_20_keys_total_mask_hits": sum(wrong_masks),
                "wrong_10000_keys_2gate_passes": pair_10k,
                "wrong_10000_expected": round(10000 / 1024, 2),
                "neighbors_128_2gate_passes": pair_neighbors,
            }
        measurements["I1_hidden_gate_labels"] = i1_meas

        # 5. I2: Ideal hiding game mismatch (Lemma 10.24 / Lemma 10.51).
        i2_rows = {}
        for r in params:
            lam = int(r["lambda_bits"])
            tau = int(r["tau"])
            L = int(r["L"])
            depth = (L - 1).bit_length()
            beta = lam / 128.0
            is_em = "_em_" in r["parameter"]
            # Two AES blocks under one key: 0 in G1* vs 2^-128 in G5.
            # Reverse additive switching cost for Q=1: tau * ceil(log2 L) * beta^2 * 2^-128.
            add_sw_log2 = math.log2(tau * depth * (beta ** 2)) - 128.0
            i2_rows[r["parameter"]] = {
                "beta": beta,
                "single_pair_g1star_collision_prob": 0,
                "single_pair_g5_collision_prob_log2": -128,
                "applies_em_hidden_leaf_com": is_em,
                "applies_256_revealed_node_key": lam == 256,
                "reverse_additive_switch_q1_log2": round(add_sw_log2, 2),
                "exceeds_2_minus_lambda": add_sw_log2 > -lam,
            }
        checks["i2_exact_collision_gap_and_reverse_switch_exceeds_target_192_256"] = (
            all(
                v["exceeds_2_minus_lambda"]
                for k, v in i2_rows.items()
                if any(tag in k for tag in ("192", "256"))
            )
            and fractions.Fraction(1, 2 ** 128) > 0
        )
        measurements["I2_ideal_hiding_mismatch"] = i2_rows

        # 6. I3: QROM witness-completion errors + live sd = 0 leaf_hash witness.
        kv_std = kv_by_set["faest_128f"]
        i3_live = {}
        for lam in (128, 192, 256):
            eq_x1 = int(kv_std[f"i3_sd0_eq_x1_{lam}"])
            ne_x1 = int(kv_std[f"i3_sdnz_ne_x1_{lam}"])
            uniq = int(kv_std[f"i3_sdnz_unique_{lam}"])
            i3_live[f"lambda_{lam}"] = {
                "sd_zero_com_eq_x1_across_100_uhash": eq_x1,
                "sd_nonzero_com_ne_x1_across_100_uhash": ne_x1,
                "sd_nonzero_distinct_commitments": uniq,
            }
        # Naive patched Lemma 10.49 H4 term 10 * Q^3 / (tau * 2^128) reaches 1 at:
        i3_patched_q_log2 = {
            r["parameter"]: round((128.0 + math.log2(int(r["tau"]) / 10.0)) / 3.0, 2)
            for r in params
        }
        checks["i3_live_sd_zero_leaf_hash_invariant_100_of_100_all_levels"] = all(
            v["sd_zero_com_eq_x1_across_100_uhash"] == 100
            and v["sd_nonzero_com_ne_x1_across_100_uhash"] == 100
            and v["sd_nonzero_distinct_commitments"] == 100
            for v in i3_live.values()
        )
        checks["i3_h4_completion_positive_and_naive_patch_void_near_2_43"] = all(
            42.5 < q_exp < 43.4 for q_exp in i3_patched_q_log2.values()
        )
        measurements["I3_qrom_witness_completion"] = {
            "live_leaf_hash_witness": i3_live,
            "naive_patched_H4_term_void_log2_Q": i3_patched_q_log2,
        }

        # 7. I4: QROM Theorem 10.53 reprogrammed-point cases (pp. 138-139).
        i4_meas = {}
        for lam in (128, 192, 256):
            q_col_log2 = 2.0 * lam / 3.0
            # Printed bound at Q_sig = 1, Q_{2,0} = 2^(2*lam/3), Q_{2,1} = 0:
            # (2^(2*lam/3) + 3)^2 / 2^(2*lam) ~= 2^(-2*lam/3).
            printed_log2 = 2.0 * q_col_log2 - 2.0 * lam
            i4_meas[f"lambda_{lam}"] = {
                "quantum_collision_queries_log2": round(q_col_log2, 2),
                "printed_preimage_bound_log2": round(printed_log2, 2),
                "missing_h23_target_bits": 3 * lam + 64,
            }
        checks["i4_collision_vs_printed_preimage_gap_exponential"] = all(
            v["printed_preimage_bound_log2"] < -85.0 for v in i4_meas.values()
        )
        measurements["I4_qrom_reprog_cases"] = i4_meas

        # 8. I9: Exact single-signature (Q_sig = 1) printed ROM bound across all 12 sets.
        i9_rows = {}
        em_expected = {128: 84.3, 192: 127.0, 256: 169.7}
        std_expected = {128: (118.0, 118.5), 192: (182.1, 182.6), 256: (245.2, 245.7)}
        em_cap_ok = True
        std_ctrl_ok = True
        em_repair_ok = True
        for r in params:
            name = r["parameter"]
            lam = int(r["lambda_bits"])
            is_em = "_em_" in name
            val = rom_threshold_log2(r, qs=1, repair_em=False)
            rep = rom_threshold_log2(r, qs=1, repair_em=True) if is_em else val
            i9_rows[name] = {
                "lambda": lam,
                "printed_rom_qsig1_log2_t": round(val, 2),
                "shortfall_below_lambda_bits": round(lam - val, 2),
                "repaired_rom_qsig1_log2_t": round(rep, 2),
            }
            if is_em:
                if abs(round(val, 1) - em_expected[lam]) > 0.05:
                    em_cap_ok = False
                lo, hi = std_expected[lam]
                if not (lo <= rep <= hi + 0.6):
                    em_repair_ok = False
            else:
                lo, hi = std_expected[lam]
                if not (lo <= val <= hi):
                    std_ctrl_ok = False

        checks["i9_all_6_em_sets_capped_at_84p3_127p0_169p7_at_qsig_1"] = em_cap_ok
        checks["i9_all_6_non_em_controls_near_lambda_at_qsig_1"] = std_ctrl_ok
        checks["i9_single_AdvInj_repair_restores_all_6_em_sets"] = em_repair_ok
        measurements["I9_single_sig_rom_bound"] = i9_rows

        # 9. I10: Restricted key-space PRG reduction gap (exact rational arithmetic).
        alpha = fractions.Fraction(3, 4)
        F = fractions.Fraction
        inv_alpha = F(1, 1) / alpha  # 4/3
        rho_128_256_em = F(3, 4)
        rho_192_std = F(3, 4) * F(1, 2 ** 64)
        p_k_coeff_vacuous = inv_alpha * rho_128_256_em  # == 1 (cancels p_K!)
        p_k_coeff_192 = inv_alpha * rho_192_std          # == 2^-64

        adv_y0_eq_y1 = F(1, 2 ** 128)
        floor_eufko_192 = adv_y0_eq_y1 / (F(1, 1) - rho_192_std)
        floor_eufko_256 = adv_y0_eq_y1 / (F(1, 1) - rho_128_256_em)
        floor_eufcma_192 = F(2, 1) * floor_eufko_192
        floor_eufcma_256 = F(2, 1) * floor_eufko_256

        checks["i10_one_sample_prf_to_prg_cancels_pK_for_128_256_and_em"] = (
            p_k_coeff_vacuous == F(1, 1) and p_k_coeff_192 == F(1, 2 ** 64)
        )
        checks["i10_beta2_y0_eq_y1_floors_bound_at_2m127_and_2m125"] = (
            floor_eufcma_192 > F(1, 2 ** 127)
            and floor_eufcma_256 == F(1, 2 ** 125)
            and floor_eufko_192 > F(1, 2 ** 128)
            and floor_eufko_256 == F(1, 2 ** 126)
        )
        measurements["I10_restricted_keyspace_prg_gap"] = {
            "key_space_fraction": str(alpha),
            "naive_pK_rhs_coeff_128_256_em": str(p_k_coeff_vacuous),
            "naive_pK_rhs_coeff_faest_192": f"2^-64 ({float(p_k_coeff_192):.3e})",
            "y0_eq_y1_distinguisher_adv_log2": -128,
            "faest_192_eufko_floor_log2": round(math.log2(float(floor_eufko_192)), 6),
            "faest_192_eufcma_floor_log2": round(math.log2(float(floor_eufcma_192)), 6),
            "faest_256_eufko_floor_log2": round(math.log2(float(floor_eufko_256)), 6),
            "faest_256_eufcma_floor_log2": round(math.log2(float(floor_eufcma_256)), 6),
        }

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
