#!/usr/bin/env python3
"""FAEST-12: Figure 8.2 and reference unpacked-key signing accept unvalidated public keys (owf_output) and inconsistent structs, enabling fresh-rho key recovery.

Checks:
  1. Pinned SHA-256 hashes of FAEST-spec.pdf and Reference_Implementation
     sources (faest_impl.c, random_oracle.c, universal_hashing.c,
     faest_aes_128.c, faest_128f.{h,c}, faest_em_128f.{h,c}).
  2. Normative specification check via pdftotext on FAEST-spec.pdf pp. 64-65:
     Figure 8.2 FAEST.Sign(msg, sk, pk) accepts a separate public key pk = (x, y)
     without checking y = E_k(x) or constraint vanishing before passing pk into
     H_2^0, ExtendWitness, and ZK.OWFProve (even though Section 8.1 notes that
     concrete implementations store sk = (x || k) and can recompute pk).
  3. Source audit across all 12 Reference_Implementation directories:
     - faest_<set>.h exposes public fields (owf_input, owf_key, owf_output,
       witness) in faest_<set>_unpacked_private_key_t, with owf_output
       explicitly declassified (faest_declassify) as public data;
     - faest_<set>_unpacked_sign and faest_<set>_unpacked_sign_with_randomness
       forward all four fields to void faest_sign() and return 0 without
       checking y == E_k(x) or struct consistency;
     - faest_sign uses owf_key only in hash_r_iv (H_3), while zk_hash_128_7_update
       drops the degree-7 constraint residual (tmp[7]);
     - faest_<set>_sign / crypto_sign always recomputes owf_output in
       faest_<set>_unpack_private_key;
     - Additional_Implementations/{avx2,aarch64} expose no unpacked-key API.
  4. Retained FAEST-12 runtime checks on unmodified Reference_Implementation/faest_128f:
     - Honest control (unpacked == packed, verify == 0, open == 0, iv_pre == H3(sk1||mu)[16:32]);
     - Zeroed owf_key (rho=NULL): rc=0, valid sig, public iv_pre == H3(0^128||mu)[16:32];
     - Swapped owf_key (sk2, nonzero rho): rc=0, valid sig bound to sk2's owf_key;
     - Corrupted witness (1-bit flip in witness[3]): rc=0, non-verifying sig, first diff at d+3;
     - Cleared struct: rc=0, non-verifying sig;
     - Mutated owf_output (owf_output[0] ^= 1, fresh rho): rc=0, non-verifying sig;
     - Unmodified crypto_sign (faest_128f_sign / faest_em_128f_sign) control unaffected.
  5. Live mismatched-owf_output (y) full key recovery + fresh-message forgery
     WITH FRESH RANDOM rho ON EVERY CALL against unmodified Round 3 Reference_Implementation
     (strictly process-isolated: attacker process receives ONLY (pk, msg, invalid sigs),
     NEVER the secret key):
     - faest_128f (32 fresh-rho calls, 2 per byte with delta in {1, 2}):
       offline H_2^3 search (<= 127 hashes/call) uniquely recovers every last-round
       S-box output byte a, full last AES-128 round key a XOR y, inverts the AES-128
       key schedule to exact k, signs a fresh message using ONLY (pk, recovered_k)
       via unmodified faest_128f_sign, and passes BOTH faest_128f_verify == 0 and
       crypto_sign_open == 0.
     - faest_em_128f (5 fresh-rho calls, 3 bytes per call with delta = 1):
       5-thread C helper runs offline H_2^3 search (~2^22 SHAKE-128 calls) and
       batched OpenSSL AES-128-ECB candidate filter (~2^23 keys) from ONLY
       (pk, msg, 5 invalid sigs), recovers exact k, signs a fresh message via
       unmodified faest_em_128f_sign, and passes BOTH faest_em_128f_verify == 0
       and crypto_sign_open == 0.
  6. Repaired consistency-check controls (faest_128f and faest_em_128f):
     honest unpacked struct produces the byte-identical valid signature, while
     mutated owf_output, zeroed owf_key, swapped owf_key, corrupted witness,
     and cleared struct all return -1 (zero signatures released, zero recovery).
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
CANDIDATE = "FAEST-12"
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
    "Reference_Implementation/*/random_oracle.c":
        "94d8a959b985fbe955b76c62989b6a0ce6c006fb4eede1cfe85c0a5b27afc227",
    "Reference_Implementation/*/universal_hashing.c":
        "ee007266552e98d216a9cc74694c536c6ea41f6deaa29132a8b9b892baa4751f",
    "Reference_Implementation/*/faest_aes_128.c":
        "71f7db11bf83dd44d9dac7c445a9a06140895cbc0c455a2946a80e40e57707fe",
    "Reference_Implementation/faest_128f/faest_128f.h":
        "00c33a851dcd81cc736552d10b6fc494e601c3da74aea756a2f25c3f5c49e4c6",
    "Reference_Implementation/faest_128f/faest_128f.c":
        "65e29537bf587a46ff35f1392f29729655a0ddb611a246f635f50829e2fd4880",
    "Reference_Implementation/faest_em_128f/faest_em_128f.h":
        "296def2070baedf4ddc3ff4a4473ff8bbb95b236595e933e7fb91890fc6568c2",
    "Reference_Implementation/faest_em_128f/faest_em_128f.c":
        "ff26bb6569a20440c799589d21cfeb74986127c2e6758b94187deca36f6aa2bf",
}

OPENSSL_PROBE_C = """\
#include <openssl/evp.h>
int main(void) { return EVP_aes_128_ecb() == NULL; }
"""


def make_repaired_snippet(set_name: str) -> tuple[str, str]:
    upper = set_name.upper()
    old = f"""\
  const faest_paramset_t* params = faest_get_paramset({upper});
  faest_sign(signature, message, message_len, sk->owf_key, sk->owf_input, sk->owf_output, sk->witness, rho, rho_len, params);
  *signature_len = {upper}_SIGNATURE_SIZE;

  return 0;"""
    new = f"""\
  if ((ptr_get_bit(sk->owf_key, 0) & ptr_get_bit(sk->owf_key, 1)) != 0) {{
    return -1;
  }}
  uint8_t packed_sk[{upper}_PRIVATE_KEY_SIZE];
  memcpy(SK_INPUT(packed_sk), sk->owf_input, sizeof(sk->owf_input));
  memcpy(SK_KEY(packed_sk), sk->owf_key, sizeof(sk->owf_key));
  {set_name}_unpacked_private_key_t expected;
  int chk = {set_name}_unpack_private_key(&expected, packed_sk);
  faest_explicit_bzero(packed_sk, sizeof(packed_sk));
  int mismatch = (chk != 0) || (faest_timingsafe_bcmp(&expected, sk, sizeof(expected)) != 0);
  {set_name}_clear_unpacked_private_key(&expected);
  if (mismatch) {{
    return -1;
  }}

  const faest_paramset_t* params = faest_get_paramset({upper});
  faest_sign(signature, message, message_len, sk->owf_key, sk->owf_input, sk->owf_output, sk->witness, rho, rho_len, params);
  *signature_len = {upper}_SIGNATURE_SIZE;

  return 0;"""
    return old, new


DRIVER_BASIC_128F_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "faest_128f.h"
#include "instances.h"

static uint64_t rng_state = UINT64_C(0xFAE5701200000001);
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

int main(void) {
  uint8_t pk1[FAEST_128F_PUBLIC_KEY_SIZE], sk1[FAEST_128F_PRIVATE_KEY_SIZE];
  uint8_t pk2[FAEST_128F_PUBLIC_KEY_SIZE], sk2[FAEST_128F_PRIVATE_KEY_SIZE];
  if (faest_128f_keygen(pk1, sk1) != 0) return 2;
  if (faest_128f_keygen(pk2, sk2) != 0) return 3;

  const uint8_t msg[] = "FAEST-12 unpacked API consistency test";
  const size_t ml = sizeof(msg) - 1;
  const uint8_t rho[16] = {
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
    0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f
  };

  const faest_paramset_t* p = faest_get_paramset(FAEST_128F);
  const size_t ell_bytes = p->ell / 8;
  const size_t d_offset = (p->tau - 1) * ell_bytes + 10 * ((p->n_mult + 7) / 8) + 4 * (p->lambda / 8);
  const size_t iv_pre_offset = FAEST_128F_SIGNATURE_SIZE - sizeof(uint32_t) - 16;
  printf("d_offset=%zu\niv_pre_offset=%zu\nsig_size=%d\n",
         d_offset, iv_pre_offset, FAEST_128F_SIGNATURE_SIZE);

  faest_128f_unpacked_private_key_t hon, u;
  if (faest_128f_unpack_private_key(&hon, sk1) != 0) return 4;
  int hon_consistent =
      memcmp(hon.owf_key, hon.witness, 16) == 0 &&
      memcmp(hon.owf_input, pk1, 16) == 0 &&
      memcmp(hon.owf_output, pk1 + 16, 16) == 0;
  printf("hon_consistent=%d\n", hon_consistent);

  uint8_t sig_hon[FAEST_128F_SIGNATURE_SIZE];
  uint8_t sig_packed[FAEST_128F_SIGNATURE_SIZE];
  uint8_t sig_zero[FAEST_128F_SIGNATURE_SIZE];
  uint8_t sig_swap[FAEST_128F_SIGNATURE_SIZE];
  uint8_t sig_wit[FAEST_128F_SIGNATURE_SIZE];
  uint8_t sig_clr[FAEST_128F_SIGNATURE_SIZE];
  uint8_t sig_muty[FAEST_128F_SIGNATURE_SIZE];
  size_t sl = 0;

  /* Control: honest unpacked vs packed sign (deterministic rho=NULL,0). */
  sl = sizeof(sig_hon);
  int hon_rc = faest_128f_unpacked_sign_with_randomness(&hon, msg, ml, NULL, 0, sig_hon, &sl);
  size_t slp = sizeof(sig_packed);
  int packed_rc = faest_128f_sign_with_randomness(sk1, msg, ml, NULL, 0, sig_packed, &slp);
  int hon_ver = (hon_rc == 0) ? faest_128f_verify(pk1, msg, ml, sig_hon, sl) : -99;
  int hon_open = (hon_rc == 0) ? check_open(pk1, msg, ml, sig_hon, sl) : -99;
  int hon_eq_packed = (hon_rc == 0 && packed_rc == 0 && sl == slp && memcmp(sig_hon, sig_packed, sl) == 0);
  printf("hon_rc=%d\nhon_ver=%d\nhon_open=%d\nhon_eq_packed=%d\n",
         hon_rc, hon_ver, hon_open, hon_eq_packed);

  /* Control: unmodified NIST crypto_sign (recomputes owf_output from sk). */
  unsigned char sm_cs[sizeof(msg) + FAEST_128F_SIGNATURE_SIZE];
  unsigned long long smlen_cs = 0;
  int cs_rc = crypto_sign(sm_cs, &smlen_cs, msg, ml, sk1);
  unsigned char out_cs[sizeof(msg) + FAEST_128F_SIGNATURE_SIZE];
  unsigned long long outlen_cs = 0;
  int cs_open = (cs_rc == 0) ? crypto_sign_open(out_cs, &outlen_cs, sm_cs, smlen_cs, pk1) : -99;
  int cs_msg_ok = (cs_open == 0 && outlen_cs == ml && memcmp(out_cs, msg, ml) == 0);
  printf("cs_rc=%d\ncs_open=%d\ncs_msg_ok=%d\n", cs_rc, cs_open, cs_msg_ok);

  /* Case 1a: owf_key zeroed, witness/owf_input/owf_output intact, rho=NULL. */
  u = hon;
  memset(u.owf_key, 0, sizeof(u.owf_key));
  memset(sig_zero, 0xA5, sizeof(sig_zero));
  sl = sizeof(sig_zero);
  int zero_rc = faest_128f_unpacked_sign_with_randomness(&u, msg, ml, NULL, 0, sig_zero, &sl);
  int zero_ver = (zero_rc == 0) ? faest_128f_verify(pk1, msg, ml, sig_zero, sl) : -99;
  int zero_open = (zero_rc == 0) ? check_open(pk1, msg, ml, sig_zero, sl) : -99;
  printf("zero_rc=%d\nzero_ver=%d\nzero_open=%d\n", zero_rc, zero_ver, zero_open);

  /* Case 1b: owf_key swapped to sk2's owf_key, witness/owf_input/owf_output intact, rho supplied. */
  u = hon;
  memcpy(u.owf_key, sk2 + 16, 16);
  memset(sig_swap, 0xA5, sizeof(sig_swap));
  sl = sizeof(sig_swap);
  int swap_rc = faest_128f_unpacked_sign_with_randomness(&u, msg, ml, rho, sizeof(rho), sig_swap, &sl);
  int swap_ver = (swap_rc == 0) ? faest_128f_verify(pk1, msg, ml, sig_swap, sl) : -99;
  int swap_open = (swap_rc == 0) ? check_open(pk1, msg, ml, sig_swap, sl) : -99;
  printf("swap_rc=%d\nswap_ver=%d\nswap_open=%d\n", swap_rc, swap_ver, swap_open);

  /* Case 2: witness corrupted by 1 bit (witness[3] ^= 1), rho=NULL. */
  u = hon;
  u.witness[3] ^= 1;
  memset(sig_wit, 0xA5, sizeof(sig_wit));
  sl = sizeof(sig_wit);
  int wit_rc = faest_128f_unpacked_sign_with_randomness(&u, msg, ml, NULL, 0, sig_wit, &sl);
  int wit_ver = (wit_rc == 0) ? faest_128f_verify(pk1, msg, ml, sig_wit, sl) : -99;
  int wit_open = (wit_rc == 0) ? check_open(pk1, msg, ml, sig_wit, sl) : -99;
  int wit_first_diff = -1;
  int wit_diff_xor = 0;
  int wit_ivpre_eq_hon = 0;
  if (wit_rc == 0 && hon_rc == 0) {
    for (size_t i = 0; i < FAEST_128F_SIGNATURE_SIZE; i++) {
      if (sig_wit[i] != sig_hon[i]) {
        wit_first_diff = (int)i;
        wit_diff_xor = sig_wit[i] ^ sig_hon[i];
        break;
      }
    }
    wit_ivpre_eq_hon = (memcmp(sig_wit + iv_pre_offset, sig_hon + iv_pre_offset, 16) == 0);
  }
  printf("wit_rc=%d\nwit_ver=%d\nwit_open=%d\nwit_first_diff=%d\nwit_diff_xor=%d\nwit_ivpre_eq_hon=%d\n",
         wit_rc, wit_ver, wit_open, wit_first_diff, wit_diff_xor, wit_ivpre_eq_hon);

  /* Case 3: signing after faest_128f_clear_unpacked_private_key. */
  u = hon;
  faest_128f_clear_unpacked_private_key(&u);
  memset(sig_clr, 0xA5, sizeof(sig_clr));
  sl = sizeof(sig_clr);
  int clr_rc = faest_128f_unpacked_sign_with_randomness(&u, msg, ml, NULL, 0, sig_clr, &sl);
  int clr_ver = (clr_rc == 0) ? faest_128f_verify(pk1, msg, ml, sig_clr, sl) : -99;
  int clr_open = (clr_rc == 0) ? check_open(pk1, msg, ml, sig_clr, sl) : -99;
  printf("clr_rc=%d\nclr_ver=%d\nclr_open=%d\n", clr_rc, clr_ver, clr_open);

  /* Case 4: mutated owf_output (y[0] ^= 1) with fresh rho via faest_128f_unpacked_sign. */
  u = hon;
  u.owf_output[0] ^= 1;
  uint8_t wrong_pk[FAEST_128F_PUBLIC_KEY_SIZE];
  memcpy(wrong_pk, pk1, sizeof(wrong_pk));
  wrong_pk[16] ^= 1;
  memset(sig_muty, 0xA5, sizeof(sig_muty));
  sl = sizeof(sig_muty);
  int muty_rc = faest_128f_unpacked_sign(&u, msg, ml, sig_muty, &sl);
  int muty_ver_true = (muty_rc == 0) ? faest_128f_verify(pk1, msg, ml, sig_muty, sl) : -99;
  int muty_ver_wrong = (muty_rc == 0) ? faest_128f_verify(wrong_pk, msg, ml, sig_muty, sl) : -99;
  int muty_open_wrong = (muty_rc == 0) ? check_open(wrong_pk, msg, ml, sig_muty, sl) : -99;
  printf("muty_rc=%d\nmuty_ver_true=%d\nmuty_ver_wrong=%d\nmuty_open_wrong=%d\n",
         muty_rc, muty_ver_true, muty_ver_wrong, muty_open_wrong);

  print_hex("pk1", pk1, sizeof(pk1));
  print_hex("sk1_key", sk1 + 16, 16);
  print_hex("sk2_key", sk2 + 16, 16);
  print_hex("msg", msg, ml);
  print_hex("rho", rho, sizeof(rho));
  print_hex("hon_iv_pre", sig_hon + iv_pre_offset, 16);
  print_hex("zero_iv_pre", sig_zero + iv_pre_offset, 16);
  print_hex("swap_iv_pre", sig_swap + iv_pre_offset, 16);
  print_hex("sig_hon_head", sig_hon, 32);

  faest_128f_clear_unpacked_private_key(&hon);
  return 0;
}
"""

DRIVER_EM_CONTROL_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "faest_em_128f.h"

static uint64_t rng_state = UINT64_C(0xFAE57012E0000001);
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

int main(void) {
  uint8_t pk[FAEST_EM_128F_PUBLIC_KEY_SIZE], sk[FAEST_EM_128F_PRIVATE_KEY_SIZE];
  if (faest_em_128f_keygen(pk, sk) != 0) return 2;
  const uint8_t msg[] = "FAEST-12 EM-128f consistency control";
  const size_t ml = sizeof(msg) - 1;

  faest_em_128f_unpacked_private_key_t hon, u;
  if (faest_em_128f_unpack_private_key(&hon, sk) != 0) return 3;

  uint8_t sig_hon[FAEST_EM_128F_SIGNATURE_SIZE];
  uint8_t sig_muty[FAEST_EM_128F_SIGNATURE_SIZE];
  uint8_t sig_zero[FAEST_EM_128F_SIGNATURE_SIZE];
  uint8_t sig_wit[FAEST_EM_128F_SIGNATURE_SIZE];
  uint8_t sig_clr[FAEST_EM_128F_SIGNATURE_SIZE];
  size_t sl = sizeof(sig_hon);
  int hon_rc = faest_em_128f_unpacked_sign_with_randomness(&hon, msg, ml, NULL, 0, sig_hon, &sl);
  int hon_ver = (hon_rc == 0) ? faest_em_128f_verify(pk, msg, ml, sig_hon, sl) : -99;

  /* Unmodified crypto_sign control */
  unsigned char sm_cs[sizeof(msg) + FAEST_EM_128F_SIGNATURE_SIZE];
  unsigned long long smlen_cs = 0;
  int cs_rc = crypto_sign(sm_cs, &smlen_cs, msg, ml, sk);
  unsigned char out_cs[sizeof(msg) + FAEST_EM_128F_SIGNATURE_SIZE];
  unsigned long long outlen_cs = 0;
  int cs_open = (cs_rc == 0) ? crypto_sign_open(out_cs, &outlen_cs, sm_cs, smlen_cs, pk) : -99;
  int cs_msg_ok = (cs_open == 0 && outlen_cs == ml && memcmp(out_cs, msg, ml) == 0);

  /* Mutated 3-byte owf_output (attack query 0) */
  u = hon;
  u.owf_output[0] ^= 1;
  u.owf_output[1] ^= 1;
  u.owf_output[2] ^= 1;
  sl = sizeof(sig_muty);
  int muty_rc = faest_em_128f_unpacked_sign(&u, msg, ml, sig_muty, &sl);

  /* Zeroed owf_key */
  u = hon;
  memset(u.owf_key, 0, sizeof(u.owf_key));
  sl = sizeof(sig_zero);
  int zero_rc = faest_em_128f_unpacked_sign_with_randomness(&u, msg, ml, NULL, 0, sig_zero, &sl);

  /* Corrupted witness */
  u = hon;
  u.witness[3] ^= 1;
  sl = sizeof(sig_wit);
  int wit_rc = faest_em_128f_unpacked_sign_with_randomness(&u, msg, ml, NULL, 0, sig_wit, &sl);

  /* Cleared struct */
  u = hon;
  faest_em_128f_clear_unpacked_private_key(&u);
  sl = sizeof(sig_clr);
  int clr_rc = faest_em_128f_unpacked_sign_with_randomness(&u, msg, ml, NULL, 0, sig_clr, &sl);

  printf("hon_rc=%d\nhon_ver=%d\ncs_rc=%d\ncs_open=%d\ncs_msg_ok=%d\n",
         hon_rc, hon_ver, cs_rc, cs_open, cs_msg_ok);
  printf("muty_rc=%d\nzero_rc=%d\nwit_rc=%d\nclr_rc=%d\n",
         muty_rc, zero_rc, wit_rc, clr_rc);
  print_hex("sig_hon_head", sig_hon, 32);
  faest_em_128f_clear_unpacked_private_key(&hon);
  return 0;
}
"""

# Separate oracle process for faest_128f (32 fresh-rho mismatched-y queries).
# Writes ONLY (pk, msg, 32 invalid sigs) to the output file -- NEVER writes sk.
ORACLE_128F_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "faest_128f.h"

static uint64_t rng_state = UINT64_C(0xFAE57128F0001212);
static uint8_t last_rand[64];
static size_t last_rand_len = 0;

void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
  if (xlen <= sizeof(last_rand)) {
    memcpy(last_rand, x, (size_t)xlen);
    last_rand_len = (size_t)xlen;
  }
}

static void print_hex(const char* name, const uint8_t* p, size_t n) {
  printf("%s=", name);
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
  printf("\n");
}

int main(int argc, char** argv) {
  if (argc != 2) return 1;
  uint8_t pk[FAEST_128F_PUBLIC_KEY_SIZE], sk[FAEST_128F_PRIVATE_KEY_SIZE];
  if (faest_128f_keygen(pk, sk) != 0) return 2;

  faest_128f_unpacked_private_key_t hon;
  if (faest_128f_unpack_private_key(&hon, sk) != 0) return 3;

  const uint8_t msg[] = "FAEST-12 mismatched-y oracle message (faest_128f)";
  const uint32_t ml = (uint32_t)(sizeof(msg) - 1);

  FILE* fp = fopen(argv[1], "wb");
  if (!fp) return 4;
  if (fwrite(pk, 1, sizeof(pk), fp) != sizeof(pk)) return 5;
  if (fwrite(&ml, sizeof(ml), 1, fp) != 1) return 5;
  if (fwrite(msg, 1, ml, fp) != ml) return 5;

  uint8_t rhos[32][16];
  uint8_t ivpres[32][16];
  const size_t iv_pre_offset = FAEST_128F_SIGNATURE_SIZE - sizeof(uint32_t) - 16;
  int all_rc_zero = 1;
  int all_invalid_wrong = 1;
  int all_invalid_true = 1;

  for (unsigned int q = 0; q < 32; q++) {
    uint8_t byte_idx = (uint8_t)(q / 2);
    uint8_t delta = (uint8_t)((q % 2) + 1);

    faest_128f_unpacked_private_key_t u = hon;
    u.owf_output[byte_idx] ^= delta;

    uint8_t wrong_pk[FAEST_128F_PUBLIC_KEY_SIZE];
    memcpy(wrong_pk, pk, sizeof(wrong_pk));
    wrong_pk[16 + byte_idx] ^= delta;

    uint8_t sig[FAEST_128F_SIGNATURE_SIZE];
    size_t sl = sizeof(sig);
    last_rand_len = 0;
    /* Unmodified randomized unpacked signing: samples fresh 16-byte rho internally. */
    int rc = faest_128f_unpacked_sign(&u, msg, ml, sig, &sl);
    if (rc != 0 || sl != FAEST_128F_SIGNATURE_SIZE || last_rand_len != 16) all_rc_zero = 0;
    memcpy(rhos[q], last_rand, 16);
    memcpy(ivpres[q], sig + iv_pre_offset, 16);

    if (faest_128f_verify(wrong_pk, msg, ml, sig, sl) == 0) all_invalid_wrong = 0;
    if (faest_128f_verify(pk, msg, ml, sig, sl) == 0) all_invalid_true = 0;

    uint8_t hdr[2] = { byte_idx, delta };
    if (fwrite(hdr, 1, 2, fp) != 2 || fwrite(sig, 1, sl, fp) != sl) return 6;
  }
  fclose(fp);

  int all_rho_nonzero = 1, all_rho_distinct = 1, all_ivpre_distinct = 1;
  const uint8_t zero16[16] = {0};
  for (int i = 0; i < 32; i++) {
    if (memcmp(rhos[i], zero16, 16) == 0) all_rho_nonzero = 0;
    for (int j = i + 1; j < 32; j++) {
      if (memcmp(rhos[i], rhos[j], 16) == 0) all_rho_distinct = 0;
      if (memcmp(ivpres[i], ivpres[j], 16) == 0) all_ivpre_distinct = 0;
    }
  }

  printf("queries=32\nall_rc_zero=%d\nall_invalid_wrong=%d\nall_invalid_true=%d\n",
         all_rc_zero, all_invalid_wrong, all_invalid_true);
  printf("all_rho_nonzero=%d\nall_rho_distinct=%d\nall_ivpre_distinct=%d\n",
         all_rho_nonzero, all_rho_distinct, all_ivpre_distinct);
  print_hex("true_k", sk + 16, 16);
  faest_128f_clear_unpacked_private_key(&hon);
  return 0;
}
"""

# Separate oracle process for faest_em_128f (5 fresh-rho 3-byte-flipped mismatched-y queries).
# Writes ONLY (pk, msg, 5 invalid sigs) to the output file -- NEVER writes sk.
ORACLE_EM_128F_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "faest_em_128f.h"

static uint64_t rng_state = UINT64_C(0xFAE57E128F001212);
static uint8_t last_rand[64];
static size_t last_rand_len = 0;

void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
  if (xlen <= sizeof(last_rand)) {
    memcpy(last_rand, x, (size_t)xlen);
    last_rand_len = (size_t)xlen;
  }
}

static void print_hex(const char* name, const uint8_t* p, size_t n) {
  printf("%s=", name);
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
  printf("\n");
}

int main(int argc, char** argv) {
  if (argc != 2) return 1;
  uint8_t pk[FAEST_EM_128F_PUBLIC_KEY_SIZE], sk[FAEST_EM_128F_PRIVATE_KEY_SIZE];
  if (faest_em_128f_keygen(pk, sk) != 0) return 2;

  faest_em_128f_unpacked_private_key_t hon;
  if (faest_em_128f_unpack_private_key(&hon, sk) != 0) return 3;

  const uint8_t msg[] = "FAEST-12 mismatched-y oracle message (faest_em_128f)";
  const uint32_t ml = (uint32_t)(sizeof(msg) - 1);

  FILE* fp = fopen(argv[1], "wb");
  if (!fp) return 4;
  if (fwrite(pk, 1, sizeof(pk), fp) != sizeof(pk)) return 5;
  if (fwrite(&ml, sizeof(ml), 1, fp) != 1) return 5;
  if (fwrite(msg, 1, ml, fp) != ml) return 5;

  uint8_t rhos[5][16];
  uint8_t ivpres[5][16];
  const size_t iv_pre_offset = FAEST_EM_128F_SIGNATURE_SIZE - sizeof(uint32_t) - 16;
  int all_rc_zero = 1;
  int all_invalid_wrong = 1;
  int all_invalid_true = 1;

  for (unsigned int q = 0; q < 5; q++) {
    uint8_t start = (uint8_t)(3 * q);
    faest_em_128f_unpacked_private_key_t u = hon;
    uint8_t wrong_pk[FAEST_EM_128F_PUBLIC_KEY_SIZE];
    memcpy(wrong_pk, pk, sizeof(wrong_pk));
    for (int k = 0; k < 3; k++) {
      u.owf_output[start + k] ^= 1;
      wrong_pk[16 + start + k] ^= 1;
    }

    uint8_t sig[FAEST_EM_128F_SIGNATURE_SIZE];
    size_t sl = sizeof(sig);
    last_rand_len = 0;
    /* Unmodified randomized unpacked signing: samples fresh 16-byte rho internally. */
    int rc = faest_em_128f_unpacked_sign(&u, msg, ml, sig, &sl);
    if (rc != 0 || sl != FAEST_EM_128F_SIGNATURE_SIZE || last_rand_len != 16) all_rc_zero = 0;
    memcpy(rhos[q], last_rand, 16);
    memcpy(ivpres[q], sig + iv_pre_offset, 16);

    if (faest_em_128f_verify(wrong_pk, msg, ml, sig, sl) == 0) all_invalid_wrong = 0;
    if (faest_em_128f_verify(pk, msg, ml, sig, sl) == 0) all_invalid_true = 0;

    if (fwrite(&start, 1, 1, fp) != 1 || fwrite(sig, 1, sl, fp) != sl) return 6;
  }
  fclose(fp);

  int all_rho_nonzero = 1, all_rho_distinct = 1, all_ivpre_distinct = 1;
  const uint8_t zero16[16] = {0};
  for (int i = 0; i < 5; i++) {
    if (memcmp(rhos[i], zero16, 16) == 0) all_rho_nonzero = 0;
    for (int j = i + 1; j < 5; j++) {
      if (memcmp(rhos[i], rhos[j], 16) == 0) all_rho_distinct = 0;
      if (memcmp(ivpres[i], ivpres[j], 16) == 0) all_ivpre_distinct = 0;
    }
  }

  printf("queries=5\nall_rc_zero=%d\nall_invalid_wrong=%d\nall_invalid_true=%d\n",
         all_rc_zero, all_invalid_wrong, all_invalid_true);
  printf("all_rho_nonzero=%d\nall_rho_distinct=%d\nall_ivpre_distinct=%d\n",
         all_rho_nonzero, all_rho_distinct, all_ivpre_distinct);
  print_hex("true_k", sk + 16, 16);
  faest_em_128f_clear_unpacked_private_key(&hon);
  return 0;
}
"""

# Shared public attacker helpers (verifier transcript extraction, AES S-box DDT,
# fast SHAKE-128 H_2^3 verifier, and key recovery + fresh-message forgery).
# Compiled separately for faest_128f (-DATTACK_EM=0) and faest_em_128f (-DATTACK_EM=1).
# Receives ONLY (pk, msg, invalid sigs) -- NEVER receives sk.
ATTACKER_C = r"""
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

#include "api.h"
#include "aes.h"
#include "bavc.h"
#include "faest_aes.h"
#include "fields.h"
#include "instances.h"
#include "owf.h"
#include "random_oracle.h"
#include "universal_hashing.h"
#include "utils.h"
#include "vole.h"
#include "sha3/KeccakP-1600-SnP.h"

#if ATTACK_EM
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

static uint64_t rng_state = UINT64_C(0xA77AC00012120001);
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

static const uint8_t AES_SBOX[256] = {
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static uint8_t AES_INV_SBOX[256];

static void init_inv_sbox(void) {
  for (int i = 0; i < 256; i++) {
    AES_INV_SBOX[AES_SBOX[i]] = (uint8_t)i;
  }
}

typedef struct {
  uint8_t e;
  uint8_t count;
  uint8_t vals[4];
} ddt_entry_t;

static int build_ddt(uint8_t delta, ddt_entry_t out[128]) {
  int pos[256];
  for (int i = 0; i < 256; i++) pos[i] = -1;
  int n = 0;
  for (int a = 0; a < 256; a++) {
    uint8_t e = AES_INV_SBOX[a] ^ AES_INV_SBOX[a ^ delta];
    if (pos[e] < 0) {
      pos[e] = n++;
      out[pos[e]].e = e;
      out[pos[e]].count = 0;
    }
    out[pos[e]].vals[out[pos[e]].count++] = (uint8_t)a;
  }
  return n;
}

/* Signature field offsets matching faest_impl.c */
static const uint8_t* sig_c(const uint8_t* s, const faest_paramset_t* p) { return s; }
static const uint8_t* sig_cmult(const uint8_t* s, const faest_paramset_t* p) {
  return s + (p->tau - 1) * (p->ell / 8);
}
static const uint8_t* sig_utilde(const uint8_t* s, const faest_paramset_t* p) {
  return sig_cmult(s, p) + N_MASK * ((p->n_mult + 7) / 8);
}
static const uint8_t* sig_d(const uint8_t* s, const faest_paramset_t* p) {
  return sig_utilde(s, p) + 4 * (p->lambda / 8);
}
static const uint8_t* sig_a1toi(const uint8_t* s, const faest_paramset_t* p) {
  return sig_d(s, p) + (p->ell / 8);
}
static const uint8_t* sig_decom(const uint8_t* s, const faest_paramset_t* p) {
  return sig_a1toi(s, p) + (D_ZK - 1) * (p->lambda / 8);
}
static const uint8_t* sig_chall3(const uint8_t* s, const faest_paramset_t* p) {
  return s + p->sig_size - sizeof(uint32_t) - IV_SIZE - (p->lambda / 8);
}
static const uint8_t* sig_ivpre(const uint8_t* s, const faest_paramset_t* p) {
  return s + p->sig_size - sizeof(uint32_t) - IV_SIZE;
}
static const uint8_t* sig_ctr(const uint8_t* s, const faest_paramset_t* p) {
  return s + p->sig_size - sizeof(uint32_t);
}

/* Public verifier transcript extraction (zero secret inputs). */
static int extract_verifier_state(const uint8_t* msg, size_t ml,
                                  const uint8_t* owf_in, const uint8_t* wrong_y,
                                  const uint8_t* sig, const faest_paramset_t* p,
                                  uint8_t chall_2_out[56], uint8_t a0_ver_out[16],
                                  uint8_t delta_out[16]) {
  const unsigned int ell = p->ell;
  const unsigned int ell_bytes = ell / 8;
  const unsigned int lb = p->lambda / 8;
  const unsigned int c_mult_bytes = N_MASK * ((p->n_mult + 7) / 8);
  const unsigned int ell_hat = ell + N_MASK * bavc_max_node_depth(0, p->tau1, p->k);
  const unsigned int ell_hat_bytes = (ell_hat + 7) / 8;

  uint8_t mu[32];
  H2_context_t ctx;
  H2_init(&ctx, 128);
  H2_update(&ctx, owf_in, p->owf_input_size);
  H2_update(&ctx, wrong_y, p->owf_output_size);
  H2_update(&ctx, msg, ml);
  H2_0_final(&ctx, mu, 32);

  uint8_t iv[IV_SIZE];
  H4(iv, sig_ivpre(sig, p), mu, 128);

  uint8_t** Q = alloc_pointer_array(128, ell_hat_bytes);
  uint8_t** Q_row = alloc_pointer_array(ell + N_MASK, lb);
  uint8_t* q_bar = Q_row[ell];
  uint8_t hcom[32];
  memset(delta_out, 0, 16);

  if (!vole_reconstruct(hcom, Q, iv, sig_chall3(sig, p), sig_decom(sig, p),
                        sig_c(sig, p), sig_cmult(sig, p), q_bar, delta_out,
                        ell_hat, p)) {
    free_pointer_array(&Q_row);
    free_pointer_array(&Q);
    return -1;
  }
  transpose_matrix(Q, Q_row, 128, ell);
  free_pointer_array(&Q);

  uint8_t chall_1[8 * 16 + 8];
  H2_init(&ctx, 128);
  H2_update(&ctx, mu, 32);
  H2_update(&ctx, hcom, 32);
  H2_update(&ctx, sig_c(sig, p), ell_bytes * (p->tau - 1));
  H2_update(&ctx, sig_cmult(sig, p), c_mult_bytes);
  H2_update(&ctx, sig_ivpre(sig, p), IV_SIZE);
  H2_1_final(&ctx, chall_1, sizeof(chall_1));

  uint8_t Q_tilde[4 * 16];
  vole_hash(Q_tilde, chall_1, Q_row[0], ell, D_ZK, 128);
  bf128_t bf_delta;
  bf128_load(&bf_delta, delta_out);
  const uint8_t* u_tilde = sig_utilde(sig, p);
  for (unsigned int i = 0; i < 4; i++) {
    bf128_t qt, ut;
    bf128_load(&qt, Q_tilde + i * 16);
    bf128_load(&ut, u_tilde + i * 16);
    bf128_mul_inplace(&ut, &bf_delta);
    bf128_add_inplace(&qt, &ut);
    bf128_store(Q_tilde + i * 16, &qt);
  }

  H2_init(&ctx, 128);
  H2_update(&ctx, chall_1, sizeof(chall_1));
  H2_update(&ctx, u_tilde, 4 * 16);
  H2_update(&ctx, Q_tilde, 4 * 16);
  H2_update(&ctx, sig_d(sig, p), ell_bytes);
  H2_2_final(&ctx, chall_2_out, 56);

  aes_128_verifier(a0_ver_out, sig_d(sig, p), Q_row, q_bar, owf_in, wrong_y,
                   chall_2_out, delta_out, sig_a1toi(sig, p), p);
  free_pointer_array(&Q_row);
  return 0;
}

/* Compute GF(2^128) weight for last-round byte index i (beta=1, Nst=4). */
static bf128_t compute_byte_weight(const uint8_t chall_2[56], const uint8_t delta[16],
                                   unsigned int byte_idx) {
  bf128_t d, scale;
  bf128_load(&d, delta);
  scale = bf128_one();
  for (int j = 0; j < 7; j++) {
    bf128_mul_inplace(&scale, &d);
  }
  unsigned int c_in = byte_idx / 4;
  unsigned int r = byte_idx % 4;
  unsigned int place = 4 * ((c_in + r) % 4) + r;
  unsigned int later = 15 - place;

  zk_hash_128_ctx zctx;
  zk_hash_128_init(&zctx, chall_2);
  bf128_t one = bf128_one();
  bf128_t zero = bf128_zero();
  zk_hash_128_update(&zctx, &one);
  for (unsigned int j = 0; j < later; j++) {
    zk_hash_128_update(&zctx, &zero);
  }
  uint8_t w_bytes[16];
  zk_hash_128_finalize(w_bytes, &zctx, &zero);
  bf128_t w;
  bf128_load(&w, w_bytes);
  bf128_mul_inplace(&w, &scale);
  return w;
}

/* Fast H_2^3(chall_2 || a0 || a1toi || ctr) evaluator using KeccakP1600_Permute_24rounds.
 * Input length is 56 + 16 + 96 + 4 + 1 = 173 bytes = 1 full 168-byte SHAKE-128 block + 5 bytes. */
typedef struct {
  uint64_t base_state[25];
  uint64_t tail_lane0;
  uint64_t want0;
  uint64_t want1;
} fast_h23_t;

static void fast_h23_init(fast_h23_t* f, const uint8_t chall_2[56],
                          const uint8_t a1toi[96], const uint8_t ctr[4],
                          const uint8_t chall_3[16]) {
  memset(f->base_state, 0, sizeof(f->base_state));
  KeccakP1600_Initialize(f->base_state);
  KeccakP1600_AddBytes(f->base_state, chall_2, 0, 56);
  KeccakP1600_AddBytes(f->base_state, a1toi, 72, 96);

  uint8_t tail_bytes[8] = { ctr[0], ctr[1], ctr[2], ctr[3], 0x0b, 0x1f, 0, 0 };
  memcpy(&f->tail_lane0, tail_bytes, 8);
  memcpy(&f->want0, chall_3, 8);
  memcpy(&f->want1, chall_3 + 8, 8);

  /* Self-check against unmodified H2_3_final on a test a0 value. */
  uint8_t test_a0[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
  uint8_t ref_out[16], fast_out[16];
  H2_context_t hctx;
  H2_init(&hctx, 128);
  H2_update(&hctx, chall_2, 56);
  H2_update(&hctx, test_a0, 16);
  H2_update(&hctx, a1toi, 96);
  H2_update(&hctx, ctr, 4);
  H2_3_final(&hctx, ref_out, 16);

  uint64_t st[25];
  memcpy(st, f->base_state, sizeof(st));
  uint64_t lo, hi;
  memcpy(&lo, test_a0, 8);
  memcpy(&hi, test_a0 + 8, 8);
  st[7] ^= lo;
  st[8] ^= hi;
  KeccakP1600_Permute_24rounds(st);
  st[0] ^= f->tail_lane0;
  st[20] ^= (UINT64_C(0x80) << 56);
  KeccakP1600_Permute_24rounds(st);
  memcpy(fast_out, st, 16);
  if (memcmp(ref_out, fast_out, 16) != 0) {
    fprintf(stderr, "fast_h23 self-check mismatch\n");
    exit(90);
  }
}

static inline int fast_h23_match(const fast_h23_t* f, uint64_t a0_lo, uint64_t a0_hi) {
  uint64_t st[25];
  memcpy(st, f->base_state, sizeof(st));
  st[7] ^= a0_lo;
  st[8] ^= a0_hi;
  KeccakP1600_Permute_24rounds(st);
  st[0] ^= f->tail_lane0;
  st[20] ^= (UINT64_C(0x80) << 56);
  KeccakP1600_Permute_24rounds(st);
  return (st[0] == f->want0) & (st[1] == f->want1);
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

#if !ATTACK_EM
static const uint8_t RCON[10] = { 0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36 };

static void invert_aes128_schedule(const uint8_t rk10[16], uint8_t k0[16]) {
  uint8_t w[44][4];
  for (int j = 0; j < 4; j++) memcpy(w[40 + j], rk10 + 4 * j, 4);
  for (int i = 43; i >= 4; i--) {
    uint8_t t[4];
    memcpy(t, w[i - 1], 4);
    if (i % 4 == 0) {
      uint8_t b0 = t[0];
      t[0] = AES_SBOX[t[1]] ^ RCON[i / 4 - 1];
      t[1] = AES_SBOX[t[2]];
      t[2] = AES_SBOX[t[3]];
      t[3] = AES_SBOX[b0];
    }
    for (int j = 0; j < 4; j++) w[i - 4][j] = w[i][j] ^ t[j];
  }
  for (int j = 0; j < 4; j++) memcpy(k0 + 4 * j, w[j], 4);
}

int main(int argc, char** argv) {
  if (argc != 2) return 1;
  init_inv_sbox();
  ddt_entry_t ddt1[128], ddt2[128];
  int n1 = build_ddt(1, ddt1);
  int n2 = build_ddt(2, ddt2);

  FILE* fp = fopen(argv[1], "rb");
  if (!fp) return 2;
  uint8_t pk[PK_SIZE];
  uint32_t ml = 0;
  if (fread(pk, 1, PK_SIZE, fp) != PK_SIZE) return 3;
  if (fread(&ml, sizeof(ml), 1, fp) != 1 || ml > 1024) return 3;
  uint8_t msg[1025];
  if (fread(msg, 1, ml, fp) != ml) return 3;

  const faest_paramset_t* params = faest_get_paramset(PARAM_ENUM);
  uint8_t cand1[16][4], cnt1[16];
  uint8_t cand2[16][4], cnt2[16];
  memset(cnt1, 0, sizeof(cnt1));
  memset(cnt2, 0, sizeof(cnt2));

  uint64_t total_hashes = 0;
  uint64_t max_hashes_call = 0;

  for (int q = 0; q < 32; q++) {
    uint8_t hdr[2];
    uint8_t sig[SIG_SIZE];
    if (fread(hdr, 1, 2, fp) != 2 || fread(sig, 1, SIG_SIZE, fp) != SIG_SIZE) return 4;
    uint8_t byte_idx = hdr[0], delta = hdr[1];

    uint8_t wrong_y[16];
    memcpy(wrong_y, pk + 16, 16);
    wrong_y[byte_idx] ^= delta;

    uint8_t chall_2[56], a0_ver[16], Delta[16];
    if (extract_verifier_state(msg, ml, pk, wrong_y, sig, params, chall_2, a0_ver, Delta) != 0)
      return 5;

    bf128_t weight = compute_byte_weight(chall_2, Delta, byte_idx);
    fast_h23_t f;
    fast_h23_init(&f, chall_2, sig_a1toi(sig, params), sig_ctr(sig, params), sig_chall3(sig, params));

    uint64_t base_lo, base_hi;
    memcpy(&base_lo, a0_ver, 8);
    memcpy(&base_hi, a0_ver + 8, 8);

    ddt_entry_t* tbl = (delta == 1) ? ddt1 : ddt2;
    int nt = (delta == 1) ? n1 : n2;
    int found = -1;
    uint64_t hcount = 0;
    for (int idx = 0; idx < nt; idx++) {
      bf128_t bc, term;
      bf128_byte_combine_bits(&bc, tbl[idx].e);
      bf128_mul(&term, &weight, &bc);
      uint8_t tbytes[16];
      bf128_store(tbytes, &term);
      uint64_t tlo, thi;
      memcpy(&tlo, tbytes, 8);
      memcpy(&thi, tbytes + 8, 8);
      hcount++;
      if (fast_h23_match(&f, base_lo ^ tlo, base_hi ^ thi)) {
        found = idx;
        break;
      }
    }
    if (found < 0) return 6;
    total_hashes += hcount;
    if (hcount > max_hashes_call) max_hashes_call = hcount;
    if (delta == 1) {
      cnt1[byte_idx] = tbl[found].count;
      memcpy(cand1[byte_idx], tbl[found].vals, tbl[found].count);
    } else {
      cnt2[byte_idx] = tbl[found].count;
      memcpy(cand2[byte_idx], tbl[found].vals, tbl[found].count);
    }
  }
  fclose(fp);

  uint8_t rk10[16];
  int all_unique = 1;
  for (int i = 0; i < 16; i++) {
    int matches = 0;
    uint8_t val = 0;
    for (int x = 0; x < cnt1[i]; x++) {
      for (int y = 0; y < cnt2[i]; y++) {
        if (cand1[i][x] == cand2[i][y]) {
          val = cand1[i][x];
          matches++;
        }
      }
    }
    if (matches != 1) all_unique = 0;
    rk10[i] = val ^ pk[16 + i];
  }

  uint8_t k_rec[16];
  invert_aes128_schedule(rk10, k_rec);

  uint8_t y_check[16];
  OWF_FN(k_rec, pk, y_check);
  int owf_match = (memcmp(y_check, pk + 16, 16) == 0);

  /* Fresh-message forgery using ONLY (pk, k_rec). */
  uint8_t sk_forged[SK_SIZE];
  memcpy(sk_forged, pk, 16);
  memcpy(sk_forged + 16, k_rec, 16);
  const uint8_t msg_fresh[] = "FAEST-12 fresh forged message (faest_128f)";
  const size_t mf_len = sizeof(msg_fresh) - 1;
  uint8_t sig_fresh[SIG_SIZE];
  size_t sf_len = sizeof(sig_fresh);
  int forge_sign_rc = SIGN_FN(sk_forged, msg_fresh, mf_len, sig_fresh, &sf_len);
  int forge_ver_rc = (forge_sign_rc == 0) ? VERIFY_FN(pk, msg_fresh, mf_len, sig_fresh, sf_len) : -99;
  int forge_open_rc = (forge_sign_rc == 0) ? check_open(pk, msg_fresh, mf_len, sig_fresh, sf_len) : -99;

  printf("all_unique=%d\ntotal_hashes=%llu\nmax_hashes_call=%llu\nowf_match=%d\n",
         all_unique, (unsigned long long)total_hashes, (unsigned long long)max_hashes_call, owf_match);
  printf("forge_sign_rc=%d\nforge_ver_rc=%d\nforge_open_rc=%d\n",
         forge_sign_rc, forge_ver_rc, forge_open_rc);
  print_hex("recovered_k", k_rec, 16);
  return 0;
}

#else

typedef struct {
  const uint8_t* pk;
  const uint8_t* msg;
  size_t ml;
  const faest_paramset_t* params;
  const ddt_entry_t* ddt1;
  int n1;
  uint8_t start;
  uint8_t sig[SIG_SIZE];
  uint8_t cand[3][4];
  uint8_t cnt[3];
  uint64_t hashes;
  int ok;
} em_job_t;

static void* em_search_worker(void* arg) {
  em_job_t* j = (em_job_t*)arg;
  j->ok = 0;
  j->hashes = 0;

  uint8_t wrong_y[16];
  memcpy(wrong_y, j->pk + 16, 16);
  for (int k = 0; k < 3; k++) wrong_y[j->start + k] ^= 1;

  uint8_t chall_2[56], a0_ver[16], Delta[16];
  if (extract_verifier_state(j->msg, j->ml, j->pk, wrong_y, j->sig, j->params,
                             chall_2, a0_ver, Delta) != 0) {
    return NULL;
  }

  uint64_t t_lo[3][128], t_hi[3][128];
  for (int k = 0; k < 3; k++) {
    bf128_t w = compute_byte_weight(chall_2, Delta, j->start + k);
    for (int idx = 0; idx < j->n1; idx++) {
      bf128_t bc, term;
      bf128_byte_combine_bits(&bc, j->ddt1[idx].e);
      bf128_mul(&term, &w, &bc);
      uint8_t tb[16];
      bf128_store(tb, &term);
      memcpy(&t_lo[k][idx], tb, 8);
      memcpy(&t_hi[k][idx], tb + 8, 8);
    }
  }

  fast_h23_t f;
  fast_h23_init(&f, chall_2, sig_a1toi(j->sig, j->params),
                sig_ctr(j->sig, j->params), sig_chall3(j->sig, j->params));
  uint64_t base_lo, base_hi;
  memcpy(&base_lo, a0_ver, 8);
  memcpy(&base_hi, a0_ver + 8, 8);

  uint64_t cnt = 0;
  for (int i0 = 0; i0 < j->n1; i0++) {
    uint64_t l0 = base_lo ^ t_lo[0][i0];
    uint64_t h0 = base_hi ^ t_hi[0][i0];
    for (int i1 = 0; i1 < j->n1; i1++) {
      uint64_t l1 = l0 ^ t_lo[1][i1];
      uint64_t h1 = h0 ^ t_hi[1][i1];
      for (int i2 = 0; i2 < j->n1; i2++) {
        cnt++;
        if (fast_h23_match(&f, l1 ^ t_lo[2][i2], h1 ^ t_hi[2][i2])) {
          int found[3] = { i0, i1, i2 };
          for (int k = 0; k < 3; k++) {
            j->cnt[k] = j->ddt1[found[k]].count;
            memcpy(j->cand[k], j->ddt1[found[k]].vals, j->cnt[k]);
          }
          j->hashes = cnt;
          j->ok = 1;
          return NULL;
        }
      }
    }
  }
  j->hashes = cnt;
  return NULL;
}

int main(int argc, char** argv) {
  if (argc != 2) return 1;
  init_inv_sbox();
  ddt_entry_t ddt1[128];
  int n1 = build_ddt(1, ddt1);

  FILE* fp = fopen(argv[1], "rb");
  if (!fp) return 2;
  uint8_t pk[PK_SIZE];
  uint32_t ml = 0;
  if (fread(pk, 1, PK_SIZE, fp) != PK_SIZE) return 3;
  if (fread(&ml, sizeof(ml), 1, fp) != 1 || ml > 1024) return 3;
  uint8_t msg[1025];
  if (fread(msg, 1, ml, fp) != ml) return 3;

  const faest_paramset_t* params = faest_get_paramset(PARAM_ENUM);
  em_job_t jobs[5];
  pthread_t tids[5];
  for (int q = 0; q < 5; q++) {
    jobs[q].pk = pk;
    jobs[q].msg = msg;
    jobs[q].ml = ml;
    jobs[q].params = params;
    jobs[q].ddt1 = ddt1;
    jobs[q].n1 = n1;
    if (fread(&jobs[q].start, 1, 1, fp) != 1 ||
        fread(jobs[q].sig, 1, SIG_SIZE, fp) != SIG_SIZE) return 4;
    if (pthread_create(&tids[q], NULL, em_search_worker, &jobs[q]) != 0) return 5;
  }
  fclose(fp);

  uint64_t total_hashes = 0;
  int all_queries_ok = 1;
  uint8_t byte_cand[15][4];
  uint8_t byte_cnt[15];
  for (int q = 0; q < 5; q++) {
    pthread_join(tids[q], NULL);
    if (!jobs[q].ok) all_queries_ok = 0;
    total_hashes += jobs[q].hashes;
    for (int k = 0; k < 3; k++) {
      byte_cnt[jobs[q].start + k] = jobs[q].cnt[k];
      memcpy(byte_cand[jobs[q].start + k], jobs[q].cand[k], jobs[q].cnt[k]);
    }
  }
  if (!all_queries_ok) return 6;

  /* Public 10th round key of AES-128(pk_x) gives k[i] = a[i] ^ y[i] ^ rk10(pk_x)[i]. */
  aes_round_keys_t rkeys;
  aes128_init_round_keys(&rkeys, pk);
  uint8_t offset[15];
  for (int i = 0; i < 15; i++) {
    uint8_t rk10_i = rkeys.round_keys[10][i / 4][i % 4];
    offset[i] = pk[16 + i] ^ rk10_i;
    for (int c = 0; c < byte_cnt[i]; c++) {
      byte_cand[i][c] ^= offset[i];
    }
  }

  /* Enumerate all 15-byte key prefixes and filter all 256 choices of byte 15 via OpenSSL AES-128-ECB. */
  size_t num_prefixes = 1;
  for (int i = 0; i < 15; i++) num_prefixes *= byte_cnt[i];
  uint8_t* prefixes = malloc(num_prefixes * 16);
  if (!prefixes) return 7;
  size_t cur = 0;
  uint8_t idx[15] = {0};
  while (1) {
    uint8_t* dst = prefixes + cur * 16;
    for (int i = 0; i < 15; i++) dst[i] = byte_cand[i][idx[i]];
    dst[15] = 0;
    cur++;
    int pos = 14;
    while (pos >= 0 && ++idx[pos] == byte_cnt[pos]) {
      idx[pos] = 0;
      pos--;
    }
    if (pos < 0) break;
  }

  EVP_CIPHER_CTX* ectx = EVP_CIPHER_CTX_new();
  if (!ectx || EVP_EncryptInit_ex(ectx, EVP_aes_128_ecb(), NULL, pk, NULL) != 1) return 8;
  EVP_CIPHER_CTX_set_padding(ectx, 0);

  uint8_t* ct_buf = malloc(num_prefixes * 16);
  if (!ct_buf) return 9;
  uint64_t y_lo, y_hi;
  memcpy(&y_lo, pk + 16, 8);
  memcpy(&y_hi, pk + 24, 8);

  uint8_t k_rec[16] = {0};
  int matches = 0;
  uint64_t keys_tested = 0;
  for (int last = 0; last < 256; last++) {
    for (size_t i = 0; i < num_prefixes; i++) prefixes[i * 16 + 15] = (uint8_t)last;
    int outl = 0;
    if (EVP_EncryptUpdate(ectx, ct_buf, &outl, prefixes, (int)(num_prefixes * 16)) != 1) return 10;
    keys_tested += num_prefixes;
    for (size_t i = 0; i < num_prefixes; i++) {
      uint64_t p0, p1, c0, c1;
      memcpy(&p0, prefixes + i * 16, 8);
      memcpy(&p1, prefixes + i * 16 + 8, 8);
      memcpy(&c0, ct_buf + i * 16, 8);
      memcpy(&c1, ct_buf + i * 16 + 8, 8);
      if ((c0 ^ p0) == y_lo && (c1 ^ p1) == y_hi) {
        memcpy(k_rec, prefixes + i * 16, 16);
        matches++;
      }
    }
  }
  EVP_CIPHER_CTX_free(ectx);
  free(ct_buf);
  free(prefixes);

  uint8_t y_check[16];
  OWF_FN(k_rec, pk, y_check);
  int owf_match = (matches == 1 && memcmp(y_check, pk + 16, 16) == 0);

  /* Fresh-message forgery using ONLY (pk, k_rec). */
  uint8_t sk_forged[SK_SIZE];
  memcpy(sk_forged, pk, 16);
  memcpy(sk_forged + 16, k_rec, 16);
  const uint8_t msg_fresh[] = "FAEST-12 fresh forged message (faest_em_128f)";
  const size_t mf_len = sizeof(msg_fresh) - 1;
  uint8_t sig_fresh[SIG_SIZE];
  size_t sf_len = sizeof(sig_fresh);
  int forge_sign_rc = SIGN_FN(sk_forged, msg_fresh, mf_len, sig_fresh, &sf_len);
  int forge_ver_rc = (forge_sign_rc == 0) ? VERIFY_FN(pk, msg_fresh, mf_len, sig_fresh, sf_len) : -99;
  int forge_open_rc = (forge_sign_rc == 0) ? check_open(pk, msg_fresh, mf_len, sig_fresh, sf_len) : -99;

  printf("all_queries_ok=%d\ntotal_hashes=%llu\ncandidate_prefixes=%zu\ncandidate_keys_total=%llu\nmatches=%d\nowf_match=%d\n",
         all_queries_ok, (unsigned long long)total_hashes, num_prefixes,
         (unsigned long long)keys_tested, matches, owf_match);
  printf("forge_sign_rc=%d\nforge_ver_rc=%d\nforge_open_rc=%d\n",
         forge_sign_rc, forge_ver_rc, forge_open_rc);
  print_hex("recovered_k", k_rec, 16);
  return 0;
}
#endif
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


def h3_iv_pre_128(owf_key: bytes, pk: bytes, msg: bytes, rho: bytes) -> bytes:
    """Spec §3.3 / random_oracle.c: mu = H2_0(pk || msg), (r, iv_pre) = H3(k || mu || rho)."""
    mu = hashlib.shake_128(pk + msg + b"\x08").digest(32)
    h3 = hashlib.shake_128(owf_key + mu + rho + b"\x03").digest(32)
    return h3[16:32]


def check_spec_pdf(pdftotext: str) -> dict[str, bool]:
    p64 = run([pdftotext, "-f", "64", "-l", "64", str(SPEC_PDF), "-"], timeout=TIMEOUT)
    p65 = run([pdftotext, "-f", "65", "-l", "65", str(SPEC_PDF), "-"], timeout=TIMEOUT)
    if p64.returncode != 0 or p65.returncode != 0:
        raise RuntimeError("pdftotext failed on FAEST-spec.pdf")
    t64 = re.sub(r"\s+", " ", p64.stdout)
    t65 = re.sub(r"\s+", " ", p65.stdout)
    fig82 = t65.split("Fig. 8.2:")[0]
    return {
        "spec_fig82_accepts_separate_pk_without_y_check": (
            "FAEST.Sign(msg, sk, pk;" in fig82
            and "FAEST.ExtendWitness(sk, pk;" in fig82
            and "ZK.OWFProve(" in fig82
            and ", pk, chall2" in fig82
            and "E_k" not in fig82
            and "Ek (x)" not in fig82
            and "KeyGen" not in fig82
            and "Including x in the secret key allows a signer to recompute pk" in t64
        )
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

    all_12_unpacked_unchecked = True
    all_12_declassify_and_packed_recomputes = True
    for s in SETS:
        h_txt = (REF_ROOT / s / f"{s}.h").read_text()
        c_txt = (REF_ROOT / s / f"{s}.c").read_text()
        fields_ok = all(
            tok in h_txt
            for tok in (
                f"{s}_unpacked_private_key_t;",
                "owf_input[",
                "owf_key[",
                "owf_output[",
                "witness[",
                f"{s}_unpacked_sign(",
                f"{s}_unpacked_sign_with_randomness(",
            )
        )
        body = c_txt.split(f"{s}_unpacked_sign_with_randomness(")[-1].split(f"{s}_verify(")[0]
        body_ok = (
            "faest_sign(signature, message, message_len, sk->owf_key, sk->owf_input, sk->owf_output, sk->witness, rho, rho_len, params);"
            in body
            and "return 0;" in body
            and "memcmp" not in body
            and "timingsafe" not in body
            and "_owf(" not in body
        )
        if not (fields_ok and body_ok):
            all_12_unpacked_unchecked = False

        unpack_body = c_txt.split(
            f"int FAEST_CALLING_CONVENTION {s}_unpack_private_key("
        )[1].split(f"int FAEST_CALLING_CONVENTION {s}_validate_keypair(")[0]
        sign_wr_body = c_txt.split(
            f"int FAEST_CALLING_CONVENTION {s}_sign_with_randomness("
        )[1].split(f"int FAEST_CALLING_CONVENTION {s}_sign(")[0]
        cs_txt = (REF_ROOT / s / "crypto_sign.c").read_text()
        if not (
            f"{s}_owf(SK_KEY(sk), SK_INPUT(sk), unpacked_sk->owf_output);" in unpack_body
            and "faest_declassify(unpacked_sk->owf_output, sizeof(unpacked_sk->owf_output));" in unpack_body
            and f"{s}_unpack_private_key(&unpacked_sk, sk);" in sign_wr_body
            and f"return {s}_sign(sk, sm, mlen, sm + mlen, &signature_len);" in cs_txt
        ):
            all_12_declassify_and_packed_recomputes = False

    checks["source_all_12_ref_sets_unpacked_sign_lacks_consistency_check"] = all_12_unpacked_unchecked
    checks["source_all_12_ref_sets_owf_output_declassified_and_packed_sign_recomputes"] = (
        all_12_declassify_and_packed_recomputes
    )

    fi = (REF_ROOT / "faest_128f/faest_impl.c").read_text()
    ro = (REF_ROOT / "faest_128f/random_oracle.c").read_text()
    uh = (REF_ROOT / "faest_128f/universal_hashing.c").read_text()
    fa = (REF_ROOT / "faest_128f/faest_aes_128.c").read_text()
    fsign_body = fi.split("void faest_sign(")[1].split("int faest_verify(")[0]
    checks["source_faest_sign_uses_owf_key_only_in_hash_r_iv_H3"] = (
        fsign_body.count("owf_key") == 2
        and "H3_update(&h3_ctx, owf_key, lambda_bytes);" in fi
        and "hash_squeeze(ctx, digest, len);" in ro
        and "hash_squeeze(ctx, iv, IV_SIZE);" in ro
    )
    zk7_body = uh.split("void zk_hash_128_7_update(")[1].split("void zk_hash_128_7_raise_and_update(")[0]
    checks["source_prover_drops_degree_7_constraint_residual"] = (
        "bfSSS_t tmp[8];" in fa
        and "zk_hash_SSS_7_update(hasher, tmp);" in fa
        and "for (unsigned int deg_idx = 0; deg_idx < 7; deg_idx++)" in zk7_body
    )

    avx_arm_clean = True
    for root in (AVX2_ROOT, AARCH64_ROOT):
        for s in SETS:
            txt = (root / s / "api.hpp").read_text() + (root / s / "faest.hpp").read_text()
            if "unpacked_sign" in txt:
                avx_arm_clean = False
    checks["source_avx2_and_aarch64_have_no_unpacked_sign_api"] = avx_arm_clean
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


def compile_and_link(
    gcc: str,
    src_dir: Path,
    base_objs: list[Path],
    driver_src: str,
    out_exe: Path,
    extra_cflags: list[str] | None = None,
    extra_ldflags: list[str] | None = None,
    replace_obj: tuple[str, Path] | None = None,
) -> Path:
    drv_c = out_exe.with_suffix(".c")
    drv_o = out_exe.with_suffix(".o")
    drv_c.write_text(driver_src)
    cflags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{src_dir}", f"-I{src_dir / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
        *(extra_cflags or []),
    ]
    res = run([gcc, *cflags, "-c", str(drv_c), "-o", str(drv_o)], timeout=TIMEOUT)
    if res.returncode != 0:
        raise RuntimeError(f"compile driver {out_exe.name} failed:\n{res.stderr[-1500:]}")

    objs = list(base_objs)
    if replace_obj is not None:
        target_name, new_obj = replace_obj
        objs = [new_obj if o.name == target_name else o for o in objs]
    objs.append(drv_o)

    link = run(
        [gcc, *[str(o) for o in objs], "-o", str(out_exe), "-lcrypto", *(extra_ldflags or [])],
        timeout=TIMEOUT,
    )
    if link.returncode != 0:
        raise RuntimeError(f"link {out_exe.name} failed:\n{link.stderr[-1500:]}")
    return out_exe


def build_repaired_obj(gcc: str, set_name: str, tmp: Path) -> Path:
    src_orig = REF_ROOT / set_name
    rep_dir = tmp / f"repaired_{set_name}"
    rep_dir.mkdir(parents=True, exist_ok=True)
    old, new = make_repaired_snippet(set_name)
    c_txt = (src_orig / f"{set_name}.c").read_text()
    if old not in c_txt:
        raise RuntimeError(f"expected {set_name}.c unpacked_sign snippet missing")
    rep_c = rep_dir / f"{set_name}.c"
    rep_c.write_text(c_txt.replace(old, new, 1))
    rep_o = rep_dir / f"{set_name}_{set_name}.o"
    cflags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{src_orig}", f"-I{src_orig / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
    ]
    res = run([gcc, *cflags, "-c", str(rep_c), "-o", str(rep_o)], timeout=TIMEOUT)
    if res.returncode != 0:
        raise RuntimeError(f"compile repaired {set_name}.c failed:\n{res.stderr[-1500:]}")
    return rep_o


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Verifies both the normative specification (FAEST-spec.pdf Figure 8.2, p. 65: "
            "FAEST.Sign(msg, sk, pk) accepts a separate pk without checking y = E_k(x)) and "
            "all 12 Reference_Implementation sets (faest_<set>_unpacked_sign and "
            "faest_<set>_unpacked_sign_with_randomness accept caller-held unpacked structs "
            "whose owf_output is explicitly faest_declassify-ed public data without validation). "
            "Retains all prior faest_128f inconsistent-struct witnesses (zeroed/swapped owf_key, "
            "corrupted witness, cleared struct), confirms unmodified crypto_sign recomputes "
            "owf_output and is unaffected, demonstrates live process-isolated mismatched-y "
            "full key recovery and fresh-message forgery WITH FRESH RANDOM rho ON EVERY CALL "
            "on unmodified faest_128f (32 calls) and faest_em_128f (5 calls, ~2^22 SHAKE-128 "
            "and ~2^23 AES-128-ECB offline filter), and confirms repaired validation rejects "
            "mutated owf_output and all other inconsistent structs with -1."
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

        with tempfile.TemporaryDirectory(prefix="faest_12_") as td:
            tmp = Path(td)
            (tmp / "op.c").write_text(OPENSSL_PROBE_C)
            if run([gcc, str(tmp / "op.c"), "-o", str(tmp / "op"), "-lcrypto"]).returncode != 0:
                raise Skip("OpenSSL headers or libcrypto unavailable")

            # Compile unmodified Reference_Implementation/{faest_128f,faest_em_128f} and repaired objects in parallel.
            src_128f = REF_ROOT / "faest_128f"
            src_em = REF_ROOT / "faest_em_128f"
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                f_o128 = pool.submit(compile_objects, gcc, src_128f, tmp / "objs_128f")
                f_oem = pool.submit(compile_objects, gcc, src_em, tmp / "objs_em")
                f_r128 = pool.submit(build_repaired_obj, gcc, "faest_128f", tmp)
                f_rem = pool.submit(build_repaired_obj, gcc, "faest_em_128f", tmp)
                objs_128f = f_o128.result()
                objs_em = f_oem.result()
                rep_128f_o = f_r128.result()
                rep_em_o = f_rem.result()

            # 1) Retained faest_128f basic checks + mutated owf_output + crypto_sign + repaired control.
            exe_raw = compile_and_link(gcc, src_128f, objs_128f, DRIVER_BASIC_128F_C, tmp / "basic_raw")
            exe_fix = compile_and_link(
                gcc, src_128f, objs_128f, DRIVER_BASIC_128F_C, tmp / "basic_fix",
                replace_obj=("faest_128f_faest_128f.o", rep_128f_o),
            )
            res_raw = run([str(exe_raw)], timeout=TIMEOUT)
            if res_raw.returncode != 0:
                raise RuntimeError(f"unmodified faest_128f basic witness failed: {res_raw.stderr}")
            kv_raw = parse_kv(res_raw.stdout)

            res_fix = run([str(exe_fix)], timeout=TIMEOUT)
            if res_fix.returncode != 0:
                raise RuntimeError(f"repaired faest_128f control failed: {res_fix.stderr}")
            kv_fix = parse_kv(res_fix.stdout)

            # 2) EM-128f control (unmodified vs repaired consistency check + crypto_sign).
            exe_em_raw = compile_and_link(gcc, src_em, objs_em, DRIVER_EM_CONTROL_C, tmp / "em_ctrl_raw")
            exe_em_fix = compile_and_link(
                gcc, src_em, objs_em, DRIVER_EM_CONTROL_C, tmp / "em_ctrl_fix",
                replace_obj=("faest_em_128f_faest_em_128f.o", rep_em_o),
            )
            kv_em_raw = parse_kv(run([str(exe_em_raw)], timeout=TIMEOUT).stdout)
            kv_em_fix = parse_kv(run([str(exe_em_fix)], timeout=TIMEOUT).stdout)

            # 3) Live 32-call fresh-rho mismatched-y key recovery + forgery on unmodified faest_128f.
            exe_ora_128f = compile_and_link(gcc, src_128f, objs_128f, ORACLE_128F_C, tmp / "ora_128f")
            exe_atk_128f = compile_and_link(
                gcc, src_128f, objs_128f, ATTACKER_C, tmp / "atk_128f",
                extra_cflags=["-DATTACK_EM=0"], extra_ldflags=["-lpthread"],
            )
            q128_path = tmp / "queries_128f.bin"
            t0 = time.monotonic()
            res_ora_128f = run([str(exe_ora_128f), str(q128_path)], timeout=TIMEOUT)
            if res_ora_128f.returncode != 0:
                raise RuntimeError(f"oracle_128f failed ({res_ora_128f.returncode}): {res_ora_128f.stderr}")
            res_atk_128f = run([str(exe_atk_128f), str(q128_path)], timeout=TIMEOUT)
            if res_atk_128f.returncode != 0:
                raise RuntimeError(f"attacker_128f failed ({res_atk_128f.returncode}): {res_atk_128f.stderr}")
            t_128f = round(time.monotonic() - t0, 3)
            kv_ora_128f = parse_kv(res_ora_128f.stdout)
            kv_atk_128f = parse_kv(res_atk_128f.stdout)

            # 4) Live 5-call fresh-rho mismatched-y key recovery + forgery on unmodified faest_em_128f.
            exe_ora_em = compile_and_link(gcc, src_em, objs_em, ORACLE_EM_128F_C, tmp / "ora_em")
            exe_atk_em = compile_and_link(
                gcc, src_em, objs_em, ATTACKER_C, tmp / "atk_em",
                extra_cflags=["-DATTACK_EM=1"], extra_ldflags=["-lpthread"],
            )
            qem_path = tmp / "queries_em_128f.bin"
            t0 = time.monotonic()
            res_ora_em = run([str(exe_ora_em), str(qem_path)], timeout=TIMEOUT)
            if res_ora_em.returncode != 0:
                raise RuntimeError(f"oracle_em_128f failed ({res_ora_em.returncode}): {res_ora_em.stderr}")
            res_atk_em = run([str(exe_atk_em), str(qem_path)], timeout=TIMEOUT)
            if res_atk_em.returncode != 0:
                raise RuntimeError(f"attacker_em_128f failed ({res_atk_em.returncode}): {res_atk_em.stderr}")
            t_em = round(time.monotonic() - t0, 3)
            kv_ora_em = parse_kv(res_ora_em.stdout)
            kv_atk_em = parse_kv(res_atk_em.stdout)

        # Evaluate retained faest_128f checks.
        pk1 = bytes.fromhex(kv_raw["pk1"])
        sk1_key = bytes.fromhex(kv_raw["sk1_key"])
        sk2_key = bytes.fromhex(kv_raw["sk2_key"])
        msg = bytes.fromhex(kv_raw["msg"])
        rho = bytes.fromhex(kv_raw["rho"])

        hon_iv_pre = bytes.fromhex(kv_raw["hon_iv_pre"])
        zero_iv_pre = bytes.fromhex(kv_raw["zero_iv_pre"])
        swap_iv_pre = bytes.fromhex(kv_raw["swap_iv_pre"])

        exp_hon_iv_pre = h3_iv_pre_128(sk1_key, pk1, msg, b"")
        exp_zero_iv_pre = h3_iv_pre_128(bytes(16), pk1, msg, b"")
        exp_swap_iv_pre = h3_iv_pre_128(sk2_key, pk1, msg, rho)
        exp_real_rho_iv_pre = h3_iv_pre_128(sk1_key, pk1, msg, rho)

        d_offset = int(kv_raw["d_offset"])

        checks["control_honest_unpacked_consistent_valid_and_matches_packed"] = (
            kv_raw["hon_consistent"] == "1"
            and kv_raw["hon_rc"] == "0"
            and kv_raw["hon_ver"] == "0"
            and kv_raw["hon_open"] == "0"
            and kv_raw["hon_eq_packed"] == "1"
            and hon_iv_pre == exp_hon_iv_pre
            and hon_iv_pre != exp_zero_iv_pre
        )
        checks["control_unmodified_crypto_sign_recomputes_owf_output_and_verifies"] = (
            kv_raw["cs_rc"] == "0"
            and kv_raw["cs_open"] == "0"
            and kv_raw["cs_msg_ok"] == "1"
            and kv_em_raw["cs_rc"] == "0"
            and kv_em_raw["cs_open"] == "0"
            and kv_em_raw["cs_msg_ok"] == "1"
        )
        checks["unmodified_zeroed_owf_key_returns_0_valid_sig_with_public_H3_iv_pre"] = (
            kv_raw["zero_rc"] == "0"
            and kv_raw["zero_ver"] == "0"
            and kv_raw["zero_open"] == "0"
            and zero_iv_pre == exp_zero_iv_pre
            and zero_iv_pre != hon_iv_pre
        )
        checks["unmodified_swapped_owf_key_returns_0_valid_sig_bound_to_mismatched_key"] = (
            kv_raw["swap_rc"] == "0"
            and kv_raw["swap_ver"] == "0"
            and kv_raw["swap_open"] == "0"
            and swap_iv_pre == exp_swap_iv_pre
            and swap_iv_pre != exp_real_rho_iv_pre
        )
        checks["unmodified_corrupted_witness_returns_0_and_fails_verify_and_open"] = (
            kv_raw["wit_rc"] == "0"
            and kv_raw["wit_ver"] != "0"
            and kv_raw["wit_open"] != "0"
            and int(kv_raw["wit_first_diff"]) == d_offset + 3
            and kv_raw["wit_diff_xor"] == "1"
            and kv_raw["wit_ivpre_eq_hon"] == "1"
        )
        checks["unmodified_cleared_struct_returns_0_and_fails_verify_and_open"] = (
            kv_raw["clr_rc"] == "0"
            and kv_raw["clr_ver"] != "0"
            and kv_raw["clr_open"] != "0"
        )
        checks["unmodified_mutated_owf_output_returns_0_nonverifying_sig"] = (
            kv_raw["muty_rc"] == "0"
            and kv_raw["muty_ver_true"] != "0"
            and kv_raw["muty_ver_wrong"] != "0"
            and kv_raw["muty_open_wrong"] != "0"
            and kv_em_raw["muty_rc"] == "0"
        )
        checks["attack_faest_128f_32_fresh_rho_calls_full_key_recovery_and_forgery"] = (
            kv_ora_128f["queries"] == "32"
            and kv_ora_128f["all_rc_zero"] == "1"
            and kv_ora_128f["all_invalid_wrong"] == "1"
            and kv_ora_128f["all_invalid_true"] == "1"
            and kv_ora_128f["all_rho_nonzero"] == "1"
            and kv_ora_128f["all_rho_distinct"] == "1"
            and kv_ora_128f["all_ivpre_distinct"] == "1"
            and kv_atk_128f["all_unique"] == "1"
            and int(kv_atk_128f["max_hashes_call"]) <= 127
            and kv_atk_128f["owf_match"] == "1"
            and kv_atk_128f["recovered_k"] == kv_ora_128f["true_k"]
            and kv_atk_128f["forge_sign_rc"] == "0"
            and kv_atk_128f["forge_ver_rc"] == "0"
            and kv_atk_128f["forge_open_rc"] == "0"
        )
        checks["attack_faest_em_128f_5_fresh_rho_calls_full_key_recovery_and_forgery"] = (
            kv_ora_em["queries"] == "5"
            and kv_ora_em["all_rc_zero"] == "1"
            and kv_ora_em["all_invalid_wrong"] == "1"
            and kv_ora_em["all_invalid_true"] == "1"
            and kv_ora_em["all_rho_nonzero"] == "1"
            and kv_ora_em["all_rho_distinct"] == "1"
            and kv_ora_em["all_ivpre_distinct"] == "1"
            and kv_atk_em["all_queries_ok"] == "1"
            and kv_atk_em["matches"] == "1"
            and kv_atk_em["owf_match"] == "1"
            and kv_atk_em["recovered_k"] == kv_ora_em["true_k"]
            and kv_atk_em["forge_sign_rc"] == "0"
            and kv_atk_em["forge_ver_rc"] == "0"
            and kv_atk_em["forge_open_rc"] == "0"
        )
        checks["control_repaired_consistency_check_rejects_mismatched_and_preserves_honest"] = (
            kv_fix["hon_rc"] == "0"
            and kv_fix["hon_ver"] == "0"
            and kv_fix["hon_open"] == "0"
            and kv_fix["hon_eq_packed"] == "1"
            and kv_fix["sig_hon_head"] == kv_raw["sig_hon_head"]
            and kv_fix["zero_rc"] == "-1"
            and kv_fix["swap_rc"] == "-1"
            and kv_fix["wit_rc"] == "-1"
            and kv_fix["clr_rc"] == "-1"
            and kv_fix["muty_rc"] == "-1"
            and kv_em_fix["hon_rc"] == "0"
            and kv_em_fix["hon_ver"] == "0"
            and kv_em_fix["sig_hon_head"] == kv_em_raw["sig_hon_head"]
            and kv_em_fix["muty_rc"] == "-1"
            and kv_em_fix["zero_rc"] == "-1"
            and kv_em_fix["wit_rc"] == "-1"
            and kv_em_fix["clr_rc"] == "-1"
        )

        measurements["unmodified_faest_128f_struct_checks"] = {
            "d_offset": d_offset,
            "iv_pre_offset": int(kv_raw["iv_pre_offset"]),
            "hon_rc": int(kv_raw["hon_rc"]),
            "hon_ver": int(kv_raw["hon_ver"]),
            "hon_open": int(kv_raw["hon_open"]),
            "cs_rc": int(kv_raw["cs_rc"]),
            "cs_open": int(kv_raw["cs_open"]),
            "zero_rc": int(kv_raw["zero_rc"]),
            "zero_ver": int(kv_raw["zero_ver"]),
            "zero_open": int(kv_raw["zero_open"]),
            "zero_iv_pre_eq_H3_zero": int(zero_iv_pre == exp_zero_iv_pre),
            "swap_rc": int(kv_raw["swap_rc"]),
            "swap_ver": int(kv_raw["swap_ver"]),
            "swap_open": int(kv_raw["swap_open"]),
            "swap_iv_pre_eq_H3_sk2": int(swap_iv_pre == exp_swap_iv_pre),
            "wit_rc": int(kv_raw["wit_rc"]),
            "wit_ver": int(kv_raw["wit_ver"]),
            "wit_open": int(kv_raw["wit_open"]),
            "wit_first_diff": int(kv_raw["wit_first_diff"]),
            "clr_rc": int(kv_raw["clr_rc"]),
            "clr_ver": int(kv_raw["clr_ver"]),
            "clr_open": int(kv_raw["clr_open"]),
            "muty_rc": int(kv_raw["muty_rc"]),
            "muty_ver_true": int(kv_raw["muty_ver_true"]),
            "muty_ver_wrong": int(kv_raw["muty_ver_wrong"]),
            "muty_open_wrong": int(kv_raw["muty_open_wrong"]),
        }
        measurements["attack_faest_128f_mismatched_y"] = {
            "fresh_rho_queries": int(kv_ora_128f["queries"]),
            "all_rho_distinct": int(kv_ora_128f["all_rho_distinct"]),
            "all_ivpre_distinct": int(kv_ora_128f["all_ivpre_distinct"]),
            "offline_h23_hashes_total": int(kv_atk_128f["total_hashes"]),
            "offline_h23_hashes_max_per_call": int(kv_atk_128f["max_hashes_call"]),
            "exact_key_recovered": int(kv_atk_128f["recovered_k"] == kv_ora_128f["true_k"]),
            "forge_verify_rc": int(kv_atk_128f["forge_ver_rc"]),
            "forge_open_rc": int(kv_atk_128f["forge_open_rc"]),
            "attack_seconds": t_128f,
        }
        measurements["attack_faest_em_128f_mismatched_y"] = {
            "fresh_rho_queries": int(kv_ora_em["queries"]),
            "all_rho_distinct": int(kv_ora_em["all_rho_distinct"]),
            "all_ivpre_distinct": int(kv_ora_em["all_ivpre_distinct"]),
            "offline_h23_hashes_total": int(kv_atk_em["total_hashes"]),
            "candidate_prefixes": int(kv_atk_em["candidate_prefixes"]),
            "candidate_keys_tested": int(kv_atk_em["candidate_keys_total"]),
            "unique_key_matches": int(kv_atk_em["matches"]),
            "exact_key_recovered": int(kv_atk_em["recovered_k"] == kv_ora_em["true_k"]),
            "forge_verify_rc": int(kv_atk_em["forge_ver_rc"]),
            "forge_open_rc": int(kv_atk_em["forge_open_rc"]),
            "attack_seconds": t_em,
        }
        measurements["repaired_control"] = {
            "faest_128f_hon_rc": int(kv_fix["hon_rc"]),
            "faest_128f_hon_ver": int(kv_fix["hon_ver"]),
            "faest_128f_hon_open": int(kv_fix["hon_open"]),
            "faest_128f_zero_rc": int(kv_fix["zero_rc"]),
            "faest_128f_swap_rc": int(kv_fix["swap_rc"]),
            "faest_128f_wit_rc": int(kv_fix["wit_rc"]),
            "faest_128f_clr_rc": int(kv_fix["clr_rc"]),
            "faest_128f_muty_rc": int(kv_fix["muty_rc"]),
            "faest_em_128f_hon_rc": int(kv_em_fix["hon_rc"]),
            "faest_em_128f_hon_ver": int(kv_em_fix["hon_ver"]),
            "faest_em_128f_muty_rc": int(kv_em_fix["muty_rc"]),
            "faest_em_128f_zero_rc": int(kv_em_fix["zero_rc"]),
            "faest_em_128f_wit_rc": int(kv_em_fix["wit_rc"]),
            "faest_em_128f_clr_rc": int(kv_em_fix["clr_rc"]),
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
