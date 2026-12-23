#!/usr/bin/env python3
"""FAEST-14: Specification underspecification and prose-vs-pseudocode mismatches break literal-spec interoperability and KAT reproducibility.

Checks:
  1. Pinned SHA-256 digests of FAEST-spec.pdf, Reference_Implementation sources
     (verified identical across all 12 parameter sets), table_generator/
     vole_mult_tables.py, and Additional_Implementations/{avx2,aarch64}
     faest.inc, plus pdftotext anchors for every quoted specification passage.
  2. Item 1 (Fig. 7.12 ZK.AddRoundKeyBytes DegLift prose vs Add pseudocode,
     p. 54 vs Fig. 7.3 p. 48 & Fig. 7.1 p. 45): temporary-copy edit to
     faest_128f clearing the degree-1 top coefficient k_deg[1] per Fig. 7.3
     Signer.DegLift breaks the Fig. 7.3/7.17 zero-constraint invariant on 8/8
     signatures (non-zero tmp[7] on >600/640 encryption constraints vs 0/640
     unmodified, causing 8/8 signing aborts in any prover that checks z = 0,
     while an unchecked C build masks tmp[7] only because zk_hash_128_7_update
     hashes degrees 0..6 alone).
  3. Item 2 (Appendix B.3 / B.8 CRT table non-uniqueness, pp. 145-149 & §6.2
     p. 37): swapping two gates within the degree-8 F_4-tower place of shipped
     tables/tables_128f.h produces an alternate CRT table that passes 100% of
     Appendix B.6's complete verification (W_crt 120/120 columns, M_tree exact
     product, and all 128 * 120 = 15,360 basis pairs (x^i, e_j)), self-verifies
     8/8 in a temporary faest_128f build, yet fails bidirectional cross-
     verification 0/8 in both directions against unmodified faest_128f; signing
     the same (pk, msg) with deterministic rho = 0^128 under both tables yields
     two valid-under-respective-tables signatures sharing the exact same BAVC
     tree (identical iv_pre and c_1..c_{tau-1}) with distinct c_mult, chall_3,
     and decom_I openings.
  4. Item 3 (Fig. 8.2 H_3(sk || mu || rho) vs §8.1 sk = (x || k) encoding,
     pp. 64-65): both Reference (faest_impl.c:172-188) and AVX2/AArch64
     (faest.inc:58-66) hash k only; temporary-copy edit hashing x || k breaks
     8/8 KAT signature matches (0/8 match unmodified, 8/8 iv_pre
     match H_3(x || k || mu || rho)) while 8/8 still verify under unmodified
     faest_128f_verify.
  5. Item 4 (Overview §2.1 p. 7 vs normative Fig. 5.2 p. 27 BAVC leaf order):
     temporary-copy edit to bavc.c using contiguous leaf blocks rejects 8/8
     unmodified faest_128f signatures (0/8 accepted) and fails bavc_open on
     200/200 challenges (|S| = nDelta = 120 > T_open = 108 identically, vs
     ~64% acceptance under Fig. 5.2 interleaving; |S| = nDelta > T_open holds
     across all 12 parameter sets, because contiguous power-of-2 blocks prevent
     all cross-repetition path overlap; normative Fig. 5.2 itself is
     unambiguous).
  6. Item 5 (Deterministic-mode rho = NULL convention divergence vs 0^lambda
     note and inconsistent (!rho && rho_len) validation, §8.2 & Fig. 8.2 p. 65
     vs all 36 submitted directories; no shown security or KAT consequence):
     Fig. 8.2 (unnumbered opening line & line 2, p. 65) notes "set rho := 0^lambda"
     and §8.2 prose states "rho may simply be set to 0^lambda" for deterministic
     signing in (r, iv_pre) := H_3(sk || mu || rho).  Official NIST KAT signing
     always passes a random lambda-bit rho (faest_<set>.c:111-114, api.hpp:58-60),
     and passing an explicit 0^lambda buffer reproduces Fig. 8.2's output.
     However, across all 12 Reference dirs (faest_impl.c:181-183) and all 24
     AVX2/AArch64 dirs (faest.inc:61-62, faest.hpp:22), calling the documented
     deterministic shorthand rho = NULL, rho_len = 0 omits rho from H_3 instead
     of absorbing 0^lambda, producing different (mutually verifying, distinct-tree)
     signatures relative to Fig. 8.2's rho := 0^lambda note (0/8 byte matches,
     >5,000/5,170 differing bytes on faest_128f; no key recovery).  In addition,
     Reference faest_<set>_unpacked_sign_with_randomness (faest_<set>.c:128-138,
     all 12 sets) omits the (!rho && rho_len) guard present in
     faest_<set>_sign_with_randomness (faest_<set>.c:90), returning 0 on
     (NULL, 16) with byte-identical output to (NULL, 0), and AVX2/AArch64
     faest_sign (faest.inc:61-62, all 24 dirs) likewise accepts (nullptr, 16)
     identically to (nullptr, 0).  Verified live on unmodified Reference
     faest_128f and (when C++23 g++ + AVX2/AES-NI/PCLMUL are available)
     unmodified AVX2 faest_128f.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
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
AVX2_ROOT = SUBMISSION / "Additional_Implementations/avx2"
AARCH64_ROOT = SUBMISSION / "Additional_Implementations/aarch64"
SPEC_PDF = HERE / "FAEST-spec.pdf"
PARAMS_JSON = HERE / "internal-parameters.json"
CANDIDATE = "FAEST-14"
JOBS = min(16, os.cpu_count() or 8)
TIMEOUT = 120
N_TRIALS = 8

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

SPEC_SHA256 = "a880ae59c1f35e0a54a83316de85e2b70bf3ca80f1b4b593340008bc4ef9107b"

PINNED_REF_SHA256 = {
    "faest_aes_128.c": "71f7db11bf83dd44d9dac7c445a9a06140895cbc0c455a2946a80e40e57707fe",
    "tables/tables_128f.h": "b030e1c7c22864b9994bea2346015f1dbaa4a2076f4b45041d04418df7255411",
    "faest_impl.c": "90fd42dc5982ebd7107e0c26af6cf8bfe374298c69fc91dc354cfc607717af71",
    "bavc.c": "837e6f26675f1c8e32382e49ea68c1bc5ba7111a2276d365d234481c33ab1d83",
}

PINNED_REF_SET_C_SHA256 = {
    "faest_128s": "f291b3c19fa5243a01d1c7da4b1b3635863f2ad7664a76cd78bfc168d3668197",
    "faest_128f": "65e29537bf587a46ff35f1392f29729655a0ddb611a246f635f50829e2fd4880",
    "faest_192s": "4329f1b3433f0e41be3c9b553d4c735ee851e728e13106efe2c2a870d27a6391",
    "faest_192f": "b016c2d1be650a1f46101c9adb715b94aa43a35f25a980d26d95365a2bea4d4c",
    "faest_256s": "bb1e615a0edde026914351b033654e9ed81dbfc6381f23a417d0b0d92af77172",
    "faest_256f": "f611d58e122f0028e4e214239127f999ea51e6ef7ce1ea4c0341b03819a4288c",
    "faest_em_128s": "1db30e2e97f3cea5723ba498aa990ee3940c12308244a724a21d64d68bcdb805",
    "faest_em_128f": "ff26bb6569a20440c799589d21cfeb74986127c2e6758b94187deca36f6aa2bf",
    "faest_em_192s": "1c9d85ac80ca45cc4c587b37209f26bd2818d3952fe300cc3295f02c65c76be1",
    "faest_em_192f": "1510659b7f49c661664e849d72db89bc8218b015ed5bdf6bb00b7293a40f4f55",
    "faest_em_256s": "a1010468505ba9c8f66d3f861b9f1f2a7a6fc963a33a8cbd1c060765e120de10",
    "faest_em_256f": "1b49bf1a1b87c8c0cf4e0c6f821c9c4038c55fb71b46128e6dbb510f954fd967",
}

PINNED_SINGLE_SHA256 = {
    "Reference_Implementation/table_generator/vole_mult_tables.py":
        "72e732f1f0135baafc6483cfac357256b37b55eeb48db2d396a200dd1e83d8df",
    "Additional_Implementations/avx2/*/faest.hpp":
        "1dc08419740a7441128da2754bf8ef73389dd9c9a2d7f4a317c4db3cec993403",
    "Additional_Implementations/aarch64/*/faest.hpp":
        "1dc08419740a7441128da2754bf8ef73389dd9c9a2d7f4a317c4db3cec993403",
    "Additional_Implementations/avx2/*/faest.inc":
        "58086c874ca32b3f253a22869996166b82e737eb27b4a7c2bef6de3e8ec009fe",
    "Additional_Implementations/aarch64/*/faest.inc":
        "58086c874ca32b3f253a22869996166b82e737eb27b4a7c2bef6de3e8ec009fe",
}

HOST_AVX2_FLAGS = {
    "avx", "avx2", "bmi1", "bmi2", "fma", "movbe", "abm", "popcnt",
    "f16c", "rdrand", "fsgsbase", "aes", "pclmulqdq",
}

# Field modulus P_128(x) = x^128 + x^7 + x^2 + x + 1 (FAEST-spec.pdf Table 3.1).
P_128 = (1 << 128) | (1 << 7) | (1 << 2) | (1 << 1) | 1

OPENSSL_PROBE_C = """\
#include <openssl/evp.h>
int main(void) { return EVP_aes_128_ecb() == NULL; }
"""

AVX2_CXX23_PROBE_CPP = """\
#include <immintrin.h>
#include <stdint.h>
int main() {
  [[assume(true)]];
  __m256i a = _mm256_set1_epi32(1);
  __m256i b = _mm256_xor_si256(a, a);
  __m128i c = _mm_set1_epi32(2);
  __m128i d = _mm_aesenc_si128(c, c);
  __m128i e = _mm_clmulepi64_si128(d, c, 0);
  volatile int sink = _mm256_cvtsi256_si32(b) ^ _mm_cvtsi128_si32(e);
  (void)sink;
  return 0;
}
"""

# Minimal deterministic gen/ver driver linked against unmodified or single-file
# mutated faest_128f object sets.
DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "bavc.h"
#include "faest_128f.h"
#include "instances.h"
#include "utils.h"

#define N_TRIALS 8
#define MSG_LEN 24

typedef struct {
  uint8_t pk[FAEST_128F_PUBLIC_KEY_SIZE];
  uint8_t sk[FAEST_128F_PRIVATE_KEY_SIZE];
  uint8_t msg[MSG_LEN];
  uint8_t sig[FAEST_128F_SIGNATURE_SIZE];
} record_t;

int faest_test_tmp7_nonzero_bytes = 0;

static uint64_t rng_state = UINT64_C(0xFAE5714000000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

static int check_open(const uint8_t* pk, const uint8_t* msg, size_t ml,
                      const uint8_t* sig, size_t sl) {
  unsigned char sm[MSG_LEN + FAEST_128F_SIGNATURE_SIZE];
  unsigned char out[MSG_LEN + FAEST_128F_SIGNATURE_SIZE];
  memcpy(sm, msg, ml);
  memcpy(sm + ml, sig, sl);
  unsigned long long outlen = 0;
  int rc = crypto_sign_open(out, &outlen, sm, ml + sl, pk);
  if (rc != 0) return rc;
  return (outlen == ml && memcmp(out, msg, ml) == 0) ? 0 : -98;
}

int main(int argc, char** argv) {
  if (argc < 3) return 2;
  if (strcmp(argv[1], "gen") == 0) {
    record_t recs[N_TRIALS];
    uint8_t rho_zero[16] = {0};
    int sign_ok = 0, self_ver = 0, self_open = 0;
    int sigs_with_nonzero_tmp7 = 0, total_nonzero_tmp7 = 0;
    for (int i = 0; i < N_TRIALS; i++) {
      if (faest_128f_keygen(recs[i].pk, recs[i].sk) != 0) return 3;
      memset(recs[i].msg, 0, MSG_LEN);
      snprintf((char*)recs[i].msg, MSG_LEN, "FAEST-14 interop #%02d", i);
      size_t sl = FAEST_128F_SIGNATURE_SIZE;
      faest_test_tmp7_nonzero_bytes = 0;
      if (faest_128f_sign_with_randomness(recs[i].sk, recs[i].msg, MSG_LEN,
                                          rho_zero, sizeof(rho_zero),
                                          recs[i].sig, &sl) == 0 &&
          sl == FAEST_128F_SIGNATURE_SIZE) {
        sign_ok++;
      }
      if (faest_test_tmp7_nonzero_bytes > 0) sigs_with_nonzero_tmp7++;
      total_nonzero_tmp7 += faest_test_tmp7_nonzero_bytes;
      if (faest_128f_verify(recs[i].pk, recs[i].msg, MSG_LEN,
                            recs[i].sig, FAEST_128F_SIGNATURE_SIZE) == 0) {
        self_ver++;
      }
      if (check_open(recs[i].pk, recs[i].msg, MSG_LEN,
                     recs[i].sig, FAEST_128F_SIGNATURE_SIZE) == 0) {
        self_open++;
      }
    }
    FILE* fp = fopen(argv[2], "wb");
    if (!fp) return 4;
    if (fwrite(recs, sizeof(record_t), N_TRIALS, fp) != N_TRIALS) {
      fclose(fp);
      return 5;
    }
    fclose(fp);
    printf("sign_ok=%d\nself_ver=%d\nself_open=%d\nsigs_nonzero_tmp7=%d\ntotal_nonzero_tmp7=%d\n",
           sign_ok, self_ver, self_open, sigs_with_nonzero_tmp7, total_nonzero_tmp7);
    return 0;
  }
  if (strcmp(argv[1], "ver") == 0) {
    record_t recs[N_TRIALS];
    FILE* fp = fopen(argv[2], "rb");
    if (!fp) return 6;
    if (fread(recs, sizeof(record_t), N_TRIALS, fp) != N_TRIALS) {
      fclose(fp);
      return 7;
    }
    fclose(fp);
    int ver_ok = 0, open_ok = 0;
    for (int i = 0; i < N_TRIALS; i++) {
      if (faest_128f_verify(recs[i].pk, recs[i].msg, MSG_LEN,
                            recs[i].sig, FAEST_128F_SIGNATURE_SIZE) == 0) {
        ver_ok++;
      }
      if (check_open(recs[i].pk, recs[i].msg, MSG_LEN,
                     recs[i].sig, FAEST_128F_SIGNATURE_SIZE) == 0) {
        open_ok++;
      }
    }
    printf("ver_ok=%d\nopen_ok=%d\n", ver_ok, open_ok);
    return 0;
  }
  if (strcmp(argv[1], "bavc") == 0) {
    const faest_paramset_t* params = faest_get_paramset(FAEST_128F);
    uint8_t root_key[16], iv[16];
    randombytes(root_key, sizeof(root_key));
    randombytes(iv, sizeof(iv));
    bavc_t bavc;
    bavc_commit(&bavc, root_key, iv, params);
    uint8_t* decom = malloc(params->tau * 3 * 16 + params->T_open * 16);
    if (!decom) return 9;
    int opened = 0;
    for (int t = 0; t < 200; t++) {
      uint8_t ch[16];
      randombytes(ch, sizeof(ch));
      ch[15] = 0;  // clear top w_grind=8 bits
      uint16_t idelta[17];
      decode_all_chall_3(idelta, ch, params);
      if (bavc_open(decom, &bavc, idelta, params)) opened++;
    }
    free(decom);
    bavc_clear(&bavc);
    printf("bavc_open_ok=%d\nbavc_trials=200\n", opened);
    return 0;
  }
  if (strcmp(argv[1], "det") == 0) {
    if (argc != 4) return 10;
    record_t recs[N_TRIALS];
    FILE* fp = fopen(argv[2], "rb");
    if (!fp) return 11;
    if (fread(recs, sizeof(record_t), N_TRIALS, fp) != N_TRIALS) {
      fclose(fp);
      return 12;
    }
    fclose(fp);
    typedef struct {
      uint8_t sig_zero[FAEST_128F_SIGNATURE_SIZE];
      uint8_t sig_null0[FAEST_128F_SIGNATURE_SIZE];
      uint8_t sig_unp_null16[FAEST_128F_SIGNATURE_SIZE];
    } det_rec_t;
    det_rec_t det[N_TRIALS];
    uint8_t rho_zero[16] = {0};
    int packed_zero_ok = 0, packed_zero_matches_base = 0;
    int packed_zero_ver = 0, packed_zero_open = 0;
    int packed_null0_ok = 0, packed_null0_ver = 0, packed_null0_open = 0;
    int packed_null16_rejected = 0;
    int packed_nonnull_len0_ok = 0, packed_nonnull_len0_matches_null0 = 0;
    int unpacked_zero_ok = 0, unpacked_zero_matches_packed = 0;
    int unpacked_null0_ok = 0, unpacked_null0_matches_packed = 0;
    int unpacked_null16_ok = 0, unpacked_null16_matches_null0 = 0;
    int unpacked_null16_ver = 0, unpacked_null16_open = 0;
    for (int i = 0; i < N_TRIALS; i++) {
      size_t sl = FAEST_128F_SIGNATURE_SIZE;
      if (faest_128f_sign_with_randomness(recs[i].sk, recs[i].msg, MSG_LEN,
                                          rho_zero, sizeof(rho_zero),
                                          det[i].sig_zero, &sl) == 0 &&
          sl == FAEST_128F_SIGNATURE_SIZE) {
        packed_zero_ok++;
        if (memcmp(det[i].sig_zero, recs[i].sig, FAEST_128F_SIGNATURE_SIZE) == 0)
          packed_zero_matches_base++;
        if (faest_128f_verify(recs[i].pk, recs[i].msg, MSG_LEN,
                              det[i].sig_zero, FAEST_128F_SIGNATURE_SIZE) == 0)
          packed_zero_ver++;
        if (check_open(recs[i].pk, recs[i].msg, MSG_LEN,
                       det[i].sig_zero, FAEST_128F_SIGNATURE_SIZE) == 0)
          packed_zero_open++;
      }

      sl = FAEST_128F_SIGNATURE_SIZE;
      if (faest_128f_sign_with_randomness(recs[i].sk, recs[i].msg, MSG_LEN,
                                          NULL, 0,
                                          det[i].sig_null0, &sl) == 0 &&
          sl == FAEST_128F_SIGNATURE_SIZE) {
        packed_null0_ok++;
        if (faest_128f_verify(recs[i].pk, recs[i].msg, MSG_LEN,
                              det[i].sig_null0, FAEST_128F_SIGNATURE_SIZE) == 0)
          packed_null0_ver++;
        if (check_open(recs[i].pk, recs[i].msg, MSG_LEN,
                       det[i].sig_null0, FAEST_128F_SIGNATURE_SIZE) == 0)
          packed_null0_open++;
      }

      uint8_t scratch[FAEST_128F_SIGNATURE_SIZE];
      sl = FAEST_128F_SIGNATURE_SIZE;
      if (faest_128f_sign_with_randomness(recs[i].sk, recs[i].msg, MSG_LEN,
                                          NULL, 16, scratch, &sl) == -1) {
        packed_null16_rejected++;
      }

      sl = FAEST_128F_SIGNATURE_SIZE;
      if (faest_128f_sign_with_randomness(recs[i].sk, recs[i].msg, MSG_LEN,
                                          rho_zero, 0, scratch, &sl) == 0 &&
          sl == FAEST_128F_SIGNATURE_SIZE) {
        packed_nonnull_len0_ok++;
        if (memcmp(scratch, det[i].sig_null0, FAEST_128F_SIGNATURE_SIZE) == 0)
          packed_nonnull_len0_matches_null0++;
      }

      faest_128f_unpacked_private_key_t usk;
      if (faest_128f_unpack_private_key(&usk, recs[i].sk) != 0) return 13;

      sl = FAEST_128F_SIGNATURE_SIZE;
      if (faest_128f_unpacked_sign_with_randomness(&usk, recs[i].msg, MSG_LEN,
                                                   rho_zero, sizeof(rho_zero),
                                                   scratch, &sl) == 0 &&
          sl == FAEST_128F_SIGNATURE_SIZE) {
        unpacked_zero_ok++;
        if (memcmp(scratch, det[i].sig_zero, FAEST_128F_SIGNATURE_SIZE) == 0)
          unpacked_zero_matches_packed++;
      }

      sl = FAEST_128F_SIGNATURE_SIZE;
      if (faest_128f_unpacked_sign_with_randomness(&usk, recs[i].msg, MSG_LEN,
                                                   NULL, 0, scratch, &sl) == 0 &&
          sl == FAEST_128F_SIGNATURE_SIZE) {
        unpacked_null0_ok++;
        if (memcmp(scratch, det[i].sig_null0, FAEST_128F_SIGNATURE_SIZE) == 0)
          unpacked_null0_matches_packed++;
      }

      sl = FAEST_128F_SIGNATURE_SIZE;
      if (faest_128f_unpacked_sign_with_randomness(&usk, recs[i].msg, MSG_LEN,
                                                   NULL, 16,
                                                   det[i].sig_unp_null16, &sl) == 0 &&
          sl == FAEST_128F_SIGNATURE_SIZE) {
        unpacked_null16_ok++;
        if (memcmp(det[i].sig_unp_null16, det[i].sig_null0, FAEST_128F_SIGNATURE_SIZE) == 0)
          unpacked_null16_matches_null0++;
        if (faest_128f_verify(recs[i].pk, recs[i].msg, MSG_LEN,
                              det[i].sig_unp_null16, FAEST_128F_SIGNATURE_SIZE) == 0)
          unpacked_null16_ver++;
        if (check_open(recs[i].pk, recs[i].msg, MSG_LEN,
                       det[i].sig_unp_null16, FAEST_128F_SIGNATURE_SIZE) == 0)
          unpacked_null16_open++;
      }
      faest_128f_clear_unpacked_private_key(&usk);
    }
    FILE* out = fopen(argv[3], "wb");
    if (!out) return 14;
    if (fwrite(det, sizeof(det_rec_t), N_TRIALS, out) != N_TRIALS) {
      fclose(out);
      return 15;
    }
    fclose(out);
    printf("packed_zero_ok=%d\npacked_zero_matches_base=%d\n"
           "packed_zero_ver=%d\npacked_zero_open=%d\n"
           "packed_null0_ok=%d\npacked_null0_ver=%d\npacked_null0_open=%d\n"
           "packed_null16_rejected=%d\n"
           "packed_nonnull_len0_ok=%d\npacked_nonnull_len0_matches_null0=%d\n"
           "unpacked_zero_ok=%d\nunpacked_zero_matches_packed=%d\n"
           "unpacked_null0_ok=%d\nunpacked_null0_matches_packed=%d\n"
           "unpacked_null16_ok=%d\nunpacked_null16_matches_null0=%d\n"
           "unpacked_null16_ver=%d\nunpacked_null16_open=%d\n",
           packed_zero_ok, packed_zero_matches_base,
           packed_zero_ver, packed_zero_open,
           packed_null0_ok, packed_null0_ver, packed_null0_open,
           packed_null16_rejected,
           packed_nonnull_len0_ok, packed_nonnull_len0_matches_null0,
           unpacked_zero_ok, unpacked_zero_matches_packed,
           unpacked_null0_ok, unpacked_null0_matches_packed,
           unpacked_null16_ok, unpacked_null16_matches_null0,
           unpacked_null16_ver, unpacked_null16_open);
    return 0;
  }
  return 8;
}
"""

AVX2_DET_DRIVER_CPP = r"""
#include <cstdint>
#include <cstdio>
#include <cstring>
#include "all.inc"

using P = faest::v3::faest_128_f;

#define N_TRIALS 8
#define MSG_LEN 24

struct record_t {
  uint8_t pk[32];
  uint8_t sk[32];
  uint8_t msg[MSG_LEN];
  uint8_t sig[5170];
};

struct det_rec_t {
  uint8_t sig_zero[5170];
  uint8_t sig_null0[5170];
  uint8_t sig_null16[5170];
};

static_assert(faest::FAEST_PUBLIC_KEY_BYTES<P> == 32);
static_assert(faest::FAEST_SECRET_KEY_BYTES<P> == 32);
static_assert(faest::FAEST_SIGNATURE_BYTES<P> == 5170);

int main(int argc, char** argv) {
  if (argc != 3) return 2;
  record_t recs[N_TRIALS];
  FILE* fp = fopen(argv[1], "rb");
  if (!fp) return 3;
  if (fread(recs, sizeof(record_t), N_TRIALS, fp) != N_TRIALS) {
    fclose(fp);
    return 4;
  }
  fclose(fp);

  det_rec_t det[N_TRIALS];
  uint8_t rho_zero[16] = {0};
  int avx2_zero_ok = 0, avx2_zero_ver = 0;
  int avx2_null0_ok = 0, avx2_null0_ver = 0;
  int avx2_null16_ok = 0, avx2_null16_ver = 0, avx2_null16_matches_null0 = 0;
  int avx2_cross_ver_ref_zero = 0;

  for (int i = 0; i < N_TRIALS; i++) {
    if (faest::faest_verify<P>(recs[i].sig, recs[i].msg, MSG_LEN, recs[i].pk))
      avx2_cross_ver_ref_zero++;

    if (faest::faest_sign<P>(det[i].sig_zero, recs[i].msg, MSG_LEN, recs[i].sk,
                             rho_zero, sizeof(rho_zero))) {
      avx2_zero_ok++;
      if (faest::faest_verify<P>(det[i].sig_zero, recs[i].msg, MSG_LEN, recs[i].pk))
        avx2_zero_ver++;
    }
    if (faest::faest_sign<P>(det[i].sig_null0, recs[i].msg, MSG_LEN, recs[i].sk,
                             nullptr, 0)) {
      avx2_null0_ok++;
      if (faest::faest_verify<P>(det[i].sig_null0, recs[i].msg, MSG_LEN, recs[i].pk))
        avx2_null0_ver++;
    }
    if (faest::faest_sign<P>(det[i].sig_null16, recs[i].msg, MSG_LEN, recs[i].sk,
                             nullptr, 16)) {
      avx2_null16_ok++;
      if (faest::faest_verify<P>(det[i].sig_null16, recs[i].msg, MSG_LEN, recs[i].pk))
        avx2_null16_ver++;
      if (memcmp(det[i].sig_null16, det[i].sig_null0, 5170) == 0)
        avx2_null16_matches_null0++;
    }
  }

  FILE* out = fopen(argv[2], "wb");
  if (!out) return 5;
  if (fwrite(det, sizeof(det_rec_t), N_TRIALS, out) != N_TRIALS) {
    fclose(out);
    return 6;
  }
  fclose(out);

  printf("avx2_zero_ok=%d\navx2_zero_ver=%d\n"
         "avx2_null0_ok=%d\navx2_null0_ver=%d\n"
         "avx2_null16_ok=%d\navx2_null16_ver=%d\navx2_null16_matches_null0=%d\n"
         "avx2_cross_ver_ref_zero=%d\n",
         avx2_zero_ok, avx2_zero_ver,
         avx2_null0_ok, avx2_null0_ver,
         avx2_null16_ok, avx2_null16_ver, avx2_null16_matches_null0,
         avx2_cross_ver_ref_zero);
  return 0;
}
"""

# Exact single-file edits for the four literal-specification variants.
DEGLIFT_OLD = """\
  for (unsigned int i = 0; i < Nstbytes; i++) {
    bfSSS_add(&out_deg[7][i], &in_deg[7][i], &k_deg[1][i]);
    bfSSS_add(&out_deg[6][i], &in_deg[6][i], &k_deg[0][i]);
  }"""

DEGLIFT_NEW = """\
  for (unsigned int i = 0; i < Nstbytes; i++) {
    /* Literal Fig. 7.12 prose + Fig. 7.3 Signer.DegLift zeroes the top coeff k_deg[1]. */
    out_deg[7][i] = in_deg[7][i];
    bfSSS_add(&out_deg[6][i], &in_deg[6][i], &k_deg[0][i]);
  }"""

TMP7_PROBE_OLD = """\
      // NOTE: getting the z's
      zk_hash_SSS_7_update(hasher, tmp);"""

TMP7_PROBE_NEW = """\
      {
        extern int faest_test_tmp7_nonzero_bytes;
        uint8_t z7_bytes[sizeof(bfSSS_t)];
        bfSSS_store(z7_bytes, &tmp[7]);
        uint8_t acc_z7 = 0;
        for (size_t zi = 0; zi < sizeof(z7_bytes); zi++) acc_z7 |= z7_bytes[zi];
        if (acc_z7 != 0) faest_test_tmp7_nonzero_bytes++;
      }
      // NOTE: getting the z's
      zk_hash_SSS_7_update(hasher, tmp);"""

H3_OLD = """\
static void hash_r_iv(uint8_t* root_key, uint8_t* iv_pre, uint8_t* iv, const uint8_t* owf_key,
                      const uint8_t* mu, const uint8_t* rho, size_t rho_size, unsigned int lambda) {
  const unsigned int lambda_bytes = lambda / 8;

  {
    H3_context_t h3_ctx;
    H3_init(&h3_ctx, lambda);
    H3_update(&h3_ctx, owf_key, lambda_bytes);
    H3_update(&h3_ctx, mu, lambda_bytes * 2);
    if (rho && rho_size) {
      H3_update(&h3_ctx, rho, rho_size);
    }
    H3_final(&h3_ctx, root_key, lambda_bytes, iv_pre);
  }

  hash_iv(iv, iv_pre, mu, lambda);
}"""

H3_NEW = """\
static void hash_r_iv(uint8_t* root_key, uint8_t* iv_pre, uint8_t* iv, const uint8_t* owf_input,
                      size_t owf_input_size, const uint8_t* owf_key,
                      const uint8_t* mu, const uint8_t* rho, size_t rho_size, unsigned int lambda) {
  const unsigned int lambda_bytes = lambda / 8;

  {
    H3_context_t h3_ctx;
    H3_init(&h3_ctx, lambda);
    H3_update(&h3_ctx, owf_input, owf_input_size);
    H3_update(&h3_ctx, owf_key, lambda_bytes);
    H3_update(&h3_ctx, mu, lambda_bytes * 2);
    if (rho && rho_size) {
      H3_update(&h3_ctx, rho, rho_size);
    }
    H3_final(&h3_ctx, root_key, lambda_bytes, iv_pre);
  }

  hash_iv(iv, iv_pre, mu, lambda);
}"""

H3_CALL_OLD = "hash_r_iv(rootkey, signature_iv_pre(sig, params), iv, owf_key, mu, rho, rholen, lambda);"
H3_CALL_NEW = "hash_r_iv(rootkey, signature_iv_pre(sig, params), iv, owf_input, params->owf_input_size, owf_key, mu, rho, rholen, lambda);"

BAVC_POS_OLD = """\
ATTR_PURE static inline unsigned int pos_in_tree(unsigned int i, unsigned int j,
                                                 const faest_paramset_t* params) {
  const unsigned int tmp = 1 << (params->k - 1);
  if (j < tmp) {
    return params->L - 1 + params->tau * j + i;
  }
  // mod 2^(k-1) is the same as & 2^(k-1)-1
  const unsigned int mask = tmp - 1;
  return params->L - 1 + params->tau * tmp + params->tau1 * (j & mask) + i;
}"""

BAVC_POS_NEW = """\
ATTR_PURE static inline unsigned int pos_in_tree(unsigned int i, unsigned int j,
                                                 const faest_paramset_t* params) {
  /* Literal §2.1 contiguous block indexing (generalizing i*N + j for tau1 > 0). */
  const unsigned int n1 = 1u << params->k;
  const unsigned int n0 = 1u << (params->k - 1);
  const unsigned int base =
      (i < params->tau1) ? (i * n1) : (params->tau1 * n1 + (i - params->tau1) * n0);
  return params->L - 1 + base + j;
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


def pdf_page(pdftotext: str, page: int) -> str:
    res = run([pdftotext, "-f", str(page), "-l", str(page), "-layout", str(SPEC_PDF), "-"])
    if res.returncode != 0:
        raise RuntimeError(f"pdftotext failed on page {page}: {res.stderr}")
    return " ".join(res.stdout.split())


def check_spec_anchors(pdftotext: str) -> dict[str, bool]:
    pages = {p: pdf_page(pdftotext, p) for p in (7, 27, 37, 45, 48, 54, 64, 65, 145, 146, 148, 149)}
    return {
        "spec_item1_deglift_prose_vs_add_pseudocode_p45_p48_p54": (
            "Signer: VOLE-ZK operations" in pages[45]
            and "Add:" in pages[45]
            and "Signer.DegLift" in pages[48]
            and "where z = 0" in pages[48]
            and "ZK.AddRoundKeyBytes (Figure 7.12)" in pages[54]
            and "lifts this degree-1 VOLE commitment to a byte to a degree-7 commitment and adds it to the state byte" in pages[54]
            and "ZK.ByteCombine" in pages[54]
        ),
        "spec_item2_crt_tables_underspecified_and_offline_ref_p37_p145_p149": (
            "6.2 Precomputed CRT Tables" in pages[37]
            and "tables folder of each reference implementation" in pages[37]
            and "regenerating or auditing the tables from scratch using only the parameters" in pages[145]
            and "self-contained check of Appendix B.6" in pages[145]
            and "F4 tower" in pages[146]
            and "one degree-2 place of the projective line" in pages[146]
            and "B.6 Verification" in pages[148]
            and "basis pairs" in pages[148]
            and "One aspect that cannot change is the ordering of the AND gates" in pages[149]
            and "within a place, the gate order of the recursive construction" in pages[149]
            and "comparing its output against the tables offline" in pages[149]
        ),
        "spec_item3_h3_sk_vs_encoded_sk_p64_p65": (
            "sk := k" in pages[64]
            and "sk = (x" in pages[64]
            and "FAEST.Sign(msg, sk, pk" in pages[65]
            and ":= H3 (sk" in pages[65]
        ),
        "spec_item4_bavc_overview_contiguous_vs_fig52_interleaved_p7_p27": (
            "consecutive blocks of size N" in pages[7]
            and "leaf at index i" in pages[7]
            and "BAVC.PosInTree(i, j)" in pages[27]
            and "return L" in pages[27]
        ),
        "spec_item5_deterministic_rho_zero_lambda_p65": (
            "// For deterministic signing, set ρ := 0λ" in pages[65]
            and "2: (r, ivpre ) := H3 (sk∥µ∥ρ)" in pages[65]
            and "in fully deterministic signing scenarios, ρ may simply be set to 0λ" in pages[65]
        ),
    }


# ---------------------------------------------------------------------------
# GF(2)[x] helpers and complete Appendix B.6 verification for tables_128f.h
# ---------------------------------------------------------------------------

def pdeg(a: int) -> int:
    return a.bit_length() - 1


def pmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
    return r


def pmod(a: int, m: int) -> int:
    d = pdeg(m)
    while a and pdeg(a) >= d:
        a ^= m << (pdeg(a) - d)
    return a


def parse_tables_128f(path: Path) -> dict[str, list[int]]:
    text = path.read_text()

    def parse_2d(name: str) -> list[int]:
        m = re.search(rf"{name}\[[^\]]+\]\[[^\]]+\]\s*=\s*\{{(.*?)\}};", text, re.S)
        if not m:
            raise RuntimeError(f"{name} missing from {path}")
        rows = []
        for rm in re.finditer(r"\{([^}]+)\}", m.group(1)):
            words = [int(w.strip().rstrip("ULLull"), 16) for w in rm.group(1).split(",")]
            val = 0
            for idx, word in enumerate(words):
                val |= word << (64 * idx)
            rows.append(val)
        return rows

    def parse_1d(name: str) -> list[int]:
        m = re.search(rf"{name}\[[^\]]+\]\s*=\s*\{{(.*?)\}};", text, re.S)
        if not m:
            raise RuntimeError(f"{name} missing from {path}")
        return [int(w.strip().rstrip("ULLull"), 16) for w in m.group(1).split(",") if w.strip()]

    m_tree_words = parse_1d("FAEST_128F_M_TREE")
    m_tree = 0
    for idx, word in enumerate(m_tree_words):
        m_tree |= word << (64 * idx)

    return {
        "F": parse_2d("FAEST_128F_F"),
        "G": parse_2d("FAEST_128F_G"),
        "W_tree": parse_2d("FAEST_128F_W_TREE"),
        "W_gate": parse_2d("FAEST_128F_W_GATE"),
        "W_crt": parse_2d("FAEST_128F_W_CRT"),
        "tree_moduli": parse_1d("FAEST_128F_TREE_MODULI"),
        "M_tree": [m_tree],
    }


def swap_table_gates(tbl: dict[str, list[int]], g1: int, g2: int) -> dict[str, list[int]]:
    """Return a copy of tbl with gates g1 and g2 swapped across F, G, and W_gate."""
    F = list(tbl["F"])
    G = list(tbl["G"])
    F[g1], F[g2] = F[g2], F[g1]
    G[g1], G[g2] = G[g2], G[g1]
    Wg = []
    for row in tbl["W_gate"]:
        b1 = (row >> g1) & 1
        b2 = (row >> g2) & 1
        if b1 != b2:
            row ^= (1 << g1) | (1 << g2)
        Wg.append(row)
    return {
        "F": F,
        "G": G,
        "W_tree": list(tbl["W_tree"]),
        "W_gate": Wg,
        "W_crt": list(tbl["W_crt"]),
        "tree_moduli": list(tbl["tree_moduli"]),
        "M_tree": list(tbl["M_tree"]),
    }


def write_tables_128f_h(orig_path: Path, tbl: dict[str, list[int]], dst_path: Path) -> None:
    """Emit a modified tables_128f.h preserving macros and formatting."""
    text = orig_path.read_text()

    def fmt_2d(rows: list[int], words: int) -> str:
        lines = []
        for row in rows:
            ws = [f"0x{(row >> (64 * w)) & ((1 << 64) - 1):016x}ULL" for w in range(words)]
            lines.append("  { " + ", ".join(ws) + " },")
        return "\n" + "\n".join(lines) + "\n"

    for cname, key, words in (
        ("FAEST_128F_F", "F", 2),
        ("FAEST_128F_G", "G", 2),
        ("FAEST_128F_W_GATE", "W_gate", 5),
    ):
        pat = re.compile(rf"({cname}\[[^\]]+\]\[[^\]]+\]\s*=\s*\{{)(.*?)(\}};)", re.S)
        new_body = fmt_2d(tbl[key], words)
        text, n = pat.subn(lambda m, b=new_body: m.group(1) + b + m.group(3), text, count=1)
        if n != 1:
            raise RuntimeError(f"failed to substitute {cname}")
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_text(text)


def verify_appendix_b6(tbl: dict[str, list[int]]) -> dict[str, int | bool]:
    """Complete Appendix B.6 verification for lambda=128, w_grind=8 (128*120 = 15,360 pairs)."""
    lam, nb = 128, 120
    F, G = tbl["F"], tbl["G"]
    Wt, Wg, Wcrt = tbl["W_tree"], tbl["W_gate"], tbl["W_crt"]
    moduli = tbl["tree_moduli"]
    m_tree = tbl["M_tree"][0]
    ng = len(F)

    # (1) M_tree == prod(M_i).
    prod_m = 1
    for m in moduli:
        prod_m = pmul(prod_m, m)
    m_tree_ok = prod_m == m_tree

    # (2) W_crt is exact CRT lift of tree moduli (120 columns).
    wcrt_cols = [
        sum(((Wcrt[r] >> j) & 1) << r for r in range(lam))
        for j in range(nb)
    ]
    wcrt_ok_cols = 0
    degs = [pdeg(m) for m in moduli]
    off = 0
    for t, mt in enumerate(moduli):
        for b in range(degs[t]):
            col = wcrt_cols[off + b]
            ok = pdeg(col) < nb and pmod(col, mt) == (1 << b)
            if ok:
                for u, mu in enumerate(moduli):
                    if u != t and pmod(col, mu) != 0:
                        ok = False
                        break
            if ok:
                wcrt_ok_cols += 1
        off += degs[t]

    # (3) All 128 * 120 = 15,360 basis pairs (u, Delta') = (x^i, e_j).
    # Precompute column bitmasks so each basis pair runs in O(popcount) XORs.
    f_cols = [sum(((F[e] >> i) & 1) << e for e in range(ng)) for i in range(lam)]
    g_cols = [sum(((G[e] >> j) & 1) << e for e in range(ng)) for j in range(nb)]
    wt_cols = [sum(((Wt[r] >> k) & 1) << r for r in range(lam)) for k in range(nb)]
    wg_cols = [sum(((Wg[r] >> e) & 1) << r for r in range(lam)) for e in range(ng)]

    # Precompute 8-bit chunk lookup tables for W_tree and W_gate recombination.
    wt_lut = []
    for byte_idx in range((nb + 7) // 8):
        lut = [0] * 256
        base = byte_idx * 8
        for m in range(1, 256):
            lsb = m & -m
            bit = lsb.bit_length() - 1
            idx = base + bit
            lut[m] = lut[m ^ lsb] ^ (wt_cols[idx] if idx < nb else 0)
        wt_lut.append(lut)

    wg_lut = []
    for byte_idx in range((ng + 7) // 8):
        lut = [0] * 256
        base = byte_idx * 8
        for m in range(1, 256):
            lsb = m & -m
            bit = lsb.bit_length() - 1
            idx = base + bit
            lut[m] = lut[m ^ lsb] ^ (wg_cols[idx] if idx < ng else 0)
        wg_lut.append(lut)

    # Precompute (x^i mod M_t) and (Delta_j mod M_t) for tree residues.
    xi_mod = [[pmod(1 << i, mt) for mt in moduli] for i in range(lam)]
    dj_mod = [[pmod(wcrt_cols[j], mt) for mt in moduli] for j in range(nb)]
    offsets = []
    acc = 0
    for d in degs:
        offsets.append(acc)
        acc += d

    # Note: for Delta_j = W_crt * e_j, dj_mod[j][t] is non-zero ONLY for the
    # single tree t owning bit j! Verify using general loop over all trees.
    basis_pass = 0
    n_wt_bytes = len(wt_lut)
    n_wg_bytes = len(wg_lut)
    for i in range(lam):
        fc = f_cols[i]
        xi_m = xi_mod[i]
        for j in range(nb):
            # Exact RHS: x^i * Delta_j mod P_128(x)
            expected = pmod(wcrt_cols[j] << i, P_128)
            # Tree residue vector res_tau(x^i, Delta_j)
            rvec = 0
            dj_m = dj_mod[j]
            for t in range(len(moduli)):
                if dj_m[t]:
                    rvec |= pmod(pmul(xi_m[t], dj_m[t]), moduli[t]) << offsets[t]
            # Gate vector (F * x^i) * (G * e_j)
            gm = fc & g_cols[j]
            out = 0
            rv = rvec
            for b in range(n_wt_bytes):
                if rv & 0xff:
                    out ^= wt_lut[b][rv & 0xff]
                rv >>= 8
            gv = gm
            for b in range(n_wg_bytes):
                if gv & 0xff:
                    out ^= wg_lut[b][gv & 0xff]
                gv >>= 8
            if out == expected:
                basis_pass += 1

    return {
        "m_tree_ok": m_tree_ok,
        "wcrt_columns_ok": wcrt_ok_cols,
        "wcrt_columns_total": nb,
        "basis_pairs_ok": basis_pass,
        "basis_pairs_total": lam * nb,
        "all_ok": m_tree_ok and wcrt_ok_cols == nb and basis_pass == lam * nb,
    }


def decode_chall3_128f(chall3: bytes) -> list[int]:
    """Decode FAEST-128f chall_3 into tau=17 challenge indices (d_0=8, d_{1..16}=7)."""
    val = int.from_bytes(chall3, "little")
    out = [val & 0xff]
    bit_pos = 8
    for _ in range(16):
        out.append((val >> bit_pos) & 0x7f)
        bit_pos += 7
    return out


def parse_records(path: Path) -> list[dict[str, bytes]]:
    data = path.read_bytes()
    rec_size = 32 + 32 + 24 + 5170
    if len(data) != N_TRIALS * rec_size:
        raise RuntimeError(f"unexpected record file size: {len(data)}")
    recs = []
    for i in range(N_TRIALS):
        chunk = data[i * rec_size : (i + 1) * rec_size]
        recs.append({
            "pk": chunk[0:32],
            "sk": chunk[32:64],
            "msg": chunk[64:88],
            "sig": chunk[88:],
        })
    return recs


def parse_det_records(path: Path) -> list[dict[str, bytes]]:
    data = path.read_bytes()
    rec_size = 3 * 5170
    if len(data) != N_TRIALS * rec_size:
        raise RuntimeError(f"unexpected det record file size: {len(data)}")
    recs = []
    for i in range(N_TRIALS):
        chunk = data[i * rec_size : (i + 1) * rec_size]
        recs.append({
            "sig_zero": chunk[0:5170],
            "sig_null0": chunk[5170 : 2 * 5170],
            "sig_null16": chunk[2 * 5170 : 3 * 5170],
        })
    return recs


def host_cpu_flags() -> set[str]:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("flags"):
                return set(line.split(":", 1)[1].split())
    except OSError:
        pass
    return set()


def probe_avx2_cxx23(gxx: str | None, work_dir: Path) -> tuple[bool, str]:
    if gxx is None:
        return False, "g++ unavailable"
    flags = host_cpu_flags()
    if flags and not HOST_AVX2_FLAGS.issubset(flags):
        missing = sorted(HOST_AVX2_FLAGS - flags)
        return False, f"host CPU missing flags: {', '.join(missing)}"
    probe_cpp = work_dir / "avx2_probe.cpp"
    probe_exe = work_dir / "avx2_probe"
    probe_cpp.write_text(AVX2_CXX23_PROBE_CPP)
    comp = run([
        gxx, "-O2", "-std=c++23", "-march=haswell", "-maes", "-mpclmul",
        str(probe_cpp), "-o", str(probe_exe),
    ], timeout=TIMEOUT)
    if comp.returncode != 0:
        return False, "g++ lacks -std=c++23 + Haswell AVX2/AES-NI/PCLMUL support"
    exec_res = run([str(probe_exe)], timeout=30)
    if exec_res.returncode != 0:
        return False, f"AVX2/AES-NI/PCLMUL probe failed at runtime (rc={exec_res.returncode})"
    return True, "ok"


def build_avx2_det(gcc: str, gxx: str, src_dir: Path, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    drv = out_dir / "avx2_det_driver.cpp"
    drv.write_text(AVX2_DET_DRIVER_CPP)
    arch = ["-O2", "-march=haswell", "-maes", "-mpclmul", "-DNDEBUG"]
    cpp = [f"-I{src_dir}", f"-I{src_dir / 'sha3'}", "-DHAVE_OPENSSL"]

    cxx_sources = [
        drv,
        src_dir / "aes.cpp",
        src_dir / "crt_constants_128f.cpp",
        src_dir / "polynomials_constants.cpp",
        src_dir / "vector_com.cpp",
    ]
    jobs: list[tuple[list[str], Path]] = []
    for s in cxx_sources:
        obj = out_dir / f"cxx_{s.stem}.o"
        jobs.append(([gxx, *arch, "-std=c++23", *cpp, "-c", str(s), "-o", str(obj)], obj))
    for s in sorted((src_dir / "sha3").glob("*.c")):
        obj = out_dir / f"c_{s.stem}.o"
        jobs.append(([gcc, *arch, "-std=gnu2x", *cpp, "-c", str(s), "-o", str(obj)], obj))
    for s in sorted((src_dir / "sha3").glob("*.s")):
        obj = out_dir / f"s_{s.stem}.o"
        jobs.append(([gcc, "-c", str(s), "-o", str(obj)], obj))

    def one(job: tuple[list[str], Path]) -> None:
        cmd, _ = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"AVX2 compile failed: {' '.join(cmd[-4:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, jobs))

    exe = out_dir / "bin_avx2_det"
    link = run([gxx, *[str(o) for _, o in jobs], "-o", str(exe), "-lcrypto"], timeout=TIMEOUT)
    if link.returncode != 0:
        raise RuntimeError(f"AVX2 link failed:\n{link.stderr[-1500:]}")
    return exe


def compile_base_objects(gcc: str, src_dir: Path, out_dir: Path) -> tuple[dict[str, Path], list[str]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    drv = out_dir / "driver.c"
    drv.write_text(DRIVER_C)
    flags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{src_dir}", f"-I{src_dir / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
    ]
    sources = [*sorted(src_dir.glob("*.c")), *sorted((src_dir / "sha3").glob("*.c")), drv]
    cmds = []
    objs: dict[str, Path] = {}
    for s in sources:
        key = f"{s.parent.name}/{s.name}"
        obj = out_dir / f"{s.parent.name}_{s.stem}.o"
        cmds.append([gcc, *flags, "-c", str(s), "-o", str(obj)])
        objs[key] = obj

    def one(cmd: list[str]) -> None:
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-4:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, cmds))
    return objs, flags


def link_variant(gcc: str, base_objs: dict[str, Path], override: dict[str, Path], exe_path: Path) -> Path:
    merged = dict(base_objs)
    merged.update(override)
    link = run([gcc, *[str(p) for p in merged.values()], "-o", str(exe_path), "-lcrypto"], timeout=TIMEOUT)
    if link.returncode != 0:
        raise RuntimeError(f"link failed for {exe_path.name}:\n{link.stderr[-1500:]}")
    return exe_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Verifies four specification underspecifications and prose-vs-"
            "pseudocode mismatches in FAEST-spec.pdf (Fig. 7.12 DegLift "
            "prose vs Add pseudocode, Appendix B.3/B.8 CRT table non-"
            "uniqueness, Fig. 8.2 H_3(sk || mu || rho) vs §8.1 sk=(x||k) "
            "encoding, and §2.1 vs Fig. 5.2 BAVC leaf order) plus a fifth "
            "deterministic-mode convention divergence (§8.2/Fig. 8.2 "
            "rho=0^lambda note vs code rho=NULL omission and inconsistent "
            "(!rho && rho_len) guards across all 36 directories, with no "
            "shown security or KAT consequence) via pdftotext anchors, "
            "complete Appendix B.6 basis verification (15,360 pairs), and "
            "live clean-checkout witnesses on Reference (and AVX2 when "
            "available) faest_128f."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()

    try:
        pdftotext = shutil.which("pdftotext")
        if pdftotext is None:
            raise Skip("pdftotext is required to verify specification anchors")
        gcc = shutil.which("gcc")
        if gcc is None:
            raise Skip("gcc is required to build interoperability witnesses")

        checks = result["checks"]
        measurements = result["measurements"]
        source_hashes = result["source_sha256"]
        assert isinstance(checks, dict) and isinstance(measurements, dict) and isinstance(source_hashes, dict)

        # 1. Pinned SHA-256 hashes across specification and all 12 parameter sets.
        spec_hash = sha256(SPEC_PDF)
        source_hashes["FAEST-spec.pdf"] = spec_hash
        checks["pinned_specification"] = spec_hash == SPEC_SHA256

        ref_ok = True
        for rel, expected in PINNED_REF_SHA256.items():
            seen = {sha256(REF_ROOT / s / rel) for s in SETS}
            source_hashes[f"Reference_Implementation/*/{rel}"] = (
                next(iter(seen)) if len(seen) == 1 else "MISMATCH"
            )
            if seen != {expected}:
                ref_ok = False
        ref_set_c_ok = True
        for s, expected in PINNED_REF_SET_C_SHA256.items():
            actual = sha256(REF_ROOT / s / f"{s}.c")
            source_hashes[f"Reference_Implementation/{s}/{s}.c"] = actual
            if actual != expected:
                ref_set_c_ok = False
        checks["pinned_reference_sources_all_12_sets"] = ref_ok and ref_set_c_ok

        single_ok = True
        for pattern, expected in PINNED_SINGLE_SHA256.items():
            if "/*/" in pattern:
                prefix, rel = pattern.split("/*/")
                seen = {sha256(SUBMISSION / prefix / s / rel) for s in SETS}
                source_hashes[pattern] = next(iter(seen)) if len(seen) == 1 else "MISMATCH"
                if seen != {expected}:
                    single_ok = False
            else:
                actual = sha256(SUBMISSION / pattern)
                source_hashes[pattern] = actual
                if actual != expected:
                    single_ok = False
        checks["pinned_generator_and_avx2_aarch64_sources"] = single_ok

        # 2. Specification page anchors via pdftotext.
        checks.update(check_spec_anchors(pdftotext))

        # 3. Source-code checks confirming Reference + AVX2/AArch64 conventions.
        aes128_txt = (REF_ROOT / "faest_128f/faest_aes_128.c").read_text()
        faest_impl_txt = (REF_ROOT / "faest_128f/faest_impl.c").read_text()
        bavc_txt = (REF_ROOT / "faest_128f/bavc.c").read_text()
        gen_txt = (REF_ROOT / "table_generator/vole_mult_tables.py").read_text()
        avx_inc = (AVX2_ROOT / "faest_128f/faest.inc").read_text()
        arm_inc = (AARCH64_ROOT / "faest_128f/faest.inc").read_text()

        checks["source_ref_and_additional_conventions_verified"] = (
            DEGLIFT_OLD in aes128_txt
            and "H3_update(&h3_ctx, owf_key, lambda_bytes);" in faest_impl_txt
            and "hasher.update(&sk.sk, sizeof(sk.sk));" in avx_inc
            and "hasher.update(&sk.sk, sizeof(sk.sk));" in arm_inc
            and BAVC_POS_OLD in bavc_txt
            and "Q = f4_irreducibles(m)[0]" in gen_txt
            and "Q2 = f4_irreducibles(2)[0]" in gen_txt
            and "gates += [(pa, pb), (ra, rb), (pa ^ ra, pb ^ rb)]" in gen_txt
        )

        # Item 5 static checks across all 36 directories (12 Reference + 24 AVX2/AArch64).
        item5_ref_impl_ok = True
        item5_ref_guard_ok = True
        for s in SETS:
            impl_lines = (REF_ROOT / s / "faest_impl.c").read_text().splitlines()
            if not (
                impl_lines[180].strip() == "if (rho && rho_size) {"
                and impl_lines[181].strip() == "H3_update(&h3_ctx, rho, rho_size);"
                and impl_lines[182].strip() == "}"
            ):
                item5_ref_impl_ok = False
            set_lines = (REF_ROOT / s / f"{s}.c").read_text().splitlines()
            if not (
                f"{s}_sign_with_randomness(" in set_lines[88]
                and "(!rho && rho_len)" in set_lines[89]
                and f"{s}_unpacked_sign_with_randomness(" in set_lines[127]
                and "(!rho && rho_len)" not in set_lines[128]
                and "faest_sign(signature, message, message_len, sk->owf_key, sk->owf_input, sk->owf_output, sk->witness, rho, rho_len, params);" in set_lines[133]
            ):
                item5_ref_guard_ok = False

        item5_add_ok = True
        for root in (AVX2_ROOT, AARCH64_ROOT):
            for s in SETS:
                hpp_lines = (root / s / "faest.hpp").read_text().splitlines()
                inc_lines = (root / s / "faest.inc").read_text().splitlines()
                if not (
                    "random_seed can be set to null for deterministic signatures." in hpp_lines[21]
                    and inc_lines[60].strip().startswith("if (random_seed) // rho (NB: spec assumes rho is always given and")
                    and inc_lines[61].strip() == "hasher.update(random_seed, random_seed_len);"
                    and "!random_seed && random_seed_len" not in "\n".join(inc_lines[25:70])
                ):
                    item5_add_ok = False

        checks["item5_source_36_dirs_rho_omission_and_missing_null_len_guard"] = (
            item5_ref_impl_ok and item5_ref_guard_ok and item5_add_ok
        )

        # 4. Complete Appendix B.6 verification on shipped vs gate-swapped CRT table.
        shipped_tbl_path = REF_ROOT / "faest_128f/tables/tables_128f.h"
        orig_tbl = parse_tables_128f(shipped_tbl_path)
        alt_tbl = swap_table_gates(orig_tbl, 288, 289)  # inside degree-8 F_4-tower place [288..312)
        bad_tbl = swap_table_gates(orig_tbl, 288, 289)
        bad_tbl["F"][288] ^= 1  # negative control: 1-bit corruption must fail B.6

        b6_orig = verify_appendix_b6(orig_tbl)
        b6_alt = verify_appendix_b6(alt_tbl)
        b6_bad = verify_appendix_b6(bad_tbl)

        checks["item2_shipped_table_passes_appendix_b6_15360_pairs"] = bool(b6_orig["all_ok"])
        checks["item2_swapped_deg8_table_passes_appendix_b6_15360_pairs"] = (
            bool(b6_alt["all_ok"])
            and orig_tbl["F"][288] != alt_tbl["F"][288]
            and orig_tbl["G"][288] != alt_tbl["G"][288]
        )
        checks["item2_corrupted_table_control_fails_appendix_b6"] = not bool(b6_bad["all_ok"])

        # 5. Compile unmodified faest_128f once and build all 4 mutated single-file variants
        #    (overlapping the optional AVX2 C++23 build when available).
        with tempfile.TemporaryDirectory(prefix="faest_14_") as td:
            tmp = Path(td)
            (tmp / "op.c").write_text(OPENSSL_PROBE_C)
            if run([gcc, str(tmp / "op.c"), "-o", str(tmp / "op"), "-lcrypto"]).returncode != 0:
                raise Skip("OpenSSL headers or libcrypto unavailable")

            gxx = shutil.which("g++")
            avx2_ok, avx2_reason = probe_avx2_cxx23(gxx, tmp)
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as avx2_pool:
                avx2_build_fut = (
                    avx2_pool.submit(build_avx2_det, gcc, gxx, AVX2_ROOT / "faest_128f", tmp / "obj_avx2")
                    if avx2_ok and gxx is not None
                    else None
                )

                src_dir = REF_ROOT / "faest_128f"
                base_objs, base_flags = compile_base_objects(gcc, src_dir, tmp / "obj_base")

                # Prepare 4 single-file mutated sources in temp dirs.
                mut_dir = tmp / "mut"
                mut_dir.mkdir()

                # (a) Item 1: Unmodified vs DegLift prose edit with tmp[7] invariant probe in faest_aes_128.c
                if TMP7_PROBE_OLD not in aes128_txt:
                    raise RuntimeError("TMP7_PROBE_OLD snippet missing")
                aes_probe_c = mut_dir / "faest_aes_128_probe.c"
                aes_probe_c.write_text(aes128_txt.replace(TMP7_PROBE_OLD, TMP7_PROBE_NEW, 1))
                aes_probe_o = mut_dir / "faest_aes_128_probe.o"

                aes_mut_c = mut_dir / "faest_aes_128.c"
                aes_mut_c.write_text(
                    aes128_txt.replace(DEGLIFT_OLD, DEGLIFT_NEW, 1).replace(TMP7_PROBE_OLD, TMP7_PROBE_NEW, 1)
                )
                aes_mut_o = mut_dir / "faest_aes_128_deglift.o"

                # (b) Item 2: Alternate B.6-valid CRT table in tables/tables_128f.h -> copy instances.c
                #     beside alt_inc/tables/ so quoted #include "tables/tables_128f.h" picks the alternate table.
                alt_inc = mut_dir / "alt_inc"
                write_tables_128f_h(shipped_tbl_path, alt_tbl, alt_inc / "tables/tables_128f.h")
                shutil.copy2(src_dir / "instances.c", alt_inc / "instances.c")
                inst_mut_o = mut_dir / "instances_alttbl.o"

                # (c) Item 3: H3(x || k || mu || rho) edit in faest_impl.c
                h3_txt = faest_impl_txt.replace(H3_OLD, H3_NEW, 1).replace(H3_CALL_OLD, H3_CALL_NEW, 1)
                if h3_txt == faest_impl_txt:
                    raise RuntimeError("H3 snippet replacement failed")
                h3_mut_c = mut_dir / "faest_impl_h3xk.c"
                h3_mut_c.write_text(h3_txt)
                h3_mut_o = mut_dir / "faest_impl_h3xk.o"

                # (d) Item 4: Contiguous BAVC leaf indexing in bavc.c
                bavc_mut_c = mut_dir / "bavc_contig.c"
                bavc_mut_c.write_text(bavc_txt.replace(BAVC_POS_OLD, BAVC_POS_NEW, 1))
                bavc_mut_o = mut_dir / "bavc_contig.o"

                mut_cmds = [
                    [gcc, *base_flags, "-c", str(aes_probe_c), "-o", str(aes_probe_o)],
                    [gcc, *base_flags, "-c", str(aes_mut_c), "-o", str(aes_mut_o)],
                    [gcc, "-O3", "-std=gnu11", "-march=native", f"-I{alt_inc}", f"-I{src_dir}",
                     f"-I{src_dir / 'sha3'}", "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=",
                     "-DHAVE_RANDOMBYTES", "-c", str(alt_inc / "instances.c"), "-o", str(inst_mut_o)],
                    [gcc, *base_flags, "-c", str(h3_mut_c), "-o", str(h3_mut_o)],
                    [gcc, *base_flags, "-c", str(bavc_mut_c), "-o", str(bavc_mut_o)],
                ]

                def compile_one(cmd: list[str]) -> None:
                    r = run(cmd, timeout=TIMEOUT)
                    if r.returncode != 0:
                        raise RuntimeError(f"mutated compile failed:\n{r.stderr[-1500:]}")

                with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                    list(pool.map(compile_one, mut_cmds))

                exe_orig = link_variant(gcc, base_objs, {}, tmp / "bin_orig")
                exe_orig_probe = link_variant(gcc, base_objs, {"faest_128f/faest_aes_128.c": aes_probe_o}, tmp / "bin_orig_probe")
                exe_deglift = link_variant(gcc, base_objs, {"faest_128f/faest_aes_128.c": aes_mut_o}, tmp / "bin_deglift")
                exe_alttbl = link_variant(gcc, base_objs, {"faest_128f/instances.c": inst_mut_o}, tmp / "bin_alttbl")
                exe_h3xk = link_variant(gcc, base_objs, {"faest_128f/faest_impl.c": h3_mut_o}, tmp / "bin_h3xk")
                exe_contig = link_variant(gcc, base_objs, {"faest_128f/bavc.c": bavc_mut_o}, tmp / "bin_contig")

                def run_kv(exe: Path, mode: str, bin_path: Path) -> dict[str, int]:
                    r = run([str(exe), mode, str(bin_path)], timeout=TIMEOUT)
                    if r.returncode != 0:
                        raise RuntimeError(f"{exe.name} {mode} failed: {r.stderr}")
                    return {k: int(v) for k, v in parse_kv(r.stdout).items()}

                bin_orig = tmp / "sigs_orig.bin"
                bin_orig_probe = tmp / "sigs_orig_probe.bin"
                bin_deglift = tmp / "sigs_deglift.bin"
                bin_alttbl = tmp / "sigs_alttbl.bin"
                bin_h3xk = tmp / "sigs_h3xk.bin"

                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    f_orig = pool.submit(run_kv, exe_orig, "gen", bin_orig)
                    f_probe = pool.submit(run_kv, exe_orig_probe, "gen", bin_orig_probe)
                    f_deglift = pool.submit(run_kv, exe_deglift, "gen", bin_deglift)
                    f_alttbl = pool.submit(run_kv, exe_alttbl, "gen", bin_alttbl)
                    f_h3xk = pool.submit(run_kv, exe_h3xk, "gen", bin_h3xk)
                    f_bavc_orig = pool.submit(run_kv, exe_orig, "bavc", tmp / "unused")
                    f_bavc_contig = pool.submit(run_kv, exe_contig, "bavc", tmp / "unused")
                    gen_orig = f_orig.result()
                    gen_orig_probe = f_probe.result()
                    gen_deglift = f_deglift.result()
                    gen_alttbl = f_alttbl.result()
                    gen_h3xk = f_h3xk.result()
                    bavc_orig = f_bavc_orig.result()
                    bavc_contig = f_bavc_contig.result()

                # Cross-verifications + Item 5 unmodified Reference & AVX2 witnesses (parallel)
                bin_det_ref = tmp / "det_ref.bin"
                bin_det_avx2 = tmp / "det_avx2.bin"

                def run_det_ref() -> dict[str, int]:
                    r = run([str(exe_orig), "det", str(bin_orig), str(bin_det_ref)], timeout=TIMEOUT)
                    if r.returncode != 0:
                        raise RuntimeError(f"bin_orig det failed: {r.stderr}")
                    return {k: int(v) for k, v in parse_kv(r.stdout).items()}

                def run_det_avx2() -> dict[str, int] | None:
                    if avx2_build_fut is None:
                        return None
                    exe_avx2 = avx2_build_fut.result()
                    r = run([str(exe_avx2), str(bin_orig), str(bin_det_avx2)], timeout=TIMEOUT)
                    if r.returncode != 0:
                        raise RuntimeError(f"bin_avx2_det failed: {r.stderr}")
                    return {k: int(v) for k, v in parse_kv(r.stdout).items()}

                with concurrent.futures.ThreadPoolExecutor(max_workers=7) as pool:
                    fx_deg = pool.submit(run_kv, exe_orig, "ver", bin_deglift)
                    fx_a2o = pool.submit(run_kv, exe_orig, "ver", bin_alttbl)
                    fx_o2a = pool.submit(run_kv, exe_alttbl, "ver", bin_orig)
                    fx_h3 = pool.submit(run_kv, exe_orig, "ver", bin_h3xk)
                    fx_ctg = pool.submit(run_kv, exe_contig, "ver", bin_orig)
                    f_det_ref = pool.submit(run_det_ref)
                    f_det_avx2 = pool.submit(run_det_avx2)
                    x_deglift_to_orig = fx_deg.result()
                    x_alttbl_to_orig = fx_a2o.result()
                    x_orig_to_alttbl = fx_o2a.result()
                    x_h3xk_to_orig = fx_h3.result()
                    x_orig_to_contig = fx_ctg.result()
                    det_ref_kv = f_det_ref.result()
                    det_avx2_kv = f_det_avx2.result()

                orig_matches_probe = bin_orig.read_bytes() == bin_orig_probe.read_bytes()
                recs_orig = parse_records(bin_orig)
                recs_alttbl = parse_records(bin_alttbl)
                recs_h3xk = parse_records(bin_h3xk)
                det_ref_recs = parse_det_records(bin_det_ref)
                det_avx2_recs = parse_det_records(bin_det_avx2) if det_avx2_kv is not None else None

        # Signature field offsets for faest_128f (ell=960 -> 120B, tau=17, c=16*120=1920B,
        # c_mult=10*39=390B, u_tilde=64B, d=120B, a1..6=96B, decom_i=..., chall_3 at -36..-20,
        # iv_pre at -20..-4, ctr at -4..).
        c_end = 16 * 120
        cmult_end = c_end + 10 * 39
        d_start = cmult_end + 64
        d_end = d_start + 120
        decom_start = d_end + 96
        chall3_start = 5170 - 4 - 16 - 16
        ivpre_start = 5170 - 4 - 16

        # Item 2 repeated-rho analysis on sig 0 (deterministic rho = 0^128).
        s0_o = recs_orig[0]["sig"]
        s0_a = recs_alttbl[0]["sig"]
        assert recs_orig[0]["pk"] == recs_alttbl[0]["pk"]
        same_ivpre_alttbl = s0_o[ivpre_start : ivpre_start + 16] == s0_a[ivpre_start : ivpre_start + 16]
        same_c_alttbl = s0_o[:c_end] == s0_a[:c_end]
        diff_cmult_alttbl = s0_o[c_end:cmult_end] != s0_a[c_end:cmult_end]
        diff_chall3_alttbl = s0_o[chall3_start:ivpre_start] != s0_a[chall3_start:ivpre_start]
        diff_decom_alttbl = s0_o[decom_start:chall3_start] != s0_a[decom_start:chall3_start]
        idx_o = decode_chall3_128f(s0_o[chall3_start:ivpre_start])
        idx_a = decode_chall3_128f(s0_a[chall3_start:ivpre_start])
        differing_reps = sum(a != b for a, b in zip(idx_o, idx_a))

        # Item 3 KAT byte-match and H3(k || mu || 0^16) vs H3(x || k || mu || 0^16) verification.
        rho0 = bytes(16)
        h3_sig_matches = 0
        h3_orig_ivpre_k_only = 0
        h3_mut_ivpre_xk = 0
        for ro, rm in zip(recs_orig, recs_h3xk):
            if ro["sig"] == rm["sig"]:
                h3_sig_matches += 1
            mu = hashlib.shake_128(ro["pk"] + ro["msg"] + b"\x08").digest(32)
            x, k = ro["sk"][:16], ro["sk"][16:]
            exp_iv_k = hashlib.shake_128(k + mu + rho0 + b"\x03").digest(32)[16:32]
            exp_iv_xk = hashlib.shake_128(x + k + mu + rho0 + b"\x03").digest(32)[16:32]
            if ro["sig"][ivpre_start : ivpre_start + 16] == exp_iv_k:
                h3_orig_ivpre_k_only += 1
            if rm["sig"][ivpre_start : ivpre_start + 16] == exp_iv_xk:
                h3_mut_ivpre_xk += 1

        checks["control_unmodified_faest_128f_8_of_8_self_verify"] = (
            gen_orig["sign_ok"] == N_TRIALS
            and gen_orig["self_ver"] == N_TRIALS
            and gen_orig["self_open"] == N_TRIALS
        )
        checks["item1_deglift_prose_breaks_zero_constraint_invariant_8_of_8"] = (
            orig_matches_probe
            and gen_orig_probe["sigs_nonzero_tmp7"] == 0
            and gen_orig_probe["total_nonzero_tmp7"] == 0
            and gen_deglift["sigs_nonzero_tmp7"] == N_TRIALS
            and gen_deglift["total_nonzero_tmp7"] >= 600
        )
        checks["item2_alt_crt_table_self_verifies_8_of_8_and_fails_cross_0_of_8_both_ways"] = (
            gen_alttbl["sign_ok"] == N_TRIALS
            and gen_alttbl["self_ver"] == N_TRIALS
            and gen_alttbl["self_open"] == N_TRIALS
            and x_alttbl_to_orig["ver_ok"] == 0
            and x_alttbl_to_orig["open_ok"] == 0
            and x_orig_to_alttbl["ver_ok"] == 0
            and x_orig_to_alttbl["open_ok"] == 0
        )
        checks["item2_repeated_rho_same_bavc_tree_distinct_openings"] = (
            same_ivpre_alttbl
            and same_c_alttbl
            and diff_cmult_alttbl
            and diff_chall3_alttbl
            and diff_decom_alttbl
            and differing_reps >= 14
        )
        checks["item3_h3_xk_breaks_8_of_8_kat_matches_yet_verifies_8_of_8"] = (
            gen_h3xk["sign_ok"] == N_TRIALS
            and h3_sig_matches == 0
            and h3_orig_ivpre_k_only == N_TRIALS
            and h3_mut_ivpre_xk == N_TRIALS
            and x_h3xk_to_orig["ver_ok"] == N_TRIALS
            and x_h3xk_to_orig["open_ok"] == N_TRIALS
        )
        # Item 4 all-12-set contiguous opening-size analysis: contiguous 2^{d_i}
        # subtrees have zero cross-repetition overlap, forcing |S| = nDelta > T_open.
        params_all = json.loads(PARAMS_JSON.read_text())["parameter_sets"]
        contig_all12_exceed_topen = all(
            int(r["nDelta"]) > int(r["Topen"]) for r in params_all
        )

        checks["item4_contiguous_bavc_rejects_unmodified_0_of_8_and_fails_bavc_open"] = (
            x_orig_to_contig["ver_ok"] == 0
            and x_orig_to_contig["open_ok"] == 0
            and bavc_contig["bavc_open_ok"] == 0
            and bavc_orig["bavc_open_ok"] >= 100
            and contig_all12_exceed_topen
        )

        # Item 5 analysis: (NULL, 0) vs (0^16, 16) H_3 divergence & (!rho && rho_len) guard.
        det_diff_bytes: list[int] = []
        det_distinct_ivpre = 0
        det_distinct_c = 0
        det_ivpre_matches_h3_no_rho = 0
        det_ivpre_matches_h3_zero_rho = 0
        det_sig_exact_matches = 0
        det_unp_null16_matches_null0 = 0
        for rec, drec in zip(recs_orig, det_ref_recs):
            sz = drec["sig_zero"]
            sn = drec["sig_null0"]
            su = drec["sig_null16"]
            if sz == sn:
                det_sig_exact_matches += 1
            if su == sn:
                det_unp_null16_matches_null0 += 1
            det_diff_bytes.append(sum(a != b for a, b in zip(sz, sn)))
            if sz[ivpre_start : ivpre_start + 16] != sn[ivpre_start : ivpre_start + 16]:
                det_distinct_ivpre += 1
            if sz[:c_end] != sn[:c_end]:
                det_distinct_c += 1
            mu = hashlib.shake_128(rec["pk"] + rec["msg"] + b"\x08").digest(32)
            k = rec["sk"][16:]
            exp_iv_no_rho = hashlib.shake_128(k + mu + b"\x03").digest(32)[16:32]
            exp_iv_zero_rho = hashlib.shake_128(k + mu + rho0 + b"\x03").digest(32)[16:32]
            if sn[ivpre_start : ivpre_start + 16] == exp_iv_no_rho:
                det_ivpre_matches_h3_no_rho += 1
            if sz[ivpre_start : ivpre_start + 16] == exp_iv_zero_rho:
                det_ivpre_matches_h3_zero_rho += 1

        checks["item5_ref_null_rho_diverges_from_zero_lambda_and_verifies"] = (
            det_ref_kv["packed_zero_ok"] == N_TRIALS
            and det_ref_kv["packed_zero_matches_base"] == N_TRIALS
            and det_ref_kv["packed_zero_ver"] == N_TRIALS
            and det_ref_kv["packed_zero_open"] == N_TRIALS
            and det_ref_kv["packed_null0_ok"] == N_TRIALS
            and det_ref_kv["packed_null0_ver"] == N_TRIALS
            and det_ref_kv["packed_null0_open"] == N_TRIALS
            and det_ref_kv["packed_nonnull_len0_ok"] == N_TRIALS
            and det_ref_kv["packed_nonnull_len0_matches_null0"] == N_TRIALS
            and det_sig_exact_matches == 0
            and det_distinct_ivpre == N_TRIALS
            and det_distinct_c == N_TRIALS
            and det_ivpre_matches_h3_no_rho == N_TRIALS
            and det_ivpre_matches_h3_zero_rho == N_TRIALS
            and min(det_diff_bytes) > 5000
        )
        checks["item5_ref_unpacked_omits_null_rho_len_guard"] = (
            det_ref_kv["packed_null16_rejected"] == N_TRIALS
            and det_ref_kv["unpacked_zero_ok"] == N_TRIALS
            and det_ref_kv["unpacked_zero_matches_packed"] == N_TRIALS
            and det_ref_kv["unpacked_null0_ok"] == N_TRIALS
            and det_ref_kv["unpacked_null0_matches_packed"] == N_TRIALS
            and det_ref_kv["unpacked_null16_ok"] == N_TRIALS
            and det_ref_kv["unpacked_null16_matches_null0"] == N_TRIALS
            and det_ref_kv["unpacked_null16_ver"] == N_TRIALS
            and det_ref_kv["unpacked_null16_open"] == N_TRIALS
            and det_unp_null16_matches_null0 == N_TRIALS
        )

        avx2_meas: dict[str, object] = {"executed": det_avx2_kv is not None}
        if det_avx2_kv is not None and det_avx2_recs is not None:
            avx2_zero_matches_ref = sum(
                a["sig_zero"] == r["sig_zero"] for a, r in zip(det_avx2_recs, det_ref_recs)
            )
            avx2_null0_matches_ref = sum(
                a["sig_null0"] == r["sig_null0"] for a, r in zip(det_avx2_recs, det_ref_recs)
            )
            avx2_null16_matches_ref_null0 = sum(
                a["sig_null16"] == r["sig_null0"] for a, r in zip(det_avx2_recs, det_ref_recs)
            )
            checks["item5_avx2_live_control_matches_ref_and_accepts_null_16"] = (
                det_avx2_kv["avx2_zero_ok"] == N_TRIALS
                and det_avx2_kv["avx2_zero_ver"] == N_TRIALS
                and det_avx2_kv["avx2_null0_ok"] == N_TRIALS
                and det_avx2_kv["avx2_null0_ver"] == N_TRIALS
                and det_avx2_kv["avx2_null16_ok"] == N_TRIALS
                and det_avx2_kv["avx2_null16_ver"] == N_TRIALS
                and det_avx2_kv["avx2_null16_matches_null0"] == N_TRIALS
                and det_avx2_kv["avx2_cross_ver_ref_zero"] == N_TRIALS
                and avx2_zero_matches_ref == N_TRIALS
                and avx2_null0_matches_ref == N_TRIALS
                and avx2_null16_matches_ref_null0 == N_TRIALS
            )
            avx2_meas.update({
                **det_avx2_kv,
                "avx2_zero_matches_ref_of_8": avx2_zero_matches_ref,
                "avx2_null0_matches_ref_of_8": avx2_null0_matches_ref,
                "avx2_null16_matches_ref_null0_of_8": avx2_null16_matches_ref_null0,
            })
        else:
            avx2_meas["skip_reason"] = avx2_reason

        measurements["unmodified_control"] = gen_orig
        measurements["item1_deglift_prose"] = {
            "unmodified_sigs_with_nonzero_tmp7_of_8": gen_orig_probe["sigs_nonzero_tmp7"],
            "unmodified_nonzero_tmp7_of_640_constraints": gen_orig_probe["total_nonzero_tmp7"],
            "deglift_sigs_with_nonzero_tmp7_of_8": gen_deglift["sigs_nonzero_tmp7"],
            "deglift_nonzero_tmp7_of_640_constraints": gen_deglift["total_nonzero_tmp7"],
            "unchecked_c_build_unmodified_ver_ok": x_deglift_to_orig["ver_ok"],
        }
        measurements["item2_crt_table_non_uniqueness"] = {
            "swapped_deg8_gates": [288, 289],
            "appendix_b6_shipped": b6_orig,
            "appendix_b6_swapped": b6_alt,
            "appendix_b6_corrupted_control": b6_bad,
            "alt_self_ver_ok": gen_alttbl["self_ver"],
            "alt_to_unmodified_ver_ok": x_alttbl_to_orig["ver_ok"],
            "unmodified_to_alt_ver_ok": x_orig_to_alttbl["ver_ok"],
            "repeated_rho_same_iv_pre": same_ivpre_alttbl,
            "repeated_rho_same_c_1920_bytes": same_c_alttbl,
            "repeated_rho_diff_c_mult": diff_cmult_alttbl,
            "repeated_rho_diff_chall_3": diff_chall3_alttbl,
            "repeated_rho_diff_decom_i": diff_decom_alttbl,
            "repeated_rho_differing_repetitions_of_17": differing_reps,
        }
        measurements["item3_h3_sk_encoding"] = {
            "deterministic_kat_byte_matches_of_8": h3_sig_matches,
            "unmodified_iv_pre_matches_H3_k_of_8": h3_orig_ivpre_k_only,
            "modified_iv_pre_matches_H3_xk_of_8": h3_mut_ivpre_xk,
            "modified_verifies_under_unmodified_of_8": x_h3xk_to_orig["ver_ok"],
            "modified_opens_under_unmodified_of_8": x_h3xk_to_orig["open_ok"],
        }
        measurements["item4_bavc_leaf_order"] = {
            "unmodified_bavc_open_ok_of_200": bavc_orig["bavc_open_ok"],
            "contiguous_bavc_open_ok_of_200": bavc_contig["bavc_open_ok"],
            "unmodified_to_contiguous_ver_ok": x_orig_to_contig["ver_ok"],
            "unmodified_to_contiguous_open_ok": x_orig_to_contig["open_ok"],
            "faest_128f_contiguous_opening_nodes": 120,
            "faest_128f_T_open": 108,
            "all_12_sets_nDelta_gt_T_open": contig_all12_exceed_topen,
        }
        measurements["item5_deterministic_rho_and_null_len"] = {
            "signature_bytes": 5170,
            "ref_null0_vs_zero16_exact_matches_of_8": det_sig_exact_matches,
            "ref_null0_vs_zero16_distinct_iv_pre_of_8": det_distinct_ivpre,
            "ref_null0_vs_zero16_distinct_bavc_c_of_8": det_distinct_c,
            "ref_null0_iv_pre_matches_H3_k_mu_of_8": det_ivpre_matches_h3_no_rho,
            "ref_zero16_iv_pre_matches_H3_k_mu_0_16_of_8": det_ivpre_matches_h3_zero_rho,
            "ref_null0_vs_zero16_diff_bytes_per_trial": det_diff_bytes,
            "ref_null0_vs_zero16_diff_bytes_min": min(det_diff_bytes),
            "ref_null0_vs_zero16_diff_bytes_max": max(det_diff_bytes),
            "ref_witness_counts": det_ref_kv,
            "avx2_live_control": avx2_meas,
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
