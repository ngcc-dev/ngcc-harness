#!/usr/bin/env python3
"""SDitH-7: conditional NIST-wrapper overlap robustness and fresh-message witness.

Primary-contract scope: the pinned NIST API notes specify prototypes and 0/-1
returns but contain no explicit aliased/shifted-overlap permission. Such caller
behavior is therefore not assumed to be API-supported and is not counted as an
EUF-CMA break in the current classification. Independently of overlap, disjoint
corrupted signatures return +1 instead of the documented -1 after output writes;
that direct API-contract fail-open consequence is the Low classification basis.

Checks:
* Pin all 24 byte-identical generator/sign.c files and the NIST API PDF; extract
  its return/prototype anchors and record the absence of an explicit overlap
  grant (absence of text is not proof that every caller model is forbidden).
* Build unmodified Reference cat1_fast with custom GCC -O3 gnu11 flags. Record
  per-offset sign/open status for d=-132..132 (mlen=100, period-26 message,
  deterministic entropy), with exact accepted-set and disjoint controls.
* For copy-disjoint salt overlaps d=-115..-100, construct a distinct message
  only from the returned prefix/salt and verify it with disjoint outputs.
  Require 16/16 fresh-message acceptance, original-message rejection, and
  fresh-signature tamper rejection. This is a conditional caller-model witness,
  not an unconditional forgery claim.
* Record exact +1 failure returns and output writes for partial-open overlap and
  disjoint corrupted signatures. The logging memcpy wrapper calls the real
  memcpy and never substitutes memmove; its counts are watched-region only.
* Run functional repair controls in a separate native binary without the wrapper:
  sign-side memmove plus passing sm, and open-side verify-before-copy returning
  -1. These are local analogues, not an evaluated upstream revision.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing GCC, pdftotext, the pinned API
PDF, or --wrap support).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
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
API_PDF = HERE.parent / "doc/NIST-API-notes.pdf"
API_PDF_SHA256 = "4d1caf690d702b6826da5191f18ab01dd0c95b588412601ca8ed31d6f1bb62ae"
CANDIDATE = "SDitH-7"
JOBS = max(4, min(16, os.cpu_count() or 8))
TIMEOUT = 120

SETS = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

SIGN_C_SHA256 = "63a64f85f628c254551936fa246d2a81e79932c0e4397a4e6390995430b2c76b"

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

REPAIRED_SIGN_OLD_1 = """\
  *smlen = CRYPTO_BYTES + mlen;
  memcpy(sm, m, mlen);
  sdith_sign(&SIGNATURE_PARAMS, sm + mlen, m, mlen, sk, entropy, tmp_space);"""

REPAIRED_SIGN_NEW_1 = """\
  *smlen = CRYPTO_BYTES + mlen;
  memmove(sm, m, mlen);
  sdith_sign(&SIGNATURE_PARAMS, sm + mlen, sm, mlen, sk, entropy, tmp_space);"""

REPAIRED_SIGN_OLD_2 = """\
  *mlen = smlen - CRYPTO_BYTES;
  memcpy(m, sm, *mlen);
  uint8_t res = sdith_verify(&SIGNATURE_PARAMS, sm + *mlen, m, *mlen, pk, tmp_space);
  free(tmp_space);  // verify touches only public data, nothing to wipe
  return !res;"""

REPAIRED_SIGN_NEW_2 = """\
  unsigned long long msg_len = smlen - CRYPTO_BYTES;
  uint8_t res = sdith_verify(&SIGNATURE_PARAMS, sm + msg_len, sm, msg_len, pk, tmp_space);
  free(tmp_space);
  if (!res) return -1;
  *mlen = msg_len;
  memmove(m, sm, msg_len);
  return 0;"""

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "api.h"

static uint64_t rng_state = UINT64_C(0x5D17000700000001);
static void rb_reset(void) { rng_state = 0; }

int randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
  return 0;
}

#ifdef WRAP_MEMCPY
static uintptr_t api_watch_lo = 0, api_watch_hi = 0;
static unsigned int api_overlap_calls = 0;
static unsigned int exact_same_128_calls = 0;
extern void* __real_memcpy(void* dst, const void* src, size_t n);
void* __wrap_memcpy(void* dst, const void* src, size_t n) {
  if (n > 0) {
    uintptr_t d = (uintptr_t)dst;
    uintptr_t s = (uintptr_t)src;
    if ((d <= s && s < d + n) || (s <= d && d < s + n)) {
      if (d >= api_watch_lo && d < api_watch_hi && s >= api_watch_lo && s < api_watch_hi) {
        api_overlap_calls++;
        if (d == s && n == 128) exact_same_128_calls++;
      }
      return __real_memcpy(dst, src, n); /* Log only; never silently repair overlap. */
    }
  }
  return __real_memcpy(dst, src, n);
}
#endif

typedef struct {
  int total;
  int sign_rc0;
  int sig_identical;
  int sig_differs;
  int salt_differs;
  int msg_corrupt;
  int open_accept;
  int open_reject;
  int neg_reject;
  int neg_min_d;
  int neg_max_d;
  int neg_win_count;
  int neg_win_sign_rc0;
  int neg_win_msg_intact;
  int neg_win_salt_intact;
  int neg_win_open_reject;
  int neg_win_opens_under_salt_corrupted_m;
  int pos_overlap_reject;
  int cd_total;
  int cd_fresh_distinct;
  int cd_original_reject;
  int cd_fresh_accept;
  int cd_tamper_reject;
} sweep_stats_t;

static void emit_offset_value(const char *field, int d, long long value) {
  char line[160];
  int n = snprintf(line, sizeof line, "d_%d_%s=%lld\n", d, field, value);
  if (n <= 0 || (size_t)n >= sizeof line || write(STDOUT_FILENO, line, (size_t)n) != n) _exit(27);
}

static void run_sign_overlap_sweep(void) {
  enum { SWEEP_MLEN = 100, SALTLEN = 16, PAD = 6000, D_MIN = -132, D_MAX = 132 };
  unsigned char pk2[CRYPTO_PUBLICKEYBYTES];
  unsigned char sk2[CRYPTO_SECRETKEYBYTES];
  unsigned char M[SWEEP_MLEN];
  static unsigned char ref[SWEEP_MLEN + CRYPTO_BYTES];
  static unsigned char rep[SWEEP_MLEN + CRYPTO_BYTES];
  static unsigned char out[SWEEP_MLEN + CRYPTO_BYTES];
  unsigned long long reflen = 0, outlen = 0, replen = 0;

  for (int i = 0; i < SWEEP_MLEN; i++) M[i] = (unsigned char)('A' + (i % 26));
  rb_reset();
  if (crypto_sign_keypair(pk2, sk2) != 0) exit(20);

  rb_reset();
  int base_sign_rc = crypto_sign(ref, &reflen, M, SWEEP_MLEN, sk2);
  int base_open_rc = crypto_sign_open(out, &outlen, ref, reflen, pk2);
  int base_ok = (base_sign_rc == 0 && reflen == SWEEP_MLEN + CRYPTO_BYTES &&
                 base_open_rc == 0 && outlen == SWEEP_MLEN &&
                 memcmp(out, M, SWEEP_MLEN) == 0);

  rb_reset();
  int rep_rc = crypto_sign(rep, &replen, M, SWEEP_MLEN, sk2);
  int det_ok = (rep_rc == 0 && replen == reflen && memcmp(ref, rep, reflen) == 0);

  memcpy(rep, ref, reflen);
  rep[SWEEP_MLEN] ^= 1;
  int mutant_rej = (crypto_sign_open(out, &outlen, rep, reflen, pk2) != 0);

  const int total_d = D_MAX - D_MIN + 1;
  long ncpus = sysconf(_SC_NPROCESSORS_ONLN);
  int nworkers = (ncpus > 8) ? 8 : (ncpus < 1 ? 1 : (int)ncpus);
  int fds[8][2];
  pid_t pids[8];

  for (int w = 0; w < nworkers; w++) {
    if (pipe(fds[w]) != 0) _exit(21);
    int idx_lo = (total_d * w) / nworkers;
    int idx_hi = (total_d * (w + 1)) / nworkers;
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) _exit(22);
    if (pid == 0) {
      close(fds[w][0]);
      unsigned char *buf = malloc(2 * PAD + SWEEP_MLEN + CRYPTO_BYTES + 64);
      unsigned char *loc_out = malloc(SWEEP_MLEN + CRYPTO_BYTES);
      unsigned char *corrupt_sm = malloc(SWEEP_MLEN + CRYPTO_BYTES);
      unsigned char *fresh_sm = malloc(SWEEP_MLEN + CRYPTO_BYTES);
      if (!buf || !loc_out || !corrupt_sm || !fresh_sm) _exit(23);
      sweep_stats_t st;
      memset(&st, 0, sizeof(st));
      st.neg_min_d = 1000;
      st.neg_max_d = -1000;

      for (int idx = idx_lo; idx < idx_hi; idx++) {
        int d = D_MIN + idx;
        unsigned char *m = buf + PAD;
        unsigned char *smp = m + d;
        unsigned long long smlen = 0, loc_outlen = 0;
        memset(buf, 0xCC, 2 * PAD + SWEEP_MLEN + CRYPTO_BYTES + 64);
        memcpy(m, M, SWEEP_MLEN);
        rb_reset();
        int s_rc = crypto_sign(smp, &smlen, m, SWEEP_MLEN, sk2);
        st.total++;
        int s_ok = (s_rc == 0 && smlen == SWEEP_MLEN + CRYPTO_BYTES);
        if (s_ok) st.sign_rc0++;

        int sigeq = (memcmp(smp + SWEEP_MLEN, ref + SWEEP_MLEN, CRYPTO_BYTES) == 0);
        int salteq = (memcmp(smp + SWEEP_MLEN, ref + SWEEP_MLEN, SALTLEN) == 0);
        int msgeq = (memcmp(smp, M, SWEEP_MLEN) == 0);
        int op_rc = crypto_sign_open(loc_out, &loc_outlen, smp, smlen, pk2);
        int op_ok = (op_rc == 0 && loc_outlen == SWEEP_MLEN &&
                     memcmp(loc_out, M, SWEEP_MLEN) == 0);
        emit_offset_value("sign_rc", d, s_rc);
        emit_offset_value("smlen", d, (long long)smlen);
        emit_offset_value("msg_intact", d, msgeq);
        emit_offset_value("salt_intact", d, salteq);
        emit_offset_value("open_rc", d, op_rc);
        emit_offset_value("open_msg_ok", d, op_ok);

        if (sigeq) st.sig_identical++; else st.sig_differs++;
        if (!salteq) st.salt_differs++;
        if (!msgeq) st.msg_corrupt++;
        if (op_ok) st.open_accept++; else st.open_reject++;

        if (!op_ok && d < 0) {
          st.neg_reject++;
          if (d < st.neg_min_d) st.neg_min_d = d;
          if (d > st.neg_max_d) st.neg_max_d = d;
        }
        if (d >= -115 && d <= -1) {
          st.neg_win_count++;
          if (s_ok) st.neg_win_sign_rc0++;
          if (msgeq) st.neg_win_msg_intact++;
          if (salteq) st.neg_win_salt_intact++;
          if (!op_ok) st.neg_win_open_reject++;

          /* Reconstruct the exact message m bytes that sdith_sign hashed at :476:
           * first memcpy(m + d, m, 100) shifts M[-d..100) into m[0..100+d) when d > -100,
           * then sdith_sign(:349) writes the 16-byte global_salt to m + d + 100. */
          memcpy(corrupt_sm, M, SWEEP_MLEN);
          if (d > -SWEEP_MLEN) {
            memmove(corrupt_sm, M - d, (size_t)(SWEEP_MLEN + d));
          }
          for (int k = 0; k < SALTLEN; k++) {
            int pos = d + SWEEP_MLEN + k;
            if (pos >= 0 && pos < SWEEP_MLEN) {
              corrupt_sm[pos] = ref[SWEEP_MLEN + k];
            }
          }
          memcpy(corrupt_sm + SWEEP_MLEN, smp + SWEEP_MLEN, CRYPTO_BYTES);
          unsigned long long c_outlen = 0;
          int c_rc = crypto_sign_open(loc_out, &c_outlen, corrupt_sm, smlen, pk2);
          if (c_rc == 0 && c_outlen == SWEEP_MLEN &&
              memcmp(loc_out, corrupt_sm, SWEEP_MLEN) == 0) {
            st.neg_win_opens_under_salt_corrupted_m++;
          }
        }
        if (d >= -115 && d <= -100) {
          /* Copy-disjoint salt overlap: build a fresh message only from the
             returned prefix/salt, then verify with disjoint output buffers. */
          st.cd_total++;
          memcpy(fresh_sm, smp, (size_t)smlen);
          for (int k = 0; k < SALTLEN; k++) {
            int pos = d + SWEEP_MLEN + k;
            if (pos >= 0 && pos < SWEEP_MLEN) fresh_sm[pos] = smp[SWEEP_MLEN + k];
          }
          int distinct = (memcmp(fresh_sm, M, SWEEP_MLEN) != 0);
          st.cd_fresh_distinct += distinct;
          st.cd_original_reject += !op_ok;
          unsigned long long fresh_outlen = 0;
          int fresh_rc = crypto_sign_open(loc_out, &fresh_outlen, fresh_sm, smlen, pk2);
          int fresh_ok = (distinct && fresh_rc == 0 && fresh_outlen == SWEEP_MLEN &&
                          memcmp(loc_out, fresh_sm, SWEEP_MLEN) == 0);
          st.cd_fresh_accept += fresh_ok;
          emit_offset_value("fresh_distinct", d, distinct);
          emit_offset_value("fresh_rc", d, fresh_rc);
          emit_offset_value("fresh_msg_ok", d, fresh_ok);
          fresh_sm[SWEEP_MLEN] ^= 1;
          unsigned long long tamper_outlen = 0;
          int tamper_rc = crypto_sign_open(loc_out, &tamper_outlen, fresh_sm, smlen, pk2);
          st.cd_tamper_reject += (tamper_rc != 0);
          emit_offset_value("fresh_tamper_rc", d, tamper_rc);
        }
        if (d >= 1 && d < SWEEP_MLEN && !op_ok) {
          st.pos_overlap_reject++;
        }
      }

      if (write(fds[w][1], &st, sizeof(st)) != (ssize_t)sizeof(st)) _exit(24);
      close(fds[w][1]);
      free(buf);
      free(loc_out);
      free(corrupt_sm);
      free(fresh_sm);
      _exit(0);
    }
    close(fds[w][1]);
    pids[w] = pid;
  }

  sweep_stats_t agg;
  memset(&agg, 0, sizeof(agg));
  agg.neg_min_d = 1000;
  agg.neg_max_d = -1000;
  for (int w = 0; w < nworkers; w++) {
    sweep_stats_t part;
    if (read(fds[w][0], &part, sizeof(part)) != (ssize_t)sizeof(part)) exit(25);
    close(fds[w][0]);
    int status = 0;
    waitpid(pids[w], &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) exit(26);
    agg.total += part.total;
    agg.sign_rc0 += part.sign_rc0;
    agg.sig_identical += part.sig_identical;
    agg.sig_differs += part.sig_differs;
    agg.salt_differs += part.salt_differs;
    agg.msg_corrupt += part.msg_corrupt;
    agg.open_accept += part.open_accept;
    agg.open_reject += part.open_reject;
    agg.neg_reject += part.neg_reject;
    if (part.neg_min_d < agg.neg_min_d) agg.neg_min_d = part.neg_min_d;
    if (part.neg_max_d > agg.neg_max_d) agg.neg_max_d = part.neg_max_d;
    agg.neg_win_count += part.neg_win_count;
    agg.neg_win_sign_rc0 += part.neg_win_sign_rc0;
    agg.neg_win_msg_intact += part.neg_win_msg_intact;
    agg.neg_win_salt_intact += part.neg_win_salt_intact;
    agg.neg_win_open_reject += part.neg_win_open_reject;
    agg.neg_win_opens_under_salt_corrupted_m += part.neg_win_opens_under_salt_corrupted_m;
    agg.pos_overlap_reject += part.pos_overlap_reject;
    agg.cd_total += part.cd_total;
    agg.cd_fresh_distinct += part.cd_fresh_distinct;
    agg.cd_original_reject += part.cd_original_reject;
    agg.cd_fresh_accept += part.cd_fresh_accept;
    agg.cd_tamper_reject += part.cd_tamper_reject;
  }

  printf("sweep_baseline_ok=%d\n", base_ok);
  printf("sweep_determinism_ok=%d\n", det_ok);
  printf("sweep_salt_mutant_rejected=%d\n", mutant_rej);
  printf("sweep_total=%d\n", agg.total);
  printf("sweep_sign_rc0=%d\n", agg.sign_rc0);
  printf("sweep_sig_identical=%d\n", agg.sig_identical);
  printf("sweep_sig_differs=%d\n", agg.sig_differs);
  printf("sweep_salt_differs=%d\n", agg.salt_differs);
  printf("sweep_msg_corrupt=%d\n", agg.msg_corrupt);
  printf("sweep_open_accept=%d\n", agg.open_accept);
  printf("sweep_open_reject=%d\n", agg.open_reject);
  printf("sweep_neg_reject=%d\n", agg.neg_reject);
  printf("sweep_neg_min_d=%d\n", agg.neg_min_d);
  printf("sweep_neg_max_d=%d\n", agg.neg_max_d);
  printf("sweep_neg_win_count=%d\n", agg.neg_win_count);
  printf("sweep_neg_win_sign_rc0=%d\n", agg.neg_win_sign_rc0);
  printf("sweep_neg_win_msg_intact=%d\n", agg.neg_win_msg_intact);
  printf("sweep_neg_win_salt_intact=%d\n", agg.neg_win_salt_intact);
  printf("sweep_neg_win_open_reject=%d\n", agg.neg_win_open_reject);
  printf("sweep_neg_win_opens_under_salt_corrupted_m=%d\n",
         agg.neg_win_opens_under_salt_corrupted_m);
  printf("sweep_pos_overlap_reject=%d\n", agg.pos_overlap_reject);
  printf("sweep_cd_total=%d\n", agg.cd_total);
  printf("sweep_cd_fresh_distinct=%d\n", agg.cd_fresh_distinct);
  printf("sweep_cd_original_reject=%d\n", agg.cd_original_reject);
  printf("sweep_cd_fresh_accept=%d\n", agg.cd_fresh_accept);
  printf("sweep_cd_tamper_reject=%d\n", agg.cd_tamper_reject);
}

int main(void) {
  enum { TRIALS = 16, MLEN = 128 };
  unsigned char pk[CRYPTO_PUBLICKEYBYTES];
  unsigned char sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pk, sk) != 0) return 2;

  unsigned char msg0[MLEN];
  for (int i = 0; i < MLEN; i++) msg0[i] = (unsigned char)((i * 13 + 7) & 0xff);

#ifndef WRAP_ONLY_INPLACE
  unsigned char msgs[TRIALS][MLEN];
  unsigned char sms[TRIALS][MLEN + CRYPTO_BYTES];
  unsigned long long smlens[TRIALS];

  for (int t = 0; t < TRIALS; t++) {
    for (int i = 0; i < MLEN; i++) {
      msgs[t][i] = (unsigned char)((t * 37 + i * 13 + 7) & 0xff);
    }
    if (crypto_sign(sms[t], &smlens[t], msgs[t], MLEN, sk) != 0) return 3;
    if (smlens[t] != MLEN + CRYPTO_BYTES) return 4;
  }

  /* 1. Disjoint control. */
  int disjoint_accept = 0;
  for (int t = 0; t < TRIALS; t++) {
    unsigned char out[MLEN + CRYPTO_BYTES];
    unsigned long long outlen = 0;
    memset(out, 0xCC, sizeof(out));
    int rc = crypto_sign_open(out, &outlen, sms[t], smlens[t], pk);
    if (rc == 0 && outlen == MLEN && memcmp(out, msgs[t], MLEN) == 0) {
      disjoint_accept++;
    }
  }
  printf("disjoint_accept=%d\n", disjoint_accept);

  /* 2. Partial overlap m = buf + offset for offset in {1, 32, 64}. */
  const int offsets[3] = {1, 32, 64};
  for (int oi = 0; oi < 3; oi++) {
    int off = offsets[oi];
    int accepted = 0, rejected = 0, first_rc = 0, unauth_written = 0, rc1_count = 0;
    for (int t = 0; t < TRIALS; t++) {
      unsigned char buf[MLEN + CRYPTO_BYTES + 128];
      memset(buf, 0xAA, sizeof(buf));
      memcpy(buf, sms[t], smlens[t]);
      unsigned long long outlen = 0xDEADBEEFULL;
      int rc = crypto_sign_open(buf + off, &outlen, buf, smlens[t], pk);
      if (t == 0) first_rc = rc;
      if (rc == 1) rc1_count++;
      if (rc == 0 && outlen == MLEN && memcmp(buf + off, msgs[t], MLEN) == 0) {
        accepted++;
      } else if (rc != 0) {
        rejected++;
        if (outlen == MLEN) unauth_written++;
      }
    }
    printf("offset_%d_accepted=%d\noffset_%d_rejected=%d\noffset_%d_first_rc=%d\noffset_%d_rc1=%d\noffset_%d_mlen_clobbered_on_reject=%d\n",
           off, accepted, off, rejected, off, first_rc, off, rc1_count, off, unauth_written);
  }

  /* 3. Corrupted-signature rejection check (disjoint buffer prefilled with 0x55). */
  int corrupt_rejected_minus1 = 0, corrupt_rejected_plus1 = 0, corrupt_untouched_m = 0, corrupt_output_changed = 0;
  int contract_caller_accepts_invalid = 0;
  for (int t = 0; t < TRIALS; t++) {
    unsigned char bad_sm[MLEN + CRYPTO_BYTES];
    memcpy(bad_sm, sms[t], smlens[t]);
    bad_sm[MLEN + (t % CRYPTO_BYTES)] ^= 0x01;
    unsigned char out[MLEN + CRYPTO_BYTES];
    memset(out, 0x55, sizeof(out));
    unsigned long long outlen = 0x77777777ULL;
    int rc = crypto_sign_open(out, &outlen, bad_sm, smlens[t], pk);
    if (rc == -1) corrupt_rejected_minus1++;
    if (rc == 1) corrupt_rejected_plus1++;
    if (rc != 0 && rc != -1) contract_caller_accepts_invalid++;
    int untouched = (outlen == 0x77777777ULL);
    for (int i = 0; i < MLEN; i++) if (out[i] != 0x55) untouched = 0;
    if (untouched) corrupt_untouched_m++; else corrupt_output_changed++;
  }
  printf("corrupt_rejected_minus1=%d\ncorrupt_rejected_plus1=%d\ncorrupt_untouched_m=%d\ncorrupt_output_changed=%d\ncontract_caller_accepts_invalid=%d\n",
         corrupt_rejected_minus1, corrupt_rejected_plus1, corrupt_untouched_m, corrupt_output_changed,
         contract_caller_accepts_invalid);
#endif

  /* 4. In-place sm == m functional test and optional overlap measurement. */
  unsigned char inplace[MLEN + CRYPTO_BYTES];
  memcpy(inplace, msg0, MLEN);
#ifdef WRAP_MEMCPY
  api_watch_lo = (uintptr_t)inplace;
  api_watch_hi = (uintptr_t)(inplace + sizeof(inplace));
  api_overlap_calls = 0;
  exact_same_128_calls = 0;
#endif
  unsigned long long inplace_smlen = 0, inplace_mlen = 0;
  int inplace_sign_rc = crypto_sign(inplace, &inplace_smlen, inplace, MLEN, sk);
  int inplace_open_rc = crypto_sign_open(inplace, &inplace_mlen, inplace, inplace_smlen, pk);
#ifdef WRAP_MEMCPY
  api_watch_lo = api_watch_hi = 0;
#endif
  int inplace_msg_ok = (inplace_open_rc == 0 && inplace_mlen == MLEN &&
                        memcmp(inplace, msg0, MLEN) == 0);
  printf("inplace_sign_rc=%d\ninplace_open_rc=%d\ninplace_msg_ok=%d\n",
         inplace_sign_rc, inplace_open_rc, inplace_msg_ok);
#ifdef WRAP_MEMCPY
  printf("wrap_overlap_calls=%u\nwrap_exact_same_128_calls=%u\n",
         api_overlap_calls, exact_same_128_calls);
#endif

#ifndef WRAP_ONLY_INPLACE
  /* 5. 265-offset crypto_sign overlap sweep (sm = m + d, d in [-132, 132], mlen = 100). */
  run_sign_overlap_sweep();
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
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def compile_common_objects(gcc: str, tmp: Path) -> list[Path]:
    obj_dir = tmp / "common_objs"
    obj_dir.mkdir()
    flags = [
        "-O3", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
        f"-I{CAT1_FAST / 'src'}",
        f"-I{CAT1_FAST / 'generator'}",
        f"-I{CAT1_FAST / 'lib/aes'}",
        f"-I{CAT1_FAST / 'lib/sha3'}",
        f"-I{CAT1_FAST / 'lib/sha3/opt64'}",
    ]
    jobs = []
    for rel in LIB_SRCS:
        src = CAT1_FAST / rel
        obj = obj_dir / (rel.replace("/", "_") + ".o")
        jobs.append(([gcc, *flags, "-c", str(src), "-o", str(obj)], obj))

    def one(job):
        cmd, _ = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-3:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, jobs))
    return [obj for _, obj in jobs]


def build_variant(gcc: str, tmp: Path, common_objs: list[Path], name: str,
                  sign_c: Path, wrap_memcpy: bool,
                  only_inplace: bool = False) -> Path:
    out = tmp / name
    out.mkdir()
    inc = [
        "-O3", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION",
        f"-I{CAT1_FAST / 'src'}",
        f"-I{CAT1_FAST / 'generator'}",
    ]
    sign_flags = [*inc]
    drv_flags = [*inc]
    link_flags = ["-lm"]
    if wrap_memcpy:
        sign_flags.append("-fno-builtin-memcpy")
        drv_flags.extend(["-DWRAP_MEMCPY", "-fno-builtin-memcpy"])
        link_flags.append("-Wl,--wrap=memcpy")
    if only_inplace:
        drv_flags.append("-DWRAP_ONLY_INPLACE")

    sign_obj = out / "sign.o"
    drv_src = out / "driver.c"
    drv_src.write_text(DRIVER_C)
    drv_obj = out / "driver.o"

    for cmd in (
        [gcc, *sign_flags, "-c", str(sign_c), "-o", str(sign_obj)],
        [gcc, *drv_flags, "-c", str(drv_src), "-o", str(drv_obj)],
    ):
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed ({name}):\n{res.stderr[-1500:]}")

    exe = out / "driver"
    link = run([gcc, *map(str, common_objs), str(sign_obj), str(drv_obj),
                "-o", str(exe), *link_flags], timeout=TIMEOUT)
    if link.returncode != 0:
        raise RuntimeError(f"link failed ({name}):\n{link.stderr[-1500:]}")
    return exe


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "classification": "Low for disjoint invalid-signature +1 versus required -1 and documented-caller fail-open; shifted-overlap fresh-message witness remains conditional and is not counted as EUF-CMA",
        "evidence": (
            "Conditional caller-model evidence only: arbitrary shifted overlap is not explicitly "
            "granted by the pinned NIST API text. Reference cat1_fast custom GCC -O3 gnu11 runs "
            "record exact per-offset outcomes and 16/16 copy-disjoint returned-salt fresh-message "
            "verifications with original/tamper rejection. Other directories are source-identical "
            "only. This is not an unconditional EUF-CMA claim. Functional repair controls run "
            "without the logging wrapper; the wrapper calls real memcpy and never silently repairs."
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
        if not API_PDF.is_file():
            raise Skip("doc/NIST-API-notes.pdf is absent; fetch the pinned NIST API notes first")
        api_proc = run([pdftotext, "-layout", str(API_PDF), "-"], timeout=TIMEOUT)
        if api_proc.returncode != 0:
            raise RuntimeError(f"pdftotext failed for NIST API notes: {api_proc.stderr}")
        api_text = " ".join(api_proc.stdout.split())
        api_lower = api_text.lower()

        checks = result["checks"]
        measurements = result["measurements"]
        hashes = result["source_sha256"]
        assert isinstance(checks, dict) and isinstance(measurements, dict) and isinstance(hashes, dict)

        all_24_match = True
        for tree_name, root in (("Reference_Implementation", REF_ROOT),
                                ("Optimized_Implementation", OPT_ROOT)):
            for s in SETS:
                h_val = sha256(root / s / "generator/sign.c")
                if h_val != SIGN_C_SHA256:
                    all_24_match = False
            hashes[f"{tree_name}/*/generator/sign.c"] = (
                SIGN_C_SHA256 if all_24_match else "MISMATCH"
            )
        checks["pinned_sign_c_across_24_dirs"] = all_24_match
        hashes["doc/NIST-API-notes.pdf"] = sha256(API_PDF)
        checks["api_contract_pinned_with_no_explicit_overlap_grant"] = (
            sha256(API_PDF) == API_PDF_SHA256
            and "Your functions must return 0 to indicate success, -1 to indicate an error condition" in api_text
            and "int crypto_sign(" in api_text
            and "int crypto_sign_open(" in api_text
            and not any(term in api_lower for term in ("overlap", "aliased", "in-place", "in place", "same buffer"))
        )

        sign_lines = (CAT1_FAST / "generator/sign.c").read_text().splitlines()
        sig_c_lines = (CAT1_FAST / "src/sdith_signature.c").read_text().splitlines()
        checks["source_sign_c_uses_memcpy_passes_caller_m_and_overwrites_before_verify"] = (
            sign_lines[43].strip() == "memcpy(sm, m, mlen);"
            and "sdith_sign(&SIGNATURE_PARAMS, sm + mlen, m, mlen," in sign_lines[44]
            and sign_lines[59].strip() == "memcpy(m, sm, *mlen);"
            and "sdith_verify(&SIGNATURE_PARAMS, sm + *mlen, m, *mlen" in sign_lines[60]
            and "memcpy(sign.global_salt, entropy, par.lambda_bytes);" in sig_c_lines[348]
            and "xof_seed(&hash_piop_ctx, message, message_bytes);" in sig_c_lines[475]
        )

        with tempfile.TemporaryDirectory(prefix="sdith_7_") as td:
            tmp = Path(td)
            wrap_probe = tmp / "wrap_probe.c"
            wrap_probe.write_text(
                "void foo(void){}\nextern void __real_foo(void);\n"
                "void __wrap_foo(void){__real_foo();}\nint main(void){foo();return 0;}\n"
            )
            if run([gcc, str(wrap_probe), "-Wl,--wrap=foo", "-o", str(tmp / "wp")]).returncode != 0:
                raise Skip("linker does not support -Wl,--wrap")

            common_objs = compile_common_objects(gcc, tmp)
            unmod_sign = CAT1_FAST / "generator/sign.c"

            repaired_txt = unmod_sign.read_text()
            if REPAIRED_SIGN_OLD_1 not in repaired_txt or REPAIRED_SIGN_OLD_2 not in repaired_txt:
                raise RuntimeError("expected sign.c snippets not found for repair control")
            repaired_txt = (
                repaired_txt
                .replace(REPAIRED_SIGN_OLD_1, REPAIRED_SIGN_NEW_1, 1)
                .replace(REPAIRED_SIGN_OLD_2, REPAIRED_SIGN_NEW_2, 1)
            )
            repaired_sign = tmp / "repaired_sign.c"
            repaired_sign.write_text(repaired_txt)

            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                f_unmod = pool.submit(build_variant, gcc, tmp, common_objs,
                                      "unmod_native", unmod_sign, False, False)
                f_wrap = pool.submit(build_variant, gcc, tmp, common_objs,
                                     "unmod_wrap", unmod_sign, True, True)
                f_fix = pool.submit(build_variant, gcc, tmp, common_objs,
                                    "repaired_native", repaired_sign, False, False)
                exe_unmod = f_unmod.result()
                exe_wrap = f_wrap.result()
                exe_fix = f_fix.result()

            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                fu = pool.submit(run, [str(exe_unmod)], timeout=TIMEOUT)
                fw = pool.submit(run, [str(exe_wrap)], timeout=TIMEOUT)
                ff = pool.submit(run, [str(exe_fix)], timeout=TIMEOUT)
                res_unmod = fu.result()
                res_wrap = fw.result()
                res_fix = ff.result()
            if res_unmod.returncode != 0:
                raise RuntimeError(f"unmod_native failed: {res_unmod.stderr}")
            if res_wrap.returncode != 0:
                raise RuntimeError(f"unmod_wrap failed: {res_wrap.stderr}")
            if res_fix.returncode != 0:
                raise RuntimeError(f"repaired_native failed: {res_fix.stderr}")
            kv_unmod = parse_kv(res_unmod.stdout)
            kv_wrap = parse_kv(res_wrap.stdout)
            kv_fix = parse_kv(res_fix.stdout)

        checks["control_disjoint_unmodified_accepts_16_of_16"] = (
            kv_unmod.get("disjoint_accept") == "16"
        )
        checks["unmodified_partial_overlap_rejects_all_16_at_offsets_1_32_64"] = all(
            kv_unmod.get(f"offset_{off}_accepted") == "0"
            and kv_unmod.get(f"offset_{off}_rejected") == "16"
            and kv_unmod.get(f"offset_{off}_rc1") == "16"
            and kv_unmod.get(f"offset_{off}_mlen_clobbered_on_reject") == "16"
            for off in (1, 32, 64)
        )
        checks["unmodified_disjoint_corrupt_signature_returns_plus1_after_output_write"] = (
            kv_unmod.get("corrupt_rejected_plus1") == "16"
            and kv_unmod.get("corrupt_rejected_minus1") == "0"
            and kv_unmod.get("corrupt_output_changed") == "16"
            and kv_unmod.get("corrupt_untouched_m") == "0"
            and kv_unmod.get("contract_caller_accepts_invalid") == "16"
        )
        checks["unmodified_crypto_sign_overlap_rejects_211_of_265_incl_115_negative_salt_into_message"] = (
            kv_unmod.get("sweep_baseline_ok") == "1"
            and kv_unmod.get("sweep_determinism_ok") == "1"
            and kv_unmod.get("sweep_salt_mutant_rejected") == "1"
            and kv_unmod.get("sweep_total") == "265"
            and kv_unmod.get("sweep_sign_rc0") == "265"
            and kv_unmod.get("sweep_sig_identical") == "54"
            and kv_unmod.get("sweep_sig_differs") == "211"
            and kv_unmod.get("sweep_salt_differs") == "0"
            and kv_unmod.get("sweep_open_accept") == "54"
            and kv_unmod.get("sweep_open_reject") == "211"
            and kv_unmod.get("sweep_neg_reject") == "115"
            and kv_unmod.get("sweep_neg_min_d") == "-115"
            and kv_unmod.get("sweep_neg_max_d") == "-1"
            and kv_unmod.get("sweep_neg_win_count") == "115"
            and kv_unmod.get("sweep_neg_win_sign_rc0") == "115"
            and kv_unmod.get("sweep_neg_win_msg_intact") == "115"
            and kv_unmod.get("sweep_neg_win_salt_intact") == "115"
            and kv_unmod.get("sweep_neg_win_open_reject") == "115"
            and kv_unmod.get("sweep_neg_win_opens_under_salt_corrupted_m") == "115"
            and kv_unmod.get("sweep_pos_overlap_reject") == "96"
        )
        expected_accept = set(range(-132, -115)) | {0, 26, 52, 78} | set(range(100, 133))
        actual_accept = {
            d for d in range(-132, 133)
            if kv_unmod.get(f"d_{d}_open_msg_ok") == "1"
        }
        checks["per_offset_accept_set_and_sign_status_exact"] = (
            actual_accept == expected_accept
            and all(kv_unmod.get(f"d_{d}_sign_rc") == "0" for d in range(-132, 133))
            and all(kv_unmod.get(f"d_{d}_smlen") == "5014" for d in range(-132, 133))
        )
        checks["copy_disjoint_returned_salt_fresh_message_witness_16_offsets"] = (
            kv_unmod.get("sweep_cd_total") == "16"
            and kv_unmod.get("sweep_cd_fresh_distinct") == "16"
            and kv_unmod.get("sweep_cd_original_reject") == "16"
            and kv_unmod.get("sweep_cd_fresh_accept") == "16"
            and kv_unmod.get("sweep_cd_tamper_reject") == "16"
            and all(
                kv_unmod.get(f"d_{d}_fresh_distinct") == "1"
                and kv_unmod.get(f"d_{d}_open_msg_ok") == "0"
                and kv_unmod.get(f"d_{d}_open_rc") != "0"
                and kv_unmod.get(f"d_{d}_fresh_msg_ok") == "1"
                and kv_unmod.get(f"d_{d}_fresh_tamper_rc") != "0"
                for d in range(-115, -99)
            )
        )
        checks["unmodified_inplace_triggers_2_overlapping_memcpy_calls"] = (
            kv_wrap.get("wrap_overlap_calls") == "2"
            and kv_wrap.get("wrap_exact_same_128_calls") == "2"
        )
        checks["repaired_accepts_all_open_overlap_265_sign_overlap_and_inplace_with_0_overlapping_memcpy"] = (
            kv_fix.get("disjoint_accept") == "16"
            and all(kv_fix.get(f"offset_{off}_accepted") == "16" for off in (1, 32, 64))
            and kv_fix.get("inplace_sign_rc") == "0"
            and kv_fix.get("inplace_open_rc") == "0"
            and kv_fix.get("inplace_msg_ok") == "1"
            and kv_fix.get("corrupt_rejected_minus1") == "16"
            and kv_fix.get("corrupt_rejected_plus1") == "0"
            and kv_fix.get("corrupt_untouched_m") == "16"
            and kv_fix.get("corrupt_output_changed") == "0"
            and kv_fix.get("contract_caller_accepts_invalid") == "0"
            and kv_fix.get("sweep_total") == "265"
            and kv_fix.get("sweep_sign_rc0") == "265"
            and kv_fix.get("sweep_sig_identical") == "265"
            and kv_fix.get("sweep_sig_differs") == "0"
            and kv_fix.get("sweep_salt_differs") == "0"
            and kv_fix.get("sweep_msg_corrupt") == "0"
            and kv_fix.get("sweep_open_accept") == "265"
            and kv_fix.get("sweep_open_reject") == "0"
        )

        measurements["unmodified_native"] = {k: int(v) for k, v in kv_unmod.items()}
        measurements["unmodified_wrap_memcpy"] = {
            k: int(v) for k, v in kv_wrap.items() if k.startswith(("inplace_", "wrap_"))
        }
        measurements["repaired_control"] = {k: int(v) for k, v in kv_fix.items()}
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
