#!/usr/bin/env python3
"""FAEST-5: a failing Linux getrandom OS backend is ignored by key generation and signing.

On the demonstrated EAGAIN path, rand_bytes() returns -1 without writing to dst;
short positive reads are not tested. Its callers in Reference_Implementation
(all 12 sets) and
Additional_Implementations/{avx2,aarch64} (all 12 sets) discard that result.
The scope is only this Linux getrandom backend when linked by the submitted
api_test Makefile or another consumer. OQS, arc4random, SecRandom, /dev/urandom,
BCrypt, KAT/randombytes, and other backends are not tested. Runtime binaries are
custom API harnesses linking the same backend, not the submitted api_test target.

Checks and PASS-gates:
  1. 36-directory source pins and structure checks across all 12
     Reference_Implementation and 24 Additional_Implementations/{avx2,aarch64}
     directories:
       - randomness.c:38-44 and randomness_os.c:31-37 return -1 on getrandom()
         error or short read; the demonstrated EAGAIN path leaves dst unmodified;
       - all 12 Reference <set>.c files discard rand_bytes() at lines 40, 44,
         112, and 123, test (ptr_get_bit(SK_KEY(sk), 0) & ptr_get_bit(SK_KEY(sk), 1)) == 0
         (i.e. (SK_KEY(sk)[0] & 3) != 3) at line 41, copy unwritten SK_INPUT(sk)
         into PK_INPUT(pk) via memcpy at line 48, and invoke faest_declassify
         unconditionally at lines 42, 46, and 51 before returning 0 at line 52;
       - all 24 AVX2/AArch64 api.hpp files zero sk[0..sk_offset) at line 29 and
         discard rand_bytes() at lines 32, 34, 46, and 59.
  2. Reference_Implementation/faest_128s byte-exact, declassification-call,
     fixed zero-buffer validation/persistent-fault roundtrip, and residue/key-loop
     witnesses (under an LD_PRELOAD
     getrandom() shim returning -1 / EAGAIN, with healthy getrandom() controls):
       - Disjoint position-dependent caller buffer prefill patterns
         (four pairwise-disjoint patterns pat(0..3, i) with (pat(p, 16) & 3) == 0,
         pushing random 4166-byte sm coincidence below 10^-6): emits and gates
         per-run masks plus their four-run intersection, confirming that pk[0..16) (16/32 bytes, copied verbatim from
         unwritten SK_INPUT(sk) at faest_128s.c:48, also verified with distinct
         pk vs sk canaries) and all 32 secret-key bytes sk[0..32) remain
         unwritten, whereas pk[16..32) is overwritten with AES-128_{sk[16..32)}(sk[0..16))
         and sm (4166 bytes for a 100-byte message) has an empty four-run
         common-unwritten intersection (isolated per-run coincidences are reported);
       - Zero-initialized caller buffers (untouched static BSS, calloc, and
         fresh anonymous mmap pages): crypto_sign_keypair deterministically
         returns 0 with fixed sk = 0^32 and pk = 0^16 || 66e94bd4ef8a2c3b884cfa59ca342b2e
         (AES-128_0(0)), and faest_128s_validate_keypair returns 0 for all three.
         Only BSS also gets a crypto_sign/crypto_sign_open roundtrip, while
         getrandom continues failing during signing; this is not a healthy-signing-
         randomness post-keygen self-test;
       - Unconditional faest_declassify call sites at faest_128s.c:42,46,51:
         verified statically and via a -DTIMECOP crypto_declassify call-sequence
         hook under failing rand_bytes (-1), with lengths 1/16/32 and SK_INPUT/pk
         pointer identity. The &done association is source-pinned; the hook does
         not test taint/public semantics, and WITH_VALGRIND is a separate untested
         mechanism;
       - Stack-residue dependence and (sk[16] & 3) != 3 key-loop termination
         boundary (faest_128s.c:38-43): 4 distinct prior stack frames produce 4
         distinct functional non-zero keypairs on uninitialized stack buffers;
         prefills with (sk[16] & 3) in {0, 1, 2} terminate immediately with
         rc = 0 and sign/verify, while (sk[16] & 3) == 3 loops non-terminatingly
         (SIGALRM);
       - Healthy-provider controls (same binary without LD_PRELOAD): empty
         four-run intersections of surviving prefill bytes for pk, sk, and sm
         (isolated per-run sm coincidences are reported), fresh distinct
         non-zero keys across static/heap runs, clean termination even when prefilled with
         (sk[16] & 3) == 3, and valid round-trip verification.
  3. Cross-set and AVX2 witnesses on Reference faest_128f, Reference
     faest_em_256s, and AVX2 faest_128f (with healthy controls).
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
SUBMISSION = HERE / "submission/nist_submission_round3"
REFERENCE = SUBMISSION / "Reference_Implementation"
AVX2 = SUBMISSION / "Additional_Implementations/avx2/faest_128f"
AVX2_ROOT = SUBMISSION / "Additional_Implementations/avx2"
AARCH64_ROOT = SUBMISSION / "Additional_Implementations/aarch64"
CANDIDATE = "FAEST-5"
JOBS = min(16, os.cpu_count() or 8)
TIMEOUT = 30
LOOP_TIMEOUT = 0.4

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

ZERO_FILL = 0x00            # zero-initialised caller buffers
PATTERN_FILL = 0xA4         # recognisable, low key bits 0,0 (inside the key domain)
OUT_OF_DOMAIN_FILL = 0xA7   # low key bits 1,1: rejected by the key generation loop

# AES-128 of the zero block under the zero key (FIPS 197 arithmetic, a public
# constant): the OWF output of the all-zero FAEST-128 key and input.
AES128_ZERO = "66e94bd4ef8a2c3b884cfa59ca342b2e"

# -march=haswell -maes -mpclmul is the instruction set the AVX2 build uses here.
HOST_FLAGS = {
    "avx", "avx2", "bmi1", "bmi2", "fma", "movbe", "abm", "popcnt",
    "f16c", "rdrand", "fsgsbase", "aes", "pclmulqdq",
}

PINNED_SHA256 = {
    "Reference_Implementation/*/randomness.c":
        "37c9cf1d793c3475540cd57eaabf5dc48fdcef3a5512aa7d39d0e0869c46b1fa",
    "Reference_Implementation/*/macros.h":
        "6484ea1be570effcdf0811fbdb342228eb88fc97cbb696672bd68e0cc31cf1e3",
    "Reference_Implementation/*/Makefile":
        "336d58a7e5953936673cd55c4f35da254a13c3cde1ce6e8835695cd2e74b0013",
    "Reference_Implementation/faest_128s/faest_128s.c":
        "f291b3c19fa5243a01d1c7da4b1b3635863f2ad7664a76cd78bfc168d3668197",
    "Reference_Implementation/faest_128s/crypto_sign.c":
        "00ca5f96b784271b3ff2f1f7611c5c942548887fea219df6dbe7e3605e67babf",
    "Reference_Implementation/faest_128f/faest_128f.c":
        "65e29537bf587a46ff35f1392f29729655a0ddb611a246f635f50829e2fd4880",
    "Reference_Implementation/faest_128f/crypto_sign.c":
        "8027cf72b17c85ab5bb964644897aed8d2e86e08d446a627d721428dfc460c0a",
    "Reference_Implementation/faest_em_256s/faest_em_256s.c":
        "a1010468505ba9c8f66d3f861b9f1f2a7a6fc963a33a8cbd1c060765e120de10",
    "Additional_Implementations/avx2/*/randomness_os.c":
        "d6cbdef69f8e005721b8b4c6140b0d070c7dea65284778c2c2c53e91fe476aed",
    "Additional_Implementations/avx2/*/api.hpp":
        "907d80abf9cfec2868225820e34b2c4828f7dcde3a896724ac0fb4aba85f76da",
    "Additional_Implementations/avx2/*/Makefile":
        "5dfa36b6a2b79de3e9723dce6ab4732839ff3d24bd510bce65ce6ed9371f05eb",
    "Additional_Implementations/avx2/faest_128f/api.cpp":
        "91fd1a577117bda6bc72820ae0c953e14b78df9435319763bc92796513946d23",
    "Additional_Implementations/aarch64/*/randomness_os.c":
        "d6cbdef69f8e005721b8b4c6140b0d070c7dea65284778c2c2c53e91fe476aed",
    "Additional_Implementations/aarch64/*/api.hpp":
        "907d80abf9cfec2868225820e34b2c4828f7dcde3a896724ac0fb4aba85f76da",
    "Additional_Implementations/aarch64/*/Makefile":
        "5dfa36b6a2b79de3e9723dce6ab4732839ff3d24bd510bce65ce6ed9371f05eb",
}

SHIM_C = r"""
/* LD_PRELOAD library: getrandom() fails with EAGAIN without touching buf,
   as GRND_NONBLOCK does before the kernel entropy pool is ready. */
#include <errno.h>
#include <sys/types.h>
ssize_t getrandom(void* buf, size_t len, unsigned int flags) {
  (void)buf; (void)len; (void)flags;
  errno = EAGAIN;
  return -1;
}
"""

PROBE_C = r"""
#include <stdio.h>
#include <sys/random.h>
int main(void) {
  unsigned char buf[16];
  printf("getrandom=%ld\n", (long)getrandom(buf, sizeof buf, GRND_NONBLOCK));
  return 0;
}
"""

OPENSSL_PROBE_C = """\
#include <openssl/evp.h>
int main(void) { return EVP_aes_128_ecb() == NULL; }
"""

CXX23_PROBE = """\
int main() { [[assume(true)]]; return 0; }
"""

CRYPTO_DECLASSIFY_H = """\
#ifndef FAEST5_CRYPTO_DECLASSIFY_H
#define FAEST5_CRYPTO_DECLASSIFY_H
#include <stddef.h>
void crypto_declassify(void* p, size_t len);
#endif
"""

DRIVER_C = r"""
/* Driver for reproduce_faest_5.py; linked against Reference or AVX2 trees.
   Usage: driver <fill byte>.  The fill byte is what the caller's key buffers
   hold before crypto_sign_keypair. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

int rand_bytes(uint8_t* dst, size_t num_bytes);   /* randomness.h, both trees */

static const unsigned char MSG[4] = "abc";
static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
static unsigned char sm1[sizeof MSG + CRYPTO_BYTES], sm2[sizeof MSG + CRYPTO_BYTES];
static unsigned char opened[sizeof MSG + CRYPTO_BYTES];

static void hex(const char* name, const unsigned char* p, size_t n) {
  printf("%s=", name);
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
  printf("\n");
}

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  unsigned char probe[16] = {0};
  unsigned long long len1 = 0, len2 = 0, mlen = 0;
  int fill = (int)strtoul(argv[1], 0, 0);
  memset(pk, fill, sizeof pk);
  memset(sk, fill, sizeof sk);

  printf("rand_bytes_rc=%d\n", rand_bytes(probe, sizeof probe));
  fflush(stdout);
  int rc = crypto_sign_keypair(pk, sk);
  printf("keypair_rc=%d\n", rc);
  hex("sk", sk, sizeof sk);
  hex("pk", pk, sizeof pk);
  fflush(stdout);

  int rc1 = crypto_sign(sm1, &len1, MSG, sizeof MSG, sk);
  int rc2 = crypto_sign(sm2, &len2, MSG, sizeof MSG, sk);
  printf("sign_rc1=%d\nsign_rc2=%d\n", rc1, rc2);
  printf("signatures_identical=%d\n", len1 == len2 && memcmp(sm1, sm2, len1) == 0);
  printf("open_rc=%d\n", crypto_sign_open(opened, &mlen, sm1, len1, pk));
  return 0;
}
"""

FAEST128S_DRIVER_C = r"""
/* Detailed Reference_Implementation/faest_128s witness driver (ngcc-harness#532):
   1. Regime A: two distinct position-dependent patterns pat(0, i) != pat(1, i)
      across pk (32 B), sk (32 B), and sm (4166 B for a 100-byte message),
      plus a distinct pk-vs-sk canary run verifying memcpy(PK_INPUT(pk), SK_INPUT(sk), 16)
      at faest_128s.c:48 and AES-128_{sk[16..32)}(sk[0..16)) in pk[16..32).
   2. Regime B: untouched static BSS, calloc, and fresh anonymous mmap caller
      buffers -> fixed sk = 0^32, pk = 0^16 || AES-128_0(0), passing
      faest_128s_validate_keypair for all three. Only BSS also receives a
      sign/open roundtrip while getrandom keeps failing during signing.
   3. Regime C: uninitialized stack buffers across 4 seeded prior stack frames
      plus all four (sk[16] & 3) in {0, 1, 2, 3} key-loop residues (forked with
      a 150 ms ITIMER_REAL timer for residue 3).
   4. Optional -DTIMECOP crypto_declassify runtime trace during keypair. */
#define _GNU_SOURCE
#include <errno.h>
#include <openssl/evp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "api.h"
#include "faest_128s.h"

int rand_bytes(uint8_t* dst, size_t num_bytes);

#define MSG_LEN 100
#define SM_MAX (CRYPTO_BYTES + MSG_LEN)

static unsigned char bss_pk[CRYPTO_PUBLICKEYBYTES];
static unsigned char bss_sk[CRYPTO_SECRETKEYBYTES];

static void* declass_ptrs[16];
static size_t declass_lens[16];
static size_t declass_count = 0;

void crypto_declassify(void* p, size_t len) {
  if (declass_count < 16) {
    declass_ptrs[declass_count] = p;
    declass_lens[declass_count] = len;
  }
  declass_count++;
}

static void print_hex(const char* key, const unsigned char* p, size_t n) {
  printf("%s=", key);
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
  printf("\n");
}

/* Guaranteed pairwise-disjoint pat(p, i) across p in 0..3 for every index i
   (top 2 bits equal p), with (pat(p, 16) & 3) == 0 != 3 so keygen terminates.
   Using 4 runs makes random 4166-byte sm coincidence < 4166 / 256^4 < 10^-6. */
#define NUM_PATS 4
static const unsigned int PAT_MUL[NUM_PATS] = {31u, 17u, 43u, 59u};
static const unsigned int PAT_ADD[NUM_PATS] = {5u, 3u, 11u, 23u};
static const unsigned int PAT_XOR[NUM_PATS] = {0x2au, 0x15u, 0x33u, 0x0cu};

static unsigned char pat(int p, size_t i) {
  unsigned int body = (PAT_XOR[p] ^ (unsigned int)(i * PAT_MUL[p] + PAT_ADD[p])) & 0x3fu;
  unsigned char v = (unsigned char)(((unsigned int)p << 6) | body);
  if (i == 16) v &= 0xfcu;
  return v;
}

static int aes128_block(const unsigned char key[16], const unsigned char in[16],
                        unsigned char out[16]) {
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return -1;
  int outl = 0, rc = -1;
  if (EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL) == 1 &&
      EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
      EVP_EncryptUpdate(ctx, out, &outl, in, 16) == 1 && outl == 16) {
    rc = 0;
  }
  EVP_CIPHER_CTX_free(ctx);
  return rc;
}

static void report_unwritten_k(const char* tag,
                               unsigned char* const* bufs, int first_p, int k, size_t n) {
  size_t cnt = 0;
  long lo = -1;
  char ranges[256];
  size_t pos = 0;
  ranges[0] = '\0';
  for (size_t i = 0; i <= n; i++) {
    int un = (i < n);
    for (int p = first_p; un && p < first_p + k; p++) {
      if (bufs[p - first_p][i] != pat(p, i)) un = 0;
    }
    if (un) {
      cnt++;
      if (lo < 0) lo = (long)i;
    } else if (lo >= 0) {
      int w = snprintf(ranges + pos, sizeof(ranges) - pos, "%s[%ld,%zu)",
                       pos ? "," : "", lo, i);
      if (w > 0 && pos + (size_t)w < sizeof(ranges)) pos += (size_t)w;
      lo = -1;
    }
  }
  printf("%s_unwritten_count=%zu\n%s_unwritten_ranges=%s\n",
         tag, cnt, tag, cnt ? ranges : "none");
}

static void report_unwritten(const char* tag,
                             unsigned char* const bufs[NUM_PATS], size_t n) {
  report_unwritten_k(tag, bufs, 0, NUM_PATS, n);
}

static void report_unwritten_each(const char* tag,
                                  unsigned char* const bufs[NUM_PATS], size_t n) {
  for (int p = 0; p < NUM_PATS; p++) {
    char run_tag[64];
    snprintf(run_tag, sizeof run_tag, "%s_run%d", tag, p);
    report_unwritten_k(run_tag, &bufs[p], p, 1, n);
  }
}

static int roundtrip(const unsigned char* msg, const unsigned char* pk_in,
                     const unsigned char* sk_in, unsigned char* sm_buf,
                     unsigned char* rec_buf, int* sign_rc_out, int* open_rc_out,
                     unsigned long long* smlen_out) {
  unsigned long long sl = 0, ml = 0;
  int sr = crypto_sign(sm_buf, &sl, msg, MSG_LEN, sk_in);
  int op = (sr == 0) ? crypto_sign_open(rec_buf, &ml, sm_buf, sl, pk_in) : -99;
  if (sign_rc_out) *sign_rc_out = sr;
  if (open_rc_out) *open_rc_out = op;
  if (smlen_out) *smlen_out = sl;
  return (sr == 0 && sl == SM_MAX && op == 0 && ml == MSG_LEN &&
          memcmp(rec_buf, msg, MSG_LEN) == 0) ? 1 : 0;
}

__attribute__((noinline)) static void seed_stack_frame(unsigned int tag) {
  volatile unsigned char frame[256];
  for (size_t i = 0; i < sizeof(frame); i++) {
    unsigned char v = (unsigned char)((tag * 53u + i * 29u + 0x21u) & 0xffu);
    if ((v & 3u) == 3u) v ^= 1u; /* ensure any aligned sk[16] slot has low bits != 3 */
    frame[i] = v;
  }
  __asm__ volatile("" : : "r"(frame) : "memory");
}

__attribute__((noinline)) static int keygen_on_uninit_stack(
    unsigned char out_pk[CRYPTO_PUBLICKEYBYTES],
    unsigned char out_sk[CRYPTO_SECRETKEYBYTES]) {
  unsigned char spk[CRYPTO_PUBLICKEYBYTES];
  unsigned char ssk[CRYPTO_SECRETKEYBYTES];
  int kr = crypto_sign_keypair(spk, ssk);
  memcpy(out_pk, spk, CRYPTO_PUBLICKEYBYTES);
  memcpy(out_sk, ssk, CRYPTO_SECRETKEYBYTES);
  return kr;
}

int main(int argc, char** argv) {
  int declassify_only = (argc > 1 && strcmp(argv[1], "declassify") == 0);
  unsigned char msg[MSG_LEN];
  for (size_t i = 0; i < MSG_LEN; i++) msg[i] = (unsigned char)(i * 3u + 1u);

  /* Probe rand_bytes directly and confirm whether it leaves probe untouched on failure. */
  unsigned char probe[16];
  memset(probe, 0x5Au, sizeof(probe));
  int rb_rc = rand_bytes(probe, sizeof(probe));
  int probe_untouched = 1;
  for (size_t i = 0; i < sizeof(probe); i++) {
    if (probe[i] != 0x5Au) probe_untouched = 0;
  }
  printf("rand_bytes_rc=%d\nprobe_untouched=%d\n", rb_rc, probe_untouched);

  if (declassify_only) {
    declass_count = 0;
    int bss_kr = crypto_sign_keypair(bss_pk, bss_sk);
    size_t bss_dc_count = declass_count;
    int bss_dc_ok = (bss_dc_count == 3 &&
                     declass_lens[0] == 1 &&
                     declass_ptrs[1] == (void*)bss_sk && declass_lens[1] == 16 &&
                     declass_ptrs[2] == (void*)bss_pk && declass_lens[2] == 32);
    printf("bss_keypair_rc=%d\ndeclassify_count=%zu\ndeclassify_exact_42_46_51=%d\n",
           bss_kr, bss_dc_count, bss_dc_ok);
    print_hex("bss_sk", bss_sk, CRYPTO_SECRETKEYBYTES);
    print_hex("bss_pk", bss_pk, CRYPTO_PUBLICKEYBYTES);
    return 0;
  }

  /* Regime B first (before bss_pk/bss_sk are ever touched): zero-initialized
     static BSS, calloc, and fresh anonymous mmap buffers. */
  unsigned char* sm_tmp = malloc(SM_MAX);
  unsigned char* rec_tmp = malloc(SM_MAX);
  unsigned char* cal_pk = calloc(1, CRYPTO_PUBLICKEYBYTES);
  unsigned char* cal_sk = calloc(1, CRYPTO_SECRETKEYBYTES);
  unsigned char* map_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (!sm_tmp || !rec_tmp || !cal_pk || !cal_sk || map_page == MAP_FAILED) return 2;
  unsigned char* map_pk = map_page;
  unsigned char* map_sk = map_page + 64;

  declass_count = 0;
  int bss_kr = crypto_sign_keypair(bss_pk, bss_sk);
  size_t bss_dc_count = declass_count;
  int bss_dc_ok = (bss_dc_count == 3 &&
                   declass_lens[0] == 1 &&
                   declass_ptrs[1] == (void*)bss_sk && declass_lens[1] == 16 &&
                   declass_ptrs[2] == (void*)bss_pk && declass_lens[2] == 32);
  printf("declassify_count=%zu\ndeclassify_exact_42_46_51=%d\n",
         bss_dc_count, bss_dc_ok);

  int bss_val = faest_128s_validate_keypair(bss_pk, bss_sk);
  int bss_sr = -1, bss_op = -1;
  unsigned long long bss_sl = 0;
  int bss_rt = roundtrip(msg, bss_pk, bss_sk, sm_tmp, rec_tmp, &bss_sr, &bss_op, &bss_sl);

  int cal_kr = crypto_sign_keypair(cal_pk, cal_sk);
  int cal_val = faest_128s_validate_keypair(cal_pk, cal_sk);

  int map_kr = crypto_sign_keypair(map_pk, map_sk);
  int map_val = faest_128s_validate_keypair(map_pk, map_sk);

  printf("bss_keypair_rc=%d\nbss_validate_rc=%d\nbss_sign_rc=%d\nbss_open_rc=%d\n"
         "bss_smlen=%llu\nbss_roundtrip_ok=%d\n",
         bss_kr, bss_val, bss_sr, bss_op, bss_sl, bss_rt);
  print_hex("bss_sk", bss_sk, CRYPTO_SECRETKEYBYTES);
  print_hex("bss_pk", bss_pk, CRYPTO_PUBLICKEYBYTES);
  printf("calloc_keypair_rc=%d\ncalloc_validate_rc=%d\n", cal_kr, cal_val);
  print_hex("calloc_sk", cal_sk, CRYPTO_SECRETKEYBYTES);
  print_hex("calloc_pk", cal_pk, CRYPTO_PUBLICKEYBYTES);
  printf("mmap_keypair_rc=%d\nmmap_validate_rc=%d\n", map_kr, map_val);
  print_hex("mmap_sk", map_sk, CRYPTO_SECRETKEYBYTES);
  print_hex("mmap_pk", map_pk, CRYPTO_PUBLICKEYBYTES);

  /* Regime A: pairwise-disjoint position-dependent prefill patterns across pk, sk, sm. */
  unsigned char apk[NUM_PATS][CRYPTO_PUBLICKEYBYTES];
  unsigned char ask[NUM_PATS][CRYPTO_SECRETKEYBYTES];
  unsigned char* asm_buf[NUM_PATS];
  unsigned char* apk_ptrs[NUM_PATS];
  unsigned char* ask_ptrs[NUM_PATS];
  for (int p = 0; p < NUM_PATS; p++) {
    asm_buf[p] = malloc(SM_MAX);
    if (!asm_buf[p]) return 2;
    apk_ptrs[p] = apk[p];
    ask_ptrs[p] = ask[p];
  }
  int pat_disjoint = 1;
  for (size_t i = 0; i < SM_MAX; i++) {
    for (int a = 0; a < NUM_PATS; a++) {
      for (int b = a + 1; b < NUM_PATS; b++) {
        if (pat(a, i) == pat(b, i)) pat_disjoint = 0;
      }
    }
  }
  printf("pat_disjoint_all_4166=%d\n", pat_disjoint);

  int all_runs_ok = 1;
  for (int p = 0; p < NUM_PATS; p++) {
    for (size_t i = 0; i < CRYPTO_PUBLICKEYBYTES; i++) apk[p][i] = pat(p, i);
    for (size_t i = 0; i < CRYPTO_SECRETKEYBYTES; i++) ask[p][i] = pat(p, i);
    for (size_t i = 0; i < SM_MAX; i++) asm_buf[p][i] = pat(p, i);

    unsigned long long sl = 0, ml = 0;
    int kr = crypto_sign_keypair(apk[p], ask[p]);
    int vk = faest_128s_validate_keypair(apk[p], ask[p]);
    int sr = crypto_sign(asm_buf[p], &sl, msg, MSG_LEN, ask[p]);
    int op = crypto_sign_open(rec_tmp, &ml, asm_buf[p], sl, apk[p]);
    int mok = (op == 0 && ml == MSG_LEN && memcmp(rec_tmp, msg, MSG_LEN) == 0);
    unsigned char expected_owf[16];
    int owf_ok = (aes128_block(ask[p] + 16, ask[p], expected_owf) == 0 &&
                  memcmp(apk[p] + 16, expected_owf, 16) == 0);
    if (kr != 0 || vk != 0 || sr != 0 || sl != SM_MAX || op != 0 || !mok || !owf_ok) {
      all_runs_ok = 0;
    }
  }
  printf("all_pattern_runs_ok=%d\n", all_runs_ok);
  report_unwritten_k("pk_2pat", apk_ptrs, 0, 2, CRYPTO_PUBLICKEYBYTES);
  report_unwritten_k("sk_2pat", ask_ptrs, 0, 2, CRYPTO_SECRETKEYBYTES);
  report_unwritten("pk", apk_ptrs, CRYPTO_PUBLICKEYBYTES);
  report_unwritten("sk", ask_ptrs, CRYPTO_SECRETKEYBYTES);
  report_unwritten("sm", asm_buf, SM_MAX);
  report_unwritten_each("pk", apk_ptrs, CRYPTO_PUBLICKEYBYTES);
  report_unwritten_each("sk", ask_ptrs, CRYPTO_SECRETKEYBYTES);
  report_unwritten_each("sm", asm_buf, SM_MAX);

  /* Distinct pk vs sk prefill check: pk prefilled with 0x5A, sk with pat(0, i).
     Confirms pk[0..16) is copied from unwritten SK_INPUT(sk) at faest_128s.c:48. */
  {
    unsigned char cpk[CRYPTO_PUBLICKEYBYTES], csk[CRYPTO_SECRETKEYBYTES];
    unsigned char want_sk[CRYPTO_SECRETKEYBYTES], want_owf[16];
    memset(cpk, 0x5Au, sizeof(cpk));
    for (size_t i = 0; i < CRYPTO_SECRETKEYBYTES; i++) {
      csk[i] = pat(0, i);
      want_sk[i] = pat(0, i);
    }
    int kr = crypto_sign_keypair(cpk, csk);
    int sk_unchanged = (memcmp(csk, want_sk, 32) == 0);
    int pk_lo_copied_from_sk_input = (memcmp(cpk, want_sk, 16) == 0);
    int pk_hi_eq_owf = (aes128_block(want_sk + 16, want_sk, want_owf) == 0 &&
                        memcmp(cpk + 16, want_owf, 16) == 0);
    printf("cross_canary_keypair_rc=%d\ncross_canary_sk_unchanged=%d\n"
           "cross_canary_pk_lo_from_sk_input=%d\ncross_canary_pk_hi_eq_owf=%d\n",
           kr, sk_unchanged, pk_lo_copied_from_sk_input, pk_hi_eq_owf);
  }

  /* Regime C1: uninitialized stack buffers across 4 distinct prior stack frames. */
  {
    unsigned char spks[4][CRYPTO_PUBLICKEYBYTES];
    unsigned char ssks[4][CRYPTO_SECRETKEYBYTES];
    int all_ok = 1;
    for (unsigned int t = 0; t < 4; t++) {
      seed_stack_frame(t + 1u);
      int kr = keygen_on_uninit_stack(spks[t], ssks[t]);
      int rt = roundtrip(msg, spks[t], ssks[t], sm_tmp, rec_tmp, NULL, NULL, NULL);
      if (kr != 0 || !rt) all_ok = 0;
    }
    int distinct_pairs = 0;
    int any_zero_sk = 0;
    unsigned char zero32[32] = {0};
    for (int i = 0; i < 4; i++) {
      if (memcmp(ssks[i], zero32, 32) == 0) any_zero_sk = 1;
      int seen = 0;
      for (int j = 0; j < i; j++) {
        if (memcmp(spks[i], spks[j], 32) == 0 && memcmp(ssks[i], ssks[j], 32) == 0) seen = 1;
      }
      if (!seen) distinct_pairs++;
    }
    printf("stack_all_roundtrip_ok=%d\nstack_distinct_keypairs=%d\nstack_any_zero_sk=%d\n",
           all_ok, distinct_pairs, any_zero_sk);
  }

  /* Regime C2: (sk[16] & 3) key-loop termination across all four 2-bit residues 0..3. */
  fflush(stdout);
  for (int low2 = 0; low2 < 4; low2++) {
    pid_t pid = fork();
    if (pid < 0) return 3;
    if (pid == 0) {
      struct itimerval tv;
      memset(&tv, 0, sizeof(tv));
      tv.it_value.tv_usec = 150000; /* 150 ms timeout catches non-terminating low2 == 3 */
      setitimer(ITIMER_REAL, &tv, NULL);

      unsigned char lpk[CRYPTO_PUBLICKEYBYTES], lsk[CRYPTO_SECRETKEYBYTES];
      memset(lpk, 0x33u, sizeof(lpk));
      memset(lsk, (unsigned char)(0x50 | low2), sizeof(lsk));
      int kr = crypto_sign_keypair(lpk, lsk);
      int rt = roundtrip(msg, lpk, lsk, sm_tmp, rec_tmp, NULL, NULL, NULL);
      _exit((kr == 0 && rt == 1) ? 0 : 10);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return 4;
    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM) {
      printf("lowbits_%d=timeout_sigalrm\n", low2);
    } else if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
      printf("lowbits_%d=ok\n", low2);
    } else {
      printf("lowbits_%d=unexpected_%d\n", low2, status);
    }
  }

  munmap(map_page, 4096);
  for (int p = 0; p < NUM_PATS; p++) free(asm_buf[p]);
  free(cal_pk);
  free(cal_sk);
  free(sm_tmp);
  free(rec_tmp);
  return 0;
}
"""


class Skip(Exception):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True, **kwargs)


def compile_many(commands: list[list[str]]) -> None:
    """Compile translation units in parallel."""
    def one(command: list[str]) -> None:
        res = run(command)
        if res.returncode:
            raise RuntimeError(
                f"compile failed: {' '.join(command[-5:])}\n{res.stderr[-2000:]}"
            )
    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, commands))


def prepare_reference_shared_jobs(
    gcc: str, tmp: Path
) -> tuple[list[list[str]], list[Path]]:
    """Compile the 19 byte-identical Reference shared C files once."""
    src = REFERENCE / "faest_128s"
    out = tmp / "reference_shared"
    out.mkdir()
    flags = [
        "-O3", "-march=native", "-std=gnu11",
        f"-I{src}", f"-I{src / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=",
    ]
    sources = [
        p for p in sorted(src.glob("*.c"))
        if p.name not in ("faest_128s.c", "crypto_sign.c")
    ] + sorted((src / "sha3").glob("*.c"))
    cmds: list[list[str]] = []
    objs: list[Path] = []
    for source in sources:
        obj = out / f"{source.parent.name}_{source.stem}.o"
        cmds.append([gcc, *flags, "-c", str(source), "-o", str(obj)])
        objs.append(obj)
    return cmds, objs


def prepare_reference_jobs(
    gcc: str, tmp: Path, set_name: str, driver_src: Path, out_name: str,
    shared_objs: list[Path],
) -> tuple[list[list[str]], list[Path], Path]:
    src = REFERENCE / set_name
    out = tmp / out_name
    out.mkdir()
    base_flags = [
        "-O3", "-march=native", "-std=gnu11", f"-I{src}", f"-I{src / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=",
    ]
    sources = [src / f"{set_name}.c", src / "crypto_sign.c", driver_src]
    cmds: list[list[str]] = []
    objs: list[Path] = list(shared_objs)
    for source in sources:
        obj = out / f"{source.parent.name}_{source.stem}.o"
        cmds.append([gcc, *base_flags, "-c", str(source), "-o", str(obj)])
        objs.append(obj)
    return cmds, objs, out / "driver"


def prepare_avx2_jobs(
    gcc: str, gxx: str, tmp: Path
) -> tuple[list[list[str]], list[Path], Path]:
    out = tmp / "avx2_faest_128f"
    out.mkdir()
    # api.cpp includes all.inc and instantiates faest::v3::faest_128_f directly;
    # compiling only the translation units required by api.cpp at -O1 avoids
    # heavy template codegen for 23 unused v2/v3 sets while using unmodified sources.
    arch = ["-O1", "-march=haswell", "-maes", "-mpclmul"]
    cpp = [f"-I{AVX2}", f"-I{AVX2 / 'sha3'}", "-DHAVE_OPENSSL"]
    cxx_names = (
        "aes.cpp", "api.cpp", "crt_constants_128f.cpp",
        "polynomials_constants.cpp", "vector_com.cpp",
    )
    c_sources = [AVX2 / "randomness_os.c", tmp / "driver.c", *sorted((AVX2 / "sha3").glob("*.c"))]
    cmds: list[list[str]] = []
    objs: list[Path] = []
    for name in cxx_names:
        source = AVX2 / name
        obj = out / f"cxx_{source.stem}.o"
        cmds.append([gxx, *arch, "-std=c++23", *cpp, "-c", str(source), "-o", str(obj)])
        objs.append(obj)
    for source in c_sources:
        obj = out / f"c_{source.stem}.o"
        cmds.append([gcc, *arch, "-std=gnu2x", *cpp, "-c", str(source), "-o", str(obj)])
        objs.append(obj)
    for source in sorted((AVX2 / "sha3").glob("*.s")):
        obj = out / f"s_{source.stem}.o"
        cmds.append([gcc, "-c", str(source), "-o", str(obj)])
        objs.append(obj)
    return cmds, objs, out / "driver"


def link_c(gcc: str, objs: list[Path], exe: Path) -> None:
    res = run([gcc, *[str(o) for o in objs], "-o", str(exe), "-lcrypto"])
    if res.returncode:
        raise RuntimeError(f"link failed ({exe.name}): {res.stderr[-2000:]}")


def link_cxx(gxx: str, objs: list[Path], exe: Path) -> None:
    res = run([gxx, *[str(o) for o in objs], "-o", str(exe), "-no-pie"])
    if res.returncode:
        raise RuntimeError(f"link failed ({exe.name}): {res.stderr[-2000:]}")


def have_openssl(gcc: str, tmp: Path) -> bool:
    (tmp / "openssl_probe.c").write_text(OPENSSL_PROBE_C)
    return run([gcc, str(tmp / "openssl_probe.c"), "-o", str(tmp / "openssl_probe"),
                "-lcrypto"]).returncode == 0


def have_cxx23(gxx: str, tmp: Path) -> bool:
    (tmp / "cxx23_probe.cpp").write_text(CXX23_PROBE)
    return run([gxx, "-std=c++23", "-Werror", "-c", str(tmp / "cxx23_probe.cpp"),
                "-o", str(tmp / "cxx23_probe.o")]).returncode == 0


def fields(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            out[key.strip()] = value.strip()
    return out


def call(exe: Path, fill: int, env: dict[str, str], timeout: float = TIMEOUT) -> dict[str, str]:
    """One driver process. Returns its fields, with 'ended' describing the exit."""
    try:
        res = run([str(exe), hex(fill)], env=env, timeout=timeout)
    except subprocess.TimeoutExpired as expired:
        out = fields(
            expired.stdout.decode() if isinstance(expired.stdout, bytes)
            else (expired.stdout or "")
        )
        out["ended"] = "timeout"
        return out
    out = fields(res.stdout)
    out["ended"] = "exit 0" if res.returncode == 0 else f"returncode {res.returncode}"
    return out


def statement_calls(lines: list[str], numbers: tuple[int, ...]) -> bool:
    """True if each cited line is a bare `rand_bytes(...);` statement."""
    return all(
        lines[n - 1].strip().startswith("rand_bytes(")
        and lines[n - 1].rstrip().endswith(";")
        for n in numbers
    )


def source_checks() -> tuple[dict[str, bool], dict[str, str]]:
    hashes: dict[str, str] = {}
    pinned_ok = True
    for pattern, expected in PINNED_SHA256.items():
        if "/*/" in pattern:
            prefix, rel = pattern.split("/*/")
            seen = set()
            for s in SETS:
                actual = sha256(SUBMISSION / prefix / s / rel)
                seen.add(actual)
                if actual != expected:
                    pinned_ok = False
            hashes[pattern] = next(iter(seen)) if len(seen) == 1 else "MISMATCH"
        else:
            actual = sha256(SUBMISSION / pattern)
            hashes[pattern] = actual
            if actual != expected:
                pinned_ok = False

    ref_rand_text = (REFERENCE / "faest_128s/randomness.c").read_text()
    ref_rand = ref_rand_text.splitlines()
    avx_rand = (AVX2 / "randomness_os.c").read_text().splitlines()
    avx_api = (AVX2 / "api.hpp").read_text().splitlines()
    ref_makefile = (REFERENCE / "faest_128s/Makefile").read_text()
    avx_makefile = (AVX2 / "Makefile").read_text()
    api_test_backend_linkage = (
        "$(EXECUTABLE_APITEST): $(EXECUTABLE_APITEST).c.o $(LIBFAEST) randomness.c.o"
        in ref_makefile
        and "$(EXECUTABLE_APITEST): $(EXECUTABLE_APITEST).o $(LIBFAEST) randomness_os.o"
        in avx_makefile
        and "#if (defined(HAVE_SYS_RANDOM_H) && defined(HAVE_GETRANDOM))" in ref_rand_text
        and "#elif defined(HAVE_ARC4RANDOM_BUF)" in ref_rand_text
    )

    def getrandom_path(lines: list[str], first: int) -> bool:
        block = [line.strip() for line in lines[first - 1:first + 6]]
        return block == [
            "int rand_bytes(uint8_t* dst, size_t len) {",
            "const ssize_t ret = getrandom(dst, len, GRND_NONBLOCK);",
            "if (ret < 0 || (size_t)ret != len) {",
            "return -1;",
            "}",
            "return 0;",
            "}",
        ]

    all_ref_discard = True
    all_ref_keygen_shape = True
    for s in SETS:
        lines = (REFERENCE / s / f"{s}.c").read_text().splitlines()
        if not statement_calls(lines, (40, 44, 112, 123)):
            all_ref_discard = False
        if not (
            lines[40].strip() == "done = (ptr_get_bit(SK_KEY(sk), 0) & ptr_get_bit(SK_KEY(sk), 1)) == 0;"
            and lines[41].strip() == "faest_declassify(&done, sizeof(done));"
            and lines[45].strip().startswith("faest_declassify(SK_INPUT(sk),")
            and lines[47].strip().startswith("memcpy(PK_INPUT(pk), SK_INPUT(sk),")
            and lines[50].strip().startswith("faest_declassify(pk,")
            and lines[51].strip() == "return 0;"
        ):
            all_ref_keygen_shape = False

    aarch64_same = all(
        (AARCH64_ROOT / s / name).read_bytes() == (AVX2_ROOT / s / name).read_bytes()
        for s in SETS
        for name in ("api.hpp", "randomness_os.c", "Makefile")
    )

    ref_base = REFERENCE / "faest_128s"
    shared_rels = [
        p.relative_to(ref_base)
        for p in [*sorted(ref_base.glob("*.c")), *sorted((ref_base / "sha3").glob("*.c")),
                  *sorted(ref_base.glob("*.h")), *sorted((ref_base / "sha3").glob("*.h"))]
        if p.name not in ("faest_128s.c", "faest_128s.h", "crypto_sign.c",
                          "crypto_sign.h", "api.h", "faest.h")
    ]
    ref_shared_identical = all(
        (REFERENCE / s / rel).read_bytes() == (ref_base / rel).read_bytes()
        for s in ("faest_128f", "faest_em_256s")
        for rel in shared_rels
    )

    checks = {
        "pinned_sources": pinned_ok and ref_shared_identical,
        "source_reference_randomness_c_38_44_returns_minus1": getrandom_path(ref_rand, 38),
        "source_avx2_randomness_os_c_31_37_returns_minus1": getrandom_path(avx_rand, 31),
        "source_linux_getrandom_api_test_backend_linkage": api_test_backend_linkage,
        "source_reference_callers_discard_result_all_12_sets": all_ref_discard,
        "source_reference_keygen_loop_memcpy_and_declassify_all_12_sets": all_ref_keygen_shape,
        "source_avx2_callers_discard_result_and_zero_owf_input": (
            statement_calls(avx_api, (32, 34, 46, 59))
            and avx_api[28].strip() == "memset(sk, 0, sk_offset);"
        ),
        "source_aarch64_files_identical_to_avx2_all_12_sets": aarch64_same,
    }
    return checks, hashes


def host_flags() -> set[str]:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("flags"):
                return set(line.split(":", 1)[1].split())
    except OSError:
        pass
    return set()


def experiment(
    exe: Path, env_ok: dict[str, str], env_fail: dict[str, str],
    sk_bytes: int, pk_bytes: int, key_bytes: int, aes128: bool
) -> tuple[dict[str, bool], dict[str, object]]:
    checks: dict[str, bool] = {}
    measure: dict[str, object] = {}

    def prefill(fill: int, n: int) -> str:
        return f"{fill:02x}" * n

    def owf_key(r: dict[str, str]) -> str:          # sk = OWF input || OWF key
        return r.get("sk", "")[2 * (sk_bytes - key_bytes):]

    def owf_input(r: dict[str, str], fill: int) -> str:
        part = r.get("sk", "")[:2 * (sk_bytes - key_bytes)]
        if part == prefill(fill, sk_bytes - key_bytes):
            return "caller's buffer"
        return "zero" if part == prefill(0, sk_bytes - key_bytes) else part

    zero = call(exe, ZERO_FILL, env_fail)
    pattern = call(exe, PATTERN_FILL, env_fail)
    checks["rand_bytes_returns_minus1_when_getrandom_fails"] = (
        zero.get("rand_bytes_rc") == "-1" and pattern.get("rand_bytes_rc") == "-1"
    )
    checks["keypair_returns_0_when_getrandom_fails"] = (
        zero.get("keypair_rc") == "0" and pattern.get("keypair_rc") == "0"
    )
    checks["owf_key_is_the_callers_buffer"] = (
        len(zero.get("sk", "")) == 2 * sk_bytes
        and owf_key(zero) == prefill(ZERO_FILL, key_bytes)
        and owf_key(pattern) == prefill(PATTERN_FILL, key_bytes)
    )
    if aes128:
        checks["zero_buffer_gives_public_key_of_the_all_zero_key"] = (
            zero.get("pk") == "00" * 16 + AES128_ZERO
        )

    first, second = call(exe, ZERO_FILL, env_ok), call(exe, ZERO_FILL, env_ok)
    checks["control_keys_are_fresh_and_differ_between_runs"] = (
        all(
            r.get("rand_bytes_rc") == "0"
            and r.get("keypair_rc") == "0"
            and len(r.get("sk", "")) == 2 * sk_bytes
            and len(r.get("pk", "")) == 2 * pk_bytes
            and owf_key(r) != prefill(ZERO_FILL, key_bytes)
            for r in (first, second)
        )
        and owf_key(first) != owf_key(second)
        and first.get("pk") != second.get("pk")
    )
    checks["control_signs_and_verifies"] = all(
        r.get("sign_rc1") == "0"
        and r.get("sign_rc2") == "0"
        and r.get("open_rc") == "0"
        and r.get("ended") == "exit 0"
        for r in (first, second)
    )

    def numbers(r: dict[str, str]) -> dict[str, object]:
        return {
            "ended": r.get("ended"),
            "crypto_sign_rc": [int(r[k]) for k in ("sign_rc1", "sign_rc2") if k in r],
            "two_signatures_of_one_message_identical":
                int(r["signatures_identical"]) if "signatures_identical" in r else None,
            "crypto_sign_open_rc": int(r["open_rc"]) if "open_rc" in r else None,
        }

    measure["getrandom_fails_zero_buffer"] = {
        "sk": zero.get("sk"), "pk": zero.get("pk"), **numbers(zero)
    }
    measure["getrandom_fails_pattern_buffer"] = {
        "sk": pattern.get("sk"), "pk": pattern.get("pk"),
        "owf_input_part_of_sk": owf_input(pattern, PATTERN_FILL), **numbers(pattern)
    }
    measure["control"] = numbers(first)
    measure["sk_bytes"], measure["owf_key_bytes"] = sk_bytes, key_bytes

    stuck = call(exe, OUT_OF_DOMAIN_FILL, env_fail, timeout=LOOP_TIMEOUT)
    measure["getrandom_fails_buffer_with_low_key_bits_set"] = (
        f"keygen still running after {LOOP_TIMEOUT} s"
        if stuck["ended"] == "timeout" and "keypair_rc" not in stuck
        else f"keypair_rc={stuck.get('keypair_rc')}, {stuck['ended']}"
    )
    return checks, measure


def experiment_faest_128s_detail(
    exe_default: Path, exe_timecop: Path,
    env_ok: dict[str, str], env_fail: dict[str, str]
) -> tuple[dict[str, bool], dict[str, object]]:
    """Run the detailed Reference faest_128s checks from ngcc-harness#532."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        fut_fail = pool.submit(run, [str(exe_default)], env=env_fail, timeout=TIMEOUT)
        fut_tc = pool.submit(run, [str(exe_timecop), "declassify"], env=env_fail, timeout=TIMEOUT)
        fut_ok1 = pool.submit(run, [str(exe_default)], env=env_ok, timeout=TIMEOUT)
        fut_ok2 = pool.submit(run, [str(exe_default), "declassify"], env=env_ok, timeout=TIMEOUT)
        r_fail, r_tc, r_ok1, r_ok2 = (
            fut_fail.result(), fut_tc.result(), fut_ok1.result(), fut_ok2.result()
        )
    for tag, proc in (("default_fail", r_fail), ("timecop_fail", r_tc),
                      ("default_ok1", r_ok1), ("default_ok2", r_ok2)):
        if proc.returncode != 0:
            raise RuntimeError(
                f"faest_128s detail ({tag}) exited {proc.returncode}:\n{proc.stderr[-1000:]}"
            )

    f = fields(r_fail.stdout)
    tc = fields(r_tc.stdout)
    ok1 = fields(r_ok1.stdout)
    ok2 = fields(r_ok2.stdout)

    zero_sk = "00" * 32
    fixed_pk = "00" * 16 + AES128_ZERO
    per_run_unwritten: dict[str, dict[str, str]] = {}
    per_run_unwritten_ok = True
    for p in range(4):
        run_ranges: dict[str, str] = {}
        for tag, expected_range, expected_count in (
            ("pk", "[0,16)", "16"), ("sk", "[0,32)", "32"),
        ):
            prefix = f"{tag}_run{p}"
            actual_range = f.get(f"{prefix}_unwritten_ranges", "missing")
            actual_count = f.get(f"{prefix}_unwritten_count", "-1")
            run_ranges[tag] = actual_range
            per_run_unwritten_ok &= actual_range == expected_range and actual_count == expected_count
        # Individual sm runs can coincidentally retain isolated pattern bytes;
        # the substantive gate is the already-checked four-run intersection.
        run_ranges["sm"] = f.get(f"sm_run{p}_unwritten_ranges", "missing")
        per_run_unwritten[str(p)] = run_ranges

    checks = {
        "reference_faest_128s_rand_bytes_fails_without_writing": (
            f.get("rand_bytes_rc") == "-1" and f.get("probe_untouched") == "1"
        ),
        "reference_faest_128s_unwritten_ranges_pk_0_16_sk_0_32_sm_none": (
            f.get("pat_disjoint_all_4166") == "1"
            and f.get("all_pattern_runs_ok") == "1"
            and per_run_unwritten_ok
            and f.get("pk_2pat_unwritten_ranges") == "[0,16)"
            and f.get("pk_2pat_unwritten_count") == "16"
            and f.get("sk_2pat_unwritten_ranges") == "[0,32)"
            and f.get("sk_2pat_unwritten_count") == "32"
            and f.get("pk_unwritten_ranges") == "[0,16)"
            and f.get("pk_unwritten_count") == "16"
            and f.get("sk_unwritten_ranges") == "[0,32)"
            and f.get("sk_unwritten_count") == "32"
            and f.get("sm_unwritten_ranges") == "none"
            and f.get("sm_unwritten_count") == "0"
        ),
        "reference_faest_128s_pk_input_copied_from_unwritten_sk_input": (
            f.get("cross_canary_keypair_rc") == "0"
            and f.get("cross_canary_sk_unchanged") == "1"
            and f.get("cross_canary_pk_lo_from_sk_input") == "1"
            and f.get("cross_canary_pk_hi_eq_owf") == "1"
        ),
        "reference_faest_128s_zero_buffers_give_fixed_functional_keypair": (
            f.get("bss_keypair_rc") == "0"
            and f.get("bss_validate_rc") == "0"
            and f.get("bss_sign_rc") == "0"
            and f.get("bss_open_rc") == "0"
            and f.get("bss_smlen") == "4166"
            and f.get("bss_roundtrip_ok") == "1"
            and f.get("bss_sk") == zero_sk
            and f.get("bss_pk") == fixed_pk
            and f.get("calloc_keypair_rc") == "0"
            and f.get("calloc_validate_rc") == "0"
            and f.get("calloc_sk") == zero_sk
            and f.get("calloc_pk") == fixed_pk
            and f.get("mmap_keypair_rc") == "0"
            and f.get("mmap_validate_rc") == "0"
            and f.get("mmap_sk") == zero_sk
            and f.get("mmap_pk") == fixed_pk
        ),
        "reference_faest_128s_declassify_call_sequence_under_failure": (
            tc.get("rand_bytes_rc") == "-1"
            and tc.get("bss_keypair_rc") == "0"
            and tc.get("declassify_count") == "3"
            and tc.get("declassify_exact_42_46_51") == "1"
        ),
        "reference_faest_128s_stack_residue_and_sk16_lowbits_loop_boundary": (
            f.get("stack_all_roundtrip_ok") == "1"
            and f.get("stack_distinct_keypairs") == "4"
            and f.get("stack_any_zero_sk") == "0"
            and f.get("lowbits_0") == "ok"
            and f.get("lowbits_1") == "ok"
            and f.get("lowbits_2") == "ok"
            and f.get("lowbits_3") == "timeout_sigalrm"
        ),
        "reference_faest_128s_healthy_control": (
            ok1.get("rand_bytes_rc") == "0"
            and ok2.get("rand_bytes_rc") == "0"
            and ok1.get("pk_unwritten_ranges") == "none"
            and ok1.get("sk_unwritten_ranges") == "none"
            and ok1.get("sm_unwritten_ranges") == "none"
            and ok1.get("bss_roundtrip_ok") == "1"
            and ok2.get("bss_keypair_rc") == "0"
            and ok1.get("bss_sk") != zero_sk
            and ok1.get("bss_pk") != fixed_pk
            and ok1.get("bss_sk") != ok2.get("bss_sk")
            and ok1.get("bss_pk") != ok2.get("bss_pk")
            and ok1.get("calloc_sk") != zero_sk
            and ok1.get("mmap_sk") != zero_sk
            and ok1.get("calloc_sk") != ok1.get("bss_sk")
            and ok1.get("mmap_sk") != ok1.get("bss_sk")
            and ok1.get("calloc_pk") != ok1.get("bss_pk")
            and ok1.get("mmap_pk") != ok1.get("bss_pk")
            and ok1.get("lowbits_0") == "ok"
            and ok1.get("lowbits_1") == "ok"
            and ok1.get("lowbits_2") == "ok"
            and ok1.get("lowbits_3") == "ok"
        ),
    }

    measurements = {
        "failing_rand_bytes": {
            "range_semantics": "per-run pk/sk gates; sm uses four-run intersection because isolated per-run coincidences are expected; signing randomness also fails",
            "per_run_unwritten_ranges": per_run_unwritten,
            "pk_unwritten_ranges": f.get("pk_unwritten_ranges"),
            "pk_unwritten_count": int(f.get("pk_unwritten_count", "-1")),
            "sk_unwritten_ranges": f.get("sk_unwritten_ranges"),
            "sk_unwritten_count": int(f.get("sk_unwritten_count", "-1")),
            "sm_unwritten_ranges": f.get("sm_unwritten_ranges"),
            "sm_unwritten_count": int(f.get("sm_unwritten_count", "-1")),
            "static_bss_sk": f.get("bss_sk"),
            "static_bss_pk": f.get("bss_pk"),
            "static_bss_sign_rc": int(f.get("bss_sign_rc", "-1")),
            "static_bss_open_rc": int(f.get("bss_open_rc", "-1")),
            "static_bss_smlen": int(f.get("bss_smlen", "0")),
            "zero_buffer_roundtrip_scope": "BSS only, with getrandom still failing during signing; calloc/mmap are keygen+validate only",
            "declassify_calls_in_keygen": int(tc.get("declassify_count", "0")),
            "declassify_hook_scope": (
                "TIMECOP call sequence and SK_INPUT/pk pointer identities only; "
                "the &done association is source-pinned; no taint/public-semantics or Valgrind test"
            ),
            "stack_distinct_keypairs_of_4": int(f.get("stack_distinct_keypairs", "0")),
            "sk16_low2_outcomes": {str(k): f.get(f"lowbits_{k}") for k in range(4)},
        },
        "healthy_control": {
            "pk_unwritten_ranges": ok1.get("pk_unwritten_ranges"),
            "sk_unwritten_ranges": ok1.get("sk_unwritten_ranges"),
            "sm_unwritten_ranges": ok1.get("sm_unwritten_ranges"),
            "sk16_low2_outcomes": {str(k): ok1.get(f"lowbits_{k}") for k in range(4)},
        },
    }
    return checks, measurements


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write the JSON here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Pins Linux getrandom backends and submitted api_test linkage across 36 "
            "FAEST directories. Custom API harnesses linking the same OS backend show "
            "Reference faest_128s/faest_128f/faest_em_256s and optional AVX2 faest_128f "
            "keygen returning 0 after EAGAIN with caller-buffer secret keys. Reference "
            "faest_128s adds per-run unwritten masks, a TIMECOP call-sequence hook (not "
            "a taint-semantics test), stack/loop witnesses, and fixed zeroed keys; only "
            "BSS gets a sign/open roundtrip while signing randomness also fails. "
            "Calloc/mmap receive keygen+validation only. Healthy controls and any "
            "optional AVX2 SKIP are reported separately."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
        "skips": [],
    }
    skips: list[str] = []
    result["skips"] = skips
    checks_dict: dict[str, bool] = {}
    measure_dict: dict[str, object] = {}
    result["checks"] = checks_dict
    result["measurements"] = measure_dict

    started = time.monotonic()
    try:
        gcc = shutil.which("gcc")
        if gcc is None:
            raise Skip("gcc not found")
        src_checks, src_hashes = source_checks()
        checks_dict.update(src_checks)
        result["source_sha256"] = src_hashes

        with tempfile.TemporaryDirectory(prefix="faest_5_") as name:
            tmp = Path(name)
            for filename, text in (
                ("driver.c", DRIVER_C),
                ("driver_128s.c", FAEST128S_DRIVER_C),
                ("crypto_declassify.h", CRYPTO_DECLASSIFY_H),
                ("shim.c", SHIM_C),
                ("probe.c", PROBE_C),
            ):
                (tmp / filename).write_text(text)

            shim = tmp / "libfailgetrandom.so"
            built = run([gcc, "-O2", "-shared", "-fPIC", str(tmp / "shim.c"), "-o", str(shim)])
            if built.returncode:
                raise Skip("cannot build a shared library with gcc")
            probe = tmp / "probe"
            built = run([gcc, "-O2", str(tmp / "probe.c"), "-o", str(probe)])
            if built.returncode:
                raise Skip("no <sys/random.h> getrandom() on this system")
            if not have_openssl(gcc, tmp):
                raise Skip("OpenSSL headers or libcrypto not available to gcc "
                           "(the reference build needs them)")

            env_ok = {k: v for k, v in os.environ.items() if k != "LD_PRELOAD"}
            env_fail = dict(env_ok, LD_PRELOAD=str(shim))
            ok = fields(run([str(probe)], env=env_ok, timeout=TIMEOUT).stdout)
            fail = fields(run([str(probe)], env=env_fail, timeout=TIMEOUT).stdout)
            if ok.get("getrandom") != "16":
                raise Skip("getrandom() does not work on this host")
            if fail.get("getrandom") != "-1":
                raise Skip("LD_PRELOAD does not interpose getrandom() here")

            all_cmds: list[list[str]] = []
            shared_cmds, shared_ref_objs = prepare_reference_shared_jobs(gcc, tmp)
            all_cmds.extend(shared_cmds)

            c128s_cmds, c128s_objs, exe_128s = prepare_reference_jobs(
                gcc, tmp, "faest_128s", tmp / "driver_128s.c", "reference_faest_128s",
                shared_ref_objs,
            )
            all_cmds.extend(c128s_cmds)

            # Reuse all shared faest_128s objects for the -DTIMECOP build,
            # recompiling only unmodified faest_128s.c with -DTIMECOP -I{tmp}.
            tc_obj = tmp / "reference_faest_128s" / "faest_128s_timecop.o"
            all_cmds.append([
                gcc, "-O3", "-march=native", "-std=gnu11",
                f"-I{tmp}", f"-I{REFERENCE / 'faest_128s'}", f"-I{REFERENCE / 'faest_128s/sha3'}",
                "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DTIMECOP",
                "-c", str(REFERENCE / "faest_128s/faest_128s.c"), "-o", str(tc_obj),
            ])
            c128s_tc_objs = [
                tc_obj if o.name.endswith("_faest_128s.o") else o for o in c128s_objs
            ]
            exe_128s_tc = tmp / "reference_faest_128s" / "driver_timecop"

            c128f_cmds, c128f_objs, exe_128f = prepare_reference_jobs(
                gcc, tmp, "faest_128f", tmp / "driver.c", "reference_faest_128f",
                shared_ref_objs,
            )
            all_cmds.extend(c128f_cmds)

            cem256s_cmds, cem256s_objs, exe_em256s = prepare_reference_jobs(
                gcc, tmp, "faest_em_256s", tmp / "driver.c", "reference_faest_em_256s",
                shared_ref_objs,
            )
            all_cmds.extend(cem256s_cmds)

            gxx = shutil.which("g++")
            missing = sorted(HOST_FLAGS - host_flags())
            avx2_issues: list[str] = []
            if gxx is None:
                avx2_issues.append("g++ not found")
            else:
                if missing:
                    avx2_issues.append("missing CPU flags: " + ",".join(missing))
                if not have_cxx23(gxx, tmp):
                    avx2_issues.append("C++23 [[assume]] probe failed")
            avx2_run = not avx2_issues
            if avx2_issues:
                skips.append("AVX2 runtime skipped: " + "; ".join(avx2_issues))
            measure_dict["avx2_tree_run"] = int(avx2_run)
            avx2_objs: list[Path] = []
            exe_avx2 = tmp / "avx2_faest_128f" / "driver"
            if avx2_run and gxx is not None:
                avx_cmds, avx2_objs, exe_avx2 = prepare_avx2_jobs(gcc, gxx, tmp)
                all_cmds.extend(avx_cmds)

            compile_many(all_cmds)
            link_c(gcc, c128s_objs, exe_128s)
            link_c(gcc, c128s_tc_objs, exe_128s_tc)
            link_c(gcc, c128f_objs, exe_128f)
            link_c(gcc, cem256s_objs, exe_em256s)
            if avx2_run and gxx is not None:
                link_cxx(gxx, avx2_objs, exe_avx2)

            measure_dict["build_seconds"] = round(time.monotonic() - started, 1)

            targets: list[tuple[str, Path, int, int, int, bool]] = [
                ("reference_faest_128f", exe_128f, 32, 32, 16, True),
                ("reference_faest_em_256s", exe_em256s, 64, 64, 32, False),
            ]
            if avx2_run:
                targets.append(("avx2_faest_128f", exe_avx2, 32, 32, 16, True))

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                fut_128s = pool.submit(
                    experiment_faest_128s_detail, exe_128s, exe_128s_tc, env_ok, env_fail
                )
                fut_targets = [
                    (label, pool.submit(
                        experiment, exe, env_ok, env_fail, sk_bytes, pk_bytes, key_bytes, aes128
                    ))
                    for label, exe, sk_bytes, pk_bytes, key_bytes, aes128 in targets
                ]
                d_checks, d_meas = fut_128s.result()
                checks_dict.update(d_checks)
                measure_dict["reference_faest_128s"] = d_meas
                for label, fut in fut_targets:
                    checks, measure = fut.result()
                    for key, value in checks.items():
                        checks_dict[f"{label}_{key}"] = value
                    measure_dict[label] = measure
                    if label == "avx2_faest_128f":
                        measure["sk_pk_zeroing_scope"] = (
                            "api.hpp source-pinned only; runtime gates cover caller-buffer OWF key "
                            "and zero-buffer public key, not every nonzero-prefill sk/pk byte"
                        )

        if all(checks_dict.values()):
            result["status"] = "PASS_WITH_SKIP" if skips else "PASS"
        else:
            result["status"] = "FAIL"
    except Skip as reason:
        result["status"] = "SKIP"
        result["reason"] = str(reason)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        result["status"] = "FAIL"
        result["error"] = str(error)
    measure_dict["seconds"] = round(time.monotonic() - started, 1)

    text = json.dumps(result, indent=2, sort_keys=True)
    print(text)
    if args.output:
        args.output.write_text(text + "\n")
    return {"PASS": 0, "PASS_WITH_SKIP": 0, "FAIL": 1, "SKIP": 77}[str(result["status"])]


if __name__ == "__main__":
    raise SystemExit(main())
