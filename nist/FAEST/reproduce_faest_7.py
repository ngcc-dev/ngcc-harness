#!/usr/bin/env python3
"""FAEST-7: AVX2/AArch64 crypto_sign ignores signing failure (unwritten bytes on
OOM, all-zero key / SIGABRT on out-of-domain keys), unchecked aligned_alloc
sites crash crypto_sign and crypto_sign_open, and Reference_Implementation also
returns 0 with a non-verifying signature on out-of-domain secret keys.

Checks:
  1. Pinned SHA-256 hashes across all 24 AVX2 and AArch64 directories for
     api.hpp, faest.inc, vole_commit.hpp, vole_commit.inc, vector_com.inc,
     faest_keys.hpp, faest_keys.inc, quicksilver.hpp, util.hpp, and Makefile,
     plus Reference_Implementation source checks across all 12 directories.
  2. Unmodified Additional_Implementations/avx2/faest_128f built BOTH without
     -DNDEBUG (matching the submitted AVX2/AArch64 Makefile, where FAEST_ASSERT
     is live assert()) and with -DNDEBUG, linked with -Wl,--wrap=aligned_alloc:
       - healthy allocator control: crypto_sign returns 0, crypto_sign_open 0
         (8 aligned_alloc calls in sign, 6 in open);
       - forced NULL on each of the 7 vole_commit_data<P,false>::alloc calls
         (sign k=1..7): under -DNDEBUG crypto_sign returns 0 with *smlen ==
         mlen + CRYPTO_BYTES and all 5170 signature bytes untouched 0xA5
         canary bytes (crypto_sign_open == -1); without -DNDEBUG it aborts
         with SIGABRT at faest.inc:79;
       - forced NULL on the unchecked aligned_alloc sites crashes with SIGSEGV
         in both builds: sign k=8 (vole_commit.inc:95, leaves) and open k=4
         (vole_commit.inc:146, leaves), k=5 (vole_commit.inc:148, hashed_leaves),
         and k=6 (vector_com.inc:868, tree); open k=1..3 return -1 under
         -DNDEBUG and SIGABRT at faest.inc:275 without -DNDEBUG;
       - out-of-domain secret key ((sk[16] & 3) == 3) with healthy allocator:
         secret_key<P>::unpack's `return {};` value-initializes an ALL-ZERO
         352-byte secret_key<P> (0 nonzero bytes even on a 0xCC-dirtied stack);
         without -DNDEBUG crypto_sign hits SIGABRT via FAEST_ASSERT at
         quicksilver.hpp:531; with -DNDEBUG crypto_sign returns 0 with a
         non-verifying signature derived from the all-zero secret_key<P> and
         all-zero pk (identical across two distinct out-of-domain keys under
         the same rho, with iv_pre == H3(0^128 || H2_0(0^256 || msg) || rho));
         fixing return {} alone to std::unexpected in faest_keys.inc makes
         unmodified api.hpp return 0 with all 5170 signature bytes untouched
         0xA5 canary bytes.
  3. Repaired temporary AVX2 copy (checking faest_sign in api.hpp, returning
     std::unexpected in faest_keys.inc, and checking aligned_alloc in
     vole_commit.inc:95,146,148 and vector_com.inc:868): returns -1 cleanly on
     all sign k=1..8, all open k=1..6, and out-of-domain secret keys, and 0 on
     the healthy path.
  4. Unmodified Reference_Implementation/faest_128f also accepts an
     out-of-domain secret key ((SK_KEY(sk)[0] & 3) == 3, i.e., (sk[16] & 3)==3
     with matching recomputed pk): validate_keypair returns 1, while
     crypto_sign returns 0 (writing signature bytes) with a non-verifying
     signature (crypto_sign_open == -1); a repaired temporary Reference copy
     checking the key domain in faest_128f_unpack_private_key returns -1.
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
AVX2_ROOT = SUBMISSION / "Additional_Implementations/avx2"
AARCH64_ROOT = SUBMISSION / "Additional_Implementations/aarch64"
REF_ROOT = SUBMISSION / "Reference_Implementation"
AVX2_128F = AVX2_ROOT / "faest_128f"
REF_128F = REF_ROOT / "faest_128f"
CANDIDATE = "FAEST-7"
JOBS = min(24, os.cpu_count() or 8)
TIMEOUT = 120
MLEN = 16
CRYPTO_BYTES = 5170

SETS = (
    "faest_128s", "faest_128f", "faest_192s", "faest_192f",
    "faest_256s", "faest_256f", "faest_em_128s", "faest_em_128f",
    "faest_em_192s", "faest_em_192f", "faest_em_256s", "faest_em_256f",
)

HOST_FLAGS = {
    "avx", "avx2", "bmi1", "bmi2", "fma", "movbe", "abm", "popcnt",
    "f16c", "rdrand", "fsgsbase", "aes", "pclmulqdq",
}

PINNED_SHA256 = {
    "Additional_Implementations/avx2/*/api.hpp":
        "907d80abf9cfec2868225820e34b2c4828f7dcde3a896724ac0fb4aba85f76da",
    "Additional_Implementations/avx2/*/faest.inc":
        "58086c874ca32b3f253a22869996166b82e737eb27b4a7c2bef6de3e8ec009fe",
    "Additional_Implementations/avx2/*/vole_commit.hpp":
        "836b6737f4dd5a57b3f18d8b4c017b1359feaf3cd3973df302cf88af4df2c813",
    "Additional_Implementations/avx2/*/vole_commit.inc":
        "4a235998387c21a32a3a6b306faf128c5a68794cc0aaa2be0dd125d52610e12a",
    "Additional_Implementations/avx2/*/vector_com.inc":
        "9605c965bf2c5b38f03d0d7dea33cb72c38f17fa8ae891c37a850463594bcb41",
    "Additional_Implementations/avx2/*/faest_keys.hpp":
        "76b214ed845bd2968e42c9affd2f57022c2d2e87e3448754d9a208100e9bd467",
    "Additional_Implementations/avx2/*/faest_keys.inc":
        "1eb042e9142fc0a72bd0b18757cf1494c9f61c130d2043266d4642d4b178c9d6",
    "Additional_Implementations/avx2/*/quicksilver.hpp":
        "d51ce0bde2740451397d5cca266399a410bf09fac1af146d1b0b27607ccfdbf3",
    "Additional_Implementations/avx2/*/util.hpp":
        "7c06bf41ab99c0324e074cf0c7ad9926299660bb071d373d3c85a4350a145d7e",
    "Additional_Implementations/avx2/*/Makefile":
        "5dfa36b6a2b79de3e9723dce6ab4732839ff3d24bd510bce65ce6ed9371f05eb",
    "Additional_Implementations/aarch64/*/api.hpp":
        "907d80abf9cfec2868225820e34b2c4828f7dcde3a896724ac0fb4aba85f76da",
    "Additional_Implementations/aarch64/*/faest.inc":
        "58086c874ca32b3f253a22869996166b82e737eb27b4a7c2bef6de3e8ec009fe",
    "Additional_Implementations/aarch64/*/vole_commit.hpp":
        "836b6737f4dd5a57b3f18d8b4c017b1359feaf3cd3973df302cf88af4df2c813",
    "Additional_Implementations/aarch64/*/vole_commit.inc":
        "4a235998387c21a32a3a6b306faf128c5a68794cc0aaa2be0dd125d52610e12a",
    "Additional_Implementations/aarch64/*/vector_com.inc":
        "9605c965bf2c5b38f03d0d7dea33cb72c38f17fa8ae891c37a850463594bcb41",
    "Additional_Implementations/aarch64/*/faest_keys.hpp":
        "76b214ed845bd2968e42c9affd2f57022c2d2e87e3448754d9a208100e9bd467",
    "Additional_Implementations/aarch64/*/faest_keys.inc":
        "1eb042e9142fc0a72bd0b18757cf1494c9f61c130d2043266d4642d4b178c9d6",
    "Additional_Implementations/aarch64/*/quicksilver.hpp":
        "d51ce0bde2740451397d5cca266399a410bf09fac1af146d1b0b27607ccfdbf3",
    "Additional_Implementations/aarch64/*/util.hpp":
        "7c06bf41ab99c0324e074cf0c7ad9926299660bb071d373d3c85a4350a145d7e",
    "Additional_Implementations/aarch64/*/Makefile":
        "5dfa36b6a2b79de3e9723dce6ab4732839ff3d24bd510bce65ce6ed9371f05eb",
    "Reference_Implementation/faest_128f/crypto_sign.c":
        "8027cf72b17c85ab5bb964644897aed8d2e86e08d446a627d721428dfc460c0a",
    "Reference_Implementation/faest_128f/faest_128f.c":
        "65e29537bf587a46ff35f1392f29729655a0ddb611a246f635f50829e2fd4880",
    "Additional_Implementations/avx2/faest_128f/api.cpp":
        "91fd1a577117bda6bc72820ae0c953e14b78df9435319763bc92796513946d23",
}

CXX23_PROBE = """\
int main() { [[assume(true)]]; return 0; }
"""

OPENSSL_PROBE_C = """\
#include <openssl/evp.h>
int main(void) { return EVP_aes_128_ecb() == NULL; }
"""

KEYS_UNPACK_OLD = """\
    if (faest_compute_witness(&unpacked))
        return unpacked;
    else
        return {};"""

KEYS_UNPACK_NEW = """\
    if (faest_compute_witness(&unpacked))
        return unpacked;
    else
        return std::unexpected(std::monostate{});"""

API_SIGN_OLD = """\
        *smlen = mlen + FAEST_SIGNATURE_BYTES<P>;
        memmove(sm, m, mlen);

        uint8_t random_seed[P::secpar_bytes];
        rand_bytes(random_seed, sizeof(random_seed));
        faest_sign<P>(sm + mlen, sm, mlen, sk, random_seed, sizeof(random_seed));
        return 0;"""

API_SIGN_NEW = """\
        uint8_t random_seed[P::secpar_bytes];
        rand_bytes(random_seed, sizeof(random_seed));
        memmove(sm, m, mlen);
        if (!faest_sign<P>(sm + mlen, sm, mlen, sk, random_seed, sizeof(random_seed)))
            return -1;
        *smlen = mlen + FAEST_SIGNATURE_BYTES<P>;
        return 0;"""

VOLE_RECON_OLD = """\
    block_secpar<S>* leaves = reinterpret_cast<block_secpar<S>*>(aligned_alloc(
        alignof(block_secpar<S>), P::bavc_t::COMMIT_LEAVES * sizeof(block_secpar<S>)));
    unsigned char* hashed_leaves = reinterpret_cast<unsigned char*>(aligned_alloc(
        alignof(block_2secpar<S>), P::bavc_t::COMMIT_LEAVES * P::leaf_hash_t::hash_len));"""

VOLE_RECON_NEW = """\
    block_secpar<S>* leaves = reinterpret_cast<block_secpar<S>*>(aligned_alloc(
        alignof(block_secpar<S>), P::bavc_t::COMMIT_LEAVES * sizeof(block_secpar<S>)));
    unsigned char* hashed_leaves = reinterpret_cast<unsigned char*>(aligned_alloc(
        alignof(block_2secpar<S>), P::bavc_t::COMMIT_LEAVES * P::leaf_hash_t::hash_len));
    if (!leaves || !hashed_leaves)
    {
        free(leaves);
        free(hashed_leaves);
        return false;
    }"""

VEC_VERIFY_OLD = """\
    block_secpar<S>* tree = reinterpret_cast<block_secpar<S>*>(
        aligned_alloc(alignof(block_secpar<S>), COMMIT_NODES * sizeof(block_secpar<S>)));"""

VEC_VERIFY_NEW = """\
    block_secpar<S>* tree = reinterpret_cast<block_secpar<S>*>(
        aligned_alloc(alignof(block_secpar<S>), COMMIT_NODES * sizeof(block_secpar<S>)));
    if (!tree)
        return false;"""

VOLE_COMMIT_IMPL_OLD = """\
void vole_commit_impl(block_secpar<P::secpar_v> seed, block128 iv,
                      block_secpar<P::secpar_v>* __restrict__ forest,
                      unsigned char* __restrict__ hashed_leaves, vole_block* __restrict__ u,
                      vole_block* __restrict__ v, uint8_t* __restrict__ commitment,
                      uint8_t* __restrict__ check, uint8_t* __restrict__ u_extra)
{
    using CP = P::CONSTS;
    using VC = P::CONSTS::VEC_COM;
    constexpr auto S = P::secpar_v;
    FAEST_ASSERT((CP::VOLE_EXTRA_BYTES > 0) || (u_extra == nullptr));
    FAEST_ASSERT((u_extra != nullptr) || (CP::VOLE_EXTRA_BYTES == 0));

    block_secpar<P::secpar_v>* leaves = reinterpret_cast<block_secpar<P::secpar_v>*>(aligned_alloc(
        alignof(block_secpar<S>), P::bavc_t::COMMIT_LEAVES * sizeof(block_secpar<S>)));"""

VOLE_COMMIT_IMPL_NEW = """\
bool vole_commit_impl(block_secpar<P::secpar_v> seed, block128 iv,
                      block_secpar<P::secpar_v>* __restrict__ forest,
                      unsigned char* __restrict__ hashed_leaves, vole_block* __restrict__ u,
                      vole_block* __restrict__ v, uint8_t* __restrict__ commitment,
                      uint8_t* __restrict__ check, uint8_t* __restrict__ u_extra)
{
    using CP = P::CONSTS;
    using VC = P::CONSTS::VEC_COM;
    constexpr auto S = P::secpar_v;
    FAEST_ASSERT((CP::VOLE_EXTRA_BYTES > 0) || (u_extra == nullptr));
    FAEST_ASSERT((u_extra != nullptr) || (CP::VOLE_EXTRA_BYTES == 0));

    block_secpar<P::secpar_v>* leaves = reinterpret_cast<block_secpar<P::secpar_v>*>(aligned_alloc(
        alignof(block_secpar<S>), P::bavc_t::COMMIT_LEAVES * sizeof(block_secpar<S>)));
    if (!leaves)
        return false;"""

VOLE_COMMIT_IMPL_END_OLD = """\
    free(leaves);
}

template <typename P>
bool vole_reconstruct_impl("""

VOLE_COMMIT_IMPL_END_NEW = """\
    free(leaves);
    return true;
}

template <typename P>
bool vole_reconstruct_impl("""

CRT_VOLE_COMMIT_HPP_OLD = """\
void crt_vole_commit(block_secpar<P::secpar_v> seed, block128 iv,"""

CRT_VOLE_COMMIT_HPP_NEW = """\
bool crt_vole_commit(block_secpar<P::secpar_v> seed, block128 iv,"""

CRT_VOLE_COMMIT_INC_OLD = """\
void crt_vole_commit(block_secpar<P::secpar_v> seed, block128 iv,
                     const vole_commit_data<P, false>& data,
                     std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CORRECTIONS_SIZE> commitment,
                     std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CHECK_SIZE> check,
                     std::span<uint8_t, P::CONSTS::CRT_CMULT_SIZE_BYTES> c_mult)"""

CRT_VOLE_COMMIT_INC_NEW = """\
bool crt_vole_commit(block_secpar<P::secpar_v> seed, block128 iv,
                     const vole_commit_data<P, false>& data,
                     std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CORRECTIONS_SIZE> commitment,
                     std::span<uint8_t, P::CONSTS::VOLE_COMMIT_CHECK_SIZE> check,
                     std::span<uint8_t, P::CONSTS::CRT_CMULT_SIZE_BYTES> c_mult)"""

CRT_VOLE_COMMIT_CALL_OLD = """\
    detail::vole_commit_impl<P>(seed, iv, data.forest().data(), data.hashed_leaves().data(),
                                data.u().data(), data.v_columns().data(), commitment.data(),
                                check.data(), u_extra.data());"""

CRT_VOLE_COMMIT_CALL_NEW = """\
    if (!detail::vole_commit_impl<P>(seed, iv, data.forest().data(), data.hashed_leaves().data(),
                                     data.u().data(), data.v_columns().data(), commitment.data(),
                                     check.data(), u_extra.data()))
        return false;"""

CRT_VOLE_COMMIT_END_OLD = """\
    detail::compute_v_mask_and_c_mult<P>(data.v().data(), data.u_mask().data(), hashes_0, hashes_1,
                                         data.v_mask().data(), c_mult.data());
}"""

CRT_VOLE_COMMIT_END_NEW = """\
    detail::compute_v_mask_and_c_mult<P>(data.v().data(), data.u_mask().data(), hashes_0, hashes_1,
                                         data.v_mask().data(), c_mult.data());
    return true;
}"""

FAEST_INC_CRT_CALL_OLD = """\
        crt_vole_commit<P>(seed, iv, vole_com_data, signature.vole_commitment_corrections(),
                           vole_commit_check, signature.vole_commitment_cmult());"""

FAEST_INC_CRT_CALL_NEW = """\
        if (!crt_vole_commit<P>(seed, iv, vole_com_data, signature.vole_commitment_corrections(),
                                vole_commit_check, signature.vole_commitment_cmult()))
            return false;"""

REF_UNPACK_OLD = """\
  if (!unpacked_sk || !sk) {
    return -1;
  }

  memcpy(unpacked_sk->owf_input, SK_INPUT(sk), sizeof(unpacked_sk->owf_input));"""

REF_UNPACK_NEW = """\
  if (!unpacked_sk || !sk) {
    return -1;
  }
  if ((ptr_get_bit(SK_KEY(sk), 0) & ptr_get_bit(SK_KEY(sk), 1)) != 0) {
    return -1;
  }

  memcpy(unpacked_sk->owf_input, SK_INPUT(sk), sizeof(unpacked_sk->owf_input));"""

AVX2_DRIVER_CPP = r"""
#include "api.cpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

extern "C" {
#include "api.h"

static uint64_t rng_state = UINT64_C(0xFAE5700700000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

static volatile int fail_on_call = -1;
static volatile int call_idx = 0;
extern void* __real_aligned_alloc(size_t alignment, size_t size);
void* __wrap_aligned_alloc(size_t alignment, size_t size) {
  int cur = ++call_idx;
  if (fail_on_call == cur) return nullptr;
  return __real_aligned_alloc(alignment, size);
}
}

using P = faest::v3::faest_128_f;

static size_t count_byte(const uint8_t* p, size_t n, uint8_t c) {
  size_t hits = 0;
  for (size_t i = 0; i < n; i++) if (p[i] == c) hits++;
  return hits;
}

static size_t count_nonzero(const void* p, size_t n) {
  const auto* b = static_cast<const uint8_t*>(p);
  size_t nz = 0;
  for (size_t i = 0; i < n; i++) if (b[i] != 0) nz++;
  return nz;
}

static void print_hex(const char* name, const uint8_t* p, size_t n) {
  std::printf("%s=", name);
  for (size_t i = 0; i < n; i++) std::printf("%02x", p[i]);
  std::printf("\n");
}

__attribute__((noinline)) static void dirty_stack() {
  volatile uint8_t junk[1 << 17];
  for (size_t i = 0; i < sizeof(junk); i++) junk[i] = 0xCC;
}

__attribute__((noinline)) static void probe_unpack(const char* tag, const uint8_t* sk) {
  dirty_stack();
  auto e = faest::secret_key<P>::unpack(sk);
  if (!e) {
    std::printf("%s_has_value=0\n", tag);
    return;
  }
  std::printf("%s_has_value=1\n%s_sizeof=%zu\n%s_nonzero_total=%zu\n%s_nonzero_sk=%zu\n%s_sk_eq_input=%d\n",
              tag, tag, sizeof(*e),
              tag, count_nonzero(&*e, sizeof(*e)),
              tag, count_nonzero(&e->sk, sizeof(e->sk)),
              tag, std::memcmp(&e->sk, sk + 16, 16) == 0 ? 1 : 0);
}

struct ForkResult {
  int signaled;
  int sig;
  int exit_code;
  char errbuf[512];
};

template <typename Fn>
static ForkResult run_forked(Fn&& fn) {
  int errpipe[2];
  if (pipe(errpipe) != 0) std::exit(9);
  std::fflush(stdout);
  std::fflush(stderr);
  pid_t pid = fork();
  if (pid == 0) {
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    close(errpipe[0]);
    dup2(errpipe[1], STDERR_FILENO);
    close(errpipe[1]);
    fn();
    std::fflush(stdout);
    std::fflush(stderr);
    _exit(0);
  }
  close(errpipe[1]);
  ForkResult fr{0, 0, 0, {0}};
  size_t off = 0;
  while (off + 1 < sizeof(fr.errbuf)) {
    ssize_t n = read(errpipe[0], fr.errbuf + off, sizeof(fr.errbuf) - 1 - off);
    if (n <= 0) break;
    off += static_cast<size_t>(n);
  }
  fr.errbuf[off] = '\0';
  close(errpipe[0]);
  int st = 0;
  waitpid(pid, &st, 0);
  if (WIFSIGNALED(st)) {
    fr.signaled = 1;
    fr.sig = WTERMSIG(st);
  } else if (WIFEXITED(st)) {
    fr.exit_code = WEXITSTATUS(st);
  }
  return fr;
}

int main() {
  constexpr size_t MLEN = 16;
  const unsigned char msg[MLEN + 1] = "FAEST-7 API test";
  unsigned char pkA[CRYPTO_PUBLICKEYBYTES], skA[CRYPTO_SECRETKEYBYTES];
  unsigned char pkB[CRYPTO_PUBLICKEYBYTES], skB[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pkA, skA) != 0) return 2;
  if (crypto_sign_keypair(pkB, skB) != 0) return 3;

  unsigned char oodA[CRYPTO_SECRETKEYBYTES], oodB[CRYPTO_SECRETKEYBYTES];
  std::memcpy(oodA, skA, sizeof(skA));
  std::memcpy(oodB, skB, sizeof(skB));
  oodA[16] |= 0x03;
  oodB[16] |= 0x03;
  oodB[0] ^= 0x80;

  /* 0. Dirty-stack unpack probe (defined behavior in both NDEBUG and assert builds). */
  probe_unpack("unpack_honestA", skA);
  probe_unpack("unpack_oodA", oodA);
  probe_unpack("unpack_oodB", oodB);

  unsigned char* sm = static_cast<unsigned char*>(std::malloc(MLEN + CRYPTO_BYTES));
  unsigned char* m2 = static_cast<unsigned char*>(std::malloc(MLEN + CRYPTO_BYTES));
  if (!sm || !m2) return 4;

  /* 1. Healthy allocator control (record total aligned_alloc counts for sign & open). */
  fail_on_call = -1;
  call_idx = 0;
  unsigned long long smlen = 0, mlen = 0;
  std::memset(sm, 0xA5, MLEN + CRYPTO_BYTES);
  int healthy_sign_rc = crypto_sign(sm, &smlen, msg, MLEN, skA);
  int sign_total_allocs = call_idx;

  call_idx = 0;
  int healthy_open_rc = -99, healthy_msg_ok = 0;
  if (healthy_sign_rc == 0 && smlen == MLEN + CRYPTO_BYTES) {
    healthy_open_rc = crypto_sign_open(m2, &mlen, sm, smlen, pkA);
    healthy_msg_ok = (healthy_open_rc == 0 && mlen == MLEN && std::memcmp(m2, msg, MLEN) == 0);
  }
  int open_total_allocs = call_idx;
  std::printf("healthy_sign_rc=%d\nhealthy_open_rc=%d\nhealthy_msg_ok=%d\nsign_total_allocs=%d\nopen_total_allocs=%d\n",
              healthy_sign_rc, healthy_open_rc, healthy_msg_ok, sign_total_allocs, open_total_allocs);

  /* Save valid signed message for crypto_sign_open OOM tests. */
  unsigned char* valid_sm = static_cast<unsigned char*>(std::malloc(MLEN + CRYPTO_BYTES));
  std::memcpy(valid_sm, sm, MLEN + CRYPTO_BYTES);

  /* 2. Forced NULL on sign k = 1..8 (forked per k to catch SIGABRT/SIGSEGV). */
  for (int k = 1; k <= 8; k++) {
    auto fr = run_forked([&]() {
      unsigned char* lsm = static_cast<unsigned char*>(std::malloc(MLEN + CRYPTO_BYTES));
      unsigned char* lm2 = static_cast<unsigned char*>(std::malloc(MLEN + CRYPTO_BYTES));
      unsigned long long lsmlen = 0xDEADBEEFULL, lmlen = 0;
      std::memset(lsm, 0xA5, MLEN + CRYPTO_BYTES);
      call_idx = 0;
      fail_on_call = k;
      int rc = crypto_sign(lsm, &lsmlen, msg, MLEN, skA);
      fail_on_call = -1;
      size_t canary = count_byte(lsm + MLEN, CRYPTO_BYTES, 0xA5);
      int orc = crypto_sign_open(lm2, &lmlen, lsm, MLEN + CRYPTO_BYTES, pkA);
      std::printf("oom_sign_%d_sig=0\noom_sign_%d_rc=%d\noom_sign_%d_smlen=%llu\noom_sign_%d_canary=%zu\noom_sign_%d_open_rc=%d\n",
                  k, k, rc, k, lsmlen, k, canary, k, orc);
    });
    if (fr.signaled) {
      int has_faest79 = std::strstr(fr.errbuf, "faest.inc:79") != nullptr ? 1 : 0;
      std::printf("oom_sign_%d_sig=%d\noom_sign_%d_assert_faest79=%d\n", k, fr.sig, k, has_faest79);
    }
  }

  /* 3. Forced NULL on open k = 1..6 (forked per k to catch SIGABRT/SIGSEGV). */
  for (int k = 1; k <= 6; k++) {
    auto fr = run_forked([&]() {
      unsigned char* lm2 = static_cast<unsigned char*>(std::malloc(MLEN + CRYPTO_BYTES));
      unsigned long long lmlen = 0;
      call_idx = 0;
      fail_on_call = k;
      int rc = crypto_sign_open(lm2, &lmlen, valid_sm, MLEN + CRYPTO_BYTES, pkA);
      fail_on_call = -1;
      std::printf("oom_open_%d_sig=0\noom_open_%d_rc=%d\n", k, k, rc);
    });
    if (fr.signaled) {
      int has_faest275 = std::strstr(fr.errbuf, "faest.inc:275") != nullptr ? 1 : 0;
      std::printf("oom_open_%d_sig=%d\noom_open_%d_assert_faest275=%d\n", k, fr.sig, k, has_faest275);
    }
  }

  /* 4. Out-of-domain secret key via crypto_sign (forked to catch SIGABRT at quicksilver.hpp:531). */
  {
    auto fr = run_forked([&]() {
      unsigned char* lsm = static_cast<unsigned char*>(std::malloc(MLEN + CRYPTO_BYTES));
      unsigned char* lm2 = static_cast<unsigned char*>(std::malloc(MLEN + CRYPTO_BYTES));
      unsigned long long lsmlen = 0xDEADBEEFULL, lmlen = 0;
      std::memset(lsm, 0xA5, MLEN + CRYPTO_BYTES);
      fail_on_call = -1;
      int rc = crypto_sign(lsm, &lsmlen, msg, MLEN, oodA);
      size_t canary = count_byte(lsm + MLEN, CRYPTO_BYTES, 0xA5);
      int orc = crypto_sign_open(lm2, &lmlen, lsm, MLEN + CRYPTO_BYTES, pkA);
      std::printf("badsk_sig=0\nbadsk_sign_rc=%d\nbadsk_smlen=%llu\nbadsk_canary_bytes=%zu\nbadsk_open_rc=%d\n",
                  rc, lsmlen, canary, orc);
    });
    if (fr.signaled) {
      int has_qs531 = std::strstr(fr.errbuf, "quicksilver.hpp:531") != nullptr ? 1 : 0;
      std::printf("badsk_sig=%d\nbadsk_assert_qs531=%d\n", fr.sig, has_qs531);
    }
  }

  /* 5. Direct faest_sign with fixed rho on oodA vs oodB (forked; checks identical all-zero-key sig under NDEBUG). */
  const uint8_t rho[16] = {
    0xA0, 0xA7, 0xAE, 0xB5, 0xBC, 0xC3, 0xCA, 0xD1,
    0xD8, 0xDF, 0xE6, 0xED, 0xF4, 0xFB, 0x02, 0x09
  };
  {
    auto fr = run_forked([&]() {
      static uint8_t sigH[CRYPTO_BYTES], sig1[CRYPTO_BYTES], sig2[CRYPTO_BYTES];
      std::memset(sig1, 0x11, sizeof(sig1));
      std::memset(sig2, 0x22, sizeof(sig2));
      bool rH = faest::faest_sign<P>(sigH, msg, MLEN, skA, rho, sizeof(rho));
      bool r1 = faest::faest_sign<P>(sig1, msg, MLEN, oodA, rho, sizeof(rho));
      bool r2 = faest::faest_sign<P>(sig2, msg, MLEN, oodB, rho, sizeof(rho));
      int same = (std::memcmp(sig1, sig2, CRYPTO_BYTES) == 0) ? 1 : 0;
      std::printf("ood_direct_sig=0\nood_direct_rH=%d\nood_direct_r1=%d\nood_direct_r2=%d\nood_direct_identical=%d\n",
                  rH ? 1 : 0, r1 ? 1 : 0, r2 ? 1 : 0, same);
      print_hex("msg_hex", msg, MLEN);
      print_hex("rho_hex", rho, sizeof(rho));
      print_hex("pkA_hex", pkA, CRYPTO_PUBLICKEYBYTES);
      print_hex("skA_key_hex", skA + 16, 16);
      print_hex("honest_iv_pre", sigH + CRYPTO_BYTES - 20, 16);
      print_hex("oodA_iv_pre", sig1 + CRYPTO_BYTES - 20, 16);
    });
    if (fr.signaled) {
      std::printf("ood_direct_sig=%d\n", fr.sig);
    }
  }

  std::free(valid_sm);
  std::free(sm);
  std::free(m2);
  return 0;
}
"""

REF_OOD_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "faest_128f.h"
#include "owf.h"

static uint64_t rng_state = UINT64_C(0xFAE5700700000099);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

int main(void) {
  enum { MLEN = 16 };
  const unsigned char msg[MLEN] = "FAEST-7 ref ood ";
  unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
  unsigned char* sm = malloc(MLEN + CRYPTO_BYTES);
  unsigned char* out = malloc(MLEN + CRYPTO_BYTES);
  if (!sm || !out) return 2;
  if (crypto_sign_keypair(pk, sk) != 0) return 3;

  unsigned long long smlen = 0, mlen = 0;
  int hon_val = faest_128f_validate_keypair(pk, sk);
  memset(sm, 0xA5, MLEN + CRYPTO_BYTES);
  int hon_sign = crypto_sign(sm, &smlen, msg, MLEN, sk);
  int hon_open = (hon_sign == 0) ? crypto_sign_open(out, &mlen, sm, smlen, pk) : -99;

  /* Mutate sk to out-of-domain ((SK_KEY(sk)[0] & 3) == 3, i.e., sk[16] |= 3)
   * and recompute matching pk = (owf_input, owf(ood_key, owf_input)). */
  unsigned char ood_sk[CRYPTO_SECRETKEYBYTES], ood_pk[CRYPTO_PUBLICKEYBYTES];
  memcpy(ood_sk, sk, sizeof(sk));
  ood_sk[16] |= 0x03;
  memcpy(ood_pk, ood_sk, 16);
  faest_128f_owf(ood_sk + 16, ood_sk, ood_pk + 16);

  int ood_val = faest_128f_validate_keypair(ood_pk, ood_sk);
  smlen = 0xDEADBEEFULL;
  memset(sm, 0xA5, MLEN + CRYPTO_BYTES);
  int ood_sign = crypto_sign(sm, &smlen, msg, MLEN, ood_sk);
  size_t ood_canary = 0;
  for (size_t i = MLEN; i < MLEN + CRYPTO_BYTES; i++) {
    if (sm[i] == 0xA5) ood_canary++;
  }
  int ood_open = (ood_sign == 0 && smlen == MLEN + CRYPTO_BYTES)
      ? crypto_sign_open(out, &mlen, sm, smlen, ood_pk) : -99;

  printf("ref_hon_val=%d\nref_hon_sign=%d\nref_hon_open=%d\n", hon_val, hon_sign, hon_open);
  printf("ref_ood_val=%d\nref_ood_sign=%d\nref_ood_smlen=%llu\nref_ood_canary=%zu\nref_ood_open=%d\n",
         ood_val, ood_sign, smlen, ood_canary, ood_open);
  free(sm);
  free(out);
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


def host_flags() -> set[str]:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("flags"):
                return set(line.split(":", 1)[1].split())
    except OSError:
        pass
    return set()


def h3_iv_pre_128(owf_key: bytes, pk: bytes, msg: bytes, rho: bytes) -> bytes:
    mu = hashlib.shake_128(pk + msg + b"\x08").digest(32)
    return hashlib.shake_128(owf_key + mu + rho + b"\x03").digest(32)[16:32]


def check_sources() -> tuple[dict[str, bool], dict[str, str]]:
    checks: dict[str, bool] = {}
    hashes: dict[str, str] = {}

    pinned_ok = True
    for pattern, expected in PINNED_SHA256.items():
        if "/*/" in pattern:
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
    checks["pinned_sources_across_24_dirs"] = pinned_ok

    api_lines = (AVX2_128F / "api.hpp").read_text().splitlines()
    inc_lines = (AVX2_128F / "faest.inc").read_text().splitlines()
    vole_txt = (AVX2_128F / "vole_commit.hpp").read_text()
    vinc_lines = (AVX2_128F / "vole_commit.inc").read_text().splitlines()
    vec_lines = (AVX2_128F / "vector_com.inc").read_text().splitlines()
    qs_lines = (AVX2_128F / "quicksilver.hpp").read_text().splitlines()
    util_lines = (AVX2_128F / "util.hpp").read_text().splitlines()
    mk_txt = (AVX2_128F / "Makefile").read_text()
    ref_sign = (REF_128F / "crypto_sign.c").read_text().splitlines()

    checks["source_api_hpp_discards_faest_sign_bool_and_returns_0"] = (
        api_lines[59].strip() == "faest_sign<P>(sm + mlen, sm, mlen, sk, random_seed, sizeof(random_seed));"
        and api_lines[60].strip() == "return 0;"
    )
    checks["source_faest_inc_returns_false_on_unpack_or_alloc_error"] = (
        "if (!faest_unpack_sk_and_get_pubkey<P>(pk_packed, sk_packed, &sk))" in inc_lines[34]
        and inc_lines[35].strip() == "return false;"
        and inc_lines[79].strip() == "if (!vole_com_data_e)"
        and inc_lines[80].strip() == "return false;"
        and "constexpr auto ERROR = std::unexpected(std::monostate{});" in vole_txt
    )
    checks["source_avx2_makefile_omits_ndebug_and_qs531_asserts"] = (
        "-DNDEBUG" not in mk_txt
        and "FAEST_ASSERT(x) assert(x)" in "\n".join(util_lines[30:36])
        and "FAEST_ASSERT(x_max.value() == poly_secpar<S>::set_zero());" in qs_lines[530]
    )
    checks["source_unchecked_aligned_alloc_sites_exact"] = (
        "aligned_alloc(" in vinc_lines[94]
        and "aligned_alloc(" in vinc_lines[145]
        and "aligned_alloc(" in vinc_lines[147]
        and "aligned_alloc(" in vec_lines[867]
        and "aligned_alloc(" in vec_lines[433]
        and "aligned_alloc" not in vec_lines[706]
    )
    checks["source_reference_crypto_sign_forwards_return_code"] = (
        ref_sign[28].strip() == "return faest_128f_sign(sk, sm, mlen, sm + mlen, &signature_len);"
    )

    all_ref_ood = True
    for s in SETS:
        txt = (REF_ROOT / s / f"{s}.c").read_text()
        unpack_body = txt.split(f"{s}_unpack_private_key(")[1].split(f"{s}_validate_keypair(")[0]
        val_body = txt.split(f"{s}_validate_keypair(")[1].split(f"{s}_sign_with_randomness(")[0]
        if "ptr_get_bit(SK_KEY(sk), 0)" in unpack_body or "ptr_get_bit(SK_KEY(sk), 0)" not in val_body:
            all_ref_ood = False
    checks["source_all_12_ref_sets_unpack_omits_key_domain_check"] = all_ref_ood
    return checks, hashes


def prepare_avx2_shared(
    gcc: str, gxx: str, src_dir: Path, out_dir: Path, ndebug: bool
) -> tuple[list[list[str]], list[Path]]:
    """Compile invariant AVX2 support units once per (ndebug) configuration."""
    out_dir.mkdir(parents=True, exist_ok=True)
    arch = ["-O2", "-march=haswell", "-maes", "-mpclmul"]
    if ndebug:
        arch.append("-DNDEBUG")
    cpp = [f"-I{src_dir}", f"-I{src_dir / 'sha3'}", "-DHAVE_OPENSSL"]
    cmds: list[list[str]] = []
    objs: list[Path] = []
    for name in ("aes.cpp", "crt_constants_128f.cpp", "polynomials_constants.cpp"):
        s = src_dir / name
        obj = out_dir / f"cxx_{s.stem}.o"
        cmds.append([gxx, *arch, "-std=c++23", *cpp, "-c", str(s), "-o", str(obj)])
        objs.append(obj)
    for s in [src_dir / "randomness_randombytes.c", *sorted((src_dir / "sha3").glob("*.c"))]:
        obj = out_dir / f"c_{s.stem}.o"
        cmds.append([gcc, *arch, "-std=gnu2x", *cpp, "-c", str(s), "-o", str(obj)])
        objs.append(obj)
    for s in sorted((src_dir / "sha3").glob("*.s")):
        obj = out_dir / f"s_{s.stem}.o"
        cmds.append([gcc, "-c", str(s), "-o", str(obj)])
        objs.append(obj)
    return cmds, objs


def prepare_avx2_variant(
    gxx: str, src_dir: Path, out_dir: Path, ndebug: bool,
    shared_objs: list[Path], vec_obj: Path | None = None
) -> tuple[list[list[str]], list[Path], Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    drv = out_dir / "driver.cpp"
    drv.write_text(AVX2_DRIVER_CPP)
    arch = ["-O2", "-march=haswell", "-maes", "-mpclmul"]
    if ndebug:
        arch.append("-DNDEBUG")
    cpp = [f"-I{src_dir}", f"-I{src_dir / 'sha3'}", "-DHAVE_OPENSSL"]

    cmds: list[list[str]] = []
    objs: list[Path] = list(shared_objs)
    drv_obj = out_dir / "cxx_driver.o"
    cmds.append([gxx, *arch, "-std=c++23", *cpp, "-c", str(drv), "-o", str(drv_obj)])
    objs.append(drv_obj)
    if vec_obj is None:
        v_obj = out_dir / "cxx_vector_com.o"
        cmds.append([gxx, *arch, "-std=c++23", *cpp, "-c", str(src_dir / "vector_com.cpp"), "-o", str(v_obj)])
        objs.append(v_obj)
    else:
        objs.append(vec_obj)
    return cmds, objs, out_dir / "witness"


def prepare_ref_shared(
    gcc: str, src_dir: Path, out_dir: Path
) -> tuple[list[list[str]], list[Path]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    drv = out_dir / "ref_driver.c"
    drv.write_text(REF_OOD_DRIVER_C)
    flags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{src_dir}", f"-I{src_dir / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
    ]
    cmds: list[list[str]] = []
    objs: list[Path] = []
    for s in [*sorted(src_dir.glob("*.c")), *sorted((src_dir / "sha3").glob("*.c")), drv]:
        if s.name == "faest_128f.c":
            continue
        obj = out_dir / f"{s.parent.name}_{s.stem}.o"
        cmds.append([gcc, *flags, "-c", str(s), "-o", str(obj)])
        objs.append(obj)
    return cmds, objs


def prepare_ref_variant(
    gcc: str, src_dir: Path, out_dir: Path, shared_objs: list[Path]
) -> tuple[list[list[str]], list[Path], Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    flags = [
        "-O3", "-std=gnu11", "-march=native",
        f"-I{src_dir}", f"-I{src_dir / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
    ]
    obj = out_dir / "faest_128f.o"
    cmd = [gcc, *flags, "-c", str(src_dir / "faest_128f.c"), "-o", str(obj)]
    return [cmd], [*shared_objs, obj], out_dir / "ref_witness"


def apply_patch(path: Path, old: str, new: str, count: int = -1) -> None:
    txt = path.read_text()
    if old not in txt:
        raise RuntimeError(f"expected snippet missing in {path.name}")
    path.write_text(txt.replace(old, new) if count < 0 else txt.replace(old, new, count))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Verifies pinned sources across all 24 AVX2/AArch64 and 12 Reference "
            "directories, then demonstrates on unmodified AVX2 faest_128f: "
            "(1) secret_key::unpack's `return {};` value-initializes an all-zero "
            "352-byte secret_key<P> (0 nonzero bytes even on a 0xCC-dirtied stack), "
            "hitting SIGABRT at quicksilver.hpp:531 in the submitted non-NDEBUG "
            "build and returning 0 with a non-verifying all-zero-key signature under "
            "-DNDEBUG (identical across distinct out-of-domain keys, with iv_pre "
            "bound to 0^128 and 0^256); (2) forced NULL on vole_commit_data::alloc "
            "(sign k=1..7) returns 0 with 5170 untouched 0xA5 canary bytes under "
            "-DNDEBUG (SIGABRT at faest.inc:79 without -DNDEBUG), while the unchecked "
            "aligned_alloc sites at vole_commit.inc:95 (sign k=8), vole_commit.inc:146 "
            "(open k=4), vole_commit.inc:148 (open k=5), and vector_com.inc:868 "
            "(open k=6) crash with SIGSEGV; (3) unmodified Reference_Implementation "
            "faest_128f also returns 0 with a non-verifying signature on an "
            "out-of-domain secret key; repaired temporary AVX2 and Reference copies "
            "return -1 cleanly on every failure path."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        gcc, gxx = shutil.which("gcc"), shutil.which("g++")
        if gcc is None or gxx is None:
            raise Skip("gcc and g++ are required")
        missing = sorted(HOST_FLAGS - host_flags())
        if missing:
            raise Skip("host CPU lacks " + " ".join(missing))

        s_checks, hashes = check_sources()
        checks = result["checks"]
        measurements = result["measurements"]
        assert isinstance(checks, dict) and isinstance(measurements, dict)
        checks.update(s_checks)
        result["source_sha256"] = hashes

        with tempfile.TemporaryDirectory(prefix="faest_7_") as td:
            tmp = Path(td)
            (tmp / "cx.cpp").write_text(CXX23_PROBE)
            if run([gxx, "-std=c++23", "-Werror", "-c", str(tmp / "cx.cpp"),
                    "-o", str(tmp / "cx.o")]).returncode != 0:
                raise Skip("g++ does not support -std=c++23")
            wp = tmp / "wp.c"
            wp.write_text(
                "void foo(void){}\nextern void __real_foo(void);\n"
                "void __wrap_foo(void){__real_foo();}\nint main(void){foo();return 0;}\n"
            )
            if run([gcc, str(wp), "-Wl,--wrap=foo", "-o", str(tmp / "wp")]).returncode != 0:
                raise Skip("linker does not support -Wl,--wrap")
            (tmp / "op.c").write_text(OPENSSL_PROBE_C)
            if run([gcc, str(tmp / "op.c"), "-o", str(tmp / "op"), "-lcrypto"]).returncode != 0:
                raise Skip("OpenSSL headers or libcrypto unavailable")

            # Prepare temporary modified source trees.
            unpack_only_dir = tmp / "src_unpack_only"
            shutil.copytree(AVX2_128F, unpack_only_dir)
            apply_patch(unpack_only_dir / "faest_keys.inc", KEYS_UNPACK_OLD, KEYS_UNPACK_NEW)

            repaired_avx_dir = tmp / "src_repaired_avx2"
            shutil.copytree(unpack_only_dir, repaired_avx_dir)
            apply_patch(repaired_avx_dir / "api.hpp", API_SIGN_OLD, API_SIGN_NEW, 1)
            apply_patch(repaired_avx_dir / "vole_commit.inc", VOLE_RECON_OLD, VOLE_RECON_NEW, 1)
            apply_patch(repaired_avx_dir / "vector_com.inc", VEC_VERIFY_OLD, VEC_VERIFY_NEW, 1)
            apply_patch(repaired_avx_dir / "vole_commit.inc", VOLE_COMMIT_IMPL_OLD, VOLE_COMMIT_IMPL_NEW, 1)
            apply_patch(repaired_avx_dir / "vole_commit.inc", VOLE_COMMIT_IMPL_END_OLD, VOLE_COMMIT_IMPL_END_NEW, 1)
            apply_patch(repaired_avx_dir / "vole_commit.hpp", CRT_VOLE_COMMIT_HPP_OLD, CRT_VOLE_COMMIT_HPP_NEW, 1)
            apply_patch(repaired_avx_dir / "vole_commit.inc", CRT_VOLE_COMMIT_INC_OLD, CRT_VOLE_COMMIT_INC_NEW, 1)
            apply_patch(repaired_avx_dir / "vole_commit.inc", CRT_VOLE_COMMIT_CALL_OLD, CRT_VOLE_COMMIT_CALL_NEW, 1)
            apply_patch(repaired_avx_dir / "vole_commit.inc", CRT_VOLE_COMMIT_END_OLD, CRT_VOLE_COMMIT_END_NEW, 1)
            apply_patch(repaired_avx_dir / "faest.inc", FAEST_INC_CRT_CALL_OLD, FAEST_INC_CRT_CALL_NEW, 1)

            repaired_ref_dir = tmp / "src_repaired_ref"
            shutil.copytree(REF_128F, repaired_ref_dir)
            apply_patch(repaired_ref_dir / "faest_128f.c", REF_UNPACK_OLD, REF_UNPACK_NEW, 1)

            all_compile_cmds: list[list[str]] = []
            link_specs: list[tuple[str, list[str], Path]] = []

            sh_nd_cmds, sh_nd_objs = prepare_avx2_shared(gcc, gxx, AVX2_128F, tmp / "sh_avx_nd", True)
            sh_as_cmds, sh_as_objs = prepare_avx2_shared(gcc, gxx, AVX2_128F, tmp / "sh_avx_as", False)
            sh_ref_cmds, sh_ref_objs = prepare_ref_shared(gcc, REF_128F, tmp / "sh_ref")
            # Reuse unmodified vector_com.o between avx_unmod_ndebug and avx_unpack_only.
            c1, o1, e1 = prepare_avx2_variant(gxx, AVX2_128F, tmp / "b_avx_unmod_ndebug", True, sh_nd_objs)
            unmod_vec_obj = tmp / "b_avx_unmod_ndebug/cxx_vector_com.o"
            c2, o2, e2 = prepare_avx2_variant(gxx, AVX2_128F, tmp / "b_avx_unmod_asserts", False, sh_as_objs)
            c3, o3, e3 = prepare_avx2_variant(gxx, unpack_only_dir, tmp / "b_avx_unpack_only", True, sh_nd_objs, unmod_vec_obj)
            c4, o4, e4 = prepare_avx2_variant(gxx, repaired_avx_dir, tmp / "b_avx_repaired", True, sh_nd_objs)

            # Schedule heaviest C++ translations first (longest-job-first).
            all_compile_cmds = [*c1, *c2, *c3, *c4, *sh_nd_cmds, *sh_as_cmds, *sh_ref_cmds]
            for key, objs, exe in (
                ("avx_unmod_ndebug", o1, e1),
                ("avx_unmod_asserts", o2, e2),
                ("avx_unpack_only", o3, e3),
                ("avx_repaired", o4, e4),
            ):
                link_specs.append((
                    key,
                    [gxx, *[str(o) for o in objs], "-o", str(exe),
                     "-no-pie", "-Wl,--wrap=aligned_alloc"],
                    exe,
                ))

            for key, sdir in (
                ("ref_unmod", REF_128F),
                ("ref_repaired", repaired_ref_dir),
            ):
                cmds, objs, exe = prepare_ref_variant(gcc, sdir, tmp / f"b_{key}", sh_ref_objs)
                all_compile_cmds.extend(cmds)
                link_specs.append((
                    key,
                    [gcc, *[str(o) for o in objs], "-o", str(exe), "-lcrypto"],
                    exe,
                ))

            def run_cmd(cmd: list[str]) -> None:
                res = run(cmd, timeout=TIMEOUT)
                if res.returncode != 0:
                    raise RuntimeError(f"build failed: {' '.join(cmd[-4:])}\n{res.stderr[-1500:]}")

            with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
                list(pool.map(run_cmd, all_compile_cmds))
                list(pool.map(lambda s: run_cmd(s[1]), link_specs))

            def exec_one(item: tuple[str, list[str], Path]) -> tuple[str, dict[str, str]]:
                key, _, exe = item
                res = run([str(exe)], timeout=TIMEOUT)
                if res.returncode != 0:
                    raise RuntimeError(f"witness {key} failed (rc={res.returncode}): {res.stderr[-1000:]}")
                return key, parse_kv(res.stdout)

            with concurrent.futures.ThreadPoolExecutor(max_workers=len(link_specs)) as pool:
                kvs = dict(pool.map(exec_one, link_specs))

        kv_nd = kvs["avx_unmod_ndebug"]
        kv_as = kvs["avx_unmod_asserts"]
        kv_up = kvs["avx_unpack_only"]
        kv_fx = kvs["avx_repaired"]
        kv_ru = kvs["ref_unmod"]
        kv_rf = kvs["ref_repaired"]

        wanted_smlen = str(MLEN + CRYPTO_BYTES)
        wanted_canary = str(CRYPTO_BYTES)

        # Verify iv_pre on the NDEBUG all-zero-key signature using stdlib SHAKE128.
        msg_b = bytes.fromhex(kv_nd["msg_hex"])
        rho_b = bytes.fromhex(kv_nd["rho_hex"])
        pkA_b = bytes.fromhex(kv_nd["pkA_hex"])
        skA_key_b = bytes.fromhex(kv_nd["skA_key_hex"])
        hon_iv = bytes.fromhex(kv_nd["honest_iv_pre"])
        ood_iv = bytes.fromhex(kv_nd["oodA_iv_pre"])

        exp_zero_iv = h3_iv_pre_128(bytes(16), bytes(32), msg_b, rho_b)
        exp_real_iv = h3_iv_pre_128(skA_key_b, pkA_b, msg_b, rho_b)
        exp_zero_realpk_iv = h3_iv_pre_128(bytes(16), pkA_b, msg_b, rho_b)

        checks["control_healthy_alloc_signs_and_verifies"] = (
            kv_nd.get("healthy_sign_rc") == "0"
            and kv_nd.get("healthy_open_rc") == "0"
            and kv_nd.get("healthy_msg_ok") == "1"
            and kv_nd.get("sign_total_allocs") == "8"
            and kv_nd.get("open_total_allocs") == "6"
            and kv_as.get("healthy_sign_rc") == "0"
            and kv_as.get("healthy_open_rc") == "0"
            and kv_as.get("healthy_msg_ok") == "1"
        )
        checks["unmodified_oom_k1_to_7_returns_0_with_untouched_canary_sig"] = all(
            kv_nd.get(f"oom_sign_{k}_sig") == "0"
            and kv_nd.get(f"oom_sign_{k}_rc") == "0"
            and kv_nd.get(f"oom_sign_{k}_smlen") == wanted_smlen
            and kv_nd.get(f"oom_sign_{k}_canary") == wanted_canary
            and kv_nd.get(f"oom_sign_{k}_open_rc") == "-1"
            for k in range(1, 8)
        )
        checks["unmodified_non_ndebug_oom_sign_k1_to_7_aborts_at_faest79"] = all(
            kv_as.get(f"oom_sign_{k}_sig") == "6"
            and kv_as.get(f"oom_sign_{k}_assert_faest79") == "1"
            for k in range(1, 8)
        )
        checks["unmodified_unchecked_aligned_alloc_crashes_sign_k8_and_open_k4_5_6_with_sigsegv"] = (
            kv_nd.get("oom_sign_8_sig") == "11"
            and kv_as.get("oom_sign_8_sig") == "11"
            and all(kv_nd.get(f"oom_open_{k}_sig") == "0" and kv_nd.get(f"oom_open_{k}_rc") == "-1"
                    for k in range(1, 4))
            and all(kv_as.get(f"oom_open_{k}_sig") == "6" and kv_as.get(f"oom_open_{k}_assert_faest275") == "1"
                    for k in range(1, 4))
            and all(kv_nd.get(f"oom_open_{k}_sig") == "11" for k in (4, 5, 6))
            and all(kv_as.get(f"oom_open_{k}_sig") == "11" for k in (4, 5, 6))
        )
        checks["unmodified_unpack_return_braces_value_initializes_all_zero_secret_key"] = (
            kv_as.get("unpack_honestA_has_value") == "1"
            and kv_as.get("unpack_honestA_nonzero_sk") == "16"
            and kv_as.get("unpack_honestA_sk_eq_input") == "1"
            and kv_as.get("unpack_oodA_has_value") == "1"
            and kv_as.get("unpack_oodA_sizeof") == "352"
            and kv_as.get("unpack_oodA_nonzero_total") == "0"
            and kv_as.get("unpack_oodB_has_value") == "1"
            and kv_as.get("unpack_oodB_nonzero_total") == "0"
            and kv_nd.get("unpack_oodA_has_value") == "1"
            and kv_nd.get("unpack_oodA_nonzero_total") == "0"
        )
        checks["unmodified_non_ndebug_bad_sk_aborts_sigabrt_at_quicksilver_531"] = (
            kv_as.get("badsk_sig") == "6"
            and kv_as.get("badsk_assert_qs531") == "1"
            and kv_as.get("ood_direct_sig") == "6"
        )
        checks["unmodified_ndebug_bad_sk_returns_0_with_all_zero_key_nonverifying_sig"] = (
            kv_nd.get("badsk_sig") == "0"
            and kv_nd.get("badsk_sign_rc") == "0"
            and kv_nd.get("badsk_smlen") == wanted_smlen
            and kv_nd.get("badsk_open_rc") == "-1"
            and kv_nd.get("ood_direct_sig") == "0"
            and kv_nd.get("ood_direct_rH") == "1"
            and kv_nd.get("ood_direct_r1") == "1"
            and kv_nd.get("ood_direct_r2") == "1"
            and kv_nd.get("ood_direct_identical") == "1"
            and hon_iv == exp_real_iv
            and ood_iv == exp_zero_iv
            and ood_iv != exp_real_iv
            and ood_iv != exp_zero_realpk_iv
        )
        checks["unmodified_api_hpp_with_fixed_unpack_returns_0_and_untouched_canary_on_bad_sk"] = (
            kv_up.get("unpack_oodA_has_value") == "0"
            and kv_up.get("badsk_sig") == "0"
            and kv_up.get("badsk_sign_rc") == "0"
            and kv_up.get("badsk_smlen") == wanted_smlen
            and kv_up.get("badsk_canary_bytes") == wanted_canary
            and kv_up.get("badsk_open_rc") == "-1"
        )
        checks["control_repaired_returns_minus1_on_all_failures_and_0_on_healthy"] = (
            kv_fx.get("healthy_sign_rc") == "0"
            and kv_fx.get("healthy_open_rc") == "0"
            and kv_fx.get("healthy_msg_ok") == "1"
            and all(
                kv_fx.get(f"oom_sign_{k}_sig") == "0"
                and kv_fx.get(f"oom_sign_{k}_rc") == "-1"
                and kv_fx.get(f"oom_sign_{k}_canary") == wanted_canary
                for k in range(1, 9)
            )
            and all(
                kv_fx.get(f"oom_open_{k}_sig") == "0"
                and kv_fx.get(f"oom_open_{k}_rc") == "-1"
                for k in range(1, 7)
            )
            and kv_fx.get("badsk_sig") == "0"
            and kv_fx.get("badsk_sign_rc") == "-1"
            and kv_fx.get("badsk_canary_bytes") == wanted_canary
        )
        checks["unmodified_reference_bad_sk_returns_0_with_nonverifying_sig"] = (
            kv_ru.get("ref_hon_val") == "0"
            and kv_ru.get("ref_hon_sign") == "0"
            and kv_ru.get("ref_hon_open") == "0"
            and kv_ru.get("ref_ood_val") == "1"
            and kv_ru.get("ref_ood_sign") == "0"
            and kv_ru.get("ref_ood_smlen") == wanted_smlen
            and int(kv_ru.get("ref_ood_canary", str(CRYPTO_BYTES))) < 100
            and kv_ru.get("ref_ood_open") == "-1"
        )
        checks["control_repaired_reference_rejects_bad_sk_with_minus1"] = (
            kv_rf.get("ref_hon_val") == "0"
            and kv_rf.get("ref_hon_sign") == "0"
            and kv_rf.get("ref_hon_open") == "0"
            and kv_rf.get("ref_ood_val") == "1"
            and kv_rf.get("ref_ood_sign") == "-1"
        )

        def int_dict(d: dict[str, str]) -> dict[str, int]:
            return {k: int(v) for k, v in d.items() if not k.endswith(("_hex", "_iv_pre"))}

        measurements["avx2_unmodified_ndebug"] = {
            **int_dict(kv_nd),
            "ood_iv_pre_eq_H3_zero_key_zero_pk": int(ood_iv == exp_zero_iv),
        }
        measurements["avx2_unmodified_submitted_asserts"] = int_dict(kv_as)
        measurements["avx2_unpack_fixed_api_unmodified"] = {
            k: int(v) for k, v in kv_up.items() if k.startswith(("badsk_", "unpack_oodA_"))
        }
        measurements["avx2_repaired_control"] = int_dict(kv_fx)
        measurements["reference_unmodified_ood"] = int_dict(kv_ru)
        measurements["reference_repaired_ood"] = int_dict(kv_rf)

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
