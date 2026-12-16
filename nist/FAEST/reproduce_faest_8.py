#!/usr/bin/env python3
"""FAEST-8: AVX2 and AArch64 signing leaves secret keys, witness, and VOLE heap buffers unwiped.

Checks:
  1. Pinned SHA-256 hashes across all 24 AVX2 and AArch64 parameter-set
     directories for api.hpp, faest.inc, faest_keys.hpp, faest_keys.inc,
     vole_commit.hpp, vole_commit.inc, and vector_com.inc, and absence of
     zeroization calls anywhere in those files (contrasted with
     Reference_Implementation's faest_explicit_bzero on unpacked_sk).
  2. Runtime dead-stack residue witness on unmodified AVX2 faest_128f:
       - prefilled 0x5A pthread stack before crypto_sign has 0 matches;
       - after crypto_sign returns on the pthread stack, pthread_join completes,
         and the caller's sk buffer is wiped, scanning the dead stack finds the
         intact 16-byte OWF secret key, 176-byte expanded AES-128 round keys,
         and 120-byte extended witness, recovers sk_recovered = pk[0..16) || k
         using only public pk + dead stack bytes, and signs + verifies a fresh
         message with unmodified crypto_sign_open.
  3. Runtime heap-residue witness on unmodified AVX2 faest_128f (64-bit Linux
     glibc >= 2.26 with tcache enabled):
       - after crypto_sign returns on the main thread and the caller's sk is
         wiped, reclaiming 160-byte aligned_alloc/malloc chunks recovers the
         freed vole_commit_data::u_ VOLE mask tail (104/104 bytes XORed with
         public sig.d matching the extended witness), algebraically inverts
         witness[16..31] = (W[4], W[8], W[12], W[16]) to the exact 16-byte OWF
         secret key, and signs + verifies a fresh message with crypto_sign_open.
  4. Controls:
       - Reference_Implementation/faest_128f faest_128f_sign_with_randomness on
         an identical 0x5A-prefilled pthread stack leaves 0 matches for the
         extended witness in unpacked_sk (wiped by faest_explicit_bzero);
       - a repaired temporary AVX2 copy adding explicit_bzero wipes in
         faest_sign, crypto_sign, faest_keys.inc, and ~vole_commit_data()
         produces the byte-identical valid signature while leaving 0 stack
         matches, 0 heap tail matches, and 0 recoveries.

Prerequisites:
  64-bit Linux glibc >= 2.26 with tcache enabled (exits 77 / SKIP otherwise,
  including when GLIBC_TUNABLES sets glibc.malloc.tcache_count=0), an x86-64
  CPU supporting AVX2/AES-NI/PCLMULQDQ, gcc, g++ with -std=c++23, and OpenSSL
  libcrypto development headers.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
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
REF_128F = REF_ROOT / "faest_128f"
AVX2_128F = AVX2_ROOT / "faest_128f"
CANDIDATE = "FAEST-8"
JOBS = 8
TIMEOUT = 120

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
    "Additional_Implementations/avx2/*/faest_keys.hpp":
        "76b214ed845bd2968e42c9affd2f57022c2d2e87e3448754d9a208100e9bd467",
    "Additional_Implementations/avx2/*/faest_keys.inc":
        "1eb042e9142fc0a72bd0b18757cf1494c9f61c130d2043266d4642d4b178c9d6",
    "Additional_Implementations/avx2/*/vole_commit.hpp":
        "836b6737f4dd5a57b3f18d8b4c017b1359feaf3cd3973df302cf88af4df2c813",
    "Additional_Implementations/avx2/*/vole_commit.inc":
        "4a235998387c21a32a3a6b306faf128c5a68794cc0aaa2be0dd125d52610e12a",
    "Additional_Implementations/avx2/*/vector_com.inc":
        "9605c965bf2c5b38f03d0d7dea33cb72c38f17fa8ae891c37a850463594bcb41",
    "Additional_Implementations/aarch64/*/api.hpp":
        "907d80abf9cfec2868225820e34b2c4828f7dcde3a896724ac0fb4aba85f76da",
    "Additional_Implementations/aarch64/*/faest.inc":
        "58086c874ca32b3f253a22869996166b82e737eb27b4a7c2bef6de3e8ec009fe",
    "Additional_Implementations/aarch64/*/faest_keys.hpp":
        "76b214ed845bd2968e42c9affd2f57022c2d2e87e3448754d9a208100e9bd467",
    "Additional_Implementations/aarch64/*/faest_keys.inc":
        "1eb042e9142fc0a72bd0b18757cf1494c9f61c130d2043266d4642d4b178c9d6",
    "Additional_Implementations/aarch64/*/vole_commit.hpp":
        "836b6737f4dd5a57b3f18d8b4c017b1359feaf3cd3973df302cf88af4df2c813",
    "Additional_Implementations/aarch64/*/vole_commit.inc":
        "4a235998387c21a32a3a6b306faf128c5a68794cc0aaa2be0dd125d52610e12a",
    "Additional_Implementations/aarch64/*/vector_com.inc":
        "9605c965bf2c5b38f03d0d7dea33cb72c38f17fa8ae891c37a850463594bcb41",
    "Reference_Implementation/faest_128f/faest_128f.c":
        "65e29537bf587a46ff35f1392f29729655a0ddb611a246f635f50829e2fd4880",
}

OPENSSL_PROBE_C = """\
#include <openssl/evp.h>
int main(void) { return EVP_aes_128_ecb() == NULL; }
"""

CXX23_PROBE = """\
int main() { [[assume(true)]]; return 0; }
"""

API_HPP_OLD = """\
        uint8_t random_seed[P::secpar_bytes];
        rand_bytes(random_seed, sizeof(random_seed));
        faest_sign<P>(sm + mlen, sm, mlen, sk, random_seed, sizeof(random_seed));
        return 0;"""

API_HPP_NEW = """\
        uint8_t random_seed[P::secpar_bytes];
        rand_bytes(random_seed, sizeof(random_seed));
        bool ok = faest_sign<P>(sm + mlen, sm, mlen, sk, random_seed, sizeof(random_seed));
        explicit_bzero(random_seed, sizeof(random_seed));
        return ok ? 0 : -1;"""

FAEST_INC_OLD_1 = """\
    secret_key<P> sk;
    uint8_t pk_packed[FAEST_PUBLIC_KEY_BYTES<P>];
    if (!faest_unpack_sk_and_get_pubkey<P>(pk_packed, sk_packed, &sk))
        return false;"""

FAEST_INC_NEW_1 = """\
    secret_key<P> sk;
    struct sk_wiper {
        secret_key<P>* p;
        ~sk_wiper() { explicit_bzero(p, sizeof(*p)); }
    } wipe_sk{&sk};
    uint8_t pk_packed[FAEST_PUBLIC_KEY_BYTES<P>];
    if (!faest_unpack_sk_and_get_pubkey<P>(pk_packed, sk_packed, &sk))
        return false;"""

FAEST_INC_OLD_2 = """\
    memcpy(&seed, seed_iv_pre.data(), sizeof(seed));
    memcpy(&iv_pre, &seed_iv_pre[sizeof(seed)], sizeof(iv_pre));"""

FAEST_INC_NEW_2 = """\
    memcpy(&seed, seed_iv_pre.data(), sizeof(seed));
    memcpy(&iv_pre, &seed_iv_pre[sizeof(seed)], sizeof(iv_pre));
    explicit_bzero(seed_iv_pre.data(), seed_iv_pre.size());
    struct seed_wiper {
        block_secpar<S>* p;
        ~seed_wiper() { explicit_bzero(p, sizeof(*p)); }
    } wipe_seed{&seed};"""

FAEST_KEYS_OLD = """\
    const auto sk = secret_key<P>::unpack(packed);
    if (!sk)
        return false;
    *unpacked = *sk;
    return true;"""

FAEST_KEYS_NEW = """\
    auto sk = secret_key<P>::unpack(packed);
    if (!sk)
        return false;
    *unpacked = *sk;
    explicit_bzero(&*sk, sizeof(*sk));
    return true;"""

FAEST_KEYS_UNPACK_OLD = """\
    if (faest_compute_witness(&unpacked))
        return unpacked;
    else
        return {};"""

FAEST_KEYS_UNPACK_NEW = """\
    bool ok = faest_compute_witness(&unpacked);
    std::expected<secret_key<P>, std::monostate> ret =
        ok ? std::expected<secret_key<P>, std::monostate>(unpacked)
           : std::unexpected(std::monostate{});
    explicit_bzero(&unpacked, sizeof(unpacked));
    return ret;"""

VOLE_COMMIT_DTOR_OLD = """\
    ~vole_commit_data()
    {
        std::free(this->forest_);
        std::free(this->hashed_leaves_);
        std::free(this->u_);
        std::free(this->vq_columns_);
        std::free(this->vq_);
        std::free(this->u_mask_);
        std::free(this->vq_mask_);
    }"""

VOLE_COMMIT_DTOR_NEW = """\
    ~vole_commit_data()
    {
        using CP = P::CONSTS;
        constexpr auto S = P::secpar_v;
        if (this->forest_)
            explicit_bzero(this->forest_, P::bavc_t::COMMIT_NODES * sizeof(block_secpar<S>));
        if (this->hashed_leaves_)
            explicit_bzero(this->hashed_leaves_, P::bavc_t::COMMIT_LEAVES * P::leaf_hash_t::hash_len);
        if (this->u_)
            explicit_bzero(this->u_, CP::VOLE_COL_BLOCKS * sizeof(vole_block));
        if (this->vq_columns_)
            explicit_bzero(this->vq_columns_, P::secpar_bits * CP::VOLE_COL_BLOCKS * sizeof(vole_block));
        if (this->vq_)
            explicit_bzero(this->vq_, CP::VOLE_ROWS_PADDED * sizeof(block_secpar<S>));
        if (this->u_mask_)
            explicit_bzero(this->u_mask_, CP::CRT_NUM_MASK * sizeof(block_secpar<S>));
        if (this->vq_mask_)
            explicit_bzero(this->vq_mask_, CP::CRT_NUM_MASK * sizeof(block_secpar<S>));
        std::free(this->forest_);
        std::free(this->hashed_leaves_);
        std::free(this->u_);
        std::free(this->vq_columns_);
        std::free(this->vq_);
        std::free(this->u_mask_);
        std::free(this->vq_mask_);
    }"""

AVX2_DRIVER_C = r"""
#define _GNU_SOURCE
#include <openssl/evp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "api.h"

static uint64_t rng_state = UINT64_C(0xFAE5700800000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

/* Standard AES-128 key expansion + witness tail calculation for independent
 * measurement of dead-stack matches without touching secret_key<P> types. */
static const uint8_t SBOX[256] = {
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

static const uint8_t INV_SBOX[256] = {
  0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
  0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
  0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
  0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
  0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
  0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
  0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
  0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
  0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
  0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
  0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
  0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
  0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
  0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
  0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
  0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static void aes128_g_fwd(uint8_t out[4], const uint8_t in[4], uint8_t rcon) {
  out[0] = SBOX[in[1]] ^ rcon;
  out[1] = SBOX[in[2]];
  out[2] = SBOX[in[3]];
  out[3] = SBOX[in[0]];
}

static void aes128_g_inv(uint8_t out[4], const uint8_t in[4], uint8_t rcon) {
  out[1] = INV_SBOX[in[0] ^ rcon];
  out[2] = INV_SBOX[in[1]];
  out[3] = INV_SBOX[in[2]];
  out[0] = INV_SBOX[in[3]];
}

static void invert_aes128_from_w4_w8_w12_w16(uint8_t key_out[16], const uint8_t wit16_31[16]) {
  const uint8_t* w4  = wit16_31 + 0;
  const uint8_t* w8  = wit16_31 + 4;
  const uint8_t* w12 = wit16_31 + 8;
  const uint8_t* w16 = wit16_31 + 12;
  uint8_t d2[4], d3[4], d4[4], w7[4], w11[4], w15[4], w6[4], w5[4];
  for (int i = 0; i < 4; i++) {
    d2[i] = w8[i] ^ w4[i];
    d3[i] = w12[i] ^ w8[i];
    d4[i] = w16[i] ^ w12[i];
  }
  aes128_g_inv(w7,  d2, 0x02);
  aes128_g_inv(w11, d3, 0x04);
  aes128_g_inv(w15, d4, 0x08);
  for (int i = 0; i < 4; i++) {
    w6[i] = w15[i] ^ w12[i] ^ w11[i];
    w5[i] = w11[i] ^ w8[i] ^ w7[i] ^ w6[i];
  }
  uint8_t w0[4], w1[4], w2[4], w3[4], g1w3[4];
  for (int i = 0; i < 4; i++) {
    w3[i] = w7[i] ^ w6[i];
    w2[i] = w6[i] ^ w5[i];
    w1[i] = w5[i] ^ w4[i];
  }
  aes128_g_fwd(g1w3, w3, 0x01);
  for (int i = 0; i < 4; i++) w0[i] = w4[i] ^ g1w3[i];
  memcpy(key_out + 0,  w0, 4);
  memcpy(key_out + 4,  w1, 4);
  memcpy(key_out + 8,  w2, 4);
  memcpy(key_out + 12, w3, 4);
}

static void aes128_expand_ref(uint8_t rk[176], const uint8_t key[16]) {
  static const uint8_t rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
  memcpy(rk, key, 16);
  for (int i = 4; i < 44; i++) {
    uint8_t t[4];
    memcpy(t, rk + (i - 1) * 4, 4);
    if (i % 4 == 0) {
      uint8_t u = t[0];
      t[0] = SBOX[t[1]] ^ rcon[i / 4 - 1];
      t[1] = SBOX[t[2]];
      t[2] = SBOX[t[3]];
      t[3] = SBOX[u];
    }
    for (int j = 0; j < 4; j++) rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ t[j];
  }
}

static void build_expected_witness_prefix(uint8_t wit_ks[56], const uint8_t rk[176]) {
  /* First 16B of witness is sk; next 40B are the 10 key-schedule S-box output words
   * (first word of each round key 1..10). Total 56 bytes of key-witness prefix. */
  memcpy(wit_ks, rk, 16);
  for (int r = 1; r <= 10; r++) {
    memcpy(wit_ks + 16 + (r - 1) * 4, rk + r * 16, 4);
  }
}

static int aes128_ecb_check(const uint8_t key[16], const uint8_t in[16], const uint8_t want[16]) {
  uint8_t out[16];
  int outlen = 0;
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  int ok = ctx &&
           EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL) == 1 &&
           EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
           EVP_EncryptUpdate(ctx, out, &outlen, in, 16) == 1 &&
           memcmp(out, want, 16) == 0;
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

static size_t count_subslice(const uint8_t* hay, size_t hay_len,
                             const uint8_t* needle, size_t needle_len) {
  if (needle_len == 0 || hay_len < needle_len) return 0;
  size_t hits = 0;
  for (size_t i = 0; i + needle_len <= hay_len; i++) {
    if (hay[i] == needle[0] && memcmp(hay + i, needle, needle_len) == 0) hits++;
  }
  return hits;
}

struct sign_job {
  unsigned char* sm;
  unsigned long long smlen;
  const unsigned char* msg;
  unsigned long long mlen;
  const unsigned char* sk;
  int rc;
};

static void* sign_thread(void* arg) {
  struct sign_job* j = (struct sign_job*)arg;
  j->rc = crypto_sign(j->sm, &j->smlen, j->msg, j->mlen, j->sk);
  return NULL;
}

static int run_heap_mode(void) {
  /* For AVX2 faest_128f: vole_commit_data::u_ is aligned_alloc(16, 160),
   * witness is 120 bytes, sig.d sits at offset 2374 inside the signature. */
  const size_t u_alloc_size = 160;
  const size_t witness_bytes = 120;
  const size_t sig_d_off = 2374;

  unsigned char pk[CRYPTO_PUBLICKEYBYTES];
  unsigned char sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pk, sk) != 0) return 2;

  uint8_t expected_key[16];
  uint8_t expected_rk[176];
  uint8_t expected_wit56[56];
  memcpy(expected_key, sk + 16, 16);
  aes128_expand_ref(expected_rk, expected_key);
  build_expected_witness_prefix(expected_wit56, expected_rk);

  const unsigned char msg1[] = "FAEST-8 AVX2 heap-residue message";
  unsigned char sm1[sizeof(msg1) + CRYPTO_BYTES];
  unsigned long long sm1_len = 0;
  int sign1_rc = crypto_sign(sm1, &sm1_len, msg1, sizeof(msg1) - 1, sk);
  explicit_bzero(sk, sizeof(sk));

  /* Immediately reclaim 160-byte chunks freed by ~vole_commit_data()
   * (vq_mask_, u_mask_, and u_ share the 160-byte glibc tcache bin). */
  enum { PROBE_N = 16 };
  uint8_t* chunks[PROBE_N];
  for (int i = 0; i < PROBE_N; i++) {
    chunks[i] = (uint8_t*)malloc(u_alloc_size);
  }

  const uint8_t* sig_d = sm1 + (sizeof(msg1) - 1) + sig_d_off;
  int u_wit40_matches = 0;
  int u_recovered = 0;
  int u_exact_match = 0;
  int u_chunk_idx = -1;
  int zeroed_chunks_tail = 0;
  uint8_t recovered_sk[CRYPTO_SECRETKEYBYTES];
  memset(recovered_sk, 0, sizeof(recovered_sk));

  for (int i = 0; i < PROBE_N; i++) {
    if (!chunks[i]) continue;
    int all_zero = 1;
    for (size_t b = 16; b < u_alloc_size; b++) {
      if (chunks[i][b] != 0) { all_zero = 0; break; }
    }
    if (all_zero) zeroed_chunks_tail++;

    uint8_t cand_wit[120];
    for (size_t b = 16; b < witness_bytes; b++) {
      cand_wit[b] = chunks[i][b] ^ sig_d[b];
    }
    if (memcmp(cand_wit + 16, expected_wit56 + 16, 40) == 0) {
      u_wit40_matches++;
      if (u_chunk_idx < 0) u_chunk_idx = i;
    }
    if (!u_recovered) {
      uint8_t cand_key[16];
      invert_aes128_from_w4_w8_w12_w16(cand_key, cand_wit + 16);
      if ((cand_key[0] & 0x03) != 0x03 && aes128_ecb_check(cand_key, pk, pk + 16)) {
        u_recovered = 1;
        u_exact_match = (memcmp(cand_key, expected_key, 16) == 0);
        memcpy(recovered_sk, pk, 16);
        memcpy(recovered_sk + 16, cand_key, 16);
      }
    }
  }
  for (int i = 0; i < PROBE_N; i++) free(chunks[i]);

  unsigned char mout[sizeof(msg1) + CRYPTO_BYTES + 64];
  unsigned long long m1_len = 0;
  int open1_rc = crypto_sign_open(mout, &m1_len, sm1, sm1_len, pk);

  int forge_sign_rc = -1, forge_open_rc = -1, forge_msg_ok = 0;
  if (u_recovered) {
    const unsigned char msg2[] = "FAEST-8 fresh message forged from AVX2 heap u_";
    unsigned char sm2[sizeof(msg2) + CRYPTO_BYTES];
    unsigned long long sm2_len = 0, m2_len = 0;
    forge_sign_rc = crypto_sign(sm2, &sm2_len, msg2, sizeof(msg2) - 1, recovered_sk);
    forge_open_rc = crypto_sign_open(mout, &m2_len, sm2, sm2_len, pk);
    forge_msg_ok = (forge_open_rc == 0 && m2_len == sizeof(msg2) - 1 &&
                    memcmp(mout, msg2, sizeof(msg2) - 1) == 0);
  }

  unsigned char sig_digest[32];
  EVP_Digest(sm1, sm1_len, sig_digest, NULL, EVP_sha256(), NULL);
  printf("heap_sig_sha256=");
  for (int i = 0; i < 32; i++) printf("%02x", sig_digest[i]);
  printf("\n");
  printf("heap_sign1_rc=%d\nheap_open1_rc=%d\n", sign1_rc, open1_rc);
  printf("heap_u_wit40_matches=%d\nheap_u_chunk_idx=%d\nheap_zeroed_chunks_tail=%d\n",
         u_wit40_matches, u_chunk_idx, zeroed_chunks_tail);
  printf("heap_u_recovered=%d\nheap_u_exact_match=%d\n", u_recovered, u_exact_match);
  printf("heap_forge_sign_rc=%d\nheap_forge_open_rc=%d\nheap_forge_msg_ok=%d\n",
         forge_sign_rc, forge_open_rc, forge_msg_ok);
  return 0;
}

int main(int argc, char** argv) {
  if (argc > 1 && strcmp(argv[1], "--heap") == 0) {
    return run_heap_mode();
  }
  unsigned char pk[CRYPTO_PUBLICKEYBYTES];
  unsigned char sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(pk, sk) != 0) return 2;

  /* Precompute expected digests/patterns for measurement, then wipe them after counting
   * or keep only counts; actual key recovery below uses ONLY pk + dead stack bytes! */
  uint8_t expected_key[16];
  uint8_t expected_rk[176];
  uint8_t expected_wit56[56];
  memcpy(expected_key, sk + 16, 16);
  aes128_expand_ref(expected_rk, expected_key);
  build_expected_witness_prefix(expected_wit56, expected_rk);

  const size_t stack_len = 2 * 1024 * 1024;
  long page = sysconf(_SC_PAGESIZE);
  if (page <= 0) page = 4096;
  uint8_t* stack_buf = NULL;
  if (posix_memalign((void**)&stack_buf, (size_t)page, stack_len) != 0 || !stack_buf) return 3;
  memset(stack_buf, 0x5A, stack_len);

  size_t pre_key = count_subslice(stack_buf, stack_len, expected_key, 16);
  size_t pre_rk = count_subslice(stack_buf, stack_len, expected_rk, 176);
  size_t pre_wit = count_subslice(stack_buf, stack_len, expected_wit56, 56);

  const unsigned char msg1[] = "FAEST-8 message signed on pthread stack";
  unsigned char* sm1 = malloc(sizeof(msg1) + CRYPTO_BYTES);
  unsigned char* m_out = malloc(sizeof(msg1) + CRYPTO_BYTES + 64);
  struct sign_job job = {sm1, 0, msg1, sizeof(msg1) - 1, sk, -1};

  pthread_attr_t attr;
  pthread_attr_init(&attr);
  if (pthread_attr_setstack(&attr, stack_buf, stack_len) != 0) return 4;
  pthread_t tid;
  if (pthread_create(&tid, &attr, sign_thread, &job) != 0) return 5;
  pthread_join(tid, NULL);
  pthread_attr_destroy(&attr);

  /* Wipe caller's sk immediately after signing completes. */
  explicit_bzero(sk, sizeof(sk));

  unsigned long long m1_len = 0;
  int open1_rc = crypto_sign_open(m_out, &m1_len, sm1, job.smlen, pk);

  size_t post_key = count_subslice(stack_buf, stack_len, expected_key, 16);
  size_t post_rk = count_subslice(stack_buf, stack_len, expected_rk, 176);
  size_t post_wit = count_subslice(stack_buf, stack_len, expected_wit56, 56);
  explicit_bzero(expected_key, sizeof(expected_key));
  explicit_bzero(expected_rk, sizeof(expected_rk));
  explicit_bzero(expected_wit56, sizeof(expected_wit56));

  /* Key recovery from dead stack using ONLY public pk = owf_in || owf_out:
   * test non-0x5A 16-byte windows in the dead stack against AES128_cand(pk[0..16)) == pk[16..32). */
  int recovered = 0;
  uint8_t recovered_sk[CRYPTO_SECRETKEYBYTES];
  memset(recovered_sk, 0, sizeof(recovered_sk));
  for (size_t off = 0; off + 16 <= stack_len; off += 8) {
    /* Skip untouched 0x5A stack regions quickly. */
    uint64_t w0, w1;
    memcpy(&w0, stack_buf + off, 8);
    memcpy(&w1, stack_buf + off + 8, 8);
    if (w0 == UINT64_C(0x5A5A5A5A5A5A5A5A) && w1 == UINT64_C(0x5A5A5A5A5A5A5A5A)) continue;
    for (size_t sub = 0; sub < 8 && off + sub + 16 <= stack_len; sub++) {
      const uint8_t* cand = stack_buf + off + sub;
      if ((cand[0] & 0x03) == 0x03) continue;
      if (aes128_ecb_check(cand, pk, pk + 16)) {
        memcpy(recovered_sk, pk, 16);
        memcpy(recovered_sk + 16, cand, 16);
        recovered = 1;
        break;
      }
    }
    if (recovered) break;
  }

  int forge_sign_rc = -1, forge_open_rc = -1, forge_msg_ok = 0;
  if (recovered) {
    const unsigned char msg2[] = "FAEST-8 fresh message forged from dead-stack residue";
    unsigned char* sm2 = malloc(sizeof(msg2) + CRYPTO_BYTES);
    unsigned long long sm2_len = 0, m2_len = 0;
    forge_sign_rc = crypto_sign(sm2, &sm2_len, msg2, sizeof(msg2) - 1, recovered_sk);
    forge_open_rc = crypto_sign_open(m_out, &m2_len, sm2, sm2_len, pk);
    forge_msg_ok = (forge_open_rc == 0 && m2_len == sizeof(msg2) - 1 &&
                    memcmp(m_out, msg2, sizeof(msg2) - 1) == 0);
    free(sm2);
  }

  /* SHA-256 of sm1 so Python can confirm the repaired build produces the exact same signature. */
  unsigned char sig_digest[32];
  EVP_Digest(sm1, job.smlen, sig_digest, NULL, EVP_sha256(), NULL);
  printf("sig_sha256=");
  for (int i = 0; i < 32; i++) printf("%02x", sig_digest[i]);
  printf("\n");

  printf("sign1_rc=%d\nopen1_rc=%d\n", job.rc, open1_rc);
  printf("pre_key_matches=%zu\npre_rk176_matches=%zu\npre_wit56_matches=%zu\n",
         pre_key, pre_rk, pre_wit);
  printf("post_key_matches=%zu\npost_rk176_matches=%zu\npost_wit56_matches=%zu\n",
         post_key, post_rk, post_wit);
  printf("recovered_from_pk_and_stack=%d\nforge_sign_rc=%d\nforge_open_rc=%d\nforge_msg_ok=%d\n",
         recovered, forge_sign_rc, forge_open_rc, forge_msg_ok);

  free(sm1);
  free(m_out);
  free(stack_buf);
  return 0;
}
"""

REF_DRIVER_C = r"""
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "faest_128f.h"

static uint64_t rng_state = UINT64_C(0xFAE5700800000001);
void randombytes(unsigned char* x, unsigned long long xlen) {
  for (unsigned long long i = 0; i < xlen; i++) {
    uint64_t z = (rng_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    x[i] = (unsigned char)((z ^ (z >> 31)) & 0xff);
  }
}

static size_t count_subslice(const uint8_t* hay, size_t hay_len,
                             const uint8_t* needle, size_t needle_len) {
  if (needle_len == 0 || hay_len < needle_len) return 0;
  size_t hits = 0;
  for (size_t i = 0; i + needle_len <= hay_len; i++) {
    if (hay[i] == needle[0] && memcmp(hay + i, needle, needle_len) == 0) hits++;
  }
  return hits;
}

struct ref_job {
  const uint8_t* sk;
  const uint8_t* msg;
  size_t msglen;
  const uint8_t* rho;
  uint8_t* sig;
  size_t siglen;
  int rc;
};

static void* ref_sign_thread(void* arg) {
  struct ref_job* j = (struct ref_job*)arg;
  j->rc = faest_128f_sign_with_randomness(j->sk, j->msg, j->msglen, j->rho, 16, j->sig, &j->siglen);
  return NULL;
}

int main(void) {
  uint8_t pk[FAEST_128F_PUBLIC_KEY_SIZE], sk[FAEST_128F_PRIVATE_KEY_SIZE];
  if (faest_128f_keygen(pk, sk) != 0) return 2;

  faest_128f_unpacked_private_key_t ref_unpacked;
  if (faest_128f_unpack_private_key(&ref_unpacked, sk) != 0) return 3;
  uint8_t witness_copy[sizeof(ref_unpacked.witness)];
  /* Copy the 104-byte non-key witness tail (bytes 16..120) and full 120-byte witness. */
  memcpy(witness_copy, ref_unpacked.witness, sizeof(witness_copy));
  faest_128f_clear_unpacked_private_key(&ref_unpacked);

  const size_t stack_len = 2 * 1024 * 1024;
  long page = sysconf(_SC_PAGESIZE);
  if (page <= 0) page = 4096;
  uint8_t* stack_buf = NULL;
  if (posix_memalign((void**)&stack_buf, (size_t)page, stack_len) != 0 || !stack_buf) return 4;
  memset(stack_buf, 0x5A, stack_len);

  const uint8_t msg[] = "FAEST-8 reference control message";
  uint8_t rho[16];
  randombytes(rho, sizeof(rho));
  uint8_t sig[FAEST_128F_SIGNATURE_SIZE];
  struct ref_job job = {sk, msg, sizeof(msg) - 1, rho, sig, sizeof(sig), -1};

  pthread_attr_t attr;
  pthread_attr_init(&attr);
  if (pthread_attr_setstack(&attr, stack_buf, stack_len) != 0) return 5;
  pthread_t tid;
  if (pthread_create(&tid, &attr, ref_sign_thread, &job) != 0) return 6;
  pthread_join(tid, NULL);
  pthread_attr_destroy(&attr);

  int verify_rc = faest_128f_verify(pk, msg, sizeof(msg) - 1, sig, job.siglen);
  size_t full_witness_matches = count_subslice(stack_buf, stack_len, witness_copy, sizeof(witness_copy));
  size_t tail_witness_matches = count_subslice(stack_buf, stack_len, witness_copy + 16, sizeof(witness_copy) - 16);

  printf("ref_sign_rc=%d\nref_verify_rc=%d\nref_full_witness_matches=%zu\nref_tail_witness_matches=%zu\n",
         job.rc, verify_rc, full_witness_matches, tail_witness_matches);
  free(stack_buf);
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


def require_linux_64bit_glibc_tcache() -> str:
    if platform.system() != "Linux":
        raise Skip(
            "64-bit Linux glibc >= 2.26 with tcache enabled is required "
            f"(detected platform {platform.system()!r})"
        )
    if struct.calcsize("P") != 8:
        raise Skip(
            "64-bit Linux glibc >= 2.26 with tcache enabled is required "
            f"(detected {struct.calcsize('P') * 8}-bit pointer width)"
        )
    libc_name, libc_ver = platform.libc_ver()
    if libc_name != "glibc":
        raise Skip(
            "64-bit Linux glibc >= 2.26 with tcache enabled is required "
            f"(detected libc {libc_name!r})"
        )
    m = re.match(r"^(\d+)\.(\d+)", libc_ver)
    ver_tuple = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    if ver_tuple < (2, 26):
        raise Skip(
            "64-bit Linux glibc >= 2.26 with tcache enabled is required "
            f"(detected glibc {libc_ver!r})"
        )
    if re.search(r"glibc\.malloc\.tcache_count=0(?::|$)", os.environ.get("GLIBC_TUNABLES", "")):
        raise Skip(
            "64-bit Linux glibc >= 2.26 with tcache enabled is required "
            "(GLIBC_TUNABLES disables tcache via glibc.malloc.tcache_count=0)"
        )
    return f"{libc_name} {libc_ver}"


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

    wipe_re = re.compile(r"explicit_bzero|memset_s|OPENSSL_cleanse|zeroize|cleanse", re.I)
    no_wipes = True
    for root in (AVX2_ROOT, AARCH64_ROOT):
        for s in SETS:
            for rel in (
                "api.hpp", "faest.inc", "faest_keys.inc",
                "vole_commit.hpp", "vole_commit.inc", "vector_com.inc",
            ):
                if wipe_re.search((root / s / rel).read_text()):
                    no_wipes = False
    checks["source_24_avx2_aarch64_dirs_have_zero_wipes"] = no_wipes

    vc_hpp = (AVX2_128F / "vole_commit.hpp").read_text()
    vc_inc = (AVX2_128F / "vole_commit.inc").read_text()
    vec_inc = (AVX2_128F / "vector_com.inc").read_text()
    checks["source_24_avx2_aarch64_heap_frees_unwiped"] = (
        VOLE_COMMIT_DTOR_OLD in vc_hpp
        and "free(leaves);" in vc_inc
        and "free(hashed_leaves);" in vc_inc
        and "free(tree);" in vec_inc
    )

    ref_c = (REF_128F / "faest_128f.c").read_text()
    checks["source_reference_clears_unpacked_sk_with_explicit_bzero"] = (
        "faest_128f_clear_unpacked_private_key(&unpacked_sk);" in ref_c
        and "faest_explicit_bzero(key, sizeof(*key));" in ref_c
    )
    return checks, hashes


def compile_many(jobs: list[tuple[list[str], Path]]) -> None:
    def one(job):
        cmd, _ = job
        res = run(cmd, timeout=TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"compile failed: {' '.join(cmd[-4:])}\n{res.stderr[-1500:]}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(one, jobs))


def build_avx2(gcc: str, gxx: str, src_dir: Path, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    drv = out_dir / "avx2_driver.c"
    drv.write_text(AVX2_DRIVER_C)
    arch = ["-O2", "-march=haswell", "-maes", "-mpclmul", "-DNDEBUG"]
    cpp = [f"-I{src_dir}", f"-I{src_dir / 'sha3'}", "-DHAVE_OPENSSL"]

    cxx_names = (
        "api.cpp", "aes.cpp", "crt_constants_128f.cpp",
        "polynomials_constants.cpp", "vector_com.cpp",
    )
    jobs: list[tuple[list[str], Path]] = []
    for name in cxx_names:
        s = src_dir / name
        obj = out_dir / f"cxx_{s.stem}.o"
        jobs.append(([gxx, *arch, "-std=c++23", *cpp, "-c", str(s), "-o", str(obj)], obj))
    for s in [src_dir / "randomness_randombytes.c", drv, *sorted((src_dir / "sha3").glob("*.c"))]:
        obj = out_dir / f"c_{s.stem}.o"
        jobs.append(([gcc, *arch, "-std=gnu2x", *cpp, "-c", str(s), "-o", str(obj)], obj))
    for s in sorted((src_dir / "sha3").glob("*.s")):
        obj = out_dir / f"s_{s.stem}.o"
        jobs.append(([gcc, "-c", str(s), "-o", str(obj)], obj))
    compile_many(jobs)

    exe = out_dir / "avx2_witness"
    link = run(
        [gxx, *[str(obj) for _, obj in jobs], "-o", str(exe), "-no-pie", "-pthread", "-lcrypto"],
        timeout=TIMEOUT,
    )
    if link.returncode != 0:
        raise RuntimeError(f"AVX2 link failed:\n{link.stderr[-1500:]}")
    return exe


def build_reference(gcc: str, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    drv = out_dir / "ref_driver.c"
    drv.write_text(REF_DRIVER_C)
    flags = [
        "-O2", "-std=gnu11",
        f"-I{REF_128F}", f"-I{REF_128F / 'sha3'}",
        "-DNDEBUG", "-DHAVE_OPENSSL", "-DFAEST_EXPORT=", "-DHAVE_RANDOMBYTES",
    ]
    sources = [*sorted(REF_128F.glob("*.c")), *sorted((REF_128F / "sha3").glob("*.c")), drv]
    jobs = []
    for s in sources:
        obj = out_dir / f"{s.parent.name}_{s.stem}.o"
        jobs.append(([gcc, *flags, "-c", str(s), "-o", str(obj)], obj))
    compile_many(jobs)

    exe = out_dir / "ref_witness"
    link = run(
        [gcc, *[str(obj) for _, obj in jobs], "-o", str(exe), "-pthread", "-lcrypto"],
        timeout=TIMEOUT,
    )
    if link.returncode != 0:
        raise RuntimeError(f"Reference link failed:\n{link.stderr[-1500:]}")
    return exe


def make_repaired_avx2_tree(dst: Path) -> Path:
    shutil.copytree(AVX2_128F, dst)
    api_p = dst / "api.hpp"
    api_txt = api_p.read_text()
    if API_HPP_OLD not in api_txt:
        raise RuntimeError("expected api.hpp snippet missing")
    api_p.write_text(api_txt.replace(API_HPP_OLD, API_HPP_NEW, 1))

    inc_p = dst / "faest.inc"
    inc_txt = inc_p.read_text()
    if FAEST_INC_OLD_1 not in inc_txt or FAEST_INC_OLD_2 not in inc_txt:
        raise RuntimeError("expected faest.inc snippet missing")
    inc_p.write_text(
        inc_txt
        .replace(FAEST_INC_OLD_1, FAEST_INC_NEW_1, 1)
        .replace(FAEST_INC_OLD_2, FAEST_INC_NEW_2, 1)
    )

    keys_p = dst / "faest_keys.inc"
    keys_txt = keys_p.read_text()
    if FAEST_KEYS_OLD not in keys_txt or FAEST_KEYS_UNPACK_OLD not in keys_txt:
        raise RuntimeError("expected faest_keys.inc snippet missing")
    keys_p.write_text(
        keys_txt
        .replace(FAEST_KEYS_OLD, FAEST_KEYS_NEW, 1)
        .replace(FAEST_KEYS_UNPACK_OLD, FAEST_KEYS_UNPACK_NEW)
    )

    vc_p = dst / "vole_commit.hpp"
    vc_txt = vc_p.read_text()
    if VOLE_COMMIT_DTOR_OLD not in vc_txt:
        raise RuntimeError("expected vole_commit.hpp dtor snippet missing")
    vc_p.write_text(vc_txt.replace(VOLE_COMMIT_DTOR_OLD, VOLE_COMMIT_DTOR_NEW, 1))
    return dst


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also write JSON result here")
    args = parser.parse_args()

    result: dict[str, object] = {
        "candidate": CANDIDATE,
        "evidence": (
            "Demonstrates on unmodified AVX2 faest_128f that after crypto_sign "
            "returns (and the caller's sk is zeroed), (1) a 0x5A-prefilled dead "
            "pthread stack retains the 16-byte OWF secret key, 176-byte AES-128 "
            "round keys, and extended witness, enabling full key recovery from "
            "public pk + dead-stack bytes and fresh-message forgery; and (2) on "
            "64-bit Linux glibc >= 2.26 with tcache enabled, reclaiming freed "
            "160-byte heap chunks from ~vole_commit_data() recovers "
            "vole_commit_data::u_ XOR public sig.d (witness[16..55] "
            "key-schedule words), inverts AES-128 to the exact signing key, and "
            "forges a fresh message. Reference faest_128f wipes unpacked_sk on "
            "the stack (0 witness matches), and a repaired temporary AVX2 copy "
            "adding explicit_bzero wipes on stack locals and ~vole_commit_data() "
            "leaves 0 stack matches, 0 heap matches, and 0 recoveries."
        ),
        "checks": {},
        "measurements": {},
        "source_sha256": {},
    }
    started = time.monotonic()
    try:
        libc_info = require_linux_64bit_glibc_tcache()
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
        measurements["libc"] = libc_info

        with tempfile.TemporaryDirectory(prefix="faest_8_") as td:
            tmp = Path(td)
            (tmp / "op.c").write_text(OPENSSL_PROBE_C)
            if run([gcc, str(tmp / "op.c"), "-o", str(tmp / "op"), "-lcrypto"]).returncode != 0:
                raise Skip("OpenSSL headers or libcrypto unavailable")
            (tmp / "cx.cpp").write_text(CXX23_PROBE)
            if run([gxx, "-std=c++23", "-Werror", "-c", str(tmp / "cx.cpp"),
                    "-o", str(tmp / "cx.o")]).returncode != 0:
                raise Skip("g++ does not support -std=c++23")

            exe_avx2 = build_avx2(gcc, gxx, AVX2_128F, tmp / "build_avx2_unmod")
            res_avx2 = run([str(exe_avx2)], timeout=TIMEOUT)
            if res_avx2.returncode != 0:
                raise RuntimeError(f"unmodified AVX2 witness failed: {res_avx2.stderr}")
            kv_avx2 = parse_kv(res_avx2.stdout)

            res_heap = run([str(exe_avx2), "--heap"], timeout=TIMEOUT)
            if res_heap.returncode != 0:
                raise RuntimeError(f"unmodified AVX2 heap witness failed: {res_heap.stderr}")
            kv_avx2_heap = parse_kv(res_heap.stdout)

            exe_ref = build_reference(gcc, tmp / "build_ref")
            res_ref = run([str(exe_ref)], timeout=TIMEOUT)
            if res_ref.returncode != 0:
                raise RuntimeError(f"reference control failed: {res_ref.stderr}")
            kv_ref = parse_kv(res_ref.stdout)

            repaired_src = make_repaired_avx2_tree(tmp / "avx2_repaired_src")
            exe_fix = build_avx2(gcc, gxx, repaired_src, tmp / "build_avx2_repaired")
            res_fix = run([str(exe_fix)], timeout=TIMEOUT)
            if res_fix.returncode != 0:
                raise RuntimeError(f"repaired AVX2 control failed: {res_fix.stderr}")
            kv_fix = parse_kv(res_fix.stdout)

            res_fix_heap = run([str(exe_fix), "--heap"], timeout=TIMEOUT)
            if res_fix_heap.returncode != 0:
                raise RuntimeError(f"repaired AVX2 heap control failed: {res_fix_heap.stderr}")
            kv_fix_heap = parse_kv(res_fix_heap.stdout)

        checks["control_prefilled_stack_has_zero_matches"] = (
            kv_avx2.get("pre_key_matches") == "0"
            and kv_avx2.get("pre_rk176_matches") == "0"
            and kv_avx2.get("pre_wit56_matches") == "0"
        )
        checks["unmodified_avx2_dead_stack_retains_key_roundkeys_witness"] = (
            kv_avx2.get("sign1_rc") == "0"
            and kv_avx2.get("open1_rc") == "0"
            and int(kv_avx2.get("post_key_matches", "0")) >= 1
            and int(kv_avx2.get("post_rk176_matches", "0")) >= 1
            and int(kv_avx2.get("post_wit56_matches", "0")) >= 1
        )
        checks["unmodified_avx2_dead_stack_recovers_signing_key_and_forges"] = (
            kv_avx2.get("recovered_from_pk_and_stack") == "1"
            and kv_avx2.get("forge_sign_rc") == "0"
            and kv_avx2.get("forge_open_rc") == "0"
            and kv_avx2.get("forge_msg_ok") == "1"
        )
        checks["control_reference_wipes_unpacked_sk_witness"] = (
            kv_ref.get("ref_sign_rc") == "0"
            and kv_ref.get("ref_verify_rc") == "0"
            and kv_ref.get("ref_full_witness_matches") == "0"
            and kv_ref.get("ref_tail_witness_matches") == "0"
        )
        checks["control_repaired_avx2_wipes_dead_stack_and_matches_signature"] = (
            kv_fix.get("sign1_rc") == "0"
            and kv_fix.get("open1_rc") == "0"
            and kv_fix.get("sig_sha256") == kv_avx2.get("sig_sha256")
            and kv_fix.get("post_key_matches") == "0"
            and kv_fix.get("post_rk176_matches") == "0"
            and kv_fix.get("post_wit56_matches") == "0"
            and kv_fix.get("recovered_from_pk_and_stack") == "0"
        )
        checks["unmodified_avx2_heap_u_recovers_signing_key_and_forges"] = (
            kv_avx2_heap.get("heap_sign1_rc") == "0"
            and kv_avx2_heap.get("heap_open1_rc") == "0"
            and int(kv_avx2_heap.get("heap_u_wit40_matches", "0")) >= 1
            and kv_avx2_heap.get("heap_u_recovered") == "1"
            and kv_avx2_heap.get("heap_u_exact_match") == "1"
            and kv_avx2_heap.get("heap_forge_sign_rc") == "0"
            and kv_avx2_heap.get("heap_forge_open_rc") == "0"
            and kv_avx2_heap.get("heap_forge_msg_ok") == "1"
        )
        checks["control_repaired_avx2_wipes_heap_u_and_matches_signature"] = (
            kv_fix_heap.get("heap_sign1_rc") == "0"
            and kv_fix_heap.get("heap_open1_rc") == "0"
            and kv_fix_heap.get("heap_sig_sha256") == kv_avx2_heap.get("heap_sig_sha256")
            and kv_fix_heap.get("heap_u_wit40_matches") == "0"
            and kv_fix_heap.get("heap_u_recovered") == "0"
            and int(kv_fix_heap.get("heap_zeroed_chunks_tail", "0")) >= 3
        )
        measurements["unmodified_avx2_heap"] = {
            k: (v if k == "heap_sig_sha256" else int(v)) for k, v in kv_avx2_heap.items()
        }
        measurements["repaired_avx2_heap_control"] = {
            k: (v if k == "heap_sig_sha256" else int(v)) for k, v in kv_fix_heap.items()
        }

        measurements["unmodified_avx2"] = {
            k: (v if k == "sig_sha256" else int(v)) for k, v in kv_avx2.items()
        }
        measurements["reference_control"] = {k: int(v) for k, v in kv_ref.items()}
        measurements["repaired_avx2_control"] = {
            k: (v if k == "sig_sha256" else int(v)) for k, v in kv_fix.items()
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
