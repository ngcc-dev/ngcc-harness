#!/usr/bin/env python3
"""Reproduce SDitH-20: host-endian 64-bit PoW counter truncation in an
explicitly little-endian C package (simulated), latent reference/AVX2 grinder
carry divergence, direct-call release alignment crashes, and scratch-arena
accounting slack. Public sdith_sign/crypto_sign key-validation, aliasing, and
PoW-abort findings are tested separately in SDitH/reproduce_sdith_21.py.

Checks performed without modifying SDitH/submission/:
  1. 24-directory source pinning across all 12 Reference_Implementation and 12
     Optimized_Implementation directories (src/sdith_prng.c,
     src/sdith_signature.c, src/sdith_signature.h, src/vole_to_piop.c,
     src/piop_circuit.c, src/vole_expansion.c, src/gf256.c,
     src/sdith_arithmetic.h, src/vole_private.h, and src/commons.h; plus
     Optimized src/sdith_prng_avx2.c, src/vole_parameters_avx2.c,
     src/gf256_avx2.c, and src/gf128_avx2.c across all 12 Optimized
     directories) and line-exact verification of all four items.
  2. Item 1 — Host-endian 4-byte &ctr absorption/serialization of uint64_t on
     64-bit big-endian platforms:
       - Verifies all 12 scalar PoW grinder/verifier sites in src/sdith_prng.c
         (:364,:390,:441,:467,:520,:546 cipher; :582,:605,:640,:663,:698,:721
         SHAKE), the 4-way tail (:761), AVX2 4-way dispatch in
         src/vole_parameters_avx2.c (:27,:69,:111 dispatching uint32_t-based
         proofow_grind_w_shake_cat{1,3,5}_4way while :28,:70,:112 still
         dispatch scalar proofow_verify_w_shake_cat{1,3,5}), and wire
         serialization in src/sdith_signature.c (:498,:631).
       - Executes only a 64-bit big-endian uint64_t layout simulation on a
         little-endian cat1_fast host in a temporary directory (no big-endian
         hardware or end-to-end submitted-API run), confirming that reading the first 4 bytes of
         a big-endian uint64_t ctr < 2^32 feeds constant 00 00 00 00 on every
         grinding iteration (0 distinct XOF outputs across 4,096 counters, so
         grinding is counter-independent) and loads wire proofow_ctr_reveal
         into the upper 32 bits in sdith_verify (rejecting valid standard
         signatures whenever ctr != 0), whereas explicit little-endian 4-byte
         encoding restores 100% cross-endian agreement.
  3. Item 2 — Latent Reference vs AVX2 cipher-grinder s->p[0].v64[0] carry
     mutation at ctr = 2^32 - 1:
       - Calls proofow_grind_w_cipher_cat1_ref on cat1_fast_cipherpow starting
         at ctr = 0xFFFFFFFF, proving ++s->p[0].v64[0] carries +1 into bit 32
         (preserved across subsequent calls by MASK_ELL_HI), shifting the next
         winning counter from 447 to 371 and causing 13 / 4,096
         proofow_verify_w mismatches vs fresh / repaired state (and vs
         proofow_grind_w_cipher_cat1_avx on AVX2-capable x86-64 hosts).
  4. Item 3 — Direct-call echelon_pow2 misaligned-buffer SIGSEGV in Release
     (-O3 -DNDEBUG) builds & #ifndef NDEBUG CREQUIRE_ALIGNMENT:
       - Runs forked-child -O3 -DNDEBUG direct calls on gf256_echelon_pow2_ref
         (and gf256_echelon_pow2_avx / gf128_echelon_pow2_avx when the host CPU
         supports AVX2) across byte offsets {0, 8, 16, 24}, demonstrating
         SIGSEGV at offsets {8, 24} in Reference and {8, 16, 24} in AVX2
         gf256_echelon_pow2_avx (offset-16 Reference-vs-AVX2 divergence), while
         confirming internal piop_circuit.c callers pass honest cat5_short
         keygen/sign/verify cleanly.
  5. Item 4 — tmp_bytes_reserve_local_var_aligned general alignment under-count
     & three minor defensive observations:
       - Demonstrates the synthetic two-1-byte-32-aligned-variable overrun
         (33 B declared vs 64 B consumed at base == 1 mod 32, +31 B overrun).
       - Sweeps all 12 shipped parameter sets x 3 entry points x 32 base
         alignments (1,152 combinations), confirming 0 overruns (every set
         clears by 1 B at worst-case alignment; Cat-I sdith_verify 2-variable
         prologue declares 96 B vs 95 B consumed at base == 1 mod 32), plus 96
         live canary-guarded keygen/sign/verify runs on cat1_fast across all 32
         offsets with 0 canary bytes touched, and verifies Cat-V scalar hash
         PoW rate-agnostic xof_finalize_and_output_shake128 equivalence.

Public sdith_sign/crypto_sign secret-key validation, direct buffer aliasing,
and PoW-exhaustion abort() behaviors are split into SDitH-21
(SDitH/reproduce_sdith_21.py). Item 4's 1,152 arena cases are a macro/model
sweep, supplemented by 96 live cat1_fast canary runs.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (non-POSIX/non-64-bit host or missing C compiler).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"

CANDIDATE = "SDitH-20"
JOBS = min(16, os.cpu_count() or 8)

SETS = (
    "cat1_fast", "cat1_fast_cipherpow", "cat1_short", "cat1_short_cipherpow",
    "cat3_fast", "cat3_fast_cipherpow", "cat3_short", "cat3_short_cipherpow",
    "cat5_fast", "cat5_fast_cipherpow", "cat5_short", "cat5_short_cipherpow",
)

PINNED_24 = {
    "src/sdith_prng.c":
        "aa8b9d804759c70cf2f26391daa02b6a97e8c235b81af208cd6c86e473758322",
    "src/sdith_signature.c":
        "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec",
    "src/sdith_signature.h":
        "354dc7cbe6c13feeaef2ca39e34b692b27b159f356d29054395b8432ffe96acc",
    "src/vole_to_piop.c":
        "ef6ef1a00c737a650efb863f0a8a1060db8fa711779a87bc3bbb4057a26d8490",
    "src/piop_circuit.c":
        "7c3ede763f8556b7c9eedb1ea7908867945227a1fb1c2ad1a00c61468009c729",
    "src/vole_expansion.c":
        "b863e22da0eade81b8184425d9b658fe4afc6dd890766a184ce2d7dfdc33b1f3",
    "src/gf256.c":
        "562dcaecf312e4c65476cb6add3b25d0f5b8a73e9d6cac8c96a5eb3800a87f35",
    "src/sdith_arithmetic.h":
        "bca7e057a370b6232677f3ac839d1e02a61145b6d39de549265b0ce90023a7a3",
    "src/vole_private.h":
        "8ea8c3dbbe115f68623143ca50dc7d7631a2fa3d74ae00c14620ce63cb500c84",
    "src/commons.h":
        "6931cc07a733072f951d69b65ab789b3682f7b8c31078a68e15dc820f5b80292",
    "src/gf192.c":
        "b26482ff6690419ab12755f9843706560c2ff1c05a955967608aaa876cd62b47",
    "src/sdith_prng_private.h":
        "3851e87a718a0c8f40d35d0f24e7add13632bc8398cef9e4ed4f03aee3b19ddc",
    "src/rsd.c":
        "82241402285599d2ad7e516819e6c7eca5a631b90dfd6bf455c8a22d2ea56ceb",
}

PINNED_REF12 = {
    "lib/aes/CMakeLists.txt":
        "cc2e50e1f72bcd3a1a8d7b9cbf23814f84de75852dfdc441e95a2d215f02361d",
}

PINNED_OPT12 = {
    "src/sdith_prng_avx2.c":
        "100a286b3254a8c05fccd26c25ccea725b1e064cd21d99ba61140dfecd1049dd",
    "src/vole_parameters_avx2.c":
        "4ca2e1a909cef6dfcf51e86d8da02b999be69c6d3425fa1b93a6c3494ec1f657",
    "src/gf256_avx2.c":
        "24945cd20debfc48f0c4be1c6b121834ef6972fe22e41024f103201fd2420ec0",
    "src/gf128_avx2.c":
        "776e2424e1257083726f276c17e89d450cca4b158357b8868f42338573baaa4a",
}


class CheckFailure(RuntimeError):
    """Raised when any PASS gate fails (active under PYTHONOPTIMIZE=1)."""


class SkipRun(RuntimeError):
    """Raised when required host prerequisites are unavailable."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_source_pins() -> dict[str, object]:
    """Pin all 24 Reference/Optimized directories and verify line-exact anchors."""
    require(REF_ROOT.is_dir() and OPT_ROOT.is_dir(), "missing SDitH submission directories")
    checked_hashes = 0
    for tree_name, root in (("Reference_Implementation", REF_ROOT), ("Optimized_Implementation", OPT_ROOT)):
        for s in SETS:
            base = root / s
            require(base.is_dir(), f"missing {tree_name}/{s}")
            for rel, expected in PINNED_24.items():
                actual = sha256_file(base / rel)
                require(actual == expected, f"{tree_name}/{s}/{rel} SHA-256 mismatch")
                checked_hashes += 1

    for s in SETS:
        for rel, expected in PINNED_REF12.items():
            actual = sha256_file(REF_ROOT / s / rel)
            require(actual == expected, f"Reference_Implementation/{s}/{rel} SHA-256 mismatch")
            checked_hashes += 1
        for rel, expected in PINNED_OPT12.items():
            actual = sha256_file(OPT_ROOT / s / rel)
            require(actual == expected, f"Optimized_Implementation/{s}/{rel} SHA-256 mismatch")
            checked_hashes += 1

    ref1 = REF_ROOT / "cat1_fast"
    opt1 = OPT_ROOT / "cat1_fast"

    # Primary little-endian build/source anchors
    aes_cmake = (ref1 / "lib/aes/CMakeLists.txt").read_text(encoding="utf-8")
    require(
        "aes_ansi_ref.c is the original big-endian public reference implementation" in aes_cmake
        and "deliberately not compiled" in aes_cmake
        and "aes_ansi_littleendian_ref.c" in aes_cmake,
        "lib/aes/CMakeLists.txt primary little-endian anchor mismatch",
    )
    gf192_txt = (ref1 / "src/gf192.c").read_text(encoding="utf-8")
    require("little-endian v64[3]" in gf192_txt, "src/gf192.c little-endian anchor mismatch")
    prng_priv_txt = (ref1 / "src/sdith_prng_private.h").read_text(encoding="utf-8")
    require("aes128 little endian counter" in prng_priv_txt, "src/sdith_prng_private.h little-endian anchor mismatch")
    rsd_txt = (ref1 / "src/rsd.c").read_text(encoding="utf-8")
    require("read as little-endian uint32s" in rsd_txt, "src/rsd.c little-endian anchor mismatch")

    prng = (ref1 / "src/sdith_prng.c").read_text(encoding="utf-8").splitlines()
    # Item 1: 12 scalar PoW &ctr sites + 4-way ctr32 vs :761 tail
    for ln in (364, 390, 441, 467, 520, 546):
        require("&ctr, PROOFOW_CTR_REVEALED_BYTES)" in prng[ln - 1], f"sdith_prng.c:{ln} cipher &ctr anchor mismatch")
    for ln in (582, 605, 640, 663, 698, 721):
        require("&ctr, 4)" in prng[ln - 1], f"sdith_prng.c:{ln} shake &ctr anchor mismatch")
    require("uint32_t ctr32[4];" in prng[738], "sdith_prng.c:739 4-way ctr32 anchor mismatch")
    require("xof_seed_##SHAKE(&c, &ctr, 4);" in prng[760], "sdith_prng.c:761 4-way tail &ctr anchor mismatch")

    vp_avx = (opt1 / "src/vole_parameters_avx2.c").read_text(encoding="utf-8").splitlines()
    for ln, fn in ((27, "proofow_grind_w_shake_cat1_4way"), (69, "proofow_grind_w_shake_cat3_4way"), (111, "proofow_grind_w_shake_cat5_4way")):
        require(fn in vp_avx[ln - 1], f"vole_parameters_avx2.c:{ln} 4-way dispatch anchor mismatch")
    for ln, fn in ((28, "proofow_verify_w_shake_cat1"), (70, "proofow_verify_w_shake_cat3"), (112, "proofow_verify_w_shake_cat5")):
        require(fn in vp_avx[ln - 1], f"vole_parameters_avx2.c:{ln} scalar verify dispatch anchor mismatch")

    sig = (ref1 / "src/sdith_signature.c").read_text(encoding="utf-8").splitlines()
    require("memcpy(sign.proofow_ctr_reveal, &pow_ctr, PROOFOW_CTR_REVEALED_BYTES);" in sig[497], "sdith_signature.c:498 anchor mismatch")
    require("memcpy(&proof_of_work_counter, sign.proofow_ctr_reveal, PROOFOW_CTR_REVEALED_BYTES);" in sig[630], "sdith_signature.c:631 anchor mismatch")

    # Item 2: Reference ++s->p[0].v64[0] vs AVX2 const in_pt
    for ln in (371, 448, 527):
        require("++s->p[0].v64[0];" in prng[ln - 1] and "++s->p[1].v64[0];" in prng[ln], f"sdith_prng.c:{ln} ++s->p anchor mismatch")
    prng_avx = (opt1 / "src/sdith_prng_avx2.c").read_text(encoding="utf-8").splitlines()
    require("aes128_proofow_grind_avx2(s->c, &ctr, s->p, s->rk, s->mask_w)" in prng_avx[182], "sdith_prng_avx2.c:183 anchor mismatch")
    require("rijndael256_proofow_grind_avx2(s->c, &ctr, s->p, s->rk, s->mask_w)" in prng_avx[250], "sdith_prng_avx2.c:251 anchor mismatch")
    require("rijndael256_proofow_grind_avx2(s->c, &ctr, s->p, s->rk, s->mask_w)" in prng_avx[318], "sdith_prng_avx2.c:319 anchor mismatch")

    # Item 3: aligned typedefs erased through typedef void flambda_t + #ifndef NDEBUG CREQUIRE_ALIGNMENT
    arith = (ref1 / "src/sdith_arithmetic.h").read_text(encoding="utf-8").splitlines()
    require("aligned(16)" in arith[7] and "aligned(8)" in arith[8] and "aligned(32)" in arith[9], "sdith_arithmetic.h:8-10 aligned typedef anchor mismatch")
    commons = (ref1 / "src/commons.h").read_text(encoding="utf-8").splitlines()
    require("typedef void flambda_t;" in commons[19], "commons.h:20 flambda_t void typedef anchor mismatch")
    vtp = (ref1 / "src/vole_to_piop.c").read_text(encoding="utf-8").splitlines()
    require(vtp[153].strip() == "#ifndef NDEBUG" and vtp[171].strip() == "#ifndef NDEBUG", "vole_to_piop.c #ifndef NDEBUG anchor mismatch")
    for ln in (156, 157, 158, 174, 175):
        require("CREQUIRE_ALIGNMENT(" in vtp[ln - 1], f"vole_to_piop.c:{ln} CREQUIRE_ALIGNMENT anchor mismatch")
    piop = (ref1 / "src/piop_circuit.c").read_text(encoding="utf-8").splitlines()
    for ln in (238, 239, 254):
        require("vole_params->flambda_echelon_pow2(" in piop[ln - 1], f"piop_circuit.c:{ln} internal echelon_pow2 caller anchor mismatch")

    # Item 4: tmp_bytes_reserve_local_var_aligned + 3 minor defensive items
    require("void tmp_bytes_reserve_local_var_aligned(" in piop[546], "piop_circuit.c:547 anchor mismatch")
    vexp = (ref1 / "src/vole_expansion.c").read_text(encoding="utf-8").splitlines()
    require("sibling_nodes_idx[isibling++] =" in vexp[370] and "sibling_nodes_idx[isibling++] =" in vexp[376], "vole_expansion.c:371,377 store anchors mismatch")
    require('CREQUIRE(isibling == topen + 1' in vexp[378], "vole_expansion.c:379 post-store CREQUIRE anchor mismatch")
    for ln in (132, 141, 150):
        require("CASSERT(domain_sep_check(" in prng[ln - 1], f"sdith_prng.c:{ln} CASSERT domain_sep_check anchor mismatch")
    for ln in (699, 722):
        require("xof_finalize_and_output_shake128(&ctx," in prng[ln - 1], f"sdith_prng.c:{ln} Cat-V shake128 finalize anchor mismatch")
    sig_h = (ref1 / "src/sdith_signature.h").read_text(encoding="utf-8").splitlines()
    require("EXPORT void sdith_sign(" in sig_h[101] and "if (!r) abort();" in sig[490], "sdith_sign void/abort anchor mismatch")

    return {
        "pinned_file_checks": checked_hashes,
        "directories_verified": 24,
        "item1_scalar_ctr_sites": 12,
        "item3_ndebug_crequire_alignment_sites": 5,
    }


PROBE_HOST_C = r"""
#include <stdint.h>
#include <stdio.h>

int main(void) {
  if (sizeof(size_t) != 8) return 77;
  int avx2_ok = 0;
  int x86_64_host = 0;
#if defined(__x86_64__)
  x86_64_host = 1;
  if (__builtin_cpu_supports("avx2") && __builtin_cpu_supports("aes") &&
      __builtin_cpu_supports("pclmul") && __builtin_cpu_supports("sse2")) {
    avx2_ok = 1;
  }
#endif
  printf("{\"x86_64\":%d,\"avx2\":%d}\n", x86_64_host, avx2_ok);
  return 0;
}
"""

BIG_ENDIAN_SIM_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vole_private.h"
#include "sdith_prng_private.h"
#include "sdith_signature.h"

/* Simulate 64-bit big-endian memory representation of uint64_t ctr:
 * On a 64-bit big-endian machine, storing uint64_t ctr < 2^32 in memory places
 * [00, 00, 00, 00, b3, b2, b1, b0], so reading 4 bytes at &ctr reads the high
 * 32 bits (00 00 00 00), and memcpy(&uint64_var, wire4, 4) writes wire4 into
 * the high 32 bits of uint64_var. On a little-endian host, bswap64(val) places
 * the exact big-endian byte sequence at &be_mem. */
static inline uint64_t to_be64_mem(uint64_t v) { return __builtin_bswap64(v); }
static inline uint64_t from_be64_mem(uint64_t m) { return __builtin_bswap64(m); }

int main(void) {
  const signature_parameters* p = &CAT1_FAST_PARAMETERS;
  uint64_t pk_bytes = sdith_public_key_bytes(p);
  uint64_t sk_bytes = sdith_secret_key_bytes(p);
  uint64_t sig_bytes = sdith_signature_bytes(p);
  uint8_t* pk = malloc(pk_bytes);
  uint8_t* sk = malloc(sk_bytes);
  uint8_t* sig = malloc(sig_bytes);
  uint8_t* tmp = malloc(sdith_signature_tmp_bytes(p) + sdith_verify_tmp_bytes(p));
  uint8_t k_ent[64], s_ent[64];
  for (int i = 0; i < 64; i++) {
    k_ent[i] = (uint8_t)(0x11 + 3 * i);
    s_ent[i] = (uint8_t)(0xA0 + 5 * i);
  }
  const uint8_t msg[5] = {'B', 'E', '_', '6', '4'};

  sdith_keygen(p, sk, pk, k_ent, tmp);
  sdith_sign(p, sig, msg, sizeof(msg), sk, s_ent, tmp);
  uint8_t le_verify_ok = sdith_verify(p, sig, msg, sizeof(msg), pk, tmp);

  /* Extract the standard little-endian winning counter from the last 4 bytes of sig */
  uint32_t wire_ctr_le = 0;
  memcpy(&wire_ctr_le, sig + sig_bytes - 4, 4);
  const uint8_t* h_piop = sig + sig_bytes - 4 - 32;

  /* 1. Big-endian grinder invariance across 4,096 counters on a seed where ctr=0 fails PoW */
  uint8_t h_fail0[32];
  memset(h_fail0, 0x42, sizeof(h_fail0));
  /* Adjust h_fail0[0] until ctr == 0 fails the 4-bit PoW check */
  struct proofow_shake_cat1_t st;
  uint8_t d0[32];
  for (int tweak = 0; tweak < 256; tweak++) {
    h_fail0[0] = (uint8_t)tweak;
    proofow_init_shake_cat1((proofow_ctx_t*)&st, p->lambda, p->kappa, p->tau, p->proofow_w, h_fail0);
    if (!proofow_verify_w_shake_cat1((proofow_ctx_t*)&st, d0, 0)) break;
  }

  uint8_t ref_digest[32];
  int distinct_from_ctr0 = 0;
  int be_grind_hits_4096 = 0;
  for (uint64_t ctr = 0; ctr < 4096; ctr++) {
    uint64_t ctr_be_mem = to_be64_mem(ctr);
    xof_ctx ctx __attribute__((aligned(16)));
    xof_init_and_seed_shake128(&ctx, st.h_piop, 32);
    xof_seed_shake128(&ctx, &ctr_be_mem, 4); /* reads first 4 bytes of 64-bit BE uint64_t */
    uint8_t out[32] = {0};
    xof_finalize_and_output_shake128(&ctx, out, st.delta0_and_vgrind_bytes);
    if (ctr == 0) {
      memcpy(ref_digest, out, sizeof(ref_digest));
    } else if (memcmp(ref_digest, out, st.delta0_and_vgrind_bytes) != 0) {
      distinct_from_ctr0++;
    }
    if (extract_kappabit_uint(st.w, st.kappa_tau, out) == 0) be_grind_hits_4096++;
  }

  /* 2. Big-endian verifier deserialization + verification on the valid standard signature */
  uint64_t be_loaded_mem = 0;
  memcpy(&be_loaded_mem, sig + sig_bytes - 4, 4); /* writes into first 4 bytes in memory */
  uint64_t be_loaded_val = from_be64_mem(be_loaded_mem); /* == ((uint64_t)bswap32(wire_ctr_le)) << 32 */
  /* And inside proofow_verify_w_shake_cat1 on BE64, xof_seed(&ctx, &ctr, 4) reads the first 4 bytes of ctr in memory,
   * which for be_loaded_val reproduces wire_ctr_le ONLY in SHAKE PoW if nobody inspects ctr numerically,
   * EXCEPT in cipher PoW where `s->p[0].v64[0] = (s->p[0].v64[0] & MASK_ELL_HI) | ctr` ORs the upper 32 bits!
   * Even in SHAKE PoW, when a BE64 signer grinds (absorbing 00 00 00 00) and writes `&pow_ctr` (00 00 00 00) to wire,
   * any winning ctr > 0 is truncated to 00 00 00 00 on the wire! Test cipher PoW cat1_fast_cipherpow directly too: */
  const signature_parameters* pc = &CAT1_FAST_CIPHERPOW_PARAMETERS;
  uint64_t sigc_bytes = sdith_signature_bytes(pc);
  uint8_t* pkc = malloc(sdith_public_key_bytes(pc));
  uint8_t* skc = malloc(sdith_secret_key_bytes(pc));
  uint8_t* sigc = malloc(sigc_bytes);
  sdith_keygen(pc, skc, pkc, k_ent, tmp);
  sdith_sign(pc, sigc, msg, sizeof(msg), skc, s_ent, tmp);
  uint8_t lec_verify_ok = sdith_verify(pc, sigc, msg, sizeof(msg), pkc, tmp);
  uint32_t wire_ctrc_le = 0;
  memcpy(&wire_ctrc_le, sigc + sigc_bytes - 4, 4);
  const uint8_t* h_piopc = sigc + sigc_bytes - 4 - 32;

  /* Simulate BE64 cipher PoW verify on the valid standard cat1_fast_cipherpow signature: */
  uint64_t bec_mem = 0;
  memcpy(&bec_mem, sigc + sigc_bytes - 4, 4);
  uint64_t bec_val = from_be64_mem(bec_mem);
  struct proofow_state128_t stc __attribute__((aligned(32)));
  proofow_init_cipher_cat1_ref((proofow_ctx_t*)&stc, pc->lambda, pc->kappa, pc->tau, pc->proofow_w, h_piopc);
  /* On BE64, s->p[0].v64[0] = (s->p[0].v64[0] & MASK_ELL_HI) | bec_val overwrites the upper 32 bits and leaves low 32 bits 0! */
  int bec_cipher_verify_ok = proofow_verify_w_cipher_cat1_ref((proofow_ctx_t*)&stc, d0, bec_val);

  /* Repaired explicit 4-byte little-endian decode + absorb agrees identically */
  uint8_t fixed_d0_shake[32] = {0}, orig_d0_shake[32] = {0};
  proofow_init_shake_cat1((proofow_ctx_t*)&st, p->lambda, p->kappa, p->tau, p->proofow_w, h_piop);
  int orig_shake_ok = proofow_verify_w_shake_cat1((proofow_ctx_t*)&st, orig_d0_shake, wire_ctr_le);
  const uint8_t* wire4 = sig + sig_bytes - 4;
  uint32_t decoded_le = (uint32_t)wire4[0] | ((uint32_t)wire4[1] << 8) |
                        ((uint32_t)wire4[2] << 16) | ((uint32_t)wire4[3] << 24);
  uint8_t absorb_le[4] = {
    (uint8_t)(decoded_le & 0xffu), (uint8_t)((decoded_le >> 8) & 0xffu),
    (uint8_t)((decoded_le >> 16) & 0xffu), (uint8_t)((decoded_le >> 24) & 0xffu)
  };
  xof_ctx fctx __attribute__((aligned(16)));
  xof_init_and_seed_shake128(&fctx, st.h_piop, 32);
  xof_seed_shake128(&fctx, absorb_le, 4);
  uint8_t fbuf[32] = {0};
  xof_finalize_and_output_shake128(&fctx, fbuf, st.delta0_and_vgrind_bytes);
  int fixed_shake_ok = (extract_kappabit_uint(st.w, st.kappa_tau, fbuf) == 0);
  memcpy(fixed_d0_shake, fbuf, st.delta0_out_bytes);
  int repaired_matches_le = (orig_shake_ok == 1 && fixed_shake_ok == 1 &&
                             decoded_le == wire_ctr_le &&
                             memcmp(orig_d0_shake, fixed_d0_shake, st.delta0_out_bytes) == 0);

  printf("{\"le_verify_ok\":%u,\"wire_ctr_le\":%u,\"distinct_from_ctr0_in_4096\":%d,"
         "\"be_grind_hits_4096\":%d,\"be_loaded_upper_nonzero\":%d,"
         "\"lec_cipher_verify_ok\":%u,\"wire_ctrc_le\":%u,\"bec_cipher_verify_ok\":%d,"
         "\"repaired_matches_le\":%d}\n",
         (unsigned)le_verify_ok, wire_ctr_le, distinct_from_ctr0,
         be_grind_hits_4096, (be_loaded_val >> 32) != 0 ? 1 : 0,
         (unsigned)lec_verify_ok, wire_ctrc_le, bec_cipher_verify_ok,
         repaired_matches_le);

  free(sigc); free(skc); free(pkc);
  free(tmp); free(sig); free(sk); free(pk);
  return 0;
}
"""

WITNESS_20_C = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "vole_private.h"
#include "sdith_prng_private.h"
#include "sdith_signature.h"

void gf256_echelon_pow2_ref(uint64_t k, gf256* res, const gf256* x, uint64_t x_size, uint64_t x_byte_slice);
#ifdef WITH_AVX2_TARGETS
void gf256_echelon_pow2_avx(uint64_t k, gf256* res, const gf256* x, uint64_t x_size, uint64_t x_byte_slice);
void gf128_echelon_pow2_avx(uint64_t k, gf128* res, const gf128* x, uint64_t x_size, uint64_t x_byte_slice);
#endif
void compute_extended_parameters(extended_parameters_t* res, const signature_parameters* sig_params);

/* Local repaired cipher grinder that masks ctr to 32 bits instead of carrying ++s->p[0].v64[0] into bit 32 */
static int proofow_grind_w_cipher_cat1_ref_repaired(proofow_ctx_t* proofow_state, bitvec_t* delta0_out, uint64_t* ctr_in_out) {
  static const uint64_t MASK_ELL_HI = UINT64_C(-1) << 32;
  static const uint64_t CTR_MAX = UINT64_C(1) << 32;
  static const uint64_t H_PIOP_BYTES = 32;
  struct proofow_state128_t* const s = (struct proofow_state128_t*)proofow_state;
  uint64_t ctr = *ctr_in_out;
  while (ctr < CTR_MAX) {
    s->p[0].v64[0] = (s->p[0].v64[0] & MASK_ELL_HI) | (ctr & UINT64_C(0xFFFFFFFF));
    s->p[1].v64[0] = (s->p[1].v64[0] & MASK_ELL_HI) | (ctr & UINT64_C(0xFFFFFFFF));
    aes128_ctrle_nocarry_1block_ref(s->c[0].v64, s->rk[0], s->p[0].v64);
    aes128_ctrle_nocarry_1block_ref(s->c[1].v64, s->rk[1], s->p[1].v64);
    if (((s->c[0].v64[0] ^ s->c[1].v64[0]) & s->mask_w) == 0) {
      uint8_t ctr_le[4] = {
        (uint8_t)(ctr & 0xffu), (uint8_t)((ctr >> 8) & 0xffu),
        (uint8_t)((ctr >> 16) & 0xffu), (uint8_t)((ctr >> 24) & 0xffu)
      };
      xof_ctx xof;
      xof_init_and_seed_shake128(&xof, &PROOFOW_H1_PREFIX, 1);
      xof_seed_shake128(&xof, s->h_piop, H_PIOP_BYTES);
      xof_seed_shake128(&xof, ctr_le, 4);
      xof_seed_shake128(&xof, s->c, 32);
      xof_finalize_and_output_shake128(&xof, delta0_out, s->delta0_out_bytes);
      *ctr_in_out = ctr;
      return 1;
    }
    ++ctr;
  }
  return 0;
}

static int run_forked_echelon(int which, size_t off) {
  pid_t pid = fork();
  if (pid == 0) {
    uint8_t* raw = NULL;
    if (posix_memalign((void**)&raw, 64, 512) != 0) _exit(99);
    memset(raw, 0x42, 512);
    uint8_t* res = raw + off;
    uint8_t* x = raw + 128 + off;
    if (which == 0) {
      gf256_echelon_pow2_ref(1, (gf256*)res, (const gf256*)x, 4, 32);
    }
#ifdef WITH_AVX2_TARGETS
    else if (which == 1) {
      gf256_echelon_pow2_avx(1, (gf256*)res, (const gf256*)x, 4, 32);
    } else if (which == 2) {
      gf128_echelon_pow2_avx(1, (gf128*)res, (const gf128*)x, 4, 16);
    }
#endif
    volatile uint8_t sink = res[0];
    (void)sink;
    free(raw);
    _exit(0);
  }
  int status = 0;
  waitpid(pid, &status, 0);
  if (WIFSIGNALED(status)) return -WTERMSIG(status);
  return WEXITSTATUS(status);
}

static uint64_t runtime_keygen_used(const extended_parameters_t* par_in, uintptr_t base) {
  extended_parameters_t par = *par_in;
  uint8_t* tmp_space = (uint8_t*)base;
  TMP_SPACE_MAP_ALIGNED(uint32_t*, skey_solution, 4, par.rsd_w * sizeof(uint32_t));
  TMP_SPACE_MAP_ALIGNED(uint8_t*, pkey_full_y, 32, par.rsd_codim_limbs * par.lambda_bytes);
  (void)skey_solution; (void)pkey_full_y;
  uint64_t call_max = rsd_generate_random_instance_tmp_bytes(&par.vole_params, par.rsd_w, par.rsd_n, par.rsd_codim);
  return (uint64_t)((uintptr_t)tmp_space - base) + call_max;
}

static uint64_t runtime_sign_used(const extended_parameters_t* par_in, uintptr_t base) {
  extended_parameters_t par = *par_in;
  uint8_t* tmp_space = (uint8_t*)base;
  TMP_SPACE_MAP_ALIGNED(hash_t*, hash_com, 32, 2 * par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(hash_t*, hash_aux, 32, 2 * par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(hash_t*, hash_lines, 32, 2 * par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(seed_t*, root_seed, 32, par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, u, 32, par.Lslice * par.tau);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, v, 32, par.Lslice * par.lambda);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, v2, 32, par.Lslice * par.lambda);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, rvp_f_cz, 32, par.lambda_bytes * par.degree * 2);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, res_f, 32, par.lambda_bytes * (par.degree + 1));
  TMP_SPACE_MAP_ALIGNED(uint8_t*, mux_f, 32, par.lambda_bytes * (par.degree + 1));
  TMP_SPACE_MAP_ALIGNED(uint8_t*, cz_pub_full, 32, par.lambda_bytes * par.degree);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, inputs_f, 32, par.lambda_bytes * 2 * par.num_inputs_pairs);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, chall_unitary, 32, par.lambda_bytes * par.rsd_w);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, chall_a, 32, par.lambda_bytes * par.rsd_codim_limbs);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, chall_a_H, 32, par.lambda_bytes * par.rsd_n);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, chall_a_y, 32, par.lambda_bytes);
  TMP_SPACE_MAP(uint8_t*, cchk_matrix, par.cchk_matrix_nrows * par.cchk_matrix_ncols >> 3);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, cchk_res_v, 32, par.lambda_bytes * par.cchk_matrix_nrows);
  TMP_SPACE_MAP(uint8_t*, delta0, par.delta0_capacity);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, delta1, 32, par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(uint32_t*, hidden_leaves_idx, 4, par.tau * sizeof(uint32_t));
  TMP_SPACE_MAP_ALIGNED(proofow_ctx_t*, pow_ctx, 32, par.vole_params.bytes_of_proofow_ctx());
  (void)hash_com; (void)hash_aux; (void)hash_lines; (void)root_seed; (void)u; (void)v; (void)v2;
  (void)rvp_f_cz; (void)res_f; (void)mux_f; (void)cz_pub_full; (void)inputs_f; (void)chall_unitary;
  (void)chall_a; (void)chall_a_H; (void)chall_a_y; (void)cchk_matrix; (void)cchk_res_v;
  (void)delta0; (void)delta1; (void)hidden_leaves_idx; (void)pow_ctx;
  uint64_t calls[5] = {
    prover_generate_midsize_grey_vole_from_seeds_bfs_ct_tmp_bytes(&par.vole_params, par.L),
    prover_cst_mux_circuit_ct_ref_tmp_bytes(&par.vole_params, par.mux_depth, par.mux_arities, par.rsd_npw),
    estimate_topen_tmp_bytes(par.tau, par.kappa),
    rsd_public_key_times_challenge_tmp_bytes(&par.vole_params, par.rsd_w, par.rsd_n, par.rsd_codim),
    full_ggm_tree_open_sibling_path_from_root_tmp_bytes(&par.vole_params, par.target_topen)
  };
  uint64_t cmax = 0;
  for (int i = 0; i < 5; i++) if (calls[i] > cmax) cmax = calls[i];
  return (uint64_t)((uintptr_t)tmp_space - base) + cmax;
}

static uint64_t runtime_verify_used(const extended_parameters_t* par_in, uintptr_t base,
                                    uint64_t* out_p2_decl, uint64_t* out_p2_used) {
  extended_parameters_t par = *par_in;
  uint8_t* tmp_space = (uint8_t*)base;
  TMP_SPACE_MAP_ALIGNED(hash_t*, verif_hash_aux, 32, 2 * par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(hash_t*, verif_hash_lines, 32, 2 * par.lambda_bytes);
  if (out_p2_used) *out_p2_used = (uint64_t)((uintptr_t)tmp_space - base);
  if (out_p2_decl) {
    tmp_bytes_comp_t ts;
    tmp_bytes_init(&ts);
    tmp_bytes_reserve_local_var_aligned(&ts, 32, 2 * par.lambda_bytes);
    tmp_bytes_reserve_local_var_aligned(&ts, 32, 2 * par.lambda_bytes);
    *out_p2_decl = ts.max_size;
  }
  TMP_SPACE_MAP_ALIGNED(hash_t*, verif_hash_piop, 32, 2 * par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(uint32_t*, verif_hidden_leaves_idx, 4, par.tau * sizeof(uint32_t));
  TMP_SPACE_MAP(uint8_t*, verif_delta0, par.delta0_capacity);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, verif_delta1, 32, par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, verif_delta2, 32, par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, verif_delta2_dm1, 32, par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, verif_corr, 32, par.Lslice * par.tau);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, q, 32, par.Lslice * par.lambda);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, q2, 32, par.Lslice * par.lambda);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, verif_hash_com, 32, 2 * par.lambda_bytes);
  TMP_SPACE_MAP(uint8_t*, verif_cchk_matrix, par.Lbyte * par.num_cchk_pairs);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, verif_cchk_res_v, 32, par.lambda_bytes * par.num_cchk_pairs);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, inputs_q, 32, par.lambda_bytes * par.num_inputs_pairs);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, verif_chall_unitary, 32, par.lambda_bytes * par.rsd_w);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, verif_chall_a, 32, par.lambda_bytes * par.rsd_codim_limbs);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, verif_chall_a_H, 32, par.lambda_bytes * par.rsd_n);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, verif_chall_a_y, 32, par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, mux_q, 32, par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, res_q, 32, par.lambda_bytes);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, cz_pub_full, 32, par.lambda_bytes * par.degree);
  TMP_SPACE_MAP_ALIGNED(proofow_ctx_t*, pow_ctx, 32, par.vole_params.bytes_of_proofow_ctx());
  (void)verif_hash_aux; (void)verif_hash_lines; (void)verif_hash_piop; (void)verif_hidden_leaves_idx;
  (void)verif_delta0; (void)verif_delta1; (void)verif_delta2; (void)verif_delta2_dm1; (void)verif_corr;
  (void)q; (void)q2; (void)verif_hash_com; (void)verif_cchk_matrix; (void)verif_cchk_res_v;
  (void)inputs_q; (void)verif_chall_unitary; (void)verif_chall_a; (void)verif_chall_a_H;
  (void)verif_chall_a_y; (void)mux_q; (void)res_q; (void)cz_pub_full; (void)pow_ctx;
  uint64_t calls[4] = {
    estimate_topen_tmp_bytes(par.tau, par.kappa),
    verifier_open_midsize_grey_vole_from_seeds_bfs_tmp_bytes(&par.vole_params, par.L, par.target_topen),
    verifier_cst_mux_circuit_ref_tmp_bytes(&par.vole_params, par.mux_depth, par.mux_arities, par.rsd_npw),
    rsd_public_key_times_challenge_tmp_bytes(&par.vole_params, par.rsd_w, par.rsd_n, par.rsd_codim)
  };
  uint64_t cmax = 0;
  for (int i = 0; i < 4; i++) if (calls[i] > cmax) cmax = calls[i];
  return (uint64_t)((uintptr_t)tmp_space - base) + cmax;
}

int main(void) {
  /* Item 2: Reference vs repaired (and AVX2 when enabled) cipherpow carry at ctr = 0xFFFFFFFF */
  const signature_parameters* p = &CAT1_FAST_CIPHERPOW_PARAMETERS;
  uint8_t h_piop[32];
  for (int i = 0; i < 32; i++) h_piop[i] = (uint8_t)(0x30 + i);
  struct proofow_state128_t st_ref __attribute__((aligned(32)));
  struct proofow_state128_t st_rep __attribute__((aligned(32)));
  struct proofow_state128_t st_fresh __attribute__((aligned(32)));

  proofow_init_cipher_cat1_ref((proofow_ctx_t*)&st_ref, p->lambda, p->kappa, p->tau, p->proofow_w, h_piop);
  proofow_init_cipher_cat1_ref((proofow_ctx_t*)&st_rep, p->lambda, p->kappa, p->tau, p->proofow_w, h_piop);
  proofow_init_cipher_cat1_ref((proofow_ctx_t*)&st_fresh, p->lambda, p->kappa, p->tau, p->proofow_w, h_piop);

  uint64_t hi_before = st_ref.p[0].v64[0] >> 32;
  uint8_t d_ref[32] = {0}, d_rep[32] = {0}, d_fresh[32] = {0};
  uint64_t ctr_ref = UINT64_C(0xFFFFFFFF);
  uint64_t ctr_rep = UINT64_C(0xFFFFFFFF);
  int r_ref = proofow_grind_w_cipher_cat1_ref((proofow_ctx_t*)&st_ref, d_ref, &ctr_ref);
  int r_rep = proofow_grind_w_cipher_cat1_ref_repaired((proofow_ctx_t*)&st_rep, d_rep, &ctr_rep);
  uint64_t hi_after_ref = st_ref.p[0].v64[0] >> 32;
  uint64_t hi_after_rep = st_rep.p[0].v64[0] >> 32;

  uint64_t c2_ref = 0, c2_rep = 0, c2_fresh = 0;
  int hit_ref = proofow_grind_w_cipher_cat1_ref((proofow_ctx_t*)&st_ref, d_ref, &c2_ref);
  int hit_rep = proofow_grind_w_cipher_cat1_ref_repaired((proofow_ctx_t*)&st_rep, d_rep, &c2_rep);
  int hit_fresh = proofow_grind_w_cipher_cat1_ref((proofow_ctx_t*)&st_fresh, d_fresh, &c2_fresh);
  int rep_eq_fresh = (hit_rep == hit_fresh && c2_rep == c2_fresh && memcmp(d_rep, d_fresh, 16) == 0);
  int ref_eq_fresh = (hit_ref == hit_fresh && c2_ref == c2_fresh && memcmp(d_ref, d_fresh, 16) == 0);

  int verify_4096_mismatches = 0;
  for (uint64_t c = 0; c < 4096; c++) {
    uint8_t vr[32] = {0}, vf[32] = {0};
    int ok_r = proofow_verify_w_cipher_cat1_ref((proofow_ctx_t*)&st_ref, vr, c);
    int ok_f = proofow_verify_w_cipher_cat1_ref((proofow_ctx_t*)&st_fresh, vf, c);
    if (ok_r != ok_f || (ok_r && memcmp(vr, vf, 16) != 0)) verify_4096_mismatches++;
  }

  int avx_tested = 0;
  int avx_eq_fresh = 0;
  uint64_t hi_after_avx = 0;
  uint64_t c2_avx = 0;
#ifdef WITH_AVX2_TARGETS
  {
    avx_tested = 1;
    struct proofow_state128_t st_avx __attribute__((aligned(32)));
    uint8_t d_avx[32] = {0};
    uint64_t ctr_avx = UINT64_C(0xFFFFFFFF);
    proofow_init_cipher_cat1_avx((proofow_ctx_t*)&st_avx, p->lambda, p->kappa, p->tau, p->proofow_w, h_piop);
    int r_avx = proofow_grind_w_cipher_cat1_avx((proofow_ctx_t*)&st_avx, d_avx, &ctr_avx);
    (void)r_avx;
    hi_after_avx = st_avx.p[0].v64[0] >> 32;
    int hit_avx = proofow_grind_w_cipher_cat1_avx((proofow_ctx_t*)&st_avx, d_avx, &c2_avx);
    avx_eq_fresh = (hit_avx == hit_fresh && c2_avx == c2_fresh && memcmp(d_avx, d_fresh, 16) == 0);
  }
#endif

  /* Item 3: forked-child -O3 -DNDEBUG direct echelon_pow2 calls across {0, 8, 16, 24} */
  size_t offs[4] = {0, 8, 16, 24};
  int ref256_rc[4] = {0};
  int avx256_rc[4] = {0};
  int avx128_rc[4] = {0};
  for (int j = 0; j < 4; j++) {
    ref256_rc[j] = run_forked_echelon(0, offs[j]);
#ifdef WITH_AVX2_TARGETS
    avx256_rc[j] = run_forked_echelon(1, offs[j]);
    avx128_rc[j] = run_forked_echelon(2, offs[j]);
#endif
  }

  /* Confirm internal aligned piop_circuit.c callers pass honest cat5_short keygen/sign/verify cleanly */
  const signature_parameters* p5s = &CAT5_SHORT_PARAMETERS;
  uint8_t* pk5 = malloc(sdith_public_key_bytes(p5s));
  uint8_t* sk5 = malloc(sdith_secret_key_bytes(p5s));
  uint8_t* sig5 = malloc(sdith_signature_bytes(p5s));
  uint64_t t5_max = sdith_signature_tmp_bytes(p5s);
  if (sdith_verify_tmp_bytes(p5s) > t5_max) t5_max = sdith_verify_tmp_bytes(p5s);
  uint8_t* tmp5 = NULL;
  if (posix_memalign((void**)&tmp5, 32, t5_max) != 0) return 2;
  uint8_t ent5[128];
  for (int i = 0; i < 128; i++) ent5[i] = (uint8_t)(0x55 ^ i);
  const uint8_t m5[4] = {'c', 'a', 't', '5'};
  sdith_keygen(p5s, sk5, pk5, ent5, tmp5);
  sdith_sign(p5s, sig5, m5, sizeof(m5), sk5, ent5 + 64, tmp5);
  uint8_t cat5_short_verify_ok = sdith_verify(p5s, sig5, m5, sizeof(m5), pk5, tmp5);
  free(tmp5); free(sig5); free(sk5); free(pk5);

  /* Item 4a: synthetic two 1-byte 32-aligned variables */
  tmp_bytes_comp_t ts;
  tmp_bytes_init(&ts);
  tmp_bytes_reserve_local_var_aligned(&ts, 32, 1);
  tmp_bytes_reserve_local_var_aligned(&ts, 32, 1);
  uintptr_t synth_base = 1;
  uint8_t* tmp_space = (uint8_t*)synth_base;
  TMP_SPACE_MAP_ALIGNED(uint8_t*, sv1, 32, 1);
  TMP_SPACE_MAP_ALIGNED(uint8_t*, sv2, 32, 1);
  (void)sv1; (void)sv2;
  uint64_t synth_declared = ts.max_size;
  uint64_t synth_consumed = (uint64_t)((uintptr_t)tmp_space - synth_base);

  /* Item 4b: sweep all 12 parameter sets x 3 functions x 32 base alignments */
  const signature_parameters* all_sets[12] = {
    &CAT1_FAST_PARAMETERS, &CAT1_FAST_CIPHERPOW_PARAMETERS, &CAT1_SHORT_PARAMETERS, &CAT1_SHORT_CIPHERPOW_PARAMETERS,
    &CAT3_FAST_PARAMETERS, &CAT3_FAST_CIPHERPOW_PARAMETERS, &CAT3_SHORT_PARAMETERS, &CAT3_SHORT_CIPHERPOW_PARAMETERS,
    &CAT5_FAST_PARAMETERS, &CAT5_FAST_CIPHERPOW_PARAMETERS, &CAT5_SHORT_PARAMETERS, &CAT5_SHORT_CIPHERPOW_PARAMETERS,
  };
  int arena_overruns = 0;
  int arena_combos = 0;
  int64_t min_slack = 1000000;
  uint64_t cat1_p2_decl = 0, cat1_p2_used = 0;
  for (int s = 0; s < 12; s++) {
    extended_parameters_t par;
    compute_extended_parameters(&par, all_sets[s]);
    uint64_t dk = sdith_keygen_tmp_bytes(all_sets[s]);
    uint64_t ds = sdith_signature_tmp_bytes(all_sets[s]);
    uint64_t dv = sdith_verify_tmp_bytes(all_sets[s]);
    for (uintptr_t b = 64; b < 96; b++) {
      uint64_t uk = runtime_keygen_used(&par, b);
      uint64_t us = runtime_sign_used(&par, b);
      uint64_t p2d = 0, p2u = 0;
      uint64_t uv = runtime_verify_used(&par, b, &p2d, &p2u);
      if (s == 0 && (b % 32) == 1) { cat1_p2_decl = p2d; cat1_p2_used = p2u; }
      arena_combos += 3;
      if (uk > dk || us > ds || uv > dv) arena_overruns++;
      int64_t sk_sl = (int64_t)dk - (int64_t)uk;
      int64_t ss_sl = (int64_t)ds - (int64_t)us;
      int64_t sv_sl = (int64_t)dv - (int64_t)uv;
      if (sk_sl < min_slack) min_slack = sk_sl;
      if (ss_sl < min_slack) min_slack = ss_sl;
      if (sv_sl < min_slack) min_slack = sv_sl;
    }
  }

  /* Item 4c: 32-offset live canary sweep on cat1_fast keygen, sign, verify (96 calls) */
  const signature_parameters* p1 = &CAT1_FAST_PARAMETERS;
  uint64_t dk1 = sdith_keygen_tmp_bytes(p1);
  uint64_t ds1 = sdith_signature_tmp_bytes(p1);
  uint64_t dv1 = sdith_verify_tmp_bytes(p1);
  uint8_t* raw_arena = NULL;
  if (posix_memalign((void**)&raw_arena, 64, ds1 + 256) != 0) return 3;
  uint8_t* pk1 = malloc(sdith_public_key_bytes(p1));
  uint8_t* sk1 = malloc(sdith_secret_key_bytes(p1));
  uint8_t* sig1 = malloc(sdith_signature_bytes(p1));
  int canary_corruptions = 0;
  for (size_t off = 0; off < 32; off++) {
    memset(raw_arena, 0xCC, ds1 + 256);
    sdith_keygen(p1, sk1, pk1, ent5, raw_arena + off);
    for (size_t g = 0; g < 64; g++) if (raw_arena[off + dk1 + g] != 0xCC) canary_corruptions++;

    memset(raw_arena, 0xCC, ds1 + 256);
    sdith_sign(p1, sig1, m5, sizeof(m5), sk1, ent5 + 32, raw_arena + off);
    for (size_t g = 0; g < 64; g++) if (raw_arena[off + ds1 + g] != 0xCC) canary_corruptions++;

    memset(raw_arena, 0xCC, ds1 + 256);
    uint8_t vok = sdith_verify(p1, sig1, m5, sizeof(m5), pk1, raw_arena + off);
    if (vok != 1) canary_corruptions++;
    for (size_t g = 0; g < 64; g++) if (raw_arena[off + dv1 + g] != 0xCC) canary_corruptions++;
  }
  free(sig1); free(sk1); free(pk1); free(raw_arena);

  /* Item 4d: Cat-V scalar hash PoW xof_finalize_and_output_shake128 vs shake256 equivalence */
  const signature_parameters* p5f = &CAT5_FAST_PARAMETERS;
  struct proofow_shake_cat5_t st5;
  uint8_t h5[64];
  for (int i = 0; i < 64; i++) h5[i] = (uint8_t)(0x77 + i);
  proofow_init_shake_cat5((proofow_ctx_t*)&st5, p5f->lambda, p5f->kappa, p5f->tau, p5f->proofow_w, h5);
  uint64_t ctr5 = 0;
  uint8_t d5_grind[64] = {0};
  int ok5 = proofow_grind_w_shake_cat5((proofow_ctx_t*)&st5, d5_grind, &ctr5);
  xof_ctx c256 __attribute__((aligned(16)));
  xof_init_and_seed_shake256(&c256, st5.h_piop, 64);
  xof_seed_shake256(&c256, &ctr5, 4);
  uint8_t d5_explicit256[64] = {0};
  xof_finalize_and_output_shake256(&c256, d5_explicit256, st5.delta0_and_vgrind_bytes);
  int cat5_shake128_finalize_matches_256 = (
      ok5 == 1 &&
      extract_kappabit_uint(st5.w, st5.kappa_tau, d5_explicit256) == 0 &&
      memcmp(d5_grind, d5_explicit256, st5.delta0_out_bytes) == 0
  );

  printf("{"
         "\"item2\":{\"r_ref\":%d,\"r_rep\":%d,\"hi_before\":%llu,\"hi_after_ref\":%llu,"
         "\"hi_after_rep\":%llu,\"c2_ref\":%llu,\"c2_rep\":%llu,\"c2_fresh\":%llu,"
         "\"rep_eq_fresh\":%d,\"ref_eq_fresh\":%d,\"verify_4096_mismatches\":%d,"
         "\"avx_tested\":%d,\"hi_after_avx\":%llu,\"c2_avx\":%llu,\"avx_eq_fresh\":%d},"
         "\"item3\":{\"gf256_ref\":[%d,%d,%d,%d],\"gf256_avx\":[%d,%d,%d,%d],"
         "\"gf128_avx\":[%d,%d,%d,%d],\"cat5_short_internal_verify_ok\":%u},"
         "\"item4\":{\"synth_declared\":%llu,\"synth_consumed\":%llu,\"synth_overrun\":%lld,"
         "\"arena_combos\":%d,\"arena_overruns\":%d,\"min_slack_bytes\":%lld,"
         "\"cat1_verify_prologue2_declared\":%llu,\"cat1_verify_prologue2_used\":%llu,"
         "\"canary_corruptions_96_runs\":%d,\"cat5_shake128_finalize_matches_256\":%d}"
         "}\n",
         r_ref, r_rep,
         (unsigned long long)hi_before, (unsigned long long)hi_after_ref, (unsigned long long)hi_after_rep,
         (unsigned long long)c2_ref, (unsigned long long)c2_rep, (unsigned long long)c2_fresh,
         rep_eq_fresh, ref_eq_fresh, verify_4096_mismatches,
         avx_tested, (unsigned long long)hi_after_avx, (unsigned long long)c2_avx, avx_eq_fresh,
         ref256_rc[0], ref256_rc[1], ref256_rc[2], ref256_rc[3],
         avx256_rc[0], avx256_rc[1], avx256_rc[2], avx256_rc[3],
         avx128_rc[0], avx128_rc[1], avx128_rc[2], avx128_rc[3],
         (unsigned)cat5_short_verify_ok,
         (unsigned long long)synth_declared, (unsigned long long)synth_consumed,
         (long long)synth_consumed - (long long)synth_declared,
         arena_combos, arena_overruns, (long long)min_slack,
         (unsigned long long)cat1_p2_decl, (unsigned long long)cat1_p2_used,
         canary_corruptions, cat5_shake128_finalize_matches_256);
  return 0;
}
"""


def probe_host(work_dir: Path) -> tuple[str, dict[str, int]]:
    if os.name != "posix" or not hasattr(os, "fork"):
        raise SkipRun("requires POSIX host with fork()")
    if sys.byteorder != "little":
        raise SkipRun("endianness simulation assumes a little-endian 64-bit host")
    cc = shutil.which("gcc") or shutil.which("cc") or ""
    if not cc:
        raise SkipRun("missing host C compiler (gcc/cc)")
    probe_c = work_dir / "probe_host.c"
    probe_exe = work_dir / "probe_host"
    probe_c.write_text(PROBE_HOST_C, encoding="utf-8")
    subprocess.run([cc, "-O2", str(probe_c), "-o", str(probe_exe)], check=True)
    res = subprocess.run([str(probe_exe)], capture_output=True, text=True)
    if res.returncode == 77:
        raise SkipRun("requires 64-bit size_t host")
    require(res.returncode == 0, f"host probe failed: {res.stderr}")
    return cc, json.loads(res.stdout.strip())


def build_and_run_c_witnesses(cc: str, host_caps: dict[str, int], work_dir: Path) -> tuple[dict[str, int], dict[str, object]]:
    """Compile clean-checkout C drivers in a temporary directory and run Items 1-4."""
    use_avx2 = bool(host_caps.get("avx2"))
    src_tree = (OPT_ROOT if use_avx2 else REF_ROOT) / "cat1_fast"
    avx_flags = ["-mavx2", "-maes", "-mpclmul", "-msse2"]

    inc_flags = [
        "-I", str(src_tree / "src"),
        "-I", str(src_tree / "lib/aes"),
        "-I", str(src_tree / "lib/sha3"),
        "-I", str(src_tree / ("lib/sha3/avx2" if use_avx2 else "lib/sha3/opt64")),
    ]
    base_defs = [] if use_avx2 else ["-DONLY_REF_IMPLEMENTATION"]

    jobs: list[tuple[Path, list[str]]] = []
    for f in sorted((src_tree / "src").glob("*.c")):
        fl = avx_flags if (use_avx2 and "avx2" in f.name) else []
        jobs.append((f, fl))

    aes_names = [
        "rijndael256.c", "aes_ansi_littleendian_ref.c",
        "aes128_ctrle_special_ref.c", "rijndael256_ctrle_special_ref.c",
    ]
    if use_avx2:
        aes_names.extend(["rijndael256_avx.c", "aes128_ctrle_special_avx2.c", "rijndael256_ctrle_special_avx2.c"])
    for name in aes_names:
        fl = avx_flags if (use_avx2 and "avx" in name) else []
        jobs.append((src_tree / "lib/aes" / name, fl))

    sha3_names = ["KeccakHash.c", "KeccakSponge.c", "KeccakHashtimes4.c", "KeccakSpongetimes4.c"]
    if use_avx2:
        sha3_names.extend(["avx2/KeccakP-1600-AVX2.s", "avx2/KeccakP-1600-times4-SIMD256.c"])
    else:
        sha3_names.extend(["opt64/KeccakP-1600-opt64.c", "opt64/KeccakP-1600-times4-on1.c"])
    for name in sha3_names:
        fl = avx_flags if (use_avx2 and "SIMD256" in name) else []
        jobs.append((src_tree / "lib/sha3" / name, fl))

    def compile_unit(idx_item: tuple[int, tuple[Path, list[str]]]) -> str:
        idx, (src, fl) = idx_item
        obj = work_dir / f"lib_{idx}_{src.stem}.o"
        subprocess.run(
            [cc, "-O3", "-DNDEBUG", *base_defs, *fl, *inc_flags, "-c", str(src), "-o", str(obj)],
            check=True,
        )
        return str(obj)

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as ex:
        lib_objs = list(ex.map(compile_unit, enumerate(jobs)))

    # Build and run Item 1 big-endian simulation driver
    be_c = work_dir / "be_sim.c"
    be_exe = work_dir / "be_sim"
    be_c.write_text(BIG_ENDIAN_SIM_C, encoding="utf-8")
    subprocess.run([cc, "-O3", "-DNDEBUG", *base_defs, *inc_flags, str(be_c), *lib_objs, "-lm", "-o", str(be_exe)], check=True)
    be_out = json.loads(subprocess.check_output([str(be_exe)], text=True).strip())

    # Build and run Items 2-4 witness driver
    w_c = work_dir / "witness20.c"
    w_exe = work_dir / "witness20"
    w_c.write_text(WITNESS_20_C, encoding="utf-8")
    w_flags = (["-DWITH_AVX2_TARGETS", *avx_flags] if use_avx2 else [])
    subprocess.run([cc, "-O3", "-DNDEBUG", *base_defs, *w_flags, *inc_flags, str(w_c), *lib_objs, "-lm", "-o", str(w_exe)], check=True)
    w_out = json.loads(subprocess.check_output([str(w_exe)], text=True).strip())

    return be_out, w_out


def main() -> int:
    parser = argparse.ArgumentParser(description="Reproduce SDitH-20 portability and internal-helper findings.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary only.")
    args = parser.parse_args()

    t_start = time.time()
    try:
        pins = verify_source_pins()

        # Python check of 64-bit big-endian uint64_t first-4-bytes truncation
        for sample_ctr in (1, 23, 447, 0x12345678, 0xFFFFFFFF):
            require(
                struct.pack(">Q", sample_ctr)[:4] == b"\x00\x00\x00\x00",
                "big-endian uint64_t first 4 bytes check failed",
            )

        with tempfile.TemporaryDirectory(prefix="sdith20_") as tmp:
            work_dir = Path(tmp)
            cc, host_caps = probe_host(work_dir)
            item1, rest = build_and_run_c_witnesses(cc, host_caps, work_dir)

        # PASS gates for Item 1
        require(item1["le_verify_ok"] == 1 and item1["wire_ctr_le"] > 0, f"Item 1 honest LE control failed: {item1}")
        require(
            item1["distinct_from_ctr0_in_4096"] == 0 and item1["be_grind_hits_4096"] == 0,
            f"Item 1 big-endian SHAKE grind was not counter-invariant: {item1}",
        )
        require(
            item1["be_loaded_upper_nonzero"] == 1
            and item1["lec_cipher_verify_ok"] == 1
            and item1["wire_ctrc_le"] > 0
            and item1["bec_cipher_verify_ok"] == 0
            and item1["repaired_matches_le"] == 1,
            f"Item 1 big-endian cipher verify / repair check failed: {item1}",
        )

        # PASS gates for Item 2
        item2 = rest["item2"]
        require(
            item2["r_ref"] == 0
            and item2["r_rep"] == 0
            and item2["hi_after_ref"] == ((item2["hi_before"] + 1) & 0xFFFFFFFF)
            and item2["hi_after_rep"] == item2["hi_before"]
            and item2["rep_eq_fresh"] == 1
            and item2["ref_eq_fresh"] == 0
            and item2["c2_ref"] != item2["c2_fresh"]
            and item2["verify_4096_mismatches"] > 0,
            f"Item 2 cipher-grinder carry witness failed: {item2}",
        )
        if item2["avx_tested"]:
            require(
                item2["hi_after_avx"] == item2["hi_before"]
                and item2["c2_avx"] == item2["c2_fresh"]
                and item2["avx_eq_fresh"] == 1,
                f"Item 2 AVX2 vs Reference carry comparison failed: {item2}",
            )

        # PASS gates for Item 3
        item3 = rest["item3"]
        require(item3["cat5_short_internal_verify_ok"] == 1, "Item 3 internal cat5_short aligned control failed")
        if host_caps.get("x86_64"):
            require(
                item3["gf256_ref"] == [0, -11, 0, -11],
                f"Item 3 gf256_echelon_pow2_ref offset signals unexpected: {item3['gf256_ref']}",
            )
        if item2["avx_tested"]:
            require(
                item3["gf256_avx"] == [0, -11, -11, -11]
                and item3["gf128_avx"] == [0, -11, 0, -11],
                f"Item 3 AVX2 echelon_pow2 offset signals unexpected: {item3}",
            )

        # PASS gates for Item 4
        item4 = rest["item4"]
        require(
            item4["synth_declared"] == 33
            and item4["synth_consumed"] == 64
            and item4["synth_overrun"] == 31
            and item4["arena_combos"] == 1152
            and item4["arena_overruns"] == 0
            and item4["min_slack_bytes"] == 1
            and item4["cat1_verify_prologue2_declared"] == 96
            and item4["cat1_verify_prologue2_used"] == 95
            and item4["canary_corruptions_96_runs"] == 0
            and item4["cat5_shake128_finalize_matches_256"] == 1,
            f"Item 4 arena / defensive checks failed: {item4}",
        )

        summary = {
            "candidate": CANDIDATE,
            "severity": "Informational",
            "classification_status": "Confirmed",
            "status": "PASS",
            "elapsed_seconds": round(time.time() - t_start, 2),
            "host_compiler": Path(cc).name,
            "host_capabilities": host_caps,
            "source_pins": pins,
            "evidence_scope": {
                "item1": "primary CMake/source pins confirm little-endian-only C design; host-endian &ctr hazard verified via byte-layout simulation (no big-endian hardware run)",
                "items2_to_4": "direct-helper, synthetic, and macro/model witnesses; no honest-API failure shown",
                "item4": "1152 macro/model combinations plus 96 live cat1_fast canary runs, not 1152 runtime executions",
                "public_sign_api": "public sdith_sign/crypto_sign key-validation, aliasing, and PoW-abort defects are split into SDitH-21",
            },
            "item1_big_endian_pow_ctr": item1,
            "item2_cipherpow_ctr_carry": item2,
            "item3_echelon_pow2_alignment": item3,
            "item4_arena_and_defensive": item4,
        }
        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            print(f"[{CANDIDATE}] PASS ({summary['elapsed_seconds']:.2f}s)")
            print(json.dumps(summary, indent=2))
        return 0
    except SkipRun as exc:
        print(f"SKIP: {exc}")
        return 77
    except (CheckFailure, subprocess.CalledProcessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
