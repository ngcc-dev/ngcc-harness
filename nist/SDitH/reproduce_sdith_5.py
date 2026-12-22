#!/usr/bin/env python3
"""Reproduce SDitH-5: thirteen places where the SDitH v3.0 code and KATs depart
from the literal specification (interoperability, pseudocode correctness, and
deterministic KAT keypair generation).

Checks (H1-H5 from the 2026-11-15 review; H6-H8 identified in ePrint 2026/3185
by Zhao, Cheng, Zhang, and Sun and verified against the submitted C package;
H9-H12 reported by Bhabani Sankar Das and verified against the submitted C
package; H13 identified in Anthropic crypto-notes (000008-threshold-mpc-in-the-head)
and independently verified against the submitted C package):
  H1  Algorithm 1 l.10-11 witness encoding (drop the last coordinate) against
      the mux convention the code consumes: keys re-encoded per Algorithm 1
      sign but do not verify (cat1_fast, cat3_fast, cat5_fast).
  H2  Delta_inv = psi(istar) printed without phi_Gray in Algorithms 11/12 l.4:
      a build of cat1_fast with the Gray map removed from
      delta1_from_delta0_ref (temporary copy) rejects its own signatures.
  H3  ExpandH as one sequential PRG stream against the code's per-column CTR
      block offsets: H' columns of the cat1_fast code are recomputed with a
      pure-Python AES-128 in counter mode (Algorithm 6).
  H4  ExpandEvaluationChallenge bit layout: the spec layout applied to code
      signatures (cat1_fast, hash grinding) gives vpow = 0 only at rate
      ~2^-w; the code layout holds for every signature. Cipher-grinding
      prefixes 5/6 and the counter-free first XOF are checked in the source.
  H5  Signature field order of Algorithm 3 l.9: hpiop is not after the salt
      but in the tail of the code's signature.
  H6  Uninitialized r_share[e] accumulator in Algorithm 12 l.10-17 (zeroes
      unused r_eval[e] = 0 instead of r_share[e], while l.12 prints seed[e][i]
      and l.16 prints phi_{mu_e}): omitting vole_expansion.c's memset(q, 0, ...)
      rejects 8/8 honest signatures on reused scratch space (unmodified: 8/8).
  H7  BAVC.Open / BAVC.Reconstruct queue and padding guards in Algorithms 8/9:
      testing |queue| >= 2 after Dequeue() without a climb-to-root loop drops
      sibling seeds and omits up to 1,024 opened leaves on valid cat1_fast
      challenges; Algorithm 9 l.12 (|path| < T_open * lambda) rejects 400/400
      zero-padded openings of length T_open * lambda, and l.20-21 read
      uninitialized nodes[i] instead of tree[i].
  H8  Hidden-leaf commitment serialization order in Algorithms 8 l.18 and 9
      l.22-29 (repetition order e = 0..tau-1) vs. code quickSort leaf-index
      order L + i*[e]*tau + e: 0/400 order match on cat1_fast signatures, and
      permuting ggm_hidden_leaf_cmt into repetition order rejects 16/16
      signatures (sorted-order control: 16/16 accepted).
  H9  Gray-code MSB-vs-LSB bit order in Sec. 3.2.5 (pp.25-26) vs.
      vole_expansion.c (pos ^ (pos >> 1) LSB-first): 0/500 challenges match
      the literal MSB-first definition vs. 500/500 with kappa-chunk bit
      reversal across all 6 (kappa, tau) profiles and live C delta1_from_delta0_ref;
      end-to-end literal-Gray cat1_fast build accepts 8/8 own signatures but
      0/8 cross-build signatures in both directions.
  H10 Mux-tree incomplete-last-mux leaf count (Sec. 2.2 p.8 claims
      mu_1*...*mu_d = n/w; Algorithms 17/18 p.35 assume full arity P), whereas
      cat1 has m = 185 < 192, cat3 has m = 252 < 256 (extending ePrint
      2026/3185 App. B.1 beyond Cat I/V), and cat5 has m = 191 < 192:
      exhaustive check over all 2^11 / 2^12 control patterns confirms regular-SD
      soundness holds in all three categories via incomplete-last-mux aliasing,
      while a literal full-arity zero-padded verifier rejects 24/24 honest
      signatures across cat1_fast, cat3_fast, and cat5_fast (24/24 unmodified).
  H11 Opposite X^i vs. X^(d-2-i) powers in masking polynomial P0(X) on Sec.
      3.2.6 p.31 vs. Algorithms 13/14 p.32 and vole_to_piop.c / sdith_signature.c:
      a 2-line literal-prose X^i verifier edit rejects 8/8 honest cat1_fast
      signatures (8/8 unmodified).
  H12 Stale Sec. 4.1 prose parameters (p.39: N = 2^12 for Cat III/V short,
      N = 2^8 for fast, w_pow = 2 for fast and {2,6,9} for short) contradict
      Tables 4/5 (pp.40-41) and sdith_signature_parameters.c (kappa = 11 short,
      kappa = 7 fast; w_pow in {4,5,6,7,9,11,12}), giving negative w_pow on
      5 of 6 hash-grinding profiles under the spec's own soundness formula.
  H13 KeyGen seed_sk / seed_pk sampling order: Algorithm 2 l.1-2 (p.12) and
      Sec. 3.1.1 prose (p.11) sample seed_sk first and seed_pk second, whereas
      generator/sign.c:26-27 and sdith_signature.c:273-274 assign
      pk.pkey_seed = entropy[0..lambda_bytes) first and
      skey_seed = entropy[lambda_bytes..2*lambda_bytes) second: literal
      Algorithm 2 order matches 0/24 crypto_sign_keypair outputs across
      cat1_fast, cat3_fast, and cat5_fast vs. 24/24 after swapping halves
      (24/24 valid sign+verify under both); signing Algorithm 3 l.3-4 (salt
      then rseed) matches sdith_signature.c:349-350 (24/24 positive control).

Each check cites the specification page it compares against (displayed page
number; the PDF page is two higher) and verifies the cited text on that PDF
page with pdftotext. Only the submitted Reference_Implementation sources are
compiled, in a temporary directory; no submission file in the repository is
modified. No forgery or security impact is claimed.
"""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
import json
import math
import random
import re
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HERE = Path(__file__).resolve().parent
SPEC = HERE / "SDitH-spec.pdf"
PKG = HERE / "submission/submission_package"
REF = PKG / "Reference_Implementation"

H1_SETS = ("cat1_fast", "cat3_fast", "cat5_fast")
H1_SEEDS = tuple(range(201, 209))      # 8 keys per category
H2_SEEDS = (301, 302, 303)
H3_SEED = 401
H4_SEED = 501
H4_SIGS = 400
H6_SEED = 601
H6_SIGS = 8
H7_SWEEP = 20000
H8_SEED = 801
H8_SIGS = 16
H9_SEED = 901
H9_TRIALS = 500
H9_SIGS = 8
H10_SEED = 1001
H10_SIGS = 8
H11_SEED = 1101
H11_SIGS = 8
H13_SETS = ("cat1_fast", "cat3_fast", "cat5_fast")
H13_SEEDS = tuple(range(1301, 1309))   # 8 keys per category
PAGE_OFFSET = 2                        # PDF page = displayed page + 2

SPEC_SHA256 = "22dfed06d179afa759139487dca9c8f8d4a7cfea22bcedcb7736b50ce5b01c83"
SOURCE_SHA256 = {
    "generator/sign.c": "63a64f85f628c254551936fa246d2a81e79932c0e4397a4e6390995430b2c76b",
    "src/rsd.c": "82241402285599d2ad7e516819e6c7eca5a631b90dfd6bf455c8a22d2ea56ceb",
    "src/piop_circuit.c": "7c3ede763f8556b7c9eedb1ea7908867945227a1fb1c2ad1a00c61468009c729",
    "src/vole_expansion.c": "b863e22da0eade81b8184425d9b658fe4afc6dd890766a184ce2d7dfdc33b1f3",
    "src/vole_to_piop.c": "ef6ef1a00c737a650efb863f0a8a1060db8fa711779a87bc3bbb4057a26d8490",
    "src/ggm.c": "6a13a70b2bf753f8c0a06921cf4cf7174a1637f6c808b0713f3d234e285a54a3",
    "src/sdith_prng.c": "aa8b9d804759c70cf2f26391daa02b6a97e8c235b81af208cd6c86e473758322",
    "src/sdith_signature.c": "99685ad55272b44d5cc6f7ae20b4822d168a1bf75a8f9fcbb2e0e1f2d8dd7aec",
    "src/sdith_signature_parameters.c": "8a851aee6e180a1b775b7b6856b050db974e701551be94f1ee7f7923ebb26f70",
}

# (displayed page, text that must occur on PDF page displayed+2, whitespace-normalised)
SPEC_ANCHORS = {
    "H1_alg1": (11, "wit ← wit ∥ (e0 , . . . , eµj −2 )"),
    "H1_mux": (34, "Muxµj (b, u) = u0 + X bj−1 · (uj − u0 )"),
    "H2_alg11": (29, "Algorithm 11 BLC.OpenRandomEvaluation"),
    "H2_alg11_l4": (29, "∆inv ← ψ([i∗ [0], . . . , i∗ [τ − 1]])"),
    "H2_alg12_l4": (30, "∆inv ← ψ([i∗ [0], . . . , i∗ [τ − 1]])"),
    "H2_alg12_l14": (30, "ϕGray (i∗ [e])"),
    "H3_prg_alg6": (17, "Enc(key := seed, ptx := twk salt ⊕ LittleEndianλ (i))"),
    "H3_expandh": (18, "colsH ′ [i] ← SampleFieldElements(prg, Fq , n − k)"),
    "H3_sample_f2": (18, "The byte Bi is interpreted as 8 field elements"),
    "H4_xof": (19, "xof ← XOF.Init(hpiop , ctr)"),
    "H4_istar": (19, "{i∗ [e]}e<τ ← SampleIntegers(xof, {0, . . . , 2κ − 1}, τ )"),
    "H4_vpow": (19, "vpow ← SampleFieldElements(xof, F2 , wpow )"),
    "H4_sampleintegers": (18, "v ← B0 + 256 · B1 + 2562 · B2 + 2563 · B3"),
    "H5_alg3_l9": (13, "σ = Serialize (salt ∥ hpiop ∥ aux ∥ pdecom ∥ (α2 , . . . , αd ))"),
    "H6_alg12_l10": (30, "reval [e] = 0"),
    "H6_alg12_l12": (30, "prg ← PRG.Init(seed[e][i], salt, e)"),
    "H6_alg12_l14": (30, "rshare [e] += rrnd · (ϕGray (i∗ [e]) − ϕGray (i))"),
    "H6_alg12_l16": (30, "rshare [e] += aux[e] · ϕµe (i∗ [e])"),
    "H6_alg12_l17": (30, "Q ← [rshare [0], . . . , rshare [τ − 1]]"),
    "H7_alg8_title": (23, "Algorithm 8 BAVC.Open"),
    "H7_alg8_l7_8": (23, "node idx ← queue.Dequeue() 8: if |queue| ≥ 2 then"),
    "H7_alg8_l17": (23, "path ← PadWithZero(path, Topen · λ)"),
    "H7_alg9_title": (24, "Algorithm 9 BAVC.Reconstruct"),
    "H7_alg9_l7_8": (24, "node idx ← queue.Dequeue() 8: if |queue| ≥ 2 then"),
    "H7_alg9_l12": (24, "else if |path| < Topen · λ then"),
    "H7_alg9_l13": (24, "(tree[sibling idx], path) ← path"),
    "H7_alg9_l20_21": (24, "if tree[i] ̸= ∅ then (nodes[2i], nodes[2i + 1]) ← ExpandSeed(salt, nodes[i], i)"),
    "H8_alg8_l18": (23, "commiti∗ ← (commit[0][i [0]], . . . , commit[τ − 1][i [τ − 1]])"),
    "H8_alg9_l29": (24, "(com[e][i] ∥ commiti∗ ) ← commiti∗"),
    "H9_gray_def": (25, "ϕGray : i ∈ {0, . . . , N − 1} 7→ binκ (i) ⊕ (binκ (i)>>1)"),
    "H9_bink_msb": (25, "where binκ (i) := (bκ−1 , . . . , b0 ) ∈ F21×κ , binκ (i)>>1 := (0, bκ−1 , . . . , b1 ) ∈ F21×κ"),
    "H9_psi_def": (26, "ψ : v ∈ Fτ2 ·κ 7→ τX ·κ−1 vi · ξ i"),
    "H10_sec22_prod": (8, "(with µ1 · µ2 · . . . · µd = n/w)"),
    "H10_alg17_l1": (35, "(node0,0 , . . . , node0,m−1 ) ← (hi·m , . . . , h(i+1)·m−1 )"),
    "H10_alg17_l3_4": (35, "for h from 0 to µj+1 · . . . · µd − 1 do"),
    "H10_alg17_typo": (35, "nodej,ℓ ← nodej−1,µj ·h"),
    "H11_p0_desc": (31, "P0 (X) := ξ j · Prnd,i,j (X) · X d−2−i"),
    "H11_p0_asc": (31, "P0 (X) := ξ j · Prnd,i,j (X) · X i ."),
    "H11_p0_1idx": (31, "Prnd := (Prnd,1,1 , . . . , Prnd,1,λ , . . . , Prnd,d−1,1 , . . . , Prnd,d−1,λ )"),
    "H11_alg13_l7": (32, "P0 (X) ← i=0 j=0 ξ · (Prnd (X))iλ+j · X"),
    "H12_prose_n": (39, "For the “short” variant, we use N = 211 for Category I and N = 212 for Categories III and V. For the “fast” variant, we use N = 28 for all three categories."),
    "H12_prose_wpow": (39, "This strategy yields wpow = 2 for the “fast” variants at each security level while we get wpow ∈ {2, 6, 9} for the “short” variant."),
    "H12_table4": (40, "Table 4: Proof system parameters, key sizes and signature sizes, when using the hash-based grinding."),
    "H12_table5": (41, "Table 5: Proof system parameters, key sizes and signature sizes, when using the cipher-based grinding."),
    "H13_sec311_prose": (11, "It first samples two seeds seedsk and seedpk . The first seed seedsk is used to expand"),
    "H13_alg2_title": (12, "Algorithm 2 SD-in-the-Head-3 – Key Generation"),
    "H13_alg2_l1_l2": (12, "1: seedsk ← {0, 1}λ 2: seedpk ← {0, 1}λ"),
    "H13_alg3_l3_l4": (13, "3: salt ← {0, 1}λ 4: rseed ← {0, 1}λ"),
}

LIB_SRC = (
    "src/commons.c src/sdith_prng.c src/gf256.c src/gf192.c src/ct_utils.c "
    "src/matrix_vector_products_f2.c src/matrix_transpose_f2.c src/ggm.c "
    "src/piop_circuit.c src/gf128.c src/rsd.c "
    "src/sdith_signature_parameters.c src/vole_to_piop.c "
    "src/vole_parameters.c generator/sign.c "
    "lib/aes/rijndael256.c lib/aes/aes_ansi_littleendian_ref.c "
    "lib/aes/aes128_ctrle_special_ref.c lib/aes/rijndael256_ctrle_special_ref.c "
    "lib/sha3/KeccakHash.c lib/sha3/KeccakSponge.c lib/sha3/KeccakSpongetimes4.c "
    "lib/sha3/KeccakHashtimes4.c lib/sha3/opt64/KeccakP-1600-opt64.c "
    "lib/sha3/opt64/KeccakP-1600-times4-on1.c"
).split()

NOGRAY_OLD = "xorto_kappabit_uint(kappa, i * kappa, delta1, pos ^ (pos >> 1));"
NOGRAY_NEW = "xorto_kappabit_uint(kappa, i * kappa, delta1, pos); /* REPRO: literal psi(istar), no phi_Gray */"

NOZEROQ_OLD = "memset(q, 0, TAU * KAPPA * Lslice);"
NOZEROQ_NEW = "/* REPRO H6: Alg.12 l.10 zeroes unused r_eval, leaving r_share (q) uninitialized */"

LITGRAY_NEW = (
    "{ uint64_t g = pos ^ (pos >> 1), r = 0;\n"
    "      for (uint64_t b = 0; b < kappa; b++) r |= ((g >> b) & 1) << (kappa - 1 - b);\n"
    "      xorto_kappabit_uint(kappa, i * kappa, delta1, r); }"
)
LITGRAY_VOLE_TAIL = """
EXPORT void repro_code_delta1(const vole_parameters* vp, flambda_t* d1, const bitvec_t* d0) {
  memset(d1, 0, vp->lambda_bytes);
  for (uint64_t i = 0; i < vp->TAU; i++) {
    uint64_t p = extract_kappabit_uint(vp->KAPPA, i * vp->KAPPA, d0);
    xorto_kappabit_uint(vp->KAPPA, i * vp->KAPPA, d1, p ^ (p >> 1));
  }
}
EXPORT void repro_reverse_rows(uint8_t* m, uint64_t tau, uint64_t kappa, uint64_t Lslice) {
  uint8_t tmp[Lslice];
  for (uint64_t i = 0; i < tau; i++) {
    for (uint64_t j = 0; j < kappa / 2; j++) {
      uint8_t* a = m + (i * kappa + j) * Lslice;
      uint8_t* b = m + (i * kappa + kappa - 1 - j) * Lslice;
      memcpy(tmp, a, Lslice); memcpy(a, b, Lslice); memcpy(b, tmp, Lslice);
    }
  }
}
"""
LITGRAY_SIG_PROVER_OLD = (
    "    &par.vole_params, par.L, hash_com, u, v, sign.global_salt, root_seed, tmp_space);\n"
)
LITGRAY_SIG_VCALL_OLD = "  verifier_open_midsize_grey_vole_from_seeds_bfs_ref(  //\n"
LITGRAY_SIG_VARG_OLD = (
    "      verif_delta1,                                    // verifier's point delta1\n"
    "      tmp_space);\n"
)

MUXPAD_OLD = """\
  for (uint64_t i = 0; i < par.rsd_w; i++) {
    verifier_cst_mux_circuit_ref(                              //
        &par.vole_params,                                      //
        par.mux_depth, par.mux_arities, par.rsd_npw,           // circuit parameters
        mux_q,                                                 // mux output
        inputs_q + par.lambda_bytes * par.mux_inputs * i,      // secret input bits (bin, deg 1)
        verif_chall_a_H + par.lambda_bytes * par.rsd_npw * i,  // challenge points (mul by H)
        verif_chall_unitary + par.lambda_bytes * i,            // check_unitary challenge (depth coeffs)
        verif_delta2, tmp_space);"""

MUXPAD_NEW = """\
  { uint64_t lc_P = 1;
    for (uint64_t j = 0; j < par.mux_depth; j++) lc_P *= par.mux_arities[j];
    uint8_t* lc_pad = aligned_alloc(32, ((lc_P * par.lambda_bytes + 31) / 32) * 32);
    uint64_t lc_tb = verifier_cst_mux_circuit_ref_tmp_bytes(&par.vole_params, par.mux_depth, par.mux_arities, lc_P);
    uint8_t* lc_tmp = aligned_alloc(32, ((lc_tb + 63) / 32) * 32);
    for (uint64_t i = 0; i < par.rsd_w; i++) {
      memset(lc_pad, 0, lc_P * par.lambda_bytes);
      memcpy(lc_pad, verif_chall_a_H + par.lambda_bytes * par.rsd_npw * i, par.lambda_bytes * par.rsd_npw);
      verifier_cst_mux_circuit_ref(
          &par.vole_params, par.mux_depth, par.mux_arities, lc_P,
          mux_q, inputs_q + par.lambda_bytes * par.mux_inputs * i,
          lc_pad, verif_chall_unitary + par.lambda_bytes * i,
          verif_delta2, lc_tmp);"""

MUXPAD_CLOSE_OLD = """\
        mux_q, par.degree,           // rhs
        verif_delta2);
  }"""

MUXPAD_CLOSE_NEW = """\
        mux_q, par.degree,           // rhs
        verif_delta2);
    }
    free(lc_pad); free(lc_tmp);
  }"""

P0ASC_OLD_1 = "verifier_flambda_deg1_to_degd_vole_ref(&par.vole_params, par.degree - 1, rvp_q_cz, rvp_q_cz, verif_delta1);"
P0ASC_NEW_1 = "verifier_flambda_deg1_to_degd_vole_ref(&par.vole_params, par.degree - 1, rvp_q_cz, rvp_q_cz, verif_delta2);"
P0ASC_OLD_2 = "flambda_power(&par.vole_params, verif_delta2_dm1, verif_delta2, par.degree - 1);"
P0ASC_NEW_2 = "flambda_power(&par.vole_params, verif_delta2_dm1, verif_delta2, 1);"

DRIVER = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"
#include "ggm.h"
#include "sdith_signature.h"
#include "vole_private.h"
#include "sdith_rsd.h"

static uint64_t rs;
static uint64_t sm64(void) {
  uint64_t z = (rs += UINT64_C(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return z ^ (z >> 31);
}
static uint8_t rb_last[128];
static unsigned long long rb_last_len = 0;
static unsigned long long rb_calls = 0;
int randombytes(unsigned char* x, unsigned long long n) {
  rb_calls++;
  rb_last_len = n;
  for (unsigned long long i = 0; i < n; i++) {
    unsigned char b = (unsigned char)sm64();
    x[i] = b;
    if (i < sizeof rb_last) rb_last[i] = b;
  }
  return 0;
}

static const signature_parameters* P = &SIGNATURE_PARAMS;
static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
static const unsigned char msg[32] = "SDitH SDitH-5 reproduction..";
static uint64_t mux_inputs(void) { uint64_t s = 0; for (uint64_t j = 0; j < P->mux_depth; j++) s += P->mux_arities[j] - 1; return s; }
static uint8_t* wit(unsigned char* s) { return s + CRYPTO_PUBLICKEYBYTES; }   /* sk = seedpk || y || wit */
static int getbit(const uint8_t* b, uint64_t i) { return (b[i >> 3] >> (i & 7)) & 1; }
static void setbit(uint8_t* b, uint64_t i, int v) { if (v) b[i >> 3] |= 1 << (i & 7); else b[i >> 3] &= ~(1 << (i & 7)); }
/* code / mux convention: bit k set iff p == k+1 (p == 0 is all-zero);
 * Algorithm 1 l.10-11: e = ElementaryVector(mu, p), keep e_0..e_{mu-2}: bit k set iff p == k */
static void enc_digit(uint8_t* w, uint64_t bp, uint64_t mu, uint64_t p, int alg1) {
  for (uint64_t k = 0; k + 1 < mu; k++) setbit(w, bp + k, alg1 ? (p == k) : (p == k + 1));
}
static int dec_chunk(const uint8_t* w, uint64_t i, uint64_t* d) {
  uint64_t bp = i * mux_inputs();
  for (uint64_t j = 0; j < P->mux_depth; j++) {
    uint64_t mu = P->mux_arities[j], cnt = 0, p = 0;
    for (uint64_t k = 0; k + 1 < mu; k++) if (getbit(w, bp + k)) { cnt++; p = k + 1; }
    if (cnt > 1) return -1;
    d[j] = p; bp += mu - 1;
  }
  return 0;
}
static void enc_chunk(uint8_t* w, uint64_t i, const uint64_t* d, int alg1) {
  uint64_t bp = i * mux_inputs();
  for (uint64_t j = 0; j < P->mux_depth; j++) { enc_digit(w, bp, P->mux_arities[j], d[j], alg1); bp += P->mux_arities[j] - 1; }
}
static int sign_verify_pair(const unsigned char* pkx, const unsigned char* skx) {
  unsigned char* sm = malloc(CRYPTO_BYTES + sizeof msg); unsigned char* m2 = malloc(CRYPTO_BYTES + sizeof msg);
  unsigned long long smlen = 0, m2len = 0;
  crypto_sign(sm, &smlen, msg, sizeof msg, skx);
  int r = crypto_sign_open(m2, &m2len, sm, smlen, pkx);
  free(sm); free(m2);
  return r == 0;
}
static int sign_verify(const unsigned char* skx) { return sign_verify_pair(pk, skx); }
static void dump(const char* fn, const void* p, size_t n) {
  FILE* f = fopen(fn, "wb"); if (!f || fwrite(p, 1, n, f) != n) { perror(fn); exit(3); } fclose(f);
}

int main(int argc, char** argv) {
  if (argc < 3) return 2;
  const char* mode = argv[1];
  rs = strtoull(argv[2], 0, 0);
  if (crypto_sign_keypair(pk, sk)) return 4;
  if (!strcmp(mode, "witenc")) {
    uint64_t w = P->rsd_w, d[8]; unsigned char sk2[sizeof sk];
    printf("control_accept %d\n", sign_verify(sk));
    memcpy(sk2, sk, sizeof sk);
    for (uint64_t i = 0; i < w; i++) { if (dec_chunk(wit(sk), i, d)) { puts("decode_fail"); return 5; } enc_chunk(wit(sk2), i, d, 0); }
    printf("code_reencode_identical %d\n", memcmp(sk, sk2, sizeof sk) == 0);
    memcpy(sk2, sk, sizeof sk);
    for (uint64_t i = 0; i < w; i++) { dec_chunk(wit(sk), i, d); enc_chunk(wit(sk2), i, d, 1); }
    printf("alg1_differs %d\n", memcmp(sk, sk2, sizeof sk) != 0);
    printf("alg1_accept %d\n", sign_verify(sk2));
    return 0;
  }
  if (!strcmp(mode, "selfverify")) {           /* honest sign + verify in this build */
    printf("accept %d\n", sign_verify(sk));
    return 0;
  }
  if (!strcmp(mode, "dirtyverify")) {          /* H6: verify with non-zero reused scratch space */
    int n = atoi(argv[3]), ok = 0;
    uint64_t vbytes = ((sdith_verify_tmp_bytes(P) + 31) / 32) * 32;
    uint8_t* vtmp = aligned_alloc(32, vbytes);
    unsigned char* sm = malloc(CRYPTO_BYTES + sizeof msg);
    unsigned long long smlen = 0;
    for (int i = 0; i < n; i++) {
      crypto_sign(sm, &smlen, msg, sizeof msg, sk);
      memset(vtmp, 0xA5, vbytes);
      if (sdith_verify(P, sm + sizeof msg, msg, sizeof msg, pk, vtmp) == 1) ok++;
    }
    free(sm); free(vtmp);
    printf("accept %d\n", ok);
    return 0;
  }
  if (!strcmp(mode, "cmtorder")) {             /* H8: repetition order vs sorted leaf-index order */
    int n = atoi(argv[3]), non_mono = 0, alg8_ok = 0, sorted_ctrl_ok = 0;
    extended_parameters_t par; compute_extended_parameters(&par, P);
    const uint64_t tau = par.tau, kappa = par.kappa, cbytes = 2 * par.lambda_bytes;
    const uint64_t cmt_off = par.lambda_bytes + par.target_topen * par.lambda_bytes;
    const uint64_t hpiop_off = CRYPTO_BYTES - 4 - 2 * par.lambda_bytes;
    const uint64_t ctr_off = CRYPTO_BYTES - 4;
    const uint64_t start_idx = tau * (UINT64_C(1) << kappa);
    unsigned char* sm = malloc(CRYPTO_BYTES + sizeof msg);
    unsigned char* sm_alg8 = malloc(CRYPTO_BYTES + sizeof msg);
    unsigned char* sm_back = malloc(CRYPTO_BYTES + sizeof msg);
    unsigned char* m2 = malloc(CRYPTO_BYTES + sizeof msg);
    uint8_t* pow_buf = aligned_alloc(32, ((par.vole_params.bytes_of_proofow_ctx() + 31) / 32) * 32);
    uint8_t* delta0 = calloc(1, par.delta0_capacity);
    uint32_t* sorted_leaves = malloc(tau * sizeof(uint32_t));
    uint32_t* rep_leaves = malloc(tau * sizeof(uint32_t));
    unsigned long long smlen = 0, m2len = 0;
    for (int t = 0; t < n; t++) {
      crypto_sign(sm, &smlen, msg, sizeof msg, sk);
      const uint8_t* sig = sm + sizeof msg;
      uint64_t ctr = 0; memcpy(&ctr, sig + ctr_off, 4);
      memset(delta0, 0, par.delta0_capacity);
      par.vole_params.proofow_init((proofow_ctx_t*)pow_buf, par.lambda, kappa, tau, par.proofow_w, sig + hpiop_off);
      if (!par.vole_params.proofow_verify_w((proofow_ctx_t*)pow_buf, delta0, ctr)) return 6;
      for (uint64_t e = 0; e < tau; e++) {
        rep_leaves[e] = extract_kappabit_uint(kappa, e * kappa, delta0) * tau + e + start_idx;
      }
      hidden_leaves_indexes2(kappa, tau, sorted_leaves, delta0);
      int mono = 1;
      for (uint64_t e = 0; e + 1 < tau; e++) if (rep_leaves[e] > rep_leaves[e + 1]) mono = 0;
      if (!mono) non_mono++;
      memcpy(sm_alg8, sm, smlen);
      uint8_t* dst_alg8 = sm_alg8 + sizeof msg + cmt_off;
      const uint8_t* src_sorted = sig + cmt_off;
      for (uint64_t e = 0; e < tau; e++) {
        uint64_t r = 0;
        while (r < tau && sorted_leaves[r] != rep_leaves[e]) r++;
        if (r == tau) return 7;
        memcpy(dst_alg8 + e * cbytes, src_sorted + r * cbytes, cbytes);
      }
      if (crypto_sign_open(m2, &m2len, sm_alg8, smlen, pk) == 0) alg8_ok++;
      memcpy(sm_back, sm_alg8, smlen);
      uint8_t* dst_back = sm_back + sizeof msg + cmt_off;
      for (uint64_t e = 0; e < tau; e++) {
        uint64_t r = 0;
        while (r < tau && sorted_leaves[r] != rep_leaves[e]) r++;
        memcpy(dst_back + r * cbytes, dst_alg8 + e * cbytes, cbytes);
      }
      if (crypto_sign_open(m2, &m2len, sm_back, smlen, pk) == 0) sorted_ctrl_ok++;
    }
    free(sm); free(sm_alg8); free(sm_back); free(m2);
    free(pow_buf); free(delta0); free(sorted_leaves); free(rep_leaves);
    printf("non_monotone %d alg8_accept %d sorted_control_accept %d\n", non_mono, alg8_ok, sorted_ctrl_ok);
    return 0;
  }
  if (!strcmp(mode, "dumph")) {                 /* public key and the code's H' (public) */
    extended_parameters_t par; compute_extended_parameters(&par, P);
    uint64_t nmk = par.rsd_n - par.rsd_codim, slice = par.rsd_codim_slice, cb = (par.rsd_codim + 7) / 8;
    uint8_t* h = aligned_alloc(32, ((nmk * slice + 31) / 32) * 32);
    rsd_expand_public_key_ref(par.rsd_w, par.rsd_n, par.rsd_codim, &par.vole_params, (bitmat_t*)h, slice, (const seed_t*)pk);
    uint8_t* hc = malloc(nmk * cb);
    for (uint64_t i = 0; i < nmk; i++) memcpy(hc + i * cb, h + i * slice, cb);
    char fn[4096];
    snprintf(fn, sizeof fn, "%s/pk.bin", argv[3]); dump(fn, pk, sizeof pk);
    snprintf(fn, sizeof fn, "%s/H.bin", argv[3]); dump(fn, hc, nmk * cb);
    printf("lambda %lu n %lu codim %lu k %lu\n", (unsigned long)par.lambda, (unsigned long)par.rsd_n,
           (unsigned long)par.rsd_codim, (unsigned long)nmk);
    return 0;
  }
  if (!strcmp(mode, "graydelta")) {             /* H9: live delta1_from_delta0_ref on N random delta0 */
    int n = atoi(argv[3]);
    vole_parameters vp; memset(&vp, 0, sizeof vp);
    vp.TAU = P->tau; vp.KAPPA = P->kappa; vp.LAMBDA = P->lambda; vp.lambda_bytes = P->lambda / 8;
    uint8_t d0[64] __attribute__((aligned(32)));
    uint8_t d1[64] __attribute__((aligned(32)));
    uint64_t nbits = vp.TAU * vp.KAPPA, nbytes = (nbits + 7) / 8;
    for (int t = 0; t < n; t++) {
      memset(d0, 0, sizeof d0);
      randombytes(d0, nbytes);
      if (nbits & 7) d0[nbits / 8] &= (uint8_t)((1u << (nbits & 7)) - 1);
      delta1_from_delta0_ref(&vp, d1, d0);
      for (uint64_t i = 0; i < vp.lambda_bytes; i++) printf("%02x", d0[i]);
      printf(" ");
      for (uint64_t i = 0; i < vp.lambda_bytes; i++) printf("%02x", d1[i]);
      printf("\n");
    }
    return 0;
  }
  if (!strcmp(mode, "signfile")) {              /* write N attached signed messages + self-verify count */
    int n = atoi(argv[3]), ok = 0;
    FILE* f = fopen(argv[4], "wb"); if (!f) return 3;
    unsigned char* sm = malloc(CRYPTO_BYTES + sizeof msg);
    unsigned char* m2 = malloc(CRYPTO_BYTES + sizeof msg);
    unsigned long long smlen = 0, m2len = 0;
    for (int i = 0; i < n; i++) {
      crypto_sign(sm, &smlen, msg, sizeof msg, sk);
      if (crypto_sign_open(m2, &m2len, sm, smlen, pk) == 0) ok++;
      fwrite(sm, 1, CRYPTO_BYTES + sizeof msg, f);
    }
    fclose(f); free(sm); free(m2);
    printf("self_accept %d\n", ok);
    return 0;
  }
  if (!strcmp(mode, "verifyfile")) {            /* verify N attached signed messages from file */
    int n = atoi(argv[3]), ok = 0;
    FILE* f = fopen(argv[4], "rb"); if (!f) return 3;
    unsigned char* sm = malloc(CRYPTO_BYTES + sizeof msg);
    unsigned char* m2 = malloc(CRYPTO_BYTES + sizeof msg);
    unsigned long long m2len = 0;
    for (int i = 0; i < n; i++) {
      if (fread(sm, 1, CRYPTO_BYTES + sizeof msg, f) != CRYPTO_BYTES + sizeof msg) return 8;
      if (crypto_sign_open(m2, &m2len, sm, CRYPTO_BYTES + sizeof msg, pk) == 0) ok++;
    }
    fclose(f); free(sm); free(m2);
    printf("accept %d\n", ok);
    return 0;
  }
  if (!strcmp(mode, "muxcheck")) {              /* H10: exhaustive verifier mux-circuit check across Cat I/III/V */
    int full_mode = atoi(argv[3]);              /* 0 = submitted incomplete last mux (m); 1 = literal P leaves */
    static const struct {
      const char* name; uint64_t lambda, tau, kappa, w, n, depth; uint64_t ar[4];
    } SETS[3] = {
      {"cat1", 128, 18, 7, 56, 10360, 4, {4, 4, 4, 3}},
      {"cat3", 192, 27, 7, 73, 18396, 4, {4, 4, 4, 4}},
      {"cat5", 256, 36, 7, 104, 19864, 4, {4, 4, 4, 3}},
    };
    for (int si = 0; si < 3; si++) {
      vole_parameters vp;
      vole_parameters_init(&vp, SETS[si].lambda, SETS[si].tau, SETS[si].kappa);
      uint64_t lb = vp.lambda_bytes, m = SETS[si].n / SETS[si].w, M = 0, P_prod = 1;
      for (uint64_t j = 0; j < SETS[si].depth; j++) { M += SETS[si].ar[j] - 1; P_prod *= SETS[si].ar[j]; }
      uint64_t ni = full_mode ? P_prod : m;
      uint8_t* a = aligned_alloc(32, ((P_prod + 8) * lb + 31) & ~31ULL);
      uint8_t* az = aligned_alloc(32, ((P_prod + 8) * lb + 31) & ~31ULL);
      uint8_t* cq = aligned_alloc(32, ((M + 8) * lb + 31) & ~31ULL);
      uint8_t* res = aligned_alloc(32, 64);
      flambda_max_t zero = {0}, one = {1, 0, 0, 0}, delta = {0x1234, 0x5678, 0x9abc, 0xdef0};
      memset(a, 0, (P_prod + 8) * lb); memset(az, 0, (P_prod + 8) * lb);
      for (uint64_t i = 0; i < P_prod + 8; i++) {
        uint64_t v = (i < m) ? (i + 1) : (0xDEAD0000ULL + i);
        memcpy(a + i * lb, &v, 8);
        a[i * lb + lb - 1] = 0xA5;
      }
      uint64_t tb = verifier_cst_mux_circuit_ref_tmp_bytes(&vp, SETS[si].depth, SETS[si].ar, ni);
      uint8_t* tmp = aligned_alloc(32, ((tb + 4096) + 31) & ~31ULL);
      uint64_t n_unit = 0, n_unit_ok = 0, n_nonunit = 0, n_nonunit_rej = 0;
      uint64_t n_id = 0, n_oor = 0, n_sent = 0, n_nonm = 0;
      uint64_t alias_map[16]; uint64_t alias_cnt = 0;
      for (uint64_t pat = 0; pat < (UINT64_C(1) << M); pat++) {
        memset(cq, 0, M * lb);
        for (uint64_t k = 0; k < M; k++) if ((pat >> k) & 1) cq[k * lb] = 1;
        uint64_t pos = 0, unitary = 1, x = 0, mul = 1;
        for (uint64_t j = 0; j < SETS[si].depth; j++) {
          uint64_t wt = 0, dig = 0;
          for (uint64_t k = 0; k < SETS[si].ar[j] - 1; k++)
            if ((pat >> (pos + k)) & 1) { wt++; dig = k + 1; }
          if (wt > 1) unitary = 0;
          pos += SETS[si].ar[j] - 1;
          x += dig * mul;
          mul *= SETS[si].ar[j];
        }
        verifier_cst_mux_circuit_ref(&vp, SETS[si].depth, SETS[si].ar, ni, (flambda_t*)res, cq, az, one, delta, tmp);
        int uz = 1; for (uint64_t b = 0; b < lb; b++) if (res[b]) uz = 0;
        verifier_cst_mux_circuit_ref(&vp, SETS[si].depth, SETS[si].ar, ni, (flambda_t*)res, cq, a, zero, delta, tmp);
        if (unitary) {
          n_unit++; if (uz) n_unit_ok++;
          uint64_t v = 0; memcpy(&v, res, 8);
          int is_m = (res[lb - 1] == 0xA5);
          for (uint64_t b = 8; b < lb - 1; b++) if (res[b]) is_m = 0;
          if (!is_m) { n_nonm++; continue; }
          if (v == 0 || v > m) { n_sent++; continue; }
          uint64_t sel = v - 1;
          if (x < m && sel == x) n_id++;
          if (x >= m) { n_oor++; if (alias_cnt < 16) alias_map[alias_cnt++] = (x << 16) | sel; }
        } else {
          n_nonunit++; if (!uz) n_nonunit_rej++;
        }
      }
      uint64_t c5_ok = 0; uint8_t enc[8];
      for (uint64_t p0 = 0; p0 < m; p0++) {
        uint32_t sol = (uint32_t)p0;
        rsd_encode_solution_ref(1, m, 1, &vp, SETS[si].depth, SETS[si].ar, enc, sizeof enc, &sol);
        memset(cq, 0, M * lb);
        for (uint64_t k = 0; k < M; k++) if ((enc[k >> 3] >> (k & 7)) & 1) cq[k * lb] = 1;
        verifier_cst_mux_circuit_ref(&vp, SETS[si].depth, SETS[si].ar, m, (flambda_t*)res, cq, a, zero, delta, tmp);
        uint64_t v = 0; memcpy(&v, res, 8);
        if (v == p0 + 1 && res[lb - 1] == 0xA5) c5_ok++;
      }
      printf("%s %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu",
             SETS[si].name, (unsigned long)m, (unsigned long)P_prod, (unsigned long)M,
             (unsigned long)n_unit, (unsigned long)n_unit_ok, (unsigned long)n_nonunit,
             (unsigned long)n_nonunit_rej, (unsigned long)n_id, (unsigned long)n_oor,
             (unsigned long)n_sent, (unsigned long)n_nonm, (unsigned long)c5_ok);
      for (uint64_t k = 0; k < alias_cnt; k++)
        printf(" %lu:%lu", (unsigned long)(alias_map[k] >> 16), (unsigned long)(alias_map[k] & 0xFFFF));
      printf("\n");
      free(a); free(az); free(cq); free(res); free(tmp);
    }
    return 0;
  }
  if (!strcmp(mode, "seedorder")) {             /* H13: KeyGen seed_sk/seed_pk order vs. Alg.2 + Alg.3 sign control */
    const uint64_t lb = P->lambda >> 3;
    const int kg_one_call = (rb_calls == 1 && rb_last_len == 2 * lb);
    uint8_t kg_ent[64], alg2_ent[64];
    if (2 * lb > sizeof kg_ent) return 9;
    memcpy(kg_ent, rb_last, 2 * lb);
    memcpy(alg2_ent, kg_ent + lb, lb);
    memcpy(alg2_ent + lb, kg_ent, lb);

    const int pk_eq_first = (memcmp(pk, kg_ent, lb) == 0);
    const int sk_eq_first = (memcmp(sk, kg_ent, lb) == 0);
    const int pk_ne_second = (memcmp(pk, kg_ent + lb, lb) != 0);

    uint64_t tmp_bytes = sdith_keygen_tmp_bytes(P);
    uint8_t* tmp = aligned_alloc(32, ((tmp_bytes + 31) / 32) * 32);
    unsigned char pk_alg2[CRYPTO_PUBLICKEYBYTES], sk_alg2[CRYPTO_SECRETKEYBYTES];
    unsigned char pk_swap[CRYPTO_PUBLICKEYBYTES], sk_swap[CRYPTO_SECRETKEYBYTES];

    sdith_keygen(P, sk_alg2, pk_alg2, alg2_ent, tmp);
    sdith_keygen(P, sk_swap, pk_swap, kg_ent, tmp);
    free(tmp);

    const int alg2_pk_eq = (memcmp(pk_alg2, pk, sizeof pk) == 0);
    const int alg2_sk_eq = (memcmp(sk_alg2, sk, sizeof sk) == 0);
    const int swap_kp_eq = (memcmp(pk_swap, pk, sizeof pk) == 0 && memcmp(sk_swap, sk, sizeof sk) == 0);

    unsigned char* sm = malloc(CRYPTO_BYTES + sizeof msg);
    unsigned char* m2 = malloc(CRYPTO_BYTES + sizeof msg);
    unsigned long long smlen = 0, m2len = 0;
    rb_calls = 0; rb_last_len = 0;
    crypto_sign(sm, &smlen, msg, sizeof msg, sk);
    const int sign_one_call = (rb_calls == 1 && rb_last_len == 2 * lb);
    const int sign_salt_eq_first = (memcmp(sm + sizeof msg, rb_last, lb) == 0);
    const int sign_salt_ne_second = (memcmp(sm + sizeof msg, rb_last + lb, lb) != 0);
    const int code_sv_ok = (crypto_sign_open(m2, &m2len, sm, smlen, pk) == 0);
    free(sm); free(m2);

    const int alg2_sv_ok = sign_verify_pair(pk_alg2, sk_alg2);

    printf("kg_one_call %d pk_eq_first %d sk_eq_first %d pk_ne_second %d "
           "alg2_pk_eq %d alg2_sk_eq %d swap_kp_eq %d code_sv_ok %d alg2_sv_ok %d "
           "sign_one_call %d sign_salt_eq_first %d sign_salt_ne_second %d\n",
           kg_one_call, pk_eq_first, sk_eq_first, pk_ne_second,
           alg2_pk_eq, alg2_sk_eq, swap_kp_eq, code_sv_ok, alg2_sv_ok,
           sign_one_call, sign_salt_eq_first, sign_salt_ne_second);
    return 0;
  }
  if (!strcmp(mode, "sigs")) {                  /* N honest signatures, raw (optional slice [lo, hi)) */
    int n = atoi(argv[3]), bad = 0;
    int lo = (argc >= 7) ? atoi(argv[5]) : 0;
    int hi = (argc >= 7) ? atoi(argv[6]) : n;
    uint64_t ent_bytes = sdith_signature_entropy_bytes(P);
    unsigned char skip[64];
    if (ent_bytes > sizeof skip) return 9;
    for (int i = 0; i < lo; i++) randombytes(skip, ent_bytes);
    FILE* f = fopen(argv[4], "wb"); if (!f) return 3;
    unsigned char* sm = malloc(CRYPTO_BYTES + sizeof msg); unsigned char* m2 = malloc(CRYPTO_BYTES + sizeof msg);
    unsigned long long smlen, m2len;
    for (int i = lo; i < hi; i++) {
      crypto_sign(sm, &smlen, msg, sizeof msg, sk);
      if (crypto_sign_open(m2, &m2len, sm, smlen, pk)) bad++;
      fwrite(sm + sizeof msg, 1, CRYPTO_BYTES, f);
    }
    fclose(f); free(sm); free(m2);
    printf("sigbytes %d lambda %lu kappa %lu tau %lu topen %lu w %lu variant %d failed %d\n", CRYPTO_BYTES,
           (unsigned long)P->lambda, (unsigned long)P->kappa, (unsigned long)P->tau,
           (unsigned long)P->target_topen, (unsigned long)P->proofow_w, (int)P->proofow_variant, bad);
    return 0;
  }
  return 2;
}
"""


# ---------------------------------------------------------------- AES-128 (FIPS 197), pure Python
def _aes_tables():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ (((q << 1) | (q >> 7)) & 0xFF) ^ (((q << 2) | (q >> 6)) & 0xFF) \
            ^ (((q << 3) | (q >> 5)) & 0xFF) ^ (((q << 4) | (q >> 4)) & 0xFF)
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _aes_tables()


def _xt(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def aes128_expand(key: bytes):
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xt(rcon)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(11)]


def aes128_encrypt(rk, block: bytes) -> bytes:
    s = [a ^ b for a, b in zip(block, rk[0])]
    for r in range(1, 11):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]       # ShiftRows (column-major state)
        if r != 10:
            t = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                x = a[0] ^ a[1] ^ a[2] ^ a[3]
                t += [a[i] ^ x ^ _xt(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = t
        s = [a ^ b for a, b in zip(s, rk[r])]
    return bytes(s)


# ---------------------------------------------------------------- helpers
def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd, timeout=600, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
    if r.returncode:
        raise RuntimeError(f"command failed ({r.returncode}): {' '.join(map(str, cmd))}\n{r.stdout}{r.stderr}")
    return r


def kv(text: str) -> dict:
    t = text.split()
    return {t[i]: int(t[i + 1]) for i in range(0, len(t) - 1, 2)}


def emit(result: dict, output: Path | None) -> None:
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(encoded)
    print(encoded, end="")


def build(gcc: str, work: Path, name: str, variants: bool = False, muxpad: bool = False) -> dict:
    """Compile one reference set; optionally builds nogray/nozeroq/litgray/p0asc and muxpad variants."""
    src = work / name
    shutil.copytree(REF / name, src)
    (src / "driver.c").write_text(DRIVER)
    inc = [f"-I{src}/src", f"-I{src}/generator", f"-I{src}/lib/aes", f"-I{src}/lib/sha3",
           f"-I{src}/lib/sha3/opt64"]
    flags = ["-O2", "-std=gnu11", "-DNDEBUG", "-DONLY_REF_IMPLEMENTATION", *inc]
    jobs, common_objs = [], []
    for rel in LIB_SRC + ["driver.c"]:
        obj = src / (rel.replace("/", "_") + ".o")
        jobs.append([gcc, *flags, "-c", str(src / rel), "-o", str(obj)])
        common_objs.append(obj)
    vole_obj = src / "src_vole_expansion.c.o"
    sig_obj = src / "src_sdith_signature.c.o"
    jobs.append([gcc, *flags, "-c", str(src / "src/vole_expansion.c"), "-o", str(vole_obj)])
    jobs.append([gcc, *flags, "-c", str(src / "src/sdith_signature.c"), "-o", str(sig_obj)])

    vole_text = (src / "src/vole_expansion.c").read_text()
    sig_text = (src / "src/sdith_signature.c").read_text()

    if variants:
        if vole_text.count(NOGRAY_OLD) != 1:
            raise RuntimeError("Gray-map anchor not unique in vole_expansion.c")
        if vole_text.count(NOZEROQ_OLD) != 1:
            raise RuntimeError("memset(q, 0, ...) anchor not unique in vole_expansion.c")
        patched_ng = src / "src/vole_expansion_nogray.c"
        patched_ng.write_text(vole_text.replace(NOGRAY_OLD, NOGRAY_NEW))
        ng_obj = src / "vole_expansion_nogray.o"
        jobs.append([gcc, *flags, "-c", str(patched_ng), "-o", str(ng_obj)])

        patched_nz = src / "src/vole_expansion_nozeroq.c"
        patched_nz.write_text(vole_text.replace(NOZEROQ_OLD, NOZEROQ_NEW))
        nz_obj = src / "vole_expansion_nozeroq.o"
        jobs.append([gcc, *flags, "-c", str(patched_nz), "-o", str(nz_obj)])

        # H9: literal MSB-first Gray code applied consistently on both prover and verifier
        lg_vole = src / "src/vole_expansion_litgray.c"
        lg_vole.write_text(vole_text.replace(NOGRAY_OLD, LITGRAY_NEW) + LITGRAY_VOLE_TAIL)
        lg_vole_obj = src / "vole_expansion_litgray.o"
        jobs.append([gcc, *flags, "-c", str(lg_vole), "-o", str(lg_vole_obj)])

        if (sig_text.count(LITGRAY_SIG_PROVER_OLD) != 1
                or sig_text.count(LITGRAY_SIG_VCALL_OLD) != 1
                or sig_text.count(LITGRAY_SIG_VARG_OLD) != 1):
            raise RuntimeError("H9 literal-Gray anchors not unique in sdith_signature.c")
        lg_sig_txt = sig_text.replace(
            '#include "vole_private.h"\n',
            '#include "vole_private.h"\n'
            'EXPORT void repro_code_delta1(const vole_parameters* vp, flambda_t* d1, const bitvec_t* d0);\n'
            'EXPORT void repro_reverse_rows(uint8_t* m, uint64_t tau, uint64_t kappa, uint64_t Lslice);\n',
            1,
        ).replace(
            LITGRAY_SIG_PROVER_OLD,
            LITGRAY_SIG_PROVER_OLD + "  repro_reverse_rows(v, par.tau, par.kappa, par.Lslice);\n",
        ).replace(
            LITGRAY_SIG_VCALL_OLD,
            "  uint8_t repro_lit_d1[32] __attribute__((aligned(32)));\n"
            "  repro_code_delta1(&par.vole_params, repro_lit_d1, verif_delta0);\n" + LITGRAY_SIG_VCALL_OLD,
        ).replace(
            LITGRAY_SIG_VARG_OLD,
            "      repro_lit_d1,\n      tmp_space);\n"
            "  repro_reverse_rows(q, par.tau, par.kappa, par.Lslice);\n",
        )
        lg_sig = src / "src/sdith_signature_litgray.c"
        lg_sig.write_text(lg_sig_txt)
        lg_sig_obj = src / "sdith_signature_litgray.o"
        jobs.append([gcc, *flags, "-c", str(lg_sig), "-o", str(lg_sig_obj)])

        # H11: literal-prose X^i ordering of P0(X) on verifier side (2-line edit)
        if sig_text.count(P0ASC_OLD_1) != 1 or sig_text.count(P0ASC_OLD_2) != 1:
            raise RuntimeError("H11 P0 anchors not unique in sdith_signature.c")
        p0_sig = src / "src/sdith_signature_p0asc.c"
        p0_sig.write_text(sig_text.replace(P0ASC_OLD_1, P0ASC_NEW_1).replace(P0ASC_OLD_2, P0ASC_NEW_2))
        p0_sig_obj = src / "sdith_signature_p0asc.o"
        jobs.append([gcc, *flags, "-c", str(p0_sig), "-o", str(p0_sig_obj)])

    if muxpad:
        if sig_text.count(MUXPAD_OLD) != 1 or sig_text.count(MUXPAD_CLOSE_OLD) != 1:
            raise RuntimeError("H10 muxpad anchors not unique in sdith_signature.c")
        mp_txt = ("#include <stdlib.h>\n" + sig_text
                  .replace(MUXPAD_OLD, MUXPAD_NEW, 1)
                  .replace(MUXPAD_CLOSE_OLD, MUXPAD_CLOSE_NEW, 1))
        mp_sig = src / "src/sdith_signature_muxpad.c"
        mp_sig.write_text(mp_txt)
        mp_sig_obj = src / "sdith_signature_muxpad.o"
        jobs.append([gcc, *flags, "-c", str(mp_sig), "-o", str(mp_sig_obj)])

    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(run, jobs))
    out = {"normal": work / f"drv_{name}"}
    run([gcc, *map(str, common_objs), str(vole_obj), str(sig_obj), "-o", str(out["normal"]), "-lm"])
    if variants:
        out["nogray"] = work / f"drv_{name}_nogray"
        run([gcc, *map(str, common_objs), str(ng_obj), str(sig_obj), "-o", str(out["nogray"]), "-lm"])
        out["nozeroq"] = work / f"drv_{name}_nozeroq"
        run([gcc, *map(str, common_objs), str(nz_obj), str(sig_obj), "-o", str(out["nozeroq"]), "-lm"])
        out["litgray"] = work / f"drv_{name}_litgray"
        run([gcc, *map(str, common_objs), str(lg_vole_obj), str(lg_sig_obj), "-o", str(out["litgray"]), "-lm"])
        out["p0asc"] = work / f"drv_{name}_p0asc"
        run([gcc, *map(str, common_objs), str(vole_obj), str(p0_sig_obj), "-o", str(out["p0asc"]), "-lm"])
    if muxpad:
        out["muxpad"] = work / f"drv_{name}_muxpad"
        run([gcc, *map(str, common_objs), str(vole_obj), str(mp_sig_obj), "-o", str(out["muxpad"]), "-lm"])
    return out


def spec_pages(pdftotext: str) -> tuple[dict, dict]:
    pages = {}
    for key, (disp, anchor) in SPEC_ANCHORS.items():
        pdf = disp + PAGE_OFFSET
        if pdf not in pages:
            txt = run([pdftotext, "-f", str(pdf), "-l", str(pdf), str(SPEC), "-"]).stdout
            pages[pdf] = " ".join(txt.split())
    found = {key: anchor in pages[disp + PAGE_OFFSET] for key, (disp, anchor) in SPEC_ANCHORS.items()}
    return found, pages


def bits_of(b: bytes, start: int, n: int) -> int:
    return (int.from_bytes(b, "little") >> start) & ((1 << n) - 1)


def code_bavc_siblings(leaves_sorted: list[int]) -> list[int]:
    """Code convention (ggm.c:197-215, vole_expansion.c:360-378, 635-665)."""
    q = deque(reversed(leaves_sorted))
    sibs: list[int] = []
    while len(q) >= 2:
        first = q.popleft()
        if (first ^ q[0]) == 1:
            q.popleft()
        else:
            sibs.append(first ^ 1)
        q.append(first >> 1)
    while q[0] != 1:
        first = q.popleft()
        sibs.append(first ^ 1)
        q.append(first >> 1)
    return sibs


def alg8_literal_siblings(leaves_sorted: list[int], topen_cap: int) -> list[int] | None:
    """Literal Algorithm 8/9 lines 6-16: Dequeue() before testing |queue| >= 2."""
    q = deque(reversed(leaves_sorted))
    sibs: list[int] = []
    while q[0] != 1:
        node = q.popleft()
        if len(q) >= 2:
            sib = node ^ 1
            if q[0] == sib:
                q.popleft()
            elif len(sibs) < topen_cap:
                sibs.append(sib)
            else:
                return None
        q.append(node >> 1)
    return sibs


def omitted_and_leaked_leaves(sibs: list[int], leaves_sorted: list[int], total_leaves: int) -> tuple[int, int]:
    """Count opened leaves omitted and hidden leaves leaked by expanding sibs."""
    known = [False] * (2 * total_leaves)
    for s in sibs:
        if 1 <= s < 2 * total_leaves:
            known[s] = True
    for i in range(1, total_leaves):
        if known[i]:
            known[2 * i] = True
            known[2 * i + 1] = True
    hset = set(leaves_sorted)
    omitted = sum(1 for u in range(total_leaves, 2 * total_leaves) if u not in hset and not known[u])
    leaked = sum(1 for u in hset if known[u])
    return omitted, leaked


# ---------------------------------------------------------------- main
def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    t0 = time.time()
    result = {
        "candidate": "SDitH-5",
        "evidence": ("Interoperability, pseudocode correctness, and deterministic KAT keypair generation: "
                     "thirteen places where the submitted reference code (and so its KATs) departs from "
                     "the literal v3.0 specification text, each tested against the cited specification page "
                     "(H1 Algorithm 1 witness encoding, H2 psi without phi_Gray, H3 ExpandH stream layout, "
                     "H4 ExpandEvaluationChallenge layout, H5 Algorithm 3 field order, H6 Algorithm 12 "
                     "uninitialized r_share[e] accumulator, H7 Algorithms 8/9 BAVC queue and padding "
                     "guards, H8 Algorithms 8/9 hidden-leaf commitment order, H9 Sec. 3.2.5 Gray-code "
                     "MSB-vs-LSB bit order, H10 Sec. 2.2/Algorithms 17-18 mux-tree incomplete-last-mux "
                     "leaf count across all three categories, H11 Sec. 3.2.6 opposite X^i vs X^(d-2-i) "
                     "powers in P0(X), H12 stale Sec. 4.1 prose parameters contradicting Tables 4/5, "
                     "H13 Algorithm 2 KeyGen seed_sk/seed_pk sampling order vs. sdith_keygen); "
                     "no forgery, key recovery or other security impact is shown."),
    }
    gcc = shutil.which("gcc", path="/usr/bin") or shutil.which("gcc")
    pdftotext = shutil.which("pdftotext")
    if not gcc or not pdftotext:
        result.update(status="SKIP", reason="gcc or pdftotext not found", checks={}, measurements={},
                      source_sha256={}, not_covered=[])
        emit(result, args.output)
        return 77

    source_sha = {"SDitH-spec.pdf": SPEC_SHA256}
    pinned_ok = sha(SPEC) == SPEC_SHA256
    for rel, digest in SOURCE_SHA256.items():
        for tree in ("Reference_Implementation", "Optimized_Implementation"):
            pattern = f"{tree}/*/{rel}"
            source_sha[pattern] = digest
            files = sorted(PKG.glob(pattern))
            pinned_ok &= len(files) == 12 and all(sha(p) == digest for p in files)

    anchors, pdf_pages = spec_pages(pdftotext)
    checks: dict = {"sources_and_spec_pinned": pinned_ok}
    meas: dict = {}

    sign_c = (REF / "cat1_fast/generator/sign.c").read_text()
    sig_c = (REF / "cat1_fast/src/sdith_signature.c").read_text()
    params_c = (REF / "cat1_fast/src/sdith_signature_parameters.c").read_text()
    prng_c = (REF / "cat1_fast/src/sdith_prng.c").read_text()
    ggm_c = (REF / "cat1_fast/src/ggm.c").read_text()
    rsd_c = (REF / "cat1_fast/src/rsd.c").read_text()
    vole_c = (REF / "cat1_fast/src/vole_expansion.c").read_text()
    piop_c = (REF / "cat1_fast/src/piop_circuit.c").read_text()
    v2p_c = (REF / "cat1_fast/src/vole_to_piop.c").read_text()

    with tempfile.TemporaryDirectory(prefix="sdith-se3-") as tmp:
        work = Path(tmp)
        with ThreadPoolExecutor(max_workers=len(H1_SETS)) as bex:
            bfuts = {name: bex.submit(build, gcc, work, name, variants=(name == "cat1_fast"), muxpad=True)
                     for name in H1_SETS}
            exes = {name: fut.result() for name, fut in bfuts.items()}

        # Kick off independent C subprocess batches concurrently across cores
        pool = ThreadPoolExecutor(max_workers=16)
        try:
            h4_slices = [(i * 50, min((i + 1) * 50, H4_SIGS)) for i in range((H4_SIGS + 49) // 50)]
            h4_files = [work / f"sigs_{lo}_{hi}.bin" for lo, hi in h4_slices]
            h4_futs = [pool.submit(run, [str(exes["cat1_fast"]["normal"]), "sigs", str(H4_SEED),
                                         str(H4_SIGS), str(sf), str(lo), str(hi)], timeout=600)
                       for (lo, hi), sf in zip(h4_slices, h4_files)]
            h1_futs = [pool.submit(run, [str(exes[name]["normal"]), "witenc", str(seed)], timeout=300)
                       for name in H1_SETS for seed in H1_SEEDS]
            h2_norm_futs = [pool.submit(run, [str(exes["cat1_fast"]["normal"]), "selfverify", str(seed)], timeout=300)
                            for seed in H2_SEEDS]
            h2_ng_futs = [pool.submit(run, [str(exes["cat1_fast"]["nogray"]), "selfverify", str(seed)], timeout=300)
                          for seed in H2_SEEDS]
            hd = work / "h3"
            hd.mkdir()
            h3_fut = pool.submit(run, [str(exes["cat1_fast"]["normal"]), "dumph", str(H3_SEED), str(hd)])
            h6_ctrl_fut = pool.submit(run, [str(exes["cat1_fast"]["normal"]), "dirtyverify", str(H6_SEED), str(H6_SIGS)],
                                      timeout=300)
            h6_nz_fut = pool.submit(run, [str(exes["cat1_fast"]["nozeroq"]), "dirtyverify", str(H6_SEED), str(H6_SIGS)],
                                    timeout=300)
            h8_fut = pool.submit(run, [str(exes["cat1_fast"]["normal"]), "cmtorder", str(H8_SEED), str(H8_SIGS)],
                                 timeout=300)
            h9_gd_futs = {sname: pool.submit(run, [str(exes[sname]["normal"]), "graydelta", str(H9_SEED), str(H9_TRIALS)],
                                             timeout=120)
                          for sname in ("cat1_fast", "cat3_fast", "cat5_fast")}
            sig_code_f = work / "h9_code.sigs"
            sig_lit_f = work / "h9_lit.sigs"
            h9_cself_fut = pool.submit(run, [str(exes["cat1_fast"]["normal"]), "signfile", str(H9_SEED), str(H9_SIGS),
                                             str(sig_code_f)], timeout=300)
            h9_lself_fut = pool.submit(run, [str(exes["cat1_fast"]["litgray"]), "signfile", str(H9_SEED), str(H9_SIGS),
                                             str(sig_lit_f)], timeout=300)
            h10_m0_fut = pool.submit(run, [str(exes["cat1_fast"]["normal"]), "muxcheck", str(H10_SEED), "0"], timeout=180)
            h10_m1_fut = pool.submit(run, [str(exes["cat1_fast"]["normal"]), "muxcheck", str(H10_SEED), "1"], timeout=180)
            h10_sf = {sname: work / f"h10_{sname}.sigs" for sname in H1_SETS}
            h10_sign_futs = {sname: pool.submit(run, [str(exes[sname]["normal"]), "signfile", str(H10_SEED), str(H10_SIGS),
                                                      str(h10_sf[sname])], timeout=300)
                             for sname in H1_SETS}
            h11_sigf = work / "h11_cat1.sigs"
            h11_sign_fut = pool.submit(run, [str(exes["cat1_fast"]["normal"]), "signfile", str(H11_SEED), str(H11_SIGS),
                                             str(h11_sigf)], timeout=300)
            h13_futs = [pool.submit(run, [str(exes[name]["normal"]), "seedorder", str(seed)], timeout=300)
                        for name in H13_SETS for seed in H13_SEEDS]

            # ---------------- H1: Algorithm 1 witness encoding vs. mux convention
            h1 = {"control_accept": 0, "code_reencode_identical": 0, "alg1_differs": 0, "alg1_accept": 0}
            n1 = len(h1_futs)
            for fut in h1_futs:
                r = kv(fut.result().stdout)
                for k in h1:
                    h1[k] += r[k]
            # the code's one-hot convention (rsd.c) and the mux gate (piop_circuit.c) agree with Sec. 3.2.6
            code_conv = "const uint32_t one_hot = (UINT32_C(1) << sij) >> 1;" in rsd_c
            checks["H1_alg1_witness_encoding_rejected"] = (
                anchors["H1_alg1"] and anchors["H1_mux"] and code_conv
                and h1["control_accept"] == n1 and h1["code_reencode_identical"] == n1
                and h1["alg1_differs"] == n1 and h1["alg1_accept"] == 0)
            meas["H1"] = {"spec_displayed_pages": [11, 34], "spec_pdf_pages": [13, 36],
                          "spec_text": "Alg.1 l.10-11 keeps e_0..e_{mu-2}; Sec.3.2.6 Mux(b,u)=u0+sum b_{j-1}(u_j-u0)",
                          "keys": n1, "sets": list(H1_SETS),
                          "unmodified_accepted": h1["control_accept"],
                          "code_convention_reencode_identical": h1["code_reencode_identical"],
                          "alg1_encoding_differs_from_sk": h1["alg1_differs"],
                          "alg1_encoding_accepted": h1["alg1_accept"]}

            # ---------------- H2: psi(istar) without phi_Gray
            normal_ok = sum(kv(f.result().stdout)["accept"] for f in h2_norm_futs)
            nogray_ok = sum(kv(f.result().stdout)["accept"] for f in h2_ng_futs)
            checks["H2_psi_without_gray_rejects_own_signatures"] = (
                anchors["H2_alg11"] and anchors["H2_alg11_l4"] and anchors["H2_alg12_l4"] and anchors["H2_alg12_l14"]
                and vole_c.count(NOGRAY_OLD) == 1
                and normal_ok == len(H2_SEEDS) and nogray_ok == 0)
            meas["H2"] = {"spec_displayed_pages": [29, 30], "spec_pdf_pages": [31, 32],
                          "spec_text": "Alg.11 l.4 and Alg.12 l.4: Delta_inv <- psi([i*[0..tau-1]]); Alg.12 l.14 uses phi_Gray(i*[e])",
                          "set": "cat1_fast", "signatures": len(H2_SEEDS),
                          "unmodified_build_accepts": normal_ok, "no_gray_build_accepts": nogray_ok}

            # ---------------- H3: ExpandH layout
            info = kv(h3_fut.result().stdout)
            lam, codim, kcols = info["lambda"], info["codim"], info["k"]
            pk = (hd / "pk.bin").read_bytes()
            hb = (hd / "H.bin").read_bytes()
            cb = (codim + 7) // 8
            rk = aes128_expand(pk[:lam // 8])          # PRG.Init(seedpk), no salt, no tweak
            cache: dict = {}

            def block(i):
                if i not in cache:
                    cache[i] = aes128_encrypt(rk, i.to_bytes(16, "little"))
                return cache[i]

            def stream_bits(start, n):                 # bits [start, start+n) of the PRG output, LSB-first per byte
                b0, b1 = start // 128, (start + n - 1) // 128
                s = b"".join(block(i) for i in range(b0, b1 + 1))
                return bits_of(s, start - 128 * b0, n)

            bpr = (codim + 127) // 128
            colset = list(range(10)) + [kcols // 2, kcols - 1]
            code_layout = seq_layout = 0
            seq_match_cols = []
            for i in colset:
                col = int.from_bytes(hb[i * cb:(i + 1) * cb], "little")
                if col == stream_bits(i * bpr * 128, codim):
                    code_layout += 1
                if col == stream_bits(i * codim, codim):
                    seq_layout += 1
                    seq_match_cols.append(i)
            aes_kat = aes128_encrypt(aes128_expand(bytes.fromhex("000102030405060708090a0b0c0d0e0f")),
                                     bytes.fromhex("00112233445566778899aabbccddeeff")).hex() \
                == "69c4e0d86a7b0430d8cdb78070b4c55a"
            checks["H3_expandh_not_one_sequential_stream"] = (
                anchors["H3_prg_alg6"] and anchors["H3_expandh"] and anchors["H3_sample_f2"] and aes_kat
                and lam == 128 and code_layout == len(colset) and seq_match_cols == [0])
            meas["H3"] = {"spec_displayed_pages": [17, 18], "spec_pdf_pages": [19, 20],
                          "spec_text": "ExpandH: colsH'[i] <- SampleFieldElements(prg, Fq, n-k) from one PRG (Alg.6 CTR) stream",
                          "set": "cat1_fast", "codim_bits": codim, "columns_k": kcols,
                          "blocks_per_column_code": bpr, "columns_tested": colset,
                          "columns_matching_code_layout": code_layout,
                          "columns_matching_sequential_stream": seq_layout,
                          "sequential_matching_column_indices": seq_match_cols}

            # ---------------- H4/H5: challenge layout and signature field order
            h4_infos = [kv(f.result().stdout) for f in h4_futs]
            s_info = dict(h4_infos[0])
            s_info["failed"] = sum(d["failed"] for d in h4_infos)
            raw = b"".join(sf.read_bytes() for sf in h4_files)
            S, lam, kap, tau, topen_cap, wpow = (
                s_info["sigbytes"], s_info["lambda"], s_info["kappa"],
                s_info["tau"], s_info["topen"], s_info["w"]
            )
            lam_bytes = lam // 8
            hb2 = 2 * lam_bytes
            total_leaves = tau * (1 << kap)
            nsig = len(raw) // S
            code_ok = spec_ok = same_e0 = same_idx = tot_idx = h5_spec_pos = 0
            sig_code_indices: list[list[int]] = []
            for i in range(nsig):
                s = raw[i * S:(i + 1) * S]
                hp, ctr = s[S - 4 - hb2:S - 4], s[S - 4:]
                out = hashlib.shake_128(hp + ctr).digest(4 * tau + 16)
                code_ok += bits_of(out, kap * tau, wpow) == 0                      # code: vpow = bits [k*tau, k*tau+w)
                spec_ok += bits_of(out[4 * tau:], 0, wpow) == 0                     # spec: after tau 4-byte draws
                spec_idx = [int.from_bytes(out[4 * e:4 * e + 4], "little") % (1 << kap) for e in range(tau)]
                code_idx = [bits_of(out, e * kap, kap) for e in range(tau)]
                sig_code_indices.append(code_idx)
                same_e0 += spec_idx[0] == code_idx[0]          # identical by construction (bits 0..k-1)
                same_idx += sum(a == b for a, b in zip(spec_idx[1:], code_idx[1:]))
                tot_idx += tau - 1
                # H5: Alg.3 l.9 puts hpiop right after the salt
                hp_spec = s[lam_bytes:lam_bytes + hb2]
                out2 = hashlib.shake_128(hp_spec + ctr).digest(4 * tau + 16)
                h5_spec_pos += bits_of(out2, kap * tau, wpow) == 0
            cipher_src = (
                "const uint8_t PROOFOW_H0_PREFIX = 5;" in sig_c and "const uint8_t PROOFOW_H1_PREFIX = 6;" in sig_c
                and prng_c.count("xof_init_and_seed_shake128(&xof, &PROOFOW_H0_PREFIX, 1);") == 1)
            init_fn = prng_c[prng_c.index("EXPORT void proofow_init_cipher_cat1_ref"):]
            init_fn = init_fn[:init_fn.index("\n}\n")]
            counter_free = "ctr" not in init_fn                                     # first XOF(5 || hpiop): no counter
            shake_src = ("xof_init_and_seed_shake128(&ctx, s->h_piop, H_PIOP_BYTES);\n    xof_seed_shake128(&ctx, &ctr, 4);"
                         in prng_c and "extract_kappabit_uint(s->w, s->kappa_tau, s->delta0_and_vgrind)" in prng_c)
            checks["H4_challenge_layout_differs_from_spec"] = (
                anchors["H4_xof"] and anchors["H4_istar"] and anchors["H4_vpow"] and anchors["H4_sampleintegers"]
                and s_info["variant"] == 0 and s_info["failed"] == 0 and nsig == H4_SIGS
                and code_ok == nsig and spec_ok < nsig // 4 and shake_src and cipher_src and counter_free)
            meas["H4"] = {"spec_displayed_pages": [18, 19], "spec_pdf_pages": [20, 21],
                          "spec_text": "ExpandEvaluationChallenge: i*[e] <- SampleIntegers(xof,{0..2^k-1},tau) (4 bytes each), then vpow <- SampleFieldElements(xof,F2,w)",
                          "set": "cat1_fast", "signatures": nsig, "kappa": kap, "tau": tau, "w": wpow,
                          "code_layout_vpow_zero": code_ok, "spec_layout_vpow_zero": spec_ok,
                          "spec_layout_expected": round(nsig / 2 ** wpow, 1),
                          "istar_agreement_e0": same_e0,
                          "istar_agreement_e_ge_1": same_idx, "istar_indices_e_ge_1": tot_idx,
                          "istar_agreement_e_ge_1_expected": round(tot_idx / 2 ** kap, 1),
                          "cipher_variant": "source only: prefixes 5/6 (sdith_signature.c:11-12), "
                                            "first XOF(5 || hpiop) without counter (sdith_prng.c:323-347)"}
            order = re.findall(r"MAP_FIELD\(sign_fields, res\.(\w+),", sig_c)
            code_order = ["global_salt", "ggm_sibling_path", "ggm_hidden_leaf_cmt", "corr_u", "cchk_u",
                          "circuit_in_pub", "circuit_cz_pub", "hash_piop", "proofow_ctr_reveal"]
            checks["H5_signature_field_order_differs_from_alg3"] = (
                anchors["H5_alg3_l9"] and order == code_order
                and code_ok == nsig and h5_spec_pos < nsig // 4)
            meas["H5"] = {"spec_displayed_pages": [13], "spec_pdf_pages": [15],
                          "spec_text": "Alg.3 l.9: Serialize(salt || hpiop || aux || pdecom || (alpha_2..alpha_d))",
                          "code_order": code_order, "signatures": nsig,
                          "grinding_holds_with_hpiop_at_code_tail": code_ok,
                          "grinding_holds_with_hpiop_at_alg3_position": h5_spec_pos}

            # ---------------- H6: uninitialized r_share[e] accumulator in Algorithm 12
            page32 = pdf_pages[30 + PAGE_OFFSET]
            rshare_uninitialized_in_alg12 = ("rshare [e] =" not in page32 and "rshare [e] ←" not in page32)
            h6_ctrl = kv(h6_ctrl_fut.result().stdout)["accept"]
            h6_nozero = kv(h6_nz_fut.result().stdout)["accept"]
            checks["H6_alg12_uninitialized_rshare_rejects_on_reused_scratch"] = (
                anchors["H6_alg12_l10"] and anchors["H6_alg12_l12"] and anchors["H6_alg12_l14"]
                and anchors["H6_alg12_l16"] and anchors["H6_alg12_l17"]
                and rshare_uninitialized_in_alg12 and vole_c.count(NOZEROQ_OLD) == 1
                and h6_ctrl == H6_SIGS and h6_nozero == 0)
            meas["H6"] = {"spec_displayed_pages": [30], "spec_pdf_pages": [32],
                          "spec_text": ("Alg.12 l.10 sets r_eval[e] = 0 without initializing r_share[e]; "
                                        "l.12 prints seed[e][i]; l.14 and l.16 accumulate r_share[e] += ... "
                                        "(with l.16 printing phi_{mu_e}); l.17 reads Q <- [r_share[0..tau-1]]"),
                          "set": "cat1_fast", "signatures": H6_SIGS,
                          "rshare_never_initialized_on_page": rshare_uninitialized_in_alg12,
                          "code_memset_q_control_accepts": h6_ctrl,
                          "uninitialized_rshare_build_accepts": h6_nozero}

            # ---------------- H7: BAVC.Open and BAVC.Reconstruct queue and padding guards
            code_climb_src = (
                "while (*bstart != 1)" in ggm_c
                and "for (uint32_t hidden_idx = hidden_nodes_idx[istart]; hidden_idx != 1; hidden_idx >>= 1)" in vole_c
                and "while ((first_idx = node_indexes[istart]) != 1)" in vole_c
            )
            sig_code_cov_ok = sig_pad_code_ok = sig_alg9_pad_guard_ok = sig_alg9_nodes_ok = 0
            sig_alg8_dropped = sig_alg8_max_omitted = 0
            path_bytes = topen_cap * lam_bytes
            path_bits = path_bytes * 8
            for idx_s, code_idx in enumerate(sig_code_indices):
                s = raw[idx_s * S:(idx_s + 1) * S]
                path_field = s[lam_bytes:lam_bytes + path_bytes]
                leaves_sorted = sorted(total_leaves + code_idx[e] * tau + e for e in range(tau))
                csibs = code_bavc_siblings(leaves_sorted)
                om_c, lk_c = omitted_and_leaked_leaves(csibs, leaves_sorted, total_leaves)
                if om_c == 0 and lk_c == 0 and len(csibs) <= topen_cap:
                    sig_code_cov_ok += 1
                tail = path_field[len(csibs) * lam_bytes:]
                if len(path_field) * 8 == path_bits and all(b == 0 for b in tail):
                    sig_pad_code_ok += 1
                # Literal Alg.9 l.12 tests |path| < T_open * lambda on a path padded to T_open * lambda bits
                rem_bits = len(path_field) * 8
                if csibs and (rem_bits < path_bits):
                    sig_alg9_pad_guard_ok += 1
                # Literal Alg.9 l.20-21 write nodes[2i..2i+1] from uninitialized nodes[i] while testing tree[i]
                tree_prefill = {sib for sib in csibs}
                nodes_populated: set[int] = set()
                alg9_bad_read = False
                for node_i in range(1, total_leaves):
                    if node_i in tree_prefill:
                        if node_i not in nodes_populated:
                            alg9_bad_read = True
                        nodes_populated.add(2 * node_i)
                        nodes_populated.add(2 * node_i + 1)
                if not alg9_bad_read and len(nodes_populated) >= total_leaves - tau:
                    sig_alg9_nodes_ok += 1
                a8sibs = alg8_literal_siblings(leaves_sorted, topen_cap)
                if a8sibs != csibs:
                    sig_alg8_dropped += 1
                    om_a, _ = omitted_and_leaked_leaves(a8sibs or [], leaves_sorted, total_leaves)
                    sig_alg8_max_omitted = max(sig_alg8_max_omitted, om_a)

            sweep_valid = sweep_code_ok = sweep_alg8_dropped = sweep_max_omitted = 0
            for trial in range(H7_SWEEP):
                digest = hashlib.shake_128(trial.to_bytes(8, "little")).digest(32)
                istar = [bits_of(digest, e * kap, kap) for e in range(tau)]
                if all(v == 0 for v in istar):
                    continue
                leaves_sorted = sorted(total_leaves + istar[e] * tau + e for e in range(tau))
                csibs = code_bavc_siblings(leaves_sorted)
                if len(csibs) > topen_cap:
                    continue
                sweep_valid += 1
                a8sibs = alg8_literal_siblings(leaves_sorted, topen_cap)
                if a8sibs == csibs:
                    sweep_code_ok += 1
                else:
                    om_c, lk_c = omitted_and_leaked_leaves(csibs, leaves_sorted, total_leaves)
                    if om_c == 0 and lk_c == 0:
                        sweep_code_ok += 1
                    sweep_alg8_dropped += 1
                    om_a, _ = omitted_and_leaked_leaves(a8sibs or [], leaves_sorted, total_leaves)
                    sweep_max_omitted = max(sweep_max_omitted, om_a)

            checks["H7_bavc_queue_and_padding_guards_fail"] = (
                anchors["H7_alg8_title"] and anchors["H7_alg8_l7_8"] and anchors["H7_alg8_l17"]
                and anchors["H7_alg9_title"] and anchors["H7_alg9_l7_8"] and anchors["H7_alg9_l12"]
                and anchors["H7_alg9_l13"] and anchors["H7_alg9_l20_21"]
                and code_climb_src
                and sig_code_cov_ok == nsig and sig_pad_code_ok == nsig
                and sig_alg9_pad_guard_ok == 0 and sig_alg9_nodes_ok == 0
                and sweep_valid > 4000 and sweep_code_ok == sweep_valid
                and sweep_alg8_dropped > 100 and sweep_max_omitted == 1024)
            meas["H7"] = {"spec_displayed_pages": [23, 24], "spec_pdf_pages": [25, 26],
                          "spec_text": ("Alg.8/9 l.7-8 test |queue| >= 2 after Dequeue() without climb-to-root; "
                                        "Alg.8 l.17 pads path to T_open*lambda bits while Alg.9 l.12 guards "
                                        "consumption with |path| < T_open*lambda and l.20-21 read nodes[i] "
                                        "instead of tree[i]"),
                          "set": "cat1_fast",
                          "honest_signatures_tested": nsig,
                          "code_queue_and_padding_valid_on_signatures": sig_pad_code_ok,
                          "alg8_dropped_siblings_on_400_signatures": sig_alg8_dropped,
                          "alg8_max_omitted_leaves_on_400_signatures": sig_alg8_max_omitted,
                          "alg9_line12_padding_guard_accepts": sig_alg9_pad_guard_ok,
                          "alg9_line21_tree_nodes_reconstructs": sig_alg9_nodes_ok,
                          "challenge_sweep_trials": H7_SWEEP,
                          "challenge_sweep_valid_topen": sweep_valid,
                          "challenge_sweep_code_full_coverage": sweep_code_ok,
                          "challenge_sweep_alg8_dropped_siblings": sweep_alg8_dropped,
                          "challenge_sweep_alg8_dropped_pct": round(100.0 * sweep_alg8_dropped / sweep_valid, 2),
                          "challenge_sweep_alg8_max_omitted_leaves": sweep_max_omitted}

            # ---------------- H8: hidden-leaf commitment serialization order
            quicksort_src = (
                "quickSort(hidden_leaves, 0, tau - 1);" in ggm_c
                and "hidden leaves commits (in increasing leaf order)" in vole_c
            )
            non_monotone_400 = 0
            for code_idx in sig_code_indices:
                rep_leaves = [total_leaves + code_idx[e] * tau + e for e in range(tau)]
                if rep_leaves != sorted(rep_leaves):
                    non_monotone_400 += 1
            h8_c = kv(h8_fut.result().stdout)
            checks["H8_hidden_leaf_commitments_sorted_not_repetition_order"] = (
                anchors["H8_alg8_l18"] and anchors["H8_alg9_l29"] and quicksort_src
                and non_monotone_400 == nsig
                and h8_c["non_monotone"] == H8_SIGS
                and h8_c["alg8_accept"] == 0
                and h8_c["sorted_control_accept"] == H8_SIGS)
            meas["H8"] = {"spec_displayed_pages": [23, 24], "spec_pdf_pages": [25, 26],
                          "spec_text": ("Alg.8 l.18 and Alg.9 l.22-29 serialize commit_{i*} in repetition order "
                                        "e = 0..tau-1; ggm.c:155-161 and vole_expansion.c:465-472,725-729 sort "
                                        "by increasing GGM leaf index L + i*[e]*tau + e"),
                          "set": "cat1_fast",
                          "signatures_checked_order": nsig,
                          "non_monotone_leaf_index_tuples": non_monotone_400,
                          "repetition_order_matches_sorted_order": nsig - non_monotone_400,
                          "runtime_permutation_trials": H8_SIGS,
                          "alg8_repetition_order_accepted": h8_c["alg8_accept"],
                          "code_sorted_leaf_order_control_accepted": h8_c["sorted_control_accept"]}

            # ---------------- H9: Gray-code MSB-vs-LSB bit order (Sec. 3.2.5 vs vole_expansion.c)
            def phi_gray_literal_msb(val: int, kbits: int) -> list[int]:
                b = [(val >> j) & 1 for j in range(kbits)]
                v = [b[kbits - 1 - t] for t in range(kbits)]
                return [x ^ y for x, y in zip(v, [0] + v[:-1])]

            def chunk_bitrev(dval: int, kbits: int, ntau: int) -> int:
                out_v = 0
                mask = (1 << kbits) - 1
                for e in range(ntau):
                    c = (dval >> (e * kbits)) & mask
                    rev = 0
                    for j in range(kbits):
                        rev |= ((c >> j) & 1) << (kbits - 1 - j)
                    out_v |= rev << (e * kbits)
                return out_v

            gray_profiles = [
                ("cat1_fast", 7, 18), ("cat1_short", 11, 11),
                ("cat3_fast", 7, 27), ("cat3_short", 11, 17),
                ("cat5_fast", 7, 36), ("cat5_short", 11, 23),
                ("cat1_fast_cipherpow", 7, 17), ("cat3_fast_cipherpow", 7, 26),
            ]
            rng_h9 = random.Random(0)
            h9_model = {}
            for pname, kbits, ntau in gray_profiles:
                eq_lit = eq_rev = 0
                for _ in range(H9_TRIALS):
                    istar = [rng_h9.randrange(1 << kbits) for _ in range(ntau)]
                    lit_bits = [bit for x in istar for bit in phi_gray_literal_msb(x, kbits)]
                    lit_val = sum(bit << idx for idx, bit in enumerate(lit_bits))
                    code_val = 0
                    for e, x in enumerate(istar):
                        code_val ^= (x ^ (x >> 1)) << (e * kbits)
                    eq_lit += int(lit_val == code_val)
                    eq_rev += int(lit_val == chunk_bitrev(code_val, kbits, ntau))
                h9_model[pname] = {"trials": H9_TRIALS, "literal_eq_code": eq_lit,
                                   "literal_eq_bitrev_code": eq_rev}

            # Live C delta1_from_delta0_ref check on cat1_fast, cat3_fast, cat5_fast
            h9_live_c = {}
            for sname, kbits, ntau in (("cat1_fast", 7, 18), ("cat3_fast", 7, 27), ("cat5_fast", 7, 36)):
                lines = h9_gd_futs[sname].result().stdout.strip().splitlines()
                c_eq_lsb = c_eq_msb = 0
                for line in lines:
                    h_d0, h_d1 = line.split()
                    d0_b = bytes.fromhex(h_d0)
                    d1_int = int.from_bytes(bytes.fromhex(h_d1), "little")
                    istar = [bits_of(d0_b, e * kbits, kbits) for e in range(ntau)]
                    lsb_val = 0
                    for e, x in enumerate(istar):
                        lsb_val ^= (x ^ (x >> 1)) << (e * kbits)
                    msb_val = chunk_bitrev(lsb_val, kbits, ntau)
                    c_eq_lsb += int(d1_int == lsb_val)
                    c_eq_msb += int(d1_int == msb_val)
                h9_live_c[sname] = {"trials": len(lines), "c_eq_lsb": c_eq_lsb, "c_eq_msb": c_eq_msb}

            h9_code_self = kv(h9_cself_fut.result().stdout)["self_accept"]
            h9_lit_self = kv(h9_lself_fut.result().stdout)["self_accept"]
            h9_cvl_fut = pool.submit(run, [str(exes["cat1_fast"]["normal"]), "verifyfile", str(H9_SEED), str(H9_SIGS),
                                           str(sig_lit_f)], timeout=300)
            h9_lvc_fut = pool.submit(run, [str(exes["cat1_fast"]["litgray"]), "verifyfile", str(H9_SEED), str(H9_SIGS),
                                           str(sig_code_f)], timeout=300)
            h9_code_ver_lit = kv(h9_cvl_fut.result().stdout)["accept"]
            h9_lit_ver_code = kv(h9_lvc_fut.result().stdout)["accept"]
            checks["H9_gray_code_msb_vs_lsb_bit_order_mismatch"] = (
                anchors["H9_gray_def"] and anchors["H9_bink_msb"] and anchors["H9_psi_def"]
                and all(v["literal_eq_code"] == 0 and v["literal_eq_bitrev_code"] == H9_TRIALS for v in h9_model.values())
                and all(v["trials"] == H9_TRIALS and v["c_eq_lsb"] == H9_TRIALS and v["c_eq_msb"] == 0
                        for v in h9_live_c.values())
                and h9_code_self == H9_SIGS and h9_lit_self == H9_SIGS
                and h9_code_ver_lit == 0 and h9_lit_ver_code == 0)
            meas["H9"] = {"spec_displayed_pages": [25, 26], "spec_pdf_pages": [27, 28],
                          "spec_text": ("Sec. 3.2.5 defines bin_kappa(i) = (b_{kappa-1},...,b_0) MSB-first "
                                        "and psi(v) = sum v_i xi^i, whereas vole_expansion.c:46 uses "
                                        "LSB-first xorto_kappabit_uint(..., pos ^ (pos >> 1))"),
                          "model_per_profile": h9_model,
                          "live_c_delta1_from_delta0_ref": h9_live_c,
                          "cat1_fast_end_to_end": {
                              "signatures": H9_SIGS,
                              "code_self_accept": h9_code_self,
                              "literal_gray_self_accept": h9_lit_self,
                              "code_verifies_literal_gray": h9_code_ver_lit,
                              "literal_gray_verifies_code": h9_lit_ver_code,
                          }}

            # ---------------- H10: Mux-tree incomplete-last-mux leaf count across all three categories
            mux_inc_src = "uint64_t last_arity = num_inputs_at_depth - j * arities[d];" in piop_c

            def parse_muxcheck(stdout_txt: str) -> dict:
                out_m = {}
                for line in stdout_txt.strip().splitlines():
                    toks = line.split()
                    cname = toks[0]
                    nums = [int(x) for x in toks[1:13]]
                    aliases = {}
                    for tok in toks[13:]:
                        k_a, v_a = tok.split(":")
                        aliases[int(k_a)] = int(v_a)
                    out_m[cname] = {
                        "m": nums[0], "P": nums[1], "ctrl_bits": nums[2],
                        "unitary": nums[3], "unitary_zero": nums[4],
                        "nonunitary": nums[5], "nonunitary_nonzero": nums[6],
                        "in_range_identity": nums[7], "out_of_range_aliased": nums[8],
                        "sentinel_selected": nums[9], "nonmarker": nums[10],
                        "encode_roundtrip": nums[11], "aliases": aliases,
                    }
                return out_m

            h10_code_mux = parse_muxcheck(h10_m0_fut.result().stdout)
            h10_full_mux = parse_muxcheck(h10_m1_fut.result().stdout)
            expected_aliases = {
                "cat1": {185: 184, 186: 184, 187: 184, 188: 176, 189: 177, 190: 178, 191: 179},
                "cat3": {252: 240, 253: 241, 254: 242, 255: 243},
                "cat5": {191: 188},
            }
            h10_mux_invariants_ok = (
                h10_code_mux["cat1"]["m"] == 185 and h10_code_mux["cat1"]["P"] == 192
                and h10_code_mux["cat3"]["m"] == 252 and h10_code_mux["cat3"]["P"] == 256
                and h10_code_mux["cat5"]["m"] == 191 and h10_code_mux["cat5"]["P"] == 192
                and all(
                    v["m"] < v["P"]
                    and v["unitary"] == v["P"] and v["unitary_zero"] == v["P"]
                    and v["nonunitary_nonzero"] == v["nonunitary"]
                    and v["in_range_identity"] == v["m"]
                    and v["out_of_range_aliased"] == v["P"] - v["m"]
                    and v["sentinel_selected"] == 0 and v["nonmarker"] == 0
                    and v["encode_roundtrip"] == v["m"]
                    and v["aliases"] == expected_aliases[c]
                    for c, v in h10_code_mux.items()
                )
                and all(
                    h10_full_mux[c]["sentinel_selected"] == h10_full_mux[c]["P"] - h10_full_mux[c]["m"]
                    for c in ("cat1", "cat3", "cat5")
                )
            )
            h10_c_acc = {sname: kv(h10_sign_futs[sname].result().stdout)["self_accept"] for sname in H1_SETS}
            h10_ver_futs = {sname: pool.submit(run, [str(exes[sname]["muxpad"]), "verifyfile", str(H10_SEED),
                                                     str(H10_SIGS), str(h10_sf[sname])], timeout=300)
                            for sname in H1_SETS}
            h10_interop = {
                sname: {"signatures": H10_SIGS, "code_verifier_accept": h10_c_acc[sname],
                        "literal_padded_verifier_accept": kv(h10_ver_futs[sname].result().stdout)["accept"]}
                for sname in H1_SETS
            }
            checks["H10_mux_tree_incomplete_last_mux_all_categories"] = (
                anchors["H10_sec22_prod"] and anchors["H10_alg17_l1"]
                and anchors["H10_alg17_l3_4"] and anchors["H10_alg17_typo"]
                and mux_inc_src and h10_mux_invariants_ok
                and all(v["code_verifier_accept"] == H10_SIGS and v["literal_padded_verifier_accept"] == 0
                        for v in h10_interop.values()))
            meas["H10"] = {"spec_displayed_pages": [8, 35], "spec_pdf_pages": [10, 37],
                           "spec_text": ("Sec. 2.2 requires mu_1*...*mu_d = n/w and Alg.17/18 index full "
                                         "product P leaves (and Alg.17 l.4 typos node_{j,l} in an h loop); "
                                         "code handles m = 185 < 192 (cat1), 252 < 256 (cat3), 191 < 192 (cat5) "
                                         "with an incomplete last mux per layer (piop_circuit.c:701-711,831-842)"),
                           "submitted_mux_exhaustive": h10_code_mux,
                           "literal_contiguous_P_sentinel_hits": {c: h10_full_mux[c]["sentinel_selected"]
                                                                  for c in ("cat1", "cat3", "cat5")},
                           "literal_zero_padded_verifier_interop": h10_interop}

            # ---------------- H11: Opposite X^i vs X^(d-2-i) powers in P0(X) (Sec. 3.2.6 p.31)
            p0_code_src = (
                "prover_flambda_deg1_to_degd_vole_ref" in v2p_c
                and "prover_flambda_degd_std_to_cst_vole_ct_ref" in v2p_c
                and P0ASC_OLD_1 in sig_c and P0ASC_OLD_2 in sig_c
            )
            h11_ctrl_acc = kv(h11_sign_fut.result().stdout)["self_accept"]
            h11_p0asc_acc = kv(run([str(exes["cat1_fast"]["p0asc"]), "verifyfile", str(H11_SEED), str(H11_SIGS),
                                    str(h11_sigf)], timeout=300).stdout)["accept"]
            checks["H11_p0_opposite_x_powers_rejected"] = (
                anchors["H11_p0_desc"] and anchors["H11_p0_asc"] and anchors["H11_p0_1idx"]
                and anchors["H11_alg13_l7"] and p0_code_src
                and h11_ctrl_acc == H11_SIGS and h11_p0asc_acc == 0)
            meas["H11"] = {"spec_displayed_pages": [31, 32], "spec_pdf_pages": [33, 34],
                           "spec_text": ("Sec. 3.2.6 p.31 first bullet and Alg.13/14 p.32 use X^(d-2-i); "
                                         "Sec. 3.2.6 p.31 'Parsing the input polynomials' uses X^i with 1-based P_rnd"),
                           "set": "cat1_fast", "signatures": H11_SIGS,
                           "unmodified_verifier_accepts": h11_ctrl_acc,
                           "literal_prose_xi_verifier_accepts": h11_p0asc_acc}

            # ---------------- H12: Stale Sec. 4.1 prose parameters contradicting Tables 4 and 5
            t45_txt = run([pdftotext, "-layout", "-f", "42", "-l", "43", str(SPEC), "-"]).stdout
            table_rows = re.findall(
                r"SDitH3-L(\d)-gf2-(short|fast)(-cipherpow)?\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+16",
                t45_txt,
            )
            code_params = {}
            for pname, body in re.findall(r"signature_parameters (CAT\d_\w+?)_PARAMETERS = \{(.*?)\};", params_c, re.S):
                def _get(field: str, b: str = body) -> int:
                    m_f = re.search(r"\." + field + r"\s*=\s*(\d+)", b)
                    assert m_f is not None
                    return int(m_f.group(1))
                code_params[pname] = {
                    "kappa": _get("kappa"), "tau": _get("tau"), "w_pow": _get("proofow_w"),
                    "topen": _get("target_topen"), "d": _get("mux_depth"), "lambda": _get("lambda"),
                }
            h12_rows = {}
            h12_table_eq_code = len(table_rows) == 12
            h12_soundness_exact = True
            h12_prose_neg_wpow = {}
            for lvl, spd, cp, ka_s, ta_s, wp_s, to_s in table_rows:
                key = f"CAT{lvl}_{spd.upper()}" + ("_CIPHERPOW" if cp else "")
                label = f"L{lvl}-{spd}{cp or ''}"
                t_k, t_t, t_w, t_to = int(ka_s), int(ta_s), int(wp_s), int(to_s)
                cp_entry = code_params.get(key)
                if not cp_entry or (t_k, t_t, t_w, t_to) != (cp_entry["kappa"], cp_entry["tau"], cp_entry["w_pow"], cp_entry["topen"]):
                    h12_table_eq_code = False
                sound = t_t * t_k - int(round(math.log2(cp_entry["d"]))) + t_w
                if sound != cp_entry["lambda"]:
                    h12_soundness_exact = False
                h12_rows[label] = {"kappa": t_k, "tau": t_t, "w_pow": t_w, "topen": t_to,
                                   "lambda": cp_entry["lambda"], "soundness_lhs": sound}
                if not cp:
                    prose_k = 8 if spd == "fast" else (11 if lvl == "1" else 12)
                    implied_wpow = cp_entry["lambda"] + int(round(math.log2(cp_entry["d"]))) - t_t * prose_k
                    h12_prose_neg_wpow[label] = {"prose_kappa": prose_k, "table_tau": t_t,
                                                 "implied_w_pow": implied_wpow}
            prose_contradictions = (
                all(v["kappa"] == 11 for k, v in h12_rows.items() if "short" in k)
                and all(v["kappa"] == 7 for k, v in h12_rows.items() if "fast" in k)
                and sorted({v["w_pow"] for k, v in h12_rows.items() if "short" in k}) == [5, 7, 9]
                and sorted({v["w_pow"] for k, v in h12_rows.items() if "fast" in k and "cipherpow" not in k}) == [4, 5, 6]
                and sorted({v["w_pow"] for k, v in h12_rows.items() if "fast" in k and "cipherpow" in k}) == [6, 11, 12]
                and sum(1 for v in h12_prose_neg_wpow.values() if v["implied_w_pow"] < 0) == 5
            )
            checks["H12_sec41_prose_contradicts_tables_4_5_and_code"] = (
                anchors["H12_prose_n"] and anchors["H12_prose_wpow"]
                and anchors["H12_table4"] and anchors["H12_table5"]
                and h12_table_eq_code and h12_soundness_exact and prose_contradictions)
            meas["H12"] = {"spec_displayed_pages": [39, 40, 41], "spec_pdf_pages": [41, 42, 43],
                           "spec_text": ("Sec. 4.1 p.39 states N=2^11 (Cat I short), N=2^12 (Cat III/V short), "
                                         "N=2^8 (all fast), w_pow=2 (all fast), w_pow in {2,6,9} (short); "
                                         "Tables 4/5 and sdith_signature_parameters.c use kappa=11 (all short), "
                                         "kappa=7 (all fast), and w_pow in {4,5,6,7,9,11,12}"),
                           "tables_match_code_all_12": h12_table_eq_code,
                           "soundness_formula_exact_all_12": h12_soundness_exact,
                           "table_and_code_parameters": h12_rows,
                           "prose_kappa_implied_w_pow_hash_sets": h12_prose_neg_wpow}

            # ---------------- H13: KeyGen seed_sk / seed_pk order (Alg. 2 l.1-2 vs. sdith_keygen)
            page14 = pdf_pages[12 + PAGE_OFFSET]
            page15 = pdf_pages[13 + PAGE_OFFSET]
            h13_alg2_order = (
                "1: seedsk ← {0, 1}λ" in page14 and "2: seedpk ← {0, 1}λ" in page14
                and page14.index("1: seedsk ← {0, 1}λ") < page14.index("2: seedpk ← {0, 1}λ")
            )
            h13_alg3_order = (
                "3: salt ← {0, 1}λ" in page15 and "4: rseed ← {0, 1}λ" in page15
                and page15.index("3: salt ← {0, 1}λ") < page15.index("4: rseed ← {0, 1}λ")
            )
            h13_src = (
                "randombytes(entropy, entropy_bytes);\n  sdith_keygen(&SIGNATURE_PARAMS, sk, pk, entropy, tmp_space);" in sign_c
                and "memcpy(pk.pkey_seed, entropy, par.lambda_bytes);\n  const uint8_t* skey_seed = (const uint8_t*)entropy + par.lambda_bytes;" in sig_c
                and "memcpy(sign.global_salt, entropy, par.lambda_bytes);\n  memcpy(root_seed, ((uint8_t*)entropy) + par.lambda_bytes, par.lambda_bytes);" in sig_c
            )
            h13 = {k: 0 for k in (
                "kg_one_call", "pk_eq_first", "sk_eq_first", "pk_ne_second",
                "alg2_pk_eq", "alg2_sk_eq", "swap_kp_eq", "code_sv_ok", "alg2_sv_ok",
                "sign_one_call", "sign_salt_eq_first", "sign_salt_ne_second",
            )}
            n13 = len(h13_futs)
            for fut in h13_futs:
                r = kv(fut.result().stdout)
                for k in h13:
                    h13[k] += r[k]
            checks["H13_keygen_seed_sk_seed_pk_order_reversed"] = (
                anchors["H13_sec311_prose"] and anchors["H13_alg2_title"]
                and anchors["H13_alg2_l1_l2"] and anchors["H13_alg3_l3_l4"]
                and h13_alg2_order and h13_alg3_order and h13_src
                and h13["kg_one_call"] == n13
                and h13["pk_eq_first"] == n13 and h13["sk_eq_first"] == n13
                and h13["pk_ne_second"] == n13
                and h13["alg2_pk_eq"] == 0 and h13["alg2_sk_eq"] == 0
                and h13["swap_kp_eq"] == n13
                and h13["code_sv_ok"] == n13 and h13["alg2_sv_ok"] == n13
                and h13["sign_one_call"] == n13
                and h13["sign_salt_eq_first"] == n13
                and h13["sign_salt_ne_second"] == n13)
            meas["H13"] = {"spec_displayed_pages": [11, 12, 13], "spec_pdf_pages": [13, 14, 15],
                           "spec_text": ("Sec. 3.1.1 p.11 and Alg.2 l.1-2 p.12 sample seed_sk first and seed_pk second; "
                                         "generator/sign.c:26-27 and sdith_signature.c:273-274 assign "
                                         "pk.pkey_seed = entropy[0..lambda_bytes) first and "
                                         "skey_seed = entropy[lambda_bytes..2*lambda_bytes) second; "
                                         "Alg.3 l.3-4 p.13 samples salt then rseed, matching sdith_signature.c:349-350"),
                           "keys": n13, "sets": list(H13_SETS),
                           "keygen_single_2lambda_randombytes_call": h13["kg_one_call"],
                           "pk_seed_equals_entropy_first_half": h13["pk_eq_first"],
                           "sk_pk_seed_equals_entropy_first_half": h13["sk_eq_first"],
                           "pk_seed_differs_from_entropy_second_half": h13["pk_ne_second"],
                           "literal_alg2_order_matches_code_pk": h13["alg2_pk_eq"],
                           "literal_alg2_order_matches_code_sk": h13["alg2_sk_eq"],
                           "swapped_halves_matches_code_keypair": h13["swap_kp_eq"],
                           "code_keypair_sign_verify_valid": h13["code_sv_ok"],
                           "literal_alg2_keypair_sign_verify_valid": h13["alg2_sv_ok"],
                           "sign_control_single_2lambda_randombytes_call": h13["sign_one_call"],
                           "sign_control_salt_equals_entropy_first_half": h13["sign_salt_eq_first"],
                           "sign_control_salt_differs_from_entropy_second_half": h13["sign_salt_ne_second"]}
        finally:
            pool.shutdown(wait=True)

    meas["spec_anchor_found"] = anchors
    meas["runtime_seconds"] = round(time.time() - t0, 1)
    checks["spec_text_found_on_cited_pages"] = all(anchors.values())
    result.update(checks=checks, measurements=meas, source_sha256=source_sha, not_covered=[],
                  status="PASS" if all(checks.values()) else "FAIL")
    emit(result, args.output)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
