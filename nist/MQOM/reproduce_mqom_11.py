#!/usr/bin/env python3
"""Reproduce MQOM-11: sig_id = Hash_4(presig_id, msg_hash) omits the grinding
nonce, so a signer holding (sk, salt, mseed) can produce byte-distinct valid
signatures on the same (pk, msg) sharing identical sig_id and salt without a
SHAKE hash collision (contradicting specification section 4.4).

Checks:
  1. Pins SHA-256 digests of MQOM-spec.pdf, sign.c, sign_pre.c, sign_memopt.c,
     sample_challenge_verify.h, verify_stream_ct.c, and verify_stream_ot.c across
     all 36 C directories (18 Reference_Implementation + 18 Optimized_Implementation),
     plus Reference_Implementation_Python/mqom/mqom.py, and verifies the source
     lines computing sig_id before SampleChallenge and validating any nonce via
     DeriveChallenge.
  2. When pdftotext is installed, verifies the verbatim section 4.4 sig_id
     uniqueness statement on physical p.70 (printed p.66) and Algorithms 3, 4,
     9, 10, and 45 on physical pp.26, 27, 31, and 68 of MQOM-spec.pdf.
  3. Builds unmodified Reference_Implementation/mqom3_cat1_gf16_fast_ct and
     Reference_Implementation/mqom3_cat1_gf16_fast_ot in a temporary directory
     (leaving all submitted C and header files untouched) and verifies:
       (a) Honest Sign_default produces deterministic sig_1 with minimal valid
           grinding nonce_1; searching upward with unmodified DeriveChallenge
           finds a second valid grinding nonce_2 > nonce_1 on the exact same
           (sk, msg, salt, mseed) and opens with unmodified BLC_Open to emit
           byte-distinct sig_2.
       (b) Both sig_1 and sig_2 pass unmodified crypto_sign_verify (0),
           Verify_memopt (0), and StreamedVerify (0) while sharing byte-identical
           sig_id and salt, differing in nonce, i*, and thousands of opening bytes.
       (c) Negative controls: flipping 1 bit in sig_1 or sig_2 fails
           crypto_sign_verify (-1), splicing nonce_1 onto sig_2's opening fails
           (-1), and verifying sig_2 against a different message fails (-1).
       (d) Distinct-message control: signing a different message with the same
           (sk, salt, mseed) verifies on the new message (0), fails on the
           original message (-1), and produces a distinct sig_id (same salt).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler or make).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package_v3"
REF = PKG / "Reference_Implementation"
OPT = PKG / "Optimized_Implementation"
SPEC = HERE / "MQOM-spec.pdf"
PY_MQOM = PKG / "Reference_Implementation_Python/mqom/mqom.py"

CANDIDATE = "MQOM-11"

SPEC_SHA256 = "489942de99a8001b77f8abc46bf93524aeb4719c46f23f8f6cb139d9eaeaac45"
PY_MQOM_SHA256 = "7bda23cfb7d830c842116109d1001f44cef15bacfdb00a195262b4a4b1c65648"

PINNED_SHARED = {
    "sign.c": "c39565e40a87bbef179bb5b8eaef7bfed4f6c1526499bd1f550ab0451ff6b04c",
    "sign_pre.c": "17d74fc6fcb043f2807b80eebf1e9daf437df3aaeb96a61c69a602d6e26532b0",
    "sign_memopt.c": "63342497b8904bbeffb01020afdef39e80aa2d52a67c6700d06dc17083958c64",
    "sample_challenge_sign.h": "26d904202841f16fef34585845db3e5740a7c7bb5b0f869ec43997405a4aecb7",
    "sample_challenge_verify.h": "2acc4655272e6b3ae724c35ba9d205a768ce766751f33328587ff5bd3cd21b68",
    "verify_stream_ct.c": "d3c42329ed712b0a7bf1fcf53db64d4aeaca556d65cee8880d97736a8f7f07fa",
    "verify_stream_ot.c": "79019c5ef16a0afba56e9043efa67194be887d57bbb3ad8cfcee50c6ceb00635",
}

# Exact deterministic figures documented in MQOM-11.md for the pinned PRNG seed.
EXPECTED_RUNS = {
    "cat1_gf16_fast_ct": {
        "sig_size": 3316,
        "tau": 17,
        "nonce1": 224,
        "nonce2": 438,
        "diff_bytes": 2472,
        "diff_istar_reps": 17,
    },
    "cat1_gf16_fast_ot": {
        "sig_size": 3316,
        "tau": 17,
        "nonce1": 735,
        "nonce2": 803,
        "diff_bytes": 2377,
        "diff_istar_reps": 17,
    },
}

# Whitespace-stripped text anchors per physical PDF page (printed page = physical - 4).
SPEC_MARKERS = {
    26: [
        "Algorithm3Sign(sk,msg)",
        "10:sigid←Hash4(presigid,msghash)",
        "11:(i∗,nonce)←SampleChallenge(sigid)",
    ],
    27: [
        "Algorithm4Verif(pk,msg,sig)",
        "3:i∗←DeriveChallenge(sigid,nonce)",
        "10:sigid′←Hash4(presigid,msghash)",
    ],
    31: [
        "Algorithm9DeriveChallenge(sigid,nonce)",
        "Algorithm10SampleChallenge(sigid)",
    ],
    68: [
        "Algorithm45FinalizeSign(sk,presig,msg)",
        "7:sigid←Hash4(presigid,msghash)",
    ],
    70: [
        "Letusstressthatthe2λfirstbitsofthesignature,denotedsigid,canbeusedasasignatureidentifier.",
        "KnowingtwosignatureswiththesamesigidwouldimplyknowingaSHAKEhashcollision.",
    ],
}

DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "mqom3_parameters.h"
#include "common.h"
#include "fields.h"
#include "xof.h"
#include "blc.h"
#include "piop.h"
#include "sign.h"
#include "sample_challenge_verify.h"
#include "verify_stream.h"
#include "domain_separation.h"

static uint64_t prng_st = 0x243f6a8885a308d3ULL;
int randombytes(unsigned char *x, unsigned long long n) {
    while (n--) {
        prng_st ^= prng_st << 13;
        prng_st ^= prng_st >> 7;
        prng_st ^= prng_st << 17;
        *x++ = (unsigned char)(prng_st >> 24);
    }
    return 0;
}

static void write_le32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v & 0xffU);
    out[1] = (uint8_t)((v >> 8) & 0xffU);
    out[2] = (uint8_t)((v >> 16) & 0xffU);
    out[3] = (uint8_t)((v >> 24) & 0xffU);
}

static uint32_t read_le32(const uint8_t in[4]) {
    return (uint32_t)in[0]
         | ((uint32_t)in[1] << 8)
         | ((uint32_t)in[2] << 16)
         | ((uint32_t)in[3] << 24);
}

static void hex_encode(const uint8_t *in, size_t n, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = hex[in[i] >> 4];
        out[2 * i + 1] = hex[in[i] & 0x0f];
    }
    out[2 * n] = '\0';
}

static int stream_verify_once(const uint8_t pk[MQOM3_PK_SIZE],
                              const uint8_t *msg, unsigned long long mlen,
                              const uint8_t sig[MQOM3_SIG_SIZE]) {
    stream_verify_ctx_t *ctx = StreamedVerify_Init(pk);
    if (ctx == NULL) {
        return -2;
    }
    int r = StreamedVerify_Update(ctx, sig, MQOM3_SIG_SIZE);
    if (r == 0) {
        r = StreamedVerify_Finalize(ctx, msg, mlen);
    }
    StreamedVerify_Clean(ctx);
    return r;
}

/* Sign using the exact same (sk, msg, salt, mseed) and unmodified BLC_Commit,
 * ComputePAlpha, DeriveChallenge, and BLC_Open, choosing the next valid
 * grinding nonce strictly greater than min_nonce. */
static int sign_with_next_valid_nonce(const uint8_t sk[MQOM3_SK_SIZE],
                                      const uint8_t *msg, unsigned long long mlen,
                                      const uint8_t salt[MQOM3_PARAM_SALT_SIZE],
                                      const uint8_t mseed[MQOM3_PARAM_SEED_SIZE],
                                      uint32_t min_nonce,
                                      uint8_t sig_out[MQOM3_SIG_SIZE],
                                      uint32_t *chosen_nonce_out,
                                      uint16_t i_star_out[MQOM3_PARAM_TAU]) {
    int ret = -1;
    int e;
    const uint8_t *pk = &sk[0];
    field_base_elt x[FIELD_BASE_PACKING(MQOM3_PARAM_MQ_N)];
    uint8_t msg_hash[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t com1[MQOM3_PARAM_TAU][MQOM3_PARAM_DIGEST_SIZE];
    uint8_t com2[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t presig_id[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t alpha_pair[2 * BYTE_SIZE_FIELD_BASE(MQOM3_PARAM_ETA * MQOM3_PARAM_MU)];
    xof_context xof_ctx = { 0 };

    blc_key_t *key = calloc(1, sizeof(*key));
    field_ext_elt (*x0)[FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N)] = calloc(MQOM3_PARAM_TAU, sizeof(*x0));
    field_ext_elt (*u0)[FIELD_EXT_PACKING(MQOM3_PARAM_ETA)] = calloc(MQOM3_PARAM_TAU, sizeof(*u0));
    field_ext_elt (*u1)[FIELD_EXT_PACKING(MQOM3_PARAM_ETA)] = calloc(MQOM3_PARAM_TAU, sizeof(*u1));
    field_ext_elt (*alpha0)[FIELD_EXT_PACKING(MQOM3_PARAM_ETA)] = calloc(MQOM3_PARAM_TAU, sizeof(*alpha0));
    field_ext_elt (*alpha1)[FIELD_EXT_PACKING(MQOM3_PARAM_ETA)] = calloc(MQOM3_PARAM_TAU, sizeof(*alpha1));
    if (!key || !x0 || !u0 || !u1 || !alpha0 || !alpha1) {
        goto err;
    }

    field_base_parse(&sk[(2 * MQOM3_PARAM_SEED_SIZE) + BYTE_SIZE_FIELD_EXT(MQOM3_PARAM_MQ_M / MQOM3_PARAM_MU)],
                     MQOM3_PARAM_MQ_N, x);

    /* Hash_3(msg) */
    if (xof_init(&xof_ctx) != 0) goto err;
    if (xof_update(&xof_ctx, (const uint8_t *)DOMAIN_SEP_MSGDIGEST, 1) != 0) goto err;
    if (xof_update(&xof_ctx, msg, (size_t)mlen) != 0) goto err;
    if (xof_squeeze(&xof_ctx, msg_hash, MQOM3_PARAM_DIGEST_SIZE) != 0) goto err;
    xof_clean_ctx(&xof_ctx);

    /* Commit lines & compute PIOP alpha polynomials */
    if (BLC_Commit(mseed, salt, x, com1, key, x0, u0, u1) != 0) goto err;
    if (ComputePAlpha((const uint8_t (*)[MQOM3_PARAM_DIGEST_SIZE])com1,
                      (const field_ext_elt (*)[FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N)])x0,
                      (const field_ext_elt (*)[FIELD_EXT_PACKING(MQOM3_PARAM_ETA)])u0,
                      (const field_ext_elt (*)[FIELD_EXT_PACKING(MQOM3_PARAM_ETA)])u1,
                      x, pk, alpha0, alpha1) != 0) goto err;

    /* Hash_1(alpha0, alpha1) -> com2 */
    if (xof_init(&xof_ctx) != 0) goto err;
    if (xof_update(&xof_ctx, (const uint8_t *)DOMAIN_SEP_COM2, 1) != 0) goto err;
    for (e = 0; e < MQOM3_PARAM_TAU; e++) {
        field_ext_serialize(alpha0[e], MQOM3_PARAM_ETA, alpha_pair);
        field_ext_serialize(alpha1[e], MQOM3_PARAM_ETA,
                            alpha_pair + BYTE_SIZE_FIELD_BASE(MQOM3_PARAM_ETA * MQOM3_PARAM_MU));
        if (xof_update(&xof_ctx, alpha_pair, sizeof alpha_pair) != 0) goto err;
    }
    if (xof_squeeze(&xof_ctx, com2, MQOM3_PARAM_DIGEST_SIZE) != 0) goto err;
    xof_clean_ctx(&xof_ctx);

    /* Hash_2(pk, com1, com2) -> presig_id */
    if (xof_init(&xof_ctx) != 0) goto err;
    if (xof_update(&xof_ctx, (const uint8_t *)DOMAIN_SEP_PRESIGID, 1) != 0) goto err;
    if (xof_update(&xof_ctx, pk, MQOM3_PK_SIZE) != 0) goto err;
    if (xof_update(&xof_ctx, &com1[0][0], MQOM3_PARAM_TAU * MQOM3_PARAM_DIGEST_SIZE) != 0) goto err;
    if (xof_update(&xof_ctx, com2, MQOM3_PARAM_DIGEST_SIZE) != 0) goto err;
    if (xof_squeeze(&xof_ctx, presig_id, MQOM3_PARAM_DIGEST_SIZE) != 0) goto err;
    xof_clean_ctx(&xof_ctx);

    /* Signature header layout: sig_id | salt | nonce | opening */
    unsigned int pos = 0;
    uint8_t *sig_id = &sig_out[pos];
    pos += MQOM3_PARAM_DIGEST_SIZE;
    memcpy(&sig_out[pos], salt, MQOM3_PARAM_SALT_SIZE);
    pos += MQOM3_PARAM_SALT_SIZE;
    uint8_t *nonce_out = &sig_out[pos];
    pos += 4;
    uint8_t *opening = &sig_out[pos];

    /* Hash_4(presig_id, msg_hash) -> sig_id (omits nonce) */
    if (xof_init(&xof_ctx) != 0) goto err;
    if (xof_update(&xof_ctx, (const uint8_t *)DOMAIN_SEP_SIGID, 1) != 0) goto err;
    if (xof_update(&xof_ctx, presig_id, MQOM3_PARAM_DIGEST_SIZE) != 0) goto err;
    if (xof_update(&xof_ctx, msg_hash, MQOM3_PARAM_DIGEST_SIZE) != 0) goto err;
    if (xof_squeeze(&xof_ctx, sig_id, MQOM3_PARAM_DIGEST_SIZE) != 0) goto err;
    xof_clean_ctx(&xof_ctx);

    /* Scan upward past min_nonce for the next valid grinding nonce */
    grinding_material_t mat = { 0 };
    int mat_pre = 0;
    int found = 0;
    uint32_t nv = min_nonce;
    for (uint32_t tries = 0; tries < 1000000U; tries++) {
        nv++;
        write_le32(nonce_out, nv);
        int dr = DeriveChallenge(sig_id, nonce_out, i_star_out, &mat, &mat_pre);
        if (dr == 0) {
            found = 1;
            break;
        }
        if (dr < -1) {
            break;
        }
    }
    grinding_material_clean(&mat);
    if (!found) {
        goto err;
    }

    if (BLC_Open(key, i_star_out,
                 (const field_ext_elt (*)[FIELD_EXT_PACKING(MQOM3_PARAM_ETA)])alpha1,
                 opening) != 0) {
        goto err;
    }

    *chosen_nonce_out = nv;
    ret = 0;
err:
    free(key);
    free(x0);
    free(u0);
    free(u1);
    free(alpha0);
    free(alpha1);
    return ret;
}

int main(void) {
    uint8_t pk[MQOM3_PK_SIZE], sk[MQOM3_SK_SIZE];
    uint8_t salt[MQOM3_PARAM_SALT_SIZE], mseed[MQOM3_PARAM_SEED_SIZE];
    uint8_t sig1[MQOM3_SIG_SIZE], sig1_repeat[MQOM3_SIG_SIZE];
    uint8_t sig2[MQOM3_SIG_SIZE], sig_other[MQOM3_SIG_SIZE];
    uint8_t sig1_flip[MQOM3_SIG_SIZE], sig2_flip[MQOM3_SIG_SIZE], sig2_bad_nonce[MQOM3_SIG_SIZE];

    const uint8_t msg[] = "MQOM-11 same-sig-id witness message";
    const uint8_t msg_other[] = "MQOM-11 distinct-message control";
    const unsigned long long mlen = sizeof(msg) - 1;
    const unsigned long long mlen_other = sizeof(msg_other) - 1;

    if (crypto_sign_keypair(pk, sk) != 0) return 2;
    if (randombytes(mseed, sizeof mseed) != 0) return 2;
    if (randombytes(salt, sizeof salt) != 0) return 2;

    /* Honest signing (minimal valid grinding nonce_1) and determinism control */
    if (Sign_default(sk, msg, mlen, salt, mseed, sig1) != 0) return 3;
    if (Sign_default(sk, msg, mlen, salt, mseed, sig1_repeat) != 0) return 3;
    int honest_repeat_identical = (memcmp(sig1, sig1_repeat, MQOM3_SIG_SIZE) == 0);

    const unsigned int nonce_off = MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE;
    uint32_t nonce1 = read_le32(&sig1[nonce_off]);

    /* Derive i_star1 for nonce1 via unmodified DeriveChallenge, and check that
     * every lower counter 0 <= c < nonce1 fails (proving nonce1 is strictly minimal). */
    uint16_t i_star1[MQOM3_PARAM_TAU], i_star2[MQOM3_PARAM_TAU];
    unsigned int valid_below_nonce1 = 0;
    {
        grinding_material_t mat = { 0 };
        int mat_pre = 0;
        for (uint32_t c = 0; c < nonce1; c++) {
            uint8_t nc[4];
            uint16_t tmp_istar[MQOM3_PARAM_TAU];
            write_le32(nc, c);
            if (DeriveChallenge(&sig1[0], nc, tmp_istar, &mat, &mat_pre) == 0) {
                valid_below_nonce1++;
            }
        }
        int dr1 = DeriveChallenge(&sig1[0], &sig1[nonce_off], i_star1, &mat, &mat_pre);
        grinding_material_clean(&mat);
        if (dr1 != 0) return 4;
    }

    /* Second valid grinding nonce_2 > nonce_1 on the exact same (sk, msg, salt, mseed) */
    uint32_t nonce2 = 0;
    if (sign_with_next_valid_nonce(sk, msg, mlen, salt, mseed, nonce1,
                                   sig2, &nonce2, i_star2) != 0) {
        return 5;
    }

    /* Verify BOTH signatures through all three unmodified C verifier interfaces */
    int v1 = crypto_sign_verify(sig1, MQOM3_SIG_SIZE, msg, mlen, pk);
    int v2 = crypto_sign_verify(sig2, MQOM3_SIG_SIZE, msg, mlen, pk);
    int vm1 = Verify_memopt(pk, msg, mlen, sig1);
    int vm2 = Verify_memopt(pk, msg, mlen, sig2);
    int vs1 = stream_verify_once(pk, msg, mlen, sig1);
    int vs2 = stream_verify_once(pk, msg, mlen, sig2);

    int sig_id_equal = (memcmp(&sig1[0], &sig2[0], MQOM3_PARAM_DIGEST_SIZE) == 0);
    int salt_equal = (memcmp(&sig1[MQOM3_PARAM_DIGEST_SIZE], &sig2[MQOM3_PARAM_DIGEST_SIZE],
                             MQOM3_PARAM_SALT_SIZE) == 0);
    unsigned int diff_bytes = 0;
    for (unsigned int i = 0; i < MQOM3_SIG_SIZE; i++) {
        if (sig1[i] != sig2[i]) diff_bytes++;
    }
    int diff_istar_reps = 0;
    for (int e = 0; e < MQOM3_PARAM_TAU; e++) {
        if (i_star1[e] != i_star2[e]) diff_istar_reps++;
    }

    /* Control (a): 1-bit flip in signature fails verification (-1), plus wrong nonce & wrong msg */
    memcpy(sig1_flip, sig1, MQOM3_SIG_SIZE);
    sig1_flip[MQOM3_SIG_SIZE - 1] ^= 0x01;
    int v_flip1 = crypto_sign_verify(sig1_flip, MQOM3_SIG_SIZE, msg, mlen, pk);

    memcpy(sig2_flip, sig2, MQOM3_SIG_SIZE);
    sig2_flip[MQOM3_SIG_SIZE - 1] ^= 0x01;
    int v_flip2 = crypto_sign_verify(sig2_flip, MQOM3_SIG_SIZE, msg, mlen, pk);

    memcpy(sig2_bad_nonce, sig2, MQOM3_SIG_SIZE);
    memcpy(&sig2_bad_nonce[nonce_off], &sig1[nonce_off], 4);
    int v_wrong_nonce = crypto_sign_verify(sig2_bad_nonce, MQOM3_SIG_SIZE, msg, mlen, pk);
    int v_sig2_wrong_msg = crypto_sign_verify(sig2, MQOM3_SIG_SIZE, msg_other, mlen_other, pk);

    /* Control (b): signing a different message with the same (sk, salt, mseed) produces distinct sig_id */
    if (Sign_default(sk, msg_other, mlen_other, salt, mseed, sig_other) != 0) return 6;
    int v_other = crypto_sign_verify(sig_other, MQOM3_SIG_SIZE, msg_other, mlen_other, pk);
    int v_other_wrong_msg = crypto_sign_verify(sig_other, MQOM3_SIG_SIZE, msg, mlen, pk);
    int other_sig_id_distinct = (memcmp(&sig1[0], &sig_other[0], MQOM3_PARAM_DIGEST_SIZE) != 0);
    int other_salt_equal = (memcmp(&sig1[MQOM3_PARAM_DIGEST_SIZE], &sig_other[MQOM3_PARAM_DIGEST_SIZE],
                                   MQOM3_PARAM_SALT_SIZE) == 0);

    char sig_id_hex[2 * MQOM3_PARAM_DIGEST_SIZE + 1];
    char sig_id_other_hex[2 * MQOM3_PARAM_DIGEST_SIZE + 1];
    char nonce1_hex[9], nonce2_hex[9];
    hex_encode(&sig1[0], MQOM3_PARAM_DIGEST_SIZE, sig_id_hex);
    hex_encode(&sig_other[0], MQOM3_PARAM_DIGEST_SIZE, sig_id_other_hex);
    hex_encode(&sig1[nonce_off], 4, nonce1_hex);
    hex_encode(&sig2[nonce_off], 4, nonce2_hex);

    printf("{"
           "\"label\": \"%s\", "
           "\"tau\": %d, "
           "\"sig_size\": %u, "
           "\"digest_size\": %u, "
           "\"salt_size\": %u, "
           "\"nonce1\": %u, "
           "\"nonce2\": %u, "
           "\"valid_nonces_below_nonce1\": %u, "
           "\"nonce1_hex\": \"%s\", "
           "\"nonce2_hex\": \"%s\", "
           "\"sig_id_hex\": \"%s\", "
           "\"sig_id_other_hex\": \"%s\", "
           "\"honest_repeat_identical\": %s, "
           "\"sig_id_equal\": %s, "
           "\"salt_equal\": %s, "
           "\"diff_bytes\": %u, "
           "\"diff_istar_reps\": %d, "
           "\"verify_sig1\": %d, "
           "\"verify_sig2\": %d, "
           "\"verify_memopt_sig1\": %d, "
           "\"verify_memopt_sig2\": %d, "
           "\"verify_stream_sig1\": %d, "
           "\"verify_stream_sig2\": %d, "
           "\"control_bitflip_sig1\": %d, "
           "\"control_bitflip_sig2\": %d, "
           "\"control_wrong_nonce\": %d, "
           "\"control_sig2_wrong_msg\": %d, "
           "\"control_other_msg_verify\": %d, "
           "\"control_other_msg_wrong_msg\": %d, "
           "\"control_other_msg_sig_id_distinct\": %s, "
           "\"control_other_msg_salt_equal\": %s"
           "}\n",
           MQOM3_PARAM_LABEL,
           MQOM3_PARAM_TAU,
           (unsigned)MQOM3_SIG_SIZE,
           (unsigned)MQOM3_PARAM_DIGEST_SIZE,
           (unsigned)MQOM3_PARAM_SALT_SIZE,
           nonce1, nonce2, valid_below_nonce1, nonce1_hex, nonce2_hex,
           sig_id_hex, sig_id_other_hex,
           honest_repeat_identical ? "true" : "false",
           sig_id_equal ? "true" : "false",
           salt_equal ? "true" : "false",
           diff_bytes, diff_istar_reps,
           v1, v2, vm1, vm2, vs1, vs2,
           v_flip1, v_flip2, v_wrong_nonce, v_sig2_wrong_msg,
           v_other, v_other_wrong_msg,
           other_sig_id_distinct ? "true" : "false",
           other_salt_equal ? "true" : "false");
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def spec_text_check(pdftotext: str) -> list[str] | None:
    missing: list[str] = []
    for page, markers in SPEC_MARKERS.items():
        try:
            done = subprocess.run(
                [pdftotext, "-f", str(page), "-l", str(page), str(SPEC), "-"],
                capture_output=True, text=True, timeout=60, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if done.returncode != 0:
            return None
        flat = re.sub(r"\s+", "", done.stdout)
        missing += [f"p.{page}: {m}" for m in markers if m not in flat]
    return missing


def build_and_run(work: Path, label: str, set_name: str, cc: str, make: str) -> dict:
    dst = work / label
    shutil.copytree(REF / set_name, dst)
    (dst / "tests" / "sign").mkdir(parents=True, exist_ok=True)
    (dst / "tests" / "sign" / "test_presign.c").write_text(DRIVER_C)

    res = subprocess.run(
        [make, "-j4", f"CC={cc}", "test_presign"],
        cwd=dst, capture_output=True, text=True, timeout=180,
    )
    if res.returncode != 0:
        raise RuntimeError(f"build {label} failed:\n{res.stdout}\n{res.stderr}")
    run = subprocess.run([str(dst / "test_presign")], cwd=dst, capture_output=True, text=True, timeout=60, check=True)
    return json.loads(run.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    make = shutil.which("make")
    if not cc or not make:
        print("SKIP: C compiler and make are required to build MQOM-11 witnesses")
        return 77

    t0 = time.monotonic()
    checks: dict[str, bool] = {}
    measurements: dict[str, object] = {}

    checks["specification_pdf_matches_pinned_sha256"] = SPEC.is_file() and sha256_file(SPEC) == SPEC_SHA256
    c_dirs = sorted(list(REF.glob("mqom3_cat*")) + list(OPT.glob("mqom3_cat*")))
    checks["thirty_six_c_parameter_directories"] = len(c_dirs) == 36
    for rel, expected in PINNED_SHARED.items():
        checks[f"pinned_{rel.replace('/', '_').replace('.', '_')}_across_36_dirs"] = all(
            (d / rel).is_file() and sha256_file(d / rel) == expected for d in c_dirs
        )
    checks["pinned_python_mqom_py"] = PY_MQOM.is_file() and sha256_file(PY_MQOM) == PY_MQOM_SHA256

    ref_dir = REF / "mqom3_cat1_gf16_fast_ct"
    sign_c = (ref_dir / "sign.c").read_text().splitlines()
    sign_pre_c = (ref_dir / "sign_pre.c").read_text().splitlines()
    sign_memopt_c = (ref_dir / "sign_memopt.c").read_text().splitlines()
    sc_sign_h = (ref_dir / "sample_challenge_sign.h").read_text()
    sc_ver_h = (ref_dir / "sample_challenge_verify.h").read_text().splitlines()
    vs_ct = (ref_dir / "verify_stream_ct.c").read_text().splitlines()
    vs_ot = (ref_dir / "verify_stream_ot.c").read_text().splitlines()
    py_mqom = PY_MQOM.read_text().splitlines()

    checks["source_sig_id_omits_nonce_and_verifiers_accept_any_valid_nonce"] = (
        "sig_id = Hash_4(presig_id, msg_hash)" in sign_c[174]
        and "SampleChallenge(sig_id, i_star, nonce);" in sign_c[190]
        and "DeriveChallenge(sig_id, nonce, i_star," in sign_c[282]
        and "sig_id = Hash_4(presig_id, msg_hash)" in sign_pre_c[311]
        and "SampleChallenge(sig_id, i_star, nonce);" in sign_pre_c[326]
        and "sig_id = Hash_4(presig_id, msg_hash)" in sign_memopt_c[345]
        and "SampleChallenge(sig_id, i_star, nonce);" in sign_memopt_c[360]
        and "DeriveChallenge(sig_id, nonce, i_star," in sign_memopt_c[483]
        and "return ((v == 0) && BLC_IsValidChallenge(i_star)) ? 0 : -1;" in sc_ver_h[97]
        and "DeriveChallenge(ctx->sig_id, nonce, ctx->i_star," in vs_ct[39]
        and "DeriveChallenge(ctx->sig_id, nonce, ctx->i_star," in vs_ot[41]
        and "sig_id = par.xof((DOM_SIG_ID, presig_id, msg_hash)" in py_mqom[147]
        and "i_star = self._derive_challenge(sig_id, nonce_bytes)" in py_mqom[168]
    )
    checks["source_sample_challenge_returns_smallest_valid_nonce"] = (
        "uint32_t nonce_int[8] = { 0, 1, 2, 3, 4, 5, 6, 7 };" in sc_sign_h
        and "uint32_t nonce_int[4] = { 0, 1, 2, 3 };" in sc_sign_h
        and "uint32_t nonce_int[2] = { 0, 1 };" in sc_sign_h
        and "uint32_t nonce_int = 0;" in sc_sign_h
        and "if (v == 0) { ret = 0; break; }" in sc_sign_h
        and "for nonce in range(2**32):" in py_mqom[119]
    )

    pdftotext = shutil.which("pdftotext")
    missing = spec_text_check(pdftotext) if pdftotext and checks["specification_pdf_matches_pinned_sha256"] else None
    if missing is None:
        measurements["specification_text_lookup"] = "not run: pdftotext not available"
    else:
        measurements["specification_text_lookup"] = (
            "run with pdftotext on physical pages 26, 27, 31, 68, and 70"
        )
        measurements["specification_text_markers_missing"] = missing
        checks["specification_section_4_4_and_algorithm_anchors_verified"] = not missing

    jobs = [
        ("cat1_gf16_fast_ct", "mqom3_cat1_gf16_fast_ct"),
        ("cat1_gf16_fast_ot", "mqom3_cat1_gf16_fast_ot"),
    ]
    results: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="mqom11_") as td:
        work = Path(td)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futs = {lbl: pool.submit(build_and_run, work, lbl, sname, cc, make) for lbl, sname in jobs}
            for lbl, fut in futs.items():
                results[lbl] = fut.result()

    for lbl, _ in jobs:
        r = results[lbl]
        exp = EXPECTED_RUNS[lbl]
        checks[f"{lbl}_distinct_valid_nonces_same_sig_id_and_salt_both_verify"] = (
            r["honest_repeat_identical"] is True
            and r["valid_nonces_below_nonce1"] == 0
            and r["nonce1"] == exp["nonce1"]
            and r["nonce2"] == exp["nonce2"]
            and r["sig_size"] == exp["sig_size"]
            and r["tau"] == exp["tau"]
            and r["sig_id_equal"] is True
            and r["salt_equal"] is True
            and r["diff_bytes"] == exp["diff_bytes"]
            and r["diff_istar_reps"] == exp["diff_istar_reps"]
            and r["verify_sig1"] == 0
            and r["verify_sig2"] == 0
            and r["verify_memopt_sig1"] == 0
            and r["verify_memopt_sig2"] == 0
            and r["verify_stream_sig1"] == 0
            and r["verify_stream_sig2"] == 0
        )
        checks[f"{lbl}_controls_bitflip_and_distinct_message_sig_id"] = (
            r["control_bitflip_sig1"] == -1
            and r["control_bitflip_sig2"] == -1
            and r["control_wrong_nonce"] == -1
            and r["control_sig2_wrong_msg"] == -1
            and r["control_other_msg_verify"] == 0
            and r["control_other_msg_wrong_msg"] == -1
            and r["control_other_msg_sig_id_distinct"] is True
            and r["control_other_msg_salt_equal"] is True
        )

    measurements["runs"] = results
    measurements["elapsed_seconds"] = round(time.monotonic() - t0, 2)

    result = {
        "candidate": CANDIDATE,
        "evidence": (
            "Pinned MQOM-spec.pdf (section 4.4 physical p.70 / printed p.66 and "
            "Algorithms 3, 4, 9, 10, 45) and 36-directory C source check plus "
            "unmodified clean-checkout builds of mqom3_cat1_gf16_fast_ct and "
            "mqom3_cat1_gf16_fast_ot confirming that choosing a second valid grinding "
            "nonce on the same (sk, msg, salt, mseed) produces two byte-distinct "
            "signatures accepted by unmodified crypto_sign_verify, Verify_memopt, and "
            "StreamedVerify with byte-identical sig_id and salt (no SHAKE collision), "
            "together with honest-determinism, 1-bit-flip, wrong-nonce, and "
            "distinct-message sig_id controls."
        ),
        "checks": checks,
        "measurements": measurements,
        "source_sha256": {
            "MQOM-spec.pdf": SPEC_SHA256,
            "submission/submission_package_v3/Reference_Implementation_Python/mqom/mqom.py": PY_MQOM_SHA256,
            **{
                f"submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/{rel}": digest
                for rel, digest in PINNED_SHARED.items()
            },
        },
        "status": "PASS" if checks and all(checks.values()) else "FAIL",
    }

    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded)
    print(encoded, end="")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
