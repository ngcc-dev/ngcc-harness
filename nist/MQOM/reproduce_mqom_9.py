#!/usr/bin/env python3
"""Reproduce MQOM-9: RIJNDAEL_EXTERNAL=1 builds leave cipher contexts uninitialized
(DECL_VAR does not zero-initialize without USE_ENC_CTX_CLEANSING), crashing
allocating external AES backends in KeyGen and in Verify on valid signatures.

Checks:
  1. Pins SHA-256 digests of common.h, prg.c, keygen.c, rijndael_external.h,
     rijndael_external.c, enc.h, enc_liboqs.h, blc_ct_memopt.c, and all 18
     Makefile variants across all 36 C directories (Reference + Optimized).
  2. Verifies source lines: common.h:51-52,66-75 forces USE_ENC_CTX_CLEANSING
     only for MQOM3_FOR_LIBOQS; Makefile:172-175 enables RIJNDAEL_EXTERNAL
     without USE_ENC_CTX_CLEANSING; enc_liboqs.h:33-37 frees previously
     allocated schedules on re-key; blc_ct_memopt.c:46-49 documents the
     RIJNDAEL_EXTERNAL garbage-free hazard at a local site only.
  3. For both mqom3_cat1_gf16_fast_ct and mqom3_cat1_gf16_fast_ot (unmodified
     Reference_Implementation copies in a temporary directory, zero fault
     injection):
       (a) Tracking backend without USE_ENC_CTX_CLEANSING: proves MQOM passes
           unowned non-NULL stack-residue opaque pointers to setkey on KeyGen,
           Sign, Verify, and Prepare+Finalize, AND re-keys live contexts without
           cleansing them first.
       (b) Allocating backend (enc_liboqs.h lifecycle: free previous opaque on
           re-key) WITH USE_ENC_CTX_CLEANSING=1 control: KeyGen, Sign, Verify,
           and Prepare+Finalize all succeed (rc == 0, verify == 0, 0 stale
           pointers). Produces valid (pk, sig) for the verify-only crash test.
       (c) Same allocating backend with default RIJNDAEL_EXTERNAL=1 (no
           USE_ENC_CTX_CLEANSING=1), run in isolated child processes: both
           crypto_sign_keypair and crypto_sign_verify on the valid signature
           from (b) terminate abnormally by signal (SIGABRT/SIGSEGV).
       (d) Repaired 1-line common.h control forcing USE_ENC_CTX_CLEANSING under
           RIJNDAEL_EXTERNAL: default RIJNDAEL_EXTERNAL=1 build succeeds cleanly
           (rc == 0, keygen == 0, sign == 0, verify == 0) on both CT and OT.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler or make).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package_v3"
REF = PKG / "Reference_Implementation"
OPT = PKG / "Optimized_Implementation"

CANDIDATE = "MQOM-9"

PINNED_SHARED = {
    "common.h": "2d636bfe2a652a5a456b21ad6785b9bbc2cb9cbe2421223c635b818423d77414",
    "prg.c": "d4687b54ed4909e77d871b65f0d814d404c3db25f27b48a85b18b99121d6e5ee",
    "keygen.c": "fa3de73f67dc9a693bd5272fcb708c24480e6e1d265bf0623914aa888e1469d9",
    "rijndael/rijndael_external.h": "a66b5400185a781b4f29a91a29c1af2005bcd8a690dfe05f7cc02a0d58e20ec9",
    "rijndael/rijndael_external.c": "2cacc5ff069540da927b8b8c6e688816d581a8252015705e78164338373a5c0d",
    "enc.h": "3e7bd34396c2f435caa21a9b530eb47371bca8ad969ac37c538e7d21bef13490",
    "enc_liboqs.h": "f4abdc838f3e895e90d0900a6053283aba2c49dbcab08d2e73389224f3b832a4",
    "blc/blc_ct_memopt.c": "3098911bdf28aacaf7b975bcb056d2c31ae221a4c004988bc71cb2cb41583e47",
}

PINNED_MAKEFILES = {
    "cat1_gf16_fast_ct": "0da3f63154a7f90d1a5de9930bafa8501c93ac626df7355c074c74d334a430ff",
    "cat1_gf16_fast_ot": "98d4d51fa35080c0fdbc5e4b550036bc564afbb28e2fac2ec6046b7591e37472",
    "cat1_gf16_short_ct": "061f9fdca8cd09fa4a3b52a00f7cdca35c92d169547174e9d1e23bfe9e852e17",
    "cat1_gf16_short_ot": "043fd5496f9b1bed9c36d193d8675d388e8c307be18315ec3efe69ae92e05787",
    "cat1_gf2_shorter_ct": "1c0a2f0554c64d475cef26038fc789537d6499d943bf8f59ae9502d386305a97",
    "cat1_gf2_shorter_ot": "bac14dcce16cadf3355280cbc1243a2c012d49c95925ae43cb705c94005621eb",
    "cat3_gf16_fast_ct": "6fefdad6d0053d5c86191abb80edc72c838defd26f59dbee9d15089b8007ab37",
    "cat3_gf16_fast_ot": "ea19a5f1f03b920a69239fc77346b58674ef7604841759f1e8847ddcbf58283b",
    "cat3_gf16_short_ct": "c3e32209298225b2c0e48c3476bb684f2bb6a12a9c63f459817a389b53c14ca4",
    "cat3_gf16_short_ot": "93f6f56df4b9af4c2398380f1eba82befbd067d178f8e93b01efe4518d0d6d0f",
    "cat3_gf2_shorter_ct": "6aaf6c816d4e15b0b7ee4bc0c9401146434d5670df7837a7ba111ab3b288d798",
    "cat3_gf2_shorter_ot": "5756f627fc4574ad5c549e1112110c72d9c3dfaf0521ec325c0a4b3099665803",
    "cat5_gf16_fast_ct": "cf0e5cf7eead19371beb0dfa9e42e29d0055d2443475d3cd0df450862fa96565",
    "cat5_gf16_fast_ot": "6fee0071755fbdb8fe07d8cb498601aa33318c3afecc81c91246c54bc4f43d6e",
    "cat5_gf16_short_ct": "9b8c1925d20df03a06caec72dc06f9b8b93d100091580791f0d02c4e40e4e027",
    "cat5_gf16_short_ot": "bbf3887bef215eed582a693e85872a6e2eefa76cea950ce520e3447a164ef6f9",
    "cat5_gf2_shorter_ct": "a919968efa3fad724b74bbc5094d3b3525fa5f8b405707d1ca1ea9673c0edf99",
    "cat5_gf2_shorter_ot": "d2df75063283b3558468e03645cfa0615aba5c7de7d557bb2e1e458b1add4fd8",
}

# Portable FIPS-197 AES-128 allocating external backend (enc_liboqs.h lifecycle).
# Compile with -DTRACK_ONLY to record stale pointers and live re-keys safely
# without calling free() on unowned pointers; compile without -DTRACK_ONLY for
# the real allocating backend (free(ctx->opaque) on re-key, zero fault injection).
EXT_ALLOC_C = r"""
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#if defined(__AES__)
#include <wmmintrin.h>
#include <emmintrin.h>
#endif

typedef struct { void *opaque; } ctx128;
typedef struct { uint8_t rk[176]; } sched128_t;

unsigned long trk_stale_setkey = 0;
unsigned long trk_live_rekey = 0;
unsigned long trk_stale_clean = 0;

void trk_reset(void) {
    trk_stale_setkey = 0;
    trk_live_rekey = 0;
    trk_stale_clean = 0;
}

#if defined(TRACK_ONLY)
#define MAX_LIVE 65536
static void *live_ptrs[MAX_LIVE];
static size_t live_cnt = 0;

static int live_find(void *p) {
    for (size_t i = 0; i < live_cnt; i++) {
        if (live_ptrs[i] == p) return (int)i;
    }
    return -1;
}

static void live_add(void *p) {
    if (live_cnt < MAX_LIVE) live_ptrs[live_cnt++] = p;
}

static void live_del_idx(int idx) {
    live_ptrs[idx] = live_ptrs[--live_cnt];
}
#endif

#if defined(__AES__)
static __m128i ks_step(__m128i k, __m128i a) {
    a = _mm_shuffle_epi32(a, 0xff);
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    return _mm_xor_si128(k, a);
}
static void expand_key_128(const uint8_t key[16], uint8_t out[176]) {
    __m128i k = _mm_loadu_si128((const __m128i *)key);
    _mm_storeu_si128((__m128i *)(out + 0), k);
#define RK(i, rc) k = ks_step(k, _mm_aeskeygenassist_si128(k, rc)); _mm_storeu_si128((__m128i *)(out + 16 * (i)), k);
    RK(1, 0x01) RK(2, 0x02) RK(3, 0x04) RK(4, 0x08) RK(5, 0x10)
    RK(6, 0x20) RK(7, 0x40) RK(8, 0x80) RK(9, 0x1b) RK(10, 0x36)
#undef RK
}
static void encrypt_block_128(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    __m128i b = _mm_xor_si128(_mm_loadu_si128((const __m128i *)in), _mm_loadu_si128((const __m128i *)(rk + 0)));
    for (int r = 1; r < 10; r++) b = _mm_aesenc_si128(b, _mm_loadu_si128((const __m128i *)(rk + 16 * r)));
    b = _mm_aesenclast_si128(b, _mm_loadu_si128((const __m128i *)(rk + 160)));
    _mm_storeu_si128((__m128i *)out, b);
}
#else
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
static const uint8_t RCON[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00)); }
static void expand_key_128(const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16);
    for (int i = 4; i < 44; i++) {
        uint8_t t[4]; memcpy(t, rk + 4 * (i - 1), 4);
        if ((i & 3) == 0) {
            uint8_t tmp = t[0];
            t[0] = SBOX[t[1]] ^ RCON[i / 4 - 1]; t[1] = SBOX[t[2]]; t[2] = SBOX[t[3]]; t[3] = SBOX[tmp];
        }
        for (int j = 0; j < 4; j++) rk[4 * i + j] = rk[4 * (i - 4) + j] ^ t[j];
    }
}
static void encrypt_block_128(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int r = 1; r <= 10; r++) {
        uint8_t t[16];
        for (int i = 0; i < 16; i++) s[i] = SBOX[s[i]];
        t[0]=s[0]; t[1]=s[5]; t[2]=s[10]; t[3]=s[15];
        t[4]=s[4]; t[5]=s[9]; t[6]=s[14]; t[7]=s[3];
        t[8]=s[8]; t[9]=s[13]; t[10]=s[2]; t[11]=s[7];
        t[12]=s[12]; t[13]=s[1]; t[14]=s[6]; t[15]=s[11];
        if (r < 10) {
            for (int c = 0; c < 4; c++) {
                uint8_t a0=t[4*c], a1=t[4*c+1], a2=t[4*c+2], a3=t[4*c+3], xr=a0^a1^a2^a3;
                s[4*c]=a0^xr^xtime(a0^a1); s[4*c+1]=a1^xr^xtime(a1^a2);
                s[4*c+2]=a2^xr^xtime(a2^a3); s[4*c+3]=a3^xr^xtime(a3^a0);
            }
        } else memcpy(s, t, 16);
        for (int i = 0; i < 16; i++) s[i] ^= rk[16 * r + i];
    }
    memcpy(out, s, 16);
}
#endif

int aes128_external_setkey_enc(ctx128 *ctx, const uint8_t key[16]) {
#if defined(TRACK_ONLY)
    if (ctx->opaque != NULL) {
        int idx = live_find(ctx->opaque);
        if (idx >= 0) {
            trk_live_rekey++;
            free(ctx->opaque);
            live_del_idx(idx);
        } else {
            trk_stale_setkey++;
        }
    }
    sched128_t *rk = (sched128_t *)malloc(sizeof(sched128_t));
    ctx->opaque = rk;
    if (!rk) return -1;
    live_add(rk);
    expand_key_128(key, rk->rk);
    return 0;
#else
    /* Clean allocating backend following enc_liboqs.h re-key semantics:
     * free any previously allocated schedule before replacing ctx->opaque. */
    if (ctx->opaque != NULL) {
        free(ctx->opaque);
    }
    sched128_t *rk = (sched128_t *)malloc(sizeof(sched128_t));
    ctx->opaque = rk;
    if (!rk) return -1;
    expand_key_128(key, rk->rk);
    return 0;
#endif
}

int aes128_external_enc(const ctx128 *ctx, const uint8_t in[16], uint8_t out[16]) {
    if (!ctx || !ctx->opaque) return -1;
    const sched128_t *rk = (const sched128_t *)ctx->opaque;
    encrypt_block_128(rk->rk, in, out);
    return 0;
}

int aes128_external_enc_x2(const ctx128 *a, const ctx128 *b,
                           const uint8_t pa[16], const uint8_t pb[16],
                           uint8_t oa[16], uint8_t ob[16]) {
    uint8_t ta[16], tb[16];
    int r = aes128_external_enc(a, pa, ta) | aes128_external_enc(b, pb, tb);
    memcpy(oa, ta, 16); memcpy(ob, tb, 16);
    return r;
}

int aes128_external_enc_x4(const ctx128 *c1, const ctx128 *c2, const ctx128 *c3, const ctx128 *c4,
                           const uint8_t p1[16], const uint8_t p2[16], const uint8_t p3[16], const uint8_t p4[16],
                           uint8_t o1[16], uint8_t o2[16], uint8_t o3[16], uint8_t o4[16]) {
    return aes128_external_enc_x2(c1, c2, p1, p2, o1, o2)
         | aes128_external_enc_x2(c3, c4, p3, p4, o3, o4);
}

int aes128_external_enc_x8(const ctx128 *c1, const ctx128 *c2, const ctx128 *c3, const ctx128 *c4,
                           const ctx128 *c5, const ctx128 *c6, const ctx128 *c7, const ctx128 *c8,
                           const uint8_t p1[16], const uint8_t p2[16], const uint8_t p3[16], const uint8_t p4[16],
                           const uint8_t p5[16], const uint8_t p6[16], const uint8_t p7[16], const uint8_t p8[16],
                           uint8_t o1[16], uint8_t o2[16], uint8_t o3[16], uint8_t o4[16],
                           uint8_t o5[16], uint8_t o6[16], uint8_t o7[16], uint8_t o8[16]) {
    return aes128_external_enc_x4(c1, c2, c3, c4, p1, p2, p3, p4, o1, o2, o3, o4)
         | aes128_external_enc_x4(c5, c6, c7, c8, p5, p6, p7, p8, o5, o6, o7, o8);
}

static void clean_n(void *c, int n) {
    void **v = (void **)c;
    for (int i = 0; i < n; i++) {
#if defined(TRACK_ONLY)
        if (v[i] != NULL) {
            int idx = live_find(v[i]);
            if (idx >= 0) {
                free(v[i]);
                live_del_idx(idx);
            } else {
                trk_stale_clean++;
            }
            v[i] = NULL;
        }
#else
        free(v[i]);
        v[i] = NULL;
#endif
    }
}

static void uninit_n(void *c, int n) {
    void **v = (void **)c;
    for (int i = 0; i < n; i++) v[i] = NULL;
}

#define CL(f, n) void f(void *c) { if (c) clean_n(c, n); }
#define UN(f, n) void f(void *c) { if (c) uninit_n(c, n); }
CL(enc_clean_ctx, 1) CL(enc_clean_ctx_x2, 2) CL(enc_clean_ctx_x4, 4) CL(enc_clean_ctx_x8, 8) CL(enc_clean_ctx_ecb, 1)
CL(enc_clean_ctx_pub, 1) CL(enc_clean_ctx_pub_x2, 2) CL(enc_clean_ctx_pub_x4, 4) CL(enc_clean_ctx_pub_x8, 8) CL(enc_clean_ctx_pub_ecb, 1)
UN(enc_uninit_ctx, 1) UN(enc_uninit_ctx_x2, 2) UN(enc_uninit_ctx_x4, 4) UN(enc_uninit_ctx_x8, 8) UN(enc_uninit_ctx_ecb, 1)
UN(enc_uninit_ctx_pub, 1) UN(enc_uninit_ctx_pub_x2, 2) UN(enc_uninit_ctx_pub_x4, 4) UN(enc_uninit_ctx_pub_x8, 8) UN(enc_uninit_ctx_pub_ecb, 1)
#undef CL
#undef UN
"""

DRIVER_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "sign_pre.h"

extern unsigned long trk_stale_setkey, trk_live_rekey, trk_stale_clean;
void trk_reset(void);

static uint64_t prng_st = 1;
int randombytes(unsigned char *x, unsigned long long n) {
    while (n--) {
        prng_st = prng_st * 6364136223846793005ULL + 1442695040888963407ULL;
        *x++ = (unsigned char)(prng_st >> 56);
    }
    return 0;
}

static unsigned char pk[CRYPTO_PUBLICKEYBYTES];
static unsigned char sk[CRYPTO_SECRETKEYBYTES];
static unsigned char sig[CRYPTO_BYTES];
static unsigned char presig[MQOM3_PRESIG_SIZE];
static const unsigned char msg[] = "MQOM-9 external context lifecycle witness";

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "full";
    const char *file = argc > 2 ? argv[2] : NULL;
    unsigned long long siglen = CRYPTO_BYTES;

    if (strcmp(mode, "verify") == 0 && file) {
        FILE *f = fopen(file, "rb");
        if (!f || fread(pk, 1, sizeof pk, f) != sizeof pk || fread(sig, 1, sizeof sig, f) != sizeof sig) {
            return 2;
        }
        fclose(f);
        int rv = crypto_sign_verify(sig, CRYPTO_BYTES, msg, sizeof msg - 1, pk);
        printf("{\"verify\": %d}\n", rv);
        return rv == 0 ? 0 : 3;
    }

    if (strcmp(mode, "keygen") == 0) {
        int rk = crypto_sign_keypair(pk, sk);
        printf("{\"keygen\": %d}\n", rk);
        return rk == 0 ? 0 : 3;
    }

    if (strcmp(mode, "track") == 0) {
        trk_reset();
        int rk = crypto_sign_keypair(pk, sk);
        unsigned long kg_stale = trk_stale_setkey, kg_rekey = trk_live_rekey;

        trk_reset();
        int rs = crypto_sign_signature(sig, &siglen, msg, sizeof msg - 1, sk);
        unsigned long sg_stale = trk_stale_setkey, sg_rekey = trk_live_rekey;

        trk_reset();
        int rv = crypto_sign_verify(sig, siglen, msg, sizeof msg - 1, pk);
        unsigned long vf_stale = trk_stale_setkey, vf_rekey = trk_live_rekey;

        trk_reset();
        unsigned long long sl2 = CRYPTO_BYTES;
        int rp = crypto_sign_prepare(presig, sk);
        int rf = (rp == 0) ? crypto_sign_finalize(sig, &sl2, msg, sizeof msg - 1, sk, presig) : -1;
        unsigned long pr_stale = trk_stale_setkey, pr_rekey = trk_live_rekey;
        int rv2 = (rf == 0) ? crypto_sign_verify(sig, sl2, msg, sizeof msg - 1, pk) : -1;

        printf("{"
               "\"keygen\": %d, \"sign\": %d, \"verify\": %d, \"prepare\": %d, \"finalize\": %d, \"verify_pre\": %d, "
               "\"stale_setkey\": {\"keygen\": %lu, \"sign\": %lu, \"verify\": %lu, \"presign\": %lu}, "
               "\"live_rekey\": {\"keygen\": %lu, \"sign\": %lu, \"verify\": %lu, \"presign\": %lu}"
               "}\n",
               rk, rs, rv, rp, rf, rv2,
               kg_stale, sg_stale, vf_stale, pr_stale,
               kg_rekey, sg_rekey, vf_rekey, pr_rekey);
        return (rk | rs | rv | rp | rf | rv2) == 0 ? 0 : 4;
    }

    /* "full" or "write" */
    int rk = crypto_sign_keypair(pk, sk);
    int rs = (rk == 0) ? crypto_sign_signature(sig, &siglen, msg, sizeof msg - 1, sk) : -1;
    int rv = (rs == 0) ? crypto_sign_verify(sig, siglen, msg, sizeof msg - 1, pk) : -1;
    if (strcmp(mode, "write") == 0 && file && rk == 0 && rs == 0 && rv == 0) {
        FILE *f = fopen(file, "wb");
        if (!f) return 5;
        fwrite(pk, 1, sizeof pk, f);
        fwrite(sig, 1, sizeof sig, f);
        fclose(f);
    }
    printf("{\"keygen\": %d, \"sign\": %d, \"verify\": %d}\n", rk, rs, rv);
    return (rk | rs | rv) == 0 ? 0 : 4;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_variant(work: Path, label: str, set_name: str, extra_make_args: list[str],
                  patch_common_h: bool = False) -> Path:
    dst = work / label
    shutil.copytree(REF / set_name, dst)
    (dst / "tests" / "sign").mkdir(parents=True, exist_ok=True)
    (dst / "tests" / "sign" / "test_presign.c").write_text(DRIVER_C)
    (dst / "ext_alloc.c").write_text(EXT_ALLOC_C)
    if patch_common_h:
        ch = dst / "common.h"
        txt = ch.read_text()
        old = "#if defined(MQOM3_FOR_LIBOQS) && !defined(USE_ENC_CTX_CLEANSING)"
        new = "#if (defined(MQOM3_FOR_LIBOQS) || defined(RIJNDAEL_EXTERNAL)) && !defined(USE_ENC_CTX_CLEANSING)"
        assert txt.count(old) == 1
        ch.write_text(txt.replace(old, new, 1))
    res = subprocess.run(
        ["make", "-j4", "test_presign", *extra_make_args],
        cwd=dst, capture_output=True, text=True, timeout=180,
    )
    if res.returncode != 0:
        raise RuntimeError(f"build {label} failed:\n{res.stdout}\n{res.stderr}")
    return dst / "test_presign"


def sig_name(rc: int) -> str:
    if rc < 0:
        try:
            return signal.Signals(-rc).name
        except ValueError:
            return f"SIG{-rc}"
    return f"EXIT_{rc}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    make = shutil.which("make")
    if not cc or not make:
        print("SKIP: C compiler and make are required to build MQOM-9 witnesses")
        return 77

    t0 = time.monotonic()
    checks: dict[str, bool] = {}

    c_dirs = sorted(list(REF.glob("mqom3_cat*")) + list(OPT.glob("mqom3_cat*")))
    checks["thirty_six_c_parameter_directories"] = len(c_dirs) == 36
    for rel, expected in PINNED_SHARED.items():
        checks[f"pinned_{rel.replace('/', '_').replace('.', '_')}_across_36_dirs"] = all(
            (d / rel).is_file() and sha256_file(d / rel) == expected for d in c_dirs
        )
    checks["pinned_makefiles_match_across_36_dirs_and_lack_cleansing_for_external"] = all(
        (tree / f"mqom3_{name}" / "Makefile").is_file()
        and sha256_file(tree / f"mqom3_{name}" / "Makefile") == digest
        and "ifeq ($(RIJNDAEL_EXTERNAL),1)" in (tree / f"mqom3_{name}" / "Makefile").read_text().splitlines()[171]
        and "CFLAGS += -DRIJNDAEL_EXTERNAL" in (tree / f"mqom3_{name}" / "Makefile").read_text().splitlines()[173]
        for tree in (REF, OPT)
        for name, digest in PINNED_MAKEFILES.items()
    )

    ch_lines = (REF / "mqom3_cat1_gf16_fast_ct" / "common.h").read_text().splitlines()
    lo_lines = (REF / "mqom3_cat1_gf16_fast_ct" / "enc_liboqs.h").read_text().splitlines()
    bm_lines = (REF / "mqom3_cat1_gf16_fast_ct" / "blc/blc_ct_memopt.c").read_text().splitlines()
    checks["source_decl_var_and_author_comment_verified"] = (
        "#if defined(MQOM3_FOR_LIBOQS)" in ch_lines[50]
        and "#define USE_ENC_CTX_CLEANSING" in ch_lines[51]
        and "#if defined(MQOM3_FOR_LIBOQS) && !defined(USE_ENC_CTX_CLEANSING)" in ch_lines[65]
        and "#define DECL_VAR(x) x = { 0 }" in ch_lines[71]
        and "#define DECL_VAR(x) x" in ch_lines[73]
        and "Free the context if it has already been previously allocated" in lo_lines[33]
        and "RIJNDAEL_EXTERNAL" in bm_lines[47]
        and "free()" in bm_lines[47]
    )

    base_ext = ["RIJNDAEL_EXTERNAL=1", "USE_WEAK_LOW_LEVEL_API=1", "EXTRA_SRC=ext_alloc.c"]
    sets = ("mqom3_cat1_gf16_fast_ct", "mqom3_cat1_gf16_fast_ot")
    per_set: dict[str, dict] = {}

    with tempfile.TemporaryDirectory(prefix="mqom9_") as td:
        work = Path(td)
        build_jobs = []
        for s in sets:
            build_jobs.append((f"{s}_clean", s, [*base_ext, "USE_ENC_CTX_CLEANSING=1"], False))
            build_jobs.append((f"{s}_track_clean", s, [*base_ext, "USE_ENC_CTX_CLEANSING=1", "EXTRA_CFLAGS=-DTRACK_ONLY"], False))
            build_jobs.append((f"{s}_track_def", s, [*base_ext, "EXTRA_CFLAGS=-DTRACK_ONLY"], False))
            build_jobs.append((f"{s}_alloc_def", s, list(base_ext), False))
            build_jobs.append((f"{s}_repaired", s, list(base_ext), True))

        bins: dict[str, Path] = {}
        with ThreadPoolExecutor(max_workers=5) as pool:
            futs = {
                lbl: pool.submit(build_variant, work, lbl, sname, flags, pfix)
                for lbl, sname, flags, pfix in build_jobs
            }
            for lbl, fut in futs.items():
                bins[lbl] = fut.result()

        for s in sets:
            sig_file = work / f"{s}_valid.bin"
            # 1. Control with USE_ENC_CTX_CLEANSING=1 writes valid (pk, sig)
            r_clean = subprocess.run(
                [str(bins[f"{s}_clean"]), "write", str(sig_file)],
                capture_output=True, text=True, timeout=60,
            )
            # 2. Tracking with and without USE_ENC_CTX_CLEANSING=1
            r_trk_clean = subprocess.run(
                [str(bins[f"{s}_track_clean"]), "track"],
                capture_output=True, text=True, timeout=60, check=True,
            )
            r_trk_def = subprocess.run(
                [str(bins[f"{s}_track_def"]), "track"],
                capture_output=True, text=True, timeout=60, check=True,
            )
            # 3. Default RIJNDAEL_EXTERNAL=1 (no cleansing) crash tests in isolated child processes
            r_kg_crash = subprocess.run(
                [str(bins[f"{s}_alloc_def"]), "keygen"],
                capture_output=True, text=True, timeout=60,
            )
            r_vf_crash = subprocess.run(
                [str(bins[f"{s}_alloc_def"]), "verify", str(sig_file)],
                capture_output=True, text=True, timeout=60,
            )
            # 4. Repaired 1-line common.h control (no USE_ENC_CTX_CLEANSING=1 passed)
            r_rep = subprocess.run(
                [str(bins[f"{s}_repaired"]), "full"],
                capture_output=True, text=True, timeout=60,
            )

            trk_clean = json.loads(r_trk_clean.stdout)
            trk_def = json.loads(r_trk_def.stdout)
            clean_out = json.loads(r_clean.stdout) if r_clean.returncode == 0 else {}
            rep_out = json.loads(r_rep.stdout) if r_rep.returncode == 0 else {}

            per_set[s] = {
                "cleansing_control": {
                    "returncode": r_clean.returncode,
                    "output": clean_out,
                    "tracking": trk_clean,
                },
                "default_tracking": trk_def,
                "default_alloc_keygen": {
                    "returncode": r_kg_crash.returncode,
                    "termination": sig_name(r_kg_crash.returncode),
                    "stderr_tail": r_kg_crash.stderr.strip().splitlines()[-1] if r_kg_crash.stderr.strip() else "",
                },
                "default_alloc_verify_valid_sig": {
                    "returncode": r_vf_crash.returncode,
                    "termination": sig_name(r_vf_crash.returncode),
                    "stderr_tail": r_vf_crash.stderr.strip().splitlines()[-1] if r_vf_crash.stderr.strip() else "",
                },
                "repaired_common_h_control": {
                    "returncode": r_rep.returncode,
                    "output": rep_out,
                },
            }

            short = s.removeprefix("mqom3_")
            checks[f"{short}_cleansing_control_passes_with_zero_stale_pointers"] = (
                r_clean.returncode == 0
                and clean_out == {"keygen": 0, "sign": 0, "verify": 0}
                and all(v == 0 for v in trk_clean["stale_setkey"].values())
                and sum(trk_clean["live_rekey"].values()) > 0
            )
            checks[f"{short}_default_external_passes_stale_pointers_on_every_api_call"] = (
                all(v > 0 for v in trk_def["stale_setkey"].values())
                and sum(trk_def["live_rekey"].values()) > 0
            )
            checks[f"{short}_default_alloc_keygen_and_verify_crash_deterministically"] = (
                r_kg_crash.returncode < 0 and r_vf_crash.returncode < 0
            )
            checks[f"{short}_repaired_common_h_passes_cleanly_without_cleansing_flag"] = (
                r_rep.returncode == 0 and rep_out == {"keygen": 0, "sign": 0, "verify": 0}
            )

    result = {
        "candidate": CANDIDATE,
        "evidence": (
            "36-directory source/Makefile SHA-256 pin and clean-checkout builds of "
            "mqom3_cat1_gf16_fast_ct and mqom3_cat1_gf16_fast_ot with RIJNDAEL_EXTERNAL=1 "
            "and a clean allocating FIPS-197 AES-128 backend (zero fault injection), "
            "confirming unowned stale opaque pointers on every API call, deterministic "
            "signal crashes in crypto_sign_keypair and in crypto_sign_verify on valid "
            "signatures without USE_ENC_CTX_CLEANSING=1, and clean rc=0 pass with "
            "USE_ENC_CTX_CLEANSING=1 or a 1-line common.h fix."
        ),
        "checks": checks,
        "measurements": {
            "sets": per_set,
            "elapsed_seconds": round(time.monotonic() - t0, 2),
        },
        "source_sha256": {
            **{
                f"submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/{rel}": digest
                for rel, digest in PINNED_SHARED.items()
            },
            "submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ct/Makefile": PINNED_MAKEFILES["cat1_gf16_fast_ct"],
            "submission/submission_package_v3/Reference_Implementation/mqom3_cat1_gf16_fast_ot/Makefile": PINNED_MAKEFILES["cat1_gf16_fast_ot"],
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
