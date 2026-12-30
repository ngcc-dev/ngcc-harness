#!/usr/bin/env python3
"""Reproduce SNOVA-24: silent OOM zeroing in void snova_sk_expand_skx under SKX_SLIM=1 or SIGN_STREAM=1.

Across all 36 `Additional_Implementations/{AVX2,GFNI}/SNOVA_*` directories of
the NIST On-Ramp Round 3 SNOVA package:
- `src/snova_core/snova_rect_sign.h:87-100` defines `static void rct_sk_expand`,
  exported as `void snova_sk_expand_skx(uint8_t *skx, const uint8_t *sk)`
  (`src/snova.h:32`, `src/snova_core/snova_rect_api.h:52-54`) and wasm
  `EM_PORT_API(void) expandSkx` (`src/wasmapi.c:35-37`).
- When built with non-default `SKX_SLIM=1` (`makefile:163-165`, all sets) or
  `SIGN_STREAM=1` (`makefile:98-100`, `q = 16` sets per `snova_rect.h:231-241`),
  `rct_sk_expand` allocates `P_stream = malloc(NUM_GEN_PUB_GF * sizeof(gf_t))`
  (`81,200` B on `SNOVA_I_K`, `312,000` B on `SNOVA_V_S`).  On allocation
  failure it executes `memset(skx, 0, sizeof(*skx)); return;` with no return
  status.
- Because `skx` is all-zero (`F21 = F12 = Am = Bm = Q1 = Q2 = abq = 0`), every
  subsequent signing call on the cached `skx` via `snova_sign_digest_skx` (and
  `crypto_sign` via `rct_sign` at `:523-534`) constructs an identically zero
  linearized oil system on every attempt, runs all `254` retries, and fails
  closed at `num_sign == 255` (`:294`) returning `-1` with an all-zero
  signature.  By contrast, the sibling `P11` allocation inside
  `rct_sign_expanded` (`:174-175`) checks `!P11` and returns `-1` immediately.

This script modifies zero files in `SNOVA/submission/`, compiles everything in
a temporary directory, and PASS-gates:
1. SHA-256 pinning and anchor verification across all 36 `AVX2`/`GFNI` dirs;
2. `DEFAULT` build immunity (`0` heap allocations inside `snova_sk_expand_skx`
   and normal signing/verification even with `malloc` failure armed) on
   `SNOVA_I_K` and `SNOVA_V_S`;
3. `SKX_SLIM=1` and `SIGN_STREAM=1` behavior on `SNOVA_I_K` and `SNOVA_V_S`:
   - healthy-allocator `0` sign/verify controls,
   - silent `void` return from `snova_sk_expand_skx` with an all-zero `skx`
     buffer under injected `P_stream` `malloc` failure,
   - repeated `254`-retry (`num_sign = 1..254`, exiting at `255`) `-1` failures
     with all-zero signatures across consecutive `snova_sign_digest_skx` calls
     and in `crypto_sign` via `rct_sign` (plus sibling `P11` `0`-retry `-1`
     contrast in `SIGN_STREAM=1`),
   - re-expansion recovery control restoring normal signing on the same `skx`;
4. Repaired `int`-returning `snova_sk_expand_skx` / `rct_sk_expand` /
   `expandSkx` control returning `-1` immediately (`0` retries wasted) on
   allocation failure and matching healthy outputs when allocation succeeds.

SIGN_STREAM runtime tests require ARCH=x86_avx2; SHAKE and AES are supported
there, while portable_opt/ref fail both. This script executes the shipped SHAKE
configurations. Non-AVX2 hosts run only valid portable modes and return
PASS_WITH_SKIP for streaming and unavailable GFNI.
Exit status: 0 PASS or PASS_WITH_SKIP, 1 FAIL, 77 SKIP (C compiler/make unavailable).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ADD_IMPL = ROOT / "SNOVA/submission/SNOVA_Round3/Additional_Implementations"

PINNED_SHA256 = {
    "src/snova_core/snova_rect_sign.h": "0d21025a4e105b9b54639d9cc93889182e9817efd876cc1e916f1652b61dfdac",
    "src/snova_core/snova_rect_api.h": "21f577aa22e50ddf88a7fcdab67200198ac167753c7423e5891fff2f8055dacc",
    "src/snova.h": "55b12bb257fc37ba57c7a64d419ca0b32b4a6e7bf5ec5a5db9c3a67bae2b87cb",
    "src/wasmapi.c": "eab49dfdd2fa9d6a3653b1dad26dc959365a243a31a2840c59394fc6d1aabedc",
    "src/snova_core/snova_rect.h": "c4aadde75c026b58973b83f5aae3059f4335b62705083ab44ac65d557f4a71d4",
    "makefile": "48046483b3feba6837751fc13f48a1dd901d25179aad0e9bcd4dc8ca8ab4e942",
}

TARGETS = (
    # (name, expected NUM_GEN_PUB_GF = m1 * (v^2 + 2*v*o) * l^2)
    ("SNOVA_I_K", 5 * (29 * 29 + 2 * 29 * 3) * 16),   # 81,200 B
    ("SNOVA_V_S", 6 * (40 * 40 + 2 * 40 * 6) * 25),   # 312,000 B
)

MODES = (
    ("DEFAULT", ()),
    ("SKX_SLIM", ("SKX_SLIM=1",)),
    ("SIGN_STREAM", ("SIGN_STREAM=1",)),
)

PRINT_MK = """printvars:
\t@printf '%s\\n' "$(COMPILE_FLAGS)"
\t@printf '%s\\n' "$(ALL_SRC)"
"""

DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "snova.h"
#include "snova_core/drbg.h"
#include "third_party/keccak_legacy/keccak.h"

void *__real_malloc(size_t n);
void __real_shake_absorb(keccak_ctx *c, const uint8_t *in, size_t inlen);

static int g_track_malloc = 0;
static int g_fail_countdown = 0;
static int g_malloc_calls = 0;
static int g_injected_failures = 0;
static size_t g_last_malloc_size = 0;
static size_t g_failed_malloc_size = 0;

void *__wrap_malloc(size_t n) {
    if (g_track_malloc) {
        g_malloc_calls++;
        g_last_malloc_size = n;
        if (g_fail_countdown > 0) {
            g_fail_countdown--;
            if (g_fail_countdown == 0) {
                g_injected_failures++;
                g_failed_malloc_size = n;
                return NULL;
            }
        }
    }
    return __real_malloc(n);
}

static int g_track_retries = 0;
static int g_retry_count = 0;
static int g_first_num_sign = 0;
static int g_last_num_sign = 0;
static int g_retry_values[254];

void __wrap_shake_absorb(keccak_ctx *c, const uint8_t *in, size_t inlen) {
    /* snova_rect_sign.h:304 `shake_absorb(&v_instance, &num_sign, 1)` is the
       unique 1-byte shake_absorb call on the signing path when mlen != 1. */
    if (g_track_retries && inlen == 1) {
        g_retry_count++;
        if (g_retry_count <= 254) g_retry_values[g_retry_count - 1] = (int)in[0];
        if (g_retry_count == 1) {
            g_first_num_sign = (int)in[0];
        }
        g_last_num_sign = (int)in[0];
    }
    __real_shake_absorb(c, in, inlen);
}

static int all_zero(const uint8_t *buf, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc |= buf[i];
    }
    return acc == 0;
}

static uint32_t fnv1a32(const uint8_t *buf, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= buf[i];
        h *= 16777619u;
    }
    return h;
}

static void reset_malloc_stats(int fail_countdown) {
    g_track_malloc = 1;
    g_fail_countdown = fail_countdown;
    g_malloc_calls = 0;
    g_injected_failures = 0;
    g_last_malloc_size = 0;
    g_failed_malloc_size = 0;
}

static void stop_malloc_stats(void) {
    g_track_malloc = 0;
    g_fail_countdown = 0;
}

static void reset_retry_stats(void) {
    g_track_retries = 1;
    g_retry_count = 0;
    g_first_num_sign = 0;
    g_last_num_sign = 0;
}

static void stop_retry_stats(void) {
    g_track_retries = 0;
}

static void print_int_array(const int *values, int count) {
    putchar('[');
    for (int i = 0; i < count; i++) printf("%s%d", i ? "," : "", values[i]);
    putchar(']');
}

int main(void) {
    uint8_t entropy[48];
    for (size_t i = 0; i < sizeof(entropy); i++) {
        entropy[i] = (uint8_t)(5u + 13u * i);
    }
    randombytes_init(entropy, NULL, 256);

    static uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    static uint8_t sk[CRYPTO_SECRETKEYBYTES];
    static uint8_t sig[CRYPTO_BYTES];
    static uint8_t sm[CRYPTO_BYTES + 8];
    static uint8_t opened[CRYPTO_BYTES + 8];
    const uint8_t msg[8] = {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'};
    uint8_t dig1[64], dig2[64], salt1[16], salt2[16];
    for (size_t i = 0; i < 64; i++) {
        dig1[i] = (uint8_t)(7u + 3u * i);
        dig2[i] = (uint8_t)(19u + 5u * i);
    }
    for (size_t i = 0; i < 16; i++) {
        salt1[i] = (uint8_t)(9u + 11u * i);
        salt2[i] = (uint8_t)(23u + 17u * i);
    }

    if (crypto_sign_keypair(pk, sk) != 0) {
        fprintf(stderr, "keypair failed\n");
        return 2;
    }

    size_t skx_len = snova_skx_bytes();
    size_t pkx_len = snova_pkx_bytes();
    uint8_t *skx = (uint8_t *)__real_malloc(skx_len + 64);
    uint8_t *pkx = (uint8_t *)__real_malloc(pkx_len + 64);
    if (!skx || !pkx) {
        return 2;
    }
    memset(pkx, 0, pkx_len + 64);
    if (snova_pk_expand(pkx, pk) != 0) {
        fprintf(stderr, "pk_expand failed\n");
        return 2;
    }

    /* 1. Healthy allocator baseline */
    memset(skx, 0xAA, skx_len);
    reset_malloc_stats(0);
#if defined(REPAIRED_API)
    int exp_ok_rc = snova_sk_expand_skx(skx, sk);
#else
    int exp_ok_rc = 0;
    snova_sk_expand_skx(skx, sk);
#endif
    int ok_malloc_calls = g_malloc_calls;
    size_t ok_malloc_size = g_last_malloc_size;
    stop_malloc_stats();
    int ok_skx_zero = all_zero(skx, skx_len);

    memset(sig, 0xCC, sizeof(sig));
    reset_retry_stats();
    int ok_sign_rc = snova_sign_digest_skx(sig, dig1, sizeof(dig1), salt1, skx);
    int ok_retries = g_retry_count;
    stop_retry_stats();
    int ok_sig_zero = all_zero(sig, sizeof(sig));
    int ok_verify_rc = snova_verify_digest_pkx(dig1, sizeof(dig1), sig, pkx);
    uint32_t ok_sig_hash = fnv1a32(sig, sizeof(sig));
    memset(sig, 0xCC, sizeof(sig));
    reset_retry_stats();
    int ok2_sign_rc = snova_sign_digest_skx(sig, dig2, sizeof(dig2), salt2, skx);
    int ok2_retries = g_retry_count;
    stop_retry_stats();
    int ok2_verify_rc = snova_verify_digest_pkx(dig2, sizeof(dig2), sig, pkx);
    uint32_t ok2_sig_hash = fnv1a32(sig, sizeof(sig));

    /* Sibling contrast on valid skx: fail P11 malloc inside rct_sign_expanded */
    memset(sig, 0xCC, sizeof(sig));
    reset_malloc_stats(1);
    reset_retry_stats();
    int p11_fail_rc = snova_sign_digest_skx(sig, dig1, sizeof(dig1), salt1, skx);
    int p11_malloc_calls = g_malloc_calls;
    int p11_injected = g_injected_failures;
    size_t p11_failed_size = g_failed_malloc_size;
    int p11_retries = g_retry_count;
    stop_retry_stats();
    stop_malloc_stats();

    /* 2. Injected malloc failure inside snova_sk_expand_skx */
    memset(skx, 0xAA, skx_len);
    reset_malloc_stats(1);
#if defined(REPAIRED_API)
    int exp_fail_rc = snova_sk_expand_skx(skx, sk);
#else
    int exp_fail_rc = 0;
    snova_sk_expand_skx(skx, sk);
#endif
    int fail_malloc_calls = g_malloc_calls;
    int fail_injected = g_injected_failures;
    size_t fail_malloc_size = g_failed_malloc_size;
    stop_malloc_stats();
    int fail_skx_zero = all_zero(skx, skx_len);

    int fail_sign1_rc = -99, fail_retries1 = 0, fail_first1 = 0, fail_last1 = 0;
    int fail_sig1_zero = -1, fail_verify1_rc = -99;
    int fail_sign2_rc = -99, fail_retries2 = 0, fail_first2 = 0, fail_last2 = 0;
    int fail_sig2_zero = -1;
    int fail_seq1[254] = {0}, fail_seq2[254] = {0}, cs_seq[254] = {0};

#if defined(REPAIRED_API)
    /* Repaired caller checks exp_fail_rc != 0 and never signs with invalid skx */
    if (exp_fail_rc == 0)
#endif
    {
        memset(sig, 0xCC, sizeof(sig));
        reset_retry_stats();
        fail_sign1_rc = snova_sign_digest_skx(sig, dig1, sizeof(dig1), salt1, skx);
        fail_retries1 = g_retry_count;
        if (fail_retries1 <= 254) memcpy(fail_seq1, g_retry_values, (size_t)fail_retries1 * sizeof(int));
        fail_first1 = g_first_num_sign;
        fail_last1 = g_last_num_sign;
        stop_retry_stats();
        fail_sig1_zero = all_zero(sig, sizeof(sig));
        fail_verify1_rc = snova_verify_digest_pkx(dig1, sizeof(dig1), sig, pkx);

        memset(sig, 0xCC, sizeof(sig));
        reset_retry_stats();
        fail_sign2_rc = snova_sign_digest_skx(sig, dig2, sizeof(dig2), salt2, skx);
        fail_retries2 = g_retry_count;
        if (fail_retries2 <= 254) memcpy(fail_seq2, g_retry_values, (size_t)fail_retries2 * sizeof(int));
        fail_first2 = g_first_num_sign;
        fail_last2 = g_last_num_sign;
        stop_retry_stats();
        fail_sig2_zero = all_zero(sig, sizeof(sig));
    }

    /* 3. crypto_sign via rct_sign under injected expansion malloc failure */
    unsigned long long smlen = 777u;
    unsigned long long mlen_out = 0u;
    memset(sm, 0xEE, sizeof(sm));
    reset_malloc_stats(1);
    reset_retry_stats();
    int cs_fail_rc = crypto_sign(sm, &smlen, msg, sizeof(msg), sk);
    int cs_malloc_calls = g_malloc_calls;
    int cs_injected = g_injected_failures;
    int cs_retries = g_retry_count;
    if (cs_retries <= 254) memcpy(cs_seq, g_retry_values, (size_t)cs_retries * sizeof(int));
    int cs_first = g_first_num_sign;
    int cs_last = g_last_num_sign;
    stop_retry_stats();
    stop_malloc_stats();
    int cs_open_rc = (cs_fail_rc == 0)
        ? crypto_sign_open(opened, &mlen_out, sm, smlen, pk)
        : -9;

    /* 4. Re-expansion recovery on the same skx buffer */
#if defined(REPAIRED_API)
    int rec_exp_rc = snova_sk_expand_skx(skx, sk);
#else
    int rec_exp_rc = 0;
    snova_sk_expand_skx(skx, sk);
#endif
    int rec_skx_zero = all_zero(skx, skx_len);
    memset(sig, 0xCC, sizeof(sig));
    reset_retry_stats();
    int rec_sign_rc = snova_sign_digest_skx(sig, dig1, sizeof(dig1), salt1, skx);
    int rec_retries = g_retry_count;
    stop_retry_stats();
    int rec_verify_rc = snova_verify_digest_pkx(dig1, sizeof(dig1), sig, pkx);
    uint32_t rec_sig_hash = fnv1a32(sig, sizeof(sig));

    printf("{");
    printf("\"skx_bytes\":%zu,", skx_len);
    printf("\"ok\":{\"exp_rc\":%d,\"malloc_calls\":%d,\"malloc_size\":%zu,\"skx_zero\":%d,"
           "\"sign_rc\":%d,\"retries\":%d,\"sig_zero\":%d,\"verify_rc\":%d,\"sig_fnv1a\":%u,"
           "\"sign2_rc\":%d,\"retries2\":%d,\"verify2_rc\":%d,\"sig2_fnv1a\":%u},",
           exp_ok_rc, ok_malloc_calls, ok_malloc_size, ok_skx_zero,
           ok_sign_rc, ok_retries, ok_sig_zero, ok_verify_rc, ok_sig_hash,
           ok2_sign_rc, ok2_retries, ok2_verify_rc, ok2_sig_hash);
    printf("\"p11_fail\":{\"sign_rc\":%d,\"malloc_calls\":%d,\"injected\":%d,"
           "\"failed_size\":%zu,\"retries\":%d},",
           p11_fail_rc, p11_malloc_calls, p11_injected, p11_failed_size, p11_retries);
    printf("\"fail\":{\"exp_rc\":%d,\"malloc_calls\":%d,\"injected\":%d,\"failed_size\":%zu,"
           "\"skx_zero\":%d,"
           "\"sign1_rc\":%d,\"retries1\":%d,\"first1\":%d,\"last1\":%d,\"sig1_zero\":%d,\"verify1_rc\":%d,"
           "\"sign2_rc\":%d,\"retries2\":%d,\"first2\":%d,\"last2\":%d,\"sig2_zero\":%d},",
           exp_fail_rc, fail_malloc_calls, fail_injected, fail_malloc_size, fail_skx_zero,
           fail_sign1_rc, fail_retries1, fail_first1, fail_last1, fail_sig1_zero, fail_verify1_rc,
           fail_sign2_rc, fail_retries2, fail_first2, fail_last2, fail_sig2_zero);
    printf("\"crypto_sign_fail\":{\"rc\":%d,\"smlen\":%llu,\"malloc_calls\":%d,\"injected\":%d,"
           "\"retries\":%d,\"first\":%d,\"last\":%d,\"open_rc\":%d},",
           cs_fail_rc, smlen, cs_malloc_calls, cs_injected, cs_retries, cs_first, cs_last, cs_open_rc);
    printf("\"recovery\":{\"exp_rc\":%d,\"skx_zero\":%d,\"sign_rc\":%d,\"retries\":%d,"
           "\"verify_rc\":%d,\"sig_fnv1a\":%u},",
           rec_exp_rc, rec_skx_zero, rec_sign_rc, rec_retries, rec_verify_rc, rec_sig_hash);
    printf("\"retry_sequences\":{\"sign1\":");
    print_int_array(fail_seq1, fail_retries1);
    printf(",\"sign2\":");
    print_int_array(fail_seq2, fail_retries2);
    printf(",\"crypto_sign\":");
    print_int_array(cs_seq, cs_retries);
    printf("}}\n");

    free(pkx);
    free(skx);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def host_cpu_flags() -> set[str]:
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.is_file():
        return set()
    for line in cpuinfo.read_text(errors="replace").splitlines():
        if line.lower().startswith("flags"):
            return set(line.split(":", 1)[-1].split())
    return set()


def pin_sources() -> dict:
    checked_dirs = []
    for tree in ("AVX2", "GFNI"):
        tree_dir = ADD_IMPL / tree
        dirs = sorted(d for d in tree_dir.iterdir() if d.is_dir() and d.name.startswith("SNOVA_"))
        if len(dirs) != 18:
            raise RuntimeError(f"expected 18 SNOVA_* dirs in {tree}, found {len(dirs)}")
        for d in dirs:
            checked_dirs.append(f"{tree}/{d.name}")
            for rel, expected in PINNED_SHA256.items():
                actual = sha256_file(d / rel)
                if actual != expected:
                    raise RuntimeError(f"hash mismatch for {tree}/{d.name}/{rel}: {actual}")

    base = ADD_IMPL / "AVX2/SNOVA_I_K"
    sign_h = (base / "src/snova_core/snova_rect_sign.h").read_text(encoding="utf-8")
    api_h = (base / "src/snova_core/snova_rect_api.h").read_text(encoding="utf-8")
    snova_h = (base / "src/snova.h").read_text(encoding="utf-8")
    wasm_c = (base / "src/wasmapi.c").read_text(encoding="utf-8")
    rect_h = (base / "src/snova_core/snova_rect.h").read_text(encoding="utf-8")
    mk = (base / "makefile").read_text(encoding="utf-8")

    require(("static void rct_sk_expand(const uint8_t *sk, rct_skx_t *skx)" in sign_h), '"static void rct_sk_expand(const uint8_t *sk, rct_skx_t *skx)" in sign_h')
    require(("if (!P_stream) { memset(skx, 0, sizeof(*skx)); return; }" in sign_h), '"if (!P_stream) { memset(skx, 0, sizeof(*skx)); return; }" in sign_h')
    require(("if (!P11) { memset(sig, 0, BYTES_SIGNATURE); return -1; }" in sign_h), '"if (!P11) { memset(sig, 0, BYTES_SIGNATURE); return -1; }" in sign_h')
    require(("if (num_sign == 255) { memset(sig, 0, BYTES_SIGNATURE);" in sign_h), '"if (num_sign == 255) { memset(sig, 0, BYTES_SIGNATURE);" in sign_h')
    require(("rct_sk_expand(sk, &skx);\n    int rc = rct_sign_expanded(&skx, sig, digest, len_digest, salt);" in sign_h), '"rct_sk_expand(sk, &skx);\\n    int rc = rct_sign_expanded(&skx, sig, digest, len_digest, salt);" in sign_h')
    require(("void snova_sk_expand_skx(uint8_t *skx, const uint8_t *sk) {\n    rct_sk_expand(sk, (rct_skx_t *)skx);\n}" in api_h), '"void snova_sk_expand_skx(uint8_t *skx, const uint8_t *sk) {\\n    rct_sk_expand(sk, (rct_skx_t *)skx);\\n}" in api_h')
    require(("void snova_sk_expand_skx(uint8_t *skx, const uint8_t *sk);" in snova_h), '"void snova_sk_expand_skx(uint8_t *skx, const uint8_t *sk);" in snova_h')
    require(("EM_PORT_API(void) expandSkx(uint8_t *skx, const uint8_t *sk) {\n    snova_sk_expand_skx(skx, sk);\n}" in wasm_c), '"EM_PORT_API(void) expandSkx(uint8_t *skx, const uint8_t *sk) {\\n    snova_sk_expand_skx(skx, sk);\\n}" in wasm_c')
    require(('SNOVA_SIGN_STREAM is q16-only' in rect_h), "'SNOVA_SIGN_STREAM is q16-only' in rect_h")
    require(("SIGN_STREAM ?= 0" in mk and "SKX_SLIM ?= 0" in mk), '"SIGN_STREAM ?= 0" in mk and "SKX_SLIM ?= 0" in mk')

    return {
        "directories_checked": len(checked_dirs),
        "pinned_sha256": PINNED_SHA256,
    }


def make_repaired_src(src_orig: Path, dst_src: Path) -> None:
    shutil.copytree(src_orig, dst_src)

    sign_p = dst_src / "snova_core/snova_rect_sign.h"
    sign_txt = sign_p.read_text(encoding="utf-8")
    old_fn = "static void rct_sk_expand(const uint8_t *sk, rct_skx_t *skx) {"
    old_oom = "    if (!P_stream) { memset(skx, 0, sizeof(*skx)); return; }"
    old_end = "#else\n    gen_ABQ(aptr, skx->Am, skx->Bm, skx->Q1, skx->Q2);\n#endif\n}"
    old_call = "    rct_sk_expand(sk, &skx);\n    int rc = rct_sign_expanded(&skx, sig, digest, len_digest, salt);"
    for needle in (old_fn, old_oom, old_end, old_call):
        if sign_txt.count(needle) != 1:
            raise RuntimeError(f"unexpected count for repair anchor in snova_rect_sign.h: {needle!r}")
    sign_txt = (
        sign_txt
        .replace(old_fn, "static int rct_sk_expand(const uint8_t *sk, rct_skx_t *skx) {", 1)
        .replace(old_oom, "    if (!P_stream) { memset(skx, 0, sizeof(*skx)); return -1; }", 1)
        .replace(old_end, old_end[:-1] + "    return 0;\n}", 1)
        .replace(
            old_call,
            "    if (rct_sk_expand(sk, &skx) != 0) {\n"
            "        memset(sig, 0, BYTES_SIGNATURE);\n"
            "        SNOVA_CLEAR_OBJ(skx);\n"
            "        return -1;\n"
            "    }\n"
            "    int rc = rct_sign_expanded(&skx, sig, digest, len_digest, salt);",
            1,
        )
    )
    sign_p.write_text(sign_txt, encoding="utf-8")

    api_p = dst_src / "snova_core/snova_rect_api.h"
    api_txt = api_p.read_text(encoding="utf-8")
    old_api = "void snova_sk_expand_skx(uint8_t *skx, const uint8_t *sk) {\n    rct_sk_expand(sk, (rct_skx_t *)skx);\n}"
    require((api_txt.count(old_api) == 1), 'api_txt.count(old_api) == 1')
    api_p.write_text(
        api_txt.replace(
            old_api,
            "int snova_sk_expand_skx(uint8_t *skx, const uint8_t *sk) {\n    return rct_sk_expand(sk, (rct_skx_t *)skx);\n}",
            1,
        ),
        encoding="utf-8",
    )

    hdr_p = dst_src / "snova.h"
    hdr_txt = hdr_p.read_text(encoding="utf-8")
    old_hdr = "void snova_sk_expand_skx(uint8_t *skx, const uint8_t *sk);"
    require((hdr_txt.count(old_hdr) == 1), 'hdr_txt.count(old_hdr) == 1')
    hdr_p.write_text(hdr_txt.replace(old_hdr, "int snova_sk_expand_skx(uint8_t *skx, const uint8_t *sk);", 1), encoding="utf-8")

    wasm_h = dst_src / "wasmapi.h"
    if wasm_h.is_file():
        wh_txt = wasm_h.read_text(encoding="utf-8")
        if "EM_PORT_API(void) expandSkx" in wh_txt:
            wasm_h.write_text(wh_txt.replace("EM_PORT_API(void) expandSkx", "EM_PORT_API(int) expandSkx", 1), encoding="utf-8")

    wasm_p = dst_src / "wasmapi.c"
    wasm_txt = wasm_p.read_text(encoding="utf-8")
    old_wasm = "EM_PORT_API(void) expandSkx(uint8_t *skx, const uint8_t *sk) {\n    snova_sk_expand_skx(skx, sk);\n}"
    require((wasm_txt.count(old_wasm) == 1), 'wasm_txt.count(old_wasm) == 1')
    wasm_p.write_text(
        wasm_txt.replace(
            old_wasm,
            "EM_PORT_API(int) expandSkx(uint8_t *skx, const uint8_t *sk) {\n    return snova_sk_expand_skx(skx, sk);\n}",
            1,
        ),
        encoding="utf-8",
    )


def query_makefile_vars(
    make_bin: str,
    target_dir: Path,
    print_mk: Path,
    extra_vars: tuple[str, ...],
) -> tuple[list[str], list[str]]:
    cmd = [
        make_bin, "-s", "-C", str(target_dir),
        "-f", "makefile", "-f", str(print_mk),
        "printvars", *extra_vars,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, check=True)
    lines = r.stdout.splitlines()
    if len(lines) < 2:
        raise RuntimeError(f"unexpected printvars output for {target_dir}: {r.stdout!r}")
    cflags = [tok for tok in lines[0].split() if not tok.startswith("-I")]
    srcs = lines[1].split()
    return cflags, srcs


# Parameter-independent C sources compiled once to .o and shared across all builds.
SHARED_NONPARAM_SRCS = frozenset({
    "src/snova_core/drbg.c",
    "src/primitives/snova_aes.c",
    "src/platforms/x86_avx2/aes_ni.c",
    "src/platforms/ref/aes_ref.c",
    "src/third_party/shake_xkcp/KeccakHash.c",
    "src/third_party/shake_xkcp/SimpleFIPS202.c",
    "src/third_party/shake_xkcp/KeccakP-1600-opt64.c",
    "src/third_party/shake_xkcp/KeccakSponge.c",
    "src/third_party/shake_xkcp/snova_shake_ref.c",
    "src/third_party/shake_xkcp/KeccakP-1600-times4-SIMD256.c",
    "src/third_party/keccak_legacy/keccak.c",
})


def precompile_shared_objs(
    gcc: str,
    td: Path,
    src_root: Path,
    arch_flags: list[str],
    rel_srcs: list[str],
) -> dict[str, str]:
    inc_flags = [f"-I{src_root}", f"-I{src_root / 'third_party/shake_xkcp'}"]
    to_build = [s for s in rel_srcs if s in SHARED_NONPARAM_SRCS]

    def build_one(rel_s: str) -> tuple[str, str]:
        obj = td / f"shared_{Path(rel_s).stem}.o"
        c_path = src_root / Path(rel_s).relative_to("src")
        rb = subprocess.run(
            [gcc, "-std=c11", "-O2", *arch_flags, *inc_flags, "-c", str(c_path), "-o", str(obj)],
            capture_output=True, text=True,
        )
        if rb.returncode != 0:
            raise RuntimeError(f"shared compile failed ({rel_s}):\n{rb.stderr}")
        return rel_s, str(obj)

    with ThreadPoolExecutor(max_workers=min(8, max(1, len(to_build)))) as pool:
        return dict(pool.map(build_one, to_build))


def compile_and_run(
    gcc: str,
    td: Path,
    driver_c: Path,
    src_root: Path,
    cflags: list[str],
    rel_srcs: list[str],
    shared_objs: dict[str, str],
    exe_name: str,
    repaired: bool = False,
) -> dict:
    exe = td / exe_name
    inc_flags = [f"-I{src_root}", f"-I{src_root / 'third_party/shake_xkcp'}"]
    defs = ["-DREPAIRED_API=1"] if repaired else []
    fast_cflags = ["-O2" if tok == "-O3" else tok for tok in cflags]
    inputs = [
        shared_objs[s] if s in shared_objs else str(src_root / Path(s).relative_to("src"))
        for s in rel_srcs
    ]
    cmd = [
        gcc, *fast_cflags, *inc_flags, *defs,
        str(driver_c), *inputs,
        "-Wl,--wrap=malloc", "-Wl,--wrap=shake_absorb",
        "-o", str(exe),
    ]
    rb = subprocess.run(cmd, capture_output=True, text=True)
    if rb.returncode != 0:
        raise RuntimeError(f"compile failed ({exe_name}):\n{rb.stderr}")
    rr = subprocess.run([str(exe)], capture_output=True, text=True)
    if rr.returncode != 0:
        raise RuntimeError(f"execution failed ({exe_name}, rc={rr.returncode}):\n{rr.stderr}\n{rr.stdout}")
    return json.loads(rr.stdout.strip())


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(f"SNOVA-24 gate failed: {message}")


def main() -> int:
    t0 = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    gcc = shutil.which("gcc") or shutil.which("cc")
    make_bin = shutil.which("make")
    if gcc is None or make_bin is None:
        print("SKIP SNOVA-24: gcc or make unavailable")
        return 77

    pin_info = pin_sources()
    flags = host_cpu_flags()
    arch_override = () if "avx2" in flags else ("ARCH=portable_opt",)
    test_gfni = "avx2" in flags and "gfni" in flags
    skips = []
    if arch_override:
        skips.append("SIGN_STREAM=1 runtime tests require ARCH=x86_avx2 (SHAKE/AES); portable_opt/ref substitutions fail")
    if not test_gfni:
        skips.append("optional GFNI SNOVA_I_K spot check unavailable")

    results: dict[str, dict] = {
        "unmodified": {},
        "repaired": {},
        "gfni_spot_check": {},
    }

    with tempfile.TemporaryDirectory(prefix="snova-24-") as tmp:
        td = Path(tmp)
        print_mk = td / "print.mk"
        print_mk.write_text(PRINT_MK, encoding="utf-8")
        driver_c = td / "driver.c"
        driver_c.write_text(DRIVER_C, encoding="utf-8")

        repaired_src = td / "repaired_src"
        make_repaired_src(ADD_IMPL / "AVX2/SNOVA_I_K/src", repaired_src)

        # Also compile-check repaired wasmapi.c object in temp dir.
        rw = subprocess.run(
            [
                gcc, "-O2", "-std=c11", "-DSNOVA_ARCH_REF=1",
                "-DSNOVA_V=29", "-DSNOVA_O=3", "-DSNOVA_Q=16",
                "-DSNOVA_L=4", "-DSNOVA_R=8", "-DSNOVA_M1=5",
                "-DSNOVA_PK_EXPAND_SHAKE=1",
                f"-I{repaired_src}", f"-I{repaired_src / 'third_party/shake_xkcp'}",
                "-c", str(repaired_src / "wasmapi.c"),
                "-o", str(td / "repaired_wasmapi.o"),
            ],
            capture_output=True,
            text=True,
        )
        if rw.returncode != 0:
            raise RuntimeError(f"repaired wasmapi.c compile failed:\n{rw.stderr}")

        base_cflags, base_srcs = query_makefile_vars(
            make_bin, ADD_IMPL / "AVX2/SNOVA_I_K", print_mk, arch_override
        )
        arch_only_flags = [
            tok for tok in base_cflags
            if tok.startswith("-m") or tok.startswith("-DSNOVA_ARCH_")
        ]
        shared_objs = precompile_shared_objs(
            gcc, td, ADD_IMPL / "AVX2/SNOVA_I_K/src", arch_only_flags, base_srcs
        )

        # Build and execute all test binaries in parallel for fast turnaround.
        jobs: list[tuple] = []
        for pname, _expected_pub_gf in TARGETS:
            tdir = ADD_IMPL / "AVX2" / pname
            results["unmodified"][pname] = {}
            results["repaired"][pname] = {}
            for mode_name, mode_vars in MODES:
                if mode_name == "SIGN_STREAM" and arch_override:
                    continue
                cflags, rel_srcs = query_makefile_vars(
                    make_bin, tdir, print_mk, (*arch_override, *mode_vars)
                )
                jobs.append(("unmodified", pname, mode_name, tdir / "src", cflags, rel_srcs, False))
                if mode_name != "DEFAULT":
                    jobs.append(("repaired", pname, mode_name, repaired_src, cflags, rel_srcs, True))

        if test_gfni:
            gfni_dir = ADD_IMPL / "GFNI/SNOVA_I_K"
            for mode_name, mode_vars in (("SKX_SLIM", ("SKX_SLIM=1",)), ("SIGN_STREAM", ("SIGN_STREAM=1",))):
                cflags, rel_srcs = query_makefile_vars(make_bin, gfni_dir, print_mk, mode_vars)
                jobs.append(("gfni", "SNOVA_I_K", mode_name, gfni_dir / "src", cflags, rel_srcs, False))

        def run_job(job: tuple) -> tuple[str, str, str, dict]:
            kind, pname, mode_name, sroot, cflags, rel_srcs, rep = job
            obs = compile_and_run(
                gcc, td, driver_c, sroot, cflags, rel_srcs, shared_objs,
                f"{kind}_{pname}_{mode_name}", repaired=rep,
            )
            return kind, pname, mode_name, obs

        with ThreadPoolExecutor(max_workers=min(8, len(jobs))) as pool:
            for kind, pname, mode_name, obs in pool.map(run_job, jobs):
                if kind == "gfni":
                    results["gfni_spot_check"][mode_name] = obs
                else:
                    results[kind][pname][mode_name] = obs

        for pname, expected_pub_gf in TARGETS:
            for mode_name, _mode_vars in MODES:
                if mode_name == "SIGN_STREAM" and arch_override:
                    continue
                obs = results["unmodified"][pname][mode_name]

                # Gate healthy baseline in every build mode.
                ok = obs["ok"]
                require((ok["exp_rc"] == 0 and ok["skx_zero"] == 0), 'ok["exp_rc"] == 0 and ok["skx_zero"] == 0')
                require((ok["sign_rc"] == 0 and ok["retries"] == 1), 'deterministic healthy signing must take exactly one attempt')
                require((ok["sig_zero"] == 0 and ok["verify_rc"] == 0), 'ok["sig_zero"] == 0 and ok["verify_rc"] == 0')
                require((ok["sign2_rc"] == 0 and ok["verify2_rc"] == 0 and 1 <= ok["retries2"] < 20), 'healthy second-vector baseline must be valid')

                if mode_name == "DEFAULT":
                    # Immunity gate: DEFAULT performs zero malloc calls on expansion/sign.
                    require((ok["malloc_calls"] == 0), 'ok["malloc_calls"] == 0')
                    fl = obs["fail"]
                    require((fl["malloc_calls"] == 0 and fl["injected"] == 0), 'fl["malloc_calls"] == 0 and fl["injected"] == 0')
                    require((fl["skx_zero"] == 0), 'fl["skx_zero"] == 0')
                    require((fl["sign1_rc"] == 0 and fl["retries1"] == ok["retries"] and fl["verify1_rc"] == 0), 'default first vector must match its healthy retry baseline')
                    require((fl["sign2_rc"] == 0 and fl["retries2"] == ok["retries2"]), 'default second vector must match its healthy retry baseline')
                    cs = obs["crypto_sign_fail"]
                    require((cs["rc"] == 0 and cs["malloc_calls"] == 0 and cs["open_rc"] == 0), 'cs["rc"] == 0 and cs["malloc_calls"] == 0 and cs["open_rc"] == 0')
                else:
                    # Defect gate: SKX_SLIM=1 and SIGN_STREAM=1 allocate NUM_GEN_PUB_GF bytes.
                    require((ok["malloc_calls"] == 1 and ok["malloc_size"] == expected_pub_gf), 'ok["malloc_calls"] == 1 and ok["malloc_size"] == expected_pub_gf')
                    fl = obs["fail"]
                    require((fl["exp_rc"] == 0), 'fl["exp_rc"] == 0')  # void API hides failure
                    require((fl["malloc_calls"] == 1 and fl["injected"] == 1), 'fl["malloc_calls"] == 1 and fl["injected"] == 1')
                    require((fl["failed_size"] == expected_pub_gf), 'fl["failed_size"] == expected_pub_gf')
                    require((fl["skx_zero"] == 1), 'fl["skx_zero"] == 1')
                    # Every subsequent snova_sign_digest_skx call executes all 254 retries and fails closed (-1).
                    require((fl["sign1_rc"] == -1 and fl["sig1_zero"] == 1 and fl["verify1_rc"] != 0), 'fl["sign1_rc"] == -1 and fl["sig1_zero"] == 1 and fl["verify1_rc"] != 0')
                    require((fl["retries1"] == 254 and fl["first1"] == 1 and fl["last1"] == 254), 'fl["retries1"] == 254 and fl["first1"] == 1 and fl["last1"] == 254')
                    require((fl["sign2_rc"] == -1 and fl["sig2_zero"] == 1), 'fl["sign2_rc"] == -1 and fl["sig2_zero"] == 1')
                    require((fl["retries2"] == 254 and fl["first2"] == 1 and fl["last2"] == 254), 'fl["retries2"] == 254 and fl["first2"] == 1 and fl["last2"] == 254')
                    # crypto_sign via rct_sign similarly executes all 254 retries and returns -1 (smlen=0 via api.h).
                    cs = obs["crypto_sign_fail"]
                    require((cs["rc"] == -1 and cs["smlen"] == 0 and cs["injected"] == 1), 'cs["rc"] == -1 and cs["smlen"] == 0 and cs["injected"] == 1')
                    require((cs["retries"] == 254 and cs["first"] == 1 and cs["last"] == 254), 'cs["retries"] == 254 and cs["first"] == 1 and cs["last"] == 254')
                    expected_sequence = list(range(1, 255))
                    require((obs["retry_sequences"]["sign1"] == expected_sequence), 'complete sign1 num_sign sequence must be 1..254')
                    require((obs["retry_sequences"]["sign2"] == expected_sequence), 'complete sign2 num_sign sequence must be 1..254')
                    require((obs["retry_sequences"]["crypto_sign"] == expected_sequence), 'complete crypto_sign num_sign sequence must be 1..254')
                    # Sibling P11 contrast in SIGN_STREAM=1: checked allocation fails at 0 retries.
                    if mode_name == "SIGN_STREAM":
                        p11 = obs["p11_fail"]
                        require((p11["sign_rc"] == -1 and p11["injected"] == 1 and p11["retries"] == 0), 'p11["sign_rc"] == -1 and p11["injected"] == 1 and p11["retries"] == 0')
                    # Re-expansion recovery control restores normal signing on the same skx buffer.
                    rec = obs["recovery"]
                    require((rec["skx_zero"] == 0 and rec["sign_rc"] == 0 and rec["verify_rc"] == 0), 'rec["skx_zero"] == 0 and rec["sign_rc"] == 0 and rec["verify_rc"] == 0')
                    require((rec["sig_fnv1a"] == ok["sig_fnv1a"]), 'rec["sig_fnv1a"] == ok["sig_fnv1a"]')

                    # Repaired int-returning API control.
                    rep = results["repaired"][pname][mode_name]
                    require((rep["ok"]["exp_rc"] == 0 and rep["ok"]["sign_rc"] == 0), 'rep["ok"]["exp_rc"] == 0 and rep["ok"]["sign_rc"] == 0')
                    require((rep["ok"]["verify_rc"] == 0 and rep["ok"]["sig_fnv1a"] == ok["sig_fnv1a"]), 'rep["ok"]["verify_rc"] == 0 and rep["ok"]["sig_fnv1a"] == ok["sig_fnv1a"]')
                    require((rep["ok"]["sign2_rc"] == 0 and rep["ok"]["verify2_rc"] == 0 and rep["ok"]["retries2"] == ok["retries2"] and rep["ok"]["sig2_fnv1a"] == ok["sig2_fnv1a"]), 'repaired second-vector output and retries must match the healthy baseline')
                    require((rep["fail"]["exp_rc"] == -1 and rep["fail"]["skx_zero"] == 1), 'rep["fail"]["exp_rc"] == -1 and rep["fail"]["skx_zero"] == 1')
                    require((rep["fail"]["retries1"] == 0 and rep["fail"]["retries2"] == 0), 'rep["fail"]["retries1"] == 0 and rep["fail"]["retries2"] == 0')
                    require((rep["crypto_sign_fail"]["rc"] == -1 and rep["crypto_sign_fail"]["smlen"] == 0), 'rep["crypto_sign_fail"]["rc"] == -1 and rep["crypto_sign_fail"]["smlen"] == 0')
                    require((rep["crypto_sign_fail"]["retries"] == 0), 'rep["crypto_sign_fail"]["retries"] == 0')
                    require((rep["retry_sequences"] == {"sign1": [], "sign2": [], "crypto_sign": []}), 'repaired failure paths must emit no retry values')
                    require((rep["recovery"]["exp_rc"] == 0 and rep["recovery"]["verify_rc"] == 0), 'rep["recovery"]["exp_rc"] == 0 and rep["recovery"]["verify_rc"] == 0')

        if test_gfni:
            for mode_name in ("SKX_SLIM", "SIGN_STREAM"):
                gobs = results["gfni_spot_check"][mode_name]
                fail = gobs["fail"]
                require((fail["skx_zero"] == 1), 'GFNI fail["skx_zero"] == 1')
                require((fail["sign1_rc"] == -1 and fail["sig1_zero"] == 1 and fail["verify1_rc"] != 0), 'GFNI first signing call must fail closed with an all-zero signature')
                require((fail["retries1"] == 254 and fail["first1"] == 1 and fail["last1"] == 254), 'GFNI sign1 retries must span 1..254')
                require((fail["sign2_rc"] == -1 and fail["sig2_zero"] == 1), 'GFNI second signing call must fail closed with an all-zero signature')
                require((fail["retries2"] == 254 and fail["first2"] == 1 and fail["last2"] == 254), 'GFNI sign2 retries must span 1..254')
                cs = gobs["crypto_sign_fail"]
                require((cs["rc"] == -1 and cs["smlen"] == 0 and cs["retries"] == 254), 'GFNI crypto_sign must fail closed after 254 retries with smlen=0')
                require((cs["first"] == 1 and cs["last"] == 254), 'GFNI crypto_sign retries must span 1..254')
                expected_sequence = list(range(1, 255))
                require((gobs["retry_sequences"]["sign1"] == expected_sequence), 'GFNI sign1 sequence must be exactly 1..254')
                require((gobs["retry_sequences"]["sign2"] == expected_sequence), 'GFNI sign2 sequence must be exactly 1..254')
                require((gobs["retry_sequences"]["crypto_sign"] == expected_sequence), 'GFNI crypto_sign sequence must be exactly 1..254')

    elapsed = round(time.monotonic() - t0, 3)
    payload = {
        "format": "SNOVA-24-skx-expand-void-oom-v1",
        "status": "PASS_WITH_SKIP" if skips else "PASS",
        "skips": skips,
        "elapsed_seconds": elapsed,
        "arch": "x86_avx2" if not arch_override else "portable_opt",
        "gfni_tested": test_gfni,
        "source_pin": pin_info,
        "results": results,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    gfni_note = " + GFNI SNOVA_I_K" if test_gfni else ""
    mode_note = "SKX_SLIM=1 & SIGN_STREAM=1" if not arch_override else "SKX_SLIM=1 (SIGN_STREAM=1 SKIP)"
    skip_note = "" if not skips else "; SKIP: " + " | ".join(skips)
    print(
        f"{payload['status']} SNOVA-24: 36/36 AVX2+GFNI dirs pinned; AVX2 SNOVA_I_K (81,200 B) & SNOVA_V_S "
        f"(312,000 B){gfni_note} confirmed DEFAULT 0-malloc immunity, silent void zeroing + "
        f"254-retry -1 failures under {mode_note}, recovery, and 0-retry "
        f"int-return repair ({elapsed:.2f}s){skip_note}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
