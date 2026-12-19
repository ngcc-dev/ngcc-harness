#!/usr/bin/env python3
"""UOV-12: Latent wrong-output and stack/heap out-of-bounds read defects in
exported AVX2 and GFNI matrix-vector kernels (blas_matrix_avx2.c and
blas_matrix_avx2_gfni.c).

Checks, strictly inside a temporary directory without modifying submitted files:
  1. Source SHA-256 pinning across all 12 Optimized_Implementation/avx2 and
     12 Optimized_Implementation/gfni directories (byte-identical
     blas_matrix_avx2.c across all 24 dirs and byte-identical
     blas_matrix_avx2_gfni.c across all 12 gfni dirs), plus exact source-line
     anchors for all three affected kernels and the unaffected SSE control.
  2. Direct kernel shape sweeps (-O3, native AVX2 and native GFNI) against both
     the submission's gf16mat_prod_ref / gf256mat_prod_ref and an independent
     bit-serial GF(16)/GF(256) reference:
       - gf16mat_prod_avx2 (avx2/Is): 0/9,216 mismatches for n_vec <= 96 (_V),
         wrong output for n_vec > 96 (smallest failing n_vec = 97); repaired
         temporary copy (passing n_ele instead of matA_n_vec) yields 0/18,432.
       - gf16mat_prod_gfni (gfni/Is): 0/9,216 mismatches for n_vec <= 96 (_V),
         wrong output for n_vec > 96 (smallest failing n_vec = 97); repaired
         temporary copy yields 0/18,432.
       - gf256mat_prod_avx2_gfni (gfni/Ip): deterministic 16/8,320 mismatches
         confined strictly to n_vec == 1 and 16 <= vec_byte <= 31 (with
         sentinel bytes after A and b), 0 mismatches elsewhere; repaired
         temporary copy yields 0/8,320.
  3. AddressSanitizer (-O1 -g -fsanitize=address) exact-allocation witnesses:
       - gf16mat_prod_avx2: shipped shapes (32, 96) and (48, 64) pass cleanly;
         (32, 97) triggers stack-buffer-overflow READ of size 32 past multabs
         at blas_matrix_avx2.c:209 / :137; repaired (32, 97) passes cleanly.
       - gf16mat_prod_gfni: shipped shapes (32, 96) and (48, 64) pass cleanly;
         (32, 97) triggers stack-buffer-overflow READ of size 32 past multabs
         at blas_matrix_avx2_gfni.c:167 / :96; repaired (32, 97) passes cleanly.
       - gf256mat_prod_avx2_gfni: safe controls (32, 1), (45, 1), (16, 2), and
         (15, 1) pass cleanly; (16, 1) triggers out-of-bounds READ of size 32
         past the 16-byte heap column in _gf256mat_prod_smaller
         (blas_matrix_avx2_gfni.c:210 / :366); repaired (16, 1) and (31, 1)
         pass cleanly.
  4. Live NIST API reachability check (-Wl,--wrap) across representative
     unmodified avx2 and gfni builds (Is, Is_pkc_skc, Ip, Ip_pkc_skc, III, V):
     keygen, sign, and verify pass and invoke 0 out-of-range shapes.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (not x86-64 Linux, missing gcc/ASan/
OpenSSL, or host CPU lacks AVX2/GFNI).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import platform
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/UOV-R3"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"
NISTKAT = REF_ROOT / "nistkat"

CANDIDATE = "UOV-12"

PINNED_AVX2_C_SHA256 = (
    "c0b7d0dce4617d49e44c711ac23bdf43c20c4f96318fbcc8db9001ace09730ec"
)
PINNED_GFNI_C_SHA256 = (
    "fca9dd016677342bcefbebf31ead62b0fd35db753d9b5899fe184c6e50de5dc3"
)
PINNED_SSE_C_SHA256 = (
    "37e3cef203b10da28c7e6da88bbc1e7ff9a7dceaf14cd8fc536c497c8c041a8a"
)

INSTANCES = (
    "Ip", "Is", "III", "V",
    "Ip_pkc", "Is_pkc", "III_pkc", "V_pkc",
    "Ip_pkc_skc", "Is_pkc_skc", "III_pkc_skc", "V_pkc_skc",
)

AVX2_SOURCES = (
    "aes128_4r_ffs.c", "blas_matrix.c", "blas_matrix_avx2.c", "blas_matrix_ref.c",
    "blas_matrix_sse.c", "fips202.c", "gf16_tabs.c", "gf256_tabs.c", "ov.c",
    "ov_keypair.c", "ov_keypair_computation.c", "ov_publicmap.c",
    "parallel_matrix_op.c", "sign.c", "utils.c", "utils_hash.c",
    "utils_prng.c", "utils_randombytes.c", "x86aesni.c",
)
GFNI_SOURCES = AVX2_SOURCES + ("blas_matrix_avx2_gfni.c",)

KERNEL_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "blas_matrix_ref.h"
#if defined(TREE_AVX2)
#include "blas_matrix_avx2.h"
static void (*KERNEL)(uint8_t *, const uint8_t *, unsigned, unsigned, const uint8_t *) = gf16mat_prod_avx2;
static void (*REF_IMPL)(uint8_t *, const uint8_t *, unsigned, unsigned, const uint8_t *) = gf16mat_prod_ref;
enum { IS_GF16 = 1 };
static const char *KNAME = "gf16mat_prod_avx2";
#elif defined(TREE_GFNI16)
#include "blas_matrix_avx2_gfni.h"
static void (*KERNEL)(uint8_t *, const uint8_t *, unsigned, unsigned, const uint8_t *) = gf16mat_prod_gfni;
static void (*REF_IMPL)(uint8_t *, const uint8_t *, unsigned, unsigned, const uint8_t *) = gf16mat_prod_ref;
enum { IS_GF16 = 1 };
static const char *KNAME = "gf16mat_prod_gfni";
#elif defined(TREE_GFNI256)
#include "blas_matrix_avx2_gfni.h"
static void (*KERNEL)(uint8_t *, const uint8_t *, unsigned, unsigned, const uint8_t *) = gf256mat_prod_avx2_gfni;
static void (*REF_IMPL)(uint8_t *, const uint8_t *, unsigned, unsigned, const uint8_t *) = gf256mat_prod_ref;
enum { IS_GF16 = 0 };
static const char *KNAME = "gf256mat_prod_avx2_gfni";
#else
#error "Select TREE_AVX2, TREE_GFNI16, or TREE_GFNI256"
#endif

static uint8_t mul16(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 4; i++) {
        if ((b >> i) & 1) r ^= a;
        a = (uint8_t)(a << 1);
        if (a & 16) a ^= 0x13;
    }
    return (uint8_t)(r & 15);
}

static uint8_t mul256(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0));
        b >>= 1;
    }
    return r;
}

static void bitserial_ref(uint8_t *c, const uint8_t *A, unsigned vb, unsigned n, const uint8_t *b) {
    memset(c, 0, vb);
    for (unsigned j = 0; j < n; j++) {
        for (unsigned k = 0; k < vb; k++) {
            if (IS_GF16) {
                uint8_t s = (uint8_t)((b[j / 2] >> (4 * (j & 1))) & 15);
                uint8_t a = A[(size_t)j * vb + k];
                c[k] ^= (uint8_t)(mul16(a & 15, s) | (mul16(a >> 4, s) << 4));
            } else {
                c[k] ^= mul256(A[(size_t)j * vb + k], b[j]);
            }
        }
    }
}

/* Fill the caller stack below our frame with non-zero bytes so stack over-reads
   cannot accidentally cancel to zero on deterministic single-shape tests. */
__attribute__((noinline))
static void prime_stack(void) {
    volatile uint8_t pad[8192];
    for (size_t i = 0; i < sizeof(pad); i++) {
        pad[i] = (uint8_t)(0x5Au ^ (uint8_t)(i * 29u + 7u));
    }
}

/* exact_alloc=1 uses exact-size malloc for ASan; exact_alloc=0 adds deterministic
   non-zero sentinel bytes right after A and b so out-of-bounds reads produce
   deterministic wrong outputs independent of allocator heap state. */
static int test_shape(unsigned vb, unsigned n, int exact_alloc, int *ref_ok_out) {
    size_t alen = (size_t)vb * n;
    size_t blen = IS_GF16 ? (size_t)(n + 1) / 2 : (size_t)n;
    size_t extra_a = exact_alloc ? 0 : (size_t)vb + 64;
    size_t extra_b = exact_alloc ? 0 : 64;

    uint8_t *A = (uint8_t *)malloc(alen + extra_a);
    uint8_t *b = (uint8_t *)malloc(blen + extra_b);
    uint8_t *c_bit = (uint8_t *)malloc(vb);
    uint8_t *c_ref = (uint8_t *)malloc(vb);
    uint8_t *c_ker = (uint8_t *)malloc(vb);
    if (!A || !b || !c_bit || !c_ref || !c_ker) exit(2);

    for (size_t i = 0; i < alen; i++) A[i] = (uint8_t)(i * 37u + 11u);
    for (size_t i = 0; i < blen; i++) b[i] = (uint8_t)(i * 91u + 5u);
    if (!exact_alloc) {
        for (size_t i = 0; i < extra_a; i++) A[alen + i] = (uint8_t)(0xA5u ^ (uint8_t)(i * 13u + 3u));
        for (size_t i = 0; i < extra_b; i++) b[blen + i] = (uint8_t)(0x3Cu ^ (uint8_t)(i * 17u + 9u));
    }

    bitserial_ref(c_bit, A, vb, n, b);
    REF_IMPL(c_ref, A, vb, n, b);
    int ref_ok = (memcmp(c_bit, c_ref, vb) == 0);
    if (ref_ok_out) *ref_ok_out = ref_ok;

    if (!exact_alloc) prime_stack();
    KERNEL(c_ker, A, vb, n, b);
    int mismatch = (memcmp(c_ref, c_ker, vb) != 0);

    free(A);
    free(b);
    free(c_bit);
    free(c_ref);
    free(c_ker);
    return mismatch;
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "exact") == 0) {
        unsigned vb = (unsigned)atoi(argv[2]);
        unsigned n = (unsigned)atoi(argv[3]);
        int ref_ok = 0;
        int mismatch = test_shape(vb, n, 1, &ref_ok);
        printf("%s exact vb=%u n=%u ref_ok=%d mismatch=%d\n", KNAME, vb, n, ref_ok, mismatch);
        return (!ref_ok || mismatch) ? 3 : 0;
    }
    if (argc == 4 && strcmp(argv[1], "guarded") == 0) {
        unsigned vb = (unsigned)atoi(argv[2]);
        unsigned n = (unsigned)atoi(argv[3]);
        int ref_ok = 0;
        int mismatch = test_shape(vb, n, 0, &ref_ok);
        printf("%s guarded vb=%u n=%u ref_ok=%d mismatch=%d\n", KNAME, vb, n, ref_ok, mismatch);
        return (!ref_ok) ? 4 : mismatch;
    }

    unsigned vb_max = IS_GF16 ? 96 : 64;
    unsigned n_max = IS_GF16 ? 192 : 130;
    unsigned total = 0, ref_bad = 0;
    unsigned safe_total = 0, safe_bad = 0;
    unsigned oob_total = 0, oob_bad = 0;
    unsigned min_fail_n = ~0u;

    for (unsigned vb = 1; vb <= vb_max; vb++) {
        for (unsigned n = 1; n <= n_max; n++) {
            int ref_ok = 0;
            int mismatch = test_shape(vb, n, 0, &ref_ok);
            total++;
            if (!ref_ok) ref_bad++;
            int is_oob = IS_GF16 ? (n > 96) : (n == 1 && vb >= 16 && vb <= 31);
            if (is_oob) {
                oob_total++;
                if (mismatch) oob_bad++;
            } else {
                safe_total++;
                if (mismatch) safe_bad++;
            }
            if (mismatch && n < min_fail_n) min_fail_n = n;
        }
    }
    printf("{\"kernel\":\"%s\",\"total\":%u,\"ref_mismatches\":%u,"
           "\"safe_total\":%u,\"safe_mismatches\":%u,"
           "\"oob_total\":%u,\"oob_mismatches\":%u,\"min_fail_n\":%u}\n",
           KNAME, total, ref_bad, safe_total, safe_bad, oob_total, oob_bad,
           min_fail_n == ~0u ? 0u : min_fail_n);
    return 0;
}
"""

WRAP_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "params.h"
#include "rng.h"

typedef struct { unsigned vb, n; unsigned long count; } shape_t;
static shape_t shapes[256];
static int nshapes = 0;
static unsigned long total_calls = 0;
static unsigned long bad_calls = 0;
static unsigned max_n = 0;
static unsigned min_vb = ~0u;

static void record(unsigned vb, unsigned n, int is_bad) {
    total_calls++;
    if (is_bad) bad_calls++;
    if (n > max_n) max_n = n;
    if (vb < min_vb) min_vb = vb;
    for (int i = 0; i < nshapes; i++) {
        if (shapes[i].vb == vb && shapes[i].n == n) { shapes[i].count++; return; }
    }
    if (nshapes < 256) {
        shapes[nshapes].vb = vb;
        shapes[nshapes].n = n;
        shapes[nshapes].count = 1;
        nshapes++;
    }
}

#if defined(WRAP_GF16_AVX2)
#include "blas_matrix_avx2.h"
#define CAT1(a, b) a##b
#define CAT(a, b) CAT1(a, b)
void CAT(__real_, gf16mat_prod_avx2)(uint8_t *, const uint8_t *, unsigned, unsigned, const uint8_t *);
void CAT(__wrap_, gf16mat_prod_avx2)(uint8_t *c, const uint8_t *A, unsigned vb, unsigned n, const uint8_t *b) {
    record(vb, n, n > _V);
    CAT(__real_, gf16mat_prod_avx2)(c, A, vb, n, b);
}
#elif defined(WRAP_GF16_GFNI)
void __real_gf16mat_prod_gfni(uint8_t *, const uint8_t *, unsigned, unsigned, const uint8_t *);
void __wrap_gf16mat_prod_gfni(uint8_t *c, const uint8_t *A, unsigned vb, unsigned n, const uint8_t *b) {
    record(vb, n, n > _V);
    __real_gf16mat_prod_gfni(c, A, vb, n, b);
}
#elif defined(WRAP_GF256_GFNI)
void __real_gf256mat_prod_avx2_gfni(uint8_t *, const uint8_t *, unsigned, unsigned, const uint8_t *);
void __wrap_gf256mat_prod_avx2_gfni(uint8_t *c, const uint8_t *A, unsigned vb, unsigned n, const uint8_t *b) {
    record(vb, n, (vb >= 16 && vb <= 31 && n <= 1) || n == 0);
    __real_gf256mat_prod_avx2_gfni(c, A, vb, n, b);
}
#endif

int main(void) {
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i * 11 + 3);
    randombytes_init(seed, NULL, 256);

    unsigned char *pk = (unsigned char *)malloc(CRYPTO_PUBLICKEYBYTES);
    unsigned char *sk = (unsigned char *)malloc(CRYPTO_SECRETKEYBYTES);
    unsigned char msg[32];
    for (int i = 0; i < 32; i++) msg[i] = (unsigned char)(0x20 + i);
    unsigned char *sm = (unsigned char *)malloc(sizeof(msg) + CRYPTO_BYTES);
    unsigned char *rec = (unsigned char *)malloc(sizeof(msg) + CRYPTO_BYTES);
    if (!pk || !sk || !sm || !rec) return 2;

    unsigned long long smlen = 0, mlen = 0;
    if (crypto_sign_keypair(pk, sk) != 0) return 10;
    if (crypto_sign(sm, &smlen, msg, sizeof(msg), sk) != 0) return 11;
    if (crypto_sign_open(rec, &mlen, sm, smlen, pk) != 0) return 12;
    if (mlen != sizeof(msg) || memcmp(rec, msg, sizeof(msg)) != 0) return 13;

    /* Collect unique vec_byte values */
    unsigned vbs[64];
    int nvbs = 0;
    for (int i = 0; i < nshapes; i++) {
        int seen = 0;
        for (int j = 0; j < nvbs; j++) if (vbs[j] == shapes[i].vb) seen = 1;
        if (!seen && nvbs < 64) vbs[nvbs++] = shapes[i].vb;
    }

    printf("{\"calls\":%lu,\"out_of_range_calls\":%lu,\"max_n_vec\":%u,\"min_vec_byte\":%u,\"unique_vec_bytes\":[",
           total_calls, bad_calls, max_n, min_vb == ~0u ? 0u : min_vb);
    for (int i = 0; i < nvbs; i++) printf("%s%u", i ? "," : "", vbs[i]);
    printf("]}\n");

    free(pk); free(sk); free(sm); free(rec);
    return bad_calls ? 20 : 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_sources() -> dict:
    avx2_dirs = [OPT_ROOT / "avx2" / inst for inst in INSTANCES]
    gfni_dirs = [OPT_ROOT / "gfni" / inst for inst in INSTANCES]

    avx2_c_hashes = {
        sha256_file(d / "blas_matrix_avx2.c")
        for d in avx2_dirs + gfni_dirs
        if (d / "blas_matrix_avx2.c").is_file()
    }
    gfni_c_hashes = {
        sha256_file(d / "blas_matrix_avx2_gfni.c")
        for d in gfni_dirs
        if (d / "blas_matrix_avx2_gfni.c").is_file()
    }
    sse_c_hashes = {
        sha256_file(d / "blas_matrix_sse.c")
        for d in avx2_dirs + gfni_dirs
        if (d / "blas_matrix_sse.c").is_file()
    }

    avx2_lines = (OPT_ROOT / "avx2/Is/blas_matrix_avx2.c").read_text().splitlines()
    gfni_lines = (OPT_ROOT / "gfni/Is/blas_matrix_avx2_gfni.c").read_text().splitlines()
    sse_text = (OPT_ROOT / "avx2/Is/blas_matrix_sse.c").read_text()

    anchors = {
        "avx2_multabs_decl_line_197": "__m256i multabs[_V];" in avx2_lines[196],
        "avx2_buggy_call_line_209": (
            "gf16mat_madd_multab_avx2(c, matA, matA_vec_byte, matA_n_vec, (const uint8_t *)multabs);"
            in avx2_lines[208]
        ),
        "gfni_multabs_decl_line_155": "__m256i multabs[_V];" in gfni_lines[154],
        "gfni_buggy_call_line_167": (
            "gf16mat_madd_multab_gfni(c, matA, matA_vec_byte, matA_n_vec, (const uint8_t *)multabs);"
            in gfni_lines[166]
        ),
        "gfni_smaller_loadu_line_210": (
            "_mm256_loadu_si256((__m256i *)(matA + 0));" in gfni_lines[209]
        ),
        "gfni_smaller_loop_line_215": (
            "for (unsigned i = 1; i < matA_n_vec - 1; i++)" in gfni_lines[214]
        ),
        "gfni_dispatch_line_366": (
            "_gf256mat_prod_smaller( c, matA, rem, matA_vec_byte, matA_n_vec, b );"
            in gfni_lines[365]
        ),
        "sse_passes_chunk_n_ele": (
            "gf16mat_blockmat_madd_sse( blockmat_vec, matA, matA_vec_byte, block_st_idx, block_len, multabs, n_ele );"
            in sse_text
        ),
    }

    return {
        "avx2_c_dirs_checked": len(avx2_dirs) + len(gfni_dirs),
        "all_24_blas_matrix_avx2_c_pinned": (
            len(avx2_dirs) == 12
            and len(gfni_dirs) == 12
            and avx2_c_hashes == {PINNED_AVX2_C_SHA256}
        ),
        "gfni_c_dirs_checked": len(gfni_dirs),
        "all_12_blas_matrix_avx2_gfni_c_pinned": (
            len(gfni_dirs) == 12 and gfni_c_hashes == {PINNED_GFNI_C_SHA256}
        ),
        "all_24_blas_matrix_sse_c_pinned": sse_c_hashes == {PINNED_SSE_C_SHA256},
        "blas_matrix_avx2_c_sha256": PINNED_AVX2_C_SHA256,
        "blas_matrix_avx2_gfni_c_sha256": PINNED_GFNI_C_SHA256,
        "anchors": anchors,
        "all_anchors_ok": all(anchors.values()),
    }


def probe_host(cc: str, work: Path) -> tuple[bool, str]:
    if platform.system().lower() != "linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        return False, f"requires x86-64 Linux (got {platform.system()}/{platform.machine()})"

    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        low = cpuinfo.read_text(errors="ignore").lower()
        for feat in ("avx2", "aes", "pclmulqdq", "gfni"):
            if feat not in low:
                return False, f"host CPU lacks required feature '{feat}'"

    isa_c = work / "isa_probe.c"
    isa_b = work / "isa_probe"
    isa_c.write_text(
        "#include <immintrin.h>\n"
        "int main(void) {\n"
        "  __m256i a = _mm256_set1_epi8(3), b = _mm256_set1_epi8(5);\n"
        "  __m256i c = _mm256_gf2p8mul_epi8(a, b);\n"
        "  return (_mm256_extract_epi8(c, 0) == 15) ? 0 : 1;\n"
        "}\n"
    )
    r = subprocess.run(
        [cc, "-O1", "-std=c99", "-mavx2", "-mgfni", "-maes", "-mpclmul", str(isa_c), "-o", str(isa_b)],
        capture_output=True,
    )
    if r.returncode != 0 or subprocess.run([str(isa_b)], capture_output=True).returncode != 0:
        return False, "native AVX2+GFNI probe failed"

    asan_c = work / "asan_probe.c"
    asan_b = work / "asan_probe"
    asan_c.write_text("#include <stdlib.h>\nint main(void){char *p=malloc(8);p[0]=1;free(p);return 0;}\n")
    r = subprocess.run([cc, "-O1", "-g", "-fsanitize=address", str(asan_c), "-o", str(asan_b)], capture_output=True)
    if r.returncode != 0 or subprocess.run([str(asan_b)], capture_output=True).returncode != 0:
        return False, "AddressSanitizer (-fsanitize=address) unavailable"

    ssl_c = work / "ssl_probe.c"
    ssl_b = work / "ssl_probe"
    ssl_c.write_text("#include <openssl/evp.h>\nint main(void){return 0;}\n")
    r = subprocess.run([cc, str(ssl_c), "-lcrypto", "-o", str(ssl_b)], capture_output=True)
    if r.returncode != 0:
        return False, "OpenSSL development headers/libcrypto unavailable"

    return True, "ok"


def make_repaired_avx2_c(src: Path, dst: Path) -> None:
    text = src.read_text()
    old = "gf16mat_madd_multab_avx2(c, matA, matA_vec_byte, matA_n_vec, (const uint8_t *)multabs);"
    new = "gf16mat_madd_multab_avx2(c, matA, matA_vec_byte, n_ele, (const uint8_t *)multabs);"
    assert text.count(old) == 1
    dst.write_text(text.replace(old, new, 1))


def make_repaired_gfni_c(src: Path, dst: Path) -> None:
    text = src.read_text()
    old_gf16 = "gf16mat_madd_multab_gfni(c, matA, matA_vec_byte, matA_n_vec, (const uint8_t *)multabs);"
    new_gf16 = "gf16mat_madd_multab_gfni(c, matA, matA_vec_byte, n_ele, (const uint8_t *)multabs);"
    assert text.count(old_gf16) == 1

    old_smaller = (
        "static void _gf256mat_prod_smaller( uint8_t *c, const uint8_t *matA, unsigned _num_byte, unsigned matA_vec_byte, unsigned matA_n_vec, const uint8_t *b ) {\n"
        "    __m256i c0;\n"
        "    {\n"
        "        __m256i bb = _mm256_set1_epi8(b[0]);\n"
        "        __m256i a0 = _mm256_loadu_si256((__m256i *)(matA + 0));\n"
        "        c0 = _mm256_gf2p8mul_epi8( a0, bb );\n"
        "        matA += matA_vec_byte;\n"
        "        b++;\n"
        "    }\n"
        "    for (unsigned i = 1; i < matA_n_vec - 1; i++) {\n"
        "        __m256i bb = _mm256_set1_epi8(b[0]);\n"
        "        __m256i a0 = _mm256_loadu_si256((__m256i *)(matA + 0));\n"
        "        c0 ^= _mm256_gf2p8mul_epi8( a0, bb );\n"
        "        matA += matA_vec_byte;\n"
        "        b++;\n"
        "    }\n"
        "    {\n"
        "        __m256i bb = _mm256_set1_epi8(b[0]);\n"
        "        __m256i a0 = _load_ymm((matA + 0), _num_byte);\n"
        "        c0 ^= _mm256_gf2p8mul_epi8( a0, bb );\n"
        "    }\n"
        "    _store_ymm(c, _num_byte, c0);\n"
        "}"
    )
    new_smaller = (
        "static void _gf256mat_prod_smaller( uint8_t *c, const uint8_t *matA, unsigned _num_byte, unsigned matA_vec_byte, unsigned matA_n_vec, const uint8_t *b ) {\n"
        "    if (matA_n_vec == 0) {\n"
        "        memset(c, 0, _num_byte);\n"
        "        return;\n"
        "    }\n"
        "    __m256i c0 = _mm256_setzero_si256();\n"
        "    for (unsigned i = 0; i < matA_n_vec - 1; i++) {\n"
        "        __m256i bb = _mm256_set1_epi8(b[0]);\n"
        "        __m256i a0 = _mm256_loadu_si256((__m256i *)(matA + 0));\n"
        "        c0 ^= _mm256_gf2p8mul_epi8( a0, bb );\n"
        "        matA += matA_vec_byte;\n"
        "        b++;\n"
        "    }\n"
        "    {\n"
        "        __m256i bb = _mm256_set1_epi8(b[0]);\n"
        "        __m256i a0 = _load_ymm((matA + 0), _num_byte);\n"
        "        c0 ^= _mm256_gf2p8mul_epi8( a0, bb );\n"
        "    }\n"
        "    _store_ymm(c, _num_byte, c0);\n"
        "}"
    )
    assert text.count(old_smaller) == 1
    dst.write_text(text.replace(old_gf16, new_gf16, 1).replace(old_smaller, new_smaller, 1))


def run_kernel_suite(
    cc: str,
    work: Path,
    driver_c: Path,
    tag: str,
    src_dir: Path,
    cflags: list[str],
    src_files: list[Path],
    safe_shapes: list[tuple[int, int]],
    oob_shape: tuple[int, int],
    asan_markers: list[str],
    repaired_src_files: list[Path],
    repaired_extra_asan_shapes: list[tuple[int, int]],
) -> tuple[str, dict]:
    exe_o3 = work / f"{tag}_o3"
    exe_asan = work / f"{tag}_asan"
    exe_rep_o3 = work / f"{tag}_rep_o3"
    exe_rep_asan = work / f"{tag}_rep_asan"

    base_inc = [f"-I{src_dir}"]
    subprocess.run(
        [cc, "-O3", "-std=c99", *base_inc, *cflags, str(driver_c), *(str(p) for p in src_files), "-o", str(exe_o3)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [cc, "-O1", "-g", "-fsanitize=address", "-std=c99", *base_inc, *cflags, str(driver_c), *(str(p) for p in src_files), "-o", str(exe_asan)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [cc, "-O3", "-std=c99", *base_inc, *cflags, str(driver_c), *(str(p) for p in repaired_src_files), "-o", str(exe_rep_o3)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [cc, "-O1", "-g", "-fsanitize=address", "-std=c99", *base_inc, *cflags, str(driver_c), *(str(p) for p in repaired_src_files), "-o", str(exe_rep_asan)],
        check=True,
        capture_output=True,
    )

    sweep = json.loads(subprocess.check_output([str(exe_o3)], text=True))
    rep_sweep = json.loads(subprocess.check_output([str(exe_rep_o3)], text=True))

    # Deterministic guarded single-shape check on the primary failing shape
    r_guard = subprocess.run(
        [str(exe_o3), "guarded", str(oob_shape[0]), str(oob_shape[1])],
        capture_output=True,
        text=True,
    )
    oob_guarded_mismatch = (r_guard.returncode == 1)

    # ASan safe-shape controls
    asan_safe_ok = {}
    for vb, n in safe_shapes:
        r = subprocess.run([str(exe_asan), "exact", str(vb), str(n)], capture_output=True, text=True)
        asan_safe_ok[f"({vb},{n})"] = (r.returncode == 0 and "AddressSanitizer" not in r.stderr)

    # ASan out-of-bounds trigger
    r_oob = subprocess.run(
        [str(exe_asan), "exact", str(oob_shape[0]), str(oob_shape[1])],
        capture_output=True,
        text=True,
    )
    asan_oob_triggered = (
        r_oob.returncode != 0
        and all(marker in r_oob.stderr for marker in asan_markers)
    )

    # Repaired ASan controls on the previously failing shapes
    rep_asan_ok = {}
    for vb, n in [oob_shape, *repaired_extra_asan_shapes]:
        r = subprocess.run([str(exe_rep_asan), "exact", str(vb), str(n)], capture_output=True, text=True)
        rep_asan_ok[f"({vb},{n})"] = (r.returncode == 0 and "AddressSanitizer" not in r.stderr)

    is_gf16 = tag in ("avx2_gf16", "gfni_gf16")
    if is_gf16:
        sweep_ok = (
            sweep["ref_mismatches"] == 0
            and sweep["safe_mismatches"] == 0
            and sweep["safe_total"] == 9216
            and sweep["oob_total"] == 9216
            and sweep["oob_mismatches"] >= 9200
            and sweep["min_fail_n"] == 97
        )
    else:
        sweep_ok = (
            sweep["ref_mismatches"] == 0
            and sweep["safe_mismatches"] == 0
            and sweep["safe_total"] == 8304
            and sweep["oob_total"] == 16
            and sweep["oob_mismatches"] == 16
            and sweep["min_fail_n"] == 1
        )

    rep_sweep_ok = (
        rep_sweep["ref_mismatches"] == 0
        and rep_sweep["safe_mismatches"] == 0
        and rep_sweep["oob_mismatches"] == 0
    )

    passed = (
        sweep_ok
        and oob_guarded_mismatch
        and all(asan_safe_ok.values())
        and asan_oob_triggered
        and rep_sweep_ok
        and all(rep_asan_ok.values())
    )
    return tag, {
        "passed": passed,
        "sweep": sweep,
        "oob_guarded_mismatch": oob_guarded_mismatch,
        "asan_safe_controls": asan_safe_ok,
        "asan_oob_triggered": asan_oob_triggered,
        "asan_oob_summary": next(
            (ln.strip() for ln in r_oob.stderr.splitlines() if "ERROR: AddressSanitizer" in ln),
            "",
        ),
        "repaired_sweep": rep_sweep,
        "repaired_asan_controls": rep_asan_ok,
    }


def get_namespaced_symbol(cc: str, src_dir: Path, header: str, macro: str) -> str:
    p = subprocess.run(
        [cc, "-E", f"-I{src_dir}", "-"],
        input=f'#include "{header}"\n{macro}\n',
        text=True,
        capture_output=True,
        check=True,
    )
    return p.stdout.strip().splitlines()[-1].strip()


def run_reachability_probe(
    cc: str,
    work: Path,
    wrap_driver_c: Path,
    label: str,
    src_dir: Path,
    sources: tuple[str, ...],
    extra_flags: list[str],
    wrap_sym: str,
) -> tuple[str, dict]:
    out_bin = work / f"wrap_{label.replace('/', '_')}"
    cmd = [
        cc, "-O2", "-std=c99", "-D_NIST_KAT_", *extra_flags,
        f"-I{src_dir}", f"-I{NISTKAT}",
        str(wrap_driver_c), str(NISTKAT / "rng.c"),
        *(str(src_dir / s) for s in sources),
        "-lcrypto", f"-Wl,--wrap={wrap_sym}",
        "-o", str(out_bin),
    ]
    subprocess.run(cmd, check=True, capture_output=True)
    r = subprocess.run([str(out_bin)], capture_output=True, text=True, check=True)
    data = json.loads(r.stdout.strip())
    data["ok"] = (data["calls"] > 0 and data["out_of_range_calls"] == 0)
    return label, data


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce UOV-12 AVX2/GFNI matrix-product latent defects")
    ap.add_argument("--json", action="store_true", help="Print JSON summary")
    ap.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    t0 = time.monotonic()
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        print("SKIP: no C compiler found")
        return 77

    with tempfile.TemporaryDirectory(prefix="uov12_") as td:
        work = Path(td)
        host_ok, reason = probe_host(cc, work)
        if not host_ok:
            summary = {
                "candidate": CANDIDATE,
                "status": "SKIP",
                "reason": reason,
            }
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(json.dumps(summary, indent=2) + "\n")
            print(f"SKIP {CANDIDATE}: {reason}")
            return 77

        src_check = check_sources()

        driver_c = work / "kernel_driver.c"
        driver_c.write_text(KERNEL_DRIVER_C)
        wrap_c = work / "wrap_driver.c"
        wrap_c.write_text(WRAP_DRIVER_C)

        rep_avx2_c = work / "repaired_blas_matrix_avx2.c"
        make_repaired_avx2_c(OPT_ROOT / "avx2/Is/blas_matrix_avx2.c", rep_avx2_c)
        rep_gfni_c = work / "repaired_blas_matrix_avx2_gfni.c"
        make_repaired_gfni_c(OPT_ROOT / "gfni/Is/blas_matrix_avx2_gfni.c", rep_gfni_c)

        avx2_is = OPT_ROOT / "avx2/Is"
        gfni_is = OPT_ROOT / "gfni/Is"
        gfni_ip = OPT_ROOT / "gfni/Ip"

        kernel_jobs = [
            (
                "avx2_gf16",
                avx2_is,
                ["-mavx2", "-maes", "-DTREE_AVX2"],
                [avx2_is / f for f in ("blas_matrix_avx2.c", "blas_matrix_ref.c", "gf16_tabs.c", "gf256_tabs.c")],
                [(32, 96), (48, 64)],
                (32, 97),
                ["stack-buffer-overflow", "READ of size 32", "multabs", "blas_matrix_avx2.c:209"],
                [rep_avx2_c, *(avx2_is / f for f in ("blas_matrix_ref.c", "gf16_tabs.c", "gf256_tabs.c"))],
                [(48, 97)],
            ),
            (
                "gfni_gf16",
                gfni_is,
                ["-mavx2", "-mgfni", "-maes", "-DTREE_GFNI16"],
                [gfni_is / f for f in ("blas_matrix_avx2_gfni.c", "blas_matrix_ref.c", "gf16_tabs.c", "gf256_tabs.c")],
                [(32, 96), (48, 64)],
                (32, 97),
                ["stack-buffer-overflow", "READ of size 32", "multabs", "blas_matrix_avx2_gfni.c:167"],
                [rep_gfni_c, *(gfni_is / f for f in ("blas_matrix_ref.c", "gf16_tabs.c", "gf256_tabs.c"))],
                [(48, 97)],
            ),
            (
                "gfni_gf256",
                gfni_ip,
                ["-mavx2", "-mgfni", "-maes", "-DTREE_GFNI256"],
                [gfni_ip / f for f in ("blas_matrix_avx2_gfni.c", "blas_matrix_ref.c", "gf16_tabs.c", "gf256_tabs.c")],
                [(32, 1), (45, 1), (16, 2), (15, 1)],
                (16, 1),
                ["AddressSanitizer", "READ of size 32", "_gf256mat_prod_smaller", "blas_matrix_avx2_gfni.c:210"],
                [rep_gfni_c, *(gfni_ip / f for f in ("blas_matrix_ref.c", "gf16_tabs.c", "gf256_tabs.c"))],
                [(31, 1)],
            ),
        ]

        avx2_is_sym = get_namespaced_symbol(cc, OPT_ROOT / "avx2/Is", "blas_matrix_avx2.h", "gf16mat_prod_avx2")
        avx2_is_pkc_skc_sym = get_namespaced_symbol(
            cc, OPT_ROOT / "avx2/Is_pkc_skc", "blas_matrix_avx2.h", "gf16mat_prod_avx2"
        )
        reach_jobs = [
            ("avx2/Is", OPT_ROOT / "avx2/Is", AVX2_SOURCES, ["-mavx2", "-maes", "-mpclmul", "-DWRAP_GF16_AVX2"], avx2_is_sym),
            ("avx2/Is_pkc_skc", OPT_ROOT / "avx2/Is_pkc_skc", AVX2_SOURCES, ["-mavx2", "-maes", "-mpclmul", "-DWRAP_GF16_AVX2"], avx2_is_pkc_skc_sym),
            ("gfni/Is", OPT_ROOT / "gfni/Is", GFNI_SOURCES, ["-mavx2", "-mgfni", "-maes", "-mpclmul", "-DWRAP_GF16_GFNI"], "gf16mat_prod_gfni"),
            ("gfni/Is_pkc_skc", OPT_ROOT / "gfni/Is_pkc_skc", GFNI_SOURCES, ["-mavx2", "-mgfni", "-maes", "-mpclmul", "-DWRAP_GF16_GFNI"], "gf16mat_prod_gfni"),
            ("gfni/Ip", OPT_ROOT / "gfni/Ip", GFNI_SOURCES, ["-mavx2", "-mgfni", "-maes", "-mpclmul", "-DWRAP_GF256_GFNI"], "gf256mat_prod_avx2_gfni"),
            ("gfni/Ip_pkc_skc", OPT_ROOT / "gfni/Ip_pkc_skc", GFNI_SOURCES, ["-mavx2", "-mgfni", "-maes", "-mpclmul", "-DWRAP_GF256_GFNI"], "gf256mat_prod_avx2_gfni"),
            ("gfni/III", OPT_ROOT / "gfni/III", GFNI_SOURCES, ["-mavx2", "-mgfni", "-maes", "-mpclmul", "-DWRAP_GF256_GFNI"], "gf256mat_prod_avx2_gfni"),
            ("gfni/V", OPT_ROOT / "gfni/V", GFNI_SOURCES, ["-mavx2", "-mgfni", "-maes", "-mpclmul", "-DWRAP_GF256_GFNI"], "gf256mat_prod_avx2_gfni"),
        ]

        with ThreadPoolExecutor(max_workers=8) as pool:
            kfuts = [pool.submit(run_kernel_suite, cc, work, driver_c, *job) for job in kernel_jobs]
            rfuts = [pool.submit(run_reachability_probe, cc, work, wrap_c, *job) for job in reach_jobs]
            kernel_results = dict(f.result() for f in kfuts)
            reach_results = dict(f.result() for f in rfuts)

    all_ok = (
        src_check["all_24_blas_matrix_avx2_c_pinned"]
        and src_check["all_12_blas_matrix_avx2_gfni_c_pinned"]
        and src_check["all_24_blas_matrix_sse_c_pinned"]
        and src_check["all_anchors_ok"]
        and all(v["passed"] for v in kernel_results.values())
        and all(v["ok"] for v in reach_results.values())
    )

    summary = {
        "candidate": CANDIDATE,
        "status": "PASS" if all_ok else "FAIL",
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "source_check": src_check,
        "kernels": kernel_results,
        "api_reachability": reach_results,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        a16 = kernel_results["avx2_gf16"]["sweep"]
        g16 = kernel_results["gfni_gf16"]["sweep"]
        g256 = kernel_results["gfni_gf256"]["sweep"]
        print(
            f"{summary['status']} {CANDIDATE}: "
            f"avx2_gf16 oob={a16['oob_mismatches']}/{a16['oob_total']} (safe_bad={a16['safe_mismatches']}, asan={kernel_results['avx2_gf16']['asan_oob_triggered']}), "
            f"gfni_gf16 oob={g16['oob_mismatches']}/{g16['oob_total']} (safe_bad={g16['safe_mismatches']}, asan={kernel_results['gfni_gf16']['asan_oob_triggered']}), "
            f"gfni_gf256 oob={g256['oob_mismatches']}/{g256['oob_total']} (safe_bad={g256['safe_mismatches']}, asan={kernel_results['gfni_gf256']['asan_oob_triggered']}), "
            f"api_reachability={sum(v['ok'] for v in reach_results.values())}/{len(reach_results)} clean "
            f"({summary['elapsed_seconds']}s)"
        )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
