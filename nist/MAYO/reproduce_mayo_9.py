#!/usr/bin/env python3
"""MAYO-9: Five verified Informational implementation, build-configuration, and
documentation defects across all five submitted C trees,
Additional_Implementations/sage/mayo.sage, and MAYO-spec.pdf (zero NIST-API
exploitability):

  1. Internal sample_solution 1-byte over-access beyond src/arithmetic.c:38's
     documented ko-byte contract on r and x:
       - reads r[ko] in generic mat_mul (src/arithmetic.c:65 ->
         src/simple_arithmetic.h:73), AVX2 EF_mat_vec_mul
         (src/AVX2/echelon_form.h:325,333-334), and NEON EF_mat_vec_mul
         (src/neon/echelon_form.h:87,95-96);
       - reads and writes x[ko] in back-substitution (col <= col_upper_bound
         reaching col == ko: src/arithmetic.c:99,102,109;
         src/AVX2/echelon_form.h:451,454,459; src/neon/echelon_form.h:194,197,202);
       - verified live with GCC AddressSanitizer (-fsanitize=address) on direct
         sample_solution calls with exact ko-byte heap r and x (generic and AVX2
         when available), plus control confirming src/mayo.c:421-422 oversizes
         r[K_MAX * O_MAX + 1] and x[K_MAX * N_MAX] so NIST crypto_sign_keypair,
         crypto_sign, and crypto_sign_open pass cleanly under ASan.
  2. AES_128_CTR_NEON 3-vs-4-argument C99 UB prototype mismatch across all 5 C
     trees: src/common/aes_ctr.h:32-33 declares (and src/mayo.c:18,315 calls)
     4 parameters while src/common/aes_neon.c:192-193 defines 3 parameters and
     omits #include "aes_ctr.h". Verified by 5-tree source pin plus compiling a
     temporary C stub including aes_ctr.h with the verbatim aes_neon.c header,
     confirming a hard C99 prototype conflict error.
  3. MAYO-spec.pdf Section 3 (physical page 21) "does not make use of dynamic
     memory allocation or variable length arrays" contradiction across all 5 C
     trees: fips202.c (14 sites incl. line 812) and aes_c.c (lines 638, 654,
     671) call malloc + exit(111); aes128ctr.c:49,288 and aes_neon.c:123 use
     unchecked malloc (commented-out // assert); test/test_kat.c:64,69 uses
     stack VLAs under ENABLE_PARAMS_DYNAMIC. Verified live via --wrap=malloc
     showing REF exits 111 (shake256 / AES_128_CTR) and OPT/AES-NI
     AES_128_CTR_NI crashes fail-closed with SIGSEGV (when AES-NI available),
     plus gcc -Wvla -Werror=vla rejecting test/test_kat.c:64,69.
  4. MAYO-spec.pdf Table 2.2 (physical page 20) esk size omits sk_seed_bytes
     from Section 2.1.1 / Algorithm 5's esk_bytes definition, undercounting by
     1 KiB on three additional sets: (98, 64, 16, 4), (151, 134, 17, 8), and
     (192, 132, 27, 5) (verified arithmetically across all 34 Table 2.2 rows
     against pdftotext anchors); plus Additional_Implementations/sage/mayo.sage
     AST + pinned-source check confirming sign (line 425) returns attached
     sig || msg (causing AssertionError in verify at line 434) and verify
     (line 498) returns Python bool (True/False), inverted from Algorithm 8
     (0/-1) and its own docstring (line 430).
  5. CMake dynamic-parameter vector-backend compile break in source shipped in
     all 5 C trees (ref/opt controls pass; AVX2/GFNI fail; NEON is source-pinned):
     README.md:57-59 documents ENABLE_PARAMS_DYNAMIC without backend caveats and
     src/arithmetic.h:98-101 attempts to fall back from gfni_arithmetic.h to
     shuffle_arithmetic.h, yet src/AVX2/shuffle_arithmetic.h:476-478 (avx2/gfni)
     and src/neon/shuffle_arithmetic.h:497-499 (neon) expand PARAM_NAME(o) to
     undeclared MAYO_VARIANT_o (and hardcode V_MAX/O_MAX/K_MAX/M_MAX =
     142/13/12/142); verified via gcc -std=c99 -fsyntax-only (ref/opt rc=0 vs
     avx2/gfni compile failure) and 5-tree source pins.
Exit status: 0 PASS/PASS_WITH_SKIP, 1 FAIL, 77 SKIP (missing required GCC
AddressSanitizer, --wrap linker support, or pdftotext). Non-executed optional
backends are listed in JSON skips and produce PASS_WITH_SKIP.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import platform
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC_PDF = HERE / "MAYO-spec.pdf"
PKG = HERE / "submission/MAYO"
REF_TREE = PKG / "Reference_Implementation"

CANDIDATE = "MAYO-9"

PINNED_SPEC_SHA256 = (
    "1fc7561dc8ffdbe36c101b985266e4d3c8aa88fa580e18ead215a80ac7bb371f"
)
PINNED_C_FILES = {
    "src/arithmetic.c": "5823524f2d75d2f7dc29b403547748f2b27d03dc503a9a76d1d1acba716f07b7",
    "src/arithmetic.h": "a2e83b3ac3f271bd00766c43a2a9f4c723035cf19a77c348ffa511226b4ab135",
    "include/mayo_constants.h": "489f2d2f07287b27719332b311dea454e8d42b57dce5cd9be9222c889b7854fe",
    "src/AVX2/echelon_form.h": "256c129adf8d18946c94a3c4fb4234e2ae3376baaaec9c86fa71984bf4d57090",
    "src/AVX2/shuffle_arithmetic.h": "317e73cb120725e3e5a2a1c9e66c6854552143e196d5823dd3da528f94cfa60a",
    "src/neon/echelon_form.h": "3bf7a8905b27dcd77fcd1f344f3c41b5b552ae987869c225cfa9a8735cc8930c",
    "src/neon/shuffle_arithmetic.h": "e4b36589fbc17d1700da1569d8d38f349c60744317f4d262ef425851ce10ce73",
    "src/mayo.c": "d57c77dff3bafad3e063e000544eedb4390197e56762cb8b10d5758cede54645",
    "src/mayo_1/api.c": "ae82f3fbf89789ad25e99917dcc30e42a59f1bd9d6fc1f85becd3bd723a18fa6",
    "src/mayo_1/api.h": "42cc19fab04171a58cba11bc00b65820fcf1c290064e167389af3a2e650f8212",
    "src/common/aes_ctr.h": "3c61526e24a00427fda4f6e6762042815e3f77adfd63dec4932c735b07a442da",
    "src/common/aes_neon.c": "f9ef4fb7677b52a78c6aa5d310e3ac2cbb8972c8ea3264462f040b544150eee7",
    "src/common/aes128ctr.c": "64d8a8c90873a019c8bae682a387cb6624394704d03a9ec0f506a13c41f003a7",
    "src/common/aes_c.c": "2603e648f531fe9540e540e5418dfdb3de97fe5d6f324de04da161adc7a220557f78",
    "src/common/fips202.c": "0aaf71e66f40b7220b2092ee8e918e3592614b008df8964e240136169cc9fd46",
    "test/test_kat.c": "2b8903710af7db1fb5f8fbf614fb03c61b485679c5841e2ad56ae7a74a2aca9b",
}
PINNED_C_FILES["src/common/aes_c.c"] = (
    "2603e648f531fe9540e5418dfdb3de97fe5d6f324de04da161adc7a220557f78"
)

PINNED_PER_TREE_FILES = {
    "README.md": {
        "Reference_Implementation": "4f872c68b58fafeba6f8c0e0a69727d09761e3663d118a4a42810a6c6192ec5a",
        "Optimized_Implementation": "31ab93125de4fd8bdf675909561154b5498112386da24d944b30819de1711e46",
        "Additional_Implementations/AVX2": "cb150c9f55ed58502a1e49dd489505c914585f16976da8f7af21de382809e5b9",
        "Additional_Implementations/GFNI": "6eba68cb8f58a04f52143e040fc5c83c6e64a7c304a5154c89d0cc7cf16c42c2",
        "Additional_Implementations/NEON": "333471450236102313a3e97b007e53d45187cdd37313707b372978db55d6886d",
    },
    ".cmake/target.cmake": {
        "Reference_Implementation": "e4616092977cfb0e5cbd68579708e31fb0df988b188f4a2057d18d691aee4ed3",
        "Optimized_Implementation": "4ba53ae7770bea9e18ed9590e3d1ffb3cf3c6a2f663188b67674dd5dbaa3ada4",
        "Additional_Implementations/AVX2": "c33ac821630c3b4e321efaa096806c5620bdaa802c06f57a76f34ce7e6131db5",
        "Additional_Implementations/GFNI": "8e3c6e237e39d792613fc03a201360be5b26fb5248507472fb6e11faf2f1725b",
        "Additional_Implementations/NEON": "3a2366565e175a15d9b6e4920f6c7f7d2c531b929d4e4a8462722393a8a65518",
    },
}

PINNED_SAGE_FILES = {
    "Additional_Implementations/sage/mayo.sage": (
        "6395928c7721bdaeafbd65482381bb87c3175c5727f88a7bc50e9b24acf422b6"
    ),
}

C_TREES = (
    "Reference_Implementation",
    "Optimized_Implementation",
    "Additional_Implementations/AVX2",
    "Additional_Implementations/GFNI",
    "Additional_Implementations/NEON",
)

ASAN_DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mayo.h>
#include <api.h>
#include <arithmetic.h>
#include <randombytes.h>

#define P 0

int main(int argc, char **argv) {
    int mode = (argc > 1) ? atoi(argv[1]) : 0;
    const int m = PARAM_m(P), k = PARAM_k(P), o = PARAM_o(P), cols = PARAM_A_cols(P), ko = k * o;
    if (mode == 1 || mode == 2) {
        size_t A_sz = (size_t)((M_MAX + 7) / 8 * 8) * (size_t)(K_MAX * O_MAX + 1) + 32;
        unsigned char *A = calloc(A_sz, 1);
        unsigned char *y = calloc((size_t)m, 1);
        /* mode 1: exact ko-byte r (contract at src/arithmetic.c:38) -> OOB read r[ko] */
        /* mode 2: oversized ko+1 r, exact ko-byte x -> OOB read/write x[ko] in backsub */
        unsigned char *r = calloc(mode == 1 ? (size_t)ko : (size_t)(ko + 1), 1);
        unsigned char *x = calloc(mode == 2 ? (size_t)ko : (size_t)(ko + 1), 1);
        for (int i = 0; i < m; i++) {
            A[i * cols + i] = 1;
            y[i] = 1;
        }
        int rc = sample_solution(P, A, y, r, x, k, o, m, cols);
        printf("sample_solution rc=%d\n", rc);
        free(A); free(y); free(r); free(x);
        return 0;
    }

    /* mode 0: real src/mayo_1/api.c NIST wrappers under ASan. */
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 1);
    randombytes_init(seed, NULL, 256);

    unsigned char *pk = malloc(CRYPTO_PUBLICKEYBYTES);
    unsigned char *sk = malloc(CRYPTO_SECRETKEYBYTES);
    const unsigned char msg[19] = "mayo-9-asan-control";
    size_t smlen = 0, mlen1 = 0;
    unsigned char *sm = malloc(sizeof(msg) + CRYPTO_BYTES);
    unsigned char *m1 = malloc(sizeof(msg) + CRYPTO_BYTES);
    int r1 = crypto_sign_keypair(pk, sk);
    int r2 = crypto_sign(sm, &smlen, msg, sizeof(msg), sk);
    int r3 = crypto_sign_open(m1, &mlen1, sm, smlen, pk);
    int match = (mlen1 == sizeof(msg) && memcmp(msg, m1, sizeof(msg)) == 0);
    printf("{\"keypair\":%d,\"sign\":%d,\"open\":%d,\"match\":%d}\n", r1, r2, r3, match);
    free(pk); free(sk); free(sm); free(m1);
    return (r1 == 0 && r2 == 0 && r3 == 0 && match == 1) ? 0 : 1;
}
"""

OOM_DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <mayo.h>
#include <randombytes.h>

extern void *__real_malloc(size_t size);
static int target_call = 0;
static int seen_calls = 0;
static int armed = 0;

void *__wrap_malloc(size_t size) {
    if (armed) {
        seen_calls++;
        if (target_call > 0 && seen_calls == target_call) {
            return NULL;
        }
    }
    return __real_malloc(size);
}

int main(int argc, char **argv) {
    int mode = (argc > 1) ? atoi(argv[1]) : 0;
    int which = (argc > 2) ? atoi(argv[2]) : 0;
    unsigned char seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (unsigned char)(i + 1);
    randombytes_init(seed, NULL, 256);

    unsigned char pk[CPK_BYTES_MAX], sk[CSK_BYTES_MAX];
    if (mode == 0) {
        target_call = which;
        seen_calls = 0;
        armed = 1;
        int rc = mayo_keypair(0, pk, sk);
        armed = 0;
        printf("{\"rc\":%d,\"malloc_calls\":%d}\n", rc, seen_calls);
        return rc == 0 ? 0 : 1;
    } else {
        if (mayo_keypair(0, pk, sk) != 0) return 2;
        pk_t epk;
        target_call = which;
        seen_calls = 0;
        armed = 1;
        int rc = mayo_expand_pk(0, pk, epk.p);
        armed = 0;
        printf("{\"rc\":%d,\"malloc_calls\":%d}\n", rc, seen_calls);
        return rc == 0 ? 0 : 1;
    }
}
"""

def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def probe_tool_support(gcc_bin: str, work: Path) -> dict:
    # Probe ASan
    p_c = work / "probe_asan.c"
    p_b = work / "probe_asan"
    p_c.write_text("#include <stdlib.h>\nint main(void){char *p=malloc(8);p[0]=1;free(p);return 0;}\n")
    r_asan = subprocess.run([gcc_bin, "-O1", "-fsanitize=address", str(p_c), "-o", str(p_b)], capture_output=True)
    asan_ok = r_asan.returncode == 0 and subprocess.run([str(p_b)], capture_output=True).returncode == 0

    # Probe --wrap=malloc
    w_c = work / "probe_wrap.c"
    w_b = work / "probe_wrap"
    w_c.write_text(
        "#include <stdlib.h>\n"
        "extern void *__real_malloc(size_t);\n"
        "void *__wrap_malloc(size_t n){return __real_malloc(n);}\n"
        "int main(void){void *p=malloc(8);free(p);return p==0;}\n"
    )
    r_wrap = subprocess.run([gcc_bin, "-O1", str(w_c), "-Wl,--wrap=malloc", "-o", str(w_b)], capture_output=True)
    wrap_ok = r_wrap.returncode == 0 and subprocess.run([str(w_b)], capture_output=True).returncode == 0

    # Probe optional CPU flags (AVX2, AES-NI)
    arch = platform.machine().lower()
    cpuinfo = Path("/proc/cpuinfo").read_text(errors="ignore").lower() if Path("/proc/cpuinfo").is_file() else ""
    has_avx2 = False
    has_aesni = False
    if arch in ("x86_64", "amd64"):
        if "avx2" in cpuinfo:
            ac = work / "probe_avx2.c"
            ab = work / "probe_avx2"
            ac.write_text("#include <immintrin.h>\nint main(void){__m256i z=_mm256_setzero_si256();return _mm256_movemask_epi8(z);}\n")
            ra = subprocess.run([gcc_bin, "-std=c99", "-mavx2", str(ac), "-o", str(ab)], capture_output=True)
            has_avx2 = ra.returncode == 0 and subprocess.run([str(ab)], capture_output=True).returncode == 0
        if "aes" in cpuinfo:
            nc = work / "probe_aesni.c"
            nb = work / "probe_aesni"
            nc.write_text("#include <wmmintrin.h>\nint main(void){__m128i z=_mm_setzero_si128();z=_mm_aesenc_si128(z,z);return _mm_cvtsi128_si32(z)&0;}\n")
            rn = subprocess.run([gcc_bin, "-std=c99", "-maes", "-mssse3", str(nc), "-o", str(nb)], capture_output=True)
            has_aesni = rn.returncode == 0 and subprocess.run([str(nb)], capture_output=True).returncode == 0

    return {
        "arch": arch,
        "asan_ok": asan_ok,
        "wrap_ok": wrap_ok,
        "has_avx2": has_avx2,
        "has_aesni": has_aesni,
    }


def check_pins_and_sources(pdftotext_bin: str) -> dict:
    spec_sha = sha256_file(SPEC_PDF)
    pdf_text = subprocess.check_output([pdftotext_bin, str(SPEC_PDF), "-"], text=True)
    pages = pdf_text.split("\f")
    page8 = pages[7] if len(pages) >= 8 else ""
    page13 = pages[12] if len(pages) >= 13 else ""
    page15 = pages[14] if len(pages) >= 15 else ""
    page16 = pages[15] if len(pages) >= 16 else ""
    page21 = pages[20] if len(pages) >= 21 else ""

    spec_anchors = {
        "spec_sha256_match": spec_sha == PINNED_SPEC_SHA256,
        "page8_esk_bytes_formula": (
            "esk bytes = sk seed bytes + O bytes + P1 bytes + L bytes" in page8
        ),
        "page13_alg5_esk_includes_seedsk": (
            "Algorithm 5 MAYO.ExpandSK(csk)" in page13 and "esk = seedsk" in page13
        ),
        "page15_alg7_detached_sig": (
            "Algorithm 7 MAYO.Sign(esk, M)" in page15 and "Output: Signature sig" in page15
        ),
        "page16_alg8_return_0_or_neg1": (
            "Algorithm 8 MAYO.Verify(epk, M, sig)" in page16
            and "valid (result = 0) or invalid (result < 0)" in page16
        ),
        "page21_sec3_no_malloc_or_vla": (
            "does not make use of dynamic memory allocation or variable length arrays."
            in " ".join(page21.split())
        ),
    }

    tree_hashes_ok = {}
    for rel, expected in PINNED_C_FILES.items():
        all_match = True
        for tree in C_TREES:
            p = PKG / tree / rel
            if not p.is_file() or sha256_file(p) != expected:
                all_match = False
        tree_hashes_ok[rel] = all_match

    per_tree_hashes_ok = {}
    for rel, tree_map in PINNED_PER_TREE_FILES.items():
        ok = True
        for tree, expected in tree_map.items():
            p = PKG / tree / rel
            if not p.is_file() or sha256_file(p) != expected:
                ok = False
        per_tree_hashes_ok[rel] = ok

    sage_hashes_ok = {}
    for rel, expected in PINNED_SAGE_FILES.items():
        p = PKG / rel
        sage_hashes_ok[rel] = p.is_file() and sha256_file(p) == expected

    arith_lines = (REF_TREE / "src/arithmetic.c").read_text().splitlines()
    arith_h_lines = (REF_TREE / "src/arithmetic.h").read_text().splitlines()
    mayo_const_lines = (REF_TREE / "include/mayo_constants.h").read_text().splitlines()
    avx2_lines = (REF_TREE / "src/AVX2/echelon_form.h").read_text().splitlines()
    avx2_shuf_lines = (REF_TREE / "src/AVX2/shuffle_arithmetic.h").read_text().splitlines()
    neon_lines = (REF_TREE / "src/neon/echelon_form.h").read_text().splitlines()
    neon_shuf_lines = (REF_TREE / "src/neon/shuffle_arithmetic.h").read_text().splitlines()
    mayo_lines = (REF_TREE / "src/mayo.c").read_text().splitlines()
    aes_ctr_lines = (REF_TREE / "src/common/aes_ctr.h").read_text().splitlines()
    aes_neon_text = (REF_TREE / "src/common/aes_neon.c").read_text()
    aes_neon_lines = aes_neon_text.splitlines()
    aes128ctr_lines = (REF_TREE / "src/common/aes128ctr.c").read_text().splitlines()
    aes_c_text = (REF_TREE / "src/common/aes_c.c").read_text()
    aes_c_lines = aes_c_text.splitlines()
    fips_text = (REF_TREE / "src/common/fips202.c").read_text()
    fips_lines = fips_text.splitlines()
    test_kat_lines = (REF_TREE / "test/test_kat.c").read_text().splitlines()

    readme_dynamic_all_5 = True
    target_cmake_all_5 = True
    expected_defaults = {
        "Reference_Implementation": "set(MAYO_BUILD_TYPE ref)",
        "Optimized_Implementation": "set(MAYO_BUILD_TYPE opt)",
        "Additional_Implementations/AVX2": "set(MAYO_BUILD_TYPE avx2)",
        "Additional_Implementations/GFNI": "set(MAYO_BUILD_TYPE gfni)",
        "Additional_Implementations/NEON": "set(MAYO_BUILD_TYPE neon)",
    }
    for tree in C_TREES:
        rm_lines = (PKG / tree / "README.md").read_text().splitlines()
        tc_text = (PKG / tree / ".cmake/target.cmake").read_text()
        if not (
            "### ENABLE_PARAMS_DYNAMIC" in rm_lines[56]
            and "single library dynamically supporting all mayo parameter sets" in rm_lines[58]
        ):
            readme_dynamic_all_5 = False
        if expected_defaults[tree] not in tc_text:
            target_cmake_all_5 = False

    source_anchors = {
        # Item 1: sample_solution 1-byte OOB vs mayo.c oversizing
        "arith_contract_ko_line_38": "r and x are k*o bytes long" in arith_lines[37],
        "arith_mat_mul_ko_plus_1_line_65": "mat_mul(A, r, Ar, k * o + 1, m, 1);" in arith_lines[64],
        "arith_backsub_le_ko_line_99_102_109": (
            "col_upper_bound = MAYO_MIN(row + (32/(m-row)), k*o);" in arith_lines[98]
            and "for (int col = row; col <= col_upper_bound; col++)" in arith_lines[101]
            and "x[col] ^= u;" in arith_lines[108]
        ),
        "avx2_r_overread_line_325_334": (
            "#define MV_COLS (K_MAX * O_MAX + 1)" in avx2_lines[324]
            and "rpad[i] = r[i];" in avx2_lines[333]
        ),
        "avx2_x_overaccess_line_451_454_459": (
            "int col_upper_bound = MAYO_MIN(row + (32 / (M_MAX - row)), BS_KO);" in avx2_lines[450]
            and "for (int col = row; col <= col_upper_bound; col++)" in avx2_lines[453]
            and "x[col] ^= u;" in avx2_lines[458]
        ),
        "neon_r_overread_line_87_96": (
            "#define MV_COLS (K_MAX * O_MAX + 1)" in neon_lines[86]
            and "rpad[i] = r[i];" in neon_lines[95]
        ),
        "neon_x_overaccess_line_194_197_202": (
            "int col_upper_bound = MAYO_MIN(row + (32 / (M_MAX - row)), BS_KO);" in neon_lines[193]
            and "for (int col = row; col <= col_upper_bound; col++)" in neon_lines[196]
            and "x[col] ^= u;" in neon_lines[201]
        ),
        "mayo_c_oversizes_x_and_r_line_421_422": (
            "unsigned char x[K_MAX * N_MAX];" in mayo_lines[420]
            and "unsigned char r[K_MAX * O_MAX + 1] = { 0 };" in mayo_lines[421]
        ),
        # Item 2: AES_128_CTR_NEON 3-vs-4 arg mismatch
        "aes_ctr_h_declares_4_args_line_32_33": (
            "int AES_128_CTR_NEON(unsigned char *output, size_t outputByteLen," in aes_ctr_lines[31]
            and "const unsigned char *input, size_t inputByteLen);" in aes_ctr_lines[32]
        ),
        "mayo_c_calls_pk_prf_4_args_line_315": (
            "PK_PRF((unsigned char *)P, PARAM_P1_bytes(p) + PARAM_P2_bytes(p), seed_pk, PARAM_pk_seed_bytes(p));"
            in mayo_lines[314]
        ),
        "aes_neon_c_defines_3_args_line_192_193": (
            "int AES_128_CTR_NEON(unsigned char *output, size_t outputByteLen," in aes_neon_lines[191]
            and "const unsigned char *input) {" in aes_neon_lines[192]
        ),
        "aes_neon_c_omits_aes_ctr_h": re.search(r'#\s*include\s+[<"]aes_ctr\.h[>"]', aes_neon_text) is None,
        # Item 3: malloc + exit(111) / unchecked malloc / VLAs
        "fips202_malloc_count_14_and_line_812": (
            fips_text.count("malloc(") == 14
            and "state->ctx = malloc(PQC_SHAKECTX_BYTES);" in fips_lines[811]
            and "exit(111);" in fips_lines[813]
        ),
        "aes_c_malloc_count_3_and_line_638": (
            aes_c_text.count("malloc(") == 3
            and "r->sk_exp = malloc(sizeof(uint64_t) * PQC_AES128_STATESIZE);" in aes_c_lines[637]
            and "exit(111);" in aes_c_lines[639]
        ),
        "aes128ctr_unchecked_malloc_line_49_50": (
            "*_schedule = malloc(11 * sizeof(__m128i));" in aes128ctr_lines[48]
            and "// assert(*_schedule != NULL);" in aes128ctr_lines[49]
        ),
        "aes_neon_unchecked_malloc_line_123_124": (
            "*_schedule = malloc(11 * sizeof(uint8x16_t));" in aes_neon_lines[122]
            and "// assert(*_schedule != NULL);" in aes_neon_lines[123]
        ),
        "test_kat_vla_lines_64_69": (
            "pk[PARAM_cpk_bytes(p)], sk[PARAM_csk_bytes(p)];" in test_kat_lines[63]
            and "pk_rsp[PARAM_cpk_bytes(p)], sk_rsp[PARAM_csk_bytes(p)];" in test_kat_lines[68]
        ),
        # Item 5: ENABLE_PARAMS_DYNAMIC vector-backend compile break
        "readme_dynamic_option_all_5_trees": readme_dynamic_all_5,
        "target_cmake_defaults_all_5_trees": target_cmake_all_5,
        "arithmetic_h_gfni_shuffle_fallback_line_98_101": (
            "#if defined(MAYO_GFNI) && !defined(ENABLE_PARAMS_DYNAMIC) && (M_MAX >= 64)" in arith_h_lines[97]
            and "#elif defined(MAYO_AVX) || defined(MAYO_NEON)" in arith_h_lines[99]
            and "#include <shuffle_arithmetic.h>" in arith_h_lines[100]
        ),
        "avx2_shuffle_param_name_line_476_478": (
            "const int o = PARAM_NAME(o);" in avx2_shuf_lines[475]
            and "const int v = PARAM_NAME(v);" in avx2_shuf_lines[476]
            and "const int k = PARAM_NAME(k);" in avx2_shuf_lines[477]
        ),
        "neon_shuffle_param_name_line_497_499": (
            "const int o = PARAM_NAME(o);" in neon_shuf_lines[496]
            and "const int v = PARAM_NAME(v);" in neon_shuf_lines[497]
            and "const int k = PARAM_NAME(k);" in neon_shuf_lines[498]
        ),
        "mayo_constants_dynamic_hybrid_max_dims": (
            "#define M_MAX 142" in mayo_const_lines[268]
            and "#define O_MAX 13" in mayo_const_lines[269]
            and "#define K_MAX 12" in mayo_const_lines[270]
            and "#define V_MAX 142" in mayo_const_lines[276]
        ),
    }

    return {
        "spec_sha256": spec_sha,
        "spec_anchors": spec_anchors,
        "c_trees_checked": len(C_TREES),
        "all_5_trees_match_pinned_files": (
            all(tree_hashes_ok.values()) and all(per_tree_hashes_ok.values())
        ),
        "pinned_c_files": tree_hashes_ok,
        "pinned_per_tree_files": per_tree_hashes_ok,
        "pinned_sage_files": sage_hashes_ok,
        "source_anchors": source_anchors,
        "all_ok": (
            all(spec_anchors.values())
            and all(tree_hashes_ok.values())
            and all(per_tree_hashes_ok.values())
            and all(sage_hashes_ok.values())
            and all(source_anchors.values())
        ),
    }


def run_item1_asan(gcc_bin: str, work: Path, has_avx2: bool) -> dict:
    drv = work / "asan_drv.c"
    drv.write_text(ASAN_DRIVER_C)
    common_srcs = [
        str(REF_TREE / "src/mayo.c"),
        str(REF_TREE / "src/mayo_1/api.c"),
        str(REF_TREE / "src/arithmetic.c"),
        str(REF_TREE / "src/params.c"),
        str(REF_TREE / "src/common/mem.c"),
        str(REF_TREE / "src/common/fips202.c"),
        str(REF_TREE / "src/common/aes_c.c"),
        str(REF_TREE / "src/common/randombytes_ctrdrbg.c"),
        str(drv),
    ]
    backends = [("generic", ["-DMAYO_BUILD_TYPE_REF", f"-I{REF_TREE}/src/generic"])]
    if has_avx2:
        backends.append((
            "avx2",
            ["-DMAYO_BUILD_TYPE_AVX2", "-DMAYO_AVX", "-mavx2", f"-I{REF_TREE}/src/AVX2", f"-I{REF_TREE}/src/generic"],
        ))

    def _run_backend(name: str, bflags: list[str]) -> tuple[str, dict]:
        exe = work / f"asan_{name}"
        subprocess.run(
            [
                gcc_bin, "-O1", "-g", "-fsanitize=address", "-fno-omit-frame-pointer",
                "-std=gnu99", "-DMAYO_VARIANT=MAYO_1",
                f"-I{REF_TREE}/include", f"-I{REF_TREE}/src", f"-I{REF_TREE}/src/common",
                f"-I{REF_TREE}/src/mayo_1", *bflags, *common_srcs, "-o", str(exe),
            ],
            check=True,
            capture_output=True,
        )
        p0 = subprocess.run([str(exe), "0"], capture_output=True, text=True)
        p1 = subprocess.run([str(exe), "1"], capture_output=True, text=True)
        p2 = subprocess.run([str(exe), "2"], capture_output=True, text=True)

        ctrl_json = json.loads(p0.stdout.strip()) if p0.returncode == 0 and p0.stdout.strip() else {}
        ctrl_ok = (
            p0.returncode == 0
            and ctrl_json == {"keypair": 0, "sign": 0, "open": 0, "match": 1}
            and "AddressSanitizer" not in p0.stderr
        )
        r_oob_ok = (
            p1.returncode != 0
            and "AddressSanitizer: heap-buffer-overflow" in p1.stderr
            and "READ of size 1" in p1.stderr
            and (
                ("simple_arithmetic.h:73" in p1.stderr and "arithmetic.c:65" in p1.stderr)
                if name == "generic"
                else ("AVX2/echelon_form.h:334" in p1.stderr and "arithmetic.c:63" in p1.stderr)
            )
        )
        x_oob_ok = (
            p2.returncode != 0
            and "AddressSanitizer: heap-buffer-overflow" in p2.stderr
            and "READ of size 1" in p2.stderr
            and (
                "arithmetic.c:109" in p2.stderr
                if name == "generic"
                else ("AVX2/echelon_form.h:459" in p2.stderr and "arithmetic.c:95" in p2.stderr)
            )
        )
        return name, {
            "nist_api_asan_control_ok": ctrl_ok,
            "direct_r_ko_oob_detected": r_oob_ok,
            "direct_x_ko_oob_detected": x_oob_ok,
            "ok": ctrl_ok and r_oob_ok and x_oob_ok,
        }

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = dict(pool.map(lambda args: _run_backend(*args), backends))

    return {
        "backends": results,
        "avx2_tested": has_avx2,
        "ok": all(v["ok"] for v in results.values()),
    }


def run_item2_neon_proto(gcc_bin: str, work: Path) -> dict:
    aes_neon_lines = (REF_TREE / "src/common/aes_neon.c").read_text().splitlines()
    # Extract exact lines 192-193 verbatim from submitted aes_neon.c
    verbatim_header = "\n".join(aes_neon_lines[191:193])
    stub_c = work / "neon_proto_conflict.c"
    stub_c.write_text(
        "#define ENABLE_AESNEON 1\n"
        "#include <aes_ctr.h>\n"
        f"{verbatim_header}\n"
        "    (void)output; (void)outputByteLen; (void)input;\n"
        "    return 0;\n"
        "}\n"
    )
    p = subprocess.run(
        [gcc_bin, "-std=c99", "-fsyntax-only", f"-I{REF_TREE}/src/common", str(stub_c)],
        capture_output=True,
        text=True,
    )
    conflict_confirmed = (
        p.returncode != 0
        and "conflicting types for" in p.stderr
        and "AES_128_CTR_NEON" in p.stderr
        and "aes_ctr.h:32" in p.stderr
    )
    return {
        "gcc_returncode": p.returncode,
        "prototype_conflict_confirmed": conflict_confirmed,
        "diagnostic_excerpt": " | ".join(p.stderr.splitlines()[:4]),
        "ok": conflict_confirmed,
    }


def run_item3_oom_and_vla(gcc_bin: str, work: Path, has_aesni: bool) -> dict:
    drv = work / "oom_drv.c"
    drv.write_text(OOM_DRIVER_C)
    base_srcs = [
        str(REF_TREE / "src/mayo.c"),
        str(REF_TREE / "src/arithmetic.c"),
        str(REF_TREE / "src/params.c"),
        str(REF_TREE / "src/common/fips202.c"),
        str(REF_TREE / "src/common/mem.c"),
        str(REF_TREE / "src/common/randombytes_ctrdrbg.c"),
        str(drv),
    ]

    # Build REF (aes_c.c)
    exe_ref = work / "oom_ref"
    subprocess.run(
        [
            gcc_bin, "-O2", "-std=gnu99", "-DMAYO_BUILD_TYPE_REF", "-DMAYO_VARIANT=MAYO_1",
            f"-I{REF_TREE}/include", f"-I{REF_TREE}/src", f"-I{REF_TREE}/src/common",
            f"-I{REF_TREE}/src/generic",
            *base_srcs, str(REF_TREE / "src/common/aes_c.c"),
            "-Wl,--wrap=malloc", "-o", str(exe_ref),
        ],
        check=True,
        capture_output=True,
    )
    ref_kp_ok = subprocess.run([str(exe_ref), "0", "0"], capture_output=True, text=True)
    ref_kp_shake_oom = subprocess.run([str(exe_ref), "0", "6"], capture_output=True, text=True)
    ref_kp_aes_oom = subprocess.run([str(exe_ref), "0", "7"], capture_output=True, text=True)
    ref_epk_ok = subprocess.run([str(exe_ref), "1", "0"], capture_output=True, text=True)
    ref_epk_oom = subprocess.run([str(exe_ref), "1", "1"], capture_output=True, text=True)

    ref_ok = (
        ref_kp_ok.returncode == 0
        and json.loads(ref_kp_ok.stdout.strip()) == {"rc": 0, "malloc_calls": 7}
        and ref_kp_shake_oom.returncode == 111
        and ref_kp_aes_oom.returncode == 111
        and ref_epk_ok.returncode == 0
        and json.loads(ref_epk_ok.stdout.strip()) == {"rc": 0, "malloc_calls": 1}
        and ref_epk_oom.returncode == 111
    )

    opt_res = {"aesni_tested": has_aesni, "ok": True}
    if has_aesni:
        exe_opt = work / "oom_opt_aesni"
        subprocess.run(
            [
                gcc_bin, "-O2", "-std=gnu99", "-maes", "-mssse3", "-DENABLE_AESNI",
                "-DMAYO_BUILD_TYPE_OPT", "-DMAYO_VARIANT=MAYO_1",
                f"-I{REF_TREE}/include", f"-I{REF_TREE}/src", f"-I{REF_TREE}/src/common",
                f"-I{REF_TREE}/src/generic",
                *base_srcs, str(REF_TREE / "src/common/aes_c.c"), str(REF_TREE / "src/common/aes128ctr.c"),
                "-Wl,--wrap=malloc", "-o", str(exe_opt),
            ],
            check=True,
            capture_output=True,
        )
        opt_kp_ok = subprocess.run([str(exe_opt), "0", "0"], capture_output=True, text=True)
        opt_kp_shake_oom = subprocess.run([str(exe_opt), "0", "6"], capture_output=True, text=True)
        opt_kp_aesni_oom = subprocess.run([str(exe_opt), "0", "7"], capture_output=True, text=True)
        opt_epk_ok = subprocess.run([str(exe_opt), "1", "0"], capture_output=True, text=True)
        opt_epk_oom = subprocess.run([str(exe_opt), "1", "1"], capture_output=True, text=True)
        sigsegv = -int(signal.SIGSEGV)
        opt_ok = (
            opt_kp_ok.returncode == 0
            and json.loads(opt_kp_ok.stdout.strip()) == {"rc": 0, "malloc_calls": 7}
            and opt_kp_shake_oom.returncode == 111
            and opt_kp_aesni_oom.returncode == sigsegv
            and opt_epk_ok.returncode == 0
            and json.loads(opt_epk_ok.stdout.strip()) == {"rc": 0, "malloc_calls": 1}
            and opt_epk_oom.returncode == sigsegv
        )
        opt_res = {
            "aesni_tested": True,
            "keypair_shake256_oom_rc": opt_kp_shake_oom.returncode,
            "keypair_aes128ctr_ni_oom_rc": opt_kp_aesni_oom.returncode,
            "expand_pk_aes128ctr_ni_oom_rc": opt_epk_oom.returncode,
            "ok": opt_ok,
        }

    # VLA compiler gate on test/test_kat.c under ENABLE_PARAMS_DYNAMIC vs src/mayo.c control
    vla_kat = subprocess.run(
        [
            gcc_bin, "-std=c99", "-DENABLE_PARAMS_DYNAMIC", "-DMAYO_BUILD_TYPE_REF",
            "-Wvla", "-Werror=vla", "-fsyntax-only",
            f"-I{REF_TREE}/include", f"-I{REF_TREE}/src", f"-I{REF_TREE}/src/common",
            f"-I{REF_TREE}/src/generic",
            str(REF_TREE / "test/test_kat.c"),
        ],
        capture_output=True,
        text=True,
    )
    vla_mayo_ctrl = subprocess.run(
        [
            gcc_bin, "-std=gnu99", "-DENABLE_PARAMS_DYNAMIC", "-DMAYO_BUILD_TYPE_REF",
            "-Wvla", "-Werror=vla", "-fsyntax-only",
            f"-I{REF_TREE}/include", f"-I{REF_TREE}/src", f"-I{REF_TREE}/src/common",
            f"-I{REF_TREE}/src/generic",
            str(REF_TREE / "src/mayo.c"),
        ],
        capture_output=True,
        text=True,
    )
    vla_ok = (
        vla_kat.returncode != 0
        and "test_kat.c:64:" in vla_kat.stderr
        and "test_kat.c:69:" in vla_kat.stderr
        and vla_kat.stderr.count("-Werror=vla") >= 4
        and vla_mayo_ctrl.returncode == 0
    )

    return {
        "ref_oom": {
            "keypair_malloc_calls": 7,
            "keypair_shake256_oom_rc": ref_kp_shake_oom.returncode,
            "keypair_aes_c_oom_rc": ref_kp_aes_oom.returncode,
            "expand_pk_aes_c_oom_rc": ref_epk_oom.returncode,
            "ok": ref_ok,
        },
        "opt_aesni_oom": opt_res,
        "test_kat_vla_rejected": vla_ok,
        "ok": ref_ok and opt_res["ok"] and vla_ok,
    }


def run_item4_table22_and_sage(pdftotext_bin: str) -> dict:
    # Parse all 34 rows of Table 2.2 on physical page 20
    txt_layout = subprocess.check_output(
        [pdftotext_bin, "-layout", "-f", "20", "-l", "20", str(SPEC_PDF), "-"],
        text=True,
    )
    parsed = []
    for line in txt_layout.splitlines():
        m = re.search(
            r"\(\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+)\)\S*\s+"
            r"(\d+)\s+B\s+(\d+)\s+B\s+(\d+)\s+KB\s+(\d+)\s+KB",
            line,
        )
        if m:
            parsed.append(tuple(map(int, m.groups())))

    levels = [1] * 9 + [3] * 12 + [5] * 13
    salt_map = {1: 24, 3: 32, 5: 40}
    rows_ok = len(parsed) == 34
    undercounts = []
    if rows_ok:
        for lvl, (n, m, o, k, q, pk_b, sig_b, esk_kb, epk_kb) in zip(levels, parsed):
            sk_seed = salt_map[lvl]
            o_bytes = math.ceil((n - o) * o / 2)
            p1_bytes = m * ((n - o) * (n - o + 1) // 2) // 2
            p2_bytes = m * (n - o) * o // 2
            p3_bytes = m * (o * (o + 1) // 2) // 2
            l_bytes = p2_bytes
            esk_no_seed = o_bytes + p1_bytes + l_bytes
            esk_full = sk_seed + esk_no_seed
            if not (
                q == 16
                and 16 + p3_bytes == pk_b
                and math.ceil(n * k / 2) + sk_seed == sig_b
                and math.ceil((p1_bytes + p2_bytes + p3_bytes) / 1024) == epk_kb
                and math.ceil(esk_no_seed / 1024) == esk_kb
            ):
                rows_ok = False
                break
            c_full = math.ceil(esk_full / 1024)
            if c_full != esk_kb:
                undercounts.append({
                    "level": lvl,
                    "params": [n, m, o, k],
                    "sk_seed_bytes": sk_seed,
                    "esk_without_seed_bytes": esk_no_seed,
                    "esk_true_bytes": esk_full,
                    "table_esk_kb": esk_kb,
                    "true_esk_kb": c_full,
                    "diff_kb": c_full - esk_kb,
                })

    expected_params = [[98, 64, 16, 4], [151, 134, 17, 8], [192, 132, 27, 5]]
    table22_ok = (
        rows_ok
        and len(undercounts) == 3
        and [u["params"] for u in undercounts] == expected_params
        and all(u["diff_kb"] == 1 for u in undercounts)
    )

    # AST + exact-line verification of Additional_Implementations/sage/mayo.sage
    sage_path = PKG / "Additional_Implementations/sage/mayo.sage"
    sage_src = sage_path.read_text()
    sage_lines = sage_src.splitlines()
    tree = ast.parse(sage_src)

    sign_info = {}
    verify_info = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "Mayo":
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == "sign":
                    rets = [ast.unparse(n.value) for n in ast.walk(item) if isinstance(n, ast.Return)]
                    sign_info = {
                        "lineno": item.lineno,
                        "end_lineno": item.end_lineno,
                        "doc_promises_detached_sig": "sig in B^{sig_bytes}" in (ast.get_docstring(item) or ""),
                        "returns": rets,
                        "line_425_attached": "return encode_vec(sig) + salt + msg" in sage_lines[424],
                    }
                elif isinstance(item, ast.FunctionDef) and item.name == "verify":
                    rets = [ast.unparse(n.value) for n in ast.walk(item) if isinstance(n, ast.Return)]
                    asserts = [ast.unparse(n.test) for n in ast.walk(item) if isinstance(n, ast.Assert)]
                    verify_info = {
                        "lineno": item.lineno,
                        "end_lineno": item.end_lineno,
                        "doc_promises_0_valid_1_invalid": (
                            "outputs 1 (invalid) or 0 (valid)" in (ast.get_docstring(item) or "")
                        ),
                        "asserts": asserts,
                        "returns": rets,
                        "line_434_assert_len_sig": "assert len(sig) == self.sig_bytes" in sage_lines[433],
                        "line_498_returns_bool": "return y == t" in sage_lines[497],
                    }

    sage_ok = (
        sign_info.get("doc_promises_detached_sig") is True
        and sign_info.get("returns") == ["encode_vec(sig) + salt + msg"]
        and sign_info.get("line_425_attached") is True
        and verify_info.get("doc_promises_0_valid_1_invalid") is True
        and "len(sig) == self.sig_bytes" in verify_info.get("asserts", [])
        and verify_info.get("returns") == ["y == t"]
        and verify_info.get("line_434_assert_len_sig") is True
        and verify_info.get("line_498_returns_bool") is True
    )

    return {
        "table_2_2": {
            "rows_checked": len(parsed),
            "all_34_match_formula_without_sk_seed": rows_ok,
            "undercount_sets": undercounts,
            "ok": table22_ok,
        },
        "mayo_sage": {
            "sign": sign_info,
            "verify": verify_info,
            "ok": sage_ok,
        },
        "ok": table22_ok and sage_ok,
    }


def run_item5_dynamic_params_syntax(gcc_bin: str, arch: str) -> dict:
    incs = [
        f"-I{REF_TREE}/include",
        f"-I{REF_TREE}/src",
        f"-I{REF_TREE}/src/common",
    ]
    syntax_cases = [
        ("ref", ["-DMAYO_BUILD_TYPE_REF", f"-I{REF_TREE}/src/generic"], True),
        ("opt", ["-DMAYO_BUILD_TYPE_OPT", f"-I{REF_TREE}/src/generic"], True),
    ]
    if arch in ("x86_64", "amd64"):
        syntax_cases.extend([
            (
                "avx2",
                ["-DMAYO_BUILD_TYPE_AVX2", "-DMAYO_AVX", "-mavx2", f"-I{REF_TREE}/src/AVX2", f"-I{REF_TREE}/src/generic"],
                False,
            ),
            (
                "gfni",
                [
                    "-DMAYO_BUILD_TYPE_GFNI", "-DMAYO_AVX", "-DMAYO_GFNI",
                    "-mgfni", "-mavx512f", "-mavx512bw", "-mavx512dq", "-mavx512vl",
                    f"-I{REF_TREE}/src/AVX2", f"-I{REF_TREE}/src/generic",
                ],
                False,
            ),
        ])
    elif arch in ("aarch64", "arm64"):
        syntax_cases.append((
            "neon",
            ["-DMAYO_BUILD_TYPE_NEON", "-DMAYO_NEON", f"-I{REF_TREE}/src/neon", f"-I{REF_TREE}/src/generic"],
            False,
        ))

    syntax_res = {}
    syntax_ok = True
    for name, bflags, expect_pass in syntax_cases:
        p = subprocess.run(
            [gcc_bin, "-std=c99", "-DENABLE_PARAMS_DYNAMIC", "-fsyntax-only", *incs, *bflags, str(REF_TREE / "src/mayo.c")],
            capture_output=True,
            text=True,
        )
        if expect_pass:
            case_ok = p.returncode == 0
        else:
            case_ok = (
                p.returncode != 0
                and "MAYO_VARIANT_o" in p.stderr
                and "undeclared" in p.stderr
                and "shuffle_arithmetic.h" in p.stderr
            )
        syntax_ok = syntax_ok and case_ok
        syntax_res[name] = {
            "returncode": p.returncode,
            "expect_pass": expect_pass,
            "ok": case_ok,
            "diagnostic_excerpt": " | ".join(p.stderr.splitlines()[:4]) if p.stderr else "",
        }

    return {
        "backends_checked": syntax_res,
        "ok": syntax_ok,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce MAYO-9 implementation and specification discrepancies")
    ap.add_argument("--json", action="store_true", help="Print JSON summary")
    ap.add_argument("--output", type=Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    t0 = time.monotonic()
    gcc_bin = shutil.which("gcc")
    pdftotext_bin = shutil.which("pdftotext")
    if not gcc_bin or not pdftotext_bin:
        reason = "missing gcc" if not gcc_bin else "missing pdftotext"
        summary = {"candidate": CANDIDATE, "status": "SKIP", "reason": reason}
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(summary, indent=2) + "\n")
        print(f"SKIP {CANDIDATE}: {reason}")
        return 77

    with tempfile.TemporaryDirectory(prefix="mayo9_") as td:
        work = Path(td)
        caps = probe_tool_support(gcc_bin, work)
        if not caps["asan_ok"] or not caps["wrap_ok"]:
            reason = (
                "GCC AddressSanitizer runtime unavailable"
                if not caps["asan_ok"]
                else "linker --wrap=malloc unavailable"
            )
            summary = {"candidate": CANDIDATE, "status": "SKIP", "reason": reason}
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(json.dumps(summary, indent=2) + "\n")
            print(f"SKIP {CANDIDATE}: {reason}")
            return 77

        pins = check_pins_and_sources(pdftotext_bin)
        with ThreadPoolExecutor(max_workers=5) as pool:
            f1 = pool.submit(run_item1_asan, gcc_bin, work, caps["has_avx2"])
            f2 = pool.submit(run_item2_neon_proto, gcc_bin, work)
            f3 = pool.submit(run_item3_oom_and_vla, gcc_bin, work, caps["has_aesni"])
            f4 = pool.submit(run_item4_table22_and_sage, pdftotext_bin)
            f5 = pool.submit(run_item5_dynamic_params_syntax, gcc_bin, caps["arch"])
            item1 = f1.result()
            item2 = f2.result()
            item3 = f3.result()
            item4 = f4.result()
            item5 = f5.result()

    all_ok = (
        pins["all_ok"]
        and item1["ok"]
        and item2["ok"]
        and item3["ok"]
        and item4["ok"]
        and item5["ok"]
    )
    skips: list[str] = []
    if not caps["has_avx2"]:
        skips.append("AVX2 ASan runtime unavailable; generic runtime and AVX2 source pins only")
    if not caps["has_aesni"]:
        skips.append("AES-NI OOM runtime unavailable; source-derived only")
    skips.append("NEON/AArch64 execution not tested by this harness; source and host C99 prototype checks only")
    skips.append("GFNI execution not tested; source pins and dynamic-build syntax check only")
    if caps["arch"] not in ("x86_64", "amd64", "aarch64", "arm64"):
        skips.append("vector dynamic-build syntax checks unavailable on this architecture")
    status = ("PASS_WITH_SKIP" if skips else "PASS") if all_ok else "FAIL"
    summary = {
        "candidate": CANDIDATE,
        "status": status,
        "skips": skips,
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "host_capabilities": caps,
        "spec_and_sources": pins,
        "item1_sample_solution_oob_asan": item1,
        "item2_aes_128_ctr_neon_proto_mismatch": item2,
        "item3_sec3_malloc_oom_and_vla": item3,
        "item4_table22_and_mayo_sage": item4,
        "item5_dynamic_params_vector_compile_break": item5,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        for reason in skips:
            print(f"SKIP {CANDIDATE}: {reason}")
        bks = "+".join(item1["backends"].keys())
        aesni_rc = item3["opt_aesni_oom"].get("expand_pk_aes128ctr_ni_oom_rc", "skipped")
        dyn_bks = ",".join(
            f"{k}:rc={v['returncode']}"
            for k, v in item5["backends_checked"].items()
        )
        print(
            f"{summary['status']} {CANDIDATE}: 5/5 C trees (18 relative files) + mayo.sage + spec pinned; "
            f"(1) ASan OOB r[ko]&x[ko] confirmed ({bks}) with clean NIST API control; "
            f"(2) AES_128_CTR_NEON 3-vs-4-arg conflict confirmed; "
            f"(3) --wrap=malloc OOM REF=exit(111) OPT/AES-NI={aesni_rc} + test_kat.c:64,69 VLAs rejected; "
            f"(4) Table 2.2 3/34 esk 1-KiB undercounts + mayo.sage sign/verify AST discrepancies confirmed; "
            f"(5) ENABLE_PARAMS_DYNAMIC ({dyn_bks}) confirmed "
            f"({summary['elapsed_seconds']}s)"
        )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
