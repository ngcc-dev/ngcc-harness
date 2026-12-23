#!/usr/bin/env python3
"""UOV-14: Off-by-one signing retry discard at ctr=255, dead gf256v_squ_u64
truncation, and §5.2/§5.3 AES-backend mismatches (plus undefined
ov_publicmap_pkc under _SAVE_MEMORY_).

Checks, strictly inside a temporary directory without modifying submitted files:
  1. Spec pinning: SHA-256 of UOV-spec.pdf plus pdftotext anchors on physical
     pages 16 (§3.2.3 Fig. 2, `for ctr = 0 upto 255`), 31 (§5.2 OpenSSL
     shake256/aes128 prose), and 33-34 (§5.3 Cortex-A72 Neon bitsliced AES
     prose).
  2. Source pinning across all 60 submitted C directories (Reference and
     Optimized/{amd64,avx2,gfni,neon} x 12 instances) for byte-identical
     ov.c, ov.h, sign.c, and utils_prng.c, and across all 48 Optimized
     directories for byte-identical gf16_u64.h (absent in Reference).
  3. Live -Wl,--wrap signing-retry witnesses on unmodified
     Reference_Implementation/{Ip,Is} (wrapping gf256mat_gaussian_elim /
     gf16mat_gaussian_elim and back_substitute) plus repaired controls:
       - forcing singular failures on ctr=0..253 (ctr=254 succeeds): returns 0,
         255 GE calls, 1 back-substitution, crypto_sign_verify == 0;
       - forcing singular failures on ctr=0..254 (ctr=255 succeeds): runs 256
         GE calls, solves the linear system (real GE == 1, 1 back-substitution),
         discards the valid solution via `MAX_ATTEMPT_VINEGAR <= n_attempt`,
         returns -1 with caller prefill intact, yet unconditionally overwrites
         `siglen = OV_SIGNATUREBYTES` (and `smlen = mlen + OV_SIGNATUREBYTES`);
       - repaired temporary control accepts ctr=255 (returns 0, valid signature
         with crypto_sign_verify == 0) and rejects 256/256 failures cleanly
         without writing OV_SIGNATUREBYTES to siglen.
  4. Live C unit test of `gf256v_squ_u64` from
     Optimized_Implementation/amd64/Ip/gf16_u64.h: confirms `uint32_t r64`
     unconditionally zeroes the upper 4 bytes (`0x00000000` vs expected
     non-zero squaring across 255/256 nonzero byte values, while 0 callers
     exist across all 60 directories), with a `uint64_t r64` repaired control.
  5. Source audit & compiler/linker probes confirming:
       - 0 OpenSSL AES calls in utils_prng.c (or any of the 60 parameter dirs);
       - neon_aesffs.h/.c absent across all 60 dirs (and entire package) while
         all 12 neon/*/config.h hardcode _UTILS_NEONAES_ (`-D_UTILS_NEONBSAES_`
         fails preprocessing with missing neon_aesffs.h);
       - ov_publicmap_pkc declared in ov.h:140 and called in ov.c:265 under
         _SAVE_MEMORY_ with 0 definitions across all 60 dirs (`-D_SAVE_MEMORY_`
         on Ip_pkc fails at link time with undefined reference).

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing GCC, OpenSSL dev files, linker
--wrap, or pdftotext).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC_PDF = HERE / "UOV-spec.pdf"
PKG = HERE / "submission/UOV-R3"
REF_ROOT = PKG / "Reference_Implementation"
OPT_ROOT = PKG / "Optimized_Implementation"
NISTKAT = REF_ROOT / "nistkat"

CANDIDATE = "UOV-14"

PINNED_SPEC_SHA256 = (
    "ce9044adf1b4e407467968438fa66794882bcaa6411d3509bed72ff54380181a"
)

PINNED_ALL60 = {
    "ov.c": "863e59ecf3838fa8643c3a65e0bfa8cb86eeefaec7a31f1260767b2a7444affc",
    "ov.h": "7c2f08872257239583ecad2c782a9ef9c838578aa945ae3794f08ceea12ca317",
    "sign.c": "a17c11cb832d875a050fad444387ce486a5c2b354c54ea7fe687515e0d7ebc5e",
    "utils_prng.c": "05cbee9e7c6393a56bd5a0fe2109223d2e14844fabe746c4986cc9e9478f6e01",
}
PINNED_OPT48_GF16_U64 = (
    "adb0b12e64bbbc3174266a3266dd0cbd2c790926cd3c1a94cb61cf42bb08d0c6"
)

TREES = (
    REF_ROOT,
    OPT_ROOT / "amd64",
    OPT_ROOT / "avx2",
    OPT_ROOT / "gfni",
    OPT_ROOT / "neon",
)
OPT_TREES = TREES[1:]
INSTANCES = (
    "Ip", "Is", "III", "V",
    "Ip_pkc", "Is_pkc", "III_pkc", "V_pkc",
    "Ip_pkc_skc", "Is_pkc_skc", "III_pkc_skc", "V_pkc_skc",
)

REF_SOURCES = (
    "aes128_4r_ffs.c",
    "blas_matrix.c",
    "blas_matrix_ref.c",
    "fips202.c",
    "ov.c",
    "ov_keypair.c",
    "ov_keypair_computation.c",
    "ov_publicmap.c",
    "parallel_matrix_op.c",
    "sign.c",
    "utils.c",
    "utils_hash.c",
    "utils_prng.c",
    "utils_randombytes.c",
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_prereqs(tmp: Path) -> tuple[bool, str]:
    if not shutil.which("gcc"):
        return False, "gcc not found"
    if not shutil.which("pdftotext"):
        return False, "pdftotext not found"
    if not SPEC_PDF.is_file():
        return False, f"missing {SPEC_PDF}"
    if not REF_ROOT.is_dir():
        return False, f"missing {REF_ROOT}"

    probe_lib = tmp / "prereq_lib.c"
    probe_lib.write_text("int target_fn(void) { return 1; }\n")
    probe_c = tmp / "prereq_probe.c"
    probe_c.write_text(
        "#include <openssl/evp.h>\n"
        "int target_fn(void);\n"
        "int __real_target_fn(void);\n"
        "int __wrap_target_fn(void) { return __real_target_fn() + 1; }\n"
        "int main(void) { return (EVP_shake256() != NULL && target_fn() == 2) ? 0 : 1; }\n"
    )
    probe_exe = tmp / "prereq_probe"
    r = subprocess.run(
        [
            "gcc", "-O1", str(probe_lib), str(probe_c), "-Wl,--wrap=target_fn",
            "-lcrypto", "-o", str(probe_exe),
        ],
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        return False, f"gcc/OpenSSL/--wrap probe failed: {r.stderr.strip()}"
    r2 = subprocess.run([str(probe_exe)], capture_output=True, text=True)
    if r2.returncode != 0:
        return False, "linker --wrap probe did not intercept symbol"
    return True, "ok"


def pdftotext_page(page: int) -> str:
    return subprocess.check_output(
        ["pdftotext", "-f", str(page), "-l", str(page), str(SPEC_PDF), "-"],
        text=True,
    )


def verify_spec_and_sources() -> dict:
    spec_hash = sha256(SPEC_PDF)
    p16 = pdftotext_page(16)
    p31 = pdftotext_page(31)
    p33 = pdftotext_page(33)
    p34 = pdftotext_page(34)

    spec_anchors = {
        "spec_sha256_match": spec_hash == PINNED_SPEC_SHA256,
        "p16_fig2_ctr_0_upto_255": (
            "UOV.Sign" in p16 and "for ctr = 0 upto 255" in p16
        ),
        "p31_s52_openssl_shake256_aes128": (
            "call the OpenSSL library when relating to" in p31
            and "shake256 and aes128" in p31
        ),
        "p33_p34_s53_cortex_a72_neon_bitsliced": (
            "5.3" in p33
            and "Arm Neon Implementation" in p33
            and "Raspberry Pi4b" in p34
            and "bitsliced implementation for 32-bit platforms" in p34
            and "Cortex-A72" in p34
        ),
    }

    all60_dirs = [t / inst for t in TREES for inst in INSTANCES]
    opt48_dirs = [t / inst for t in OPT_TREES for inst in INSTANCES]
    assert len(all60_dirs) == 60
    assert len(opt48_dirs) == 48

    pin_counts = {name: 0 for name in PINNED_ALL60}
    for d in all60_dirs:
        for name, expected in PINNED_ALL60.items():
            if sha256(d / name) == expected:
                pin_counts[name] += 1

    gf16_u64_opt_matches = sum(
        1 for d in opt48_dirs if sha256(d / "gf16_u64.h") == PINNED_OPT48_GF16_U64
    )
    gf16_u64_ref_absent = sum(
        1 for inst in INSTANCES if not (REF_ROOT / inst / "gf16_u64.h").exists()
    )

    # Line-level anchors in representative files
    ov_lines = (REF_ROOT / "Ip/ov.c").read_text().splitlines()
    sign_lines = (REF_ROOT / "Ip/sign.c").read_text().splitlines()
    prng_lines = (REF_ROOT / "Ip/utils_prng.c").read_text().splitlines()
    ovh_lines = (REF_ROOT / "Ip/ov.h").read_text().splitlines()
    squ_lines = (OPT_ROOT / "amd64/Ip/gf16_u64.h").read_text().splitlines()

    line_anchors = {
        "ov_c_line24_max_attempt_256": "#define MAX_ATTEMPT_VINEGAR  256" in ov_lines[23],
        "ov_c_lines124_126_preincrement": (
            "while ( MAX_ATTEMPT_VINEGAR > n_attempt )" in ov_lines[123]
            and "uint8_t ctr = n_attempt & 0xff;" in ov_lines[124]
            and "n_attempt++;" in ov_lines[125]
        ),
        "ov_c_lines171_173_off_by_one_check": (
            "if ( MAX_ATTEMPT_VINEGAR <= n_attempt )" in ov_lines[170]
            and "return -1;" in ov_lines[171]
        ),
        "ov_c_lines263_266_save_memory_call": (
            "#ifdef _SAVE_MEMORY_" in ov_lines[262]
            and "ov_publicmap_pkc( digest_ck, cpk, signature );" in ov_lines[264]
        ),
        "ov_h_line140_ov_publicmap_pkc_decl": (
            "void ov_publicmap_pkc( unsigned char *z, const cpk_t *pk, const unsigned char *w );"
            in ovh_lines[139]
        ),
        "sign_c_line74_unconditional_siglen": (
            "siglen[0] = OV_SIGNATUREBYTES;" in sign_lines[73]
        ),
        "sign_c_line91_unconditional_smlen": (
            "smlen[0] = mlen + OV_SIGNATUREBYTES;" in sign_lines[90]
        ),
        "utils_prng_c_lines115_145_neonbsaes": (
            "#elif defined(_UTILS_NEONBSAES_)" in prng_lines[114]
            and '#include "neon_aesffs.h"' in prng_lines[118]
            and "neon_aes128ctrx8_encrypt_ffs" in "\n".join(prng_lines[114:146])
        ),
        "gf16_u64_h_lines144_159_uint32_r64": (
            "static inline uint64_t gf256v_squ_u64( uint64_t a )" in squ_lines[143]
            and "uint32_t r64 = a & 0x0101010101010101ULL;" in squ_lines[145]
        ),
    }

    # Audit across all 60 directories (and full UOV-R3 tree for missing files)
    gf256v_squ_u64_defs = 0
    gf256v_squ_u64_callers = 0
    utils_prng_openssl_aes_hits = 0
    param_dir_evp_aes_hits = 0
    ov_publicmap_pkc_decls = 0
    ov_publicmap_pkc_calls = 0
    ov_publicmap_pkc_defs = 0
    neon_config_hardcoded_neonaes = 0

    for d in all60_dirs:
        prng_text = (d / "utils_prng.c").read_text() + "\n" + (d / "utils_prng.h").read_text()
        if any(tok in prng_text for tok in ("EVP_aes", "openssl/evp.h", "openssl/aes.h", "_UTILS_OPENSSL_")):
            utils_prng_openssl_aes_hits += 1

        for f in sorted(d.iterdir()):
            if not f.is_file() or f.suffix not in {".c", ".h"}:
                continue
            txt = f.read_text(errors="ignore")
            if "EVP_aes" in txt:
                param_dir_evp_aes_hits += 1
            for line in txt.splitlines():
                if "gf256v_squ_u64" in line:
                    if re.search(r"static\s+inline\s+uint64_t\s+gf256v_squ_u64\s*\(", line):
                        gf256v_squ_u64_defs += 1
                    else:
                        gf256v_squ_u64_callers += 1
                if "ov_publicmap_pkc" in line:
                    s = line.strip()
                    if s.startswith("#define ov_publicmap_pkc"):
                        continue
                    if s.startswith("void ov_publicmap_pkc") and s.endswith(";"):
                        ov_publicmap_pkc_decls += 1
                    elif s.startswith("void ov_publicmap_pkc") and "{" in s:
                        ov_publicmap_pkc_defs += 1
                    elif "ov_publicmap_pkc(" in s:
                        ov_publicmap_pkc_calls += 1

    for inst in INSTANCES:
        cfg_lines = (OPT_ROOT / "neon" / inst / "config.h").read_text().splitlines()
        if any(ln.strip() == "#define _UTILS_NEONAES_" for ln in cfg_lines[:70]):
            neon_config_hardcoded_neonaes += 1

    neon_aesffs_files = [
        str(p.relative_to(PKG))
        for p in sorted(PKG.rglob("*"))
        if "neon_aesffs" in p.name.lower()
    ]

    return {
        "spec_sha256": spec_hash,
        "spec_anchors": spec_anchors,
        "all60_pin_counts": pin_counts,
        "opt48_gf16_u64_matches": gf16_u64_opt_matches,
        "ref12_gf16_u64_absent": gf16_u64_ref_absent,
        "line_anchors": line_anchors,
        "audit": {
            "gf256v_squ_u64_defs_across_60_dirs": gf256v_squ_u64_defs,
            "gf256v_squ_u64_callers_across_60_dirs": gf256v_squ_u64_callers,
            "utils_prng_openssl_aes_hits_across_60_dirs": utils_prng_openssl_aes_hits,
            "param_dir_evp_aes_hits_across_60_dirs": param_dir_evp_aes_hits,
            "neon_aesffs_files_in_package": neon_aesffs_files,
            "neon_config_hardcoded_neonaes_dirs": neon_config_hardcoded_neonaes,
            "ov_publicmap_pkc_decls_across_60_dirs": ov_publicmap_pkc_decls,
            "ov_publicmap_pkc_calls_across_60_dirs": ov_publicmap_pkc_calls,
            "ov_publicmap_pkc_defs_across_60_dirs": ov_publicmap_pkc_defs,
        },
    }


RETRY_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "params.h"
#include "rng.h"

unsigned __real_GE_FN(uint8_t *a, uint8_t *c, unsigned len);
void __real_BS_FN(uint8_t *c, const uint8_t *a, unsigned len);

static int g_fail_before = 0;
static int g_ge_calls = 0;
static int g_real_ge_ret = -1;
static int g_bs_calls = 0;

unsigned __wrap_GE_FN(uint8_t *a, uint8_t *c, unsigned len) {
    int idx = g_ge_calls++;
    if (idx < g_fail_before) {
        return 0;
    }
    unsigned r = __real_GE_FN(a, c, len);
    g_real_ge_ret = (int)r;
    return r;
}

void __wrap_BS_FN(uint8_t *c, const uint8_t *a, unsigned len) {
    g_bs_calls++;
    __real_BS_FN(c, a, len);
}

static int run_case(
    const char *label,
    int fail_before,
    const uint8_t *pk,
    const uint8_t *sk,
    const uint8_t *msg,
    size_t mlen
) {
    uint8_t sig[CRYPTO_BYTES];
    uint8_t sm[64 + CRYPTO_BYTES];
    for (int salt_try = 0; salt_try < 32; salt_try++) {
        g_fail_before = fail_before;
        g_ge_calls = 0;
        g_real_ge_ret = -1;
        g_bs_calls = 0;
        memset(sig, 0xA5, sizeof(sig));
        unsigned long long siglen = 0xDEADBEEFULL;
        int r_sig = crypto_sign_signature(sig, &siglen, msg, mlen, sk);
        if (fail_before < 256 && g_real_ge_ret == 0) {
            continue;  /* rare natural singular matrix at target ctr; retry next salt */
        }
        int r_ver = crypto_sign_verify(sig, (r_sig == 0) ? siglen : CRYPTO_BYTES, msg, mlen, pk);
        int prefill_intact = 1;
        for (size_t i = 0; i < sizeof(sig); i++) {
            if (sig[i] != 0xA5) {
                prefill_intact = 0;
                break;
            }
        }

        /* Also exercise crypto_sign() on the same fail_before mode */
        int r_sm = 0;
        unsigned long long smlen = 0xCAFEBABEULL;
        int sm_ge_calls = 0;
        int sm_bs_calls = 0;
        int sm_real_ge = -1;
        for (int s2 = 0; s2 < 32; s2++) {
            g_fail_before = fail_before;
            g_ge_calls = 0;
            g_real_ge_ret = -1;
            g_bs_calls = 0;
            memset(sm, 0x5A, sizeof(sm));
            smlen = 0xCAFEBABEULL;
            r_sm = crypto_sign(sm, &smlen, msg, mlen, sk);
            if (fail_before < 256 && g_real_ge_ret == 0) {
                continue;
            }
            sm_ge_calls = g_ge_calls;
            sm_bs_calls = g_bs_calls;
            sm_real_ge = g_real_ge_ret;
            break;
        }
        printf(
            "{\"label\":\"%s\",\"fail_before\":%d,\"r_sig\":%d,\"siglen\":%llu,"
            "\"ov_sigbytes\":%d,\"ge_calls\":%d,\"real_ge_ret\":%d,\"bs_calls\":%d,"
            "\"r_ver\":%d,\"prefill_intact\":%d,"
            "\"r_sm\":%d,\"smlen\":%llu,\"expected_smlen\":%llu,"
            "\"sm_ge_calls\":%d,\"sm_real_ge_ret\":%d,\"sm_bs_calls\":%d}\n",
            label, fail_before, r_sig, siglen, (int)CRYPTO_BYTES,
            g_ge_calls, g_real_ge_ret, g_bs_calls, r_ver, prefill_intact,
            r_sm, smlen, (unsigned long long)(mlen + CRYPTO_BYTES),
            sm_ge_calls, sm_real_ge, sm_bs_calls
        );
        return 0;
    }
    fprintf(stderr, "failed to obtain invertible attempt for %s\n", label);
    return 1;
}

int main(void) {
    uint8_t seed[48];
    for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(i + 1);
    randombytes_init(seed, NULL, 256);

    uint8_t *pk = malloc(CRYPTO_PUBLICKEYBYTES);
    uint8_t *sk = malloc(CRYPTO_SECRETKEYBYTES);
    if (!pk || !sk) return 2;
    if (crypto_sign_keypair(pk, sk) != 0) return 3;

    const uint8_t msg[16] = "UOV-14 retry msg";
    if (run_case("ctr_254", 254, pk, sk, msg, sizeof(msg)) != 0) return 4;
    if (run_case("ctr_255", 255, pk, sk, msg, sizeof(msg)) != 0) return 5;
    if (run_case("exhaust_256", 256, pk, sk, msg, sizeof(msg)) != 0) return 6;

    free(pk);
    free(sk);
    return 0;
}
"""


SQU_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include "gf16_u64.h"

static uint8_t ref_gf256_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) r ^= a;
        uint8_t hi = a & 0x80;
        a <<= 1;
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return r;
}

static uint64_t ref_gf256v_squ_u64(uint64_t a) {
    uint64_t r = 0;
    for (int i = 0; i < 8; i++) {
        uint8_t b = (uint8_t)(a >> (8 * i));
        r |= ((uint64_t)ref_gf256_mul(b, b)) << (8 * i);
    }
    return r;
}

int main(void) {
    const uint64_t sample = 0x0203040506070809ULL;
    const uint64_t got = gf256v_squ_u64(sample);
    const uint64_t exp = ref_gf256v_squ_u64(sample);
    int lo_ok = 0;
    int hi_zero = 0;
    int hi_wrong = 0;
    int full_ok = 0;
    for (unsigned v = 0; v < 256; v++) {
        uint64_t x = (uint64_t)v * 0x0101010101010101ULL;
        uint64_t g = gf256v_squ_u64(x);
        uint64_t e = ref_gf256v_squ_u64(x);
        if ((uint32_t)g == (uint32_t)e) lo_ok++;
        if ((g >> 32) == 0) hi_zero++;
        if ((g >> 32) != (e >> 32)) hi_wrong++;
        if (g == e) full_ok++;
    }
    printf(
        "{\"sample\":\"0x%016llx\",\"got\":\"0x%016llx\",\"expected\":\"0x%016llx\","
        "\"got_hi32\":\"0x%08x\",\"expected_hi32\":\"0x%08x\","
        "\"lo_ok\":%d,\"hi_zero\":%d,\"hi_wrong\":%d,\"full_ok\":%d}\n",
        (unsigned long long)sample,
        (unsigned long long)got,
        (unsigned long long)exp,
        (unsigned)(got >> 32),
        (unsigned)(exp >> 32),
        lo_ok, hi_zero, hi_wrong, full_ok
    );
    return 0;
}
"""


def build_and_run_retry(tmp: Path, inst: str, repaired: bool) -> dict:
    if inst == "Ip":
        ge_fn = "pqov_uov_Ip_ref_gf256mat_gaussian_elim"
        bs_fn = "pqov_uov_Ip_ref_gf256mat_back_substitute"
    else:
        ge_fn = "pqov_uov_Is_ref_gf16mat_gaussian_elim"
        bs_fn = "pqov_uov_Is_ref_gf16mat_back_substitute"

    tag = f"{inst}_{'repaired' if repaired else 'unmodified'}"
    bdir = tmp / tag
    bdir.mkdir()
    src_dir = REF_ROOT / inst

    if repaired:
        work_src = bdir / "src"
        shutil.copytree(src_dir, work_src)
        ov_p = work_src / "ov.c"
        ov_txt = ov_p.read_text()
        old_loop = "    unsigned n_attempt = 0;\n    while ( MAX_ATTEMPT_VINEGAR > n_attempt ) {"
        new_loop = (
            "    unsigned n_attempt = 0;\n"
            "    unsigned solved = 0;\n"
            "    while ( MAX_ATTEMPT_VINEGAR > n_attempt ) {"
        )
        old_break = (
            "        break;\n"
            "    }\n"
            "    hash_final_digest( NULL, 0, &h_vinegar_copy);   // free\n"
            "    if ( MAX_ATTEMPT_VINEGAR <= n_attempt ) {"
        )
        new_break = (
            "        solved = 1;\n"
            "        break;\n"
            "    }\n"
            "    hash_final_digest( NULL, 0, &h_vinegar_copy);   // free\n"
            "    if ( !solved ) {"
        )
        assert old_loop in ov_txt and old_break in ov_txt
        ov_p.write_text(ov_txt.replace(old_loop, new_loop, 1).replace(old_break, new_break, 1))

        sign_p = work_src / "sign.c"
        sign_txt = sign_p.read_text()
        old_siglen = "    siglen[0] = OV_SIGNATUREBYTES;\n    return r;"
        new_siglen = "    siglen[0] = (0 == r) ? OV_SIGNATUREBYTES : 0;\n    return r;"
        old_smlen = "    memmove( sm, m, mlen );\n    smlen[0] = mlen + OV_SIGNATUREBYTES;"
        new_smlen = (
            "    if (0 == r) {\n"
            "        memmove( sm, m, mlen );\n"
            "        smlen[0] = mlen + OV_SIGNATUREBYTES;\n"
            "    } else {\n"
            "        smlen[0] = 0;\n"
            "    }"
        )
        assert old_siglen in sign_txt and old_smlen in sign_txt
        sign_p.write_text(sign_txt.replace(old_siglen, new_siglen, 1).replace(old_smlen, new_smlen, 1))
        compile_dir = work_src
    else:
        compile_dir = src_dir

    drv_c = bdir / "driver.c"
    drv_c.write_text(
        RETRY_DRIVER_C.replace("GE_FN", ge_fn).replace("BS_FN", bs_fn)
    )
    exe = bdir / "driver"
    cmd = [
        "gcc", "-O2", "-D_NIST_KAT_",
        f"-I{compile_dir}", f"-I{NISTKAT}",
        str(drv_c), str(NISTKAT / "rng.c"),
        *[str(compile_dir / s) for s in REF_SOURCES],
        f"-Wl,--wrap={ge_fn}",
        f"-Wl,--wrap={bs_fn}",
        "-lcrypto", "-o", str(exe),
    ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    out = subprocess.check_output([str(exe)], text=True)
    cases = {}
    for line in out.strip().splitlines():
        rec = json.loads(line)
        cases[rec["label"]] = rec
    return cases


def build_and_run_squ_test(tmp: Path) -> dict:
    amd64_ip = OPT_ROOT / "amd64/Ip"
    results = {}
    for repaired in (False, True):
        tag = "repaired" if repaired else "unmodified"
        bdir = tmp / f"squ_{tag}"
        bdir.mkdir()
        if repaired:
            inc = bdir / "inc"
            shutil.copytree(amd64_ip, inc)
            hdr = inc / "gf16_u64.h"
            txt = hdr.read_text()
            old = "    uint32_t r64 = a & 0x0101010101010101ULL;"
            new = "    uint64_t r64 = a & 0x0101010101010101ULL;"
            assert old in txt
            hdr.write_text(txt.replace(old, new, 1))
        else:
            inc = amd64_ip
        drv = bdir / "test_squ.c"
        drv.write_text(SQU_DRIVER_C)
        exe = bdir / "test_squ"
        subprocess.run(
            ["gcc", "-O2", f"-I{inc}", str(drv), "-o", str(exe)],
            check=True,
            capture_output=True,
            text=True,
        )
        out = subprocess.check_output([str(exe)], text=True).strip()
        results[tag] = json.loads(out)
    return results


def run_build_probes(tmp: Path) -> dict:
    # Probe 1: -D_UTILS_NEONBSAES_ fails due to absent neon_aesffs.h
    r_neon = subprocess.run(
        [
            "gcc", "-fsyntax-only", "-D_UTILS_NEONBSAES_",
            f"-I{REF_ROOT / 'Ip'}",
            str(REF_ROOT / "Ip/utils_prng.c"),
        ],
        capture_output=True,
        text=True,
    )

    # Probe 2: -D_SAVE_MEMORY_ on Ip_pkc fails at link time due to undefined ov_publicmap_pkc
    ip_pkc = REF_ROOT / "Ip_pkc"
    drv_sm = tmp / "probe_save_memory.c"
    drv_sm.write_text(
        '#include "api.h"\n'
        "int main(void) {\n"
        "    unsigned char m[1] = {0};\n"
        "    unsigned char s[CRYPTO_BYTES] = {0};\n"
        "    unsigned char pk[CRYPTO_PUBLICKEYBYTES] = {0};\n"
        "    return crypto_sign_verify(s, CRYPTO_BYTES, m, 1, pk);\n"
        "}\n"
    )
    r_sm = subprocess.run(
        [
            "gcc", "-O2", "-D_SAVE_MEMORY_",
            f"-I{ip_pkc}", str(drv_sm),
            *[str(ip_pkc / s) for s in REF_SOURCES],
            "-lcrypto", "-o", str(tmp / "probe_save_memory"),
        ],
        capture_output=True,
        text=True,
    )

    return {
        "neonbsaes_rc": r_neon.returncode,
        "neonbsaes_missing_header": "neon_aesffs.h: No such file or directory" in r_neon.stderr,
        "save_memory_rc": r_sm.returncode,
        "save_memory_undefined_ov_publicmap_pkc": (
            "undefined reference to" in r_sm.stderr
            and "ov_publicmap_pkc" in r_sm.stderr
        ),
    }


def honest_failure_probabilities() -> dict:
    # Exact probability a uniform random m x m matrix over GF(q) is singular:
    # p_sing = 1 - prod_{k=1..m} (1 - q^-k)
    out = {}
    for name, q, m in (("Is", 16, 64), ("Ip", 256, 45), ("III", 256, 72), ("V", 256, 96)):
        p_inv = 1.0
        for k in range(1, m + 1):
            p_inv *= 1.0 - (q ** -k)
        p_sing = 1.0 - p_inv
        log2_255 = 255.0 * math.log2(p_sing)
        log2_256 = 256.0 * math.log2(p_sing)
        out[name] = {
            "q": q,
            "m": m,
            "p_singular": p_sing,
            "log2_p_255_failures": round(log2_255, 2),
            "log2_p_256_failures": round(log2_256, 2),
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, help="Optional JSON output path")
    args = ap.parse_args()

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="uov14_") as td:
        tmp = Path(td)
        ok, reason = check_prereqs(tmp)
        if not ok:
            print(f"SKIP {CANDIDATE}: {reason}")
            return 77

        spec_src = verify_spec_and_sources()

        with ThreadPoolExecutor(max_workers=6) as pool:
            f_ip_unmod = pool.submit(build_and_run_retry, tmp, "Ip", False)
            f_is_unmod = pool.submit(build_and_run_retry, tmp, "Is", False)
            f_ip_rep = pool.submit(build_and_run_retry, tmp, "Ip", True)
            f_is_rep = pool.submit(build_and_run_retry, tmp, "Is", True)
            f_squ = pool.submit(build_and_run_squ_test, tmp)
            f_probes = pool.submit(run_build_probes, tmp)

            retry = {
                "Ip_unmodified": f_ip_unmod.result(),
                "Is_unmodified": f_is_unmod.result(),
                "Ip_repaired": f_ip_rep.result(),
                "Is_repaired": f_is_rep.result(),
            }
            squ = f_squ.result()
            probes = f_probes.result()

    probs = honest_failure_probabilities()

    def retry_unmod_ok(r: dict, sigbytes: int) -> bool:
        c254 = r["ctr_254"]
        c255 = r["ctr_255"]
        c256 = r["exhaust_256"]
        return (
            c254["r_sig"] == 0
            and c254["siglen"] == sigbytes
            and c254["ge_calls"] == 255
            and c254["real_ge_ret"] == 1
            and c254["bs_calls"] == 1
            and c254["r_ver"] == 0
            and c254["prefill_intact"] == 0
            and c255["r_sig"] == -1
            and c255["siglen"] == sigbytes
            and c255["ge_calls"] == 256
            and c255["real_ge_ret"] == 1
            and c255["bs_calls"] == 1
            and c255["r_ver"] == -1
            and c255["prefill_intact"] == 1
            and c255["r_sm"] == -1
            and c255["smlen"] == c255["expected_smlen"]
            and c256["r_sig"] == -1
            and c256["siglen"] == sigbytes
            and c256["ge_calls"] == 256
            and c256["bs_calls"] == 0
        )

    def retry_rep_ok(r: dict, sigbytes: int) -> bool:
        c255 = r["ctr_255"]
        c256 = r["exhaust_256"]
        return (
            c255["r_sig"] == 0
            and c255["siglen"] == sigbytes
            and c255["ge_calls"] == 256
            and c255["real_ge_ret"] == 1
            and c255["bs_calls"] == 1
            and c255["r_ver"] == 0
            and c255["prefill_intact"] == 0
            and c255["r_sm"] == 0
            and c256["r_sig"] == -1
            and c256["siglen"] == 0
            and c256["ge_calls"] == 256
            and c256["bs_calls"] == 0
            and c256["r_sm"] == -1
            and c256["smlen"] == 0
        )

    audit = spec_src["audit"]
    checks = {
        "spec_sha256_and_pdftotext_anchors": all(spec_src["spec_anchors"].values()),
        "all60_sources_pinned": all(v == 60 for v in spec_src["all60_pin_counts"].values()),
        "opt48_gf16_u64_pinned_and_ref12_absent": (
            spec_src["opt48_gf16_u64_matches"] == 48
            and spec_src["ref12_gf16_u64_absent"] == 12
        ),
        "source_line_anchors": all(spec_src["line_anchors"].values()),
        "retry_ctr255_discard_and_siglen_write_Ip": retry_unmod_ok(retry["Ip_unmodified"], 135),
        "retry_ctr255_discard_and_siglen_write_Is": retry_unmod_ok(retry["Is_unmodified"], 96),
        "retry_repaired_control_accepts_ctr255_Ip": retry_rep_ok(retry["Ip_repaired"], 135),
        "retry_repaired_control_accepts_ctr255_Is": retry_rep_ok(retry["Is_repaired"], 96),
        "gf256v_squ_u64_truncates_upper_4_bytes_and_is_dead_code": (
            squ["unmodified"]["got"] == "0x0000000014154041"
            and squ["unmodified"]["expected"] == "0x0405101114154041"
            and squ["unmodified"]["got_hi32"] == "0x00000000"
            and squ["unmodified"]["lo_ok"] == 256
            and squ["unmodified"]["hi_zero"] == 256
            and squ["unmodified"]["hi_wrong"] == 255
            and audit["gf256v_squ_u64_defs_across_60_dirs"] == 48
            and audit["gf256v_squ_u64_callers_across_60_dirs"] == 0
        ),
        "gf256v_squ_u64_repaired_control": (
            squ["repaired"]["got"] == "0x0405101114154041"
            and squ["repaired"]["lo_ok"] == 256
            and squ["repaired"]["hi_wrong"] == 0
            and squ["repaired"]["full_ok"] == 256
        ),
        "s52_zero_openssl_aes_calls_in_utils_prng": (
            audit["utils_prng_openssl_aes_hits_across_60_dirs"] == 0
            and audit["param_dir_evp_aes_hits_across_60_dirs"] == 0
        ),
        "s53_neon_aesffs_absent_and_probe_fails": (
            audit["neon_aesffs_files_in_package"] == []
            and audit["neon_config_hardcoded_neonaes_dirs"] == 12
            and probes["neonbsaes_rc"] != 0
            and probes["neonbsaes_missing_header"]
        ),
        "ov_publicmap_pkc_undefined_under_save_memory": (
            audit["ov_publicmap_pkc_decls_across_60_dirs"] == 60
            and audit["ov_publicmap_pkc_calls_across_60_dirs"] == 60
            and audit["ov_publicmap_pkc_defs_across_60_dirs"] == 0
            and probes["save_memory_rc"] != 0
            and probes["save_memory_undefined_ov_publicmap_pkc"]
        ),
    }

    elapsed = round(time.perf_counter() - t0, 2)
    report = {
        "finding": CANDIDATE,
        "elapsed_s": elapsed,
        "spec_and_sources": spec_src,
        "retry_witness": retry,
        "gf256v_squ_u64": squ,
        "build_probes": probes,
        "honest_failure_probabilities": probs,
        "checks": checks,
        "status": "PASS" if all(checks.values()) else "FAIL",
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    print(
        f"PASS {CANDIDATE} ({elapsed:.2f}s)"
        if all(checks.values())
        else f"FAIL {CANDIDATE}: {[k for k, v in checks.items() if not v]}"
    )
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
