#!/usr/bin/env python3
"""UOV-9: default OpenSSL backend ignores XOF and RNG failures, crashing or using uninitialized buffers.

In all 60 implementation directories of UOV-R3, ``config.h`` enables
``#define _UTILS_OPENSSL_`` by default.  In that default configuration:

- ``utils_hash.c:15-48`` wraps ``EVP_MD_CTX_new``, ``EVP_DigestInit_ex``,
  ``EVP_DigestUpdate``, ``EVP_MD_CTX_copy``, and ``EVP_DigestFinalXOF``,
  returning ``-1`` on error while leaving ``ctx->x == NULL`` when
  ``EVP_MD_CTX_new`` fails; every caller in ``ov_keypair.c`` and ``ov.c``
  discards the return status;
- ``utils_randombytes.c:29-31`` calls ``RAND_bytes(x, xlen);`` and discards its
  return value.

This script checks all 60 directories, compiles unmodified
``Reference_Implementation/Ip`` and ``Reference_Implementation/Ip_pkc_skc`` in
their default ``_UTILS_OPENSSL_`` configuration with ``-Wl,--wrap=EVP_MD_CTX_new``
``-Wl,--wrap=EVP_DigestInit_ex`` ``-Wl,--wrap=EVP_MD_CTX_copy``
``-Wl,--wrap=RAND_bytes``, and verifies each failure mode and two controls
(status-checking OpenSSL copy and bundled ``fips202.c`` SHAKE256 copy) in
isolated child processes.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (no C compiler, OpenSSL dev files, or linker --wrap).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEME = ROOT / "UOV"
BASE = SCHEME / "submission/UOV-R3"
REF = BASE / "Reference_Implementation"

TREES = (
    REF,
    BASE / "Optimized_Implementation/amd64",
    BASE / "Optimized_Implementation/avx2",
    BASE / "Optimized_Implementation/gfni",
    BASE / "Optimized_Implementation/neon",
)
VARIANTS = (
    "Ip", "Is", "III", "V",
    "Ip_pkc", "Is_pkc", "III_pkc", "V_pkc",
    "Ip_pkc_skc", "Is_pkc_skc", "III_pkc_skc", "V_pkc_skc",
)
PINNED_ALL60 = {
    "utils_hash.c": "46a1b51909cff96ccb53dceacc1a78f6a3110e03aeb8598f0a19298970b61437",
    "utils_hash.h": "c04229eb22c991a4386e2e31dd0dc944b56855f80a8f0c1077e9df131eb0c026",
    "utils_randombytes.c": "0621d14d6eefd34e1d11f7071d4b288e8bc0c2244c46247dff1b116f71801f21",
    "fips202.c": "fae4dacfd3ede82d404f037ccd97b2aaaec379bf611bc112666a4c74ba82ca40",
    "ov.c": "863e59ecf3838fa8643c3a65e0bfa8cb86eeefaec7a31f1260767b2a7444affc",
    "ov_keypair.c": "3dc87864782255a148d60251ea4776c339f66d33772060da40faf8cbb6a4fb46",
    "sign.c": "a17c11cb832d875a050fad444387ce486a5c2b354c54ea7fe687515e0d7ebc5e",
}
PINNED_CONFIG_HASHES = {
    "13a25341aba10995315db3843c7beca916f2c53d3bba388351e6d685a73ad773",
    "36b8a4814152cf29aea44d1a9395dce6569b19b63b61230bd7a13c99d3cfd6d8",
    "3e78b48229f000ff753a8d4d745d4a7241c260c6eca1c551bfca6c9fedd9195f",
    "8808f91a5e627d694f5cb69c8edcdd72a4324791b4cdca0cab90aa470769cfe1",
    "c07bc897135214a8fdd9aa8a1bc2eeadf5000ae9f1bc8cee06fd44f02afbc8cb",
    "ca85a22d8029314ae8e5802802c05c3b6fe2a3224c9b3c17d737f361affcdffb",
    "d8fe5704694e542e96e6cb38f705503624674f068de1a0df6cfe52e75d0615b0",
}
SOURCES = (
    "parallel_matrix_op.c",
    "blas_matrix_ref.c",
    "fips202.c",
    "blas_matrix.c",
    "sign.c",
    "ov_keypair.c",
    "utils_prng.c",
    "ov_keypair_computation.c",
    "ov_publicmap.c",
    "utils_hash.c",
    "utils_randombytes.c",
    "aes128_4r_ffs.c",
    "utils.c",
    "ov.c",
)

DRIVER_C = r"""
#define _GNU_SOURCE
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "params.h"

extern EVP_MD_CTX *__real_EVP_MD_CTX_new(void);
extern int __real_EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl);
extern int __real_EVP_MD_CTX_copy(EVP_MD_CTX *out, const EVP_MD_CTX *in);
extern int __real_RAND_bytes(unsigned char *buf, int num);

static int g_fail_new = 0;
static int g_fail_init = 0;
static int g_fail_copy = 0;
static int g_fail_rand = 0;
static size_t g_evp_new_calls = 0;
static uint32_t g_rng_ctr = 0;

EVP_MD_CTX *__wrap_EVP_MD_CTX_new(void) {
    g_evp_new_calls++;
    if (g_fail_new) return NULL;
    return __real_EVP_MD_CTX_new();
}

int __wrap_EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl) {
    if (g_fail_init) return 0;
    return __real_EVP_DigestInit_ex(ctx, type, impl);
}

int __wrap_EVP_MD_CTX_copy(EVP_MD_CTX *out, const EVP_MD_CTX *in) {
    if (g_fail_copy) return 0;
    return __real_EVP_MD_CTX_copy(out, in);
}

int __wrap_RAND_bytes(unsigned char *buf, int num) {
    if (g_fail_rand) return 0;
    for (int i = 0; i < num; i++) {
        uint32_t x = ++g_rng_ctr;
        buf[i] = (unsigned char)((x * 73u + 0x41u) ^ (x >> 8));
    }
    return 1;
}

__attribute__((noinline))
static void scrub_stack(uint8_t fill) {
    volatile uint8_t pad[16384];
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = fill;
}

static void hex_out(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "healthy";
    uint8_t stack_fill = (argc > 2 && strcmp(argv[2], "fill2") == 0) ? 0xA2 : 0x5D;

    unsigned char *pk = calloc(1, CRYPTO_PUBLICKEYBYTES);
    unsigned char *sk = calloc(1, CRYPTO_SECRETKEYBYTES);
    const unsigned char msg[] = "UOV-9 OpenSSL fault-handling check";
    unsigned long long mlen = sizeof(msg) - 1;
    unsigned char *sm = calloc(1, mlen + CRYPTO_BYTES);
    unsigned char *opened = calloc(1, mlen + CRYPTO_BYTES);
    unsigned long long smlen = 0, outlen = 0;
    if (!pk || !sk || !sm || !opened) return 2;

    if (strcmp(mode, "healthy") == 0) {
        int r_kp = crypto_sign_keypair(pk, sk);
        int r_sg = (r_kp == 0) ? crypto_sign(sm, &smlen, msg, mlen, sk) : -99;
        int r_op = (r_sg == 0) ? crypto_sign_open(opened, &outlen, sm, smlen, pk) : -99;
        printf("{\"mode\":\"healthy\",\"r_kp\":%d,\"r_sg\":%d,\"r_op\":%d,\"evp_new_calls\":%zu,\"pk_prefix\":\"",
               r_kp, r_sg, r_op, g_evp_new_calls);
        hex_out(pk, 32);
        printf("\",\"sig_prefix\":\"");
        hex_out(sm + mlen, 32);
        printf("\"}\n");
        return 0;
    }

    if (strcmp(mode, "new_null_keygen") == 0) {
        g_fail_new = 1;
        int r_kp = crypto_sign_keypair(pk, sk);
        printf("{\"mode\":\"new_null_keygen\",\"r_kp\":%d}\n", r_kp);
        return 0;
    }

    if (strcmp(mode, "new_null_sign") == 0) {
        if (crypto_sign_keypair(pk, sk) != 0) return 3;
        g_fail_new = 1;
        int r_sg = crypto_sign(sm, &smlen, msg, mlen, sk);
        printf("{\"mode\":\"new_null_sign\",\"r_sg\":%d}\n", r_sg);
        return 0;
    }

    if (strcmp(mode, "new_null_open") == 0) {
        if (crypto_sign_keypair(pk, sk) != 0) return 3;
        if (crypto_sign(sm, &smlen, msg, mlen, sk) != 0) return 4;
        g_fail_new = 1;
        int r_op = crypto_sign_open(opened, &outlen, sm, smlen, pk);
        printf("{\"mode\":\"new_null_open\",\"r_op\":%d}\n", r_op);
        return 0;
    }

    if (strcmp(mode, "init_fail_keygen") == 0) {
        g_fail_init = 1;
        scrub_stack(stack_fill);
        int r_kp = crypto_sign_keypair(pk, sk);
        g_fail_init = 0;
        int r_sg = (r_kp == 0) ? crypto_sign(sm, &smlen, msg, mlen, sk) : -99;
        int r_op = (r_sg == 0) ? crypto_sign_open(opened, &outlen, sm, smlen, pk) : -99;
        printf("{\"mode\":\"init_fail_keygen\",\"r_kp\":%d,\"r_sg\":%d,\"r_op\":%d,\"pk_prefix\":\"",
               r_kp, r_sg, r_op);
        hex_out(pk, 32);
        printf("\"}\n");
        return 0;
    }

    if (strcmp(mode, "init_fail_sign") == 0) {
        if (crypto_sign_keypair(pk, sk) != 0) return 3;
        g_fail_init = 1;
        scrub_stack(stack_fill);
        int r_sg = crypto_sign(sm, &smlen, msg, mlen, sk);
        g_fail_init = 0;
        int r_op = (r_sg == 0) ? crypto_sign_open(opened, &outlen, sm, smlen, pk) : -99;
        printf("{\"mode\":\"init_fail_sign\",\"r_sg\":%d,\"r_op\":%d}\n", r_sg, r_op);
        return 0;
    }

    if (strcmp(mode, "copy_fail_sign") == 0) {
        if (crypto_sign_keypair(pk, sk) != 0) return 3;
        g_fail_copy = 1;
        scrub_stack(stack_fill);
        int r_sg = crypto_sign(sm, &smlen, msg, mlen, sk);
        g_fail_copy = 0;
        int r_op = (r_sg == 0) ? crypto_sign_open(opened, &outlen, sm, smlen, pk) : -99;
        printf("{\"mode\":\"copy_fail_sign\",\"r_sg\":%d,\"r_op\":%d,\"sig_prefix\":\"", r_sg, r_op);
        hex_out(sm + mlen, 32);
        printf("\"}\n");
        return 0;
    }

    if (strcmp(mode, "rand_fail_keygen") == 0) {
        g_fail_rand = 1;
        scrub_stack(stack_fill);
        int r_kp = crypto_sign_keypair(pk, sk);
        g_fail_rand = 0;
        printf("{\"mode\":\"rand_fail_keygen\",\"r_kp\":%d,\"pk_prefix\":\"", r_kp);
        hex_out(pk, 32);
        printf("\",\"sk_prefix\":\"");
        hex_out(sk, 32);
        printf("\"}\n");
        return 0;
    }

    return 9;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_sources() -> dict:
    dirs = [tree / var for tree in TREES for var in VARIANTS]
    all_exist = len(dirs) == 60 and all(d.is_dir() for d in dirs)
    pinned_ok = True
    for fname, expected in PINNED_ALL60.items():
        for d in dirs:
            if sha256_file(d / fname) != expected:
                pinned_ok = False
                break
    cfg_hashes = {sha256_file(d / "config.h") for d in dirs}
    default_openssl_all_60 = all(
        "#define _UTILS_OPENSSL_" in (d / "config.h").read_text() for d in dirs
    )
    return {
        "directory_count": len(dirs),
        "all_60_exist": all_exist,
        "pinned_hashes_match_all_60": pinned_ok and cfg_hashes == PINNED_CONFIG_HASHES,
        "default_openssl_in_all_60": default_openssl_all_60,
    }


def apply_status_check_patch(vdir: Path) -> None:
    """Propagate RAND_bytes and hash_* failures cleanly with -1 returns."""
    uh = vdir / "utils_hash.c"
    uh_txt = uh.read_text()
    uh_txt = uh_txt.replace(
        "    return (ok) ? 0 : -1;\n}",
        "    if (!ok) { EVP_MD_CTX_free(ctx->x); ctx->x = NULL; return -1; }\n    return 0;\n}",
        1,
    ).replace(
        "    int ok = EVP_MD_CTX_copy(nctx->x, octx->x);\n    return (ok) ? 0 : -1;",
        "    int ok = (octx->x != NULL) && EVP_MD_CTX_copy(nctx->x, octx->x);\n"
        "    if (!ok) { EVP_MD_CTX_free(nctx->x); nctx->x = NULL; return -1; }\n    return 0;",
        1,
    ).replace(
        "int hash_update( hash_ctx *ctx, const unsigned char *mesg, size_t mlen ) {\n"
        "    int ok = EVP_DigestUpdate(ctx->x, mesg, mlen);",
        "int hash_update( hash_ctx *ctx, const unsigned char *mesg, size_t mlen ) {\n"
        "    if (!ctx->x) return -1;\n    int ok = EVP_DigestUpdate(ctx->x, mesg, mlen);",
        1,
    ).replace(
        "int hash_final_digest( unsigned char *out, size_t outlen, hash_ctx *ctx ) {\n"
        "    int ok = EVP_DigestFinalXOF(ctx->x, out, outlen);",
        "int hash_final_digest( unsigned char *out, size_t outlen, hash_ctx *ctx ) {\n"
        "    if (!ctx->x) return -1;\n    int ok = EVP_DigestFinalXOF(ctx->x, out, outlen);",
        1,
    )
    uh.write_text(uh_txt)

    # Add randombytes_checked helper
    urh = vdir / "utils_randombytes.h"
    urh.write_text(
        urh.read_text().replace(
            "void randombytes(unsigned char *x, unsigned long long xlen);",
            "void randombytes(unsigned char *x, unsigned long long xlen);\n"
            "int randombytes_checked(unsigned char *x, unsigned long long xlen);",
            1,
        )
    )
    urc = vdir / "utils_randombytes.c"
    urc.write_text(
        urc.read_text().replace(
            "void randombytes(unsigned char *x, unsigned long long xlen) {\n    RAND_bytes(x, xlen);\n}",
            "int randombytes_checked(unsigned char *x, unsigned long long xlen) {\n"
            "    return (RAND_bytes(x, (int)xlen) == 1) ? 0 : -1;\n}\n"
            "void randombytes(unsigned char *x, unsigned long long xlen) {\n    RAND_bytes(x, (int)xlen);\n}",
            1,
        )
    )

    sc = vdir / "sign.c"
    sc.write_text(
        sc.read_text().replace(
            "    randombytes( sk_seed, LEN_SKSEED );",
            "    if (randombytes_checked( sk_seed, LEN_SKSEED ) != 0) return -1;",
            1,
        )
    )

    ok = vdir / "ov_keypair.c"
    ok_txt = ok.read_text()
    old_block = (
        "    hash_ctx hctx;\n"
        "    hash_init(&hctx);\n"
        "    hash_update(&hctx, sk_seed, LEN_SKSEED );\n"
        "    hash_final_digest( buf, sizeof(buf), &hctx );"
    )
    assert ok_txt.count(old_block) == 3  # generate_keypair, derive_sk_from_seed, generate_keypair_pkc
    new_block = (
        "    hash_ctx hctx;\n"
        "    if (hash_init(&hctx) != 0) return -1;\n"
        "    if (hash_update(&hctx, sk_seed, LEN_SKSEED ) != 0) { hash_final_digest(buf, 0, &hctx); return -1; }\n"
        "    if (hash_final_digest( buf, sizeof(buf), &hctx ) != 0) return -1;"
    )
    ok_txt = ok_txt.replace(old_block, new_block)
    # derive_sk_from_seed returns int instead of void
    ok_txt = ok_txt.replace(
        "static\nvoid derive_sk_from_seed( sk_t *sk, const unsigned char *sk_seed ) {",
        "static\nint derive_sk_from_seed( sk_t *sk, const unsigned char *sk_seed ) {",
        1,
    ).replace(
        "    prng_release_publicinputs(&prng1);\n}",
        "    prng_release_publicinputs(&prng1);\n    return 0;\n}",
        1,
    ).replace(
        "    derive_sk_from_seed( sk, sk_seed );\n    return 0;",
        "    return derive_sk_from_seed( sk, sk_seed );",
        1,
    ).replace(
        "    derive_sk_from_seed( sk, sk_seed );\n    // calcuate",
        "    if (derive_sk_from_seed( sk, sk_seed ) != 0) return -1;\n    // calcuate",
        1,
    )
    ok.write_text(ok_txt)

    ov = vdir / "ov.c"
    ov_txt = ov.read_text()
    ov_txt = ov_txt.replace(
        "    randombytes( salt, _SALT_BYTE );",
        "    if (randombytes_checked( salt, _SALT_BYTE ) != 0) return -1;",
        1,
    ).replace(
        "    hash_init  (&h_m_salt_secret);\n"
        "    hash_update(&h_m_salt_secret, message, mlen);\n"
        "    hash_update(&h_m_salt_secret, salt, _SALT_BYTE);\n"
        "    hash_ctx_copy(&h_vinegar_copy, &h_m_salt_secret);\n"
        "    hash_final_digest( y, _PUB_M_BYTE, &h_m_salt_secret);    // H(M||salt)\n\n"
        "    hash_update(&h_vinegar_copy, sk->sk_seed, LEN_SKSEED );   // H(M||salt||sk_seed ...",
        "    if (hash_init(&h_m_salt_secret) != 0) return -1;\n"
        "    if (hash_update(&h_m_salt_secret, message, mlen) != 0 ||\n"
        "        hash_update(&h_m_salt_secret, salt, _SALT_BYTE) != 0) {\n"
        "        hash_final_digest(y, 0, &h_m_salt_secret); return -1;\n    }\n"
        "    if (hash_ctx_copy(&h_vinegar_copy, &h_m_salt_secret) != 0) {\n"
        "        hash_final_digest(y, 0, &h_m_salt_secret); return -1;\n    }\n"
        "    if (hash_final_digest( y, _PUB_M_BYTE, &h_m_salt_secret) != 0) {\n"
        "        hash_final_digest(NULL, 0, &h_vinegar_copy); return -1;\n    }\n"
        "    if (hash_update(&h_vinegar_copy, sk->sk_seed, LEN_SKSEED ) != 0) {\n"
        "        hash_final_digest(NULL, 0, &h_vinegar_copy); return -1;\n    }",
        1,
    ).replace(
        "        hash_ctx h_vinegar;\n"
        "        hash_ctx_copy(&h_vinegar, &h_vinegar_copy);\n"
        "        hash_update(&h_vinegar, &ctr, 1 );                  // H(M||salt||sk_seed||ctr ...\n"
        "        hash_final_digest( vinegar, _V_BYTE, &h_vinegar);   // H(M||salt||sk_seed||ctr)",
        "        hash_ctx h_vinegar;\n"
        "        if (hash_ctx_copy(&h_vinegar, &h_vinegar_copy) != 0) {\n"
        "            hash_final_digest(NULL, 0, &h_vinegar_copy); return -1;\n        }\n"
        "        if (hash_update(&h_vinegar, &ctr, 1 ) != 0 ||\n"
        "            hash_final_digest( vinegar, _V_BYTE, &h_vinegar) != 0) {\n"
        "            if (h_vinegar.x) hash_final_digest(NULL, 0, &h_vinegar);\n"
        "            hash_final_digest(NULL, 0, &h_vinegar_copy); return -1;\n        }",
        1,
    ).replace(
        "    hash_init(&hctx);\n"
        "    hash_update(&hctx, message, mlen);\n"
        "    hash_update(&hctx, salt, _SALT_BYTE);\n"
        "    hash_final_digest(correct, _PUB_M_BYTE, &hctx);  // H( message || salt )",
        "    if (hash_init(&hctx) != 0) return -1;\n"
        "    if (hash_update(&hctx, message, mlen) != 0 ||\n"
        "        hash_update(&hctx, salt, _SALT_BYTE) != 0) {\n"
        "        hash_final_digest(correct, 0, &hctx); return -1;\n    }\n"
        "    if (hash_final_digest(correct, _PUB_M_BYTE, &hctx) != 0) return -1;",
        1,
    ).replace(
        "    expand_sk_implicit_s( sk, csk->sk_seed );",
        "    if (expand_sk_implicit_s( sk, csk->sk_seed ) != 0) { ov_free(sk, sizeof(sk_t)); return -1; }",
        1,
    )
    ov.write_text(ov_txt)


def apply_fips202_patch(vdir: Path) -> None:
    """Disable _UTILS_OPENSSL_ in config.h so utils_hash.c uses bundled fips202.c,
    while keeping RAND_bytes in utils_randombytes.c for identical test entropy."""
    cfg = vdir / "config.h"
    cfg.write_text(cfg.read_text().replace("#define _UTILS_OPENSSL_", "//#define _UTILS_OPENSSL_", 1))
    urc = vdir / "utils_randombytes.c"
    urc.write_text(
        urc.read_text().replace(
            "#elif defined(_UTILS_OPENSSL_)",
            "#elif 1 /* keep RAND_bytes for identical RNG stream */",
            1,
        )
    )


def compile_target(cc: str, work: Path, variant: str, tag: str) -> Path:
    vdir = work / f"{variant}_{tag}"
    shutil.copytree(REF / variant, vdir)
    if tag == "checked":
        apply_status_check_patch(vdir)
    elif tag == "fips202":
        apply_fips202_patch(vdir)
    driver = work / f"driver_{variant}_{tag}.c"
    driver.write_text(DRIVER_C)
    exe = work / f"exe_{variant}_{tag}"
    cmd = [
        cc,
        "-O2",
        "-std=gnu99",
        f"-I{vdir}",
        *[str(vdir / s) for s in SOURCES],
        str(driver),
        "-Wl,--wrap=EVP_MD_CTX_new",
        "-Wl,--wrap=EVP_DigestInit_ex",
        "-Wl,--wrap=EVP_MD_CTX_copy",
        "-Wl,--wrap=RAND_bytes",
        "-lcrypto",
        "-o",
        str(exe),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"compile {variant}_{tag} failed:\n{res.stderr}")
    return exe


def run_mode(exe: Path, mode: str, fill: str = "fill1") -> dict:
    proc = subprocess.run([str(exe), mode, fill], capture_output=True, text=True, timeout=15)
    if proc.returncode < 0:
        sig_num = -proc.returncode
        return {"killed_by_signal": sig_num, "signal_name": signal.Signals(sig_num).name}
    if proc.returncode != 0:
        return {"exit_code": proc.returncode, "stderr": proc.stderr}
    return {"exit_code": 0, **json.loads(proc.stdout.strip())}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional JSON output path")
    args = parser.parse_args()

    cc = shutil.which(os.environ.get("CC", "cc")) or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        print("SKIP UOV-9: no C compiler found", file=sys.stderr)
        return 77

    src_checks = check_sources()

    with tempfile.TemporaryDirectory(prefix="uov9-") as tmp:
        work = Path(tmp)
        probe_c = work / "probe.c"
        probe_c.write_text(
            "#include <openssl/evp.h>\n#include <openssl/rand.h>\n"
            "extern EVP_MD_CTX *__real_EVP_MD_CTX_new(void);\n"
            "EVP_MD_CTX *__wrap_EVP_MD_CTX_new(void){return __real_EVP_MD_CTX_new();}\n"
            "int main(void){EVP_MD_CTX *c=EVP_MD_CTX_new();EVP_MD_CTX_free(c);return 0;}\n"
        )
        probe = subprocess.run(
            [cc, str(probe_c), "-Wl,--wrap=EVP_MD_CTX_new", "-lcrypto", "-o", str(work / "probe")],
            capture_output=True,
            text=True,
        )
        if probe.returncode != 0:
            print(f"SKIP UOV-9: OpenSSL or linker --wrap unavailable: {probe.stderr.strip()}", file=sys.stderr)
            return 77

        targets = [
            ("Ip", "unmod"),
            ("Ip_pkc_skc", "unmod"),
            ("Ip", "checked"),
            ("Ip_pkc_skc", "checked"),
            ("Ip", "fips202"),
        ]
        with ThreadPoolExecutor(max_workers=5) as pool:
            exes = dict(
                zip(
                    targets,
                    pool.map(lambda t: compile_target(cc, work, t[0], t[1]), targets),
                )
            )

        ip_u = exes[("Ip", "unmod")]
        skc_u = exes[("Ip_pkc_skc", "unmod")]
        ip_c = exes[("Ip", "checked")]
        skc_c = exes[("Ip_pkc_skc", "checked")]
        ip_f = exes[("Ip", "fips202")]

        results = {
            "healthy_ip": run_mode(ip_u, "healthy"),
            "healthy_skc": run_mode(skc_u, "healthy"),
            "new_null_keygen": run_mode(ip_u, "new_null_keygen"),
            "new_null_sign": run_mode(ip_u, "new_null_sign"),
            "new_null_open": run_mode(ip_u, "new_null_open"),
            "init_fail_keygen_skc": run_mode(skc_u, "init_fail_keygen", "fill1"),
            "init_fail_keygen_ip_fill1": run_mode(ip_u, "init_fail_keygen", "fill1"),
            "init_fail_keygen_ip_fill2": run_mode(ip_u, "init_fail_keygen", "fill2"),
            "init_fail_sign_ip": run_mode(ip_u, "init_fail_sign", "fill1"),
            "copy_fail_sign_ip_fill1": run_mode(ip_u, "copy_fail_sign", "fill1"),
            "copy_fail_sign_ip_fill2": run_mode(ip_u, "copy_fail_sign", "fill2"),
            "rand_fail_keygen_ip_fill1": run_mode(ip_u, "rand_fail_keygen", "fill1"),
            "rand_fail_keygen_ip_fill2": run_mode(ip_u, "rand_fail_keygen", "fill2"),
            "checked_healthy_ip": run_mode(ip_c, "healthy"),
            "checked_healthy_skc": run_mode(skc_c, "healthy"),
            "checked_new_null_keygen": run_mode(ip_c, "new_null_keygen"),
            "checked_new_null_sign": run_mode(ip_c, "new_null_sign"),
            "checked_new_null_open": run_mode(ip_c, "new_null_open"),
            "checked_init_fail_keygen_skc": run_mode(skc_c, "init_fail_keygen"),
            "checked_init_fail_sign_ip": run_mode(ip_c, "init_fail_sign"),
            "checked_copy_fail_sign_ip": run_mode(ip_c, "copy_fail_sign"),
            "checked_rand_fail_keygen_ip": run_mode(ip_c, "rand_fail_keygen"),
            "fips202_healthy_ip": run_mode(ip_f, "healthy"),
            "fips202_under_evp_new_null": run_mode(ip_f, "new_null_keygen"),
            "fips202_under_evp_init_fail": run_mode(ip_f, "init_fail_sign"),
        }

    checks = {
        "all_60_dirs_checked": (
            src_checks["all_60_exist"]
            and src_checks["pinned_hashes_match_all_60"]
            and src_checks["default_openssl_in_all_60"]
        ),
        "healthy_control_passes": (
            results["healthy_ip"].get("r_kp") == 0
            and results["healthy_ip"].get("r_sg") == 0
            and results["healthy_ip"].get("r_op") == 0
            and results["healthy_ip"].get("evp_new_calls", 0) > 0
            and results["healthy_skc"].get("r_kp") == 0
            and results["healthy_skc"].get("r_sg") == 0
            and results["healthy_skc"].get("r_op") == 0
        ),
        "evp_new_null_segfaults_keygen_sign_open": (
            results["new_null_keygen"].get("killed_by_signal") == signal.SIGSEGV
            and results["new_null_sign"].get("killed_by_signal") == signal.SIGSEGV
            and results["new_null_open"].get("killed_by_signal") == signal.SIGSEGV
        ),
        "evp_init_fail_keygen_returns_0_inconsistent_or_stack_dependent": (
            results["init_fail_keygen_skc"].get("r_kp") == 0
            and results["init_fail_keygen_skc"].get("r_sg") == 0
            and results["init_fail_keygen_skc"].get("r_op") == -1
            and results["init_fail_keygen_ip_fill1"].get("r_kp") == 0
            and results["init_fail_keygen_ip_fill2"].get("r_kp") == 0
            and results["init_fail_keygen_ip_fill1"].get("pk_prefix")
            != results["init_fail_keygen_ip_fill2"].get("pk_prefix")
        ),
        "evp_init_and_copy_fail_sign_return_0_with_uninitialized_stack": (
            results["init_fail_sign_ip"].get("r_sg") == 0
            and results["init_fail_sign_ip"].get("r_op") == -1
            and results["copy_fail_sign_ip_fill1"].get("r_sg") == 0
            and results["copy_fail_sign_ip_fill2"].get("r_sg") == 0
            and results["copy_fail_sign_ip_fill1"].get("sig_prefix")
            != results["copy_fail_sign_ip_fill2"].get("sig_prefix")
        ),
        "rand_fail_keygen_returns_0_with_uninitialized_seed": (
            results["rand_fail_keygen_ip_fill1"].get("r_kp") == 0
            and results["rand_fail_keygen_ip_fill2"].get("r_kp") == 0
            and results["rand_fail_keygen_ip_fill1"].get("sk_prefix")
            != results["rand_fail_keygen_ip_fill2"].get("sk_prefix")
        ),
        "status_checking_control_returns_minus1_cleanly_and_matches_healthy": (
            results["checked_healthy_ip"].get("pk_prefix") == results["healthy_ip"].get("pk_prefix")
            and results["checked_healthy_ip"].get("sig_prefix") == results["healthy_ip"].get("sig_prefix")
            and results["checked_healthy_skc"].get("pk_prefix") == results["healthy_skc"].get("pk_prefix")
            and results["checked_new_null_keygen"].get("r_kp") == -1
            and results["checked_new_null_sign"].get("r_sg") == -1
            and results["checked_new_null_open"].get("r_op") == -1
            and results["checked_init_fail_keygen_skc"].get("r_kp") == -1
            and results["checked_init_fail_sign_ip"].get("r_sg") == -1
            and results["checked_copy_fail_sign_ip"].get("r_sg") == -1
            and results["checked_rand_fail_keygen_ip"].get("r_kp") == -1
        ),
        "fips202_builtin_control_unaffected_by_evp_faults_and_matches_healthy": (
            results["fips202_healthy_ip"].get("evp_new_calls") == 0
            and results["fips202_healthy_ip"].get("pk_prefix") == results["healthy_ip"].get("pk_prefix")
            and results["fips202_healthy_ip"].get("sig_prefix") == results["healthy_ip"].get("sig_prefix")
            and results["fips202_under_evp_new_null"].get("r_kp") == 0
            and results["fips202_under_evp_init_fail"].get("r_sg") == 0
            and results["fips202_under_evp_init_fail"].get("r_op") == 0
        ),
    }

    report = {
        "finding": "UOV-9",
        "source_checks": src_checks,
        "results": results,
        "checks": checks,
        "status": "PASS" if all(checks.values()) else "FAIL",
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    print("PASS UOV-9" if all(checks.values()) else f"FAIL UOV-9: {checks}")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
