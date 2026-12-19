#!/usr/bin/env python3
"""Reproduce QR-UOV-7: unlabelled seed_sk expansion links all 15 parameter sets
and both PRG options under a reused 32-byte private seed.

QR-UOV derives both private-key products from one 32-byte seed_sk using
SHAKE256 with 16-bit big-endian purpose tags (spec Section 4.6 Algorithm 4,
Section 4.8 PRG_sk; qrop.c:133-156, byte-identical across ref, opt, and avx2):

    seed_pk = SHAKE256(seed_sk || BE16(1))[0:16]
    S'      = RejSamp(SHAKE256(seed_sk || BE16(0), tau_n2), n2)

The BE16 tags separate QR-UOV cross-scheme from unlabelled SHAKE256(seed_sk)
constructions (UOV-11, MAYO-7, SNOVA-17), but omit any algorithm name,
parameter-set identifier (q, L, v, m), or PRG_pk option (AES vs SHAKE) within
QR-UOV.  Consequently, if one 32-byte seed_sk is reused across variants:

  1. seed_pk (the first 16 bytes of pk) is identical across all 15 parameter
     sets and both PRG options (30 variants).
  2. Between the AES and SHAKE options of one parameter set, S' is 100%
     identical while P_3 differs; because signing needs only S' and public
     seed_pk, disclosing S' for one option transfers full fresh-message
     signing capability to the other option without touching seed_sk.
  3. Across distinct parameter sets with the same q = 2^k - 1, flat S'
     coefficients agree at theoretical rate 1 - 2^-k * (1 - 1/q) on common
     positions (~99.2% for q=127, ~97.0% for q=31, ~89.3% for q=7).
  4. Across different q, low-bit masked coefficients agree whenever neither
     set refilled that position (~96.9% for q=31 vs 127; ~87.6% for 7 vs 127;
     ~87.9% for 7 vs 31).

Controls:
  - distinct-seed control (chance ~1/q overlap, 0/N shared seed_pk);
  - cross-scheme control vs unlabelled SHAKE256(seed_sk) confirming BE16
    separates QR-UOV cross-scheme from UOV/MAYO/SNOVA;
  - domain-separated remediation control binding param-set and PRG labels.

Builds strictly inside tempfile.TemporaryDirectory().
Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing gcc, OpenSSL, or pdftotext).
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import re
import shutil
import subprocess
import tempfile
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HERE = Path(__file__).resolve().parent
SPEC = HERE / "QR-UOV-spec.pdf"
PACKAGE = "submission/QR_UOV - Round3"
BASE = HERE / PACKAGE
TREES = (
    "Reference_Implementation/ref",
    "Optimized_Implementation/opt",
    "Optimized_Implementation/avx2",
)
REF = BASE / TREES[0]

CANDIDATE = "QR-UOV-7"
EVIDENCE = (
    "Pins qrop.c, sign.c, qruov.h, qruov_param.h, qruov_tau.h, prg.c, "
    "qruov_common.c, and qruov.c across ref, opt, and avx2 plus QR-UOV-spec.pdf; "
    "compiles unmodified submitted expansion code for all 15 parameter sets "
    "(plus AES and SHAKE pairs for q = 127, 31, and 7) to confirm identical "
    "seed_pk across all variants, 100% identical S' between AES and SHAKE "
    "(with a live S'-only signing transfer from 1q127L3-aes to unmodified "
    "1q127L3-shake crypto_sign_open), and ~99.2% / ~97.0% / ~89.3% common S' "
    "coefficient overlap across same-q sets; includes distinct-seed, "
    "cross-scheme (BE16 vs unlabelled SHAKE256), and domain-separated controls."
)

SPEC_SHA256 = "23100e20c4b442c6e30ee449def82158c7b6ac5e4eb5c77869587075ddba9958"
COMMON_PINS = {
    "qrop.c": "e9e254f217500de9a019e6326e8ee02c6d6b027f47d8664c319faa2fa217c30d",
    "sign.c": "cd382656c4aecbee12e44146d8661b2b8337fd9ff799f1bd90107e64b8b8d10f",
    "qruov.h": "a8d1a024bb57692f4862d6e4b4914230477c799d8d02370b339ab59c419cbb88",
    "qruov_param.h": "4986e3bc6c3aebfb51ed25dfb43fb2d393948192c83d30aaae40af8f0b92f7c3",
    "qruov_tau.h": "83d3cd12dd71f9f743f5f66635f6463dbc18aa8b1d64f257c42ace621881f32c",
    "prg.c": "46ba65541614414fb0763ced82bacb485e0e96adfd3025ac2d5d44a0e8e1ff1e",
    "qruov_common.c": "0a551833d268ea855851a4c3d4f6517d7d70219b88d3873a0f51caaccd5d8117",
}
TREE_QRUOV_C_PINS = {
    "Reference_Implementation/ref/qruov.c":
        "7d64ccbc16512a99c60d4f8358a862b3330f3cdb89e9cb81e9ade798f65659ec",
    "Optimized_Implementation/opt/qruov.c":
        "c7ddf267a4eec3f75d426b4d1a3d61160dc555fde87c9c08fad2de1100943ef4",
    "Optimized_Implementation/avx2/qruov.c":
        "42efd085c468581f691bea10788b9dae78c559c0c3321d48e1fbcf1260a96a9d",
}

# All 15 submitted QR-UOV parameter sets: (q, L, v, m, tau_n2)
PARAM_SETS = {
    "1q127L3":  (127,  3,  156,  54,  2916),
    "1q127L10": (127, 10,  540,  60,  3357),
    "3q127L3":  (127,  3,  228,  78,  6123),
    "3q127L10": (127, 10,  820,  90,  7600),
    "5q127L3":  (127,  3,  306, 105, 11018),
    "5q127L10": (127, 10, 1040, 110, 11760),
    "1q31L3":   ( 31,  3,  165,  60,  3571),
    "3q31L3":   ( 31,  3,  246,  87,  7655),
    "5q31L3":   ( 31,  3,  324, 114, 13145),
    "1q31L10":  ( 31, 10,  600,  70,  4518),
    "3q31L10":  ( 31, 10,  890, 100,  9507),
    "5q31L10":  ( 31, 10, 1120, 120, 14326),
    "1q7L10":   (  7, 10,  740, 100,  8947),
    "3q7L10":   (  7, 10, 1100, 140, 18461),
    "5q7L10":   (  7, 10, 1490, 190, 33694),
}
PRG_PAIR_SETS = ("1q127L3", "1q31L3", "1q7L10")
NUM_SEEDS = 20

SPEC_QUOTES = {
    "alg4_expand_sk": (24, "Algorithm 4 Expandsk (seedsk )"),
    "alg4_rejsamp_1": (24, "RejSampPRG(seedsk , 1, τn2 , n2 )"),
    "alg4_seedpk_2": (24, "seedpk ← PRGsk (seedsk , 2, pk seed len)"),
    "sec48_prg_sk": (28, "out ← SHAKE256(seed∥IntegerToBits(i − 1, 16), 8k)."),
    "sec49_sign_only_domain_sep": (
        29,
        "If the same seed is used to generate values for more than one purpose, "
        "each invocation shall include a distinct, unambiguously encoded "
        "domain-separation input that identifies the purpose for which the "
        "values are generated.",
    ),
}

PROBE_C = r"""
#include <openssl/evp.h>
int main(void) { return EVP_shake256() == NULL; }
"""

# Minimal harness calling unmodified prepare_seed_pk_from_seed and
# prepare_sd_from_seed on N deterministic 32-byte seeds read from argv.
EXPAND_DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "qruov.h"
#include "qrop.h"

static int parse_hex(uint8_t *out, const char *hex, size_t n)
{
    if (strlen(hex) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

int main(int argc, char **argv)
{
    for (int a = 1; a < argc; a++) {
        SEED_SK seed_sk;
        SEED_PK seed_pk;
        uint8_t sd[QRUOV_tau_n2];
        if (parse_hex(seed_sk, argv[a], SEED_SK_LEN) != 0) return 2;
        prepare_seed_pk_from_seed(seed_pk, seed_sk);
        prepare_sd_from_seed(sd, seed_sk);
        for (size_t i = 0; i < SEED_PK_LEN; i++) printf("%02x", seed_pk[i]);
        putchar(' ');
        for (size_t i = 0; i < (size_t)QRUOV_n2; i++) printf("%02x", sd[i]);
        putchar('\n');
    }
    return 0;
}
"""

# Live AES <-> SHAKE witness using unmodified ref sources:
# mode "keygen <seed_sk_hex> <pk_path> <sd_path>":
#   runs qruov_keygen with the given 32-byte seed_sk and writes pk and S' (sd).
# mode "sign_from_sd <seed_pk_hex> <sd_path> <msg> <sm_path> <flip_byte_idx>":
#   signs <msg> using ONLY public seed_pk and disclosed S' (NEVER touching seed_sk),
#   by invoking unmodified sign_build_system / qruov_common_sign_solve_oil /
#   qruov_common_sig_s via qruov_common.c + store_fq.
# mode "verify <pk_path> <sm_path>":
#   runs unmodified crypto_sign_open and returns its exit code (0 = accept).
TRANSFER_DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "qruov.h"
#include "qrop.h"
#include "qruov_common.h"
#include "rng.h"

/* Include unmodified qruov_common.c? No: we link unmodified qruov_common.o
 * and call only public symbols plus a thin local wrapper that mirrors
 * qruov_common_sign_scalar without prepare_sd_from_seed (taking sd directly). */
#include "fql.h"
#include "prg.h"
#include "util.h"

static int parse_hex(uint8_t *out, const char *hex, size_t n)
{
    if (strlen(hex) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static int write_all(const char *path, const uint8_t *buf, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t w = fwrite(buf, 1, n, f);
    fclose(f);
    return w == n ? 0 : -1;
}

static int read_all(const char *path, uint8_t *buf, size_t cap, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t r = fread(buf, 1, cap, f);
    fclose(f);
    *out_len = r;
    return 0;
}

static void build_system_from_sdt(uint8_t eqn_out[QRUOV_m * QRUOV_m],
                                  uint8_t u_out[QRUOV_m],
                                  const uint8_t sdt[QRUOV_M * QRUOV_V * QRUOV_L],
                                  const uint8_t y[QRUOV_V * QRUOV_L],
                                  const SEED_PK seed_pk)
{
    const int perm0 = QRUOV_perm(0);
    prg pk_prg;
    uint8_t pi1_y[QRUOV_V * QRUOV_L];
    uint8_t y_pi1_y[QRUOV_L];
    uint8_t y_pi1_sd[QRUOV_M * QRUOV_L];
    uint8_t y_pi2[QRUOV_M * QRUOV_L];
    uint8_t y_fi2[QRUOV_M * QRUOV_L];
    prg_init(&pk_prg, seed_pk);
    for (int eq = 0; eq < QRUOV_m; eq++) {
        uint8_t pi1[QRUOV_V * QRUOV_V * QRUOV_L];
        uint8_t pi2t[QRUOV_M * QRUOV_V * QRUOV_L];
        prepare_pi1_from_prg(pi1, &pk_prg, (uint16_t)eq);
        prepare_pi2t_from_prg(pi2t, &pk_prg, (uint16_t)eq);
        fql_mul_VxV_V(pi1_y, pi1, y);
        fql_dot_V(y_pi1_y, y, pi1_y);
        fql_mul_MxV_V(y_pi1_sd, sdt, pi1_y);
        fql_mul_MxV_V(y_pi2, pi2t, y);
        fql_sub_M(y_fi2, y_pi2, y_pi1_sd);
        fql_add_M(y_fi2, y_fi2, y_fi2);
        fql_perm_M(&eqn_out[eq * QRUOV_m], y_fi2);
        u_out[eq] = y_pi1_y[perm0];
    }
    prg_free(&pk_prg);
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    if (strcmp(argv[1], "keygen") == 0 && argc == 5) {
        SEED_SK seed_sk;
        SEED_PK seed_pk;
        uint8_t pk[CRYPTO_PUBLICKEYBYTES];
        uint8_t sd[QRUOV_tau_n2];
        if (parse_hex(seed_sk, argv[2], SEED_SK_LEN) != 0) return 3;
        prepare_seed_pk_from_seed(seed_pk, seed_sk);
        prepare_sd_from_seed(sd, seed_sk);
        qruov_init();
        memcpy(pk, seed_pk, SEED_PK_LEN);
        qruov_keygen(seed_pk, seed_sk, pk + SEED_PK_LEN);
        if (write_all(argv[3], pk, sizeof pk) != 0) return 4;
        if (write_all(argv[4], sd, QRUOV_n2) != 0) return 5;
        return 0;
    }
    if (strcmp(argv[1], "sign_from_sd") == 0 && argc == 7) {
        /* Attacker holds ONLY public seed_pk and disclosed S' (sd); no seed_sk. */
        SEED_PK seed_pk;
        uint8_t sd[QRUOV_tau_n2];
        memset(sd, 0, sizeof sd);
        size_t sd_len = 0;
        if (parse_hex(seed_pk, argv[2], SEED_PK_LEN) != 0) return 3;
        if (read_all(argv[3], sd, QRUOV_n2, &sd_len) != 0 || sd_len != QRUOV_n2) return 4;
        int flip_idx = atoi(argv[6]);
        if (flip_idx >= 0 && flip_idx < QRUOV_n2) {
            sd[flip_idx] = (uint8_t)((sd[flip_idx] + 1) % QRUOV_q);
        }
        const uint8_t *msg = (const uint8_t *)argv[4];
        size_t msg_len = strlen(argv[4]);
        unsigned char ent[48];
        for (int i = 0; i < 48; i++) ent[i] = (unsigned char)(0x40 + i);
        randombytes_init(ent, NULL, 256);
        SEED_SK seed_y, seed_r, seed_sol;
        randombytes(seed_y, SEED_SK_LEN);
        randombytes(seed_r, SEED_SK_LEN);
        randombytes(seed_sol, SEED_SK_LEN);
        uint8_t sdt[QRUOV_M * QRUOV_V * QRUOV_L];
        uint8_t y[QRUOV_V * QRUOV_L];
        uint8_t eqn[QRUOV_m * QRUOV_m];
        uint8_t u[QRUOV_m];
        uint8_t oil[QRUOV_m];
        SALT sig_r;
        SIG_S sig_s;
        prepare_sdt_from_sd(sdt, sd);
        prepare_y_from_seed(y, seed_y);
        build_system_from_sdt(eqn, u, sdt, y, seed_pk);
        if (qruov_common_sign_solve_oil(oil, sig_r, eqn, u, seed_pk, seed_r,
                                        seed_sol, msg, msg_len) != 0) return 6;
        qruov_common_sig_s(sig_s, sd, y, oil);
        uint8_t sm[CRYPTO_BYTES + 256];
        memcpy(sm, sig_r, SALT_LEN);
        store_fq(sm + SALT_LEN, sig_s, SIG_S_COEFF_LEN);
        memcpy(sm + QRUOV_SIG_LEN, msg, msg_len);
        if (write_all(argv[5], sm, QRUOV_SIG_LEN + msg_len) != 0) return 7;
        return 0;
    }
    if (strcmp(argv[1], "verify") == 0 && argc == 4) {
        uint8_t pk[CRYPTO_PUBLICKEYBYTES];
        uint8_t sm[CRYPTO_BYTES + 256];
        uint8_t m[CRYPTO_BYTES + 256];
        size_t pk_len = 0, sm_len = 0;
        unsigned long long mlen = 0;
        if (read_all(argv[2], pk, sizeof pk, &pk_len) != 0 || pk_len != sizeof pk) return 3;
        if (read_all(argv[3], sm, sizeof sm, &sm_len) != 0) return 4;
        int rc = crypto_sign_open(m, &mlen, sm, (unsigned long long)sm_len, pk);
        printf("verify_rc=%d mlen=%llu\n", rc, mlen);
        return rc == 0 ? 0 : 10;
    }
    return 2;
}
"""


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def squash(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).replace("−", "-")
    return re.sub(r"[\x00-\x20]+", "", text)


def rejsamp(raw: bytes, n: int, q: int) -> bytes:
    v = [b & q for b in raw]
    k = n
    while k < len(v) and v[k] == q:
        k += 1
    out = v[:n]
    for j in range(n):
        if out[j] == q:
            if k < len(v):
                out[j] = v[k]
                k += 1
                while k < len(v) and v[k] == q:
                    k += 1
            else:
                out[j] = 0
    return bytes(out)


def model_expand(seed_sk: bytes, name: str, label: bytes = b"") -> tuple[bytes, bytes]:
    q, L, v, m, tau_n2 = PARAM_SETS[name]
    n2 = L * (v // L) * (m // L)
    seed_pk = hashlib.shake_256(label + seed_sk + b"\x00\x01").digest(16)
    sd = rejsamp(hashlib.shake_256(label + seed_sk + b"\x00\x00").digest(tau_n2), n2, q)
    return seed_pk, sd


def theory_same_q_rate(q: int) -> float:
    k = q.bit_length()
    return 1.0 - (1.0 / (1 << k)) * (1.0 - 1.0 / q)


def emit(result: dict, output: Path | None) -> int:
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(encoded)
    print(encoded, end="")
    return {"PASS": 0, "SKIP": 77}.get(result["status"], 1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    pinned = {"QR-UOV/QR-UOV-spec.pdf": SPEC_SHA256}
    for tree in TREES:
        for fname, digest in COMMON_PINS.items():
            pinned[f"QR-UOV/{PACKAGE}/{tree}/{fname}"] = digest
    for rel, digest in TREE_QRUOV_C_PINS.items():
        pinned[f"QR-UOV/{PACKAGE}/{rel}"] = digest

    result: dict = {
        "candidate": CANDIDATE,
        "evidence": EVIDENCE,
        "source_sha256": pinned,
        "checks": {},
        "measurements": {},
        "status": "FAIL",
    }
    checks, meas = result["checks"], result["measurements"]

    # 1. Pin hashes
    found = {}
    for key in pinned:
        p = HERE.parent / key
        found[key] = sha256(p) if p.is_file() else "missing"
    checks["source_hashes_match_pins"] = found == pinned
    if not checks["source_hashes_match_pins"]:
        meas["hash_mismatches"] = sorted(k for k in pinned if found[k] != pinned[k])
        return emit(result, args.output)

    # 2. Source code & spec checks
    qrop_src = (REF / "qrop.c").read_text(encoding="ascii")
    qruov_h = (REF / "qruov.h").read_text(encoding="ascii")
    sign_src = (REF / "sign.c").read_text(encoding="ascii")

    fn_pk = qrop_src.partition("void prepare_seed_pk_from_seed(")[2].partition("void prepare_sd_from_seed(")[0]
    fn_sd = qrop_src.partition("void prepare_sd_from_seed(")[2].partition("void prepare_sdt_from_sd(")[0]

    checks["qrop_c_identical_across_ref_opt_avx2"] = (
        sha256(BASE / TREES[0] / "qrop.c")
        == sha256(BASE / TREES[1] / "qrop.c")
        == sha256(BASE / TREES[2] / "qrop.c")
    )
    checks["prepare_seed_pk_uses_be16_1_without_variant_label"] = (
        "store_u16_be(idx_be, 1);" in fn_pk
        and "shake256_update(&st, seed_sk, SEED_SK_LEN);" in fn_pk
        and "shake256_update(&st, idx_be, sizeof(idx_be));" in fn_pk
        and "shake256_digestfinal(&st, seed_pk, SEED_PK_LEN);" in fn_pk
    )
    checks["prepare_sd_uses_be16_0_without_variant_label"] = (
        "store_u16_be(idx_be, 0);" in fn_sd
        and "shake256_update(&st, seed_sk, SEED_SK_LEN);" in fn_sd
        and "shake256_update(&st, idx_be, sizeof(idx_be));" in fn_sd
        and "shake256_digestfinal(&st, sd, QRUOV_tau_n2);" in fn_sd
        and "rejection_sample(sd, QRUOV_tau_n2, QRUOV_n2);" in fn_sd
    )
    checks["qrop_c_has_no_prg_or_param_label"] = all(
        tok not in qrop_src for tok in ("PRG_IS_AES", "QRUOV_PRG_NAME", "QRUOV_ALGNAME", "QRUOV_security")
    )
    checks["sk_is_raw_32B_seed_and_pk_prefix_is_16B_seed_pk"] = (
        "#define SEED_PK_LEN     16" in qruov_h
        and "#define SEED_SK_LEN     32" in qruov_h
        and "#define QRUOV_SK_LEN  SEED_SK_LEN" in qruov_h
        and "memcpy(sk, seed_sk, SEED_SK_LEN);" in sign_src
        and "prepare_seed_pk_from_seed(seed_pk, seed_sk);" in sign_src
    )

    pdftotext = shutil.which("pdftotext")
    gcc = shutil.which("gcc")
    if gcc is None or pdftotext is None:
        result["status"] = "SKIP"
        meas["skip_reason"] = "gcc or pdftotext not found"
        return emit(result, args.output)

    pdf_pages = subprocess.check_output(
        [pdftotext, "-layout", str(SPEC), "-"], timeout=60
    ).decode("utf-8", "replace").split("\f")
    spec_hits = {
        name: squash(quote) in squash(pdf_pages[page - 1])
        for name, (page, quote) in SPEC_QUOTES.items()
    }
    checks["spec_alg4_sec48_sec49_quotes_verified"] = all(spec_hits.values())
    meas["spec_quotes"] = {
        name: {"page": page, "found": spec_hits[name]}
        for name, (page, _) in SPEC_QUOTES.items()
    }

    # 3. Compile and run live C witnesses in TemporaryDirectory
    with tempfile.TemporaryDirectory(prefix="qruov-7-") as td:
        work = Path(td)
        probe = work / "probe.c"
        probe.write_text(PROBE_C, encoding="ascii")
        if subprocess.run([gcc, str(probe), "-lcrypto", "-o", str(work / "probe")],
                          capture_output=True, timeout=60).returncode != 0:
            result["status"] = "SKIP"
            meas["skip_reason"] = "OpenSSL development headers/libcrypto unavailable"
            return emit(result, args.output)

        exp_drv = work / "expand_driver.c"
        exp_drv.write_text(EXPAND_DRIVER_C, encoding="ascii")
        xfer_drv = work / "transfer_driver.c"
        xfer_drv.write_text(TRANSFER_DRIVER_C, encoding="ascii")

        expand_srcs = [str(REF / s) for s in ("qrop.c", "prg.c", "prim.c")]
        full_srcs = [str(REF / s) for s in (
            "sign.c", "qruov_common.c", "qrop.c", "rng.c", "prg.c", "prim.c", "linsys.c", "qruov.c"
        )]

        # Build 15 SHAKE binaries + 3 AES counterpart binaries for PRG comparison,
        # plus full keygen/sign/verify binaries for 1q127L3-aes and 1q127L3-shake.
        compile_jobs: list[tuple[str, list[str], Path]] = []
        expand_bins: dict[tuple[str, str], Path] = {}
        for name in PARAM_SETS:
            out = work / f"exp_{name}_shake"
            expand_bins[(name, "shake")] = out
            compile_jobs.append((
                f"exp_{name}_shake",
                [gcc, "-O2", "-D_DEFAULT_SOURCE", "-DPRG_IS_AES=0", f"-DQRUOV_PARAM_{name}",
                 "-I", str(REF), *expand_srcs, str(exp_drv), "-lcrypto", "-o", str(out)],
                out,
            ))
        for name in PRG_PAIR_SETS:
            out = work / f"exp_{name}_aes"
            expand_bins[(name, "aes")] = out
            compile_jobs.append((
                f"exp_{name}_aes",
                [gcc, "-O2", "-D_DEFAULT_SOURCE", "-DPRG_IS_AES=1", f"-DQRUOV_PARAM_{name}",
                 "-I", str(REF), *expand_srcs, str(exp_drv), "-lcrypto", "-o", str(out)],
                out,
            ))

        xfer_bins: dict[str, Path] = {}
        for prg_name, flag in (("aes", "1"), ("shake", "0")):
            out = work / f"xfer_1q127L3_{prg_name}"
            xfer_bins[prg_name] = out
            compile_jobs.append((
                f"xfer_1q127L3_{prg_name}",
                [gcc, "-O2", "-D_DEFAULT_SOURCE", f"-DPRG_IS_AES={flag}", "-DQRUOV_PARAM_1q127L3",
                 "-I", str(REF), *full_srcs, str(xfer_drv), "-lcrypto", "-o", str(out)],
                out,
            ))

        def do_compile(job: tuple[str, list[str], Path]) -> None:
            tag, cmd, _ = job
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if res.returncode != 0:
                raise RuntimeError(f"compile {tag} failed: {res.stderr[-1000:]}")

        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(do_compile, compile_jobs))
        except (RuntimeError, subprocess.TimeoutExpired) as err:
            checks["live_c_builds_succeeded"] = False
            meas["build_error"] = str(err)
            return emit(result, args.output)
        checks["live_c_builds_succeeded"] = True

        # Deterministic seeds for exact reproducibility (primary + distinct control)
        seeds = [hashlib.sha256(f"QR-UOV-7-reused-seed-{i}".encode()).digest() for i in range(NUM_SEEDS)]
        alt_seeds = [hashlib.sha256(f"QR-UOV-7-distinct-seed-{i}".encode()).digest() for i in range(NUM_SEEDS)]
        seed_hexes = [s.hex() for s in seeds]
        alt_hexes = [s.hex() for s in alt_seeds]

        def run_expand(key: tuple[str, str], hex_list: list[str]) -> list[tuple[bytes, bytes]]:
            out = subprocess.check_output(
                [str(expand_bins[key]), *hex_list], text=True, timeout=60
            )
            rows = []
            for line in out.strip().splitlines():
                pk_h, sd_h = line.split()
                rows.append((bytes.fromhex(pk_h), bytes.fromhex(sd_h)))
            return rows

        c_out: dict[tuple[str, str], list[tuple[bytes, bytes]]] = {}
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = {k: pool.submit(run_expand, k, seed_hexes) for k in expand_bins}
            for k, fut in futs.items():
                c_out[k] = fut.result()

        # Distinct-seed control run on compiled C across all 15 sets
        c_alt: dict[str, list[tuple[bytes, bytes]]] = {}
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = {n: pool.submit(run_expand, (n, "shake"), alt_hexes) for n in PARAM_SETS}
            for n, fut in futs.items():
                c_alt[n] = fut.result()

        # Check 100% agreement between compiled C and Python model across all 18 compiled variants
        c_matches_model = True
        for (name, _prg), rows in c_out.items():
            for idx, (c_pk, c_sd) in enumerate(rows):
                m_pk, m_sd = model_expand(seeds[idx], name)
                if c_pk != m_pk or c_sd != m_sd:
                    c_matches_model = False
        checks["compiled_c_matches_python_model_all_15_sets_and_prgs"] = c_matches_model

        # Check identical seed_pk across all 15 sets and both PRGs
        shared_pk_count = 0
        for idx in range(NUM_SEEDS):
            pks = {c_out[k][idx][0] for k in c_out}
            if len(pks) == 1:
                shared_pk_count += 1
        checks["seed_pk_identical_across_all_15_sets_and_both_prgs"] = (shared_pk_count == NUM_SEEDS)

        # Check 100% identical S' between AES and SHAKE options
        aes_shake_matches = 0
        aes_shake_total = 0
        for name in PRG_PAIR_SETS:
            for idx in range(NUM_SEEDS):
                aes_shake_total += 1
                if c_out[(name, "aes")][idx][1] == c_out[(name, "shake")][idx][1]:
                    aes_shake_matches += 1
        checks["aes_and_shake_produce_identical_S_prime"] = (aes_shake_matches == aes_shake_total)

        # Measure pairwise S' agreement rates from compiled C outputs (reused seed)
        eq_reused: dict[tuple[int, int], int] = {}
        tot_reused: dict[tuple[int, int], int] = {}
        for idx in range(NUM_SEEDS):
            for a, b in itertools.combinations(PARAM_SETS, 2):
                qa, qb = PARAM_SETS[a][0], PARAM_SETS[b][0]
                if qa > qb:
                    a, b, qa, qb = b, a, qb, qa
                xa = c_out[(a, "shake")][idx][1]
                xb = c_out[(b, "shake")][idx][1]
                common = min(len(xa), len(xb))
                hits = sum(1 for j in range(common) if xa[j] == (xb[j] & qa))
                eq_reused[(qa, qb)] = eq_reused.get((qa, qb), 0) + hits
                tot_reused[(qa, qb)] = tot_reused.get((qa, qb), 0) + common

        rates_reused = {f"q{qa}_vs_q{qb}": round(eq_reused[(qa, qb)] / tot_reused[(qa, qb)], 5)
                        for qa, qb in sorted(tot_reused)}

        # Measure distinct-seed control from compiled C outputs
        ctrl_pk_shared = 0
        eq_ctrl: dict[tuple[int, int], int] = {}
        tot_ctrl: dict[tuple[int, int], int] = {}
        for idx in range(NUM_SEEDS):
            if c_out[("1q127L3", "shake")][idx][0] == c_alt["1q127L3"][idx][0]:
                ctrl_pk_shared += 1
            for a, b in itertools.combinations(PARAM_SETS, 2):
                qa, qb = PARAM_SETS[a][0], PARAM_SETS[b][0]
                if qa > qb:
                    a, b, qa, qb = b, a, qb, qa
                xa = c_out[(a, "shake")][idx][1]
                xb = c_alt[b][idx][1]
                common = min(len(xa), len(xb))
                hits = sum(1 for j in range(common) if xa[j] == (xb[j] & qa))
                eq_ctrl[(qa, qb)] = eq_ctrl.get((qa, qb), 0) + hits
                tot_ctrl[(qa, qb)] = tot_ctrl.get((qa, qb), 0) + common

        rates_distinct = {f"q{qa}_vs_q{qb}": round(eq_ctrl[(qa, qb)] / tot_ctrl[(qa, qb)], 5)
                          for qa, qb in sorted(tot_ctrl)}

        # Verify same-q reused rates match theoretical 1 - 2^-k * (1 - 1/q) within 0.002
        # and distinct-seed control rates match chance ~1/q within 0.005.
        checks["same_q_overlap_matches_theory_127_31_7"] = all(
            abs((eq_reused[(q, q)] / tot_reused[(q, q)]) - theory_same_q_rate(q)) < 0.002
            for q in (127, 31, 7)
        )
        checks["cross_q_masked_overlap_elevated"] = (
            eq_reused[(31, 127)] / tot_reused[(31, 127)] > 0.96
            and eq_reused[(7, 127)] / tot_reused[(7, 127)] > 0.87
            and eq_reused[(7, 31)] / tot_reused[(7, 31)] > 0.87
        )
        checks["control_distinct_seeds_chance_overlap_and_zero_pk_collision"] = (
            ctrl_pk_shared == 0
            and all(
                abs((eq_ctrl[(q, q)] / tot_ctrl[(q, q)]) - (1.0 / q)) < 0.005
                for q in (127, 31, 7)
            )
        )

        # Cross-scheme control: QR-UOV BE16 tags vs unlabelled SHAKE256(seed_sk)
        # (as used in UOV-11, MAYO-7, SNOVA-17).
        xscheme_pk_eq = 0
        xscheme_sd_hits = 0
        xscheme_sd_tot = 0
        for idx, s in enumerate(seeds):
            raw_unlabelled = hashlib.shake_256(s).digest(2916)
            if c_out[("1q127L3", "shake")][idx][0] == raw_unlabelled[:16]:
                xscheme_pk_eq += 1
            sd_c = c_out[("1q127L3", "shake")][idx][1]
            xscheme_sd_hits += sum(1 for j in range(len(sd_c)) if sd_c[j] == (raw_unlabelled[16 + j] & 127))
            xscheme_sd_tot += len(sd_c)
        xscheme_rate = xscheme_sd_hits / xscheme_sd_tot
        checks["control_be16_separates_qruov_cross_scheme_from_unlabelled_shake"] = (
            xscheme_pk_eq == 0 and abs(xscheme_rate - (1.0 / 128)) < 0.005
        )

        # Domain-separated remediation control: SHAKE256("QR-UOV"||set||prg||seed_sk||BE16(i))
        remed_pk_shared = 0
        remed_same_q = {q: [0, 0] for q in (127, 31, 7)}
        for s in seeds:
            ex_sep = {
                (n, prg): model_expand(s, n, label=f"QR-UOV|{n}|{prg}|".encode())
                for n in PARAM_SETS for prg in ("aes", "shake")
            }
            if len({v[0] for v in ex_sep.values()}) != len(ex_sep):
                remed_pk_shared += 1
            for a, b in itertools.combinations(PARAM_SETS, 2):
                qa, qb = PARAM_SETS[a][0], PARAM_SETS[b][0]
                if qa == qb:
                    xa, xb = ex_sep[(a, "shake")][1], ex_sep[(b, "shake")][1]
                    L = min(len(xa), len(xb))
                    remed_same_q[qa][0] += sum(1 for j in range(L) if xa[j] == xb[j])
                    remed_same_q[qa][1] += L
        checks["control_domain_separated_fix_eliminates_linkage_and_overlap"] = (
            remed_pk_shared == 0
            and all(abs(remed_same_q[q][0] / remed_same_q[q][1] - 1.0 / q) < 0.005 for q in (127, 31, 7))
        )

        # Live full keygen + AES -> SHAKE S'-only signing transfer witness (1q127L3)
        seed0_hex = seeds[0].hex()
        pk_aes = work / "pk_aes.bin"
        sd_aes = work / "sd_aes.bin"
        pk_shake = work / "pk_shake.bin"
        sd_shake = work / "sd_shake.bin"
        sm_xfer = work / "sm_xfer.bin"
        sm_bad = work / "sm_bad.bin"

        subprocess.check_call([str(xfer_bins["aes"]), "keygen", seed0_hex, str(pk_aes), str(sd_aes)], timeout=60)
        subprocess.check_call([str(xfer_bins["shake"]), "keygen", seed0_hex, str(pk_shake), str(sd_shake)], timeout=60)
        pk_aes_b, pk_shake_b = pk_aes.read_bytes(), pk_shake.read_bytes()
        sd_aes_b, sd_shake_b = sd_aes.read_bytes(), sd_shake.read_bytes()

        # Sign a fresh message for 1q127L3-shake using ONLY pk_shake[:16] and sd_aes (NO seed_sk!)
        msg = "QR-UOV-7 fresh message forged on SHAKE from disclosed AES S'"
        subprocess.check_call([
            str(xfer_bins["shake"]), "sign_from_sd",
            pk_shake_b[:16].hex(), str(sd_aes), msg, str(sm_xfer), "-1",
        ], timeout=60)
        # Negative control: corrupt 1 byte of S' before signing
        subprocess.check_call([
            str(xfer_bins["shake"]), "sign_from_sd",
            pk_shake_b[:16].hex(), str(sd_aes), msg, str(sm_bad), "0",
        ], timeout=60)

        v_ok = subprocess.run([str(xfer_bins["shake"]), "verify", str(pk_shake), str(sm_xfer)],
                              capture_output=True, text=True, timeout=60)
        v_bad_s = subprocess.run([str(xfer_bins["shake"]), "verify", str(pk_shake), str(sm_bad)],
                                 capture_output=True, text=True, timeout=60)
        v_wrong_pk = subprocess.run([str(xfer_bins["aes"]), "verify", str(pk_aes), str(sm_xfer)],
                                    capture_output=True, text=True, timeout=60)

        checks["live_1q127L3_aes_shake_same_seed_pk_distinct_p3_identical_sd"] = (
            pk_aes_b[:16] == pk_shake_b[:16]
            and pk_aes_b[16:] != pk_shake_b[16:]
            and sd_aes_b == sd_shake_b
        )
        checks["live_aes_disclosed_S_prime_signs_fresh_message_for_unmodified_shake_verifier"] = (
            v_ok.returncode == 0
            and v_bad_s.returncode != 0
            and v_wrong_pk.returncode != 0
        )

    meas.update({
        "seeds_tested_in_compiled_c": NUM_SEEDS,
        "parameter_sets_compiled": len(PARAM_SETS),
        "shared_seed_pk_across_all_variants": f"{shared_pk_count}/{NUM_SEEDS}",
        "aes_vs_shake_identical_S_prime": f"{aes_shake_matches}/{aes_shake_total}",
        "reused_seed_S_prime_agreement_rates": rates_reused,
        "theoretical_same_q_rates": {
            f"q{q}_vs_q{q}": round(theory_same_q_rate(q), 5) for q in (127, 31, 7)
        },
        "control_distinct_seed_agreement_rates": rates_distinct,
        "control_cross_scheme_be16_vs_unlabelled_shake": {
            "seed_pk_matches": f"{xscheme_pk_eq}/{NUM_SEEDS}",
            "masked_byte_overlap": round(xscheme_rate, 5),
        },
        "control_domain_separated_remediation": {
            "shared_seed_pk_seeds": f"{remed_pk_shared}/{NUM_SEEDS}",
            "same_q_overlap": {
                f"q{q}_vs_q{q}": round(remed_same_q[q][0] / remed_same_q[q][1], 5)
                for q in (127, 31, 7)
            },
        },
        "live_aes_to_shake_transfer_1q127L3": {
            "seed_pk_hex": pk_aes_b[:16].hex(),
            "pk_bytes": len(pk_aes_b),
            "p3_differs_between_aes_and_shake": pk_aes_b[16:] != pk_shake_b[16:],
            "S_prime_bytes": len(sd_aes_b),
            "shake_verify_rc_from_aes_S_prime": v_ok.returncode,
            "shake_verify_rc_corrupted_S_prime_control": v_bad_s.returncode,
            "aes_verify_rc_cross_prg_control": v_wrong_pk.returncode,
        },
    })

    result["status"] = "PASS" if all(checks.values()) else "FAIL"
    return emit(result, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
