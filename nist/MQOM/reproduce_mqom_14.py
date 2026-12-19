#!/usr/bin/env python3
"""Reproduce MQOM-14: PreSign/FinalizeSign mask = XOF(sk || rnd) omits the
1-byte call-index domain tag specified in section 2.5.6, so for the 1/256 of
keys with public byte sk[0] == pk[0] == 0x03 the mask stream is byte-for-byte
identical to XOF_3(sk[1:] || rnd) (prefix Hash_3(sk[1:] || rnd)).

Checks:
  1. Pins SHA-256 digests of MQOM-spec.pdf and five shared C files (sign_pre.c,
     sign_pre.h, keygen.c, sign.c, domain_separation.h) across all 36 C
     directories (18 Reference_Implementation + 18 Optimized_Implementation).
  2. Verifies source lines for sk = mseed_eq || y || x (keygen.c:67-72),
     untagged XOF(sk || rnd) in Sign_Prepare (sign_pre.c:207-222) and
     Sign_Finalize (sign_pre.c:258-272), Hash_3 raw message framing
     (sign.c:103-110, sign_pre.c:302-310), and confirms across the full C source
     tree that sign_pre.c:210 and :262 are the only two untagged xof_init sites
     (49/51 tagged with 0x00..0x08).
  3. Verifies across all 18 parameter sets that SK + 31 never equals the fixed
     body length of tags 0, 1, 2, 4, 5, 6, 7, or 8, leaving variable-length
     tag 3 (Hash_3) as the sole domain overlap.
  4. When pdftotext is installed, verifies MQOM-spec.pdf section 2.5.6 (physical
     p.43 / printed p.39) and Algorithms 44 & 45 (physical p.68 / printed p.64).
  5. Builds unmodified mqom3_cat1_gf16_fast_ct in a temporary directory and runs:
       (a) Honest key with sk[0] == pk[0] == 0x03 (found via crypto_sign_keypair):
           unmodified Sign_Prepare's mask prefix equals Hash_3(sk[1:] || rnd)
           byte-for-byte (recovering exact presig_id matching sig_id = Hash_4(
           presig_id, Hash_3(msg))), the salt window matches XOF_3(sk[1:]||rnd),
           and the full mask stream matches XOF_3(sk[1:] || rnd) and Python
           SHAKE-128 byte-for-byte.
       (b) Honest key control with sk[0] != 0x03: XOF(sk || rnd) still unmasks
           presig_id and salt, whereas Hash_3 / XOF_3(sk[1:] || rnd) disagrees.
       (c) Tagged-XOF control (temporary copy adding domain tag 0x09 before
           sk || rnd in sign_pre.c): even for the exact same sk[0] == 0x03 key,
           Sign_Prepare + Sign_Finalize + crypto_sign_verify succeed while
           Hash_3 / XOF_3(sk[1:] || rnd) no longer matches the mask.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler or make).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shlex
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
PARAMS_CSV = HERE / "parameters.csv"

CANDIDATE = "MQOM-14"

SPEC_SHA256 = "489942de99a8001b77f8abc46bf93524aeb4719c46f23f8f6cb139d9eaeaac45"
PINNED_SHARED = {
    "sign_pre.c": "17d74fc6fcb043f2807b80eebf1e9daf437df3aaeb96a61c69a602d6e26532b0",
    "sign_pre.h": "d7314c4f2526720e93c7f51311a35cfd876fba29eba3b2cf6cf07b786b233920",
    "keygen.c": "fa3de73f67dc9a693bd5272fcb708c24480e6e1d265bf0623914aa888e1469d9",
    "sign.c": "c39565e40a87bbef179bb5b8eaef7bfed4f6c1526499bd1f550ab0451ff6b04c",
    "domain_separation.h": "24e13197babc33cbe010870ad7f75bc700d1cca2265809ecab36fe4a4ba90cc5",
}

SPEC_MARKERS = {
    43: [
        "2.5.6Symmetricprimitives",
        "Domainseparation.WeenforcedomainseparationfordifferentcallstotheXOF(orHash)",
        "XOFi(in,len):=XOF(Bits8(i)∥in,len)",
        "Hash3:messagehash",
    ],
    68: [
        "Algorithm44PreSign(sk)",
        "12:mask←XOF(sk∥rnd,3λ+|α1|+|ckey|)",
        "Algorithm45FinalizeSign(sk,presig,msg)",
        "2:mask←XOF(sk∥rnd,3λ+|α1|+|ckey|)",
        "6:msghash←Hash3(msg)",
    ],
}

DRIVER_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "common.h"
#include "xof.h"
#include "domain_separation.h"
#include "sign_pre.h"

static uint64_t prng_st = 0x9e3779b97f4a7c15ULL;
int randombytes(unsigned char *x, unsigned long long n) {
    while (n--) {
        prng_st ^= prng_st << 13;
        prng_st ^= prng_st >> 7;
        prng_st ^= prng_st << 17;
        *x++ = (unsigned char)(prng_st >> 24);
    }
    return 0;
}

static void hex_encode(const uint8_t *in, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = hx[in[i] >> 4];
        out[2 * i + 1] = hx[in[i] & 0x0f];
    }
    out[2 * n] = '\0';
}

static int run_case(const char *name,
                    const uint8_t pk[MQOM3_PK_SIZE],
                    const uint8_t sk[MQOM3_SK_SIZE],
                    unsigned int keygen_attempts) {
    uint8_t salt[MQOM3_PARAM_SALT_SIZE];
    uint8_t mseed[MQOM3_PARAM_SEED_SIZE];
    uint8_t rnd[MQOM3_PARAM_PRESIGN_RND_SIZE];
    uint8_t presig[MQOM3_PRESIG_SIZE];
    uint8_t sig[MQOM3_SIG_SIZE];
    uint8_t xof_untagged[MQOM3_PRESIG_DATA_SIZE];
    uint8_t xof3_mstar[MQOM3_PRESIG_DATA_SIZE];
    uint8_t msg_hash[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t presig_id_from_untagged[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t presig_id_from_hash3[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t sig_id_from_untagged[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t sig_id_from_hash3[MQOM3_PARAM_DIGEST_SIZE];
    uint8_t salt_from_untagged[MQOM3_PARAM_SALT_SIZE];
    uint8_t salt_from_xof3[MQOM3_PARAM_SALT_SIZE];
    const uint8_t msg[] = "MQOM-14 domain-separation witness message";
    const size_t mlen = sizeof(msg) - 1;
    xof_context ctx = { 0 };

    for (size_t i = 0; i < sizeof salt; i++) salt[i] = (uint8_t)(0x30 + i);
    for (size_t i = 0; i < sizeof mseed; i++) mseed[i] = (uint8_t)(0x40 + i);
    for (size_t i = 0; i < sizeof rnd; i++) rnd[i] = (uint8_t)(0x50 + i);

    if (Sign_Prepare(sk, salt, mseed, rnd, presig) != 0) return -1;
    if (Sign_Finalize(sk, msg, mlen, presig, sig) != 0) return -2;
    int verify_rc = crypto_sign_verify(sig, MQOM3_SIG_SIZE, msg, mlen, pk);

    /* Compute raw XOF(sk || rnd) using the package's own xof_* routines. */
    if (xof_init(&ctx) != 0) return -3;
    if (xof_update(&ctx, sk, MQOM3_SK_SIZE) != 0) return -3;
    if (xof_update(&ctx, rnd, MQOM3_PARAM_PRESIGN_RND_SIZE) != 0) return -3;
    if (xof_squeeze(&ctx, xof_untagged, MQOM3_PRESIG_DATA_SIZE) != 0) return -3;
    xof_clean_ctx(&ctx);

    /* Compute XOF_3(M*) / Hash_3(M*) with M* = sk[1:] || rnd using the exact
     * Hash_3 framing from sign.c / sign_pre.c (1-byte tag 0x03 + raw bytes). */
    if (xof_init(&ctx) != 0) return -4;
    if (xof_update(&ctx, (const uint8_t *)DOMAIN_SEP_MSGDIGEST, 1) != 0) return -4;
    if (xof_update(&ctx, sk + 1, MQOM3_SK_SIZE - 1) != 0) return -4;
    if (xof_update(&ctx, rnd, MQOM3_PARAM_PRESIGN_RND_SIZE) != 0) return -4;
    if (xof_squeeze(&ctx, xof3_mstar, MQOM3_PRESIG_DATA_SIZE) != 0) return -4;
    xof_clean_ctx(&ctx);

    /* Compute msg_hash = Hash_3(msg). */
    if (xof_init(&ctx) != 0) return -5;
    if (xof_update(&ctx, (const uint8_t *)DOMAIN_SEP_MSGDIGEST, 1) != 0) return -5;
    if (xof_update(&ctx, msg, mlen) != 0) return -5;
    if (xof_squeeze(&ctx, msg_hash, MQOM3_PARAM_DIGEST_SIZE) != 0) return -5;
    xof_clean_ctx(&ctx);

    /* Candidate presig_id = presig[32 : 32+D] XOR mask[0 : D],
     * candidate salt      = presig[32+D : 32+D+S] XOR mask[D : D+S]. */
    const uint8_t *masked = &presig[MQOM3_PARAM_PRESIGN_RND_SIZE];
    for (size_t i = 0; i < MQOM3_PARAM_DIGEST_SIZE; i++) {
        presig_id_from_untagged[i] = masked[i] ^ xof_untagged[i];
        presig_id_from_hash3[i] = masked[i] ^ xof3_mstar[i];
    }
    for (size_t i = 0; i < MQOM3_PARAM_SALT_SIZE; i++) {
        salt_from_untagged[i] = masked[MQOM3_PARAM_DIGEST_SIZE + i] ^ xof_untagged[MQOM3_PARAM_DIGEST_SIZE + i];
        salt_from_xof3[i] = masked[MQOM3_PARAM_DIGEST_SIZE + i] ^ xof3_mstar[MQOM3_PARAM_DIGEST_SIZE + i];
    }

    /* Check Hash_4(presig_id_cand, msg_hash) == sig_id (the first D bytes of sig). */
    if (xof_init(&ctx) != 0) return -6;
    if (xof_update(&ctx, (const uint8_t *)DOMAIN_SEP_SIGID, 1) != 0) return -6;
    if (xof_update(&ctx, presig_id_from_untagged, MQOM3_PARAM_DIGEST_SIZE) != 0) return -6;
    if (xof_update(&ctx, msg_hash, MQOM3_PARAM_DIGEST_SIZE) != 0) return -6;
    if (xof_squeeze(&ctx, sig_id_from_untagged, MQOM3_PARAM_DIGEST_SIZE) != 0) return -6;
    xof_clean_ctx(&ctx);

    if (xof_init(&ctx) != 0) return -7;
    if (xof_update(&ctx, (const uint8_t *)DOMAIN_SEP_SIGID, 1) != 0) return -7;
    if (xof_update(&ctx, presig_id_from_hash3, MQOM3_PARAM_DIGEST_SIZE) != 0) return -7;
    if (xof_update(&ctx, msg_hash, MQOM3_PARAM_DIGEST_SIZE) != 0) return -7;
    if (xof_squeeze(&ctx, sig_id_from_hash3, MQOM3_PARAM_DIGEST_SIZE) != 0) return -7;
    xof_clean_ctx(&ctx);

    int untagged_recovers_presig_id = (memcmp(sig_id_from_untagged, sig, MQOM3_PARAM_DIGEST_SIZE) == 0);
    int untagged_recovers_salt = (memcmp(salt_from_untagged, salt, MQOM3_PARAM_SALT_SIZE) == 0);
    int hash3_recovers_presig_id = (memcmp(sig_id_from_hash3, sig, MQOM3_PARAM_DIGEST_SIZE) == 0);
    int xof3_recovers_salt = (memcmp(salt_from_xof3, salt, MQOM3_PARAM_SALT_SIZE) == 0);
    int full_stream_equal = (memcmp(xof_untagged, xof3_mstar, MQOM3_PRESIG_DATA_SIZE) == 0);

    char sk_hex[2 * MQOM3_SK_SIZE + 1];
    char rnd_hex[2 * MQOM3_PARAM_PRESIGN_RND_SIZE + 1];
    char salt_hex[2 * MQOM3_PARAM_SALT_SIZE + 1];
    char masked_head_hex[2 * (MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE) + 1];
    char hash3_hex[2 * MQOM3_PARAM_DIGEST_SIZE + 1];
    hex_encode(sk, MQOM3_SK_SIZE, sk_hex);
    hex_encode(rnd, MQOM3_PARAM_PRESIGN_RND_SIZE, rnd_hex);
    hex_encode(salt, MQOM3_PARAM_SALT_SIZE, salt_hex);
    hex_encode(masked, MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE, masked_head_hex);
    hex_encode(xof3_mstar, MQOM3_PARAM_DIGEST_SIZE, hash3_hex);

    printf("\"%s\": {"
           "\"keygen_attempts\": %u, "
           "\"sk0\": %u, "
           "\"pk0\": %u, "
           "\"sk0_equals_pk0\": %s, "
           "\"presig_data_size\": %u, "
           "\"verify_rc\": %d, "
           "\"untagged_xof_recovers_presig_id\": %s, "
           "\"untagged_xof_recovers_salt\": %s, "
           "\"hash3_recovers_presig_id\": %s, "
           "\"xof3_recovers_salt\": %s, "
           "\"xof_untagged_equals_xof3_full\": %s, "
           "\"sk_hex\": \"%s\", "
           "\"rnd_hex\": \"%s\", "
           "\"salt_hex\": \"%s\", "
           "\"masked_head_hex\": \"%s\", "
           "\"hash3_mstar_hex\": \"%s\""
           "}",
           name, keygen_attempts, (unsigned)sk[0], (unsigned)pk[0],
           (sk[0] == pk[0]) ? "true" : "false",
           (unsigned)MQOM3_PRESIG_DATA_SIZE,
           verify_rc,
           untagged_recovers_presig_id ? "true" : "false",
           untagged_recovers_salt ? "true" : "false",
           hash3_recovers_presig_id ? "true" : "false",
           xof3_recovers_salt ? "true" : "false",
           full_stream_equal ? "true" : "false",
           sk_hex, rnd_hex, salt_hex, masked_head_hex, hash3_hex);
    return 0;
}

int main(void) {
    uint8_t pk_hit[MQOM3_PK_SIZE], sk_hit[MQOM3_SK_SIZE];
    uint8_t pk_ctrl[MQOM3_PK_SIZE], sk_ctrl[MQOM3_SK_SIZE];
    int have_hit = 0, have_ctrl = 0;
    unsigned int hit_attempts = 0, ctrl_attempts = 0;

    for (unsigned int attempt = 1; attempt <= 20000U && (!have_hit || !have_ctrl); attempt++) {
        uint8_t pk[MQOM3_PK_SIZE], sk[MQOM3_SK_SIZE];
        if (crypto_sign_keypair(pk, sk) != 0) return 2;
        if (!have_hit && sk[0] == 0x03) {
            memcpy(pk_hit, pk, sizeof pk);
            memcpy(sk_hit, sk, sizeof sk);
            hit_attempts = attempt;
            have_hit = 1;
        } else if (!have_ctrl && sk[0] > 0x08) {
            memcpy(pk_ctrl, pk, sizeof pk);
            memcpy(sk_ctrl, sk, sizeof sk);
            ctrl_attempts = attempt;
            have_ctrl = 1;
        }
    }
    if (!have_hit || !have_ctrl) return 3;

    printf("{\"label\": \"%s\", \"sk_size\": %u, \"digest_size\": %u, \"salt_size\": %u, ",
           MQOM3_PARAM_LABEL, (unsigned)MQOM3_SK_SIZE,
           (unsigned)MQOM3_PARAM_DIGEST_SIZE, (unsigned)MQOM3_PARAM_SALT_SIZE);
    if (run_case("honest_sk0_eq_0x03", pk_hit, sk_hit, hit_attempts) != 0) return 4;
    printf(", ");
    if (run_case("honest_sk0_control", pk_ctrl, sk_ctrl, ctrl_attempts) != 0) return 5;
    printf("}\n");
    return 0;
}
"""

TAG_PATCH_PREPARE_OLD = """\t\tret = xof_init(xof_ctx);
\t\tERR(ret, err);
\t\tret = xof_update(xof_ctx, sk, MQOM3_SK_SIZE);"""

TAG_PATCH_PREPARE_NEW = """\t\tret = xof_init(xof_ctx);
\t\tERR(ret, err);
\t\t{ const uint8_t tag_presig_mask = 0x09; ret = xof_update(xof_ctx, &tag_presig_mask, 1); }
\t\tERR(ret, err);
\t\tret = xof_update(xof_ctx, sk, MQOM3_SK_SIZE);"""

TAG_PATCH_FINALIZE_OLD = """\t\tret = xof_init(&xof_ctx);
\t\tERR(ret, err);
\t\tret = xof_update(&xof_ctx, sk, MQOM3_SK_SIZE);"""

TAG_PATCH_FINALIZE_NEW = """\t\tret = xof_init(&xof_ctx);
\t\tERR(ret, err);
\t\t{ const uint8_t tag_presig_mask = 0x09; ret = xof_update(&xof_ctx, &tag_presig_mask, 1); }
\t\tERR(ret, err);
\t\tret = xof_update(&xof_ctx, sk, MQOM3_SK_SIZE);"""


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


def audit_xof_init_sites(src_dir: Path) -> tuple[int, list[str]]:
    total = 0
    untagged: list[str] = []
    for p in sorted(src_dir.rglob("*")):
        if p.suffix not in (".c", ".h") or p.name in ("xof.c", "xof.h"):
            continue
        if "tests" in p.parts or "sha3" in p.parts:
            continue
        lines = p.read_text(encoding="utf-8").splitlines()
        for i, ln in enumerate(lines):
            if re.search(r"\bxof_init(?:_x[48])?\s*\(", ln):
                total += 1
                first_upd = next(
                    (lines[j].strip() for j in range(i + 1, min(len(lines), i + 8)) if "xof_update" in lines[j]),
                    "",
                )
                if not re.search(r",\s*1\s*\)", first_upd):
                    untagged.append(f"{p.relative_to(src_dir)}:{i + 1}")
    return total, untagged


def audit_tag_body_lengths() -> dict[str, dict]:
    sizes: dict[str, tuple[int, int]] = {}
    with PARAMS_CSV.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["Implementation"] == "reference":
                sizes[row["ParameterSet"]] = (int(row["PublicKeyBytes"]), int(row["SecretKeyBytes"]))

    out: dict[str, dict] = {}
    for name, (pk, sk) in sorted(sizes.items()):
        pfile = next((REF / name).glob("mqom3_parameters_cat*.h"))
        txt = pfile.read_text(encoding="utf-8")

        def get(macro: str) -> int:
            m = re.search(rf"#define\s+{macro}\s+(\d+)", txt)
            if not m:
                raise RuntimeError(f"missing {macro} in {pfile}")
            return int(m.group(1))

        sec = get("MQOM3_PARAM_SECURITY")
        tau = get("MQOM3_PARAM_TAU")
        base = get("MQOM3_PARAM_BASE_FIELD")
        ext = get("MQOM3_PARAM_EXT_FIELD")
        eta = sec // ext
        mu = ext // base
        nb_log = get("MQOM3_PARAM_NB_EVALS_LOG")
        mq_n = get("MQOM3_PARAM_MQ_N")
        ot = get("MQOM3_PARAM_OT_VARIANT")
        seed = sec // 8
        digest = 2 * seed
        salt = seed
        fixed = {
            "tag0_XOF0": 2 * seed + 2,
            "tag1_Hash1": tau * 2 * ((eta * mu * base) // 8),
            "tag2_Hash2": pk + tau * digest + digest,
            "tag4_Hash4": 2 * digest,
            "tag5_XOF5": digest,
            "tag6_XOF6": digest + 4 + 2 * seed,
            "tag7_Hash7": 1 + salt + (1 << nb_log) * digest + ((mq_n * base) // 8 - (0 if ot else seed)),
            "tag8_XOF8": digest,
        }
        mstar_len = sk + 31  # sk[1:] || rnd (32 bytes)
        overlaps = [k for k, v in fixed.items() if v == mstar_len]
        out[name] = {
            "sk_bytes": sk,
            "mstar_bytes": mstar_len,
            "fixed_tag_overlaps": overlaps,
        }
    return out


def build_and_run_ct(work: Path, cc: str, make: str) -> dict:
    dst = work / "cat1_gf16_fast_ct"
    shutil.copytree(REF / "mqom3_cat1_gf16_fast_ct", dst)

    res = subprocess.run(
        [make, "-j4", f"CC={cc}", "all"],
        cwd=dst, capture_output=True, text=True, timeout=180,
    )
    if res.returncode != 0:
        raise RuntimeError(f"build failed:\n{res.stdout}\n{res.stderr}")

    dry = subprocess.run(
        [make, "-s", "-B", "-n", f"CC={cc}", "crypto_sign.o"],
        cwd=dst, capture_output=True, text=True, timeout=30, check=True,
    ).stdout
    compile_line = next(
        (ln.strip() for ln in dry.splitlines() if "-o crypto_sign.o" in ln),
        "",
    )
    raw_tokens = shlex.split(compile_line)
    flags: list[str] = []
    skip_next = False
    for tok in raw_tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in ("-o", "-MF", "-MT"):
            skip_next = True
            continue
        if tok in ("-c", "-MMD", "-MP", "crypto_sign.c"):
            continue
        flags.append(tok)

    objs_line = subprocess.run(
        [make, "-s", "print_objects"],
        cwd=dst, capture_output=True, text=True, timeout=30, check=True,
    ).stdout.splitlines()[0].strip()
    objs = shlex.split(objs_line)

    driver = dst / "presig_domain_witness.c"
    driver.write_text(DRIVER_C, encoding="utf-8")

    exe_unmod = dst / "presig_unmodified"
    link1 = subprocess.run(
        [*flags, "-I.", str(driver), *objs, "sha3/libhash.a", "-o", str(exe_unmod)],
        cwd=dst, capture_output=True, text=True, timeout=60,
    )
    if link1.returncode != 0:
        raise RuntimeError(f"link unmodified failed:\n{link1.stdout}\n{link1.stderr}")
    run1 = subprocess.run([str(exe_unmod)], cwd=dst, capture_output=True, text=True, timeout=60, check=True)
    unmod = json.loads(run1.stdout)

    # Tagged-XOF control in temp dir: prepend 1-byte tag 0x09 before sk || rnd in sign_pre.c.
    sp = dst / "sign_pre.c"
    txt = sp.read_text(encoding="utf-8")
    if txt.count(TAG_PATCH_PREPARE_OLD) != 1 or txt.count(TAG_PATCH_FINALIZE_OLD) != 1:
        raise RuntimeError("expected exact Prepare/Finalize untagged xof_init blocks in sign_pre.c")
    txt = txt.replace(TAG_PATCH_PREPARE_OLD, TAG_PATCH_PREPARE_NEW, 1)
    txt = txt.replace(TAG_PATCH_FINALIZE_OLD, TAG_PATCH_FINALIZE_NEW, 1)
    sp.write_text(txt, encoding="utf-8")

    rebuild = subprocess.run(
        [make, "-j4", f"CC={cc}", "sign_pre.o"],
        cwd=dst, capture_output=True, text=True, timeout=60,
    )
    if rebuild.returncode != 0:
        raise RuntimeError(f"rebuild tagged sign_pre.o failed:\n{rebuild.stdout}\n{rebuild.stderr}")

    exe_tagged = dst / "presig_tagged"
    link2 = subprocess.run(
        [*flags, "-I.", str(driver), *objs, "sha3/libhash.a", "-o", str(exe_tagged)],
        cwd=dst, capture_output=True, text=True, timeout=60,
    )
    if link2.returncode != 0:
        raise RuntimeError(f"link tagged failed:\n{link2.stdout}\n{link2.stderr}")
    run2 = subprocess.run([str(exe_tagged)], cwd=dst, capture_output=True, text=True, timeout=60, check=True)
    tagged = json.loads(run2.stdout)

    return {"unmodified": unmod, "tagged_xof_control": tagged}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    make = shutil.which("make")
    if not cc or not make:
        print("SKIP: C compiler and make are required to build MQOM-14 witnesses")
        return 77

    t0 = time.monotonic()
    checks: dict[str, bool] = {}
    measurements: dict[str, object] = {}

    checks["specification_pdf_matches_pinned_sha256"] = SPEC.is_file() and sha256_file(SPEC) == SPEC_SHA256
    ref_dirs = sorted(REF.glob("mqom3_cat*"))
    opt_dirs = sorted(OPT.glob("mqom3_cat*"))
    c_dirs = ref_dirs + opt_dirs
    checks["eighteen_ref_and_eighteen_opt_c_directories"] = len(ref_dirs) == 18 and len(opt_dirs) == 18

    for rel, expected in PINNED_SHARED.items():
        checks[f"pinned_{rel.replace('.', '_')}_across_36_dirs"] = all(
            (d / rel).is_file() and sha256_file(d / rel) == expected for d in c_dirs
        )

    ref_dir = REF / "mqom3_cat1_gf16_fast_ct"
    sign_pre_c = (ref_dir / "sign_pre.c").read_text(encoding="utf-8").splitlines()
    sign_pre_h = (ref_dir / "sign_pre.h").read_text(encoding="utf-8").splitlines()
    keygen_c = (ref_dir / "keygen.c").read_text(encoding="utf-8").splitlines()
    sign_c = (ref_dir / "sign.c").read_text(encoding="utf-8").splitlines()
    dom_h = (ref_dir / "domain_separation.h").read_text(encoding="utf-8").splitlines()

    checks["source_untagged_mask_sk_layout_and_hash3_verified"] = (
        "memcpy(&pk[0], mseed_eq, 2 * MQOM3_PARAM_SEED_SIZE);" in keygen_c[66]
        and "memcpy(&sk[0], mseed_eq, 2 * MQOM3_PARAM_SEED_SIZE);" in keygen_c[69]
        and "spec explicitly uses XOF, not Hash_i/XOF_i" in sign_pre_c[207]
        and "ret = xof_init(xof_ctx);" in sign_pre_c[209]
        and "ret = xof_update(xof_ctx, sk, MQOM3_SK_SIZE);" in sign_pre_c[211]
        and "ret = xof_init(&xof_ctx);" in sign_pre_c[261]
        and "ret = xof_update(&xof_ctx, sk, MQOM3_SK_SIZE);" in sign_pre_c[263]
        and "with no domain-separation tag" in sign_pre_h[83]
        and '#define DOMAIN_SEP_MSGDIGEST   "\\x03"' in dom_h[13]
        and "xof_update(xof_ctx, (const uint8_t*) DOMAIN_SEP_MSGDIGEST, 1);" in sign_c[105]
        and "xof_update(xof_ctx, msg, (size_t)mlen);" in sign_c[107]
    )

    per_dir_xof = {}
    for d in c_dirs:
        tot, unt = audit_xof_init_sites(d)
        per_dir_xof[f"{d.parent.name}/{d.name}"] = {"total": tot, "untagged": unt}
    measurements["xof_init_dirs_audited"] = len(per_dir_xof)
    measurements["xof_init_total_sites"] = per_dir_xof["Reference_Implementation/mqom3_cat1_gf16_fast_ct"]["total"]
    measurements["xof_init_untagged_sites"] = per_dir_xof["Reference_Implementation/mqom3_cat1_gf16_fast_ct"]["untagged"]
    checks["only_presig_mask_sites_untagged_across_all_36_dirs"] = (
        len(per_dir_xof) == 36
        and all(
            v["total"] == 51 and v["untagged"] == ["sign_pre.c:210", "sign_pre.c:262"]
            for v in per_dir_xof.values()
        )
    )

    tag_lengths = audit_tag_body_lengths()
    measurements["parameter_set_tag_length_audit"] = tag_lengths
    checks["zero_fixed_tag_length_overlaps_across_all_18_sets"] = (
        len(tag_lengths) == 18 and all(not v["fixed_tag_overlaps"] for v in tag_lengths.values())
    )

    pdftotext = shutil.which("pdftotext")
    missing = spec_text_check(pdftotext) if pdftotext and checks["specification_pdf_matches_pinned_sha256"] else None
    if missing is None:
        measurements["specification_text_lookup"] = "not run: pdftotext not available"
    else:
        measurements["specification_text_lookup"] = (
            "run with pdftotext on physical pages 43 (§2.5.6) and 68 (Algorithms 44 & 45)"
        )
        measurements["specification_text_markers_missing"] = missing
        checks["specification_section_2_5_6_and_alg_44_45_verified"] = not missing

    with tempfile.TemporaryDirectory(prefix="mqom14_") as td:
        run_data = build_and_run_ct(Path(td), cc, make)

    # Independent Python hashlib.shake_128 cross-check of the live C outputs
    u_hit = run_data["unmodified"]["honest_sk0_eq_0x03"]
    u_ctrl = run_data["unmodified"]["honest_sk0_control"]
    t_hit = run_data["tagged_xof_control"]["honest_sk0_eq_0x03"]
    digest_size = run_data["unmodified"]["digest_size"]
    salt_size = run_data["unmodified"]["salt_size"]

    def py_shake_check(case: dict) -> dict:
        sk = bytes.fromhex(case["sk_hex"])
        rnd = bytes.fromhex(case["rnd_hex"])
        salt = bytes.fromhex(case["salt_hex"])
        masked_head = bytes.fromhex(case["masked_head_hex"])
        hash3_c = bytes.fromhex(case["hash3_mstar_hex"])
        stream_untagged = hashlib.shake_128(sk + rnd).digest(digest_size + salt_size)
        stream_hash3 = hashlib.shake_128(b"\x03" + sk[1:] + rnd).digest(digest_size + salt_size)
        stream_tag09 = hashlib.shake_128(b"\x09" + sk + rnd).digest(digest_size + salt_size)
        salt_mask_observed = bytes(a ^ b for a, b in zip(masked_head[digest_size:], salt))
        return {
            "python_hash3_equals_c_hash3": stream_hash3[:digest_size] == hash3_c,
            "python_hash3_equals_untagged_xof": stream_hash3 == stream_untagged,
            "observed_salt_mask_equals_untagged_xof": salt_mask_observed == stream_untagged[digest_size:],
            "observed_salt_mask_equals_xof3": salt_mask_observed == stream_hash3[digest_size:],
            "observed_salt_mask_equals_tag09_xof": salt_mask_observed == stream_tag09[digest_size:],
        }

    py_unmod_hit = py_shake_check(u_hit)
    py_unmod_ctrl = py_shake_check(u_ctrl)
    py_tagged_hit = py_shake_check(t_hit)

    checks["honest_sk0_0x03_presig_mask_equals_hash3_and_xof3"] = (
        u_hit["sk0"] == 3
        and u_hit["pk0"] == 3
        and u_hit["sk0_equals_pk0"] is True
        and u_hit["verify_rc"] == 0
        and u_hit["untagged_xof_recovers_presig_id"] is True
        and u_hit["untagged_xof_recovers_salt"] is True
        and u_hit["hash3_recovers_presig_id"] is True
        and u_hit["xof3_recovers_salt"] is True
        and u_hit["xof_untagged_equals_xof3_full"] is True
        and py_unmod_hit["python_hash3_equals_c_hash3"] is True
        and py_unmod_hit["python_hash3_equals_untagged_xof"] is True
        and py_unmod_hit["observed_salt_mask_equals_untagged_xof"] is True
        and py_unmod_hit["observed_salt_mask_equals_xof3"] is True
    )
    checks["honest_sk0_non_0x03_control_no_overlap"] = (
        u_ctrl["sk0"] != 3
        and u_ctrl["sk0_equals_pk0"] is True
        and u_ctrl["verify_rc"] == 0
        and u_ctrl["untagged_xof_recovers_presig_id"] is True
        and u_ctrl["untagged_xof_recovers_salt"] is True
        and u_ctrl["hash3_recovers_presig_id"] is False
        and u_ctrl["xof3_recovers_salt"] is False
        and u_ctrl["xof_untagged_equals_xof3_full"] is False
        and py_unmod_ctrl["python_hash3_equals_c_hash3"] is True
        and py_unmod_ctrl["python_hash3_equals_untagged_xof"] is False
        and py_unmod_ctrl["observed_salt_mask_equals_untagged_xof"] is True
        and py_unmod_ctrl["observed_salt_mask_equals_xof3"] is False
    )
    checks["tagged_xof_0x09_control_eliminates_overlap_even_for_sk0_0x03"] = (
        t_hit["sk0"] == 3
        and t_hit["pk0"] == 3
        and t_hit["verify_rc"] == 0
        and t_hit["untagged_xof_recovers_presig_id"] is False
        and t_hit["hash3_recovers_presig_id"] is False
        and t_hit["xof3_recovers_salt"] is False
        and py_tagged_hit["observed_salt_mask_equals_tag09_xof"] is True
        and py_tagged_hit["observed_salt_mask_equals_xof3"] is False
    )

    # Strip verbose hex blobs from summary output while keeping exact digests/counts
    def summarize_case(c: dict, py_c: dict) -> dict:
        return {
            "keygen_attempts": c["keygen_attempts"],
            "sk0": c["sk0"],
            "pk0": c["pk0"],
            "sk0_equals_pk0": c["sk0_equals_pk0"],
            "presig_data_size": c["presig_data_size"],
            "verify_rc": c["verify_rc"],
            "untagged_xof_recovers_presig_id": c["untagged_xof_recovers_presig_id"],
            "untagged_xof_recovers_salt": c["untagged_xof_recovers_salt"],
            "hash3_recovers_presig_id": c["hash3_recovers_presig_id"],
            "xof3_recovers_salt": c["xof3_recovers_salt"],
            "xof_untagged_equals_xof3_full": c["xof_untagged_equals_xof3_full"],
            "hash3_mstar_prefix16_hex": c["hash3_mstar_hex"][:32],
            "python_shake128_crosscheck": py_c,
        }

    measurements["cat1_gf16_fast_ct_unmodified"] = {
        "sk_size": run_data["unmodified"]["sk_size"],
        "digest_size": digest_size,
        "salt_size": salt_size,
        "honest_sk0_eq_0x03": summarize_case(u_hit, py_unmod_hit),
        "honest_sk0_control": summarize_case(u_ctrl, py_unmod_ctrl),
    }
    measurements["cat1_gf16_fast_ct_tagged_xof_0x09_control"] = {
        "honest_sk0_eq_0x03": summarize_case(t_hit, py_tagged_hit),
    }
    measurements["elapsed_seconds"] = round(time.monotonic() - t0, 2)

    result = {
        "candidate": CANDIDATE,
        "evidence": (
            "Pinned MQOM-spec.pdf (§2.5.6 physical p.43 / printed p.39 and "
            "Algorithms 44-45 physical p.68 / printed p.64), 36-directory C source "
            "audit (51 xof_init sites: only sign_pre.c:210 and :262 untagged; zero "
            "fixed-length tag collisions across all 18 sets), and live unmodified "
            "mqom3_cat1_gf16_fast_ct execution proving that for an honest keypair "
            "with public sk[0] == pk[0] == 0x03, the PreSign mask prefix equals "
            "Hash_3(sk[1:] || rnd) byte-for-byte (recovering presig_id and salt "
            "and matching Python SHAKE-128), alongside sk[0] != 0x03 and tagged "
            "0x09-XOF controls."
        ),
        "checks": checks,
        "measurements": measurements,
        "source_sha256": {
            "MQOM-spec.pdf": SPEC_SHA256,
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
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
