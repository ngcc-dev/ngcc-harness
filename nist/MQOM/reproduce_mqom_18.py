#!/usr/bin/env python3
"""Reproduce MQOM-18: Bundled Keccak sponge carries CVE-2022-37454 and crashes
or hangs scoped C signing and verification paths on ~4 GiB messages.

Runtime witnesses cover only the tested Category-1 CT/OT host builds; the other
directories are source-pinned. Signing requires a key/signing oracle or prepared
state. No attacker-controlled ~4 GiB route through times4/times8 in the reviewed
signature/keygen call graphs is asserted, and separate low-level XOF APIs and
external/Python XOF implementations are outside this finding.

Checks:
  1. Pins SHA-256 digests across all 36 C directories (18 Reference_Implementation
     + 18 Optimized_Implementation, verifying complete file-by-file byte-identity
     between Optimized and Reference) for sha3/KeccakSponge.inc,
     sha3/KeccakSpongetimes4.inc, sha3/KeccakSpongetimes8.inc, sign.c,
     sign_memopt.c, sign_pre.c, verify_stream_ct.c, verify_stream_ot.c,
     crypto_sign.c, xof.h, sample_challenge_sign.h, blc/blc_convert.h,
     expand_mq.c, and piop/piop_common.h, plus confirms
     Reference_Implementation_Python uses stdlib hashlib.shake_128 /
     hashlib.shake_256 (outside the bundled-C-sponge finding).
  2. Audits all seven Hash_3 message-hashing entry points (Sign_default,
     Verify_default, Sign_memopt, Verify_memopt, Sign_Finalize,
     CT_StreamedVerify_Finalize, OT_StreamedVerify_Finalize) and confirms every
     path absorbs 1-byte DOMAIN_SEP_MSGDIGEST ("\\x03", setting byteIOIndex == 1)
     into stack-allocated xof_ctx immediately before xof_update(..., msg, mlen)
     — and in Verify_default / Verify_memopt before DeriveChallenge or any
     signature/public-key check. Also audits every times4/times8 call in the
     four reviewed signature/keygen files and requires its length argument to
     be one of the pinned compile-time fixed-size expressions (38 calls total).
  3. Host guard: requires 64-bit size_t, 32-bit unsigned int, gcc, make, and a working ~4.1 GiB
     PROT_READ MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE mmap probe (exiting
     77 SKIP if unavailable).
  4. Compiles unmodified mqom3_cat1_gf16_fast_ct and mqom3_cat1_gf16_fast_ot
     (default and VERIFY_MEMOPT=1 / SIGN_MEMOPT=1) plus a CVE-2022-37454-patched
     temporary copy in tempfile.TemporaryDirectory() via make CC=gcc, and
     PASS-gates:
       - mlen = 2^32 - 1 (0xFFFFFFFF): deterministic SIGSEGV (-11) across
         crypto_sign_verify and crypto_sign_open (default and VERIFY_MEMOPT=1)
         on all-zero sig and all-zero pk, crypto_sign_signature (default and
         SIGN_MEMOPT=1), crypto_sign_finalize, and CT_StreamedVerify_Finalize /
         OT_StreamedVerify_Finalize (streamed in two chunks with a public
         DeriveChallenge-valid header and zero pk);
       - mlen = 2^32 (0x100000000) and mlen = 2^32 + 16 (0x100000010):
         deterministic infinite loop caught by alarm(1) (SIGALRM, -14);
       - Controls: honest sign/verify/open/finalize/streamed-verify return 0;
         mlen = 2^32 - 2 (0xFFFFFFFE) returns -1 cleanly on unmodified native
         -O3 build; patched scalar KeccakSponge.inc (with times4/times8 also
         patched in the temporary source copy) returns -1 cleanly for
         mlen = 2^32 - 1, 2^32, and 2^32 + 16 without crashing or hanging.

Exit status: 0 PASS, 1 FAIL, 77 SKIP.
"""

from __future__ import annotations

import os
import sys

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import mmap
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "submission/submission_package_v3"
C_REF = PKG / "Reference_Implementation"
C_OPT = PKG / "Optimized_Implementation"
PY_REF = PKG / "Reference_Implementation_Python"

CANDIDATE = "MQOM-18"

PINNED_36 = {
    "sha3/KeccakSponge.inc": "c28166b9ce0f2c70d1ee01f6308568b10a124d113f24ef3d6859b475f54beb3e",
    "sha3/KeccakSpongetimes4.inc": "f39d6eefd8b83e6b9cca7a2f36a4a3d98008fc970e15c88be018ae5bdce7ff25",
    "sha3/KeccakSpongetimes8.inc": "a6033247a1f98a4e36fa28fd9db2030cb0c20d2fe6e4124493c13c971ea149a7",
    "sign.c": "c39565e40a87bbef179bb5b8eaef7bfed4f6c1526499bd1f550ab0451ff6b04c",
    "sign_memopt.c": "63342497b8904bbeffb01020afdef39e80aa2d52a67c6700d06dc17083958c64",
    "sign_pre.c": "17d74fc6fcb043f2807b80eebf1e9daf437df3aaeb96a61c69a602d6e26532b0",
    "verify_stream_ct.c": "d3c42329ed712b0a7bf1fcf53db64d4aeaca556d65cee8880d97736a8f7f07fa",
    "verify_stream_ot.c": "79019c5ef16a0afba56e9043efa67194be887d57bbb3ad8cfcee50c6ceb00635",
    "crypto_sign.c": "4ad08581020743fbcfc9ef3b26c969585160991e2b7da584a15c5c56c03dbd62",
    "xof.h": "dbeff499d8f091fd589e93847ce570894f654b45b21ed03ac2a20a9f18d54c4d",
    "sample_challenge_sign.h": "26d904202841f16fef34585845db3e5740a7c7bb5b0f869ec43997405a4aecb7",
    "blc/blc_convert.h": "6b76a60c19df17f763a0a01aa4d5668093d9c5c51114890ee3be3afbf34021e5",
    "expand_mq.c": "2bbf65af477e2e2b147669b029563b0ce3dfbc28d08e025afbcdcf15ddad72bb",
    "piop/piop_common.h": "8d9d2a274b9ff09cac467f485ea1ed8836e36bc08dfdd282f3c31d7f43146001",
}

HASH3_ANCHORS = (
    ("Sign_default", "sign.c", 106, 109, "xof_ctx"),
    ("Verify_default", "sign.c", 267, 270, "xof_ctx"),
    ("Sign_memopt", "sign_memopt.c", 212, 215, "xof_ctx"),
    ("Verify_memopt", "sign_memopt.c", 468, 471, "xof_ctx"),
    ("Sign_Finalize", "sign_pre.c", 305, 308, "&xof_ctx"),
    ("CT_StreamedVerify_Finalize", "verify_stream_ct.c", 222, 225, "&xof_ctx"),
    ("OT_StreamedVerify_Finalize", "verify_stream_ot.c", 268, 271, "&xof_ctx"),
)

MAP_PROBE_LEN = 0x100010000  # ~4.00006 GiB (covers 2^32 + 16 + CRYPTO_BYTES)

DRIVER_C = r"""
#define _GNU_SOURCE
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "api.h"
#include "sign_pre.h"
#include "verify_stream.h"
#include "sample_challenge_sign.h"

int randombytes(unsigned char *x, unsigned long long xlen) {
    for (unsigned long long i = 0; i < xlen; i++) {
        x[i] = (unsigned char)(i * 29u + 7u);
    }
    return 0;
}

static uint8_t *map_readonly_region(size_t map_len) {
    int flags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef MAP_NORESERVE
    flags |= MAP_NORESERVE;
#endif
    void *p = mmap(NULL, map_len, PROT_READ, flags, -1, 0);
    if (p == MAP_FAILED) {
        return NULL;
    }
#ifdef MADV_HUGEPAGE
    (void)madvise(p, map_len, MADV_HUGEPAGE);
#endif
    return (uint8_t *)p;
}

static void build_public_stream_sig(uint8_t full_sig[CRYPTO_BYTES]) {
    memset(full_sig, 0, CRYPTO_BYTES);
    for (unsigned int i = 0; i < MQOM3_PARAM_DIGEST_SIZE; i++) {
        full_sig[i] = (uint8_t)(0x40u + i);
    }
    uint16_t i_star[MQOM3_PARAM_TAU];
    uint8_t nonce[4] = {0};
    if (SampleChallenge(full_sig, i_star, nonce) != 0) {
        fprintf(stderr, "SampleChallenge failed on public sig_id\n");
        _exit(30);
    }
    memcpy(&full_sig[MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE], nonce, 4);
}

static int run_one_action(const char *action, const uint8_t *buf, unsigned long long mlen) {
    uint8_t pk[CRYPTO_PUBLICKEYBYTES] = {0};
    uint8_t sk[CRYPTO_SECRETKEYBYTES] = {0};
    uint8_t sig[CRYPTO_BYTES] = {0};
    unsigned long long siglen = 0, out_mlen = 0;

    if (strcmp(action, "verify") == 0) {
        return crypto_sign_verify(sig, CRYPTO_BYTES, buf, mlen, pk);
    }
    if (strcmp(action, "open") == 0) {
        uint8_t dummy_m[16];
        return crypto_sign_open(dummy_m, &out_mlen, buf, mlen + CRYPTO_BYTES, pk);
    }
    if (strcmp(action, "sign") == 0) {
        return crypto_sign_signature(sig, &siglen, buf, mlen, sk);
    }
    if (strcmp(action, "finalize") == 0) {
        uint8_t presig[MQOM3_PRESIG_SIZE] = {0};
        return crypto_sign_finalize(sig, &siglen, buf, mlen, sk, presig);
    }
    if (strcmp(action, "stream") == 0) {
        uint8_t full_sig[CRYPTO_BYTES];
        build_public_stream_sig(full_sig);
        stream_verify_ctx_t *ctx = StreamedVerify_Init(pk);
        if (ctx == NULL) {
            _exit(31);
        }
        /* Feed public signature in two chunks into Update before Finalize(msg, mlen). */
        if (StreamedVerify_Update(ctx, full_sig, 20) != 0) {
            _exit(32);
        }
        if (StreamedVerify_Update(ctx, full_sig + 20, CRYPTO_BYTES - 20) != 0) {
            _exit(33);
        }
        int rc = StreamedVerify_Finalize(ctx, buf, mlen);
        StreamedVerify_Clean(ctx);
        return rc;
    }
    _exit(34);
}

static int run_child_signal(const char *action, const uint8_t *buf,
                            unsigned long long mlen, unsigned int alarm_sec,
                            int *out_sig, int *out_rc) {
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
#ifdef __linux__
        /* Prevent kernel core_pattern pipe helpers (e.g. apport/systemd-coredump)
         * from stalling each expected SIGSEGV child while preserving WTERMSIG. */
        (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
        struct rlimit rl = {0, 0};
        (void)setrlimit(RLIMIT_CORE, &rl);
        if (alarm_sec > 0) {
            alarm(alarm_sec);
        }
        int rc = run_one_action(action, buf, mlen);
        _exit((rc == -1) ? 0 : (rc == 0 ? 1 : 2));
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) {
        return -1;
    }
    if (WIFSIGNALED(status)) {
        *out_sig = WTERMSIG(status);
        *out_rc = -(*out_sig);
    } else if (WIFEXITED(status)) {
        *out_sig = 0;
        *out_rc = WEXITSTATUS(status);
    } else {
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    struct rlimit rl = {0, 0};
    (void)setrlimit(RLIMIT_CORE, &rl);

    if (argc < 2) {
        return 2;
    }
    const char *suite = argv[1];

    if (strcmp(suite, "honest") == 0) {
        uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
        uint8_t msg[24] = "mqom-18 honest control";
        uint8_t sig[CRYPTO_BYTES], sm[24 + CRYPTO_BYTES], m_out[24 + CRYPTO_BYTES];
        uint8_t presig[MQOM3_PRESIG_SIZE];
        unsigned long long siglen = 0, smlen = 0, mlen_out = 0;

        if (crypto_sign_keypair(pk, sk) != 0) return 10;
        if (crypto_sign_signature(sig, &siglen, msg, sizeof(msg), sk) != 0) return 11;
        if (crypto_sign_verify(sig, siglen, msg, sizeof(msg), pk) != 0) return 12;
        if (crypto_sign(sm, &smlen, msg, sizeof(msg), sk) != 0) return 13;
        if (crypto_sign_open(m_out, &mlen_out, sm, smlen, pk) != 0) return 14;
        if (mlen_out != sizeof(msg) || memcmp(m_out, msg, sizeof(msg)) != 0) return 15;
        if (crypto_sign_prepare(presig, sk) != 0) return 16;
        if (crypto_sign_finalize(sig, &siglen, msg, sizeof(msg), sk, presig) != 0) return 17;
        if (crypto_sign_verify(sig, siglen, msg, sizeof(msg), pk) != 0) return 18;

        stream_verify_ctx_t *ctx = StreamedVerify_Init(pk);
        if (!ctx) return 19;
        if (StreamedVerify_Update(ctx, sig, 20) != 0) return 20;
        if (StreamedVerify_Update(ctx, sig + 20, CRYPTO_BYTES - 20) != 0) return 21;
        if (StreamedVerify_Finalize(ctx, msg, sizeof(msg)) != 0) return 22;
        StreamedVerify_Clean(ctx);
        printf("honest=PASS\n");
        return 0;
    }

    const size_t map_len = (size_t)0x100010000ULL;
    uint8_t *buf = map_readonly_region(map_len);
    if (buf == NULL) {
        return 77;
    }

    if (strcmp(suite, "crashes") == 0) {
        const char *actions[] = {"verify", "open", "sign", "finalize", "stream"};
        for (size_t k = 0; k < sizeof(actions) / sizeof(actions[0]); k++) {
            int sig_num = 0, rc = 0;
            if (run_child_signal(actions[k], buf, 0xFFFFFFFFULL, 5, &sig_num, &rc) != 0) {
                return 40;
            }
            printf("crash_%s=%d\n", actions[k], rc);
            if (sig_num != SIGSEGV) {
                return 41;
            }
        }
        return 0;
    }

    if (strcmp(suite, "crash_memopt") == 0) {
        const char *actions[] = {"verify", "open", "sign"};
        for (size_t k = 0; k < sizeof(actions) / sizeof(actions[0]); k++) {
            int sig_num = 0, rc = 0;
            if (run_child_signal(actions[k], buf, 0xFFFFFFFFULL, 5, &sig_num, &rc) != 0) {
                return 42;
            }
            printf("crash_memopt_%s=%d\n", actions[k], rc);
            if (sig_num != SIGSEGV) {
                return 43;
            }
        }
        return 0;
    }

    if (strcmp(suite, "hang") == 0) {
        if (argc < 4) return 2;
        const char *action = argv[2];
        unsigned long long mlen = strtoull(argv[3], NULL, 0);
        int sig_num = 0, rc = 0;
        if (run_child_signal(action, buf, mlen, 1, &sig_num, &rc) != 0) {
            return 44;
        }
        printf("hang_%s_0x%llx=%d\n", action, mlen, rc);
        return (sig_num == SIGALRM) ? 0 : 45;
    }

    if (strcmp(suite, "run_rc") == 0) {
        if (argc < 4) return 2;
        const char *action = argv[2];
        unsigned long long mlen = strtoull(argv[3], NULL, 0);
        int rc = run_one_action(action, buf, mlen);
        printf("rc_%s_0x%llx=%d\n", action, mlen, rc);
        return (rc == -1) ? 0 : 50;
    }

    return 2;
}
"""


def skip(msg: str) -> None:
    print(f"SKIP [{CANDIDATE}]: {msg}")
    sys.exit(77)


def fail(msg: str) -> None:
    print(f"FAIL [{CANDIDATE}]: {msg}")
    sys.exit(1)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_pinned_sources() -> list[str]:
    if not C_REF.is_dir() or not C_OPT.is_dir():
        skip("missing Reference_Implementation or Optimized_Implementation tree")

    ref_dirs = sorted(p.name for p in C_REF.iterdir() if p.is_dir())
    opt_dirs = sorted(p.name for p in C_OPT.iterdir() if p.is_dir())
    if len(ref_dirs) != 18 or ref_dirs != opt_dirs:
        fail(f"expected 18 matching Reference/Optimized directories, got {len(ref_dirs)} / {len(opt_dirs)}")

    for d in ref_dirs:
        r_files = sorted(p.relative_to(C_REF / d) for p in (C_REF / d).rglob("*") if p.is_file())
        o_files = sorted(p.relative_to(C_OPT / d) for p in (C_OPT / d).rglob("*") if p.is_file())
        if r_files != o_files:
            fail(f"{d}: Reference vs Optimized file list mismatch")
        for rel in r_files:
            if (C_REF / d / rel).read_bytes() != (C_OPT / d / rel).read_bytes():
                fail(f"{d}/{rel}: Reference vs Optimized byte mismatch")

    for rel, expected in PINNED_36.items():
        for base in (C_REF, C_OPT):
            for d in ref_dirs:
                actual = sha256_bytes((base / d / rel).read_bytes())
                if actual != expected:
                    fail(f"{base.name}/{d}/{rel}: SHA-256 {actual} != {expected}")

    # Python uses stdlib hashlib.shake_*; it is outside this bundled-C finding.
    py_shake = PY_REF / "mqom/shake.py"
    if not py_shake.is_file():
        fail("missing Reference_Implementation_Python/mqom/shake.py")
    shake_txt = py_shake.read_text()
    if "hashlib.shake_128()" not in shake_txt or "hashlib.shake_256()" not in shake_txt:
        fail("unexpected shake.py implementation in Reference_Implementation_Python")

    # Verify all 7 Hash_3 entry points and pre-DeriveChallenge ordering
    rep = C_REF / "mqom3_cat1_gf16_fast_ct"
    rep_ot = C_REF / "mqom3_cat1_gf16_fast_ot"
    for fn_name, fname, l_start, l_end, ctx_expr in HASH3_ANCHORS:
        base_dir = rep_ot if fname == "verify_stream_ot.c" else rep
        lines = (base_dir / fname).read_text().splitlines()
        snippet = "\n".join(lines[l_start - 1 : l_end])
        expected_dom = f"ret = xof_update({ctx_expr}, (const uint8_t*) DOMAIN_SEP_MSGDIGEST, 1);"
        expected_msg = f"ret = xof_update({ctx_expr}, msg, (size_t)mlen);"
        if expected_dom not in snippet or expected_msg not in snippet:
            fail(f"{fn_name} ({fname}:{l_start}-{l_end}) anchor mismatch:\n{snippet}")

    # Confirm Verify_default and Verify_memopt run Hash_3 before DeriveChallenge
    sign_lines = (rep / "sign.c").read_text().splitlines()
    vdef_dc = next(i for i, ln in enumerate(sign_lines, 1) if "DeriveChallenge(" in ln and i > 230)
    if not (267 < vdef_dc):
        fail(f"Verify_default DeriveChallenge line {vdef_dc} not after Hash_3 line 267")

    smem_lines = (rep / "sign_memopt.c").read_text().splitlines()
    vmem_dc = next(i for i, ln in enumerate(smem_lines, 1) if "DeriveChallenge(" in ln and i > 420)
    if not (468 < vmem_dc):
        fail(f"Verify_memopt DeriveChallenge line {vmem_dc} not after Hash_3 line 468")

    # The parallel templates have the primitive defect, but every reviewed
    # signature/keygen call uses a compile-time fixed-size length. Do not imply
    # attacker-controlled ~4 GiB reachability through these call graphs.
    fixed_xof_calls = {
        "sample_challenge_sign.h": 12,
        "blc/blc_convert.h": 12,
        "expand_mq.c": 8,
        "piop/piop_common.h": 6,
    }
    allowed_fixed_lengths = {
        "1",
        "2",
        "2 * MQOM3_PARAM_SEED_SIZE",
        "BLC_HASH7_DELTAX_SIZE",
        "MQOM3_PARAM_DIGEST_SIZE",
        "MQOM3_PARAM_GRIND_NONCE_BYTES",
        "MQOM3_PARAM_SEED_SIZE",
        "MQOM3_PARAM_SEED_EQ_SIZE",
        "MQOM3_PARAM_SALT_SIZE",
        "MQOM3_PARAM_TAU * 2",
        "MQOM3_PARAM_NB_EVALS * MQOM3_PARAM_DIGEST_SIZE",
        "MQOM3_PARAM_ETA * BYTE_SIZE_FIELD_EXT(MQOM3_PARAM_MQ_M / MQOM3_PARAM_MU)",
    }
    total_fixed_calls = 0
    for rel, expected_count in fixed_xof_calls.items():
        text = (rep / rel).read_text()
        calls = re.findall(r"xof_(?:update|squeeze)_(?:x4|x8)\([^;]*?\);", text, re.S)
        if len(calls) != expected_count:
            fail(f"{rel}: expected {expected_count} parallel XOF calls, found {len(calls)}")
        for call in calls:
            length = call[:-2].rsplit(",", 1)[1].strip()
            if length not in allowed_fixed_lengths:
                fail(f"{rel}: non-fixed or unreviewed parallel XOF length: {length}")
        total_fixed_calls += len(calls)
    if total_fixed_calls != 38:
        fail(f"expected 38 fixed-size parallel XOF calls, found {total_fixed_calls}")

    # Confirm CVE-2022-37454 32-bit partialBlock pattern in all 3 sponge templates
    for inc in ("sha3/KeccakSponge.inc", "sha3/KeccakSpongetimes4.inc", "sha3/KeccakSpongetimes8.inc"):
        inc_txt = (rep / inc).read_text()
        if (
            "partialBlock = (unsigned int)(dataByteLen - i);" not in inc_txt
            or "if (partialBlock+instance->byteIOIndex > rateInBytes)" not in inc_txt
        ):
            fail(f"{inc}: missing expected CVE-2022-37454 pattern")

    return ref_dirs


def check_host_prereqs() -> None:
    if ctypes.sizeof(ctypes.c_size_t) != 8:
        skip("requires 64-bit platform (sizeof(size_t) == 8)")
    if ctypes.sizeof(ctypes.c_uint) != 4:
        skip("requires 32-bit unsigned int (sizeof(unsigned int) == 4)")
    if os.name != "posix":
        skip("requires POSIX platform with mmap/fork/alarm")
    for tool in ("gcc", "make"):
        if shutil.which(tool) is None:
            skip(f"missing required build tool: {tool}")

    # Probe ~4.1 GiB anonymous read-only virtual mapping via ctypes mmap
    libc_name = "libc.so.6" if sys.platform.startswith("linux") else None
    try:
        libc = ctypes.CDLL(libc_name, use_errno=True)
        libc.mmap.restype = ctypes.c_void_p
        libc.mmap.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_long,
        ]
        libc.munmap.restype = ctypes.c_int
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        map_noreserve = getattr(mmap, "MAP_NORESERVE", 0x4000 if sys.platform.startswith("linux") else 0)
        flags = mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS | map_noreserve
        addr = libc.mmap(None, MAP_PROBE_LEN, mmap.PROT_READ, flags, -1, 0)
        if addr is None or addr == ctypes.c_void_p(-1).value:
            skip("host cannot mmap ~4.1 GiB PROT_READ MAP_ANONYMOUS | MAP_NORESERVE region")
        libc.munmap(ctypes.c_void_p(addr), MAP_PROBE_LEN)
    except Exception as exc:
        skip(f"mmap probe unavailable: {exc}")


def patch_cve_2022_37454(work_dir: Path) -> None:
    old_block = (
        "            partialBlock = (unsigned int)(dataByteLen - i);\n"
        "            if (partialBlock+instance->byteIOIndex > rateInBytes)\n"
        "                partialBlock = rateInBytes-instance->byteIOIndex;"
    )
    new_block = (
        "            if (dataByteLen - i > (size_t)(rateInBytes - instance->byteIOIndex))\n"
        "                partialBlock = rateInBytes - instance->byteIOIndex;\n"
        "            else\n"
        "                partialBlock = (unsigned int)(dataByteLen - i);"
    )
    for inc in ("sha3/KeccakSponge.inc", "sha3/KeccakSpongetimes4.inc", "sha3/KeccakSpongetimes8.inc"):
        p = work_dir / inc
        txt = p.read_text()
        count = txt.count(old_block)
        if count != 2:
            fail(f"{inc}: expected 2 occurrences of vulnerable partialBlock pattern, found {count}")
        p.write_text(txt.replace(old_block, new_block))


def build_variant(src_dir: Path, work_dir: Path, extra_make_args: tuple[str, ...]) -> Path:
    shutil.copytree(src_dir, work_dir)
    (work_dir / "driver_18.c").write_text(DRIVER_C)
    cmd = ["make", "-j4", "CC=gcc", *extra_make_args, "EXTRA_SRC=driver_18.c", "all"]
    res = subprocess.run(cmd, cwd=work_dir, capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"build failed in {work_dir.name}:\n{res.stdout}\n{res.stderr}")

    objs = sorted(
        str(p)
        for p in work_dir.rglob("*.o")
        if not p.is_relative_to(work_dir / "sha3")
    )
    exe = work_dir / "driver_18"
    link_cmd = ["gcc", "-O3", *objs, str(work_dir / "sha3/libhash.a"), "-o", str(exe)]
    lres = subprocess.run(link_cmd, cwd=work_dir, capture_output=True, text=True)
    if lres.returncode != 0:
        fail(f"link failed in {work_dir.name}:\n{lres.stderr}")
    return exe


def build_patched_from_built(built_ct_dir: Path, work_dir: Path) -> Path:
    shutil.copytree(built_ct_dir, work_dir)
    patch_cve_2022_37454(work_dir)
    for p in (work_dir / "sha3").rglob("*.o"):
        p.unlink()
    libhash = work_dir / "sha3/libhash.a"
    if libhash.exists():
        libhash.unlink()
    res = subprocess.run(["make", "-j4", "CC=gcc", "libhash"], cwd=work_dir, capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"patched libhash build failed:\n{res.stdout}\n{res.stderr}")
    objs = sorted(
        str(p)
        for p in work_dir.rglob("*.o")
        if not p.is_relative_to(work_dir / "sha3")
    )
    exe = work_dir / "driver_18"
    lres = subprocess.run(["gcc", "-O3", *objs, str(libhash), "-o", str(exe)], cwd=work_dir, capture_output=True, text=True)
    if lres.returncode != 0:
        fail(f"patched link failed:\n{lres.stderr}")
    return exe


def run_driver(exe: Path, *args: str, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    res = subprocess.run([str(exe), *args], cwd=exe.parent, capture_output=True, text=True, timeout=timeout)
    if res.returncode == 77:
        skip("runtime ~4.1 GiB mmap returned MAP_FAILED")
    return res


def main() -> None:
    t0 = time.monotonic()
    verify_pinned_sources()
    check_host_prereqs()
    print(f"[1/4] 36-directory SHA-256 source pin, Python scope check, 7-site Hash_3 audit, and 38 fixed-size parallel-XOF calls: PASS ({time.monotonic() - t0:.2f}s)")

    with tempfile.TemporaryDirectory(prefix="mqom18_") as tmp:
        tmp_p = Path(tmp)
        src_ct = C_REF / "mqom3_cat1_gf16_fast_ct"
        src_ot = C_REF / "mqom3_cat1_gf16_fast_ot"
        memopt_flags = ("VERIFY_MEMOPT=1", "SIGN_MEMOPT=1", "USE_PIOP_CACHE=0")
        specs = {
            "ct_default": (src_ct, tmp_p / "ct_default", ()),
            "ct_memopt": (src_ct, tmp_p / "ct_memopt", memopt_flags),
            "ot_default": (src_ot, tmp_p / "ot_default", ()),
            "ot_memopt": (src_ot, tmp_p / "ot_memopt", memopt_flags),
        }

        t_b = time.monotonic()
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = {
                name: pool.submit(build_variant, sdir, wdir, flags)
                for name, (sdir, wdir, flags) in specs.items()
            }
            exes = {name: fut.result() for name, fut in futs.items()}
        exes["ct_patched"] = build_patched_from_built(tmp_p / "ct_default", tmp_p / "ct_patched")
        print(f"[2/4] Built 5 clean/patched CT & OT targets in temporary directory: PASS ({time.monotonic() - t_b:.2f}s)")

        # Honest controls
        for name in ("ct_default", "ot_default", "ct_patched"):
            r = run_driver(exes[name], "honest")
            if r.returncode != 0:
                fail(f"{name} honest control failed (rc={r.returncode}): {r.stdout} {r.stderr}")

        # SIGSEGV witnesses (mlen = 2^32 - 1) and infinite-loop SIGALRM witnesses (mlen = 2^32, 2^32 + 16)
        signal_jobs = [
            ("ct_default_crashes", exes["ct_default"], ("crashes",)),
            ("ot_default_crashes", exes["ot_default"], ("crashes",)),
            ("ct_memopt_crashes", exes["ct_memopt"], ("crash_memopt",)),
            ("ot_memopt_crashes", exes["ot_memopt"], ("crash_memopt",)),
            ("ct_default_verify_2p32", exes["ct_default"], ("hang", "verify", "0x100000000")),
            ("ct_default_verify_2p32p16", exes["ct_default"], ("hang", "verify", "0x100000010")),
            ("ct_default_stream_2p32", exes["ct_default"], ("hang", "stream", "0x100000000")),
            ("ct_memopt_verify_2p32", exes["ct_memopt"], ("hang", "verify", "0x100000000")),
            ("ot_default_verify_2p32", exes["ot_default"], ("hang", "verify", "0x100000000")),
            ("ot_default_verify_2p32p16", exes["ot_default"], ("hang", "verify", "0x100000010")),
            ("ot_default_stream_2p32", exes["ot_default"], ("hang", "stream", "0x100000000")),
        ]
        with ThreadPoolExecutor(max_workers=len(signal_jobs)) as pool:
            sig_futs = {
                lbl: pool.submit(run_driver, exe, *args, timeout=15.0)
                for lbl, exe, args in signal_jobs
            }
            for lbl, fut in sig_futs.items():
                r = fut.result()
                if r.returncode != 0:
                    fail(f"{lbl} signal witness failed (rc={r.returncode}): {r.stdout} {r.stderr}")
        print("[3/4] Tested-host SIGSEGV (mlen = 2^32 - 1) and SIGALRM hang (mlen = 2^32, 2^32 + 16) across the exercised Category-1 CT/OT APIs: PASS")

        # Run unmodified boundary control (mlen = 2^32 - 2) and patched 4 GiB controls in parallel across 4 cores
        t_c = time.monotonic()
        control_jobs = [
            ("unmodified_u32m2", exes["ct_default"], ("run_rc", "verify", "0xFFFFFFFE")),
            ("patched_u32m1", exes["ct_patched"], ("run_rc", "verify", "0xFFFFFFFF")),
            ("patched_u32", exes["ct_patched"], ("run_rc", "verify", "0x100000000")),
            ("patched_stream_u32p16", exes["ct_patched"], ("run_rc", "stream", "0x100000010")),
        ]
        with ThreadPoolExecutor(max_workers=4) as pool:
            ctrl_futs = {
                lbl: pool.submit(run_driver, exe, *args, timeout=45.0)
                for lbl, exe, args in control_jobs
            }
            for lbl, fut in ctrl_futs.items():
                r = fut.result()
                if r.returncode != 0:
                    fail(f"{lbl} ~4 GiB control failed (rc={r.returncode}): {r.stdout} {r.stderr}")
        print(
            f"[4/4] Controls (honest=0, mlen=2^32-2 -> -1, patched mlen=2^32-1/2^32/2^32+16 -> -1): "
            f"PASS ({time.monotonic() - t_c:.2f}s)"
        )

    print(f"PASS [{CANDIDATE}] all checks passed in {time.monotonic() - t0:.2f}s")


if __name__ == "__main__":
    main()
