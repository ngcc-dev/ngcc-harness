#!/usr/bin/env python3
"""Reproduce MQOM-13: Verify_default and Verify_memopt read sig_id from the
caller's signature buffer twice (TOCTOU double-fetch), whereas StreamedVerify
and a local stack-copy patch read sig_id once.

Checks:
  1. Pins SHA-256 digests of MQOM-spec.pdf and six shared C files (sign.c,
     sign_memopt.c, sign.h, crypto_sign.c, verify_stream_ct.c,
     verify_stream_ot.c) across all 36 C directories (18 Reference_Implementation
     + 18 Optimized_Implementation).
  2. Verifies exact source lines for both sig_id read sites in Verify_default
     (sign.c:255, 283, 289, 343) and Verify_memopt (sign_memopt.c:456, 484, 665),
     plus the read-once header copy in StreamedVerify (verify_stream_ct.c:34-35,
     verify_stream_ot.c:36-37).
  3. When pdftotext is installed, verifies Algorithm 4 (Verif) on physical p.27
     (printed p.23) of MQOM-spec.pdf.
  4. Builds unmodified mqom3_cat1_gf16_fast_ct and mqom3_cat1_gf16_fast_ot in a
     temporary directory and runs a deterministic single-threaded --wrap witness
     that flips one bit of the caller's buffer during BLC_Eval (after
     DeriveChallenge and before the final memcmp):
       (a) Unmodified Verify_default and Verify_memopt both return -1 when
           sig_id[0] is mutated mid-call (confirming the second live read,
           failing closed), while returning 0 on no-flip and on mid-call
           nonce[0] or msg[0] mutation (read once).
       (b) Unmodified StreamedVerify returns 0 when sig_id[0] or nonce[0] is
           mutated mid-call (copied once into ctx->sig_id), and -1 when msg[0]
           is mutated before Finalize (single late read).
       (c) Patched read-once control (temporary copy only): copying sig_id,
           salt, and nonce into stack locals at entry to Verify_default and
           Verify_memopt eliminates the double-fetch so mid-call sig_id[0]
           mutation returns 0, while pre-call sig_id[0] mutation still returns -1.

Exit status: 0 PASS, 1 FAIL, 77 SKIP (missing C compiler, make, or --wrap linker).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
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

CANDIDATE = "MQOM-13"

SPEC_SHA256 = "489942de99a8001b77f8abc46bf93524aeb4719c46f23f8f6cb139d9eaeaac45"
PINNED_SHARED = {
    "sign.c": "c39565e40a87bbef179bb5b8eaef7bfed4f6c1526499bd1f550ab0451ff6b04c",
    "sign_memopt.c": "63342497b8904bbeffb01020afdef39e80aa2d52a67c6700d06dc17083958c64",
    "sign.h": "4ff21f129b598a64a5516ec3bad24a1073a07c2716cdf2f02b44973875b7014a",
    "crypto_sign.c": "4ad08581020743fbcfc9ef3b26c969585160991e2b7da584a15c5c56c03dbd62",
    "verify_stream_ct.c": "d3c42329ed712b0a7bf1fcf53db64d4aeaca556d65cee8880d97736a8f7f07fa",
    "verify_stream_ot.c": "79019c5ef16a0afba56e9043efa67194be887d57bbb3ad8cfcee50c6ceb00635",
}

SPEC_MARKERS = {
    27: [
        "Algorithm4Verif(pk,msg,sig)",
        "2:(sigid,salt,nonce,opening)=Parse(sig)",
        "3:i∗←DeriveChallenge(sigid,nonce)",
        "11:ifsigid′̸=sigidthenreturnFalse",
    ],
}

DRIVER_C = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "api.h"
#include "common.h"
#include "sign.h"
#include "verify_stream.h"
#if MQOM3_PARAM_OT_VARIANT == 1
#include "blc_ot_default.h"
#include "blc_ot_memopt.h"
#else
#include "blc_ct_default.h"
#include "blc_ct_memopt.h"
#endif

static uint64_t prng_st = 0x517cc1b727220a95ULL;
int randombytes(unsigned char *x, unsigned long long n) {
    while (n--) {
        prng_st ^= prng_st << 13;
        prng_st ^= prng_st >> 7;
        prng_st ^= prng_st << 17;
        *x++ = (unsigned char)(prng_st >> 24);
    }
    return 0;
}

static uint8_t *g_target = NULL;
static size_t g_offset = 0;
static int g_armed = 0;
static int g_fired = 0;

static void trigger_flip_once(void) {
    if (g_armed && !g_fired) {
        g_target[g_offset] ^= 0x01;
        g_fired = 1;
    }
}

#if MQOM3_PARAM_OT_VARIANT == 1
#define OT_EVAL_ARGS \
    const uint8_t salt[MQOM3_PARAM_SALT_SIZE], \
    const uint8_t opening[MQOM3_PARAM_OPENING_SIZE], \
    const uint16_t i_star[MQOM3_PARAM_TAU], \
    uint8_t com1[MQOM3_PARAM_TAU][MQOM3_PARAM_DIGEST_SIZE], \
    field_ext_elt x_eval[MQOM3_PARAM_TAU][FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N)], \
    field_ext_elt u_eval[MQOM3_PARAM_TAU][FIELD_EXT_PACKING(MQOM3_PARAM_ETA)], \
    field_ext_elt alpha1[MQOM3_PARAM_TAU][FIELD_EXT_PACKING(MQOM3_PARAM_ETA)]

int __real_OT_BLC_Eval_default(OT_EVAL_ARGS);
int __wrap_OT_BLC_Eval_default(OT_EVAL_ARGS) {
    int r = __real_OT_BLC_Eval_default(salt, opening, i_star, com1, x_eval, u_eval, alpha1);
    trigger_flip_once();
    return r;
}

#define OT_PART_ARGS \
    uint32_t e_start, uint32_t batch_size, \
    const uint8_t salt[MQOM3_PARAM_SALT_SIZE], \
    const uint8_t *path, \
    const uint16_t i_star[MQOM3_PARAM_TAU], \
    const uint32_t hidden_leaf_idxs[MQOM3_PARAM_TAU], \
    const uint8_t *ls_com_hidden, \
    const uint8_t *delta_x_in, \
    uint8_t (*com1_out)[MQOM3_PARAM_DIGEST_SIZE], \
    field_ext_elt (*x_eval)[FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N)], \
    field_ext_elt (*u_eval)[FIELD_EXT_PACKING(MQOM3_PARAM_ETA)]

int __real_OT_BLC_Eval_memopt_partial(OT_PART_ARGS);
int __wrap_OT_BLC_Eval_memopt_partial(OT_PART_ARGS) {
    int r = __real_OT_BLC_Eval_memopt_partial(e_start, batch_size, salt, path, i_star,
                                              hidden_leaf_idxs, ls_com_hidden, delta_x_in,
                                              com1_out, x_eval, u_eval);
    trigger_flip_once();
    return r;
}
#else
#define CT_EVAL_ARGS \
    const uint8_t salt[MQOM3_PARAM_SALT_SIZE], \
    const uint8_t opening[MQOM3_PARAM_OPENING_SIZE], \
    const uint16_t i_star[MQOM3_PARAM_TAU], \
    uint8_t com1[MQOM3_PARAM_TAU][MQOM3_PARAM_DIGEST_SIZE], \
    field_ext_elt x_eval[MQOM3_PARAM_TAU][FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N)], \
    field_ext_elt u_eval[MQOM3_PARAM_TAU][FIELD_EXT_PACKING(MQOM3_PARAM_ETA)], \
    field_ext_elt alpha1[MQOM3_PARAM_TAU][FIELD_EXT_PACKING(MQOM3_PARAM_ETA)]

int __real_CT_BLC_Eval_default(CT_EVAL_ARGS);
int __wrap_CT_BLC_Eval_default(CT_EVAL_ARGS) {
    int r = __real_CT_BLC_Eval_default(salt, opening, i_star, com1, x_eval, u_eval, alpha1);
    trigger_flip_once();
    return r;
}

#define CT_PART_ARGS \
    uint32_t e, \
    const uint8_t salt[MQOM3_PARAM_SALT_SIZE], \
    const uint8_t path[MQOM3_PARAM_SEED_SIZE * MQOM3_PARAM_NB_EVALS_LOG], \
    const uint8_t out_ls_com[MQOM3_PARAM_DIGEST_SIZE], \
    const uint8_t partial_delta_x[BYTE_SIZE_FIELD_BASE(MQOM3_PARAM_MQ_N) - MQOM3_PARAM_SEED_SIZE], \
    uint16_t i_star, \
    uint8_t com[MQOM3_PARAM_DIGEST_SIZE], \
    field_ext_elt x_eval[FIELD_EXT_PACKING(MQOM3_PARAM_MQ_N)], \
    field_ext_elt u_eval[FIELD_EXT_PACKING(MQOM3_PARAM_ETA)]

int __real_CT_BLC_Eval_memopt_partial(CT_PART_ARGS);
int __wrap_CT_BLC_Eval_memopt_partial(CT_PART_ARGS) {
    int r = __real_CT_BLC_Eval_memopt_partial(e, salt, path, out_ls_com, partial_delta_x,
                                              i_star, com, x_eval, u_eval);
    trigger_flip_once();
    return r;
}
#endif

static int streamed_verify(const uint8_t *pk, const uint8_t *s, const uint8_t *m, size_t ml) {
    stream_verify_ctx_t *ctx = StreamedVerify_Init(pk);
    if (!ctx) return -2;
    int r = StreamedVerify_Update(ctx, s, MQOM3_SIG_SIZE);
    if (r == 0) r = StreamedVerify_Finalize(ctx, m, ml);
    StreamedVerify_Clean(ctx);
    return r;
}

static int call_verifier(int v, const uint8_t *pk, const uint8_t *m, size_t ml, const uint8_t *s) {
    if (v == 0) return Verify_default(pk, m, ml, s);
    if (v == 1) return Verify_memopt(pk, m, ml, s);
    return streamed_verify(pk, s, m, ml);
}

int main(void) {
    static uint8_t pk[MQOM3_PK_SIZE], sk[MQOM3_SK_SIZE];
    static uint8_t sig[MQOM3_SIG_SIZE], s_work[MQOM3_SIG_SIZE];
    uint8_t msg[32] = "MQOM-13 double-fetch witness...";
    uint8_t m_work[32];
    unsigned long long sl = 0;

    if (crypto_sign_keypair(pk, sk) != 0) return 2;
    if (crypto_sign_signature(sig, &sl, msg, sizeof msg, sk) != 0) return 3;
    if (sl != MQOM3_SIG_SIZE) return 4;

    const char *vnames[3] = {"Verify_default", "Verify_memopt", "StreamedVerify"};
    const char *fnames[3] = {"sig_id", "nonce", "msg"};
    const size_t foffs[3] = {0, MQOM3_PARAM_DIGEST_SIZE + MQOM3_PARAM_SALT_SIZE, 0};

    printf("{\"label\": \"%s\", \"sig_size\": %u, \"verifiers\": {",
           MQOM3_PARAM_LABEL, (unsigned)MQOM3_SIG_SIZE);
    for (int v = 0; v < 3; v++) {
        int clean_rc = call_verifier(v, pk, msg, sizeof msg, sig);
        memcpy(s_work, sig, sizeof s_work);
        s_work[0] ^= 0x01;
        int preflip_rc = call_verifier(v, pk, msg, sizeof msg, s_work);

        printf("%s\"%s\": {\"no_flip\": %d, \"pre_flip_sig_id\": %d",
               v ? ", " : "", vnames[v], clean_rc, preflip_rc);
        for (int f = 0; f < 3; f++) {
            memcpy(s_work, sig, sizeof s_work);
            memcpy(m_work, msg, sizeof m_work);
            g_target = (f == 2) ? m_work : s_work;
            g_offset = foffs[f];
            g_fired = 0;
            g_armed = 1;
            int r = call_verifier(v, pk, m_work, sizeof m_work, s_work);
            g_armed = 0;
            printf(", \"mid_flip_%s\": %d, \"mid_flip_%s_fired\": %d",
                   fnames[f], r, fnames[f], g_fired);
        }
        printf("}");
    }
    printf("}}\n");
    return 0;
}
"""

PATCH_OLD = """\t/* Parse the signature: sig_id[D] | salt | nonce[4] | opening (v3) */
\tunsigned int pos = 0;
\tconst uint8_t *sig_id = &sig[pos];
\tpos += MQOM3_PARAM_DIGEST_SIZE;
\tconst uint8_t *salt = &sig[pos];
\tpos += MQOM3_PARAM_SALT_SIZE;
\tconst uint8_t *nonce = &sig[pos];
\tpos += 4;
\tconst uint8_t *opening = &sig[pos];"""

PATCH_NEW = """\t/* Read-once local copy of signature header (eliminates sig_id double-fetch) */
\tunsigned int pos = 0;
\tuint8_t sig_id[MQOM3_PARAM_DIGEST_SIZE];
\tuint8_t salt[MQOM3_PARAM_SALT_SIZE];
\tuint8_t nonce[4];
\tmemcpy(sig_id, &sig[pos], MQOM3_PARAM_DIGEST_SIZE);
\tpos += MQOM3_PARAM_DIGEST_SIZE;
\tmemcpy(salt, &sig[pos], MQOM3_PARAM_SALT_SIZE);
\tpos += MQOM3_PARAM_SALT_SIZE;
\tmemcpy(nonce, &sig[pos], 4);
\tpos += 4;
\tconst uint8_t *opening = &sig[pos];"""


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


def compile_and_run_variant(work: Path, label: str, set_name: str, is_ot: bool, cc: str, make: str) -> dict:
    dst = work / label
    shutil.copytree(REF / set_name, dst)

    res = subprocess.run(
        [make, "-j4", f"CC={cc}", "all"],
        cwd=dst, capture_output=True, text=True, timeout=180,
    )
    if res.returncode != 0:
        raise RuntimeError(f"build {label} failed:\n{res.stdout}\n{res.stderr}")

    dry = subprocess.run(
        [make, "-s", "-B", "-n", f"CC={cc}", "crypto_sign.o"],
        cwd=dst, capture_output=True, text=True, timeout=30, check=True,
    ).stdout
    compile_line = next(
        (ln.strip() for ln in dry.splitlines() if "-o crypto_sign.o" in ln),
        "",
    )
    if not compile_line:
        raise RuntimeError(f"could not inspect compiler flags for {label}")
    raw_tokens = shlex.split(compile_line)
    # Strip compilation-only flags (-MMD, -MP, -c, -o crypto_sign.o, crypto_sign.c)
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

    driver = dst / "dfetch_witness.c"
    driver.write_text(DRIVER_C, encoding="utf-8")

    wrap_flags = (
        ["-Wl,--wrap=OT_BLC_Eval_default", "-Wl,--wrap=OT_BLC_Eval_memopt_partial"]
        if is_ot
        else ["-Wl,--wrap=CT_BLC_Eval_default", "-Wl,--wrap=CT_BLC_Eval_memopt_partial"]
    )

    exe_unmod = dst / "dfetch_unmodified"
    link_unmod = subprocess.run(
        [*flags, "-I.", str(driver), *objs, "sha3/libhash.a", *wrap_flags, "-o", str(exe_unmod)],
        cwd=dst, capture_output=True, text=True, timeout=60,
    )
    if link_unmod.returncode != 0:
        raise RuntimeError(f"link unmodified {label} failed:\n{link_unmod.stdout}\n{link_unmod.stderr}")
    run_unmod = subprocess.run([str(exe_unmod)], cwd=dst, capture_output=True, text=True, timeout=60, check=True)
    unmod_data = json.loads(run_unmod.stdout)

    # Patched read-once control (temporary directory copy only): copy header to locals in sign.c & sign_memopt.c.
    for fname in ("sign.c", "sign_memopt.c"):
        p = dst / fname
        txt = p.read_text(encoding="utf-8")
        if txt.count(PATCH_OLD) != 1:
            raise RuntimeError(f"expected single signature header parse block in {fname}")
        p.write_text(txt.replace(PATCH_OLD, PATCH_NEW, 1), encoding="utf-8")

    rebuild = subprocess.run(
        [make, "-j4", f"CC={cc}", "sign.o", "sign_memopt.o"],
        cwd=dst, capture_output=True, text=True, timeout=60,
    )
    if rebuild.returncode != 0:
        raise RuntimeError(f"rebuild patched {label} failed:\n{rebuild.stdout}\n{rebuild.stderr}")

    exe_patched = dst / "dfetch_patched"
    link_patched = subprocess.run(
        [*flags, "-I.", str(driver), *objs, "sha3/libhash.a", *wrap_flags, "-o", str(exe_patched)],
        cwd=dst, capture_output=True, text=True, timeout=60,
    )
    if link_patched.returncode != 0:
        raise RuntimeError(f"link patched {label} failed:\n{link_patched.stdout}\n{link_patched.stderr}")
    run_patched = subprocess.run([str(exe_patched)], cwd=dst, capture_output=True, text=True, timeout=60, check=True)
    patched_data = json.loads(run_patched.stdout)

    return {"unmodified": unmod_data, "patched_read_once": patched_data}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    cc = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    make = shutil.which("make")
    if not cc or not make:
        print("SKIP: C compiler and make are required to build MQOM-13 witnesses")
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
    sign_c = (ref_dir / "sign.c").read_text(encoding="utf-8").splitlines()
    sign_memopt_c = (ref_dir / "sign_memopt.c").read_text(encoding="utf-8").splitlines()
    sign_h = (ref_dir / "sign.h").read_text(encoding="utf-8").splitlines()
    crypto_sign_c = (ref_dir / "crypto_sign.c").read_text(encoding="utf-8").splitlines()
    vs_ct = (ref_dir / "verify_stream_ct.c").read_text(encoding="utf-8").splitlines()
    vs_ot = (ref_dir / "verify_stream_ot.c").read_text(encoding="utf-8").splitlines()

    checks["source_double_fetch_sites_and_streamed_read_once_verified"] = (
        "const uint8_t *sig_id = &sig[pos];" in sign_c[254]
        and "DeriveChallenge(sig_id, nonce, i_star," in sign_c[282]
        and "BLC_Eval(salt, opening, i_star," in sign_c[288]
        and "if (memcmp(sig_id, sig_id_, MQOM3_PARAM_DIGEST_SIZE))" in sign_c[342]
        and "const uint8_t *sig_id = &sig[pos];" in sign_memopt_c[455]
        and "DeriveChallenge(sig_id, nonce, i_star," in sign_memopt_c[483]
        and "if (memcmp(sig_id, sig_id_, MQOM3_PARAM_DIGEST_SIZE) != 0)" in sign_memopt_c[664]
        and "#define Verify Verify_memopt" in sign_h[26]
        and "#define Verify Verify_default" in sign_h[28]
        and "return Verify(pk, m, mlen, sig);" in crypto_sign_c[146]
        and "crypto_sign_verify(sm + (*mlen), MQOM3_SIG_SIZE, message, *mlen, pk);" in crypto_sign_c[178]
        and "memmove(m, message, *mlen);" in crypto_sign_c[187]
        and "memcpy(ctx->sig_id, sig_id, MQOM3_PARAM_DIGEST_SIZE);" in vs_ct[33]
        and "memcpy(ctx->salt, salt, MQOM3_PARAM_SALT_SIZE);" in vs_ct[34]
        and "memcpy(ctx->sig_id, sig_id, MQOM3_PARAM_DIGEST_SIZE);" in vs_ot[35]
        and "memcpy(ctx->salt, salt, MQOM3_PARAM_SALT_SIZE);" in vs_ot[36]
    )

    pdftotext = shutil.which("pdftotext")
    missing = spec_text_check(pdftotext) if pdftotext and checks["specification_pdf_matches_pinned_sha256"] else None
    if missing is None:
        measurements["specification_text_lookup"] = "not run: pdftotext not available"
    else:
        measurements["specification_text_lookup"] = "run with pdftotext on physical page 27 (Algorithm 4)"
        measurements["specification_text_markers_missing"] = missing
        checks["specification_algorithm_4_anchors_verified"] = not missing

    jobs = [
        ("cat1_gf16_fast_ct", "mqom3_cat1_gf16_fast_ct", False),
        ("cat1_gf16_fast_ot", "mqom3_cat1_gf16_fast_ot", True),
    ]
    runs: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="mqom13_") as td:
        work = Path(td)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futs = {
                lbl: pool.submit(compile_and_run_variant, work, lbl, sname, is_ot, cc, make)
                for lbl, sname, is_ot in jobs
            }
            for lbl, fut in futs.items():
                runs[lbl] = fut.result()

    for lbl, _, _ in jobs:
        u = runs[lbl]["unmodified"]["verifiers"]
        p = runs[lbl]["patched_read_once"]["verifiers"]

        checks[f"{lbl}_unmodified_verify_default_and_memopt_double_fetch_sig_id"] = (
            u["Verify_default"]["no_flip"] == 0
            and u["Verify_default"]["pre_flip_sig_id"] == -1
            and u["Verify_default"]["mid_flip_sig_id"] == -1
            and u["Verify_default"]["mid_flip_sig_id_fired"] == 1
            and u["Verify_default"]["mid_flip_nonce"] == 0
            and u["Verify_default"]["mid_flip_nonce_fired"] == 1
            and u["Verify_default"]["mid_flip_msg"] == 0
            and u["Verify_default"]["mid_flip_msg_fired"] == 1
            and u["Verify_memopt"]["no_flip"] == 0
            and u["Verify_memopt"]["pre_flip_sig_id"] == -1
            and u["Verify_memopt"]["mid_flip_sig_id"] == -1
            and u["Verify_memopt"]["mid_flip_sig_id_fired"] == 1
            and u["Verify_memopt"]["mid_flip_nonce"] == 0
            and u["Verify_memopt"]["mid_flip_nonce_fired"] == 1
            and u["Verify_memopt"]["mid_flip_msg"] == 0
            and u["Verify_memopt"]["mid_flip_msg_fired"] == 1
        )
        checks[f"{lbl}_unmodified_streamed_verify_reads_sig_id_once"] = (
            u["StreamedVerify"]["no_flip"] == 0
            and u["StreamedVerify"]["pre_flip_sig_id"] == -1
            and u["StreamedVerify"]["mid_flip_sig_id"] == 0
            and u["StreamedVerify"]["mid_flip_sig_id_fired"] == 1
            and u["StreamedVerify"]["mid_flip_nonce"] == 0
            and u["StreamedVerify"]["mid_flip_nonce_fired"] == 1
            and u["StreamedVerify"]["mid_flip_msg"] == -1
            and u["StreamedVerify"]["mid_flip_msg_fired"] == 1
        )
        checks[f"{lbl}_patched_local_copy_eliminates_double_fetch"] = (
            p["Verify_default"]["no_flip"] == 0
            and p["Verify_default"]["pre_flip_sig_id"] == -1
            and p["Verify_default"]["mid_flip_sig_id"] == 0
            and p["Verify_default"]["mid_flip_sig_id_fired"] == 1
            and p["Verify_memopt"]["no_flip"] == 0
            and p["Verify_memopt"]["pre_flip_sig_id"] == -1
            and p["Verify_memopt"]["mid_flip_sig_id"] == 0
            and p["Verify_memopt"]["mid_flip_sig_id_fired"] == 1
        )

    measurements["runs"] = runs
    measurements["elapsed_seconds"] = round(time.monotonic() - t0, 2)

    result = {
        "candidate": CANDIDATE,
        "evidence": (
            "Pinned MQOM-spec.pdf (Algorithm 4, physical p.27 / printed p.23) and "
            "36-directory C source verification plus deterministic --wrap mid-call "
            "buffer-mutation witnesses on mqom3_cat1_gf16_fast_ct and "
            "mqom3_cat1_gf16_fast_ot showing Verify_default and Verify_memopt read "
            "sig_id live from the caller buffer a second time at the final memcmp "
            "(failing closed with -1), while StreamedVerify and a temporary stack-copy "
            "control read sig_id once (returning 0 on mid-call mutation and -1 on pre-call "
            "mutation)."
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
